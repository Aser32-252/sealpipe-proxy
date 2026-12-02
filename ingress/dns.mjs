import dgram from 'node:dgram';
import fs from 'node:fs';
import net from 'node:net';
import tls from 'node:tls';
import {
  loadAuthorizedKeys,
  loadPrivateKey,
  parseEndpoint,
} from '../tunnel.mjs';
import {
  BROWSER_TLS_CIPHERS,
  DEFAULT_ECDH_CURVES,
} from '../transport.mjs';
import { decodeUdpPacket } from '../protocol.mjs';
import { getMode } from '../modes/index.mjs';
import { MuxCircuitPool } from '../pool.mjs';

export const DNS_QTYPE_A = 1;
export const DNS_QTYPE_AAAA = 28;
export const DNS_QTYPE_OPT = 41;
export const DNS_CLASS_IN = 1;

const MAX_DNS_NAME_JUMPS = 32;
const DEFAULT_UPSTREAM_SPEC = '1.1.1.1:53';
const DEFAULT_QUERY_TIMEOUT_MS = 5_000;
const DEFAULT_CACHE_MAX_ENTRIES = 2048;
const DEFAULT_MIN_TTL_SEC = 10;
const DEFAULT_MAX_TTL_SEC = 3600;
const DEFAULT_NEGATIVE_TTL_SEC = 30;

export function readDnsName(buf, startOffset) {
  const labels = [];
  let offset = startOffset;
  let nextOffset = -1;
  let jumps = 0;

  while (true) {
    if (offset >= buf.length) {
      throw new Error('Truncated DNS name');
    }
    const len = buf[offset];
    if (len === 0) {
      if (nextOffset === -1) nextOffset = offset + 1;
      break;
    }

    // RFC 1035 compression pointer (top 2 bits = 11)
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) {
        throw new Error('Truncated DNS compression pointer');
      }
      if (nextOffset === -1) nextOffset = offset + 2;
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1];
      if (ptr >= buf.length) {
        throw new Error('DNS compression pointer out of bounds');
      }
      jumps += 1;
      if (jumps > MAX_DNS_NAME_JUMPS) {
        throw new Error('DNS compression pointer loop detected');
      }
      offset = ptr;
      continue;
    }

    if ((len & 0xc0) !== 0) {
      throw new Error('Unsupported DNS label encoding');
    }
    offset += 1;
    if (offset + len > buf.length) {
      throw new Error('Truncated DNS label');
    }
    labels.push(buf.subarray(offset, offset + len).toString('ascii'));
    offset += len;
  }

  return {
    name: labels.join('.').toLowerCase(),
    nextOffset,
  };
}

export function parseDnsPacket(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) {
    throw new Error('DNS packet shorter than 12-byte header');
  }

  const id = buf.readUInt16BE(0);
  const flags = buf.readUInt16BE(2);
  const qr = (flags >>> 15) & 0x01;
  const opcode = (flags >>> 11) & 0x0f;
  const aa = (flags >>> 10) & 0x01;
  const tc = (flags >>> 9) & 0x01;
  const rd = (flags >>> 8) & 0x01;
  const ra = (flags >>> 7) & 0x01;
  const rcode = flags & 0x0f;

  const qdCount = buf.readUInt16BE(4);
  const anCount = buf.readUInt16BE(6);
  const nsCount = buf.readUInt16BE(8);
  const arCount = buf.readUInt16BE(10);

  let offset = 12;
  let question = null;
  let questionEndOffset = 12;

  for (let i = 0; i < qdCount; i++) {
    const parsedName = readDnsName(buf, offset);
    offset = parsedName.nextOffset;
    if (offset + 4 > buf.length) {
      throw new Error('Truncated DNS question section');
    }
    const qtype = buf.readUInt16BE(offset);
    const qclass = buf.readUInt16BE(offset + 2);
    offset += 4;
    if (i === 0) {
      question = { name: parsedName.name, qtype, qclass };
      questionEndOffset = offset;
    }
  }

  const ipv4Addresses = [];
  const ipv6Addresses = [];
  const ttlOffsets = [];
  let minTtlSec = null;
  let ednsUdpSize = 512;

  if (tc === 0) {
    const totalRrs = anCount + nsCount + arCount;
    for (let i = 0; i < totalRrs && offset < buf.length; i++) {
      let parsedName;
      try {
        parsedName = readDnsName(buf, offset);
      } catch {
        break;
      }
      offset = parsedName.nextOffset;
      if (offset + 10 > buf.length) break;

      const rrType = buf.readUInt16BE(offset);
      const rrClass = buf.readUInt16BE(offset + 2);
      const rrTtl = buf.readUInt32BE(offset + 4);
      const rdLength = buf.readUInt16BE(offset + 8);
      const ttlOffset = offset + 4;
      offset += 10;

      if (offset + rdLength > buf.length) break;

      if (rrType === DNS_QTYPE_OPT) {
        ednsUdpSize = Math.max(512, rrClass);
      } else if (qr === 1) {
        ttlOffsets.push({ offset: ttlOffset, ttl: rrTtl });
        if (i < anCount + nsCount) {
          if (minTtlSec === null || rrTtl < minTtlSec) {
            minTtlSec = rrTtl;
          }
        }
      }

      if (qr === 1 && i < anCount && rrClass === DNS_CLASS_IN) {
        if (rrType === DNS_QTYPE_A && rdLength === 4) {
          ipv4Addresses.push(`${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`);
        } else if (rrType === DNS_QTYPE_AAAA && rdLength === 16) {
          const parts = [];
          for (let g = 0; g < 16; g += 2) {
            parts.push(buf.readUInt16BE(offset + g).toString(16));
          }
          ipv6Addresses.push(parts.join(':'));
        }
      }

      offset += rdLength;
    }
  }

  return {
    id,
    flags,
    qr,
    opcode,
    aa,
    tc,
    rd,
    ra,
    rcode,
    qdCount,
    anCount,
    nsCount,
    arCount,
    question,
    questionEndOffset,
    ipv4Addresses,
    ipv6Addresses,
    minTtlSec,
    ttlOffsets,
    ednsUdpSize,
  };
}

export function rewriteDnsTxId(buf, newId) {
  const copy = Buffer.from(buf);
  copy.writeUInt16BE(newId & 0xffff, 0);
  return copy;
}

export function buildCachedDnsResponse(entry, requestTxId, now = Date.now()) {
  const copy = Buffer.from(entry.packet);
  copy.writeUInt16BE(requestTxId & 0xffff, 0);
  const elapsedSec = Math.max(0, Math.floor((now - entry.storedAt) / 1000));
  if (elapsedSec > 0 && entry.ttlOffsets && entry.ttlOffsets.length > 0) {
    for (const item of entry.ttlOffsets) {
      if (item.offset + 4 <= copy.length) {
        const remaining = Math.max(1, item.ttl - elapsedSec);
        copy.writeUInt32BE(remaining >>> 0, item.offset);
      }
    }
  }
  return copy;
}

export function buildNoDataResponse(queryBuf) {
  const parsed = parseDnsPacket(queryBuf);
  const qEnd = parsed.question ? parsed.questionEndOffset : 12;
  const qSlice = queryBuf.subarray(12, qEnd);
  const out = Buffer.allocUnsafe(12 + qSlice.length);

  // QR=1 (0x8000), preserve OPCODE & RD, set RA=1 (0x0080), RCODE=0 (NOERROR)
  const respFlags = 0x8000 | (parsed.flags & 0x7900) | 0x0080;
  out.writeUInt16BE(parsed.id, 0);
  out.writeUInt16BE(respFlags, 2);
  out.writeUInt16BE(parsed.question ? 1 : 0, 4);
  out.writeUInt16BE(0, 6);
  out.writeUInt16BE(0, 8);
  out.writeUInt16BE(0, 10);
  qSlice.copy(out, 12);
  return out;
}

export function buildServfailResponse(queryBuf) {
  if (!Buffer.isBuffer(queryBuf) || queryBuf.length < 12) {
    return Buffer.alloc(12);
  }
  let qEnd = 12;
  let qCount = 0;
  try {
    const parsed = parseDnsPacket(queryBuf);
    if (parsed.question) {
      qEnd = parsed.questionEndOffset;
      qCount = 1;
    }
  } catch {}

  const qSlice = queryBuf.subarray(12, qEnd);
  const out = Buffer.allocUnsafe(12 + qSlice.length);
  const inFlags = queryBuf.readUInt16BE(2);
  // QR=1, preserve OPCODE & RD, RA=1, RCODE=2 (SERVFAIL)
  const respFlags = 0x8000 | (inFlags & 0x7900) | 0x0082;
  out.writeUInt16BE(queryBuf.readUInt16BE(0), 0);
  out.writeUInt16BE(respFlags, 2);
  out.writeUInt16BE(qCount, 4);
  out.writeUInt16BE(0, 6);
  out.writeUInt16BE(0, 8);
  out.writeUInt16BE(0, 10);
  qSlice.copy(out, 12);
  return out;
}

export function buildTruncatedResponse(queryBuf) {
  const parsed = parseDnsPacket(queryBuf);
  const qEnd = parsed.question ? parsed.questionEndOffset : 12;
  const qSlice = queryBuf.subarray(12, qEnd);
  const out = Buffer.allocUnsafe(12 + qSlice.length);
  // QR=1, TC=1 (0x0200), RA=1 (0x0080), preserve OPCODE & RD
  const respFlags = 0x8280 | (parsed.flags & 0x7900);
  out.writeUInt16BE(parsed.id, 0);
  out.writeUInt16BE(respFlags, 2);
  out.writeUInt16BE(parsed.question ? 1 : 0, 4);
  out.writeUInt16BE(0, 6);
  out.writeUInt16BE(0, 8);
  out.writeUInt16BE(0, 10);
  qSlice.copy(out, 12);
  return out;
}

function expandSpecList(specs = []) {
  const list = Array.isArray(specs) ? specs : [specs];
  const tokens = [];

  for (const rawItem of list) {
    const item = String(rawItem || '').trim();
    if (!item) continue;

    const looksLikePath =
      item.startsWith('/') ||
      item.startsWith('./') ||
      item.startsWith('../') ||
      item.startsWith('.\\') ||
      item.startsWith('..\\') ||
      /^[a-zA-Z]:[\\/]/.test(item);
    if (fs.existsSync(item) && fs.statSync(item).isFile()) {
      const lines = fs.readFileSync(item, 'utf8').split(/\r?\n/);
      for (const rawLine of lines) {
        const cleanLine = rawLine.replace(/#.*$/, '').trim();
        if (!cleanLine) continue;
        for (const part of cleanLine.split(/[\s,]+/)) {
          if (part) tokens.push(part);
        }
      }
      continue;
    }

    if (looksLikePath) {
      throw new Error(`Rule list file not found: ${item}`);
    }

    for (const part of item.split(',')) {
      const clean = part.replace(/#.*$/, '').trim();
      if (clean) tokens.push(clean);
    }
  }

  return tokens;
}

export function compileDomainRules(specs = []) {
  if (!specs || (Array.isArray(specs) && specs.length === 0)) {
    return { exact: new Set(), suffixes: [] };
  }

  const tokens = expandSpecList(specs);
  const exact = new Set();
  const suffixSet = new Set();

  for (const raw of tokens) {
    // Skip IPv6 literals / CIDRs
    if (raw.includes(':') && !/^[a-zA-Z]+:\/\//.test(raw)) continue;
    // Skip IPv4 CIDRs
    if (raw.includes('/') && !/^[a-zA-Z]+:\/\//.test(raw)) {
      const [ipCandidate] = raw.split('/');
      if (net.isIP(ipCandidate) === 4) continue;
    }
    if (net.isIP(raw) !== 0) continue;

    let clean = raw.trim().replace(/^[a-zA-Z]+:\/\//, '');
    const slashIdx = clean.indexOf('/');
    if (slashIdx !== -1) clean = clean.slice(0, slashIdx);
    const colonIdx = clean.indexOf(':');
    if (colonIdx !== -1) clean = clean.slice(0, colonIdx);
    clean = clean.toLowerCase().replace(/\.+$/, '');
    if (!clean) continue;

    if (clean.startsWith('*.')) {
      const base = clean.slice(2);
      if (base && net.isIP(base) === 0) {
        exact.add(base);
        suffixSet.add(`.${base}`);
      }
      continue;
    }

    if (clean.startsWith('.')) {
      const base = clean.slice(1);
      if (base && net.isIP(base) === 0) {
        exact.add(base);
        suffixSet.add(`.${base}`);
      }
      continue;
    }

    if (net.isIP(clean) !== 0) continue;

    // Plain domain entries (e.g. "example.org") match both exact "example.org" and subdomains "*.example.org"
    exact.add(clean);
    suffixSet.add(`.${clean}`);
  }

  return {
    exact,
    suffixes: Array.from(suffixSet),
  };
}

export function matchesDomainRules(qname, compiled) {
  if (!compiled || !qname) return false;
  const norm = qname.toLowerCase().replace(/\.+$/, '');
  if (!norm) return false;
  if (compiled.exact.has(norm)) return true;
  for (let i = 0; i < compiled.suffixes.length; i++) {
    if (norm.endsWith(compiled.suffixes[i])) return true;
  }
  return false;
}

export function parseDnsUpstream(spec, defaultPort = 53) {
  const raw = String(spec || DEFAULT_UPSTREAM_SPEC).trim();
  if (!raw) {
    return { protocol: 'udp', host: '1.1.1.1', port: 53 };
  }

  if (raw.startsWith('https://')) {
    const u = new URL(raw);
    const host = u.hostname.replace(/^\[|\]$/g, '');
    const port = u.port ? Number(u.port) : 443;
    const pathAndSearch = `${u.pathname || '/dns-query'}${u.search || ''}`;
    return {
      protocol: 'doh',
      url: raw,
      host,
      port,
      path: pathAndSearch,
      hostHeader: u.port && u.port !== '443' ? `${u.hostname}:${u.port}` : u.hostname,
      servername: net.isIP(host) === 0 ? host : undefined,
    };
  }

  let protocol = 'udp';
  let rest = raw;
  if (raw.startsWith('udp://')) {
    protocol = 'udp';
    rest = raw.slice('udp://'.length);
  } else if (raw.startsWith('tcp://')) {
    protocol = 'tcp';
    rest = raw.slice('tcp://'.length);
  }

  const slashIdx = rest.indexOf('/');
  if (slashIdx !== -1) rest = rest.slice(0, slashIdx);

  // Bracketed IPv6 [2606:4700:4700::1111]:53 or plain IPv4/domain[:port]
  if (rest.startsWith('[')) {
    const closeIdx = rest.indexOf(']');
    if (closeIdx === -1) throw new Error(`Invalid DNS upstream address: ${spec}`);
    const host = rest.slice(1, closeIdx);
    const after = rest.slice(closeIdx + 1);
    const port = after.startsWith(':') ? Number(after.slice(1)) : defaultPort;
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid DNS upstream port in: ${spec}`);
    }
    return { protocol, host, port };
  }

  const firstColon = rest.indexOf(':');
  const lastColon = rest.lastIndexOf(':');
  if (firstColon !== -1 && firstColon === lastColon) {
    const host = rest.slice(0, lastColon);
    const port = Number(rest.slice(lastColon + 1));
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid DNS upstream "${spec}"`);
    }
    return { protocol, host, port };
  }

  return { protocol, host: rest, port: defaultPort };
}

function sendLengthPrefixedDnsOverStream(stream, queryBuf, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let recvBuf = Buffer.alloc(0);
    let expectedLen = -1;

    const timer = setTimeout(() => {
      done(new Error('TCP DNS query timed out'));
    }, timeoutMs);
    timer.unref?.();

    const done = (err, resp) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stream.off('data', onData);
      stream.off('error', onError);
      stream.off('close', onClose);
      if (!stream.destroyed) stream.destroy();
      if (err) reject(err);
      else resolve(resp);
    };

    const onError = (err) => done(err);
    const onClose = () => done(new Error('TCP DNS stream closed before full response'));
    const onData = (chunk) => {
      recvBuf = recvBuf.length === 0 ? chunk : Buffer.concat([recvBuf, chunk]);
      if (expectedLen === -1 && recvBuf.length >= 2) {
        expectedLen = recvBuf.readUInt16BE(0);
        if (expectedLen < 12) {
          done(new Error(`Invalid TCP DNS response length: ${expectedLen}`));
          return;
        }
      }
      if (expectedLen !== -1 && recvBuf.length >= 2 + expectedLen) {
        done(null, Buffer.from(recvBuf.subarray(2, 2 + expectedLen)));
      }
    };

    stream.on('data', onData);
    stream.on('error', onError);
    stream.on('close', onClose);

    const frame = Buffer.allocUnsafe(2 + queryBuf.length);
    frame.writeUInt16BE(queryBuf.length, 0);
    queryBuf.copy(frame, 2);
    stream.write(frame);
  });
}

function decodeChunkedHttpBody(buf, startOffset) {
  const chunks = [];
  let pos = startOffset;

  while (true) {
    const lineEnd = buf.indexOf('\r\n', pos, 'latin1');
    if (lineEnd === -1) return null;
    const sizeHex = buf.subarray(pos, lineEnd).toString('latin1').split(';')[0].trim();
    const chunkSize = parseInt(sizeHex, 16);
    if (Number.isNaN(chunkSize) || chunkSize < 0) {
      throw new Error(`Invalid chunked transfer size: "${sizeHex}"`);
    }
    pos = lineEnd + 2;
    if (chunkSize === 0) {
      if (pos + 2 > buf.length) return null;
      return { body: Buffer.concat(chunks), bytesConsumed: pos + 2 - startOffset };
    }
    if (pos + chunkSize + 2 > buf.length) return null;
    chunks.push(buf.subarray(pos, pos + chunkSize));
    pos += chunkSize + 2;
  }
}

function createDohClient({ connectStream, upstream, tlsCa, tlsInsecure, timeoutMs }) {
  const idleSockets = [];
  let closed = false;

  function pushIdle(tlsSock) {
    if (closed || tlsSock.destroyed || !tlsSock.writable || idleSockets.length >= 4) {
      if (!tlsSock.destroyed) tlsSock.destroy();
      return;
    }
    const idleTimer = setTimeout(() => {
      const idx = idleSockets.indexOf(entry);
      if (idx !== -1) idleSockets.splice(idx, 1);
      if (!tlsSock.destroyed) tlsSock.destroy();
    }, 25_000);
    idleTimer.unref?.();

    const onDrop = () => {
      clearTimeout(idleTimer);
      const idx = idleSockets.indexOf(entry);
      if (idx !== -1) idleSockets.splice(idx, 1);
    };
    const entry = { tlsSock, idleTimer, onDrop };
    tlsSock.once('close', onDrop);
    tlsSock.once('error', onDrop);
    idleSockets.push(entry);
  }

  function popIdle() {
    while (idleSockets.length > 0) {
      const entry = idleSockets.pop();
      clearTimeout(entry.idleTimer);
      entry.tlsSock.off('close', entry.onDrop);
      entry.tlsSock.off('error', entry.onDrop);
      if (!entry.tlsSock.destroyed && entry.tlsSock.writable) {
        return entry.tlsSock;
      }
    }
    return null;
  }

  async function openTlsSocket() {
    const rawStream = await connectStream(upstream.host, upstream.port);
    return new Promise((resolve, reject) => {
      const tlsSock = tls.connect({
        socket: rawStream,
        servername: upstream.servername,
        ciphers: BROWSER_TLS_CIPHERS,
        ecdhCurve: DEFAULT_ECDH_CURVES,
        minVersion: 'TLSv1.2',
        requestOCSP: true,
        ALPNProtocols: ['http/1.1'],
        ca: tlsCa,
        rejectUnauthorized: !tlsInsecure,
      });

      const timer = setTimeout(() => {
        tlsSock.destroy();
        reject(new Error(`DoH TLS handshake timed out (${upstream.host}:${upstream.port})`));
      }, timeoutMs);
      timer.unref?.();

      tlsSock.once('secureConnect', () => {
        clearTimeout(timer);
        resolve(tlsSock);
      });
      tlsSock.once('error', (err) => {
        clearTimeout(timer);
        reject(err);
      });
    });
  }

  function executeOnce(tlsSock, queryBuf) {
    return new Promise((resolve, reject) => {
      let settled = false;
      let buf = Buffer.alloc(0);
      let headerEnd = -1;
      let statusCode = 0;
      let contentLength = -1;
      let isChunked = false;
      let connectionClose = false;

      const timer = setTimeout(() => {
        finish(new Error(`DoH query timed out (${upstream.url})`), null, true);
      }, timeoutMs);
      timer.unref?.();

      const finish = (err, body, forceDestroy = false) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        tlsSock.off('data', onData);
        tlsSock.off('error', onError);
        tlsSock.off('close', onClose);
        tlsSock.off('end', onClose);

        if (err || forceDestroy || connectionClose) {
          if (!tlsSock.destroyed) tlsSock.destroy();
        } else {
          pushIdle(tlsSock);
        }

        if (err) reject(err);
        else resolve(body);
      };

      const onError = (err) => finish(err, null, true);
      const onClose = () => finish(new Error('DoH connection closed before response completed'), null, true);

      const onData = (chunk) => {
        buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);

        if (headerEnd === -1) {
          const idx = buf.indexOf('\r\n\r\n', 0, 'latin1');
          if (idx === -1) {
            if (buf.length > 16384) finish(new Error('DoH HTTP response headers too large'), null, true);
            return;
          }
          headerEnd = idx + 4;
          const headerText = buf.subarray(0, idx).toString('latin1');
          const lines = headerText.split('\r\n');
          const statusMatch = lines[0].match(/^HTTP\/1\.[01]\s+(\d{3})/);
          if (!statusMatch) {
            finish(new Error(`Malformed DoH status line: ${lines[0]}`), null, true);
            return;
          }
          statusCode = Number(statusMatch[1]);
          for (let i = 1; i < lines.length; i++) {
            const colon = lines[i].indexOf(':');
            if (colon === -1) continue;
            const k = lines[i].slice(0, colon).trim().toLowerCase();
            const v = lines[i].slice(colon + 1).trim().toLowerCase();
            if (k === 'content-length') contentLength = Number(v);
            else if (k === 'transfer-encoding' && v.includes('chunked')) isChunked = true;
            else if (k === 'connection' && v.includes('close')) connectionClose = true;
          }
        }

        if (isChunked) {
          try {
            const decoded = decodeChunkedHttpBody(buf, headerEnd);
            if (!decoded) return;
            if (statusCode !== 200) {
              finish(new Error(`DoH HTTP ${statusCode}`), null, true);
              return;
            }
            finish(null, decoded.body, buf.length > headerEnd + decoded.bytesConsumed);
          } catch (err) {
            finish(err, null, true);
          }
          return;
        }

        if (contentLength >= 0) {
          if (buf.length < headerEnd + contentLength) return;
          const body = Buffer.from(buf.subarray(headerEnd, headerEnd + contentLength));
          if (statusCode !== 200) {
            finish(new Error(`DoH HTTP ${statusCode}`), null, true);
            return;
          }
          finish(null, body, buf.length > headerEnd + contentLength);
        }
      };

      tlsSock.on('data', onData);
      tlsSock.on('error', onError);
      tlsSock.on('close', onClose);
      tlsSock.on('end', onClose);

      const reqHeader =
        `POST ${upstream.path} HTTP/1.1\r\n` +
        `Host: ${upstream.hostHeader}\r\n` +
        `Content-Type: application/dns-message\r\n` +
        `Accept: application/dns-message\r\n` +
        `Content-Length: ${queryBuf.length}\r\n` +
        `Connection: keep-alive\r\n\r\n`;

      tlsSock.write(Buffer.concat([Buffer.from(reqHeader, 'latin1'), queryBuf]));
    });
  }

  return {
    async query(queryBuf) {
      const reused = popIdle();
      if (reused) {
        try {
          return await executeOnce(reused, queryBuf);
        } catch {
          if (closed) throw new Error('DoH client closed');
        }
      }
      const freshSock = await openTlsSocket();
      return executeOnce(freshSock, queryBuf);
    },
    close() {
      closed = true;
      while (idleSockets.length > 0) {
        const entry = idleSockets.pop();
        clearTimeout(entry.idleTimer);
        if (!entry.tlsSock.destroyed) entry.tlsSock.destroy();
      }
    },
  };
}

function createTunnelUpstreamTransport({ pool, upstreamSpec, timeoutMs, dohTlsCa, dohTlsInsecure }) {
  const upstream = typeof upstreamSpec === 'string' ? parseDnsUpstream(upstreamSpec) : upstreamSpec;
  let closed = false;
  let udpAssoc = null;
  let udpConnecting = null;
  let udpDisabled = false;
  let nextInternalId = (Math.random() * 0xffff) >>> 0;
  const pendingUdp = new Map(); // internalTxId -> { origTxId, resolve, reject, timer }

  const dohClient = upstream.protocol === 'doh'
    ? createDohClient({
        connectStream: (host, port) => pool.openTargetStream(host, port),
        upstream,
        tlsCa: dohTlsCa,
        tlsInsecure: dohTlsInsecure,
        timeoutMs,
      })
    : null;

  function failAllPendingUdp(err) {
    for (const [id, entry] of pendingUdp.entries()) {
      clearTimeout(entry.timer);
      pendingUdp.delete(id);
      entry.reject(err);
    }
  }

  async function getUdpAssociation() {
    if (closed) throw new Error('DNS transport closed');
    if (udpAssoc && !udpAssoc.session.isClosed && !udpAssoc.session._retiring) {
      return udpAssoc;
    }
    if (udpConnecting) return udpConnecting;

    const retiringAssoc = udpAssoc;
    udpAssoc = null;

    udpConnecting = (async () => {
      try {
        const assoc = await pool.openUdpAssociation({
          onPacket: (payload) => {
            try {
              const { data } = decodeUdpPacket(payload);
              if (data.length < 12) return;
              const rxId = data.readUInt16BE(0);
              const pending = pendingUdp.get(rxId);
              if (!pending) return;
              pendingUdp.delete(rxId);
              clearTimeout(pending.timer);
              pending.resolve(rewriteDnsTxId(data, pending.origTxId));
            } catch {}
          },
          onClose: () => {
            if (udpAssoc === assoc) {
              udpAssoc = null;
              failAllPendingUdp(new Error('Tunnel UDP association closed'));
            }
          },
        });
        udpAssoc = assoc;
        if (retiringAssoc && pendingUdp.size === 0) {
          retiringAssoc.close();
        }
        return assoc;
      } finally {
        udpConnecting = null;
      }
    })();

    return udpConnecting;
  }

  function queryViaTunnelUdp(queryBuf) {
    return new Promise((resolve, reject) => {
      getUdpAssociation()
        .then((assoc) => {
          let internalId = 0;
          for (let tries = 0; tries < 64; tries++) {
            nextInternalId = (nextInternalId + 1) & 0xffff;
            if (!pendingUdp.has(nextInternalId)) {
              internalId = nextInternalId;
              break;
            }
          }
          if (pendingUdp.has(internalId)) {
            reject(new Error('Too many concurrent UDP DNS queries'));
            return;
          }

          const origTxId = queryBuf.readUInt16BE(0);
          const wireQuery = rewriteDnsTxId(queryBuf, internalId);
          const timer = setTimeout(() => {
            pendingUdp.delete(internalId);
            reject(new Error(`Tunnel UDP DNS timed out (${upstream.host}:${upstream.port})`));
          }, timeoutMs);
          timer.unref?.();

          pendingUdp.set(internalId, { origTxId, resolve, reject, timer });
          const sent = assoc.send(upstream.host, upstream.port, wireQuery);
          if (!sent) {
            pendingUdp.delete(internalId);
            clearTimeout(timer);
            if (udpAssoc === assoc) udpAssoc = null;
            reject(new Error('Failed to send DNS datagram over tunnel'));
          }
        })
        .catch(reject);
    });
  }

  async function queryViaTunnelTcp(queryBuf) {
    const stream = await pool.openTargetStream(upstream.host, upstream.port);
    return sendLengthPrefixedDnsOverStream(stream, queryBuf, timeoutMs);
  }

  return {
    upstream,
    async query(queryBuf) {
      if (closed) throw new Error('DNS transport closed');
      if (upstream.protocol === 'doh') {
        const origTxId = queryBuf.readUInt16BE(0);
        // RFC 8484 §4.1 recommends DNS ID = 0 inside DoH requests for HTTP caching compatibility
        const dohWire = rewriteDnsTxId(queryBuf, 0);
        const resp = await dohClient.query(dohWire);
        return rewriteDnsTxId(resp, origTxId);
      }

      if (upstream.protocol === 'tcp' || udpDisabled) {
        return queryViaTunnelTcp(queryBuf);
      }

      try {
        const udpResp = await queryViaTunnelUdp(queryBuf);
        const flags = udpResp.readUInt16BE(2);
        // TC=1 (0x0200): truncated UDP reply -> retry transparently over multiplexed TCP!
        if ((flags & 0x0200) !== 0) {
          return await queryViaTunnelTcp(queryBuf);
        }
        return udpResp;
      } catch (err) {
        if (/disabled|not allowed|ERR_MUX/i.test(err.message)) {
          udpDisabled = true;
        }
        return queryViaTunnelTcp(queryBuf);
      }
    },
    close() {
      closed = true;
      failAllPendingUdp(new Error('DNS transport closed'));
      if (udpAssoc) {
        udpAssoc.close();
        udpAssoc = null;
      }
      if (dohClient) {
        dohClient.close();
      }
    },
  };
}

function createDirectUpstreamTransport({ upstreamSpec, timeoutMs, dohTlsCa, dohTlsInsecure }) {
  const upstream = typeof upstreamSpec === 'string' ? parseDnsUpstream(upstreamSpec) : upstreamSpec;
  let closed = false;

  const dohClient = upstream.protocol === 'doh'
    ? createDohClient({
        connectStream: (host, port) => new Promise((resolve, reject) => {
          const sock = net.connect({ host, port, allowHalfOpen: true });
          sock.setNoDelay?.(true);
          const timer = setTimeout(() => {
            sock.destroy();
            reject(new Error(`Direct DoH connect timeout (${host}:${port})`));
          }, timeoutMs);
          timer.unref?.();
          sock.once('connect', () => {
            clearTimeout(timer);
            resolve(sock);
          });
          sock.once('error', (err) => {
            clearTimeout(timer);
            reject(err);
          });
        }),
        upstream,
        tlsCa: dohTlsCa,
        tlsInsecure: dohTlsInsecure,
        timeoutMs,
      })
    : null;

  function queryDirectUdp(queryBuf) {
    return new Promise((resolve, reject) => {
      const family = net.isIP(upstream.host) === 6 ? 'udp6' : 'udp4';
      const sock = dgram.createSocket(family);
      let settled = false;

      const timer = setTimeout(() => {
        done(new Error(`Direct UDP DNS timed out (${upstream.host}:${upstream.port})`));
      }, timeoutMs);
      timer.unref?.();

      const done = (err, resp) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try { sock.close(); } catch {}
        if (err) reject(err);
        else resolve(resp);
      };

      sock.once('error', (err) => done(err));
      sock.on('message', (msg) => {
        if (msg.length >= 12 && msg.readUInt16BE(0) === queryBuf.readUInt16BE(0)) {
          done(null, msg);
        }
      });

      sock.send(queryBuf, upstream.port, upstream.host, (err) => {
        if (err) done(err);
      });
    });
  }

  function queryDirectTcp(queryBuf) {
    return new Promise((resolve, reject) => {
      const sock = net.connect({ host: upstream.host, port: upstream.port, allowHalfOpen: true });
      sock.setNoDelay?.(true);
      sock.once('error', reject);
      sock.once('connect', () => {
        sock.off('error', reject);
        sendLengthPrefixedDnsOverStream(sock, queryBuf, timeoutMs).then(resolve, reject);
      });
    });
  }

  return {
    upstream,
    async query(queryBuf) {
      if (closed) throw new Error('Direct DNS transport closed');
      if (upstream.protocol === 'doh') {
        const origTxId = queryBuf.readUInt16BE(0);
        const resp = await dohClient.query(rewriteDnsTxId(queryBuf, 0));
        return rewriteDnsTxId(resp, origTxId);
      }
      if (upstream.protocol === 'tcp') {
        return queryDirectTcp(queryBuf);
      }
      const udpResp = await queryDirectUdp(queryBuf);
      if ((udpResp.readUInt16BE(2) & 0x0200) !== 0) {
        return queryDirectTcp(queryBuf);
      }
      return udpResp;
    },
    close() {
      closed = true;
      if (dohClient) dohClient.close();
    },
  };
}

export function createDnsResolver(options = {}) {
  const {
    pool,
    upstream = DEFAULT_UPSTREAM_SPEC,
    directUpstream = null,
    directRules = [],
    tunnelRules = [],
    noAaaa = false,
    cacheMaxEntries = DEFAULT_CACHE_MAX_ENTRIES,
    minTtlSec = DEFAULT_MIN_TTL_SEC,
    maxTtlSec = DEFAULT_MAX_TTL_SEC,
    negativeTtlSec = DEFAULT_NEGATIVE_TTL_SEC,
    queryTimeoutMs = DEFAULT_QUERY_TIMEOUT_MS,
    dohTlsCa = undefined,
    dohTlsInsecure = false,
    onResolved = null,
    onError = null,
  } = options;

  if (!pool) {
    throw new Error('createDnsResolver requires a MuxCircuitPool instance');
  }

  const compiledDirect = directRules && typeof directRules === 'object' && directRules.exact instanceof Set
    ? directRules
    : compileDomainRules(directRules);
  const compiledTunnel = tunnelRules && typeof tunnelRules === 'object' && tunnelRules.exact instanceof Set
    ? tunnelRules
    : compileDomainRules(tunnelRules);

  const tunnelTransport = createTunnelUpstreamTransport({
    pool,
    upstreamSpec: upstream,
    timeoutMs: queryTimeoutMs,
    dohTlsCa,
    dohTlsInsecure,
  });

  const directTransport = directUpstream
    ? createDirectUpstreamTransport({
        upstreamSpec: directUpstream,
        timeoutMs: Math.min(queryTimeoutMs, 2_500),
        dohTlsCa,
        dohTlsInsecure,
      })
    : null;

  const cache = new Map(); // cacheKey -> { packet, storedAt, expiresAt, ttlOffsets, ipv4Addresses, ipv6Addresses }
  const inflight = new Map(); // cacheKey -> Promise<entry>
  let closed = false;

  function classifyDomain(qname) {
    // Explicit exclude/direct rules take priority over tunnel rules (matching IP routing specificity)
    if (matchesDomainRules(qname, compiledDirect)) {
      return 'direct';
    }
    if (matchesDomainRules(qname, compiledTunnel)) {
      return 'tunnel-route';
    }
    return 'tunnel';
  }

  function getCachedEntry(key, now) {
    const entry = cache.get(key);
    if (!entry) return null;
    if (now >= entry.expiresAt) {
      cache.delete(key);
      return null;
    }
    // Refresh LRU order
    cache.delete(key);
    cache.set(key, entry);
    return entry;
  }

  function storeCacheEntry(key, respPacket, parsedResp, now) {
    if (cacheMaxEntries <= 0) return null;
    // Only cache NOERROR (0) and NXDOMAIN (3) non-truncated responses
    if (parsedResp.tc !== 0 || (parsedResp.rcode !== 0 && parsedResp.rcode !== 3)) {
      return null;
    }

    let ttlSec;
    if (parsedResp.rcode === 3 || parsedResp.anCount === 0) {
      ttlSec = parsedResp.minTtlSec !== null
        ? Math.min(Math.max(parsedResp.minTtlSec, 5), negativeTtlSec)
        : negativeTtlSec;
    } else {
      const rawTtl = parsedResp.minTtlSec !== null ? parsedResp.minTtlSec : 60;
      ttlSec = Math.min(Math.max(rawTtl, minTtlSec), maxTtlSec);
    }

    const entry = {
      packet: Buffer.from(respPacket),
      storedAt: now,
      expiresAt: now + ttlSec * 1000,
      ttlOffsets: parsedResp.ttlOffsets,
      ipv4Addresses: parsedResp.ipv4Addresses,
      ipv6Addresses: parsedResp.ipv6Addresses,
    };

    if (cache.size >= cacheMaxEntries) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey !== undefined) cache.delete(oldestKey);
    }
    cache.set(key, entry);
    return entry;
  }

  async function notifyResolved(qname, routeAction, ipv4Addresses, ipv6Addresses, fromCache) {
    if (typeof onResolved !== 'function') return;
    if ((!ipv4Addresses || ipv4Addresses.length === 0) && (!ipv6Addresses || ipv6Addresses.length === 0)) return;
    await onResolved({
      domain: qname,
      action: routeAction,
      ipv4Addresses,
      ipv6Addresses,
      cached: fromCache,
    });
  }

  async function resolvePacket(queryBuf) {
    if (closed) {
      return buildServfailResponse(queryBuf);
    }

    let parsedQuery;
    try {
      parsedQuery = parseDnsPacket(queryBuf);
    } catch {
      return buildServfailResponse(queryBuf);
    }

    if (parsedQuery.qr !== 0 || !parsedQuery.question) {
      return buildServfailResponse(queryBuf);
    }

    const { name: qname, qtype, qclass } = parsedQuery.question;
    const routeAction = classifyDomain(qname);

    // Suppress IPv6 AAAA records cleanly with RFC 2308 NODATA (NOERROR, ANCOUNT=0)
    if (noAaaa && qtype === DNS_QTYPE_AAAA && qclass === DNS_CLASS_IN) {
      return buildNoDataResponse(queryBuf);
    }

    const transportBucket = (routeAction === 'direct' && directTransport) ? 'direct' : 'tunnel';
    const cacheKey = `${transportBucket}:${qname}:${qtype}:${qclass}`;
    const now = Date.now();

    const hit = getCachedEntry(cacheKey, now);
    if (hit) {
      try {
        await notifyResolved(qname, routeAction, hit.ipv4Addresses, hit.ipv6Addresses, true);
      } catch (err) {
        if (onError) onError(err);
      }
      return buildCachedDnsResponse(hit, parsedQuery.id, now);
    }

    let pendingPromise = inflight.get(cacheKey);
    if (!pendingPromise) {
      pendingPromise = (async () => {
        try {
          let rawResp = null;
          if (transportBucket === 'direct' && directTransport) {
            try {
              rawResp = await directTransport.query(queryBuf);
            } catch {
              // Fallback seamlessly to encrypted tunnel DNS if local/ISP DNS is unreachable
              rawResp = await tunnelTransport.query(queryBuf);
            }
          } else {
            rawResp = await tunnelTransport.query(queryBuf);
          }

          const parsedResp = parseDnsPacket(rawResp);
          const stored = storeCacheEntry(cacheKey, rawResp, parsedResp, Date.now());
          return stored || {
            packet: rawResp,
            storedAt: Date.now(),
            expiresAt: 0,
            ttlOffsets: [],
            ipv4Addresses: parsedResp.ipv4Addresses,
            ipv6Addresses: parsedResp.ipv6Addresses,
          };
        } finally {
          inflight.delete(cacheKey);
        }
      })();
      inflight.set(cacheKey, pendingPromise);
    }

    try {
      const result = await pendingPromise;
      await notifyResolved(qname, routeAction, result.ipv4Addresses, result.ipv6Addresses, false);
      return rewriteDnsTxId(result.packet, parsedQuery.id);
    } catch (err) {
      if (onError) onError(err);
      return buildServfailResponse(queryBuf);
    }
  }

  return {
    resolvePacket,
    upstream: tunnelTransport.upstream,
    directUpstream: directTransport ? directTransport.upstream : null,
    clearCache() {
      cache.clear();
    },
    get cacheSize() {
      return cache.size;
    },
    close() {
      if (closed) return;
      closed = true;
      cache.clear();
      inflight.clear();
      tunnelTransport.close();
      if (directTransport) directTransport.close();
    },
  };
}

export function createLocalDnsProxy(options = {}) {
  const {
    key,
    mode = 'onion',
    pool = null,
    hops = [],
    exit,
    upstream = DEFAULT_UPSTREAM_SPEC,
    directUpstream = null,
    directRules = [],
    tunnelRules = [],
    noAaaa = false,
    cacheMaxEntries = DEFAULT_CACHE_MAX_ENTRIES,
    queryTimeoutMs = DEFAULT_QUERY_TIMEOUT_MS,
    handshakeTimeoutMs = 10_000,
    tlsCa = undefined,
    tlsServername = undefined,
    tlsInsecure = false,
    dohTlsCa = undefined,
    dohTlsInsecure = false,
    onQuery = null,
    onResolved = null,
    onError = null,
  } = options;

  getMode(mode);

  const ownsPool = !pool;
  const muxPool = pool || new MuxCircuitPool({
    key: loadPrivateKey(key),
    mode,
    hops: hops.map((h) => ({
      endpoint: h.endpoint,
      publicKey: loadAuthorizedKeys(h.publicKey),
    })),
    exit: {
      endpoint: exit.endpoint,
      publicKey: loadAuthorizedKeys(exit.publicKey),
    },
    poolSize: 2,
    handshakeTimeoutMs,
    tlsCa,
    tlsServername,
    tlsInsecure,
  });

  const resolver = createDnsResolver({
    pool: muxPool,
    upstream,
    directUpstream,
    directRules,
    tunnelRules,
    noAaaa,
    cacheMaxEntries,
    queryTimeoutMs,
    dohTlsCa,
    dohTlsInsecure,
    onResolved,
    onError,
  });

  let udpSocket = null;
  const tcpSockets = new Set();

  const tcpServer = net.createServer((clientSock) => {
    clientSock.setNoDelay?.(true);
    tcpSockets.add(clientSock);
    clientSock.once('close', () => tcpSockets.delete(clientSock));
    clientSock.on('error', () => {});

    let buf = Buffer.alloc(0);
    let writeChain = Promise.resolve();
    const idleTimer = setTimeout(() => {
      if (!clientSock.destroyed) clientSock.destroy();
    }, 15_000);
    idleTimer.unref?.();

    clientSock.on('data', (chunk) => {
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
      while (buf.length >= 2) {
        const msgLen = buf.readUInt16BE(0);
        if (msgLen < 12) {
          clientSock.destroy();
          return;
        }
        if (buf.length < 2 + msgLen) break;
        const queryPkt = Buffer.from(buf.subarray(2, 2 + msgLen));
        buf = buf.subarray(2 + msgLen);

        if (typeof onQuery === 'function') {
          try {
            const p = parseDnsPacket(queryPkt);
            if (p.question) onQuery({ proto: 'tcp', ...p.question });
          } catch {}
        }

        const respPromise = resolver.resolvePacket(queryPkt);
        writeChain = writeChain.then(() => respPromise).then((respPkt) => {
          if (clientSock.destroyed || !clientSock.writable) return;
          const out = Buffer.allocUnsafe(2 + respPkt.length);
          out.writeUInt16BE(respPkt.length, 0);
          respPkt.copy(out, 2);
          clientSock.write(out);
        });
      }
    });

    clientSock.once('close', () => clearTimeout(idleTimer));
  });

  return {
    resolver,
    tcpServer,
    get udpSocket() {
      return udpSocket;
    },
    address() {
      return tcpServer.address();
    },
    listen(endpoint, cb) {
      const ep = typeof endpoint === 'string'
        ? parseEndpoint(endpoint, '127.0.0.1')
        : { host: '127.0.0.1', port: Number(endpoint) };
      const host = ep.host || '127.0.0.1';
      const reqPort = ep.port ?? 5353;
      const udpType = net.isIP(host) === 6 ? 'udp6' : 'udp4';

      tcpServer.listen(reqPort, host, () => {
        const boundPort = tcpServer.address().port;
        udpSocket = dgram.createSocket({ type: udpType, reuseAddr: true });
        udpSocket.on('error', (err) => {
          if (onError) onError(err);
        });
        udpSocket.on('message', (msg, rinfo) => {
          if (msg.length < 12) return;
          if (typeof onQuery === 'function') {
            try {
              const p = parseDnsPacket(msg);
              if (p.question) onQuery({ proto: 'udp', ...p.question });
            } catch {}
          }
          resolver.resolvePacket(msg).then((respPkt) => {
            if (!udpSocket) return;
            let maxUdpSize = 512;
            try {
              maxUdpSize = parseDnsPacket(msg).ednsUdpSize;
            } catch {}
            const payload = respPkt.length > maxUdpSize ? buildTruncatedResponse(msg) : respPkt;
            udpSocket.send(payload, rinfo.port, rinfo.address);
          });
        });

        udpSocket.bind(boundPort, host, () => {
          if (cb) cb();
        });
      });

      return this;
    },
    close(cb) {
      resolver.close();
      if (ownsPool) muxPool.close();
      for (const s of tcpSockets) {
        if (!s.destroyed) s.destroy();
      }
      tcpSockets.clear();

      const closeTcp = () => {
        if (tcpServer.listening) {
          tcpServer.close(cb);
        } else if (cb) {
          cb();
        }
      };

      if (udpSocket) {
        const u = udpSocket;
        udpSocket = null;
        try {
          u.close(() => closeTcp());
        } catch {
          closeTcp();
        }
      } else {
        closeTcp();
      }
    },
  };
}

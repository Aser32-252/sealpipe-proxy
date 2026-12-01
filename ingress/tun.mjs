import { execFileSync, spawnSync } from 'node:child_process';
import dgram from 'node:dgram';
import dns from 'node:dns';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  loadAuthorizedKeys,
  loadPrivateKey,
  parseEndpoint,
} from '../tunnel.mjs';
import { formatErrMessage, ipv4ToBytes } from '../protocol.mjs';
import { getMode } from '../modes/index.mjs';
import { MuxCircuitPool } from '../pool.mjs';
import {
  buildTruncatedResponse,
  compileDomainRules,
  createDnsResolver,
} from './dns.mjs';

// Linux <linux/if_tun.h> constants (x86_64, arm64, arm, x86, riscv64)
const TUNSETIFF = 0x400454ca;
const IFF_TUN_NO_PI = 0x1001; // IFF_TUN (0x0001) | IFF_NO_PI (0x1000)
const DEFAULT_MAX_QUEUE_BYTES = 1024 * 1024;

export function ipv4ToUint32(ip) {
  const b = ipv4ToBytes(ip);
  return b.readUInt32BE(0);
}

export function uint32ToIpv4(u32) {
  return `${(u32 >>> 24) & 0xff}.${(u32 >>> 16) & 0xff}.${(u32 >>> 8) & 0xff}.${u32 & 0xff}`;
}

export function parseIpv4Cidr(cidrStr) {
  const [ipPart, prefixPart] = String(cidrStr).trim().split('/');
  const prefixLen = prefixPart !== undefined ? Number(prefixPart) : 24;
  if (!Number.isInteger(prefixLen) || prefixLen < 8 || prefixLen > 30) {
    throw new Error(`Invalid TUN CIDR prefix "/${prefixPart}" (expected /8../30)`);
  }
  const ipUint32 = ipv4ToUint32(ipPart);
  const maskUint32 = prefixLen === 0 ? 0 : ((0xffffffff << (32 - prefixLen)) >>> 0);
  const networkUint32 = (ipUint32 & maskUint32) >>> 0;
  const broadcastUint32 = (networkUint32 | (~maskUint32 >>> 0)) >>> 0;
  return {
    ip: uint32ToIpv4(ipUint32),
    ipUint32,
    prefixLen,
    maskUint32,
    networkUint32,
    broadcastUint32,
    subnetCidr: `${uint32ToIpv4(networkUint32)}/${prefixLen}`,
  };
}

export function normalizeIpv4RouteCidr(cidrOrIp) {
  const [ipPart, prefixPart] = String(cidrOrIp).trim().split('/');
  const prefixLen = prefixPart !== undefined ? Number(prefixPart) : 32;
  if (!Number.isInteger(prefixLen) || prefixLen < 0 || prefixLen > 32) {
    throw new Error(`Invalid route prefix "/${prefixPart}" in "${cidrOrIp}" (expected /0../32)`);
  }
  const ipUint32 = ipv4ToUint32(ipPart);
  const maskUint32 = prefixLen === 0 ? 0 : ((0xffffffff << (32 - prefixLen)) >>> 0);
  const networkUint32 = (ipUint32 & maskUint32) >>> 0;
  return `${uint32ToIpv4(networkUint32)}/${prefixLen}`;
}

function expandRouteSpecTokens(specs = []) {
  const list = Array.isArray(specs) ? specs : [specs];
  const tokens = [];

  for (const rawItem of list) {
    const item = String(rawItem || '').trim();
    if (!item) continue;

    const looksLikePath = item.startsWith('/') || item.startsWith('./') || item.startsWith('../');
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
      throw new Error(`TUN route list file not found: ${item}`);
    }

    for (const part of item.split(',')) {
      const clean = part.replace(/#.*$/, '').trim();
      if (clean) tokens.push(clean);
    }
  }

  return tokens;
}

function sanitizeDomainToken(token) {
  let clean = token.trim();
  clean = clean.replace(/^[a-zA-Z]+:\/\//, '');
  const slashIdx = clean.indexOf('/');
  if (slashIdx !== -1) clean = clean.slice(0, slashIdx);
  const colonIdx = clean.indexOf(':');
  if (colonIdx !== -1) clean = clean.slice(0, colonIdx);
  return clean.toLowerCase();
}

export async function resolveTunRouteTargets(specs = [], options = {}) {
  const { resolveDomain = null } = options;
  const tokens = expandRouteSpecTokens(specs);
  const cidrs = new Set();

  for (const token of tokens) {
    // Skip IPv6 literals or IPv6 CIDRs gracefully without failing mixed lists
    if (token.includes(':') && !/^[a-zA-Z]+:\/\//.test(token)) {
      continue;
    }

    if (token.includes('/') && !/^[a-zA-Z]+:\/\//.test(token)) {
      const [ipCandidate] = token.split('/');
      if (net.isIP(ipCandidate) === 4) {
        cidrs.add(normalizeIpv4RouteCidr(token));
        continue;
      }
    }

    if (net.isIP(token) === 4) {
      cidrs.add(`${token}/32`);
      continue;
    }

    const domain = sanitizeDomainToken(token);
    if (!domain) continue;

    // Wildcard / TLD suffix rules (e.g. "*.ru", ".ru", "*.example.com") are handled dynamically by TUN DNS
    if (domain.startsWith('*.') || domain.startsWith('.')) {
      continue;
    }

    if (net.isIP(domain) === 4) {
      cidrs.add(`${domain}/32`);
      continue;
    }

    const ipv4Addrs = new Set();
    if (typeof resolveDomain === 'function') {
      const records = await resolveDomain(domain);
      for (const rec of records || []) {
        const addr = typeof rec === 'string' ? rec : rec?.address;
        if (addr && net.isIP(addr) === 4) ipv4Addrs.add(addr);
      }
    } else {
      // 1) Query DNS A RRset directly to capture all IPv4 records (e.g. all 4 A records on dual-stack hosts)
      try {
        const aRecords = await dns.promises.resolve4(domain);
        for (const ip of aRecords) {
          if (net.isIP(ip) === 4) ipv4Addrs.add(ip);
        }
      } catch {
        // Fall through to OS getaddrinfo lookup (handles /etc/hosts and local search domains)
      }
      // 2) Also consult OS resolver({ all: true }) and filter strictly to IPv4 (ignoring AAAA IPv6)
      if (ipv4Addrs.size === 0) {
        try {
          const allRecords = await dns.promises.lookup(domain, { all: true });
          for (const rec of allRecords) {
            if (rec.family === 4 && net.isIP(rec.address) === 4) {
              ipv4Addrs.add(rec.address);
            }
          }
        } catch {
          // Unresolvable or IPv6-only domain: skip without crashing tunnel startup
        }
      }
    }

    for (const ip of ipv4Addrs) {
      cidrs.add(`${ip}/32`);
    }
  }

  return Array.from(cidrs);
}

function attachTunFdViaSystemIoctl(fd, requestedIfname) {
  if (!/^[a-zA-Z0-9_.-]{0,15}$/.test(requestedIfname)) {
    throw new Error(`Invalid TUN interface name "${requestedIfname}" (max 15 safe chars)`);
  }

  // Pass the already-opened /dev/net/tun file descriptor as fd 3 to a one-shot helper.
  // Because fork/dup2 shares the underlying kernel `struct file`, ioctl(3, TUNSETIFF)
  // binds our Node.js fd directly and exits in ~5ms with zero background child processes.
  const pyCode = [
    'import fcntl,struct,sys',
    `r=fcntl.ioctl(3,${TUNSETIFF},struct.pack("16sH",sys.argv[1].encode(),${IFF_TUN_NO_PI}))`,
    'sys.stdout.write(r[:16].split(b"\\0")[0].decode())',
  ].join(';');

  let res = spawnSync('python3', ['-c', pyCode, requestedIfname], {
    stdio: ['ignore', 'pipe', 'pipe', fd],
  });

  if (res.error && res.error.code === 'ENOENT') {
    const perlCode = [
      `my $ifr = pack("a16S", $ARGV[0], ${IFF_TUN_NO_PI});`,
      'open(my $fh, "+<&=", 3) or die $!;',
      `ioctl($fh, ${TUNSETIFF}, $ifr) or die $!;`,
      'my ($n) = unpack("Z16", $ifr); print $n;',
    ].join(' ');
    res = spawnSync('perl', ['-e', perlCode, requestedIfname], {
      stdio: ['ignore', 'pipe', 'pipe', fd],
    });
  }

  if (res.error) {
    throw new Error(`Cannot invoke python3 or perl for TUN ioctl(TUNSETIFF): ${res.error.message}`);
  }
  if (res.status !== 0) {
    const stderr = (res.stderr ? res.stderr.toString('utf8') : '').trim();
    if (/EPERM|Operation not permitted/i.test(stderr)) {
      const nameHint = requestedIfname || 'sp0';
      throw new Error(
        `Permission denied opening TUN "${nameHint}" (EPERM). Run with sudo / CAP_NET_ADMIN, or pre-create once:\n` +
        `  sudo ip tuntap add dev ${nameHint} mode tun user $(whoami) && sudo ip link set ${nameHint} up`,
      );
    }
    throw new Error(`TUNSETIFF failed on "${requestedIfname}": ${stderr || `exit ${res.status}`}`);
  }

  return res.stdout.toString('utf8').trim() || requestedIfname;
}

export function openTunDevice(ifname = 'sp0', options = {}) {
  if (process.platform !== 'linux') {
    throw new Error(
      `TUN mode requires Linux (/dev/net/tun), current platform is "${process.platform}". Use --socks for cross-platform TCP+UDP.`,
    );
  }

  const { onPacket = null } = options;
  const fd = fs.openSync('/dev/net/tun', 'r+');
  let actualName;
  try {
    actualName = attachTunFdViaSystemIoctl(fd, ifname);
  } catch (err) {
    try { fs.closeSync(fd); } catch {}
    throw err;
  }

  const emitter = new EventEmitter();
  let closed = false;
  let fdClosed = false;
  let reading = false;
  let wakeupIp = null;
  let closeWaiters = [];

  const finalizeFdClose = () => {
    if (fdClosed) return;
    fdClosed = true;
    try { fs.closeSync(fd); } catch {}
    const waiters = closeWaiters;
    closeWaiters = [];
    for (const fn of waiters) fn();
    emitter.emit('close');
  };

  const readBuf = Buffer.allocUnsafe(65536);
  const readLoop = () => {
    if (closed) {
      finalizeFdClose();
      return;
    }
    reading = true;
    fs.read(fd, readBuf, 0, readBuf.length, null, (err, bytesRead) => {
      reading = false;
      if (closed) {
        finalizeFdClose();
        return;
      }
      if (err) {
        if (err.code === 'EAGAIN' || err.code === 'EINTR') {
          setImmediate(readLoop);
          return;
        }
        if (emitter.listenerCount('error') > 0) {
          emitter.emit('error', err);
        }
        return;
      }
      if (bytesRead > 0) {
        const pkt = Buffer.allocUnsafe(bytesRead);
        readBuf.copy(pkt, 0, 0, bytesRead);
        if (typeof onPacket === 'function') onPacket(pkt);
        emitter.emit('packet', pkt);
      }
      readLoop();
    });
  };

  readLoop();

  return {
    name: actualName,
    fd,
    events: emitter,
    configure({ ip, prefixLen = 24, mtu = 1400 }) {
      const parsed = parseIpv4Cidr(`${ip}/${prefixLen}`);
      execFileSync('ip', ['addr', 'replace', `${parsed.ip}/${parsed.prefixLen}`, 'dev', actualName]);
      execFileSync('ip', ['link', 'set', 'dev', actualName, 'mtu', String(mtu), 'up']);
      const firstHost = (parsed.networkUint32 + 1) >>> 0;
      const lastHost = (parsed.broadcastUint32 - 1) >>> 0;
      wakeupIp = parsed.ipUint32 === firstHost ? uint32ToIpv4(lastHost) : uint32ToIpv4(firstHost);
    },
    write(packet) {
      if (closed || fdClosed || packet.length === 0) return false;
      fs.write(fd, packet, 0, packet.length, null, () => {});
      return true;
    },
    close(cb) {
      if (typeof cb === 'function') {
        if (fdClosed) {
          queueMicrotask(cb);
          return;
        }
        closeWaiters.push(cb);
      }
      if (closed) return;
      closed = true;

      if (!reading) {
        finalizeFdClose();
        return;
      }

      // Wake up kernel tun_chr_read_iter immediately by nudging a routed peer IP inside the TUN subnet
      if (wakeupIp) {
        try {
          const poke = dgram.createSocket('udp4');
          poke.send(Buffer.from([0]), 9, wakeupIp, () => {
            try { poke.close(); } catch {}
          });
        } catch {}
      }

      const timer = setTimeout(() => {
        finalizeFdClose();
      }, 60);
      timer.unref?.();
    },
  };
}

function setupLinuxExitNat(subnetCidr, tunName) {
  execFileSync('sysctl', ['-w', 'net.ipv4.ip_forward=1'], { stdio: 'ignore' });

  // Prefer native nftables first (atomic isolated table, no global /run/xtables.lock contention);
  // fall back to iptables with dedicated SEALPIPE_* chains if nft is unavailable.
  const safeIf = tunName.replace(/[^a-zA-Z0-9_]/g, '_');
  const tableName = `sealpipe_${safeIf}`;
  const nftScript = [
    `add table ip ${tableName}`,
    `flush table ip ${tableName}`,
    `add chain ip ${tableName} postrouting { type nat hook postrouting priority 100 ; }`,
    `add rule ip ${tableName} postrouting ip saddr ${subnetCidr} ip daddr != ${subnetCidr} masquerade`,
    `add chain ip ${tableName} forward { type filter hook forward priority 0 ; }`,
    `add rule ip ${tableName} forward iifname "${tunName}" accept`,
    `add rule ip ${tableName} forward oifname "${tunName}" accept`,
  ].join('\n');

  const nftRes = spawnSync('nft', ['-f', '-'], { input: `${nftScript}\n`, stdio: ['pipe', 'ignore', 'pipe'] });
  if (!nftRes.error && nftRes.status === 0) {
    return () => {
      spawnSync('nft', ['delete', 'table', 'ip', tableName], { stdio: 'ignore' });
    };
  }

  const chainSuffix = safeIf.slice(0, 14);
  const natChain = `SEALPIPE_NAT_${chainSuffix}`;
  const fwdChain = `SEALPIPE_FWD_${chainSuffix}`;
  const iptEnv = {
    ...process.env,
    XTABLES_LOCKFILE: process.env.XTABLES_LOCKFILE || path.join(os.tmpdir(), `sealpipe-xtables-${process.pid}.lock`),
  };

  spawnSync('iptables', ['-t', 'nat', '-N', natChain], { stdio: 'ignore', env: iptEnv });
  execFileSync('iptables', ['-t', 'nat', '-F', natChain], { env: iptEnv });
  execFileSync('iptables', ['-t', 'nat', '-A', natChain, '-s', subnetCidr, '!', '-d', subnetCidr, '-j', 'MASQUERADE'], { env: iptEnv });
  if (spawnSync('iptables', ['-t', 'nat', '-C', 'POSTROUTING', '-j', natChain], { stdio: 'ignore', env: iptEnv }).status !== 0) {
    execFileSync('iptables', ['-t', 'nat', '-A', 'POSTROUTING', '-j', natChain], { env: iptEnv });
  }

  spawnSync('iptables', ['-N', fwdChain], { stdio: 'ignore', env: iptEnv });
  execFileSync('iptables', ['-F', fwdChain], { env: iptEnv });
  execFileSync('iptables', ['-A', fwdChain, '-i', tunName, '-j', 'ACCEPT'], { env: iptEnv });
  execFileSync('iptables', ['-A', fwdChain, '-o', tunName, '-j', 'ACCEPT'], { env: iptEnv });
  if (spawnSync('iptables', ['-C', 'FORWARD', '-j', fwdChain], { stdio: 'ignore', env: iptEnv }).status !== 0) {
    execFileSync('iptables', ['-I', 'FORWARD', '1', '-j', fwdChain], { env: iptEnv });
  }

  return () => {
    spawnSync('iptables', ['-t', 'nat', '-D', 'POSTROUTING', '-j', natChain], { stdio: 'ignore', env: iptEnv });
    spawnSync('iptables', ['-t', 'nat', '-F', natChain], { stdio: 'ignore', env: iptEnv });
    spawnSync('iptables', ['-t', 'nat', '-X', natChain], { stdio: 'ignore', env: iptEnv });
    spawnSync('iptables', ['-D', 'FORWARD', '-j', fwdChain], { stdio: 'ignore', env: iptEnv });
    spawnSync('iptables', ['-F', fwdChain], { stdio: 'ignore', env: iptEnv });
    spawnSync('iptables', ['-X', fwdChain], { stdio: 'ignore', env: iptEnv });
  };
}

export function createExitTunGateway(options = {}) {
  const {
    ifname = 'sp0',
    cidr = '10.99.0.1/24',
    mtu = 1400,
    configure = true,
    enableNat = false,
    maxQueueBytes = DEFAULT_MAX_QUEUE_BYTES,
  } = options;

  const parsedCidr = parseIpv4Cidr(cidr);
  const gatewayIpUint32 = parsedCidr.ipUint32;
  const gatewayIp = parsedCidr.ip;
  const prefixLen = parsedCidr.prefixLen;
  const minClientUint32 = (parsedCidr.networkUint32 + 1) >>> 0;
  // Reserve broadcast - 1 (e.g. .254) for local close wakeup poke
  const maxClientUint32 = (parsedCidr.broadcastUint32 - 2) >>> 0;

  if (maxClientUint32 <= minClientUint32) {
    throw new Error(`TUN subnet ${cidr} is too small for client IP pool (use /29 or larger, e.g. /24)`);
  }

  const clientsByIp = new Map(); // clientIpUint32 -> binding
  let nextCursor = minClientUint32;
  let cleanupNat = null;

  const tun = openTunDevice(ifname, {
    onPacket: (pkt) => {
      if (pkt.length < 20 || (pkt[0] >> 4) !== 4) return;
      const dstIpUint32 = pkt.readUInt32BE(16);
      const binding = clientsByIp.get(dstIpUint32);
      if (!binding || binding.closed || binding.session.isClosed) return;
      if (binding.session.carrier.writableLength > maxQueueBytes) return;
      binding.session.sendDatagram(binding.channelId, pkt);
    },
  });

  try {
    if (configure) {
      tun.configure({ ip: gatewayIp, prefixLen, mtu });
    }
    if (enableNat) {
      cleanupNat = setupLinuxExitNat(parsedCidr.subnetCidr, tun.name);
    }
  } catch (err) {
    tun.close();
    throw err;
  }

  function isAssignableClientIp(ipU32) {
    return (
      ipU32 >= minClientUint32 &&
      ipU32 <= maxClientUint32 &&
      ipU32 !== gatewayIpUint32
    );
  }

  function allocateClientIp(requestedIp, peerFingerprint) {
    if (requestedIp && net.isIP(requestedIp) === 4) {
      const reqU32 = ipv4ToUint32(requestedIp);
      if (isAssignableClientIp(reqU32)) {
        const existing = clientsByIp.get(reqU32);
        if (!existing || existing.closed || existing.peerFingerprint === peerFingerprint) {
          if (existing) existing.detach();
          return reqU32;
        }
      }
    }

    const total = (maxClientUint32 - minClientUint32) + 1;
    for (let i = 0; i < total; i++) {
      const candidate = minClientUint32 + ((nextCursor - minClientUint32 + i) % total);
      if (!isAssignableClientIp(candidate)) continue;
      const existing = clientsByIp.get(candidate);
      if (!existing || existing.closed) {
        nextCursor = minClientUint32 + ((candidate - minClientUint32 + 1) % total);
        return candidate;
      }
    }
    throw new Error(`TUN subnet ${parsedCidr.subnetCidr} has no free client IPs available`);
  }

  return {
    name: tun.name,
    gatewayIp,
    prefixLen,
    subnetCidr: parsedCidr.subnetCidr,
    mtu,
    attachClient(muxSession, stream, parsedMeta, peerInfo) {
      const clientIpUint32 = allocateClientIp(parsedMeta?.requestedIp, peerInfo?.peerFingerprint);
      const clientIp = uint32ToIpv4(clientIpUint32);

      const binding = {
        clientIp,
        clientIpUint32,
        gatewayIp,
        prefixLen,
        mtu,
        channelId: stream.id,
        session: muxSession,
        peerFingerprint: peerInfo?.peerFingerprint || null,
        closed: false,
        handlePacket(pkt) {
          if (this.closed || pkt.length < 20 || (pkt[0] >> 4) !== 4) return;
          // Anti-spoofing: strictly enforce client source IPv4 matches its leased TUN IP
          const srcIpUint32 = pkt.readUInt32BE(12);
          if (srcIpUint32 !== clientIpUint32) return;
          tun.write(pkt);
        },
        detach() {
          if (this.closed) return;
          this.closed = true;
          if (clientsByIp.get(clientIpUint32) === this) {
            clientsByIp.delete(clientIpUint32);
          }
        },
      };

      clientsByIp.set(clientIpUint32, binding);
      stream.once('close', () => binding.detach());
      stream.once('end', () => binding.detach());
      muxSession.once('close', () => binding.detach());

      return binding;
    },
    close(cb) {
      for (const b of clientsByIp.values()) {
        b.detach();
      }
      clientsByIp.clear();
      if (cleanupNat) {
        try { cleanupNat(); } catch {}
        cleanupNat = null;
      }
      tun.close(cb);
    },
  };
}

const TUN_ROUTE_PROTO = '199';
const MAX_DYNAMIC_TUN_ROUTES = 4096;
let tunIpIdCounter = (Math.random() * 0xffff) >>> 0;

function computeIpv4HeaderChecksum(hdr, offset = 0, len = 20) {
  let sum = 0;
  for (let i = 0; i < len; i += 2) {
    sum += hdr.readUInt16BE(offset + i);
  }
  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return (~sum) & 0xffff;
}

function computeIpv4UdpChecksum(srcIpU32, dstIpU32, udpSegment) {
  let sum = 0;
  sum += (srcIpU32 >>> 16) & 0xffff;
  sum += srcIpU32 & 0xffff;
  sum += (dstIpU32 >>> 16) & 0xffff;
  sum += dstIpU32 & 0xffff;
  sum += 17; // IPPROTO_UDP
  sum += udpSegment.length;

  const evenLen = udpSegment.length & ~1;
  for (let i = 0; i < evenLen; i += 2) {
    sum += udpSegment.readUInt16BE(i);
  }
  if (udpSegment.length & 1) {
    sum += udpSegment[udpSegment.length - 1] << 8;
  }

  while (sum > 0xffff) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  const csum = (~sum) & 0xffff;
  return csum === 0 ? 0xffff : csum;
}

export function extractTunDnsUdpQuery(pkt, gatewayIpUint32) {
  if (
    pkt.length < 40 ||
    pkt[9] !== 17 ||
    pkt.readUInt32BE(16) !== gatewayIpUint32
  ) {
    return null;
  }
  const ihl = (pkt[0] & 0x0f) * 4;
  if (ihl < 20 || pkt.length < ihl + 20) return null;
  const frag = pkt.readUInt16BE(6);
  if ((frag & 0x3fff) !== 0) return null;

  const dstPort = pkt.readUInt16BE(ihl + 2);
  if (dstPort !== 53) return null;

  const srcPort = pkt.readUInt16BE(ihl);
  const udpLen = pkt.readUInt16BE(ihl + 4);
  if (udpLen < 20 || ihl + udpLen > pkt.length) return null;

  return {
    srcIpUint32: pkt.readUInt32BE(12),
    srcPort,
    dstIpUint32: gatewayIpUint32,
    dstPort: 53,
    dnsPayload: Buffer.from(pkt.subarray(ihl + 8, ihl + udpLen)),
  };
}

export function buildIpv4UdpPacket(srcIpUint32, srcPort, dstIpUint32, dstPort, payload) {
  const udpLen = 8 + payload.length;
  const totalLen = 20 + udpLen;
  const pkt = Buffer.allocUnsafe(totalLen);

  pkt[0] = 0x45;
  pkt[1] = 0x00;
  pkt.writeUInt16BE(totalLen, 2);
  tunIpIdCounter = (tunIpIdCounter + 1) & 0xffff;
  pkt.writeUInt16BE(tunIpIdCounter, 4);
  pkt.writeUInt16BE(0x4000, 6); // DF
  pkt[8] = 64;
  pkt[9] = 17; // UDP
  pkt.writeUInt16BE(0, 10);
  pkt.writeUInt32BE(srcIpUint32 >>> 0, 12);
  pkt.writeUInt32BE(dstIpUint32 >>> 0, 16);
  pkt.writeUInt16BE(computeIpv4HeaderChecksum(pkt, 0, 20), 10);

  pkt.writeUInt16BE(srcPort & 0xffff, 20);
  pkt.writeUInt16BE(dstPort & 0xffff, 22);
  pkt.writeUInt16BE(udpLen, 24);
  pkt.writeUInt16BE(0, 26);
  payload.copy(pkt, 28);

  const udpChecksum = computeIpv4UdpChecksum(srcIpUint32 >>> 0, dstIpUint32 >>> 0, pkt.subarray(20));
  pkt.writeUInt16BE(udpChecksum, 26);
  return pkt;
}

function discoverPhysicalDnsUpstream(physDev) {
  if (physDev) {
    try {
      const res = spawnSync('resolvectl', ['dns', physDev], { stdio: ['ignore', 'pipe', 'ignore'] });
      if (!res.error && res.status === 0 && res.stdout) {
        const text = res.stdout.toString('utf8');
        const colonIdx = text.indexOf(':');
        const serversPart = colonIdx !== -1 ? text.slice(colonIdx + 1) : text;
        for (const tok of serversPart.trim().split(/\s+/)) {
          const clean = tok.split('%')[0];
          if (net.isIP(clean) === 4 && !clean.startsWith('127.')) {
            return `${clean}:53`;
          }
        }
      }
    } catch {}
  }

  try {
    if (fs.existsSync('/etc/resolv.conf')) {
      const lines = fs.readFileSync('/etc/resolv.conf', 'utf8').split(/\r?\n/);
      for (const raw of lines) {
        const line = raw.replace(/#.*$/, '').trim();
        const m = line.match(/^nameserver\s+(\S+)/);
        if (m && net.isIP(m[1]) === 4 && !m[1].startsWith('127.')) {
          return `${m[1]}:53`;
        }
      }
    }
  } catch {}

  return null;
}

function isInInitNetNamespace() {
  // resolvectl addresses links by ifindex; from a foreign netns that index would point at an unrelated host link.
  try {
    return fs.readlinkSync('/proc/self/ns/net') === fs.readlinkSync('/proc/1/ns/net');
  } catch {
    return false;
  }
}

function setupLinuxTunSystemDns({
  tunName,
  gatewayIp,
  defaultRoute = false,
  tunnelDomainRules = null,
}) {
  const hasSelectiveDomains = Boolean(
    tunnelDomainRules &&
    (tunnelDomainRules.exact.size > 0 || tunnelDomainRules.suffixes.length > 0),
  );
  if (!defaultRoute && !hasSelectiveDomains) {
    return () => {};
  }

  // 1) Prefer systemd-resolved per-link configuration via resolvectl (zero /etc/resolv.conf mutation, self-healing on SIGKILL)
  const rctl = (args) => spawnSync('resolvectl', ['--no-ask-password', ...args], { stdio: 'ignore', timeout: 5_000 });
  const probe = isInInitNetNamespace() ? rctl(['status']) : { error: new Error('foreign netns') };
  if (!probe.error && probe.status === 0) {
    const dnsRes = rctl(['dns', tunName, gatewayIp]);
    if (!dnsRes.error && dnsRes.status === 0) {
      rctl(['default-route', tunName, defaultRoute ? 'yes' : 'no']);
      if (defaultRoute || (tunnelDomainRules && tunnelDomainRules.exact.size > 32)) {
        rctl(['domain', tunName, '~.']);
      } else if (tunnelDomainRules && tunnelDomainRules.exact.size > 0) {
        const routingDomains = Array.from(tunnelDomainRules.exact).map((d) => `~${d}`);
        rctl(['domain', tunName, ...routingDomains]);
      }
      rctl(['flush-caches']);

      return () => {
        rctl(['revert', tunName]);
        rctl(['flush-caches']);
      };
    }
  }

  // 2) Fallback for minimal Linux without systemd-resolved: update regular /etc/resolv.conf safely (host netns only)
  try {
    const resolvPath = '/etc/resolv.conf';
    if (isInInitNetNamespace() && fs.existsSync(resolvPath)) {
      const st = fs.lstatSync(resolvPath);
      if (st.isFile() && !st.isSymbolicLink()) {
        const originalContent = fs.readFileSync(resolvPath, 'utf8');
        let restored = false;
        const restore = () => {
          if (restored) return;
          restored = true;
          process.off('exit', restore);
          try {
            fs.writeFileSync(resolvPath, originalContent, 'utf8');
          } catch {}
        };
        fs.writeFileSync(
          resolvPath,
          `# Managed by sealpipe-proxy (${tunName})\nnameserver ${gatewayIp}\noptions edns0 timeout:2 attempts:2\n`,
          'utf8',
        );
        process.once('exit', restore);
        return restore;
      }
    }
  } catch {}

  return () => {};
}

function detectPhysicalGateway(probeIp, tunName) {
  if (probeIp && !probeIp.startsWith('127.')) {
    try {
      const routeOut = execFileSync('ip', ['-4', 'route', 'get', probeIp]).toString('utf8');
      const viaMatch = routeOut.match(/\bvia\s+(\S+)/);
      const devMatch = routeOut.match(/\bdev\s+(\S+)/);
      if (devMatch && devMatch[1] !== tunName) {
        return { via: viaMatch ? viaMatch[1] : null, dev: devMatch[1] };
      }
    } catch {}
  }

  try {
    const defOut = execFileSync('ip', ['-4', 'route', 'show', 'default']).toString('utf8');
    for (const line of defOut.split(/\r?\n/)) {
      const devMatch = line.match(/\bdev\s+(\S+)/);
      if (devMatch && devMatch[1] !== tunName) {
        const viaMatch = line.match(/\bvia\s+(\S+)/);
        return { via: viaMatch ? viaMatch[1] : null, dev: devMatch[1] };
      }
    }
  } catch {}

  return null;
}

function runIpBatch(lines) {
  if (lines.length === 0) return;
  const res = spawnSync('ip', ['-4', '-batch', '-'], {
    input: `${lines.join('\n')}\n`,
    stdio: ['pipe', 'ignore', 'pipe'],
  });
  if (res.status !== 0) {
    const errText = (res.stderr ? res.stderr.toString('utf8') : '').trim();
    throw new Error(`ip -batch route update failed: ${errText || `exit ${res.status}`}`);
  }
}

async function installClientTunRoutes({
  tunName,
  gatewayIp,
  entryEndpoint,
  defaultRoute = false,
  excludeCidrs = [],
  includeCidrs = [],
}) {
  let entryIp = null;
  if (entryEndpoint) {
    const ep = parseEndpoint(entryEndpoint, '');
    if (ep.host) {
      const resolved = net.isIP(ep.host) === 4
        ? { address: ep.host }
        : await dns.promises.lookup(ep.host, { family: 4 }).catch(() => null);
      if (resolved?.address) entryIp = resolved.address;
    }
  }

  const phys = (defaultRoute || excludeCidrs.length > 0)
    ? detectPhysicalGateway(entryIp || excludeCidrs[0]?.split('/')[0], tunName)
    : null;

  const addBatch = [];
  const delBatch = [];
  const staticProtected = new Set();
  const dynamicRoutes = new Map(); // cidr -> delCmd

  const addPhysicalBypass = (cidr) => {
    if (!phys) return;
    staticProtected.add(cidr);
    const viaClause = phys.via ? `via ${phys.via} ` : '';
    addBatch.push(`route replace ${cidr} ${viaClause}dev ${phys.dev} proto ${TUN_ROUTE_PROTO}`);
    delBatch.push(`route del ${cidr} ${viaClause}dev ${phys.dev} proto ${TUN_ROUTE_PROTO}`);
  };

  if (defaultRoute && entryIp && !entryIp.startsWith('127.')) {
    addPhysicalBypass(`${entryIp}/32`);
  }

  for (const cidr of excludeCidrs) {
    if (defaultRoute && entryIp && cidr === `${entryIp}/32`) continue;
    addPhysicalBypass(cidr);
  }

  if (defaultRoute && gatewayIp) {
    addBatch.push(`route replace 0.0.0.0/1 via ${gatewayIp} dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
    addBatch.push(`route replace 128.0.0.0/1 via ${gatewayIp} dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
    delBatch.push(`route del 0.0.0.0/1 dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
    delBatch.push(`route del 128.0.0.0/1 dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
  }

  if (gatewayIp) {
    for (const cidr of includeCidrs) {
      staticProtected.add(cidr);
      addBatch.push(`route replace ${cidr} via ${gatewayIp} dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
      delBatch.push(`route del ${cidr} dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
    }
  }

  runIpBatch(addBatch);

  function evictIfNeeded() {
    while (dynamicRoutes.size >= MAX_DYNAMIC_TUN_ROUTES) {
      const oldestKey = dynamicRoutes.keys().next().value;
      if (!oldestKey) break;
      const cmd = dynamicRoutes.get(oldestKey);
      dynamicRoutes.delete(oldestKey);
      if (cmd) spawnSync('ip', ['-4', ...cmd.split(/\s+/)], { stdio: 'ignore' });
    }
  }

  return {
    phys,
    entryIp,
    addBypassIps(ipv4List) {
      if (!phys || !ipv4List || ipv4List.length === 0) return;
      const viaClause = phys.via ? `via ${phys.via} ` : '';
      const batch = [];
      for (const ip of ipv4List) {
        if (net.isIP(ip) !== 4 || ip.startsWith('127.') || ip === gatewayIp) continue;
        const cidr = `${ip}/32`;
        if (staticProtected.has(cidr) || dynamicRoutes.has(cidr)) continue;
        evictIfNeeded();
        batch.push(`route replace ${cidr} ${viaClause}dev ${phys.dev} proto ${TUN_ROUTE_PROTO}`);
        dynamicRoutes.set(cidr, `route del ${cidr} ${viaClause}dev ${phys.dev} proto ${TUN_ROUTE_PROTO}`);
      }
      if (batch.length > 0) {
        try { runIpBatch(batch); } catch {}
      }
    },
    addTunnelIps(ipv4List) {
      if (defaultRoute || !gatewayIp || !ipv4List || ipv4List.length === 0) return;
      const batch = [];
      for (const ip of ipv4List) {
        if (net.isIP(ip) !== 4 || ip.startsWith('127.') || ip === entryIp || ip === gatewayIp) continue;
        const cidr = `${ip}/32`;
        if (staticProtected.has(cidr) || dynamicRoutes.has(cidr)) continue;
        evictIfNeeded();
        batch.push(`route replace ${cidr} via ${gatewayIp} dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
        dynamicRoutes.set(cidr, `route del ${cidr} dev ${tunName} proto ${TUN_ROUTE_PROTO}`);
      }
      if (batch.length > 0) {
        try { runIpBatch(batch); } catch {}
      }
    },
    cleanup() {
      for (const cmd of Array.from(dynamicRoutes.values()).reverse()) {
        spawnSync('ip', ['-4', ...cmd.split(/\s+/)], { stdio: 'ignore' });
      }
      dynamicRoutes.clear();
      if (delBatch.length === 0) return;
      // Best-effort per-line batch removal on shutdown (ignores routes already vanished with tunName)
      for (const cmd of delBatch.reverse()) {
        spawnSync('ip', ['-4', ...cmd.split(/\s+/)], { stdio: 'ignore' });
      }
    },
  };
}

export async function createLocalTun(options = {}) {
  const {
    ifname = 'sp0',
    cidr = null,
    mtu = null,
    configure = true,
    defaultRoute = false,
    routes = [],
    exclude = [],
    dns: enableDns = true,
    systemDns = true,
    dnsUpstream = '1.1.1.1:53',
    dnsDirectUpstream = null,
    dnsNoAaaa = true,
    dohTlsCa = undefined,
    dohTlsInsecure = false,
    key,
    mode = 'onion',
    pool = null,
    hops = [],
    exit,
    handshakeTimeoutMs = 10_000,
    maxQueueBytes = DEFAULT_MAX_QUEUE_BYTES,
    tlsCa = undefined,
    tlsServername = undefined,
    tlsInsecure = false,
    onConnect = null,
    onSessionOpen = null,
    onError = null,
  } = options;

  getMode(mode);

  const excludeDomainRules = compileDomainRules(exclude);
  const includeDomainRules = compileDomainRules(routes);
  const hasExcludeDomains = excludeDomainRules.exact.size > 0 || excludeDomainRules.suffixes.length > 0;
  const hasIncludeDomains = includeDomainRules.exact.size > 0 || includeDomainRules.suffixes.length > 0;

  let effectiveDirectDns = dnsDirectUpstream || null;
  if (enableDns && !effectiveDirectDns && hasExcludeDomains) {
    const prePhys = detectPhysicalGateway(null, ifname);
    effectiveDirectDns = discoverPhysicalDnsUpstream(prePhys?.dev);
  }

  // Resolve exclude & include targets BEFORE altering system routes so local DNS resolves cleanly
  const excludeCidrs = exclude && (Array.isArray(exclude) ? exclude.length > 0 : Boolean(exclude))
    ? await resolveTunRouteTargets(exclude)
    : [];
  if (defaultRoute && effectiveDirectDns && !effectiveDirectDns.startsWith('https://')) {
    const directHost = effectiveDirectDns.replace(/^(udp|tcp):\/\//, '').split(':')[0];
    if (net.isIP(directHost) === 4 && !directHost.startsWith('127.') && !excludeCidrs.includes(`${directHost}/32`)) {
      excludeCidrs.push(`${directHost}/32`);
    }
  }

  const includeCidrs = routes && (Array.isArray(routes) ? routes.length > 0 : Boolean(routes))
    ? await resolveTunRouteTargets(routes)
    : [];

  let requestedIp = null;
  let staticPrefixLen = null;
  if (cidr) {
    const parsed = parseIpv4Cidr(cidr);
    requestedIp = parsed.ip;
    staticPrefixLen = parsed.prefixLen;
  }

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
    poolSize: 1,
    handshakeTimeoutMs,
    tlsCa,
    tlsServername,
    tlsInsecure,
    onSessionOpen,
  });

  let activeChannel = null;
  let rotating = false;
  let closed = false;
  let reconnectTimer = null;
  let routeController = null;
  let cleanupSystemDns = null;
  let configuredOnce = false;
  let gatewayIpUint32 = 0;
  let currentEffectiveMtu = mtu || 1400;

  const tunDnsResolver = enableDns
    ? createDnsResolver({
        pool: muxPool,
        upstream: dnsUpstream,
        directUpstream: effectiveDirectDns,
        directRules: excludeDomainRules,
        tunnelRules: includeDomainRules,
        noAaaa: Boolean(dnsNoAaaa),
        dohTlsCa,
        dohTlsInsecure,
        onResolved: ({ action, ipv4Addresses }) => {
          if (!routeController || !ipv4Addresses || ipv4Addresses.length === 0) return;
          if (action === 'direct') {
            routeController.addBypassIps(ipv4Addresses);
          } else if (action === 'tunnel-route') {
            routeController.addTunnelIps(ipv4Addresses);
          }
        },
        onError,
      })
    : null;

  const tun = openTunDevice(ifname, {
    onPacket: (pkt) => {
      if (closed) return;
      if (pkt.length < 20 || (pkt[0] >> 4) !== 4) return;

      if (tunDnsResolver && gatewayIpUint32 !== 0) {
        const dnsReq = extractTunDnsUdpQuery(pkt, gatewayIpUint32);
        if (dnsReq) {
          tunDnsResolver.resolvePacket(dnsReq.dnsPayload).then((respPayload) => {
            if (closed) return;
            const maxUdpPayload = Math.max(512, currentEffectiveMtu - 28);
            const finalPayload = respPayload.length > maxUdpPayload
              ? buildTruncatedResponse(dnsReq.dnsPayload)
              : respPayload;
            const replyIpPkt = buildIpv4UdpPacket(
              dnsReq.dstIpUint32,
              dnsReq.dstPort,
              dnsReq.srcIpUint32,
              dnsReq.srcPort,
              finalPayload,
            );
            tun.write(replyIpPkt);
          });
          return;
        }
      }

      if (!activeChannel) return;
      activeChannel.sendPacket(pkt);
    },
  });

  async function rotateChannelMakeBeforeBreak(retiringCh) {
    if (closed || rotating || activeChannel !== retiringCh) return;
    rotating = true;
    try {
      await establishChannel();
      // Hot swap succeeded: close retiring channel so its old MuxSession drains to 0 streams and exits cleanly
      retiringCh.close();
    } catch (err) {
      if (onError) onError(err);
    } finally {
      rotating = false;
    }
  }

  async function establishChannel() {
    const ch = await muxPool.openTunChannel({
      requestedIp,
      maxQueueBytes,
      onPacket: (pkt) => {
        if (!closed && pkt.length >= 20 && (pkt[0] >> 4) === 4) {
          tun.write(pkt);
        }
      },
      onRetire: () => {
        rotateChannelMakeBeforeBreak(ch);
      },
      onClose: () => {
        if (activeChannel === ch) {
          activeChannel = null;
          scheduleReconnect();
        }
      },
    });

    const assignedIp = ch.config.clientIp || requestedIp;
    const gatewayIp = ch.config.gatewayIp;
    const prefixLen = staticPrefixLen || ch.config.prefixLen || 24;
    const effectiveMtu = mtu || ch.config.mtu || 1400;

    if (!assignedIp) {
      ch.close();
      throw new Error('Exit server did not return a TUN client IP');
    }

    // Re-request the same IP across transient circuit reconnects
    requestedIp = assignedIp;
    activeChannel = ch;
    gatewayIpUint32 = gatewayIp ? ipv4ToUint32(gatewayIp) : 0;
    currentEffectiveMtu = effectiveMtu;

    if (configure) {
      tun.configure({ ip: assignedIp, prefixLen, mtu: effectiveMtu });
    }
    if (
      configure &&
      !configuredOnce &&
      (defaultRoute || excludeCidrs.length > 0 || includeCidrs.length > 0 || hasExcludeDomains || hasIncludeDomains)
    ) {
      const entryEp = hops.length > 0 ? hops[0].endpoint : exit.endpoint;
      routeController = await installClientTunRoutes({
        tunName: tun.name,
        gatewayIp,
        entryEndpoint: entryEp,
        defaultRoute,
        excludeCidrs,
        includeCidrs,
      });
    }
    if (configure && !configuredOnce && enableDns && systemDns && gatewayIp) {
      cleanupSystemDns = setupLinuxTunSystemDns({
        tunName: tun.name,
        gatewayIp,
        defaultRoute,
        tunnelDomainRules: includeDomainRules,
      });
    }
    configuredOnce = true;

    if (onConnect) {
      onConnect({
        ifname: tun.name,
        clientIp: assignedIp,
        gatewayIp,
        prefixLen,
        mtu: effectiveMtu,
        dnsServer: enableDns ? gatewayIp : null,
      });
    }
    return {
      ifname: tun.name,
      clientIp: assignedIp,
      gatewayIp,
      prefixLen,
      mtu: effectiveMtu,
      dnsServer: enableDns ? gatewayIp : null,
    };
  }

  function scheduleReconnect(delayMs = 500) {
    if (closed || reconnectTimer) return;
    reconnectTimer = setTimeout(async () => {
      reconnectTimer = null;
      if (closed || activeChannel) return;
      try {
        await establishChannel();
      } catch (err) {
        if (onError) onError(err);
        scheduleReconnect(Math.min(5_000, delayMs * 2));
      }
    }, delayMs);
    reconnectTimer.unref?.();
  }

  let initialInfo;
  try {
    initialInfo = await establishChannel();
  } catch (err) {
    if (tunDnsResolver) tunDnsResolver.close();
    tun.close();
    if (ownsPool) muxPool.close();
    throw new Error(`Failed to initialize TUN tunnel: ${formatErrMessage(err)}`);
  }

  return {
    ...initialInfo,
    pool: muxPool,
    dnsResolver: tunDnsResolver,
    close(cb) {
      closed = true;
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = null;
      }
      if (cleanupSystemDns) {
        try { cleanupSystemDns(); } catch {}
        cleanupSystemDns = null;
      }
      if (routeController) {
        try { routeController.cleanup(); } catch {}
        routeController = null;
      }
      if (tunDnsResolver) {
        tunDnsResolver.close();
      }
      if (activeChannel) {
        activeChannel.close();
        activeChannel = null;
      }
      if (ownsPool) {
        muxPool.close();
      }
      tun.close(cb);
    },
  };
}

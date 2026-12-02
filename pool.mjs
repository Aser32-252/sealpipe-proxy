import dns from 'node:dns';
import net from 'node:net';
import {
  MuxSession,
  loadAuthorizedKeys,
  loadPrivateKey,
  parseEndpoint,
} from './tunnel.mjs';
import {
  CMD_EXIT_MUX,
  encodeControlRequest,
  encodeUdpPacket,
  readControlResponse,
} from './protocol.mjs';
import { getMode, openProxyCircuit } from './modes/index.mjs';

const DEFAULT_MAX_TUN_QUEUE_BYTES = 1024 * 1024; // 1 MiB carrier queue cap against TCP-over-TCP bufferbloat
const DEFAULT_MAX_CIRCUIT_AGE_MS = 30 * 60 * 1000; // 30 min nominal (jittered 22.5..37.5 min)
const DEFAULT_MAX_CIRCUIT_BYTES = 96 * 1024 * 1024; // 96 MiB nominal (jittered 72..120 MiB)
const RETIRE_DRAIN_CAP_MS = 5 * 60 * 1000;

function jitterThreshold(base) {
  if (!base || base <= 0) return 0;
  return Math.max(1, Math.round(base * (0.75 + Math.random() * 0.5)));
}

export class MuxCircuitPool {
  constructor(options) {
    const {
      key,
      mode = 'onion',
      hops = [],
      exit,
      poolSize = 2,
      handshakeTimeoutMs = 10_000,
      maxCircuitAgeMs = DEFAULT_MAX_CIRCUIT_AGE_MS,
      maxCircuitBytes = DEFAULT_MAX_CIRCUIT_BYTES,
      tlsCa = undefined,
      tlsServername = undefined,
      tlsInsecure = false,
      onSessionOpen = null,
    } = options;

    getMode(mode); // Validate mode is registered upfront

    this._key = typeof key === 'object' && key !== null && 'export' in key ? key : loadPrivateKey(key);
    this._mode = mode;
    this._hops = hops.map((h) => ({
      endpoint: h.endpoint,
      publicKey: h.publicKey instanceof Map ? h.publicKey : loadAuthorizedKeys(h.publicKey),
    }));
    this._exit = {
      endpoint: exit.endpoint,
      publicKey: exit.publicKey instanceof Map ? exit.publicKey : loadAuthorizedKeys(exit.publicKey),
    };
    this._handshakeTimeoutMs = handshakeTimeoutMs;
    this._maxCircuitAgeMs = Number(maxCircuitAgeMs) >= 0 ? Number(maxCircuitAgeMs) : DEFAULT_MAX_CIRCUIT_AGE_MS;
    this._maxCircuitBytes = Number(maxCircuitBytes) >= 0 ? Number(maxCircuitBytes) : DEFAULT_MAX_CIRCUIT_BYTES;
    this._tlsOpts = { tlsCa, tlsServername, tlsInsecure };
    this._onSessionOpen = onSessionOpen;
    this.poolSize = Math.max(1, Number(poolSize) || 1);
    this._slots = Array.from({ length: this.poolSize }, (_, index) => ({
      index,
      session: null,
      connecting: null,
    }));
    this._retiringSessions = new Set();
    this._rr = 0;
    this._closed = false;
    this._cachedEntryIp = null;
  }

  async _resolveEntryOverride(rawEndpoint) {
    if (!rawEndpoint || typeof rawEndpoint === 'object') return rawEndpoint;
    let parsed;
    try {
      parsed = parseEndpoint(rawEndpoint, '');
    } catch {
      return rawEndpoint;
    }
    if (!parsed.host || parsed.path || net.isIP(parsed.host) !== 0 || parsed.host === 'localhost') {
      return rawEndpoint;
    }

    // Attempt a bounded 1.5s lookup; if OS DNS is temporarily unreachable (e.g. during TUN reconnect),
    // seamlessly fall back to the last working entry IP while preserving TLS SNI / WS Host!
    try {
      const resolved = await Promise.race([
        dns.promises.lookup(parsed.host, { family: 4 }),
        new Promise((_, reject) => {
          const t = setTimeout(() => reject(new Error('Entry DNS lookup timeout')), 1_500);
          t.unref?.();
        }),
      ]);
      if (resolved?.address) {
        this._cachedEntryIp = resolved.address;
      }
    } catch {
      // Fall through to cached IP if available
    }

    if (this._cachedEntryIp) {
      return {
        ...parsed,
        host: this._cachedEntryIp,
        servername: parsed.servername || parsed.host,
      };
    }
    return rawEndpoint;
  }

  _retireSlotSession(slot, session) {
    if (session._retiring || session.isClosed) return;
    session._retiring = true;

    if (session._ageTimer) {
      clearTimeout(session._ageTimer);
      session._ageTimer = null;
    }

    if (slot.session === session) {
      slot.session = null;
    }

    this._retiringSessions.add(session);
    // Notify long-lived bindings (such as TUN) so they can make-before-break onto a fresh circuit
    session.emit('retire');

    const checkDrain = () => {
      if (session.isClosed) {
        cleanupRetire();
        return;
      }
      if (session.activeStreamCount === 0) {
        cleanupRetire();
        session.close();
      }
    };

    const drainTimer = setInterval(checkDrain, 250);
    drainTimer.unref?.();
    const hardCapTimer = setTimeout(() => {
      cleanupRetire();
      if (!session.isClosed) session.close();
    }, RETIRE_DRAIN_CAP_MS);
    hardCapTimer.unref?.();

    const cleanupRetire = () => {
      clearInterval(drainTimer);
      clearTimeout(hardCapTimer);
      this._retiringSessions.delete(session);
    };

    session.once('close', cleanupRetire);
    queueMicrotask(checkDrain);
  }

  _attachLifecycleMonitors(slot, session, circuit) {
    const byteLimit = jitterThreshold(this._maxCircuitBytes);
    const ageLimitMs = jitterThreshold(this._maxCircuitAgeMs);
    let transferred = 0;

    if (byteLimit > 0) {
      const countBytes = (len) => {
        if (session._retiring || session.isClosed) return;
        transferred += len;
        if (transferred >= byteLimit) {
          this._retireSlotSession(slot, session);
        }
      };

      circuit.on('data', (chunk) => countBytes(chunk.length));
      const origWrite = circuit.write.bind(circuit);
      circuit.write = (chunk, ...args) => {
        if (chunk) countBytes(Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(String(chunk)));
        return origWrite(chunk, ...args);
      };
    }

    if (ageLimitMs > 0) {
      const timer = setTimeout(() => {
        session._ageTimer = null;
        this._retireSlotSession(slot, session);
      }, ageLimitMs);
      timer.unref?.();
      session._ageTimer = timer;
      session.once('close', () => {
        if (session._ageTimer) {
          clearTimeout(session._ageTimer);
          session._ageTimer = null;
        }
      });
    }
  }

  _connectSlot(slot) {
    if (this._closed) {
      return Promise.reject(new Error('Circuit pool is closed'));
    }
    if (slot.session && slot.session.canOpenStreams && !slot.session._retiring) {
      return Promise.resolve(slot.session);
    }
    if (slot.connecting) {
      return slot.connecting;
    }

    slot.connecting = (async () => {
      let effectiveHops = this._hops;
      let effectiveExit = this._exit;
      if (this._hops.length > 0) {
        const resolvedFirst = await this._resolveEntryOverride(this._hops[0].endpoint);
        effectiveHops = [{ ...this._hops[0], endpoint: resolvedFirst }, ...this._hops.slice(1)];
      } else {
        const resolvedExit = await this._resolveEntryOverride(this._exit.endpoint);
        effectiveExit = { ...this._exit, endpoint: resolvedExit };
      }

      let circuit;
      try {
        circuit = await openProxyCircuit({
          mode: this._mode,
          key: this._key,
          hops: effectiveHops,
          exit: effectiveExit,
          handshakeTimeoutMs: this._handshakeTimeoutMs,
          ...this._tlsOpts,
        });
      } catch (err) {
        slot.connecting = null;
        throw err;
      }

      try {
        circuit.write(encodeControlRequest(CMD_EXIT_MUX, {}));
        await readControlResponse(circuit, this._handshakeTimeoutMs);

        const dgramHandlers = new Map();
        const session = new MuxSession(circuit, {
          initiator: true,
          openTimeoutMs: this._handshakeTimeoutMs,
          onDatagram: (channelId, payload) => {
            const handler = dgramHandlers.get(channelId);
            if (handler) handler(payload);
          },
        });
        session._dgramHandlers = dgramHandlers;
        session._retiring = false;
        slot.session = session;
        slot.connecting = null;

        this._attachLifecycleMonitors(slot, session, circuit);

        session.once('close', () => {
          dgramHandlers.clear();
          if (slot.session === session) {
            slot.session = null;
          }
        });

        if (this._onSessionOpen) {
          this._onSessionOpen({ slot: slot.index, mode: this._mode, hopCount: this._hops.length });
        }

        if (this._closed) {
          session.close();
          throw new Error('Circuit pool closed during handshake');
        }
        return session;
      } catch (err) {
        slot.connecting = null;
        if (!circuit.destroyed) circuit.destroy();
        throw err;
      }
    })();

    return slot.connecting;
  }

  _pickSlot() {
    let bestReady = null;
    let emptySlot = null;

    for (let i = 0; i < this.poolSize; i++) {
      const idx = (this._rr + i) % this.poolSize;
      const s = this._slots[idx];
      if (s.session && s.session.canOpenStreams && !s.session._retiring) {
        if (!bestReady || s.session.activeStreamCount < bestReady.session.activeStreamCount) {
          bestReady = s;
        }
      } else if (!emptySlot && !s.connecting) {
        emptySlot = s;
      }
    }
    this._rr = (this._rr + 1) % this.poolSize;

    if (bestReady && bestReady.session.activeStreamCount === 0) {
      return bestReady;
    }
    if (bestReady && bestReady.session.activeStreamCount > 0 && emptySlot) {
      return emptySlot;
    }
    if (bestReady) {
      return bestReady;
    }
    return this._slots[this._rr];
  }

  async _openStreamWithRetry(metadata, preferredSlot = null) {
    const slot = preferredSlot || this._pickSlot();
    let session = await this._connectSlot(slot);
    try {
      const stream = await session.openStream(metadata, this._handshakeTimeoutMs);
      return { session, stream };
    } catch (err) {
      if (err.code === 'ERR_MUX_CLOSED' && !this._closed) {
        if (slot.session === session) slot.session = null;
        session = await this._connectSlot(slot);
        const stream = await session.openStream(metadata, this._handshakeTimeoutMs);
        return { session, stream };
      }
      throw err;
    }
  }

  async openTargetStream(host, port) {
    const { stream } = await this._openStreamWithRetry({ type: 'tcp', host, port });
    return stream;
  }

  async openUdpAssociation({ onPacket = null, onClose = null } = {}) {
    const { session, stream } = await this._openStreamWithRetry({ type: 'udp' });
    const channelId = stream.id;
    let closed = false;

    if (typeof onPacket === 'function') {
      session._dgramHandlers.set(channelId, onPacket);
    }

    const cleanup = () => {
      if (closed) return;
      closed = true;
      session._dgramHandlers.delete(channelId);
      if (typeof onClose === 'function') onClose();
    };

    stream.once('close', cleanup);
    stream.once('end', cleanup);

    return {
      channelId,
      session,
      stream,
      sendRaw(encodedUdpPayload) {
        if (closed || session.isClosed) return false;
        return session.sendDatagram(channelId, encodedUdpPayload);
      },
      send(host, port, data) {
        if (closed || session.isClosed) return false;
        return session.sendDatagram(channelId, encodeUdpPacket(host, port, data));
      },
      close() {
        cleanup();
        if (!stream.destroyed) {
          stream.end();
        }
      },
    };
  }

  async openTunChannel({
    requestedIp = null,
    maxQueueBytes = DEFAULT_MAX_TUN_QUEUE_BYTES,
    onPacket = null,
    onClose = null,
    onRetire = null,
  } = {}) {
    const meta = requestedIp ? { type: 'tun', requestedIp } : { type: 'tun' };
    const { session, stream } = await this._openStreamWithRetry(meta, this._slots[0]);
    const channelId = stream.id;
    let closed = false;

    let config = {};
    if (stream.responseMetadata && stream.responseMetadata.length > 0) {
      try {
        config = JSON.parse(stream.responseMetadata.toString('utf8'));
      } catch {
        stream.destroy();
        throw new Error('Malformed TUN configuration response from exit server');
      }
    }

    if (typeof onPacket === 'function') {
      session._dgramHandlers.set(channelId, onPacket);
    }

    const handleRetire = () => {
      if (!closed && typeof onRetire === 'function') {
        onRetire();
      }
    };
    session.once('retire', handleRetire);

    const cleanup = () => {
      if (closed) return;
      closed = true;
      session.off('retire', handleRetire);
      session._dgramHandlers.delete(channelId);
      if (typeof onClose === 'function') onClose();
    };

    stream.once('close', cleanup);
    stream.once('end', cleanup);

    return {
      channelId,
      session,
      config,
      stream,
      sendPacket(ipPacket) {
        if (closed || session.isClosed) return false;
        if (session.carrier.writableLength > maxQueueBytes) {
          return false;
        }
        return session.sendDatagram(channelId, ipPacket);
      },
      close() {
        cleanup();
        if (!stream.destroyed) {
          stream.end();
        }
      },
    };
  }

  close() {
    this._closed = true;
    for (const slot of this._slots) {
      if (slot.session) {
        slot.session.close();
        slot.session = null;
      }
    }
    for (const retiring of this._retiringSessions) {
      if (!retiring.isClosed) {
        retiring.close();
      }
    }
    this._retiringSessions.clear();
  }
}

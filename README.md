# sealpipe-proxy

A portable, modular multi-hop proxy and VPN (`HTTP/HTTPS`, `SOCKS5 + UDP`, `DNS + DoH`, `Cross-Platform L3 TUN` on Linux, Windows, and macOS) built on **SealPipe** with **zero external npm dependencies** (standard Node.js ≥ 20 modules and built-in OS networking interfaces only).

Supports **arbitrary relay chains (`0..N` hops)**, a pluggable routing mode architecture (`modes/onion.mjs`, `modes/ptp.mjs`, plus custom plugins via `registerMode`), standard `HTTPS/WebSocket` carrier transport (`wss://` + `--fallback`), and **default stream & datagram multiplexing** over a pool of pre-warmed persistent circuits (`--pool 2`) with automatic reconnection, session key ratcheting, and make-before-break circuit rotation.

---

## Module Layout

- `modes/` — pluggable circuit construction modes (`onion.mjs`, `ptp.mjs`, registry `modes/index.mjs`).
- `ingress/` — local ingress adapters (`ingress/http.mjs`, `ingress/socks5.mjs`, `ingress/dns.mjs`, `ingress/sysproxy.mjs`, `ingress/tun.mjs`) sharing a common `MuxCircuitPool`.
- `relay.mjs` / `exit.mjs` / `pool.mjs` — intermediate relay node, exit gateway (TCP + UDP + TUN/NAT), and multiplexed circuit pool.
- `crypto.mjs` / `transport.mjs` / `tunnel.mjs` / `mux.mjs` — **SealPipe** core modules.

---

## Routing Modes (`--mode`)

| Property | `--mode onion` (Nested E2EE) | `--mode ptp` (Point-to-Point) |
|---|---|---|
| **Encryption** | Nested end-to-end (`N+1` layers from Client to Exit) | Single `AES-256-GCM` layer per segment (re-encrypted at each relay) |
| **Relay Visibility** | Ciphertext and next `host:port` only | Next hop and inner mux framing (HTTPS payloads remain TLS-encrypted) |
| **Exit Peer Auth** | **Client** public key (`client.pub`) | **Last relay** public key (`rN.pub`) |
| **Client Overhead** | Scales with hop count | Constant single-layer overhead regardless of hop count |
| **Route Definition** | Client specifies full `--hop` list | Client specifies `--hop` (**Dynamic PTP**), or connects only to hop 1 while relays chain via `--next` (**Static PTP**) |

A relay running `--mode both` (default) accepts both `onion` and dynamic `ptp` circuits on the same listener port. Passing `-m onion` or `-m ptp` enforces strict single-mode operation.

---

## Quick Start

### 1. Generate Identity Keys
```bash
node cli.mjs keygen -o ./keys/r1 -n relay-1
node cli.mjs keygen -o ./keys/r2 -n relay-2
node cli.mjs keygen -o ./keys/exit -n exit-server
node cli.mjs keygen -o ./keys/client -n workstation
```

### 2A. `onion` Mode (End-to-End Client ↔ Exit Encryption)
```bash
node cli.mjs relay  -m onion -l :6001 -k ./keys/r1.key -a ./keys/client.pub
node cli.mjs relay  -m onion -l :6002 -k ./keys/r2.key --open
node cli.mjs exit   -m onion -l :6009 -k ./keys/exit.key -a ./keys/client.pub

node cli.mjs client -m onion -l 127.0.0.1:8080 -k ./keys/client.key \
  --hop 198.51.100.1:6001,./keys/r1.pub \
  --hop 198.51.100.2:6002,./keys/r2.pub \
  --exit 203.0.113.9:6009,./keys/exit.pub
```

### 2B. `ptp` Mode (Hop-by-Hop Neighbor Encryption)
```bash
node cli.mjs relay  -m ptp -l :6001 -k ./keys/r1.key -a ./keys/client.pub
node cli.mjs relay  -m ptp -l :6002 -k ./keys/r2.key -a ./keys/r1.pub
node cli.mjs exit   -m ptp -l :6009 -k ./keys/exit.key -a ./keys/r2.pub

node cli.mjs client -m ptp -l 127.0.0.1:8080 -k ./keys/client.key \
  --hop 198.51.100.1:6001,./keys/r1.pub \
  --hop 198.51.100.2:6002,./keys/r2.pub \
  --exit 203.0.113.9:6009,./keys/exit.pub
```

### 2C. Static `ptp` Bridge (`--next`, Client Knows Only Entry Relay)
```bash
node cli.mjs exit  -m ptp -l :6009 -k ./keys/exit.key -a ./keys/r2.pub
node cli.mjs relay -m ptp -l :6002 -k ./keys/r2.key   -a ./keys/r1.pub     --next 203.0.113.9:6009,./keys/exit.pub
node cli.mjs relay -m ptp -l :6001 -k ./keys/r1.key   -a ./keys/client.pub --next 198.51.100.2:6002,./keys/r2.pub

# Client points only to the first relay:
node cli.mjs client -m ptp -l 127.0.0.1:8080 -k ./keys/client.key -e 198.51.100.1:6001,./keys/r1.pub
```

### 3. Connect Browsers or CLI Tools
```bash
curl -x http://127.0.0.1:8080 https://example.com
```

---

## HTTPS / WebSocket Transport & Shared Port (`wss://` / `tls://` + `--fallback`)

Nodes can listen on port `443` over standard `TLS` or `WebSocket` (including behind corporate proxies, load balancers, Nginx, or CDN reverse proxies), sharing the port with a regular HTTP application via `--fallback` while keeping internal server-to-server segments on direct TCP:

```bash
# Entry relay (routes regular HTTP requests to local web backend 127.0.0.1:3000, accepts tunnel on /ws/example-path):
node cli.mjs relay -m ptp \
  -l wss://:443/ws/example-path \
  --tls-cert /etc/letsencrypt/live/example.com/fullchain.pem \
  --tls-key /etc/letsencrypt/live/example.com/privkey.pem \
  --fallback 127.0.0.1:3000 \
  -k ./keys/r1.key -a ./keys/authorized_keys

# Client (first segment uses wss://:443, downstream segment uses direct TCP):
node cli.mjs client -m ptp -l 127.0.0.1:8080 -k ./keys/client.key \
  --hop wss://example.com:443/ws/example-path,./keys/r1.pub \
  -e 203.0.113.9:5001,./keys/exit.pub
```

---

## Cross-Platform Rootless `SOCKS5 + UDP` (`-s / --socks`)

The client can expose both a local HTTP proxy (`-l`) and a SOCKS5 proxy supporting `TCP CONNECT` and `UDP ASSOCIATE` (`-s`, for DNS, QUIC/HTTP3, VoIP, and low-latency UDP workloads) simultaneously over the same warm circuit pool:

```bash
node cli.mjs client -m ptp \
  -l 127.0.0.1:8080 \
  -s 127.0.0.1:1080 \
  -k ./keys/client.key \
  --hop wss://example.com:443/ws/example-path,./keys/r1.pub \
  -e 203.0.113.9:5001,./keys/exit.pub

# Verify via SOCKS5 (with remote DNS resolution on the exit node):
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

Pass `--system-proxy` (`"systemProxy": true` in `config.json`) to automatically configure and restore OS-level proxy settings without administrator privileges on **Windows** (`HKCU` WinInet + live refresh), **macOS** (`networksetup`), and **Linux** (`gsettings`).

---

## Cross-Platform L3 TUN Interface (`--tun` on Linux, Windows & macOS)

In `--tun` mode, a native Layer 3 virtual interface is created without npm addons — forwarding **arbitrary IPv4 packets** (`ICMP ping`, `TCP`, `UDP`, `QUIC`) transparently for private subnet bridging and remote workstation routing, while the Exit gateway (`Linux`) automatically assigns client IPs from its pool and optionally configures `MASQUERADE` (`--nat`):

- **Linux:** kernel `/dev/net/tun` + `iproute2` (`proto 199`) + `resolvectl` per-link DNS.
- **Windows 10/11:** signed WireGuard [`wintun.dll`](https://www.wintun.net/) placed next to `cli.mjs` (or via `--wintun-dll <path>`) + `.NET` ring-buffer bridge + `netsh` / `route.exe` (run terminal as Administrator).
- **macOS:** built-in kernel `utun` (`PF_SYSTEM` `com.apple.net.utun_control`) + BSD `route` + `networksetup` DNS (run with `sudo`).

```bash
# Exit gateway (Linux server):
sudo node cli.mjs exit -l :5001 -k ./keys/exit.key -a ./keys/r1.pub \
  --tun sp0 --tun-cidr 10.99.0.1/24 --nat

# Client workstation (default route via tunnel with automatic entry-node & subnet exclusions):
sudo "$(which node)" cli.mjs client -m ptp -k ./keys/client.key \
  --hop wss://example.com:443/ws/example-path,./keys/r1.pub \
  -e 203.0.113.9:5001,./keys/exit.pub \
  --no-http --tun sp0 --tun-default-route \
  --tun-exclude ./bypass.txt
```

File format for `--tun-exclude <file>` and `--tun-route <file>` (one IPv4 address, CIDR block, exact hostname, or wildcard suffix `*.example.org` / `.internal` per line; exact domains resolve all IPv4 `A` records at startup while wildcard/domain matches dynamically inject `/32` `proto 199` routes on DNS resolution; all routes, `resolvectl` link bindings, and Exit `nftables` tables are cleaned up automatically on shutdown):
```text
# Private subnets, exact hosts, and dynamic wildcard suffixes
198.51.100.10
192.168.0.0/16
git.example.org
*.corp.internal
```

> **Rootless `--tun` setup:** pre-create a persistent interface owned by an unprivileged user (`sudo ip tuntap add dev sp0 mode tun user $USER && sudo ip addr add 10.99.0.2/24 dev sp0 && sudo ip link set dev sp0 mtu 1400 up`) and pass `--no-tun-config` to the client.

---

## Built-in DNS Resolver, DoH & Split-Horizon Routing (`--dns` & TUN DNS)

- **Automatic TUN DNS (`gatewayIp:53` + `resolvectl`):** when `--tun` is active, queries sent to the TUN gateway (`10.99.0.1:53`) are intercepted locally, cached in an `LRU` TTL cache with singleflight deduplication, and forwarded through the multiplexed tunnel (`1.1.1.1:53` by default, with automatic `TCP` retry on `TC=1`). On Linux systems running `systemd-resolved`, per-link DNS routing (`~.` or selective `~domain`) is registered automatically via `resolvectl` without modifying `/etc/resolv.conf`. IPv6 `AAAA` queries are answered with `NOERROR` (`ANCOUNT=0`) by default in IPv4 TUN mode (pass `--dns-aaaa` to keep `AAAA` records, or `--no-tun-dns` to disable).
- **Standalone UDP + TCP DNS Proxy (`--dns`) & DNS-over-HTTPS (`--dns-upstream`):** expose a local RFC 1035 `UDP + TCP` resolver over the warm circuit pool using UDP, TCP, or RFC 8484 DoH upstreams:

```bash
node cli.mjs client -m ptp \
  --no-http \
  --dns 127.0.0.1:5353 \
  --dns-upstream https://1.1.1.1/dns-query \
  -k ./keys/client.key \
  --hop wss://example.com:443/ws/example-path,./keys/r1.pub \
  -e 203.0.113.9:5001,./keys/exit.pub
```

---

## JSON / JSONC Configuration (`-c / --config`)

All roles (`client`, `relay`, `exit`) can be launched with `node cli.mjs -c config.json` (supports `//` and `/* */` comments, trailing commas, inline public key strings, and paths resolved relative to the config directory; CLI flags override config values):

```json
{
  // Example client.json
  "role": "client",
  "mode": "ptp",
  "key": "./keys/client.key",
  "pool": 2,

  "http": "127.0.0.1:8080",
  "socks": "127.0.0.1:1080",
  "systemProxy": false,

  "dns": {
    "listen": null,
    "upstream": "1.1.1.1:53",
    "direct": null,
    "aaaa": false
  },

  "tun": {
    "enabled": false,
    "name": "sp0",
    "mtu": 1320,
    "dns": true,
    "defaultRoute": false,
    "exclude": ["./bypass.txt", "198.51.100.10"],
    "routes": []
  },

  "hops": [
    {
      "endpoint": "198.51.100.1:5001",
      "publicKey": "./keys/r1.pub"
    },
    {
      "endpoint": "wss://relay2.example.com:443/ws/example-path",
      "publicKey": "./keys/r2.pub"
    }
  ],

  "exit": {
    "endpoint": "203.0.113.9:5001",
    "publicKey": "./keys/exit.pub"
  }
}
```

```bash
# Launch from config (with optional CLI mode override):
node cli.mjs -c ./client.json
node cli.mjs -c ./client.json -m onion
```

---

## Acknowledgments

Special thanks to **Jing Lee** for architectural reviews and ideas behind key capabilities: `SOCKS5` `UDP` support, kernel `TUN` routing, persistent multiplexed circuit pooling, and pluggable TLS/WebSocket transport.

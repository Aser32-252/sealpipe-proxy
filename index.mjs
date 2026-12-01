export { createRelayServer } from './relay.mjs';
export { createExitServer } from './exit.mjs';
export { MuxCircuitPool } from './pool.mjs';
export { createLocalHttpProxy } from './ingress/http.mjs';
export { createLocalSocks5Proxy } from './ingress/socks5.mjs';
export {
  createDnsResolver,
  createLocalDnsProxy,
  parseDnsPacket,
  parseDnsUpstream,
  compileDomainRules,
  matchesDomainRules,
} from './ingress/dns.mjs';
export {
  openTunDevice,
  openTunDeviceAsync,
  createFramedPipeTunAdapter,
  createLocalTun,
  createExitTunGateway,
  parseIpv4Cidr,
  prefixLenToIpv4Netmask,
  splitCidrToIpAndMask,
  parseDarwinRouteGetGateway,
  parseWindowsRoutePrintGateway,
  installDarwinClientTunRoutes,
  installWindowsClientTunRoutes,
  locateWintunDll,
  resolveTunRouteTargets,
} from './ingress/tun.mjs';
export {
  enableSystemProxy,
  detectMacOsPrimaryNetworkService,
} from './ingress/sysproxy.mjs';
export {
  loadProxyRoleConfig,
  parseHopEntry,
  extractConfigFlag,
} from './config.mjs';
export {
  stripJsonc,
  parseJsonc,
  loadJsonConfig,
} from './tunnel.mjs';
export {
  registerMode,
  getMode,
  listModes,
  openProxyCircuit,
} from './modes/index.mjs';
export { onionMode, openOnionCircuit } from './modes/onion.mjs';
export { ptpMode, openPtpCircuit } from './modes/ptp.mjs';

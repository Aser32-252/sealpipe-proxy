import { spawnSync } from 'node:child_process';
import { parseEndpoint } from '../tunnel.mjs';

const DEFAULT_BYPASS_LIST = [
  'localhost',
  '127.0.0.1',
  '::1',
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '*.local',
];

function defaultExec(bin, args, timeoutMs = 6_000) {
  const res = spawnSync(bin, args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    encoding: 'utf8',
    timeout: timeoutMs,
    windowsHide: true,
  });
  return {
    status: res.status ?? -1,
    stdout: res.stdout || '',
    stderr: res.stderr || '',
    error: res.error || null,
  };
}

function normalizeProxyHostPort(ep) {
  if (!ep) return null;
  if (typeof ep === 'object' && ep.port) {
    const rawHost = ep.host || ep.address || '127.0.0.1';
    const host = (rawHost === '0.0.0.0' || rawHost === '::') ? '127.0.0.1' : rawHost;
    return { host, port: Number(ep.port) };
  }
  const parsed = parseEndpoint(String(ep), '127.0.0.1');
  if (!parsed.port) return null;
  const rawHost = parsed.host || '127.0.0.1';
  const host = (rawHost === '0.0.0.0' || rawHost === '::') ? '127.0.0.1' : rawHost;
  return { host, port: parsed.port };
}

function toWindowsBypassString(bypassList) {
  const mapped = [];
  for (const item of bypassList) {
    if (item === '127.0.0.1' || item === '127.0.0.0/8') mapped.push('127.*');
    else if (item === '10.0.0.0/8') mapped.push('10.*');
    else if (item === '172.16.0.0/12') mapped.push('172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*');
    else if (item === '192.168.0.0/16') mapped.push('192.168.*');
    else if (item === '::1') continue;
    else if (item.endsWith('/32')) mapped.push(item.slice(0, -3));
    else mapped.push(item);
  }
  if (!mapped.includes('<local>')) mapped.push('<local>');
  return mapped.join(';');
}

function parseRegQueryValue(stdout, valueName) {
  for (const rawLine of stdout.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.toLowerCase().startsWith(valueName.toLowerCase())) continue;
    const m = line.match(/^(\S+)\s+(REG_\S+)\s*(.*)$/i);
    if (m && m[1].toLowerCase() === valueName.toLowerCase()) {
      return { type: m[2].toUpperCase(), value: m[3] };
    }
  }
  return null;
}

function refreshWinInetSettings(runCmd) {
  const psScript = [
    '$sig = \'[DllImport("wininet.dll", SetLastError=true)] public static extern bool InternetSetOption(IntPtr h, int o, IntPtr b, int l);\';',
    '$t = Add-Type -MemberDefinition $sig -Name WinInetRefresh -Namespace SealPipe -PassThru;',
    '[void]$t::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0);',
    '[void]$t::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0);',
  ].join(' ');
  runCmd('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', psScript], 8_000);
}

function enableWindowsSystemProxy({ httpEp, socksEp, bypass, runCmd }) {
  const regKey = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
  const snapshot = runCmd('reg.exe', ['query', regKey]);
  if (snapshot.error || snapshot.status !== 0) {
    throw new Error(`Failed to query Windows Internet Settings registry: ${snapshot.stderr || snapshot.error?.message}`);
  }

  const prevEnable = parseRegQueryValue(snapshot.stdout, 'ProxyEnable');
  const prevServer = parseRegQueryValue(snapshot.stdout, 'ProxyServer');
  const prevOverride = parseRegQueryValue(snapshot.stdout, 'ProxyOverride');

  // Prefer HTTP/HTTPS CONNECT proxy when available (universal support across WinInet, Edge, Chrome, PowerShell);
  // fall back to SOCKS endpoint if HTTP listener is disabled.
  const proxyServerValue = httpEp
    ? `${httpEp.host}:${httpEp.port}`
    : `socks=${socksEp.host}:${socksEp.port}`;
  const overrideValue = toWindowsBypassString(bypass);

  const r1 = runCmd('reg.exe', ['add', regKey, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', proxyServerValue, '/f']);
  if (r1.status !== 0) throw new Error(`Failed to set Windows ProxyServer: ${r1.stderr}`);
  const r2 = runCmd('reg.exe', ['add', regKey, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', overrideValue, '/f']);
  if (r2.status !== 0) throw new Error(`Failed to set Windows ProxyOverride: ${r2.stderr}`);
  const r3 = runCmd('reg.exe', ['add', regKey, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f']);
  if (r3.status !== 0) throw new Error(`Failed to enable Windows ProxyEnable: ${r3.stderr}`);

  refreshWinInetSettings(runCmd);

  let restored = false;
  const restore = () => {
    if (restored) return;
    restored = true;
    process.off('exit', restore);

    const prevEnInt = prevEnable ? parseInt(prevEnable.value, 0) || 0 : 0;
    runCmd('reg.exe', ['add', regKey, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', String(prevEnInt), '/f']);

    if (prevServer) {
      runCmd('reg.exe', ['add', regKey, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', prevServer.value, '/f']);
    } else {
      runCmd('reg.exe', ['delete', regKey, '/v', 'ProxyServer', '/f']);
    }

    if (prevOverride) {
      runCmd('reg.exe', ['add', regKey, '/v', 'ProxyOverride', '/t', 'REG_SZ', '/d', prevOverride.value, '/f']);
    } else {
      runCmd('reg.exe', ['delete', regKey, '/v', 'ProxyOverride', '/f']);
    }

    refreshWinInetSettings(runCmd);
  };

  process.once('exit', restore);
  return {
    backend: 'wininet-hkcu',
    target: proxyServerValue,
    close: restore,
  };
}

export function detectMacOsPrimaryNetworkService(runCmd = defaultExec) {
  let defaultDev = null;
  const routeRes = runCmd('route', ['-n', 'get', 'default']);
  if (routeRes.status === 0) {
    const m = routeRes.stdout.match(/^\s*interface:\s*(\S+)/m);
    if (m) defaultDev = m[1].trim();
  }

  const orderRes = runCmd('networksetup', ['-listnetworkserviceorder']);
  if (orderRes.status === 0) {
    // Format:
    // (1) Wi-Fi
    // (Hardware Port: Wi-Fi, Device: en0)
    const blocks = orderRes.stdout.split(/\r?\n\r?\n/);
    let firstValidService = null;
    for (const block of blocks) {
      const svcMatch = block.match(/^\(\d+\)\s+(.+)$/m);
      if (!svcMatch) continue;
      const svcName = svcMatch[1].trim();
      if (svcName.startsWith('*')) continue; // Disabled service
      if (!firstValidService) firstValidService = svcName;

      const devMatch = block.match(/Device:\s*([^),\s]+)/);
      if (defaultDev && devMatch && devMatch[1].trim() === defaultDev) {
        return svcName;
      }
    }
    if (firstValidService) return firstValidService;
  }

  return 'Wi-Fi';
}

function parseNetworkSetupProxyState(stdout) {
  const enabledMatch = stdout.match(/^Enabled:\s*(Yes|No)/im);
  const serverMatch = stdout.match(/^Server:\s*(.*)$/im);
  const portMatch = stdout.match(/^Port:\s*(\d+)/im);
  return {
    enabled: enabledMatch ? enabledMatch[1].toLowerCase() === 'yes' : false,
    server: serverMatch ? serverMatch[1].trim() : '',
    port: portMatch ? Number(portMatch[1]) : 0,
  };
}

function enableDarwinSystemProxy({ httpEp, socksEp, bypass, service, runCmd }) {
  const svc = service || detectMacOsPrimaryNetworkService(runCmd);

  const prevWeb = httpEp ? parseNetworkSetupProxyState(runCmd('networksetup', ['-getwebproxy', svc]).stdout) : null;
  const prevSec = httpEp ? parseNetworkSetupProxyState(runCmd('networksetup', ['-getsecurewebproxy', svc]).stdout) : null;
  const prevSocks = socksEp ? parseNetworkSetupProxyState(runCmd('networksetup', ['-getsocksfirewallproxy', svc]).stdout) : null;
  const prevBypassRes = runCmd('networksetup', ['-getproxybypassdomains', svc]);
  const prevBypass = prevBypassRes.status === 0 && !/aren't any bypass domains/i.test(prevBypassRes.stdout)
    ? prevBypassRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
    : [];

  if (httpEp) {
    const r1 = runCmd('networksetup', ['-setwebproxy', svc, httpEp.host, String(httpEp.port)]);
    if (r1.status !== 0) throw new Error(`networksetup -setwebproxy failed on "${svc}": ${r1.stderr}`);
    runCmd('networksetup', ['-setwebproxystate', svc, 'on']);

    const r2 = runCmd('networksetup', ['-setsecurewebproxy', svc, httpEp.host, String(httpEp.port)]);
    if (r2.status !== 0) throw new Error(`networksetup -setsecurewebproxy failed on "${svc}": ${r2.stderr}`);
    runCmd('networksetup', ['-setsecurewebproxystate', svc, 'on']);
  }

  if (socksEp) {
    const r3 = runCmd('networksetup', ['-setsocksfirewallproxy', svc, socksEp.host, String(socksEp.port)]);
    if (r3.status !== 0) throw new Error(`networksetup -setsocksfirewallproxy failed on "${svc}": ${r3.stderr}`);
    runCmd('networksetup', ['-setsocksfirewallproxystate', svc, 'on']);
  }

  if (bypass && bypass.length > 0) {
    runCmd('networksetup', ['-setproxybypassdomains', svc, ...bypass]);
  }

  let restored = false;
  const restore = () => {
    if (restored) return;
    restored = true;
    process.off('exit', restore);

    if (prevWeb) {
      if (prevWeb.server && prevWeb.port > 0) {
        runCmd('networksetup', ['-setwebproxy', svc, prevWeb.server, String(prevWeb.port)]);
      }
      runCmd('networksetup', ['-setwebproxystate', svc, prevWeb.enabled ? 'on' : 'off']);
    }
    if (prevSec) {
      if (prevSec.server && prevSec.port > 0) {
        runCmd('networksetup', ['-setsecurewebproxy', svc, prevSec.server, String(prevSec.port)]);
      }
      runCmd('networksetup', ['-setsecurewebproxystate', svc, prevSec.enabled ? 'on' : 'off']);
    }
    if (prevSocks) {
      if (prevSocks.server && prevSocks.port > 0) {
        runCmd('networksetup', ['-setsocksfirewallproxy', svc, prevSocks.server, String(prevSocks.port)]);
      }
      runCmd('networksetup', ['-setsocksfirewallproxystate', svc, prevSocks.enabled ? 'on' : 'off']);
    }
    runCmd('networksetup', ['-setproxybypassdomains', svc, ...(prevBypass.length > 0 ? prevBypass : ['Empty'])]);
  };

  process.once('exit', restore);
  return {
    backend: `macos-networksetup (${svc})`,
    target: httpEp ? `${httpEp.host}:${httpEp.port}` : `socks5://${socksEp.host}:${socksEp.port}`,
    close: restore,
  };
}

function enableLinuxDesktopSystemProxy({ httpEp, socksEp, bypass, runCmd }) {
  const probe = runCmd('gsettings', ['get', 'org.gnome.system.proxy', 'mode']);
  if (probe.error || probe.status !== 0) {
    throw new Error('gsettings (org.gnome.system.proxy) is unavailable in this Linux session; use --tun or configure app proxy');
  }

  const saved = {
    mode: probe.stdout.trim(),
    ignoreHosts: runCmd('gsettings', ['get', 'org.gnome.system.proxy', 'ignore-hosts']).stdout.trim(),
    httpHost: runCmd('gsettings', ['get', 'org.gnome.system.proxy.http', 'host']).stdout.trim(),
    httpPort: runCmd('gsettings', ['get', 'org.gnome.system.proxy.http', 'port']).stdout.trim(),
    httpsHost: runCmd('gsettings', ['get', 'org.gnome.system.proxy.https', 'host']).stdout.trim(),
    httpsPort: runCmd('gsettings', ['get', 'org.gnome.system.proxy.https', 'port']).stdout.trim(),
    socksHost: runCmd('gsettings', ['get', 'org.gnome.system.proxy.socks', 'host']).stdout.trim(),
    socksPort: runCmd('gsettings', ['get', 'org.gnome.system.proxy.socks', 'port']).stdout.trim(),
  };

  if (httpEp) {
    runCmd('gsettings', ['set', 'org.gnome.system.proxy.http', 'host', httpEp.host]);
    runCmd('gsettings', ['set', 'org.gnome.system.proxy.http', 'port', String(httpEp.port)]);
    runCmd('gsettings', ['set', 'org.gnome.system.proxy.https', 'host', httpEp.host]);
    runCmd('gsettings', ['set', 'org.gnome.system.proxy.https', 'port', String(httpEp.port)]);
  }
  if (socksEp) {
    runCmd('gsettings', ['set', 'org.gnome.system.proxy.socks', 'host', socksEp.host]);
    runCmd('gsettings', ['set', 'org.gnome.system.proxy.socks', 'port', String(socksEp.port)]);
  }
  const gsettingsList = `[${bypass.map((b) => `'${b.replace(/'/g, '')}'`).join(', ')}]`;
  runCmd('gsettings', ['set', 'org.gnome.system.proxy', 'ignore-hosts', gsettingsList]);
  const modeRes = runCmd('gsettings', ['set', 'org.gnome.system.proxy', 'mode', 'manual']);
  if (modeRes.status !== 0) {
    throw new Error(`gsettings failed to set proxy mode: ${modeRes.stderr}`);
  }

  let restored = false;
  const restore = () => {
    if (restored) return;
    restored = true;
    process.off('exit', restore);

    if (saved.mode) runCmd('gsettings', ['set', 'org.gnome.system.proxy', 'mode', saved.mode.replace(/^'|'$/g, '')]);
    if (saved.ignoreHosts) runCmd('gsettings', ['set', 'org.gnome.system.proxy', 'ignore-hosts', saved.ignoreHosts]);
    if (saved.httpHost) runCmd('gsettings', ['set', 'org.gnome.system.proxy.http', 'host', saved.httpHost.replace(/^'|'$/g, '')]);
    if (saved.httpPort) runCmd('gsettings', ['set', 'org.gnome.system.proxy.http', 'port', saved.httpPort]);
    if (saved.httpsHost) runCmd('gsettings', ['set', 'org.gnome.system.proxy.https', 'host', saved.httpsHost.replace(/^'|'$/g, '')]);
    if (saved.httpsPort) runCmd('gsettings', ['set', 'org.gnome.system.proxy.https', 'port', saved.httpsPort]);
    if (saved.socksHost) runCmd('gsettings', ['set', 'org.gnome.system.proxy.socks', 'host', saved.socksHost.replace(/^'|'$/g, '')]);
    if (saved.socksPort) runCmd('gsettings', ['set', 'org.gnome.system.proxy.socks', 'port', saved.socksPort]);
  };

  process.once('exit', restore);
  return {
    backend: 'linux-gsettings',
    target: httpEp ? `${httpEp.host}:${httpEp.port}` : `socks5://${socksEp.host}:${socksEp.port}`,
    close: restore,
  };
}

export function enableSystemProxy(options = {}) {
  const {
    httpEndpoint = null,
    socksEndpoint = null,
    bypass = DEFAULT_BYPASS_LIST,
    service = null,
    platform = process.platform,
    runCmd = defaultExec,
  } = options;

  const httpEp = normalizeProxyHostPort(httpEndpoint);
  const socksEp = normalizeProxyHostPort(socksEndpoint);
  if (!httpEp && !socksEp) {
    throw new Error('enableSystemProxy requires an active HTTP or SOCKS5 listener');
  }

  if (platform === 'win32') {
    return enableWindowsSystemProxy({ httpEp, socksEp, bypass, runCmd });
  }
  if (platform === 'darwin') {
    return enableDarwinSystemProxy({ httpEp, socksEp, bypass, service, runCmd });
  }
  if (platform === 'linux') {
    return enableLinuxDesktopSystemProxy({ httpEp, socksEp, bypass, runCmd });
  }

  throw new Error(`System proxy auto-configuration is not supported on platform "${platform}"`);
}

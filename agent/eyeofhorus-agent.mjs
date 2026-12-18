#!/usr/bin/env node
// Eyeofhorus endpoint agent daemon (cross-platform, zero dependencies, Node >= 18).
//
// What it really does:
//   - enrolls with the console (registration key), auto-promoting the host
//     into the Agents view with its real hostname/OS/IP/version;
//   - heartbeats (the server marks it offline when heartbeats stop);
//   - ships inventory (hardware, network, packages, processes) and telemetry;
//   - polls the console command channel and executes commands for real:
//     scan, quarantine/restore/delete, kill process, isolate/release host,
//     live query, collect inventory, update signatures, block IP,
//     flush DNS, uninstall (console-initiated only);
//   - AV scanning: ClamAV (clamscan/clamdscan + freshclam) when installed,
//     SHA-256 hash IOCs (abuse.ch MalwareBazaar; needs a free Auth-Key
//     since Oct 2026, see docs/AGENT.md), YARA when the yara binary is
//     present, plus a built-in EICAR test-file signature. Detections are
//     reported to the console, which raises alerts/incidents;
//   - tamper lock: local uninstall/stop is refused without a console-issued
//     one-time unlock token; attempts are reported to the SOC. Honest
//     limit: a local root/admin can ultimately kill/remove any userland
//     agent -- this raises the bar and alarms, it is not kernel protection;
//   - local status UI on http://127.0.0.1:<statusPort> (protection state,
//     signature freshness, last scan, scan-now).
//
// Usage:
//   eyeofhorus-agent.mjs run [--config path]
//   eyeofhorus-agent.mjs enroll --server URL --key KEY [--config path]
//   eyeofhorus-agent.mjs status|scan [paths...]|update-signatures
//   eyeofhorus-agent.mjs check-update [--apply]|rollback-update
// Update framework: the agent polls a SEPARATE update server
// (config updateServerUrl, pushed by the console on heartbeat), verifies
// the Ed25519-signed manifest against the pinned public key and the
// artifact SHA-256 before staging/applying, keeps the previous build
// for rollback, and reports the outcome to the console. A bad signature
// or hash is refused and reported -- never applied.
//   eyeofhorus-agent.mjs uninstall --unlock-token TOKEN   (console-issued)
//   eyeofhorus-agent.mjs stop                            (refused: tamper lock)
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn, spawnSync, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const AGENT_VERSION = '1.0.0';
const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';
const SELF = fileURLToPath(import.meta.url);

// ---------------------------------------------------------------------------
// Config / state
// ---------------------------------------------------------------------------
function defaultConfigPath() {
  if (process.env.EOH_AGENT_CONFIG) return process.env.EOH_AGENT_CONFIG;
  if (IS_WIN) return path.join(process.env.ProgramData || 'C:\\ProgramData', 'EyeOfHorusAgent', 'config.json');
  if (IS_MAC) return '/Library/Application Support/EyeOfHorusAgent/config.json';
  return '/etc/eyeofhorus-agent/config.json';
}
function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      if (eq > 0) out[a.slice(2, eq)] = a.slice(eq + 1);
      else if (argv[i + 1] && !argv[i + 1].startsWith('--')) out[a.slice(2)] = argv[++i];
      else out[a.slice(2)] = true;
    } else out._.push(a);
  }
  return out;
}
function loadConfig(args) {
  const configPath = args.config || defaultConfigPath();
  let cfg = {};
  try { cfg = JSON.parse(fs.readFileSync(configPath, 'utf8')); } catch { /* not enrolled yet */ }
  cfg = {
    server: (args.server || cfg.server || process.env.EOH_SERVER || 'http://localhost:3000').replace(/\/+$/, ''),
    key: args.key || cfg.key || process.env.EOH_KEY || '',
    agentId: cfg.agentId || '',
    machineId: cfg.machineId || machineId(),
    installDir: cfg.installDir || path.dirname(SELF),
    stateDir: cfg.stateDir || path.join(path.dirname(configPath), 'state'),
    pollSec: Number(cfg.pollSec || 5),
    heartbeatSec: Number(cfg.heartbeatSec || 20),
    inventorySec: Number(cfg.inventorySec || 900),
    scanIntervalHours: Number(cfg.scanIntervalHours ?? 24),
    signatureIntervalHours: Number(cfg.signatureIntervalHours ?? 6),
    scanPaths: Array.isArray(cfg.scanPaths) && cfg.scanPaths.length ? cfg.scanPaths : defaultScanPaths(),
    statusPort: Number(cfg.statusPort ?? 8917),
    abuseChAuthKey: cfg.abuseChAuthKey || process.env.ABUSE_CH_AUTH_KEY || '',
    // Client binding (pre-bound installer) + update-framework connection.
    instanceId: args.instance || cfg.instanceId || process.env.EOH_INSTANCE_ID || '',
    licenseId: cfg.licenseId || process.env.EOH_LICENSE_ID || '',
    bindingToken: cfg.bindingToken || (String(cfg.key || '').startsWith('eoh_bind_') ? cfg.key : ''),
    updateServerUrl: (args['update-server'] || cfg.updateServerUrl || process.env.EOH_UPDATE_SERVER || '').replace(/\/+$/, ''),
    updateChannel: cfg.updateChannel || 'stable',
    updatePublicKeyPem: cfg.updatePublicKeyPem || process.env.EOH_UPDATE_PUBLIC_KEY_PEM || '',
    updateCheckHours: Number(cfg.updateCheckHours ?? 6),
    configPath: cfg.configPath || configPath,
  };
  return cfg;
}
function saveConfig(cfg) {
  fs.mkdirSync(path.dirname(cfg.configPath), { recursive: true });
  const { configPath, _daemon, ...persist } = cfg;
  fs.writeFileSync(configPath, JSON.stringify(persist, null, 2), { mode: 0o600 });
  try { fs.chmodSync(configPath, 0o600); } catch { /* windows */ }
}
function machineId() {
  try {
    if (process.platform === 'linux' && fs.existsSync('/etc/machine-id'))
      return fs.readFileSync('/etc/machine-id', 'utf8').trim();
    if (IS_MAC) {
      const r = spawnSync('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8' });
      const m = /IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(r.stdout || '');
      if (m) return m[1];
    }
    if (IS_WIN) {
      const r = spawnSync('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], { encoding: 'utf8' });
      const m = /MachineGuid\s+REG_SZ\s+(\S+)/.exec(r.stdout || '');
      if (m) return m[1];
    }
  } catch { /* fall through */ }
  return crypto.createHash('sha256').update(`${os.hostname()}|${os.platform()}|${os.arch()}`).digest('hex');
}
function defaultScanPaths() {
  // Whole-host by default (scheduled scans); pseudo-filesystems and the
  // agent's own vault are excluded in the walker.
  if (IS_WIN) return ['C:\\Users', 'C:\\ProgramData', 'C:\\Windows\\Temp'];
  if (IS_MAC) return ['/Users', '/Applications', '/Library', '/private/tmp'];
  return ['/home', '/root', '/tmp', '/var/tmp', '/opt', '/srv', '/usr/local'];
}
function stateFile(cfg, name) { return path.join(cfg.stateDir, name); }
function readJson(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}
function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(value, null, 2));
}
function log(...a) { console.log(`[eyeofhorus-agent ${new Date().toISOString()}]`, ...a); }

// ---------------------------------------------------------------------------
// Host facts / inventory (all measured on this host, nothing invented)
// ---------------------------------------------------------------------------
function primaryIp() {
  for (const ifaces of Object.values(os.networkInterfaces())) {
    for (const i of ifaces || []) {
      if (i.family === 'IPv4' && !i.internal) return i.address;
    }
  }
  return '127.0.0.1';
}
function osPretty() {
  try {
    if (process.platform === 'linux' && fs.existsSync('/etc/os-release')) {
      const m = /^PRETTY_NAME="?([^"\n]+)"?/m.exec(fs.readFileSync('/etc/os-release', 'utf8'));
      if (m) return `${m[1]} (${os.arch()})`;
    }
    if (IS_MAC) {
      const r = spawnSync('sw_vers', ['-productVersion'], { encoding: 'utf8' });
      return `macOS ${(r.stdout || '').trim()} (${os.arch()})`;
    }
    if (IS_WIN) {
      const r = spawnSync('powershell', ['-NoProfile', '-Command',
        '(Get-CimInstance Win32_OperatingSystem).Caption + " (Build " + (Get-CimInstance Win32_OperatingSystem).BuildNumber + ")"'],
        { encoding: 'utf8', timeout: 15000 });
      if ((r.stdout || '').trim()) return r.stdout.trim();
    }
  } catch { /* fall through */ }
  return `${os.type()} ${os.release()} (${os.arch()})`;
}
function run(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: opts.timeout || 60000, maxBuffer: 32 * 1024 * 1024, windowsHide: true },
      (err, stdout, stderr) => resolve({
        code: err && typeof err.code === 'number' ? err.code : err ? 1 : 0,
        stdout: String(stdout || ''), stderr: String(stderr || ''),
        error: err ? String(err.message || err) : '',
      }));
  });
}
function which(bin) {
  const r = spawnSync(IS_WIN ? 'where' : 'which', [bin], { encoding: 'utf8' });
  const p = (r.stdout || '').split(/\r?\n/)[0].trim();
  return r.status === 0 && p ? p : '';
}
async function collectProcesses(limit = 500) {
  const rows = [];
  if (IS_WIN) {
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress'],
      { timeout: 30000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const p of Array.isArray(parsed) ? parsed : [parsed])
        rows.push({ pid: p.ProcessId, name: p.Name || '', path: p.ExecutablePath || '', cmdline: p.CommandLine || '' });
    } catch { /* honest empty */ }
  } else {
    const r = await run('ps', ['-eo', 'pid=,user=,comm=,args='], { timeout: 30000 });
    for (const line of r.stdout.split('\n')) {
      const m = /^\s*(\d+)\s+(\S+)\s+(\S+)\s*(.*)$/.exec(line);
      if (m) rows.push({ pid: Number(m[1]), user: m[2], name: path.basename(m[3]), path: m[3], cmdline: m[4] || m[3] });
      if (rows.length >= limit) break;
    }
  }
  return rows.slice(0, limit);
}
async function collectPackages(limit = 2000) {
  const pkgs = [];
  const push = (name, version) => { if (name && pkgs.length < limit) pkgs.push({ name, version: version || '' }); };
  if (process.platform === 'linux') {
    if (which('dpkg-query')) {
      const r = await run('dpkg-query', ['-W', '-f=${Package}\t${Version}\n'], { timeout: 60000 });
      for (const l of r.stdout.split('\n')) { const [n, v] = l.split('\t'); push(n?.trim(), v?.trim()); }
    } else if (which('rpm')) {
      const r = await run('rpm', ['-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\n'], { timeout: 60000 });
      for (const l of r.stdout.split('\n')) { const [n, v] = l.split('\t'); push(n?.trim(), v?.trim()); }
    } else if (which('apk')) {
      const r = await run('apk', ['info', '-v'], { timeout: 60000 });
      for (const l of r.stdout.split('\n')) { const m = /^(.+)-([0-9][^-]*-r\d+)$/.exec(l.trim()); if (m) push(m[1], m[2]); }
    }
  } else if (IS_MAC && which('brew')) {
    const r = await run('brew', ['list', '--versions'], { timeout: 60000 });
    for (const l of r.stdout.split('\n')) { const [n, v] = l.trim().split(/\s+/); push(n, v); }
  } else if (IS_WIN) {
    const r = await run('powershell', ['-NoProfile', '-Command',
      "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*,HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion | ConvertTo-Json -Compress"],
      { timeout: 60000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const p of Array.isArray(parsed) ? parsed : [parsed]) push(p.DisplayName, p.DisplayVersion);
    } catch { /* honest empty */ }
  }
  return pkgs;
}
async function collectServices(limit = 500) {
  const rows = [];
  if (process.platform === 'linux' && which('systemctl')) {
    const r = await run('systemctl', ['list-units', '--type=service', '--all', '--no-legend', '--plain'], { timeout: 30000 });
    for (const l of r.stdout.split('\n')) {
      const m = /^(\S+\.service)\s+\S+\s+(\S+)\s+(\S+)\s+(.*)$/.exec(l.trim());
      if (m) rows.push({ name: m[1], active: m[2], sub: m[3], description: m[4] });
      if (rows.length >= limit) break;
    }
  } else if (IS_MAC && which('launchctl')) {
    const r = await run('launchctl', ['list'], { timeout: 30000 });
    for (const l of r.stdout.split('\n').slice(1)) {
      const [pid, , name] = l.trim().split(/\s+/);
      if (name) rows.push({ name, pid: pid === '-' ? null : Number(pid) });
      if (rows.length >= limit) break;
    }
  } else if (IS_WIN) {
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-Service | Select-Object Name,Status,DisplayName | ConvertTo-Json -Compress'], { timeout: 30000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const s of Array.isArray(parsed) ? parsed : [parsed])
        rows.push({ name: s.Name, status: String(s.Status), description: s.DisplayName || '' });
    } catch { /* honest empty */ }
  }
  return rows.slice(0, limit);
}
async function collectListeningPorts(limit = 500) {
  const rows = [];
  if (!IS_WIN && which('ss')) {
    const r = await run('ss', ['-tulnp'], { timeout: 30000 });
    for (const l of r.stdout.split('\n').slice(1)) {
      const parts = l.trim().split(/\s+/);
      if (parts.length >= 5) rows.push({ protocol: parts[0], state: parts[1], local: parts[4], process: (parts[6] || '').slice(0, 120) });
      if (rows.length >= limit) break;
    }
  } else if (IS_WIN) {
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | ConvertTo-Json -Compress'],
      { timeout: 30000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const c of Array.isArray(parsed) ? parsed : [parsed])
        rows.push({ protocol: 'tcp', state: 'LISTEN', local: `${c.LocalAddress}:${c.LocalPort}`, pid: c.OwningProcess });
    } catch { /* honest empty */ }
  }
  return rows.slice(0, limit);
}
async function collectInventory() {
  const cpus = os.cpus();
  const network = [];
  for (const [name, ifaces] of Object.entries(os.networkInterfaces())) {
    for (const i of ifaces || []) {
      if (i.family === 'IPv4')
        network.push({ interface: name, type: i.internal ? 'loopback' : 'ethernet', address: i.address, mac: i.mac, gateway: '' });
    }
  }
  const [packages, processes] = await Promise.all([collectPackages(), collectProcesses()]);
  return {
    hardware: [
      { type: 'CPU', name: cpus[0]?.model || '', cores: String(cpus.length), threads: String(cpus.length), total: `${cpus.length} Cores`, used: '' },
      { type: 'RAM', name: '', cores: '', threads: '', total: `${(os.totalmem() / 1073741824).toFixed(1)} GB`, used: `${(((os.totalmem() - os.freemem()) / os.totalmem()) * 100).toFixed(0)}%` },
    ],
    network, packages, processes,
    collectedAt: new Date().toISOString(),
  };
}
function telemetry(cfg) {
  const sig = signatureStatus(cfg);
  const lastScan = readJson(stateFile(cfg, 'last-scan.json'), null);
  const vault = readJson(stateFile(cfg, 'quarantine.json'), []);
  return {
    version: AGENT_VERSION,
    hostname: os.hostname(),
    ip: primaryIp(),
    os: osPretty(),
    uptimeSec: Math.round(os.uptime()),
    loadAvg: os.loadavg().map((n) => Number(n.toFixed(2))),
    memUsedPct: Number((((os.totalmem() - os.freemem()) / os.totalmem()) * 100).toFixed(1)),
    signatures: sig,
    protection: {
      clamav: sig.clamav.installed ? 'installed' : 'not-installed',
      hashIoc: sig.hashIoc.count > 0 ? 'active' : 'no-signatures',
      yara: sig.yara.installed ? 'installed' : 'not-installed',
      tamperLock: 'enabled',
      isolated: !!readJson(stateFile(cfg, 'isolation.json'), null)?.active,
    },
    lastScan: lastScan ? { finishedAt: lastScan.finishedAt, detections: lastScan.detections?.length ?? 0, filesScanned: lastScan.filesScanned } : null,
    quarantineCount: Array.isArray(vault) ? vault.length : 0,
    update: (() => { const u = readJson(stateFile(cfg, 'update.json'), null);
      return { version: AGENT_VERSION, channel: cfg.updateChannel,
        updateServerConfigured: !!cfg.updateServerUrl,
        lastCheckAt: u?.lastCheckAt || null, state: u?.state || 'never-checked',
        toVersion: u?.toVersion || null, detail: u?.detail || '' }; })(),
  };
}

// ---------------------------------------------------------------------------
// Console API client
// ---------------------------------------------------------------------------
async function api(cfg, method, urlPath, body) {
  const res = await fetch(`${cfg.server}${urlPath}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'x-agent-key': cfg.key },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(30000),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* keep text */ }
  if (!res.ok) throw new Error(`HTTP ${res.status} ${urlPath}: ${(json?.error || text || '').slice(0, 300)}`);
  return json;
}
async function enroll(cfg) {
  const inv = await collectInventory().catch(() => null);
  const res = await api(cfg, 'POST', '/api/agents/enroll', {
    name: os.hostname(), hostname: os.hostname(), ip: primaryIp(), os: osPretty(),
    key: cfg.key, version: AGENT_VERSION, machineId: cfg.machineId,
    instanceId: cfg.instanceId || undefined,
    bindingToken: cfg.bindingToken || undefined,
    hardware: { cpuName: os.cpus()[0]?.model || '', cores: String(os.cpus().length), ram: `${(os.totalmem() / 1073741824).toFixed(1)} GB` },
    packages: inv?.packages || [], processes: inv?.processes || [],
    telemetry: telemetry(cfg),
  });
  cfg.agentId = res.agentId || res.agent?.id || cfg.agentId;
  if (res.instanceId) cfg.instanceId = res.instanceId;
  if (res.agentKey) cfg.key = res.agentKey; // per-agent key minted from shared/binding key
  applyUpdateDirective(cfg, res.updateDirective);
  saveConfig(cfg);
  log(`enrolled as agent ${cfg.agentId} (${os.hostname()})`);
  return res;
}

// ---------------------------------------------------------------------------
// AV scanner: ClamAV + hash IOCs + YARA + built-in EICAR signature
// ---------------------------------------------------------------------------
const EICAR_SHA256 = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
const YARA_RULE_URLS = [
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_anomalies_keyword_combos.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_mal_grandcrab.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/apt_agent_btz.yar',
];
function sigDir(cfg) { return path.join(cfg.stateDir, 'signatures'); }
function clamavDbDirs(cfg) {
  const dirs = [path.join(sigDir(cfg), 'clamav')];
  if (!IS_WIN) dirs.push('/var/lib/clamav');
  if (IS_MAC) dirs.push('/opt/homebrew/var/lib/clamav', '/usr/local/var/lib/clamav');
  return dirs;
}
function clamavDbInfo(cfg) {
  for (const dir of clamavDbDirs(cfg)) {
    try {
      const files = fs.readdirSync(dir).filter((f) => /\.(cvd|cld)$/.test(f));
      if (!files.length) continue;
      let newest = 0; const versions = {};
      for (const f of files) {
        const st = fs.statSync(path.join(dir, f));
        newest = Math.max(newest, st.mtimeMs);
        // CVD header: ClamAV-VDB:<date>:<version>:<sigs>:...
        try {
          const fd = fs.openSync(path.join(dir, f), 'r');
          const buf = Buffer.alloc(200); fs.readSync(fd, buf, 0, 200, 0); fs.closeSync(fd);
          const parts = buf.toString('latin1').split(':');
          if (parts[0] === 'ClamAV-VDB') versions[f] = { date: parts[1], version: parts[2], signatures: Number(parts[3]) || null };
        } catch { /* cld has no header */ }
      }
      return { dir, files, versions, updatedAt: new Date(newest).toISOString() };
    } catch { /* next */ }
  }
  return null;
}
function signatureStatus(cfg) {
  const clamscan = which('clamscan') || which('clamdscan');
  const freshclam = which('freshclam');
  let clamavVersion = '';
  if (clamscan) {
    const r = spawnSync(clamscan, ['--version'], { encoding: 'utf8', timeout: 10000 });
    clamavVersion = (r.stdout || '').trim().split('\n')[0] || '';
  }
  const db = clamavDbInfo(cfg);
  const hashDb = readJson(path.join(sigDir(cfg), 'hash-iocs.json'), null);
  const yaraBin = which('yara');
  let yaraRules = 0;
  try { yaraRules = fs.readdirSync(path.join(sigDir(cfg), 'yara')).filter((f) => f.endsWith('.yar')).length; } catch { /* none */ }
  const bundledYara = fs.existsSync(path.join(path.dirname(SELF), 'yara', 'eyeofhorus.yar')) ? 1 : 0;
  const updatedCandidates = [db?.updatedAt, hashDb?.updatedAt].filter(Boolean).sort();
  const updatedAt = updatedCandidates.length ? updatedCandidates[updatedCandidates.length - 1] : null;
  const staleAfterMs = 48 * 3600 * 1000;
  return {
    clamav: {
      installed: !!clamscan, binary: clamscan || null, version: clamavVersion || null,
      freshclamInstalled: !!freshclam,
      dbDir: db?.dir || null, dbFiles: db?.files || [], dbVersions: db?.versions || {},
      dbUpdatedAt: db?.updatedAt || null,
    },
    hashIoc: {
      count: hashDb ? Object.keys(hashDb.hashes || {}).length : 0,
      updatedAt: hashDb?.updatedAt || null,
      source: hashDb?.source || null,
      lastError: hashDb?.lastError || null,
    },
    yara: { installed: !!yaraBin, binary: yaraBin || null, ruleFiles: yaraRules + bundledYara },
    updatedAt,
    stale: !updatedAt || (Date.now() - Date.parse(updatedAt) > staleAfterMs),
  };
}
async function updateSignatures(cfg) {
  const dir = sigDir(cfg);
  fs.mkdirSync(path.join(dir, 'clamav'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'yara'), { recursive: true });
  const results = { clamav: null, hashIoc: null, yara: null };

  // 1) ClamAV signatures via freshclam (official database.clamav.net feed).
  const freshclam = which('freshclam');
  if (freshclam) {
    // Root + system ClamAV: use the system database dir (clamav-owned);
    // otherwise the agent-local signatures dir.
    const systemDb = (!IS_WIN && process.getuid?.() === 0 && fs.existsSync('/var/lib/clamav'))
      ? '/var/lib/clamav' : null;
    const clamavDir = systemDb || path.join(dir, 'clamav');
    const confPath = path.join(dir, 'freshclam.conf');
    const confLines = [
      `DatabaseDirectory ${clamavDir}`,
      'DatabaseMirror database.clamav.net',
      'Checks 1',
    ];
    const proxy = process.env.HTTPS_PROXY || process.env.https_proxy || process.env.HTTP_PROXY || process.env.http_proxy;
    if (proxy) {
      try {
        const u = new URL(proxy);
        confLines.push(`HTTPProxyServer ${u.hostname}`, `HTTPProxyPort ${u.port || 3128}`);
        if (u.username) confLines.push(`HTTPProxyUsername ${decodeURIComponent(u.username)}`);
        if (u.password) confLines.push(`HTTPProxyPassword ${decodeURIComponent(u.password)}`);
      } catch { /* ignore malformed proxy env */ }
    }
    fs.writeFileSync(confPath, confLines.join('\n') + '\n', { mode: 0o600 });
    try { fs.chmodSync(confPath, 0o600); } catch { /* freshclam requires <=0700 with a proxy password */ }
    // freshclam drops privileges to the clamav user when run as root; it
    // must be able to read the config and write the database directory.
    try {
      const idOut = spawnSync('id', ['-u', 'clamav'], { encoding: 'utf8' });
      const gidOut = spawnSync('id', ['-g', 'clamav'], { encoding: 'utf8' });
      const uid = Number((idOut.stdout || '').trim());
      const gid = Number((gidOut.stdout || '').trim());
      if (Number.isInteger(uid) && uid > 0) {
        fs.chownSync(clamavDir, uid, gid);
        fs.chownSync(confPath, uid, gid);
        fs.chmodSync(clamavDir, 0o750);
        // Ancestor dirs must be traversable by the clamav user (711: no listing).
        let ancestor = path.dirname(confPath);
        while (ancestor && ancestor !== path.dirname(ancestor)) {
          try { const mode = fs.statSync(ancestor).mode; if (!(mode & 0o001)) fs.chmodSync(ancestor, 0o711); } catch { break; }
          ancestor = path.dirname(ancestor);
        }
      }
    } catch { /* non-root or no clamav user: freshclam runs as this user */ }
    const r = await run(freshclam, [`--config-file=${confPath}`], { timeout: 15 * 60 * 1000 });
    results.clamav = {
      ok: r.code === 0 || /is up to date|updated/i.test(r.stdout),
      exitCode: r.code,
      output: (r.stdout + r.stderr).trim().split('\n').slice(-8).join('\n'),
    };
  } else {
    results.clamav = { ok: false, error: 'freshclam not installed; install ClamAV (see docs/AGENT.md) for signature updates' };
  }

  // 2) Hash IOCs from abuse.ch MalwareBazaar. Since Oct 2026 abuse.ch
  // exports require a free Auth-Key (https://auth.abuse.ch/); without one
  // this records the honest not-configured state instead of pretending.
  const hashPath = path.join(dir, 'hash-iocs.json');
  const prev = readJson(hashPath, { hashes: {} });
  try {
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (cfg.abuseChAuthKey) headers['Auth-Key'] = cfg.abuseChAuthKey;
    const res = await fetch('https://mb-api.abuse.ch/api/v1/', {
      method: 'POST', headers,
      body: 'query=get_recent&selector=time',
      signal: AbortSignal.timeout(60000),
    });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { /* 410 text */ }
    if (res.ok && json && Array.isArray(json.data)) {
      const hashes = { ...(prev.hashes || {}) };
      for (const item of json.data) {
        if (item.sha256_hash) hashes[String(item.sha256_hash).toLowerCase()] = item.signature || item.file_name || 'MalwareBazaar';
      }
      writeJson(hashPath, { updatedAt: new Date().toISOString(), source: 'abuse.ch MalwareBazaar (get_recent)', hashes });
      results.hashIoc = { ok: true, added: json.data.length, total: Object.keys(hashes).length };
    } else {
      const error = cfg.abuseChAuthKey
        ? `MalwareBazaar HTTP ${res.status}: ${text.slice(0, 200)}`
        : 'MalwareBazaar requires a free abuse.ch Auth-Key (ABUSE_CH_AUTH_KEY); hash IOC feed not configured';
      writeJson(hashPath, { ...prev, lastError: error, lastAttemptAt: new Date().toISOString() });
      results.hashIoc = { ok: false, error };
    }
  } catch (e) {
    results.hashIoc = { ok: false, error: `MalwareBazaar fetch failed: ${e.message}` };
  }

  // 3) YARA rules from Neo23x0/signature-base (real public ruleset).
  let yaraOk = 0; const yaraErrors = [];
  for (const url of YARA_RULE_URLS) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(30000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      if (!/rule\s+\w+/.test(text)) throw new Error('no rules in response');
      fs.writeFileSync(path.join(dir, 'yara', path.basename(new URL(url).pathname)), text);
      yaraOk++;
    } catch (e) { yaraErrors.push(`${path.basename(url)}: ${e.message}`); }
  }
  results.yara = { ok: yaraOk > 0, downloaded: yaraOk, errors: yaraErrors };
  results.signatures = signatureStatus(cfg);
  return results;
}
function hashFile(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const s = fs.createReadStream(file);
    s.on('data', (d) => h.update(d));
    s.on('end', () => resolve(h.digest('hex')));
    s.on('error', reject);
  });
}
const SCAN_SKIP_DIRS = new Set(['proc', 'sys', 'dev', 'run', 'node_modules', '.git']);
async function walkFiles(roots, cfg, maxFiles) {
  const files = []; let truncated = false;
  const vault = path.join(cfg.stateDir, 'quarantine-vault');
  const stack = [...roots];
  while (stack.length) {
    const p = stack.pop();
    let st;
    try { st = fs.lstatSync(p); } catch { continue; }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      const base = path.basename(p);
      if (SCAN_SKIP_DIRS.has(base) && p !== '/') continue;
      if (p.startsWith(vault) || p.startsWith(sigDir(cfg))) continue;
      let entries = [];
      try { entries = fs.readdirSync(p); } catch { continue; }
      for (const e of entries) stack.push(path.join(p, e));
    } else if (st.isFile()) {
      if (st.size > 512 * 1024 * 1024) continue; // documented cap
      files.push(p);
      if (files.length >= maxFiles) { truncated = true; break; }
    }
  }
  return { files, truncated };
}

// Static file features for the console neural engine, in the exact
// FILE_FEATURES order of server/neural/features.ts. Measured from real
// bytes; only the feature vector leaves the host, never file content.
// Detections carry features (malicious training samples) and each scan
// reports a capped sample of clean files (known-good training samples).
const NEURAL_SUSPICIOUS = ['virtualalloc','writeprocessmemory','createremotethread','shellcode','mimikatz','sekurlsa','lsass','ransom','bitcoin','wallet.dat','vssadmin','shadow copy','bcdedit','powershell -enc','encodedcommand','frombase64string','downloadstring','invoke-expression','iex(','wscript.shell','cmd.exe /c','reg add','schtasks /create','cryptencrypt','aesencrypt','keylogger','getasynckeystate','socket','connect(','reverse shell','bind shell','cobalt','meterpreter','beacon','c2','exfiltrat','credential dump'];
function neuralEntropy(buf) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let h = 0;
  for (const c of counts) if (c) { const p = c / buf.length; h -= p * Math.log2(p); }
  return h;
}
function neuralFileFeatures(file) {
  try {
    const st = fs.statSync(file);
    if (!st.isFile() || st.size > 8 * 1024 * 1024) return null;
    const buf = fs.readFileSync(file);
    const filename = path.basename(file);
    const size = buf.length;
    const entropy = neuralEntropy(buf);
    const chunkEntropies = [];
    for (let i = 0; i < size; i += 4096)
      chunkEntropies.push(neuralEntropy(buf.subarray(i, Math.min(size, i + 4096))));
    const maxChunkEntropy = chunkEntropies.length ? Math.max(...chunkEntropies) : 0;
    const meanChunk = chunkEntropies.reduce((a, b) => a + b, 0) / (chunkEntropies.length || 1);
    const entropyStd = Math.sqrt(chunkEntropies.reduce((a, b) => a + (b - meanChunk) ** 2, 0) / (chunkEntropies.length || 1));
    let printable = 0, zeros = 0, high = 0;
    for (const b of buf) {
      if (b === 0) zeros++;
      if (b >= 0x80) high++;
      if ((b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13) printable++;
    }
    const text = buf.toString('latin1');
    const strings = text.match(/[\x20-\x7e]{4,}/g) || [];
    const wide = (text.match(/(?:[\x20-\x7e]\x00){4,}/g) || []).map((x) => x.replace(/\x00/g, ''));
    const allStrings = [...strings, ...wide];
    const lowerText = `${text}\n${wide.join('\n')}`.toLowerCase();
    const suspiciousHits = NEURAL_SUSPICIOUS.filter((x) => lowerText.includes(x)).length;
    const urlCount = (lowerText.match(/https?:\/\/[^\s"'<>]+/g) || []).length;
    const ipCount = (lowerText.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).length;
    const base64Bytes = (text.match(/[A-Za-z0-9+/]{120,}={0,2}/g) || []).reduce((a, x) => a + x.length, 0);
    const isPE = size > 0x40 && buf[0] === 0x4d && buf[1] === 0x5a;
    let peSections = 0, peMaxSectionEntropy = 0, peExecutableSections = 0, overlayRatio = 0;
    let fileType = 'unknown';
    if (isPE) {
      fileType = 'pe';
      try {
        const peOff = buf.readUInt32LE(0x3c);
        if (peOff + 24 <= size && buf.toString('latin1', peOff, peOff + 4) === 'PE\0\0') {
          peSections = buf.readUInt16LE(peOff + 6);
          const optSize = buf.readUInt16LE(peOff + 20);
          const secTable = peOff + 24 + optSize;
          let lastEnd = 0;
          for (let i = 0; i < Math.min(peSections, 32); i++) {
            const off = secTable + i * 40;
            if (off + 40 > size) break;
            const rawSize = buf.readUInt32LE(off + 16);
            const rawPtr = buf.readUInt32LE(off + 20);
            if (buf.readUInt32LE(off + 36) & 0x20000000) peExecutableSections++;
            if (rawPtr < size && rawSize > 0) {
              peMaxSectionEntropy = Math.max(peMaxSectionEntropy,
                neuralEntropy(buf.subarray(rawPtr, Math.min(size, rawPtr + rawSize))));
              lastEnd = Math.max(lastEnd, rawPtr + rawSize);
            }
          }
          if (lastEnd > 0 && lastEnd < size) overlayRatio = (size - lastEnd) / size;
        }
      } catch { /* malformed PE: measured defaults stand */ }
    }
    const isELF = size > 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46;
    if (isELF) fileType = 'elf';
    const head = text.slice(0, 512);
    const isScript = /^#!/.test(head) || /<\?php|<script|function\s+\w+\s*\(|powershell|import\s+\w+/i.test(head)
      || /\.(ps1|bat|cmd|vbs|js|sh|py|pl|rb)$/i.test(filename);
    if (fileType === 'unknown' && isScript) fileType = 'script';
    if (fileType === 'unknown' && printable / Math.max(1, size) > 0.95) fileType = 'text';
    const importStrings = ['kernel32','ntdll','ws2_32','wininet','advapi32','user32','shell32']
      .filter((x) => lowerText.includes(x)).length;
    const packedIndicators = (entropy > 7.2 ? 1 : 0) + (peMaxSectionEntropy > 7.5 ? 1 : 0)
      + (/upx|aspack|themida|vmprotect|packed/i.test(lowerText) ? 1 : 0) + (overlayRatio > 0.3 ? 1 : 0);
    const extensionMismatch =
      (/\.(txt|md|pdf|docx?|xlsx?|pptx?|csv|json|xml|log|png|jpe?g|gif)$/i.test(filename) && (isPE || isELF))
      || (/\.(exe|dll|sys|scr|com|bat|cmd|ps1|vbs|js|jar|msi|elf|so|dylib)$/i.test(filename) && fileType === 'text') ? 1 : 0;
    // knownBadHash is set server-side from reputation; agent reports 0.
    return [
      Math.log10(size + 1), entropy, maxChunkEntropy, entropyStd,
      printable / Math.max(1, size), zeros / Math.max(1, size), high / Math.max(1, size),
      allStrings.length / Math.max(1, size / 1024),
      allStrings.length ? allStrings.reduce((a, x) => a + x.length, 0) / allStrings.length : 0,
      suspiciousHits / NEURAL_SUSPICIOUS.length,
      Math.min(urlCount, 50), Math.min(ipCount, 50),
      isPE ? 1 : 0, isELF ? 1 : 0, isScript ? 1 : 0,
      peSections, peMaxSectionEntropy, peExecutableSections, importStrings,
      overlayRatio, extensionMismatch, packedIndicators,
      base64Bytes / Math.max(1, size), 0,
    ];
  } catch { return null; }
}

async function scanPaths(cfg, roots, opts = {}) {
  const startedAt = new Date().toISOString();
  const maxFiles = Number(opts.maxFiles || 200000);
  const { files, truncated } = await walkFiles(roots, cfg, maxFiles);
  const detections = [];
  const enginesUsed = [];
  const errors = [];

  // Hash IOC + built-in EICAR signature.
  const hashDb = readJson(path.join(sigDir(cfg), 'hash-iocs.json'), { hashes: {} });
  const iocHashes = hashDb.hashes || {};
  enginesUsed.push('hash-ioc');
  for (const file of files) {
    let sha;
    try { sha = await hashFile(file); } catch { continue; }
    if (sha === EICAR_SHA256) {
      detections.push({ path: file, sha256: sha, signature: 'EICAR-Test-File', engine: 'built-in', severity: 'high' });
    } else if (iocHashes[sha]) {
      detections.push({ path: file, sha256: sha, signature: String(iocHashes[sha]), engine: 'hash-ioc (MalwareBazaar)', severity: 'critical' });
    }
  }

  // ClamAV.
  const clamscan = which('clamscan');
  const db = clamavDbInfo(cfg);
  if (clamscan && db) {
    enginesUsed.push('clamav');
    for (const root of roots) {
      const r = await run(clamscan, ['--infected', '--no-summary', '-r', `--database=${db.dir}`, root],
        { timeout: Number(opts.timeoutMs || 30 * 60 * 1000) });
      for (const line of r.stdout.split('\n')) {
        const m = /^(.+):\s+(.+)\s+FOUND\s*$/.exec(line.trim());
        if (m && !detections.some((d) => d.path === m[1] && d.engine === 'clamav')) {
          let sha = '';
          try { sha = await hashFile(m[1]); } catch { /* gone */ }
          detections.push({ path: m[1], sha256: sha, signature: m[2], engine: 'clamav', severity: 'critical' });
        }
      }
      if (r.code > 1) errors.push(`clamscan ${root}: exit ${r.code} ${(r.stderr || '').trim().split('\n').slice(-2).join(' ')}`);
    }
  } else if (clamscan && !db) {
    errors.push('ClamAV installed but no signature database found; run update-signatures (freshclam)');
  } else {
    errors.push('ClamAV not installed on this host; hash/YARA engines only');
  }

  // YARA (bundled + downloaded rules) when the binary exists.
  const yaraBin = which('yara');
  if (yaraBin) {
    const ruleFiles = [];
    const bundled = path.join(path.dirname(SELF), 'yara', 'eyeofhorus.yar');
    if (fs.existsSync(bundled)) ruleFiles.push(bundled);
    try {
      for (const f of fs.readdirSync(path.join(sigDir(cfg), 'yara')))
        if (f.endsWith('.yar')) ruleFiles.push(path.join(sigDir(cfg), 'yara', f));
    } catch { /* none */ }
    if (ruleFiles.length) {
      enginesUsed.push('yara');
      for (const root of roots) {
        const r = await run(yaraBin, ['-r', ...ruleFiles, root], { timeout: Number(opts.timeoutMs || 30 * 60 * 1000) });
        for (const line of r.stdout.split('\n')) {
          const m = /^(\S+)\s+(.+)$/.exec(line.trim());
          if (m && fs.existsSync(m[2]) && !detections.some((d) => d.path === m[2] && d.signature === m[1])) {
            let sha = '';
            try { sha = await hashFile(m[2]); } catch { /* gone */ }
            detections.push({ path: m[2], sha256: sha, signature: m[1], engine: 'yara', severity: 'high' });
          }
        }
        if (r.code !== 0 && r.stderr.trim()) errors.push(`yara ${root}: ${r.stderr.trim().split('\n')[0]}`);
      }
    }
  }

  for (const d of detections) {
    const features = neuralFileFeatures(d.path);
    if (features) d.features = features;
  }
  // Known-good training sample: deterministic stride over clean files,
  // capped at 20, features + hash + basename only (no content, no paths).
  const detectedPaths = new Set(detections.map((d) => d.path));
  const clean = files.filter((f) => !detectedPaths.has(f));
  const knownGoodSamples = [];
  const stride = Math.max(1, Math.floor(clean.length / 20));
  for (let i = 0; i < clean.length && knownGoodSamples.length < 20; i += stride) {
    try {
      if (fs.statSync(clean[i]).size > 2 * 1024 * 1024) continue;
      const features = neuralFileFeatures(clean[i]);
      if (!features) continue;
      knownGoodSamples.push({ sha256: await hashFile(clean[i]),
        name: path.basename(clean[i]), features });
    } catch { /* vanished mid-scan */ }
  }

  const result = {
    startedAt, finishedAt: new Date().toISOString(), roots,
    filesScanned: files.length, truncated, enginesUsed, errors,
    detections, knownGoodSamples, signatures: signatureStatus(cfg),
  };
  writeJson(stateFile(cfg, 'last-scan.json'), result);
  return result;
}

// ---------------------------------------------------------------------------
// Quarantine vault
// ---------------------------------------------------------------------------
function vaultList(cfg) { return readJson(stateFile(cfg, 'quarantine.json'), []); }
async function quarantineFile(cfg, filePath, reason = '') {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) throw new Error(`file not found: ${abs}`);
  const sha256 = await hashFile(abs);
  const id = `q-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const vaultDir = path.join(cfg.stateDir, 'quarantine-vault');
  fs.mkdirSync(vaultDir, { recursive: true });
  const vaultPath = path.join(vaultDir, `${id}.quarantined`);
  try { fs.renameSync(abs, vaultPath); }
  catch { fs.copyFileSync(abs, vaultPath); fs.unlinkSync(abs); }
  try { fs.chmodSync(vaultPath, 0o000); } catch { /* windows */ }
  const entry = { id, originalPath: abs, vaultPath, sha256, reason, quarantinedAt: new Date().toISOString() };
  const list = vaultList(cfg); list.unshift(entry);
  writeJson(stateFile(cfg, 'quarantine.json'), list);
  return entry;
}
function quarantineRestore(cfg, id) {
  const list = vaultList(cfg);
  const entry = list.find((e) => e.id === id);
  if (!entry) throw new Error(`quarantine entry not found: ${id}`);
  fs.mkdirSync(path.dirname(entry.originalPath), { recursive: true });
  try { fs.chmodSync(entry.vaultPath, 0o600); } catch { /* windows */ }
  try { fs.renameSync(entry.vaultPath, entry.originalPath); }
  catch { fs.copyFileSync(entry.vaultPath, entry.originalPath); fs.unlinkSync(entry.vaultPath); }
  writeJson(stateFile(cfg, 'quarantine.json'), list.filter((e) => e.id !== id));
  return { restored: entry.originalPath, id };
}
function quarantineDelete(cfg, id) {
  const list = vaultList(cfg);
  const entry = list.find((e) => e.id === id);
  if (!entry) throw new Error(`quarantine entry not found: ${id}`);
  try { fs.chmodSync(entry.vaultPath, 0o600); } catch { /* windows */ }
  fs.unlinkSync(entry.vaultPath);
  writeJson(stateFile(cfg, 'quarantine.json'), list.filter((e) => e.id !== id));
  return { deleted: entry.originalPath, id };
}

// ---------------------------------------------------------------------------
// Response actions
// ---------------------------------------------------------------------------
async function killProcess(target) {
  const pid = Number(target);
  if (Number.isInteger(pid) && pid > 1) {
    if (pid === process.pid) throw new Error('refusing to kill the agent itself');
    process.kill(pid, 'SIGTERM');
    return { killed: pid, signal: 'SIGTERM' };
  }
  const name = String(target || '');
  if (!name) throw new Error('pid or process name required');
  const procs = (await collectProcesses(1000)).filter((p) => p.name === name && p.pid !== process.pid);
  if (!procs.length) throw new Error(`no running process named ${name}`);
  for (const p of procs) { try { process.kill(p.pid, 'SIGTERM'); } catch { /* raced exit */ } }
  return { killed: procs.map((p) => p.pid), name, signal: 'SIGTERM' };
}
async function flushDns() {
  const attempts = IS_WIN
    ? [['ipconfig', ['/flushdns']]]
    : IS_MAC
      ? [['dscacheutil', ['-flushcache']], ['killall', ['-HUP', 'mDNSResponder']]]
      : [['resolvectl', ['flush-caches']], ['systemd-resolve', ['--flush-caches']], ['nscd', ['-i', 'hosts']]];
  const errors = [];
  for (const [cmd, args] of attempts) {
    if (!which(cmd)) { errors.push(`${cmd} not installed`); continue; }
    const r = await run(cmd, args, { timeout: 15000 });
    if (r.code === 0) return { flushed: true, via: cmd };
    errors.push(`${cmd}: exit ${r.code} ${(r.stderr || r.error).trim().slice(0, 160)}`);
  }
  throw new Error(`DNS flush failed: ${errors.join('; ')}`);
}
function consoleEndpoint(cfg) {
  try {
    const u = new URL(cfg.server);
    return { host: u.hostname, port: Number(u.port || (u.protocol === 'https:' ? 443 : 80)) };
  } catch { return { host: '127.0.0.1', port: 3000 }; }
}
// Host isolation: default-drop everything except loopback, established
// traffic, and the console endpoint (so the command channel stays up and
// the operator can release isolation). Honest failure when the host does
// not permit firewall changes (non-root, restricted container, ...).
async function isolateHost(cfg, isolate) {
  const statePath = stateFile(cfg, 'isolation.json');
  const { host, port } = consoleEndpoint(cfg);
  if (process.platform === 'linux') {
    if (which('nft')) {
      if (isolate) {
        const rules = [
          'table inet eyeofhorus',
          'flush table inet eyeofhorus',
          'add chain inet eyeofhorus input { type filter hook input priority 0; policy drop; }',
          'add chain inet eyeofhorus output { type filter hook output priority 0; policy drop; }',
          'add rule inet eyeofhorus input iif lo accept',
          'add rule inet eyeofhorus output oif lo accept',
          'add rule inet eyeofhorus input ct state established,related accept',
          'add rule inet eyeofhorus output ct state established,related accept',
        ];
        if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && host !== '127.0.0.1') {
          rules.push(`add rule inet eyeofhorus output ip daddr ${host} tcp dport ${port} accept`);
          rules.push(`add rule inet eyeofhorus input ip saddr ${host} tcp sport ${port} accept`);
        }
        for (const rule of rules) {
          const r = await run('nft', rule.split(' '), { timeout: 15000 });
          if (r.code !== 0) {
            await run('nft', ['delete', 'table', 'inet', 'eyeofhorus'], { timeout: 15000 }).catch(() => {});
            throw new Error(`nftables isolation failed (${rule}): ${(r.stderr || r.error).trim().slice(0, 200)}`);
          }
        }
        writeJson(statePath, { active: true, via: 'nftables', since: new Date().toISOString(), console: `${host}:${port}` });
        return { isolated: true, via: 'nftables', consoleAllowed: `${host}:${port}` };
      }
      const r = await run('nft', ['delete', 'table', 'inet', 'eyeofhorus'], { timeout: 15000 });
      if (r.code !== 0 && !/No such file/i.test(r.stderr))
        throw new Error(`nftables release failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
      writeJson(statePath, { active: false, via: 'nftables', releasedAt: new Date().toISOString() });
      return { isolated: false, via: 'nftables' };
    }
    throw new Error('nftables (nft) not installed; cannot isolate host');
  }
  if (IS_WIN) {
    if (isolate) {
      const cmds = [
        ['netsh', ['advfirewall', 'firewall', 'add', 'rule', 'name=EyeOfHorus-Isolation-Allow-Console', 'dir=out', 'action=allow', `remoteip=${host}`, `remoteport=${port}`, 'protocol=TCP']],
        ['netsh', ['advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,blockoutbound']],
      ];
      for (const [c, a] of cmds) {
        const r = await run(c, a, { timeout: 30000 });
        if (r.code !== 0) throw new Error(`Windows Firewall isolation failed: ${(r.stdout + r.stderr).trim().slice(0, 200)}`);
      }
      writeJson(statePath, { active: true, via: 'windows-firewall', since: new Date().toISOString() });
      return { isolated: true, via: 'windows-firewall', consoleAllowed: `${host}:${port}` };
    }
    await run('netsh', ['advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,allowoutbound'], { timeout: 30000 });
    await run('netsh', ['advfirewall', 'firewall', 'delete', 'rule', 'name=EyeOfHorus-Isolation-Allow-Console'], { timeout: 30000 });
    writeJson(statePath, { active: false, via: 'windows-firewall', releasedAt: new Date().toISOString() });
    return { isolated: false, via: 'windows-firewall' };
  }
  if (IS_MAC) {
    const anchor = '/etc/pf.anchors/eyeofhorus';
    if (isolate) {
      const rules = [
        'pass quick on lo0 all',
        /^\d+\.\d+\.\d+\.\d+$/.test(host) ? `pass out quick proto tcp to ${host} port ${port}` : '',
        'block drop all',
      ].filter(Boolean).join('\n') + '\n';
      try { fs.writeFileSync(anchor, rules); }
      catch (e) { throw new Error(`pf isolation failed writing anchor (needs root): ${e.message}`); }
      const r = await run('pfctl', ['-a', 'eyeofhorus', '-f', anchor], { timeout: 15000 });
      if (r.code !== 0) throw new Error(`pfctl isolation failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
      await run('pfctl', ['-e'], { timeout: 15000 });
      writeJson(statePath, { active: true, via: 'pf', since: new Date().toISOString() });
      return { isolated: true, via: 'pf', consoleAllowed: `${host}:${port}` };
    }
    const r = await run('pfctl', ['-a', 'eyeofhorus', '-F', 'all'], { timeout: 15000 });
    if (r.code !== 0) throw new Error(`pf release failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
    writeJson(statePath, { active: false, via: 'pf', releasedAt: new Date().toISOString() });
    return { isolated: false, via: 'pf' };
  }
  throw new Error(`host isolation not supported on ${process.platform}`);
}
async function blockIp(cfg, ip) {
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(String(ip)) && !/^[0-9a-fA-F:]+$/.test(String(ip)))
    throw new Error(`invalid IP address: ${ip}`);
  if (process.platform === 'linux') {
    if (!which('nft')) throw new Error('nftables (nft) not installed; IP not blocked on endpoint');
    const fam = String(ip).includes(':') ? 'ip6' : 'ip';
    const setup = [
      ['add', 'table', 'inet', 'eyeofhorus_block'],
      ['add', 'chain', 'inet', 'eyeofhorus_block', 'output', '{', 'type', 'filter', 'hook', 'output', 'priority', '0;', 'policy', 'accept;', '}'],
      ['add', 'chain', 'inet', 'eyeofhorus_block', 'input', '{', 'type', 'filter', 'hook', 'input', 'priority', '0;', 'policy', 'accept;', '}'],
    ];
    for (const a of setup) await run('nft', a, { timeout: 15000 });
    for (const dir of ['output', 'input']) {
      const field = dir === 'output' ? 'daddr' : 'saddr';
      const r = await run('nft', ['add', 'rule', 'inet', 'eyeofhorus_block', dir, fam, field, String(ip), 'drop'], { timeout: 15000 });
      if (r.code !== 0) throw new Error(`nft block failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
    }
    return { blocked: ip, via: 'nftables' };
  }
  if (IS_WIN) {
    const r = await run('netsh', ['advfirewall', 'firewall', 'add', 'rule',
      `name=EyeOfHorus-Block-${ip}`, 'dir=out', 'action=block', `remoteip=${ip}`], { timeout: 30000 });
    if (r.code !== 0) throw new Error(`Windows Firewall block failed: ${(r.stdout + r.stderr).trim().slice(0, 200)}`);
    return { blocked: ip, via: 'windows-firewall' };
  }
  if (IS_MAC) {
    const anchor = '/etc/pf.anchors/eyeofhorus-block';
    let existing = '';
    try { existing = fs.readFileSync(anchor, 'utf8'); } catch { /* new */ }
    try { fs.writeFileSync(anchor, existing + `block drop from any to ${ip}\nblock drop from ${ip} to any\n`); }
    catch (e) { throw new Error(`pf block failed writing anchor (needs root): ${e.message}`); }
    const r = await run('pfctl', ['-a', 'eyeofhorus-block', '-f', anchor], { timeout: 15000 });
    if (r.code !== 0) throw new Error(`pfctl block failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
    return { blocked: ip, via: 'pf' };
  }
  throw new Error(`IP blocking not supported on ${process.platform}`);
}

// ---------------------------------------------------------------------------
// Live query: a deliberately small, honest osquery-style subset.
// Supported tables: processes, packages, services, listening_ports, users,
// system_info. SELECT cols|* FROM table [WHERE col = 'x' | col IN (...)]
// [LIMIT n]. Anything else returns an explicit unsupported error.
// ---------------------------------------------------------------------------
async function liveQuery(query) {
  const sql = String(query || '').trim().replace(/;+\s*$/, '');
  const m = /^SELECT\s+(.+?)\s+FROM\s+(\w+)(?:\s+WHERE\s+(.+?))?(?:\s+LIMIT\s+(\d+))?$/i.exec(sql);
  if (!m) throw new Error('unsupported query: expected SELECT <cols> FROM <table> [WHERE col = value | col IN (...)] [LIMIT n]');
  const [, colsRaw, table, whereRaw, limitRaw] = m;
  let rows;
  switch (table.toLowerCase()) {
    case 'processes': rows = await collectProcesses(1000); break;
    case 'packages': rows = await collectPackages(5000); break;
    case 'services': rows = await collectServices(1000); break;
    case 'listening_ports': rows = await collectListeningPorts(1000); break;
    case 'users': {
      rows = [];
      if (!IS_WIN && fs.existsSync('/etc/passwd')) {
        for (const l of fs.readFileSync('/etc/passwd', 'utf8').split('\n')) {
          const [name, , uid, gid, , home, shell] = l.split(':');
          if (name) rows.push({ name, uid: Number(uid), gid: Number(gid), home, shell });
        }
      } else if (IS_WIN) {
        const r = await run('powershell', ['-NoProfile', '-Command',
          'Get-LocalUser | Select-Object Name,Enabled,LastLogon | ConvertTo-Json -Compress'], { timeout: 30000 });
        try {
          const parsed = JSON.parse(r.stdout || '[]');
          rows = (Array.isArray(parsed) ? parsed : [parsed]).map((u) => ({ name: u.Name, enabled: !!u.Enabled, lastLogon: u.LastLogon || '' }));
        } catch { rows = []; }
      }
      break;
    }
    case 'system_info':
      rows = [{ hostname: os.hostname(), os: osPretty(), arch: os.arch(), agent_version: AGENT_VERSION,
        uptime_sec: Math.round(os.uptime()), ip: primaryIp(), cpu_cores: os.cpus().length,
        total_mem_gb: Number((os.totalmem() / 1073741824).toFixed(1)) }];
      break;
    default:
      throw new Error(`unsupported table '${table}'; supported: processes, packages, services, listening_ports, users, system_info`);
  }
  if (whereRaw) {
    const wm = /^(\w+)\s+(IN|=|!=|<>)\s+(.+)$/i.exec(whereRaw.trim());
    if (!wm) throw new Error(`unsupported WHERE clause: ${whereRaw}`);
    const [, col, op, valRaw] = wm;
    const unquote = (s) => s.trim().replace(/^['"]|['"]$/g, '');
    if (/^IN$/i.test(op)) {
      const vals = valRaw.replace(/^\(|\)$/g, '').split(',').map(unquote);
      rows = rows.filter((r) => vals.includes(String(r[col] ?? '')));
    } else {
      const v = unquote(valRaw);
      rows = rows.filter((r) => op === '=' ? String(r[col] ?? '') === v : String(r[col] ?? '') !== v);
    }
  }
  const cols = colsRaw.trim() === '*' ? null : colsRaw.split(',').map((c) => c.trim().split(/\s+/)[0]);
  if (cols) rows = rows.map((r) => Object.fromEntries(cols.map((c) => [c, r[c] ?? ''])));
  const limit = Math.min(Number(limitRaw || 500), 5000);
  return { table: table.toLowerCase(), rows: rows.slice(0, limit), totalRows: rows.length };
}

// ---------------------------------------------------------------------------
// Tamper lock + uninstall
// ---------------------------------------------------------------------------
async function reportTamper(cfg, kind, detail) {
  const event = { kind, detail, at: new Date().toISOString(), hostname: os.hostname(), pid: process.pid };
  try {
    if (cfg.agentId && cfg.key) {
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/tamper-event`, event);
      return true;
    }
    throw new Error('not enrolled');
  } catch {
    const queue = readJson(stateFile(cfg, 'tamper-queue.json'), []);
    queue.push(event);
    writeJson(stateFile(cfg, 'tamper-queue.json'), queue);
    return false;
  }
}
async function flushTamperQueue(cfg) {
  const queue = readJson(stateFile(cfg, 'tamper-queue.json'), []);
  if (!queue.length || !cfg.agentId) return;
  const remaining = [];
  for (const event of queue) {
    try { await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/tamper-event`, event); }
    catch { remaining.push(event); }
  }
  writeJson(stateFile(cfg, 'tamper-queue.json'), remaining);
}
// Removes service + files. Only reached via console uninstall command or a
// verified console-issued unlock token (or the break-glass in docs/AGENT.md).
async function performUninstall(cfg) {
  const notes = [];
  if (process.platform === 'linux' && which('systemctl')) {
    await run('systemctl', ['mask', '--runtime', 'eyeofhorus-agent.service'], { timeout: 15000 });
    const r = await run('systemctl', ['disable', '--now', 'eyeofhorus-agent.service'], { timeout: 30000 });
    notes.push(`systemctl disable: exit ${r.code}`);
    try { fs.unlinkSync('/etc/systemd/system/eyeofhorus-agent.service'); } catch { /* not installed */ }
    await run('systemctl', ['daemon-reload'], { timeout: 15000 });
    await run('systemctl', ['unmask', '--runtime', 'eyeofhorus-agent.service'], { timeout: 15000 });
  }
  if (IS_MAC && which('launchctl')) {
    const r = await run('launchctl', ['bootout', 'system/com.eyeofhorus.agent'], { timeout: 30000 });
    notes.push(`launchctl bootout: exit ${r.code}`);
    try { fs.unlinkSync('/Library/LaunchDaemons/com.eyeofhorus.agent.plist'); } catch { /* not installed */ }
  }
  if (IS_WIN) {
    await run('sc.exe', ['stop', 'EyeOfHorusAgent'], { timeout: 30000 });
    const r = await run('sc.exe', ['delete', 'EyeOfHorusAgent'], { timeout: 30000 });
    notes.push(`sc delete: exit ${r.code}`);
  }
  // Release isolation/block rules the agent created, if any.
  try { await isolateHost(cfg, false); } catch { /* none active */ }
  const dirs = new Set([cfg.installDir, path.dirname(cfg.configPath), cfg.stateDir]);
  for (const dir of dirs) {
    if (!dir || dir.length < 4 || ['/','/tmp','/etc','/usr','/opt','/home','/var','/Library'].includes(dir)) continue;
    try { fs.rmSync(dir, { recursive: true, force: true }); notes.push(`removed ${dir}`); }
    catch (e) { notes.push(`could not remove ${dir}: ${e.message}`); }
  }
  return notes;
}
function spawnUninstallHelper(cfg) {
  const helperCfg = path.join(os.tmpdir(), `eyeofhorus-agent-uninstall-${process.pid}.json`);
  const { configPath, ...persist } = cfg;
  fs.writeFileSync(helperCfg, JSON.stringify({ ...persist, configPath }), { mode: 0o600 });
  // Under systemd, a plain detached child dies with the service cgroup
  // when the daemon exits (and Restart=always would resurrect the agent),
  // so launch the helper as its own transient unit when possible.
  if (process.platform === 'linux' && which('systemd-run') && fs.existsSync('/run/systemd/system')) {
    const r = spawnSync('systemd-run',
      ['--collect', '--no-block', `--unit=eyeofhorus-agent-uninstall-${process.pid}`,
       process.execPath, SELF, 'uninstall-helper', '--config', helperCfg],
      { encoding: 'utf8', timeout: 15000 });
    if (r.status === 0) return;
    log(`systemd-run helper failed (${(r.stderr || '').trim()}); falling back to detached spawn`);
  }
  const child = spawn(process.execPath, [SELF, 'uninstall-helper', '--config', helperCfg],
    { detached: true, stdio: 'ignore' });
  child.unref();
}

// ---------------------------------------------------------------------------
// Ransomware canaries, snapshots/rollback, patching (approved additions)
// ---------------------------------------------------------------------------
const RANSOM_EXT = /\.(locked|encrypted|crypt|enc|ryk|lockbit|conti|ryuk|blackcat|alphv|hive|pay|ransom)$/i;
function canaryState(cfg) { return readJson(stateFile(cfg, 'canaries.json'), null); }
function defaultCanaryDirs() {
  const home = os.homedir();
  return [path.join(home, 'Documents'), path.join(home, 'Desktop'), home]
    .filter((d, i, a) => a.indexOf(d) === i && fs.existsSync(d));
}
function sha256File(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}
async function canaryDeploy(cfg, params = {}) {
  const dirs = (Array.isArray(params.dirs) && params.dirs.length ? params.dirs : defaultCanaryDirs())
    .map(String).slice(0, 20);
  if (!dirs.length) throw new Error('no canary directories exist on this host; pass dirs[] explicitly');
  const files = [];
  const errors = [];
  for (const dir of dirs) {
    try { fs.mkdirSync(dir, { recursive: true }); } catch (e) { errors.push(`${dir}: ${e.message}`); continue; }
    for (const name of ['.eyeofhorus-canary-accounts.docx', '.eyeofhorus-canary-payroll.xlsx']) {
      const file = path.join(dir, name);
      const content = `Eyeofhorus ransomware canary. Do not modify or delete.\n` +
        `Planted ${new Date().toISOString()} on ${os.hostname()}\n${crypto.randomBytes(512).toString('hex')}\n`;
      try {
        fs.writeFileSync(file, content, { mode: 0o600 });
        files.push({ path: file, sha256: sha256File(file) });
      } catch (e) { errors.push(`${file}: ${e.message}`); }
    }
  }
  if (!files.length) throw new Error(`could not plant any canary file: ${errors.join('; ')}`);
  const state = {
    files, dirs, autoIsolate: params.autoIsolate !== false,
    armedAt: new Date().toISOString(), triggeredAt: null, lastMassEventAt: null,
  };
  writeJson(stateFile(cfg, 'canaries.json'), state);
  return { files, dirs, errors, autoIsolate: state.autoIsolate };
}
function fileEntropy(file) {
  try {
    const buf = fs.readFileSync(file).subarray(0, 65536);
    if (!buf.length) return 0;
    const counts = new Array(256).fill(0);
    for (const b of buf) counts[b]++;
    let h = 0;
    for (const c of counts) if (c) { const p = c / buf.length; h -= p * Math.log2(p); }
    return h;
  } catch { return 0; }
}
async function reportCanaryEvent(cfg, kind, detail, files, stats) {
  const state = canaryState(cfg);
  try {
    await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/canary-event`, {
      kind, detail, files, stats, at: new Date().toISOString(),
      autoIsolate: state?.autoIsolate !== false,
    });
    log(`canary event reported: ${kind}`);
  } catch (e) { log(`canary event report failed: ${e.message}`); }
}
async function canaryCheck(cfg, report = true) {
  const state = canaryState(cfg);
  if (!state) return { armed: false, intact: null, triggered: [], note: 'no canaries deployed on this host' };
  const triggered = [];
  for (const f of state.files) {
    try {
      if (!fs.existsSync(f.path)) triggered.push({ path: f.path, reason: 'missing/deleted' });
      else if (sha256File(f.path) !== f.sha256) triggered.push({ path: f.path, reason: 'modified (possible encryption)' });
    } catch (e) { triggered.push({ path: f.path, reason: `unreadable: ${e.message}` }); }
  }
  let recent = 0, suspicious = 0;
  const suspiciousFiles = [];
  const since = Date.now() - 60000;
  for (const dir of state.dirs) {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }).slice(0, 2000); } catch { continue; }
    for (const e of entries) {
      if (!e.isFile()) continue;
      const full = path.join(dir, e.name);
      try {
        const st = fs.statSync(full);
        if (st.mtimeMs < since) continue;
        recent++;
        if (RANSOM_EXT.test(e.name) || (st.size > 1024 && fileEntropy(full) > 7.5)) {
          suspicious++; if (suspiciousFiles.length < 20) suspiciousFiles.push(full);
        }
      } catch { /* vanished mid-scan */ }
    }
  }
  const massEncryption = suspicious >= 20;
  if (report && triggered.length && !state.triggeredAt) {
    state.triggeredAt = new Date().toISOString();
    writeJson(stateFile(cfg, 'canaries.json'), state);
    await reportCanaryEvent(cfg, 'canary-modified',
      `${triggered.length} canary file(s) ${triggered.map((t) => `${t.path} (${t.reason})`).join('; ')}`,
      triggered.map((t) => t.path), { recentModified: recent, suspicious });
  }
  if (report && massEncryption &&
      (!state.lastMassEventAt || Date.now() - Date.parse(state.lastMassEventAt) > 600000)) {
    const fresh = canaryState(cfg) || state;
    fresh.lastMassEventAt = new Date().toISOString();
    writeJson(stateFile(cfg, 'canaries.json'), fresh);
    await reportCanaryEvent(cfg, 'mass-encryption-suspected',
      `${suspicious} high-entropy/ransomware-extension files modified in the last 60s in watched dirs`,
      suspiciousFiles, { recentModified: recent, suspicious });
  }
  return {
    armed: true, intact: triggered.length === 0, triggered,
    checkedAt: new Date().toISOString(), recentModified: recent, suspicious, massEncryption,
  };
}
function snapshotRoot(cfg) { return path.join(cfg.stateDir, 'snapshots'); }
async function snapshotCreate(cfg, params = {}) {
  const paths = (Array.isArray(params.paths) ? params.paths : []).map(String).slice(0, 50);
  if (!paths.length) throw new Error('paths[] is required');
  const snapshotId = `snap-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const root = path.join(snapshotRoot(cfg), snapshotId);
  fs.mkdirSync(root, { recursive: true });
  const manifest = [];
  const errors = [];
  let bytes = 0;
  const copyOne = (src, rel) => {
    if (manifest.length >= 5000) { errors.push('file cap 5000 reached'); return; }
    const dest = path.join(root, 'files', rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
    const st = fs.statSync(src);
    bytes += st.size;
    manifest.push({ source: src, stored: rel, sha256: sha256File(dest), size: st.size });
  };
  const walk = (src, rel) => {
    const st = fs.statSync(src);
    if (st.isFile()) return copyOne(src, rel);
    if (st.isDirectory()) {
      for (const e of fs.readdirSync(src, { withFileTypes: true })) {
        if (e.isSymbolicLink()) continue;
        walk(path.join(src, e.name), path.join(rel, e.name));
      }
    }
  };
  paths.forEach((p, i) => {
    try { walk(p, path.join(`root${i}`, path.basename(p))); }
    catch (e) { errors.push(`${p}: ${e.message}`); }
  });
  if (!manifest.length) throw new Error(`snapshot captured nothing: ${errors.join('; ')}`);
  writeJson(path.join(root, 'manifest.json'),
    { snapshotId, createdAt: new Date().toISOString(), paths, files: manifest });
  return { snapshotId, files: manifest.length, bytes, errors };
}
async function rollbackRestore(cfg, params = {}) {
  const snapshotId = String(params.snapshotId || '');
  if (!/^snap-[A-Za-z0-9-]+$/.test(snapshotId)) throw new Error('valid snapshotId is required');
  const root = path.join(snapshotRoot(cfg), snapshotId);
  const manifest = readJson(path.join(root, 'manifest.json'), null);
  if (!manifest) throw new Error(`snapshot ${snapshotId} not found on this host`);
  let restored = 0, quarantined = 0;
  const errors = [];
  for (const entry of manifest.files) {
    const stored = path.join(root, 'files', entry.stored);
    try {
      if (params.quarantineCurrent !== false && fs.existsSync(entry.source) &&
          sha256File(entry.source) !== entry.sha256) {
        const q = path.join(root, 'quarantine-current', entry.stored);
        fs.mkdirSync(path.dirname(q), { recursive: true });
        fs.renameSync(entry.source, q);
        quarantined++;
      }
      fs.mkdirSync(path.dirname(entry.source), { recursive: true });
      fs.copyFileSync(stored, entry.source);
      if (sha256File(entry.source) !== entry.sha256) throw new Error('hash mismatch after restore');
      restored++;
    } catch (e) { errors.push(`${entry.source}: ${e.message}`); }
  }
  const state = canaryState(cfg);
  if (state) { state.triggeredAt = null; writeJson(stateFile(cfg, 'canaries.json'), state); }
  return { snapshotId, restored, quarantined, errors };
}
async function packageVersion(name) {
  const pkgs = await collectPackages(5000);
  return pkgs.find((p) => p.name.toLowerCase() === name.toLowerCase())?.version || '';
}
async function patchPackage(params = {}) {
  const pkg = String(params.package || '');
  if (!/^[A-Za-z0-9][A-Za-z0-9+._:-]*$/.test(pkg)) throw new Error(`invalid package name: ${pkg}`);
  const beforeVersion = await packageVersion(pkg);
  let via = '', r = null;
  const env = { ...process.env, DEBIAN_FRONTEND: 'noninteractive' };
  const runEnv = (cmd, args) => new Promise((resolve) => {
    execFile(cmd, args, { timeout: 600000, maxBuffer: 16 * 1024 * 1024, env, windowsHide: true },
      (err, stdout, stderr) => resolve({
        code: err && typeof err.code === 'number' ? err.code : err ? 1 : 0,
        stdout: String(stdout || ''), stderr: String(stderr || ''),
      }));
  });
  if (process.platform === 'linux' && which('apt-get')) {
    via = 'apt-get';
    await runEnv('apt-get', ['update', '-qq']);
    r = await runEnv('apt-get', ['install', '-y', '--only-upgrade', pkg]);
  } else if (process.platform === 'linux' && which('dnf')) {
    via = 'dnf'; r = await runEnv('dnf', ['upgrade', '-y', pkg]);
  } else if (process.platform === 'linux' && which('yum')) {
    via = 'yum'; r = await runEnv('yum', ['update', '-y', pkg]);
  } else if (process.platform === 'linux' && which('apk')) {
    via = 'apk'; r = await runEnv('apk', ['upgrade', pkg]);
  } else if (IS_MAC && which('brew')) {
    via = 'brew'; r = await runEnv('brew', ['upgrade', pkg]);
  } else if (IS_WIN && which('winget')) {
    via = 'winget';
    r = await runEnv('winget', ['upgrade', '--id', pkg, '--silent',
      '--accept-package-agreements', '--accept-source-agreements']);
  } else {
    throw new Error('no supported package manager found on this host (apt-get/dnf/yum/apk/brew/winget)');
  }
  const afterVersion = await packageVersion(pkg);
  const output = `${r.stdout}\n${r.stderr}`.trim().slice(-2000);
  if (r.code !== 0)
    throw new Error(`${via} patch of ${pkg} failed (exit ${r.code}): ${output.slice(-500)}`);
  return { package: pkg, via, beforeVersion, afterVersion, exitCode: r.code, output };
}

// ---------------------------------------------------------------------------
// Command channel
// ---------------------------------------------------------------------------
async function executeCommand(cfg, cmd) {
  const p = cmd.params || {};
  switch (cmd.type) {
    case 'scan': {
      const roots = Array.isArray(p.paths) && p.paths.length ? p.paths : cfg.scanPaths;
      const result = await scanPaths(cfg, roots, p);
      if (p.quarantineDetections) {
        result.quarantined = [];
        for (const d of result.detections) {
          try { result.quarantined.push(await quarantineFile(cfg, d.path, d.signature)); }
          catch (e) { result.quarantined.push({ path: d.path, error: e.message }); }
        }
      }
      return result;
    }
    case 'quarantine_file': return quarantineFile(cfg, p.path || p.target, p.reason || 'console quarantine');
    case 'quarantine_restore': return quarantineRestore(cfg, p.id || p.quarantineId);
    case 'quarantine_delete': return quarantineDelete(cfg, p.id || p.quarantineId);
    case 'quarantine_list': return { entries: vaultList(cfg) };
    case 'kill_process': return killProcess(p.pid ?? p.target ?? p.name);
    case 'isolate': return isolateHost(cfg, p.isolate !== false);
    case 'release_isolation': return isolateHost(cfg, false);
    case 'block_ip': return blockIp(cfg, p.ip || p.target);
    case 'flush_dns': return flushDns();
    case 'live_query': return liveQuery(p.query);
    case 'collect_inventory': {
      const inventory = await collectInventory();
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/inventory`, { inventory });
      return { collectedAt: inventory.collectedAt, packages: inventory.packages.length, processes: inventory.processes.length };
    }
    case 'update_signatures': return updateSignatures(cfg);
    case 'canary_deploy': return canaryDeploy(cfg, p);
    case 'canary_check': return canaryCheck(cfg, true);
    case 'snapshot_create': return snapshotCreate(cfg, p);
    case 'rollback_restore': return rollbackRestore(cfg, p);
    case 'patch_package': return patchPackage(p);
    case 'check_update': return checkForUpdate(cfg, { apply: false });
    case 'apply_update': return checkForUpdate(cfg, { apply: true, forceVersion: p.version || '' });
    case 'rollback_update': return rollbackUpdate(cfg);
    case 'uninstall': {
      // Console-initiated only: this command can only arrive over the
      // authenticated command channel. Ack first, then remove ourselves.
      writeJson(stateFile(cfg, 'authorized-shutdown.json'), { at: new Date().toISOString(), reason: 'console uninstall' });
      setTimeout(() => { spawnUninstallHelper(cfg); process.exit(0); }, 1500);
      return { uninstalling: true, note: 'agent will remove its service and files; console record is removed on this ack' };
    }
    default: throw new Error(`unknown command type: ${cmd.type}`);
  }
}

// ---------------------------------------------------------------------------
// Update-framework client (separate update server; signed manifests)
// ---------------------------------------------------------------------------
function compareVersions(a, b) {
  const pa = String(a || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  }
  return 0;
}
// Canonical signed bytes; keep in sync with server/agentUpdates.ts.
function canonicalManifest(m) {
  return JSON.stringify({ version: m.version, channel: m.channel, url: m.url,
    sha256: m.sha256, releasedAt: m.releasedAt });
}
function verifyManifest(manifest, publicKeyPem) {
  try {
    if (!manifest?.signature || !publicKeyPem) return false;
    return crypto.verify(null, Buffer.from(canonicalManifest(manifest)),
      crypto.createPublicKey(publicKeyPem), Buffer.from(manifest.signature, 'base64'));
  } catch { return false; }
}
function recordUpdate(cfg, patch) {
  const prev = readJson(stateFile(cfg, 'update.json'), {}) || {};
  const next = { ...prev, ...patch, at: new Date().toISOString() };
  writeJson(stateFile(cfg, 'update.json'), next);
  return next;
}
async function reportUpdate(cfg, report) {
  recordUpdate(cfg, { state: report.state, toVersion: report.toVersion || null,
    detail: report.detail || '', lastCheckAt: new Date().toISOString() });
  if (cfg.agentId && cfg.key && !String(cfg.key).startsWith('eoh_bind_')) {
    await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/update-report`,
      { fromVersion: AGENT_VERSION, channel: cfg.updateChannel, ...report }).catch(() => {});
  }
  return report;
}
function applyUpdateDirective(cfg, directive) {
  if (!directive?.configured) return;
  let changed = false;
  if (directive.updateServerUrl && directive.updateServerUrl !== cfg.updateServerUrl) {
    cfg.updateServerUrl = directive.updateServerUrl; changed = true;
  }
  if (directive.channel && directive.channel !== cfg.updateChannel) {
    cfg.updateChannel = directive.channel; changed = true;
  }
  if (directive.signingPublicKeyPem && directive.signingPublicKeyPem !== cfg.updatePublicKeyPem) {
    cfg.updatePublicKeyPem = directive.signingPublicKeyPem; changed = true;
  }
  if (directive.checkIntervalHours) cfg.updateCheckHours = directive.checkIntervalHours;
  if (changed) { try { saveConfig(cfg); } catch { /* read-only config */ } }
  // Staged rollout / rollback directives act once per target version.
  const seen = readJson(stateFile(cfg, 'update.json'), {}) || {};
  if (directive.action === 'apply' && seen.directiveTarget !== directive.targetVersion) {
    recordUpdate(cfg, { directiveTarget: directive.targetVersion });
    checkForUpdate(cfg, { apply: true }).catch((e) => log(`directed update failed: ${e.message}`));
  } else if (directive.action === 'rollback' && seen.directiveTarget !== `rollback:${directive.rollbackVersion}`) {
    recordUpdate(cfg, { directiveTarget: `rollback:${directive.rollbackVersion}` });
    rollbackUpdate(cfg).catch((e) => log(`directed rollback failed: ${e.message}`));
  }
}
async function checkForUpdate(cfg, { apply = false, forceVersion = '' } = {}) {
  if (!cfg.updateServerUrl)
    return reportUpdate(cfg, { state: 'not-configured',
      detail: 'No update server configured (separate system; console pushes UPDATE_SERVER_URL + signing key).' });
  if (!cfg.updatePublicKeyPem)
    return reportUpdate(cfg, { state: 'refused', signatureValid: false,
      detail: 'No pinned update signing public key; refusing to trust any manifest.' });
  const qs = new URLSearchParams({ channel: cfg.updateChannel, currentVersion: AGENT_VERSION,
    agentId: cfg.agentId || '', instanceId: cfg.instanceId || '' });
  const res = await fetch(`${cfg.updateServerUrl}/manifest?${qs}`,
    { signal: AbortSignal.timeout(30000) });
  if (res.status === 204 || res.status === 404)
    return reportUpdate(cfg, { state: 'up-to-date', detail: `No manifest on channel ${cfg.updateChannel}.` });
  if (!res.ok) throw new Error(`update server manifest HTTP ${res.status}`);
  const manifest = await res.json();
  const signatureValid = verifyManifest(manifest, cfg.updatePublicKeyPem);
  if (!signatureValid)
    return reportUpdate(cfg, { state: 'refused', signatureValid: false,
      toVersion: manifest.version || null,
      detail: 'Manifest Ed25519 signature INVALID; update refused, nothing downloaded or applied.' });
  const isRollbackTarget = forceVersion && manifest.version === forceVersion;
  if (!isRollbackTarget && compareVersions(manifest.version, AGENT_VERSION) <= 0)
    return reportUpdate(cfg, { state: 'up-to-date', signatureValid: true,
      toVersion: manifest.version, detail: `Manifest ${manifest.version} is not newer than ${AGENT_VERSION}.` });
  if (!apply)
    return reportUpdate(cfg, { state: 'update-available', signatureValid: true,
      toVersion: manifest.version, detail: `Signed update ${manifest.version} available on ${manifest.channel}.` });
  // Download + hash-verify + syntax-check the staged build before touching SELF.
  const artifactUrl = new URL(manifest.url, `${cfg.updateServerUrl}/`).toString();
  const dl = await fetch(artifactUrl, { signal: AbortSignal.timeout(120000) });
  if (!dl.ok) throw new Error(`artifact download HTTP ${dl.status}`);
  const bytes = Buffer.from(await dl.arrayBuffer());
  const sha = crypto.createHash('sha256').update(bytes).digest('hex');
  if (sha !== String(manifest.sha256 || '').toLowerCase())
    return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
      detail: `Artifact SHA-256 mismatch (got ${sha}); update refused.` });
  const stageDir = path.join(cfg.stateDir, 'updates', String(manifest.version));
  fs.mkdirSync(stageDir, { recursive: true });
  const staged = path.join(stageDir, 'eyeofhorus-agent.mjs');
  fs.writeFileSync(staged, bytes);
  const check = spawnSync(process.execPath, ['--check', staged], { encoding: 'utf8', timeout: 30000 });
  if (check.status !== 0)
    return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
      detail: `Staged build failed syntax check; update refused. ${(check.stderr || '').slice(0, 200)}` });
  // Back up the running build for rollback, then swap.
  const backupDir = path.join(cfg.stateDir, 'updates', 'backup');
  fs.mkdirSync(backupDir, { recursive: true });
  fs.copyFileSync(SELF, path.join(backupDir, 'eyeofhorus-agent.mjs'));
  writeJson(path.join(backupDir, 'backup.json'),
    { version: AGENT_VERSION, backedUpAt: new Date().toISOString() });
  fs.copyFileSync(staged, SELF);
  const report = await reportUpdate(cfg, { state: 'applied', signatureValid: true,
    toVersion: manifest.version,
    detail: `Updated ${AGENT_VERSION} -> ${manifest.version} (signed manifest + SHA-256 verified); previous build backed up for rollback.` });
  scheduleRestart(cfg, `update to ${manifest.version}`);
  return report;
}
async function rollbackUpdate(cfg) {
  const backupDir = path.join(cfg.stateDir, 'updates', 'backup');
  const backupFile = path.join(backupDir, 'eyeofhorus-agent.mjs');
  const meta = readJson(path.join(backupDir, 'backup.json'), null);
  if (!fs.existsSync(backupFile) || !meta?.version)
    return reportUpdate(cfg, { state: 'rollback-unavailable',
      detail: 'No backed-up previous build on this host; nothing to roll back to.' });
  const check = spawnSync(process.execPath, ['--check', backupFile], { encoding: 'utf8', timeout: 30000 });
  if (check.status !== 0)
    return reportUpdate(cfg, { state: 'refused', detail: 'Backed-up build failed syntax check; rollback refused.' });
  fs.copyFileSync(backupFile, SELF);
  const report = await reportUpdate(cfg, { state: 'rolled-back', toVersion: meta.version,
    detail: `Rolled back ${AGENT_VERSION} -> ${meta.version} from local backup.` });
  scheduleRestart(cfg, `rollback to ${meta.version}`);
  return report;
}
function scheduleRestart(cfg, reason) {
  if (process.env.EOH_UPDATE_NO_RESTART === '1' || !cfg._daemon) return;
  // Ack first (command result / report), then restart into the new build.
  setTimeout(() => {
    writeJson(stateFile(cfg, 'authorized-shutdown.json'),
      { at: new Date().toISOString(), reason });
    const child = spawn(process.execPath, [SELF, 'run', '--config', cfg.configPath],
      { detached: true, stdio: 'ignore' });
    child.unref();
    process.exit(0);
  }, 2000);
}

async function pollCommands(cfg) {
  const res = await api(cfg, 'GET', `/api/agents/${encodeURIComponent(cfg.agentId)}/commands`);
  for (const cmd of res.commands || []) {
    log(`executing command ${cmd.id} (${cmd.type})`);
    let result;
    try {
      result = { status: 'completed', result: await executeCommand(cfg, cmd) };
    } catch (e) {
      result = { status: 'failed', error: String(e.message || e) };
      log(`command ${cmd.id} failed: ${result.error}`);
    }
    try {
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/commands/${encodeURIComponent(cmd.id)}/result`, result);
    } catch (e) { log(`could not post result for ${cmd.id}: ${e.message}`); }
  }
}
async function heartbeat(cfg) {
  await flushTamperQueue(cfg).catch(() => {});
  const res = await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/heartbeat`, telemetry(cfg));
  applyUpdateDirective(cfg, res.updateDirective);
  return res;
}

// ---------------------------------------------------------------------------
// Local status UI (tray/desktop presence): loopback-only web page.
// ---------------------------------------------------------------------------
function startStatusServer(cfg) {
  if (!cfg.statusPort) return null;
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/api/status') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ hostname: os.hostname(), agentId: cfg.agentId, server: cfg.server, ...telemetry(cfg) }, null, 2));
    }
    if (url.pathname === '/api/scan' && req.method === 'POST') {
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ started: true }));
      scanPaths(cfg, cfg.scanPaths)
        .then((r) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
          { kind: 'scan', scan: r }).catch(() => {}))
        .catch((e) => log(`status-ui scan failed: ${e.message}`));
      return;
    }
    if (url.pathname === '/') {
      const t = telemetry(cfg);
      const sig = t.signatures;
      const stale = sig.stale ? '<p style="color:#b91c1c"><strong>Signatures are stale or missing.</strong></p>' : '';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(`<!doctype html><html><head><title>Eyeofhorus Agent</title>
<meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px">
<h1>Eyeofhorus Agent ${AGENT_VERSION}</h1>
<p>Host: <strong>${os.hostname()}</strong> (${t.os})<br>Console: ${cfg.server}<br>Agent ID: ${cfg.agentId || 'not enrolled'}</p>
<h2>Protection</h2><ul>
<li>ClamAV: ${sig.clamav.installed ? `installed (${sig.clamav.version || 'version unknown'})` : 'not installed'}</li>
<li>ClamAV database: ${sig.clamav.dbUpdatedAt || 'none'} ${Object.entries(sig.clamav.dbVersions).map(([f, v]) => `${f} v${v.version}`).join(', ')}</li>
<li>Hash IOCs: ${sig.hashIoc.count} (${sig.hashIoc.source || 'no feed configured'})</li>
<li>YARA: ${sig.yara.installed ? `installed, ${sig.yara.ruleFiles} rule file(s)` : 'not installed'}</li>
<li>Tamper lock: enabled (uninstall only from the web console)</li>
<li>Isolated: ${t.protection.isolated ? 'YES' : 'no'}</li></ul>${stale}
<h2>Last scan</h2><p>${t.lastScan ? `${t.lastScan.finishedAt} — ${t.lastScan.filesScanned} files, ${t.lastScan.detections} detection(s)` : 'No scan has run yet.'}</p>
<p>Quarantined files: ${t.quarantineCount}</p>
<button onclick="fetch('/api/scan',{method:'POST'}).then(()=>alert('Scan started; results go to the console.'))">Scan now</button>
</body></html>`);
    }
    res.writeHead(404); res.end('not found');
  });
  server.on('error', (e) => log(`status UI not started: ${e.message}`));
  server.listen(cfg.statusPort, '127.0.0.1', () => log(`status UI on http://127.0.0.1:${cfg.statusPort}`));
  return server;
}

// ---------------------------------------------------------------------------
// Daemon + CLI
// ---------------------------------------------------------------------------
async function runDaemon(cfg) {
  cfg._daemon = true;
  fs.mkdirSync(cfg.stateDir, { recursive: true });
  if (!cfg.key) throw new Error('no registration key: enroll first (eyeofhorus-agent enroll --server URL --key KEY)');
  // Tamper lock: a local stop signal without console authorization is
  // refused and reported. (Root/admin can still SIGKILL -- honest limit;
  // the service manager restarts the agent and the gap shows in console.)
  const authorized = () => {
    try {
      const a = readJson(stateFile(cfg, 'authorized-shutdown.json'), null);
      return a && Date.now() - Date.parse(a.at) < 5 * 60 * 1000;
    } catch { return false; }
  };
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, async () => {
      if (authorized()) { log(`${sig} with console authorization; shutting down`); process.exit(0); }
      log(`${sig} refused: tamper lock (uninstall/stop only from the web console)`);
      await reportTamper(cfg, 'stop-attempt', `${sig} received without console authorization; agent kept running`);
    });
  }
  for (;;) {
    try { await enroll(cfg); break; }
    catch (e) { log(`enroll failed (${e.message}); retrying in 30s`); await new Promise((r) => setTimeout(r, 30000)); }
  }
  startStatusServer(cfg);
  await heartbeat(cfg).catch((e) => log(`heartbeat failed: ${e.message}`));
  // Initial signature update + inventory in the background.
  updateSignatures(cfg)
    .then((r) => log(`signature update: clamav=${r.clamav?.ok} hashIoc=${r.hashIoc?.ok} yara=${r.yara?.ok}`))
    .catch((e) => log(`signature update failed: ${e.message}`))
    .finally(() => heartbeat(cfg).catch(() => {}));
  collectInventory()
    .then((inventory) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/inventory`, { inventory }))
    .catch((e) => log(`inventory ship failed: ${e.message}`));

  let lastHeartbeat = Date.now(), lastInventory = Date.now(), lastCanaryCheck = 0, lastUpdateCheck = Date.now();
  let lastSigUpdate = Date.now(), lastScan = Date.now();
  const scanState = readJson(stateFile(cfg, 'last-scan.json'), null);
  if (scanState?.finishedAt) lastScan = Date.parse(scanState.finishedAt) || lastScan;
  // No prior scan: first scheduled whole-host scan runs after one interval
  // (on-demand scan is available immediately from console/status UI).
  for (;;) {
    try { await pollCommands(cfg); }
    catch (e) {
      log(`command poll failed: ${e.message}`);
      if (/HTTP 404|HTTP 401/.test(e.message)) {
        // Console removed us or key rotated: try one re-enroll.
        try { await enroll(cfg); } catch (e2) { log(`re-enroll failed: ${e2.message}`); }
      }
    }
    const now = Date.now();
    if (now - lastCanaryCheck >= 10000) {
      lastCanaryCheck = now;
      canaryCheck(cfg, true).catch((e) => log(`canary check failed: ${e.message}`));
    }
    if (now - lastHeartbeat >= cfg.heartbeatSec * 1000) {
      lastHeartbeat = now;
      await heartbeat(cfg).catch((e) => log(`heartbeat failed: ${e.message}`));
    }
    if (now - lastInventory >= cfg.inventorySec * 1000) {
      lastInventory = now;
      collectInventory()
        .then((inventory) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/inventory`, { inventory }))
        .catch((e) => log(`inventory ship failed: ${e.message}`));
    }
    if (cfg.updateServerUrl && cfg.updateCheckHours > 0 && now - lastUpdateCheck >= cfg.updateCheckHours * 3600 * 1000) {
      lastUpdateCheck = now;
      checkForUpdate(cfg, { apply: false })
        .then((r) => log(`update check: ${r.state} ${r.detail || ''}`))
        .catch((e) => log(`update check failed: ${e.message}`));
    }
    if (cfg.signatureIntervalHours > 0 && now - lastSigUpdate >= cfg.signatureIntervalHours * 3600 * 1000) {
      lastSigUpdate = now;
      updateSignatures(cfg).catch((e) => log(`scheduled signature update failed: ${e.message}`));
    }
    if (cfg.scanIntervalHours > 0 && now - lastScan >= cfg.scanIntervalHours * 3600 * 1000) {
      lastScan = now;
      log('scheduled whole-host scan starting');
      scanPaths(cfg, cfg.scanPaths)
        .then((r) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`, { kind: 'scan', scan: r }))
        .catch((e) => log(`scheduled scan failed: ${e.message}`));
    }
    await new Promise((r) => setTimeout(r, cfg.pollSec * 1000));
  }
}
async function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0] || 'run';
  const cfg = loadConfig(args);
  fs.mkdirSync(cfg.stateDir, { recursive: true });
  switch (command) {
    case 'run': return runDaemon(cfg);
    case 'enroll': {
      if (!cfg.key) { console.error('enroll requires --key <registration key>'); process.exit(2); }
      const res = await enroll(cfg);
      console.log(JSON.stringify({ enrolled: true, agentId: cfg.agentId, hostname: os.hostname(), message: res.message }, null, 2));
      return;
    }
    case 'status':
      console.log(JSON.stringify({ hostname: os.hostname(), agentId: cfg.agentId, server: cfg.server, ...telemetry(cfg) }, null, 2));
      return;
    case 'scan': {
      const roots = args._.slice(1).length ? args._.slice(1) : cfg.scanPaths;
      const result = await scanPaths(cfg, roots);
      console.log(JSON.stringify(result, null, 2));
      if (cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`, { kind: 'scan', scan: result }).catch(() => {});
      process.exit(result.detections.length ? 1 : 0);
      return;
    }
    case 'update-signatures':
      console.log(JSON.stringify(await updateSignatures(cfg), null, 2));
      return;
    case 'check-update':
      console.log(JSON.stringify(await checkForUpdate(cfg, { apply: !!args.apply }), null, 2));
      return;
    case 'rollback-update':
      console.log(JSON.stringify(await rollbackUpdate(cfg), null, 2));
      return;
    case 'stop':
      await reportTamper(cfg, 'stop-attempt', 'local "stop" command refused by tamper lock');
      console.error('Refused: the Eyeofhorus agent is tamper-locked. Stop/uninstall it from the web console, or use a console-issued unlock token. This attempt was reported.');
      process.exit(3);
      return;
    case 'uninstall': {
      const token = args['unlock-token'];
      if (!token) {
        await reportTamper(cfg, 'uninstall-attempt', 'local uninstall without console unlock token refused');
        console.error('Refused: local uninstall requires a one-time unlock token issued from the web console (Agents > unlock token), or uninstall directly from the console. This attempt was reported.');
        process.exit(3);
      }
      let verdict;
      try {
        verdict = await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/unlock/verify`, { token });
      } catch (e) {
        await reportTamper(cfg, 'uninstall-attempt', `unlock token verification failed: ${e.message}`);
        console.error(`Refused: unlock token could not be verified (${e.message}). This attempt was reported.`);
        process.exit(3);
      }
      if (!verdict?.valid) {
        await reportTamper(cfg, 'uninstall-attempt', 'invalid/expired unlock token presented');
        console.error('Refused: invalid or expired unlock token. This attempt was reported.');
        process.exit(3);
      }
      writeJson(stateFile(cfg, 'authorized-shutdown.json'), { at: new Date().toISOString(), reason: 'unlock token' });
      const notes = await performUninstall(cfg);
      console.log(JSON.stringify({ uninstalled: true, notes }, null, 2));
      return;
    }
    case 'uninstall-helper': {
      // Internal: spawned by the daemon after a console uninstall ack.
      await new Promise((r) => setTimeout(r, 2000));
      const notes = await performUninstall(cfg);
      log(`uninstall helper done: ${notes.join('; ')}`);
      try { if (args.config) fs.unlinkSync(args.config); } catch { /* helper config */ }
      return;
    }
    default:
      console.error(`unknown command: ${command} (run|enroll|status|scan|update-signatures|check-update|rollback-update|uninstall|stop)`);
      process.exit(2);
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  main().catch((e) => { console.error(`eyeofhorus-agent: ${e.message}`); process.exit(1); });
}

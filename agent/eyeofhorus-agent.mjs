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
//     flush DNS, SCA/CIS hardening scan, DNS domain block/unblock
//     (managed hosts-file sinkhole with rollback), uninstall
//     (console-initiated only);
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
import dns from 'node:dns';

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
    scaIntervalHours: Number(cfg.scaIntervalHours ?? 24),
    dnsHostsPath: cfg.dnsHostsPath || process.env.EOH_DNS_HOSTS_PATH || '',
    dnsmasqLogPath: cfg.dnsmasqLogPath || process.env.EOH_DNSMASQ_LOG || '',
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
    sca: (() => { const r = readJson(stateFile(cfg, 'last-sca.json'), null);
      return r ? { scannedAt: r.finishedAt, passCount: r.passCount, failCount: r.failCount,
        notAssessedCount: r.notAssessedCount } : null; })(),
    dnsBlocklist: dnsState(cfg).domains,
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
// SCA / CIS-style hardening assessment (evidence-based, honest NOT_ASSESSED)
// Every check reads real host state (config files, /proc/sys, permissions,
// service state). A check that cannot run on this host reports
// NOT_ASSESSED with the reason -- never a fabricated pass.
// ---------------------------------------------------------------------------
function readText(file) { try { return fs.readFileSync(file, 'utf8'); } catch { return null; } }
function fileMode(file) {
  try { return fs.statSync(file).mode & 0o7777; } catch { return null; }
}
function modeStr(mode) { return mode === null ? 'missing' : '0' + mode.toString(8); }
function parseKeyValueConfig(text) {
  const out = {};
  for (const line of String(text || '').split('\n')) {
    const m = /^\s*([A-Za-z][A-Za-z0-9_]*)\s*(?:=\s*|\s+)(\S.*?)\s*$/.exec(line.replace(/#.*$/, ''));
    if (m && !(m[1] in out)) out[m[1]] = m[2];
  }
  return out;
}
async function scaScan(cfg) {
  const startedAt = new Date().toISOString();
  const checks = [];
  const add = (id, cisControl, title, result, evidence, rationale, remediation, severity = 'medium') =>
    checks.push({ id, cisControl, title, result, evidence: String(evidence || '').slice(0, 600), rationale, remediation, severity });
  const pass = (id, c, t, ev, ra, rem, sev) => add(id, c, t, 'PASSED', ev, ra, rem, sev);
  const fail = (id, c, t, ev, ra, rem, sev) => add(id, c, t, 'FAILED', ev, ra, rem, sev);
  const na = (id, c, t, ev, ra, rem, sev) => add(id, c, t, 'NOT_ASSESSED', ev, ra, rem, sev);

  if (process.platform === 'linux') {
    // --- SSH server hardening ---
    const sshdText = readText('/etc/ssh/sshd_config');
    const sshdDir = (() => {
      try {
        return fs.readdirSync('/etc/ssh/sshd_config.d').filter((f) => f.endsWith('.conf'))
          .map((f) => readText(path.join('/etc/ssh/sshd_config.d', f)) || '').join('\n');
      } catch { return ''; }
    })();
    if (sshdText === null && !sshdDir) {
      na('ssh-config', 'CIS 5.2', 'SSH server hardening', '/etc/ssh/sshd_config not found (SSH server not installed or not configured on this host)',
        'SSH is the primary remote administration path; weak settings invite brute force.', 'Install/configure OpenSSH with hardened settings, or confirm SSH is intentionally absent.', 'high');
    } else {
      const conf = parseKeyValueConfig(`${sshdDir}\n${sshdText || ''}`);
      const sshCheck = (id, control, title, key, okValues, remediation) => {
        const v = conf[key];
        if (v === undefined) fail(id, control, title, `${key} is not set in sshd_config (compiled-in default applies)`,
          'Explicit hardened values are auditable; defaults vary by distribution.', remediation, 'high');
        else if (okValues.map((x) => x.toLowerCase()).includes(String(v).toLowerCase()))
          pass(id, control, title, `${key} ${v}`, 'Hardened SSH setting present.', remediation, 'high');
        else fail(id, control, title, `${key} ${v}`, 'This setting weakens SSH authentication/access control.', remediation, 'high');
      };
      sshCheck('ssh-root-login', 'CIS 5.2.10', 'SSH PermitRootLogin disabled', 'PermitRootLogin',
        ['no', 'prohibit-password', 'forced-commands-only'], 'Set "PermitRootLogin no" in /etc/ssh/sshd_config and restart sshd.');
      sshCheck('ssh-password-auth', 'CIS 5.2.12', 'SSH password authentication disabled', 'PasswordAuthentication',
        ['no'], 'Set "PasswordAuthentication no" (key-based auth) in /etc/ssh/sshd_config and restart sshd.');
      sshCheck('ssh-empty-passwords', 'CIS 5.2.11', 'SSH PermitEmptyPasswords disabled', 'PermitEmptyPasswords',
        ['no'], 'Set "PermitEmptyPasswords no" in /etc/ssh/sshd_config and restart sshd.');
      sshCheck('ssh-x11', 'CIS 5.2.6', 'SSH X11Forwarding disabled', 'X11Forwarding',
        ['no'], 'Set "X11Forwarding no" in /etc/ssh/sshd_config and restart sshd.');
      const maxAuth = Number(conf.MaxAuthTries);
      if (conf.MaxAuthTries === undefined) fail('ssh-max-auth-tries', 'CIS 5.2.7', 'SSH MaxAuthTries limited',
        'MaxAuthTries is not set (default 6)', 'Limiting auth attempts slows credential guessing.',
        'Set "MaxAuthTries 4" in /etc/ssh/sshd_config and restart sshd.');
      else if (maxAuth <= 4) pass('ssh-max-auth-tries', 'CIS 5.2.7', 'SSH MaxAuthTries limited',
        `MaxAuthTries ${maxAuth}`, 'Auth attempts are limited.', 'Keep MaxAuthTries at 4 or fewer.');
      else fail('ssh-max-auth-tries', 'CIS 5.2.7', 'SSH MaxAuthTries limited',
        `MaxAuthTries ${maxAuth}`, 'Too many auth attempts per connection aid credential guessing.',
        'Set "MaxAuthTries 4" in /etc/ssh/sshd_config and restart sshd.');
      const idle = Number(conf.ClientAliveInterval);
      if (conf.ClientAliveInterval !== undefined && idle > 0 && idle <= 900)
        pass('ssh-idle-timeout', 'CIS 5.2.16', 'SSH idle timeout configured', `ClientAliveInterval ${idle}`,
          'Idle sessions are terminated.', 'Keep ClientAliveInterval at 900 or less.');
      else fail('ssh-idle-timeout', 'CIS 5.2.16', 'SSH idle timeout configured',
        conf.ClientAliveInterval === undefined ? 'ClientAliveInterval is not set' : `ClientAliveInterval ${idle}`,
        'Unattended SSH sessions stay usable by anyone at the terminal.',
        'Set "ClientAliveInterval 300" and "ClientAliveCountMax 3" in /etc/ssh/sshd_config.');
      const sshdMode = fileMode('/etc/ssh/sshd_config');
      if (sshdMode !== null && (sshdMode & 0o077) === 0)
        pass('ssh-config-perms', 'CIS 5.2.1', 'sshd_config permissions restricted', `/etc/ssh/sshd_config mode ${modeStr(sshdMode)}`,
          'Only root should read/modify SSH server configuration.', 'chmod 600 /etc/ssh/sshd_config; chown root:root /etc/ssh/sshd_config');
      else if (sshdMode !== null)
        fail('ssh-config-perms', 'CIS 5.2.1', 'sshd_config permissions restricted', `/etc/ssh/sshd_config mode ${modeStr(sshdMode)}`,
          'Group/other access to SSH configuration risks tampering or disclosure.', 'chmod 600 /etc/ssh/sshd_config; chown root:root /etc/ssh/sshd_config');
    }

    // --- Password / account policy ---
    const loginDefs = parseKeyValueConfig(readText('/etc/login.defs') || '');
    const passMax = Number(loginDefs.PASS_MAX_DAYS);
    if (loginDefs.PASS_MAX_DAYS === undefined) na('pw-max-days', 'CIS 5.5.1.1', 'Password maximum age set',
      'PASS_MAX_DAYS not found in /etc/login.defs (may be managed by IdP/LDAP)', 'Stale passwords increase credential-compromise window.',
      'Set PASS_MAX_DAYS to 365 or less in /etc/login.defs.');
    else if (passMax > 0 && passMax <= 365) pass('pw-max-days', 'CIS 5.5.1.1', 'Password maximum age set',
      `PASS_MAX_DAYS ${passMax}`, 'Passwords expire within a year.', 'Keep PASS_MAX_DAYS at 365 or less.');
    else fail('pw-max-days', 'CIS 5.5.1.1', 'Password maximum age set', `PASS_MAX_DAYS ${passMax}`,
      'Passwords effectively never expire.', 'Set PASS_MAX_DAYS to 365 or less in /etc/login.defs.');
    const pwquality = parseKeyValueConfig(readText('/etc/security/pwquality.conf') || '');
    const minlen = Number(pwquality.minlen);
    if (readText('/etc/security/pwquality.conf') === null)
      fail('pw-min-length', 'CIS 5.5.1.4', 'Password minimum length enforced',
        '/etc/security/pwquality.conf not found (pam_pwquality policy not configured)',
        'Short passwords are trivially guessed/cracked.', 'Install pam_pwquality and set "minlen = 14" in /etc/security/pwquality.conf.', 'high');
    else if (minlen >= 14) pass('pw-min-length', 'CIS 5.5.1.4', 'Password minimum length enforced',
      `pwquality minlen ${minlen}`, 'Minimum password length meets CIS guidance.', 'Keep minlen at 14 or more.');
    else fail('pw-min-length', 'CIS 5.5.1.4', 'Password minimum length enforced',
      pwquality.minlen === undefined ? 'minlen is not set in pwquality.conf' : `pwquality minlen ${minlen}`,
      'Short passwords are trivially guessed/cracked.', 'Set "minlen = 14" in /etc/security/pwquality.conf.', 'high');
    const umask = loginDefs.UMASK;
    if (umask && ['027', '077', '0027', '0077'].includes(umask))
      pass('default-umask', 'CIS 5.5.5', 'Default umask restrictive', `UMASK ${umask} in /etc/login.defs`,
        'New files are not group/world readable by default.', 'Keep UMASK 027 or stricter.');
    else fail('default-umask', 'CIS 5.5.5', 'Default umask restrictive',
      umask ? `UMASK ${umask} in /etc/login.defs` : 'UMASK not set in /etc/login.defs',
      'Permissive umask leaks new files to other local users.', 'Set "UMASK 027" in /etc/login.defs.');

    // --- Accounts ---
    const passwd = readText('/etc/passwd') || '';
    const uid0 = passwd.split('\n').filter((l) => l.split(':')[2] === '0').map((l) => l.split(':')[0]);
    if (uid0.length === 1 && uid0[0] === 'root')
      pass('uid0-only-root', 'CIS 6.2.5', 'Only root has UID 0', `UID 0 accounts: ${uid0.join(', ')}`,
        'Extra UID 0 accounts are silent full administrators.', 'Remove UID 0 from any non-root account.', 'critical');
    else fail('uid0-only-root', 'CIS 6.2.5', 'Only root has UID 0', `UID 0 accounts: ${uid0.join(', ') || 'none found'}`,
      'Extra UID 0 accounts are silent full administrators.', 'Remove UID 0 from any non-root account.', 'critical');
    const shadow = readText('/etc/shadow');
    if (shadow === null) na('empty-passwords', 'CIS 6.2.1', 'No empty-password accounts',
      '/etc/shadow is not readable by the agent (needs root)', 'Empty passwords allow unauthenticated login.',
      'Run the agent as root, or verify with "awk -F: \'($2==\"\"){print $1}\' /etc/shadow".', 'critical');
    else {
      const empty = shadow.split('\n').filter((l) => l && l.split(':')[1] === '').map((l) => l.split(':')[0]);
      if (!empty.length) pass('empty-passwords', 'CIS 6.2.1', 'No empty-password accounts',
        'No accounts with empty password field in /etc/shadow', 'Empty passwords allow unauthenticated login.',
        'Lock any empty-password account with "passwd -l <user>".', 'critical');
      else fail('empty-passwords', 'CIS 6.2.1', 'No empty-password accounts',
        `Empty-password accounts: ${empty.join(', ')}`, 'Empty passwords allow unauthenticated login.',
        'Lock these accounts with "passwd -l <user>" or set strong passwords.', 'critical');
    }
    const sudoers = `${readText('/etc/sudoers') || ''}\n${(() => {
      try { return fs.readdirSync('/etc/sudoers.d').map((f) => readText(path.join('/etc/sudoers.d', f)) || '').join('\n'); }
      catch { return ''; }
    })()}`;
    const nopasswd = sudoers.split('\n').filter((l) => /NOPASSWD/.test(l) && !/^\s*#/.test(l));
    if (!nopasswd.length) pass('sudo-nopasswd', 'CIS 5.3', 'No passwordless sudo grants',
      'No NOPASSWD entries in /etc/sudoers or /etc/sudoers.d', 'Passwordless sudo turns any account compromise into root.',
      'Remove NOPASSWD from sudoers entries.', 'high');
    else fail('sudo-nopasswd', 'CIS 5.3', 'No passwordless sudo grants',
      `NOPASSWD entries: ${nopasswd.map((l) => l.trim().slice(0, 80)).join(' | ')}`,
      'Passwordless sudo turns any account compromise into root.', 'Remove NOPASSWD from sudoers entries.', 'high');

    // --- Firewall ---
    let fwEvidence = ''; let fwOk = false; let fwAssessed = true;
    if (which('ufw')) {
      const r = await run('ufw', ['status'], { timeout: 15000 });
      fwEvidence = `ufw: ${(r.stdout || r.stderr).trim().split('\n')[0] || `exit ${r.code}`}`;
      fwOk = /Status:\s*active/i.test(r.stdout);
      if (r.code !== 0 && !r.stdout) fwAssessed = false;
    } else if (which('firewall-cmd')) {
      const r = await run('firewall-cmd', ['--state'], { timeout: 15000 });
      fwEvidence = `firewalld: ${(r.stdout || r.stderr).trim() || `exit ${r.code}`}`;
      fwOk = /running/.test(r.stdout);
    } else if (which('nft')) {
      const r = await run('nft', ['list', 'ruleset'], { timeout: 15000 });
      const rules = (r.stdout.match(/\b(drop|reject|accept)\b/g) || []).length;
      fwEvidence = r.code === 0 ? `nftables ruleset present (${rules} verdict rule(s))` : `nft list failed: ${(r.stderr || r.error).trim().slice(0, 120)}`;
      fwOk = r.code === 0 && rules > 0;
      if (r.code !== 0) fwAssessed = false;
    } else if (which('iptables')) {
      const r = await run('iptables', ['-S'], { timeout: 15000 });
      const rules = r.stdout.split('\n').filter((l) => l.startsWith('-A')).length;
      fwEvidence = r.code === 0 ? `iptables: ${rules} rule(s)` : `iptables failed: ${(r.stderr || r.error).trim().slice(0, 120)}`;
      fwOk = rules > 0;
      if (r.code !== 0) fwAssessed = false;
    } else {
      fwEvidence = 'No ufw/firewalld/nft/iptables tooling found on this host';
    }
    if (!fwAssessed) na('host-firewall', 'CIS 3.5', 'Host firewall active', fwEvidence,
      'A host firewall limits lateral movement and exposed services.',
      'Enable ufw/firewalld/nftables with a default-deny inbound policy.', 'high');
    else if (fwOk) pass('host-firewall', 'CIS 3.5', 'Host firewall active', fwEvidence,
      'A host firewall limits lateral movement and exposed services.', 'Keep default-deny inbound; review rules regularly.', 'high');
    else fail('host-firewall', 'CIS 3.5', 'Host firewall active', fwEvidence,
      'Without a host firewall every listening service is network-reachable.',
      'Enable ufw/firewalld/nftables with a default-deny inbound policy.', 'high');

    // --- Updates ---
    const unattended = readText('/etc/apt/apt.conf.d/20auto-upgrades') || '';
    const dnfAuto = readText('/etc/dnf/automatic.conf') || '';
    if (/Unattended-Upgrade\s+"1"/.test(unattended))
      pass('auto-updates', 'CIS 1.9', 'Automatic security updates enabled',
        '/etc/apt/apt.conf.d/20auto-upgrades enables Unattended-Upgrade', 'Unpatched hosts are the top breach vector.',
        'Keep unattended security upgrades enabled and monitor failures.');
    else if (/apply_updates\s*=\s*yes/.test(dnfAuto))
      pass('auto-updates', 'CIS 1.9', 'Automatic security updates enabled',
        'dnf-automatic apply_updates = yes', 'Unpatched hosts are the top breach vector.',
        'Keep dnf-automatic enabled and monitor failures.');
    else if (which('apt-get') || which('dnf') || which('yum'))
      fail('auto-updates', 'CIS 1.9', 'Automatic security updates enabled',
        'No unattended-upgrades / dnf-automatic configuration found',
        'Unpatched hosts are the top breach vector.',
        'Enable unattended-upgrades (Debian/Ubuntu) or dnf-automatic (RHEL family), or document a patch cadence.');
    else na('auto-updates', 'CIS 1.9', 'Automatic security updates enabled',
      'No apt/dnf/yum package manager found; update mechanism not assessed',
      'Unpatched hosts are the top breach vector.', 'Document and automate the patch process for this platform.');

    // --- auditd / logging / time sync (service state where measurable) ---
    const serviceState = async (unit) => {
      if (!which('systemctl')) return null;
      const r = await run('systemctl', ['is-active', unit], { timeout: 10000 });
      const out = (r.stdout || '').trim();
      return out || null;
    };
    const auditdState = await serviceState('auditd');
    if (auditdState === 'active') pass('auditd', 'CIS 4.1', 'auditd running', 'systemctl is-active auditd = active',
      'Audit records are required for forensics and compliance.', 'Keep auditd enabled with CIS audit rules.');
    else if (auditdState) fail('auditd', 'CIS 4.1', 'auditd running', `systemctl is-active auditd = ${auditdState}`,
      'Without auditd, security-relevant host activity is not recorded.', 'Install and enable auditd: systemctl enable --now auditd');
    else if (which('auditctl')) fail('auditd', 'CIS 4.1', 'auditd running',
      'auditctl present but service state could not be confirmed (no systemd?)',
      'Without auditd, security-relevant host activity is not recorded.', 'Enable auditd via your init system.');
    else na('auditd', 'CIS 4.1', 'auditd running',
      'auditd not installed and no systemd to query (container/minimal host?)',
      'Without auditd, security-relevant host activity is not recorded.', 'Install auditd and enable it: systemctl enable --now auditd');
    const journalPersistent = (() => { try { return fs.existsSync('/var/log/journal'); } catch { return false; } })();
    const rsyslogState = await serviceState('rsyslog');
    if (journalPersistent || rsyslogState === 'active')
      pass('persistent-logging', 'CIS 4.2', 'Persistent system logging', journalPersistent ? '/var/log/journal exists (persistent journald)' : 'rsyslog active',
        'Volatile logs vanish on reboot, destroying evidence.', 'Keep persistent journald or rsyslog forwarding enabled.');
    else if (which('systemctl')) fail('persistent-logging', 'CIS 4.2', 'Persistent system logging',
      'No /var/log/journal and rsyslog is not active', 'Volatile logs vanish on reboot, destroying evidence.',
      'mkdir -p /var/log/journal and restart systemd-journald, or enable rsyslog with remote forwarding.');
    else na('persistent-logging', 'CIS 4.2', 'Persistent system logging',
      'No systemd/rsyslog state available to assess', 'Volatile logs vanish on reboot, destroying evidence.',
      'Enable persistent journald or rsyslog forwarding.');
    let timeEvidence = ''; let timeOk = false; let timeAssessed = true;
    if (which('timedatectl')) {
      const r = await run('timedatectl', ['show', '-p', 'NTPSynchronized', '-p', 'NTP'], { timeout: 10000 });
      timeEvidence = (r.stdout || r.stderr).trim().replace(/\n/g, ' ') || `timedatectl exit ${r.code}`;
      timeOk = /NTPSynchronized=yes/.test(r.stdout);
      if (r.code !== 0 && !r.stdout) timeAssessed = false;
    } else if (which('chronyc')) {
      const r = await run('chronyc', ['tracking'], { timeout: 10000 });
      timeEvidence = (r.stdout.split('\n').find((l) => /Leap status/.test(l)) || 'chronyc tracking ran').trim();
      timeOk = r.code === 0 && /Leap status\s*:\s*Normal/.test(r.stdout);
    } else { timeAssessed = false; timeEvidence = 'No timedatectl/chronyc available to assess time synchronization'; }
    if (!timeAssessed) na('time-sync', 'CIS 2.1', 'Time synchronization active', timeEvidence,
      'Skewed clocks break TLS, Kerberos and log correlation.', 'Enable systemd-timesyncd or chrony.');
    else if (timeOk) pass('time-sync', 'CIS 2.1', 'Time synchronization active', timeEvidence,
      'Accurate time is required for TLS and log correlation.', 'Keep NTP synchronization enabled.');
    else fail('time-sync', 'CIS 2.1', 'Time synchronization active', timeEvidence,
      'Skewed clocks break TLS, Kerberos and log correlation.', 'Enable systemd-timesyncd or chrony and verify synchronization.');

    // --- Kernel / network sysctls (read from /proc/sys: measured, not config) ---
    const sysctl = (name) => {
      const v = readText(`/proc/sys/${name.replace(/\./g, '/')}`);
      return v === null ? null : v.trim();
    };
    const sysctlCheck = (id, control, title, name, okValues, remediation) => {
      const v = sysctl(name);
      if (v === null) na(id, control, title, `${name} not readable under /proc/sys`, 'Kernel hardening reduces network/kernel attack surface.', remediation);
      else if (okValues.includes(v)) pass(id, control, title, `${name} = ${v}`, 'Kernel hardening value is set.', remediation);
      else fail(id, control, title, `${name} = ${v}`, 'This kernel setting weakens network/kernel hardening.', remediation);
    };
    sysctlCheck('sysctl-ip-forward', 'CIS 3.1.1', 'IP forwarding disabled', 'net.ipv4.ip_forward', ['0'],
      'sysctl -w net.ipv4.ip_forward=0 and persist in /etc/sysctl.d/ (skip only on intentional routers).');
    sysctlCheck('sysctl-accept-redirects', 'CIS 3.2.2', 'ICMP redirects not accepted', 'net.ipv4.conf.all.accept_redirects', ['0'],
      'sysctl -w net.ipv4.conf.all.accept_redirects=0 and persist in /etc/sysctl.d/.');
    sysctlCheck('sysctl-send-redirects', 'CIS 3.2.1', 'ICMP redirects not sent', 'net.ipv4.conf.all.send_redirects', ['0'],
      'sysctl -w net.ipv4.conf.all.send_redirects=0 and persist in /etc/sysctl.d/.');
    sysctlCheck('sysctl-syncookies', 'CIS 3.2.8', 'TCP SYN cookies enabled', 'net.ipv4.tcp_syncookies', ['1'],
      'sysctl -w net.ipv4.tcp_syncookies=1 and persist in /etc/sysctl.d/.');
    sysctlCheck('sysctl-rp-filter', 'CIS 3.2.7', 'Reverse path filtering enabled', 'net.ipv4.conf.all.rp_filter', ['1', '2'],
      'sysctl -w net.ipv4.conf.all.rp_filter=1 and persist in /etc/sysctl.d/.');
    sysctlCheck('sysctl-aslr', 'CIS 1.5.3', 'ASLR fully enabled', 'kernel.randomize_va_space', ['2'],
      'sysctl -w kernel.randomize_va_space=2 and persist in /etc/sysctl.d/.');
    sysctlCheck('sysctl-suid-dumpable', 'CIS 1.5.1', 'Core dumps from SUID programs restricted', 'fs.suid_dumpable', ['0'],
      'sysctl -w fs.suid_dumpable=0 and persist in /etc/sysctl.d/.');

    // --- Critical file permissions ---
    const permCheck = (id, control, title, file, maxMode, remediation) => {
      const mode = fileMode(file);
      if (mode === null) na(id, control, title, `${file} not found`, 'Loose permissions on account databases enable tampering/disclosure.', remediation);
      else if ((mode & ~maxMode) === 0) pass(id, control, title, `${file} mode ${modeStr(mode)}`,
        'Permissions are restricted.', remediation);
      else fail(id, control, title, `${file} mode ${modeStr(mode)} (expected ${modeStr(maxMode)} or stricter)`,
        'Loose permissions on account databases enable tampering/disclosure.', remediation, 'high');
    };
    permCheck('perm-passwd', 'CIS 6.1.2', '/etc/passwd permissions', '/etc/passwd', 0o644, 'chmod 644 /etc/passwd; chown root:root /etc/passwd');
    permCheck('perm-shadow', 'CIS 6.1.3', '/etc/shadow permissions', '/etc/shadow', 0o640, 'chmod 640 /etc/shadow (or 600); chown root:shadow /etc/shadow');
    permCheck('perm-group', 'CIS 6.1.4', '/etc/group permissions', '/etc/group', 0o644, 'chmod 644 /etc/group; chown root:root /etc/group');
    permCheck('perm-gshadow', 'CIS 6.1.5', '/etc/gshadow permissions', '/etc/gshadow', 0o640, 'chmod 640 /etc/gshadow (or 600)');
    permCheck('perm-crontab', 'CIS 5.1.2', '/etc/crontab permissions', '/etc/crontab', 0o600, 'chmod 600 /etc/crontab; chown root:root /etc/crontab');
    permCheck('perm-sudoers', 'CIS 5.3', '/etc/sudoers permissions', '/etc/sudoers', 0o440, 'chmod 440 /etc/sudoers; chown root:root /etc/sudoers');

    // --- /tmp mount hardening, banner, MAC, integrity tooling ---
    const mounts = readText('/proc/mounts') || '';
    const tmpMount = mounts.split('\n').map((l) => l.split(' ')).find((p) => p[1] === '/tmp');
    if (!tmpMount) na('tmp-mount', 'CIS 1.1.3', '/tmp mounted with nodev/nosuid/noexec',
      '/tmp is not a separate mount (options inherited from parent filesystem)',
      'Writable world-shared /tmp is a staging area for exploits.', 'Mount /tmp as its own filesystem/tmpfs with nodev,nosuid,noexec.');
    else {
      const opts = tmpMount[3].split(',');
      const missing = ['nodev', 'nosuid', 'noexec'].filter((o) => !opts.includes(o));
      if (!missing.length) pass('tmp-mount', 'CIS 1.1.3', '/tmp mounted with nodev/nosuid/noexec',
        `/tmp options: ${tmpMount[3]}`, 'Hardened /tmp blocks device/SUID/exec abuse.', 'Keep nodev,nosuid,noexec on /tmp.');
      else fail('tmp-mount', 'CIS 1.1.3', '/tmp mounted with nodev/nosuid/noexec',
        `/tmp options: ${tmpMount[3]} (missing ${missing.join(', ')})`,
        'Writable world-shared /tmp is a staging area for exploits.', 'Remount /tmp with nodev,nosuid,noexec.');
    }
    const banner = (readText('/etc/issue.net') || '').trim();
    if (banner) pass('login-banner', 'CIS 1.7', 'Login warning banner present', `/etc/issue.net: "${banner.slice(0, 80)}"`,
      'Banners support legal notice for unauthorized access.', 'Keep the banner accurate and approved by counsel.');
    else fail('login-banner', 'CIS 1.7', 'Login warning banner present', '/etc/issue.net is empty or missing',
      'Banners support legal notice for unauthorized access.', 'Write an approved warning banner to /etc/issue.net and set SSH Banner /etc/issue.net.');
    let macEvidence = ''; let macOk = false; let macAssessed = true;
    if (which('getenforce')) {
      const r = await run('getenforce', [], { timeout: 10000 });
      macEvidence = `SELinux: ${(r.stdout || r.stderr).trim()}`;
      macOk = /Enforcing/.test(r.stdout);
    } else if (which('aa-status')) {
      const r = await run('aa-status', ['--enabled'], { timeout: 10000 });
      macEvidence = `AppArmor aa-status --enabled exit ${r.code}`;
      macOk = r.code === 0;
    } else if (fs.existsSync('/sys/module/apparmor')) {
      macEvidence = 'AppArmor kernel module present; enforcement state not queried (aa-status missing)';
      macAssessed = false;
    } else { macEvidence = 'Neither SELinux (getenforce) nor AppArmor (aa-status) found'; }
    if (!macAssessed) na('mac-enforcing', 'CIS 1.6', 'Mandatory access control enforcing', macEvidence,
      'MAC contains compromised services.', 'Enable SELinux enforcing or AppArmor with enforced profiles.');
    else if (macOk) pass('mac-enforcing', 'CIS 1.6', 'Mandatory access control enforcing', macEvidence,
      'MAC contains compromised services.', 'Keep MAC enforcing; review denials instead of disabling.');
    else fail('mac-enforcing', 'CIS 1.6', 'Mandatory access control enforcing', macEvidence,
      'Without MAC, a compromised service has full user-level access.', 'Enable SELinux enforcing or AppArmor with enforced profiles.');
    if (which('aide')) pass('file-integrity-tool', 'CIS 1.3.1', 'File integrity monitoring installed',
      `aide found at ${which('aide')}`, 'Integrity monitoring detects unauthorized system changes.',
      'Initialize the AIDE database and schedule regular checks.');
    else fail('file-integrity-tool', 'CIS 1.3.1', 'File integrity monitoring installed',
      'aide not found in PATH', 'Integrity monitoring detects unauthorized system changes.',
      'Install AIDE (or equivalent FIM) and schedule regular checks.');

    // --- Insecure legacy services listening ---
    const tcp = `${readText('/proc/net/tcp') || ''}\n${readText('/proc/net/tcp6') || ''}`;
    const listening = new Set();
    for (const line of tcp.split('\n').slice(1)) {
      const parts = line.trim().split(/\s+/);
      if (parts[3] === '0A' && parts[1]) listening.add(parseInt(parts[1].split(':')[1], 16));
    }
    const legacy = [21, 23, 512, 513, 514].filter((p) => listening.has(p));
    if (!tcp.trim()) na('legacy-services', 'CIS 2.2', 'No insecure legacy services listening',
      '/proc/net/tcp not readable', 'Telnet/FTP/r-services transmit credentials in clear text.',
      'Disable telnet/ftp/rsh/rlogin/rexec services.');
    else if (!legacy.length) pass('legacy-services', 'CIS 2.2', 'No insecure legacy services listening',
      `Listening TCP ports checked; none of 21/23/512/513/514 present (${listening.size} listener(s) total)`,
      'Telnet/FTP/r-services transmit credentials in clear text.', 'Keep legacy clear-text services disabled.', 'high');
    else fail('legacy-services', 'CIS 2.2', 'No insecure legacy services listening',
      `Legacy service port(s) listening: ${legacy.join(', ')}`,
      'Telnet/FTP/r-services transmit credentials in clear text.', 'Disable telnet/ftp/rsh/rlogin/rexec services.', 'critical');
  } else if (IS_WIN) {
    // Best-effort Windows checks; anything unmeasurable is NOT_ASSESSED.
    // (Not live-tested on real Windows yet -- see docs/FEATURE_MATRIX.md.)
    const ps = async (script) => run('powershell', ['-NoProfile', '-Command', script], { timeout: 30000 });
    const fw = await ps('(Get-NetFirewallProfile | Select-Object -ExpandProperty Enabled) -join ","');
    if (fw.code === 0 && fw.stdout.trim()) {
      const states = fw.stdout.trim().split(',').map((s) => s.trim());
      if (states.every((s) => /True/i.test(s))) pass('win-firewall', 'CIS Win 9.1', 'Windows Firewall enabled (all profiles)',
        `Profile states: ${states.join(', ')}`, 'Host firewall limits lateral movement.', 'Enable all firewall profiles.', 'high');
      else fail('win-firewall', 'CIS Win 9.1', 'Windows Firewall enabled (all profiles)',
        `Profile states: ${states.join(', ')}`, 'Disabled profiles expose services.', 'Enable all firewall profiles.', 'high');
    } else na('win-firewall', 'CIS Win 9.1', 'Windows Firewall enabled (all profiles)',
      `Get-NetFirewallProfile failed: ${(fw.stderr || fw.error).trim().slice(0, 160)}`,
      'Host firewall limits lateral movement.', 'Enable all firewall profiles.', 'high');
    const guest = await ps('(Get-LocalUser -Name Guest).Enabled');
    if (guest.code === 0 && /True|False/i.test(guest.stdout)) {
      if (/False/i.test(guest.stdout)) pass('win-guest', 'CIS Win 2.3.1', 'Guest account disabled',
        'Guest Enabled=False', 'Guest access bypasses accountability.', 'Disable the Guest account.');
      else fail('win-guest', 'CIS Win 2.3.1', 'Guest account disabled', 'Guest Enabled=True',
        'Guest access bypasses accountability.', 'Disable the Guest account.', 'high');
    } else na('win-guest', 'CIS Win 2.3.1', 'Guest account disabled',
      `Get-LocalUser failed: ${(guest.stderr || guest.error).trim().slice(0, 160)}`,
      'Guest access bypasses accountability.', 'Disable the Guest account.');
    const smb1 = await ps('(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).State');
    if (smb1.code === 0 && smb1.stdout.trim()) {
      if (/Disabled/i.test(smb1.stdout)) pass('win-smb1', 'CIS Win 18.3', 'SMBv1 disabled', `SMB1Protocol state: ${smb1.stdout.trim()}`,
        'SMBv1 is exploited by ransomware worms (EternalBlue).', 'Keep SMBv1 disabled.', 'critical');
      else fail('win-smb1', 'CIS Win 18.3', 'SMBv1 disabled', `SMB1Protocol state: ${smb1.stdout.trim()}`,
        'SMBv1 is exploited by ransomware worms (EternalBlue).', 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol', 'critical');
    } else na('win-smb1', 'CIS Win 18.3', 'SMBv1 disabled',
      `Feature query failed (may need elevation): ${(smb1.stderr || smb1.error).trim().slice(0, 160)}`,
      'SMBv1 is exploited by ransomware worms (EternalBlue).', 'Disable SMBv1.');
    const rdp = await ps("(Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server').fDenyTSConnections");
    if (rdp.code === 0 && /[01]/.test(rdp.stdout)) {
      if (rdp.stdout.trim() === '1') pass('win-rdp', 'CIS Win 18.9', 'Remote Desktop disabled or restricted',
        'fDenyTSConnections=1', 'Exposed RDP is a top ransomware entry point.', 'Keep RDP disabled or behind VPN/MFA gateway.', 'high');
      else fail('win-rdp', 'CIS Win 18.9', 'Remote Desktop disabled or restricted',
        'fDenyTSConnections=0 (RDP enabled)', 'Exposed RDP is a top ransomware entry point.',
        'Disable RDP or restrict it to a VPN/MFA gateway with NLA.', 'high');
    } else na('win-rdp', 'CIS Win 18.9', 'Remote Desktop disabled or restricted',
      `Registry query failed: ${(rdp.stderr || rdp.error).trim().slice(0, 160)}`,
      'Exposed RDP is a top ransomware entry point.', 'Disable RDP or restrict it behind VPN/MFA.');
  } else if (IS_MAC) {
    // Best-effort macOS checks (not live-tested on a Mac yet).
    const fw = await run('/usr/libexec/ApplicationFirewall/socketfilterfw', ['--getglobalstate'], { timeout: 15000 });
    if (/enabled/i.test(fw.stdout)) pass('mac-firewall', 'CIS macOS 2.6', 'macOS application firewall enabled',
      fw.stdout.trim().slice(0, 160), 'Host firewall limits exposed services.', 'Enable the macOS firewall.', 'high');
    else if (fw.stdout.trim()) fail('mac-firewall', 'CIS macOS 2.6', 'macOS application firewall enabled',
      fw.stdout.trim().slice(0, 160), 'Host firewall limits exposed services.',
      'sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on', 'high');
    else na('mac-firewall', 'CIS macOS 2.6', 'macOS application firewall enabled',
      `socketfilterfw failed: ${(fw.stderr || fw.error).trim().slice(0, 160)}`,
      'Host firewall limits exposed services.', 'Enable the macOS firewall.', 'high');
    const fv = await run('fdesetup', ['status'], { timeout: 15000 });
    if (/FileVault is On/i.test(fv.stdout)) pass('mac-filevault', 'CIS macOS 2.5', 'FileVault disk encryption on',
      fv.stdout.trim().slice(0, 160), 'Disk encryption protects data on lost/stolen devices.', 'Keep FileVault on.', 'high');
    else if (fv.stdout.trim()) fail('mac-filevault', 'CIS macOS 2.5', 'FileVault disk encryption on',
      fv.stdout.trim().slice(0, 160), 'Disk encryption protects data on lost/stolen devices.', 'Enable FileVault.', 'high');
    else na('mac-filevault', 'CIS macOS 2.5', 'FileVault disk encryption on',
      `fdesetup failed: ${(fv.stderr || fv.error).trim().slice(0, 160)}`,
      'Disk encryption protects data on lost/stolen devices.', 'Enable FileVault.', 'high');
    const sip = await run('csrutil', ['status'], { timeout: 15000 });
    if (/enabled/i.test(sip.stdout)) pass('mac-sip', 'CIS macOS 1.3', 'System Integrity Protection enabled',
      sip.stdout.trim().slice(0, 160), 'SIP protects system files from tampering.', 'Keep SIP enabled.');
    else if (sip.stdout.trim()) fail('mac-sip', 'CIS macOS 1.3', 'System Integrity Protection enabled',
      sip.stdout.trim().slice(0, 160), 'SIP protects system files from tampering.', 'Re-enable SIP from Recovery (csrutil enable).', 'high');
    else na('mac-sip', 'CIS macOS 1.3', 'System Integrity Protection enabled',
      `csrutil failed: ${(sip.stderr || sip.error).trim().slice(0, 160)}`,
      'SIP protects system files from tampering.', 'Keep SIP enabled.');
  } else {
    na('platform', 'CIS', 'CIS-style assessment', `No SCA check set for platform ${process.platform}`,
      'Configuration assessment needs platform-specific checks.', 'Use a supported agent platform (Linux/Windows/macOS).');
  }

  const finishedAt = new Date().toISOString();
  const result = {
    scanId: `sca-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    benchmark: 'CIS-style (Eyeofhorus agent checks)',
    targetOS: osPretty(), platform: process.platform, hostname: os.hostname(),
    startedAt, finishedAt, checks,
    passCount: checks.filter((c) => c.result === 'PASSED').length,
    failCount: checks.filter((c) => c.result === 'FAILED').length,
    notAssessedCount: checks.filter((c) => c.result === 'NOT_ASSESSED').length,
  };
  writeJson(stateFile(cfg, 'last-sca.json'), result);
  return result;
}

// ---------------------------------------------------------------------------
// DNS blocking: agent-managed hosts-file sinkhole with rollback.
// Enforcement level (labelled everywhere): exact host + www via the system
// resolver. DNS-over-HTTPS, direct-IP traffic and other subdomains bypass
// a hosts file; this is endpoint DNS filtering, not network DNS control.
// ---------------------------------------------------------------------------
const DNS_SECTION_BEGIN = '# BEGIN EYEOFHORUS DNS BLOCKLIST - managed by eyeofhorus-agent, do not edit';
const DNS_SECTION_END = '# END EYEOFHORUS DNS BLOCKLIST';
function dnsHostsPath(cfg) {
  if (cfg.dnsHostsPath) return cfg.dnsHostsPath;
  if (IS_WIN) return path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'drivers', 'etc', 'hosts');
  return '/etc/hosts';
}
function dnsState(cfg) {
  return readJson(stateFile(cfg, 'dns-blocklist.json'), { domains: [], updatedAt: null });
}
function normalizeDnsDomain(raw) {
  const d = String(raw || '').trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0].split(':')[0].replace(/\.$/, '');
  return /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(d) ? d : null;
}
function renderHostsWithBlocklist(original, domains) {
  const lines = String(original || '').split('\n');
  const kept = [];
  let inSection = false;
  for (const line of lines) {
    if (line.trim() === DNS_SECTION_BEGIN) { inSection = true; continue; }
    if (line.trim() === DNS_SECTION_END) { inSection = false; continue; }
    if (!inSection) kept.push(line);
  }
  while (kept.length && kept[kept.length - 1].trim() === '') kept.pop();
  if (domains.length) {
    kept.push(DNS_SECTION_BEGIN);
    for (const domain of domains) {
      kept.push(`0.0.0.0 ${domain}`);
      kept.push(`:: ${domain}`);
      if (!domain.startsWith('www.')) {
        kept.push(`0.0.0.0 www.${domain}`);
        kept.push(`:: www.${domain}`);
      }
    }
    kept.push(DNS_SECTION_END);
  }
  return kept.join('\n') + '\n';
}
async function verifyResolution(domain) {
  try {
    const addresses = await dns.promises.lookup(domain, { all: true });
    const addrs = addresses.map((a) => a.address);
    return { domain, addresses: addrs, sinkholed: addrs.length > 0 && addrs.every((a) => a === '0.0.0.0' || a === '::') };
  } catch (e) {
    return { domain, addresses: [], sinkholed: false, error: String(e.code || e.message || e) };
  }
}
async function applyDnsBlocklist(cfg, domains, reason) {
  const hostsPath = dnsHostsPath(cfg);
  const sorted = [...new Set(domains.map(normalizeDnsDomain).filter(Boolean))].sort();
  let original;
  try { original = fs.readFileSync(hostsPath, 'utf8'); }
  catch (e) { throw new Error(`cannot read hosts file ${hostsPath}: ${e.message} — domain NOT blocked on this host`); }
  // One-time backup of the pre-Eyeofhorus hosts file for manual rollback.
  const backupPath = stateFile(cfg, 'hosts.backup');
  if (!fs.existsSync(backupPath)) {
    try { writeJson(stateFile(cfg, 'hosts-backup-meta.json'), { hostsPath, backedUpAt: new Date().toISOString() }); fs.writeFileSync(backupPath, original); }
    catch { /* backup is best-effort; managed section is itself removable */ }
  }
  const next = renderHostsWithBlocklist(original, sorted);
  try {
    fs.writeFileSync(hostsPath, next);
  } catch (e) {
    throw new Error(`cannot write hosts file ${hostsPath} (${e.code || e.message}); agent needs root/Administrator for DNS enforcement — domain NOT blocked on this host`);
  }
  writeJson(stateFile(cfg, 'dns-blocklist.json'), { domains: sorted, hostsPath, updatedAt: new Date().toISOString(), reason });
  await flushDns().catch(() => null); // cache flush is best-effort
  return { domains: sorted, hostsPath };
}
async function dnsBlock(cfg, domainRaw, category) {
  const domain = normalizeDnsDomain(domainRaw);
  if (!domain) throw new Error(`invalid domain: ${domainRaw}`);
  const state = dnsState(cfg);
  const applied = await applyDnsBlocklist(cfg, [...state.domains, domain], `block ${domain}`);
  const verification = await verifyResolution(domain);
  const dnsEvent = {
    id: `dns-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    timestamp: new Date().toISOString(), domain, category: category || 'Blocked domain',
    action: verification.sinkholed ? 'BLOCKED BY EYEOFHORUS DNS SHIELD' : 'BLOCK APPLIED - VERIFICATION INCONCLUSIVE',
    source: 'agent-verification',
    detail: `hosts-file sinkhole in ${applied.hostsPath}; lookup returned ${verification.addresses.join(', ') || verification.error || 'no addresses'}`,
  };
  queueDnsEvent(cfg, dnsEvent);
  return {
    blocked: domain, via: 'hosts-file sinkhole', hostsPath: applied.hostsPath,
    domains: applied.domains, verification, dnsEvent,
    detail: verification.sinkholed
      ? `${domain} now resolves to ${verification.addresses.join(', ')} via the managed hosts section in ${applied.hostsPath}`
      : `hosts section written to ${applied.hostsPath} but lookup returned ${verification.addresses.join(', ') || verification.error}; resolver may bypass hosts file (DoH/cache)`,
    enforcement: 'exact host + www via system resolver; DoH/direct-IP/other subdomains bypass hosts-file blocking',
  };
}
async function dnsUnblock(cfg, domainRaw, category) {
  const domain = normalizeDnsDomain(domainRaw);
  if (!domain) throw new Error(`invalid domain: ${domainRaw}`);
  const state = dnsState(cfg);
  const applied = await applyDnsBlocklist(cfg, state.domains.filter((d) => d !== domain), `unblock ${domain}`);
  const verification = await verifyResolution(domain);
  const dnsEvent = {
    id: `dns-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    timestamp: new Date().toISOString(), domain, category: category || 'Unblocked domain',
    action: 'ALLOWED', source: 'agent-verification',
    detail: `hosts-file entries removed from ${applied.hostsPath} (rollback); lookup returned ${verification.addresses.join(', ') || verification.error || 'no addresses'}`,
  };
  queueDnsEvent(cfg, dnsEvent);
  return {
    unblocked: domain, via: 'hosts-file rollback', hostsPath: applied.hostsPath,
    domains: applied.domains, verification, dnsEvent,
    detail: `${domain} removed from the managed hosts section in ${applied.hostsPath}`,
    enforcement: 'exact host + www via system resolver; DoH/direct-IP/other subdomains bypass hosts-file blocking',
  };
}
async function dnsStatus(cfg) {
  const state = dnsState(cfg);
  const verifications = [];
  for (const domain of state.domains) verifications.push(await verifyResolution(domain));
  return {
    domains: state.domains, hostsPath: dnsHostsPath(cfg), updatedAt: state.updatedAt,
    verifications,
    enforcement: 'exact host + www via system resolver; DoH/direct-IP/other subdomains bypass hosts-file blocking',
  };
}
// Reconcile local enforcement with the console blocklist (blocks queued
// while this agent was offline, unblocks issued to other agents, etc.).
async function syncDnsBlocklist(cfg) {
  if (!cfg.agentId) return null;
  const res = await api(cfg, 'GET', `/api/agents/${encodeURIComponent(cfg.agentId)}/dns-blocklist`);
  const wanted = (res.domains || []).map(normalizeDnsDomain).filter(Boolean).sort();
  const current = [...dnsState(cfg).domains].sort();
  if (JSON.stringify(wanted) === JSON.stringify(current)) return { synced: true, changed: false, domains: wanted };
  const applied = await applyDnsBlocklist(cfg, wanted, 'console blocklist sync');
  log(`DNS blocklist synced from console: [${applied.domains.join(', ')}] via ${applied.hostsPath}`);
  return { synced: true, changed: true, domains: applied.domains };
}
// DNS query logging: verification lookups (above) plus best-effort parsing
// of a local dnsmasq log when present. Without a resolver log there is no
// honest way for a userland agent to observe other processes' DNS queries,
// so nothing is invented.
function queueDnsEvent(cfg, event) {
  const queue = readJson(stateFile(cfg, 'dns-events-queue.json'), []);
  queue.push(event);
  writeJson(stateFile(cfg, 'dns-events-queue.json'), queue.slice(-200));
}
function collectResolverDnsLogs(cfg) {
  const logPath = cfg.dnsmasqLogPath || '/var/log/dnsmasq.log';
  let text;
  try { text = fs.readFileSync(logPath, 'utf8'); } catch { return 0; }
  const statePath = stateFile(cfg, 'dnsmasq-offset.json');
  const prev = readJson(statePath, { offset: 0 });
  const offset = prev.offset <= text.length ? prev.offset : 0;
  const fresh = text.slice(offset);
  writeJson(statePath, { offset: text.length });
  let added = 0;
  for (const line of fresh.split('\n')) {
    const q = /query\[[A-Z]+\]\s+(\S+)\s+from\s+(\S+)/.exec(line);
    const blocked = /config\s+(\S+)\s+is\s+(0\.0\.0\.0|::)/.exec(line);
    if (q) {
      const domain = normalizeDnsDomain(q[1]);
      if (!domain) continue;
      const isBlocked = dnsState(cfg).domains.some((d) => domain === d || domain === `www.${d}`);
      queueDnsEvent(cfg, {
        timestamp: new Date().toISOString(), domain, category: isBlocked ? 'Blocked domain' : 'DNS query',
        action: isBlocked ? 'BLOCKED BY EYEOFHORUS DNS SHIELD' : 'ALLOWED',
        clientIp: q[2], source: 'dnsmasq-log', detail: line.trim().slice(0, 240),
      });
      added++;
    } else if (blocked) {
      queueDnsEvent(cfg, {
        timestamp: new Date().toISOString(), domain: blocked[1].toLowerCase(), category: 'Blocked domain',
        action: 'BLOCKED BY EYEOFHORUS DNS SHIELD', source: 'dnsmasq-log', detail: line.trim().slice(0, 240),
      });
      added++;
    }
    if (added >= 100) break;
  }
  return added;
}
async function flushDnsEvents(cfg) {
  collectResolverDnsLogs(cfg);
  const queue = readJson(stateFile(cfg, 'dns-events-queue.json'), []);
  if (!queue.length || !cfg.agentId) return;
  await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`, { kind: 'dns', events: queue });
  writeJson(stateFile(cfg, 'dns-events-queue.json'), []);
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
    case 'sca_scan': return scaScan(cfg);
    case 'dns_block': return dnsBlock(cfg, p.domain, p.category);
    case 'dns_unblock': return dnsUnblock(cfg, p.domain, p.category);
    case 'dns_status': return dnsStatus(cfg);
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
  if (typeof res.scaIntervalHours === 'number' && res.scaIntervalHours !== cfg.scaIntervalHours) {
    cfg.scaIntervalHours = res.scaIntervalHours;
    saveConfig(cfg);
    log(`SCA schedule updated from console: every ${cfg.scaIntervalHours}h (0 = disabled)`);
  }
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

  syncDnsBlocklist(cfg).catch((e) => log(`DNS blocklist sync failed: ${e.message}`));
  flushDnsEvents(cfg).catch(() => {});
  let lastHeartbeat = Date.now(), lastInventory = Date.now(), lastCanaryCheck = 0, lastUpdateCheck = Date.now();
  let lastDnsSync = Date.now();
  const scaState = readJson(stateFile(cfg, 'last-sca.json'), null);
  let lastSca = scaState?.finishedAt ? Date.parse(scaState.finishedAt) || Date.now() : 0;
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
    if (now - lastDnsSync >= 60000) {
      lastDnsSync = now;
      syncDnsBlocklist(cfg).catch((e) => log(`DNS blocklist sync failed: ${e.message}`));
      flushDnsEvents(cfg).catch(() => {});
    }
    if (cfg.scaIntervalHours > 0 && now - lastSca >= cfg.scaIntervalHours * 3600 * 1000) {
      lastSca = now;
      log('scheduled SCA/CIS hardening scan starting');
      scaScan(cfg)
        .then((r) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`, { kind: 'sca', sca: r }))
        .catch((e) => log(`scheduled SCA scan failed: ${e.message}`));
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
    case 'sca': {
      const result = await scaScan(cfg);
      console.log(JSON.stringify(result, null, 2));
      if (cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`, { kind: 'sca', sca: result }).catch(() => {});
      return;
    }
    case 'dns-block': {
      console.log(JSON.stringify(await dnsBlock(cfg, args._[1], 'Blocked domain (agent CLI)'), null, 2));
      return;
    }
    case 'dns-unblock': {
      console.log(JSON.stringify(await dnsUnblock(cfg, args._[1], 'Unblocked domain (agent CLI)'), null, 2));
      return;
    }
    case 'dns-status': {
      console.log(JSON.stringify(await dnsStatus(cfg), null, 2));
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
      console.error(`unknown command: ${command} (run|enroll|status|scan|sca|dns-block|dns-unblock|dns-status|update-signatures|check-update|rollback-update|uninstall|stop)`);
      process.exit(2);
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  main().catch((e) => { console.error(`eyeofhorus-agent: ${e.message}`); process.exit(1); });
}

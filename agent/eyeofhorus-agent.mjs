#!/usr/bin/env node
// Cyverax Horus Shield endpoint agent daemon (cross-platform, zero dependencies, Node >= 18).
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
//   - file-integrity monitoring (FIM): SHA-256 baseline of critical files
//     (configurable), periodic checks, created/modified/deleted/mode
//     events shipped to the console (alerts there);
//   - persistence/foothold inventory (systemd/cron/autostart, Windows
//     Run keys/scheduled tasks/services/Startup, macOS LaunchAgents/
//     LaunchDaemons/cron) with transparent heuristic scoring, and
//     console-ordered foothold quarantine (disable the persistence entry
//     reversibly + quarantine the executable when it is not a system
//     binary);
//   - behavioral prevention (NGAV depth): process spawn/exec polling
//     with parent-child lineage (Linux /proc; Windows CIM / macOS ps
//     implemented, untested on real machines), shell-by-non-shell,
//     download-pipe-to-shell, credential-access and mass-rename/entropy
//     heuristics, exploit-mitigation posture (ASLR/NX/RELRO via SCA),
//     and policy-gated kill-tree/quarantine actions (monitor+dry-run
//     by default; severity 1-6 AI-handled, 7+ escalates in console);
//   - NGAV depth (Phase 6A): real-time file monitoring (inotify on
//     Linux via fs.watch; ReadDirectoryChangesW/FSEvents code paths on
//     Windows/macOS, untested), deep string/YARA scanning of suspicious
//     files, browser credential-store access detection, script-log
//     ingestion (shell history/audit tail on Linux/macOS, PowerShell
//     ScriptBlock 4104 on Windows, untested), removable-media mount
//     events with autorun/root-executable inspection, process-memory
//     anomaly checks (deleted exe/memfd/RWX), PID-reuse-safe verified
//     kill-tree, and a mutual self-protection watchdog;
//   - native scan sidecar (phase 18): when native/horus-scan[.exe] sits
//     beside the daemon (Rust, source in native/horus-scan), the hash
//     walk, neural feature extraction, and deep string scan run in that
//     parallel sidecar process; outputs are golden-tested identical to
//     the JS implementation, which remains the automatic fallback when
//     the binary is missing, wrong-arch, fails its INTEGRITY.json hash,
//     or errors (EOH_NATIVE_SCAN=off forces JS; =/path overrides);
//   - local status UI on http://127.0.0.1:<statusPort> (protection state,
//     signature freshness, last scan, scan-now). Windows ships a tray
//     (NotifyIcon) script + Start Menu shortcut, macOS a status app +
//     LaunchAgent notifications; both open the same loopback page.
//
// Usage:
//   eyeofhorus-agent.mjs run [--config path]
//   eyeofhorus-agent.mjs enroll --server URL --key KEY [--config path]
//        [--tls-pin PIN]  (self-signed console: base64 SHA-256 of the
//        console cert public key, as embedded by the Deploy Agent
//        script / EOH_TLS_PIN; verified before any credential is sent)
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
import tls from 'node:tls';
import crypto from 'node:crypto';
import { spawn, spawnSync, execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import dns from 'node:dns';
import zlib from 'node:zlib';

export const AGENT_VERSION = '1.0.0';
const IS_WIN = process.platform === 'win32';
const IS_MAC = process.platform === 'darwin';
const SELF = fileURLToPath(import.meta.url);

// Phase 41: bounded local reads + child processes. Every spawnSync
// below carries an explicit timeout and maxBuffer (a hung or spewing
// probe -- ioreg/reg/powershell/which/id -- could wedge the daemon or
// balloon its memory), and local files are read capped or in chunks
// instead of whole (config/state/hosts/logs/canary targets).
function readFileCappedSync(file, maxBytes) {
  const fd = fs.openSync(file, 'r');
  try {
    const chunks = [];
    let total = 0;
    for (;;) {
      const want = Math.min(64 * 1024, maxBytes + 1 - total);
      if (want <= 0) break;
      const buf = Buffer.alloc(want);
      const n = fs.readSync(fd, buf, 0, want, null);
      if (n === 0) break;
      chunks.push(buf.subarray(0, n));
      total += n;
      if (total > maxBytes) break;
    }
    if (total > maxBytes)
      throw new Error(`local file ${file} exceeds the ${maxBytes}-byte read cap; refusing to load it`);
    return Buffer.concat(chunks, total);
  } finally { fs.closeSync(fd); }
}
/** First maxBytes of a file (entropy/maps/cmdline probes). */
function readHeadSync(file, maxBytes) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(maxBytes);
    let total = 0;
    while (total < maxBytes) {
      const n = fs.readSync(fd, buf, total, maxBytes - total, null);
      if (n === 0) break;
      total += n;
    }
    return buf.subarray(0, total);
  } finally { fs.closeSync(fd); }
}
/** Chunked SHA-256: hashing a large file never buffers it whole. */
function sha256File(file) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(64 * 1024);
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally { fs.closeSync(fd); }
  return hash.digest('hex');
}

// --- Update boot shim (phase 11): earliest possible health gate -----
// A new build can crash before runDaemon() is ever reached (module
// load, top-level init). This self-contained shim runs before any
// other agent code on `run`: it counts boots of an unconfirmed build
// and, past the budget, restores the backed-up previous build and
// restarts into it. Keep it dependency-free (fs/path/crypto/spawn).
(function updateBootShim() {
  try {
    if (process.argv[2] !== 'run') return;
    if (!process.argv[1] || path.resolve(process.argv[1]) !== SELF) return;
    const args = process.argv.slice(3);
    let configPath = process.env.EOH_AGENT_CONFIG || '';
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '--config' && args[i + 1]) configPath = args[i + 1];
      if (args[i].startsWith('--config=')) configPath = args[i].slice(9);
    }
    if (!configPath) {
      configPath = IS_WIN
        ? path.join(process.env.ProgramData || 'C:\\ProgramData', 'EyeOfHorusAgent', 'config.json')
        : IS_MAC ? '/Library/Application Support/EyeOfHorusAgent/config.json'
        : '/etc/eyeofhorus-agent/config.json';
    }
    let cfg = {};
    try { cfg = JSON.parse(readFileCappedSync(configPath, 1024 * 1024).toString('utf8')); } catch { return; }
    const stateDir = cfg.stateDir || path.join(path.dirname(configPath), 'state');
    const pendingPath = path.join(stateDir, 'update-pending.json');
    let pending = null;
    try { pending = JSON.parse(readFileCappedSync(pendingPath, 1024 * 1024).toString('utf8')); } catch { return; }
    if (!pending?.toVersion || pending.kind === 'auto-rollback') return;
    if (pending.toVersion !== AGENT_VERSION) return; // runDaemon clears it
    const maxAttempts = Math.max(1, Number(process.env.EOH_UPDATE_MAX_BOOT_ATTEMPTS) || 3);
    pending.attempts = (Number(pending.attempts) || 0) + 1;
    pending.lastBootAt = new Date().toISOString();
    pending.lastBootPid = process.pid;
    const writeJsonSync = (file, value) => {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      const tmp = `${file}.tmp-${process.pid}`;
      fs.writeFileSync(tmp, JSON.stringify(value, null, 2), { mode: 0o600 });
      fs.renameSync(tmp, file);
    };
    if (pending.attempts <= maxAttempts) { writeJsonSync(pendingPath, pending); return; }
    const backupDir = path.join(stateDir, 'updates', 'backup');
    const backupFile = path.join(backupDir, 'eyeofhorus-agent.mjs');
    let meta = null;
    try { meta = JSON.parse(readFileCappedSync(path.join(backupDir, 'backup.json'), 1024 * 1024).toString('utf8')); } catch {}
    if (!meta?.version || !fs.existsSync(backupFile)) return;
    let backupBytes;
    try { backupBytes = readFileCappedSync(backupFile, 16 * 1024 * 1024); } catch { return; }
    const sha = crypto.createHash('sha256').update(backupBytes).digest('hex');
    if (meta.sha256 && meta.sha256 !== sha) return;
    const vm = /AGENT_VERSION\s*=\s*'([^']+)'/.exec(backupBytes.toString('utf8'));
    if (!vm || vm[1] !== meta.version) return;
    if (spawnSync(process.execPath, ['--check', backupFile], { timeout: 30000, maxBuffer: 1024 * 1024 }).status !== 0) return;
    // Preserve the failed build, restore the previous one atomically.
    try {
      const failedDir = path.join(stateDir, 'updates', `failed-${pending.toVersion}`);
      fs.mkdirSync(failedDir, { recursive: true });
      fs.copyFileSync(SELF, path.join(failedDir, 'eyeofhorus-agent.mjs'));
      writeJsonSync(path.join(failedDir, 'failed.json'), {
        version: pending.toVersion, fromVersion: pending.fromVersion,
        attempts: pending.attempts, appliedAt: pending.appliedAt,
        autoRolledBackAt: new Date().toISOString(),
      });
    } catch { /* forensics best-effort */ }
    const tmpSelf = `${SELF}.tmp-${process.pid}`;
    fs.writeFileSync(tmpSelf, backupBytes, { mode: 0o755 });
    fs.renameSync(tmpSelf, SELF);
    writeJsonSync(pendingPath, {
      kind: 'auto-rollback', fromVersion: pending.toVersion,
      toVersion: meta.version, failedVersion: pending.toVersion,
      attempts: pending.attempts, appliedAt: new Date().toISOString(),
    });
    try {
      writeJsonSync(path.join(stateDir, 'authorized-shutdown.json'),
        { at: new Date().toISOString(), reason: `auto-rollback to ${meta.version}` });
    } catch {}
    console.log(`[eyeofhorus-agent] auto-rollback: ${pending.toVersion} never confirmed after ${pending.attempts} boots; restored ${meta.version}`);
    if (process.env.EOH_UPDATE_NO_RESTART !== '1') {
      const child = spawn(process.execPath, [SELF, 'run', '--config', configPath],
        { detached: true, stdio: 'ignore' });
      child.unref();
    }
    process.exit(0);
  } catch { /* shim must never break a healthy boot */ }
})();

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
  try { cfg = JSON.parse(readFileCappedSync(configPath, 1024 * 1024).toString('utf8')); } catch { /* not enrolled yet */ }
  cfg = {
    server: (args.server || cfg.server || process.env.EOH_SERVER || 'http://localhost:3000').replace(/\/+$/, ''),
    // Console TLS pin for a self-signed console cert (phase 23): base64
    // SHA-256 of the cert SubjectPublicKeyInfo (curl --pinnedpubkey
    // value), or the cert SHA-256 fingerprint as hex. Set by the Deploy
    // Agent script; persisted in config so heartbeats keep pinning.
    tlsPin: String(args['tls-pin'] || cfg.tlsPin || process.env.EOH_TLS_PIN || '').trim(),
    // Own CA (phase 33): root CA certificate embedded by the Deploy
    // Agent installer (file) or returned at enrollment (PEM in
    // config), plus the per-agent mTLS client cert/key issued at
    // enrollment. Config file is mode 0600.
    caCertFile: String(args['ca-cert'] || cfg.caCertFile || process.env.EOH_CA_CERT || '').trim(),
    caCertPem: cfg.caCertPem || '',
    clientCertPem: cfg.clientCertPem || '',
    clientKeyPem: cfg.clientKeyPem || '',
    clientChainPem: cfg.clientChainPem || '',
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
    fimPaths: Array.isArray(cfg.fimPaths) && cfg.fimPaths.length ? cfg.fimPaths.map(String) : defaultFimPaths(),
    fimIntervalSec: Number(cfg.fimIntervalSec ?? 300),
    persistenceIntervalHours: Number(cfg.persistenceIntervalHours ?? 24),
    statusPort: Number(cfg.statusPort ?? 8917),
    // Horus Sentinel desktop settings (phase 56): real, persisted,
    // applied by the agent service. Removal is NOT a setting --
    // tamper lock keeps uninstall console-only.
    sentinel: {
      firewall: cfg.sentinel?.firewall !== false,
      webShield: cfg.sentinel?.webShield !== false,
      realtime: cfg.sentinel?.realtime !== false,
    },
    watchdog: cfg.watchdog !== false,
    abuseChAuthKey: cfg.abuseChAuthKey || process.env.ABUSE_CH_AUTH_KEY || '',
    // Client binding (pre-bound installer) + update-framework connection.
    instanceId: args.instance || cfg.instanceId || process.env.EOH_INSTANCE_ID || '',
    licenseId: cfg.licenseId || process.env.EOH_LICENSE_ID || '',
    bindingToken: cfg.bindingToken || (String(cfg.key || '').startsWith('eoh_bind_') ? cfg.key : ''),
    updateServerUrl: (args['update-server'] || cfg.updateServerUrl || process.env.EOH_UPDATE_SERVER || '').replace(/\/+$/, ''),
    updateChannel: cfg.updateChannel || 'stable',
    updatePublicKeyPem: cfg.updatePublicKeyPem || process.env.EOH_UPDATE_PUBLIC_KEY_PEM || '',
    updateToken: cfg.updateToken || process.env.EOH_UPDATE_TOKEN || '',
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
      return readFileCappedSync('/etc/machine-id', 4096).toString('utf8').trim();
    if (IS_MAC) {
      const r = spawnSync('ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8', timeout: 10000, maxBuffer: 4 * 1024 * 1024 });
      const m = /IOPlatformUUID"\s*=\s*"([^"]+)"/.exec(r.stdout || '');
      if (m) return m[1];
    }
    if (IS_WIN) {
      const r = spawnSync('reg', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Cryptography', '/v', 'MachineGuid'], { encoding: 'utf8', timeout: 10000, maxBuffer: 1024 * 1024, windowsHide: true });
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
function defaultFimPaths() {
  // Critical system files whose silent change is a classic foothold /
  // privilege-escalation signal. Directories are expanded one level.
  // Missing/unreadable entries are reported in FIM status, never faked.
  if (IS_WIN) {
    const sys = process.env.SystemRoot || 'C:\\Windows';
    return [
      path.join(sys, 'System32', 'drivers', 'etc', 'hosts'),
      path.join(sys, 'System32', 'drivers', 'etc', 'lmhosts.sam'),
    ];
  }
  if (IS_MAC) return [
    '/etc/passwd', '/etc/group', '/etc/hosts', '/etc/sudoers',
    '/etc/ssh/sshd_config', '/Library/LaunchDaemons', '/Library/LaunchAgents',
    '/etc/pf.conf',
  ];
  return [
    '/etc/passwd', '/etc/group', '/etc/shadow', '/etc/hosts', '/etc/sudoers',
    '/etc/sudoers.d', '/etc/ssh/sshd_config', '/etc/crontab', '/etc/cron.d',
    '/etc/ld.so.preload', '/etc/systemd/system',
  ];
}
function stateFile(cfg, name) { return path.join(cfg.stateDir, name); }
function readJson(file, fallback) {
  let text;
  try { text = readFileCappedSync(file, 16 * 1024 * 1024).toString('utf8'); } catch { return fallback; }
  try { return JSON.parse(text); } catch {
    // A torn/corrupt state file (crash mid-write on an older build,
    // disk fault) must not be silently treated as empty and then
    // overwritten: quarantine it as evidence and say so in the log.
    // writeJson below is atomic, so this should not recur.
    if (text.trim()) {
      const quarantine = `${file}.corrupt-${Date.now()}`;
      try { fs.renameSync(file, quarantine); } catch { /* best effort */ }
      console.log(`[eyeofhorus-agent ${new Date().toISOString()}] corrupt state file quarantined: ${quarantine}`);
    }
    return fallback;
  }
}
// Atomic + durable JSON state writes (phase 9C): write to a temp file in
// the same directory, fsync it, rename over the target, then fsync the
// directory (POSIX). A crash/power loss at any point leaves either the
// old or the new complete file -- never a torn one that readJson would
// have to discard (which previously lost whole offline event queues).
// Existing file mode is preserved (config/state may hold the agent key).
function writeJson(file, value) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir, `.${path.basename(file)}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  let mode;
  try { mode = fs.statSync(file).mode; } catch { /* new file */ }
  const fd = fs.openSync(tmp, 'w', mode ?? 0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify(value, null, 2));
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  fs.renameSync(tmp, file);
  if (!IS_WIN) {
    try { const dfd = fs.openSync(dir, 'r'); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } }
    catch { /* directory fsync unsupported on some filesystems */ }
  }
}
// --- Offline event queues (FIM / DNS / tamper / realtime) -------------------
// Events carry a stable _qid assigned when queued. A flush sends a
// snapshot and, on success, removes exactly the sent qids from the
// CURRENT queue file -- events queued while the send was in flight
// survive (the old flush overwrote the file with [], wiping them).
// Caps drop the oldest events, but every drop is counted in a sidecar
// meta file and logged; nothing is silently discarded.
function queueMetaFile(cfg, name) { return stateFile(cfg, `${name}.meta.json`); }
function queueDroppedTotal(cfg, name) {
  return Number(readJson(queueMetaFile(cfg, name), {})?.droppedTotal) || 0;
}
function noteQueueDropped(cfg, name, dropped) {
  if (!dropped) return;
  const meta = readJson(queueMetaFile(cfg, name), {});
  writeJson(queueMetaFile(cfg, name), {
    droppedTotal: (Number(meta.droppedTotal) || 0) + dropped,
    lastDroppedAt: new Date().toISOString(), lastDroppedCount: dropped,
  });
  log(`${name}: queue cap reached, dropped ${dropped} oldest event(s) ` +
    `(total dropped ${queueDroppedTotal(cfg, name)}; see ${name}.meta.json)`);
}
const withQids = (events) => events.map((e) =>
  e && typeof e === 'object' && !e._qid ? { ...e, _qid: crypto.randomUUID() } : e);
const stripQids = (events) => events.map((e) => {
  if (!e || typeof e !== 'object' || !('_qid' in e)) return e;
  const { _qid, ...rest } = e; return rest;
});
function queueAppend(cfg, name, events, cap) {
  const file = stateFile(cfg, name);
  const queue = withQids([...readJson(file, []), ...events]);
  const dropped = Math.max(0, queue.length - cap);
  writeJson(file, dropped ? queue.slice(dropped) : queue);
  noteQueueDropped(cfg, name, dropped);
  return { queued: Math.min(queue.length, cap), dropped };
}
/** Send the queued events via `send(strippedEvents)`; remove exactly the
 *  sent events on success. Returns {sent, remaining}. On send failure
 *  the queue file is left untouched for the next flush. */
async function queueFlush(cfg, name, send) {
  const file = stateFile(cfg, name);
  const queue = withQids(readJson(file, []));
  if (!queue.length) return { sent: 0, remaining: 0 };
  writeJson(file, queue); // persist qids so removal below matches the file
  await send(stripQids(queue));
  const sentIds = new Set(queue.map((e) => e._qid));
  const remaining = readJson(file, []).filter((e) => !sentIds.has(e?._qid));
  writeJson(file, remaining);
  return { sent: queue.length, remaining: remaining.length };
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
      const m = /^PRETTY_NAME="?([^"\n]+)"?/m.exec(readFileCappedSync('/etc/os-release', 64 * 1024).toString('utf8'));
      if (m) return `${m[1]} (${os.arch()})`;
    }
    if (IS_MAC) {
      const r = spawnSync('sw_vers', ['-productVersion'], { encoding: 'utf8', timeout: 10000, maxBuffer: 64 * 1024 });
      return `macOS ${(r.stdout || '').trim()} (${os.arch()})`;
    }
    if (IS_WIN) {
      const r = spawnSync('powershell', ['-NoProfile', '-Command',
        '(Get-CimInstance Win32_OperatingSystem).Caption + " (Build " + (Get-CimInstance Win32_OperatingSystem).BuildNumber + ")"'],
        { encoding: 'utf8', timeout: 15000, maxBuffer: 1024 * 1024, windowsHide: true });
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
const whichCache = new Map();
function which(bin) {
  if (whichCache.has(bin)) return whichCache.get(bin);
  let found = '';
  // Phase 55: env overrides + known install paths. The SYSTEM service
  // PATH does not include ClamAV's install dir, so a successful winget
  // install used to report not-installed forever.
  const envOverride = { clamscan: process.env.EOH_CLAMSCAN,
    clamdscan: process.env.EOH_CLAMDSCAN,
    freshclam: process.env.EOH_FRESHCLAM,
    yara: process.env.EOH_YARA, yara64: process.env.EOH_YARA }[bin];
  if (envOverride && fs.existsSync(envOverride)) found = envOverride;
  if (!found) {
    const r = spawnSync(IS_WIN ? 'where' : 'which', [bin], { encoding: 'utf8', timeout: 10000, maxBuffer: 64 * 1024, windowsHide: true });
    const p = (r.stdout || '').split(/\r?\n/)[0].trim();
    if (r.status === 0 && p && fs.existsSync(p)) found = p;
  }
  if (!found && IS_WIN) {
    const pf = process.env.ProgramFiles || 'C:\\Program Files';
    const pf86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const installDir = path.dirname(SELF);
    const known = {
      clamscan: [`${pf}\\ClamAV\\clamscan.exe`, `${pf86}\\ClamAV\\clamscan.exe`,
        path.join(installDir, 'clamav', 'clamscan.exe')],
      clamdscan: [`${pf}\\ClamAV\\clamdscan.exe`, `${pf86}\\ClamAV\\clamdscan.exe`],
      freshclam: [`${pf}\\ClamAV\\freshclam.exe`, `${pf86}\\ClamAV\\freshclam.exe`,
        path.join(installDir, 'clamav', 'freshclam.exe')],
      yara: [path.join(installDir, 'yara-bin', 'yara.exe'),
        path.join(installDir, 'yara-bin', 'yara64.exe'),
        `${pf}\\YARA\\yara.exe`, `${pf}\\YARA\\yara64.exe`],
      yara64: [path.join(installDir, 'yara-bin', 'yara64.exe'),
        `${pf}\\YARA\\yara64.exe`],
    }[bin] || [];
    found = known.find((c) => fs.existsSync(c)) || '';
  }
  whichCache.set(bin, found);
  return found;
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
        rows.push({ pid: p.ProcessId, uid: '', user: '', name: p.Name || '', path: p.ExecutablePath || '', cmdline: p.CommandLine || '' });
    } catch { /* honest empty */ }
  } else {
    const r = await run('ps', ['-eo', 'pid=,uid=,user=,comm=,args='], { timeout: 30000 });
    for (const line of r.stdout.split('\n')) {
      const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s*(.*)$/.exec(line);
      if (m) rows.push({ pid: Number(m[1]), uid: Number(m[2]), user: m[3], name: path.basename(m[4]), path: m[4], cmdline: m[5] || m[4] });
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
    updatePending: readPendingUpdate(cfg),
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
    fim: fimStatus(cfg),
    persistence: (() => { const r = readJson(stateFile(cfg, 'last-persistence.json'), null);
      return r ? { scannedAt: r.scannedAt, footholds: r.footholds?.length ?? 0,
        suspicious: (r.footholds || []).filter((f) => f.status === 'Suspicious').length } : null; })(),
    sca: (() => { const r = readJson(stateFile(cfg, 'last-sca.json'), null);
      return r ? { scannedAt: r.finishedAt, passCount: r.passCount, failCount: r.failCount,
        notAssessedCount: r.notAssessedCount } : null; })(),
    dnsBlocklist: dnsState(cfg).domains,
    prevention: preventionStatus(cfg),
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
// TLS pinning (phase 23): the one-click console serves HTTPS with a
// self-signed cert, so CA verification alone would reject it. When a
// pin is configured (Deploy Agent script embeds it; --tls-pin /
// EOH_TLS_PIN / config tlsPin), the agent opens the TLS connection
// itself, verifies the peer certificate against the pin, and only
// then sends the HTTP request (credentials included) over that socket.
// A pin mismatch aborts before anything is sent. Verification is
// never disabled without a pin: https without a pin uses normal CA
// verification via fetch, and a pin with a plain-http server URL is
// refused as a downgrade.
function normalizePin(pin) {
  return String(pin || '').trim().replace(/^sha256\/\//i, '').replace(/[:\s]/g, '');
}
function peerMatchesPin(rawCertDer, pin) {
  const wanted = normalizePin(pin);
  if (!wanted || !rawCertDer?.length) return false;
  // Cert fingerprint form: 64 hex chars.
  if (/^[0-9a-fA-F]{64}$/.test(wanted)) {
    const actual = crypto.createHash('sha256').update(rawCertDer).digest('hex');
    return crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(wanted.toLowerCase()));
  }
  // SPKI pin form: base64 SHA-256 of SubjectPublicKeyInfo.
  try {
    const cert = new crypto.X509Certificate(rawCertDer);
    const spki = cert.publicKey.export({ type: 'spki', format: 'der' });
    const actual = crypto.createHash('sha256').update(spki).digest('base64');
    const a = Buffer.from(actual); const b = Buffer.from(wanted);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch { return false; }
}
// Phase 38: every outbound response body is capped while streaming.
// A compromised/misbehaving console, feed, or update server sending a
// huge chunked body must not OOM the endpoint agent (res.text() /
// res.json() buffered without limit; Content-Length can lie/be absent).
const AGENT_API_MAX_BYTES = 16 * 1024 * 1024;
async function readTextCapped(res, maxBytes) {
  const declared = Number(res.headers.get('content-length') || 0);
  if (declared > maxBytes) {
    try { await res.body?.cancel(); } catch { /* closed */ }
    throw new Error(`response declares ${declared} bytes, over the ${maxBytes}-byte cap; refused`);
  }
  if (!res.body) return '';
  const chunks = []; let total = 0;
  for await (const chunk of res.body) {
    total += chunk.length;
    if (total > maxBytes) throw new Error(`response exceeds the ${maxBytes}-byte cap; refused`);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}
function parseHttpResponse(buf) {
  const split = buf.indexOf('\r\n\r\n');
  if (split < 0) throw new Error('malformed HTTP response from console (no header terminator)');
  const head = buf.subarray(0, split).toString('latin1');
  const status = Number((head.match(/^HTTP\/\d\.\d (\d{3})/) || [])[1]);
  if (!status) throw new Error('malformed HTTP response from console (no status line)');
  let body = buf.subarray(split + 4);
  if (/^transfer-encoding:.*chunked/im.test(head)) {
    const parts = [];
    let offset = 0;
    for (;;) {
      const lineEnd = body.indexOf('\r\n', offset);
      if (lineEnd < 0) throw new Error('malformed chunked response from console');
      const size = parseInt(body.subarray(offset, lineEnd).toString('latin1').split(';')[0], 16);
      if (Number.isNaN(size)) throw new Error('malformed chunk size in console response');
      if (size === 0) break;
      parts.push(body.subarray(lineEnd + 2, lineEnd + 2 + size));
      offset = lineEnd + 2 + size + 2;
    }
    body = Buffer.concat(parts);
  } else {
    const len = Number((head.match(/^content-length:\s*(\d+)/im) || [])[1]);
    if (Number.isFinite(len) && len >= 0) body = body.subarray(0, len);
  }
  return { status, text: body.toString('utf8') };
}
function rootCaPem(cfg) {
  if (cfg.caCertPem) return cfg.caCertPem;
  if (cfg.caCertFile) {
    try { return readFileCappedSync(cfg.caCertFile, 1024 * 1024).toString('utf8'); } catch { return ''; }
  }
  return '';
}
function pinnedRequest(cfg, method, urlPath, body) {
  const url = new URL(`${cfg.server}${urlPath}`);
  const payload = body === undefined ? null : JSON.stringify(body);
  const rootPem = rootCaPem(cfg);
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: url.hostname,
      port: Number(url.port || 443),
      servername: tls.checkServerIdentity && !/^\d+\.\d+\.\d+\.\d+$/.test(url.hostname) && !url.hostname.includes(':')
        ? url.hostname : undefined,
      // Own CA (phase 33): when the root CA cert is embedded, the
      // console chain is verified against that root (rejectUnauthorized
      // stays ON, hostname/IP SAN checked) and the pinned root is
      // confirmed below before credentials are sent. Legacy
      // self-signed consoles have no root: the leaf pin check below
      // is the trust anchor and also runs pre-send. Never a global
      // TLS bypass.
      ...(rootPem
        ? { ca: rootPem, rejectUnauthorized: true }
        : { rejectUnauthorized: false }),
      // mTLS client certificate issued at enrollment (if any).
      ...(cfg.clientCertPem && cfg.clientKeyPem
        ? { cert: cfg.clientChainPem || cfg.clientCertPem, key: cfg.clientKeyPem }
        : {}),
      timeout: 30000,
    });
    const fail = (err) => { try { socket.destroy(); } catch { /* gone */ } reject(err); };
    socket.once('error', fail);
    socket.once('timeout', () => fail(new Error(`TLS connect to ${url.host} timed out`)));
    socket.once('secureConnect', () => {
      const peer = socket.getPeerCertificate(true);
      // Pin check: leaf pin (legacy self-signed) or any cert in the
      // presented chain matching the pinned root (own CA).
      let pinOk = peerMatchesPin(peer?.raw, cfg.tlsPin);
      if (!pinOk && rootPem) {
        let node = peer?.issuerCertificate;
        const seen = new Set();
        while (node?.raw && !seen.has(node.fingerprint256)) {
          seen.add(node.fingerprint256);
          if (peerMatchesPin(node.raw, cfg.tlsPin)) { pinOk = true; break; }
          if (node.issuerCertificate === node) break;
          node = node.issuerCertificate;
        }
        // Chain verified against the embedded root but the root
        // itself is not presented: the verified chain + root file
        // is the trust anchor; confirm the root file matches the pin.
        if (!pinOk) {
          try {
            const rootCert = new crypto.X509Certificate(rootPem);
            pinOk = peerMatchesPin(rootCert.raw, cfg.tlsPin);
          } catch { pinOk = false; }
        }
      }
      if (!pinOk) {
        fail(new Error(
          `console TLS pin mismatch for ${url.host}: the certificate presented does not match ` +
          'the pinned console certificate; refusing to send credentials. If the console ' +
          'certificate was regenerated, redeploy the agent from the console.'));
        return;
      }
      // Pin verified: now write a minimal HTTP/1.1 request into the TLS
      // socket ourselves (https.request would wrap it in a second TLS
      // layer, and checkServerIdentity is skipped when CA verification
      // is off, so neither stock path can enforce a pin pre-send).
      // Connection: close + read-to-EOF keeps response parsing exact
      // for the console's JSON API (content-length or chunked).
      const chunks = [];
      let settled = false;
      const done = (fn, value) => { if (!settled) { settled = true; fn(value); } };
      socket.setTimeout(30000, () => {
        socket.destroy();
        done(reject, new Error(`request to ${url.host} timed out`));
      });
      let received = 0;
      socket.on('data', (c) => {
        received += c.length;
        if (received > AGENT_API_MAX_BYTES) {
          fail(new Error(`console response exceeds the ${AGENT_API_MAX_BYTES}-byte cap; refused`));
          return;
        }
        chunks.push(c);
      });
      socket.once('error', (e) => done(reject, e));
      socket.once('end', () => {
        try { done(resolve, parseHttpResponse(Buffer.concat(chunks))); }
        catch (e) { done(reject, e); }
      });
      const lines = [
        `${method} ${url.pathname}${url.search} HTTP/1.1`,
        `Host: ${url.host}`,
        'Content-Type: application/json',
        `x-agent-key: ${cfg.key}`,
        'Accept: application/json',
        'Connection: close',
      ];
      if (payload !== null) lines.push(`Content-Length: ${Buffer.byteLength(payload)}`);
      socket.write(`${lines.join('\r\n')}\r\n\r\n${payload ?? ''}`);
    });
  });
}
async function api(cfg, method, urlPath, body) {
  let status; let text;
  const isHttps = /^https:/i.test(cfg.server);
  if (cfg.tlsPin && !isHttps) {
    throw new Error(
      `a TLS pin is configured but the server URL is not https (${cfg.server}); ` +
      'refusing a plaintext downgrade. Fix the server URL or remove the pin.');
  }
  if ((cfg.tlsPin || rootCaPem(cfg) || cfg.clientCertPem) && isHttps) {
    ({ status, text } = await pinnedRequest(cfg, method, urlPath, body));
  } else {
    let res;
    try {
      res = await fetch(`${cfg.server}${urlPath}`, {
        method,
        headers: { 'Content-Type': 'application/json', 'x-agent-key': cfg.key },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(30000),
      });
    } catch (e) {
      if (isHttps && /certificate|self.signed|unable to verify/i.test(String(e?.cause?.message || e?.message || ''))) {
        throw new Error(
          `console certificate verification failed (${e.cause?.message || e.message}). ` +
          'For a self-signed console, deploy the agent from the console Deploy Agent ' +
          'flow (it embeds the certificate pin) or pass --tls-pin / EOH_TLS_PIN.');
      }
      throw e;
    }
    status = res.status;
    text = await readTextCapped(res, AGENT_API_MAX_BYTES);
  }
  let json = null;
  try { json = JSON.parse(text); } catch { /* keep text */ }
  if (status < 200 || status >= 300) {
    throw new Error(`HTTP ${status} ${urlPath}: ${(json?.error || text || '').slice(0, 300)}`);
  }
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
  // mTLS client certificate from the console CA (phase 33): stored
  // in the 0600 config and presented on every console request.
  if (res.mtls?.certPem && res.mtls?.keyPem) {
    cfg.clientCertPem = res.mtls.certPem;
    cfg.clientKeyPem = res.mtls.keyPem;
    cfg.clientChainPem = res.mtls.chainPem || res.mtls.certPem;
    if (res.mtls.caCertPem) cfg.caCertPem = res.mtls.caCertPem;
    log(`mTLS client certificate issued by console CA (serial ${res.mtls.serial}, expires ${res.mtls.expiresAt})`);
  }
  applyUpdateDirective(cfg, res.updateDirective);
  // Phase 55: the binding token is install-time only. Once enrolled,
  // the per-agent key + mTLS cert are the identity; persisting the
  // binding token let a deleted daemon resurrect itself with it.
  if (cfg.agentId && cfg.key && !String(cfg.key).startsWith('eoh_bind_'))
    cfg.bindingToken = '';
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
  // Phase 52 signature expansion: more verified generic/exploit rule
  // files from the same DRL-1.1 source (filenames checked against the
  // upstream yara/ directory listing 2026-12-28). Fetched at update
  // time and counted; never bundled into the release.
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_cobaltstrike.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_cmd_script_obfuscated.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_bad_pdf.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_cn_webshells.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_ace_with_exe.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_dde_in_office_docs.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_doc_follina.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/expl_log4j_cve_2021_44228.yar',
  // Phase 53 signature expansion (Gustavo 2026-12-28: Horus should
  // access far more signatures): twelve more verified files from the
  // same DRL-1.1 source, filenames checked against the upstream yara/
  // directory listing (759 files) on 2026-12-28 -- mimikatz, generic
  // ransomware, webshells, metasploit, PowerShell Empire, Sliver,
  // impacket, kerberoasting, Linux malware indicators, Mirai,
  // suspicious LNK, ProxyShell. Fetched at update time and counted
  // per source; never bundled into the release.
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_mimikatz.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_ransom_generic.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_metasploit_payloads.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_powershell_empire.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_gcti_sliver.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_impacket_tools.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_kerberoast.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_lnx_malware_indicators.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_mirai.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_susp_lnk_files.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/expl_proxyshell.yar',
  // Phase 54 signature expansion: twelve more verified files from
  // the same DRL-1.1 source, filenames checked against the upstream
  // yara/ directory listing (759 files) on 2026-12-28 -- Emotet,
  // IcedID, Conti, REvil, Ryuk, DarkSide, EternalBlue, Spring4Shell,
  // Citrix NetScaler exploitation, Brute Ratel C4, fake AMSI DLL,
  // ESXi ransomware attacks. Fetched at update time and counted per
  // source; never bundled into the release.
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_emotet.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_icedid.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_ransom_conti.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_ransom_revil.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_ryuk_ransomware.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/crime_ransom_darkside.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/apt_eternalblue_non_wannacry.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/expl_spring4shell.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/expl_citrix_netscaler_adc_exploitation_cve_2023_3519.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/hktl_bruteratel_c4.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_fake_amsi_dll.yar',
  'https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/mal_ransom_esxi_attacks_feb23.yar',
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
    const r = spawnSync(clamscan, ['--version'], { encoding: 'utf8', timeout: 10000, maxBuffer: 64 * 1024 });
    clamavVersion = (r.stdout || '').trim().split('\n')[0] || '';
  }
  const db = clamavDbInfo(cfg);
  const hashDb = readJson(path.join(sigDir(cfg), 'hash-iocs.json'), null);
  const yaraMeta = readJson(path.join(sigDir(cfg), 'yara-sources.json'), null);
  const yaraBin = which('yara');
  let yaraRules = 0;
  try { yaraRules = fs.readdirSync(path.join(sigDir(cfg), 'yara')).filter((f) => f.endsWith('.yar')).length; } catch { /* none */ }
  const bundledYara = fs.existsSync(path.join(path.dirname(SELF), 'yara', 'eyeofhorus.yar')) ? 1 : 0;
  // Phase 55 per-engine honesty: updatedAt is the OLDEST required
  // engine (ClamAV DB, YARA rules), never the newest -- fresh YARA
  // rules must not hide a missing ClamAV database. Hash IOCs are
  // optional (need an abuse.ch key) and do not gate freshness.
  const staleAfterMs = 48 * 3600 * 1000;
  const clamStale = !clamscan || !db?.updatedAt ||
    Date.now() - Date.parse(db.updatedAt) > staleAfterMs;
  const yaraStale = !yaraBin || !yaraMeta?.updatedAt ||
    Date.now() - Date.parse(yaraMeta.updatedAt) > staleAfterMs;
  const requiredTimes = [db?.updatedAt, yaraMeta?.updatedAt].filter(Boolean).sort();
  const updatedAt = requiredTimes.length === 2 ? requiredTimes[0] : null;
  const clamavSignatures = db?.versions
    ? Object.values(db.versions).reduce((n, v) => n + (Number(v.signatures) || 0), 0) : 0;
  const hashCount = hashDb ? Object.keys(hashDb.hashes || {}).length : 0;
  // Phase 58: a failed/partial last update is degraded, never fresh,
  // even when the last-good database is still inside the stale window.
  const lastUpdate = readJson(path.join(sigDir(cfg), 'last-update.json'), null);
  const degraded = (engine, dbAt) => {
    const r = lastUpdate?.[engine];
    return !!(r && r.ok === false && lastUpdate.at &&
      (!dbAt || Date.parse(lastUpdate.at) > Date.parse(dbAt)));
  };
  const clamState = !clamscan ? 'not-installed'
    : !db?.updatedAt ? 'missing-db'
    : degraded('clamav', db.updatedAt) ? 'degraded (last update failed; last-good DB in use)'
    : clamStale ? 'stale' : 'fresh';
  const yaraState = !yaraBin ? 'not-installed'
    : !yaraMeta?.updatedAt ? 'missing-rules'
    : degraded('yara', yaraMeta.updatedAt) || yaraMeta?.lastError
      ? 'degraded (last update partial/failed; last-good rules in use)'
    : yaraStale ? 'stale' : 'fresh';
  return {
    lastUpdate: lastUpdate ? { at: lastUpdate.at || null,
      clamav: lastUpdate.clamav || null, yara: lastUpdate.yara || null,
      hashIoc: lastUpdate.hashIoc || null } : null,
    degraded: /degraded|missing|stale|not-installed/.test(clamState) ||
      /degraded|missing|stale|not-installed/.test(yaraState),
    // Phase 57: per-source real counts + freshness for console and
    // Horus Sentinel. Counts are only what was actually fetched /
    // counted on this host; key-gated sources say so honestly.
    sources: [
      { name: 'ClamAV (database.clamav.net)', kind: 'clamav',
        count: clamavSignatures || null, unit: 'signatures',
        updatedAt: db?.updatedAt || null,
        state: clamState },
      { name: 'YARA (Neo23x0 signature-base + YARA-Forge)', kind: 'yara',
        count: yaraMeta?.ruleCount ?? null, unit: 'rules',
        files: yaraRules + bundledYara,
        updatedAt: yaraMeta?.updatedAt || null,
        state: yaraState },
      { name: 'abuse.ch MalwareBazaar + ThreatFox + URLhaus hashes', kind: 'hashIoc',
        count: hashCount, unit: 'hashes',
        updatedAt: hashDb?.updatedAt || null,
        state: !cfg.abuseChAuthKey ? 'not-configured (free Auth-Key required)'
          : hashDb?.lastError ? 'degraded (last update partial/failed; last-good hashes in use)'
          : hashCount ? 'active' : 'configured, no hashes fetched yet' },
      { name: 'Built-in EICAR test signature', kind: 'eicar',
        count: 1, unit: 'signature', updatedAt: null, state: 'active' },
    ],
    clamav: {
      installed: !!clamscan, binary: clamscan || null, version: clamavVersion || null,
      freshclamInstalled: !!freshclam, totalSignatures: clamavSignatures || null,
      dbDir: db?.dir || null, dbFiles: db?.files || [], dbVersions: db?.versions || {},
      dbUpdatedAt: db?.updatedAt || null,
    },
    hashIoc: {
      count: hashCount,
      configured: !!cfg.abuseChAuthKey,
      sources: hashDb?.sources || [],
      updatedAt: hashDb?.updatedAt || null,
      source: hashDb?.source || null,
      lastError: hashDb?.lastError || null,
    },
    yara: { installed: !!yaraBin, binary: yaraBin || null,
      ruleFiles: yaraRules + bundledYara,
      // Real counted rule declarations from the last fetched packages
      // (null until an update actually fetched and counted them).
      ruleCount: yaraMeta?.ruleCount ?? null,
      sources: yaraMeta?.sources || [],
      updatedAt: yaraMeta?.updatedAt || null },
    updatedAt,
    stale: clamStale || yaraStale || clamState !== 'fresh' || yaraState !== 'fresh',
    engines: {
      clamav: { installed: !!clamscan, stale: clamStale,
        dbUpdatedAt: db?.updatedAt || null },
      yara: { installed: !!yaraBin, stale: yaraStale,
        updatedAt: yaraMeta?.updatedAt || null },
      hashIoc: { count: hashDb ? Object.keys(hashDb.hashes || {}).length : 0,
        updatedAt: hashDb?.updatedAt || null,
        configured: !!(hashDb && Object.keys(hashDb.hashes || {}).length) },
    },
  };
}

// Minimal capped ZIP reader (stored + deflate entries) for signature
// packages: entry count/size caps, no path traversal (callers flatten
// names), CRC not verified -- rule files are additionally required to
// contain parseable rule declarations before they are written.
function unzipEntries(buf, maxTotalBytes) {
  const entries = [];
  let total = 0;
  // End-of-central-directory record is in the last 64 KiB.
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a zip package');
  const count = buf.readUInt16LE(eocd + 10);
  if (count > 2000) throw new Error('zip entry count over cap');
  let off = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('corrupt zip directory');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const localOff = buf.readUInt32LE(off + 42);
    const name = buf.toString('utf8', off + 46, off + 46 + nameLen);
    off += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    if (buf.readUInt32LE(localOff) !== 0x04034b50) throw new Error('corrupt zip entry');
    const lNameLen = buf.readUInt16LE(localOff + 26);
    const lExtraLen = buf.readUInt16LE(localOff + 28);
    const dataStart = localOff + 30 + lNameLen + lExtraLen;
    const comp = buf.subarray(dataStart, dataStart + compSize);
    let data;
    if (method === 0) data = Buffer.from(comp);
    else if (method === 8) data = zlib.inflateRawSync(comp, { maxOutputLength: maxTotalBytes });
    else throw new Error(`unsupported zip method ${method}`);
    total += data.length;
    if (total > maxTotalBytes) throw new Error('zip contents over size cap');
    entries.push({ name, data });
  }
  return entries;
}
let signatureUpdateInFlight = null;
async function updateSignatures(cfg) {
  // Phase 57 single-flight: Sentinel button, console command, CLI and
  // schedule all share one update; concurrent callers get the same
  // real result instead of racing freshclam/rule downloads.
  if (signatureUpdateInFlight) return signatureUpdateInFlight;
  signatureUpdateInFlight = updateSignaturesInner(cfg)
    .finally(() => { signatureUpdateInFlight = null; });
  return signatureUpdateInFlight;
}
async function updateSignaturesInner(cfg) {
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
      const idOut = spawnSync('id', ['-u', 'clamav'], { encoding: 'utf8', timeout: 10000, maxBuffer: 64 * 1024 });
      const gidOut = spawnSync('id', ['-g', 'clamav'], { encoding: 'utf8', timeout: 10000, maxBuffer: 64 * 1024 });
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

  // 2) Hash IOCs from abuse.ch (MalwareBazaar + ThreatFox + URLhaus
  // payload hashes). Since Oct 2026 abuse.ch exports require a free
  // Auth-Key (https://auth.abuse.ch/); without one this records the
  // honest not-configured state instead of pretending. Counts below
  // are hashes actually fetched and merged, per source.
  const hashPath = path.join(dir, 'hash-iocs.json');
  const prev = readJson(hashPath, { hashes: {} });
  const hashes = { ...(prev.hashes || {}) };
  const hashSources = [];
  const addHash = (sha, label) => {
    const key = String(sha || '').toLowerCase();
    if (/^[a-f0-9]{64}$/.test(key) && !hashes[key]) { hashes[key] = label; return 1; }
    return 0;
  };
  if (!cfg.abuseChAuthKey) {
    const error = 'abuse.ch hash feeds (MalwareBazaar/ThreatFox/URLhaus) require a free Auth-Key (ABUSE_CH_AUTH_KEY); not configured';
    writeJson(hashPath, { ...prev, lastError: error, lastAttemptAt: new Date().toISOString() });
    results.hashIoc = { ok: false, configured: false, error, total: Object.keys(hashes).length };
  } else {
    const abuseHeaders = { 'Auth-Key': cfg.abuseChAuthKey };
    const fetchAbuse = async (url, init) => {
      const res = await fetch(url, { ...init, signal: AbortSignal.timeout(60000) });
      const text = await readTextCapped(res, 16 * 1024 * 1024);
      let json = null; try { json = JSON.parse(text); } catch { /* surfaced */ }
      if (!res.ok || !json) throw new Error(`HTTP ${res.status}: ${text.slice(0, 160)}`);
      return json;
    };
    try {
      const json = await fetchAbuse('https://mb-api.abuse.ch/api/v1/', {
        method: 'POST',
        headers: { ...abuseHeaders, 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'query=get_recent&selector=time',
      });
      let added = 0;
      for (const item of Array.isArray(json.data) ? json.data.slice(0, 5000) : [])
        added += addHash(item.sha256_hash,
          `MalwareBazaar: ${item.signature || item.file_name || 'malware'}`);
      hashSources.push({ source: 'abuse.ch MalwareBazaar', fetched: json.data?.length || 0, added });
    } catch (e) { hashSources.push({ source: 'abuse.ch MalwareBazaar', error: e.message }); }
    try {
      const json = await fetchAbuse('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST', headers: { ...abuseHeaders, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'get_iocs', days: 7 }),
      });
      let added = 0, fetched = 0;
      for (const item of Array.isArray(json.data) ? json.data.slice(0, 20000) : []) {
        if (!/sha256/i.test(String(item.ioc_type || ''))) continue;
        fetched++;
        added += addHash(item.ioc, `ThreatFox: ${item.malware_printable || item.malware || 'malware'}`);
      }
      hashSources.push({ source: 'abuse.ch ThreatFox', fetched, added });
    } catch (e) { hashSources.push({ source: 'abuse.ch ThreatFox', error: e.message }); }
    try {
      const json = await fetchAbuse('https://urlhaus-api.abuse.ch/v1/urls/recent/', {
        headers: abuseHeaders,
      });
      let added = 0, fetched = 0;
      for (const item of Array.isArray(json.urls) ? json.urls.slice(0, 5000) : [])
        for (const payload of Array.isArray(item.payloads) ? item.payloads.slice(0, 20) : []) {
          fetched++;
          added += addHash(payload.sha256_hash, 'URLhaus payload');
        }
      hashSources.push({ source: 'abuse.ch URLhaus payloads', fetched, added });
    } catch (e) { hashSources.push({ source: 'abuse.ch URLhaus payloads', error: e.message }); }
    const anyOk = hashSources.some((x) => !x.error);
    writeJson(hashPath, {
      updatedAt: anyOk ? new Date().toISOString() : prev.updatedAt || null,
      source: 'abuse.ch MalwareBazaar + ThreatFox + URLhaus',
      sources: hashSources, hashes,
      ...(anyOk ? {} : { lastError: hashSources.map((x) => x.error).join('; ') }),
    });
    results.hashIoc = { ok: allOk, partial: anyOk && !allOk, configured: true, sources: hashSources,
      total: Object.keys(hashes).length };
  }

  // 3) YARA rules: Neo23x0 signature-base (Detection Rule License 1.1,
  // author/license metadata retained in-file) plus the YARA-Forge
  // package (YARAHQ; each rule keeps its upstream license, recorded
  // in the package). Rules are fetched at update time, never bundled
  // into the Horus release. EOH_YARA_FORGE_PACKAGE=core|extended|full
  // (default core: high-accuracy/low-FP) or off.
  let yaraOk = 0; const yaraErrors = []; const yaraSources = [];
  let ruleCount = 0;
  const countRules = (text) =>
    (text.match(/^\s*(?:private\s+|global\s+)*rule\s+[A-Za-z_][\w]*/gm) || []).length;
  for (const url of YARA_RULE_URLS) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(30000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await readTextCapped(res, 8 * 1024 * 1024);
      const n = countRules(text);
      if (!n) throw new Error('no rules in response');
      fs.writeFileSync(path.join(dir, 'yara', path.basename(new URL(url).pathname)), text);
      yaraOk++; ruleCount += n;
      yaraSources.push({ source: 'Neo23x0 signature-base (DRL 1.1)', file: path.basename(url), rules: n });
    } catch (e) { yaraErrors.push(`${path.basename(url)}: ${e.message}`); }
  }
  const forgePkg = String(process.env.EOH_YARA_FORGE_PACKAGE || 'core').toLowerCase();
  if (forgePkg !== 'off') {
    try {
      const pkg = ['core', 'extended', 'full'].includes(forgePkg) ? forgePkg : 'core';
      const url = `https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-${pkg}.zip`;
      const res = await fetch(url, { signal: AbortSignal.timeout(120000) });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const buf = Buffer.from(await res.arrayBuffer());
      if (buf.length > 32 * 1024 * 1024) throw new Error('package over 32 MiB cap');
      const entries = unzipEntries(buf, 64 * 1024 * 1024);
      let files = 0, rules = 0;
      for (const entry of entries) {
        if (!entry.name.endsWith('.yar')) continue;
        const text = entry.data.toString('utf8');
        const n = countRules(text);
        if (!n) continue;
        // Flatten + prefix: no path traversal, no clobbering other sources.
        const safe = `yara-forge-${pkg}-${path.basename(entry.name).replace(/[^A-Za-z0-9._-]/g, '_')}`;
        fs.writeFileSync(path.join(dir, 'yara', safe), text);
        files++; rules += n;
      }
      if (!files) throw new Error('no .yar rules in package');
      yaraOk += files; ruleCount += rules;
      yaraSources.push({ source: `YARA-Forge ${pkg} (per-rule upstream licenses)`,
        packageBytes: buf.length, files, rules });
    } catch (e) { yaraErrors.push(`yara-forge: ${e.message}`); }
  }
  // Phase 58: ruleCount is counted from the .yar files actually on
  // disk after the merge (last-good files from failed sources stay),
  // and freshness (updatedAt) advances only when every source
  // succeeded -- a partial update is degraded, never fresh.
  const prevYaraMeta = readJson(path.join(dir, 'yara-sources.json'), null);
  let diskRuleCount = 0;
  try {
    for (const f of fs.readdirSync(path.join(dir, 'yara')).filter((x) => x.endsWith('.yar')))
      diskRuleCount += countRules(fs.readFileSync(path.join(dir, 'yara', f), 'utf8'));
  } catch { /* no rules on disk */ }
  const yaraAllOk = yaraErrors.length === 0 && yaraOk > 0;
  writeJson(path.join(dir, 'yara-sources.json'), {
    updatedAt: yaraAllOk ? new Date().toISOString() : prevYaraMeta?.updatedAt || null,
    lastAttemptAt: new Date().toISOString(),
    ruleCount: diskRuleCount, sources: yaraSources.length ? yaraSources : (prevYaraMeta?.sources || []),
    ...(yaraAllOk ? {} : { lastError: yaraErrors.join('; ') || 'no YARA source succeeded' }),
  });
  results.yara = { ok: yaraAllOk, partial: yaraOk > 0 && !yaraAllOk,
    downloaded: yaraOk, ruleCount: diskRuleCount,
    sources: yaraSources, errors: yaraErrors };
  // Record the attempt so status can report degraded honestly.
  writeJson(path.join(dir, 'last-update.json'), {
    at: new Date().toISOString(),
    clamav: results.clamav ? { ok: !!results.clamav.ok,
      error: results.clamav.ok ? null : (results.clamav.error || `freshclam exit ${results.clamav.exitCode}`) } : null,
    yara: { ok: yaraAllOk, error: yaraAllOk ? null : (yaraErrors.join('; ') || 'no YARA source succeeded') },
    hashIoc: results.hashIoc ? { ok: !!results.hashIoc.ok,
      error: results.hashIoc.ok ? null : (results.hashIoc.error || 'partial/failed hash update') } : null,
  });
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
    const buf = readFileCappedSync(file, 8 * 1024 * 1024);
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

// ---------------------------------------------------------------------------
// Native scan sidecar (phase 18, Rust: native/horus-scan). Optional
// accelerator for the three scan hot paths -- parallel walk+SHA-256,
// neural feature extraction, deep string rules. It is a separate
// process (never FFI), its parsed output is identical to the JS
// implementation (golden tests: scripts/phase18-native-scan-e2e.mjs),
// and ANY problem (missing, wrong arch, integrity-hash mismatch,
// non-zero exit, malformed output, timeout) silently falls back to JS.
// EOH_NATIVE_SCAN=off disables it; EOH_NATIVE_SCAN=/path overrides the
// binary location (used by tests). The scan result records which engine
// actually ran in `nativeScan` -- never claimed when it did not run.
// ---------------------------------------------------------------------------
let nativeScanCache; // undefined = unprobed, null = unavailable, {bin,version}
function nativeScanBin() {
  if (nativeScanCache !== undefined) return nativeScanCache;
  nativeScanCache = null;
  try {
    const override = process.env.EOH_NATIVE_SCAN || '';
    if (override === 'off') return null;
    const binName = IS_WIN ? 'horus-scan.exe' : 'horus-scan';
    const bin = override || path.join(path.dirname(SELF), 'native', binName);
    if (!fs.existsSync(bin)) return null;
    // Integrity: when the bundle manifest lists the sidecar, its bytes
    // must match before we execute it (tampered sidecar = JS fallback).
    try {
      const manifest = readJson(path.join(path.dirname(SELF), 'INTEGRITY.json'), null);
      const expected = manifest?.files?.[`native/${binName}`];
      if (expected) {
        const actual = sha256File(bin);
        if (actual !== expected) {
          console.error('[eyeofhorus-agent] native sidecar integrity mismatch; using JS scanner');
          return null;
        }
      }
    } catch { /* manifest unreadable: probe below still gates execution */ }
    const probe = spawnSync(bin, ['--version'], { encoding: 'utf8', timeout: 5000, maxBuffer: 64 * 1024, windowsHide: true });
    if (probe.status !== 0) return null;
    const info = JSON.parse(String(probe.stdout || '').trim());
    if (info?.name !== 'horus-scan' || info?.protocol !== 1) return null;
    nativeScanCache = { bin, version: String(info.version || '') };
  } catch { nativeScanCache = null; }
  return nativeScanCache;
}
function runNative(args, { input = null, timeout = 30 * 60 * 1000 } = {}) {
  const native = nativeScanBin();
  if (!native) return Promise.resolve(null);
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(native.bin, args, { windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
    } catch { resolve(null); return; }
    const chunks = [];
    let total = 0, settled = false;
    const done = (v) => { if (!settled) { settled = true; clearTimeout(timer); resolve(v); } };
    const timer = setTimeout(() => { try { child.kill('SIGKILL'); } catch {} done(null); }, timeout);
    child.stdout.on('data', (d) => {
      total += d.length;
      if (total > 512 * 1024 * 1024) { try { child.kill('SIGKILL'); } catch {} done(null); return; }
      chunks.push(d);
    });
    child.stderr.on('data', () => {});
    child.on('error', () => done(null));
    child.on('close', (code) => done(code === 0 ? Buffer.concat(chunks).toString('utf8') : null));
    if (input) child.stdin.end(input); else child.stdin.end();
  });
}
function parseNativeLines(text) {
  if (text === null) return null;
  const out = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { out.push(JSON.parse(line)); } catch { return null; }
  }
  return out;
}
// Parallel walk + hash. Returns {files, hashes:Map, truncated} or null.
async function nativeHashScan(cfg, roots, maxFiles, timeout) {
  const vault = path.join(cfg.stateDir, 'quarantine-vault');
  const out = parseNativeLines(await runNative(
    ['scan', '--max-files', String(maxFiles),
     '--skip-prefix', vault, '--skip-prefix', sigDir(cfg), '--', ...roots.map(String)],
    { timeout }));
  if (!out || !out.length) return null;
  const trailer = out[out.length - 1];
  if (trailer?.done !== true || typeof trailer.filesScanned !== 'number') return null;
  const rows = out.slice(0, -1);
  if (rows.length !== trailer.filesScanned) return null;
  const files = [], hashes = new Map();
  for (const r of rows) {
    if (typeof r?.path !== 'string' || !/^[0-9a-f]{64}$/.test(r?.sha256 || '')) return null;
    files.push(r.path);
    hashes.set(r.path, r.sha256);
  }
  return { files, hashes, truncated: !!trailer.truncated };
}
// Batch neural features. Returns Map path -> {sha256, features|null} or null.
async function nativeFeatures(fileList) {
  if (!fileList.length) return new Map();
  const out = parseNativeLines(await runNative(['features'],
    { input: fileList.join('\0') + '\0', timeout: 10 * 60 * 1000 }));
  if (!out || out.length !== fileList.length) return null;
  const map = new Map();
  for (const r of out) {
    if (typeof r?.path !== 'string') return null;
    if (r.features !== null &&
        (!Array.isArray(r.features) || r.features.length !== 24 ||
         r.features.some((x) => typeof x !== 'number' || !Number.isFinite(x)))) return null;
    map.set(r.path, { sha256: String(r.sha256 || ''), features: r.features });
  }
  return map;
}
// Batch SHA-256 of exactly the named files (phase 19: FIM, canary,
// snapshot/rollback verification). Returns Map path -> {sha256,error}
// or null (= JS fallback). Order and per-file errors are validated;
// a malformed/short reply is never partially trusted.
async function nativeHashFiles(fileList) {
  if (!fileList.length) return new Map();
  const out = parseNativeLines(await runNative(['hash'],
    { input: fileList.join('\0') + '\0', timeout: 30 * 60 * 1000 }));
  if (!out || out.length !== fileList.length) return null;
  const map = new Map();
  for (let i = 0; i < out.length; i++) {
    const r = out[i];
    if (r?.path !== fileList[i]) return null;
    if (r.error === null) {
      if (!/^[0-9a-f]{64}$/.test(r.sha256 || '')) return null;
      map.set(r.path, { sha256: r.sha256, error: null });
    } else if (typeof r.error === 'string' && r.error && r.sha256 === '') {
      map.set(r.path, { sha256: '', error: r.error });
    } else return null;
  }
  return map;
}
// Hash named files with whichever engine actually runs, and say which.
// Identical results either way (golden-tested); JS is sequential
// streaming SHA-256 (OpenSSL), native is parallel across cores.
async function hashFilesWithEngine(fileList) {
  const native = await nativeHashFiles(fileList).catch(() => null);
  if (native) return { hashes: native, engine: 'rust-sidecar' };
  const hashes = new Map();
  for (const file of fileList) {
    try { hashes.set(file, { sha256: await hashFile(file), error: null }); }
    catch (e) { hashes.set(file, { sha256: '', error: e.message }); }
  }
  return { hashes, engine: 'js' };
}
// Deep string scan core (YARA still runs in JS afterwards). Null = fallback.
async function nativeDeepScan(abs, cap) {
  const out = parseNativeLines(await runNative(['deep', '--cap', String(cap), '--', abs],
    { timeout: 120000 }));
  if (!out || out.length !== 1) return null;
  const r = out[0];
  if (r?.path !== abs || !Array.isArray(r.findings) || typeof r.magic !== 'string' ||
      typeof r.entropy !== 'number' || typeof r.size !== 'number') return null;
  return r;
}

async function scanPaths(cfg, roots, opts = {}) {
  const startedAt = new Date().toISOString();
  const maxFiles = Number(opts.maxFiles || 200000);
  const detections = [];
  const enginesUsed = [];
  const errors = [];
  // Phase 59: cooperative cancellation (Sentinel Cancel scan). The
  // flag is checked between files/engines; a cancelled scan reports
  // honestly as cancelled with the partial count and does NOT
  // overwrite the last completed scan record.
  const shouldCancel = typeof opts.shouldCancel === 'function'
    ? opts.shouldCancel : () => false;
  let cancelled = false, hashedCount = 0;
  // Phase 18: parallel native walk+hash when the sidecar is present and
  // healthy; identical JS walk + sequential hashing otherwise.
  const native = await nativeHashScan(cfg, roots, maxFiles,
    Number(opts.timeoutMs || 30 * 60 * 1000)).catch(() => null);
  const nativeScan = native
    ? { used: true, engine: 'rust-sidecar', version: nativeScanBin()?.version || '' }
    : { used: false, engine: 'js' };
  let files, truncated;
  const knownHashes = new Map();
  if (native) {
    ({ files, truncated } = native);
    for (const [p, sha] of native.hashes) knownHashes.set(p, sha);
    enginesUsed.push('native-rust');
  } else {
    ({ files, truncated } = await walkFiles(roots, cfg, maxFiles));
  }
  // Deterministic order regardless of engine/walk order: detection
  // order and the known-good stride sample are engine-independent.
  files.sort();

  // Hash IOC + built-in EICAR signature.
  const hashDb = readJson(path.join(sigDir(cfg), 'hash-iocs.json'), { hashes: {} });
  const iocHashes = hashDb.hashes || {};
  enginesUsed.push('hash-ioc');
  for (const file of files) {
    if (shouldCancel()) { cancelled = true; break; }
    hashedCount++;
    let sha = knownHashes.get(file);
    if (!sha) {
      try { sha = await hashFile(file); knownHashes.set(file, sha); } catch { continue; }
    }
    if (sha === EICAR_SHA256) {
      detections.push({ path: file, sha256: sha, signature: 'EICAR-Test-File', engine: 'built-in', severity: 'high' });
    } else if (iocHashes[sha]) {
      detections.push({ path: file, sha256: sha, signature: String(iocHashes[sha]), engine: 'hash-ioc (MalwareBazaar)', severity: 'critical' });
    }
  }

  if (!cancelled && shouldCancel()) cancelled = true;
  // ClamAV.
  const clamscan = cancelled ? null : which('clamscan');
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
  } else if (!cancelled && clamscan && !db) {
    errors.push('ClamAV installed but no signature database found; run update-signatures (freshclam)');
  } else if (!cancelled) {
    errors.push('ClamAV not installed on this host; hash/YARA engines only');
  }

  if (!cancelled && shouldCancel()) cancelled = true;
  // YARA (bundled + downloaded rules) when the binary exists.
  const yaraBin = cancelled ? null : which('yara');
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

  // Known-good training sample: deterministic stride over clean files,
  // capped at 20, features + hash + basename only (no content, no paths).
  const detectedPaths = new Set(detections.map((d) => d.path));
  const clean = files.filter((f) => !detectedPaths.has(f));
  const knownGoodCandidates = [];
  const stride = Math.max(1, Math.floor(clean.length / 20));
  for (let i = 0; i < clean.length; i += stride) {
    try {
      if (fs.statSync(clean[i]).size > 2 * 1024 * 1024) continue;
      knownGoodCandidates.push(clean[i]);
    } catch { /* vanished mid-scan */ }
  }
  // Feature extraction for detections + known-good candidates: one
  // parallel native batches when available, JS per file otherwise,
  // walking the same stride order until 20 samples are collected --
  // identical selection to the sequential version.
  const featureCache = new Map();
  const loadFeatures = async (targets) => {
    const missing = targets.filter((f) => !featureCache.has(f));
    if (!missing.length) return;
    const batch = await nativeFeatures(missing).catch(() => null);
    for (const f of missing) {
      const hit = batch?.get(f);
      featureCache.set(f, hit ? hit : { sha256: '', features: neuralFileFeatures(f) });
    }
  };
  await loadFeatures([...new Set(detections.map((d) => d.path))]);
  for (const d of detections) {
    const features = featureCache.get(d.path)?.features;
    if (features) d.features = features;
  }
  const knownGoodSamples = [];
  for (let at = 0; at < knownGoodCandidates.length && knownGoodSamples.length < 20; at += 40) {
    const chunk = knownGoodCandidates.slice(at, at + 40);
    await loadFeatures(chunk);
    for (const file of chunk) {
      if (knownGoodSamples.length >= 20) break;
      try {
        const hit = featureCache.get(file);
        if (!hit?.features) continue;
        const sha256 = knownHashes.get(file) || hit.sha256 || await hashFile(file);
        knownGoodSamples.push({ sha256, name: path.basename(file), features: hit.features });
      } catch { /* vanished mid-scan */ }
    }
  }

  if (cancelled) errors.push('scan cancelled by operator before completion');
  const result = {
    startedAt, finishedAt: new Date().toISOString(), roots,
    filesScanned: cancelled ? hashedCount : files.length,
    filesTotal: files.length, cancelled, truncated, enginesUsed, errors,
    detections, knownGoodSamples: cancelled ? [] : knownGoodSamples,
    signatures: signatureStatus(cfg),
    nativeScan,
  };
  if (!cancelled) writeJson(stateFile(cfg, 'last-scan.json'), result);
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
  // Phase 58: restoring must never silently overwrite a file that now
  // exists at the original path (that file may be the fixed version).
  if (fs.existsSync(entry.originalPath))
    throw new Error(`restore refused: a file already exists at ${entry.originalPath}; move it aside first (quarantine entry kept)`);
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
// Strict IP validation for firewall commands (phase 9C): the old
// /^[0-9a-fA-F:]+$/ check accepted nonsense like ":::dead" and let the
// OS tool fail (or worse, interpret it). Both families are enforced:
// nft ip/ip6, netsh remoteip, pf anchor rules all take IPv6.
function isValidIpAddress(ip) {
  const v = String(ip || '').trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v))
    return v.split('.').every((o) => Number(o) <= 255 && !(o.length > 1 && o.startsWith('0')));
  if (!v.includes(':') || v.includes('%')) return false;
  const halves = v.split('::');
  if (halves.length > 2) return false;
  const side = (t) => {
    if (t === '') return 0;
    const parts = t.split(':');
    let n = 0;
    for (let i = 0; i < parts.length; i++) {
      if (parts[i].includes('.')) {
        if (i !== parts.length - 1 || !isValidIpAddress(parts[i])) return -1;
        n += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(parts[i])) n += 1;
      else return -1;
    }
    return n;
  };
  const left = side(halves[0]);
  if (left < 0) return false;
  if (halves.length === 1) return left === 8;
  const right = side(halves[1]);
  return right >= 0 && left + right < 8;
}
async function blockIp(cfg, ip) {
  if (!isValidIpAddress(ip)) throw new Error(`invalid IP address: ${ip}`);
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
    for (const dir of ['out', 'in']) {
      const r = await run('netsh', ['advfirewall', 'firewall', 'add', 'rule',
        `name=EyeOfHorus-Block-${ip}-${dir}`, `dir=${dir}`, 'action=block',
        `remoteip=${ip}`, 'enable=yes', 'profile=any'], { timeout: 30000 });
      if (r.code !== 0) throw new Error(`Windows Firewall block (${dir}) failed: ${(r.stdout + r.stderr).trim().slice(0, 200)}`);
    }
    const verify = await run('netsh', ['advfirewall', 'firewall', 'show', 'rule',
      `name=EyeOfHorus-Block-${ip}-out`], { timeout: 30000 });
    return { blocked: ip, via: 'windows-firewall', directions: ['in', 'out'],
      verified: verify.code === 0 && /Enabled:\s*Yes/i.test(verify.stdout) };
  }
  if (IS_MAC) {
    const anchor = '/etc/pf.anchors/eyeofhorus-block';
    let existing = '';
    try { existing = readFileCappedSync(anchor, 1024 * 1024).toString('utf8'); } catch { /* new */ }
    try { fs.writeFileSync(anchor, existing + `block drop from any to ${ip}\nblock drop from ${ip} to any\n`); }
    catch (e) { throw new Error(`pf block failed writing anchor (needs root): ${e.message}`); }
    const r = await run('pfctl', ['-a', 'eyeofhorus-block', '-f', anchor], { timeout: 15000 });
    if (r.code !== 0) throw new Error(`pfctl block failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
    await run('pfctl', ['-e'], { timeout: 15000 });
    const verify = await run('pfctl', ['-a', 'eyeofhorus-block', '-sr'], { timeout: 15000 });
    return { blocked: ip, via: 'pf', verified: verify.stdout.includes(String(ip)) };
  }
  throw new Error(`IP blocking not supported on ${process.platform}`);
}

async function unblockIp(cfg, ip) {
  if (!isValidIpAddress(ip)) throw new Error(`invalid IP address: ${ip}`);
  if (process.platform === 'linux') {
    if (!which('nft')) throw new Error('nftables (nft) not installed; cannot remove endpoint block');
    const fam = String(ip).includes(':') ? 'ip6' : 'ip';
    let removed = 0;
    for (const dir of ['output', 'input']) {
      const field = dir === 'output' ? 'daddr' : 'saddr';
      const list = await run('nft', ['-a', 'list', 'chain', 'inet', 'eyeofhorus_block', dir], { timeout: 15000 });
      for (const line of list.stdout.split('\n')) {
        if (!line.includes(`${fam} ${field} ${ip} drop`)) continue;
        const handle = /# handle (\d+)/.exec(line)?.[1];
        if (!handle) continue;
        const r = await run('nft', ['delete', 'rule', 'inet', 'eyeofhorus_block', dir, 'handle', handle], { timeout: 15000 });
        if (r.code === 0) removed++;
      }
    }
    return { unblocked: ip, via: 'nftables', rulesRemoved: removed };
  }
  if (IS_WIN) {
    let removed = 0;
    for (const name of [`EyeOfHorus-Block-${ip}-out`, `EyeOfHorus-Block-${ip}-in`, `EyeOfHorus-Block-${ip}`]) {
      const r = await run('netsh', ['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`], { timeout: 30000 });
      if (r.code === 0) removed++;
    }
    return { unblocked: ip, via: 'windows-firewall', rulesRemoved: removed };
  }
  if (IS_MAC) {
    const anchor = '/etc/pf.anchors/eyeofhorus-block';
    let existing = '';
    try { existing = readFileCappedSync(anchor, 1024 * 1024).toString('utf8'); } catch { /* none */ }
    const kept = existing.split('\n').filter((l) => l && !l.includes(` ${ip}`) && !l.endsWith(String(ip)));
    try { fs.writeFileSync(anchor, kept.length ? kept.join('\n') + '\n' : ''); }
    catch (e) { throw new Error(`pf unblock failed writing anchor (needs root): ${e.message}`); }
    const r = await run('pfctl', ['-a', 'eyeofhorus-block', '-f', anchor], { timeout: 15000 });
    if (r.code !== 0) throw new Error(`pfctl unblock failed: ${(r.stderr || r.error).trim().slice(0, 200)}`);
    return { unblocked: ip, via: 'pf', rulesRemaining: kept.length };
  }
  throw new Error(`IP unblocking not supported on ${process.platform}`);
}

// ---------------------------------------------------------------------------
// File-integrity monitoring (FIM)
// Baseline = SHA-256 + size + mode of every configured file (directories
// expanded one level, capped). First check creates the baseline silently;
// later checks emit created/modified/deleted/mode-changed events, ship
// them to the console (kind 'fim'), and re-baseline the changed entry so
// one change alerts once -- the event itself is kept in the console.
// Unreadable/missing configured paths are listed in status, never hidden.
// ---------------------------------------------------------------------------
const FIM_MAX_FILES = 2000;
const FIM_MAX_BYTES = 64 * 1024 * 1024;
function fimExpandPaths(paths) {
  const files = [];
  const missing = [];
  for (const raw of paths || []) {
    const p = String(raw);
    let st;
    try { st = fs.statSync(p); } catch { missing.push(p); continue; }
    if (st.isDirectory()) {
      let names = [];
      try { names = fs.readdirSync(p).sort(); } catch { missing.push(p); continue; }
      for (const name of names) {
        const full = path.join(p, name);
        try { if (fs.statSync(full).isFile()) files.push(full); } catch { /* raced */ }
        if (files.length >= FIM_MAX_FILES) break;
      }
    } else if (st.isFile()) files.push(p);
    if (files.length >= FIM_MAX_FILES) break;
  }
  return { files: [...new Set(files)], missing };
}
async function fimSnapshot(cfg, paths) {
  const { files, missing } = fimExpandPaths(paths || cfg.fimPaths);
  const entries = {};
  const errors = [];
  const candidates = [];
  for (const file of files) {
    try {
      const st = fs.statSync(file);
      if (st.size > FIM_MAX_BYTES) { errors.push(`${file}: skipped, ${st.size} bytes over FIM cap`); continue; }
      candidates.push({ file, st });
    } catch (e) { errors.push(`${file}: ${e.message}`); }
  }
  // Phase 19: one parallel native batch (JS fallback identical).
  const { hashes, engine } = await hashFilesWithEngine(candidates.map((c) => c.file));
  for (const { file, st } of candidates) {
    const hit = hashes.get(file);
    if (!hit || hit.error) { errors.push(`${file}: ${hit?.error || 'hash failed'}`); continue; }
    entries[file] = {
      sha256: hit.sha256, size: st.size,
      mode: IS_WIN ? '' : '0' + (st.mode & 0o7777).toString(8),
      mtime: st.mtime.toISOString(),
    };
  }
  return { entries, missing, errors, hashEngine: engine };
}
function fimBaselineFile(cfg) { return stateFile(cfg, 'fim-baseline.json'); }
function fimStatus(cfg) {
  const base = readJson(fimBaselineFile(cfg), null);
  const last = readJson(stateFile(cfg, 'last-fim-check.json'), null);
  return {
    configuredPaths: cfg.fimPaths,
    intervalSec: cfg.fimIntervalSec,
    baselineAt: base?.createdAt || null,
    baselineFiles: base ? Object.keys(base.entries || {}).length : 0,
    lastCheckAt: last?.checkedAt || null,
    lastEventCount: last?.events?.length ?? null,
    missing: last?.missing || base?.missing || [],
    errors: (last?.errors || base?.errors || []).slice(0, 20),
    hashEngine: last?.hashEngine || base?.hashEngine || null,
  };
}
async function fimBaseline(cfg, paths) {
  const snap = await fimSnapshot(cfg, paths);
  const baseline = { createdAt: new Date().toISOString(), paths: paths || cfg.fimPaths, ...snap };
  writeJson(fimBaselineFile(cfg), baseline);
  writeJson(stateFile(cfg, 'last-fim-check.json'),
    { checkedAt: baseline.createdAt, events: [], missing: snap.missing, errors: snap.errors, hashEngine: snap.hashEngine });
  return { baselined: Object.keys(snap.entries).length, missing: snap.missing, errors: snap.errors, baselineAt: baseline.createdAt, hashEngine: snap.hashEngine };
}
async function fimCheck(cfg, { report = true } = {}) {
  const base = readJson(fimBaselineFile(cfg), null);
  if (!base) {
    const created = await fimBaseline(cfg);
    return { ...created, events: [], note: 'no baseline existed; baseline created, no events emitted for initial state' };
  }
  const snap = await fimSnapshot(cfg);
  const events = [];
  const at = new Date().toISOString();
  const push = (type, file, before, after) => events.push({
    id: `fim-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
    timestamp: at.replace('T', ' ').substring(0, 19), at,
    agent: os.hostname(), type, path: file,
    beforeSha256: before?.sha256 || '', afterSha256: after?.sha256 || '',
    beforeSize: before?.size ?? null, afterSize: after?.size ?? null,
    beforeMode: before?.mode || '', afterMode: after?.mode || '',
    source: 'agent-fim',
  });
  for (const [file, after] of Object.entries(snap.entries)) {
    const before = base.entries?.[file];
    if (!before) push('Added', file, null, after);
    else if (before.sha256 !== after.sha256) push('Modified', file, before, after);
    else if (!IS_WIN && before.mode !== after.mode) push('ModeChanged', file, before, after);
  }
  for (const [file, before] of Object.entries(base.entries || {})) {
    if (!(file in snap.entries) && !snap.errors.some((e) => e.startsWith(`${file}:`)))
      push('Deleted', file, before, null);
  }
  // Re-baseline to current state: one change = one event, not an alert
  // every interval. The console keeps the event + hashes as evidence.
  writeJson(fimBaselineFile(cfg),
    { createdAt: base.createdAt, updatedAt: at, paths: cfg.fimPaths, ...snap });
  writeJson(stateFile(cfg, 'last-fim-check.json'),
    { checkedAt: at, events, missing: snap.missing, errors: snap.errors, hashEngine: snap.hashEngine });
  if (report && events.length && cfg.agentId && cfg.key) {
    try {
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
        { kind: 'fim', events });
    } catch (e) {
      queueAppend(cfg, 'fim-queue.json', events, 500);
      log(`FIM event ship failed, queued ${events.length}: ${e.message}`);
    }
  }
  return { checkedAt: at, filesChecked: Object.keys(snap.entries).length,
    events, missing: snap.missing, errors: snap.errors, hashEngine: snap.hashEngine };
}
async function flushFimQueue(cfg) {
  if (!cfg.agentId) return;
  await queueFlush(cfg, 'fim-queue.json', (events) =>
    api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
      { kind: 'fim', events }));
}

// ---------------------------------------------------------------------------
// Persistence / foothold inventory + quarantine
// Enumerates real autostart locations per OS. Scoring is transparent:
// every point comes with a named reason; nothing is labeled malicious on
// score alone (status is Audited/Suspicious, never "confirmed malware").
// ---------------------------------------------------------------------------
function persistenceScore(entry) {
  const reasons = [];
  let score = 10;
  const exe = String(entry.executablePath || '');
  const cmd = String(entry.command || exe);
  const low = `${exe} ${cmd}`.toLowerCase();
  const add = (points, reason) => { score += points; reasons.push(reason); };
  if (/[\\/]temp[\\/]|[\\/]tmp[\\/]|appdata[\\/]local[\\/]temp|%temp%|\$env:temp/.test(low))
    add(35, 'executable/command runs from a temp directory');
  if (/[\\/]downloads[\\/]|[\\/]public[\\/]|programdata/.test(low) && !/eyeofhorus/.test(low))
    add(20, 'executable in Downloads/Public/ProgramData (user-writable)');
  if (/\/home\/[^/]+\/|\/users\/[^/]+\/|c:\\users\\/.test(low) && !/eyeofhorus/.test(low))
    add(15, 'executable under a user home directory');
  if (/powershell(\.exe)?\s+.*(-enc|-encodedcommand|-windowstyle\s+hidden|-w\s+hidden|-noprofile.*-noninteractive)/.test(low))
    add(35, 'hidden/encoded PowerShell invocation');
  if (/frombase64string|downloadstring|invoke-expression|\biex\s*\(|curl[^|]*\|\s*(sh|bash)|wget[^|]*\|\s*(sh|bash)|certutil\s+.*-decode|bitsadmin/.test(low))
    add(35, 'download-and-execute / decode pattern in command');
  if (/\.(ps1|vbs|js|jse|hta|bat|cmd|scr|lnk)(\s|"|$)/.test(low) && !/eyeofhorus/.test(low))
    add(15, 'script/shortcut autostart target');
  if (exe && !fs.existsSync(exe)) add(10, 'target executable does not exist on disk');
  if (exe && fs.existsSync(exe)) {
    try {
      const ageDays = (Date.now() - fs.statSync(exe).mtimeMs) / 86400000;
      if (ageDays < 7) add(10, `target modified ${ageDays.toFixed(1)} day(s) ago`);
    } catch { /* raced */ }
  }
  if (/eyeofhorus/.test(low)) { score = Math.min(score, 5); reasons.push('Cyverax Horus Shield agent itself'); }
  score = Math.max(0, Math.min(100, score));
  return { threatScore: score, reasons,
    status: score >= 50 ? 'Suspicious' : 'Audited' };
}
function footholdId(agentKey, location, mechanism, executablePath, command) {
  return 'fh-' + crypto.createHash('sha256')
    .update(`${agentKey}|${location}|${mechanism}|${executablePath}|${command}`)
    .digest('hex').slice(0, 24);
}
function parseCommandExe(command) {
  const c = String(command || '').trim();
  const quoted = /^"([^"]+)"/.exec(c);
  if (quoted) return quoted[1];
  const first = c.split(/\s+/)[0] || '';
  return first.replace(/^['"]|['"]$/g, '');
}
async function collectPersistence(cfg) {
  const out = [];
  const push = (mechanism, location, command, executablePath) => {
    const exe = executablePath || parseCommandExe(command);
    const entry = {
      agentName: os.hostname(), mechanism, location: String(location).slice(0, 500),
      command: String(command || '').slice(0, 1000),
      executablePath: String(exe || '').slice(0, 1000),
      mitreTechnique: 'T1547 Boot or Logon Autostart Execution',
    };
    Object.assign(entry, persistenceScore(entry));
    entry.id = footholdId(cfg?.agentId || os.hostname(), entry.location,
      entry.mechanism, entry.executablePath, entry.command);
    out.push(entry);
  };
  const readDir = (dir) => { try { return fs.readdirSync(dir); } catch { return []; } };

  if (process.platform === 'linux') {
    for (const dir of ['/etc/systemd/system', '/usr/lib/systemd/system',
      path.join(os.homedir(), '.config/systemd/user')]) {
      for (const name of readDir(dir)) {
        if (!name.endsWith('.service')) continue;
        const file = path.join(dir, name);
        const text = readText(file) || '';
        const exec = (/^ExecStart=(.+)$/m.exec(text) || [])[1] || '';
        // Vendor units in /usr/lib are baseline noise unless they point at
        // user-writable locations; local/admin units always listed.
        if (dir === '/usr/lib/systemd/system' &&
            !/(\/tmp\/|\/home\/|curl|wget|powershell|base64)/.test(exec)) continue;
        push('systemd service', file, exec.replace(/^[-@+!]+/, ''));
      }
    }
    for (const file of ['/etc/crontab', ...readDir('/etc/cron.d').map((n) => path.join('/etc/cron.d', n)),
      ...readDir('/var/spool/cron/crontabs').map((n) => path.join('/var/spool/cron/crontabs', n)),
      ...readDir('/var/spool/cron').map((n) => path.join('/var/spool/cron', n))]) {
      const text = readText(file);
      if (!text) continue;
      for (const line of text.split('\n')) {
        const t = line.trim();
        if (!t || t.startsWith('#') || /^[A-Z_]+=/.test(t)) continue;
        push('cron', file, t);
      }
    }
    for (const dir of ['/etc/xdg/autostart', path.join(os.homedir(), '.config/autostart')]) {
      for (const name of readDir(dir)) {
        if (!name.endsWith('.desktop')) continue;
        const file = path.join(dir, name);
        const exec = (/^Exec=(.+)$/m.exec(readText(file) || '') || [])[1] || '';
        if (exec) push('XDG autostart', file, exec);
      }
    }
    const preload = readText('/etc/ld.so.preload');
    if (preload && preload.trim())
      push('ld.so.preload', '/etc/ld.so.preload', preload.trim().split('\n')[0]);
  } else if (IS_MAC) {
    for (const dir of ['/Library/LaunchDaemons', '/Library/LaunchAgents',
      path.join(os.homedir(), 'Library/LaunchAgents')]) {
      for (const name of readDir(dir)) {
        if (!name.endsWith('.plist')) continue;
        const file = path.join(dir, name);
        const text = readText(file) || '';
        const program = (/<key>Program<\/key>\s*<string>([^<]+)<\/string>/.exec(text) || [])[1] || '';
        const args = [...text.matchAll(/<string>([^<]+)<\/string>/g)].map((m) => m[1]);
        const command = program || args.filter((a) => a.startsWith('/')).join(' ');
        push(dir.includes('Daemons') ? 'launchd daemon' : 'launchd agent', file, command, program || parseCommandExe(command));
      }
    }
    for (const file of ['/etc/crontab', ...readDir('/usr/lib/cron/tabs').map((n) => path.join('/usr/lib/cron/tabs', n))]) {
      const text = readText(file);
      if (!text) continue;
      for (const line of text.split('\n')) {
        const t = line.trim();
        if (t && !t.startsWith('#')) push('cron', file, t);
      }
    }
  } else if (IS_WIN) {
    // One PowerShell round-trip: Run/RunOnce (HKLM+HKCU, incl. WOW6432),
    // non-Microsoft scheduled tasks, auto-start services whose binary is
    // outside System32, and Startup-folder items. Read-only.
    const ps = [
      "$out=@()",
      "foreach($k in @('HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce')){",
      "  if(Test-Path $k){ $p=Get-ItemProperty $k; foreach($prop in $p.PSObject.Properties){ if($prop.Name -notmatch '^PS'){ $out+=@{mechanism='Registry Run key';location=($k+' :: '+$prop.Name);command=[string]$prop.Value} } } }",
      "}",
      "try{ Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\\Microsoft\\*' } | ForEach-Object { foreach($a in $_.Actions){ $out+=@{mechanism='Scheduled task';location=($_.TaskPath+$_.TaskName);command=(($a.Execute+' '+$a.Arguments).Trim())} } } }catch{}",
      "try{ Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -and $_.PathName -notmatch 'System32|SysWOW64' } | ForEach-Object { $out+=@{mechanism='Windows service (auto, non-System32)';location=('service:'+$_.Name);command=[string]$_.PathName} } }catch{}",
      "foreach($d in @([Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup'))){ if($d -and (Test-Path $d)){ Get-ChildItem $d -File | ForEach-Object { $out+=@{mechanism='Startup folder';location=$_.FullName;command=$_.FullName} } } }",
      "$out | ConvertTo-Json -Compress -Depth 3",
    ].join('\n');
    const r = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 60000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const e of Array.isArray(parsed) ? parsed : [parsed])
        if (e?.mechanism) push(e.mechanism, e.location, e.command);
    } catch {
      throw new Error(`persistence enumeration failed: ${(r.stderr || r.stdout || r.error).trim().slice(0, 300)}`);
    }
  }
  const scannedAt = new Date().toISOString();
  const result = { scannedAt, hostname: os.hostname(), footholds: out.slice(0, 1000) };
  if (cfg) writeJson(stateFile(cfg, 'last-persistence.json'), result);
  return result;
}
function isSystemBinary(p) {
  const low = String(p || '').toLowerCase();
  return /^\/usr\/(bin|sbin|lib|libexec)\//.test(low) || /^\/bin\//.test(low) ||
    /^\/sbin\//.test(low) || low.startsWith('/system/') || low.startsWith('/usr/libexec/') ||
    /\\windows\\(system32|syswow64|winsxs)\\/.test(low) ||
    /^(c:\\windows\\(explorer|regedit)\.exe)$/.test(low);
}
// Console-ordered foothold quarantine: disable the persistence entry
// (reversibly -- original content/value returned + kept in state), then
// quarantine the executable unless it is a system binary or missing.
// Refuses to touch the agent's own persistence.
async function footholdQuarantine(cfg, p = {}) {
  const location = String(p.location || '');
  const mechanism = String(p.mechanism || '');
  const command = String(p.command || '');
  const exe = String(p.executablePath || parseCommandExe(command));
  if (!location && !exe) throw new Error('foothold location or executablePath required');
  if (/eyeofhorus/i.test(`${location} ${exe} ${command}`))
    throw new Error('refusing to quarantine the Cyverax Horus Shield agent itself');
  const notes = [];
  let disabled = false;
  let backup = null;
  const backupDir = path.join(cfg.stateDir, 'foothold-backups');
  fs.mkdirSync(backupDir, { recursive: true });
  const stamp = `${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;

  if (IS_WIN) {
    if (/Registry Run/.test(mechanism) && location.includes(' :: ')) {
      const [key, valueName] = location.split(' :: ');
      const ps = `$v=(Get-ItemProperty -Path '${key.replace(/'/g, "''")}' -Name '${valueName.replace(/'/g, "''")}' -ErrorAction Stop).'${valueName.replace(/'/g, "''")}'; ` +
        `Remove-ItemProperty -Path '${key.replace(/'/g, "''")}' -Name '${valueName.replace(/'/g, "''")}' -ErrorAction Stop; $v`;
      const r = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 30000 });
      if (r.code !== 0) throw new Error(`registry Run removal failed: ${(r.stderr || r.error).trim().slice(0, 300)}`);
      backup = { kind: 'registry-value', key, valueName, value: r.stdout.trim() };
      disabled = true; notes.push(`removed registry value ${key} :: ${valueName} (value backed up)`);
    } else if (/Scheduled task/.test(mechanism)) {
      const taskName = location.split('\\').filter(Boolean).pop() || location;
      const taskPath = location.slice(0, location.length - taskName.length) || '\\';
      const ps = `Disable-ScheduledTask -TaskName '${taskName.replace(/'/g, "''")}' -TaskPath '${taskPath.replace(/'/g, "''")}' -ErrorAction Stop | Out-Null; 'disabled'`;
      const r = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 30000 });
      if (r.code !== 0) throw new Error(`scheduled task disable failed: ${(r.stderr || r.error).trim().slice(0, 300)}`);
      backup = { kind: 'scheduled-task', taskPath, taskName, note: 'task disabled, not deleted; re-enable with Enable-ScheduledTask' };
      disabled = true; notes.push(`disabled scheduled task ${location}`);
    } else if (/Windows service/.test(mechanism) && location.startsWith('service:')) {
      const name = location.slice('service:'.length);
      const r = await run('sc.exe', ['config', name, 'start=', 'disabled'], { timeout: 30000 });
      if (r.code !== 0) throw new Error(`service disable failed: ${(r.stdout + r.stderr).trim().slice(0, 300)}`);
      await run('sc.exe', ['stop', name], { timeout: 30000 });
      backup = { kind: 'windows-service', name, note: 'start mode set to disabled and stop requested; re-enable with sc.exe config <name> start= auto' };
      disabled = true; notes.push(`disabled service ${name}`);
    } else if (location && fs.existsSync(location) && fs.statSync(location).isFile()) {
      const dest = path.join(backupDir, `${stamp}-${path.basename(location)}`);
      fs.renameSync(location, dest);
      backup = { kind: 'moved-file', from: location, to: dest };
      disabled = true; notes.push(`moved ${location} to foothold backup`);
    }
  } else if (location && fs.existsSync(location) && fs.statSync(location).isFile()) {
    if (/cron/.test(mechanism) && command) {
      // Remove only the matching line; keep a full-file backup.
      const original = readText(location) || '';
      const lines = original.split('\n');
      const kept = lines.filter((l) => l.trim() !== command.trim());
      if (kept.length === lines.length)
        throw new Error(`cron line not found verbatim in ${location}; refusing to guess`);
      const dest = path.join(backupDir, `${stamp}-${path.basename(location)}.bak`);
      fs.writeFileSync(dest, original, { mode: 0o600 });
      fs.writeFileSync(location, kept.join('\n'));
      backup = { kind: 'cron-file-backup', from: location, to: dest, removedLine: command };
      disabled = true; notes.push(`removed cron line from ${location} (backup kept)`);
    } else if (/ld\.so\.preload/.test(mechanism)) {
      const dest = path.join(backupDir, `${stamp}-ld.so.preload.bak`);
      fs.copyFileSync(location, dest);
      fs.writeFileSync(location, '');
      backup = { kind: 'moved-file', from: location, to: dest };
      disabled = true; notes.push('cleared /etc/ld.so.preload (backup kept)');
    } else {
      // systemd unit / XDG autostart / launchd plist: move out of the
      // autostart directory (reversible), then tell the service manager.
      const dest = path.join(backupDir, `${stamp}-${path.basename(location)}`);
      try { fs.renameSync(location, dest); }
      catch { fs.copyFileSync(location, dest); fs.unlinkSync(location); }
      backup = { kind: 'moved-file', from: location, to: dest };
      disabled = true; notes.push(`moved ${location} to foothold backup`);
      if (/systemd/.test(mechanism) && which('systemctl')) {
        await run('systemctl', ['daemon-reload'], { timeout: 15000 });
        const unit = path.basename(location);
        await run('systemctl', ['stop', unit], { timeout: 15000 });
        notes.push(`systemctl daemon-reload + stop ${unit} requested`);
      }
      if (/launchd/.test(mechanism) && which('launchctl')) {
        const label = path.basename(location).replace(/\.plist$/, '');
        const domain = location.includes('LaunchDaemons') ? 'system' : `gui/${process.getuid ? process.getuid() : 501}`;
        await run('launchctl', ['bootout', `${domain}/${label}`], { timeout: 15000 });
        notes.push(`launchctl bootout ${domain}/${label} requested`);
      }
    }
  }
  if (backup) writeJson(path.join(backupDir, `${stamp}.json`),
    { at: new Date().toISOString(), location, mechanism, command, executablePath: exe, backup });

  let quarantined = null;
  let quarantineSkipped = '';
  if (!exe) quarantineSkipped = 'no executable path recorded';
  else if (isSystemBinary(exe)) quarantineSkipped = `system binary not quarantined: ${exe} (persistence entry disabled only)`;
  else if (!fs.existsSync(exe) || !fs.statSync(exe).isFile()) quarantineSkipped = `executable not present on disk: ${exe}`;
  else if (path.resolve(exe) === path.resolve(location) && disabled && backup?.kind === 'moved-file')
    quarantineSkipped = 'persistence file itself already moved to backup';
  else quarantined = await quarantineFile(cfg, exe, `foothold quarantine: ${mechanism} at ${location}`);
  if (!disabled && !quarantined)
    throw new Error(`foothold quarantine did nothing: persistence entry not disabled (${location || 'no location'}) and ${quarantineSkipped}`);
  return { footholdId: p.footholdId || p.id || '', location, mechanism,
    executablePath: exe, disabled, backup, quarantined,
    quarantineSkipped: quarantineSkipped || null, notes,
    quarantinedAt: new Date().toISOString() };
}

// ---------------------------------------------------------------------------
// Live query: an honest osquery-style subset, expanded in phase 3.
// Tables: processes, packages, services, listening_ports,
//   network_connections (alias process_open_sockets), users, system_info,
//   interfaces, routes, mounts, logged_in_users, persistence
//   (alias startup_items), scheduled_tasks, quarantine, fim_status,
//   fim_events, hash + file (require WHERE path = '...'), shadow_copies
//   (Windows VSS; explicit unsupported elsewhere), dns_cache (Windows).
// Grammar: SELECT cols|*|COUNT(*) FROM table
//   [WHERE col op value [AND col op value ...]]
//   [ORDER BY col [ASC|DESC]] [LIMIT n] [OFFSET n]
//   op: = != <> > >= < <= LIKE IN (...)   (LIKE: % and _ wildcards)
// Unknown tables/columns/operators return explicit unsupported errors.
// ---------------------------------------------------------------------------
const LIVE_QUERY_TABLES = ['processes', 'packages', 'services', 'listening_ports',
  'network_connections', 'process_open_sockets', 'users', 'system_info',
  'interfaces', 'routes', 'mounts', 'logged_in_users', 'persistence',
  'startup_items', 'scheduled_tasks', 'quarantine', 'fim_status', 'fim_events',
  'hash', 'file', 'shadow_copies', 'dns_cache'];
async function collectNetworkConnections(limit = 1000) {
  const rows = [];
  if (IS_WIN) {
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess | ConvertTo-Json -Compress'],
      { timeout: 30000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const c of Array.isArray(parsed) ? parsed : [parsed])
        rows.push({ protocol: 'tcp', local_address: c.LocalAddress, local_port: c.LocalPort,
          remote_address: c.RemoteAddress, remote_port: c.RemotePort,
          state: String(c.State), pid: c.OwningProcess });
    } catch { /* honest empty */ }
  } else if (which('ss')) {
    const r = await run('ss', ['-tunap'], { timeout: 30000 });
    for (const l of r.stdout.split('\n').slice(1)) {
      const parts = l.trim().split(/\s+/);
      if (parts.length < 6) continue;
      const splitAddr = (a) => {
        const i = a.lastIndexOf(':');
        return i > 0 ? [a.slice(0, i).replace(/^\[|\]$/g, ''), Number(a.slice(i + 1)) || a.slice(i + 1)] : [a, ''];
      };
      const [la, lp] = splitAddr(parts[4]); const [ra, rp] = splitAddr(parts[5]);
      const pidM = /pid=(\d+)/.exec(parts.slice(6).join(' '));
      rows.push({ protocol: parts[0], state: parts[1], local_address: la, local_port: lp,
        remote_address: ra, remote_port: rp, pid: pidM ? Number(pidM[1]) : '',
        process: (parts[6] || '').slice(0, 120) });
      if (rows.length >= limit) break;
    }
  } else if (IS_MAC && which('netstat')) {
    const r = await run('netstat', ['-anv', '-p', 'tcp'], { timeout: 30000 });
    for (const l of r.stdout.split('\n')) {
      const parts = l.trim().split(/\s+/);
      if (!/^tcp/.test(parts[0] || '') || parts.length < 6) continue;
      rows.push({ protocol: parts[0], local_address: parts[3], remote_address: parts[4],
        state: parts[5], pid: parts[8] ? Number(parts[8]) || '' : '' });
      if (rows.length >= limit) break;
    }
  }
  return rows.slice(0, limit);
}
async function liveQuery(query, cfg) {
  const sql = String(query || '').trim().replace(/;+\s*$/, '');
  const m = /^SELECT\s+(.+?)\s+FROM\s+(\w+)(?:\s+WHERE\s+(.+?))?(?:\s+ORDER\s+BY\s+(\w+)(?:\s+(ASC|DESC))?)?(?:\s+LIMIT\s+(\d+))?(?:\s+OFFSET\s+(\d+))?$/i.exec(sql);
  if (!m) throw new Error('unsupported query: expected SELECT <cols|*|COUNT(*)> FROM <table> [WHERE col op value [AND ...]] [ORDER BY col] [LIMIT n] [OFFSET n]');
  const [, colsRaw, tableRaw, whereRaw, orderCol, orderDir, limitRaw, offsetRaw] = m;
  const table = tableRaw.toLowerCase();
  // WHERE is parsed first: hash/file need the path before collecting.
  const conditions = [];
  if (whereRaw) {
    for (const part of whereRaw.split(/\s+AND\s+/i)) {
      const wm = /^(\w+)\s+(IN|LIKE|!=|<>|>=|<=|=|>|<)\s+(.+)$/i.exec(part.trim());
      if (!wm) throw new Error(`unsupported WHERE condition: ${part.trim()} (supported: =, !=, <>, >, >=, <, <=, LIKE, IN (...), joined by AND)`);
      conditions.push({ col: wm[1], op: wm[2].toUpperCase(), valRaw: wm[3].trim() });
    }
  }
  const unquote = (s) => s.trim().replace(/^['"]|['"]$/g, '');
  const pathCond = conditions.find((c) => c.col === 'path' && c.op === '=');
  let rows;
  let note = '';
  switch (table) {
    case 'processes': rows = await collectProcesses(1000); break;
    case 'packages': rows = await collectPackages(5000); break;
    case 'services': rows = await collectServices(1000); break;
    case 'listening_ports': rows = await collectListeningPorts(1000); break;
    case 'network_connections': case 'process_open_sockets':
      rows = await collectNetworkConnections(1000); break;
    case 'users': {
      rows = [];
      if (!IS_WIN && fs.existsSync('/etc/passwd')) {
        for (const l of readFileCappedSync('/etc/passwd', 4 * 1024 * 1024).toString('utf8').split('\n')) {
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
      } else if (IS_MAC && which('dscl')) {
        const r = await run('dscl', ['.', '-list', '/Users'], { timeout: 30000 });
        rows = r.stdout.split('\n').filter(Boolean).map((name) => ({ name: name.trim() }));
      }
      break;
    }
    case 'system_info':
      rows = [{ hostname: os.hostname(), os: osPretty(), arch: os.arch(), agent_version: AGENT_VERSION,
        uptime_sec: Math.round(os.uptime()), ip: primaryIp(), cpu_cores: os.cpus().length,
        total_mem_gb: Number((os.totalmem() / 1073741824).toFixed(1)),
        platform: process.platform, node_version: process.versions.node }];
      break;
    case 'interfaces': {
      rows = [];
      for (const [name, ifaces] of Object.entries(os.networkInterfaces()))
        for (const i of ifaces || [])
          rows.push({ interface: name, family: i.family, address: i.address,
            netmask: i.netmask, mac: i.mac, internal: !!i.internal, cidr: i.cidr || '' });
      break;
    }
    case 'routes': {
      rows = [];
      if (process.platform === 'linux' && which('ip')) {
        const r = await run('ip', ['route', 'show'], { timeout: 15000 });
        rows = r.stdout.split('\n').filter(Boolean).map((line) => ({ route: line.trim() }));
      } else if (IS_MAC && which('netstat')) {
        const r = await run('netstat', ['-rn'], { timeout: 15000 });
        rows = r.stdout.split('\n').slice(4).filter((l) => l.trim())
          .map((line) => ({ route: line.trim() }));
      } else if (IS_WIN) {
        const r = await run('powershell', ['-NoProfile', '-Command',
          'Get-NetRoute | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric | ConvertTo-Json -Compress'],
          { timeout: 30000 });
        try {
          const parsed = JSON.parse(r.stdout || '[]');
          rows = (Array.isArray(parsed) ? parsed : [parsed]).map((x) => ({
            route: `${x.DestinationPrefix} via ${x.NextHop} dev ${x.InterfaceAlias} metric ${x.RouteMetric}` }));
        } catch { rows = []; }
      } else note = 'no route tooling found on this host (ip/netstat/Get-NetRoute)';
      break;
    }
    case 'mounts': {
      rows = [];
      if (!IS_WIN && fs.existsSync('/proc/mounts')) {
        for (const l of readFileCappedSync('/proc/mounts', 4 * 1024 * 1024).toString('utf8').split('\n')) {
          const [device, mountpoint, fstype, options] = l.split(/\s+/);
          if (device) rows.push({ device, mountpoint, fstype, options: (options || '').slice(0, 200) });
        }
      } else if (IS_MAC && which('mount')) {
        const r = await run('mount', [], { timeout: 15000 });
        rows = r.stdout.split('\n').filter(Boolean).map((line) => ({ mount: line.trim() }));
      } else if (IS_WIN) {
        const r = await run('powershell', ['-NoProfile', '-Command',
          'Get-PSDrive -PSProvider FileSystem | Select-Object Name,Root,Used,Free | ConvertTo-Json -Compress'],
          { timeout: 30000 });
        try {
          const parsed = JSON.parse(r.stdout || '[]');
          rows = (Array.isArray(parsed) ? parsed : [parsed]).map((d) => ({
            device: d.Name, mountpoint: d.Root, used_bytes: d.Used ?? '', free_bytes: d.Free ?? '' }));
        } catch { rows = []; }
      }
      break;
    }
    case 'logged_in_users': {
      rows = [];
      if (!IS_WIN && which('who')) {
        const r = await run('who', [], { timeout: 15000 });
        rows = r.stdout.split('\n').filter(Boolean).map((line) => {
          const parts = line.trim().split(/\s+/);
          return { user: parts[0] || '', tty: parts[1] || '', since: `${parts[2] || ''} ${parts[3] || ''}`.trim(), raw: line.trim() };
        });
      } else if (IS_WIN) {
        const r = await run('quser', [], { timeout: 15000 });
        rows = r.stdout.split('\n').slice(1).filter((l) => l.trim())
          .map((line) => ({ raw: line.trim() }));
        if (r.code !== 0) note = `quser unavailable: ${(r.stderr || r.error).trim().slice(0, 160)}`;
      }
      break;
    }
    case 'persistence': case 'startup_items': {
      const res = await collectPersistence(cfg);
      rows = res.footholds.map((f) => ({ mechanism: f.mechanism, location: f.location,
        command: f.command, executable_path: f.executablePath, threat_score: f.threatScore,
        status: f.status, reasons: f.reasons.join('; ') }));
      break;
    }
    case 'scheduled_tasks': {
      if (IS_WIN) {
        const r = await run('powershell', ['-NoProfile', '-Command',
          'Get-ScheduledTask | ForEach-Object { $t=$_; foreach($a in $t.Actions){ @{name=$t.TaskName;path=$t.TaskPath;state=[string]$t.State;execute=$a.Execute;arguments=$a.Arguments} } } | ConvertTo-Json -Compress'],
          { timeout: 60000 });
        try {
          const parsed = JSON.parse(r.stdout || '[]');
          rows = Array.isArray(parsed) ? parsed : [parsed];
        } catch { rows = []; }
      } else {
        const res = await collectPersistence(cfg);
        rows = res.footholds.filter((f) => /cron|launchd|systemd/.test(f.mechanism))
          .map((f) => ({ name: path.basename(f.location), path: f.location,
            mechanism: f.mechanism, execute: f.command, threat_score: f.threatScore }));
        note = 'non-Windows: cron + launchd/systemd autostart entries (no Task Scheduler equivalent)';
      }
      break;
    }
    case 'quarantine':
      rows = cfg ? vaultList(cfg).map((q) => ({ id: q.id, original_path: q.originalPath,
        sha256: q.sha256, reason: q.reason, quarantined_at: q.quarantinedAt })) : [];
      break;
    case 'fim_status':
      rows = cfg ? [fimStatus(cfg)].map((s) => ({ baseline_at: s.baselineAt || '',
        baseline_files: s.baselineFiles, last_check_at: s.lastCheckAt || '',
        last_event_count: s.lastEventCount ?? '', interval_sec: s.intervalSec,
        configured_paths: s.configuredPaths.join('; '), missing: s.missing.join('; ') })) : [];
      break;
    case 'fim_events': {
      const last = cfg ? readJson(stateFile(cfg, 'last-fim-check.json'), null) : null;
      rows = (last?.events || []).map((e) => ({ timestamp: e.timestamp, type: e.type,
        path: e.path, before_sha256: e.beforeSha256, after_sha256: e.afterSha256 }));
      note = 'events from the most recent FIM check on this agent; full history is in the console FIM view';
      break;
    }
    case 'hash': case 'file': {
      if (!pathCond) throw new Error(`${table} table requires WHERE path = '<absolute path>'`);
      const file = unquote(pathCond.valRaw);
      const st = fs.statSync(file); // throws honestly when missing
      rows = [{ path: path.resolve(file), size: st.size,
        mode: IS_WIN ? '' : '0' + (st.mode & 0o7777).toString(8),
        mtime: st.mtime.toISOString(), is_file: st.isFile(),
        sha256: st.isFile() && st.size <= 512 * 1024 * 1024 ? await hashFile(file) : '' }];
      break;
    }
    case 'shadow_copies': {
      if (!IS_WIN) throw new Error('shadow_copies is Windows VSS only; this host has no Volume Shadow Copy service');
      const r = await run('vssadmin', ['list', 'shadows'], { timeout: 60000 });
      if (r.code !== 0) throw new Error(`vssadmin list shadows failed (needs Administrator): ${(r.stdout + r.stderr).trim().slice(0, 300)}`);
      rows = [];
      let cur = null;
      for (const line of r.stdout.split('\n')) {
        const idM = /Shadow Copy ID:\s*(\{[^}]+\})/.exec(line);
        if (idM) { cur = { shadow_copy_id: idM[1] }; rows.push(cur); continue; }
        if (!cur) continue;
        const volM = /Original Volume:\s*(.+)/.exec(line);
        if (volM) cur.original_volume = volM[1].trim();
        const timeM = /creation time:\s*(.+)/i.exec(line);
        if (timeM) cur.creation_time = timeM[1].trim();
      }
      break;
    }
    case 'dns_cache': {
      if (!IS_WIN) throw new Error('dns_cache is implemented via Get-DnsClientCache on Windows only; no equivalent cache API is read on this OS');
      const r = await run('powershell', ['-NoProfile', '-Command',
        'Get-DnsClientCache | Select-Object Entry,RecordName,RecordType,Data,TimeToLive | ConvertTo-Json -Compress'],
        { timeout: 30000 });
      try {
        const parsed = JSON.parse(r.stdout || '[]');
        rows = (Array.isArray(parsed) ? parsed : [parsed]).map((d) => ({
          entry: d.Entry, record_name: d.RecordName, record_type: d.RecordType,
          data: d.Data, ttl: d.TimeToLive }));
      } catch { rows = []; }
      break;
    }
    default:
      throw new Error(`unsupported table '${table}'; supported: ${LIVE_QUERY_TABLES.join(', ')}`);
  }
  const likeToRegExp = (pattern) => new RegExp('^' + pattern
    .replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/%/g, '.*').replace(/_/g, '.') + '$', 'i');
  for (const { col, op, valRaw } of conditions) {
    if (rows.length && !(col in rows[0]) && !rows.some((r) => col in r))
      throw new Error(`unknown column '${col}' for table ${table}; available: ${Object.keys(rows[0]).join(', ')}`);
    rows = rows.filter((r) => {
      const cell = r[col] ?? '';
      if (op === 'IN') {
        const vals = valRaw.replace(/^\(|\)$/g, '').split(',').map(unquote);
        return vals.includes(String(cell));
      }
      const v = unquote(valRaw);
      if (op === 'LIKE') return likeToRegExp(v).test(String(cell));
      const numCell = Number(cell); const numVal = Number(v);
      const numeric = cell !== '' && v !== '' && Number.isFinite(numCell) && Number.isFinite(numVal);
      const a = numeric ? numCell : String(cell); const b = numeric ? numVal : v;
      switch (op) {
        case '=': return String(cell) === v;
        case '!=': case '<>': return String(cell) !== v;
        case '>': return a > b;
        case '>=': return a >= b;
        case '<': return a < b;
        case '<=': return a <= b;
        default: return false;
      }
    });
  }
  if (orderCol) {
    if (rows.length && !rows.some((r) => orderCol in r))
      throw new Error(`unknown ORDER BY column '${orderCol}' for table ${table}; available: ${Object.keys(rows[0]).join(', ')}`);
    const dir = /^DESC$/i.test(orderDir || '') ? -1 : 1;
    rows = [...rows].sort((x, y) => {
      const a = x[orderCol] ?? ''; const b = y[orderCol] ?? '';
      const na = Number(a); const nb = Number(b);
      const cmp = Number.isFinite(na) && Number.isFinite(nb) && a !== '' && b !== ''
        ? na - nb : String(a).localeCompare(String(b));
      return cmp * dir;
    });
  }
  const totalRows = rows.length;
  const offset = Math.min(Number(offsetRaw || 0), 100000);
  const limit = Math.min(Number(limitRaw || 500), 5000);
  if (/^COUNT\(\*\)$/i.test(colsRaw.trim()))
    return { table, rows: [{ count: totalRows }], totalRows, ...(note ? { note } : {}) };
  const cols = colsRaw.trim() === '*' ? null
    : colsRaw.split(',').map((c) => c.trim().split(/\s+/)[0]);
  if (cols && rows.length) {
    for (const c of cols)
      if (!rows.some((r) => c in r))
        throw new Error(`unknown column '${c}' for table ${table}; available: ${Object.keys(rows[0]).join(', ')}`);
  }
  const page = rows.slice(offset, offset + limit);
  return { table,
    rows: cols ? page.map((r) => Object.fromEntries(cols.map((c) => [c, r[c] ?? '']))) : page,
    totalRows, ...(note ? { note } : {}) };
}


// ---------------------------------------------------------------------------
// SCA / CIS-style hardening assessment (evidence-based, honest NOT_ASSESSED)
// Every check reads real host state (config files, /proc/sys, permissions,
// service state). A check that cannot run on this host reports
// NOT_ASSESSED with the reason -- never a fabricated pass.
// ---------------------------------------------------------------------------
function readText(file) { try { return readFileCappedSync(file, 4 * 1024 * 1024).toString('utf8'); } catch { return null; } }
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

  // Exploit-mitigation posture (ASLR/NX/RELRO/PIE/canary on Linux,
  // Get-Mitigation on Windows, SIP/Gatekeeper on macOS) via SCA.
  try {
    const posture = await exploitPosture();
    for (const c of posture.checks) {
      if (checks.some((x) => x.id === c.id)) continue; // e.g. sysctl-aslr already covered
      add(c.id, 'CIS 1.5', c.title, c.result, c.evidence,
        'Exploit mitigations raise the cost of memory-corruption exploitation.',
        'Enable ASLR/NX and build/run PIE + full RELRO + stack-canary binaries; see docs/AGENT.md.',
        c.result === 'FAILED' ? 'high' : 'medium');
    }
  } catch (e) {
    na('exploit-posture', 'CIS 1.5', 'Exploit-mitigation posture',
      `posture check failed: ${e.message}`, 'Exploit mitigations raise exploitation cost.',
      'Re-run SCA; investigate agent permissions.', 'high');
  }

  const finishedAt = new Date().toISOString();
  const result = {
    scanId: `sca-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    benchmark: 'CIS-style (Cyverax Horus Shield agent checks)',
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
  try { original = readFileCappedSync(hostsPath, 16 * 1024 * 1024).toString('utf8'); }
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
  if (cfg.sentinel?.webShield === false)
    throw new Error('WebShield is turned off in Horus Sentinel settings on this device; domain NOT blocked');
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
  queueAppend(cfg, 'dns-events-queue.json', [event], 200);
}
function collectResolverDnsLogs(cfg) {
  const logPath = cfg.dnsmasqLogPath || '/var/log/dnsmasq.log';
  let text;
  try {
    // Phase 41: a dnsmasq log grows unbounded; parse at most the last
    // 16 MiB (offsets are relative to this bounded window).
    const size = fs.statSync(logPath).size;
    if (size > 16 * 1024 * 1024) {
      const fd = fs.openSync(logPath, 'r');
      try {
        const buf = Buffer.alloc(16 * 1024 * 1024);
        const n = fs.readSync(fd, buf, 0, buf.length, size - buf.length);
        text = buf.toString('utf8', 0, n);
      } finally { fs.closeSync(fd); }
    } else {
      text = readFileCappedSync(logPath, 16 * 1024 * 1024).toString('utf8');
    }
  } catch { return 0; }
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
  if (!cfg.agentId) return;
  await queueFlush(cfg, 'dns-events-queue.json', (events) =>
    api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
      { kind: 'dns', events }));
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
    queueAppend(cfg, 'tamper-queue.json', [event], 500);
    return false;
  }
}
async function flushTamperQueue(cfg) {
  if (!cfg.agentId) return;
  const file = stateFile(cfg, 'tamper-queue.json');
  const queue = withQids(readJson(file, []));
  if (!queue.length) return;
  writeJson(file, queue);
  const delivered = new Set();
  for (const event of queue) {
    try {
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/tamper-event`,
        stripQids([event])[0]);
      delivered.add(event._qid);
    } catch { /* stays queued; events appended meanwhile are preserved */ }
  }
  // Remove only what was delivered from the current file contents.
  writeJson(file, readJson(file, []).filter((e) => !delivered.has(e?._qid)));
}
// Uninstall directory guard: recursive deletion is only allowed for a
// dedicated EyeofHorus directory (installer layouts: eyeofhorus-agent /
// EyeOfHorusAgent / eyeofhorus) or a directory whose every entry is a
// known agent-owned name. A shared directory (e.g. a manual run with the
// agent file sitting in $HOME, so installDir/configDir resolve to the
// home tree) must never be removed wholesale — only the known
// agent-owned entries inside it are removed. System roots and the home
// directory (or any ancestor of it) are always refused.
const AGENT_OWNED_ENTRIES = new Set([
  'eyeofhorus-agent.mjs', 'eyeofhorus-tray.sh', 'eyeofhorus-tray.ps1',
  'config.json', 'agent-config.json', 'agent.log', 'state', 'runtime',
  'yara', 'updates', 'signatures', 'quarantine-vault', 'snapshots',
  'foothold-backups', 'authorized-shutdown.json', 'watchdog.json',
  'update-pending.json', 'tamper-queue.json', 'dns-events-queue.json',
  'canaries.json', 'install', 'node', 'LICENSE',
]);
function uninstallDirVerdict(dir) {
  if (!dir || typeof dir !== 'string') return { ok: false, reason: 'empty path' };
  let resolved = path.resolve(dir);
  try { resolved = fs.realpathSync(resolved); } catch { /* may not exist */ }
  const root = path.parse(resolved).root;
  if (resolved === root) return { ok: false, reason: 'filesystem root' };
  const home = (() => { try { return fs.realpathSync(os.homedir()); } catch { return os.homedir(); } })();
  if (home && resolved === home)
    return { ok: false, selective: true, reason: 'home directory', resolved };
  if (home && home.startsWith(resolved + path.sep))
    return { ok: false, reason: 'ancestor of home directory', resolved };
  const systemDirs = ['/tmp', '/etc', '/usr', '/opt', '/home', '/var', '/Library',
    '/Applications', '/bin', '/sbin', '/System', '/Users', '/root'];
  if (systemDirs.includes(resolved)) return { ok: false, reason: 'system directory', resolved };
  if (/eyeofhorus/i.test(path.basename(resolved))) return { ok: true, resolved };
  let entries = [];
  try { entries = fs.readdirSync(resolved); } catch { return { ok: true, resolved }; }
  const foreign = entries.filter((e) => !AGENT_OWNED_ENTRIES.has(e)
    && !/eyeofhorus/i.test(e) && !e.endsWith('.tmp') && !/\.tmp-\d+$/.test(e));
  if (!foreign.length) return { ok: true, resolved };
  return { ok: false, selective: true, resolved,
    reason: `shared directory (${foreign.length} non-agent entries, e.g. ${foreign[0]})` };
}
function removeUninstallDir(dir, notes) {
  const verdict = uninstallDirVerdict(dir);
  if (verdict.ok) {
    try { fs.rmSync(verdict.resolved, { recursive: true, force: true }); notes.push(`removed ${verdict.resolved}`); }
    catch (e) { notes.push(`could not remove ${verdict.resolved}: ${e.message}`); }
    return;
  }
  notes.push(`refused recursive removal of ${dir}: ${verdict.reason}`);
  if (!verdict.selective || !verdict.resolved) return;
  // Shared directory: remove only known agent-owned entries inside it.
  let entries = [];
  try { entries = fs.readdirSync(verdict.resolved); } catch { return; }
  for (const entry of entries) {
    if (!AGENT_OWNED_ENTRIES.has(entry) && !/eyeofhorus/i.test(entry)) continue;
    const target = path.join(verdict.resolved, entry);
    try { fs.rmSync(target, { recursive: true, force: true }); notes.push(`removed ${target}`); }
    catch (e) { notes.push(`could not remove ${target}: ${e.message}`); }
  }
}
// Removes service + files. Only reached via console uninstall command or a
// verified console-issued unlock token (or the break-glass in docs/AGENT.md).
async function performUninstall(cfg) {
  const notes = [];
  // Stop the watchdog first so it cannot resurrect the daemon while
  // files are being removed (authorized-shutdown is also written by
  // the console/unlock paths before this runs).
  try {
    const wd = readJson(stateFile(cfg, 'watchdog.json'), null);
    if (wd?.pid && wd.pid !== process.pid && pidIsAgent(wd.pid, 'watchdog') !== false) {
      process.kill(wd.pid, 'SIGTERM');
      notes.push(`watchdog stopped (pid ${wd.pid})`);
    }
  } catch { /* watchdog already gone */ }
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
    // Tray/status presence + pf anchors created by the agent.
    const uid = process.getuid ? process.getuid() : 501;
    await run('launchctl', ['bootout', `gui/${uid}/com.eyeofhorus.agent.tray`], { timeout: 15000 });
    for (const f of ['/Library/LaunchAgents/com.eyeofhorus.agent.tray.plist',
      '/etc/pf.anchors/eyeofhorus', '/etc/pf.anchors/eyeofhorus-block']) {
      try { fs.unlinkSync(f); notes.push(`removed ${f}`); } catch { /* not installed */ }
    }
    try { fs.rmSync('/Applications/EyeOfHorus Status.app', { recursive: true, force: true }); } catch { /* not installed */ }
    if (which('pfctl')) {
      await run('pfctl', ['-a', 'eyeofhorus', '-F', 'all'], { timeout: 15000 });
      await run('pfctl', ['-a', 'eyeofhorus-block', '-F', 'all'], { timeout: 15000 });
    }
  }
  if (IS_WIN) {
    await run('sc.exe', ['stop', 'EyeOfHorusAgent'], { timeout: 30000 });
    const r = await run('sc.exe', ['delete', 'EyeOfHorusAgent'], { timeout: 30000 });
    notes.push(`sc delete: exit ${r.code}`);
    // Tray autostart + shortcuts + firewall rules created by the agent.
    const ps = [
      "Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'EyeOfHorusAgentTray' -ErrorAction SilentlyContinue",
      'Remove-Item -Force -ErrorAction SilentlyContinue "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\EyeOfHorus Agent Status.lnk"',
      'Remove-Item -Force -ErrorAction SilentlyContinue "$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\EyeOfHorus Agent Status.lnk"',
      "Get-NetFirewallRule -DisplayName 'EyeOfHorus-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
      "'cleaned'",
    ].join('; ');
    const c = await run('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { timeout: 30000 });
    notes.push(`tray/firewall cleanup: exit ${c.code}`);
  }
  // Release isolation/block rules the agent created, if any.
  try { await isolateHost(cfg, false); } catch { /* none active */ }
  const dirs = new Set([cfg.installDir, path.dirname(cfg.configPath), cfg.stateDir]);
  for (const dir of dirs) removeUninstallDir(dir, notes);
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
      { encoding: 'utf8', timeout: 15000, maxBuffer: 64 * 1024 });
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
      const content = `Cyverax Horus Shield ransomware canary. Do not modify or delete.\n` +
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
    const buf = readHeadSync(file, 65536);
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
  // Phase 19: batch-hash the canaries (native parallel, JS fallback).
  const present = state.files.filter((f) => fs.existsSync(f.path));
  const { hashes: canaryHashes, engine: hashEngine } =
    await hashFilesWithEngine(present.map((f) => f.path));
  for (const f of state.files) {
    const hit = canaryHashes.get(f.path);
    if (!hit) triggered.push({ path: f.path, reason: 'missing/deleted' });
    else if (hit.error) triggered.push({ path: f.path, reason: `unreadable: ${hit.error}` });
    else if (hit.sha256 !== f.sha256) triggered.push({ path: f.path, reason: 'modified (possible encryption)' });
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
    checkedAt: new Date().toISOString(), recentModified: recent, suspicious, massEncryption, hashEngine,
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
  const copied = [];
  const copyOne = (src, rel) => {
    if (copied.length >= 5000) { errors.push('file cap 5000 reached'); return; }
    const dest = path.join(root, 'files', rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
    const st = fs.statSync(src);
    bytes += st.size;
    copied.push({ source: src, stored: rel, dest, size: st.size });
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
  // Phase 19: one parallel native batch hashes the stored copies
  // (JS fallback identical); a file that cannot be hashed is excluded
  // from the manifest with an explicit error, never recorded unverified.
  const { hashes, engine: hashEngine } =
    await hashFilesWithEngine(copied.map((c) => c.dest));
  for (const c of copied) {
    const hit = hashes.get(c.dest);
    if (!hit || hit.error) { errors.push(`${c.source}: hash failed: ${hit?.error || 'unknown'}`); continue; }
    manifest.push({ source: c.source, stored: c.stored, sha256: hit.sha256, size: c.size });
  }
  if (!manifest.length) throw new Error(`snapshot captured nothing: ${errors.join('; ')}`);
  writeJson(path.join(root, 'manifest.json'),
    { snapshotId, createdAt: new Date().toISOString(), paths, files: manifest, hashEngine });
  return { snapshotId, files: manifest.length, bytes, errors, hashEngine };
}
async function rollbackRestore(cfg, params = {}) {
  const snapshotId = String(params.snapshotId || '');
  if (!/^snap-[A-Za-z0-9-]+$/.test(snapshotId)) throw new Error('valid snapshotId is required');
  const root = path.join(snapshotRoot(cfg), snapshotId);
  const manifest = readJson(path.join(root, 'manifest.json'), null);
  if (!manifest) throw new Error(`snapshot ${snapshotId} not found on this host`);
  let restored = 0, quarantined = 0;
  const errors = [];
  // Phase 19: batch-hash current files before touching them, then
  // batch-verify every restored file (native parallel, JS fallback).
  // An unreadable current file counts as differing (quarantined),
  // exactly as a hash mismatch did before.
  const currentPaths = manifest.files
    .filter((e) => params.quarantineCurrent !== false && fs.existsSync(e.source))
    .map((e) => e.source);
  const before = await hashFilesWithEngine([...new Set(currentPaths)]);
  const copiedEntries = [];
  for (const entry of manifest.files) {
    const stored = path.join(root, 'files', entry.stored);
    try {
      const hit = before.hashes.get(entry.source);
      if (params.quarantineCurrent !== false && fs.existsSync(entry.source) &&
          (!hit || hit.error || hit.sha256 !== entry.sha256)) {
        const q = path.join(root, 'quarantine-current', entry.stored);
        fs.mkdirSync(path.dirname(q), { recursive: true });
        fs.renameSync(entry.source, q);
        quarantined++;
      }
      fs.mkdirSync(path.dirname(entry.source), { recursive: true });
      fs.copyFileSync(stored, entry.source);
      copiedEntries.push(entry);
    } catch (e) { errors.push(`${entry.source}: ${e.message}`); }
  }
  const after = await hashFilesWithEngine(
    [...new Set(copiedEntries.map((e) => e.source))]);
  for (const entry of copiedEntries) {
    const hit = after.hashes.get(entry.source);
    if (!hit || hit.error || hit.sha256 !== entry.sha256)
      errors.push(`${entry.source}: hash mismatch after restore`);
    else restored++;
  }
  const hashEngine = after.engine === 'rust-sidecar' || before.engine === 'rust-sidecar'
    ? 'rust-sidecar' : 'js';
  const state = canaryState(cfg);
  if (state) { state.triggeredAt = null; writeJson(stateFile(cfg, 'canaries.json'), state); }
  return { snapshotId, restored, quarantined, errors, hashEngine };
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
// Behavioral prevention (NGAV depth, Phase 4A)
// Userland process-behavior monitoring: poll the process table (Linux
// /proc live; Windows CIM / macOS ps implemented, untested on real
// machines, unsigned), track parent-child lineage, evaluate transparent
// heuristics, and -- only when console policy says mode=prevent,
// dryRun=false and the action toggle is on -- kill the process tree
// and/or quarantine the executable. Default policy is monitor+dry-run.
// Every detection/action is audit-logged locally and reported to the
// console SOC pipeline (severity 1-6 AI-handled, 7+ escalates).
// Honest limit: polling is not a kernel driver/minifilter/ESF client;
// short-lived processes between polls can be missed.
// ---------------------------------------------------------------------------
const PREVENTION_DEFAULT_POLICY = {
  enabled: true, mode: 'monitor', dryRun: true, killTree: false,
  quarantineExe: false, minSeverityToAct: 7, pollSec: 5,
  rules: { shellSpawn: true, downloadPipeShell: true, credentialAccess: true, massRenameEntropy: true,
    realtimeFile: true, deepScan: true, browserCredential: true, scriptLogging: true, removableMedia: true },
  allowlist: [], watchDirs: [], realtimeDirs: [], scriptLogPaths: [], massThreshold: 20,
};
function preventionPolicy(cfg) {
  const saved = readJson(stateFile(cfg, 'prevention-policy.json'), null);
  const p = { ...PREVENTION_DEFAULT_POLICY, ...(saved || {}),
    rules: { ...PREVENTION_DEFAULT_POLICY.rules, ...(saved?.rules || {}) } };
  p.pollSec = Math.min(300, Math.max(2, Number(p.pollSec) || 5));
  p.minSeverityToAct = Math.min(10, Math.max(1, Number(p.minSeverityToAct) || 7));
  p.massThreshold = Math.min(1000, Math.max(3, Number(p.massThreshold) || 20));
  if (!Array.isArray(p.allowlist)) p.allowlist = [];
  if (!Array.isArray(p.watchDirs)) p.watchDirs = [];
  if (!Array.isArray(p.realtimeDirs)) p.realtimeDirs = [];
  if (!Array.isArray(p.scriptLogPaths)) p.scriptLogPaths = [];
  return p;
}
function savePreventionPolicy(cfg, policy) {
  const p = { ...PREVENTION_DEFAULT_POLICY, ...(policy || {}),
    rules: { ...PREVENTION_DEFAULT_POLICY.rules, ...(policy?.rules || {}) } };
  writeJson(stateFile(cfg, 'prevention-policy.json'), p);
  return preventionPolicy(cfg);
}
async function syncPreventionPolicy(cfg) {
  if (!cfg.agentId || !cfg.key) return preventionPolicy(cfg);
  const res = await api(cfg, 'GET', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-policy`);
  if (res?.policy) return savePreventionPolicy(cfg, res.policy);
  return preventionPolicy(cfg);
}
function preventionAudit(cfg, entry) {
  const logFile = stateFile(cfg, 'prevention-audit.json');
  const entries = readJson(logFile, []);
  entries.push({ at: new Date().toISOString(), ...entry });
  writeJson(logFile, entries.slice(-500));
}
const SHELL_NAMES = new Set(['bash', 'sh', 'zsh', 'dash', 'ash', 'fish', 'ksh', 'csh', 'tcsh',
  'powershell.exe', 'powershell', 'pwsh.exe', 'pwsh', 'cmd.exe', 'cmd', 'wscript.exe', 'cscript.exe', 'mshta.exe']);
const SHELL_PARENT_OK = new Set([...SHELL_NAMES, 'systemd', 'init', 'launchd', 'sshd', 'login', 'su', 'sudo',
  'tmux', 'screen', 'gnome-terminal', 'gnome-terminal-server', 'konsole', 'xterm', 'alacritty', 'kitty',
  'wezterm', 'terminal', 'iterm2', 'explorer.exe', 'services.exe', 'svchost.exe', 'winlogon.exe',
  'cron', 'crond', 'atd', 'make', 'gmake', 'npm', 'npx', 'yarn', 'pnpm', 'code', 'code.exe',
  'windowsterminal.exe', 'conhost.exe', 'openconsole.exe', 'sshd.exe',
  'freshclam', 'clamscan', 'clamdscan', 'systemctl', 'dpkg', 'apt-get', 'apt', 'dnf', 'yum', 'rpm', 'apk', 'brew']);
const RISKY_PARENTS = new Set(['winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe', 'msaccess.exe',
  'chrome.exe', 'chrome', 'chromium', 'firefox.exe', 'firefox', 'msedge.exe', 'safari', 'curl', 'curl.exe',
  'wget', 'wget.exe', 'python', 'python3', 'python.exe', 'perl', 'ruby', 'php', 'java', 'javaw.exe',
  'node', 'node.exe', 'deno', 'osascript', 'regsvr32.exe', 'rundll32.exe', 'wmiprvse.exe', 'spoolsv.exe']);
const CREDENTIAL_CMD = [
  { re: /mimikatz|sekurlsa|lsadump|logonpasswords/i, sev: 10, label: 'credential-dumping tool signature (mimikatz/sekurlsa)' },
  { re: /(procdump|gcore|comsvcs\.dll[^\n]*minidump|rundll32[^\n]*lsass)/i, sev: 9, label: 'LSASS memory dump pattern' },
  { re: /\blsass(\.exe)?\b/i, sev: 8, label: 'reference to LSASS process' },
  { re: /reg(\.exe)?\s+save[^\n]*(sam|system|security)/i, sev: 9, label: 'registry hive export (SAM/SYSTEM/SECURITY)' },
  { re: /ntds\.dit|vssadmin[^\n]*shadow|wbadmin[^\n]*systemstatebackup/i, sev: 9, label: 'AD database / shadow-copy credential access' },
  { re: /\/etc\/(shadow|gshadow)\b/, sev: 8, label: 'access to /etc/shadow (password hashes)' },
  { re: /\/etc\/master\.passwd|security\s+dump-keychain|login\.keychain/i, sev: 8, label: 'macOS credential store access' },
  { re: /\.ssh\/(id_rsa|id_ed25519|id_ecdsa|id_dsa)\b/, sev: 7, label: 'SSH private key access' },
  { re: /\/proc\/\d+\/(mem|maps)\b/, sev: 7, label: 'other-process memory access via /proc' },
  { re: /(unshadow|john|hashcat)[^\n]*shadow/i, sev: 8, label: 'password-hash cracking pattern' },
];
const CREDENTIAL_OK_NAMES = new Set(['sshd', 'login', 'sudo', 'su', 'unix_chkpwd', 'passwd', 'useradd',
  'usermod', 'groupadd', 'chpasswd', 'systemd', 'init', 'launchd', 'lsass.exe', 'csrss.exe', 'winlogon.exe',
  'eyeofhorus-agent']);
const DOWNLOAD_PIPE = [
  { re: /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|fi)?sh\b/i, sev: 9, label: 'curl/wget piped directly to a shell' },
  { re: /\b(curl|wget)\b[^\n]*\|\s*(python3?|perl|ruby|node)\b/i, sev: 9, label: 'download piped to an interpreter' },
  { re: /(base64\s+(-d|--decode)|openssl\s+enc\s+-d)[^\n|]*\|\s*(ba|z|da)?sh\b/i, sev: 9, label: 'decoded payload piped to a shell' },
  { re: /(invoke-expression|iex\s*\(|downloadstring|downloadfile|invoke-webrequest|iwr\s|net\.webclient)/i, sev: 9, label: 'PowerShell download-and-execute pattern' },
  { re: /powershell(\.exe)?[^\n]*(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{40,}|-e\s+[A-Za-z0-9+/=]{40,})/i, sev: 8, label: 'encoded PowerShell command' },
  { re: /certutil(\.exe)?[^\n]*(-urlcache|-decode)/i, sev: 8, label: 'certutil download/decode (LOLBin)' },
  { re: /bitsadmin(\.exe)?[^\n]*\/transfer/i, sev: 8, label: 'BITS transfer download (LOLBin)' },
  { re: /\beval\s*["']?\$\(\s*(curl|wget)/i, sev: 9, label: 'eval of downloaded content' },
  { re: /\b(curl|wget)\b[^\n]*(-o|--output|-O)\s+\S+\.(sh|ps1|bat|exe|dll|elf|bin)\b[^\n]*(&&|;)\s*(chmod\s+\+x|\.\/|sh\s|bash\s)/i, sev: 8, label: 'download then execute chain' },
];
function procBaseName(p) {
  return path.basename(String(p?.exe || p?.name || '')).toLowerCase();
}
// Versioned interpreters (python3.12, perl5.36, ruby3.2) classify as
// their base interpreter for parent-risk / allowlist checks.
function procClassName(p) {
  return procBaseName(p).replace(/\.exe$/, '').replace(/(\d+\.)*\d+$/, '');
}
function isAllowlisted(policy, proc) {
  const name = procBaseName(proc);
  return (policy.allowlist || []).some((a) => {
    const v = String(a).toLowerCase();
    return v === name || v === String(proc.exe || '').toLowerCase() || v === String(proc.name || '').toLowerCase();
  });
}
function isAgentProcess(proc) {
  return proc.pid === process.pid || /eyeofhorus-agent/.test(String(proc.cmdline || ''));
}
async function snapshotProcesses() {
  const rows = [];
  if (process.platform === 'linux') {
    let pids = [];
    try { pids = fs.readdirSync('/proc').filter((d) => /^\d+$/.test(d)); } catch { return rows; }
    for (const d of pids) {
      const pid = Number(d);
      try {
        const stat = readHeadSync(`/proc/${pid}/stat`, 64 * 1024).toString('utf8');
        const close = stat.lastIndexOf(')');
        const comm = stat.slice(stat.indexOf('(') + 1, close);
        const rest = stat.slice(close + 2).split(' ');
        const ppid = Number(rest[1]);
        const startTime = rest[19] || '';
        let cmdline = '';
        try { cmdline = readHeadSync(`/proc/${pid}/cmdline`, 64 * 1024).toString('utf8').split('\0').filter(Boolean).join(' '); } catch { /* kernel thread */ }
        let exe = '';
        try { exe = fs.readlinkSync(`/proc/${pid}/exe`).replace(/ \(deleted\)$/, ''); } catch { /* no perm */ }
        let uid = null;
        try {
          const m = /^Uid:\s+(\d+)/m.exec(readHeadSync(`/proc/${pid}/status`, 64 * 1024).toString('utf8'));
          if (m) uid = Number(m[1]);
        } catch { /* raced exit */ }
        rows.push({ pid, ppid, name: comm, exe, cmdline: cmdline || comm, uid, user: '', startKey: `${pid}:${startTime}` });
      } catch { /* raced exit */ }
    }
    return rows;
  }
  if (IS_WIN) {
    // Implemented for Windows; untested on a real Windows machine.
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine,CreationDate | ConvertTo-Json -Compress'],
      { timeout: 30000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const p of Array.isArray(parsed) ? parsed : [parsed])
        rows.push({ pid: Number(p.ProcessId), ppid: Number(p.ParentProcessId), name: p.Name || '',
          exe: p.ExecutablePath || '', cmdline: p.CommandLine || p.Name || '', uid: null, user: '',
          startKey: `${p.ProcessId}:${p.CreationDate || ''}` });
    } catch { /* honest empty */ }
    return rows;
  }
  if (IS_MAC) {
    // Implemented for macOS; untested on a real Mac.
    const r = await run('ps', ['-axo', 'pid=,ppid=,uid=,comm=,args='], { timeout: 30000 });
    for (const line of r.stdout.split('\n')) {
      const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/.exec(line);
      if (m) rows.push({ pid: Number(m[1]), ppid: Number(m[2]), uid: Number(m[3]),
        name: path.basename(m[4]), exe: m[4], cmdline: m[5] || m[4], user: '',
        startKey: `${m[1]}:${crypto.createHash('sha256').update(m[5] || m[4]).digest('hex').slice(0, 12)}` });
    }
    return rows;
  }
  return rows;
}
function lineageOf(proc, byPid) {
  const chain = [];
  let cur = proc;
  const seen = new Set();
  while (cur && !seen.has(cur.pid) && chain.length < 12) {
    seen.add(cur.pid);
    chain.unshift({ pid: cur.pid, ppid: cur.ppid, name: procBaseName(cur) || cur.name, exe: cur.exe || '' });
    cur = byPid.get(cur.ppid);
  }
  return chain;
}
function credentialFdTargets(pid) {
  // Linux only: open file descriptors pointing at credential stores.
  // Returns [{ path, store: 'os' | 'browser' }].
  if (process.platform !== 'linux') return [];
  const targets = [];
  try {
    for (const fd of fs.readdirSync(`/proc/${pid}/fd`)) {
      try {
        const t = fs.readlinkSync(`/proc/${pid}/fd/${fd}`).replace(/ \(deleted\)$/, '');
        if (/^\/etc\/(shadow|gshadow)$/.test(t) || /\.ssh\/(id_rsa|id_ed25519|id_ecdsa|id_dsa)$/.test(t))
          targets.push({ path: t, store: 'os' });
        else if (isBrowserStorePath(t))
          targets.push({ path: t, store: 'browser' });
      } catch { /* raced */ }
    }
  } catch { /* no perm / raced exit */ }
  return targets;
}
function evaluateBehavior(cfg, policy, procs, candidates) {
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const events = [];
  const push = (kind, severity, proc, detail) => {
    const parent = byPid.get(proc.ppid) || null;
    events.push({
      kind, severity, detail, at: new Date().toISOString(),
      process: { pid: proc.pid, ppid: proc.ppid, name: procBaseName(proc) || proc.name,
        exe: proc.exe || '', cmdline: String(proc.cmdline || '').slice(0, 500),
        uid: proc.uid, user: proc.user || '', startKey: proc.startKey || '' },
      parent: parent ? { pid: parent.pid, name: procBaseName(parent) || parent.name,
        exe: parent.exe || '', cmdline: String(parent.cmdline || '').slice(0, 500) } : null,
      lineage: lineageOf(proc, byPid),
    });
  };
  for (const proc of candidates) {
    if (isAgentProcess(proc) || isAllowlisted(policy, proc)) continue;
    const name = procBaseName(proc);
    const parent = byPid.get(proc.ppid);
    const parentName = parent ? procClassName(parent) : '';
    const cmd = String(proc.cmdline || '');
    if (policy.rules.downloadPipeShell) {
      for (const rule of DOWNLOAD_PIPE) {
        if (rule.re.test(cmd)) {
          push('download-pipe-shell', rule.sev, proc,
            `${name} (pid ${proc.pid}) matches ${rule.label}: ${cmd.slice(0, 240)}`);
          break;
        }
      }
    }
    if (policy.rules.browserCredential && !BROWSER_OWNER_NAMES.has(name)) {
      for (const rule of BROWSER_CMD) {
        if (rule.re.test(cmd)) {
          push('browser-credential-access', rule.sev, proc,
            `${name} (pid ${proc.pid}) matches ${rule.label}: ${cmd.slice(0, 240)}`);
          break;
        }
      }
    }
    if ((policy.rules.credentialAccess || policy.rules.browserCredential) &&
        !CREDENTIAL_OK_NAMES.has(name)) {
      let fired = false;
      if (policy.rules.credentialAccess) {
        for (const rule of CREDENTIAL_CMD) {
          if (rule.re.test(cmd)) {
            push('credential-access', rule.sev, proc,
              `${name} (pid ${proc.pid}) matches ${rule.label}: ${cmd.slice(0, 240)}`);
            fired = true;
            break;
          }
        }
      }
      if (!fired) {
        const fds = credentialFdTargets(proc.pid);
        const browserFds = fds.filter((f) => f.store === 'browser');
        const osFds = fds.filter((f) => f.store === 'os');
        if (browserFds.length && policy.rules.browserCredential && !BROWSER_OWNER_NAMES.has(name))
          push('browser-credential-access', 9, proc,
            `${name} (pid ${proc.pid}) holds open file descriptor(s) to browser credential store(s): ${browserFds.map((f) => f.path).join(', ')}`);
        if (osFds.length && policy.rules.credentialAccess)
          push('credential-access', 9, proc,
            `${name} (pid ${proc.pid}) holds open file descriptor(s) to credential store(s): ${osFds.map((f) => f.path).join(', ')}`);
      }
    }
    if (policy.rules.deepScan) {
      for (const anomaly of procMemoryAnomalies(proc)) {
        push('process-memory-anomaly', anomaly.severity, proc,
          `${name} (pid ${proc.pid}): ${anomaly.label} [${anomaly.id}] exe=${proc.exe || 'unknown'}`);
      }
    }
    if (policy.rules.shellSpawn && SHELL_NAMES.has(name) && parent && !SHELL_PARENT_OK.has(parentName)
        && !isAgentProcess(parent)) {
      const risky = RISKY_PARENTS.has(parentName) || RISKY_PARENTS.has(`${parentName}.exe`);
      const parentTmp = /^\/(tmp|var\/tmp|dev\/shm)\//.test(String(parent.exe || '')) ||
        /\\(temp|appdata|downloads)\\/i.test(String(parent.exe || ''));
      const suspiciousCmd = /(curl|wget|base64|chmod\s+\+x|\/dev\/tcp|nc\s|ncat|Invoke-|DownloadString|shadow|lsass)/i.test(cmd);
      const severity = risky || parentTmp ? 8 : suspiciousCmd ? 7 : 4;
      push('shell-spawned-by-nonshell', severity, proc,
        `shell ${name} (pid ${proc.pid}) spawned by non-shell ${parentName || 'unknown'} (pid ${parent.pid})` +
        `${risky ? ' [high-risk parent class]' : ''}${parentTmp ? ' [parent exe in temp dir]' : ''}: ${cmd.slice(0, 240)}`);
    }
  }
  return events;
}
function preventionWatchDirs(cfg, policy) {
  const dirs = [...(policy.watchDirs || [])];
  const canary = canaryState(cfg);
  for (const d of canary?.dirs || []) if (!dirs.includes(d)) dirs.push(d);
  return dirs.filter((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } });
}
function massRenameCheck(cfg, policy, procs) {
  if (!policy.rules.massRenameEntropy) return [];
  const dirs = preventionWatchDirs(cfg, policy);
  if (!dirs.length) return [];
  const statePath = stateFile(cfg, 'prevention-files.json');
  const prev = readJson(statePath, null);
  const current = {};
  const changed = [], suspiciousFiles = [];
  let added = 0, removed = 0, modified = 0;
  for (const dir of dirs) {
    current[dir] = {};
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }).slice(0, 5000); } catch { continue; }
    for (const e of entries) {
      if (!e.isFile()) continue;
      const full = path.join(dir, e.name);
      try {
        const st = fs.statSync(full);
        current[dir][e.name] = { size: st.size, mtimeMs: Math.round(st.mtimeMs) };
        const before = prev?.[dir]?.[e.name];
        if (prev && !before) { added++; changed.push(full); }
        else if (before && (before.size !== st.size || before.mtimeMs !== Math.round(st.mtimeMs))) {
          modified++; changed.push(full);
        }
        if (prev && changed[changed.length - 1] === full &&
            (RANSOM_EXT.test(e.name) || (st.size > 1024 && fileEntropy(full) > 7.5)))
          suspiciousFiles.push(full);
      } catch { /* vanished */ }
    }
    if (prev?.[dir]) for (const name of Object.keys(prev[dir]))
      if (!current[dir][name]) removed++;
  }
  writeJson(statePath, current);
  if (!prev) return []; // first run baselines; never alert on baseline
  const threshold = policy.massThreshold;
  const burst = added + removed + modified;
  const massSuspicious = suspiciousFiles.length >= threshold;
  const massRename = burst >= threshold && suspiciousFiles.length >= Math.max(3, Math.ceil(threshold / 4));
  if (!massSuspicious && !massRename) return [];
  // Best-effort attribution (Linux): processes holding open files in a
  // watched dir. Honestly absent when polling cannot attribute.
  let culprit = null;
  if (process.platform === 'linux' && procs?.length) {
    outer: for (const proc of procs) {
      if (isAgentProcess(proc)) continue;
      try {
        for (const fd of fs.readdirSync(`/proc/${proc.pid}/fd`)) {
          const t = fs.readlinkSync(`/proc/${proc.pid}/fd/${fd}`).replace(/ \(deleted\)$/, '');
          if (dirs.some((d) => t.startsWith(d + path.sep))) { culprit = proc; break outer; }
        }
      } catch { /* no perm */ }
    }
  }
  const byPid = new Map((procs || []).map((p) => [p.pid, p]));
  return [{
    kind: 'mass-rename-entropy', severity: massSuspicious ? 9 : 7,
    detail: `${suspiciousFiles.length} high-entropy/ransomware-extension file(s) in a burst of ${burst} change(s) ` +
      `(${added} added, ${removed} removed/renamed, ${modified} modified) across watched dir(s) ${dirs.join(', ')}` +
      `${culprit ? `; candidate process holding files open there: ${procBaseName(culprit)} pid ${culprit.pid}` : '; no process attribution from polling'}`,
    at: new Date().toISOString(),
    process: culprit ? { pid: culprit.pid, ppid: culprit.ppid, name: procBaseName(culprit),
      exe: culprit.exe || '', cmdline: String(culprit.cmdline || '').slice(0, 500), uid: culprit.uid, user: '' } : null,
    parent: null,
    lineage: culprit ? lineageOf(culprit, byPid) : [],
    files: suspiciousFiles.slice(0, 50),
  }];
}
function elfHardening(file) {
  // Minimal ELF program-header parse: PIE / RELRO / NX stack / canary.
  try {
    const buf = readFileCappedSync(file, 16 * 1024 * 1024);
    if (buf.length < 64 || buf[0] !== 0x7f || buf.toString('latin1', 1, 4) !== 'ELF') return null;
    const is64 = buf[4] === 2;
    const le = buf[5] !== 2;
    const u16 = (o) => (le ? buf.readUInt16LE(o) : buf.readUInt16BE(o));
    const u32 = (o) => (le ? buf.readUInt32LE(o) : buf.readUInt32BE(o));
    const eType = u16(16);
    const phoff = is64 ? Number(le ? buf.readBigUInt64LE(32) : buf.readBigUInt64BE(32)) : u32(28);
    const phentsize = u16(is64 ? 54 : 42);
    const phnum = Math.min(u16(is64 ? 56 : 44), 128);
    let relro = false, stackExec = null, bindNow = false;
    for (let i = 0; i < phnum; i++) {
      const o = phoff + i * phentsize;
      if (o + phentsize > buf.length) break;
      const pType = u32(o);
      const pFlags = u32(o + (is64 ? 4 : 24));
      if (pType === 0x6474e552) relro = true;               // PT_GNU_RELRO
      if (pType === 0x6474e551) stackExec = !!(pFlags & 1); // PT_GNU_STACK
      if (pType === 2) {                                     // PT_DYNAMIC
        const pOffset = is64 ? Number(le ? buf.readBigUInt64LE(o + 8) : buf.readBigUInt64BE(o + 8)) : u32(o + 4);
        const pFilesz = is64 ? Number(le ? buf.readBigUInt64LE(o + 32) : buf.readBigUInt64BE(o + 32)) : u32(o + 16);
        const ent = is64 ? 16 : 8;
        for (let d = pOffset; d + ent <= Math.min(buf.length, pOffset + pFilesz); d += ent) {
          const tag = is64 ? Number(le ? buf.readBigInt64LE(d) : buf.readBigInt64BE(d)) : (le ? buf.readInt32LE(d) : buf.readInt32BE(d));
          const val = is64 ? Number(le ? buf.readBigUInt64LE(d + 8) : buf.readBigUInt64BE(d + 8)) : u32(d + 4);
          if (tag === 24) bindNow = true;                    // DT_BIND_NOW
          if (tag === 30 && (val & 0x8)) bindNow = true;     // DT_FLAGS BIND_NOW
          if (tag === 0x6ffffffb && (val & 0x1)) bindNow = true; // DT_FLAGS_1 NOW
          if (tag === 0) break;
        }
      }
    }
    return {
      file, pie: eType === 3,
      relro: relro ? (bindNow ? 'full' : 'partial') : 'none',
      nxStack: stackExec === null ? null : !stackExec,
      stackCanary: buf.includes('__stack_chk_fail'),
    };
  } catch { return null; }
}
async function exploitPosture() {
  const checks = [];
  const add = (id, title, result, evidence) => checks.push({ id, title, result, evidence: String(evidence || '').slice(0, 400) });
  if (process.platform === 'linux') {
    const sysctl = (name) => {
      const v = readText(`/proc/sys/${name.replace(/\./g, '/')}`);
      return v === null ? null : v.trim();
    };
    const aslr = sysctl('kernel.randomize_va_space');
    add('exploit-aslr', 'ASLR fully enabled', aslr === null ? 'NOT_ASSESSED' : aslr === '2' ? 'PASSED' : 'FAILED',
      `kernel.randomize_va_space = ${aslr ?? 'unreadable'}`);
    const cpuinfo = readText('/proc/cpuinfo') || '';
    const nx = /\bnx\b/.test(cpuinfo);
    add('exploit-nx', 'NX (no-execute) CPU support', cpuinfo ? (nx ? 'PASSED' : 'FAILED') : 'NOT_ASSESSED',
      cpuinfo ? `CPU flags ${nx ? 'include' : 'do not include'} nx` : '/proc/cpuinfo unreadable');
    const samples = [process.execPath, '/usr/sbin/sshd', '/usr/bin/ssh', '/bin/bash']
      .filter((f, i, a) => f && a.indexOf(f) === i && fs.existsSync(f))
      .map(elfHardening).filter(Boolean);
    for (const s of samples) {
      add(`exploit-elf-${path.basename(s.file)}`, `ELF hardening: ${s.file}`,
        s.pie && s.relro === 'full' && s.nxStack && s.stackCanary ? 'PASSED' : 'FAILED',
        `PIE=${s.pie} RELRO=${s.relro} NX-stack=${s.nxStack} stack-canary=${s.stackCanary}`);
    }
    if (!samples.length)
      add('exploit-elf', 'ELF hardening (PIE/RELRO/NX/canary)', 'NOT_ASSESSED', 'no sample ELF binaries readable');
    const postureSysctls = [
      ['kernel.yama.ptrace_scope', (v) => Number(v) >= 1, 'ptrace scope restricted'],
      ['kernel.kptr_restrict', (v) => Number(v) >= 1, 'kernel pointer restriction'],
      ['kernel.dmesg_restrict', (v) => v === '1', 'dmesg restriction'],
      ['kernel.unprivileged_bpf_disabled', (v) => Number(v) >= 1, 'unprivileged BPF disabled'],
      ['kernel.perf_event_paranoid', (v) => Number(v) >= 2, 'perf event restriction'],
    ];
    for (const [name, ok, title] of postureSysctls) {
      const v = sysctl(name);
      add(`exploit-${name.split('.').pop()}`, title, v === null ? 'NOT_ASSESSED' : ok(v) ? 'PASSED' : 'FAILED',
        `${name} = ${v ?? 'unreadable'}`);
    }
    const lockdown = readText('/sys/kernel/security/lockdown');
    add('exploit-lockdown', 'Kernel lockdown mode',
      lockdown === null ? 'NOT_ASSESSED' : /\[(integrity|confidentiality)\]/.test(lockdown) ? 'PASSED' : 'FAILED',
      lockdown ? lockdown.trim() : '/sys/kernel/security/lockdown unreadable/absent');
  } else if (IS_WIN) {
    // Implemented for Windows; untested on a real Windows machine.
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-Mitigation -System | ConvertTo-Json -Depth 4 -Compress'], { timeout: 30000 });
    let parsed = null;
    try { parsed = JSON.parse(r.stdout || 'null'); } catch { /* below */ }
    if (!parsed) {
      add('exploit-mitigation', 'Windows exploit mitigations (DEP/ASLR/CFG)', 'NOT_ASSESSED',
        `Get-Mitigation failed: ${(r.stderr || r.error || r.stdout).trim().slice(0, 200)}`);
    } else {
      const dep = parsed.DEP?.Enable, aslr = parsed.ASLR?.ForceRelocateImages, cfgOn = parsed.CFG?.Enable;
      add('exploit-dep', 'DEP enabled', dep === undefined ? 'NOT_ASSESSED' : /ON/i.test(String(dep)) ? 'PASSED' : 'FAILED', `DEP.Enable = ${dep}`);
      add('exploit-aslr', 'ASLR force-relocate enabled', aslr === undefined ? 'NOT_ASSESSED' : /ON/i.test(String(aslr)) ? 'PASSED' : 'FAILED', `ASLR.ForceRelocateImages = ${aslr}`);
      add('exploit-cfg', 'Control Flow Guard enabled', cfgOn === undefined ? 'NOT_ASSESSED' : /ON/i.test(String(cfgOn)) ? 'PASSED' : 'FAILED', `CFG.Enable = ${cfgOn}`);
    }
  } else if (IS_MAC) {
    // Implemented for macOS; untested on a real Mac.
    const sip = await run('csrutil', ['status'], { timeout: 15000 });
    add('exploit-sip', 'System Integrity Protection', sip.stdout ? (/enabled/i.test(sip.stdout) ? 'PASSED' : 'FAILED') : 'NOT_ASSESSED',
      (sip.stdout || sip.stderr || sip.error).trim().slice(0, 200));
    const spctl = await run('spctl', ['--status'], { timeout: 15000 });
    add('exploit-gatekeeper', 'Gatekeeper assessments enabled',
      spctl.stdout ? (/enabled/i.test(spctl.stdout) ? 'PASSED' : 'FAILED') : 'NOT_ASSESSED',
      (spctl.stdout || spctl.stderr || spctl.error).trim().slice(0, 200));
    add('exploit-aslr', 'ASLR', 'NOT_ASSESSED',
      'macOS ASLR is always-on for signed system binaries and not separately queryable from userland; not assessed rather than assumed');
  } else {
    add('exploit-platform', 'Exploit-mitigation posture', 'NOT_ASSESSED', `no posture checks for platform ${process.platform}`);
  }
  return {
    platform: process.platform, hostname: os.hostname(), checkedAt: new Date().toISOString(), checks,
    passCount: checks.filter((c) => c.result === 'PASSED').length,
    failCount: checks.filter((c) => c.result === 'FAILED').length,
    notAssessedCount: checks.filter((c) => c.result === 'NOT_ASSESSED').length,
    limits: process.platform === 'linux'
      ? 'Measured from /proc/sys, CPU flags and ELF program headers of sample binaries.'
      : 'Implemented but untested on a real machine (unsigned agent).',
  };
}
function descendantPids(rootPid, procs) {
  const children = new Map();
  for (const p of procs) {
    if (!children.has(p.ppid)) children.set(p.ppid, []);
    children.get(p.ppid).push(p.pid);
  }
  const out = [];
  const walk = (pid, depth) => {
    for (const c of children.get(pid) || []) { walk(c, depth + 1); out.push(c); }
  };
  walk(rootPid, 0);
  return out; // deepest-first
}
async function preventionAction(cfg, params = {}) {
  const pid = Number(params.pid);
  const action = params.action || 'kill-tree';
  const dryRun = params.dryRun !== false;
  const reason = String(params.reason || 'prevention action').slice(0, 300);
  if (!Number.isInteger(pid) || pid <= 1) throw new Error('pid (integer > 1) is required');
  if (pid === process.pid) throw new Error('refusing to act on the Cyverax Horus Shield agent itself');
  const procs = await snapshotProcesses();
  const byPid = new Map(procs.map((p) => [p.pid, p]));
  const target = byPid.get(pid);
  if (!target) throw new Error(`process ${pid} is not running (already exited?)`);
  // PID-reuse guard: when the detection recorded the process start
  // identity, refuse to act if this pid is now a different process.
  if (params.expectedStartKey && target.startKey &&
      String(params.expectedStartKey) !== String(target.startKey))
    throw new Error(`pid ${pid} was reused (start identity changed); refusing to act`);
  if (isAgentProcess(target)) throw new Error('refusing to act on the Cyverax Horus Shield agent itself');
  // Never kill an ancestor of the agent (would take the agent down).
  let anc = byPid.get(process.pid);
  const ancestors = new Set();
  while (anc && anc.ppid > 1 && !ancestors.has(anc.ppid)) { ancestors.add(anc.ppid); anc = byPid.get(anc.ppid); }
  if (ancestors.has(pid)) throw new Error('refusing to kill an ancestor of the agent');
  const tree = [...descendantPids(pid, procs), pid]
    .filter((p) => p !== process.pid && !ancestors.has(p));
  const result = {
    type: action, dryRun, executed: false, pid, tree,
    process: { pid, name: procBaseName(target), exe: target.exe || '',
      cmdline: String(target.cmdline || '').slice(0, 500) },
    killed: [], survivors: [], verified: null,
    quarantined: null, quarantineSkipped: null, detail: '', reason,
  };
  if (dryRun) {
    result.detail = `dry-run: would ${action} pid ${pid} (${result.process.name}) tree [${tree.join(', ')}]` +
      `${action.includes('quarantine') ? ` and quarantine ${target.exe || '(no exe path)'}` : ''}; nothing executed`;
    preventionAudit(cfg, { ...result, by: params.by || 'policy' });
    return result;
  }
  if (action.includes('kill')) {
    if (IS_WIN) {
      // Implemented for Windows; untested on a real Windows machine.
      const r = await run('taskkill', ['/PID', String(pid), '/T', '/F'], { timeout: 30000 });
      if (r.code !== 0) throw new Error(`taskkill failed: ${(r.stderr || r.stdout).trim().slice(0, 200)}`);
      result.killed = tree;
    } else {
      for (const p of tree) { try { process.kill(p, 'SIGTERM'); result.killed.push(p); } catch { /* raced exit */ } }
      await new Promise((r) => setTimeout(r, 400));
      for (const p of tree) {
        try { process.kill(p, 0); process.kill(p, 'SIGKILL'); } catch { /* gone */ }
      }
    }
    result.executed = true;
    // Verify, do not assume: re-snapshot until every tree pid is gone
    // (zombies count as dead -- they hold no code) or the budget ends.
    const startKeys = new Map(procs.map((p) => [p.pid, p.startKey]));
    for (let attempt = 0; attempt < 8; attempt++) {
      await new Promise((r) => setTimeout(r, 250));
      const after = await snapshotProcesses();
      const afterByPid = new Map(after.map((p) => [p.pid, p]));
      result.survivors = tree.filter((p) => {
        const cur = afterByPid.get(p);
        if (!cur) return false;
        // Same pid but a new start identity = the original died and
        // the pid was reused; that is not a survivor.
        return !startKeys.get(p) || !cur.startKey || startKeys.get(p) === cur.startKey;
      });
      // Linux zombies still appear in /proc; check state explicitly.
      if (process.platform === 'linux') {
        result.survivors = result.survivors.filter((p) => {
          try {
            const stat = readHeadSync(`/proc/${p}/stat`, 64 * 1024).toString('utf8');
            return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[0] !== 'Z';
          } catch { return false; }
        });
      }
      if (!result.survivors.length) break;
      if (!IS_WIN) for (const p of result.survivors) {
        try { process.kill(p, 'SIGKILL'); } catch { /* raced exit */ }
      }
    }
    result.verified = result.survivors.length === 0;
  }
  if (action.includes('quarantine')) {
    const exe = target.exe || '';
    if (!exe) result.quarantineSkipped = 'no executable path known for target';
    else if (isSystemBinary(exe)) result.quarantineSkipped = `system binary not quarantined: ${exe}`;
    else if (!fs.existsSync(exe)) result.quarantineSkipped = `executable not present on disk: ${exe}`;
    else {
      result.quarantined = await quarantineFile(cfg, exe, `behavioral prevention: ${reason}`);
      result.executed = true;
    }
  }
  result.detail = `${action} executed on pid ${pid} (${result.process.name}); killed [${result.killed.join(', ')}]` +
    `${result.verified === true ? '; kill verified (whole tree gone)' : result.verified === false ? `; WARNING survivors still running [${result.survivors.join(', ')}]` : ''}` +
    `${result.quarantined ? `; quarantined ${result.quarantined.originalPath}` : ''}` +
    `${result.quarantineSkipped ? `; quarantine skipped: ${result.quarantineSkipped}` : ''}`;
  preventionAudit(cfg, { ...result, by: params.by || 'policy' });
  return result;
}
let preventionPrevKeys = null; // Set of startKeys from the previous poll
async function preventionScan(cfg, params = {}) {
  if (params.policy) savePreventionPolicy(cfg, params.policy);
  const policy = preventionPolicy(cfg);
  if (!policy.enabled && !params.force)
    return { enabled: false, events: [], note: 'behavioral prevention disabled by policy' };
  const procs = await snapshotProcesses();
  const keys = new Set(procs.map((p) => p.startKey));
  let candidates;
  if (params.includeExisting || preventionPrevKeys === null && params.baseline === false) {
    candidates = procs;
  } else if (preventionPrevKeys === null) {
    candidates = []; // first poll baselines existing processes
  } else {
    candidates = procs.filter((p) => !preventionPrevKeys.has(p.startKey));
  }
  const newCount = preventionPrevKeys === null ? 0
    : procs.filter((p) => !preventionPrevKeys.has(p.startKey)).length;
  preventionPrevKeys = keys;
  const events = evaluateBehavior(cfg, policy, procs, candidates);
  events.push(...massRenameCheck(cfg, policy, procs));
  if (cfg._daemon) ensureRealtimeMonitor(cfg);
  let scriptLog = null, removable = null;
  if (policy.rules.scriptLogging) {
    scriptLog = await scriptLogScan(cfg, { includeExisting: !!params.scriptLogIncludeExisting })
      .catch((e) => ({ enabled: true, events: [], error: e.message }));
    events.push(...(scriptLog.events || []));
  }
  if (policy.rules.removableMedia) {
    removable = await removableScan(cfg, { force: !!params.forceRemovable,
      includeExisting: !!params.removableIncludeExisting })
      .catch((e) => ({ enabled: true, events: [], error: e.message }));
    events.push(...(removable.events || []));
  }
  // Deep-scan the executable behind high-severity detections (cached
  // per exe+mtime in-process) so the console gets content indicators,
  // not just behavior shape. System binaries are skipped.
  if (policy.rules.deepScan) {
    let deepBudget = 3;
    for (const ev of events) {
      if (deepBudget <= 0) break;
      const exe = ev.process?.exe;
      if (!exe || ev.severity < 7 || ev.deepScan || isSystemBinary(exe)) continue;
      try {
        const st = fs.statSync(exe);
        if (!st.isFile() || st.size > 16 * 1024 * 1024) continue;
        const cacheKey = `${exe}|${st.size}|${Math.round(st.mtimeMs)}`;
        if (!preventionScan._deepCache) preventionScan._deepCache = new Map();
        let deep = preventionScan._deepCache.get(cacheKey);
        if (!deep) {
          deepBudget--;
          deep = await deepScanFile(cfg, exe);
          preventionScan._deepCache.set(cacheKey, deep);
          if (preventionScan._deepCache.size > 100) preventionScan._deepCache.clear();
        }
        ev.deepScan = { score: deep.score, verdict: deep.verdict, sha256: deep.sha256,
          findings: deep.findings };
        if (deep.score >= 5)
          ev.detail += ` Deep scan of ${exe}: ${deep.verdict} score ${deep.score}/10 (${deep.findings.map((f) => f.id).join(', ')}).`;
      } catch { /* exe vanished/unreadable: behavior event stands alone */ }
    }
  }
  // Policy-gated prevention actions, with dry-run audit.
  for (const ev of events) {
    const pid = ev.process?.pid;
    if (!pid || ev.severity < policy.minSeverityToAct) continue;
    if (!policy.killTree && !policy.quarantineExe && policy.mode !== 'prevent') continue;
    const action = policy.killTree && policy.quarantineExe ? 'kill-tree-quarantine'
      : policy.killTree ? 'kill-tree' : policy.quarantineExe ? 'quarantine' : 'kill-tree';
    const dryRun = policy.mode !== 'prevent' || policy.dryRun || (!policy.killTree && !policy.quarantineExe);
    try {
      ev.action = await preventionAction(cfg, { pid, action, dryRun, by: 'policy',
        expectedStartKey: ev.process?.startKey || '',
        reason: `${ev.kind} severity ${ev.severity}/10` });
    } catch (e) {
      ev.action = { type: action, dryRun, executed: false, pid, detail: `action failed: ${e.message}` };
      preventionAudit(cfg, { ...ev.action, by: 'policy' });
    }
  }
  const posture = params.posture === false ? null : await exploitPosture();
  const result = {
    enabled: true, mode: policy.mode, dryRun: policy.dryRun,
    processCount: procs.length, newProcesses: newCount,
    evaluated: candidates.length, events, posture,
    policy: { mode: policy.mode, dryRun: policy.dryRun, killTree: policy.killTree,
      quarantineExe: policy.quarantineExe, minSeverityToAct: policy.minSeverityToAct,
      pollSec: policy.pollSec, rules: policy.rules },
    realtime: realtimeStatus(cfg),
    scriptLog: scriptLog ? { sources: scriptLog.sources, limits: scriptLog.limits,
      error: scriptLog.error || null } : null,
    removable: removable ? { media: removable.media, baseline: !!removable.baseline,
      source: removable.source, limits: removable.limits, error: removable.error || null } : null,
    watchdog: watchdogStatus(cfg),
    limits: 'Userland polling + fs.watch notifications (not a kernel driver/minifilter/ESF); ' +
      'short-lived processes between polls can be missed. ' +
      (process.platform === 'linux' ? 'Linux /proc + inotify paths live-tested.'
        : 'Windows/macOS paths implemented, untested on real machines, unsigned.'),
    scannedAt: new Date().toISOString(),
  };
  writeJson(stateFile(cfg, 'last-prevention.json'), {
    scannedAt: result.scannedAt, processCount: procs.length,
    eventCount: events.length, posture,
  });
  if (params.report !== false && cfg.agentId && cfg.key && (events.length || posture)) {
    try {
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
        { events, posture });
    } catch (e) { log(`prevention event report failed: ${e.message}`); }
  }
  return result;
}
function preventionStatus(cfg) {
  const policy = preventionPolicy(cfg);
  const last = readJson(stateFile(cfg, 'last-prevention.json'), null);
  const audit = readJson(stateFile(cfg, 'prevention-audit.json'), []);
  return {
    enabled: policy.enabled, mode: policy.mode, dryRun: policy.dryRun,
    killTree: policy.killTree, quarantineExe: policy.quarantineExe,
    pollSec: policy.pollSec, lastScanAt: last?.scannedAt || null,
    lastEventCount: last?.eventCount ?? null,
    actionsAudited: Array.isArray(audit) ? audit.length : 0,
    posture: last?.posture ? { passCount: last.posture.passCount,
      failCount: last.posture.failCount, notAssessedCount: last.posture.notAssessedCount } : null,
    rules: policy.rules,
    realtime: realtimeStatus(cfg),
    watchdog: watchdogStatus(cfg),
  };
}


// ---------------------------------------------------------------------------
// NGAV depth (Phase 6A): real-time file monitoring, deep string/YARA
// scanning, browser credential-store access, script-log ingestion,
// removable-media events, process-memory anomalies, verified kill-tree,
// and a mutual self-protection watchdog. Linux paths are live-tested
// (scripts/agent-ngav-e2e.mjs); Windows/macOS paths are implemented and
// syntax-validated only -- untested on real machines, unsigned, exactly
// like the rest of the agent. Still userland: no kernel driver, no
// minifilter, no Endpoint Security client, no AMSI provider registration.
// ---------------------------------------------------------------------------

// --- Deep content/string scanning (YARA-depth without the binary) --------
// Transparent string rules over ASCII + UTF-16LE text. Only rule ids and
// labels are reported -- never file content. When the yara binary and
// rule files are present they run too, on the single file.
const DEEP_SCAN_RULES = [
  { id: 'eicar', sev: 10, label: 'EICAR test signature', re: /EICAR-STANDARD-ANTIVIRUS-TEST-FILE/ },
  { id: 'cred-dumping', sev: 9, label: 'credential-dumping strings (mimikatz/sekurlsa/lsadump)', re: /mimikatz|sekurlsa|lsadump|logonpasswords/i },
  { id: 'browser-stealer', sev: 9, label: 'browser credential stealer strings (Login Data / DPAPI / LaZagne)', re: /(Login Data|logins\.json|key4\.db)[\s\S]{0,200}(CryptUnprotectData|DPAPI|sqlite3|decrypt)|(CryptUnprotectData|LaZagne|SharpChrome|firefox_decrypt)/i },
  { id: 'lsass-dump', sev: 9, label: 'LSASS dump strings (comsvcs MiniDump / procdump lsass)', re: /comsvcs\.dll[^\n]{0,80}MiniDump|procdump[^\n]{0,80}lsass|MiniDumpWriteDump/i },
  { id: 'reverse-shell', sev: 8, label: 'reverse-shell strings (/dev/tcp, nc -e, bash -i redirect)', re: /\/dev\/tcp\/\d|nc(\.exe)?\s+[^\n]{0,60}\s-e\s|bash\s+-i\s*>&|socat[^\n]{0,80}exec:/i },
  { id: 'download-exec', sev: 8, label: 'download-and-execute strings (DownloadString/IEX, curl|sh)', re: /(DownloadString|DownloadFile|Invoke-Expression|IEX\s*\()|(curl|wget)\b[^\n|]{0,160}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i },
  { id: 'ransom-note', sev: 8, label: 'ransom-note strings', re: /(your files (have been|are) encrypted|all your files|decrypt your files|pay(ment)?[^\n]{0,40}(bitcoin|btc|monero)|ransom note)/i },
  { id: 'shadow-delete', sev: 8, label: 'shadow-copy deletion strings (vssadmin/wbadmin/bcdedit)', re: /vssadmin[^\n]{0,60}delete\s+shadows|wbadmin[^\n]{0,60}delete|bcdedit[^\n]{0,60}recoveryenabled\s+no/i },
  { id: 'amsi-bypass', sev: 8, label: 'AMSI/ETW bypass strings', re: /AmsiScanBuffer|amsiInitFailed|EtwEventWrite[^\n]{0,60}(patch|ret)|amsi\.dll/i },
  { id: 'process-injection', sev: 7, label: 'process-injection API strings (VirtualAllocEx/WriteProcessMemory/CreateRemoteThread)', re: /VirtualAllocEx[\s\S]{0,400}WriteProcessMemory|CreateRemoteThread|NtQueueApcThread|QueueUserAPC/i },
  { id: 'persistence-write', sev: 6, label: 'persistence-write strings (Run key / authorized_keys / crontab)', re: /CurrentVersion\\Run\b|authorized_keys[^\n]{0,60}(>>|append|write)|crontab\s+-[^\n]{0,40}\|\s*crontab/i },
  { id: 'encoded-payload', sev: 6, label: 'long base64 blob with decode/execute keywords', re: /[A-Za-z0-9+/]{400,}={0,2}[\s\S]{0,300}(base64\s+(-d|--decode)|FromBase64String|atob\s*\(|eval\s*\()/i },
];
function bufferEntropy(buf) {
  if (!buf.length) return 0;
  const counts = new Array(256).fill(0);
  for (const b of buf) counts[b]++;
  let h = 0;
  for (const c of counts) if (c) { const p = c / buf.length; h -= p * Math.log2(p); }
  return h;
}
async function deepScanFile(cfg, file, opts = {}) {
  const abs = path.resolve(String(file || ''));
  const st = fs.statSync(abs); // throws honestly when missing
  if (!st.isFile()) throw new Error(`not a file: ${abs}`);
  const cap = Math.min(Number(opts.maxBytes || 8 * 1024 * 1024), 16 * 1024 * 1024);
  // Phase 18: native deep-scan core when available (identical findings);
  // YARA below still runs in JS either way.
  const nativeDeep = opts.native === false ? null
    : await nativeDeepScan(abs, cap).catch(() => null);
  if (nativeDeep) {
    const findings = nativeDeep.findings.map((f) => ({ id: f.id, label: f.label, severity: f.severity }));
    const ext = path.extname(abs).toLowerCase();
    const docExt = ['.txt', '.pdf', '.doc', '.docx', '.jpg', '.png', '.log', '.md'].includes(ext);
    if ((nativeDeep.magic === 'PE' || nativeDeep.magic === 'ELF') && docExt)
      findings.push({ id: 'extension-mismatch', severity: 7,
        label: `${nativeDeep.magic} executable content with document extension ${ext}` });
    if (nativeDeep.entropy > 7.8 && st.size > 65536 &&
        (nativeDeep.magic === 'PE' || nativeDeep.magic === 'ELF'))
      findings.push({ id: 'packed-executable', severity: 5,
        label: `high-entropy ${nativeDeep.magic} (entropy ${nativeDeep.entropy}; packed/encrypted sections possible)` });
    let yaraMatches = [];
    const yaraBin = opts.yara === false || st.size > 32 * 1024 * 1024 ? '' : which('yara');
    if (yaraBin) {
      const ruleFiles = [];
      const bundled = path.join(path.dirname(SELF), 'yara', 'eyeofhorus.yar');
      if (fs.existsSync(bundled)) ruleFiles.push(bundled);
      try {
        for (const f of fs.readdirSync(path.join(sigDir(cfg), 'yara')))
          if (f.endsWith('.yar')) ruleFiles.push(path.join(sigDir(cfg), 'yara', f));
      } catch { /* none downloaded */ }
      if (ruleFiles.length) {
        const r = await run(yaraBin, [...ruleFiles, abs], { timeout: 60000 });
        yaraMatches = r.stdout.split('\n').map((l) => l.trim().split(/\s+/)[0]).filter(Boolean);
        for (const m of yaraMatches)
          findings.push({ id: `yara:${m}`, severity: 8, label: `YARA rule match: ${m}` });
      }
    }
    const score = findings.length
      ? Math.min(10, Math.max(...findings.map((f) => f.severity)) + Math.min(2, findings.length - 1))
      : 0;
    return {
      path: abs, size: st.size, scannedBytes: nativeDeep.scannedBytes,
      truncated: nativeDeep.truncated,
      sha256: nativeDeep.sha256,
      sha256Skipped: st.size > 64 * 1024 * 1024 ? 'file over 64MB; hash skipped to bound agent load' : null,
      magic: nativeDeep.magic, entropy: nativeDeep.entropy, findings, yaraMatches,
      yaraAvailable: !!yaraBin, score, engine: 'native-rust',
      verdict: score >= 8 ? 'malicious-indicators' : score >= 5 ? 'suspicious' : 'no-indicators',
      limits: 'String/heuristic scan of the first ' + cap + ' bytes plus YARA when installed; ' +
        'not a substitute for ClamAV signatures or sandbox detonation. Content is never shipped.',
      scannedAt: new Date().toISOString(),
    };
  }
  const fd = fs.openSync(abs, 'r');
  let buf;
  try {
    const len = Math.min(st.size, cap);
    buf = Buffer.alloc(len);
    fs.readSync(fd, buf, 0, len, 0);
  } finally { fs.closeSync(fd); }
  const ascii = buf.toString('latin1');
  const utf16 = buf.toString('utf16le');
  const findings = [];
  for (const rule of DEEP_SCAN_RULES) {
    if (rule.re.test(ascii) || rule.re.test(utf16))
      findings.push({ id: rule.id, label: rule.label, severity: rule.sev });
  }
  const magic = buf.length >= 4 && buf[0] === 0x7f && ascii.startsWith('ELF', 1) ? 'ELF'
    : buf.length >= 2 && ascii.startsWith('MZ') ? 'PE'
    : ascii.startsWith('#!') ? 'script' : 'other';
  const ext = path.extname(abs).toLowerCase();
  const docExt = ['.txt', '.pdf', '.doc', '.docx', '.jpg', '.png', '.log', '.md'].includes(ext);
  if ((magic === 'PE' || magic === 'ELF') && docExt)
    findings.push({ id: 'extension-mismatch', severity: 7,
      label: `${magic} executable content with document extension ${ext}` });
  const entropy = Number(bufferEntropy(buf.subarray(0, 262144)).toFixed(3));
  if (entropy > 7.8 && st.size > 65536 && (magic === 'PE' || magic === 'ELF'))
    findings.push({ id: 'packed-executable', severity: 5,
      label: `high-entropy ${magic} (entropy ${entropy}; packed/encrypted sections possible)` });
  // YARA on the single file when the binary + rules exist.
  let yaraMatches = [];
  const yaraBin = opts.yara === false || st.size > 32 * 1024 * 1024 ? '' : which('yara');
  if (yaraBin) {
    const ruleFiles = [];
    const bundled = path.join(path.dirname(SELF), 'yara', 'eyeofhorus.yar');
    if (fs.existsSync(bundled)) ruleFiles.push(bundled);
    try {
      for (const f of fs.readdirSync(path.join(sigDir(cfg), 'yara')))
        if (f.endsWith('.yar')) ruleFiles.push(path.join(sigDir(cfg), 'yara', f));
    } catch { /* none downloaded */ }
    if (ruleFiles.length) {
      const r = await run(yaraBin, [...ruleFiles, abs], { timeout: 60000 });
      yaraMatches = r.stdout.split('\n').map((l) => l.trim().split(/\s+/)[0]).filter(Boolean);
      for (const m of yaraMatches)
        findings.push({ id: `yara:${m}`, severity: 8, label: `YARA rule match: ${m}` });
    }
  }
  const score = findings.length
    ? Math.min(10, Math.max(...findings.map((f) => f.severity)) + Math.min(2, findings.length - 1))
    : 0;
  return {
    path: abs, size: st.size, scannedBytes: buf.length, truncated: st.size > buf.length,
    sha256: st.size <= 64 * 1024 * 1024 ? await hashFile(abs) : '',
    sha256Skipped: st.size > 64 * 1024 * 1024 ? 'file over 64MB; hash skipped to bound agent load' : null,
    magic, entropy, findings, yaraMatches,
    yaraAvailable: !!yaraBin, score, engine: 'js',
    verdict: score >= 8 ? 'malicious-indicators' : score >= 5 ? 'suspicious' : 'no-indicators',
    limits: 'String/heuristic scan of the first ' + cap + ' bytes plus YARA when installed; ' +
      'not a substitute for ClamAV signatures or sandbox detonation. Content is never shipped.',
    scannedAt: new Date().toISOString(),
  };
}

// --- Browser credential-store access ---------------------------------------
const BROWSER_STORE_PATH = [
  /(google-chrome|chromium|brave-browser|brave|microsoft-edge|opera|vivaldi|arc)[\\/][^\n]*[\\/](Login Data|Cookies|Web Data|Local State)$/i,
  /(\.mozilla[\\/]firefox|Firefox[\\/]Profiles|mozilla[\\/]firefox)[\\/][^\n]*[\\/](logins\.json|key4\.db|cookies\.sqlite)$/i,
  /Library[\\/]Safari[\\/](Cookies\.binarycookies|History\.db)$/i,
  /AppData[\\/]Local[\\/](Google[\\/]Chrome|Microsoft[\\/]Edge|BraveSoftware)[\\/][^\n]*[\\/](Login Data|Cookies|Web Data|Local State)$/i,
];
const BROWSER_OWNER_NAMES = new Set(['chrome', 'chrome.exe', 'chromium', 'chromium-browser',
  'brave', 'brave.exe', 'msedge', 'msedge.exe', 'firefox', 'firefox.exe', 'safari', 'opera',
  'opera.exe', 'vivaldi', 'vivaldi.exe', 'arc', 'chrome_crashpad', 'chrome_crashpad_handler',
  'firefox-bin', 'webkitwebprocess', '1password', 'bitwarden', 'keepassxc',
  'keepass', 'lastpass', 'dashlane', 'nordpass', 'eyeofhorus-agent']);
const BROWSER_CMD = [
  { re: /(google-chrome|chromium|brave|microsoft-edge|msedge|firefox|mozilla|safari|opera|vivaldi)[^\n]{0,160}(Login Data|logins\.json|key4\.db|cookies\.sqlite|Cookies\.binarycookies)|(Login Data|logins\.json|key4\.db)[^\n]{0,80}(copy|cp |sqlite|decrypt|steal|dump)/i, sev: 8, label: 'browser credential-store path in command line' },
  { re: /(lazagne|sharpchrome|firefox_decrypt|chrome.*(password|credential).*(steal|dump|extract)|steal.*(chrome|firefox).*(password|cookie))/i, sev: 9, label: 'browser credential-stealer tool pattern' },
  { re: /CryptUnprotectData|dpapi.*(decrypt|masterkey)/i, sev: 8, label: 'DPAPI decryption pattern (browser master-key theft)' },
];
function isBrowserStorePath(p) {
  return BROWSER_STORE_PATH.some((re) => re.test(String(p || '')));
}

// --- Process-memory anomalies (Linux /proc maps) ----------------------------
// Flags only high-signal shapes (JIT runtimes legitimately use RWX anon
// memory, so that alone never fires): deleted executable image, memfd
// executable mapping, or temp/shm executable with RWX anonymous memory.
function procMemoryAnomalies(proc) {
  if (process.platform !== 'linux' || !proc?.pid) return [];
  let maps = '';
  try { maps = readHeadSync(`/proc/${proc.pid}/maps`, 1024 * 1024).toString('utf8'); }
  catch { return []; }
  const out = [];
  let rwxAnon = false, memfdExec = false, deletedExe = false;
  for (const line of maps.split('\n')) {
    const m = /^\S+\s+(\S{4})\s+\S+\s+\S+\s+\S+\s*(.*)$/.exec(line);
    if (!m) continue;
    const perms = m[1], pathname = (m[2] || '').trim();
    if (perms.includes('w') && perms.includes('x') && !pathname) rwxAnon = true;
    if (perms.includes('x') && /\/memfd:/.test(pathname)) memfdExec = true;
    if (perms.includes('x') && pathname.endsWith(' (deleted)') &&
        proc.exe && pathname.replace(/ \(deleted\)$/, '') === proc.exe) deletedExe = true;
  }
  try {
    const exeLink = fs.readlinkSync(`/proc/${proc.pid}/exe`);
    if (exeLink.endsWith(' (deleted)')) deletedExe = true;
  } catch { /* no perm / raced */ }
  if (deletedExe) out.push({ id: 'deleted-executable', severity: 7,
    label: 'running from a deleted executable image (fileless/dropped-binary shape)' });
  if (memfdExec) out.push({ id: 'memfd-executable', severity: 8,
    label: 'executable memfd mapping (in-memory-only code execution)' });
  if (rwxAnon && /^\/(tmp|var\/tmp|dev\/shm)\//.test(String(proc.exe || '')))
    out.push({ id: 'temp-exe-rwx', severity: 7,
      label: 'temp-dir executable with RWX anonymous memory (injection/unpacking shape)' });
  return out;
}

// --- Real-time file monitoring ----------------------------------------------
// fs.watch is inotify on Linux, ReadDirectoryChangesW on Windows and
// FSEvents/kqueue on macOS (Node abstraction). Only suspicious shapes
// become events: executable/script drops, ransomware extensions,
// high-entropy bursts, credential-store filenames, deep-scan hits.
// Ordinary file churn is counted, never shipped.
const realtime = {
  watchers: [], dirs: [], key: '', startedAt: null, mechanism: '',
  eventsSeen: 0, suspicious: 0, lastEventAt: null, queue: [], dropped: 0, queueLoaded: false,
  timers: new Map(), seen: new Map(), burst: [], burstAlertedAt: 0, flushTimer: null,
};
function realtimeMechanism() {
  return process.platform === 'linux' ? 'inotify (fs.watch)'
    : IS_WIN ? 'ReadDirectoryChangesW (fs.watch; untested on real Windows)'
    : IS_MAC ? 'FSEvents/kqueue (fs.watch; untested on real Mac)'
    : 'fs.watch';
}
function realtimeDirs(cfg, policy) {
  const dirs = [];
  const add = (d) => { const v = String(d || ''); if (v && !dirs.includes(v)) dirs.push(v); };
  for (const d of policy.realtimeDirs || []) add(d);
  for (const d of policy.watchDirs || []) add(d);
  for (const d of canaryState(cfg)?.dirs || []) add(d);
  if (!dirs.length) {
    // Default: temp drop zones, where droppers actually land. Filtered
    // to suspicious shapes only, so ordinary temp churn stays local.
    if (process.platform === 'linux') { add('/tmp'); add('/var/tmp'); }
    else add(os.tmpdir());
  }
  return dirs.filter((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } })
    .slice(0, 20);
}
function realtimeStatus(cfg) {
  const persisted = readJson(stateFile(cfg, 'realtime-status.json'), null);
  const active = realtime.watchers.length > 0;
  return {
    active,
    mechanism: active ? realtime.mechanism : (persisted?.mechanism || realtimeMechanism()),
    dirs: active ? realtime.dirs : (persisted?.dirs || []),
    startedAt: active ? realtime.startedAt : (persisted?.startedAt || null),
    eventsSeen: active ? realtime.eventsSeen : (persisted?.eventsSeen ?? 0),
    suspicious: active ? realtime.suspicious : (persisted?.suspicious ?? 0),
    lastEventAt: active ? realtime.lastEventAt : (persisted?.lastEventAt || null),
    queued: realtime.queue.length,
    dropped: (realtime.dropped || 0) + queueDroppedTotal(cfg, 'realtime-queue.json'),
    limits: 'Userland fs.watch notifications, not a kernel minifilter/ESF client: ' +
      'events can coalesce under burst load and a file created+deleted between ' +
      'notification and inspection is reported as vanished, not scanned.',
  };
}
function persistRealtimeStatus(cfg) {
  try {
    writeJson(stateFile(cfg, 'realtime-status.json'), {
      mechanism: realtime.mechanism, dirs: realtime.dirs, startedAt: realtime.startedAt,
      eventsSeen: realtime.eventsSeen, suspicious: realtime.suspicious,
      lastEventAt: realtime.lastEventAt, updatedAt: new Date().toISOString(),
    });
  } catch { /* state dir may be gone during uninstall */ }
}
// The realtime queue is persisted (phase 9C): it used to be memory-only,
// so an agent restart -- including the watchdog resurrecting a killed
// agent -- silently lost up to 200 undelivered prevention events,
// severity >= 7 included. Events are written through on enqueue and
// removed by _qid only after the console accepts them.
function persistRealtimeQueue(cfg) {
  try { writeJson(stateFile(cfg, 'realtime-queue.json'), realtime.queue); }
  catch { /* state dir may be gone during uninstall */ }
}
function loadRealtimeQueue(cfg) {
  if (realtime.queueLoaded) return;
  realtime.queueLoaded = true;
  const stored = withQids(readJson(stateFile(cfg, 'realtime-queue.json'), []));
  if (stored.length) {
    realtime.queue = [...stored, ...realtime.queue].slice(-200);
    log(`realtime queue: restored ${stored.length} undelivered event(s) from disk`);
    persistRealtimeQueue(cfg);
    if (cfg.agentId && cfg.key) flushRealtimeQueue(cfg).catch(() => {});
  }
}
async function flushRealtimeQueue(cfg) {
  loadRealtimeQueue(cfg);
  if (!realtime.queue.length || !cfg.agentId || !cfg.key)
    return { flushed: 0, queued: realtime.queue.length };
  const events = [...realtime.queue];
  try {
    await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
      { events: stripQids(events) });
    const sentIds = new Set(events.map((e) => e._qid));
    realtime.queue = realtime.queue.filter((e) => !sentIds.has(e._qid));
    persistRealtimeQueue(cfg);
    return { flushed: events.length, queued: realtime.queue.length };
  } catch (e) {
    // Keep every undelivered event (cap enforced at enqueue, drops
    // counted); the next flush retries from disk-backed state.
    log(`realtime event report failed: ${e.message}`);
    return { flushed: 0, queued: realtime.queue.length };
  }
}
function queueRealtimeEvent(cfg, event) {
  loadRealtimeQueue(cfg);
  realtime.queue.push(withQids([event])[0]);
  if (realtime.queue.length > 200) {
    const dropped = realtime.queue.length - 200;
    realtime.queue.splice(0, dropped);
    noteQueueDropped(cfg, 'realtime-queue.json', dropped);
  }
  persistRealtimeQueue(cfg);
  preventionAudit(cfg, { type: 'realtime-file', kind: event.kind, severity: event.severity,
    detail: event.detail, by: 'realtime-monitor' });
  if (event.severity >= 7 && !realtime.flushTimer) {
    realtime.flushTimer = setTimeout(() => {
      realtime.flushTimer = null;
      flushRealtimeQueue(cfg).catch(() => {});
    }, 500);
    realtime.flushTimer.unref?.();
    return;
  }
  if (!realtime.flushTimer) {
    realtime.flushTimer = setTimeout(() => {
      realtime.flushTimer = null;
      flushRealtimeQueue(cfg).catch(() => {});
    }, 2000);
    realtime.flushTimer.unref?.();
  }
}
const EXEC_DROP_EXT = /\.(exe|dll|msi|bat|cmd|ps1|vbs|js|jse|wsf|scr|com|elf|sh|bash|zsh|py|pl|rb|php|jar|dmg|pkg|app|deb|rpm)$/i;
async function evaluateRealtimeFile(cfg, policy, file) {
  let st;
  try { st = fs.statSync(file); } catch { return null; } // vanished before inspection
  if (!st.isFile() || st.size === 0) return null;
  const abs = path.resolve(file);
  if (/[\\/](node_modules|\.git)[\\/]/.test(abs)) return null;
  if (abs.startsWith(path.resolve(cfg.stateDir) + path.sep) ||
      abs.startsWith(path.resolve(cfg.installDir) + path.sep)) return null;
  const dedupeKey = `${abs}|${st.size}|${Math.round(st.mtimeMs)}`;
  if (realtime.seen.get(abs) === dedupeKey) return null;
  realtime.seen.set(abs, dedupeKey);
  if (realtime.seen.size > 2000) realtime.seen.clear();
  const reasons = [];
  let severity = 0;
  const bump = (sev, reason) => { severity = Math.max(severity, sev); reasons.push(reason); };
  if (RANSOM_EXT.test(abs)) bump(8, 'ransomware-extension file appeared');
  if (isBrowserStorePath(abs) || /(^|[\\/])(Login Data|logins\.json|key4\.db)$/i.test(abs))
    bump(7, 'browser credential-store file appeared outside its profile location');
  let magic = 'other';
  try {
    const fd = fs.openSync(abs, 'r'); const head = Buffer.alloc(4);
    fs.readSync(fd, head, 0, 4, 0); fs.closeSync(fd);
    magic = head[0] === 0x7f && head.toString('latin1', 1, 4) === 'ELF' ? 'ELF'
      : head.toString('latin1', 0, 2) === 'MZ' ? 'PE'
      : head.toString('latin1', 0, 2) === '#!' ? 'script' : 'other';
  } catch { /* unreadable: shape checks only */ }
  const inTemp = /^\/(tmp|var\/tmp|dev\/shm)\//.test(abs) || /[\\/](Temp|AppData|Downloads)[\\/]/i.test(abs);
  if ((magic === 'ELF' || magic === 'PE') && inTemp) bump(7, `${magic} executable dropped in a temp/download location`);
  else if (EXEC_DROP_EXT.test(abs) && inTemp) bump(3, 'executable/script file dropped in a temp/download location');
  else if (EXEC_DROP_EXT.test(abs) && (policy.watchDirs || []).some((d) => abs.startsWith(path.resolve(d) + path.sep)))
    bump(4, 'executable/script file appeared in a watched directory');
  if (process.platform !== 'win32' && (st.mode & 0o111) && magic !== 'other' && inTemp)
    bump(6, 'executable bit set on a temp-dir binary/script');
  const archiveExt = /\.(zip|gz|xz|bz2|7z|rar|iso|img|mp4|mkv|jpg|png|pdf)$/i.test(abs);
  if (!archiveExt && st.size > 1024 && st.size <= 16 * 1024 * 1024 && fileEntropy(abs) > 7.5)
    bump(6, 'high-entropy file (possible encrypted/packed content)');
  let deep = null;
  // Deep-scan suspicious shapes at any size up to 16MB, and every
  // small file (<=1MB) regardless of extension -- an EICAR/malware
  // string payload dropped as .txt must not slip past on extension.
  if (policy.rules.deepScan && st.size <= 16 * 1024 * 1024 &&
      (severity > 0 || EXEC_DROP_EXT.test(abs) || magic !== 'other' ||
       st.size <= 1024 * 1024)) {
    deep = await deepScanFile(cfg, abs).catch(() => null);
    if (deep?.score >= 5) {
      bump(deep.score, `deep scan ${deep.verdict} (score ${deep.score}/10): ` +
        deep.findings.map((f) => f.id).join(', '));
    }
  }
  if (!severity) return null;
  realtime.suspicious++;
  const event = {
    kind: 'realtime-file', severity,
    detail: `Real-time file monitor (${realtime.mechanism}): ${abs} (${st.size} bytes, ${magic}) — ${reasons.join('; ')}`,
    at: new Date().toISOString(), process: null, parent: null, lineage: [],
    files: [abs],
    deepScan: deep ? { score: deep.score, verdict: deep.verdict, sha256: deep.sha256,
      findings: deep.findings } : null,
  };
  // Burst accounting: many suspicious files in a minute is the
  // ransomware/encryption shape even before the poll-based check fires.
  const now = Date.now();
  realtime.burst = realtime.burst.filter((t) => now - t < 60000);
  realtime.burst.push(now);
  queueRealtimeEvent(cfg, event);
  if (realtime.burst.length >= policy.massThreshold && now - realtime.burstAlertedAt > 5 * 60000) {
    realtime.burstAlertedAt = now;
    queueRealtimeEvent(cfg, {
      kind: 'mass-rename-entropy', severity: 9,
      detail: `Real-time monitor saw ${realtime.burst.length} suspicious file(s) within 60s ` +
        `(threshold ${policy.massThreshold}) across ${realtime.dirs.join(', ')}`,
      at: new Date().toISOString(), process: null, parent: null, lineage: [], files: [abs],
    });
  }
  persistRealtimeStatus(cfg);
  return event;
}
function stopRealtimeMonitor() {
  for (const w of realtime.watchers) { try { w.close(); } catch { /* already closed */ } }
  realtime.watchers = []; realtime.dirs = []; realtime.key = '';
  for (const t of realtime.timers.values()) clearTimeout(t);
  realtime.timers.clear();
}
function ensureRealtimeMonitor(cfg, opts = {}) {
  if (cfg.sentinel?.realtime === false) {
    if (realtime.watchers.length) stopRealtimeMonitor();
    return realtimeStatus(cfg);
  }
  loadRealtimeQueue(cfg);
  const policy = preventionPolicy(cfg);
  if (!policy.enabled || !policy.rules.realtimeFile) {
    if (realtime.watchers.length) stopRealtimeMonitor();
    return realtimeStatus(cfg);
  }
  const dirs = (opts.dirs?.length ? opts.dirs : realtimeDirs(cfg, policy))
    .filter((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } });
  // Recursive watching of the default temp drop zones would burn
  // inotify watches on every unrelated subdir; recurse only into
  // directories an operator/policy explicitly named.
  const recursive = !!(opts.dirs?.length || policy.realtimeDirs?.length ||
    policy.watchDirs?.length || canaryState(cfg)?.dirs?.length);
  const key = dirs.join('|') + (recursive ? '|r' : '');
  if (key === realtime.key && realtime.watchers.length) return realtimeStatus(cfg);
  stopRealtimeMonitor();
  realtime.mechanism = realtimeMechanism();
  realtime.startedAt = new Date().toISOString();
  for (const dir of dirs) {
    const onEvent = (_type, filename) => {
      realtime.eventsSeen++;
      realtime.lastEventAt = new Date().toISOString();
      if (!filename) return;
      const file = path.join(dir, String(filename));
      const prev = realtime.timers.get(file);
      if (prev) clearTimeout(prev);
      if (realtime.timers.size > 500) return; // burst cap: counted, not queued unboundedly
      const timer = setTimeout(() => {
        realtime.timers.delete(file);
        if ((realtime.inflight || 0) >= 4) { realtime.dropped = (realtime.dropped || 0) + 1; return; }
        realtime.inflight = (realtime.inflight || 0) + 1;
        evaluateRealtimeFile(cfg, preventionPolicy(cfg), file)
          .catch(() => {})
          .finally(() => { realtime.inflight--; });
      }, 250);
      timer.unref?.();
      realtime.timers.set(file, timer);
    };
    let watcher = null;
    try { watcher = fs.watch(dir, { recursive }, onEvent); }
    catch {
      try { watcher = fs.watch(dir, { recursive: false }, onEvent); }
      catch (e) { log(`realtime watch failed for ${dir}: ${e.message}`); }
    }
    if (watcher) {
      watcher.on('error', (e) => log(`realtime watcher error (${dir}): ${e.message}`));
      realtime.watchers.push(watcher);
      realtime.dirs.push(dir);
    }
  }
  realtime.key = key;
  persistRealtimeStatus(cfg);
  if (realtime.dirs.length)
    log(`realtime file monitor: ${realtime.mechanism} on ${realtime.dirs.join(', ')}`);
  return realtimeStatus(cfg);
}

// --- Script-interpreter log ingestion ---------------------------------------
// AMSI-like visibility without an AMSI provider: tail the logs that
// already exist. Linux/macOS: shell history files + audit.log when
// readable. Windows: PowerShell ScriptBlock logging (Event ID 4104)
// via wevtutil when the host has it enabled -- implemented, untested
// on a real Windows machine. Only NEW bytes are read (offset state);
// first run baselines, so history is never replayed as alerts. Only
// matched lines ship, redacted and truncated; raw history never does.
const SCRIPT_LOG_RULES = [
  ...DOWNLOAD_PIPE.map((r) => ({ ...r, label: `script log: ${r.label}` })),
  ...CREDENTIAL_CMD.map((r) => ({ ...r, label: `script log: ${r.label}` })),
  { re: /\/dev\/tcp\/|bash\s+-i\s*>&|\bnc\b[^\n]{0,60}\s-e\s|socat[^\n]{0,80}exec:/i, sev: 9, label: 'script log: reverse-shell command' },
  { re: /(history\s+-c|unset\s+HISTFILE|HISTSIZE\s*=\s*0|export\s+HISTFILE=\/dev\/null)/i, sev: 6, label: 'script log: shell-history tampering' },
  { re: /(setenforce\s+0|ufw\s+disable|systemctl\s+(stop|disable)\s+(eyeofhorus|clamav|auditd)|iptables\s+-F\b)/i, sev: 7, label: 'script log: defense-evasion command' },
  { re: /(>>\s*~?\/?\.ssh\/authorized_keys|crontab\s+-[^\n]{0,40}\|\s*crontab|echo[^\n]{0,120}>>\s*\/etc\/cron)/i, sev: 7, label: 'script log: persistence-install command' },
  { re: /(chmod\s+\+x[^\n]{0,80}(&&|;)\s*(\.\/|bash\s|sh\s)|\.\/[A-Za-z0-9_.-]+\s*&?\s*$)/i, sev: 5, label: 'script log: chmod +x then execute chain' },
];
function redactScriptLine(line) {
  return String(line || '')
    // Bearer first: otherwise the key:value rule consumes the word
    // "Bearer" as the value and leaves the actual token behind.
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]')
    .replace(/\b(password|passwd|pwd|token|secret|api[_-]?key|authorization)\b(\s*[:=]\s*|\s+)\S+/gi, '$1$2[redacted]')
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, '$1[redacted]@')
    .replace(/(\s-p)(\S{4,})/g, '$1[redacted]')
    .slice(0, 240);
}
function scriptLogSources(cfg, policy) {
  if (policy.scriptLogPaths?.length) return policy.scriptLogPaths;
  if (IS_WIN) return []; // Event Log path below
  const homes = [os.homedir()];
  if (process.platform === 'linux' && os.homedir() !== '/root') homes.push('/root');
  const files = [];
  for (const home of homes) {
    files.push(path.join(home, '.bash_history'), path.join(home, '.zsh_history'),
      path.join(home, '.local', 'share', 'fish', 'fish_history'));
  }
  if (process.platform === 'linux') files.push('/var/log/audit/audit.log');
  if (IS_MAC) files.push('/var/log/system.log');
  return files;
}
function tailNewText(cfg, file, includeExisting) {
  const statePath = stateFile(cfg, 'script-log-state.json');
  const state = readJson(statePath, {}) || {};
  let st;
  try { st = fs.statSync(file); } catch { return { readable: false, text: '', baseline: false }; }
  const prev = state[file];
  if (!prev && !includeExisting) {
    state[file] = { ino: st.ino, offset: st.size, at: new Date().toISOString() };
    writeJson(statePath, state);
    return { readable: true, text: '', baseline: true };
  }
  let offset = prev && prev.ino === st.ino && prev.offset <= st.size ? prev.offset : 0;
  if (includeExisting && !prev) offset = 0;
  const len = Math.min(st.size - offset, 1024 * 1024);
  let text = '';
  if (len > 0) {
    const fd = fs.openSync(file, 'r');
    try {
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, offset);
      text = buf.toString('utf8');
    } finally { fs.closeSync(fd); }
  }
  state[file] = { ino: st.ino, offset: offset + len, at: new Date().toISOString() };
  writeJson(statePath, state);
  return { readable: true, text, baseline: false };
}
async function scriptLogScan(cfg, params = {}) {
  const policy = preventionPolicy(cfg);
  if (!policy.rules.scriptLogging && !params.force)
    return { enabled: false, events: [], sources: [], note: 'script-log ingestion disabled by policy' };
  const events = [];
  const sources = [];
  const seenHashes = new Set();
  const evaluate = (line, source) => {
    if (events.length >= 50) return; // per-scan cap; remainder next poll
    const clean = line.replace(/^:\s*\d+:\d+;/, '').trim(); // zsh extended history
    if (!clean || clean.length < 4) return;
    for (const rule of SCRIPT_LOG_RULES) {
      if (!rule.re.test(clean)) continue;
      const hash = crypto.createHash('sha256').update(`${source}|${clean}`).digest('hex');
      if (seenHashes.has(hash)) return;
      seenHashes.add(hash);
      events.push({
        kind: 'script-log', severity: rule.sev,
        detail: `${rule.label} in ${source}: ${redactScriptLine(clean)}`,
        at: new Date().toISOString(), process: null, parent: null, lineage: [], files: [],
      });
      return;
    }
  };
  if (IS_WIN && !policy.scriptLogPaths?.length) {
    // PowerShell ScriptBlock logging, Event ID 4104. Implemented for
    // Windows; untested on a real Windows machine. When the host has
    // ScriptBlock logging disabled this honestly returns no events.
    const r = await run('wevtutil', ['qe', 'Microsoft-Windows-PowerShell/Operational',
      '/q:*[System[(EventID=4104)]]', '/c:50', '/rd:true', '/f:text'], { timeout: 30000 });
    const blocks = r.stdout.split(/ScriptBlockText:\s*/).slice(1)
      .map((b) => b.split(/\n\s*\n/)[0].trim()).filter(Boolean);
    const statePath = stateFile(cfg, 'script-log-state.json');
    const state = readJson(statePath, {}) || {};
    const known = new Set(state.__ps4104 || []);
    const firstRun = !state.__ps4104;
    for (const block of blocks) {
      const hash = crypto.createHash('sha256').update(block).digest('hex').slice(0, 32);
      if (known.has(hash)) continue;
      known.add(hash);
      if (!firstRun || params.includeExisting)
        for (const line of block.split('\n')) evaluate(line, 'PowerShell ScriptBlock log (4104)');
    }
    state.__ps4104 = [...known].slice(-500);
    writeJson(statePath, state);
    sources.push({ path: 'Microsoft-Windows-PowerShell/Operational (4104)',
      readable: r.code === 0, linesScanned: blocks.length, baseline: firstRun && !params.includeExisting });
  } else {
    for (const file of scriptLogSources(cfg, policy)) {
      let tail;
      try { tail = tailNewText(cfg, file, !!params.includeExisting); }
      catch (e) { sources.push({ path: file, readable: false, error: e.message }); continue; }
      const lines = tail.text ? tail.text.split('\n') : [];
      for (const line of lines) evaluate(line, file);
      sources.push({ path: file, readable: tail.readable, linesScanned: lines.length,
        baseline: tail.baseline });
    }
  }
  return {
    enabled: true, events, sources, scannedAt: new Date().toISOString(),
    limits: IS_WIN
      ? 'PowerShell 4104 ingestion implemented, untested on a real Windows machine; ' +
        'requires ScriptBlock logging enabled on the host (no AMSI provider is registered).'
      : 'Tails shell history / audit logs that already exist; commands run in ' +
        'history-disabled shells are not visible here. Matched lines only, redacted.',
  };
}

// --- Removable-media events --------------------------------------------------
let lastRemovableCheckAt = 0;
function parseProcMounts(text) {
  const unescape = (s) => s.replace(/\\040/g, ' ').replace(/\\011/g, '\t').replace(/\\134/g, '\\');
  const out = [];
  for (const line of String(text || '').split('\n')) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 3)
      out.push({ device: unescape(parts[0]), mountpoint: unescape(parts[1]), fstype: parts[2] });
  }
  return out;
}
async function listRemovableMedia(cfg, params = {}) {
  const media = [];
  if (process.platform === 'linux') {
    const mountsPath = params.mountsPath || process.env.EOH_MOUNTS_PATH || '/proc/mounts';
    const sysBlock = params.sysBlockPath || process.env.EOH_SYS_BLOCK_PATH || '/sys/block';
    const mounts = parseProcMounts(readText(mountsPath) || '');
    for (const m of mounts) {
      if (/^\/(boot|efi|snap)(\/|$)/.test(m.mountpoint)) continue; // EFI/system partitions are not removable media
      const underMedia = /^\/(media|run\/media|mnt)\//.test(m.mountpoint);
      const removableFs = /^(vfat|exfat|ntfs|ntfs3|fuseblk|msdos)$/.test(m.fstype);
      const base = path.basename(m.device).replace(/p?\d+$/, '');
      let removable = null;
      try { removable = readText(path.join(sysBlock, base, 'removable'))?.trim() === '1'; }
      catch { removable = null; }
      // Outside the media mount roots, require positive sysfs evidence
      // the device is removable (a vfat EFI partition must not alert).
      if (!underMedia && !(removableFs && m.device.startsWith('/dev/') && removable === true)) continue;
      media.push({ key: `${m.device}|${m.mountpoint}`, device: m.device,
        mountpoint: m.mountpoint, fstype: m.fstype, removable });
    }
    return { media, source: mountsPath };
  }
  if (IS_WIN) {
    // Implemented for Windows; untested on a real Windows machine.
    const r = await run('powershell', ['-NoProfile', '-Command',
      'Get-CimInstance Win32_LogicalDisk -Filter "DriveType=2" | Select-Object DeviceID,VolumeName,FileSystem | ConvertTo-Json -Compress'],
      { timeout: 30000 });
    try {
      const parsed = JSON.parse(r.stdout || '[]');
      for (const d of Array.isArray(parsed) ? parsed : [parsed]) {
        if (!d.DeviceID) continue;
        media.push({ key: `${d.DeviceID}|`, device: d.DeviceID, mountpoint: `${d.DeviceID}\\`,
          fstype: d.FileSystem || '', removable: true, label: d.VolumeName || '' });
      }
    } catch { /* honest empty */ }
    return { media, source: 'Win32_LogicalDisk DriveType=2 (untested on real Windows)' };
  }
  if (IS_MAC) {
    // Implemented for macOS; untested on a real Mac.
    try {
      for (const name of fs.readdirSync('/Volumes')) {
        if (name === 'Macintosh HD') continue;
        const mountpoint = path.join('/Volumes', name);
        try { if (!fs.statSync(mountpoint).isDirectory()) continue; } catch { continue; }
        media.push({ key: `vol|${mountpoint}`, device: name, mountpoint, fstype: '', removable: null });
      }
    } catch { /* honest empty */ }
    return { media, source: '/Volumes (untested on real Mac)' };
  }
  return { media, source: `unsupported platform ${process.platform}` };
}
async function removableScan(cfg, params = {}) {
  const policy = preventionPolicy(cfg);
  if (!policy.rules.removableMedia && !params.force)
    return { enabled: false, events: [], media: [], note: 'removable-media monitoring disabled by policy' };
  const now = Date.now();
  if (!params.force && !params.includeExisting && now - lastRemovableCheckAt < 60000)
    return { enabled: true, events: [], media: null, skipped: 'checked within the last 60s' };
  lastRemovableCheckAt = now;
  const { media, source } = await listRemovableMedia(cfg, params);
  const statePath = stateFile(cfg, 'removable-state.json');
  const prev = readJson(statePath, null);
  const prevKeys = new Set(prev?.keys || []);
  const events = [];
  const isBaseline = !prev && !params.includeExisting;
  if (!isBaseline) {
    for (const m of media) {
      if (prevKeys.has(m.key)) continue;
      // Inspect the root: autorun + executable/script drops are the
      // classic removable-media malware shape. Names + deep-scan
      // verdicts only; content never ships.
      const rootFiles = [];
      let autorun = false, deepHit = null;
      try {
        for (const name of fs.readdirSync(m.mountpoint).slice(0, 200)) {
          const full = path.join(m.mountpoint, name);
          try { if (!fs.statSync(full).isFile()) continue; } catch { continue; }
          if (/^autorun\.inf$/i.test(name)) { autorun = true; rootFiles.push(full); }
          else if (EXEC_DROP_EXT.test(name)) rootFiles.push(full);
        }
      } catch { /* mountpoint unreadable: report the mount alone */ }
      if (policy.rules.deepScan) {
        for (const f of rootFiles.slice(0, 5)) {
          try {
            if (fs.statSync(f).size > 8 * 1024 * 1024) continue;
            const deep = await deepScanFile(cfg, f);
            if (deep.score >= 5 && (!deepHit || deep.score > deepHit.score)) deepHit = deep;
          } catch { /* vanished */ }
        }
      }
      const severity = deepHit?.score >= 8 ? 8 : autorun || rootFiles.length ? 7 : 4;
      events.push({
        kind: 'removable-media', severity,
        detail: `Removable media mounted: ${m.device} at ${m.mountpoint} (${m.fstype || 'unknown fs'}` +
          `${m.removable === true ? ', removable device' : ''}) via ${source}` +
          `${autorun ? '; autorun.inf present' : ''}` +
          `${rootFiles.length ? `; executable/script file(s) at root: ${rootFiles.map((f) => path.basename(f)).join(', ')}` : ''}` +
          `${deepHit ? `; deep scan ${deepHit.verdict} score ${deepHit.score}/10 on ${path.basename(deepHit.path)} (${deepHit.findings.map((f) => f.id).join(', ')})` : ''}`,
        at: new Date().toISOString(), process: null, parent: null, lineage: [],
        files: rootFiles.slice(0, 20),
      });
    }
    if (prev) {
      const currentKeys = new Set(media.map((m) => m.key));
      for (const key of prevKeys) {
        if (currentKeys.has(key)) continue;
        events.push({
          kind: 'removable-media', severity: 3,
          detail: `Removable media removed: ${key.replace('|', ' at ')}`,
          at: new Date().toISOString(), process: null, parent: null, lineage: [], files: [],
        });
      }
    }
  }
  writeJson(statePath, { keys: media.map((m) => m.key), at: new Date().toISOString() });
  return {
    enabled: true, events, media, baseline: isBaseline, source,
    scannedAt: new Date().toISOString(),
    limits: process.platform === 'linux'
      ? 'Mount-table polling (60s) on Linux; a device mounted and removed between polls is missed.'
      : 'Implemented, untested on a real machine (unsigned agent); mount polling, not a kernel callback.',
  };
}

// --- Self-protection watchdog -------------------------------------------------
// Mutual watchdog: the daemon spawns a watchdog child; the watchdog
// restarts the daemon if it dies (or hangs past the heartbeat budget)
// without console authorization, and the daemon respawns the watchdog
// if it is killed. Authorized shutdown (console uninstall / unlock
// token) stops both. Honest limit: root/admin can kill both -- this
// raises the bar and alarms via the tamper queue, it is not kernel
// protection. Disable with config watchdog:false or EOH_WATCHDOG=off.
function watchdogEnabled(cfg) {
  return cfg.watchdog !== false && process.env.EOH_WATCHDOG !== 'off';
}
function authorizedShutdownFresh(cfg, sinceMs = 0) {
  try {
    const a = readJson(stateFile(cfg, 'authorized-shutdown.json'), null);
    if (!a) return false;
    const at = Date.parse(a.at);
    // Only honor authorizations written after this watchdog/daemon
    // generation started (10s grace): a stale file from an update
    // restart must not disable the new watchdog or mask a later
    // unauthorized death.
    return Date.now() - at < 5 * 60 * 1000 && at >= sinceMs - 10000;
  } catch { return false; }
}
function pidIsAgent(pid, mode) {
  // Linux identity check against PID reuse; other platforms return
  // null (unknown -- implemented, untested on real machines).
  if (process.platform !== 'linux') return null;
  try {
    const cmd = readHeadSync(`/proc/${pid}/cmdline`, 64 * 1024).toString('utf8').replace(/\0/g, ' ');
    return (cmd.includes(path.basename(SELF)) || cmd.includes('eyeofhorus-agent')) &&
      (!mode || cmd.includes(` ${mode}`));
  } catch { return false; }
}
function writeWatchdogHeartbeat(cfg) {
  try {
    writeJson(stateFile(cfg, 'watchdog-heartbeat.json'),
      { pid: process.pid, at: new Date().toISOString(), version: AGENT_VERSION });
  } catch { /* best effort */ }
}
function watchdogStatus(cfg) {
  const hb = readJson(stateFile(cfg, 'watchdog-heartbeat.json'), null);
  const restarts = readJson(stateFile(cfg, 'watchdog-restarts.json'), []);
  return {
    enabled: watchdogEnabled(cfg),
    watchdogPid: cfg._watchdogChild?.pid || null,
    daemonPid: hb?.pid || null,
    lastHeartbeatAt: hb?.at || null,
    restartsLastHour: Array.isArray(restarts)
      ? restarts.filter((t) => Date.now() - t < 3600000).length : 0,
    limits: 'Userland mutual watchdog; root/admin can kill agent + watchdog. ' +
      'Unauthorized death is restarted (budget 5/hour) and reported via the tamper queue.',
  };
}
function spawnWatchdog(cfg) {
  if (!watchdogEnabled(cfg) || cfg._watchdogChild) return null;
  const child = spawn(process.execPath,
    [SELF, 'watchdog', '--config', cfg.configPath, '--parent-pid', String(process.pid)],
    { stdio: 'ignore', windowsHide: true });
  cfg._watchdogChild = child;
  cfg._watchdogSpawnedAt = Date.now();
  log(`watchdog started (pid ${child.pid})`);
  child.on('exit', (code) => {
    cfg._watchdogChild = null;
    if (authorizedShutdownFresh(cfg, cfg._watchdogSpawnedAt)) return;
    log(`watchdog exited (code ${code}); respawning in 2s`);
    const t = setTimeout(() => spawnWatchdog(cfg), 2000);
    t.unref?.();
  });
  child.on('error', (e) => { cfg._watchdogChild = null; log(`watchdog spawn failed: ${e.message}`); });
  return child;
}
async function runWatchdog(cfg, args) {
  const parentPid = Number(args['parent-pid']);
  if (!Number.isInteger(parentPid) || parentPid <= 1)
    throw new Error('watchdog requires --parent-pid <daemon pid>');
  const startedAt = Date.now();
  try {
    writeJson(stateFile(cfg, 'watchdog.json'),
      { pid: process.pid, parentPid, at: new Date().toISOString() });
  } catch { /* best effort */ }
  const parentAlive = () => {
    try { process.kill(parentPid, 0); } catch { return false; }
    // PID-reuse guard: a live pid that is not the agent daemon means
    // the daemon died and the pid was recycled -- never signal it.
    return pidIsAgent(parentPid, 'run') !== false;
  };
  const heartbeatAgeSec = () => {
    const hb = readJson(stateFile(cfg, 'watchdog-heartbeat.json'), null);
    if (!hb || hb.pid !== parentPid) return null;
    return Math.max(0, Math.round((Date.now() - Date.parse(hb.at)) / 1000));
  };
  if (args.once) {
    console.log(JSON.stringify({
      parentPid, parentAlive: parentAlive(), heartbeatAgeSec: heartbeatAgeSec(),
      authorizedShutdown: authorizedShutdownFresh(cfg, startedAt), action: 'none (--once)',
    }, null, 2));
    return;
  }
  log(`watchdog monitoring daemon pid ${parentPid}`);
  for (;;) {
    await new Promise((r) => setTimeout(r, 2000));
    if (authorizedShutdownFresh(cfg, startedAt)) { log('watchdog: authorized shutdown; exiting'); return; }
    const alive = parentAlive();
    const age = heartbeatAgeSec();
    const hung = alive && age !== null && age > 120;
    if (alive && !hung) continue;
    // Grace period: a console uninstall writes the authorized-shutdown
    // file before the daemon exits; never fight it.
    await new Promise((r) => setTimeout(r, 3000));
    if (authorizedShutdownFresh(cfg, startedAt)) { log('watchdog: authorized shutdown; exiting'); return; }
    if (parentAlive() && !hung) continue;
    const statePath = stateFile(cfg, 'watchdog-restarts.json');
    const restarts = (readJson(statePath, []) || []).filter((t) => Date.now() - t < 3600000);
    if (args['no-restart']) {
      await reportTamper(cfg, 'watchdog-daemon-dead',
        `daemon pid ${parentPid} ${hung ? `hung (heartbeat ${age}s old)` : 'died'} without console authorization; restart suppressed by --no-restart`);
      console.log(JSON.stringify({ parentPid, parentAlive: parentAlive(), hung,
        heartbeatAgeSec: age, action: 'reported, restart suppressed (--no-restart)' }, null, 2));
      return;
    }
    if (restarts.length >= 5) {
      await reportTamper(cfg, 'watchdog-restart-budget',
        `daemon pid ${parentPid} died/hung but restart budget (5/hour) is exhausted; not restarting`);
      log('watchdog: restart budget exhausted; exiting');
      return;
    }
    if (hung && pidIsAgent(parentPid, 'run') !== false) {
      try { process.kill(parentPid, 'SIGKILL'); } catch { /* raced */ }
    }
    restarts.push(Date.now());
    writeJson(statePath, restarts);
    await reportTamper(cfg, 'watchdog-restart',
      `daemon pid ${parentPid} ${hung ? `hung (heartbeat ${age}s old), killed` : 'died'} without console authorization; watchdog restarting the agent`);
    let out = 'ignore';
    try {
      out = fs.openSync(stateFile(cfg, 'agent-watchdog.log'), 'a');
    } catch { /* fall back to ignore */ }
    const child = spawn(process.execPath, [SELF, 'run', '--config', cfg.configPath],
      { detached: true, stdio: ['ignore', out, out], windowsHide: true });
    child.on('error', (e) => log(`watchdog restart spawn failed: ${e.message}`));
    child.unref();
    log(`watchdog restarted agent (new pid ${child.pid}); exiting`);
    return;
  }
}

// Phase 52 DFIR jobs (Velociraptor-lite artifact collection +
// Wireshark-lite packet capture). Bounded, admin-queued via the
// authenticated command channel only. Credential stores are refused
// for content collection; metadata+hash still reported honestly.
const ARTIFACT_DENY_CONTENT = [
  /\/etc\/(shadow|gshadow)$/, /\.ssh\/(id_|.*\.pem$|.*\.key$)/,
  /Login Data$/, /Cookies$/, /wallet\.dat$/, /\.aws\/credentials$/,
];
async function artifactCollect(cfg, p) {
  const requested = Array.isArray(p.paths) && p.paths.length
    ? p.paths.slice(0, 50)
    : ['/etc/passwd', '/etc/hosts', '/etc/resolv.conf'];
  const maxBytes = Math.min(262144, Math.max(0,
    Number(p.maxBytesPerFile) || 65536));
  const artifacts = [];
  let totalContent = 0;
  for (const target of requested) {
    const file = String(target || '');
    try {
      const st = fs.statSync(file);
      if (!st.isFile()) {
        artifacts.push({ path: file, error: 'not a regular file' });
        continue;
      }
      const rec = { path: file, size: st.size,
        modifiedAt: st.mtime.toISOString(),
        sha256: st.size <= 64 * 1024 * 1024 ? await hashFile(file) : null,
        ...(st.size > 64 * 1024 * 1024
          ? { hashNote: 'over 64MiB hash cap; not hashed' } : {}) };
      if (p.includeContent && maxBytes > 0) {
        if (ARTIFACT_DENY_CONTENT.some((re) => re.test(file)))
          rec.contentNote = 'content refused: credential-store path';
        else if (totalContent >= 1024 * 1024)
          rec.contentNote = 'content cap reached (1MiB per job)';
        else {
          const fd = fs.openSync(file, 'r');
          const len = Math.min(st.size, maxBytes,
            1024 * 1024 - totalContent);
          const buf = Buffer.alloc(len);
          fs.readSync(fd, buf, 0, len, 0);
          fs.closeSync(fd);
          rec.contentBase64 = buf.toString('base64');
          rec.contentBytes = len;
          rec.truncated = len < st.size;
          totalContent += len;
        }
      }
      artifacts.push(rec);
    } catch (e) {
      artifacts.push({ path: file, error: e.code || e.message });
    }
  }
  return { kind: 'artifact_collect', collectedAt: new Date().toISOString(),
    hostname: os.hostname(), artifacts,
    note: 'Bounded artifact collection (Velociraptor-lite): metadata + SHA-256, content only when requested and capped.' };
}

async function packetCapture(cfg, p) {
  const tcpdump = which('tcpdump');
  if (!tcpdump)
    return { kind: 'packet_capture', available: false,
      error: 'tcpdump is not installed on this endpoint; packet capture unavailable (install tcpdump to enable). No capture was invented.' };
  const seconds = Math.min(60, Math.max(1, Number(p.seconds) || 10));
  const maxPackets = Math.min(10000, Math.max(1, Number(p.maxPackets) || 1000));
  const iface = String(p.iface || '').replace(/[^A-Za-z0-9._-]/g, '');
  const filter = String(p.filter || '').slice(0, 200);
  // Reject shell metacharacters; tcpdump runs via execFile (no shell)
  // and the filter is a single argv entry, but keep it conservative.
  if (/[;|&$`\\]/.test(filter))
    return { kind: 'packet_capture', available: true,
      error: 'capture filter rejected: shell metacharacters not allowed' };
  const outFile = path.join(cfg.stateDir,
    `capture-${Date.now()}.pcap`);
  const args = ['-c', String(maxPackets), '-w', outFile,
    ...(iface ? ['-i', iface] : []),
    ...(filter ? [filter] : [])];
  const run = await new Promise((resolve) => {
    execFile(tcpdump, args,
      { timeout: seconds * 1000, maxBuffer: 1024 * 1024 },
      (err, stdout, stderr) => resolve({
        err: err && err.killed ? null : err,
        stderr: String(stderr || '').slice(0, 1000) }));
  });
  let summary = null, pcapBase64 = null, size = 0;
  try {
    size = fs.statSync(outFile).size;
    if (size > 0 && size <= 1024 * 1024)
      pcapBase64 = fs.readFileSync(outFile).toString('base64');
    // Protocol summary from tcpdump -r (bounded lines).
    const read = await new Promise((resolve) => {
      execFile(tcpdump, ['-r', outFile, '-n', '-q'],
        { timeout: 15000, maxBuffer: 4 * 1024 * 1024 },
        (err, stdout) => resolve(String(stdout || '')));
    });
    const lines = read.split('\n').filter(Boolean).slice(0, 5000);
    const protocols = {};
    for (const line of lines) {
      const m = /\b(TCP|UDP|ICMP6?|ARP|IP6?)\b/.exec(line);
      const key = m ? m[1] : 'other';
      protocols[key] = (protocols[key] || 0) + 1;
    }
    summary = { packets: lines.length, protocols,
      sample: lines.slice(0, 20) };
  } catch { /* no capture file */ }
  try { fs.unlinkSync(outFile); } catch { /* already gone */ }
  return { kind: 'packet_capture', available: true,
    iface: iface || 'default', filter: filter || null, seconds,
    maxPackets, pcapBytes: size, pcapBase64,
    ...(size > 1024 * 1024
      ? { pcapNote: 'pcap over 1MiB return cap; summary only' } : {}),
    summary, stderr: run.stderr || null,
    error: run.err ? String(run.err.message || run.err).slice(0, 300) : null,
    note: 'Bounded tcpdump capture (Wireshark-lite); not a full Wireshark GUI.' };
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
    case 'live_query': return liveQuery(p.query, cfg);
    case 'unblock_ip': return unblockIp(cfg, p.ip || p.target);
    case 'fim_baseline': return fimBaseline(cfg, Array.isArray(p.paths) && p.paths.length ? p.paths : undefined);
    case 'fim_check': return fimCheck(cfg, { report: true });
    case 'fim_status': return fimStatus(cfg);
    case 'persistence_scan': {
      const result = await collectPersistence(cfg);
      if (cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
          { kind: 'persistence', persistence: result }).catch((e) => log(`persistence ship failed: ${e.message}`));
      return result;
    }
    case 'foothold_quarantine': return footholdQuarantine(cfg, p);
    case 'prevention_scan': return preventionScan(cfg, p);
    case 'deep_scan': {
      const deep = await deepScanFile(cfg, p.path || p.target);
      const events = deep.score >= 5 ? [{ kind: 'deep-scan', severity: deep.score,
        detail: `Deep scan of ${deep.path}: ${deep.verdict} score ${deep.score}/10 (${deep.findings.map((f) => f.id).join(', ')})`,
        at: new Date().toISOString(), process: null, parent: null, lineage: [],
        files: [deep.path], deepScan: { score: deep.score, verdict: deep.verdict,
          sha256: deep.sha256, findings: deep.findings } }] : [];
      if (events.length && cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
          { events }).catch((e) => log(`deep-scan report failed: ${e.message}`));
      return { deepScan: deep, events };
    }
    case 'script_log_scan': {
      const result = await scriptLogScan(cfg, { includeExisting: !!p.includeExisting, force: true });
      if (result.events.length && cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
          { events: result.events }).catch((e) => log(`script-log report failed: ${e.message}`));
      return result;
    }
    case 'removable_scan': {
      const result = await removableScan(cfg, { force: true, includeExisting: !!p.includeExisting });
      if (result.events.length && cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
          { events: result.events }).catch((e) => log(`removable-media report failed: ${e.message}`));
      return result;
    }
    case 'realtime_status': return { realtime: ensureRealtimeMonitor(cfg), queued: realtime.queue.length };
    case 'prevention_policy': return { policy: savePreventionPolicy(cfg, p.policy || p) };
    case 'prevention_action': {
      const action = await preventionAction(cfg, { ...p, by: 'console' });
      const events = [{ kind: 'prevention-action', severity: action.executed ? 7 : 4,
        detail: action.detail, at: new Date().toISOString(),
        process: action.process, parent: null, lineage: [], action }];
      if (cfg.agentId && cfg.key) {
        try { await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`, { events }); }
        catch (e) { log(`prevention action report failed: ${e.message}`); }
      }
      return { action, events };
    }
    case 'collect_inventory': {
      const inventory = await collectInventory();
      await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/inventory`, { inventory });
      return { collectedAt: inventory.collectedAt, packages: inventory.packages.length, processes: inventory.processes.length };
    }
    case 'update_signatures': return updateSignatures(cfg);
    case 'artifact_collect': return artifactCollect(cfg, p);
    case 'packet_capture': return packetCapture(cfg, p);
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
// Canonical signed bytes; keep in sync with server/agentUpdates.ts and
// update-server/server.mjs. A signed rollback manifest adds rollback:true
// to the signed bytes, so an unsigned/old manifest can never force a
// downgrade (older agents fail verification on it — fail-closed).
function canonicalManifest(m) {
  const o = { version: m.version, channel: m.channel, url: m.url,
    sha256: m.sha256, releasedAt: m.releasedAt };
  if (m.rollback) o.rollback = true;
  return JSON.stringify(o);
}
function updateHeaders(cfg) {
  return cfg.updateToken ? { 'x-update-token': cfg.updateToken } : {};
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
// --- Health-gated apply/rollback (phase 11) --------------------------------
// An update is NOT "applied" when the file is swapped: it is pending
// confirmation until a daemon running the new build enrolls and
// heartbeats successfully. If the new build crash-loops before ever
// confirming (boot attempts exceed the budget), the agent restores the
// backed-up previous build by itself and reports the auto-rollback
// after it is back. The console therefore never marks a dead build as
// the agent's version.
const UPDATE_MAX_BOOT_ATTEMPTS = Math.max(1,
  Number(process.env.EOH_UPDATE_MAX_BOOT_ATTEMPTS) || 3);
const UPDATE_MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;
function pendingUpdateFile(cfg) { return stateFile(cfg, 'update-pending.json'); }
function readPendingUpdate(cfg) {
  const p = readJson(pendingUpdateFile(cfg), null);
  return p && p.toVersion ? p : null;
}
function writePendingUpdate(cfg, pending) {
  writeJson(pendingUpdateFile(cfg), pending);
}
function clearPendingUpdate(cfg) {
  try { fs.unlinkSync(pendingUpdateFile(cfg)); } catch { /* already gone */ }
}
/** Atomic durable copy: temp file in the destination dir + fsync +
 *  rename, so a crash mid-swap leaves the old or the new complete
 *  build, never a torn agent. */
function atomicCopySync(src, dest) {
  const dir = path.dirname(dest);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(dir,
    `.${path.basename(dest)}.tmp-${process.pid}-${crypto.randomBytes(4).toString('hex')}`);
  let mode = 0o755;
  try { mode = fs.statSync(dest).mode; } catch { /* new file */ }
  // Phase 41: chunked copy + hash; the source is never buffered whole.
  // Returns the SHA-256 of the copied bytes.
  const hash = crypto.createHash('sha256');
  const inFd = fs.openSync(src, 'r');
  const fd = fs.openSync(tmp, 'w', mode);
  try {
    const buf = Buffer.alloc(64 * 1024);
    for (;;) {
      const n = fs.readSync(inFd, buf, 0, buf.length, null);
      if (n === 0) break;
      hash.update(buf.subarray(0, n));
      fs.writeSync(fd, buf, 0, n);
    }
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); fs.closeSync(inFd); }
  fs.renameSync(tmp, dest);
  if (!IS_WIN) {
    try { const dfd = fs.openSync(dir, 'r'); try { fs.fsyncSync(dfd); } finally { fs.closeSync(dfd); } }
    catch { /* directory fsync unsupported on some filesystems */ }
  }
  return hash.digest('hex');
}
function agentVersionOfFile(file) {
  try {
    const m = /AGENT_VERSION\s*=\s*'([^']+)'/.exec(readFileCappedSync(file, 16 * 1024 * 1024).toString('utf8'));
    return m ? m[1] : null;
  } catch { return null; }
}
function backupBuild(cfg) {
  const backupDir = path.join(cfg.stateDir, 'updates', 'backup');
  const backupFile = path.join(backupDir, 'eyeofhorus-agent.mjs');
  const meta = readJson(path.join(backupDir, 'backup.json'), null);
  if (!fs.existsSync(backupFile) || !meta?.version) return null;
  const sha = sha256File(backupFile);
  return { backupDir, backupFile, meta, sha,
    hashOk: !meta.sha256 || meta.sha256 === sha,
    versionOk: agentVersionOfFile(backupFile) === meta.version };
}
function saveBackupOfSelf(cfg) {
  const backupDir = path.join(cfg.stateDir, 'updates', 'backup');
  fs.mkdirSync(backupDir, { recursive: true });
  const sha256 = atomicCopySync(SELF, path.join(backupDir, 'eyeofhorus-agent.mjs'));
  writeJson(path.join(backupDir, 'backup.json'), {
    version: AGENT_VERSION, backedUpAt: new Date().toISOString(),
    sha256,
  });
}
async function reportUpdate(cfg, report) {
  recordUpdate(cfg, { state: report.state, toVersion: report.toVersion || null,
    detail: report.detail || '', lastCheckAt: new Date().toISOString() });
  if (cfg.agentId && cfg.key && !String(cfg.key).startsWith('eoh_bind_')) {
    await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/update-report`,
      { fromVersion: AGENT_VERSION, channel: cfg.updateChannel, ...report }).catch(() => {});
  }
  // Also report to the separate update server: its health gate auto-halts
  // a rollout whose failure rate crosses the release threshold.
  if (cfg.updateServerUrl) {
    await fetch(`${cfg.updateServerUrl}/report`, { method: 'POST',
      headers: { 'Content-Type': 'application/json', ...updateHeaders(cfg) },
      body: JSON.stringify({ agentId: cfg.agentId || '', instanceId: cfg.instanceId || '',
        fromVersion: AGENT_VERSION, channel: cfg.updateChannel, ...report }),
      signal: AbortSignal.timeout(15000) })
      .then(async (r) => { try { await r.body?.cancel(); } catch { /* closed */ } })
      .catch(() => {});
  }
  return report;
}
/** Called at daemon start. Counts boot attempts of an unconfirmed
 *  build; on exceeding the budget, restores the previous build,
 *  preserves the failed build for forensics, and restarts into it.
 *  Returns true when an auto-rollback restart was scheduled (caller
 *  must stop starting this build). */
function updateBootGate(cfg) {
  const pending = readPendingUpdate(cfg);
  if (!pending) return false;
  if (pending.kind === 'auto-rollback') return false; // confirm after enroll
  if (pending.toVersion !== AGENT_VERSION) {
    // Running some other build than the pending one (manual restore,
    // reinstall): the pending update is moot, say so in the log.
    log(`pending update to ${pending.toVersion} superseded: running ${AGENT_VERSION}; clearing pending marker`);
    clearPendingUpdate(cfg);
    return false;
  }
  // The top-of-file boot shim already counted this boot.
  if (pending.lastBootPid !== process.pid) {
    pending.attempts = (Number(pending.attempts) || 0) + 1;
    pending.lastBootAt = new Date().toISOString();
    pending.lastBootPid = process.pid;
    writePendingUpdate(cfg, pending);
  }
  if (pending.attempts <= UPDATE_MAX_BOOT_ATTEMPTS) {
    log(`update to ${pending.toVersion} pending confirmation (boot attempt ${pending.attempts}/${UPDATE_MAX_BOOT_ATTEMPTS})`);
    return false;
  }
  const backup = backupBuild(cfg);
  if (!backup || !backup.hashOk || !backup.versionOk) {
    log(`update to ${pending.toVersion} never confirmed after ${pending.attempts} boots, but no valid backed-up build to auto-roll-back to; staying on ${AGENT_VERSION}`);
    return false;
  }
  const check = spawnSync(process.execPath, ['--check', backup.backupFile],
    { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
  if (check.status !== 0) {
    log('auto-rollback refused: backed-up build failed syntax check');
    return false;
  }
  const failedDir = path.join(cfg.stateDir, 'updates', `failed-${pending.toVersion}`);
  try {
    fs.mkdirSync(failedDir, { recursive: true });
    atomicCopySync(SELF, path.join(failedDir, 'eyeofhorus-agent.mjs'));
    writeJson(path.join(failedDir, 'failed.json'), {
      version: pending.toVersion, fromVersion: pending.fromVersion,
      attempts: pending.attempts, appliedAt: pending.appliedAt,
      autoRolledBackAt: new Date().toISOString(),
    });
  } catch { /* forensics best-effort; rollback still proceeds */ }
  atomicCopySync(backup.backupFile, SELF);
  writePendingUpdate(cfg, {
    kind: 'auto-rollback', fromVersion: pending.toVersion,
    toVersion: backup.meta.version, failedVersion: pending.toVersion,
    attempts: pending.attempts, appliedAt: new Date().toISOString(),
  });
  recordUpdate(cfg, { state: 'auto-rolled-back', toVersion: backup.meta.version,
    detail: `Update to ${pending.toVersion} never confirmed after ${pending.attempts} boot attempts; auto-rolled back to ${backup.meta.version}.` });
  log(`auto-rollback: ${pending.toVersion} never confirmed; restored ${backup.meta.version}, restarting`);
  scheduleRestart(cfg, `auto-rollback to ${backup.meta.version}`);
  return true;
}
/** Mark the running build locally healthy (enrolled): a console
 *  outage after this point must not count toward crash-loop rollback. */
function markUpdateBootHealthy(cfg) {
  const pending = readPendingUpdate(cfg);
  if (pending && pending.toVersion === AGENT_VERSION && !pending.healthyAt) {
    pending.healthyAt = new Date().toISOString();
    pending.attempts = 0;
    writePendingUpdate(cfg, pending);
  }
}
/** Confirm a pending update/rollback/auto-rollback after a successful
 *  heartbeat on the new build. Only now is it reported applied. */
async function confirmPendingUpdate(cfg) {
  const pending = readPendingUpdate(cfg);
  if (!pending || pending.toVersion !== AGENT_VERSION) return null;
  clearPendingUpdate(cfg);
  const state = pending.kind === 'auto-rollback' ? 'auto-rolled-back'
    : pending.kind === 'rollback' ? 'rolled-back' : 'applied';
  const detail = pending.kind === 'auto-rollback'
    ? `Update to ${pending.failedVersion} never confirmed after ${pending.attempts} boot attempts; auto-rolled back to ${pending.toVersion} and confirmed healthy (enroll + heartbeat). Failed build preserved under updates/failed-${pending.failedVersion}.`
    : `${pending.kind === 'rollback' ? 'Rollback' : 'Update'} ${pending.fromVersion} -> ${pending.toVersion} confirmed healthy (enroll + heartbeat on the new build).`;
  log(detail);
  return reportUpdate(cfg, { state, signatureValid: true,
    toVersion: pending.toVersion, detail });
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
    { headers: updateHeaders(cfg), signal: AbortSignal.timeout(30000) });
  if (res.status === 204 || res.status === 404)
    return reportUpdate(cfg, { state: 'up-to-date', detail: `No manifest on channel ${cfg.updateChannel}.` });
  if (!res.ok) throw new Error(`update server manifest HTTP ${res.status}`);
  const manifest = JSON.parse(await readTextCapped(res, 512 * 1024));
  if (!/^\d+\.\d+\.\d+$/.test(String(manifest.version || '')) ||
      !/^[0-9a-f]{64}$/i.test(String(manifest.sha256 || '')) ||
      !manifest.url || Number.isNaN(Date.parse(manifest.releasedAt || '')))
    return reportUpdate(cfg, { state: 'refused', signatureValid: false,
      toVersion: manifest.version || null,
      detail: 'Manifest fields invalid (version/sha256/url/releasedAt); update refused.' });
  const signatureValid = verifyManifest(manifest, cfg.updatePublicKeyPem);
  if (!signatureValid)
    return reportUpdate(cfg, { state: 'refused', signatureValid: false,
      toVersion: manifest.version || null,
      detail: 'Manifest Ed25519 signature INVALID; update refused, nothing downloaded or applied.' });
  const isRollbackTarget = (forceVersion && manifest.version === forceVersion) ||
    (manifest.rollback === true && compareVersions(manifest.version, AGENT_VERSION) < 0);
  if (manifest.rollback === true && manifest.version === AGENT_VERSION)
    return reportUpdate(cfg, { state: 'up-to-date', signatureValid: true,
      toVersion: manifest.version, detail: `Already on rollback target ${manifest.version}.` });
  if (!isRollbackTarget && compareVersions(manifest.version, AGENT_VERSION) <= 0)
    return reportUpdate(cfg, { state: 'up-to-date', signatureValid: true,
      toVersion: manifest.version, detail: `Manifest ${manifest.version} is not newer than ${AGENT_VERSION}.` });
  if (!apply)
    return reportUpdate(cfg, { state: 'update-available', signatureValid: true,
      toVersion: manifest.version, detail: `Signed update ${manifest.version} available on ${manifest.channel}.` });
  const pending = readPendingUpdate(cfg);
  if (pending && pending.toVersion !== manifest.version)
    return reportUpdate(cfg, { state: 'refused', signatureValid: true,
      toVersion: manifest.version,
      detail: `Update to ${pending.toVersion} is still pending confirmation; refusing to stack another update (${manifest.version}) on top.` });
  // Download (size-capped, streamed) + hash-verify + syntax-check +
  // version-probe the staged build before touching SELF.
  const artifactUrl = new URL(manifest.url, `${cfg.updateServerUrl}/`).toString();
  const dl = await fetch(artifactUrl,
    { headers: updateHeaders(cfg), signal: AbortSignal.timeout(120000) });
  if (!dl.ok) throw new Error(`artifact download HTTP ${dl.status}`);
  const declared = Number(dl.headers.get('content-length') || 0);
  if (declared > UPDATE_MAX_ARTIFACT_BYTES)
    return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
      detail: `Artifact declares ${declared} bytes, over the ${UPDATE_MAX_ARTIFACT_BYTES}-byte cap; update refused.` });
  const chunks = []; let total = 0;
  for await (const chunk of dl.body) {
    total += chunk.length;
    if (total > UPDATE_MAX_ARTIFACT_BYTES)
      return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
        detail: `Artifact exceeds the ${UPDATE_MAX_ARTIFACT_BYTES}-byte cap; update refused.` });
    chunks.push(chunk);
  }
  const bytes = Buffer.concat(chunks);
  const sha = crypto.createHash('sha256').update(bytes).digest('hex');
  if (sha !== String(manifest.sha256 || '').toLowerCase())
    return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
      detail: `Artifact SHA-256 mismatch (got ${sha}); update refused.` });
  const stageDir = path.join(cfg.stateDir, 'updates', String(manifest.version));
  fs.mkdirSync(stageDir, { recursive: true });
  const staged = path.join(stageDir, 'eyeofhorus-agent.mjs');
  fs.writeFileSync(staged, bytes);
  const check = spawnSync(process.execPath, ['--check', staged], { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
  if (check.status !== 0)
    return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
      detail: `Staged build failed syntax check; update refused. ${(check.stderr || '').slice(0, 200)}` });
  const stagedVersion = agentVersionOfFile(staged);
  if (stagedVersion !== manifest.version)
    return reportUpdate(cfg, { state: 'refused', signatureValid: true, toVersion: manifest.version,
      detail: `Staged build reports AGENT_VERSION ${stagedVersion || '(none)'}, manifest says ${manifest.version}; update refused (mis-published artifact).` });
  // Back up the running build (hash-recorded), write the pending
  // marker, then atomically swap. The update counts as applied only
  // after the new build confirms enroll + heartbeat.
  saveBackupOfSelf(cfg);
  const isRollback = !!(isRollbackTarget && manifest.rollback);
  writePendingUpdate(cfg, {
    kind: isRollback ? 'rollback' : 'update',
    fromVersion: AGENT_VERSION, toVersion: manifest.version,
    attempts: 0, appliedAt: new Date().toISOString(),
  });
  atomicCopySync(staged, SELF);
  const report = await reportUpdate(cfg, {
    state: isRollback ? 'rollback-pending-confirmation' : 'applied-pending-confirmation',
    signatureValid: true, toVersion: manifest.version,
    detail: `${isRollback ? 'Rollback' : 'Update'} ${AGENT_VERSION} -> ${manifest.version} staged and swapped (signed manifest + SHA-256 + version verified); pending confirmation from the new build's first enroll + heartbeat. Previous build backed up; auto-rollback after ${UPDATE_MAX_BOOT_ATTEMPTS} unconfirmed boots.` });
  scheduleRestart(cfg, `update to ${manifest.version}`);
  return report;
}
async function rollbackUpdate(cfg) {
  const backup = backupBuild(cfg);
  if (!backup)
    return reportUpdate(cfg, { state: 'rollback-unavailable',
      detail: 'No backed-up previous build on this host; nothing to roll back to.' });
  if (!backup.hashOk)
    return reportUpdate(cfg, { state: 'refused', toVersion: backup.meta.version,
      detail: 'Backed-up build hash does not match backup.json; rollback refused (tampered or torn backup).' });
  if (!backup.versionOk)
    return reportUpdate(cfg, { state: 'refused', toVersion: backup.meta.version,
      detail: `Backed-up build version does not match backup.json (${backup.meta.version}); rollback refused.` });
  const check = spawnSync(process.execPath, ['--check', backup.backupFile], { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
  if (check.status !== 0)
    return reportUpdate(cfg, { state: 'refused', detail: 'Backed-up build failed syntax check; rollback refused.' });
  writePendingUpdate(cfg, {
    kind: 'rollback', fromVersion: AGENT_VERSION,
    toVersion: backup.meta.version, attempts: 0,
    appliedAt: new Date().toISOString(),
  });
  atomicCopySync(backup.backupFile, SELF);
  const report = await reportUpdate(cfg, {
    state: 'rollback-pending-confirmation', toVersion: backup.meta.version,
    detail: `Rollback ${AGENT_VERSION} -> ${backup.meta.version} swapped from local backup; pending confirmation from the restored build's first enroll + heartbeat.` });
  scheduleRestart(cfg, `rollback to ${backup.meta.version}`);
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
// Last console heartbeat outcome, surfaced on the loopback status API
// so the desktop tray/menu-bar popover can show a real "last
// heartbeat" instead of guessing. In-memory only: after a daemon
// restart it honestly reads null until the next heartbeat succeeds.
let lastHeartbeatAt = null;
let lastHeartbeatError = '';
async function heartbeat(cfg) {
  await flushTamperQueue(cfg).catch(() => {});
  let res;
  try {
    res = await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/heartbeat`, telemetry(cfg));
  } catch (e) {
    lastHeartbeatError = String(e?.message || e);
    throw e;
  }
  lastHeartbeatAt = new Date().toISOString();
  lastHeartbeatError = '';
  // A successful heartbeat on a pending build confirms the update;
  // confirm before acting on any new directive.
  await confirmPendingUpdate(cfg).catch((e) => log(`update confirm failed: ${e.message}`));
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
// Desktop presence summary for the tray/menu-bar apps: one honest
// state (protected | attention; "offline" is what the tray shows
// when this API is unreachable), the real alerts behind it, and the
// fields the popover renders. Derived only from live telemetry --
// nothing invented.
function desktopStatus(cfg) {
  const t = telemetry(cfg);
  const alerts = [];
  if (!cfg.agentId) alerts.push({ level: 'attention', message: 'Not enrolled with a console yet.' });
  if (t.protection.isolated) alerts.push({ level: 'critical', message: 'This host is isolated by the Cyverax Horus Shield console.' });
  if (t.signatures.stale) alerts.push({ level: 'attention', message: 'Antivirus signatures are stale or missing.' });
  if (!t.signatures.clamav.installed) alerts.push({ level: 'attention', message: 'ClamAV is not installed on this device.' });
  if (t.lastScan?.detections > 0) alerts.push({ level: 'critical', message: `Last scan found ${t.lastScan.detections} detection(s).` });
  if (t.persistence?.suspicious > 0) alerts.push({ level: 'attention', message: `${t.persistence.suspicious} suspicious autostart entr${t.persistence.suspicious === 1 ? 'y' : 'ies'} found.` });
  if (t.quarantineCount > 0) alerts.push({ level: 'info', message: `${t.quarantineCount} file(s) in quarantine.` });
  // Phase 58: "Protected" must mean the controls are actually on.
  if (cfg.sentinel?.realtime === false) alerts.push({ level: 'attention', message: 'Realtime protection is OFF.' });
  if (cfg.sentinel?.firewall === false) alerts.push({ level: 'attention', message: 'Firewall control is OFF.' });
  if (cfg.sentinel?.webShield === false) alerts.push({ level: 'attention', message: 'WebShield is OFF.' });
  if (t.signatures.degraded) alerts.push({ level: 'attention', message: 'Signature sources are degraded, stale, or missing (see Signatures).' });
  const heartbeatStale = !!cfg.agentId && (!lastHeartbeatAt ||
    Date.now() - Date.parse(lastHeartbeatAt) > Math.max(180, cfg.heartbeatSec * 6) * 1000);
  if (heartbeatStale)
    alerts.push({ level: 'attention', message: lastHeartbeatError
      ? `Console heartbeat failing: ${lastHeartbeatError}`
      : 'Console heartbeat is stale; this device may show offline in the console.' });
  const attention = alerts.some((a) => a.level !== 'info');
  return {
    hostname: os.hostname(), agentId: cfg.agentId, server: cfg.server,
    consoleUrl: cfg.server, enrolled: !!cfg.agentId,
    state: attention ? 'attention' : 'protected',
    alerts, lastHeartbeatAt, lastHeartbeatError: lastHeartbeatError || null,
    ...t,
    // Horus Sentinel desktop (phase 56): name, real settings, and
    // the tamper-lock removal rule, straight from the agent.
    sentinel: {
      name: 'Horus Sentinel',
      settings: { ...cfg.sentinel },
      realtime: realtimeStatus(cfg),
      signaturesUpdating: !!sentinelSigUpdate.running,
      scanRunning: !!sentinelScan.running,
      scanCancelling: !!sentinelScan.cancelRequested,
      scanResult: sentinelScan.result,
      quarantine: vaultList(cfg).slice(0, 100).map((e) => ({
        id: e.id, originalPath: e.originalPath, sha256: e.sha256,
        reason: e.reason || '', quarantinedAt: e.quarantinedAt })),
      signaturesUpdateResult: sentinelSigUpdate.result,
      removal: 'console-only',
      tamperLock: 'enabled',
    },
  };
}
// --- Horus Sentinel settings (phase 56) --------------------------------
// Applied by the agent service (which runs elevated), persisted in
// config, and reported back honestly per control: a control that
// cannot be applied on this host returns its real error and the
// setting is NOT flipped. There is deliberately no uninstall/stop
// control here -- removal is console-only (tamper lock).
const sentinelSigUpdate = { running: false, result: null };
const sentinelScan = { running: false, result: null, cancelRequested: false };
async function applyFirewallSetting(enabled) {
  if (IS_WIN) {
    const r = await run('netsh', ['advfirewall', 'set', 'allprofiles', 'state', enabled ? 'on' : 'off'],
      { timeout: 30000 });
    if (r.code !== 0) throw new Error(`netsh advfirewall failed (exit ${r.code}): ${(r.stderr || r.stdout || '').trim().slice(0, 200)}`);
    return 'windows-firewall all profiles ' + (enabled ? 'on' : 'off');
  }
  if (IS_MAC) {
    const bin = '/usr/libexec/ApplicationFirewall/socketfilterfw';
    const r = await run(bin, ['--setglobalstate', enabled ? 'on' : 'off'], { timeout: 30000 });
    if (r.code !== 0) throw new Error(`socketfilterfw failed (exit ${r.code}): ${(r.stderr || r.stdout || '').trim().slice(0, 200)}`);
    return 'macos application firewall ' + (enabled ? 'on' : 'off');
  }
  if (which('ufw')) {
    const r = await run('ufw', enabled ? ['--force', 'enable'] : ['disable'], { timeout: 30000 });
    if (r.code !== 0) throw new Error(`ufw failed (exit ${r.code}): ${(r.stderr || r.stdout || '').trim().slice(0, 200)}`);
    return 'ufw ' + (enabled ? 'enabled' : 'disabled');
  }
  throw new Error('no supported host firewall tool (ufw) found on this device; setting not changed');
}
async function applySentinelSettings(cfg, patch) {
  const applied = {};
  for (const key of ['firewall', 'webShield', 'realtime']) {
    if (typeof patch?.[key] !== 'boolean') continue;
    const want = patch[key];
    if (cfg.sentinel[key] === want) { applied[key] = { ok: true, value: want, detail: 'already set' }; continue; }
    try {
      let detail = '';
      if (key === 'firewall') detail = await applyFirewallSetting(want);
      if (key === 'webShield') {
        if (!want) {
          const domains = dnsState(cfg).domains;
          writeJson(stateFile(cfg, 'webshield-suspended.json'),
            { domains, suspendedAt: new Date().toISOString() });
          await applyDnsBlocklist(cfg, [], 'webshield off (Horus Sentinel)');
          detail = `WebShield off; ${domains.length} sinkholed domain(s) suspended (restored when turned back on)`;
        } else {
          const suspended = readJson(stateFile(cfg, 'webshield-suspended.json'), { domains: [] });
          await applyDnsBlocklist(cfg, suspended.domains || [], 'webshield on (Horus Sentinel)');
          detail = `WebShield on; ${(suspended.domains || []).length} domain(s) sinkholed again`;
        }
      }
      if (key === 'realtime') {
        cfg.sentinel.realtime = want;
        if (want) { const st = ensureRealtimeMonitor(cfg); detail = `realtime protection on (${st.mechanism}, ${st.dirs.length} dir(s) watched)`; }
        else { stopRealtimeMonitor(); detail = 'realtime protection off (watchers stopped)'; }
      }
      cfg.sentinel[key] = want;
      applied[key] = { ok: true, value: want, detail };
    } catch (e) {
      if (key === 'realtime') cfg.sentinel.realtime = !want;
      applied[key] = { ok: false, value: cfg.sentinel[key], error: String(e?.message || e) };
    }
  }
  saveConfig(cfg);
  log(`Horus Sentinel settings: ${JSON.stringify(applied)}`);
  return applied;
}
// Phase 57: full Horus Sentinel desktop app served on loopback.
// Same pages/themes/logo colors as the Windows Sentinel window
// (Status, Protection, Scan, Signatures, Alerts, Settings, Advanced
// Settings, About). macOS opens this in a resizable NSWindow/WKWebView,
// Linux mirrors it in a native Gtk window, and it is also the local
// status page. All values come from GET /api/status (real agent
// telemetry); controls POST to the header-guarded loopback API and a
// failed control does not flip. No System Optimizer; no local
// uninstall/stop -- removal is only from the web console/SOC.
function sentinelPageHtml() {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Horus Sentinel</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--cyan:#22D3EE;--sky:#38BDF8;--blue:#2563EB;--bg:#0B0F19;--panel:#111827;--text:#E5E7EB;--muted:#94A3B8;--border:#1F2937;--green:#16A34A;--amber:#D97706;--red:#DC2626}
body.light{--bg:#F8FAFC;--panel:#FFFFFF;--text:#0F172A;--muted:#64748B;--border:#E2E8F0}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);display:flex;min-height:100vh}
nav{width:210px;flex:0 0 210px;border-right:1px solid var(--border);padding:16px 10px;background:var(--panel)}
nav .brand{display:flex;align-items:center;gap:10px;padding:4px 8px 16px;font-weight:700}
nav .brand img{width:36px;height:36px}
nav button{display:block;width:100%;text-align:left;background:none;border:0;color:var(--text);padding:9px 10px;border-radius:8px;cursor:pointer;font-size:14px}
nav button.active{background:linear-gradient(90deg,var(--blue),var(--sky));color:#fff}
main{flex:1;padding:24px;min-width:0}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:20px 0 8px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px;margin:12px 0}
.state{font-size:20px;font-weight:800}.protected{color:var(--green)}.attention{color:var(--amber)}.offline{color:var(--red)}
.dot{display:inline-block;width:12px;height:12px;border-radius:50%;margin-right:8px}
.muted{color:var(--muted);font-size:13px}table{border-collapse:collapse;width:100%;font-size:13px}
td,th{border-bottom:1px solid var(--border);padding:7px 6px;text-align:left;vertical-align:top}
.btn{background:var(--blue);color:#fff;border:0;border-radius:8px;padding:9px 16px;cursor:pointer;font-weight:600;margin-right:8px}
.btn:disabled{opacity:.5;cursor:default}select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px}
.row{display:flex;justify-content:space-between;align-items:center;gap:16px;padding:10px 0;border-bottom:1px solid var(--border)}
.switch{width:46px;height:26px;accent-color:var(--blue)}#msg{min-height:20px;font-size:13px}
@media(max-width:700px){nav{width:64px;flex-basis:64px}nav button{font-size:0}nav button::first-letter{font-size:15px}.brand span{display:none}}
</style></head><body>
<nav><div class="brand"><img src="/logo.png" alt="" onerror="this.style.display='none'"><span>Horus Sentinel</span></div>
<div id="nav"></div></nav>
<main><h1 id="title">Status</h1><div class="muted" id="sub"></div>
<div id="msg" role="status"></div><div id="page"></div></main>
<script>
var PAGES=['Status','Protection','Scan','Signatures','Alerts','Settings','Advanced Settings','About'];
var page='Status', status=null;
function el(tag,text,cls){var e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e;}
function msg(t){document.getElementById('msg').textContent=t||'';}
function applyTheme(){var t=localStorage.getItem('horus-sentinel-theme')||'system';
 var light=t==='light'||(t==='system'&&window.matchMedia('(prefers-color-scheme: light)').matches);
 document.body.classList.toggle('light',light);}
function post(path,body){return fetch(path,{method:'POST',headers:{'X-Eyeofhorus-Status':'1','Content-Type':'application/json'},body:body?JSON.stringify(body):undefined}).then(function(r){return r.json().catch(function(){return{};});});}
function refresh(){return fetch('/api/status').then(function(r){return r.json();}).then(function(s){status=s;render();}).catch(function(){status=null;render();});}
function kv(rows){var t=el('table');rows.forEach(function(r){var tr=el('tr');tr.appendChild(el('td',r[0],'muted'));tr.appendChild(el('td',r[1]==null||r[1]===''?'—':String(r[1])));t.appendChild(tr);});return t;}
function card(title,node){var c=el('div',null,'card');if(title)c.appendChild(el('h2',title));c.appendChild(node);return c;}
function stateOf(){return status?(status.state||'protected'):'offline';}
function renderNav(){var nav=document.getElementById('nav');nav.textContent='';
 PAGES.forEach(function(p){var b=el('button',p,p===page?'active':'');b.onclick=function(){page=p;render();};nav.appendChild(b);});}
function toggleRow(label,key,desc){var row=el('div',null,'row');var left=el('div');
 left.appendChild(el('div',label));left.appendChild(el('div',desc,'muted'));row.appendChild(left);
 var sw=document.createElement('input');sw.type='checkbox';sw.className='switch';
 sw.checked=!!(status&&status.sentinel&&status.sentinel.settings[key]);
 sw.setAttribute('aria-label',label);
 sw.onchange=function(){var want=sw.checked;
  if(!want&&!confirm('Turn off '+label+'? This device will be less protected.')){sw.checked=true;return;}
  sw.disabled=true;var patch={};patch[key]=want;
  post('/api/settings',patch).then(function(r){var a=r.applied&&r.applied[key];
   msg(a?(a.ok?(a.detail||'Applied.'):'Not changed: '+(a.error||'failed')):'Agent unreachable.');
   return refresh();}).catch(function(){msg('Agent unreachable.');refresh();});};
 row.appendChild(sw);return row;}
function render(){applyTheme();renderNav();document.getElementById('title').textContent=page;
 var sub=document.getElementById('sub');
 sub.textContent=status?((status.hostname||'')+' · agent '+(status.version||'')):'Agent status service unreachable';
 var root=document.getElementById('page');root.textContent='';
 if(!status){var c=card(null,el('div'));c.firstChild.appendChild(el('span','● ','offline'));
  c.firstChild.appendChild(el('span','Offline','state offline'));
  c.appendChild(el('p','The Horus Sentinel agent service is not answering on this device. Protection state is unknown — not assumed.','muted'));
  root.appendChild(c);return;}
 var sig=status.signatures||{}, prot=status.protection||{}, sent=status.sentinel||{};
 if(page==='Status'||page==='Protection'){
  var head=el('div');var st=stateOf();
  var dot=el('span',null,'dot');dot.style.background=st==='protected'?'#16A34A':st==='attention'?'#D97706':'#DC2626';
  head.appendChild(dot);head.appendChild(el('span',st==='protected'?'Protected':st==='attention'?'Attention':'Offline','state '+st));
  head.appendChild(el('p',(status.alerts||[]).map(function(a){return a.message;}).join(' ')||'All protections are on.','muted'));
  root.appendChild(card(null,head));
  root.appendChild(card('Protection',kv([
   ['Realtime protection',sent.settings&&sent.settings.realtime?'On':'Off'],
   ['Firewall',sent.settings&&sent.settings.firewall?'On':'Off'],
   ['WebShield',sent.settings&&sent.settings.webShield?'On':'Off'],
   ['ClamAV',sig.clamav&&sig.clamav.installed?('Installed '+(sig.clamav.version||'')):'Not installed'],
   ['YARA',sig.yara&&sig.yara.installed?'Installed':'Not installed'],
   ['Hash IOCs',(sig.hashIoc&&sig.hashIoc.count||0)+' hashes'],
   ['Tamper lock','Enabled — removal only from the web console/SOC'],
   ['Isolated',prot.isolated?'YES — isolated by the console':'No'],
   ['Last heartbeat',status.lastHeartbeatAt||'never'],
   ['Console',status.consoleUrl||status.server||'not enrolled']])));
 }
 if(page==='Scan'){
  var scan=el('div');var b=el('button',sent.scanRunning?'Scanning…':'Scan now','btn');
  b.disabled=!!sent.scanRunning;
  b.onclick=function(){b.disabled=true;post('/api/scan').then(function(r){msg(r.alreadyRunning?'A scan is already running.':'Scan started; results go to the console.');setTimeout(refresh,3000);});};
  scan.appendChild(b);
  if(sent.scanRunning){var cb=el('button','Cancel scan','btn');
   cb.disabled=!!sent.scanCancelling;
   cb.onclick=function(){cb.disabled=true;post('/api/scan/cancel').then(function(r){
    msg(r.cancelling?'Cancelling scan…':'No scan is running.');setTimeout(refresh,3000);});};
   scan.appendChild(cb);}
  var pathInput=document.createElement('input');pathInput.type='text';
  pathInput.placeholder='File or folder path to scan';pathInput.setAttribute('aria-label','File or folder path to scan');
  pathInput.style.cssText='background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px;min-width:280px;margin-right:8px';
  var pb=el('button','Scan path','btn');pb.disabled=!!sent.scanRunning;
  pb.onclick=function(){var target=pathInput.value.trim();if(!target){msg('Enter a file or folder path first.');return;}
   pb.disabled=true;post('/api/scan',{path:target}).then(function(r){
    msg(r.error?('Scan not started: '+r.error):r.alreadyRunning?'A scan is already running.':'Scan started for '+target);setTimeout(refresh,3000);});};
  var prow=el('div');prow.style.marginTop='10px';prow.appendChild(pathInput);prow.appendChild(pb);scan.appendChild(prow);
  var quar=sent.quarantine||[];
  if(quar.length){var qt=el('table');var qh=el('tr');
   ['Quarantined file','Reason','When',''].forEach(function(h){qh.appendChild(el('th',h));});qt.appendChild(qh);
   quar.forEach(function(q){var tr=el('tr');
    tr.appendChild(el('td',q.originalPath));tr.appendChild(el('td',q.reason||'—'));
    tr.appendChild(el('td',q.quarantinedAt||'—'));
    var cell=el('td');
    var rb=el('button','Restore','btn');rb.onclick=function(){
     if(!confirm('Restore '+q.originalPath+'?'))return;
     post('/api/quarantine/restore',{id:q.id}).then(function(r){
      msg(r.ok?'Restored '+r.restored:('Restore failed: '+(r.error||'unknown')));refresh();});};
    var db=el('button','Delete','btn');db.onclick=function(){
     if(!confirm('Permanently delete quarantined '+q.originalPath+'?'))return;
     post('/api/quarantine/delete',{id:q.id}).then(function(r){
      msg(r.ok?'Deleted quarantined file.':('Delete failed: '+(r.error||'unknown')));refresh();});};
    cell.appendChild(rb);cell.appendChild(db);tr.appendChild(cell);qt.appendChild(tr);});
   scan.appendChild(el('h2','Quarantine'));scan.appendChild(qt);}
  scan.appendChild(kv([['Last scan',status.lastScan?status.lastScan.finishedAt:'never'],
   ['Files scanned',status.lastScan?status.lastScan.filesScanned:null],
   ['Detections',status.lastScan?status.lastScan.detections:null],
   ['Quarantined files',status.quarantineCount],
   ['File integrity',(status.fim?status.fim.baselineFiles:0)+' file(s) baselined'],
   ['Persistence',status.persistence?(status.persistence.footholds+' autostart entries, '+status.persistence.suspicious+' suspicious'):'not scanned yet']]));
  root.appendChild(card('Scan',scan));
 }
 if(page==='Signatures'){
  var wrap=el('div');var t=el('table');var hr=el('tr');
  ['Source','Count','Updated','State'].forEach(function(h){hr.appendChild(el('th',h));});t.appendChild(hr);
  (sig.sources||[]).forEach(function(s){var tr=el('tr');
   tr.appendChild(el('td',s.name));tr.appendChild(el('td',s.count==null?'unknown':(s.count+' '+(s.unit||''))));
   tr.appendChild(el('td',s.updatedAt||'—'));tr.appendChild(el('td',s.state||'—'));t.appendChild(tr);});
  wrap.appendChild(t);
  if(sig.hashIoc&&!sig.hashIoc.configured)wrap.appendChild(el('p','abuse.ch hash feeds need a free Auth-Key (ABUSE_CH_AUTH_KEY); not configured on this device.','muted'));
  var ub=el('button',sent.signaturesUpdating?'Updating…':'Update signatures now','btn');
  ub.disabled=!!sent.signaturesUpdating;
  ub.onclick=function(){ub.disabled=true;post('/api/signatures/update').then(function(r){
   msg(r.alreadyRunning?'A signature update is already running.':'Signature update started.');setTimeout(refresh,4000);});};
  wrap.appendChild(ub);
  if(sent.signaturesUpdateResult)wrap.appendChild(el('p','Last update: '+(sent.signaturesUpdateResult.ok?'completed '+sent.signaturesUpdateResult.at:'failed: '+(sent.signaturesUpdateResult.error||'')), 'muted'));
  root.appendChild(card('Signature sources (real counts from this device)',wrap));
 }
 if(page==='Alerts'){
  var list=el('div');var alerts=status.alerts||[];
  if(!alerts.length)list.appendChild(el('p','No alerts on this device.','muted'));
  alerts.forEach(function(a){list.appendChild(el('p','['+a.level+'] '+a.message));});
  if(status.consoleUrl){var vb=el('button','View alerts in console','btn');
   vb.onclick=function(){window.open(status.consoleUrl,'_blank');};list.appendChild(vb);}
  root.appendChild(card('Alerts',list));
 }
 if(page==='Settings'){
  var s=el('div');var row=el('div',null,'row');row.appendChild(el('div','Theme'));
  var sel=document.createElement('select');['system','dark','light'].forEach(function(v){
   var o=el('option',v[0].toUpperCase()+v.slice(1));o.value=v;sel.appendChild(o);});
  sel.value=localStorage.getItem('horus-sentinel-theme')||'system';
  sel.onchange=function(){localStorage.setItem('horus-sentinel-theme',sel.value);applyTheme();};
  row.appendChild(sel);s.appendChild(row);
  s.appendChild(el('p','Notifications and start-at-login are managed by the desktop tray/menu-bar app on this device.','muted'));
  root.appendChild(card('Settings',s));
 }
 if(page==='Advanced Settings'){
  var a=el('div');
  a.appendChild(toggleRow('Firewall','firewall','Host firewall (applied by the agent service)'));
  a.appendChild(toggleRow('WebShield','webShield','DNS sinkhole for known-malicious domains'));
  a.appendChild(toggleRow('Realtime protection','realtime','File watchers that scan on change'));
  a.appendChild(el('p','A control that cannot be applied on this host reports its real error and does not flip.','muted'));
  root.appendChild(card('Advanced Settings',a));
 }
 if(page==='About'){
  root.appendChild(card('About',kv([
   ['App','Horus Sentinel'],['Agent version',status.version],
   ['Device',status.hostname],['Operating system',status.os],
   ['Removal','Only from the web console/SOC (tamper-locked)'],
   ['License','Proprietary — paid per endpoint; see console Terms & Conditions']])));
 }
}
refresh();setInterval(refresh,15000);
</script></body></html>`;
}

function startStatusServer(cfg) {
  if (!cfg.statusPort) return null;
  const server = http.createServer(async (req, res) => {
    // Phase 36: loopback bind alone does not stop a web page the user
    // visits from reaching this UI (CSRF POST /api/scan, DNS-rebinding
    // read of /api/status). Require a loopback Host (rebinding sends
    // the attacker's hostname), refuse any cross-origin Origin, and
    // require a custom header for the scan action -- a cross-origin
    // simple request cannot set it, and the preflight gets no CORS
    // grant. Tray/menu-bar clients and the status page send it.
    const host = String(req.headers.host || '').toLowerCase();
    const loopbackHost = host === `127.0.0.1:${cfg.statusPort}` ||
      host === `localhost:${cfg.statusPort}` ||
      host === `[::1]:${cfg.statusPort}` ||
      host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
    const origin = String(req.headers.origin || '');
    const originOk = !origin ||
      origin === `http://127.0.0.1:${cfg.statusPort}` ||
      origin === `http://localhost:${cfg.statusPort}`;
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', 'no-store');
    if (!loopbackHost || !originOk) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'forbidden: loopback status UI only' }));
    }
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    if (url.pathname === '/api/status' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify(desktopStatus(cfg), null, 2));
    }
    if ((url.pathname === '/api/scan' || url.pathname === '/api/scan/cancel' ||
         url.pathname === '/api/quarantine/restore' ||
         url.pathname === '/api/quarantine/delete') && req.method === 'POST') {
      if (req.headers['x-eyeofhorus-status'] !== '1') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'forbidden: missing X-Eyeofhorus-Status header' }));
      }
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 4096) { res.writeHead(413); return res.end('too large'); }
      }
      let patch = {};
      try { patch = body ? JSON.parse(body) : {}; } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'invalid JSON' }));
      }
      // Phase 59: cancel the running Sentinel scan (cooperative;
      // frees the single-flight slot when the scan loop observes it).
      if (url.pathname === '/api/scan/cancel') {
        if (!sentinelScan.running) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: true, cancelling: false,
            error: 'no scan is running' }));
        }
        sentinelScan.cancelRequested = true;
        res.writeHead(202, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ ok: true, cancelling: true }));
      }
      // Phase 58: quarantine restore/delete from Sentinel (same vault
      // the console commands use; restore refuses to overwrite).
      // Phase 59: each successful action is audited to the console.
      if (url.pathname !== '/api/scan') {
        try {
          const id = String(patch.id || '');
          if (!id) throw new Error('id is required');
          const action = url.pathname.endsWith('/restore') ? 'restore' : 'delete';
          const r = action === 'restore'
            ? quarantineRestore(cfg, id) : quarantineDelete(cfg, id);
          if (cfg.agentId && cfg.key)
            api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
              { kind: 'quarantine', quarantine: { action, id,
                originalPath: r.restored || r.deleted || null,
                at: new Date().toISOString(), source: 'sentinel' } })
              .catch(() => {});
          res.writeHead(200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: true, ...r }));
        } catch (e) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: false, error: String(e?.message || e) }));
        }
      }
      // Phase 58: scan a chosen file/folder, single-flight.
      let roots = cfg.scanPaths;
      if (patch.path !== undefined) {
        if (typeof patch.path !== 'string' || !patch.path.trim() || patch.path.length > 1024) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: 'path must be a non-empty string' }));
        }
        const target = path.resolve(patch.path.trim());
        if (!fs.existsSync(target)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ error: `path not found: ${target}` }));
        }
        roots = [target];
      }
      if (sentinelScan.running) {
        res.writeHead(202, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ started: false, alreadyRunning: true }));
      }
      sentinelScan.running = true; sentinelScan.result = null;
      sentinelScan.cancelRequested = false;
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ started: true, roots }));
      scanPaths(cfg, roots, { shouldCancel: () => sentinelScan.cancelRequested })
        .then((r) => {
          sentinelScan.result = { ok: true, cancelled: !!r.cancelled,
            at: new Date().toISOString(),
            filesScanned: r.filesScanned, detections: r.detections?.length ?? 0 };
          return api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
            { kind: 'scan', scan: r }).catch(() => {});
        })
        .catch((e) => {
          sentinelScan.result = { ok: false, at: new Date().toISOString(), error: String(e?.message || e) };
          log(`status-ui scan failed: ${e.message}`);
        })
        .finally(() => { sentinelScan.running = false; sentinelScan.cancelRequested = false; });
      return;
    }
    if ((url.pathname === '/api/settings' || url.pathname === '/api/signatures/update') &&
        req.method === 'POST') {
      if (req.headers['x-eyeofhorus-status'] !== '1') {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'forbidden: missing X-Eyeofhorus-Status header' }));
      }
      if (url.pathname === '/api/signatures/update') {
        if (sentinelSigUpdate.running) {
          res.writeHead(202, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ started: false, alreadyRunning: true }));
        }
        sentinelSigUpdate.running = true;
        sentinelSigUpdate.result = null;
        res.writeHead(202, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ started: true }));
        updateSignatures(cfg)
          .then((r) => { sentinelSigUpdate.result = { ok: true, at: new Date().toISOString(), detail: r }; })
          .catch((e) => { sentinelSigUpdate.result = { ok: false, at: new Date().toISOString(), error: String(e?.message || e) }; })
          .finally(() => { sentinelSigUpdate.running = false; });
        return;
      }
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 4096) { res.writeHead(413); return res.end('too large'); }
      }
      let patch;
      try { patch = JSON.parse(body || '{}'); } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'invalid JSON' }));
      }
      const applied = await applySentinelSettings(cfg, patch);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ applied, settings: cfg.sentinel }));
    }
    if (url.pathname === '/logo.png' && req.method === 'GET') {
      // Real Horus logo asset shipped beside the agent (never redrawn).
      for (const cand of [path.join(path.dirname(SELF), 'icons', 'eyeofhorus-64.png'),
        path.join(path.dirname(SELF), 'packaging', 'icons', 'eyeofhorus-64.png')]) {
        try {
          const img = fs.readFileSync(cand);
          res.writeHead(200, { 'Content-Type': 'image/png' });
          return res.end(img);
        } catch { /* next candidate */ }
      }
      res.writeHead(404); return res.end('logo not found');
    }
    if (url.pathname === '/' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'" });
      return res.end(sentinelPageHtml());
    }
    res.writeHead(404); res.end('not found');
  });
  server.headersTimeout = 10000;
  server.requestTimeout = 30000;
  server.keepAliveTimeout = 5000;
  server.timeout = 30000;
  server.maxHeadersCount = 50;
  server.maxConnections = 32;
  // Node parser timeouts do not cut a byte-drip (see console
  // hardening); enforce a real 10 s header deadline per socket.
  server.on('connection', (socket) => {
    const t = setTimeout(() => socket.destroy(), 10000);
    t.unref?.();
    socket.__eohDeadline = t;
    socket.on('close', () => clearTimeout(t));
  });
  server.on('request', (req, res) => {
    clearTimeout(req.socket.__eohDeadline);
    res.on('finish', () => {
      if (!req.socket.destroyed) {
        const t = setTimeout(() => req.socket.destroy(), 10000);
        t.unref?.(); req.socket.__eohDeadline = t;
      }
    });
  });
  server.on('error', (e) => log(`status UI not started: ${e.message}`));
  server.listen(cfg.statusPort, '127.0.0.1', () => log(`status UI on http://127.0.0.1:${cfg.statusPort}`));
  return server;
}

// ---------------------------------------------------------------------------
// Daemon + CLI
// ---------------------------------------------------------------------------
async function acquireDaemonLock(cfg) {
  // Single-instance guard: systemd Restart=always and the watchdog can
  // both try to resurrect the daemon; only one may run. An authorized
  // update restart spawns the new daemon before the old exits, so wait
  // briefly for the old pid to die in that case.
  const lockPath = stateFile(cfg, 'daemon.lock');
  for (let attempt = 0; attempt < 20; attempt++) {
    const prev = readJson(lockPath, null);
    const prevPid = Number(prev?.pid);
    if (!prevPid || prevPid === process.pid) break;
    let alive = false;
    try { process.kill(prevPid, 0); alive = pidIsAgent(prevPid, 'run') !== false; } catch { alive = false; }
    if (!alive) break;
    if (!authorizedShutdownFresh(cfg, Date.now() - 60000)) {
      log(`another agent daemon is already running (pid ${prevPid}); exiting`);
      process.exit(0);
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  try { writeJson(lockPath, { pid: process.pid, at: new Date().toISOString() }); } catch { /* best effort */ }
}
// Phase 55: console deleted this device (410 Gone). Stop, write the
// authorized-shutdown marker, self-uninstall service + files, exit.
// Never re-enroll: deletion is an admin decision, not a key rotation.
function isRemovedError(e) { return /HTTP 410/.test(String(e?.message || e)); }
function handleConsoleRemoval(cfg) {
  log('console removed this device (410 Gone); self-uninstalling, not re-enrolling');
  try {
    writeJson(stateFile(cfg, 'authorized-shutdown.json'),
      { at: new Date().toISOString(), reason: 'console delete (410)' });
  } catch { /* state dir may be gone */ }
  spawnUninstallHelper(cfg);
  setTimeout(() => process.exit(0), 500);
}
async function runDaemon(cfg) {
  cfg._daemon = true;
  fs.mkdirSync(cfg.stateDir, { recursive: true });
  // Health gate first: an unconfirmed build that keeps dying before
  // enroll+heartbeat auto-rolls-back instead of crash-looping forever.
  if (updateBootGate(cfg)) return;
  await acquireDaemonLock(cfg);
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
  // Horus Sentinel status UI starts before enrollment so the desktop
  // app shows the honest not-enrolled/offline-console state instead
  // of a dead loopback port while enrollment retries.
  startStatusServer(cfg);
  for (;;) {
    try { await enroll(cfg); break; }
    catch (e) {
      if (isRemovedError(e)) { handleConsoleRemoval(cfg); return; }
      log(`enroll failed (${e.message}); retrying in 30s`);
      await new Promise((r) => setTimeout(r, 30000));
    }
  }
  markUpdateBootHealthy(cfg);
  writeWatchdogHeartbeat(cfg);
  // Independent heartbeat timer: a long scan/command must not look like
  // a hung daemon to the watchdog; only a blocked event loop starves it.
  const hbTimer = setInterval(() => writeWatchdogHeartbeat(cfg), 15000);
  hbTimer.unref?.();
  spawnWatchdog(cfg);
  ensureRealtimeMonitor(cfg);
  await heartbeat(cfg).catch((e) => log(`heartbeat failed: ${e.message}`));
  // Initial signature update + inventory in the background.
  updateSignatures(cfg)
    .then((r) => {
      log(`signature update: clamav=${r.clamav?.ok} hashIoc=${r.hashIoc?.ok} yara=${r.yara?.ok}`);
      const sig = signatureStatus(cfg);
      if (sig.stale)
        log(`AV protection DEGRADED: clamav installed=${sig.clamav.installed} ` +
          `db=${sig.clamav.dbUpdatedAt || 'none'} yara installed=${sig.yara.installed} ` +
          `rules=${sig.yara.updatedAt || 'none'}; console reports this state, ` +
          'scheduled signature updates keep retrying');
    })
    .catch((e) => log(`signature update failed: ${e.message}`))
    .finally(() => heartbeat(cfg).catch(() => {}));
  collectInventory()
    .then((inventory) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/inventory`, { inventory }))
    .catch((e) => log(`inventory ship failed: ${e.message}`));

  syncDnsBlocklist(cfg).catch((e) => log(`DNS blocklist sync failed: ${e.message}`));
  flushDnsEvents(cfg).catch(() => {});
  let lastHeartbeat = Date.now(), lastInventory = Date.now(), lastCanaryCheck = 0, lastUpdateCheck = Date.now();
  let lastDnsSync = Date.now();
  let lastFimCheck = 0, lastPersistence = 0;
  let lastPrevention = 0, lastPreventionPolicy = 0, lastPreventionPosture = 0;
  syncPreventionPolicy(cfg)
    .then(() => ensureRealtimeMonitor(cfg))
    .catch((e) => log(`prevention policy sync failed: ${e.message}`));
  // FIM baseline on first run (silent), then periodic checks; persistence
  // inventory at startup so footholds appear without waiting for a command.
  fimCheck(cfg, { report: true })
    .then((r) => log(`FIM initial: ${r.filesChecked ?? r.baselined ?? 0} file(s), ${r.events?.length || 0} event(s)`))
    .catch((e) => log(`FIM initial failed: ${e.message}`));
  flushFimQueue(cfg).catch(() => {});
  collectPersistence(cfg)
    .then((r) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
      { kind: 'persistence', persistence: r }))
    .then(() => log('persistence inventory shipped'))
    .catch((e) => log(`persistence inventory failed: ${e.message}`));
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
      if (isRemovedError(e)) { handleConsoleRemoval(cfg); return; }
      if (/HTTP 404|HTTP 401/.test(e.message)) {
        // Key rotated (no tombstone): try one re-enroll.
        try { await enroll(cfg); }
        catch (e2) {
          if (isRemovedError(e2)) { handleConsoleRemoval(cfg); return; }
          log(`re-enroll failed: ${e2.message}`);
        }
      }
    }
    const now = Date.now();
    writeWatchdogHeartbeat(cfg);
    if (now - lastCanaryCheck >= 10000) {
      lastCanaryCheck = now;
      canaryCheck(cfg, true).catch((e) => log(`canary check failed: ${e.message}`));
    }
    {
      const prevPolicy = preventionPolicy(cfg);
      if (prevPolicy.enabled && now - lastPrevention >= prevPolicy.pollSec * 1000) {
        lastPrevention = now;
        const wantPosture = now - lastPreventionPosture > 3600000;
        if (wantPosture) lastPreventionPosture = now;
        preventionScan(cfg, { posture: wantPosture })
          .then((r) => { if (r.events?.length) log(`prevention: ${r.events.length} behavioral event(s) reported`); })
          .catch((e) => log(`prevention scan failed: ${e.message}`));
      }
      if (now - lastPreventionPolicy >= 60000) {
        lastPreventionPolicy = now;
        syncPreventionPolicy(cfg).catch(() => {});
      }
    }
    if (now - lastHeartbeat >= cfg.heartbeatSec * 1000) {
      lastHeartbeat = now;
      await heartbeat(cfg).catch((e) => {
        if (isRemovedError(e)) { handleConsoleRemoval(cfg); return; }
        log(`heartbeat failed: ${e.message}`);
      });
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
    if (cfg.fimIntervalSec > 0 && now - lastFimCheck >= cfg.fimIntervalSec * 1000) {
      lastFimCheck = now;
      fimCheck(cfg, { report: true })
        .then((r) => { if (r.events?.length) log(`FIM: ${r.events.length} change event(s) shipped`); })
        .catch((e) => log(`FIM check failed: ${e.message}`));
      flushFimQueue(cfg).catch(() => {});
    }
    if (cfg.persistenceIntervalHours > 0 && now - lastPersistence >= cfg.persistenceIntervalHours * 3600 * 1000) {
      lastPersistence = now;
      collectPersistence(cfg)
        .then((r) => api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
          { kind: 'persistence', persistence: r }))
        .catch((e) => log(`persistence inventory failed: ${e.message}`));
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
    case 'fim-baseline': {
      console.log(JSON.stringify(await fimBaseline(cfg, args._.slice(1).length ? args._.slice(1) : undefined), null, 2));
      return;
    }
    case 'fim-check': {
      const result = await fimCheck(cfg, { report: true });
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.events.length ? 1 : 0);
      return;
    }
    case 'fim-status':
      console.log(JSON.stringify(fimStatus(cfg), null, 2));
      return;
    case 'persistence': {
      const result = await collectPersistence(cfg);
      console.log(JSON.stringify(result, null, 2));
      if (cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/telemetry`,
          { kind: 'persistence', persistence: result }).catch(() => {});
      return;
    }
    case 'live-query': {
      console.log(JSON.stringify(await liveQuery(args._.slice(1).join(' '), cfg), null, 2));
      return;
    }
    case 'prevention-scan': {
      const result = await preventionScan(cfg, { includeExisting: !!args['include-existing'], report: true });
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.events.length ? 1 : 0);
      return;
    }
    case 'prevention-posture': {
      console.log(JSON.stringify(await exploitPosture(), null, 2));
      return;
    }
    case 'prevention-action': {
      const action = await preventionAction(cfg, {
        pid: Number(args.pid), action: args.action || 'kill-tree',
        dryRun: !args.live, by: 'cli',
        reason: args.reason || 'agent CLI prevention action',
      });
      console.log(JSON.stringify({ action }, null, 2));
      process.exit(action.verified === false ? 1 : 0);
      return;
    }
    case 'deep-scan': {
      if (!args._[1]) { console.error('deep-scan requires a file path'); process.exit(2); }
      const deep = await deepScanFile(cfg, args._[1]);
      console.log(JSON.stringify(deep, null, 2));
      process.exit(deep.score >= 5 ? 1 : 0);
      return;
    }
    case 'script-log-scan': {
      const result = await scriptLogScan(cfg,
        { includeExisting: !!args['include-existing'], force: true });
      console.log(JSON.stringify(result, null, 2));
      if (result.events.length && cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
          { events: result.events }).catch(() => {});
      process.exit(result.events.length ? 1 : 0);
      return;
    }
    case 'removable-scan': {
      const result = await removableScan(cfg, { force: true,
        includeExisting: !!args['include-existing'],
        mountsPath: args['mounts-file'] || undefined,
        sysBlockPath: args['sys-block'] || undefined });
      console.log(JSON.stringify(result, null, 2));
      if (result.events.length && cfg.agentId && cfg.key)
        await api(cfg, 'POST', `/api/agents/${encodeURIComponent(cfg.agentId)}/prevention-event`,
          { events: result.events }).catch(() => {});
      process.exit(result.events.length ? 1 : 0);
      return;
    }
    case 'realtime-watch': {
      const dirs = args._.slice(1);
      const status = ensureRealtimeMonitor(cfg, dirs.length ? { dirs } : {});
      const seconds = Math.min(3600, Math.max(1, Number(args.seconds || 10)));
      await new Promise((r) => setTimeout(r, seconds * 1000));
      await flushRealtimeQueue(cfg).catch(() => {});
      console.log(JSON.stringify({ status, realtime: realtimeStatus(cfg),
        events: realtime.queue }, null, 2));
      stopRealtimeMonitor();
      return;
    }
    case 'watchdog': return runWatchdog(cfg, args);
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
      console.error('Refused: the Cyverax Horus Shield agent is tamper-locked. Stop/uninstall it from the web console, or use a console-issued unlock token. This attempt was reported.');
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
      console.error(`unknown command: ${command} (run|enroll|status|scan|sca|fim-baseline|fim-check|fim-status|persistence|live-query|prevention-scan|prevention-posture|prevention-action|deep-scan|script-log-scan|removable-scan|realtime-watch|dns-block|dns-unblock|dns-status|update-signatures|check-update|rollback-update|uninstall|stop)`);
      process.exit(2);
  }
}
if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  main().catch((e) => { console.error(`eyeofhorus-agent: ${e.message}`); process.exit(1); });
}

// Exported for the phase-18 golden/benchmark harnesses so they compare
// the native sidecar against the real JS implementations, not copies.
export const __test = { neuralFileFeatures, hashFile, walkFiles, deepScanFile, scanPaths, nativeScanBin,
  nativeHashFiles, hashFilesWithEngine, fimBaseline, fimCheck, fimStatus,
  canaryDeploy, canaryCheck, snapshotCreate, rollbackRestore };

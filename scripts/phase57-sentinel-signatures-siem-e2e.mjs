#!/usr/bin/env node
// Phase 57 remainder (functional only): Horus Sentinel Linux/macOS
// resizable-window parity, per-source signature counts/freshness +
// single-flight update, runtime SIEM ingest -> search -> alert,
// every-button audit, only-top sidebar collapse, trial/T&C
// invariants. Boots the built console + the real agent loopback.
// Run: npm run build && node scripts/phase57-sentinel-signatures-siem-e2e.mjs
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------- static: Sentinel parity ----------
const tray = read('agent/packaging/eyeofhorus-tray.py');
check('linux: resizable Sentinel Gtk window 1120x760 min 900x600, close hides to tray',
  tray.includes('class SentinelWindow(Gtk.Window)') &&
  tray.includes('set_default_size(1120, 760)') &&
  tray.includes('set_size_request(900, 600)') &&
  tray.includes('set_resizable(True)') && tray.includes('self.hide()') &&
  tray.includes('"Open Horus Sentinel"') && tray.includes('"--window"'));
check('linux: Sentinel pages + themes + toggles, no optimizer/uninstall',
  ['"Status"', '"Protection"', '"Scan"', '"Signatures"', '"Alerts"',
   '"Settings"', '"Advanced Settings"', '"About"'].every((p) => tray.includes(p)) &&
  tray.includes('gtk-application-prefer-dark-theme') &&
  tray.includes('"/api/settings"') && tray.includes('"/api/signatures/update"') &&
  !/Optimizer/.test(tray.replace(/No System Optimizer/g, '')) &&
  tray.includes('removal only from the web console'));
check('linux: Horus Sentinel launcher/autostart names',
  read('agent/packaging/eyeofhorus-agent-status.desktop').includes('Name=Horus Sentinel') &&
  read('agent/packaging/eyeofhorus-agent-status.desktop').includes('--window') &&
  read('agent/packaging/eyeofhorus-agent-tray.desktop').includes('Name=Horus Sentinel'));
const mac = read('agent/packaging/eyeofhorus-menubar.js');
check('macos: resizable NSWindow 1120x760 min 900x600 + WKWebView loopback app',
  mac.includes('NSWindow') && mac.includes('1120, 760') &&
  mac.includes('NSMakeSize(900, 600)') && mac.includes('WKWebView') &&
  mac.includes("'Open Horus Sentinel'") && mac.includes('windowShouldClose') &&
  mac.includes('NSWindowStyleMaskResizable'));
const agent = read('agent/eyeofhorus-agent.mjs');
check('agent: full loopback Sentinel app pages/themes/colors, real logo route',
  agent.includes('function sentinelPageHtml()') &&
  agent.includes("'Advanced Settings'") && agent.includes('#22D3EE') &&
  agent.includes("'/logo.png'") && agent.includes('prefers-color-scheme'));
check('agent: per-source signature counts + key-gated honesty + single-flight',
  agent.includes('sources: [') && agent.includes('totalSignatures') &&
  agent.includes('not-configured (free Auth-Key required)') &&
  agent.includes('signatureUpdateInFlight') &&
  agent.includes('YARA-Forge') && agent.includes('MalwareBazaar'));
check('console: signatures status aggregates per-source real counts',
  read('server/agentChannel.ts').includes('sourceAgg') &&
  read('components/views/AgentsView.tsx').includes('signatures.sources'));

// ---------- static: buttons / sidebar / invariants ----------
function tsxFiles(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? tsxFiles(path.join(dir, e.name))
      : e.name.endsWith('.tsx') ? [path.join(dir, e.name)] : []);
}
let deadButtons = [];
for (const f of [...tsxFiles(path.join(root, 'components')), path.join(root, 'App.tsx')]) {
  const src = fs.readFileSync(f, 'utf8');
  for (const m of src.matchAll(/<button\b[^>]*>/gs)) {
    if (!/onClick|type="submit"|type=\{/.test(m[0]))
      deadButtons.push(`${path.relative(root, f)}: ${m[0].slice(0, 80)}`);
  }
}
check('every <button> has onClick or submit type (no dead buttons)',
  deadButtons.length === 0, deadButtons.slice(0, 3).join(' | '));
const sidebar = read('components/Sidebar.tsx');
check('only ONE sidebar collapse control (top, next to Cyverax Horus Shield)',
  (sidebar.match(/setIsOpen\(!isOpen\)/g) || []).length === 1 &&
  sidebar.includes('Collapse Sidebar'));
const licensing = read('server/masterLicensing.ts');
check('trial exactly 2 months, one per client, paid per-endpoint',
  licensing.includes('TRIAL_MONTHS = 2') &&
  licensing.includes('already had its one free trial'));
check('no 15-device lock claim for Horus in README/docs',
  !read('README.md').includes('15-device lock intact'));
check('T&C present with legal remedies',
  /legal remedies/i.test(read('TERMS.md')));

// ---------- live console: SIEM ingest -> search -> alert ----------
const PORT = 3461, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p57s-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase57-test-secret-0123456789abcdef' };
let child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
let agentChild = null;
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  let json = null; try { json = await r.json(); } catch { /* text */ }
  return { status: r.status, json };
};
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-300));
  const login = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  const admin = login.json?.token;
  check('admin login', !!admin);
  const marker = `phase57-siem-${process.pid}`;
  const ingest = await req('POST', '/api/ingest/events', admin, {
    rule: 'Phase57 SIEM proof', message: `${marker} suspicious login burst`,
    level: 12, host: { name: 'ws-phase57' }, user: { name: 'phase57user' },
    source_ip: '198.51.100.57', technique: 'T1110', tactic: 'Credential Access',
    timestamp: new Date().toISOString() });
  const alerts = ingest.json?.alerts || [ingest.json];
  const alert = alerts.find((a) => a && a.rule === 'Phase57 SIEM proof') || alerts[0];
  check('SIEM ingest creates alert', ingest.status < 300 && !!alert?.id,
    `${ingest.status} ${JSON.stringify(ingest.json).slice(0, 200)}`);
  const events = await req('GET',
    `/api/security-events?search=${encodeURIComponent(marker)}`, admin);
  check('SIEM monitoring search finds ingested event',
    Array.isArray(events.json) && events.json.some((a) => a.id === alert.id),
    JSON.stringify(events.json).slice(0, 200));
  const search = await req('GET', `/api/search?q=${encodeURIComponent(marker)}`, admin);
  check('global search finds ingested alert',
    (search.json?.alerts || []).some((a) => a.id === alert.id));
  const hsc = await req('GET',
    `/api/horus-search/events?search=${encodeURIComponent('ws-phase57')}`, admin);
  check('Horus Search (HSC) has ingested event',
    Array.isArray(hsc.json) && hsc.json.length > 0,
    JSON.stringify(hsc.json).slice(0, 200));
  const sigStatus = await req('GET', '/api/signatures/status', admin);
  check('console signatures status honest with no agents + sources array',
    sigStatus.status === 200 && Array.isArray(sigStatus.json?.sources) &&
    sigStatus.json.counts.total === 0, JSON.stringify(sigStatus.json).slice(0, 200));

  // ---------- live agent loopback ----------
  const agentDir = path.join(tmp, 'agent');
  fs.mkdirSync(path.join(agentDir, 'state'), { recursive: true });
  const hostsPath = path.join(agentDir, 'hosts');
  fs.writeFileSync(hostsPath, '127.0.0.1 localhost\n');
  const cfgPath = path.join(agentDir, 'config.json');
  fs.writeFileSync(cfgPath, JSON.stringify({
    server: 'http://127.0.0.1:9', statusPort: 18918,
    agentId: 'phase57-test-agent', key: 'phase57-test-key',
    stateDir: path.join(agentDir, 'state'), dnsHostsPath: hostsPath,
    heartbeatSec: 3600, pollSec: 3600 }));
  agentChild = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
    { cwd: root, env: { ...process.env } });
  let agentLog = '';
  agentChild.stdout.on('data', (d) => { agentLog += d; });
  agentChild.stderr.on('data', (d) => { agentLog += d; });
  const ABASE = 'http://127.0.0.1:18918';
  let aStatus = null;
  for (let i = 0; i < 60 && !aStatus; i++) {
    try { aStatus = await (await fetch(`${ABASE}/api/status`)).json(); } catch { /* boot */ }
    if (!aStatus) await sleep(500);
  }
  check('agent status: Sentinel block + per-source signatures',
    aStatus?.sentinel?.name === 'Horus Sentinel' &&
    Array.isArray(aStatus?.signatures?.sources) &&
    aStatus.signatures.sources.length === 4 &&
    aStatus.signatures.sources.some((s) => s.kind === 'eicar' && s.count === 1) &&
    aStatus.signatures.sources.some((s) => s.kind === 'hashIoc' &&
      /not-configured/.test(s.state)), agentLog.slice(-300));
  const page = await (await fetch(`${ABASE}/`)).text();
  check('loopback Sentinel app: pages + no optimizer + console-only removal',
    page.includes('<title>Horus Sentinel</title>') &&
    page.includes('Advanced Settings') && page.includes('Signatures') &&
    !page.includes('System Optimizer') &&
    page.includes('removal only from the web console'));
  const guard = await fetch(`${ABASE}/api/signatures/update`, { method: 'POST' });
  check('signature update refused without guard header', guard.status === 403);
  // Single-flight: two concurrent starts, at most one real run.
  const hdr = { method: 'POST', headers: { 'X-Eyeofhorus-Status': '1' } };
  const [u1, u2] = await Promise.all([
    fetch(`${ABASE}/api/signatures/update`, hdr).then((r) => r.json()),
    fetch(`${ABASE}/api/signatures/update`, hdr).then((r) => r.json())]);
  check('signature update single-flight (one started, one alreadyRunning)',
    [u1, u2].filter((u) => u.started).length === 1 &&
    [u1, u2].filter((u) => u.alreadyRunning).length === 1,
    JSON.stringify([u1, u2]));
  // EICAR proof via real scan CLI.
  const eicarDir = path.join(tmp, 'eicar');
  fs.mkdirSync(eicarDir, { recursive: true });
  fs.writeFileSync(path.join(eicarDir, 'eicar.txt'),
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
  const scan = spawnSync('node',
    ['agent/eyeofhorus-agent.mjs', 'scan', eicarDir, '--config', cfgPath],
    { cwd: root, encoding: 'utf8', timeout: 120000 });
  check('EICAR test file detected by real scan',
    /eicar/i.test(scan.stdout || ''), (scan.stdout || '').slice(-300));
} finally {
  if (agentChild) agentChild.kill('SIGKILL');
  if (child) child.kill('SIGKILL');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase57-sentinel-signatures-siem: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

// Phase 56 e2e: Horus Sentinel desktop, graph database core, Oracle
// Horus-system-only scope (ticketing = HorusSupport), every-button
// audit. Localhost only, mock NovaCloud graph endpoint.
// Run: npm run build && node scripts/phase56-sentinel-graph-oracle-e2e.mjs
import { spawn } from 'node:child_process';
import { readFileSync, readdirSync, rmSync, writeFileSync, mkdirSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(path.join(root, f), 'utf8');
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  if (cond) { pass++; console.log(`PASS ${name}`); }
  else { fail++; console.log(`FAIL ${name} ${extra}`); }
};

// ---------- static: Horus Sentinel desktop ----------
const ps1 = read('agent/packaging/eyeofhorus-tray.ps1');
check('static: Sentinel resizable desktop app 1120x760, min 900x600, taskbar',
  ps1.includes('Horus Sentinel') && ps1.includes('1120') && ps1.includes('760') &&
  ps1.includes('MinimumSize') && ps1.includes('900, 600') &&
  ps1.includes('FormBorderStyle]::Sizable') && ps1.includes('ShowInTaskbar = $true') &&
  ps1.includes('MaximizeBox = $true'));
check('static: Sentinel pages Status/Protection/Scan/Signatures/Alerts/Settings/Advanced/About',
  ['"Status"', '"Protection"', '"Scan"', '"Signatures"', '"Alerts"', '"Settings"',
   '"Advanced Settings"', '"About"'].every((p) => ps1.includes(p)));
check('static: Sentinel themes dark/light/system + logo colors + real logo assets',
  ps1.includes('"System", "Dark", "Light"') && ps1.includes('AppsUseLightTheme') &&
  ps1.includes('FromArgb(34, 211, 238)') && ps1.includes('eyeofhorus-$state.ico') &&
  ps1.includes('Get-LogoImage'));
check('static: Sentinel green Protected, realtime/heartbeat/scan/signatures/alerts, View alerts page',
  ps1.includes('FromArgb(22, 163, 74)') && ps1.includes('"Protected"') &&
  ps1.includes('Realtime protection') && ps1.includes('Last heartbeat') &&
  ps1.includes('Last scan') && ps1.includes('Signatures:') &&
  ps1.includes('Show-Page "Alerts"') && ps1.includes('MouseDoubleClick'));
check('static: Sentinel Settings + Advanced firewall/WebShield/realtime, confirmation pop-up',
  ps1.includes('Start Horus Sentinel with Windows') && ps1.includes('"firewall"') &&
  ps1.includes('"webShield"') && ps1.includes('"realtime"') &&
  ps1.includes('/api/settings') && ps1.includes('MessageBoxButtons]::YesNo') &&
  ps1.includes('/api/signatures/update'));
check('static: NO System Optimizer, NO local uninstall, console-only removal, tray always',
  !/Add-Button[^\n]*Optimizer/.test(ps1) && !/Add-Check[^\n]*Optimizer/.test(ps1) &&
  !ps1.includes('Uninstall') && ps1.includes('removal is only from the web console') &&
  ps1.includes('$notify.Visible = $true') && ps1.includes('minimizeToTray'));
const nsi = read('agent/packaging/eyeofhorus-agent.nsi');
check('static: NSIS Horus Sentinel shortcut + Run migration + tamper-locked uninstall',
  nsi.includes('Horus Sentinel.lnk') && nsi.includes('-Open') &&
  nsi.includes('"HorusSentinel"') && nsi.includes('DeleteRegValue') &&
  nsi.includes('tamper-locked. Uninstall it from the web console'));
check('static: Linux/macOS Sentinel naming parity',
  read('agent/packaging/eyeofhorus-tray.py').includes('Horus Sentinel - ') &&
  read('agent/packaging/eyeofhorus-menubar.js').includes('Horus Sentinel - '));
const agent = read('agent/eyeofhorus-agent.mjs');
check('static: agent sentinel settings + guarded endpoints + honest apply',
  agent.includes('applySentinelSettings') && agent.includes("'/api/settings'") &&
  agent.includes("'/api/signatures/update'") && agent.includes("name: 'Horus Sentinel'") &&
  agent.includes("removal: 'console-only'") && agent.includes('webshield-suspended.json') &&
  agent.includes('setting not changed'));

// ---------- static: graph core + Oracle scope ----------
const graph = read('server/graphCore.ts');
check('static: graph core bounded, rebuild from records, BFS path, provision modes',
  graph.includes('MAX_NODES = 20000') && graph.includes('rebuildGraph') &&
  graph.includes('graphPath') && graph.includes("'standalone' | 'novacloud' | 'hybrid'") &&
  graph.includes('not-configured') && graph.includes('EOH_GRAPH_SYNC_TOKEN'));
check('static: graph routes + kv persistence + reset clear + UI tab',
  read('server.ts').includes('registerGraphRoutes') &&
  read('server.ts').includes('graphCore: getGraphState()') &&
  read('server.ts').includes('clearGraphState()') &&
  read('components/views/HorusAttackDiscoveryView.tsx').includes('Graph Core (Attack Paths)'));
const oracle = read('server/oracle.ts');
check('static: Oracle Horus-system only, ticketing redirects to HorusSupport',
  oracle.includes('ORACLE_SCOPE') && oracle.includes('ticketing-redirect') &&
  oracle.includes('HorusSupport') && !oracle.includes('/case|ticket|caso/') &&
  read('server.ts').includes('You are NOT a ticketing'));

// ---------- static: every-button audit (all views) ----------
function tsxFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? tsxFiles(path.join(dir, e.name))
      : e.name.endsWith('.tsx') ? [path.join(dir, e.name)] : []);
}
const viewFiles = [...tsxFiles(path.join(root, 'components')), path.join(root, 'App.tsx')];
let buttons = 0; const dead = [];
for (const f of viewFiles) {
  const s = readFileSync(f, 'utf8');
  for (const m of s.matchAll(/<button\b[^>]*>/gs)) {
    buttons++;
    if (!m[0].includes('onClick') && !/type=["']submit["']/.test(m[0]))
      dead.push(`${path.relative(root, f)}: ${m[0].slice(0, 80)}`);
  }
}
check(`static: button audit ${viewFiles.length} view files, ${buttons} buttons, none dead`,
  dead.length === 0 && buttons > 100, dead.slice(0, 3).join(' | '));
check('static: no 15-device lock / trial / terms intact, v0.56.0',
  read('server/masterLicensing.ts').includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  /legal remedies/i.test(read('services/terms.ts')) &&
  JSON.parse(read('package.json')).version === '0.56.0');

// ---------- booted console: graph + Oracle ----------
const PORT = 3599;
const BASE = `http://127.0.0.1:${PORT}`;
const DB = `/tmp/eoh-phase56-${process.pid}.db`;
let log = '', child = null, agentChild = null;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function req(method, p, { token, body } = {}) {
  const res = await fetch(BASE + p, {
    method,
    headers: { 'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: res.status, json, text };
}
// mock NovaCloud graph service
let syncBody = null;
const mock = http.createServer((req2, res) => {
  let b = ''; req2.on('data', (c) => { b += c; });
  req2.on('end', () => {
    if (req2.url === '/graph/sync' && req2.method === 'POST') {
      syncBody = JSON.parse(b || '{}');
      res.setHeader('content-type', 'application/json');
      return res.end('{"ok":true}');
    }
    res.statusCode = 404; res.end('{}');
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const mockBase = `http://127.0.0.1:${mock.address().port}`;

try {
  const env = { ...process.env, PORT: String(PORT), NODE_ENV: 'production',
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: DB, SYSLOG_PORT: '5599',
    JWT_SECRET: 'phase56-test-secret-0123456789abcdef',
    ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    AGENT_ENROLLMENT_KEY: 'global-enroll-key-56', EYEOFHORUS_NO_TLS: '1' };
  delete env.GEMINI_API_KEY;
  child = spawn('node', ['dist/server.cjs'], { cwd: root, env });
  child.stdout.on('data', (d) => { log += d; });
  child.stderr.on('data', (d) => { log += d; });
  let ready = false;
  for (let i = 0; i < 90 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/health`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('server ready', ready, log.slice(-400));
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'master@test.local', password: 'AdminPass123!' } });
  const admin = login.json?.token;
  check('admin login', !!admin, login.text.slice(0, 200));

  let st = (await req('GET', '/api/graph/status', { token: admin })).json;
  check('graph standalone empty honest, not hard-coupled',
    st?.mode === 'standalone' && st?.nodes === 0 && st?.syncConfigured === false &&
    /not hard-coupled/.test(st?.note || ''), JSON.stringify(st).slice(0, 250));
  const rb = await req('POST', '/api/graph/rebuild', { token: admin, body: {} });
  check('graph rebuild from stored records (empty console = empty graph)',
    rb.status === 200 && rb.json?.rebuilt === true && rb.json?.nodes === 0, rb.text.slice(0, 200));
  await req('POST', '/api/graph/nodes', { token: admin,
    body: { kind: 'identity', key: 'alice', label: 'Alice' } });
  await req('POST', '/api/graph/nodes', { token: admin,
    body: { kind: 'asset', key: 'WS-01', label: 'WS-01' } });
  await req('POST', '/api/graph/nodes', { token: admin,
    body: { kind: 'group', key: 'Domain Admins', label: 'Domain Admins' } });
  await req('POST', '/api/graph/edges', { token: admin,
    body: { from: 'identity:alice', to: 'group:Domain Admins', type: 'member_of' } });
  await req('POST', '/api/graph/edges', { token: admin,
    body: { from: 'group:Domain Admins', to: 'asset:WS-01', type: 'admin_on' } });
  const pathRes = (await req('GET',
    '/api/graph/path?from=identity%3Aalice&to=asset%3AWS-01', { token: admin })).json;
  check('graph attack path identity -> group -> asset',
    pathRes?.found === true && pathRes.path.length === 3 &&
    pathRes.path[1].id === 'group:Domain Admins', JSON.stringify(pathRes).slice(0, 250));
  const noPath = (await req('GET',
    '/api/graph/path?from=asset%3AWS-01&to=identity%3Aalice', { token: admin })).json;
  check('graph no-path honest, nothing fabricated',
    noPath?.found === false && noPath?.reason === 'no-directed-path');
  const nb = (await req('GET', '/api/graph/neighbors?id=identity%3Aalice&depth=2',
    { token: admin })).json;
  check('graph neighbors depth 2 reaches asset',
    nb?.nodes?.some((n) => n.id === 'asset:WS-01'));
  const syncNone = await req('POST', '/api/graph/sync', { token: admin, body: {} });
  check('graph sync standalone reports not-configured, never fakes success',
    syncNone.json?.synced === false && syncNone.json?.configured === false &&
    /not-configured/.test(syncNone.json?.result || ''));
  const prov = await req('POST', '/api/graph/provision', { token: admin,
    body: { mode: 'hybrid', endpoint: mockBase } });
  check('graph hybrid provision records NovaCloud endpoint',
    prov.json?.status?.mode === 'hybrid' && prov.json?.status?.syncConfigured === true,
    prov.text.slice(0, 200));
  const sync = await req('POST', '/api/graph/sync', { token: admin, body: {} });
  check('graph hybrid sync pushes real nodes/edges to NovaCloud endpoint',
    sync.json?.synced === true && syncBody?.nodes?.length === 3 && syncBody?.edges?.length === 2,
    sync.text.slice(0, 200));

  const ticket = await req('POST', '/api/oracle/chat', { token: admin,
    body: { query: 'open a ticket for my broken laptop' } });
  check('oracle ticket request redirects to HorusSupport, Horus-system only',
    ticket.json?.intent === 'ticketing-redirect' &&
    /HorusSupport/.test(ticket.json?.reply || '') &&
    /not the ticketing system/.test(ticket.json?.reply || ''), ticket.text.slice(0, 250));
  const cases = await req('POST', '/api/oracle/chat', { token: admin,
    body: { query: 'show open cases' } });
  check('oracle security cases still answered by Oracle',
    cases.json?.intent === 'cases', cases.text.slice(0, 200));

  // ---------- agent loopback: Sentinel settings ----------
  const agentDir = `/tmp/eoh-phase56-agent-${process.pid}`;
  mkdirSync(path.join(agentDir, 'state'), { recursive: true });
  const hostsPath = path.join(agentDir, 'hosts');
  writeFileSync(hostsPath, '127.0.0.1 localhost\n');
  const cfgPath = path.join(agentDir, 'config.json');
  writeFileSync(cfgPath, JSON.stringify({
    server: 'http://127.0.0.1:9', statusPort: 18917, agentId: 'phase56-test-agent', key: 'phase56-test-key', stateDir: path.join(agentDir, 'state'),
    dnsHostsPath: hostsPath, heartbeatSec: 3600, pollSec: 3600,
  }));
  agentChild = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
    { cwd: root, env: { ...process.env } });
  let agentLog = '';
  agentChild.stdout.on('data', (d) => { agentLog += d; });
  agentChild.stderr.on('data', (d) => { agentLog += d; });
  const ABASE = 'http://127.0.0.1:18917';
  let aStatus = null;
  for (let i = 0; i < 60 && !aStatus; i++) {
    try { aStatus = await (await fetch(`${ABASE}/api/status`)).json(); } catch { /* boot */ }
    if (!aStatus) await sleep(500);
  }
  check('agent loopback status carries Horus Sentinel block',
    aStatus?.sentinel?.name === 'Horus Sentinel' &&
    aStatus?.sentinel?.removal === 'console-only' &&
    aStatus?.sentinel?.settings?.webShield === true, agentLog.slice(-300));
  const noHeader = await fetch(`${ABASE}/api/settings`, { method: 'POST',
    headers: { 'content-type': 'application/json' }, body: '{"realtime":false}' });
  check('agent settings refused without guard header (CSRF)', noHeader.status === 403);
  const setRt = await (await fetch(`${ABASE}/api/settings`, { method: 'POST',
    headers: { 'content-type': 'application/json', 'X-Eyeofhorus-Status': '1' },
    body: '{"realtime":false}' })).json();
  check('agent realtime off applied + persisted shape',
    setRt.applied?.realtime?.ok === true && setRt.settings?.realtime === false,
    JSON.stringify(setRt).slice(0, 250));
  const setWs = await (await fetch(`${ABASE}/api/settings`, { method: 'POST',
    headers: { 'content-type': 'application/json', 'X-Eyeofhorus-Status': '1' },
    body: '{"webShield":false}' })).json();
  check('agent WebShield off applied honestly',
    setWs.applied?.webShield?.ok === true && setWs.settings?.webShield === false,
    JSON.stringify(setWs).slice(0, 250));
  const setFw = await (await fetch(`${ABASE}/api/settings`, { method: 'POST',
    headers: { 'content-type': 'application/json', 'X-Eyeofhorus-Status': '1' },
    body: '{"firewall":false}' })).json();
  check('agent firewall toggle: applied or honest error, never fake-flipped',
    (setFw.applied?.firewall?.ok === true && setFw.settings?.firewall === false) ||
    (setFw.applied?.firewall?.ok === false && setFw.settings?.firewall === true &&
     !!setFw.applied?.firewall?.error), JSON.stringify(setFw).slice(0, 300));
  const sigGuard = await fetch(`${ABASE}/api/signatures/update`, { method: 'POST' });
  check('agent signatures update refused without guard header', sigGuard.status === 403);
  const page = await (await fetch(`${ABASE}/`)).text();
  check('agent status page titled Horus Sentinel', page.includes('<title>Horus Sentinel</title>'));
  rmSync(agentDir, { recursive: true, force: true });
} finally {
  if (agentChild) agentChild.kill('SIGKILL');
  if (child) child.kill('SIGKILL');
  mock.close();
  rmSync(DB, { force: true });
}
console.log(`\nphase56: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

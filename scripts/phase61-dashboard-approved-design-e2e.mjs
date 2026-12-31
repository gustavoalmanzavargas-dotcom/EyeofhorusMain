#!/usr/bin/env node
// Phase 61 (functional only): dashboard matches Gustavo's approved
// light SOC mock. Static: SOC Overview layout, compact KPI row,
// compact threat card, no HORUS COMMAND / giant No-data panels,
// slim 2FA banner, system-theme first run, complete sidebar, exact
// B+C logo, compact login, invariants. Live: console boots, login,
// /api/dashboard carries real severity/last24h/fleet stats, served
// bundle contains the new dashboard and not the old header.
// Run: npm run build && node scripts/phase61-dashboard-approved-design-e2e.mjs
import { spawn } from 'node:child_process';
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

const dash = read('components/views/DashboardView.tsx');
check('approved Dashboard layout (title Dashboard)',
  dash.includes("t('Dashboard')") && !dash.includes("t('SOC Overview')") && dash.includes("t('Create Incident')") &&
  dash.includes("label: 'Total Alerts'") && dash.includes("label: 'Critical Alerts'") &&
  dash.includes("label: 'Auth Failures'") && dash.includes("label: 'Endpoints Online'") &&
  dash.includes("t('Events Ingested')") && dash.includes("t('Alerts by Severity')") &&
  dash.includes("t('Recent Incidents')") && dash.includes("t('Top Attack Vectors')") &&
  dash.includes('<WorldAttackMap compact'));
check('old dashboard gone: no HORUS COMMAND, no giant No-data panels',
  !dash.includes('HORUS COMMAND') && !dash.includes('No data yet') &&
  !dash.includes('min-h-[400px]') && !dash.includes('h-[300px]'));
check('compact threat card, full map keeps controls',
  read('components/WorldAttackMap.tsx').includes('compact?: boolean') &&
  read('components/WorldAttackMap.tsx').includes("compact ? 'h-[196px]' : 'h-[440px]'") &&
  read('components/views/GlassViews.tsx').includes('WorldAttackMap'));
const sidebar = read('components/Sidebar.tsx');
const order = ['Dashboard', 'SOC', 'SIEM', 'Incidents', 'Cases', 'Hunt',
  'Automation', 'Exposure', 'Assets', 'Endpoints / Sentinel', 'Clients',
  'Intelligence', 'Threat Map', 'Compliance', 'Integrations', 'Oracle',
  'Reports', 'Billing', 'Users', 'Settings', 'Help'];
let last = -1, ordered = true;
for (const label of order) {
  const i = sidebar.indexOf(`text: '${label}'`);
  if (i <= last) ordered = false;
  last = i;
}
check('complete scrollable sidebar in mock order, logo once, one collapse control',
  ordered && sidebar.includes('overflow-y-auto') &&
  (sidebar.match(/HorusLogo/g) || []).length === 3 &&
  (sidebar.match(/Collapse Sidebar/g) || []).length === 2);
check('dark/light/system + system first run',
  read('components/Header.tsx').includes('eoh-segmented') &&
  read('App.tsx').includes("|| 'auto'") && read('index.css').includes('.dark body'));
check('slim one-line 2FA banner with My Account action',
  read('App.tsx').includes('rounded-full border border-amber-200') &&
  read('App.tsx').includes("t('Enroll an authenticator app in My Account')"));
check('exact locked B+C logo + compact login max 400px with margins',
  fs.existsSync(path.join(root, 'assets/eyeofhorus-logo.png.b64')) &&
  read('scripts/generate-icons.mjs').includes('LOCKED B+C') &&
  read('components/LoginView.tsx').includes('max-w-[400px]') &&
  read('components/LoginView.tsx').includes('px-5') &&
  read('index.html').includes('favicon') &&
  read('public/manifest.webmanifest').includes('icon-512'));
check('invariants: 2-month trial, paid per-endpoint, T&C, v0.62.0, no 15-lock',
  read('server/masterLicensing.ts').includes('TRIAL_MONTHS = 2') &&
  /legal remedies/i.test(read('TERMS.md')) &&
  JSON.parse(read('package.json')).version === '0.62.0' &&
  !dash.includes('15-device'));

const PORT = 3465, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p61-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5701', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase61-test-secret-0123456789abcdef' };
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, json, text };
};
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-300));
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json?.token;
  check('admin login', !!admin);

  const dashboard = await req('GET', '/api/dashboard', admin);
  const st = dashboard.json?.stats || {};
  check('dashboard API real KPI stats (severity/last24h/fleet)',
    dashboard.status === 200 && typeof st.totalAlerts === 'number' &&
    typeof st.severity?.critical === 'number' && typeof st.severity?.low === 'number' &&
    typeof st.last24h === 'number' && typeof st.agentsTotal === 'number' &&
    typeof st.agentsOnline === 'number', dashboard.text.slice(0, 200));
  check('fresh server honest zeros, no fake counters',
    st.totalAlerts === 0 && st.last24h === 0 && st.agentsTotal === 0 &&
    !('mttr' in st) && !('blockedThreats' in st));

  for (const p of ['/eyeofhorus-logo.png', '/favicon.ico', '/favicon.svg',
    '/icons/icon-512.png', '/icons/maskable-512.png', '/manifest.webmanifest']) {
    const r = await fetch(BASE + p);
    check(`served ${p}`, r.ok && (await r.arrayBuffer()).byteLength > 100, String(r.status));
  }
  const home = await (await fetch(BASE + '/')).text();
  const asset = home.match(/assets\/[^"]+\.js/)?.[0];
  check('index references favicon + JS bundle', home.includes('favicon') && !!asset, home.slice(0, 200));
  if (asset) {
    const bundle = await (await fetch(`${BASE}/${asset}`)).text();
    check('served bundle has approved dashboard, old header gone',
      bundle.includes('Dashboard') && !bundle.includes('SOC Overview') && bundle.includes('Top Attack Vectors') &&
      !bundle.includes('HORUS COMMAND — Threat Hunting'));
  }
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase61: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

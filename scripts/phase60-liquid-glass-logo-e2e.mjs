#!/usr/bin/env node
// Phase 60 (functional only): Liquid Glass redesign + locked B+C
// logo. Static: complete sidebar order, glass system, themes,
// logo master + icon generation, invariants. Live: console boots,
// logo/favicon/PWA served, Cases CRUD, Reports, Billing, Assets
// and Threat Map APIs answer with real (empty-honest) data.
// Run: npm run build && node scripts/phase60-liquid-glass-logo-e2e.mjs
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
check('complete sidebar in mock order', ordered);
check('logo once in sidebar, only top collapse control',
  (sidebar.match(/HorusLogo/g) || []).length === 3 &&
  (sidebar.match(/Collapse Sidebar/g) || []).length === 2);
check('glass system + dark/light/system tokens',
  read('index.css').includes('Liquid Glass') &&
  read('index.css').includes('.eoh-glass') &&
  read('index.css').includes('.dark body') &&
  read('components/Header.tsx').includes('eoh-segmented') &&
  read('App.tsx').includes("'auto'"));
check('locked B+C logo master + exact generation, no redraw',
  fs.existsSync(path.join(root, 'assets/eyeofhorus-logo.png.b64')) &&
  read('scripts/generate-icons.mjs').includes('LOCKED B+C') &&
  read('components/HorusLogo.tsx').includes('/eyeofhorus-logo.png') &&
  read('docs/assets/social-preview.svg').includes('Cyverax Horus Shield'));
check('new windows on real APIs, no fake rows',
  read('components/views/GlassViews.tsx').includes('/api/additions/reports') &&
  read('components/views/GlassViews.tsx').includes('/api/billing/status') &&
  read('components/views/GlassViews.tsx').includes('api.getCases()') &&
  read('components/views/GlassViews.tsx').includes('WorldAttackMap'));
check('invariants: 2-month trial, paid per-endpoint, T&C, v0.62.0',
  read('server/masterLicensing.ts').includes('TRIAL_MONTHS = 2') &&
  /legal remedies/i.test(read('TERMS.md')) &&
  JSON.parse(read('package.json')).version === '0.62.0' &&
  !read('components/views/GlassViews.tsx').includes('15-device lock is'));

const PORT = 3464, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p60-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5700', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase60-test-secret-0123456789abcdef' };
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, json, text, headers: r.headers };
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

  for (const p of ['/eyeofhorus-logo.png', '/favicon.ico', '/favicon.svg',
    '/icons/icon-512.png', '/icons/maskable-512.png', '/manifest.webmanifest']) {
    const r = await fetch(BASE + p);
    check(`served ${p}`, r.ok && (await r.arrayBuffer()).byteLength > 100, String(r.status));
  }
  const home = await (await fetch(BASE + '/')).text();
  check('index references logo favicon/PWA', home.includes('favicon'));

  const created = await req('POST', '/api/cases', admin,
    { title: 'Phase60 case', priority: 'HIGH', description: 'glass' });
  check('case create', created.status === 201 && !!created.json?.id, created.text.slice(0, 200));
  const listed = await req('GET', '/api/cases', admin);
  check('case listed', Array.isArray(listed.json) &&
    listed.json.some((c) => c.id === created.json?.id));
  const updated = await req('PUT', `/api/cases/${created.json?.id}`, admin, { status: 'IN_PROGRESS' });
  check('case status update', updated.status === 200 &&
    /in_progress/i.test(updated.json?.status || ''));
  const deleted = await req('DELETE', `/api/cases/${created.json?.id}`, admin);
  check('case delete', deleted.status === 200);

  const reports = await req('GET', '/api/additions/reports', admin);
  check('reports window API', reports.status === 200 &&
    Array.isArray(reports.json?.generated) && Array.isArray(reports.json?.schedules));
  const billing = await req('GET', '/api/billing/status', admin);
  check('billing status honest', billing.status === 200 &&
    ['stripe_configured', 'not_configured'].includes(billing.json?.paymentProcessing));
  const invoices = await req('GET', '/api/billing/invoices', admin);
  check('billing invoices list', invoices.status === 200 && Array.isArray(invoices.json));
  const license = await req('GET', '/api/master/license-status', admin);
  check('license status (per-endpoint)', license.status === 200 && !!license.json?.devices);
  const assets = await req('GET', '/api/assets-register', admin);
  check('assets register API', assets.status === 200, assets.text.slice(0, 160));
  const threats = await req('GET', '/api/threats/stats', admin);
  check('threat map stats API', threats.status === 200, threats.text.slice(0, 160));
  const dashboard = await req('GET', '/api/dashboard', admin);
  check('dashboard API', dashboard.status === 200);
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase60: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

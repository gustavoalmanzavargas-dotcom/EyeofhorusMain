#!/usr/bin/env node
// Phase 66 (functional only, no CI/audits): Horus Search Discover
// only had a JSON dump of the loaded page. The filtered events now
// export as server-side CSV (same shared filter + instance scope
// as the list, bounded, formula-injection safe), and the list
// gained offset pagination with an x-total-count header.
// Run: npm run build && node scripts/phase66-search-csv-export-e2e.mjs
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
const server = read('server.ts');
check('shared filter + CSV export route + offset/total-count',
  server.includes('const filterHscEvents') &&
  server.includes("app.get('/api/horus-search/events/export.csv'") &&
  server.includes("'x-total-count'") &&
  server.includes('eyeofhorus-search-events.csv'));
check('CSV cells are formula-injection safe',
  server.includes("/^[=+\\-@\\t\\r]/") && server.includes('s = "\'" + s'));
const view = read('components/views/HorusSearchView.tsx');
check('Export CSV button beside Export JSON, design unchanged',
  view.includes("t('Export CSV')") && view.includes("t('Export JSON')") &&
  view.includes('handleExportCsv'));
check('version 0.66.0 everywhere current',
  JSON.parse(read('package.json')).version === '0.66.0' &&
  JSON.parse(read('mobile/package.json')).version === '0.66.0' &&
  read('index.html').includes('v=0.66.0-bc') &&
  read('App.tsx').includes('version="0.66.0"') &&
  read('public/sw.js').includes('0.66.0') &&
  read('components/HorusLogo.tsx').includes('/eyeofhorus-logo.png?v=0.66.0-bc'));
const sidebar = read('components/Sidebar.tsx');
check('complete sidebar unchanged',
  ['Dashboard', 'SOC', 'SIEM', 'Incidents', 'Cases', 'Hunt', 'Automation',
   'Exposure', 'Assets', 'Endpoints / Sentinel', 'Clients', 'Intelligence',
   'Compliance', 'Integrations', 'Oracle', 'Reports', 'Billing', 'Users',
   'Settings', 'Help'].every((x) => sidebar.includes(`text: '${x}'`)));

const PORT = 3471, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p66-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5707', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase66-test-secret-0123456789abcdef',
  THREAT_FEED_AUTO_REFRESH: 'false', EPSS_DISABLED: 'true' };
delete env.SMTP_HOST;
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* csv */ }
  return { status: r.status, json, text, headers: r.headers };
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
  check('admin login', !!admin, login.text.slice(0, 200));
  // Two real ingested records, one with a formula-looking message.
  for (const [id, msg, sev] of [
    ['phase66-1', '=cmd|calc phase66 marker one', 11],
    ['phase66-2', 'phase66 marker two, with "quotes"', 5]]) {
    const r = await req('POST', '/api/horus-search/events', admin, {
      sourceEventId: id, message: msg,
      event: { category: 'authentication', action: 'ssh-login-failed',
        outcome: 'failure', dataset: 'auth.ssh', severity: sev },
      host: { name: 'prod-k8s-01', os: 'Linux', ip: '10.0.0.5' },
      user: { name: 'operator', domain: 'corp' },
      source: { ip: '198.51.100.7', port: 51234 },
      threat: { indicator: '198.51.100.7', technique: 'T1110', tactic: 'Credential Access' },
    });
    check(`ingest ${id}`, r.status === 201, r.text.slice(0, 200));
  }
  const page1 = await req('GET',
    '/api/horus-search/events?search=phase66%20marker&limit=1&offset=0', admin);
  const page2 = await req('GET',
    '/api/horus-search/events?search=phase66%20marker&limit=1&offset=1', admin);
  check('offset pagination pages without overlap, total-count honest',
    page1.json?.length === 1 && page2.json?.length === 1 &&
    page1.json[0].id !== page2.json[0].id &&
    page1.headers.get('x-total-count') === '2',
    `${page1.text.slice(0, 150)} total=${page1.headers.get('x-total-count')}`);
  const csv = await req('GET',
    '/api/horus-search/events/export.csv?search=phase66%20marker', admin);
  check('CSV export: header, both rows, attachment, total-count',
    csv.status === 200 &&
    (csv.headers.get('content-type') || '').includes('text/csv') &&
    (csv.headers.get('content-disposition') || '').includes('eyeofhorus-search-events.csv') &&
    csv.headers.get('x-total-count') === '2' &&
    csv.text.startsWith('"timestamp","id","category"') &&
    csv.text.includes('phase66 marker two, with ""quotes""') &&
    csv.text.includes('"prod-k8s-01"') && csv.text.includes('"T1110"'),
    csv.text.slice(0, 300));
  check('formula-looking log line is apostrophe-neutralized',
    csv.text.includes('"\'=cmd|calc phase66 marker one"') &&
    !csv.text.includes('"=cmd'), csv.text.slice(0, 400));
  const filtered = await req('GET',
    '/api/horus-search/events/export.csv?search=no-such-marker-xyz', admin);
  check('no-match export is header-only, not fake rows',
    filtered.status === 200 &&
    filtered.text.trim().split('\r\n').length === 1 &&
    filtered.headers.get('x-total-count') === '0', filtered.text.slice(0, 200));
  const anon = await req('GET', '/api/horus-search/events/export.csv', null);
  check('unauthenticated export refused', anon.status === 401, anon.text.slice(0, 150));
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase66: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
// Phase 65 (functional only, no CI/audits): Data Health & Schema ->
// AI Log Parser -> "Ingest parsed record" POSTed to
// /api/horus-search/events while only a GET existed there, so the
// button always failed (404) and the parsed record was never
// stored. It now runs the full ingest pipeline in the operator's
// instance scope, and normalizeEvent preserves the nested HSC
// fields the parser emits (event.severity/dataset/time, host.os/ip,
// user.domain, process.pid, source.port, threat.*) instead of
// silently dropping them to level 0.
// Run: npm run build && node scripts/phase65-parsed-ingest-e2e.mjs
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

// --- static ---
const server = read('server.ts');
check('POST /api/horus-search/events exists beside the GET (dead button root cause)',
  server.includes("app.post('/api/horus-search/events'") &&
  server.includes("app.get('/api/horus-search/events'") &&
  server.includes("source: 'ai-log-parser'") &&
  server.includes('createInstanceId(req, body?.instanceId)'));
check('ingest validates shape/size and answers duplicate/filtered/suppressed honestly',
  server.includes('A non-empty HSC record object is required; nothing was ingested.') &&
  server.includes('Record exceeds the 256 KiB per-event cap; nothing was ingested.') &&
  server.includes('That record was already ingested; nothing was duplicated.') &&
  server.includes('An active event filter dropped this record; it was not stored.'));
const engine = read('server/siem/engine.ts');
check('normalize preserves nested HSC severity/dataset/time/host/user/process/source/threat',
  engine.includes('input.event?.severity') &&
  engine.includes('input.event?.dataset') &&
  engine.includes('input.event?.time') &&
  engine.includes('input.host?.os') && engine.includes('input.host?.ip') &&
  engine.includes('input.user?.domain') &&
  engine.includes('input.process?.pid') &&
  engine.includes('input.source?.port') &&
  engine.includes('input.threat?.indicator') &&
  engine.includes('input.threat?.technique') &&
  engine.includes('input.threat?.tactic'));
const view = read('components/views/HorusDataPlatformView.tsx');
check('UI shows the server result, no "not available yet" dead-end wording',
  view.includes('data?.ingested') && view.includes('data?.message') &&
  !view.includes('Ingest not available yet'));
const sidebar = read('components/Sidebar.tsx');
check('complete sidebar + B+C logo unchanged',
  ['Dashboard', 'SOC', 'SIEM', 'Incidents', 'Cases', 'Hunt', 'Automation',
   'Exposure', 'Assets', 'Endpoints / Sentinel', 'Clients', 'Intelligence',
   'Compliance', 'Integrations', 'Oracle', 'Reports', 'Billing', 'Users',
   'Settings', 'Help'].every((x) => sidebar.includes(`text: '${x}'`)) &&
  read('components/HorusLogo.tsx').includes('/eyeofhorus-logo.png?v=0.65.0-bc'));
check('version 0.65.0 everywhere current',
  JSON.parse(read('package.json')).version === '0.65.0' &&
  JSON.parse(read('mobile/package.json')).version === '0.65.0' &&
  read('index.html').includes('v=0.65.0-bc') &&
  read('App.tsx').includes('version="0.65.0"') &&
  read('public/sw.js').includes('0.65.0') &&
  read('public/manifest.webmanifest').includes('v=0.65.0-bc'));

// --- live server ---
const PORT = 3469, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p65-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5705', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase65-test-secret-0123456789abcdef',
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
  const home = await (await fetch(BASE + '/')).text();
  check('shell carries 0.65.0 icon bust', home.includes('v=0.65.0-bc'));
  const login = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  const admin = login.json?.token;
  check('admin login', !!admin, login.text.slice(0, 200));

  // The exact nested HSC shape the AI log parser emits.
  const parsed = {
    sourceEventId: 'phase65-parsed-1',
    message: 'Failed password for operator from 198.51.100.7 port 51234 ssh2',
    event: { category: 'authentication', action: 'ssh-login-failed',
      outcome: 'failure', dataset: 'auth.ssh', severity: 11 },
    host: { name: 'prod-k8s-01', os: 'Linux', ip: '10.0.0.5' },
    user: { name: 'operator', domain: 'corp' },
    process: { name: 'sshd', pid: 4242, command_line: 'sshd: operator [priv]' },
    source: { ip: '198.51.100.7', port: 51234 },
    destination: { ip: '10.0.0.5', port: 22 },
    threat: { indicator: '198.51.100.7', technique: 'T1110', tactic: 'Credential Access' },
  };
  const ingested = await req('POST', '/api/horus-search/events', admin, parsed);
  const ev = ingested.json?.event;
  check('parsed record ingests (201, ingested:true) instead of 404',
    ingested.status === 201 && ingested.json?.ingested === true,
    ingested.text.slice(0, 300));
  check('nested HSC fields preserved (severity/host/user/process/source/threat)',
    ev?.level === 11 && ev?.event?.severity === 11 &&
    ev?.event?.category === 'authentication' &&
    ev?.event?.dataset === 'auth.ssh' &&
    ev?.host?.name === 'prod-k8s-01' && ev?.host?.os === 'Linux' &&
    ev?.host?.ip === '10.0.0.5' &&
    ev?.user?.name === 'operator' && ev?.user?.domain === 'corp' &&
    ev?.process?.name === 'sshd' && ev?.process?.pid === 4242 &&
    ev?.source?.ip === '198.51.100.7' && ev?.source?.port === 51234 &&
    ev?.destination?.port === 22 &&
    ev?.threat?.technique === 'T1110' &&
    ev?.threat?.tactic === 'Credential Access' &&
    ev?.ingestionSource === 'ai-log-parser',
    JSON.stringify(ev).slice(0, 400));

  const found = await req('GET',
    '/api/horus-search/events?search=ssh-login-failed', admin);
  check('ingested record is searchable in Horus Search',
    found.status === 200 &&
    (found.json || []).some((e) => e.id === ev?.id),
    found.text.slice(0, 200));
  const hql = await req('POST', '/api/horus-search/hql', admin,
    { query: 'FROM auth.ssh\n| WHERE event.category == "authentication"\n| LIMIT 50' });
  check('ingested record answers HQL (SIEM search path)',
    hql.status === 200 && JSON.stringify(hql.json).includes(ev?.id || 'nope'),
    hql.text.slice(0, 200));

  const dup = await req('POST', '/api/horus-search/events', admin, parsed);
  check('re-ingest of same producer id is an honest duplicate, not a copy',
    dup.status === 200 && dup.json?.duplicate === true &&
    dup.json?.ingested === false && dup.json?.event?.id === ev?.id,
    dup.text.slice(0, 200));
  const empty = await req('POST', '/api/horus-search/events', admin, {});
  check('empty record refused 400, nothing ingested',
    empty.status === 400 && /nothing was ingested/.test(empty.json?.error || ''),
    empty.text.slice(0, 200));
  const anon = await req('POST', '/api/horus-search/events', null, parsed);
  check('unauthenticated ingest refused', anon.status === 401,
    anon.text.slice(0, 200));
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase65: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

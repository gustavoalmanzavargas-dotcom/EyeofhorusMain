#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// FIRST EPSS exposure enrichment E2E (Phase 12).
// Boots the built server on a throwaway DB against a local mock of the
// FIRST EPSS API (api.first.org shape: rows only for scored CVEs) and
// verifies: exact score/percentile/date passthrough (nothing invented),
// EPSS x 15 factor points + transparent weights, not-available for a CVE
// FIRST has no score for, no-cve honesty, minEpss filter, DB cache (no
// refetch within TTL), operator force-refresh, viewer read-only, stale
// cache + fetch-failed honesty when the API goes down (tiny TTL restart),
// persistence across restart, and a live api.first.org fetch when the
// network allows (SKIP line otherwise).
// Run: npm run build && node scripts/epss-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

const PORT = 3458, BASE = `http://127.0.0.1:${PORT}`;
const MOCK_PORT = 3461;

// --- Mock FIRST EPSS API ---------------------------------------------------
const mockScores = {
  'CVE-2021-44228': { epss: '0.970000000', percentile: '0.999000000', date: '2026-12-18' },
  'CVE-2023-12345': { epss: '0.020000000', percentile: '0.800000000', date: '2026-12-18' },
  // Malformed/out-of-range row: must be dropped, never clamped into a score.
  'CVE-2020-99999': { epss: '5', percentile: '2', date: '2026-12-18' },
};
let mockRequests = 0, mockFail = false, lastMockQuery = '';
const mock = http.createServer((req, res) => {
  mockRequests++;
  lastMockQuery = req.url || '';
  if (mockFail) { res.writeHead(500, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ERROR' })); }
  const url = new URL(req.url, 'http://127.0.0.1');
  const cves = (url.searchParams.get('cve') || '').split(',').filter(Boolean);
  const data = cves.filter((c) => mockScores[c])
    .map((c) => ({ cve: c, ...mockScores[c] }));
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ status: 'OK', 'status-code': 200, version: '1.0',
    access: 'public', total: data.length, offset: 0, limit: 100, data }));
});
await new Promise((r) => mock.listen(MOCK_PORT, '127.0.0.1', r));

// --- App server -------------------------------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-epss-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5528', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  AGENT_ENROLLMENT_KEY: 'epss-e2e-enroll-key',
  EPSS_API_BASE_URL: `http://127.0.0.1:${MOCK_PORT}/data/v1/epss`,
  OUTBOUND_ALLOW_HOSTS: '127.0.0.1' };
let srv = null, log = '';
function start() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
}
async function stop() {
  if (!srv) return;
  const done = new Promise((r) => srv.once('exit', r));
  srv.kill('SIGTERM');
  await Promise.race([done, new Promise((r) => setTimeout(r, 8000))]);
  srv = null;
}
let pass = 0, fail = 0, skip = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, { token, body } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const epssFactor = (item) => item?.factors?.find((f) => f.key === 'epss');

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated EPSS lookup 401',
    (await req('GET', '/api/exposure/epss?cve=CVE-2021-44228')).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));

  let q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('empty queue carries EPSS meta + weights, no fetch needed',
    q.summary.total === 0 && q.epss?.requested === 0 &&
    q.weights?.epss === 15 && q.weights?.kev === 25 && q.weights?.severity === 25 &&
    Object.values(q.weights).reduce((a, b) => a + b, 0) === 100 &&
    /EPSS 15/.test(q.scoring), JSON.stringify({ epss: q.epss, weights: q.weights }));

  const mk = async (body) => (await req('POST', '/api/vulnerabilities',
    { token: admin, body })).json;
  const high = await mk({ cve: 'CVE-2021-44228', package: 'log4j', severity: 'HIGH' });
  const low = await mk({ cve: 'CVE-2023-12345', package: 'otherpkg', severity: 'HIGH' });
  const unscored = await mk({ cve: 'CVE-2099-12345', package: 'futurepkg', severity: 'HIGH' });
  const malformed = await mk({ cve: 'CVE-2020-99999', package: 'badpkg', severity: 'HIGH' });
  const noCve = await mk({ cve: 'GHSA-test-epss', package: 'mysterypkg', severity: 'HIGH' });
  check('vulns created', [high, low, unscored, malformed, noCve].every((v) => v?.id));

  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  const byId = (id) => q.queue.find((i) => i.id === id);
  const h = byId(high.id), l = byId(low.id), u = byId(unscored.id),
    m = byId(malformed.id), n = byId(noCve.id);
  check('mock EPSS API was queried with the queue CVEs',
    mockRequests >= 1 && lastMockQuery.includes('CVE-2021-44228'), lastMockQuery);
  check('high EPSS exact passthrough (score/percentile/date/source)',
    h.epss.status === 'available' && h.epss.score === 0.97 &&
    h.epss.percentile === 0.999 && h.epss.date === '2026-12-18' &&
    /FIRST EPSS/.test(h.epss.source) && h.epss.stale === false,
    JSON.stringify(h.epss));
  check('EPSS factor points = EPSS x 15, max 15, known',
    epssFactor(h).max === 15 && epssFactor(h).known === true &&
    epssFactor(h).points === Math.round(0.97 * 15 * 10) / 10 &&
    /EPSS 0\.97/.test(epssFactor(h).detail), JSON.stringify(epssFactor(h)));
  check('low EPSS exact, scores below high-EPSS twin',
    l.epss.score === 0.02 && epssFactor(l).points === Math.round(0.02 * 15 * 10) / 10 &&
    h.score > l.score, `${h.score} vs ${l.score}`);
  check('unscored CVE: not-available, null score, unknown factor, not zero-risk wording',
    u.epss.status === 'not-available' && u.epss.score === null &&
    epssFactor(u).known === false && epssFactor(u).points === 0 &&
    /not zero risk|not available/i.test(u.epss.detail + epssFactor(u).detail),
    JSON.stringify(u.epss));
  check('malformed EPSS row dropped (not clamped): not-available',
    m.epss.status === 'not-available' && m.epss.score === null, JSON.stringify(m.epss));
  check('no-CVE finding: epss no-cve, null score',
    n.epss.status === 'no-cve' && n.epss.score === null, JSON.stringify(n.epss));
  check('summary + meta counts honest',
    q.summary.epssAvailable === 2 && q.summary.epssHigh === 1 &&
    q.summary.epssNotAvailable === 2 && q.epss.available === 2 &&
    q.epss.notAvailable === 2 && q.epss.fetchFailed === 0 &&
    !!q.epss.lastOkAt, JSON.stringify({ s: q.summary, e: q.epss }));
  check('limits state missing EPSS is not zero risk',
    /missing EPSS score means not available, never zero risk/.test(q.limits), q.limits);

  const filtered = (await req('GET', '/api/exposure/queue?minEpss=0.1',
    { token: admin })).json;
  check('minEpss=0.1 filter keeps only high-EPSS finding',
    filtered.queue.length === 1 && filtered.queue[0].id === high.id,
    JSON.stringify(filtered.queue.map((i) => i.cve)));

  // Cache: second read within TTL must not refetch.
  const before = mockRequests;
  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('cache hit within TTL (no refetch), values unchanged',
    mockRequests === before && byId(high.id).epss.score === 0.97,
    `requests ${before} -> ${mockRequests}`);

  // Direct lookup endpoint + validation.
  const look = await req('GET',
    '/api/exposure/epss?cve=CVE-2021-44228,CVE-2099-12345', { token: admin });
  check('GET /exposure/epss returns per-CVE results',
    look.status === 200 && look.json.results[0].score === 0.97 &&
    look.json.results[1].status === 'not-available', look.text.slice(0, 300));
  check('GET /exposure/epss invalid CVE 400',
    (await req('GET', '/api/exposure/epss?cve=not-a-cve', { token: admin })).status === 400);
  check('GET /exposure/epss missing cve 400',
    (await req('GET', '/api/exposure/epss', { token: admin })).status === 400);

  // Viewer read-only for refresh.
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-epss@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const viewer = await loginAs('view-epss@test.local', 'ViewerPass123!');
  check('viewer cannot force EPSS refresh (403)',
    (await req('POST', '/api/exposure/epss/refresh',
      { token: viewer, body: {} })).status === 403);

  // Force-refresh picks up a changed FIRST score.
  mockScores['CVE-2021-44228'] = { epss: '0.500000000', percentile: '0.990000000', date: '2026-12-19' };
  const refr = await req('POST', '/api/exposure/epss/refresh',
    { token: admin, body: { cves: ['CVE-2021-44228'] } });
  check('operator force-refresh returns new score',
    refr.status === 200 && refr.json.results[0].score === 0.5 &&
    refr.json.results[0].date === '2026-12-19', refr.text.slice(0, 300));
  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('queue reflects refreshed EPSS + factor',
    byId(high.id).epss.score === 0.5 &&
    epssFactor(byId(high.id)).points === Math.round(0.5 * 15 * 10) / 10);
  check('refresh with no valid CVE 400',
    (await req('POST', '/api/exposure/epss/refresh',
      { token: admin, body: { cves: ['junk'] } })).status === 400);

  // API down + expired cache (tiny TTL restart, same DB): stale score is
  // labelled, unscored/never-cached CVEs are fetch-failed -- never zero.
  mockFail = true;
  env.EPSS_TTL_HOURS = '0.0001';
  env.EPSS_NEGATIVE_TTL_HOURS = '0.0001';
  await stop(); start();
  check('server ready after restart (tiny TTL, EPSS API down)',
    await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  const fresh = (await req('POST', '/api/vulnerabilities', { token: admin2,
    body: { cve: 'CVE-2024-11111', package: 'newpkg', severity: 'HIGH' } })).json;
  q = (await req('GET', '/api/exposure/queue', { token: admin2 })).json;
  const h2 = q.queue.find((i) => i.id === high.id);
  const u2 = q.queue.find((i) => i.id === unscored.id);
  const f2 = q.queue.find((i) => i.id === fresh.id);
  check('cached score survives restart + outage as available-stale',
    h2.epss.score === 0.5 && h2.epss.status === 'available-stale' &&
    h2.epss.stale === true && epssFactor(h2).known === true,
    JSON.stringify(h2.epss));
  check('previously-unscored CVE under outage: fetch-failed, null score',
    u2.epss.status === 'fetch-failed' && u2.epss.score === null &&
    epssFactor(u2).known === false, JSON.stringify(u2.epss));
  check('never-cached CVE under outage: fetch-failed, null score, meta error shown',
    f2.epss.status === 'fetch-failed' && f2.epss.score === null &&
    q.epss.fetchFailed >= 2 && !!q.epss.lastError,
    JSON.stringify({ epss: f2.epss, meta: q.epss }));

  // Live FIRST EPSS (keyless) when network allows: restart pointing at the
  // real api.first.org and force-refresh. SKIP cleanly when offline.
  let live = null;
  try {
    const r = await fetch(
      'https://api.first.org/data/v1/epss?cve=CVE-2021-44228,CVE-2099-12345',
      { signal: AbortSignal.timeout(20000) });
    if (r.ok) live = await r.json();
  } catch { /* offline */ }
  if (!live?.data?.length) {
    skip++;
    console.log('SKIP live FIRST EPSS fetch unreachable from this host');
  } else {
    const row = live.data.find((d) => d.cve === 'CVE-2021-44228');
    console.log(`INFO live EPSS CVE-2021-44228 epss=${row?.epss} percentile=${row?.percentile} date=${row?.date}`);
    delete env.EPSS_API_BASE_URL;
    await stop(); start();
    check('server ready for live EPSS check', await waitReady(), log.slice(-300));
    const admin3 = await loginAs('admin@example.com', 'AdminPass123!');
    const liveRefr = await req('POST', '/api/exposure/epss/refresh',
      { token: admin3, body: { cves: ['CVE-2021-44228', 'CVE-2099-12345'] } });
    const lr = liveRefr.json?.results || [];
    check('live FIRST EPSS via server: real score in (0,1], unscored not-available',
      liveRefr.status === 200 && lr[0]?.status === 'available' &&
      lr[0]?.score > 0 && lr[0]?.score <= 1 &&
      lr[0]?.percentile >= 0 && lr[0]?.percentile <= 1 &&
      /^\d{4}-\d{2}-\d{2}$/.test(lr[0]?.date || '') &&
      lr[1]?.status === 'not-available' && lr[1]?.score === null,
      liveRefr.text.slice(0, 400));
  }
} finally {
  await stop();
  mock.close();
}
console.log(`\n${pass} passed, ${fail} failed, ${skip} skipped`);
process.exit(fail ? 1 : 0);

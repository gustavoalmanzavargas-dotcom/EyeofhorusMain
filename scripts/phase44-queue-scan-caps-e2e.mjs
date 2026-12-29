// Phase 44 bounded queues + bucket scan budget E2E (v0.44.0).
// Run: npm ci && npm run build && node scripts/phase44-queue-scan-caps-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p44-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.45.0',
  JSON.parse(read('package.json')).version === '0.45.0');

// --- Static guards: caps wired where the unbounded chains were ---
const guard = read('server/schedulerGuard.ts');
check('scheduler guard uses bounded queue + cap',
  guard.includes("from './boundedQueue'") &&
  guard.includes('SCHEDULER_MAX_ACTIVE = 8'));
const eph = read('server/ephemeralStore.ts');
check('ephemeral mutations use bounded queue + cap',
  eph.includes("from './boundedQueue'") &&
  eph.includes('EPHEMERAL_MAX_PENDING = 256') &&
  eph.includes('new BoundedSerialQueue(EPHEMERAL_MAX_PENDING'));
check('ephemeral idle queues cleaned up',
  eph.includes('queues.delete(storeKey)'));
check('ephemeral no unbounded promise chain left',
  !eph.includes('Map<string, Promise<unknown>>'));
const buckets = read('server/boundedBuckets.ts');
check('bucket eviction scan budgeted + cursor',
  buckets.includes('BUCKET_SCAN_BUDGET = 2048') &&
  buckets.includes('scanCursor') &&
  buckets.includes('earliestResetAt'));
check('queue-full surfaces as honest 429',
  read('server/hardening.ts').includes("err?.code === 'QUEUE_FULL'"));

// --- Unit child (tsx): queue, guard cap, bucket scan bounds ---
const unitFile = path.join(repo, 'scripts', '.phase44-unit.tmp.ts');
fs.writeFileSync(unitFile, `
import { BoundedSerialQueue, QueueFullError } from '../server/boundedQueue';
import { createSchedulerGuard, SCHEDULER_MAX_ACTIVE }
  from '../server/schedulerGuard';
import { BoundedBucketMap, BUCKET_SCAN_BUDGET }
  from '../server/boundedBuckets';
const out = (k, v) => console.log(k + '=' + v);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// BoundedSerialQueue: cap, serialization, rejection shape, unwedge.
{
  const q = new BoundedSerialQueue(3, 'test');
  let running = 0, maxRunning = 0; const order = [];
  const job = (n) => q.run(async () => {
    running++; maxRunning = Math.max(maxRunning, running);
    await sleep(30); order.push(n); running--; return n;
  });
  const jobs = [job(1), job(2), job(3)];
  let err = null;
  try { await q.run(async () => 4); } catch (e) { err = e; }
  out('queue-cap-rejects', err instanceof QueueFullError);
  out('queue-reject-429', err && err.status === 429 &&
    err.code === 'QUEUE_FULL');
  out('queue-rejected-counted', q.rejected === 1);
  out('queue-pending-capped', q.pending === 3);
  const results = await Promise.all(jobs);
  out('queue-serial-order', maxRunning === 1 &&
    order.join(',') === '1,2,3' && results.join(',') === '1,2,3');
  out('queue-idle-after', q.pending === 0 && !q.busy);
  let threw = false;
  try { await q.run(async () => { throw new Error('boom'); }); }
  catch { threw = true; }
  out('queue-failure-unwedges', threw &&
    (await q.run(async () => 'after')) === 'after');
}

// Scheduler guard: manual cap at SCHEDULER_MAX_ACTIVE, tick skips,
// excess manual rejects 429, drains and accepts again.
{
  const g = createSchedulerGuard();
  const jobs = [];
  for (let i = 0; i < SCHEDULER_MAX_ACTIVE; i++)
    jobs.push(g.run(async () => { await sleep(60); return i; }));
  const tick = await g.run(async () => 'tick', { skipIfBusy: true });
  out('guard-tick-skips-at-cap', tick && tick.skipped === true);
  let err = null;
  try { await g.run(async () => 'excess'); } catch (e) { err = e; }
  out('guard-manual-cap-429', err && err.status === 429 &&
    err.code === 'QUEUE_FULL');
  out('guard-rejected-counted', g.rejected() === 1);
  out('guard-queued-reported', g.queued() === SCHEDULER_MAX_ACTIVE - 1);
  await Promise.all(jobs);
  out('guard-accepts-after-drain',
    (await g.run(async () => 'again')) === 'again' && !g.busy());
}

// BoundedBucketMap: full of unexpired buckets denies O(1) (no scan),
// live buckets never evicted, existing keys always update.
{
  const now = 1_000_000;
  const m = new BoundedBucketMap(5000);
  for (let i = 0; i < 5000; i++)
    m.trySet('k' + i, { count: 7, resetAt: now + 60_000 }, now);
  let denied = 0;
  for (let i = 0; i < 200; i++)
    if (!m.trySet('new' + i, { count: 1, resetAt: now + 60_000 }, now))
      denied++;
  out('bucket-full-denies-new', denied === 200 && m.size === 5000);
  out('bucket-full-no-scan', m.metrics().scannedEntries === 0);
  out('bucket-live-never-evicted', m.get('k0').count === 7 &&
    m.get('k4999').count === 7);
  out('bucket-existing-updates-when-full',
    m.trySet('k0', { count: 8, resetAt: now + 60_000 }, now) &&
    m.get('k0').count === 8);
}
// Expired buckets beyond one scan budget: each attempt scans at most
// the budget, the cursor advances, admission happens within a few
// attempts, size never exceeds the bound.
{
  const now = 2_000_000;
  const m = new BoundedBucketMap(5000);
  for (let i = 0; i < 4500; i++)
    m.trySet('live' + i, { count: 3, resetAt: now + 60_000 }, now);
  for (let i = 0; i < 500; i++)
    m.trySet('dead' + i, { count: 3, resetAt: now - 1 }, now);
  let admitted = false, attempts = 0, maxScanPerAttempt = 0;
  while (!admitted && attempts < 10) {
    const before = m.metrics().scannedEntries;
    admitted = m.trySet('fresh', { count: 1, resetAt: now + 60_000 }, now);
    maxScanPerAttempt = Math.max(maxScanPerAttempt,
      m.metrics().scannedEntries - before);
    attempts++;
  }
  out('bucket-expired-eventually-admits', admitted && attempts <= 4);
  out('bucket-scan-per-attempt-budgeted',
    maxScanPerAttempt <= BUCKET_SCAN_BUDGET);
  out('bucket-size-still-bounded', m.size <= 5000);
  out('bucket-live-survives-eviction', m.get('live0').count === 3 &&
    m.get('live4499').count === 3);
}
// Full-cycle scan restores exact earliest: later denials are O(1).
{
  const m = new BoundedBucketMap(10);
  m.trySet('early', { count: 1, resetAt: 100 }, 0);
  for (let i = 0; i < 9; i++)
    m.trySet('k' + i, { count: 1, resetAt: 10_000 }, 0);
  m.delete('early');
  m.trySet('fill', { count: 1, resetAt: 10_000 }, 0);
  const denied1 = !m.trySet('new', { count: 1, resetAt: 10_000 }, 5_000);
  const scanned = m.metrics().scannedEntries;
  const denied2 = !m.trySet('new2', { count: 1, resetAt: 10_000 }, 6_000);
  out('bucket-full-cycle-denies', denied1 && denied2 && m.size === 10);
  out('bucket-earliest-exact-after-cycle',
    m.metrics().scannedEntries === scanned);
  const swept = m.sweepExpired(20_000);
  out('bucket-sweep-still-reclaims', swept === 10 && m.size === 0 &&
    m.trySet('after', { count: 1, resetAt: 30_000 }, 20_000));
}
`);
try {
  const unit = spawnSync('npx', ['tsx', unitFile],
    { cwd: repo, encoding: 'utf8', timeout: 120_000, maxBuffer: 4 * 1024 * 1024 });
  const lines = Object.fromEntries((unit.stdout || '').split('\n')
    .filter((l) => l.includes('=')).map((l) => l.split('=')));
  for (const k of ['queue-cap-rejects', 'queue-reject-429',
    'queue-rejected-counted', 'queue-pending-capped',
    'queue-serial-order', 'queue-idle-after', 'queue-failure-unwedges',
    'guard-tick-skips-at-cap', 'guard-manual-cap-429',
    'guard-rejected-counted', 'guard-queued-reported',
    'guard-accepts-after-drain', 'bucket-full-denies-new',
    'bucket-full-no-scan', 'bucket-live-never-evicted',
    'bucket-existing-updates-when-full',
    'bucket-expired-eventually-admits',
    'bucket-scan-per-attempt-budgeted', 'bucket-size-still-bounded',
    'bucket-live-survives-eviction', 'bucket-full-cycle-denies',
    'bucket-earliest-exact-after-cycle', 'bucket-sweep-still-reclaims'])
    check(`unit ${k}`, lines[k] === 'true',
      (unit.stdout + unit.stderr).slice(-600));
} finally { fs.rmSync(unitFile, { force: true }); }

// --- Booted console: manual scheduler endpoints + login still work ---
const PORT = 3698;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5698',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase44-test-secret-0123456789abcdef' };
const srv = spawn('node', ['dist/server.cjs'], { cwd: repo, env,
  stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; });
srv.stderr.on('data', (d) => { log += d; });
let healthy = false;
for (let i = 0; i < 60 && !healthy; i++) {
  try { healthy = (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok; }
  catch { /* booting */ }
  if (!healthy) await sleep(500);
}
check('booted console healthy', healthy, log.slice(-300));
const req = async (method, p, body, token) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, {
    method, headers: { 'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, text, json };
};
// Failed login (persisted lockout bucket mutation) then good login:
// the bounded ephemeral queue must not break either path.
const bad = await req('POST', '/api/auth/login',
  { email: 'admin@test.local', password: 'WrongPass123!' });
check('failed login rejected', bad.status === 401, `${bad.status}`);
const login = await req('POST', '/api/auth/login',
  { email: 'admin@test.local', password: 'AdminPass123!' });
check('admin login works after failure', !!login.json?.token,
  `${login.status} ${login.text.slice(0, 150)}`);
const token = login.json?.token;
// Concurrent manual runs under the cap: all succeed, serialized.
const dunning = await Promise.all(Array.from({ length: 4 }, () =>
  req('POST', '/api/billing/dunning/run', {}, token)));
check('concurrent dunning runs all ok',
  dunning.every((d) => d.status === 200),
  dunning.map((d) => d.status).join(','));
const [e1, e2] = await Promise.all([
  req('POST', '/api/exposure/sla/check', {}, token),
  req('POST', '/api/exposure/sla/check', {}, token),
]);
check('concurrent exposure sla-check both ok',
  e1.status === 200 && e2.status === 200, `${e1.status}/${e2.status}`);
const [s1, s2] = await Promise.all([
  req('POST', '/api/soc/sla/run', {}, token),
  req('POST', '/api/soc/sla/run', {}, token),
]);
check('concurrent sla escalations both ok',
  s1.status === 200 && s2.status === 200, `${s1.status}/${s2.status}`);
check('console healthy at end',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 31 E2E: strictly bounded bucket/cache maps (fail-closed).
// The host's fixed-window buckets were plain Maps: rotating random
// bearer tokens minted a new per-credential bucket per request and
// grew memory until the window sweep; the dedupe index never swept.
// Proves: bound never exceeded, expired-only eviction, new key denied
// when full of live buckets (no quota/lockout reset), existing keys
// unaffected, cache evicts oldest, and live: token-rotation flood gets
// 429 bucket-full while the first token and normal login still work,
// with measured metrics in /api/metrics.
// Run: npm run build && node scripts/phase31-bounded-buckets-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p31-'));

// ---------- Unit: real TS source via tsx ----------
{
  const unit = path.join(tmp, 'unit.mts');
  fs.writeFileSync(unit, `
import { BoundedBucketMap, BoundedCacheMap }
  from ${JSON.stringify(path.resolve('server/boundedBuckets.ts'))};
let pass = 0, fail = 0;
const check = (n, c, x = '') => { c ? pass++ : fail++;
  console.log((c ? 'PASS' : 'FAIL') + ' unit: ' + n + (c ? '' : ' ' + x)); };
const now = 1_000_000;
// Bound + fail-closed: full of live buckets, new key denied, none evicted
{
  const m = new BoundedBucketMap(3);
  for (let i = 0; i < 3; i++)
    check('fill ' + i, m.trySet('k' + i, { count: 5, resetAt: now + 60000 }, now));
  check('new key denied when full of live buckets',
    m.trySet('fresh', { count: 0, resetAt: now + 60000 }, now) === false);
  check('size never exceeds bound', m.size === 3, 'size=' + m.size);
  check('live buckets not evicted (no quota reset)',
    m.get('k0')?.count === 5 && m.get('k2')?.count === 5);
  check('denied counted', m.metrics().deniedNewKeys === 1);
  check('existing key update always succeeds',
    m.trySet('k0', { count: 6, resetAt: now + 60000 }, now) && m.get('k0').count === 6);
}
// Expired-only eviction frees space
{
  const m = new BoundedBucketMap(2);
  m.trySet('old', { count: 9, resetAt: now - 1 }, now);
  m.trySet('live', { count: 9, resetAt: now + 60000 }, now);
  check('expired evicted for new key',
    m.trySet('new', { count: 0, resetAt: now + 60000 }, now) && !m.get('old') && !!m.get('live'));
  check('sweepExpired removes only expired',
    m.sweepExpired(now + 120000) === 2 && m.size === 0);
}
// Flood: 100k fresh keys against bound 100
{
  const m = new BoundedBucketMap(100);
  let denied = 0;
  for (let i = 0; i < 100000; i++)
    if (!m.trySet('flood-' + i, { count: 1, resetAt: now + 60000 }, now)) denied++;
  check('flood bounded at maxKeys', m.size === 100, 'size=' + m.size);
  check('flood excess denied fail-closed', denied === 99900, 'denied=' + denied);
}
// Cache: oldest evicted, refresh protects
{
  const c = new BoundedCacheMap(2);
  c.set('a', 1); c.set('b', 2); c.set('a', 10); c.set('c', 3);
  check('cache evicts oldest, refresh survives',
    c.get('a') === 10 && c.get('b') === undefined && c.get('c') === 3 && c.size === 2);
  check('cache evictions counted', c.metrics().evictions === 1);
}
console.log('unit done', pass, fail);
process.exit(fail ? 1 : 0);
`);
  const r = spawnSync('npx', ['tsx', unit], { encoding: 'utf8', timeout: 120000 });
  process.stdout.write(r.stdout || ''); process.stderr.write(r.stderr || '');
  check('unit suite exit 0', r.status === 0, String(r.status));
}

// ---------- Live server: token-rotation flood ----------
const PORT = 3493;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5693', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  JWT_SECRET: 'p31-test-jwt-secret-0123456789abcdef',
  ADMIN_EMAIL: 'admin@p31.local', ADMIN_PASSWORD: 'P31AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  RATE_LIMIT_MAX_KEYS: '8' };
delete env.ALLOWED_USER_EMAILS;
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
const BASE = `http://127.0.0.1:${PORT}`;
const req = async (method, p, { token, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, headers: r.headers };
};
try {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500));
  }
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@p31.local', password: 'P31AdminPass123!' } });
  check('admin login (username-or-email surface intact)',
    login.status === 200 && !!login.json.token, String(login.status));
  const admin = login.json.token;
  // Admit the admin credential bucket before the flood: existing keys
  // must never be denied by the bound.
  const pre = await req('GET', '/api/metrics', { token: admin });
  check('admin metrics before flood', pre.status === 200, String(pre.status));

  // Rotate 40 random bearer tokens: per-credential bucket bound is 8,
  // so fresh keys past the bound must fail closed with 429, not mint
  // unbounded buckets. (401 = bucket admitted, auth rejected.)
  let admitted = 0, bucketFull = 0;
  for (let i = 0; i < 40; i++) {
    const r = await req('GET', '/api/metrics', { token: `flood-token-${i}` });
    if (r.status === 401) admitted++;
    else if (r.status === 429 && r.headers.get('retry-after')) bucketFull++;
  }
  check('token flood: only bound-many new buckets admitted', admitted <= 8, 'admitted=' + admitted);
  check('token flood: excess fail-closed 429 + Retry-After', bucketFull >= 32, 'full=' + bucketFull);

  // Existing key (the real admin token, admitted before the flood)
  // is never denied by the bound.
  const after = await req('GET', '/api/metrics', { token: admin });
  check('existing admin token unaffected by flood', after.status === 200, String(after.status));
  const b = after.json?.buckets;
  check('metrics: api-token bucket bounded + denials measured',
    b?.rateLimits?.['api-token']?.size <= 8 &&
    b?.rateLimits?.['api-token']?.maxKeys === 8 &&
    b?.rateLimits?.['api-token']?.deniedNewKeys >= 32,
    JSON.stringify(b?.rateLimits?.['api-token']));
  check('metrics: dedupe index + mirrors bounded',
    b?.dedupeIndex?.maxKeys === 50000 && b?.loginPairMirror?.maxKeys === 8 &&
    b?.setupMirror?.maxKeys === 8, JSON.stringify(b));
  check('severity/engine pin unchanged in metrics',
    after.json?.nova?.enginePin === '0.2.2', JSON.stringify(after.json?.nova?.enginePin));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => setTimeout(r, 500));
  srv.kill('SIGKILL');
}
console.log(`phase31 done: ${pass} pass, ${fail} fail`);
if (fail) console.log(log.slice(-3000));
process.exit(fail ? 1 : 0);

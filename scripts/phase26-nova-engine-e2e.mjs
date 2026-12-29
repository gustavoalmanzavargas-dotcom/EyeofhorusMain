#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 26 E2E: Nova engine core (bounded queue/backpressure, TTL/LRU
// cache, coalescing scheduler, circuit breaker, retry), learned
// white-noise suppression from real analyst dispositions, and
// public-hostname deployment modes (Cloudflare Tunnel / reverse
// proxy header simulation, peer-trust spoof resistance, agent TLS
// mode). Boots the built server on throwaway DBs; unit checks run
// through tsx against the TypeScript sources.
// Run: npm run build && node scripts/phase26-nova-engine-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p26-'));

// ---------- Unit checks (tsx, real TS sources) ----------
{
  const unit = path.join(tmp, 'unit.mts');
  fs.writeFileSync(unit, `
import { BoundedQueue, TtlCache, NovaScheduler, CircuitBreaker,
  NovaCircuitOpenError, retryWithBackoff, buildWhiteNoiseProfiles,
  whiteNoiseDecision } from ${JSON.stringify(path.resolve('server/nova/engine.ts'))};
import { effectiveHost, peerIsTrustedProxy, deploymentMode }
  from ${JSON.stringify(path.resolve('server/proxy.ts'))};
let pass = 0, fail = 0;
const check = (n: string, c: boolean, x = '') => { c ? pass++ : fail++;
  console.log((c ? 'PASS' : 'FAIL') + ' unit: ' + n + (c ? '' : ' ' + x)); };

// Bounded queue: concurrency 1, queue 1 -> third job rejected (backpressure)
{
  const q = new BoundedQueue({ name: 't', concurrency: 1, maxQueue: 1, queueTimeoutMs: 5000 });
  let release!: () => void;
  const held = new Promise<void>((r) => { release = r; });
  const p1 = q.submit(() => held);
  const p2 = q.submit(async () => 'second');
  let rejected = false;
  await q.submit(async () => 'third').catch((e: any) => { rejected = e.code === 'NOVA_QUEUE_FULL'; });
  check('queue rejects beyond bound (backpressure)', rejected);
  release();
  check('queued job runs after release', (await p2) === 'second');
  await p1;
  const m = q.metrics();
  check('queue metrics measured', m.rejectedQueueFull === 1 && m.completed === 2, JSON.stringify(m));
}
// Priority lane jumps normal lane
{
  const q = new BoundedQueue({ name: 'p', concurrency: 1, maxQueue: 10, queueTimeoutMs: 5000 });
  let release!: () => void;
  const held = new Promise<void>((r) => { release = r; });
  const order: string[] = [];
  const p0 = q.submit(() => held);
  const pn = q.submit(async () => { order.push('normal'); });
  const ph = q.submit(async () => { order.push('high'); }, { priority: 'high' });
  release();
  await Promise.all([p0, pn, ph]);
  check('high priority runs before normal', order.join(',') === 'high,normal', order.join(','));
}
// TTL/LRU cache + tag invalidation
{
  const c = new TtlCache<string>({ name: 't', maxEntries: 2, defaultTtlMs: 60000 });
  c.set('a', '1', { tags: ['x'] }); c.set('b', '2', { tags: ['x'] });
  check('cache hit', c.get('a') === '1');
  c.set('c', '3');
  check('cache LRU evicts oldest', c.get('b') === undefined && c.metrics().evictions === 1);
  c.invalidateTag('x');
  check('tag invalidation', c.get('a') === undefined);
  c.set('ttl', 'v', { ttlMs: 1 });
  await new Promise((r) => setTimeout(r, 10));
  check('TTL expiry', c.get('ttl') === undefined && c.metrics().expirations >= 1);
}
// Scheduler: no overlap, metrics
{
  const s = new NovaScheduler('t');
  let runs = 0;
  s.register('job', 60, async () => { runs++; await new Promise((r) => setTimeout(r, 150)); },
    { initialDelayMs: 10 });
  await new Promise((r) => setTimeout(r, 420));
  s.stop();
  const j = s.metrics().jobs[0];
  check('scheduler runs without overlap stacking', runs >= 2 && j.skipsOverlap >= 1,
    JSON.stringify(j));
}
// Circuit breaker: opens, fails fast, half-open probe closes
{
  const b = new CircuitBreaker({ name: 't', failureThreshold: 2, cooldownMs: 120 });
  await b.run(async () => { throw new Error('down'); }).catch(() => {});
  await b.run(async () => { throw new Error('down'); }).catch(() => {});
  let openRejected = false;
  await b.run(async () => 'x').catch((e: any) => { openRejected = e instanceof NovaCircuitOpenError; });
  check('breaker opens and fails fast', openRejected && b.metrics().state === 'open');
  await new Promise((r) => setTimeout(r, 160));
  const v = await b.run(async () => 'recovered');
  check('half-open probe recovers', v === 'recovered' && b.metrics().state === 'closed');
}
// Retry with backoff
{
  let tries = 0;
  const v = await retryWithBackoff(async () => {
    tries++; if (tries < 3) throw new Error('flaky'); return 'ok';
  }, { attempts: 3, baseMs: 5 });
  check('retry succeeds after transient failures', v === 'ok' && tries === 3);
}
// White-noise profiles: FP-only eligible, TP blocks, severity 7+ never
{
  const parse = (d: any) => d === 'false_positive' ? 0 : d === 'true_positive' ? 1 : null;
  const mk = (rule: string, disp: string, host = 'h1') => ({
    ruleId: rule, rule, agentName: host, instanceId: 'default',
    neuralFeedback: { disposition: disp, by: 'analyst@test.local' } });
  const alerts = [
    ...Array.from({ length: 9 }, () => mk('r-fp', 'false_positive')),
    ...Array.from({ length: 9 }, () => mk('r-tp', 'false_positive')),
    mk('r-tp', 'true_positive'),
    ...Array.from({ length: 3 }, () => mk('r-few', 'false_positive')),
    // AI-suppressed records must not teach the policy
    ...Array.from({ length: 9 }, () => ({ ruleId: 'r-ai', rule: 'r-ai', agentName: 'h1',
      neuralFeedback: { disposition: 'false_positive', by: 'neural-engine' } })),
  ];
  const profiles = buildWhiteNoiseProfiles(alerts, parse as any);
  const d1 = whiteNoiseDecision({ ruleId: 'r-fp', rule: 'r-fp', agentName: 'h1' }, profiles, 4);
  check('FP profile suppresses severity 1-6', d1.suppress, d1.reason);
  const d2 = whiteNoiseDecision({ ruleId: 'r-tp', rule: 'r-tp', agentName: 'h1' }, profiles, 4);
  check('true positive blocks suppression', !d2.suppress, d2.reason);
  const d3 = whiteNoiseDecision({ ruleId: 'r-fp', rule: 'r-fp', agentName: 'h1' }, profiles, 8);
  check('severity 7+ never suppressed', !d3.suppress, d3.reason);
  const d4 = whiteNoiseDecision({ ruleId: 'r-few', rule: 'r-few', agentName: 'h1' }, profiles, 4);
  check('below min-count not suppressed', !d4.suppress, d4.reason);
  const d5 = whiteNoiseDecision({ ruleId: 'r-ai', rule: 'r-ai', agentName: 'h1' }, profiles, 4);
  check('AI dispositions do not teach policy', !d5.suppress, d5.reason);
}
// Proxy peer trust: tunnel mode trusts loopback peers only
{
  process.env.CLOUDFLARE_TUNNEL = 'true';
  process.env.PUBLIC_BASE_URL = 'https://horus.example.com';
  const spoof = { headers: { host: '192.168.1.10:3000', 'x-forwarded-host': 'evil.example.com' },
    socket: { remoteAddress: '192.168.1.50' } };
  check('LAN peer cannot spoof X-Forwarded-Host in tunnel mode',
    effectiveHost(spoof) === '192.168.1.10:3000' && !peerIsTrustedProxy(spoof),
    effectiveHost(spoof));
  const tunnel = { headers: { host: 'localhost:3000', 'x-forwarded-host': 'horus.example.com' },
    socket: { remoteAddress: '127.0.0.1' } };
  check('loopback tunnel peer forwarded host honoured',
    effectiveHost(tunnel) === 'horus.example.com' && peerIsTrustedProxy(tunnel));
  const dm = deploymentMode();
  check('tunnel deployment = public-ca agent TLS (no pin embedded)',
    dm.mode === 'cloudflare-tunnel' && dm.agentTls === 'public-ca', JSON.stringify(dm));
  delete process.env.CLOUDFLARE_TUNNEL; delete process.env.PUBLIC_BASE_URL;
  const dm2 = deploymentMode();
  check('direct deployment = pin-self-signed', dm2.mode === 'direct' && dm2.agentTls === 'pin-self-signed');
}
console.log('UNIT_RESULT ' + pass + '/' + (pass + fail));
process.exit(fail ? 1 : 0);
`);
  const r = spawnSync('node_modules/.bin/tsx', [unit], { encoding: 'utf8', timeout: 60000 });
  process.stdout.write(r.stdout || '');
  if (r.stderr) process.stderr.write(r.stderr.slice(-2000));
  const m = /UNIT_RESULT (\d+)\/(\d+)/.exec(r.stdout || '');
  check('unit suite completed', !!m && r.status === 0, `status=${r.status}`);
  if (m) { pass += Number(m[1]) - 1; fail += Number(m[2]) - Number(m[1]); }
}

// ---------- API checks ----------
function req(port, method, p, { token, body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const r = http.request({ host: '127.0.0.1', port, path: p, method,
      headers: { 'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...headers }, timeout: 20000 }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null; try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, json, text, headers: res.headers });
      });
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('timeout')));
    if (payload) r.write(payload);
    r.end();
  });
}
async function boot(port, extraEnv = {}) {
  const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(port),
    SYSLOG_PORT: String(5600 + (port % 100)), DB_CLIENT: 'better-sqlite3',
    DB_FILENAME: path.join(tmp, `db-${port}.sqlite`),
    JWT_SECRET: 'phase26-test-secret-phase26-test-secret-0123456789',
    RATE_LIMIT_LOGIN_FAIL_MAX: '100', ...extraEnv };
  delete env.ADMIN_EMAIL; delete env.ADMIN_PASSWORD;
  delete env.EYEOFHORUS_TLS_CERT; delete env.EYEOFHORUS_TLS_KEY;
  for (const k of ['CLOUDFLARE_TUNNEL', 'TRUST_PROXY', 'PUBLIC_BASE_URL'])
    if (!extraEnv[k]) delete env[k];
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
  let up = false;
  for (let i = 0; i < 80 && !up; i++) {
    try { up = (await req(port, 'GET', '/api/health')).status === 200; } catch {}
    if (!up) await new Promise(r => setTimeout(r, 500));
  }
  if (!up) throw new Error(`server ${port} did not boot: ${log.slice(-600)}`);
  return { srv, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); }); };

// Boot A: direct mode, white-noise learning loop
{
  const PORT = 3626;
  const { srv } = await boot(PORT);
  try {
    const setup = await req(PORT, 'POST', '/api/auth/setup',
      { body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
    check('setup admin', setup.status === 201, String(setup.status));
    const token = setup.json.token;

    const ingest = (i, ruleId, level = 8) => req(PORT, 'POST', '/api/security-events', { token,
      body: { message: `routine heartbeat check ${ruleId} ${i}`, host: 'wn-host', agentName: 'wn-host',
        user: `wnuser${ruleId}${i}`, level, ruleId, rule: `WN Rule ${ruleId}`,
        category: 'authentication' } });

    // 9 alerts on r-fp, analyst marks every one false-positive.
    const fpAlertIds = [];
    for (let i = 0; i < 9; i++) {
      const r = await ingest(i, 'r-fp');
      const a = r.json?.alerts?.[0] || r.json;
      if (a?.id) fpAlertIds.push(a.id);
    }
    check('9 seed alerts created', fpAlertIds.length === 9, String(fpAlertIds.length));
    for (const id of fpAlertIds) {
      const fb = await req(PORT, 'POST', '/api/neural/feedback', { token,
        body: { alertId: id, disposition: 'false_positive' } });
      if (fb.status !== 200 && fb.status !== 201) check('feedback recorded', false, `${fb.status} ${fb.text.slice(0, 200)}`);
    }
    const wn = await req(PORT, 'GET', '/api/neural/white-noise', { token });
    check('white-noise status reports eligible profile',
      wn.status === 200 && wn.json.profilesEligible >= 1 &&
      wn.json.profiles.some(p => p.ruleId === 'r-fp' && p.eligible && p.truePositives === 0),
      JSON.stringify(wn.json).slice(0, 400));

    // Next matching alert: learned suppression (severity 1-6 only).
    const next = await ingest(99, 'r-fp');
    const na = next.json?.alerts?.[0] || next.json;
    check('learned white-noise suppresses repeat alert',
      na?.status === 'AI-Suppressed' && !!na?.neural?.whiteNoise,
      JSON.stringify({status:na?.status, neural:na?.neural}).slice(0, 600));
    check('suppression carries profile evidence',
      na?.neural?.whiteNoise?.falsePositives >= 8 &&
      na?.neural?.whiteNoise?.truePositives === 0,
      JSON.stringify(na?.neural?.whiteNoise));

    // Severity 7+ on the same profile still escalates (never suppressed).
    const crit = await ingest(100, 'r-fp', 14);
    const ca = crit.json?.alerts?.[0] || crit.json;
    check('critical alert on FP profile is not suppressed',
      ca?.status !== 'AI-Suppressed' && (ca?.neural?.severity ?? 0) >= 7,
      JSON.stringify(ca).slice(0, 300));

    // HQL compiled-plan cache + Nova metrics/health/deployment.
    const hql = { query: "FROM *\n| WHERE category == authentication\n| LIMIT 5" };
    await req(PORT, 'POST', '/api/horus-search/hql', { token, body: hql });
    const h2 = await req(PORT, 'POST', '/api/horus-search/hql', { token, body: hql });
    check('HQL still correct', h2.status === 200 && h2.json.totalHits >= 10,
      JSON.stringify(h2.json).slice(0, 200));
    const metrics = await req(PORT, 'GET', '/api/metrics', { token });
    const nova = metrics.json?.nova;
    check('metrics expose Nova queues/caches/scheduler/health',
      !!nova && nova.queues.some(q => q.name === 'ingest') &&
      nova.caches.some(c => c.name === 'hql-plans' && c.hits >= 1) &&
      !!nova.health && 'ok' in nova.health &&
      Array.isArray(nova.circuitBreakers),
      JSON.stringify(nova).slice(0, 500));
    check('deployment mode direct + pin-self-signed',
      metrics.json?.deployment?.mode === 'direct' &&
      metrics.json?.deployment?.agentTls === 'pin-self-signed',
      JSON.stringify(metrics.json?.deployment));

    // Triage batch through bounded queue, order preserved.
    const items = Array.from({ length: 20 }, (_, i) =>
      ({ message: `triage item ${i}`, rule: 'wn triage', level: 4, host: 'h' }));
    const tri = await req(PORT, 'POST', '/api/neural/triage/batch', { token, body: { items } });
    check('triage batch via Nova queue', tri.status === 200 &&
      tri.json.summary.total === 20 && tri.json.results.length === 20,
      `${tri.status} ${tri.text.slice(0, 200)}`);
  } finally { await stop(srv); }
}

// Boot B: Cloudflare Tunnel header simulation
{
  const PORT = 3627;
  const { srv } = await boot(PORT, { CLOUDFLARE_TUNNEL: 'true',
    PUBLIC_BASE_URL: 'https://horus.example.com' });
  try {
    const fwd = { Host: 'localhost:3000', 'X-Forwarded-Host': 'horus.example.com',
      'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '203.0.113.9',
      Origin: 'https://horus.example.com' };
    const setup = await req(PORT, 'POST', '/api/auth/setup', { headers: fwd,
      body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
    check('tunnel hostname setup (same-origin via forwarded host)',
      setup.status === 201, `${setup.status} ${setup.text.slice(0, 200)}`);
    const token = setup.json?.token;
    const login = await req(PORT, 'POST', '/api/auth/login', { headers: fwd,
      body: { email: 'boss@test.local', password: 'ZebraAdmin123!' } });
    check('tunnel hostname login', login.status === 200, String(login.status));
    const foreign = await req(PORT, 'POST', '/api/auth/login',
      { headers: { ...fwd, Origin: 'https://evil.example.com' },
        body: { email: 'boss@test.local', password: 'ZebraAdmin123!' } });
    check('foreign origin refused in tunnel mode', foreign.status === 403, String(foreign.status));
    const metrics = await req(PORT, 'GET', '/api/metrics', { token, headers: fwd });
    check('deployment mode cloudflare-tunnel + public-ca agent TLS',
      metrics.json?.deployment?.mode === 'cloudflare-tunnel' &&
      metrics.json?.deployment?.agentTls === 'public-ca',
      JSON.stringify(metrics.json?.deployment));
  } finally { await stop(srv); }
}

// Boot C: generic reverse proxy (TRUST_PROXY list form)
{
  const PORT = 3628;
  const { srv } = await boot(PORT, { TRUST_PROXY: 'loopback',
    PUBLIC_BASE_URL: 'https://horus.example.org' });
  try {
    const fwd = { Host: '127.0.0.1:3000', 'X-Forwarded-Host': 'horus.example.org',
      'X-Forwarded-Proto': 'https', Origin: 'https://horus.example.org' };
    const setup = await req(PORT, 'POST', '/api/auth/setup', { headers: fwd,
      body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
    check('reverse-proxy hostname setup', setup.status === 201,
      `${setup.status} ${setup.text.slice(0, 200)}`);
    const metrics = await req(PORT, 'GET', '/api/metrics',
      { token: setup.json?.token, headers: fwd });
    check('deployment mode reverse-proxy + public-ca',
      metrics.json?.deployment?.mode === 'reverse-proxy' &&
      metrics.json?.deployment?.agentTls === 'public-ca',
      JSON.stringify(metrics.json?.deployment));
  } finally { await stop(srv); }
}

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`\nPhase 26 Nova engine: ${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);

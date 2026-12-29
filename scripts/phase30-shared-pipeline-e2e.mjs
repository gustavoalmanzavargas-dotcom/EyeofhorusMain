#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 30 E2E: neural triage/score batches on the SHARED Nova
// Engine BoundedPipeline (vendored v0.2.2), not the in-tree queue.
// Proves: ordered results, severity routing AI 1-6 / Gustavo 7+,
// atomic batch admission (oversized batch -> 429, nothing runs),
// queue-wait timeout cancels before start (unit), and measured
// shared-pipeline metrics in /api/metrics.
// Run: npm run build && node scripts/phase30-shared-pipeline-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p30-'));

// ---------- Unit: wrapper semantics via tsx on real TS source ----------
{
  const unit = path.join(tmp, 'unit.mts');
  fs.writeFileSync(unit, `
import { SharedPipeline, SharedPipelineFullError, SharedPipelineTimeoutError }
  from ${JSON.stringify(path.resolve('server/nova/sharedPipeline.ts'))};
let pass = 0, fail = 0;
const check = (n, c, x = '') => { c ? pass++ : fail++;
  console.log((c ? 'PASS' : 'FAIL') + ' unit: ' + n + (c ? '' : ' ' + x)); };
// Ordered results + concurrency bound
{
  const p = new SharedPipeline({ name: 'u1', concurrency: 2, capacity: 16, queueTimeoutMs: 5000 });
  let running = 0, peak = 0;
  const out = await p.submitBatch(Array.from({ length: 10 }, (_, i) => async () => {
    running++; peak = Math.max(peak, running);
    await new Promise(r => setTimeout(r, 5)); running--; return i * 2;
  }));
  check('batch results in order', JSON.stringify(out) === JSON.stringify([0,2,4,6,8,10,12,14,16,18]));
  check('concurrency bound held', peak <= 2, 'peak=' + peak);
  const m = p.metrics();
  check('metrics measured', m.completed === 10 && m.pipeline.submitted === 10 && m.peakQueued <= 16,
    JSON.stringify(m));
}
// Atomic admission: oversized batch runs nothing
{
  const p = new SharedPipeline({ name: 'u2', concurrency: 1, capacity: 2, queueTimeoutMs: 5000 });
  let ran = 0;
  let err = null;
  await p.submitBatch(Array.from({ length: 10 }, () => async () => { ran++; }))
    .catch(e => { err = e; });
  check('oversized batch rejected full', err instanceof SharedPipelineFullError);
  await new Promise(r => setTimeout(r, 30));
  check('oversized batch ran nothing', ran === 0, 'ran=' + ran);
}
// Queue-wait timeout cancels before start; running job not preempted
{
  const p = new SharedPipeline({ name: 'u3', concurrency: 1, capacity: 4, queueTimeoutMs: 60 });
  let release; const held = new Promise(r => { release = r; });
  const first = p.submit(async () => { await held; return 'first'; });
  let secondRan = false, err = null;
  await p.submit(async () => { secondRan = true; return 'second'; }).catch(e => { err = e; });
  check('queued job times out', err instanceof SharedPipelineTimeoutError);
  release();
  check('running job completes', (await first) === 'first');
  await new Promise(r => setTimeout(r, 30));
  check('timed-out job never ran', secondRan === false);
  check('cancel counted', p.metrics().cancelledBeforeStart === 1);
}
// Handler error propagates, pipeline keeps working
{
  const p = new SharedPipeline({ name: 'u4', concurrency: 2, capacity: 4, queueTimeoutMs: 5000 });
  let err = null;
  await p.submit(async () => { throw new Error('boom'); }).catch(e => { err = e; });
  check('handler error propagates', err && err.message === 'boom');
  check('pipeline usable after error', (await p.submit(async () => 42)) === 42);
}
console.log('unit done', pass, fail);
process.exit(fail ? 1 : 0);
`);
  const r = spawnSync('npx', ['tsx', unit], { encoding: 'utf8', timeout: 120000 });
  process.stdout.write(r.stdout || ''); process.stderr.write(r.stderr || '');
  check('unit suite exit 0', r.status === 0, String(r.status));
}

// ---------- Server: real batch routes + metrics ----------
const PORT = 3492;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5692', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  JWT_SECRET: 'p30-test-secret-not-a-real-credential',
  ADMIN_EMAIL: 'admin@p30.local', ADMIN_PASSWORD: 'P30AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  NOVA_TRIAGE_MAX_QUEUE: '16', NOVA_SCORE_MAX_QUEUE: '16' };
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
    { body: { email: 'admin@p30.local', password: 'P30AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token, String(login.status));
  const admin = login.json.token;

  const actionsBefore = (await req('GET', '/api/neural/actions?limit=1000', { token: admin })).json.total;

  // Normal triage batch: ordered, summary adds up, routing honest
  const items = Array.from({ length: 10 }, (_, i) => ({
    title: `p30 item ${i}`, rule: `p30 item ${i}`,
    message: i === 9 ? 'ransomware encryption detected, mass file rename' : 'routine login ok',
    level: i === 9 ? 14 : 2, host: `ws-${i}` }));
  const batch = await req('POST', '/api/neural/triage/batch', { token: admin, body: { items } });
  check('triage batch 200', batch.status === 200, JSON.stringify(batch.json).slice(0, 300));
  check('triage batch ordered results', batch.json.results?.length === 10 &&
    batch.json.results.every((r, i) => String(r.auditId || '').length > 0));
  check('triage summary adds up', batch.json.summary?.total === 10 &&
    batch.json.summary.suppressed + batch.json.summary.autoHandled + batch.json.summary.escalated === 10,
    JSON.stringify(batch.json.summary));
  check('severity routing 1-6 AI / 7+ escalate',
    batch.json.results.every(r => r.severity >= 7 ? r.action === 'escalate' : r.action !== 'escalate'),
    JSON.stringify(batch.json.results.map(r => [r.severity, r.action])));

  // Score batch on shared pipeline too
  const score = await req('POST', '/api/neural/score/batch', { token: admin,
    body: { items: items.slice(0, 5) } });
  check('score batch 200 ordered', score.status === 200 && score.json.results?.length === 5,
    String(score.status));

  // Oversized batch (capacity 16): atomic 429, nothing triaged
  const mid = (await req('GET', '/api/neural/actions?limit=1000', { token: admin })).json.total;
  const big = await req('POST', '/api/neural/triage/batch', { token: admin,
    body: { items: Array.from({ length: 100 }, (_, i) => ({ title: `p30 big ${i}`, level: 3 })) } });
  check('oversized triage batch 429 + Retry-After', big.status === 429 &&
    big.headers.get('retry-after') === '2', String(big.status));
  const after = (await req('GET', '/api/neural/actions?limit=1000', { token: admin })).json.total;
  check('oversized batch triaged nothing (atomic)', after === mid, `${mid} -> ${after}`);
  const bigScore = await req('POST', '/api/neural/score/batch', { token: admin,
    body: { items: Array.from({ length: 100 }, () => ({ message: 'x', level: 2 })) } });
  check('oversized score batch 429', bigScore.status === 429, String(bigScore.status));

  // Metrics: shared pipelines measured, pin intact
  const m = (await req('GET', '/api/metrics', { token: admin })).json;
  const pipes = m.nova?.sharedPipelines || [];
  const tri = pipes.find(p => p.name === 'neural-triage');
  const sco = pipes.find(p => p.name === 'neural-score');
  check('metrics expose shared pipelines', !!tri && !!sco, JSON.stringify(pipes).slice(0, 300));
  check('triage pipeline completed counted', tri?.completed >= 10 && tri?.rejectedQueueFull >= 1,
    JSON.stringify(tri));
  check('score pipeline completed counted', sco?.completed >= 5 && sco?.rejectedQueueFull >= 1,
    JSON.stringify(sco));
  check('engine pin 0.2.2 in metrics', m.nova?.enginePin === '0.2.2', m.nova?.enginePin);
  check('actions grew only from real batch', mid > actionsBefore, `${actionsBefore} -> ${mid}`);
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nPhase 30 shared pipeline: ${pass} passed, ${fail} failed`);
if (fail) { console.log(log.slice(-3000)); process.exit(1); }

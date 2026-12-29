#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 16 E2E: neural per-escalation full-state persist bottleneck.
//  * Escalating ingest + neural triage/score persist incrementally
//    (partial collections/KV + record upserts), batched/coalesced --
//    zero full-state writes across a burst, at thousands of stored
//    alerts/events where a full diff scanned every record.
//  * Durability is unchanged: ingest/triage responses still wait for
//    their (incremental) persist; alerts, dedupe mutations, cases,
//    escalations, counters, audit entries and delayed delivery
//    receipts all survive restart.
//  * A full persist after many partials stays row-sized (partial
//    writes retain the diff baseline instead of dropping it).
//  * Drift window rolling cap persists via the append-only fast path.
//  * First mutation after a restart falls back to a full persist and
//    still lands.
// Run: npm run build && node scripts/phase16-neural-persist-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import http from 'http'; import os from 'os'; import path from 'path';
import { createRequire } from 'module';
const require = createRequire(import.meta.url);

const PORT = 3517, BASE = `http://127.0.0.1:${PORT}`;
// Escalation webhook mock: delays only the marked alert so its delivery
// receipts land after the ingest persist (record-upsert path).
let webhookHits = 0;
const hook = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    webhookHits++;
    const body = Buffer.concat(chunks).toString();
    const delay = body.includes('P16-delayed') ? 700 : 0;
    setTimeout(() => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end('{"ok":true}'); }, delay);
  });
});
await new Promise((r) => hook.listen(0, '127.0.0.1', r));
const hookUrl = `http://127.0.0.1:${hook.address().port}/escalate`;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p16-'));
const dbFile = path.join(tmp, 'test.db');
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5617', DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase16-e2e-secret-0123456789abcdef0123456789',
  ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true' };
delete env.GEMINI_API_KEY; delete env.NEURAL_ENABLED; // neural ON
delete env.WEBHOOK_URL; delete env.NEURAL_ESCALATION_WEBHOOK_URL;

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
  await Promise.race([done, new Promise((r) => setTimeout(r, 5000))]);
  srv.kill('SIGKILL'); srv = null;
}
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
async function req(method, p, { token, body } = {}) {
  const t0 = Date.now();
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, ms: Date.now() - t0 };
}
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try { const r = await req('GET', '/api/health'); if (r.status === 200) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const login = async () =>
  (await req('POST', '/api/auth/login',
    { body: { email: 'admin@example.com', password: 'AdminPass123!' } })).json?.token;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const metrics = async (token) => (await req('GET', '/api/metrics', { token })).json;
const ev = (n, tag = 'seed') => ({
  rule: `P16 ${tag} rule ${n}`, message: `p16 ${tag} critical malware event ${n}`, level: 12,
  host: { name: `p16-${tag}-host-${n}` }, user: { name: `p16-${tag}-user-${n}` },
  source_ip: `198.51.${Math.floor(n / 250) % 250}.${(n % 250) + 1}`,
  technique: 'T1078', tactic: 'Initial Access' });

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated metrics/triage 401',
    (await req('GET', '/api/metrics')).status === 401 &&
    (await req('POST', '/api/neural/triage', { body: {} })).status === 401);
  const admin = await login();
  check('admin login', !!admin, log.slice(-300));

  // Seed 2,000 escalating alerts (neural on) via batch ingest.
  const t0 = Date.now();
  for (let b = 0; b < 4; b++) {
    const batch = Array.from({ length: 500 }, (_, i) => ev(b * 500 + i));
    const r = await req('POST', '/api/ingest/events', { token: admin, body: { events: batch } });
    if (r.status !== 201) throw new Error(`seed ${b}: ${r.status} ${r.text.slice(0, 200)}`);
  }
  console.log(`INFO seed2000Ms=${Date.now() - t0}`);
  await sleep(1800); // coalesced neural/audit saves drain
  const m0 = await metrics(admin);
  console.log('INFO persistQueue after seed', JSON.stringify(m0.persistQueue));
  check('seeded stores present', m0.stores.alerts >= 2000 && m0.stores.events >= 2000,
    JSON.stringify(m0.stores));
  check('persist metrics report scope + partial/full split',
    typeof m0.persistQueue.fullWrites === 'number' &&
    typeof m0.persistQueue.partialWrites === 'number' &&
    !!m0.persistQueue.lastWriteBreakdown?.scope,
    JSON.stringify(m0.persistQueue));

  // 30 single escalating ingests: no full-state write per alert.
  const singles = [];
  for (let n = 0; n < 30; n++) {
    const r = await req('POST', '/api/ingest/events', { token: admin, body: ev(n, 'single') });
    if (r.status !== 201) throw new Error(`single ${n}: ${r.status} ${r.text.slice(0, 200)}`);
    singles.push(r.ms);
  }
  singles.sort((a, b) => a - b);
  console.log(`INFO singleIngest p50=${singles[15]}ms p95=${singles[28]}ms`);
  await sleep(1800);
  const m1 = await metrics(admin);
  check('30 escalating single ingests: zero full-state writes',
    m1.persistQueue.fullWrites === m0.persistQueue.fullWrites,
    `full ${m0.persistQueue.fullWrites} -> ${m1.persistQueue.fullWrites}`);
  check('single ingests persisted incrementally (partial writes + record upserts)',
    m1.persistQueue.partialWrites > m0.persistQueue.partialWrites &&
    m1.persistQueue.recordUpserts > m0.persistQueue.recordUpserts,
    JSON.stringify(m1.persistQueue));
  check('single escalating ingest p50 stays row-sized (<40ms at 2k alerts)',
    singles[15] < 40, `p50=${singles[15]}`);

  // Dedupe mutation upserts the existing alert (count/lastSeen).
  const dup = ev(777001, 'dup');
  await req('POST', '/api/ingest/events', { token: admin, body: dup });
  const dup2 = await req('POST', '/api/ingest/events', { token: admin, body: dup });
  check('repeat event dedupes onto the existing alert',
    dup2.json?.count >= 2, JSON.stringify(dup2.json).slice(0, 200));

  // Delayed escalation delivery: receipts land after the ingest
  // persist and must be upserted onto the alert record.
  const cfg = await req('PUT', '/api/config', { token: admin,
    body: { webhookUrl: hookUrl, webhookEnabled: false } });
  check('escalation webhook configured', cfg.status === 200, cfg.text.slice(0, 200));
  await sleep(300);
  const mBeforeDelayed = await metrics(admin);
  const delayed = await req('POST', '/api/ingest/events', { token: admin, body: {
    rule: 'P16-delayed rule', message: 'P16-delayed critical malware', level: 14,
    host: { name: 'p16-delayed-host' }, user: { name: 'p16-delayed-user' },
    source_ip: '192.0.2.77', technique: 'T1078', tactic: 'Initial Access' } });
  check('delayed-delivery alert ingested', delayed.status === 201, delayed.text.slice(0, 200));
  await sleep(2200); // webhook 700ms + 250ms coalesce + audit window
  const mDelayed = await metrics(admin);
  check('delayed delivery persisted via record upsert, still no full write',
    mDelayed.persistQueue.recordUpserts > mBeforeDelayed.persistQueue.recordUpserts &&
    mDelayed.persistQueue.fullWrites === mBeforeDelayed.persistQueue.fullWrites,
    `upserts ${mBeforeDelayed.persistQueue.recordUpserts} -> ${mDelayed.persistQueue.recordUpserts}, ` +
    `full ${mBeforeDelayed.persistQueue.fullWrites} -> ${mDelayed.persistQueue.fullWrites}`);
  const delayedAlert = (await req('GET',
    '/api/security-events?search=P16-delayed&limit=5', { token: admin })).json?.[0];
  check('delivery receipts recorded on the alert',
    (delayedAlert?.deliveries || []).some((d) => d.ok),
    JSON.stringify(delayedAlert?.deliveries));

  // Neural triage single + batch + score: incremental, batched.
  const m2 = await metrics(admin);
  const tri = [];
  for (let n = 0; n < 20; n++) {
    const r = await req('POST', '/api/neural/triage', { token: admin, body: { record: {
      title: `p16 triage critical malware ${n}`, level: 14, severity: 'critical',
      message: 'critical malware ransomware detected', host: `p16-th-${n}` } } });
    if (r.json?.action !== 'escalate') throw new Error(`triage ${n}: ${r.text.slice(0, 200)}`);
    tri.push(r.ms);
  }
  tri.sort((a, b) => a - b);
  console.log(`INFO triage p50=${tri[10]}ms p95=${tri[18]}ms`);
  const batchItems = Array.from({ length: 100 }, (_, n) => ({
    title: `p16 batch critical malware ${n}`, level: 14, severity: 'critical',
    message: 'critical malware ransomware' }));
  const br = await req('POST', '/api/neural/triage/batch',
    { token: admin, body: { items: batchItems } });
  check('triage batch escalates all 100',
    br.status === 200 && br.json?.summary?.escalated === 100,
    JSON.stringify(br.json?.summary));
  for (let n = 0; n < 5; n++)
    await req('POST', '/api/neural/score/event', { token: admin,
      body: { title: `p16 score ${n}`, level: 3, message: 'routine heartbeat' } });
  await sleep(1800);
  const m3 = await metrics(admin);
  check('20 triage + batch100 + scores: zero full-state writes',
    m3.persistQueue.fullWrites === m2.persistQueue.fullWrites,
    `full ${m2.persistQueue.fullWrites} -> ${m3.persistQueue.fullWrites}`);
  check('triage p50 stays row-sized (<40ms at 2k alerts)', tri[10] < 40, `p50=${tri[10]}`);

  // Drift rolling cap: 1,500 more scores push the triage drift window
  // past its 1,000 cap; persisted rows stay capped at 1,000.
  for (let b = 0; b < 3; b++) {
    const items = Array.from({ length: 500 }, (_, n) => ({
      title: `p16 drift ${b}-${n}`, level: 2, message: 'routine status ok' }));
    const r = await req('POST', '/api/neural/score/batch', { token: admin, body: { items } });
    if (r.status !== 200) throw new Error(`score batch ${b}: ${r.status}`);
  }
  await sleep(1200);
  const Database = require('better-sqlite3');
  const db = new Database(dbFile, { readonly: true });
  const driftRows = db.prepare(
    "SELECT count(*) AS c FROM documents WHERE collection='neuralDriftTriage'").get().c;
  const actionRows = db.prepare(
    "SELECT count(*) AS c FROM documents WHERE collection='neuralActions'").get().c;
  const escRows = db.prepare(
    "SELECT count(*) AS c FROM documents WHERE collection='neuralEscalations'").get().c;
  db.close();
  check('drift window persists capped at 1000 rows (rolling append)',
    driftRows === 1000, `driftRows=${driftRows}`);
  check('neural actions/escalations persist as rows',
    actionRows >= 2000 && escRows >= 1000, `actions=${actionRows} esc=${escRows}`);

  // Full persist after many partials: baseline retained, row-sized.
  const inst = await req('POST', '/api/instances', { token: admin,
    body: { id: 'tenant-p16', name: 'Tenant P16' } });
  check('instance created (full write-through path)', inst.status === 201 || inst.status === 200,
    `${inst.status} ${inst.text.slice(0, 200)}`);
  await sleep(300);
  const m4 = await metrics(admin);
  const bd = m4.persistQueue.lastWriteBreakdown;
  console.log('INFO lastWriteBreakdown after full persist', JSON.stringify(bd));
  check('full persist after partials is row-sized (baseline retained)',
    bd?.scope === 'full' && bd.rowsWritten <= 50, JSON.stringify(bd));

  const statusBefore = (await req('GET', '/api/neural/status', { token: admin })).json;
  const escBefore = (await req('GET', '/api/neural/escalations', { token: admin })).json.length;

  // Restart: everything written incrementally must be there.
  await stop(); start();
  check('server ready after restart', await waitReady(), log.slice(-400));
  const admin2 = await login();
  const m5 = await metrics(admin2);
  check('alerts/events survive restart', m5.stores.alerts >= 2032 && m5.stores.events >= 2032,
    JSON.stringify(m5.stores));
  const status2 = (await req('GET', '/api/neural/status', { token: admin2 })).json;
  check('neural counters survive restart',
    status2.counters.escalated >= statusBefore.counters.escalated &&
    status2.counters.scored >= statusBefore.counters.scored,
    JSON.stringify(status2.counters));
  const esc2 = (await req('GET', '/api/neural/escalations', { token: admin2 })).json;
  check('escalations survive restart', esc2.length >= Math.min(escBefore, 1000),
    `esc=${esc2.length} before=${escBefore}`);
  const dupAfter = (await req('GET',
    '/api/security-events?search=p16%20dup&limit=5', { token: admin2 })).json?.[0];
  check('deduped alert count survives restart', (dupAfter?.count || 0) >= 2,
    JSON.stringify(dupAfter).slice(0, 200));
  const delayedAfter = (await req('GET',
    '/api/security-events?search=P16-delayed&limit=5', { token: admin2 })).json?.[0];
  check('delayed delivery receipts survive restart',
    (delayedAfter?.deliveries || []).some((d) => d.ok),
    JSON.stringify(delayedAfter?.deliveries));
  const auditLog = (await req('GET', '/api/audit-log?limit=1000', { token: admin2 })).json;
  check('audit entries persisted (incremental audit save)',
    Array.isArray(auditLog) && auditLog.some((a) => /neural\/triage/.test(a.path || '')) &&
    auditLog.some((a) => /ingest\/events/.test(a.path || '')),
    `audit=${auditLog?.length}`);
  const verify = await req('GET', '/api/audit-log/verify', { token: admin2 });
  check('audit hash chain still verifies', verify.status === 200 && verify.json?.ok === true,
    verify.text.slice(0, 200));
  const instances = (await req('GET', '/api/instances', { token: admin2 })).json;
  check('instance from full persist survives restart',
    JSON.stringify(instances).includes('tenant-p16'));

  // First mutation after restart: baseline absent -> full fallback,
  // escalation still durable across another restart.
  const firstTri = await req('POST', '/api/neural/triage', { token: admin2, body: { record: {
    title: 'p16 post-restart critical malware', level: 14, severity: 'critical',
    message: 'critical malware ransomware' } } });
  check('post-restart triage escalates', firstTri.json?.action === 'escalate',
    firstTri.text.slice(0, 200));
  await sleep(1500);
  await stop(); start();
  check('server ready after second restart', await waitReady(), log.slice(-400));
  const admin3 = await login();
  const esc3 = (await req('GET', '/api/neural/escalations', { token: admin3 })).json;
  check('post-restart escalation survives second restart',
    esc3.some((e) => /post-restart/.test(e.title || '')),
    JSON.stringify(esc3.slice(0, 2)).slice(0, 300));
  check('webhook mock received escalations', webhookHits > 0, `hits=${webhookHits}`);
} catch (e) {
  fail++;
  console.log('FAIL exception', e?.stack || e, log.slice(-800));
} finally {
  await stop();
  hook.close();
  console.log(`\nphase16-neural-persist-e2e: ${pass} pass, ${fail} fail`);
  process.exit(fail ? 1 : 0);
}

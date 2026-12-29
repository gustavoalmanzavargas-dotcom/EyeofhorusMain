#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 8C E2E (other partial depth):
//  1. Neural-triage persist bottleneck: split persistence (cold KV +
//     runtime KV + per-record action/escalation/drift collections),
//     coalesced escalation persists, persist breakdown metrics, restart
//     persistence, and legacy single-blob migration.
//  2. Hash lookup wired to the persistent IOC store (was: legacy
//     collection with no producer, always "unknown"), incl. expired IOC
//     honesty, EICAR labelling, and neural known-bad reputation.
//  3. IP blacklist/whitelist fleet enforcement: block/unblock commands
//     queued to every agent in the instance (tenant-scoped, deduped,
//     opposite commands superseded), whitelist-wins semantics.
// Run: npm run build && node scripts/phase8-depth-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs'; import os from 'os'; import path from 'path';
import { createRequire } from 'module';
const require = createRequire(import.meta.url);

const PORT = 3495, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p8c-'));
const dbFile = path.join(tmp, 'test.db');
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5595', DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase8-depth-e2e-secret-0123456789abcdef',
  ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true' };
delete env.GEMINI_API_KEY; delete env.NEURAL_ENABLED; // neural ON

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
async function req(method, p, { token, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try { const r = await req('GET', '/api/health'); if (r.status === 200) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const login = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated ip-lists/hash-lookup/metrics 401',
    (await req('POST', '/api/ip-lists/blacklist', { body: { ip: '203.0.113.1' } })).status === 401 &&
    (await req('POST', '/api/webroot/threat-intel/lookup', { body: { hash: 'a'.repeat(64) } })).status === 401 &&
    (await req('GET', '/api/metrics')).status === 401);
  const admin = await login('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));
  await req('POST', '/api/instances', { token: admin, body: { id: 'tenant-b', name: 'Tenant B' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@example.com', password: 'OperatorPass123!', role: 'operator' } });
  const operator = await login('op@example.com', 'OperatorPass123!');
  check('operator login', !!operator);

  // ---- Hash lookup over the IOC store ----
  const knownBadContent = 'phase8c-known-bad-sample';
  const knownBadSha = crypto.createHash('sha256').update(knownBadContent).digest('hex');
  const unknown = await req('POST', '/api/webroot/threat-intel/lookup',
    { token: operator, body: { hash: knownBadSha } });
  check('unknown hash: no match, unknown != clean stated',
    unknown.status === 200 && unknown.json.matchFound === false &&
    /does not mean clean/.test(unknown.json.note || ''), JSON.stringify(unknown.json));
  check('invalid hash 400',
    (await req('POST', '/api/webroot/threat-intel/lookup',
      { token: admin, body: { hash: 'not-a-hash' } })).status === 400);
  const eicar = await req('POST', '/api/webroot/threat-intel/lookup', { token: admin,
    body: { hash: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f' } });
  check('EICAR labelled test-file, not malware',
    eicar.json.matchFound === true && eicar.json.source === 'eicar-test-file' &&
    eicar.json.threatData.verdict === 'test-file', JSON.stringify(eicar.json));
  const imp = await req('POST', '/api/threat-feed/iocs', { token: admin, body: {
    iocs: [{ type: 'sha256', value: knownBadSha, source: 'manual',
      malwareFamily: 'Phase8C Test Family', severity: 'CRITICAL' }] } });
  check('hash IOC import', imp.status === 201, imp.text.slice(0, 200));
  const hit = await req('POST', '/api/webroot/threat-intel/lookup',
    { token: operator, body: { hash: knownBadSha.toUpperCase() } });
  check('lookup finds IOC-store hash with family/severity/confidence',
    hit.json.matchFound === true && hit.json.hashType === 'sha256' &&
    hit.json.threatData.malwareFamily === 'Phase8C Test Family' &&
    hit.json.threatData.severity === 'CRITICAL' &&
    typeof hit.json.threatData.confidence === 'number', JSON.stringify(hit.json));
  const hashList = await req('GET', '/api/webroot/threat-intel/hashes', { token: admin });
  check('hash list includes IOC-store hashes',
    Array.isArray(hashList.json) && hashList.json.some((h) => h.sha256 === knownBadSha),
    JSON.stringify(hashList.json).slice(0, 200));
  const verdict = await req('POST', '/api/neural/score/file', { token: admin,
    body: { filename: 'sample.bin', content: knownBadContent } });
  check('neural file scoring: IOC hash is known-bad reputation',
    verdict.json.verdict === 'malicious' &&
    /known-bad|threat-intel hash/.test(verdict.json.reputation || ''), JSON.stringify(verdict.json).slice(0, 300));
  // Expired IOC: stated as expired, never a live hit.
  const expMd5 = crypto.createHash('md5').update('phase8c-expired').digest('hex');
  await req('POST', '/api/threat-feed/iocs', { token: admin,
    body: { value: expMd5, type: 'md5', ttlDays: 0.0000001 } });
  await sleep(150);
  const exp = await req('POST', '/api/webroot/threat-intel/lookup',
    { token: admin, body: { hash: expMd5 } });
  check('expired hash IOC: no live match, expiry stated',
    exp.json.matchFound === false && !!exp.json.expiredMatch, JSON.stringify(exp.json));

  // ---- IP fleet enforcement ----
  const mkAgent = async (name, instance) => {
    const r = await req('POST', '/api/agents', { token: admin, instance, body: { name } });
    if (r.status !== 201) throw new Error(`agent ${name}: ${r.status} ${r.text.slice(0, 200)}`);
    return r.json;
  };
  const a1 = await mkAgent('fleet-a1');
  const a2 = await mkAgent('fleet-a2');
  const b1 = await mkAgent('fleet-b1', 'tenant-b');
  // Operator command visibility is per-command poll by id (the list
  // route is agent-self only); fleet responses carry the command ids.
  const pollCmd = async (agentId, cmdId, token = admin) =>
    req('GET', `/api/agents/${agentId}/commands/${cmdId}`, { token });
  const pollAny = async (cmdId, agentIds, token = admin) => {
    for (const id of agentIds) {
      const r = await pollCmd(id, cmdId, token);
      if (r.status === 200) return r.json.command || r.json;
    }
    return null;
  };
  check('operator cannot write ip-lists (admin-only)',
    (await req('POST', '/api/ip-lists/blacklist',
      { token: operator, body: { ip: '203.0.113.66' } })).status === 403);
  check('invalid IP 400',
    (await req('POST', '/api/ip-lists/blacklist',
      { token: admin, body: { ip: '999.1.1.1' } })).status === 400);
  const bl = await req('POST', '/api/ip-lists/blacklist',
    { token: admin, body: { ip: '203.0.113.66' } });
  check('blacklist add queues block_ip to instance fleet only',
    bl.status === 200 && bl.json.blacklist.includes('203.0.113.66') &&
    bl.json.enforcement.agents === 2 && bl.json.enforcement.queued === 2 &&
    /only blocked/.test(bl.json.enforcement.note), JSON.stringify(bl.json.enforcement));
  const blockCmdIds = bl.json.enforcement.commandIds;
  const blockCmds = await Promise.all(blockCmdIds.map((id) => pollAny(id, [a1.id, a2.id])));
  check('block commands queued for a1/a2, none for tenant-b agent',
    blockCmdIds.length === 2 &&
    blockCmds.every((c) => c && c.type === 'block_ip' &&
      c.params.ip === '203.0.113.66' && c.status === 'queued') &&
    (await pollCmd(b1.id, blockCmdIds[0])).status === 404,
    JSON.stringify(blockCmds));
  const bl2 = await req('POST', '/api/ip-lists/blacklist',
    { token: admin, body: { ip: '203.0.113.66' } });
  check('re-add dedupes pending fleet commands',
    bl2.json.alreadyListed === true && bl2.json.enforcement.queued === 0 &&
    bl2.json.enforcement.alreadyPending === 2, JSON.stringify(bl2.json.enforcement));
  const wl = await req('POST', '/api/ip-lists/whitelist',
    { token: admin, body: { ip: '203.0.113.66' } });
  check('whitelist wins: blacklist entry removed, unblock queued, queued block superseded',
    wl.json.wasBlacklisted === true && !wl.json.blacklist.includes('203.0.113.66') &&
    wl.json.whitelist.includes('203.0.113.66') &&
    wl.json.enforcement.action === 'unblock_ip' && wl.json.enforcement.queued === 2 &&
    wl.json.enforcement.superseded === 2, JSON.stringify(wl.json.enforcement));
  const cancelledCmds = await Promise.all(blockCmdIds.map((id) => pollAny(id, [a1.id, a2.id])));
  const unblockCmds = await Promise.all(
    wl.json.enforcement.commandIds.map((id) => pollAny(id, [a1.id, a2.id])));
  check('superseded block commands are cancelled, unblock queued',
    cancelledCmds.every((c) => c && c.status === 'cancelled') &&
    unblockCmds.every((c) => c && c.type === 'unblock_ip' && c.status === 'queued'),
    JSON.stringify({ cancelledCmds, unblockCmds }));
  check('blacklisting a whitelisted IP is 409',
    (await req('POST', '/api/ip-lists/blacklist',
      { token: admin, body: { ip: '203.0.113.66' } })).status === 409);
  await req('DELETE', '/api/ip-lists/whitelist/203.0.113.66', { token: admin });
  const bl3 = await req('POST', '/api/ip-lists/blacklist',
    { token: admin, body: { ip: '203.0.113.66' } });
  check('blacklist after whitelist removal queues block, supersedes queued unblock',
    bl3.json.enforcement.queued === 2 && bl3.json.enforcement.superseded === 2,
    JSON.stringify(bl3.json.enforcement));
  const del = await req('DELETE', '/api/ip-lists/blacklist/203.0.113.66', { token: admin });
  check('blacklist delete queues unblock to fleet',
    del.json.wasListed === true && del.json.enforcement.action === 'unblock_ip' &&
    del.json.enforcement.queued === 2, JSON.stringify(del.json.enforcement));
  const del2 = await req('DELETE', '/api/ip-lists/blacklist/203.0.113.66', { token: admin });
  check('deleting unlisted IP is a stated no-op',
    del2.json.wasListed === false && del2.json.enforcement === null);

  // ---- Neural persist bottleneck ----
  const batch = [];
  for (let n = 0; n < 500; n++) batch.push({
    rule: `P8C rule ${n}`, message: `p8c critical malware event ${n}`, level: 12,
    host: { name: `p8c-host-${n}` }, user: { name: `p8c-user-${n}` },
    source_ip: `198.51.${Math.floor(n / 250)}.${(n % 250) + 1}`,
    technique: 'T1078', tactic: 'Initial Access' });
  const t0 = Date.now();
  const seeded = await req('POST', '/api/ingest/events', { token: admin, body: { events: batch } });
  check('batch seed 500 escalating alerts (neural on)',
    seeded.status === 201 && seeded.json.ingested === 500, seeded.text.slice(0, 200));
  console.log(`INFO batch500Ms=${Date.now() - t0}`);
  const t1 = Date.now();
  for (let n = 0; n < 60; n++) {
    const r = await req('POST', '/api/ingest/events', { token: admin, body: {
      rule: `P8C single ${n}`, message: `p8c single critical malware ${n}`, level: 12,
      host: { name: `p8c-single-${n}` }, user: { name: `p8c-suser-${n}` },
      source_ip: `192.0.2.${n + 1}`, technique: 'T1078', tactic: 'Initial Access' } });
    if (r.status !== 201) throw new Error(`single ${n}: ${r.status} ${r.text.slice(0, 200)}`);
  }
  console.log(`INFO single60Ms=${Date.now() - t1}`);
  await sleep(1600); // coalesced escalation/audit persists drain
  const status = (await req('GET', '/api/neural/status', { token: admin })).json;
  check('neural counters recorded every escalation',
    status.counters.escalated >= 560 && status.counters.scored >= 560,
    JSON.stringify(status.counters));
  const actions = (await req('GET', '/api/neural/actions?limit=5', { token: admin })).json;
  const escalations = (await req('GET', '/api/neural/escalations', { token: admin })).json;
  check('action + escalation records present',
    actions.total >= 560 && escalations.length >= 560,
    `actions=${actions.total} escalations=${escalations.length}`);
  // One more single ingest: its write-through persist must be row-sized,
  // not blob-sized (breakdown metrics).
  await req('POST', '/api/ingest/events', { token: admin, body: {
    rule: 'P8C probe', message: 'p8c probe critical malware', level: 12,
    host: { name: 'p8c-probe' }, user: { name: 'p8c-probe-user' },
    source_ip: '192.0.2.250', technique: 'T1078', tactic: 'Initial Access' } });
  await sleep(1600);
  const metrics = (await req('GET', '/api/metrics', { token: admin })).json;
  const bd = metrics.persistQueue?.lastWriteBreakdown;
  console.log('INFO persistQueue', JSON.stringify(metrics.persistQueue));
  check('persist breakdown reported; last write is row-sized',
    !!bd && bd.rowsWritten <= 25 && bd.kvKeysWritten <= 8, JSON.stringify(bd));
  const Database = require('better-sqlite3');
  const db = new Database(dbFile, { readonly: true });
  const kvSizes = Object.fromEntries(db.prepare(
    'SELECT key, length(value) AS n FROM app_state').all().map((r) => [r.key, r.n]));
  const docCounts = Object.fromEntries(db.prepare(
    'SELECT collection, count(*) AS c FROM documents GROUP BY collection').all()
    .map((r) => [r.collection, r.c]));
  db.close();
  console.log('INFO kvSizes', JSON.stringify(kvSizes));
  check('neural cold KV is model-sized, not action-log-sized',
    kvSizes.neural > 0 && kvSizes.neural < 120000 && kvSizes.neuralRuntime < 2000,
    JSON.stringify(kvSizes));
  check('hot neural records persist as diffed collection rows',
    docCounts.neuralActions >= 560 && docCounts.neuralEscalations >= 560 &&
    docCounts.neuralDriftTriage >= 500, JSON.stringify(docCounts));

  // ---- Restart persistence ----
  const countersBefore = status.counters;
  await stop(); start();
  check('server ready after restart', await waitReady(), log.slice(-400));
  const admin2 = await login('admin@example.com', 'AdminPass123!');
  const status2 = (await req('GET', '/api/neural/status', { token: admin2 })).json;
  check('neural counters/models survive restart',
    status2.counters.escalated >= countersBefore.escalated &&
    !!status2.models.triage, JSON.stringify(status2.counters));
  const actions2 = (await req('GET', '/api/neural/actions?limit=5', { token: admin2 })).json;
  const esc2 = (await req('GET', '/api/neural/escalations', { token: admin2 })).json;
  check('actions/escalations survive restart',
    actions2.total >= 560 && esc2.length >= 560,
    `actions=${actions2.total} escalations=${esc2.length}`);
  const hit2 = await req('POST', '/api/webroot/threat-intel/lookup',
    { token: admin2, body: { hash: knownBadSha } });
  check('hash IOC lookup survives restart', hit2.json.matchFound === true);
  const cmdAfterRestart = await pollAny(del.json.enforcement.commandIds[0],
    [a1.id, a2.id], admin2);
  check('fleet commands survive restart',
    !!cmdAfterRestart && cmdAfterRestart.type === 'unblock_ip',
    JSON.stringify(cmdAfterRestart));

  // ---- Legacy single-blob migration ----
  await stop();
  const db2 = new Database(dbFile);
  const cold = JSON.parse(db2.prepare(
    "SELECT value FROM app_state WHERE key='neural'").get().value);
  const legacyActions = db2.prepare(
    "SELECT data FROM documents WHERE collection='neuralActions' ORDER BY sort_order")
    .all().map((r) => JSON.parse(r.data));
  const legacyEsc = db2.prepare(
    "SELECT data FROM documents WHERE collection='neuralEscalations' ORDER BY sort_order")
    .all().map((r) => JSON.parse(r.data));
  const runtime = JSON.parse(db2.prepare(
    "SELECT value FROM app_state WHERE key='neuralRuntime'").get().value);
  const legacy = { ...cold, actions: legacyActions, escalations: legacyEsc,
    counters: runtime.counters, feedbackSinceTrain: runtime.feedbackSinceTrain,
    driftWindow: { malware: [], triage: [] }, lastDriftLogAt: {} };
  db2.prepare("UPDATE app_state SET value=? WHERE key='neural'")
    .run(JSON.stringify(legacy));
  db2.prepare("DELETE FROM app_state WHERE key='neuralRuntime'").run();
  db2.prepare("DELETE FROM documents WHERE collection IN " +
    "('neuralActions','neuralEscalations','neuralDriftMalware','neuralDriftTriage')").run();
  db2.close();
  start();
  check('server ready on legacy neural blob', await waitReady(), log.slice(-400));
  const admin3 = await login('admin@example.com', 'AdminPass123!');
  const status3 = (await req('GET', '/api/neural/status', { token: admin3 })).json;
  const actions3 = (await req('GET', '/api/neural/actions?limit=5', { token: admin3 })).json;
  check('legacy blob migrates: counters + actions restored',
    status3.counters.escalated >= 560 && actions3.total >= 560,
    `counters=${JSON.stringify(status3.counters)} actions=${actions3.total}`);
  await req('POST', '/api/ingest/events', { token: admin3, body: {
    rule: 'P8C post-migration', message: 'p8c post-migration critical malware', level: 12,
    host: { name: 'p8c-migrated' }, user: { name: 'p8c-migrated-user' },
    source_ip: '192.0.2.251', technique: 'T1078', tactic: 'Initial Access' } });
  await sleep(1600);
  const db3 = new Database(dbFile, { readonly: true });
  const neuralKv = JSON.parse(db3.prepare(
    "SELECT value FROM app_state WHERE key='neural'").get().value);
  const migratedRows = db3.prepare(
    "SELECT count(*) AS c FROM documents WHERE collection='neuralActions'").get().c;
  db3.close();
  check('post-migration persist rewrites split shape (no actions in KV blob)',
    !('actions' in neuralKv) && !('escalations' in neuralKv) && migratedRows >= 560,
    `kvKeys=${Object.keys(neuralKv)} rows=${migratedRows}`);
} catch (e) {
  fail++;
  console.log('FAIL exception', e?.stack || e, log.slice(-800));
} finally {
  await stop();
  console.log(`\nphase8-depth-e2e: ${pass} pass, ${fail} fail`);
  process.exit(fail ? 1 : 0);
}

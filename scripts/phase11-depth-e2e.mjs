#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 11 depth E2E (functional, localhost only):
//  1. Neural feedback integrity: strict labels (garbage/unconfirmed
//     refused, not_malicious is negative), same-record dedupe,
//     second-analyst conflict quarantine + admin resolve/retract,
//     alert feedback not double-counted by harvest.
//  2. Backup restore-drill automation: auto-drill on backup (scratch
//     DB insert), scheduled drill, import of a downloaded .eohbk on a
//     "fresh" registry (tampered import refused), pre-restore safety
//     backup carried into the restored DB and undoable after restart.
//  3. Agent self-update health gate: signed update applies as
//     pending-confirmation (console version unchanged), confirms on
//     daemon enroll+heartbeat; a crash-looping build auto-rolls-back
//     after the boot budget and reports auto-rolled-back.
// Run: npm run build && node scripts/phase11-depth-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http';

const PORT = 3511, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p11-'));
const backupKey = crypto.randomBytes(32).toString('base64');
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5611', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  BACKUP_DIR: path.join(tmp, 'backups'),
  EYEOFHORUS_BACKUP_KEY: backupKey,
  BACKUP_SCHEDULER_TICK_MS: '500',
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase11-test-secret-0123456789abcdef',
  AGENT_ENROLLMENT_KEY: 'enroll-key-p11',
  ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true' };
delete env.GEMINI_API_KEY; delete env.NEURAL_ENABLED;

let srv = null, log = '';
function start() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => log += d);
  srv.stderr.on('data', (d) => log += d);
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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function req(method, p, { token, body, raw, headers } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    ...(raw ? {} : { 'Content-Type': 'application/json' }),
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(headers || {}) },
    body: raw !== undefined ? raw : body !== undefined ? JSON.stringify(body) : undefined });
  const buf = Buffer.from(await r.arrayBuffer());
  let json = null; try { json = JSON.parse(buf.toString('utf8')); } catch {}
  return { status: r.status, json, buf, text: buf.toString('utf8') };
}
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try { const r = await req('GET', '/api/health'); if (r.status === 200) return true; } catch {}
    await sleep(500);
  }
  return false;
}
const login = async (email = 'admin@example.com', password = 'AdminPass123!') =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
async function waitFor(name, fn, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    try { if (await fn()) return true; } catch {}
    await sleep(500);
  }
  console.log(`TIMEOUT waiting: ${name}`);
  return false;
}

// --- Mock update server (signed manifests, phase 11 agent test) ---
const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const pubPem = publicKey.export({ type: 'spki', format: 'pem' });
let updateArtifact = null; // {version, bytes}
const updateReports = [];
const updateServer = http.createServer((rq, rs) => {
  const url = new URL(rq.url, 'http://127.0.0.1');
  if (url.pathname === '/manifest') {
    if (!updateArtifact) { rs.writeHead(204); return rs.end(); }
    const manifest = { version: updateArtifact.version, channel: 'stable',
      url: '/artifact', sha256: crypto.createHash('sha256').update(updateArtifact.bytes).digest('hex'),
      releasedAt: new Date().toISOString() };
    manifest.signature = crypto.sign(null, Buffer.from(JSON.stringify(manifest)), privateKey).toString('base64');
    rs.writeHead(200, { 'Content-Type': 'application/json' });
    return rs.end(JSON.stringify(manifest));
  }
  if (url.pathname === '/artifact') { rs.writeHead(200); return rs.end(updateArtifact.bytes); }
  if (url.pathname === '/report') {
    let b = ''; rq.on('data', (d) => b += d);
    rq.on('end', () => { try { updateReports.push(JSON.parse(b)); } catch {}
      rs.writeHead(200, { 'Content-Type': 'application/json' }); rs.end('{}'); });
    return;
  }
  rs.writeHead(404); rs.end();
});
await new Promise((r) => updateServer.listen(0, '127.0.0.1', r));
const UPDATE_URL = `http://127.0.0.1:${updateServer.address().port}`;

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  let admin = await login();
  check('admin login', !!admin);

  // ================= 1. Neural feedback integrity =================
  const ds0 = (await req('GET', '/api/neural/datasets', { token: admin })).json;
  const garbage = await req('POST', '/api/neural/feedback', { token: admin,
    body: { record: { rule: 'X', level: 5 }, disposition: 'maybe-ish' } });
  check('garbage disposition refused 400', garbage.status === 400, garbage.text.slice(0, 200));
  const unconfirmed = await req('POST', '/api/neural/feedback', { token: admin,
    body: { record: { rule: 'X', level: 5 }, disposition: 'unconfirmed' } });
  check('unconfirmed refused (not read as confirmed)', unconfirmed.status === 400);
  const ds1 = (await req('GET', '/api/neural/datasets', { token: admin })).json;
  check('refused feedback recorded nothing', ds1.realSamples === ds0.realSamples,
    `${ds0.realSamples} -> ${ds1.realSamples}`);

  const record = { rule: 'Suspicious PowerShell', level: 9, message: 'encoded command' };
  const fb1 = await req('POST', '/api/neural/feedback', { token: admin,
    body: { record, disposition: 'true_positive', note: 'real' } });
  check('record feedback recorded', fb1.status === 201 && fb1.json.label === 1, fb1.text.slice(0, 200));
  const fb2 = await req('POST', '/api/neural/feedback', { token: admin,
    body: { record, disposition: 'true_positive' } });
  check('same record re-feedback dedupes to same sample',
    fb2.json.recorded === fb1.json.recorded, `${fb1.json.recorded} vs ${fb2.json.recorded}`);
  const ds2 = (await req('GET', '/api/neural/datasets', { token: admin })).json;
  check('dedupe: exactly one new sample', ds2.realSamples === ds0.realSamples + 1,
    `${ds0.realSamples} -> ${ds2.realSamples}`);

  // Neural feedback is admin-only (server RBAC); the conflicting
  // second analyst is therefore a second admin.
  await req('POST', '/api/users', { token: admin, body: {
    email: 'analyst2@example.com', password: 'Analyst2123!', role: 'admin' } });
  const analyst2 = await login('analyst2@example.com', 'Analyst2123!');
  await req('POST', '/api/users', { token: admin, body: {
    email: 'operator@example.com', password: 'Operator123!', role: 'operator' } });
  const operator = await login('operator@example.com', 'Operator123!');
  const conflict = await req('POST', '/api/neural/feedback', { token: analyst2,
    body: { record, disposition: 'false_positive', note: 'looks benign to me' } });
  check('second analyst disagreement quarantines, does not flip',
    conflict.status === 201 && conflict.json.quarantined === true && conflict.json.label === 1,
    conflict.text.slice(0, 250));
  const ds3 = (await req('GET', '/api/neural/datasets', { token: admin })).json;
  check('dataset reports quarantined sample', ds3.quarantinedSamples === 1, JSON.stringify(ds3.quarantinedSamples));
  const qList = (await req('GET', '/api/neural/feedback?quarantined=1', { token: admin })).json;
  check('quarantined list shows conflict contributors',
    qList.total === 1 && qList.samples[0].conflict.labels.length === 2, JSON.stringify(qList).slice(0, 300));
  const opResolve = await req('POST', `/api/neural/feedback/${fb1.json.recorded}/resolve`,
    { token: operator, body: { label: 0 } });
  check('operator cannot resolve conflict', opResolve.status === 403, String(opResolve.status));
  const resolved = await req('POST', `/api/neural/feedback/${fb1.json.recorded}/resolve`,
    { token: admin, body: { disposition: 'false_positive' } });
  check('admin resolves conflict to false_positive',
    resolved.status === 200 && resolved.json.resolved.y === 0 && !resolved.json.resolved.quarantined,
    resolved.text.slice(0, 200));

  const notMal = await req('POST', '/api/neural/feedback', { token: admin, body: {
    kind: 'malware', content: 'perfectly ordinary text file contents', filename: 'notes.txt',
    disposition: 'not_malicious' } });
  check('not_malicious malware feedback is negative', notMal.status === 201 && notMal.json.label === 0,
    notMal.text.slice(0, 200));
  const retract = await req('DELETE', `/api/neural/feedback/${notMal.json.recorded}`, { token: admin });
  check('admin retracts feedback sample', retract.status === 200 && retract.json.success === true);

  // Alert feedback vs harvest double-count.
  await req('POST', '/api/neural/datasets/harvest', { token: admin, body: {} });
  const dsBefore = (await req('GET', '/api/neural/datasets', { token: admin })).json;
  const ing = await req('POST', '/api/ingest/events', { token: admin, body: {
    message: 'brute force login failures', level: 10, rule: 'Brute Force', agentName: 'host-p11' } });
  const alert = ing.json?.id ? ing.json : null;
  check('ingested alert exists for feedback', !!alert?.id, JSON.stringify(ing.json).slice(0, 200));
  if (alert?.id) {
    const afb = await req('POST', '/api/neural/feedback', { token: admin,
      body: { alertId: alert.id, disposition: 'true_positive' } });
    check('alert feedback recorded', afb.status === 201, afb.text.slice(0, 200));
    await req('POST', '/api/neural/datasets/harvest', { token: admin, body: {} });
    const dsAfter = (await req('GET', '/api/neural/datasets', { token: admin })).json;
    check('harvest does not double-count alert feedback',
      dsAfter.realSamples === dsBefore.realSamples + 1,
      `${dsBefore.realSamples} -> ${dsAfter.realSamples}`);
  }

  // ================= 2. Backup drill automation =================
  const caseA = await req('POST', '/api/cases', { token: admin, body: {
    title: 'p11-marker-A', description: 'phase11', severity: 'Low', status: 'Open' } });
  check('marker case A created', [200, 201].includes(caseA.status), caseA.text.slice(0, 150));
  const st0 = (await req('GET', '/api/backup/status', { token: admin })).json;
  check('backup status: drill automation defaults on',
    st0.drill?.enabled === true && st0.drill?.autoDrillOnBackup === true, JSON.stringify(st0.drill));
  const run = await req('POST', '/api/backup/run', { token: admin, body: {} });
  check('backup run complete', run.status === 201 && run.json.status === 'complete', run.text.slice(0, 250));
  check('auto-drill after backup passed in scratch DB',
    run.json.lastDrill?.ok === true && run.json.lastDrill?.mode === 'scratch-db' &&
    run.json.lastDrill.checks.some((c) => c.name === 'scratch-restore:documents' && c.ok),
    JSON.stringify(run.json.lastDrill).slice(0, 400));
  const drills = (await req('GET', '/api/backup/drills', { token: admin })).json;
  check('drill history records auto-after-backup',
    drills.history.some((h) => h.trigger === 'auto-after-backup' && h.ok), JSON.stringify(drills).slice(0, 250));

  const dl = await req('GET', `/api/backup/backups/${run.json.id}/download`, { token: admin });
  check('backup download', dl.status === 200 && dl.buf.length === run.json.sizeBytes);
  const dupImport = await req('POST', '/api/backup/import', { token: admin, raw: dl.buf,
    headers: { 'Content-Type': 'application/octet-stream' } });
  check('re-import of registered backup is 409', dupImport.status === 409, String(dupImport.status));
  const tampered = Buffer.from(dl.buf); tampered[tampered.length - 5] ^= 0xff;
  const badImport = await req('POST', '/api/backup/import', { token: admin, raw: tampered,
    headers: { 'Content-Type': 'application/octet-stream' } });
  check('tampered import refused 400', badImport.status === 400, badImport.text.slice(0, 200));

  // Scheduled drill: shrink interval, scheduler tick is 500ms.
  await req('PUT', '/api/backup/config', { token: admin, body: { drillIntervalHours: 0.001 } });
  const scheduled = await waitFor('scheduled drill', async () => {
    const d = (await req('GET', '/api/backup/drills', { token: admin })).json;
    return d.history.some((h) => h.trigger === 'scheduled' && h.ok);
  }, 20000);
  check('scheduled restore drill ran automatically', scheduled);
  await req('PUT', '/api/backup/config', { token: admin, body: { drillIntervalHours: 168 } });

  // Fresh-registry import: delete the record, import the file back.
  const del = await req('DELETE', `/api/backup/backups/${run.json.id}`, { token: admin });
  check('backup record deleted (fresh console simulation)', del.status === 200);
  const imp = await req('POST', '/api/backup/import', { token: admin, raw: dl.buf,
    headers: { 'Content-Type': 'application/octet-stream', 'x-backup-filename': run.json.fileName } });
  check('import registers + drills backup', imp.status === 201 && imp.json.drill?.ok === true &&
    imp.json.targets.includes('imported'), imp.text.slice(0, 300));
  const importedId = imp.json.id;

  const rt = await req('POST', `/api/backup/backups/${importedId}/restore-test`, { token: admin, body: {} });
  check('restore-test is a full scratch-DB drill',
    rt.json.ok === true && rt.json.drill?.mode === 'scratch-db', rt.text.slice(0, 300));

  // Pre-restore safety + undo.
  await req('POST', '/api/cases', { token: admin, body: {
    title: 'p11-marker-B', description: 'after backup', severity: 'Low', status: 'Open' } });
  const restore = await req('POST', `/api/backup/backups/${importedId}/restore`,
    { token: admin, body: { confirm: 'RESTORE' } });
  check('restore with pre-restore safety backup',
    restore.status === 200 && restore.json.success === true && !!restore.json.safetyBackup?.id,
    restore.text.slice(0, 300));
  const safetyId = restore.json.safetyBackup.id;
  await stop(); start();
  check('server back after restore restart', await waitReady(), log.slice(-300));
  admin = await login();
  const cases1 = (await req('GET', '/api/cases', { token: admin })).json;
  const titles1 = (Array.isArray(cases1) ? cases1 : cases1.cases || []).map((c) => c.title);
  check('restored DB has A, not B', titles1.includes('p11-marker-A') && !titles1.includes('p11-marker-B'),
    titles1.join(','));
  const backups1 = (await req('GET', '/api/backup/backups', { token: admin })).json;
  check('safety backup record carried into restored DB',
    backups1.some((b) => b.id === safetyId), backups1.map((b) => b.id).join(','));
  const undo = await req('POST', `/api/backup/backups/${safetyId}/restore`,
    { token: admin, body: { confirm: 'RESTORE' } });
  check('undo restore from safety backup', undo.status === 200 && undo.json.success === true,
    undo.text.slice(0, 250));
  await stop(); start();
  check('server back after undo restart', await waitReady(), log.slice(-300));
  admin = await login();
  const cases2 = (await req('GET', '/api/cases', { token: admin })).json;
  const titles2 = (Array.isArray(cases2) ? cases2 : cases2.cases || []).map((c) => c.title);
  check('undo brought B back', titles2.includes('p11-marker-B'), titles2.join(','));

  // ================= 3. Agent update health gate =================
  const agentDir = path.join(tmp, 'agent');
  const stateDir = path.join(tmp, 'agent-state');
  fs.mkdirSync(agentDir, { recursive: true });
  const agentSrc = fs.readFileSync('agent/eyeofhorus-agent.mjs', 'utf8');
  const agentFile = path.join(agentDir, 'eyeofhorus-agent.mjs');
  fs.writeFileSync(agentFile, agentSrc);
  const cfgPath = path.join(tmp, 'agent-config.json');
  fs.writeFileSync(cfgPath, JSON.stringify({
    server: BASE, key: 'enroll-key-p11', stateDir, statusPort: 0,
    watchdog: false, heartbeatSec: 2, pollSec: 1, fimIntervalSec: 0,
    scanIntervalHours: 0, scaIntervalHours: 0, signatureIntervalHours: 0,
    persistenceIntervalHours: 0, updateServerUrl: UPDATE_URL,
    updateChannel: 'stable', updatePublicKeyPem: pubPem, updateCheckHours: 0,
  }, null, 2));
  const agentEnv = { ...process.env, EOH_WATCHDOG: 'off' };
  // Async spawn: spawnSync would block this process's event loop and
  // starve the mock update server the agent is fetching from.
  const runAgent = (args, timeout = 60000) => new Promise((resolve) => {
    const child = spawn('node', [agentFile, ...args, '--config', cfgPath], { env: agentEnv });
    let stdout = '', stderr = '';
    const killer = setTimeout(() => child.kill('SIGKILL'), timeout);
    child.stdout.on('data', (d) => stdout += d);
    child.stderr.on('data', (d) => stderr += d);
    child.on('close', (status) => { clearTimeout(killer); resolve({ status, stdout, stderr }); });
  });
  const enroll = await runAgent(['enroll']);
  check('agent enrolls', enroll.status === 0, (enroll.stderr || enroll.stdout || '').slice(0, 300));
  const agentCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  check('agent id + per-agent key saved', !!agentCfg.agentId && agentCfg.key !== 'enroll-key-p11');

  const versionOf = () => /AGENT_VERSION\s*=\s*'([^']+)'/.exec(fs.readFileSync(agentFile, 'utf8'))[1];
  const statusRow = async () => {
    const s = (await req('GET', '/api/agent-updates/status', { token: admin })).json;
    return (s.agents || []).find((a) => a.agentId === agentCfg.agentId);
  };

  // Good update 1.0.0 -> 1.0.1
  updateArtifact = { version: '1.0.1',
    bytes: Buffer.from(agentSrc.replace("AGENT_VERSION = '1.0.0'", "AGENT_VERSION = '1.0.1'")) };
  const apply1 = await runAgent(['check-update', '--apply']);
  const apply1Json = JSON.parse(apply1.stdout || '{}');
  check('update applies as pending-confirmation',
    apply1Json.state === 'applied-pending-confirmation',
    `status=${apply1.status} out=${apply1.stdout.slice(0, 200)} err=${(apply1.stderr || '').slice(0, 400)} srvlog=${log.slice(-300)}`);
  check('agent file swapped to 1.0.1', versionOf() === '1.0.1');
  check('pending marker written',
    fs.existsSync(path.join(stateDir, 'update-pending.json')));
  const rowPending = await statusRow();
  check('console version unchanged while pending + compliance flags it',
    rowPending?.version === '1.0.0' && rowPending?.compliance === 'update-pending-confirmation',
    JSON.stringify(rowPending).slice(0, 300));

  // Mis-published artifact (manifest 1.0.2, build says 1.0.1) refused.
  // (Pending marker blocks stacking first; clear by confirming below.)

  let daemon = spawn('node', [agentFile, 'run', '--config', cfgPath],
    { env: agentEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  let daemonLog = ''; daemon.stdout.on('data', (d) => daemonLog += d);
  daemon.stderr.on('data', (d) => daemonLog += d);
  const confirmed = await waitFor('update confirmation', async () => {
    const row = await statusRow();
    return row?.version === '1.0.1' && row?.update?.state === 'applied';
  }, 60000);
  check('daemon enroll+heartbeat confirms update', confirmed, daemonLog.slice(-400));
  check('pending marker cleared after confirm',
    !fs.existsSync(path.join(stateDir, 'update-pending.json')));
  const lock1 = JSON.parse(fs.readFileSync(path.join(stateDir, 'daemon.lock'), 'utf8'));
  try { process.kill(lock1.pid, 'SIGKILL'); } catch {}
  await sleep(1000);

  // Mis-published artifact refused by version probe.
  updateArtifact = { version: '1.0.2',
    bytes: Buffer.from(agentSrc.replace("AGENT_VERSION = '1.0.0'", "AGENT_VERSION = '1.0.9'")) };
  const applyBad = await runAgent(['check-update', '--apply']);
  const applyBadJson = JSON.parse(applyBad.stdout || '{}');
  check('mis-published artifact refused by version probe',
    applyBadJson.state === 'refused' && /AGENT_VERSION/.test(applyBadJson.detail || ''),
    applyBad.stdout.slice(0, 300));
  check('agent still on 1.0.1 after refusal', versionOf() === '1.0.1');

  // Crash-looping update 1.0.2: exits immediately on `run`.
  const crashSrc = agentSrc
    .replace("AGENT_VERSION = '1.0.0'", "AGENT_VERSION = '1.0.2'")
    .replace('async function runDaemon(cfg) {',
      "async function runDaemon(cfg) { console.error('simulated crash on startup'); process.exit(1);");
  updateArtifact = { version: '1.0.2', bytes: Buffer.from(crashSrc) };
  const apply2 = await runAgent(['check-update', '--apply']);
  check('crash build applies as pending',
    JSON.parse(apply2.stdout || '{}').state === 'applied-pending-confirmation',
    apply2.stdout.slice(0, 250));
  for (let i = 1; i <= 3; i++) {
    const boot = await runAgent(['run'], 30000);
    check(`crash boot ${i} exits non-zero, still on 1.0.2`,
      boot.status === 1 && versionOf() === '1.0.2', `status=${boot.status}`);
  }
  // 4th boot exceeds budget: auto-rollback + restart into 1.0.1 daemon.
  const boot4 = await runAgent(['run'], 30000);
  check('boot over budget auto-rolls-back to 1.0.1',
    versionOf() === '1.0.1', `status=${boot4.status} out=${(boot4.stdout || '').slice(-300)}`);
  check('failed build preserved for forensics',
    fs.existsSync(path.join(stateDir, 'updates', 'failed-1.0.2', 'eyeofhorus-agent.mjs')));
  const autoReported = await waitFor('auto-rollback report', async () => {
    const row = await statusRow();
    return row?.version === '1.0.1' && row?.update?.state === 'auto-rolled-back';
  }, 60000);
  check('console shows auto-rolled-back on 1.0.1', autoReported,
    JSON.stringify(await statusRow()).slice(0, 300));
  const rowFinal = await statusRow();
  check('update history retained on agent',
    (rowFinal?.updateHistory || []).some((h) => h.state === 'applied') &&
    (rowFinal?.updateHistory || []).some((h) => h.state === 'auto-rolled-back'),
    JSON.stringify(rowFinal?.updateHistory).slice(0, 300));
  try {
    const lock = JSON.parse(fs.readFileSync(path.join(stateDir, 'daemon.lock'), 'utf8'));
    process.kill(lock.pid, 'SIGKILL');
  } catch {}
} finally {
  await stop();
  updateServer.close();
}
console.log(`\nphase11-depth: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

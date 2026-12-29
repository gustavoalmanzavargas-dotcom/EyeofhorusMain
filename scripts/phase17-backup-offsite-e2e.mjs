#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 17C offsite-backup E2E against an in-process mock S3 endpoint
// (SigV4-verifying, path-style -- the LightNas shape): honest
// not-configured / missing-credentials states, LightNas preset +
// connection probe with read-back, SCHEDULED encrypted backup uploaded
// and hash-verified from the remote copy, auto restore-drill from the
// REMOTE object, corrupt-remote detection, remote-only download/drill
// after local loss, retention pruning remote objects, retention/delete
// refusing to orphan remote objects when DELETE fails, and a
// no-credentials instance whose backup stays local with offsite failed.
// Run: npm run build && node scripts/phase17-backup-offsite-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

// --- Mock S3 (path-style, SigV4 verified) ----------------------------------
const ACCESS = 'test-access-key', SECRET = 'test-secret-key';
const objects = new Map(); // "bucket/key" -> Buffer
let failDelete = false, badSignatures = 0, signedRequests = 0;
const mock = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const url = new URL(req.url, 'http://127.0.0.1');
    // Verify SigV4 exactly as a real S3 endpoint would.
    const auth = req.headers.authorization || '';
    const m = auth.match(/Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]+)/);
    const payloadHash = req.headers['x-amz-content-sha256'] || '';
    let sigOk = false;
    if (m && m[1] === ACCESS && payloadHash === sha256(body)) {
      const signed = m[4].split(';');
      const canonical = [req.method, url.pathname, '',
        signed.map((h) => `${h}:${req.headers[h]}`).join('\n') + '\n',
        m[4], payloadHash].join('\n');
      const scope = `${m[2]}/${m[3]}/s3/aws4_request`;
      const toSign = ['AWS4-HMAC-SHA256', req.headers['x-amz-date'], scope,
        sha256(canonical)].join('\n');
      const hmac = (k, d) => crypto.createHmac('sha256', k).update(d).digest();
      const key = hmac(hmac(hmac(hmac(`AWS4${SECRET}`, m[2]), m[3]), 's3'), 'aws4_request');
      sigOk = crypto.createHmac('sha256', key).update(toSign).digest('hex') === m[5];
    }
    signedRequests++;
    if (!sigOk) { badSignatures++; res.writeHead(403); res.end('<Error>SignatureDoesNotMatch</Error>'); return; }
    const objectKey = decodeURIComponent(url.pathname.replace(/^\//, ''));
    if (req.method === 'PUT') { objects.set(objectKey, body); res.writeHead(200); res.end(); }
    else if (req.method === 'GET') {
      const v = objects.get(objectKey);
      if (!v) { res.writeHead(404); res.end('<Error>NoSuchKey</Error>'); }
      else { res.writeHead(200, { 'Content-Length': v.length }); res.end(v); }
    } else if (req.method === 'DELETE') {
      if (failDelete) { res.writeHead(500); res.end('<Error>InternalError</Error>'); }
      else { objects.delete(objectKey); res.writeHead(204); res.end(); }
    } else { res.writeHead(405); res.end(); }
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const MOCK = `http://127.0.0.1:${mock.address().port}`;

// --- Server boot helper ------------------------------------------------------
async function boot(port, extraEnv) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p17c-'));
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(port),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    BACKUP_DIR: path.join(tmp, 'backups'),
    EYEOFHORUS_BACKUP_KEY: crypto.randomBytes(32).toString('base64'),
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'p17c-test-secret-p17c-test-secret-p17c-test', BACKUP_SCHEDULER_TICK_MS: '250',
    OUTBOUND_ALLOW_HOSTS: '127.0.0.1', ...extraEnv };
  delete env.BACKUP_S3_ACCESS_KEY; delete env.BACKUP_S3_SECRET_KEY;
  Object.assign(env, extraEnv);
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  const BASE = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const req = async (method, p, token, body) => {
    const r = await fetch(BASE + p, { method, headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    let json = null; try { json = await r.json(); } catch {}
    return { status: r.status, json };
  };
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json?.token;
  return { srv, tmp, BASE, req, admin, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM'); await new Promise((r) => srv.on('exit', r)); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- Instance 1: credentials present, mock S3 / LightNas target -------------
const a = await boot(3444, { BACKUP_S3_ACCESS_KEY: ACCESS, BACKUP_S3_SECRET_KEY: SECRET });
try {
  check('admin login', !!a.admin, a.log().slice(-300));
  const st0 = await a.req('GET', '/api/backup/status', a.admin);
  check('offsite honestly not_configured before setup',
    st0.json.offsite?.state === 'not_configured' &&
    st0.json.schedule?.enabled === false && st0.json.nextScheduledAt === null,
    JSON.stringify(st0.json.offsite));

  const badPreset = await a.req('POST', '/api/integrations/lightnas/backup-preset',
    a.admin, { endpoint: 'http://s3.example.com', bucket: 'b' });
  check('preset refuses plaintext public http endpoint', badPreset.status === 400,
    JSON.stringify(badPreset.json));

  const preset = await a.req('POST', '/api/integrations/lightnas/backup-preset',
    a.admin, { endpoint: MOCK, bucket: 'lightnas-bucket', prefix: 'horus/' });
  check('LightNas preset applied, offsite ready',
    preset.status === 200 && preset.json.offsite?.state === 'ready' &&
    preset.json.credentialsConfigured === true, JSON.stringify(preset.json).slice(0, 300));
  const probe = await a.req('POST', '/api/integrations/lightnas/backup-test', a.admin, {});
  check('connection probe write+read-back+delete healthy',
    probe.status === 200 && probe.json.status === 'healthy' && objects.size === 0,
    JSON.stringify(probe.json));

  // Schedule: enabled with no prior run => due immediately, next tick runs it.
  const cfg = await a.req('PUT', '/api/backup/config', a.admin, {
    enabled: true, intervalHours: 0.01,
    retention: { keepDaily: 2, keepWeekly: 0, keepMonthly: 0 } });
  check('schedule enabled, offsite ready in config response',
    cfg.status === 200 && cfg.json.offsite?.state === 'ready', JSON.stringify(cfg.json).slice(0, 200));
  const stDue = await a.req('GET', '/api/backup/status', a.admin);
  check('enabled+never-run reports dueNow with a next time',
    stDue.json.schedule?.dueNow === true && !!stDue.json.nextScheduledAt,
    JSON.stringify(stDue.json.schedule));

  let scheduled = null;
  for (let i = 0; i < 40 && !scheduled; i++) {
    const list = (await a.req('GET', '/api/backup/backups', a.admin)).json;
    scheduled = list.find((b) => b.createdBy === 'scheduler' && b.status === 'complete');
    if (!scheduled) await sleep(500);
  }
  check('scheduled backup ran without manual trigger', !!scheduled);
  await a.req('PUT', '/api/backup/config', a.admin, { enabled: false });
  const remoteKey = `lightnas-bucket/horus/${scheduled.fileName}`;
  check('scheduled backup uploaded + read-back verified',
    scheduled.targets.includes('s3') && scheduled.offsite?.status === 'verified',
    JSON.stringify(scheduled.offsite));
  check('remote object is the recorded ciphertext (hash matches, no plaintext)',
    objects.has(remoteKey) && sha256(objects.get(remoteKey)) === scheduled.sha256 &&
    !objects.get(remoteKey).toString('latin1').includes('admin@example.com'));
  check('auto drill drilled the REMOTE copy and passed',
    scheduled.lastDrill?.source === 'remote' && scheduled.lastDrill?.ok === true,
    JSON.stringify(scheduled.lastDrill).slice(0, 200));
  const st1 = await a.req('GET', '/api/backup/status', a.admin);
  check('health counts verified offsite + latest remote drill',
    st1.json.health.offsiteVerifiedCount >= 1 &&
    st1.json.health.latestRemoteDrill?.ok === true, JSON.stringify(st1.json.health));

  // Corrupt the remote object: remote drill must fail, local must pass.
  const goodBytes = Buffer.from(objects.get(remoteKey));
  const corrupt = Buffer.from(goodBytes); corrupt[corrupt.length - 5] ^= 0xff;
  objects.set(remoteKey, corrupt);
  const drillRemoteBad = await a.req('POST',
    `/api/backup/backups/${scheduled.id}/restore-test`, a.admin, { source: 'remote' });
  check('corrupt remote copy fails remote drill',
    drillRemoteBad.json.ok === false && drillRemoteBad.json.source === 'remote',
    JSON.stringify(drillRemoteBad.json).slice(0, 200));
  const drillLocal = await a.req('POST',
    `/api/backup/backups/${scheduled.id}/restore-test`, a.admin, { source: 'local' });
  check('local copy still passes its own drill', drillLocal.json.ok === true &&
    drillLocal.json.source === 'local');
  objects.set(remoteKey, goodBytes);

  // Lose the local file: remote drill + download still work.
  fs.unlinkSync(path.join(a.tmp, 'backups', scheduled.fileName));
  const drillRemote = await a.req('POST',
    `/api/backup/backups/${scheduled.id}/restore-test`, a.admin, { source: 'remote' });
  check('remote-only restore drill passes after local loss', drillRemote.json.ok === true,
    JSON.stringify(drillRemote.json).slice(0, 200));
  const dl = await fetch(`${a.BASE}/api/backup/backups/${scheduled.id}/download`,
    { headers: { Authorization: `Bearer ${a.admin}` } });
  check('download falls back to remote copy, hash verified',
    dl.ok && sha256(Buffer.from(await dl.arrayBuffer())) === scheduled.sha256);
  check('invalid drill source refused',
    (await a.req('POST', `/api/backup/backups/${scheduled.id}/restore-test`,
      a.admin, { source: 'tape' })).status === 400);

  // Retention: keepDaily=2 prunes older records AND their remote objects.
  for (let i = 0; i < 3; i++) await a.req('POST', '/api/backup/run', a.admin, {});
  let list = (await a.req('GET', '/api/backup/backups', a.admin)).json
    .filter((b) => b.status === 'complete');
  check('retention keeps 2 records and 2 remote objects',
    list.length === 2 && objects.size === 2,
    `records=${list.length} objects=${[...objects.keys()]}`);

  // Remote DELETE failure: retention keeps record + object, says so.
  failDelete = true;
  await a.req('POST', '/api/backup/run', a.admin, {});
  list = (await a.req('GET', '/api/backup/backups', a.admin)).json
    .filter((b) => b.status === 'complete');
  const stKept = await a.req('GET', '/api/backup/status', a.admin);
  check('retention keeps backup when remote DELETE fails (no orphaning)',
    list.length === 3 && objects.size === 3 &&
    /retention kept/.test(stKept.json.retention?.lastPruneError || '') &&
    list.some((b) => b.pruneError),
    `records=${list.length} objects=${objects.size} err=${stKept.json.retention?.lastPruneError}`);

  // DELETE endpoint likewise refuses, then force deletes local-only.
  const victim = list[list.length - 1];
  const delRefused = await a.req('DELETE', `/api/backup/backups/${victim.id}`, a.admin);
  check('delete refused (502) when remote DELETE fails', delRefused.status === 502,
    JSON.stringify(delRefused.json));
  const delForced = await a.req('DELETE', `/api/backup/backups/${victim.id}?force=true`, a.admin);
  check('force delete reports orphaned remote object honestly',
    delForced.status === 200 && delForced.json.remoteOrphaned === true &&
    objects.has(`lightnas-bucket/horus/${victim.fileName}`),
    JSON.stringify(delForced.json));
  objects.delete(`lightnas-bucket/horus/${victim.fileName}`); // operator cleanup
  failDelete = false;
  await a.req('POST', '/api/backup/run', a.admin, {});
  list = (await a.req('GET', '/api/backup/backups', a.admin)).json
    .filter((b) => b.status === 'complete');
  const stClean = await a.req('GET', '/api/backup/status', a.admin);
  check('retention recovers once remote DELETE works again',
    list.length === 2 && objects.size === 2 &&
    stClean.json.retention?.lastPruneError === '',
    `records=${list.length} objects=${objects.size}`);

  // Local-only backup: remote drill honestly reports no offsite copy.
  await a.req('PUT', '/api/backup/config', a.admin, {
    retention: { keepDaily: 50, keepWeekly: 0, keepMonthly: 0 },
    s3: { enabled: false, endpoint: '', bucket: '', region: 'us-east-1', prefix: 'horus/' } });
  const localOnly = await a.req('POST', '/api/backup/run', a.admin, {});
  check('backup with target disabled is local-only, offsite not_configured',
    localOnly.json.status === 'complete' && !localOnly.json.targets.includes('s3') &&
    localOnly.json.offsite?.status === 'not_configured', JSON.stringify(localOnly.json.offsite));
  const drillNone = await a.req('POST',
    `/api/backup/backups/${localOnly.json.id}/restore-test`, a.admin, { source: 'remote' });
  check('remote drill on local-only backup fails honestly',
    drillNone.json.ok === false && /no offsite/.test(drillNone.json.detail),
    JSON.stringify(drillNone.json).slice(0, 200));

  // Operator cannot run remote drills or change config.
  await a.req('POST', '/api/users', a.admin, {
    email: 'op@example.com', password: 'OperatorPass123!', role: 'operator' });
  const op = (await a.req('POST', '/api/auth/login', null,
    { email: 'op@example.com', password: 'OperatorPass123!' })).json.token;
  check('operator cannot remote-drill or reconfigure backup',
    (await a.req('POST', `/api/backup/backups/${localOnly.json.id}/restore-test`,
      op, { source: 'remote' })).status === 403 &&
    (await a.req('PUT', '/api/backup/config', op, { enabled: true })).status === 403);
  check('every mock-S3 request carried a valid SigV4 signature',
    signedRequests > 10 && badSignatures === 0,
    `signed=${signedRequests} bad=${badSignatures}`);
} finally { await stop(a.srv); }

// --- Instance 2: no S3 credentials in env ------------------------------------
const b = await boot(3445, {});
try {
  check('instance2 admin login', !!b.admin, b.log().slice(-300));
  const cfg = await b.req('PUT', '/api/backup/config', b.admin, {
    s3: { enabled: true, endpoint: 'https://s3.example.com', bucket: 'bkt',
      region: 'us-east-1', prefix: 'horus/' } });
  check('enabling target without credentials warns missing_credentials',
    cfg.status === 200 && cfg.json.offsite?.state === 'missing_credentials' &&
    !!cfg.json.warning, JSON.stringify(cfg.json).slice(0, 300));
  const run = await b.req('POST', '/api/backup/run', b.admin, {});
  check('backup stays complete locally with offsite failed (no fake offsite)',
    run.status === 201 && run.json.status === 'complete' &&
    run.json.targets.join() === 'local' && run.json.offsite?.status === 'failed' &&
    /BACKUP_S3/.test(run.json.offsite.detail), JSON.stringify(run.json).slice(0, 300));
  const st = await b.req('GET', '/api/backup/status', b.admin);
  check('status shows missing_credentials + failed offsite count + last error',
    st.json.offsite?.state === 'missing_credentials' &&
    st.json.health.offsiteFailedCount === 1 && /Offsite/.test(st.json.lastError),
    JSON.stringify(st.json.health));
  const probe = await b.req('POST', '/api/integrations/lightnas/backup-test', b.admin, {});
  check('connection test honestly not_configured without credentials',
    probe.status === 501 && probe.json.status === 'not_configured',
    JSON.stringify(probe.json));
} finally { await stop(b.srv); }

mock.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

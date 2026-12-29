#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Backup-UI polish E2E: status health summary, config validation,
// encrypted download (hash-verified, no plaintext), restore-test,
// operator denial, delete. Boots the built server on a throwaway DB.
// Run: npm run build && node scripts/backup-ui-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3443, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-bkp-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  BACKUP_DIR: path.join(tmp, 'backups'),
  EYEOFHORUS_BACKUP_KEY: crypto.randomBytes(32).toString('base64'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex') };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, token, body) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json };
}
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!admin, log.slice(-300));

  const st0 = await req('GET', '/api/backup/status', admin);
  check('status health present, empty', st0.status === 200 && st0.json.health &&
    st0.json.health.failedCount === 0 && st0.json.health.totalSizeBytes === 0 &&
    st0.json.keySource === 'env', JSON.stringify(st0.json.health));

  check('S3 http non-loopback endpoint refused', (await req('PUT', '/api/backup/config', admin, {
    s3: { enabled: true, endpoint: 'http://s3.example.com', bucket: 'b', region: 'us-east-1', prefix: 'x/' },
  })).status === 400);
  check('S3 enabled without bucket refused', (await req('PUT', '/api/backup/config', admin, {
    s3: { enabled: true, endpoint: 'https://s3.example.com', bucket: '', region: 'us-east-1', prefix: 'x/' },
  })).status === 400);
  const cfg = await req('PUT', '/api/backup/config', admin, {
    enabled: true, intervalHours: 12,
    retention: { keepDaily: 5, keepWeekly: 2, keepMonthly: 3 },
    s3: { enabled: false, endpoint: '', bucket: '', region: 'us-east-1', prefix: 'eyeofhorus/' },
  });
  check('config saved (interval/retention)', cfg.status === 200 &&
    cfg.json.config.intervalHours === 12 && cfg.json.config.retention.keepDaily === 5,
    JSON.stringify(cfg.json));

  const run = await req('POST', '/api/backup/run', admin, {});
  check('backup run complete', run.status === 201 && run.json.status === 'complete',
    JSON.stringify(run.json).slice(0, 200));
  const st1 = await req('GET', '/api/backup/status', admin);
  check('health counts the backup', st1.json.backupCount === 1 &&
    st1.json.health.totalSizeBytes > 0 && st1.json.health.stale === false &&
    !!st1.json.nextScheduledAt, JSON.stringify(st1.json.health));

  const dl = await fetch(`${BASE}/api/backup/backups/${run.json.id}/download`,
    { headers: { Authorization: `Bearer ${admin}` } });
  const bytes = Buffer.from(await dl.arrayBuffer());
  const sha = crypto.createHash('sha256').update(bytes).digest('hex');
  check('download hash matches record + header', dl.ok && sha === run.json.sha256 &&
    dl.headers.get('x-backup-sha256') === run.json.sha256);
  check('download is ciphertext (no plaintext email)',
    !bytes.toString('latin1').includes('admin@example.com'));

  const test = await req('POST', `/api/backup/backups/${run.json.id}/restore-test`, admin, {});
  check('restore test passes', test.json.ok === true, JSON.stringify(test.json));
  const st2 = await req('GET', '/api/backup/status', admin);
  check('health shows latest restore test', st2.json.health.latestRestoreTest?.ok === true &&
    st2.json.health.restoreTestedCount === 1, JSON.stringify(st2.json.health));

  await req('POST', '/api/users', admin, {
    email: 'op@example.com', password: 'OperatorPass123!', role: 'operator' });
  const op = (await req('POST', '/api/auth/login', null,
    { email: 'op@example.com', password: 'OperatorPass123!' })).json.token;
  check('operator cannot download backup',
    (await fetch(`${BASE}/api/backup/backups/${run.json.id}/download`,
      { headers: { Authorization: `Bearer ${op}` } })).status === 403);
  check('operator cannot change backup config',
    (await req('PUT', '/api/backup/config', op, { enabled: false })).status === 403);
  check('operator cannot delete backup',
    (await req('DELETE', `/api/backup/backups/${run.json.id}`, op)).status === 403);

  const del = await req('DELETE', `/api/backup/backups/${run.json.id}`, admin);
  check('admin deletes backup', del.status === 200 && del.json.success === true);
  const st3 = await req('GET', '/api/backup/status', admin);
  check('backup count back to zero', st3.json.backupCount === 0);
  check('download of deleted backup 404',
    (await fetch(`${BASE}/api/backup/backups/${run.json.id}/download`,
      { headers: { Authorization: `Bearer ${admin}` } })).status === 404);
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

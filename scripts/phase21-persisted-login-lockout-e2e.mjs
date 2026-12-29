#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 21 E2E: per-IP+email login lockout and first-run setup attempt
// limit persist across console restarts; a successful login clears the
// pair bucket. Run: npm run build && node scripts/phase21-persisted-login-lockout-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const APP_PORT = 3441;
const BASE = `http://127.0.0.1:${APP_PORT}`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p21-'));
function bootApp(dbFile, extraEnv) {
  const env = {
    ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
    JWT_SECRET: 'phase21-e2e-secret-at-least-32-chars-long!!',
    RATE_LIMIT_LOGIN_FAIL_MAX: '100', // isolate the pair lockout
    ...extraEnv,
  };
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
async function stop(app) {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
  await new Promise((r) => setTimeout(r, 300));
}
const post = async (p, body) => {
  const r = await fetch(BASE + p, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return r.status;
};
const login = (password) => post('/api/auth/login',
  { email: 'admin@example.com', password });

// --- Pair lockout -----------------------------------------------------------
const db1 = path.join(tmp, 'pair.db');
let app = bootApp(db1, { ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!' });
try {
  check('app boots', await waitReady(), app.log().slice(-400));
  check('2 failures 401', await login('WrongPass123!') === 401 && await login('WrongPass123!') === 401);
  check('success clears bucket', await login('AdminPass123!') === 200);
  let codes = [];
  for (let i = 0; i < 4; i++) codes.push(await login('WrongPass123!'));
  check('4 failures after clear still 401 (not locked early)',
    codes.every((c) => c === 401), codes.join(','));
  check('success still works at 4', await login('AdminPass123!') === 200);
  codes = [];
  for (let i = 0; i < 5; i++) codes.push(await login('WrongPass123!'));
  check('5 failures 401', codes.every((c) => c === 401), codes.join(','));
  check('correct login pair-locked 429', await login('AdminPass123!') === 429);
  await stop(app);
  app = bootApp(db1, { ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!' });
  check('app reboots', await waitReady(), app.log().slice(-400));
  check('pair lockout survives restart 429', await login('AdminPass123!') === 429);
  // Different email from same IP is a different pair (not locked).
  check('other pair not locked (401 wrong creds)',
    await post('/api/auth/login', { email: 'other@example.com', password: 'WrongPass123!' }) === 401);
} finally { await stop(app).catch(() => {}); }

// --- Setup attempt limit ------------------------------------------------------
const db2 = path.join(tmp, 'setup.db');
app = bootApp(db2, {});
try {
  check('setup app boots (no admin)', await waitReady(), app.log().slice(-400));
  let codes = [];
  for (let i = 0; i < 10; i++) {
    codes.push(await post('/api/auth/setup', { email: 'a@b.co', password: 'weak', termsAccepted: true }));
  }
  check('10 setup attempts refused 400 (weak)', codes.every((c) => c === 400), codes.join(','));
  check('11th setup attempt 429',
    await post('/api/auth/setup', { email: 'a@b.co', password: 'weak', termsAccepted: true }) === 429);
  await stop(app);
  app = bootApp(db2, {});
  check('setup app reboots', await waitReady(), app.log().slice(-400));
  check('setup limit survives restart 429',
    await post('/api/auth/setup', { email: 'a@b.co', password: 'Str0ng!Passw0rd', termsAccepted: true }) === 429);
} finally { await stop(app).catch(() => {}); }

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

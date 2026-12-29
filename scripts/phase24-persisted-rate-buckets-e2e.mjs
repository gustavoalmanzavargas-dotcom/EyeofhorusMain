#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 24 E2E: the tight auth / sso / command rate buckets and the
// LDAP per-IP+username attempt limit persist across console restarts
// (p24.rate.* in app_state, hashed keys, encrypted values), so a
// restart no longer resets a credential-guessing or command-dispatch
// budget. The general API buckets stay in-process by design.
// Run: npm run build && node scripts/phase24-persisted-rate-buckets-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const APP_PORT = 3444;
const BASE = `http://127.0.0.1:${APP_PORT}`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p24-'));
const dbFile = path.join(tmp, 'rate.db');
function bootApp() {
  const env = {
    ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
    JWT_SECRET: 'phase24-e2e-secret-at-least-32-chars-long!!',
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    // Tight buckets under test; failure lockouts raised so they do
    // not mask the buckets (they already persist since phase 20/21).
    RATE_LIMIT_SSO_MAX: '2',
    RATE_LIMIT_COMMAND_MAX: '2',
    RATE_LIMIT_LOGIN_FAIL_MAX: '100',
    // Directory configured but unreachable: attempts reach the LDAP
    // rate limiter, then fail 502 on connect (no real directory).
    LDAP_URL: 'ldaps://127.0.0.1:6399',
    LDAP_BASE_DN: 'dc=example,dc=com',
    LDAP_USER_DN_TEMPLATE: 'uid={username},dc=example,dc=com',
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
const req = async (method, p, { token, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
  }, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
};
const login = () => req('POST', '/api/auth/login',
  { body: { email: 'admin@example.com', password: 'AdminPass123!' } });
const ldapTry = () => req('POST', '/api/auth/ldap/login',
  { body: { username: 'guessuser24', password: 'wrong-password' } });

let app = bootApp();
let token = '';
try {
  check('app boots', await waitReady(), app.log().slice(-400));
  const first = await login(); // auth bucket: 1/30
  check('admin login', first.status === 200 && !!first.json.token, first.text);
  token = first.json.token;

  // Command bucket (max 2): two dispatches reach the handler (404,
  // no such agent), the third is rate-limited.
  const cmd = () => req('POST', '/api/agents/no-such-agent/commands',
    { token, body: { type: 'scan', waitSec: 0 } });
  check('command dispatch 1 reaches handler', (await cmd()).status === 404);
  check('command dispatch 2 reaches handler', (await cmd()).status === 404);
  const cmdLimited = await cmd();
  check('command dispatch 3 is 429 + Retry-After',
    cmdLimited.status === 429 && Number(cmdLimited.headers.get('retry-after')) >= 1,
    String(cmdLimited.status));

  // SSO bucket (max 2).
  check('sso status 1 ok', (await req('GET', '/api/auth/oidc/status')).status === 200);
  check('sso status 2 ok', (await req('GET', '/api/auth/oidc/status')).status === 200);
  check('sso status 3 is 429',
    (await req('GET', '/api/auth/oidc/status')).status === 429);

  // LDAP attempts (max 20/IP+username; auth bucket counts these too:
  // 1 login + 20 ldap = 21/30, so LDAP limits first).
  const ldapCodes = [];
  for (let i = 0; i < 20; i++) ldapCodes.push((await ldapTry()).status);
  check('20 ldap attempts reach directory (502 unreachable)',
    ldapCodes.every((c) => c === 502), ldapCodes.join(','));
  const ldapLimited = await ldapTry(); // auth 22/30, ldap 21/20
  check('21st ldap attempt is ldap 429 + Retry-After',
    ldapLimited.status === 429 &&
    /Too many failed attempts/.test(ldapLimited.json?.error || '') &&
    Number(ldapLimited.headers.get('retry-after')) >= 1,
    `${ldapLimited.status} ${ldapLimited.text}`);

  await stop(app);
  app = bootApp();
  check('app reboots', await waitReady(), app.log().slice(-400));

  // After restart every tight bucket must still be earned.
  const cmdAfter = await cmd();
  check('command limit survives restart 429', cmdAfter.status === 429,
    String(cmdAfter.status));
  check('sso limit survives restart 429',
    (await req('GET', '/api/auth/oidc/status')).status === 429);
  const ldapAfter = await ldapTry(); // auth 23/30 passes, ldap still limited
  check('ldap limit survives restart 429 (ldap message)',
    ldapAfter.status === 429 &&
    /Too many failed attempts/.test(ldapAfter.json?.error || ''),
    `${ldapAfter.status} ${ldapAfter.text}`);

  // Exhaust the auth bucket (23/30 so far): 7 bad logins with
  // distinct emails reach 30, the next attempt -- even with correct
  // credentials -- is 429, and stays 429 after another restart.
  for (let i = 0; i < 7; i++) {
    await req('POST', '/api/auth/login',
      { body: { email: `nobody${i}@example.com`, password: 'wrong-password' } });
  }
  const authLimited = await login();
  check('auth bucket exhausted: correct login is 429 + Retry-After',
    authLimited.status === 429 &&
    Number(authLimited.headers.get('retry-after')) >= 1,
    `${authLimited.status} ${authLimited.text}`);

  await stop(app);
  app = bootApp();
  check('app reboots again', await waitReady(), app.log().slice(-400));
  const authAfter = await login();
  check('auth limit survives restart 429', authAfter.status === 429,
    `${authAfter.status} ${authAfter.text}`);
  check('health still serves while limited',
    (await req('GET', '/api/health')).status === 200);
} finally { await stop(app).catch(() => {}); }

const dbBytes = fs.readFileSync(dbFile);
for (const store of ['p24.rate.auth', 'p24.rate.sso', 'p24.rate.command', 'p24.rate.ldap-login']) {
  check(`persisted store ${store} present in DB`,
    dbBytes.includes(Buffer.from(store)));
}
// The audit log records the attempted username (pre-existing
// behaviour); the bucket KEY must not: the composite ip:username
// key appears nowhere, only its SHA-256.
check('raw ldap bucket key (ip:username) not in DB bytes',
  !dbBytes.includes(Buffer.from('127.0.0.1:guessuser24')));
check('raw bearer token not in DB bytes',
  !token || !dbBytes.includes(Buffer.from(token)));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

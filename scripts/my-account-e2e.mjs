#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// My Account depth E2E: /api/auth/account payload is the operator's own
// real record, profile edit persists, password change revokes other
// sessions, viewer self-service works, MFA state is reflected.
// Run: npm run build && node scripts/my-account-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3442, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-acct-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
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
const totp = (secretB32) => {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of secretB32.replace(/=+$/, '').toUpperCase())
    bits += alpha.indexOf(c).toString(2).padStart(5, '0');
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8)
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const counter = Math.floor(Date.now() / 30000); const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(buf).digest();
  const o = h[h.length - 1] & 0xf;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, '0');
};
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!admin, log.slice(-300));

  const acct = await req('GET', '/api/auth/account', admin);
  check('account payload: role/permissions/instances/session/agents',
    acct.status === 200 && acct.json.user.role === 'admin' &&
    acct.json.user.permissions.includes('admin:system') &&
    acct.json.instances.length >= 1 && !!acct.json.session?.expiresAt &&
    acct.json.agents.total === 0 && acct.json.user.mfaEnabled === false,
    JSON.stringify(acct.json).slice(0, 300));
  check('account unauthenticated 401', (await req('GET', '/api/auth/account', null)).status === 401);

  const renamed = await req('PUT', '/api/auth/profile', admin, { name: 'Ada Admin' });
  check('profile rename', renamed.status === 200 && renamed.json.user.name === 'Ada Admin');
  const acct2 = await req('GET', '/api/auth/account', admin);
  check('rename persisted + in recent activity',
    acct2.json.user.name === 'Ada Admin' &&
    acct2.json.recentActivity.some((a) => a.action === 'auth.profile.update'),
    JSON.stringify(acct2.json.recentActivity));
  check('empty name 400', (await req('PUT', '/api/auth/profile', admin, { name: '  ' })).status === 400);

  // Viewer self-service: read-only role can still edit own profile.
  await req('POST', '/api/users', admin, {
    email: 'viewer@example.com', password: 'ViewerPass123!', role: 'viewer' });
  const viewer = (await req('POST', '/api/auth/login', null,
    { email: 'viewer@example.com', password: 'ViewerPass123!' })).json.token;
  check('viewer account payload', (await req('GET', '/api/auth/account', viewer)).json.user.role === 'viewer');
  check('viewer can edit own profile',
    (await req('PUT', '/api/auth/profile', viewer, { name: 'Vic Viewer' })).status === 200);
  check('viewer still cannot write elsewhere',
    (await req('POST', '/api/cases', viewer, { title: 'x' })).status === 403);

  // Password change revokes the old token, returns a working one.
  const changed = await req('POST', '/api/auth/change-password', viewer,
    { currentPassword: 'ViewerPass123!', newPassword: 'ViewerPass456!' });
  check('password change returns fresh token', changed.status === 200 && !!changed.json.token);
  check('old token revoked', (await req('GET', '/api/auth/account', viewer)).status === 401);
  check('new token works', (await req('GET', '/api/auth/account', changed.json.token)).status === 200);
  check('wrong current password refused', (await req('POST', '/api/auth/change-password',
    changed.json.token, { currentPassword: 'nope-nope', newPassword: 'Whatever123!' })).status === 401);

  // MFA enroll/confirm reflected in account; login then requires code.
  const enroll = await req('POST', '/api/auth/mfa/enroll', admin, { password: 'AdminPass123!' });
  check('mfa enroll returns secret', enroll.status === 200 && !!enroll.json.secret);
  const confirm = await req('POST', '/api/auth/mfa/confirm', admin, { code: totp(enroll.json.secret) });
  check('mfa confirm', confirm.status === 200 && confirm.json.mfaEnabled === true,
    JSON.stringify(confirm.json));
  const acct3 = await req('GET', '/api/auth/account', confirm.json.token);
  check('account shows MFA on', acct3.json.user.mfaEnabled === true);
  const noCode = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  check('login without MFA code refused', noCode.status === 401 && noCode.json.mfaRequired === true);
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

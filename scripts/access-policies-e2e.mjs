#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Access-policy enforcement E2E: a custom role's policies actually gate
// route categories for operators (denied -> grant -> allowed), built-in
// guardrails hold, and validation is honest. Boots the built server on
// a throwaway SQLite DB. Run: npm run build && node scripts/access-policies-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3441, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-pol-'));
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
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!admin, log.slice(-300));

  const policies = (await req('GET', '/api/policies', admin)).json;
  check('catalog p1-p7 seeded + enforced flags',
    policies.length >= 7 && policies.every((p) => p.enforced === true),
    JSON.stringify(policies.map((p) => p.resource)));

  // Custom role: read events only.
  const role = await req('POST', '/api/roles', admin,
    { name: 'Events Only', description: 'read events, nothing else', policyIds: ['p1'] });
  check('create custom role', role.status === 201 && role.json.permissions?.includes('read:events'),
    JSON.stringify(role.json));
  const dup = await req('POST', '/api/roles', admin, { name: 'Events Only', policyIds: [] });
  check('duplicate role name 409', dup.status === 409);

  const user = await req('POST', '/api/users', admin, {
    email: 'limited@example.com', password: 'LimitedPass123!',
    role: 'operator', roleId: role.json.id });
  check('create user with custom role preserved', user.status === 201 && user.json.roleId === role.json.id,
    JSON.stringify(user.json));
  const limited = (await req('POST', '/api/auth/login', null,
    { email: 'limited@example.com', password: 'LimitedPass123!' })).json.token;

  const perms = await req('GET', '/api/auth/permissions', limited);
  check('effective permissions = read:events only',
    JSON.stringify(perms.json.permissions) === JSON.stringify(['read:events']),
    JSON.stringify(perms.json));
  check('dashboard allowed (read:events)', (await req('GET', '/api/dashboard', limited)).status === 200);
  const agentsDenied = await req('GET', '/api/agents', limited);
  check('agents denied without read:agents', agentsDenied.status === 403 &&
    agentsDenied.json.requiredPermission === 'read:agents', JSON.stringify(agentsDenied.json));
  const caseDenied = await req('POST', '/api/cases', limited, { title: 'nope' });
  check('case create denied without write:remediation', caseDenied.status === 403 &&
    caseDenied.json.requiredPermission === 'write:remediation', JSON.stringify(caseDenied.json));
  check('users denied without read:users', (await req('GET', '/api/users', limited)).status === 403);
  check('compliance denied without read:compliance',
    (await req('GET', '/api/compliance/status', limited)).status === 403);

  // Grant more policies -> access opens; writes to roles stay admin-only.
  check('operator cannot edit roles', (await req('PUT', `/api/roles/${role.json.id}`, limited,
    { policyIds: ['p1', 'p2', 'p3', 'p5', 'p7'] })).status === 403);
  const granted = await req('PUT', `/api/roles/${role.json.id}`, admin,
    { policyIds: ['p1', 'p3', 'p5', 'p7'] });
  check('admin grants policies', granted.status === 200 &&
    granted.json.permissions.includes('read:agents'), JSON.stringify(granted.json));
  check('agents allowed after grant', (await req('GET', '/api/agents', limited)).status === 200);
  check('users readable after read:users grant', (await req('GET', '/api/users', limited)).status === 200);
  check('case create still denied (no write:remediation)',
    (await req('POST', '/api/cases', limited, { title: 'nope' })).status === 403);

  // Default analyst role keeps working (no regression for existing users).
  await req('POST', '/api/users', admin, {
    email: 'analyst@example.com', password: 'AnalystPass123!', role: 'operator' });
  const analyst = (await req('POST', '/api/auth/login', null,
    { email: 'analyst@example.com', password: 'AnalystPass123!' })).json.token;
  check('default operator can create case', (await req('POST', '/api/cases', analyst,
    { title: 'policy e2e case' })).status === 201);
  check('default operator cannot read users (no read:users)',
    (await req('GET', '/api/users', analyst)).status === 403);

  // Policy validation + guardrails.
  check('malformed resource 400', (await req('POST', '/api/policies', admin,
    { resource: 'Everything!', description: 'x' })).status === 400);
  check('duplicate resource 409', (await req('POST', '/api/policies', admin,
    { resource: 'read:events', description: 'x' })).status === 409);
  const custom = await req('POST', '/api/policies', admin,
    { resource: 'read:reports', description: 'future reports' });
  check('custom resource stored as label-only with honest note',
    custom.status === 201 && custom.json.enforced === false && /label/i.test(custom.json.note || ''),
    JSON.stringify(custom.json));
  check('builtin policy delete refused', (await req('DELETE', '/api/policies/p1', admin)).status === 400);
  check('builtin role delete refused', (await req('DELETE', '/api/roles/r2', admin)).status === 400);
  check('in-use role delete refused', (await req('DELETE', `/api/roles/${role.json.id}`, admin)).status === 409);
  await req('PUT', `/api/roles/${role.json.id}`, admin,
    { policyIds: ['p1', custom.json.id] });
  check('attached policy delete refused',
    (await req('DELETE', `/api/policies/${custom.json.id}`, admin)).status === 409);
  const strip = await req('PUT', '/api/roles/r1', admin, { policyIds: ['p1'] });
  check('admin:system cannot be detached from Administrator',
    strip.json.policyIds.includes('p4'), JSON.stringify(strip.json.policyIds));
  const me = await req('GET', '/api/auth/me', admin);
  check('/auth/me carries roleId + permissions',
    me.json.user.roleId === 'r1' && me.json.user.permissions.includes('admin:system'),
    JSON.stringify(me.json.user));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

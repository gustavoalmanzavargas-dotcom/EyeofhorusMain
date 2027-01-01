#!/usr/bin/env node
// Phase 68: JIT SSO tenant landing + Horizon provision contract.
// Mock IdP issues signed horus_tenant claims; cloud gate on.
// The mock implements discovery, authorization (code + PKCE S256), token
// exchange (client_secret_basic) and JWKS with a real RSA key, so the
// server's ID-token signature/issuer/audience/nonce verification runs for
// real. Run: npm run build && node scripts/oidc-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

const APP_PORT = 3431, IDP_PORT = 3432;
const BASE = `http://127.0.0.1:${APP_PORT}`;
const ISSUER = `http://127.0.0.1:${IDP_PORT}`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};

// --- Mock IdP -------------------------------------------------------------
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'test-key-1', use: 'sig', alg: 'RS256' };
let profile = { email: 'operator@example.com', name: 'Ollie Operator', email_verified: true, groups: [] };
let tamperNonce = false;
const codes = new Map();
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function idToken(nonce) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'RS256', typ: 'JWT', kid: 'test-key-1' });
  const payload = b64({
    iss: ISSUER, aud: 'horus-client', sub: `sub-${profile.email}`,
    email: profile.email, name: profile.name, email_verified: profile.email_verified,
    groups: profile.groups, horus_tenant: profile.tenant, nonce: tamperNonce ? 'wrong-nonce' : nonce, iat: now, exp: now + 600,
  });
  const sig = crypto.sign('sha256', Buffer.from(`${header}.${payload}`),
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING }).toString('base64url');
  return `${header}.${payload}.${sig}`;
}
const idp = http.createServer((req, res) => {
  const url = new URL(req.url, ISSUER);
  const json = (obj) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
  if (url.pathname === '/.well-known/openid-configuration') {
    return json({
      issuer: ISSUER,
      authorization_endpoint: `${ISSUER}/authorize`,
      token_endpoint: `${ISSUER}/token`,
      jwks_uri: `${ISSUER}/jwks`,
    });
  }
  if (url.pathname === '/jwks') return json({ keys: [jwk] });
  if (url.pathname === '/authorize') {
    const q = url.searchParams;
    if (q.get('client_id') !== 'horus-client' || q.get('response_type') !== 'code' ||
        q.get('code_challenge_method') !== 'S256' || !q.get('code_challenge') ||
        !q.get('state') || !q.get('nonce')) {
      res.writeHead(400); return res.end('bad authorize request');
    }
    const code = crypto.randomBytes(16).toString('base64url');
    codes.set(code, { nonce: q.get('nonce'), challenge: q.get('code_challenge') });
    const back = new URL(q.get('redirect_uri'));
    back.searchParams.set('code', code);
    back.searchParams.set('state', q.get('state'));
    res.writeHead(302, { Location: back.toString() });
    return res.end();
  }
  if (url.pathname === '/token' && req.method === 'POST') {
    let body = '';
    req.on('data', (d) => { body += d; });
    req.on('end', () => {
      const form = new URLSearchParams(body);
      const basic = Buffer.from(String(req.headers.authorization || '').replace(/^Basic /, ''), 'base64').toString();
      const entry = codes.get(form.get('code'));
      if (entry) codes.delete(form.get('code'));
      const verifierHash = crypto.createHash('sha256').update(form.get('code_verifier') || '').digest('base64url');
      if (basic !== 'horus-client:test-secret' || !entry || verifierHash !== entry.challenge ||
          form.get('grant_type') !== 'authorization_code') {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ error: 'invalid_grant' }));
      }
      json({ access_token: 'mock-access', token_type: 'Bearer', id_token: idToken(entry.nonce) });
    });
    return;
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => idp.listen(IDP_PORT, '127.0.0.1', r));

// --- App under test --------------------------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-oidc-'));
function bootApp(extraEnv) {
  const env = {
    ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: crypto.randomBytes(32).toString('hex'), ...extraEnv,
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
// Follow the SSO redirect chain manually: start -> IdP authorize -> callback.
async function ssoFlow() {
  const start = await fetch(`${BASE}/api/auth/oidc/start`, { redirect: 'manual' });
  const authorizeUrl = start.headers.get('location') || '';
  const auth = await fetch(authorizeUrl, { redirect: 'manual' });
  const callbackUrl = auth.headers.get('location') || '';
  const cb = await fetch(callbackUrl, { redirect: 'manual' });
  return { start, authorizeUrl, cb, location: cb.headers.get('location') || '' };
}


const SVC = { 'Content-Type': 'application/json', 'x-horizon-service-token': 'horizon-test-service-token' };
let app = bootApp({
  OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: 'horus-client', OIDC_CLIENT_SECRET: 'test-secret',
  OIDC_REDIRECT_URI: `${BASE}/api/auth/oidc/callback`, OIDC_PROVIDER_NAME: 'Mock IdP',
  OIDC_JIT_PROVISIONING: 'true', OIDC_ADMIN_GROUPS: 'horus-admins',
  HORUS_CLOUD_MODE: 'true', HORIZON_PROVISION_ENABLED: 'true',
  HORIZON_SERVICE_TOKEN: 'horizon-test-service-token',
  HORIZON_EMBED_ORIGINS: 'https://horizon.example.com,https://*.evil.example',
});
async function exchange(flow) {
  const code = decodeURIComponent(/sso_code=([^&]+)/.exec(flow.location)?.[1] || '');
  if (!code) return { ok: false, location: flow.location };
  const r = await fetch(`${BASE}/api/auth/oidc/exchange`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
  return { ok: r.ok, ...(await r.json()) };
}
try {
  check('app boots (cloud+horizon+oidc)', await waitReady(), app.log().slice(-500));
  // Provision: auth, idempotency, conflicts, embed allowlist
  const noAuth = await fetch(`${BASE}/api/horizon/provision`, { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ idempotencyKey: 'k1', tenantId: 'acme', name: 'Acme' }) });
  check('provision without service credential refused', noAuth.status === 401);
  const prov = await fetch(`${BASE}/api/horizon/provision`, { method: 'POST', headers: SVC,
    body: JSON.stringify({ idempotencyKey: 'k1', tenantId: 'acme', name: 'Acme', adminEmail: 'acme-admin@example.com' }) });
  const provBody = await prov.json();
  check('provision creates tenant', prov.status === 201 && provBody.tenantId === 'acme' && provBody.status === 'Active', JSON.stringify(provBody));
  check('embed origins exact only (wildcard dropped)',
    JSON.stringify(provBody.embedOrigins) === JSON.stringify(['https://horizon.example.com']), JSON.stringify(provBody.embedOrigins));
  const replay = await fetch(`${BASE}/api/horizon/provision`, { method: 'POST', headers: SVC,
    body: JSON.stringify({ idempotencyKey: 'k1', tenantId: 'acme', name: 'Acme', adminEmail: 'acme-admin@example.com' }) });
  check('same idempotency key replays same tenant', replay.status === 200 && (await replay.json()).idempotentReplay === true);
  const conflict = await fetch(`${BASE}/api/horizon/provision`, { method: 'POST', headers: SVC,
    body: JSON.stringify({ idempotencyKey: 'k1', tenantId: 'acme', name: 'Other' }) });
  check('same key different payload 409', conflict.status === 409);
  const master = await fetch(`${BASE}/api/horizon/provision`, { method: 'POST', headers: SVC,
    body: JSON.stringify({ idempotencyKey: 'k2', tenantId: 'default', name: 'Master' }) });
  check('master workspace never provisioned', master.status === 400);
  const csp = (await fetch(`${BASE}/api/health`)).headers.get('content-security-policy') || '';
  check('CSP frame-ancestors exact horizon origin, no wildcard',
    csp.includes("frame-ancestors 'self' https://horizon.example.com") && !csp.includes('*'), csp);

  // JIT landing in claimed tenant
  profile = { email: 'acme-user@example.com', name: 'Acme User', email_verified: true, groups: [], tenant: 'acme' };
  let session = await exchange(await ssoFlow());
  check('JIT lands in claimed tenant, never default', session.ok &&
    session.user?.landingInstanceId === 'acme' &&
    JSON.stringify(session.user?.instanceIds) === JSON.stringify(['acme']), JSON.stringify(session.user));
  const inst = await (await fetch(`${BASE}/api/instances`, { headers: { Authorization: `Bearer ${session.token}` } })).json();
  check('master workspace invisible to tenant user',
    Array.isArray(inst) && inst.length === 1 && inst[0].id === 'acme', JSON.stringify(inst));

  // Fail closed: cross-tenant, missing, unknown, master claim
  for (const [label, tenant] of [['cross-tenant claim', 'other'], ['missing claim', undefined],
      ['unknown tenant', 'nope'], ['master claim', 'default']]) {
    profile = { email: 'acme-user@example.com', name: 'Acme User', email_verified: true, groups: [], tenant };
    const flow = await ssoFlow();
    check(`${label} refused, no session`, flow.location.includes('sso_error=') && !flow.location.includes('sso_code='), flow.location);
  }
  // JIT admin-group in tenant = client admin, still no master
  profile = { email: 'acme-boss@example.com', name: 'Boss', email_verified: true, groups: ['horus-admins'], tenant: 'acme' };
  const boss = await exchange(await ssoFlow());
  const bossInst = await (await fetch(`${BASE}/api/instances`, { headers: { Authorization: `Bearer ${boss.token}` } })).json();
  check('tenant admin-group is client admin only', boss.user?.role === 'admin' &&
    bossInst.length === 1 && bossInst[0].id === 'acme', JSON.stringify(bossInst));

  // Suspend revokes sessions + blocks SSO; resume restores
  const susp = await fetch(`${BASE}/api/horizon/tenants/acme/suspend`, { method: 'POST', headers: SVC, body: '{}' });
  check('suspend tenant', susp.ok && (await susp.json()).status === 'Suspended');
  const meAfter = await fetch(`${BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${session.token}` } });
  check('suspend revokes live session', meAfter.status === 401 || meAfter.status === 403, String(meAfter.status));
  profile = { email: 'acme-user@example.com', name: 'Acme User', email_verified: true, groups: [], tenant: 'acme' };
  const flowSusp = await ssoFlow();
  check('SSO into suspended tenant refused', flowSusp.location.includes('sso_error='));
  const resume = await fetch(`${BASE}/api/horizon/tenants/acme/resume`, { method: 'POST', headers: SVC, body: '{}' });
  check('resume tenant', resume.ok && (await resume.json()).status === 'Active');
  session = await exchange(await ssoFlow());
  check('SSO works again after resume, same tenant', session.ok && session.user?.landingInstanceId === 'acme');
  const dep = await fetch(`${BASE}/api/horizon/tenants/acme/deprovision`, { method: 'POST', headers: SVC, body: '{}' });
  check('deprovision tenant', dep.ok && (await dep.json()).status === 'Deprovisioned');
  const meDep = await fetch(`${BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${session.token}` } });
  check('deprovision revokes session', meDep.status === 401 || meDep.status === 403, String(meDep.status));
} finally {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
  idp.close();
}
console.log(`\nphase68-jit-horizon: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

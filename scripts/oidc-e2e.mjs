#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// OIDC SSO end-to-end test against a local mock identity provider.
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

const APP_PORT = 3421, IDP_PORT = 3422;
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
    groups: profile.groups, nonce: tamperNonce ? 'wrong-nonce' : nonce, iat: now, exp: now + 600,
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

let app = bootApp({
  OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: 'horus-client', OIDC_CLIENT_SECRET: 'test-secret',
  OIDC_REDIRECT_URI: `${BASE}/api/auth/oidc/callback`, OIDC_PROVIDER_NAME: 'Mock IdP',
  OIDC_ALLOWED_DOMAINS: 'example.com', OIDC_JIT_PROVISIONING: 'true',
  OIDC_ADMIN_GROUPS: 'horus-admins',
});
try {
  check('app boots', await waitReady(), app.log().slice(-500));
  const status = await (await fetch(`${BASE}/api/auth/oidc/status`)).json();
  check('status configured + provider name', status.configured === true && status.providerName === 'Mock IdP', JSON.stringify(status));

  // JIT operator login
  profile = { email: 'operator@example.com', name: 'Ollie Operator', email_verified: true, groups: [] };
  let flow = await ssoFlow();
  check('start redirects to IdP with PKCE+state+nonce',
    flow.authorizeUrl.startsWith(`${ISSUER}/authorize`) &&
    flow.authorizeUrl.includes('code_challenge_method=S256') &&
    flow.authorizeUrl.includes('state=') && flow.authorizeUrl.includes('nonce='));
  const codeMatch = /sso_code=([^&]+)/.exec(flow.location);
  check('callback redirects with one-time exchange code (no token in URL)',
    !!codeMatch && !flow.location.includes('token='), flow.location);
  const exchange = await fetch(`${BASE}/api/auth/oidc/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: decodeURIComponent(codeMatch[1]) }),
  });
  const session = await exchange.json();
  check('exchange yields operator session', exchange.ok && session.user?.email === 'operator@example.com' &&
    session.user?.role === 'operator' && !!session.token, JSON.stringify(session));
  const me = await fetch(`${BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${session.token}` } });
  check('session token works on /api/auth/me', me.ok && (await me.json()).user?.email === 'operator@example.com');
  const replay = await fetch(`${BASE}/api/auth/oidc/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: decodeURIComponent(codeMatch[1]) }),
  });
  check('exchange code replay refused', replay.status === 401);

  // Admin-group promotion on JIT creation
  profile = { email: 'boss@example.com', name: 'Bea Boss', email_verified: true, groups: ['horus-admins'] };
  flow = await ssoFlow();
  const bossCode = decodeURIComponent(/sso_code=([^&]+)/.exec(flow.location)?.[1] || '');
  const bossSession = await (await fetch(`${BASE}/api/auth/oidc/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: bossCode }),
  })).json();
  check('admin group maps to admin role', bossSession.user?.role === 'admin', JSON.stringify(bossSession));

  // Existing seeded admin keeps admin via SSO
  profile = { email: 'admin@example.com', name: 'Admin', email_verified: true, groups: [] };
  flow = await ssoFlow();
  const adminCode = decodeURIComponent(/sso_code=([^&]+)/.exec(flow.location)?.[1] || '');
  const adminSession = await (await fetch(`${BASE}/api/auth/oidc/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code: adminCode }),
  })).json();
  check('existing admin not demoted by SSO', adminSession.user?.role === 'admin', JSON.stringify(adminSession));

  // Refusals
  profile = { email: 'outsider@evil.example', name: 'Eve', email_verified: true, groups: [] };
  flow = await ssoFlow();
  check('disallowed domain refused', flow.location.includes('sso_error=') && !flow.location.includes('sso_code='), flow.location);
  profile = { email: 'unverified@example.com', name: 'Uma', email_verified: false, groups: [] };
  flow = await ssoFlow();
  check('unverified email refused', flow.location.includes('sso_error='), flow.location);
  profile = { email: 'operator@example.com', name: 'Ollie', email_verified: true, groups: [] };
  tamperNonce = true;
  flow = await ssoFlow();
  tamperNonce = false;
  check('nonce mismatch refused', flow.location.includes('sso_error='), flow.location);
  const badState = await fetch(`${BASE}/api/auth/oidc/callback?code=x&state=forged`, { redirect: 'manual' });
  check('forged state refused', (badState.headers.get('location') || '').includes('sso_error='));
} finally {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
}

// Unconfigured: honest status + 501, password login unaffected
app = bootApp({});
try {
  check('app boots without OIDC', await waitReady());
  const status = await (await fetch(`${BASE}/api/auth/oidc/status`)).json();
  check('status unconfigured', status.configured === false, JSON.stringify(status));
  const start = await fetch(`${BASE}/api/auth/oidc/start`, { redirect: 'manual' });
  check('start 501 when unconfigured', start.status === 501);
  const login = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'AdminPass123!' }),
  });
  check('password login still works', login.ok);
} finally {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
  idp.close();
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

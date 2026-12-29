#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 20 E2E: persisted ephemeral security state.
// OIDC pending flow + exchange code survive console restarts (single-use
// still enforced), brute-force login lockout survives a restart, SAML
// status reports the persisted replay cache, and no raw state/exchange
// code/session token is stored in plaintext in the database.
// Mock IdP is the real-wire fixture from scripts/oidc-e2e.mjs.
// Run: npm run build && node scripts/phase20-persisted-auth-state-e2e.mjs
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
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p20-'));
const dbFile = path.join(tmp, 'test.db');
function bootApp() {
  const env = {
    ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'phase20-e2e-secret-at-least-32-chars-long!!',
    RATE_LIMIT_LOGIN_FAIL_MAX: '3',
    OIDC_ISSUER: ISSUER, OIDC_CLIENT_ID: 'horus-client',
    OIDC_CLIENT_SECRET: 'test-secret',
    OIDC_REDIRECT_URI: `${BASE}/api/auth/oidc/callback`,
    OIDC_PROVIDER_NAME: 'Mock IdP', OIDC_ALLOWED_DOMAINS: 'example.com',
    OIDC_JIT_PROVISIONING: 'true',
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
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let app = bootApp();
let exchangeCode = '', rawState = '', sessionToken = '';
try {
  check('app boots', await waitReady(), app.log().slice(-500));
  const oidcStatus = await (await fetch(`${BASE}/api/auth/oidc/status`)).json();
  check('oidc status flowsPersisted', oidcStatus.flowsPersisted === true, JSON.stringify(oidcStatus));
  const samlStatus = await (await fetch(`${BASE}/api/auth/saml/status`)).json();
  check('saml status replayCachePersisted', samlStatus.replayCachePersisted === true, JSON.stringify(samlStatus));

  // Start an OIDC flow, then restart the console mid-flow.
  const start = await fetch(`${BASE}/api/auth/oidc/start`, { redirect: 'manual' });
  const authorizeUrl = start.headers.get('location') || '';
  rawState = new URL(authorizeUrl).searchParams.get('state') || '';
  check('oidc start redirects with state', !!rawState, authorizeUrl);
  await stop(app);
  app = bootApp();
  check('app reboots (mid-flow restart)', await waitReady(), app.log().slice(-500));

  const auth = await fetch(authorizeUrl, { redirect: 'manual' });
  const callbackUrl = auth.headers.get('location') || '';
  const cb = await fetch(callbackUrl, { redirect: 'manual' });
  const location = cb.headers.get('location') || '';
  exchangeCode = decodeURIComponent(/sso_code=([^&]+)/.exec(location)?.[1] || '');
  check('callback after restart yields exchange code', !!exchangeCode, location);

  // Restart again before exchanging: code must survive, once.
  await stop(app);
  app = bootApp();
  check('app reboots (pre-exchange restart)', await waitReady(), app.log().slice(-500));
  const exchange = await fetch(`${BASE}/api/auth/oidc/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: exchangeCode }),
  });
  const session = await exchange.json();
  sessionToken = session.token || '';
  check('exchange after restart yields session',
    exchange.ok && session.user?.email === 'operator@example.com' && !!sessionToken,
    JSON.stringify(session));
  const replay = await fetch(`${BASE}/api/auth/oidc/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code: exchangeCode }),
  });
  check('exchange replay refused after restart', replay.status === 401);

  // Brute-force lockout: 3 failures lock the IP (max=3 in this fixture).
  for (let i = 0; i < 3; i++) {
    const bad = await fetch(`${BASE}/api/auth/login`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'admin@example.com', password: 'WrongPass123!' }),
    });
    check(`failed login ${i + 1} refused 401`, bad.status === 401, String(bad.status));
    await sleep(400); // let the finish-handler write-through land
  }
  const locked = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'AdminPass123!' }),
  });
  check('correct login locked out 429', locked.status === 429, String(locked.status));

  await stop(app);
  app = bootApp();
  check('app reboots (lockout restart)', await waitReady(), app.log().slice(-500));
  const stillLocked = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'AdminPass123!' }),
  });
  check('lockout survives restart (429, not reset)', stillLocked.status === 429,
    String(stillLocked.status));
} finally {
  await stop(app).catch(() => {});
  idp.close();
}

// No raw bearer material in plaintext at rest.
const dbBytes = fs.readFileSync(dbFile);
for (const [name, raw] of [['oidc state', rawState], ['exchange code', exchangeCode],
    ['session token', sessionToken]]) {
  check(`db has no plaintext ${name}`, !!raw && !dbBytes.includes(Buffer.from(raw)));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

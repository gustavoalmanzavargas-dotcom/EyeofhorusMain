// Phase 15 E2E: audit-log hash chain (+ DB tamper detection), API-key
// lifecycle (expiry / IP allowlist / rotation / usage / instance scope /
// audit), SAML signed AuthnRequests. Boots the built server on throwaway
// SQLite, localhost only. Run: npm run build && npm run test:phase15
import { spawn, execFileSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import crypto from 'crypto';
import Database from 'better-sqlite3';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

let portSeq = 3490;
async function boot(extraEnv = {}, dbFile = null) {
  const PORT = portSeq++;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p15-'));
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5700 + PORT % 100),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile || path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'phase15-test-secret-0123456789abcdef',
    AGENT_ENROLLMENT_KEY: 'phase15-enroll-key', ...extraEnv };
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
  const BASE = `http://127.0.0.1:${PORT}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500));
  }
  const req = async (method, p, { token, apiKey, body, headers = {} } = {}) => {
    const r = await fetch(BASE + p, { method, redirect: 'manual', headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(apiKey ? { 'x-api-key': apiKey } : {}), ...headers },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text, headers: r.headers };
  };
  const login = async () => (await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } })).json.token;
  return { srv, req, BASE, dbFile: env.DB_FILENAME, login, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); }); };
const ingest = (req, apiKey) => req('POST', '/api/security-events', { apiKey,
  body: { message: 'phase15 probe event', source: 'phase15-e2e' } });

// --- A: audit chain + API-key lifecycle -----------------------------------
let dbFile;
{
  const { srv, req, login, dbFile: db } = await boot(); dbFile = db;
  const admin = await login();
  check('admin login', !!admin);

  const badExpiry = await req('POST', '/api/api-keys', { token: admin,
    body: { name: 'bad', expiresAt: '2000-01-01T00:00:00Z' } });
  check('past expiresAt refused 400', badExpiry.status === 400, String(badExpiry.status));
  const badAllow = await req('POST', '/api/api-keys', { token: admin,
    body: { name: 'bad', ipAllowlist: ['999.1.1.1'] } });
  check('invalid allowlist entry refused 400', badAllow.status === 400, String(badAllow.status));

  const k1 = await req('POST', '/api/api-keys', { token: admin, body: {
    name: 'p15-main', scopes: ['ingest'],
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    ipAllowlist: ['127.0.0.0/8'] } });
  check('key created with expiry+allowlist', k1.status === 201 && !!k1.json.token &&
    !!k1.json.expiresAt && k1.json.ipAllowlist?.[0] === '127.0.0.0/8',
    `${k1.status} ${k1.text.slice(0, 200)}`);
  const ing1 = await ingest(req, k1.json.token);
  check('ingest with allowlisted key works', ing1.status >= 200 && ing1.status < 300,
    `${ing1.status} ${ing1.text.slice(0, 200)}`);

  const kBlocked = await req('POST', '/api/api-keys', { token: admin, body: {
    name: 'p15-blocked', scopes: ['ingest'], ipAllowlist: ['10.0.0.0/8', '2001:db8::/32'] } });
  const ingBlocked = await ingest(req, kBlocked.json.token);
  check('non-allowlisted source refused 403', ingBlocked.status === 403 &&
    /allowlist/.test(ingBlocked.json.error || ''), `${ingBlocked.status}`);

  // Expiry enforced at use: shorten via direct expiry in the past is refused
  // by the API, so create a 1.2s key and wait it out.
  const kShort = await req('POST', '/api/api-keys', { token: admin, body: {
    name: 'p15-short', scopes: ['ingest'],
    expiresAt: new Date(Date.now() + 1200).toISOString() } });
  const ingShort1 = await ingest(req, kShort.json.token);
  check('short-lived key works before expiry', ingShort1.status < 300, String(ingShort1.status));
  await new Promise(r => setTimeout(r, 1400));
  const ingShort2 = await ingest(req, kShort.json.token);
  check('expired key refused 401 expired', ingShort2.status === 401 &&
    /expired/.test(ingShort2.json.error || ''), `${ingShort2.status} ${ingShort2.text.slice(0, 120)}`);

  // Rotation: old secret dies immediately, new one works, settings preserved.
  const rot = await req('POST', `/api/api-keys/${k1.json.id}/rotate`, { token: admin, body: {} });
  check('rotate mints new secret, preserves expiry/allowlist', rot.status === 200 &&
    !!rot.json.token && rot.json.token !== k1.json.token &&
    rot.json.expiresAt === k1.json.expiresAt && rot.json.ipAllowlist?.length === 1,
    `${rot.status} ${rot.text.slice(0, 200)}`);
  const ingOld = await ingest(req, k1.json.token);
  check('old secret refused after rotation', ingOld.status === 401, String(ingOld.status));
  const ingNew = await ingest(req, rot.json.token);
  check('new secret works after rotation', ingNew.status < 300, String(ingNew.status));

  const list = await req('GET', '/api/api-keys', { token: admin });
  const main = list.json.find(k => k.id === k1.json.id);
  check('usage counted, no tokenHash leaked', main.useCount >= 2 && !main.tokenHash &&
    !!main.rotatedAt, JSON.stringify(main).slice(0, 250));

  // Instance scoping: a key in another instance is invisible/unactionable
  // from the default instance view.
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'p15-tenant', name: 'P15 Tenant' } });
  const kTenant = await req('POST', '/api/api-keys', { token: admin,
    headers: { 'x-instance-id': 'p15-tenant' }, body: {
    name: 'p15-tenant-key', scopes: ['ingest'] } });
  check('tenant key created in tenant instance', kTenant.json.instanceId === 'p15-tenant',
    kTenant.text.slice(0, 200));
  const list2 = await req('GET', '/api/api-keys', { token: admin });
  check('other-instance key not listed in default view',
    !list2.json.some(k => k.id === kTenant.json.id));
  const rotTenant = await req('POST', `/api/api-keys/${kTenant.json.id}/rotate`,
    { token: admin, body: {} });
  check('other-instance key rotate 404 from default view', rotTenant.status === 404,
    String(rotTenant.status));

  // Audit chain: entries chained, verify ok, lifecycle actions audited.
  const auditRes = await req('GET', '/api/audit-log?limit=100', { token: admin });
  const entries = auditRes.json;
  check('audit entries carry seq/prevHash/hash', entries.length >= 5 &&
    entries.every(e => Number.isInteger(e.seq) && /^[0-9a-f]{64}$/.test(e.hash || '')),
    JSON.stringify(entries[0]).slice(0, 250));
  check('api-key lifecycle audited', ['api-key.create', 'api-key.rotate']
    .every(a => entries.some(e => e.action === a)));
  const verify = await req('GET', '/api/audit-log/verify', { token: admin });
  check('chain verifies ok', verify.status === 200 && verify.json.ok === true &&
    verify.json.checked >= 5 && verify.json.legacyUnchained === 0,
    `${verify.status} ${verify.text.slice(0, 250)}`);
  const cef = await req('GET', '/api/audit-log/export?format=cef&limit=5', { token: admin });
  check('CEF export carries seq+hash', /cn1Label=auditSeq/.test(cef.text) &&
    /cs2Label=auditHash cs2=[0-9a-f]{64}/.test(cef.text), cef.text.slice(0, 200));
  const unauth = await req('GET', '/api/audit-log/verify');
  check('verify requires auth', unauth.status === 401, String(unauth.status));
  await stop(srv);
}

// --- B: tamper detection across restart ------------------------------------
{
  const db = new Database(dbFile);
  const row = db.prepare(
    "SELECT id, data FROM documents WHERE collection='auditLog' ORDER BY sort_order LIMIT 1").get();
  const entry = JSON.parse(row.data);
  entry.detail = 'tampered by e2e';
  db.prepare("UPDATE documents SET data=? WHERE collection='auditLog' AND id=?")
    .run(JSON.stringify(entry), row.id);
  db.close();
  const { srv, req, login } = await boot({}, dbFile);
  const admin = await login();
  const verify = await req('GET', '/api/audit-log/verify', { token: admin });
  check('DB-tampered audit entry detected 409', verify.status === 409 &&
    verify.json.ok === false && verify.json.brokenAtSeq === entry.seq &&
    /modified/.test(verify.json.reason || ''),
    `${verify.status} ${verify.text.slice(0, 300)}`);
  await stop(srv);
}

// --- C: SAML signed AuthnRequests ------------------------------------------
{
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p15-saml-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', path.join(tmp, 'sp-key.pem'), '-out', path.join(tmp, 'sp-cert.pem'),
    '-days', '2', '-subj', '/CN=eyeofhorus-sp'], { stdio: 'ignore' });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', path.join(tmp, 'idp-key.pem'), '-out', path.join(tmp, 'idp-cert.pem'),
    '-days', '2', '-subj', '/CN=mock-idp'], { stdio: 'ignore' });
  const spKey = fs.readFileSync(path.join(tmp, 'sp-key.pem'), 'utf8');
  const spCert = fs.readFileSync(path.join(tmp, 'sp-cert.pem'), 'utf8');
  const idpCert = fs.readFileSync(path.join(tmp, 'idp-cert.pem'), 'utf8');
  const spCertB64 = spCert.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');

  const base = { SAML_ENTRY_POINT: 'https://idp.example.com/sso',
    SAML_IDP_ENTITY_ID: 'https://idp.example.com/entity', SAML_IDP_CERT: idpCert,
    PUBLIC_BASE_URL: 'https://console.example.com' };
  const { srv, req } = await boot({ ...base,
    SAML_SP_PRIVATE_KEY: spKey.replace(/\n/g, '\\n'),
    SAML_SP_CERT: spCert.replace(/\n/g, '\\n') });
  const status = await req('GET', '/api/auth/saml/status');
  check('SAML status reports signed requests', status.json.configured === true &&
    status.json.signedAuthnRequests === true, status.text.slice(0, 200));
  const meta = await req('GET', '/api/auth/saml/metadata');
  check('SP metadata advertises signing cert', meta.status === 200 &&
    meta.text.includes(spCertB64.slice(0, 60)), meta.text.slice(0, 300));
  const start = await req('GET', '/api/auth/saml/start');
  const loc = start.headers.get('location') || '';
  const url = new URL(loc);
  const sig = url.searchParams.get('Signature');
  const sigAlg = url.searchParams.get('SigAlg');
  check('AuthnRequest redirect is signed (RSA-SHA256)', start.status === 302 &&
    !!sig && sigAlg === 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    `${start.status} ${loc.slice(0, 200)}`);
  // Redirect-binding signature covers SAMLRequest&RelayState&SigAlg in
  // that order, URL-encoded exactly as sent.
  const rawQuery = loc.split('?')[1] || '';
  const signedContent = rawQuery.split('&')
    .filter(p => !p.startsWith('Signature=')).join('&');
  const verified = crypto.verify('RSA-SHA256', Buffer.from(signedContent),
    spCert, Buffer.from(sig, 'base64'));
  check('redirect signature verifies against SP cert', verified);
  await stop(srv);

  // Half-configured signing fails closed (SAML unconfigured, not unsigned).
  const half = await boot({ ...base, SAML_SP_PRIVATE_KEY: spKey });
  const halfStatus = await half.req('GET', '/api/auth/saml/status');
  check('SP key without cert -> SAML refused (fail closed)',
    halfStatus.json.configured === false, halfStatus.text.slice(0, 200));
  await stop(half.srv);
}

console.log(`\nPhase 15 E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

// Phase 51 E2E: API-key lifecycle bounds (per-workspace creation cap
// fail-closed, metadata-only list, client/master scoping parity,
// cross-tenant 404, atomic update validation) + auth session TTL
// clamp. Boots the built server on a throwaway SQLite DB with a small
// API-key cap and an absurd AUTH_TOKEN_TTL_HOURS; localhost only.
// Run: npm run build && node scripts/phase51-api-key-lifecycle-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import crypto from 'crypto';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

// --- static guards ---
const srvSrc = read('server.ts');
const authSrc = read('server/auth.ts');
check('static: api-key cap + list limit + metadata allowlist',
  srvSrc.includes('API_KEY_MAX_PER_INSTANCE') &&
  srvSrc.includes('API_KEY_LIST_LIMIT = 500') &&
  srvSrc.includes('metadata-only allowlist') &&
  !srvSrc.includes('const { token, tokenHash, ...rest } = record'));
check('static: auth TTL clamp 1..168h, invalid -> 12h default',
  authSrc.includes('AUTH_TOKEN_TTL_MAX_HOURS = 168') &&
  authSrc.includes('authTokenTtlHours') &&
  authSrc.includes('Token lifetime exceeds maximum'));
check('static: Terms & Conditions (proprietary, paid per-endpoint, 2-month trial, legal remedies, first-run acceptance)',
  read('TERMS.md').includes('pursue all available legal remedies') &&
  read('TERMS.md').includes('exactly two calendar months') &&
  read('LICENSE').includes('Abuse or Misuse; Legal Remedies') &&
  read('services/terms.ts').includes("TERMS_VERSION = '2026-12-28'") &&
  srvSrc.includes('termsAccepted') && srvSrc.includes("termsVersion: '2026-12-28'") &&
  read('components/LoginView.tsx').includes('TermsBlock') &&
  read('components/views/SuitesView.tsx').includes('TermsBlock') &&
  read('install.sh').includes('Terms & Conditions'));
check('static: no 15-device lock in Horus licensing',
  read('server/masterLicensing.ts').includes('UNLICENSED_DEVICE_LIMIT = 0'));

// --- booted console ---
const PORT = 3594, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p51-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5694', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase51-test-secret-0123456789abcdef',
  API_KEY_MAX_PER_INSTANCE: '3',
  AUTH_TOKEN_TTL_HOURS: '99999',
  NODE_PATH: path.join(process.cwd(), 'node_modules') };
delete env.PUBLIC_URL; delete env.PUBLIC_BASE_URL;
const srv = spawn('node', ['dist/server.cjs'],
  { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => log += d);
srv.stderr.on('data', (d) => log += d);
for (let i = 0; i < 80; i++) {
  try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
  await new Promise((r) => setTimeout(r, 500));
}
const req = async (method, p, { token, apiKey, body, headers = {} } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(apiKey ? { 'x-api-key': apiKey } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};
const login = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
const createKey = (token, name, extra = {}) =>
  req('POST', '/api/api-keys', { token, body: { name, scopes: ['ingest'], ...extra } });
const ingest = (apiKey) => req('POST', '/api/security-events', { apiKey,
  body: { message: 'phase51 probe event', source: 'phase51-e2e' } });
const decode = (jwt) => JSON.parse(
  Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));

try {
  const master = await login('master@test.local', 'AdminPass123!');
  check('boot: master login', !!master, log.slice(-300));
  const claims = decode(master);
  check('ttl: AUTH_TOKEN_TTL_HOURS=99999 clamped to exactly 168h',
    claims.exp - claims.iat === 168 * 3600,
    `lifetime=${claims.exp - claims.iat}`);

  await req('POST', '/api/instances', { token: master,
    body: { name: 'Acme Dental LLC', id: 'acme-dental' } });
  await req('POST', '/api/instances', { token: master,
    body: { name: 'Other Co', id: 'other-co' } });
  await req('POST', '/api/users', { token: master, body: {
    email: 'client@acme.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['acme-dental'] } });
  await req('POST', '/api/users', { token: master, body: {
    email: 'client@other.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['other-co'] } });
  await req('POST', '/api/users', { token: master, body: {
    email: 'viewer@acme.test', password: 'ClientPass123!', role: 'viewer',
    instanceIds: ['acme-dental'] } });
  const client = await login('client@acme.test', 'ClientPass123!');
  const other = await login('client@other.test', 'ClientPass123!');
  const viewer = await login('viewer@acme.test', 'ClientPass123!');
  check('setup: client/other/viewer logins', !!client && !!other && !!viewer);

  // Create in own workspace; plaintext once, metadata only after.
  const k1 = await createKey(client, 'acme-ingest-1');
  check('create: client admin creates key in own workspace, token once',
    k1.status === 201 && !!k1.json?.token &&
    k1.json.instanceId === 'acme-dental' && !('tokenHash' in k1.json),
    `${k1.status} ${k1.text.slice(0, 200)}`);

  // Invalid scopes refused and consume no slot.
  const badScopes = await createKey(client, 'bad', { scopes: ['bogus'] });
  const emptyScopes = await createKey(client, 'bad2', { scopes: [] });
  check('create: invalid/empty scopes refused 400 (no silent ingest default)',
    badScopes.status === 400 && emptyScopes.status === 400,
    `${badScopes.status}/${emptyScopes.status}`);

  const k2 = await createKey(client, 'acme-ingest-2');
  const k3 = await createKey(client, 'acme-ingest-3');
  check('create: fills to cap (3) after refused attempts',
    k2.status === 201 && k3.status === 201);

  // Cap fail-closed: 409, guidance, existing keys keep working.
  const k4 = await createKey(client, 'acme-ingest-4');
  check('cap: create past per-workspace cap refused 409 with guidance',
    k4.status === 409 && /API key limit reached/.test(k4.json?.error || '') &&
    /Delete an unused/.test(k4.json?.error || '') &&
    /none was evicted/.test(k4.json?.error || ''),
    `${k4.status} ${k4.text.slice(0, 200)}`);
  const ing1 = await ingest(k1.json.token);
  check('cap: existing key still ingests after 409',
    ing1.status >= 200 && ing1.status < 300, String(ing1.status));

  // Per-workspace, not global: other tenant unaffected by acme's cap.
  const ko = await createKey(other, 'other-ingest-1');
  check('cap: other workspace creates despite acme at cap',
    ko.status === 201 && ko.json.instanceId === 'other-co',
    `${ko.status} ${ko.text.slice(0, 160)}`);

  // Metadata-only list, own workspace only.
  const list = await req('GET', '/api/api-keys', { token: client });
  const row = Array.isArray(list.json)
    ? list.json.find((k) => k.id === k1.json.id) : null;
  check('list: own keys only, metadata only, no hash/plaintext re-display',
    list.status === 200 && list.json.length === 3 && !!row &&
    !('tokenHash' in row) && row.token !== k1.json.token &&
    !list.text.includes(k1.json.token) &&
    !list.json.some((k) => k.id === ko.json.id) &&
    row.useCount >= 1,
    list.text.slice(0, 240));
  const listViewer = await req('GET', '/api/api-keys', { token: viewer });
  check('list: viewer cannot list API keys', listViewer.status === 403,
    String(listViewer.status));

  // Cross-tenant update/rotate/delete: identical 404 as unknown.
  const crossPut = await req('PUT', `/api/api-keys/${k1.json.id}`,
    { token: other, body: { name: 'hijack' } });
  const crossRot = await req('POST', `/api/api-keys/${k1.json.id}/rotate`,
    { token: other, body: {} });
  const crossDel = await req('DELETE', `/api/api-keys/${k1.json.id}`,
    { token: other });
  const unknownDel = await req('DELETE', '/api/api-keys/key-does-not-exist',
    { token: client });
  check('scope: cross-tenant PUT/rotate/DELETE identical 404 as unknown',
    crossPut.status === 404 && crossRot.status === 404 &&
    crossDel.status === 404 && unknownDel.status === 404 &&
    crossDel.json?.error === unknownDel.json?.error &&
    crossPut.json?.error === unknownDel.json?.error,
    `${crossPut.status}/${crossRot.status}/${crossDel.status}/${unknownDel.status}`);

  // Atomic update validation: rejected PUT mutates nothing.
  const future = new Date(Date.now() + 86400_000).toISOString();
  const badPut = await req('PUT', `/api/api-keys/${k1.json.id}`,
    { token: client, body: { expiresAt: future, ipAllowlist: ['999.1.1.1'] } });
  const badScopePut = await req('PUT', `/api/api-keys/${k1.json.id}`,
    { token: client, body: { scopes: [] } });
  const list2 = await req('GET', '/api/api-keys', { token: client });
  const row2 = list2.json.find((k) => k.id === k1.json.id);
  check('update: rejected PUT is atomic (expiry/scopes unchanged)',
    badPut.status === 400 && badScopePut.status === 400 &&
    row2.expiresAt === null && row2.scopes.join(',') === 'ingest',
    JSON.stringify(row2));

  // Revoked keys still count toward the cap; delete frees a slot.
  const revoke = await req('PUT', `/api/api-keys/${k3.json.id}`,
    { token: client, body: { status: 'Revoked' } });
  const k5 = await createKey(client, 'acme-ingest-5');
  check('cap: revoked key still counts (create still 409)',
    revoke.status === 200 && k5.status === 409,
    `${revoke.status}/${k5.status}`);
  const del = await req('DELETE', `/api/api-keys/${k3.json.id}`,
    { token: client });
  const k6 = await createKey(client, 'acme-ingest-6');
  check('cap: deleting frees a slot, create succeeds again',
    del.status === 200 && k6.status === 201,
    `${del.status}/${k6.status} ${k6.text.slice(0, 160)}`);

  // Rotate own key: old secret dies, new works.
  const rot = await req('POST', `/api/api-keys/${k1.json.id}/rotate`,
    { token: client, body: {} });
  const ingOld = await ingest(k1.json.token);
  const ingNew = await ingest(rot.json?.token);
  check('rotate: old secret dies immediately, new secret ingests',
    rot.status === 200 && rot.json.token !== k1.json.token &&
    !('tokenHash' in rot.json) && ingOld.status === 401 &&
    ingNew.status >= 200 && ingNew.status < 300,
    `${rot.status}/${ingOld.status}/${ingNew.status}`);

  // Master parity: default view excludes client keys; selecting the
  // workspace (or all) shows them; master can delete in any workspace.
  const listMasterDefault = await req('GET', '/api/api-keys', { token: master });
  const listMasterAcme = await req('GET', '/api/api-keys',
    { token: master, headers: { 'x-instance-id': 'acme-dental' } });
  check('master: default view scoped, workspace view lists client keys',
    !listMasterDefault.json.some((k) => k.id === k1.json.id) &&
    listMasterAcme.json.some((k) => k.id === k1.json.id) &&
    listMasterAcme.json.length === 3,
    `${listMasterDefault.json.length}/${listMasterAcme.json.length}`);
  const masterDel = await req('DELETE', `/api/api-keys/${ko.json.id}`,
    { token: master, headers: { 'x-instance-id': 'other-co' } });
  check('master: deletes key in any workspace',
    masterDel.status === 200, String(masterDel.status));

  // A correctly-signed token with lifetime past the clamp is refused.
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' }))
    .toString('base64url');
  const payload = Buffer.from(JSON.stringify({
    sub: claims.sub, email: claims.email, name: claims.name,
    role: claims.role, tv: claims.tv, iat: now,
    exp: now + 99999 * 3600 })).toString('base64url');
  const sig = crypto.createHmac('sha256', env.JWT_SECRET)
    .update(`${header}.${payload}`).digest('base64url');
  const longLived = await req('GET', '/api/api-keys',
    { token: `${header}.${payload}.${sig}` });
  check('ttl: signed token past 168h lifetime refused 401',
    longLived.status === 401, String(longLived.status));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase51: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

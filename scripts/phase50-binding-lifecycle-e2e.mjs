// Phase 50 E2E: client self-install binding lifecycle (scoped
// list/revoke, bounded bindings, mint readiness) and trial-expiry
// audit single-flight. Boots the built server on a throwaway SQLite
// DB with small binding caps via env override; localhost only.
// Run: npm run build && node scripts/phase50-binding-lifecycle-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

// --- static guards ---
const lic = read('server/masterLicensing.ts');
check('static: bindings list route + scoped revoke + audit action',
  lic.includes("app.get('/api/master/clients/:instanceId/bindings'") &&
  lic.includes("app.post('/api/master/bindings/:jti/revoke'") &&
  lic.includes("'binding_revoked'") &&
  lic.includes('canAccessInstance(req, b.instanceId)'));
check('static: binding caps + prune + never evict active',
  lic.includes('BINDING_MAX_ACTIVE_PER_INSTANCE') &&
  lic.includes('BINDING_MAX_RETAINED') &&
  lic.includes('pruneBindingsForMint') &&
  lic.includes('BINDING_LIST_LIMIT = 100'));
check('static: mint readiness warning (no free tier / at limit)',
  lic.includes('readiness') && lic.includes('no free tier') &&
  lic.includes('Endpoint limit reached'));
check('static: trial-expiry audit single-flight coalescing',
  lic.includes('auditTrialExpiriesInFlight') &&
  lic.includes('auditTrialExpiriesOnce'));
check('static: server.ts no longer master-only gates binding revoke',
  !read('server.ts').includes("path.startsWith('/master/bindings/')"));
check('static: no 15-device lock / free tier in Horus',
  lic.includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  !lic.includes('UNLICENSED_DEVICE_LIMIT = 15'));

// --- booted console ---
const PORT = 3593, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p50-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5693', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase50-test-secret-0123456789abcdef',
  BINDING_MAX_ACTIVE_PER_INSTANCE: '3',
  BINDING_MAX_RETAINED: '5',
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
const req = async (method, p, { token, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};
const login = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
const mint = (token, id, body = {}) =>
  req('POST', `/api/master/clients/${id}/agent-download`, { token, body });
const list = (token, id) =>
  req('GET', `/api/master/clients/${id}/bindings`, { token });
const revoke = (token, jti) =>
  req('POST', `/api/master/bindings/${jti}/revoke`, { token, body: {} });
const download = (tokenValue) =>
  fetch(`${BASE}/api/master/agent-download/linux?token=${encodeURIComponent(tokenValue)}`);

try {
  const master = await login('master@test.local', 'AdminPass123!');
  check('boot: master login', !!master, log.slice(-300));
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

  // Pre-license mint: intentional staging, 201 + honest readiness.
  const m1 = await mint(client, 'acme-dental', { label: 'front desk' });
  check('readiness: pre-license mint still 201 (staging)',
    m1.status === 201 && !!m1.json?.bindingToken, m1.text.slice(0, 200));
  check('readiness: warning says enroll only after trial/paid, no free tier',
    /only after the master admin issues a trial\/paid license/.test(m1.json?.warning || '') &&
    /no free tier/.test(m1.json?.warning || '') &&
    m1.json?.readiness?.licenseStatus === 'unconfigured' &&
    m1.json?.readiness?.devices?.limit === 0 &&
    m1.json?.readiness?.devices?.remaining === 0,
    JSON.stringify(m1.json?.readiness));
  const jti1 = m1.json?.binding?.jti;
  check('mint: binding metadata returned (jti/status/label)',
    !!jti1 && m1.json.binding.status === 'active' &&
    m1.json.binding.label === 'front desk');
  const dl1 = await download(m1.json.bindingToken);
  check('mint: download works pre-license (staging)', dl1.status === 200);
  const enrollPre = await req('POST', '/api/agents/enroll', { body: {
    name: 'acme-pre', machineId: 'acme-pre-1', key: m1.json.bindingToken } });
  check('readiness: pre-license enrollment refused (warning was true)',
    enrollPre.status === 403, `${enrollPre.status} ${enrollPre.text.slice(0, 160)}`);

  // Scoped list: own yes, metadata only; cross-tenant no.
  const l1 = await list(client, 'acme-dental');
  check('list: client lists own bindings, metadata only, no token',
    l1.status === 200 && l1.json.total === 1 &&
    l1.json.bindings[0].jti === jti1 &&
    l1.json.bindings[0].status === 'active' &&
    !('token' in l1.json.bindings[0]) &&
    !l1.text.includes(m1.json.bindingToken) &&
    l1.json.counts.active === 1 &&
    l1.json.limits.maxActivePerInstance === 3,
    l1.text.slice(0, 240));
  const lCross = await list(client, 'other-co');
  check('list: cross-tenant list refused 403', lCross.status === 403);
  const lViewer = await list(viewer, 'acme-dental');
  check('list: viewer cannot list binding tokens', lViewer.status === 403);

  // Cross-tenant / unknown revoke: identical non-leaking 404.
  const rCross = await revoke(other, jti1);
  const rUnknown = await revoke(client, 'bind_does_not_exist');
  check('revoke: cross-tenant and unknown both 404, same body (no leak)',
    rCross.status === 404 && rUnknown.status === 404 &&
    rCross.json?.error === rUnknown.json?.error,
    `${rCross.status}/${rUnknown.status}`);
  const rViewer = await revoke(viewer, jti1);
  check('revoke: viewer cannot revoke', rViewer.status === 403);

  // Paid license (1 endpoint): readiness clears, enroll, at-limit.
  const lic1 = await req('POST', '/api/master/licenses', { token: master, body: {
    instanceId: 'acme-dental', clientName: 'Acme Dental LLC',
    deviceLimit: 1, overagePolicy: 'refuse' } });
  check('paid: master issues 1-endpoint license', lic1.status === 201);
  const m2 = await mint(client, 'acme-dental');
  check('readiness: licensed mint warning cleared, remaining 1',
    m2.status === 201 && m2.json.warning === null &&
    m2.json.readiness.devices.limit === 1 &&
    m2.json.readiness.devices.remaining === 1 &&
    m2.json.readiness.licenseStatus === 'active',
    JSON.stringify(m2.json?.readiness));
  const e1 = await req('POST', '/api/agents/enroll', { body: {
    name: 'acme-host-1', machineId: 'acme-machine-1', key: m2.json.bindingToken } });
  check('paid: enrollment within paid count succeeds', e1.status === 201,
    `${e1.status} ${e1.text.slice(0, 160)}`);
  const m3 = await mint(client, 'acme-dental');
  check('readiness: at-limit mint warns (refuse policy), still mints',
    m3.status === 201 && /Endpoint limit reached \(1\/1/.test(m3.json.warning || '') &&
    m3.json.readiness.devices.atLimit === true &&
    m3.json.readiness.devices.remaining === 0,
    JSON.stringify(m3.json?.readiness));

  // Active cap (3): next mint 429, existing tokens keep working.
  const m4 = await mint(client, 'acme-dental');
  check('cap: mint past active cap refused 429 with revoke guidance',
    m4.status === 429 && /active agent binding token/.test(m4.json?.error || '') &&
    /[Rr]evoke/.test(m4.json?.error || ''), `${m4.status} ${m4.text.slice(0, 200)}`);
  const dl3 = await download(m3.json.bindingToken);
  check('cap: existing active token still works after 429', dl3.status === 200);

  // Client revokes own leaked token: download + enroll die, audited.
  const r1 = await revoke(client, jti1);
  check('revoke: client admin revokes own workspace token',
    r1.status === 200 && r1.json.revoked === jti1 &&
    r1.json.binding.status === 'revoked' &&
    r1.json.binding.revokedBy === 'client@acme.test',
    `${r1.status} ${r1.text.slice(0, 200)}`);
  const dlRevoked = await download(m1.json.bindingToken);
  check('revoke: revoked token download refused 401', dlRevoked.status === 401);
  const enrollRevoked = await req('POST', '/api/agents/enroll', { body: {
    name: 'acme-host-2', machineId: 'acme-machine-2', key: m1.json.bindingToken } });
  check('revoke: revoked token enrollment refused',
    enrollRevoked.status !== 201, String(enrollRevoked.status));
  const audit1 = await req('GET', '/api/master/audit', { token: master });
  const revokeAudits = (audit1.json?.audit || [])
    .filter((a) => a.action === 'binding_revoked');
  check('revoke: audited once with actor',
    revokeAudits.length === 1 && revokeAudits[0].by === 'client@acme.test' &&
    revokeAudits[0].detail.includes(jti1), JSON.stringify(revokeAudits));

  // Revoking frees an active slot.
  const m5 = await mint(client, 'acme-dental');
  check('cap: mint succeeds again after revoke', m5.status === 201,
    `${m5.status} ${m5.text.slice(0, 160)}`);

  // Master lists + revokes any workspace; double revoke idempotent.
  const lMaster = await list(master, 'acme-dental');
  check('list: master lists any workspace with counts',
    lMaster.status === 200 && lMaster.json.total === 4 &&
    lMaster.json.counts.active === 3 && lMaster.json.counts.revoked === 1,
    JSON.stringify(lMaster.json?.counts));
  const jti5 = m5.json.binding.jti;
  const rMaster = await revoke(master, jti5);
  const rAgain = await revoke(master, jti5);
  check('revoke: master revokes any; repeat is idempotent',
    rMaster.status === 200 && rAgain.status === 200 &&
    rAgain.json.alreadyRevoked === true);
  const audit2 = await req('GET', '/api/master/audit', { token: master });
  const jti5Audits = (audit2.json?.audit || []).filter((a) =>
    a.action === 'binding_revoked' && a.detail.includes(jti5));
  check('revoke: idempotent repeat writes no second audit entry',
    jti5Audits.length === 1, JSON.stringify(jti5Audits));

  // Trial readiness on the other workspace (2 endpoints, no warning).
  const trial = await req('POST', '/api/master/trials', { token: master, body: {
    instanceId: 'other-co', clientName: 'Other Co', deviceLimit: 2 } });
  check('trial: master creates 2-month trial', trial.status === 201,
    trial.text.slice(0, 200));
  const mTrial = await mint(other, 'other-co');
  check('readiness: trial mint warning cleared, limit 2',
    mTrial.status === 201 && mTrial.json.warning === null &&
    mTrial.json.readiness.licenseStatus === 'trial' &&
    mTrial.json.readiness.devices.limit === 2 &&
    mTrial.json.readiness.devices.remaining === 2,
    JSON.stringify(mTrial.json?.readiness));

  // Retained cap (5 total, currently 5): next mint prunes the oldest
  // revoked record, never an active token.
  const mPrune = await mint(other, 'other-co');
  check('cap: retained-cap mint prunes inactive, succeeds',
    mPrune.status === 201, `${mPrune.status} ${mPrune.text.slice(0, 160)}`);
  const lAfter = await list(master, 'acme-dental');
  check('cap: oldest revoked pruned, active tokens retained',
    lAfter.json.total === 3 && lAfter.json.counts.active === 2 &&
    lAfter.json.counts.revoked === 1, JSON.stringify(lAfter.json));
  const dlActive = await download(m2.json.bindingToken);
  check('cap: active token never evicted by pruning', dlActive.status === 200);

  // Concurrent lazy trial-audit reads coalesce and all answer.
  const reads = await Promise.all(Array.from({ length: 10 }, () =>
    req('GET', '/api/master/clients/other-co/trial', { token: master })));
  check('single-flight: 10 concurrent trial/usage reads all 200',
    reads.every((r) => r.status === 200),
    reads.map((r) => r.status).join(','));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nphase50: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

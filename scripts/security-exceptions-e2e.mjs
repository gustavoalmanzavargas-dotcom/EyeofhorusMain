#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Security-exception enforcement E2E (Phase 7D-A + 8A completion:
// agent-channel/prevention/SOAR alerts, legacy migration, separation
// of duties).
// Boots the built server on a throwaway DB and verifies the full
// lifecycle against the live SIEM pipeline: request (Pending, suppresses
// nothing) -> RBAC (viewer/operator cannot approve) -> admin approve ->
// matching event suppressed + stored + counted + audited, non-matching
// event alerts, AND-conditions (host+user+CIDR), rule-scoped exception
// silences only its rule, validFrom window, reject, revoke, edit returns
// to Pending, expiry (status flip, expiry alert, matching event alerts
// again), tenant isolation, validation, restart persistence.
// Run: npm run build && node scripts/security-exceptions-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3463, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-exceptions-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5533', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  AGENT_ENROLLMENT_KEY: 'exceptions-e2e-enroll-key' };
let srv = null, log = '';
function start() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
}
async function stop() {
  if (!srv) return;
  const done = new Promise((r) => srv.once('exit', r));
  srv.kill('SIGTERM');
  await Promise.race([done, new Promise((r) => setTimeout(r, 8000))]);
  srv = null;
}
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, { token, body, instance, agentKey } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(agentKey ? { 'x-agent-key': agentKey } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const inHours = (h) => new Date(Date.now() + h * 3600e3).toISOString();
let seq = 0;
const marker = () => `excprobe-${++seq}-${crypto.randomBytes(3).toString('hex')}`;

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated exceptions 401',
    (await req('GET', '/api/exceptions')).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-exc@test.local', password: 'OperatorPass123!', role: 'operator' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-exc@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const op = await loginAs('op-exc@test.local', 'OperatorPass123!');
  const viewer = await loginAs('view-exc@test.local', 'ViewerPass123!');
  check('operator + viewer login', !!op && !!viewer);

  const ingest = (token, m, extra = {}, instance) =>
    req('POST', '/api/ingest/events', { token, instance,
      body: { message: `scanner probe ${m}`, level: 10, rule: `Scanner Probe ${m}`, ...extra } });
  const alertsFor = async (token, m, instance) =>
    (await req('GET', `/api/security-events?search=${m}&limit=50`, { token, instance })).json || [];
  const getExc = async (token, id) =>
    ((await req('GET', '/api/exceptions', { token })).json || []).find((e) => e.id === id);

  // Validation: governance fields are mandatory, no self-activation.
  check('missing expiration rejected 400', (await req('POST', '/api/exceptions',
    { token: op, body: { title: 'x', scope: 'Endpoint', targetValue: 'h1', reason: 'r' } })).status === 400);
  check('past expiration rejected 400', (await req('POST', '/api/exceptions',
    { token: op, body: { title: 'x', scope: 'Endpoint', targetValue: 'h1', reason: 'r',
      expiration: inHours(-1) } })).status === 400);
  check('missing justification rejected 400', (await req('POST', '/api/exceptions',
    { token: op, body: { title: 'x', scope: 'Endpoint', targetValue: 'h1',
      expiration: inHours(24) } })).status === 400);
  check('missing matcher rejected 400', (await req('POST', '/api/exceptions',
    { token: op, body: { title: 'x', reason: 'r', expiration: inHours(24) } })).status === 400);
  check('bad CIDR rejected 400', (await req('POST', '/api/exceptions',
    { token: op, body: { title: 'x', reason: 'r', expiration: inHours(24),
      conditions: { sourceIp: '10.0.0.0/99' } } })).status === 400);
  check('viewer cannot request 403', (await req('POST', '/api/exceptions',
    { token: viewer, body: { title: 'x', scope: 'Endpoint', targetValue: 'h1',
      reason: 'r', expiration: inHours(24) } })).status === 403);

  // Operator requests an exception for scanner host + user + CIDR.
  const created = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Approved vuln scanner', scope: 'Endpoint', targetValue: 'scan-host-1',
    conditions: { user: 'svc-scanner', sourceIp: '10.9.0.0/24' },
    reason: 'Weekly authenticated vulnerability scan window',
    expiration: inHours(48), status: 'Active', approvedBy: 'spoof@test.local' } });
  check('operator request created Pending (body status ignored)',
    created.status === 201 && created.json.status === 'Pending Approval' &&
    created.json.requestedBy === 'op-exc@test.local' && !created.json.approvedBy,
    created.text.slice(0, 300));
  const excId = created.json.id;

  // Pending suppresses nothing.
  let m = marker();
  let r = await ingest(admin, m, { host: 'scan-host-1', user: 'svc-scanner', srcip: '10.9.0.7' });
  check('pending exception does not suppress',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1, r.text.slice(0, 200));

  // RBAC: viewer and operator cannot approve/reject/revoke.
  check('viewer cannot approve 403',
    (await req('POST', `/api/exceptions/${excId}/approve`, { token: viewer, body: {} })).status === 403);
  check('operator cannot approve own request 403',
    (await req('POST', `/api/exceptions/${excId}/approve`, { token: op, body: {} })).status === 403);
  check('operator cannot reject 403',
    (await req('POST', `/api/exceptions/${excId}/reject`, { token: op, body: {} })).status === 403);
  check('operator cannot force expiry 403',
    (await req('POST', '/api/exceptions/expire-check', { token: op, body: {} })).status === 403);

  const approved = await req('POST', `/api/exceptions/${excId}/approve`,
    { token: admin, body: { note: 'Change ticket CHG-1' } });
  check('admin approves -> Active with approver recorded',
    approved.status === 200 && approved.json.status === 'Active' &&
    approved.json.approvedBy === 'admin@example.com', approved.text.slice(0, 200));
  check('double approve 409',
    (await req('POST', `/api/exceptions/${excId}/approve`, { token: admin, body: {} })).status === 409);

  // Matching event: suppressed, no alert, stored + counted + auditable.
  m = marker();
  r = await ingest(admin, m, { host: 'scan-host-1', user: 'svc-scanner', srcip: '10.9.0.7' });
  check('matching event suppressed 202 with exception reason',
    r.status === 202 && r.json.suppressed === true &&
    /exception:Approved vuln scanner/.test(r.json.reason || ''), r.text.slice(0, 300));
  check('matching event produced no alert', (await alertsFor(admin, m)).length === 0);
  const stored = (await req('GET', `/api/horus-search/events?search=${m}`, { token: admin })).json || [];
  check('suppressed event stored in HSC with exceptionId',
    stored.length === 1 && stored[0].suppressed === true &&
    stored[0].exceptionId === excId, JSON.stringify(stored).slice(0, 300));
  let exc = await getExc(admin, excId);
  check('suppression counter + lastSuppressed recorded',
    exc.suppressedCount === 1 && !!exc.lastSuppressedAt, JSON.stringify(exc).slice(0, 200));

  // AND conditions: any mismatch alerts.
  for (const [name, extra] of [
    ['different host alerts', { host: 'scan-host-2', user: 'svc-scanner', srcip: '10.9.0.7' }],
    ['different user alerts', { host: 'scan-host-1', user: 'alice', srcip: '10.9.0.7' }],
    ['IP outside CIDR alerts', { host: 'scan-host-1', user: 'svc-scanner', srcip: '10.10.0.7' }],
  ]) {
    m = marker();
    r = await ingest(admin, m, extra);
    check(name, r.status === 201 && (await alertsFor(admin, m)).length >= 1, r.text.slice(0, 200));
  }

  // Tenant isolation: default-instance exception does not apply elsewhere.
  const inst = await req('POST', '/api/instances',
    { token: admin, body: { id: 'exc-tenant', name: 'Exc Tenant' } });
  check('tenant instance created', inst.status === 201, inst.text.slice(0, 200));
  m = marker();
  r = await ingest(admin, m,
    { host: 'scan-host-1', user: 'svc-scanner', srcip: '10.9.0.7' }, 'exc-tenant');
  check('exception does not leak across instances',
    r.status === 201 && (await alertsFor(admin, m, 'exc-tenant')).length >= 1,
    r.text.slice(0, 200));

  // Rule-scoped exception silences only its rule on a shared event.
  for (const [ruleId, name] of [['EXC-RULE-A', 'Exc Rule A'], ['EXC-RULE-B', 'Exc Rule B']]) {
    const dr = await req('POST', '/api/horus-detections', { token: admin, body: {
      ruleId, name, status: 'Active', severity: 'HIGH', level: 10,
      condition: { field: 'message', operator: 'contains', value: 'ruleprobe' } } });
    check(`detection rule ${ruleId} created`, dr.status === 201, dr.text.slice(0, 200));
  }
  const ruleExc = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Rule A maintenance', reason: 'Tuning rule A on rule-host',
    conditions: { ruleId: 'EXC-RULE-A', host: 'rule-host' }, expiration: inHours(24) } });
  await req('POST', `/api/exceptions/${ruleExc.json.id}/approve`, { token: admin, body: {} });
  m = marker();
  r = await req('POST', '/api/ingest/events', { token: admin, body: {
    message: `ruleprobe ${m}`, level: 10, host: 'rule-host' } });
  const ruleAlerts = await alertsFor(admin, m);
  check('rule-scoped exception silences rule A only, rule B still alerts',
    ruleAlerts.length === 1 && ruleAlerts[0].ruleId === 'EXC-RULE-B',
    JSON.stringify(ruleAlerts.map((a) => a.ruleId)));
  const ruleStored = (await req('GET', `/api/horus-search/events?search=${m}`, { token: admin })).json || [];
  check('per-alert suppression annotated on stored event',
    ruleStored[0]?.suppressedAlerts?.[0]?.exceptionId === ruleExc.json.id,
    JSON.stringify(ruleStored[0]?.suppressedAlerts || null));

  // validFrom in the future: approved but not yet in window.
  const futureExc = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Future window', scope: 'Endpoint', targetValue: 'future-host',
    reason: 'Planned maintenance next week',
    validFrom: inHours(24), expiration: inHours(72) } });
  await req('POST', `/api/exceptions/${futureExc.json.id}/approve`, { token: admin, body: {} });
  m = marker();
  r = await ingest(admin, m, { host: 'future-host' });
  check('not-yet-valid exception does not suppress',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1, r.text.slice(0, 200));

  // Reject flow.
  const rejExc = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Reject me', scope: 'Endpoint', targetValue: 'rej-host',
    reason: 'Testing rejection', expiration: inHours(24) } });
  const rejected = await req('POST', `/api/exceptions/${rejExc.json.id}/reject`,
    { token: admin, body: { note: 'Too broad' } });
  check('admin rejects with note recorded',
    rejected.json.status === 'Rejected' && rejected.json.rejectedBy === 'admin@example.com');
  m = marker();
  r = await ingest(admin, m, { host: 'rej-host' });
  check('rejected exception does not suppress',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1);

  // Edit of an Active exception returns it to Pending (no enforcement).
  const edited = await req('PUT', `/api/exceptions/${excId}`, { token: op,
    body: { expiration: inHours(96), status: 'Active' } });
  check('edit returns Active exception to Pending Approval',
    edited.status === 200 && edited.json.status === 'Pending Approval' &&
    !edited.json.approvedBy, edited.text.slice(0, 200));
  m = marker();
  r = await ingest(admin, m, { host: 'scan-host-1', user: 'svc-scanner', srcip: '10.9.0.7' });
  check('edited (pending re-approval) exception does not suppress',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1);
  await req('POST', `/api/exceptions/${excId}/approve`, { token: admin, body: {} });

  // Revoke flow.
  const revoked = await req('POST', `/api/exceptions/${excId}/revoke`,
    { token: admin, body: { note: 'Scan finished early' } });
  check('admin revokes Active exception', revoked.json.status === 'Revoked');
  m = marker();
  r = await ingest(admin, m, { host: 'scan-host-1', user: 'svc-scanner', srcip: '10.9.0.7' });
  check('revoked exception does not suppress',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1);
  check('revoked exception cannot be edited 409',
    (await req('PUT', `/api/exceptions/${excId}`, { token: op,
      body: { expiration: inHours(24) } })).status === 409);

  // Expiry: short-lived approved exception suppresses, then expires with
  // an alert and matching events alert again.
  const shortExc = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Short lived', scope: 'Endpoint', targetValue: 'short-host',
    reason: 'Expiry test window',
    expiration: new Date(Date.now() + 2500).toISOString() } });
  await req('POST', `/api/exceptions/${shortExc.json.id}/approve`, { token: admin, body: {} });
  m = marker();
  r = await ingest(admin, m, { host: 'short-host' });
  check('short-lived exception suppresses while active',
    r.status === 202 && (await alertsFor(admin, m)).length === 0, r.text.slice(0, 200));
  await new Promise((res) => setTimeout(res, 3200));
  const sweep = await req('POST', '/api/exceptions/expire-check', { token: admin, body: {} });
  check('expiry sweep flips status and creates expiry alert',
    sweep.status === 200 &&
    sweep.json.expired.some((e) => e.id === shortExc.json.id && e.was === 'Active') &&
    sweep.json.alertsCreated.length >= 1, sweep.text.slice(0, 300));
  exc = await getExc(admin, shortExc.json.id);
  check('expired status + expiredAt persisted on record',
    exc.status === 'Expired' && !!exc.expiredAt);
  const expiryAlerts = (await req('GET',
    '/api/security-events?search=Short%20lived&limit=50', { token: admin })).json || [];
  check('expiry alert visible (rule 90630)',
    expiryAlerts.some((a) => a.ruleId === '90630'), JSON.stringify(expiryAlerts.map((a) => a.ruleId)));
  const sweep2 = await req('POST', '/api/exceptions/expire-check', { token: admin, body: {} });
  check('expiry sweep idempotent (no repeat alert)',
    !sweep2.json.expired.some((e) => e.id === shortExc.json.id) &&
    sweep2.json.alertsCreated.length === 0, sweep2.text.slice(0, 200));
  m = marker();
  r = await ingest(admin, m, { host: 'short-host' });
  check('expired exception no longer suppresses',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1, r.text.slice(0, 200));

  // Audit trail covers the lifecycle.
  const auditLog = (await req('GET', '/api/audit-log?limit=500', { token: admin })).json || [];
  const actions = new Set(auditLog.map((a) => a.action));
  check('audit trail: request/approve/reject/revoke/suppressed/expire',
    ['exception.request', 'exception.approve', 'exception.reject',
     'exception.revoke', 'exception.suppressed', 'exception.expire']
      .every((a) => actions.has(a)), [...actions].filter((a) => a.startsWith('exception')).join(','));
  exc = await getExc(admin, excId);
  check('record auditTrail carries lifecycle entries',
    Array.isArray(exc.auditTrail) &&
    ['requested', 'approved', 'edited', 'revoked']
      .every((a) => exc.auditTrail.some((t) => t.action === a)),
    JSON.stringify(exc.auditTrail));

  // Viewer can read the list (read-only), status filter works.
  const viewerList = await req('GET', '/api/exceptions?status=Expired', { token: viewer });
  check('viewer reads filtered list',
    viewerList.status === 200 && viewerList.json.length >= 1 &&
    viewerList.json.every((e) => e.status === 'Expired'));


  // ===== Phase 8A: separation of duties ================================
  await req('POST', '/api/users', { token: admin, body: {
    email: 'secondadmin-exc@test.local', password: 'Admin2Pass123!', role: 'admin' } });
  const secondAdmin = await loginAs('secondadmin-exc@test.local', 'Admin2Pass123!');
  check('second admin login', !!secondAdmin);
  const sodExc = await req('POST', '/api/exceptions', { token: admin, body: {
    title: 'Admin requested', scope: 'Endpoint', targetValue: 'sod-host',
    reason: 'Separation of duties test', expiration: inHours(24) } });
  check('admin can request (Pending, requester recorded)',
    sodExc.status === 201 && sodExc.json.status === 'Pending Approval' &&
    sodExc.json.requestedBy === 'admin@example.com', sodExc.text.slice(0, 200));
  const selfApprove = await req('POST', `/api/exceptions/${sodExc.json.id}/approve`,
    { token: admin, body: {} });
  check('admin self-approval blocked 403 (separation of duties)',
    selfApprove.status === 403 && /separation of duties/i.test(selfApprove.json?.error || ''),
    selfApprove.text.slice(0, 200));
  exc = await getExc(admin, sodExc.json.id);
  check('self-approval denial leaves Pending + trail entry',
    exc.status === 'Pending Approval' && !exc.approvedBy &&
    exc.auditTrail.some((t) => t.action === 'approve-denied-self'),
    JSON.stringify(exc.auditTrail));
  m = marker();
  r = await ingest(admin, m, { host: 'sod-host' });
  check('unapproved (self-approval denied) exception does not suppress',
    r.status === 201 && (await alertsFor(admin, m)).length >= 1);
  const sodApproved = await req('POST', `/api/exceptions/${sodExc.json.id}/approve`,
    { token: secondAdmin, body: { note: 'Second admin approval' } });
  check('different admin approves -> Active',
    sodApproved.status === 200 && sodApproved.json.status === 'Active' &&
    sodApproved.json.approvedBy === 'secondadmin-exc@test.local' &&
    sodApproved.json.requestedBy === 'admin@example.com', sodApproved.text.slice(0, 200));
  // Editor becomes requester: admin edits operator's exception, then
  // cannot approve the re-approval; second admin can.
  const editExc = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Edit SoD', scope: 'Endpoint', targetValue: 'edit-sod-host',
    reason: 'Edit separation test', expiration: inHours(24) } });
  await req('POST', `/api/exceptions/${editExc.json.id}/approve`, { token: admin, body: {} });
  const adminEdit = await req('PUT', `/api/exceptions/${editExc.json.id}`,
    { token: admin, body: { expiration: inHours(48) } });
  check('admin edit returns to Pending with editor as requester',
    adminEdit.json.status === 'Pending Approval' &&
    adminEdit.json.requestedBy === 'admin@example.com', adminEdit.text.slice(0, 200));
  check('editor cannot approve own edit 403',
    (await req('POST', `/api/exceptions/${editExc.json.id}/approve`,
      { token: admin, body: {} })).status === 403);
  check('second admin approves edited exception',
    (await req('POST', `/api/exceptions/${editExc.json.id}/approve`,
      { token: secondAdmin, body: {} })).json?.status === 'Active');

  // ===== Phase 8A: agent-channel alerts ================================
  const enroll = await req('POST', '/api/agents/enroll', { body: {
    name: 'exc-agent-1', hostname: 'exc-agent-1', os: 'Linux',
    key: 'exceptions-e2e-enroll-key' } });
  check('agent enrolled with per-agent key',
    enroll.status === 201 && !!enroll.json.agentId && !!enroll.json.agentKey,
    enroll.text.slice(0, 300));
  const agentId = enroll.json.agentId, agentKey = enroll.json.agentKey;
  const agentRec = async () =>
    ((await req('GET', '/api/agents', { token: admin })).json || [])
      .find((a) => a.id === agentId);
  const casesFor = async (needle) =>
    ((await req('GET', '/api/cases', { token: admin })).json || [])
      .filter((c) => `${c.title} ${c.description}`.includes(needle));
  const approveExc = async (body) => {
    const created2 = await req('POST', '/api/exceptions', { token: op, body });
    const ap = await req('POST', `/api/exceptions/${created2.json.id}/approve`,
      { token: admin, body: {} });
    if (ap.json?.status !== 'Active') throw new Error(`approve failed ${ap.text}`);
    return created2.json.id;
  };
  const trustedHash = 'a'.repeat(64);
  const hashExcId = await approveExc({
    title: 'Trusted tool hash', scope: 'Trusted Hash', targetValue: trustedHash,
    conditions: { host: 'exc-agent-1', ruleId: '91000' },
    reason: 'Approved internal tool on exc-agent-1', expiration: inHours(24) });
  const scanTelemetry = (detections) => req('POST', `/api/agents/${agentId}/telemetry`,
    { agentKey, body: { kind: 'scan', scan: {
      finishedAt: new Date().toISOString(), filesScanned: 10,
      enginesUsed: ['test'], errors: [], detections } } });
  r = await scanTelemetry([{ signature: 'TrustedToolSig', engine: 'test',
    path: '/opt/trusted/tool', sha256: trustedHash, severity: 'critical' }]);
  check('excepted agent detection: no alert created',
    r.status === 200 && r.json.detectionsCreated === 0, r.text.slice(0, 200));
  check('excepted detection produced no AV alert / case / auto-isolate',
    (await alertsFor(admin, 'TrustedToolSig')).length === 0 &&
    (await casesFor('exc-agent-1')).length === 0 &&
    !(await agentRec())?.autoIsolatePending);
  exc = await getExc(admin, hashExcId);
  check('agent suppression counted on exception', exc.suppressedCount === 1,
    JSON.stringify(exc.suppressedCount));
  r = await scanTelemetry([{ signature: 'RealMalwareSig', engine: 'test',
    path: '/tmp/evil', sha256: 'b'.repeat(64), severity: 'critical' }]);
  check('non-excepted agent detection alerts + case + auto-isolate queued',
    r.json.detectionsCreated === 1 &&
    (await alertsFor(admin, 'RealMalwareSig')).some((a) => a.ruleId === '91000') &&
    (await casesFor('exc-agent-1')).length >= 1 &&
    !!(await agentRec())?.autoIsolatePending, r.text.slice(0, 200));

  // FIM: rule+path scoped exception; record stored, alert suppressed.
  const fimExcId = await approveExc({
    title: 'Trusted config FIM', scope: 'Path Excluded',
    targetValue: '/etc/trusted.conf', conditions: { host: 'exc-agent-1', ruleId: '90400' },
    reason: 'Config management rewrites this file', expiration: inHours(24) });
  const fimEvent = (id) => req('POST', `/api/agents/${agentId}/telemetry`,
    { agentKey, body: { kind: 'fim', events: [{ id, type: 'Modified',
      path: '/etc/trusted.conf', beforeSha256: 'c'.repeat(64),
      afterSha256: 'd'.repeat(64), timestamp: new Date().toISOString() }] } });
  r = await fimEvent(`fim-exc-${crypto.randomBytes(4).toString('hex')}`);
  check('excepted FIM event stored but no FIM alert',
    r.json.fimCreated === 1 &&
    !(await alertsFor(admin, 'trusted.conf')).some((a) => a.ruleId === '90400'),
    r.text.slice(0, 200));
  const fimStored = (await req('GET', '/api/fim', { token: admin })).json || [];
  check('excepted FIM record remains as evidence',
    fimStored.some((f) => f.path === '/etc/trusted.conf'));
  check('FIM suppression counted', (await getExc(admin, fimExcId)).suppressedCount === 1);
  r = await req('POST', `/api/agents/${agentId}/telemetry`, { agentKey,
    body: { kind: 'fim', events: [{ id: `fim-exc-${crypto.randomBytes(4).toString('hex')}`,
      type: 'Modified', path: '/etc/other.conf',
      timestamp: new Date().toISOString() }] } });
  check('non-excepted FIM path still alerts',
    (await alertsFor(admin, 'other.conf')).some((a) => a.ruleId === '90400'));

  // Persistence foothold: excepted -> inventory record, no alert/case.
  const persistExcId = await approveExc({
    title: 'Trusted persistence', reason: 'Approved agent updater autostart',
    conditions: { host: 'exc-agent-1', ruleId: '90500', path: '/opt/trusted/tool' },
    expiration: inHours(24) });
  const casesBefore = (await casesFor('persistence foothold')).length;
  r = await req('POST', `/api/agents/${agentId}/telemetry`, { agentKey,
    body: { kind: 'persistence', persistence: {
      scannedAt: new Date().toISOString(), footholds: [{
        location: '/etc/cron.d/trusted', mechanism: 'cron',
        command: '/opt/trusted/tool --update', executablePath: '/opt/trusted/tool',
        threatScore: 80, reasons: ['test'], status: 'Suspicious' }] } } });
  check('excepted persistence foothold: no alert counted, no case',
    r.json.persistence?.alerts === 0 &&
    (await casesFor('persistence foothold')).length === casesBefore,
    r.text.slice(0, 300));
  const footholds = (await req('GET', '/api/huntress/footholds', { token: admin })).json || [];
  check('excepted foothold remains in inventory + suppression counted',
    (Array.isArray(footholds) ? footholds : footholds.footholds || [])
      .some((f) => f.executablePath === '/opt/trusted/tool') &&
    (await getExc(admin, persistExcId)).suppressedCount === 1,
    JSON.stringify(footholds).slice(0, 200));

  // Tamper: rule-scoped exception suppresses alert + case.
  const tamperExcId = await approveExc({
    title: 'Tamper test window', reason: 'Planned tamper-protection test',
    conditions: { host: 'exc-agent-1', ruleId: '80130' }, expiration: inHours(24) });
  const tamperCasesBefore = (await casesFor('tamper attempt')).length;
  r = await req('POST', `/api/agents/${agentId}/tamper-event`, { agentKey,
    body: { kind: 'uninstall-attempt', detail: 'e2e tamper probe' } });
  check('excepted tamper event: accepted, no alert, no case, counted',
    r.status === 201 &&
    !(await alertsFor(admin, 'e2e tamper probe')).some((a) => a.ruleId === '80130') &&
    (await casesFor('tamper attempt')).length === tamperCasesBefore &&
    (await getExc(admin, tamperExcId)).suppressedCount === 1, r.text.slice(0, 200));

  // Behavioral prevention (agent event -> SOC alert pipeline).
  const prevExcId = await approveExc({
    title: 'Trusted shell spawner', reason: 'Approved automation shell',
    conditions: { host: 'exc-agent-1', ruleId: '90510', process: 'trusted.exe' },
    expiration: inHours(24) });
  m = marker();
  r = await req('POST', `/api/agents/${agentId}/prevention-event`, { agentKey,
    body: { events: [{ kind: 'shell-spawned-by-nonshell', severity: 8,
      detail: `prevention probe ${m}`,
      process: { name: 'trusted.exe', user: 'alice' }, files: ['/opt/trusted/tool'] }] } });
  check('excepted prevention event recorded, alert suppressed with exception id',
    r.status === 201 && r.json.recorded === 1 &&
    r.json.events[0].alertId === null &&
    r.json.events[0].suppressedByExceptionId === prevExcId &&
    (await alertsFor(admin, m)).length === 0, r.text.slice(0, 300));
  check('prevention suppression counted',
    (await getExc(admin, prevExcId)).suppressedCount === 1);
  m = marker();
  r = await req('POST', `/api/agents/${agentId}/prevention-event`, { agentKey,
    body: { events: [{ kind: 'shell-spawned-by-nonshell', severity: 8,
      detail: `prevention probe ${m}`,
      process: { name: 'other.exe', user: 'alice' }, files: ['/tmp/x'] }] } });
  check('non-excepted prevention process still alerts',
    !!r.json.events[0].alertId && (await alertsFor(admin, m)).length >= 1,
    r.text.slice(0, 300));

  // ===== Phase 8A: SOAR-created alerts =================================
  const soarExcId = await approveExc({
    title: 'SOAR scanner host', scope: 'Endpoint', targetValue: 'soar-host',
    conditions: { user: 'svc-soar', sourceIp: '10.8.0.0/24' },
    reason: 'SOAR scanner service account', expiration: inHours(24) });
  const runPlaybook = async (name, action, alertId) => {
    const pb = await req('POST', '/api/soar/playbooks', { token: admin,
      body: { name, trigger: 'manual', actions: [action] } });
    return req('POST', `/api/soar/playbooks/${pb.json.id}/execute`,
      { token: admin, body: alertId ? { alertId } : {} });
  };
  m = marker();
  r = await runPlaybook('Exc SOAR probe', { type: 'create_alert',
    message: `soar probe ${m}`, level: 12, rule: 'SOAR Probe Rule', ruleId: 'SOAR-1',
    agentName: 'soar-host', user: 'svc-soar', srcip: '10.8.0.9' });
  check('excepted SOAR create_alert suppressed with exception id in result',
    r.json.results?.[0]?.suppressed === true &&
    r.json.results[0].alertId === null &&
    r.json.results[0].exceptionId === soarExcId &&
    (await alertsFor(admin, m)).length === 0, r.text.slice(0, 300));
  check('SOAR suppression counted', (await getExc(admin, soarExcId)).suppressedCount === 1);
  const soarStored = (await req('GET', `/api/horus-search/events?search=${m}`,
    { token: admin })).json || [];
  check('suppressed SOAR event stored in HSC as evidence',
    soarStored.length === 1 && soarStored[0].suppressed === true &&
    soarStored[0].exceptionId === soarExcId, JSON.stringify(soarStored).slice(0, 200));
  m = marker();
  r = await runPlaybook('Exc SOAR probe 2', { type: 'create_alert',
    message: `soar probe ${m}`, level: 12, rule: 'SOAR Probe Rule', ruleId: 'SOAR-1',
    agentName: 'soar-host', user: 'alice', srcip: '10.8.0.9' });
  check('SOAR alert with non-matching user still alerts',
    !!r.json.results?.[0]?.alertId && (await alertsFor(admin, m)).length >= 1,
    r.text.slice(0, 300));
  // Originating-alert context: action states only rule identity; host is
  // inherited from the triggering alert for exception matching.
  const ctxExcId = await approveExc({
    title: 'SOAR ctx rule', reason: 'Rule-scoped SOAR exception',
    conditions: { host: 'ctx-host', ruleId: 'SOAR-2' }, expiration: inHours(24) });
  m = marker();
  r = await ingest(admin, m, { host: 'ctx-host', user: 'bob' });
  const ctxAlert = (await alertsFor(admin, m))[0];
  check('originating alert created for SOAR context test', !!ctxAlert?.id);
  m = marker();
  r = await runPlaybook('Exc SOAR ctx', { type: 'create_alert',
    message: `soar ctx ${m}`, level: 12, rule: 'SOAR Ctx Rule', ruleId: 'SOAR-2' },
    ctxAlert.id);
  check('SOAR alert suppressed via inherited host + own rule id',
    r.json.results?.[0]?.suppressed === true &&
    r.json.results[0].exceptionId === ctxExcId &&
    (await alertsFor(admin, m)).length === 0, r.text.slice(0, 300));
  m = marker();
  r = await runPlaybook('Exc SOAR ctx 2', { type: 'create_alert',
    message: `soar ctx ${m}`, level: 12, rule: 'SOAR Other Rule', ruleId: 'SOAR-3' },
    ctxAlert.id);
  check('SOAR alert with different rule id not suppressed by rule-scoped exception',
    !!r.json.results?.[0]?.alertId && (await alertsFor(admin, m)).length >= 1,
    r.text.slice(0, 300));

  // Restart persistence: statuses + counters survive.
  await stop(); start();
  check('server ready after restart', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  const after = await getExc(admin2, shortExc.json.id);
  const ruleAfter = await getExc(admin2, ruleExc.json.id);
  check('exception state persists across restart',
    after?.status === 'Expired' && after?.suppressedCount === 1 &&
    ruleAfter?.status === 'Active' && ruleAfter?.suppressedCount === 1,
    JSON.stringify({ after: after?.status, rule: ruleAfter?.status }));
  m = marker();
  r = await ingest(admin2, m, { host: 'short-host' });
  check('expired exception still not suppressing after restart',
    r.status === 201 && (await alertsFor(admin2, m)).length >= 1);

  // ===== Phase 8A: legacy migration (no silent grandfathering) ========
  // Seed pre-workflow records directly in the DB (the API can no longer
  // create them), restart, and verify the sweep expires them with
  // audit + alert, matching events alert again, and renewal works.
  await stop();
  {
    const { default: Database } = await import('better-sqlite3');
    const db = new Database(path.join(tmp, 'test.db'));
    const insert = db.prepare(
      'INSERT INTO documents (collection, id, data, sort_order, updated_at) VALUES (?, ?, ?, ?, ?)');
    const legacyRows = [
      { id: 'legacy-exc-noexp', title: 'Legacy no expiration', scope: 'Endpoint',
        targetValue: 'legacy-host', owner: 'legacy-owner', reason: 'pre-workflow',
        status: 'Active', suppressedCount: 7, instanceId: 'default' },
      { id: 'legacy-exc-far', title: 'Legacy far future', scope: 'Endpoint',
        targetValue: 'legacy-future-host', owner: 'legacy-owner', reason: 'pre-workflow',
        status: 'Active', expiration: new Date(Date.now() + 10 * 365 * 864e5).toISOString(),
        suppressedCount: 3, instanceId: 'default' },
      { id: 'legacy-exc-pending', title: 'Legacy pending no expiration',
        scope: 'Endpoint', targetValue: 'legacy-pending-host', owner: 'legacy-owner',
        reason: 'pre-workflow', status: 'Pending Approval', instanceId: 'default' },
    ];
    legacyRows.forEach((row, i) => insert.run('securityExceptions', row.id,
      JSON.stringify(row), -100 - i, new Date().toISOString()));
    db.close();
  }
  start();
  check('server ready after legacy seed restart', await waitReady(), log.slice(-300));
  const admin3 = await loginAs('admin@example.com', 'AdminPass123!');
  const op3 = await loginAs('op-exc@test.local', 'OperatorPass123!');
  const legacyList = (await req('GET', '/api/exceptions', { token: admin3 })).json || [];
  const legacyById = (id) => legacyList.find((e) => e.id === id);
  check('legacy Active no-expiration expired by migration (reason recorded)',
    legacyById('legacy-exc-noexp')?.status === 'Expired' &&
    legacyById('legacy-exc-noexp')?.legacyMigration?.reason === 'no-expiration' &&
    legacyById('legacy-exc-noexp')?.expiredFromStatus === 'Active',
    JSON.stringify(legacyById('legacy-exc-noexp')).slice(0, 300));
  check('legacy Active expiration beyond 366 days expired by migration',
    legacyById('legacy-exc-far')?.status === 'Expired' &&
    legacyById('legacy-exc-far')?.legacyMigration?.reason === 'expiration-beyond-366-days');
  check('legacy Pending no-expiration expired by migration',
    legacyById('legacy-exc-pending')?.status === 'Expired' &&
    legacyById('legacy-exc-pending')?.expiredFromStatus === 'Pending Approval');
  const legacyAlerts = (await req('GET',
    '/api/security-events?search=Legacy%20no%20expiration&limit=50',
    { token: admin3 })).json || [];
  check('legacy migration raised expiry alert (rule 90630) for was-Active record',
    legacyAlerts.some((a) => a.ruleId === '90630' && /legacy/i.test(a.description || '')),
    JSON.stringify(legacyAlerts.map((a) => [a.ruleId, a.description])));
  const audit3 = (await req('GET', '/api/audit-log?limit=500', { token: admin3 })).json || [];
  check('legacy migration + self-approval denial in operator audit log',
    audit3.some((a) => a.action === 'exception.legacy-expire') &&
    audit3.some((a) => a.action === 'exception.approve-denied'),
    [...new Set(audit3.map((a) => a.action))].filter((a) => a.startsWith('exception')).join(','));
  m = marker();
  r = await ingest(admin3, m, { host: 'legacy-host' });
  check('legacy-expired exception no longer suppresses matching event',
    r.status === 201 && (await alertsFor(admin3, m)).length >= 1, r.text.slice(0, 200));
  const legacySweep2 = await req('POST', '/api/exceptions/expire-check',
    { token: admin3, body: {} });
  check('legacy migration sweep idempotent',
    !legacySweep2.json.expired.some((e) => e.id.startsWith('legacy-exc-')),
    legacySweep2.text.slice(0, 200));
  // Renewal: edit with valid expiration -> Pending -> different-admin
  // approval (editor is operator) -> Active and suppressing again.
  const renewed = await req('PUT', '/api/exceptions/legacy-exc-noexp',
    { token: op3, body: { expiration: inHours(48),
      reason: 'Renewed after legacy migration' } });
  check('legacy record edit returns to Pending with valid expiration',
    renewed.status === 200 && renewed.json.status === 'Pending Approval' &&
    !renewed.json.legacyMigration, renewed.text.slice(0, 200));
  const renewedApprove = await req('POST',
    '/api/exceptions/legacy-exc-noexp/approve', { token: admin3, body: {} });
  check('renewed legacy exception approved by different admin',
    renewedApprove.json?.status === 'Active', renewedApprove.text.slice(0, 200));
  m = marker();
  r = await ingest(admin3, m, { host: 'legacy-host' });
  check('renewed exception suppresses again',
    r.status === 202 && (await alertsFor(admin3, m)).length === 0, r.text.slice(0, 200));
} catch (e) {
  fail++;
  console.log('FAIL harness error', e?.stack || e, log.slice(-500));
} finally {
  await stop();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nsecurity-exceptions E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

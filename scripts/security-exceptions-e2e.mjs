#!/usr/bin/env node
// Security-exception enforcement E2E (Phase 7D-A).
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
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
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
async function req(method, p, { token, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
} catch (e) {
  fail++;
  console.log('FAIL harness error', e?.stack || e, log.slice(-500));
} finally {
  await stop();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nsecurity-exceptions E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

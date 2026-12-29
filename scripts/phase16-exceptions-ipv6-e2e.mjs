#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 16B security-exceptions IPv6/governance gaps E2E.
// Boots the built server on a throwaway DB and verifies, against live
// ingest: IPv4-mapped IPv6 CIDR matching (stored canonicalized),
// invalid exact-IP matchers rejected at request time, legacy status
// spelling variants canonicalized/reachable, multi-year validity
// windows rejected + legacy ones expired, and Active records without
// approval provenance (or self-approved) suppressing nothing and
// being expired by the migration sweep.
// Run: npm run build && node scripts/phase16-exceptions-ipv6-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3475, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-exc16b-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5535', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase16b-exceptions-e2e-secret-0123456789',
  AGENT_ENROLLMENT_KEY: 'phase16b-e2e-enroll-key' };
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
async function req(method, p, { token, body } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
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
const inDays = (d) => new Date(Date.now() + d * 864e5).toISOString();
let seq = 0;
const marker = () => `exc16b-${++seq}-${crypto.randomBytes(3).toString('hex')}`;

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op16b@test.local', password: 'OperatorPass123!', role: 'operator' } });
  const op = await loginAs('op16b@test.local', 'OperatorPass123!');
  check('admin + operator login', !!admin && !!op);

  const ingest = (token, m, extra = {}) =>
    req('POST', '/api/ingest/events', { token,
      body: { message: `scanner probe ${m}`, level: 10, rule: `Scanner Probe ${m}`, ...extra } });
  const alertsFor = async (token, m) =>
    (await req('GET', `/api/security-events?search=${m}&limit=50`, { token })).json || [];
  const suppressed = async (token, extra) => {
    const m = marker();
    const r = await ingest(token, m, extra);
    return r.status === 202 && (await alertsFor(token, m)).length === 0;
  };
  const alerted = async (token, extra) => {
    const m = marker();
    const r = await ingest(token, m, extra);
    return r.status === 201 && (await alertsFor(token, m)).length >= 1;
  };
  const createExc = (token, body) => req('POST', '/api/exceptions', { token, body });
  const approveExc = async (body) => {
    const created = await createExc(op, body);
    if (created.status !== 201) return created;
    return req('POST', `/api/exceptions/${created.json.id}/approve`,
      { token: admin, body: {} });
  };

  // --- Invalid exact-IP matchers are rejected (was: accepted) --------
  const bad = (body) => createExc(op, { title: 'x', reason: 'r',
    expiration: inHours(24), ...body });
  check('invalid exact sourceIp rejected 400',
    (await bad({ conditions: { sourceIp: '999.1.1.1' } })).status === 400);
  check('garbage exact destinationIp rejected 400',
    (await bad({ conditions: { destinationIp: 'not-an-ip' } })).status === 400);
  check('invalid Network Excluded exact target rejected 400',
    (await bad({ scope: 'Network Excluded', targetValue: '999.1.1.1' })).status === 400);
  check('garbage field=srcip target rejected 400',
    (await bad({ field: 'srcip', targetValue: 'garbage' })).status === 400);
  check('IPv6 zone-id exact IP rejected 400',
    (await bad({ conditions: { sourceIp: 'fe80::1%eth0' } })).status === 400);
  check('ambiguous mapped CIDR /64 rejected 400',
    (await bad({ conditions: { sourceIp: '::ffff:192.0.2.0/64' } })).status === 400);
  check('multi-year validity window rejected 400',
    (await bad({ scope: 'Endpoint', targetValue: 'h1',
      validFrom: inDays(-3 * 365), expiration: inDays(300) })).status === 400);
  check('window of exactly 366 days accepted',
    (await bad({ scope: 'Endpoint', targetValue: 'h-window-ok',
      validFrom: inDays(-66), expiration: inDays(300) })).status === 201);

  // --- IPv4-mapped IPv6 CIDR matching --------------------------------
  const mapped = await approveExc({ title: 'Mapped CIDR scanner',
    scope: 'Endpoint', targetValue: 'mapped-host',
    conditions: { sourceIp: '::ffff:192.0.2.0/120' },
    reason: 'mapped CIDR regression', expiration: inHours(48) });
  check('mapped CIDR exception approved, stored canonicalized to IPv4 CIDR',
    mapped.json?.status === 'Active' &&
    mapped.json?.conditions?.sourceIp === '192.0.2.0/24',
    mapped.text.slice(0, 300));
  check('IPv4 source inside mapped CIDR suppressed',
    await suppressed(admin, { host: 'mapped-host', srcip: '192.0.2.7' }));
  check('mapped-form source inside mapped CIDR suppressed',
    await suppressed(admin, { host: 'mapped-host', srcip: '::ffff:192.0.2.9' }));
  check('IPv4 source outside mapped CIDR still alerts',
    await alerted(admin, { host: 'mapped-host', srcip: '192.0.3.7' }));

  const mappedExact = await approveExc({ title: 'Mapped exact target',
    scope: 'Network Excluded', targetValue: '::ffff:198.51.100.7',
    reason: 'mapped exact regression', expiration: inHours(48) });
  check('mapped exact target stored canonicalized to IPv4',
    mappedExact.json?.targetValue === '198.51.100.7',
    mappedExact.text.slice(0, 300));
  check('IPv4 source matching mapped exact target suppressed',
    await suppressed(admin, { host: 'any-host', srcip: '198.51.100.7' }));

  // A v6 range covering the mapped block covers IPv4 sources too.
  const v6all = await approveExc({ title: 'v6 all range',
    scope: 'Endpoint', targetValue: 'v6all-host',
    conditions: { sourceIp: '::/0' },
    reason: 'v6 range regression', expiration: inHours(48) });
  check('::/0 exception approved', v6all.json?.status === 'Active',
    v6all.text.slice(0, 200));
  check('IPv4 source inside ::/0 suppressed',
    await suppressed(admin, { host: 'v6all-host', srcip: '203.0.113.9' }));
  check('IPv6 source inside ::/0 suppressed',
    await suppressed(admin, { host: 'v6all-host', srcip: '2001:db8::5' }));

  // --- Legacy records seeded directly in the DB ----------------------
  await stop();
  {
    const { default: Database } = await import('better-sqlite3');
    const db = new Database(path.join(tmp, 'test.db'));
    const insert = db.prepare(
      'INSERT INTO documents (collection, id, data, sort_order, updated_at) VALUES (?, ?, ?, ?, ?)');
    const prov = { requestedBy: 'op16b@test.local',
      approvedBy: 'admin@example.com', approvedAt: inHours(-1) };
    const rows = [
      // Conforming, legacy status synonym: reachable + normalized.
      { id: 'legacy16-approved', title: 'Legacy approved variant',
        scope: 'Endpoint', targetValue: 'legacy-approved-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'approved',
        expiration: inHours(48), suppressedCount: 0, instanceId: 'default', ...prov },
      // Conforming pending variant: approvable via the API.
      { id: 'legacy16-pending-variant', title: 'Legacy pending variant',
        scope: 'Endpoint', targetValue: 'legacy-pending-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'pending_approval',
        expiration: inHours(48), requestedBy: 'op16b@test.local',
        instanceId: 'default' },
      // Active without any approval provenance.
      { id: 'legacy16-no-prov', title: 'Legacy active no provenance',
        scope: 'Endpoint', targetValue: 'legacy-noprov-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'Active',
        expiration: inHours(48), suppressedCount: 5, instanceId: 'default' },
      // Active, approved by its own requester.
      { id: 'legacy16-self', title: 'Legacy self approved',
        scope: 'Endpoint', targetValue: 'legacy-self-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'Active',
        expiration: inHours(48), requestedBy: 'admin@example.com',
        approvedBy: 'Admin@Example.com', approvedAt: inHours(-1),
        instanceId: 'default' },
      // Multi-year window: backdated validFrom, expiration 300d out.
      { id: 'legacy16-window', title: 'Legacy multi-year window',
        scope: 'Endpoint', targetValue: 'legacy-window-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'Active',
        validFrom: inDays(-3 * 365), expiration: inDays(300),
        instanceId: 'default', ...prov },
      // Garbage IP matcher.
      { id: 'legacy16-badip', title: 'Legacy invalid IP matcher',
        scope: 'Network Excluded', targetValue: '999.1.1.1',
        owner: 'legacy', reason: 'pre-workflow', status: 'Active',
        expiration: inHours(48), instanceId: 'default', ...prov },
      // Pending variant without expiration.
      { id: 'legacy16-pending-noexp', title: 'Legacy pending no expiration',
        scope: 'Endpoint', targetValue: 'legacy-pending-noexp-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'pending',
        instanceId: 'default' },
      // Unknown status: left alone, never suppresses.
      { id: 'legacy16-unknown', title: 'Legacy unknown status',
        scope: 'Endpoint', targetValue: 'legacy-unknown-host',
        owner: 'legacy', reason: 'pre-workflow', status: 'Banana',
        expiration: inHours(48), instanceId: 'default', ...prov },
    ];
    rows.forEach((row, i) => insert.run('securityExceptions', row.id,
      JSON.stringify(row), -200 - i, new Date().toISOString()));
    db.close();
  }
  start();
  check('server ready after legacy seed restart', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  const list = (await req('GET', '/api/exceptions', { token: admin2 })).json || [];
  const byId = (id) => list.find((e) => e.id === id);

  check('conforming "approved" variant normalized to Active',
    byId('legacy16-approved')?.status === 'Active',
    JSON.stringify(byId('legacy16-approved')).slice(0, 300));
  check('normalized variant exception suppresses matching event',
    await suppressed(admin2, { host: 'legacy-approved-host' }));
  const pendingApprove = await req('POST',
    '/api/exceptions/legacy16-pending-variant/approve',
    { token: admin2, body: {} });
  check('"pending_approval" variant approvable via API',
    pendingApprove.json?.status === 'Active' &&
    pendingApprove.json?.approvedBy === 'admin@example.com',
    pendingApprove.text.slice(0, 300));
  check('approved pending-variant exception suppresses',
    await suppressed(admin2, { host: 'legacy-pending-host' }));

  const expiredReason = (id) => byId(id)?.status === 'Expired' &&
    byId(id)?.legacyMigration?.reason;
  check('Active without provenance expired (no-approval-provenance)',
    expiredReason('legacy16-no-prov') === 'no-approval-provenance',
    JSON.stringify(byId('legacy16-no-prov')).slice(0, 300));
  check('no-provenance exception no longer suppresses',
    await alerted(admin2, { host: 'legacy-noprov-host' }));
  check('self-approved Active expired (self-approved)',
    expiredReason('legacy16-self') === 'self-approved');
  check('self-approved exception no longer suppresses',
    await alerted(admin2, { host: 'legacy-self-host' }));
  check('multi-year window expired (window-beyond-366-days)',
    expiredReason('legacy16-window') === 'window-beyond-366-days');
  check('multi-year window exception no longer suppresses',
    await alerted(admin2, { host: 'legacy-window-host' }));
  check('invalid IP matcher expired (invalid-ip-matcher)',
    expiredReason('legacy16-badip') === 'invalid-ip-matcher');
  check('garbage source string does not string-match an IP exception',
    await alerted(admin2, { host: 'any-host', srcip: '999.1.1.1' }));
  check('"pending" variant without expiration expired (no-expiration)',
    expiredReason('legacy16-pending-noexp') === 'no-expiration' &&
    byId('legacy16-pending-noexp')?.expiredFromStatus === 'pending');
  check('unknown status left untouched and does not suppress',
    byId('legacy16-unknown')?.status === 'Banana' &&
    await alerted(admin2, { host: 'legacy-unknown-host' }));

  const activeList = (await req('GET', '/api/exceptions?status=Active',
    { token: admin2 })).json || [];
  check('status=Active filter includes normalized variant, excludes expired',
    activeList.some((e) => e.id === 'legacy16-approved') &&
    !activeList.some((e) => e.id === 'legacy16-no-prov'));
  const sweep2 = await req('POST', '/api/exceptions/expire-check',
    { token: admin2, body: {} });
  check('legacy sweep idempotent',
    !sweep2.json.expired.some((e) => e.id.startsWith('legacy16-')),
    sweep2.text.slice(0, 200));
} catch (e) {
  fail++;
  console.log('FAIL harness error', e?.stack || e, log.slice(-500));
} finally {
  await stop();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase16-exceptions-ipv6 E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

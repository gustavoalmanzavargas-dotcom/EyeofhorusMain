#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 13 threat-map / event-filter depth E2E.
// Map: envelope totals/caps, expired excluded by default, honest
// threatType/MITRE/status, provenance/freshness, tenant-scoped
// observed/hits/stats/matches, invalid params 400, source-spoof refusal,
// pagination/sort/maxAge. Filters: protected-event bypass, status typo
// 400, expiry, cidr/notContains/notIn operators, preview depth +
// dataSource, duplicate 409, delete 404 + audit, counter reset on edit,
// simulated bytes. Boots the built server on a throwaway DB.
// Run: npm run build && node scripts/phase13-threatmap-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3453, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p13-'));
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
async function req(method, p, { token, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json, headers: r.headers };
}
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login',
    { body: { email: 'admin@example.com', password: 'AdminPass123!' } })).json.token;
  check('admin login', !!admin, log.slice(-300));

  // Empty-state honesty before any IOC exists.
  const emptyStats = (await req('GET', '/api/threats/stats', { token: admin })).json;
  check('empty stats: geoCoverage null (not assessed), no verified sources',
    emptyStats.geoCoverage === null && emptyStats.verifiedSources.length === 0 &&
    emptyStats.observedIocs === 0, JSON.stringify(emptyStats).slice(0, 200));
  const emptyPulse = (await req('GET', '/api/threats/pulse', { token: admin })).json;
  check('empty pulse honest', emptyPulse.pulse === null);

  // Tenant B + operator for isolation checks.
  await req('POST', '/api/instances', { token: admin, body: { id: 'tenant-b', name: 'Tenant B' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@b.local', password: 'OperatorPass123!', role: 'operator',
    instanceIds: ['tenant-b'] } });
  const opB = (await req('POST', '/api/auth/login',
    { body: { email: 'op@b.local', password: 'OperatorPass123!' } })).json.token;
  check('tenant-b operator login', !!opB);

  // IOCs: one plain (no threatType), one expiring soon, one domain.
  const add = (body) => req('POST', '/api/threat-feed/iocs', { token: admin, body });
  check('add plain IP IOC', (await add({ type: 'ip', value: '198.51.100.7', severity: 'HIGH' })).status === 201);
  check('add short-TTL IOC', (await add({ type: 'ip', value: '198.51.100.8',
    severity: 'MEDIUM', threatType: 'Scanner', ttlDays: 0.00001 })).status === 201);
  await add({ type: 'domain', value: 'evil.example.com', severity: 'CRITICAL' });
  check('invalid severity 400 (not silently HIGH)',
    (await add({ type: 'ip', value: '198.51.100.9', severity: 'LOW' })).status === 400);
  check('invalid ttlDays 400',
    (await add({ type: 'ip', value: '198.51.100.9', ttlDays: 9999 })).status === 400);
  // Source spoofing: claiming to be Feodo must namespace under manual.
  await add({ type: 'ip', value: '198.51.100.10', source: 'abuse.ch Feodo Tracker' });
  const spoof = (await req('GET', '/api/threat-feed/iocs?q=198.51.100.10', { token: admin })).json;
  check('manual import cannot claim a feed source',
    spoof.iocs[0]?.source === 'manual (abuse.ch Feodo Tracker)',
    JSON.stringify(spoof.iocs[0]?.source));

  await new Promise((r) => setTimeout(r, 1200)); // short-TTL IOC expires
  const page = (await req('GET', '/api/threats/realtime-attacks?limit=2', { token: admin })).json;
  check('envelope: total/truncated/caps/enforcement note',
    page.total === 2 && page.returned === 2 && page.truncated === false &&
    page.caps.limitMax === 500 && /no perimeter enforcement/.test(page.enforcementNote),
    JSON.stringify({ t: page.total, r: page.returned }));
  check('expired excluded by default and counted',
    page.excludedExpired === 1 &&
    !page.attacks.some((a) => a.sourceIp === '198.51.100.8'));
  check('non-IP IOCs counted, not hidden', page.excludedNonIp.domain === 1,
    JSON.stringify(page.excludedNonIp));
  const plain = page.attacks.find((a) => a.sourceIp === '198.51.100.7');
  check('honest threatType/MITRE/status (nothing invented)',
    plain.threatType === '' && plain.mitreTechnique === '' &&
    plain.status === 'FEED-ONLY' && plain.enforcement === 'none',
    JSON.stringify({ t: plain.threatType, s: plain.status }));
  check('provenance + freshness + confidence breakdown present',
    plain.provenance.primarySource === 'manual' && plain.freshness === 'fresh' &&
    plain.confidenceBreakdown.base === 90 && plain.geoAssessed === false &&
    plain.hits === 0 && plain.observedInTelemetry === false);
  const incl = (await req('GET',
    '/api/threats/realtime-attacks?includeExpired=true&q=198.51.100.8', { token: admin })).json;
  check('includeExpired shows EXPIRED with confidence 0',
    incl.attacks[0]?.status === 'EXPIRED' && incl.attacks[0]?.confidence === 0 &&
    incl.attacks[0]?.freshness === 'expired', JSON.stringify(incl.attacks[0]).slice(0, 200));
  const paged = (await req('GET', '/api/threats/realtime-attacks?limit=1&offset=1', { token: admin })).json;
  check('pagination offset + truncated flag',
    paged.returned === 1 && paged.total === 2 && paged.truncated === false &&
    paged.attacks[0].sourceIp !== page.attacks[0].sourceIp);
  check('sort=confidence accepted',
    (await req('GET', '/api/threats/realtime-attacks?sort=confidence', { token: admin })).status === 200);
  for (const bad of ['limit=9999', 'limit=abc', 'severity=LOW', 'sort=nope',
      'minConfidence=101', 'observedOnly=maybe', 'maxAgeHours=0']) {
    check(`invalid param 400: ${bad}`,
      (await req('GET', `/api/threats/realtime-attacks?${bad}`, { token: admin })).status === 400);
  }
  check('iocs invalid type 400',
    (await req('GET', '/api/threat-feed/iocs?type=bogus', { token: admin })).status === 400);
  check('config out-of-range 400',
    (await req('POST', '/api/threat-feed/config', { token: admin, body: { ttlDays: 9999 } })).status === 400);

  // Tenant isolation: telemetry in tenant-b touching the IOC must not
  // make it "observed" for the default tenant, nor leak via stats/matches.
  await req('POST', '/api/ingest/events', { token: opB, instance: 'tenant-b', body: {
    message: 'conn to ioc from tenant b', source_ip: '198.51.100.7',
    host: { name: 'b-host' }, level: 5 } });
  await new Promise((r) => setTimeout(r, 2800)); // match-log coalesce
  const asB = (await req('GET', '/api/threats/realtime-attacks?q=198.51.100.7',
    { token: opB, instance: 'tenant-b' })).json;
  check('tenant-b sees its own observed hit',
    asB.attacks[0]?.observedInTelemetry === true && asB.attacks[0]?.hits >= 1 &&
    asB.attacks[0]?.status === 'OBSERVED', JSON.stringify(asB.attacks[0]).slice(0, 200));
  const asDefault = (await req('GET', '/api/threats/realtime-attacks?q=198.51.100.7',
    { token: admin })).json;
  check('default tenant does NOT see tenant-b telemetry',
    asDefault.attacks[0]?.observedInTelemetry === false &&
    asDefault.attacks[0]?.hits === 0, JSON.stringify(asDefault.attacks[0]).slice(0, 200));
  const statsDefault = (await req('GET', '/api/threats/stats', { token: admin })).json;
  const statsB = (await req('GET', '/api/threats/stats', { token: opB, instance: 'tenant-b' })).json;
  check('stats scoped per tenant',
    statsDefault.iocMatches24h === 0 && statsDefault.observedIocs === 0 &&
    statsB.iocMatches24h >= 1 && statsB.observedIocs >= 1,
    JSON.stringify({ d: statsDefault.iocMatches24h, b: statsB.iocMatches24h }));
  check('stats freshness/feedFreshness/sourcesPresent honest',
    statsB.freshness.expired === 1 && Array.isArray(statsB.sourcesPresent) &&
    statsB.verifiedSources.every((s) => statsB.sourcesPresent.includes(s)));
  const matchesDefault = (await req('GET', '/api/threat-feed/matches', { token: admin })).json;
  const matchesB = (await req('GET', '/api/threat-feed/matches',
    { token: opB, instance: 'tenant-b' })).json;
  check('match log scoped + envelope',
    matchesDefault.total === 0 && matchesB.total >= 1 &&
    matchesB.matchLogCap === 1000);
  const statusDefault = (await req('GET', '/api/threat-feed/status', { token: admin })).json;
  check('status matches scoped, IOC scope labelled',
    statusDefault.matches === 0 && /deployment-global/.test(statusDefault.iocScope));

  // ---- Event filters ----
  const ingest = (body, opts = {}) => req('POST', '/api/ingest/events',
    { token: admin, body, ...opts });
  await ingest({ message: 'noise heartbeat', process: { name: 'noisy.exe' },
    host: { name: 'ws-1' }, source_ip: '10.1.2.3', level: 3 });
  await ingest({ message: 'noise heartbeat 2', process: { name: 'noisy.exe' },
    host: { name: 'ws-1' }, source_ip: '10.1.2.4', level: 3 });

  check('status typo 400 (never silently Active)',
    (await req('POST', '/api/event-filters', { token: admin, body: {
      name: 'x', status: 'Simulatin',
      conditions: [{ field: 'process.name', operator: '==', value: 'noisy.exe' }] } })).status === 400);
  check('past expiresAt 400',
    (await req('POST', '/api/event-filters', { token: admin, body: {
      name: 'x', expiresAt: '2020-01-01T00:00:00Z',
      conditions: [{ field: 'process.name', operator: '==', value: 'noisy.exe' }] } })).status === 400);
  check('invalid cidr value 400',
    (await req('POST', '/api/event-filters', { token: admin, body: {
      name: 'x', conditions: [{ field: 'source_ip', operator: 'cidr', value: '10.0.0.0/99' }] } })).status === 400);

  const preview = (await req('POST', '/api/event-filters/preview', { token: admin, body: {
    conditions: [{ field: 'source_ip', operator: 'cidr', value: '10.1.0.0/16' },
      { field: 'message', operator: 'notContains', value: 'critical' }] } })).json;
  check('preview depth: bytes/pct/perCondition/caveat/truncation stated',
    preview.wouldFilter === 2 && preview.wouldFilterBytes > 0 &&
    preview.wouldFilterPctOfScanned > 0 && preview.perCondition.length === 2 &&
    preview.perCondition[0].matches === 2 && preview.truncated === false &&
    /not stored/.test(preview.caveat), JSON.stringify(preview).slice(0, 300));
  check('preview invalid limit 400',
    (await req('POST', '/api/event-filters/preview', { token: admin, body: {
      limit: 999999, conditions: [{ field: 'level', operator: '>=', value: '1' }] } })).status === 400);
  const previewDs = (await req('POST', '/api/event-filters/preview', { token: admin, body: {
    dataSource: 'no-such-dataset',
    conditions: [{ field: 'process.name', operator: '==', value: 'noisy.exe' }] } })).json;
  check('preview honors dataSource scoping', previewDs.wouldFilter === 0,
    JSON.stringify(previewDs).slice(0, 200));

  const created = await req('POST', '/api/event-filters', { token: admin, body: {
    name: 'noisy proc', status: 'Active',
    expiresAt: new Date(Date.now() + 864e5).toISOString(),
    conditions: [{ field: 'process.name', operator: '==', value: 'noisy.exe' }] } });
  check('create active filter with expiry',
    created.status === 201 && created.json.effectiveStatus === 'Active' &&
    !!created.json.expiresAt, JSON.stringify(created.json).slice(0, 200));
  const fid = created.json.id;
  check('duplicate enabled filter 409',
    (await req('POST', '/api/event-filters', { token: admin, body: {
      name: 'dupe', status: 'Simulating',
      conditions: [{ field: 'process.name', operator: '==', value: 'noisy.exe' }] } })).status === 409);

  const dropped = await ingest({ message: 'noise heartbeat 3',
    process: { name: 'noisy.exe' }, host: { name: 'ws-1' }, level: 3 });
  check('active filter drops low-level match + names itself',
    JSON.stringify(dropped.json).includes('"filtered":true'),
    JSON.stringify(dropped.json).slice(0, 200));
  const critical = await ingest({ message: 'noise but CRITICAL',
    process: { name: 'noisy.exe' }, host: { name: 'ws-1' }, level: 14 });
  check('protected level>=12 event is NEVER dropped',
    !JSON.stringify(critical.json).includes('"filtered":true'),
    JSON.stringify(critical.json).slice(0, 200));
  let filters = (await req('GET', '/api/event-filters', { token: admin })).json;
  let f = filters.find((x) => x.id === fid);
  check('counters: filtered 1, protected bypass 1, savings not assessed',
    f.filteredCount === 1 && f.protectedBypassCount === 1 &&
    f.measuredReductionGbDay === null && f.estimatedReductionGbDay === null &&
    /not assessed/.test(f.savingsBasis) && !!f.lastFilteredSample,
    JSON.stringify(f).slice(0, 300));

  // Simulating measures bytes too.
  await req('PUT', `/api/event-filters/${fid}`, { token: admin, body: { status: 'Simulating' } });
  await ingest({ message: 'noise heartbeat 4', process: { name: 'noisy.exe' },
    host: { name: 'ws-1' }, level: 3 });
  filters = (await req('GET', '/api/event-filters?status=Simulating', { token: admin })).json;
  f = filters.find((x) => x.id === fid);
  check('simulated bytes measured; status query filter works',
    !!f && f.simulatedCount === 1 && f.simulatedBytes > 0);
  check('invalid status query 400',
    (await req('GET', '/api/event-filters?status=Bogus', { token: admin })).status === 400);

  // Editing conditions resets counters (no misattributed savings).
  const edited = await req('PUT', `/api/event-filters/${fid}`, { token: admin, body: {
    conditions: [{ field: 'process.name', operator: 'notIn', value: 'sshd,systemd' }] } });
  check('condition edit resets counters + bumps version',
    edited.json.filteredCount === 0 && edited.json.simulatedCount === 0 &&
    edited.json.conditionVersion === 2, JSON.stringify(edited.json).slice(0, 200));

  // Tenant isolation for filters.
  const filtersB = (await req('GET', '/api/event-filters',
    { token: opB, instance: 'tenant-b' })).json;
  check('tenant-b sees no default-tenant filters',
    !filtersB.some((x) => x.id === fid));
  const crossDelete = await req('DELETE', `/api/event-filters/${fid}`,
    { token: opB, instance: 'tenant-b' });
  check('cross-tenant delete refused (403 RBAC or 404 scope)',
    [403, 404].includes(crossDelete.status), String(crossDelete.status));
  check('delete missing filter 404 (not fake success)',
    (await req('DELETE', '/api/event-filters/ef-does-not-exist', { token: admin })).status === 404);
  check('delete own filter 200',
    (await req('DELETE', `/api/event-filters/${fid}`, { token: admin })).status === 200);
  const audit = (await req('GET', '/api/audit-log?limit=500', { token: admin })).json;
  const auditList = Array.isArray(audit) ? audit : (audit.entries || audit.audit || []);
  check('filter delete audited',
    JSON.stringify(auditList).includes('event-filter.delete'),
    JSON.stringify(audit).slice(0, 200));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

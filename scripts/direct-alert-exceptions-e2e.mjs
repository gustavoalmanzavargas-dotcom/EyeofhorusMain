#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Direct-alert exception enforcement E2E (Phase 9B).
// Boots the built server on a throwaway DB and verifies approved
// security exceptions gate every direct-alert path that bypasses
// ingest: identity, canary, dark-web, phishing, shadow-IT, SCA, DNS
// blocked queries, exposure SLA, compliance regressions, and manual
// IP-blacklist notices (IPv6 exact/CIDR included). For each path a
// matching exception suppresses the alert (and its case/auto-action)
// while the underlying record remains as evidence and the counter
// moves; a non-matching event still alerts. System/governance notices
// (dead log source, exception expiry) stay non-suppressible.
// Run: npm run build && node scripts/direct-alert-exceptions-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

const PORT = 3464, BASE = `http://127.0.0.1:${PORT}`;
const STUB_PORT = 3465;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-direct-exc-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5534', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  AGENT_ENROLLMENT_KEY: 'direct-exc-e2e-enroll-key',
  // Operator allowlist feature: lets the dark-web breach check reach the
  // local stub below (SSRF guard otherwise refuses loopback, by design).
  OUTBOUND_ALLOW_HOSTS: '127.0.0.1' };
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
async function req(method, p, { token, body, agentKey } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(agentKey ? { 'x-agent-key': agentKey } : {}) },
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

// Breach-check stub (HIBP v3 shape): every account is exposed.
const stub = http.createServer((req2, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify([{ Name: 'StubBreach', BreachDate: '2026-01-01' }]));
});

try {
  await new Promise((r) => stub.listen(STUB_PORT, '127.0.0.1', r));
  start();
  check('server ready', await waitReady(), log.slice(-400));
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-direct@test.local', password: 'OperatorPass123!', role: 'operator' } });
  const op = await loginAs('op-direct@test.local', 'OperatorPass123!');
  check('operator login', !!op);
  const approveExc = async (body) => {
    const created = await req('POST', '/api/exceptions',
      { token: op, body: { expiration: inHours(24), ...body } });
    const ap = await req('POST', `/api/exceptions/${created.json.id}/approve`,
      { token: admin, body: {} });
    if (ap.json?.status !== 'Active') throw new Error(`approve failed ${ap.text}`);
    return created.json.id;
  };
  const getExc = async (id) =>
    ((await req('GET', '/api/exceptions', { token: admin })).json || [])
      .find((e) => e.id === id);
  const alertsFor = async (m) =>
    (await req('GET', `/api/security-events?search=${encodeURIComponent(m)}&limit=100`,
      { token: admin })).json || [];
  const casesFor = async (needle) =>
    ((await req('GET', '/api/cases', { token: admin })).json || [])
      .filter((c) => `${c.title} ${c.description}`.includes(needle));

  const enroll = await req('POST', '/api/agents/enroll', { body: {
    name: 'exc9-host-1', hostname: 'exc9-host-1', os: 'Linux', ip: '10.9.9.1',
    key: 'direct-exc-e2e-enroll-key' } });
  check('agent enrolled', enroll.status === 201 && !!enroll.json.agentKey,
    enroll.text.slice(0, 200));
  const agentId = enroll.json.agentId, agentKey = enroll.json.agentKey;

  // ===== Identity: user + source CIDR + rule; user is not a host ======
  const idExc = await approveExc({ title: 'Identity svc account',
    reason: 'Approved automation account privilege changes',
    conditions: { user: 'svc-id@corp.example', sourceIp: '10.9.0.0/24', ruleId: '90500' } });
  let r = await req('POST', '/api/additions/identity/events', { token: admin, body: {
    user: 'svc-id@corp.example', type: 'privilege_escalation', ip: '10.9.0.5' } });
  check('identity detections recorded for excepted user',
    r.json.detections?.includes('Privilege Escalation'), r.text.slice(0, 200));
  // Rule-scoped: the 90500 detections are suppressed; a separate
  // Identity Risk Critical (90510) alert/case is a different rule and
  // is not silenced by this exception.
  check('excepted identity alerts suppressed, no detection case',
    (await alertsFor('svc-id@corp.example')).filter((a) => a.ruleId === '90500').length === 0 &&
    (await casesFor('Identity: Privilege')).length === 0);
  check('identity suppression counted (both detections)',
    (await getExc(idExc)).suppressedCount === 2,
    JSON.stringify((await getExc(idExc)).suppressedCount));
  const idUsers = (await req('GET', '/api/additions/identity/users', { token: admin })).json;
  check('identity user record remains as evidence',
    JSON.stringify(idUsers).includes('svc-id@corp.example'));
  r = await req('POST', '/api/additions/identity/events', { token: admin, body: {
    user: 'other-id@corp.example', type: 'privilege_escalation', ip: '10.9.0.5' } });
  check('non-excepted identity user still alerts + case',
    (await alertsFor('other-id@corp.example')).some((a) => a.ruleId === '90500') &&
    (await casesFor('other-id@corp.example')).length >= 1);
  // A host-scoped exception naming the username must NOT match: identity
  // alerts carry the user in agentName, and matching must not conflate.
  await approveExc({ title: 'Host named like a user', scope: 'Endpoint',
    targetValue: 'hostguard@corp.example', conditions: { ruleId: '90500' },
    reason: 'Normalization guard test' });
  r = await req('POST', '/api/additions/identity/events', { token: admin, body: {
    user: 'hostguard@corp.example', type: 'privilege_escalation', ip: '10.9.0.6' } });
  check('host exception does not match identity username (no conflation)',
    (await alertsFor('hostguard@corp.example')).some((a) => a.ruleId === '90500'));

  // ===== Canary: host + path; suppressed = no alert/case/auto-isolate =
  const canaryExc = await approveExc({ title: 'Canary test window',
    reason: 'Planned canary trigger test on exc9-host-1',
    conditions: { host: 'exc9-host-1', ruleId: '90410', path: '/trusted/canary.txt' } });
  r = await req('POST', `/api/agents/${agentId}/canary-event`, { agentKey, body: {
    kind: 'canary-modified', detail: 'exc9 canary probe', autoIsolate: true,
    files: ['/trusted/canary.txt'] } });
  check('excepted canary trigger: suppressed, no auto-isolate queued',
    r.status === 201 && r.json.suppressedByException === true &&
    r.json.autoIsolateQueued === false, r.text.slice(0, 200));
  check('excepted canary: no alert, no case, counted',
    !(await alertsFor('exc9 canary probe')).some((a) => a.ruleId === '90410') &&
    (await casesFor('canary triggered on exc9-host-1')).length === 0 &&
    (await getExc(canaryExc)).suppressedCount === 1);
  const canaryEvents = (await req('GET', '/api/additions/canary-events',
    { token: admin })).json || [];
  check('canary event record remains, annotated with exception',
    canaryEvents.some((e) => e.suppressedByExceptionId === canaryExc),
    JSON.stringify(canaryEvents).slice(0, 200));
  r = await req('POST', `/api/agents/${agentId}/canary-event`, { agentKey, body: {
    kind: 'canary-modified', detail: 'exc9 canary real', autoIsolate: true,
    files: ['/other/evil.txt'] } });
  check('non-excepted canary path alerts + case + auto-isolate',
    r.json.suppressedByException === false && r.json.autoIsolateQueued === true &&
    (await alertsFor('exc9 canary real')).some((a) => a.ruleId === '90410') &&
    (await casesFor('canary triggered on exc9-host-1')).length >= 1,
    r.text.slice(0, 200));

  // ===== Dark-web: user + domain + rule ================================
  await req('PUT', '/api/additions/darkweb/config', { token: admin, body: {
    apiKey: 'stub-key', baseUrl: `http://127.0.0.1:${STUB_PORT}` } });
  const dwExc = await approveExc({ title: 'Known breach accepted',
    reason: 'Account already reset and MFA enforced',
    conditions: { user: 'exposed@corp.example', domain: 'corp.example', ruleId: '90700' } });
  r = await req('POST', '/api/additions/darkweb/check', { token: admin,
    body: { email: 'exposed@corp.example' } });
  check('dark-web check exposed (evidence recorded)',
    r.json.check?.status === 'exposed', r.text.slice(0, 200));
  check('excepted dark-web alert suppressed, no case, counted',
    !(await alertsFor('exposed@corp.example')).some((a) => a.ruleId === '90700') &&
    (await casesFor('exposed@corp.example')).length === 0 &&
    (await getExc(dwExc)).suppressedCount === 1);
  r = await req('POST', '/api/additions/darkweb/check', { token: admin,
    body: { email: 'other-dw@corp.example' } });
  check('non-excepted dark-web user still alerts + case',
    (await alertsFor('other-dw@corp.example')).some((a) => a.ruleId === '90700') &&
    (await casesFor('other-dw@corp.example')).length >= 1);
  const dwStatus = (await req('GET', '/api/additions/darkweb/status',
    { token: admin })).json;
  check('dark-web check records remain as evidence',
    (dwStatus.checks || []).filter((c) => c.status === 'exposed').length === 2);

  // ===== Phishing: clicking user + domain + rule =======================
  const tpl = await req('POST', '/api/additions/phishing/templates', { token: admin,
    body: { name: 'exc9 phish', subject: 'exc9 subject', body: 'click {{link}}' } });
  const camp = await req('POST', '/api/additions/phishing/campaigns', { token: admin,
    body: { templateId: tpl.json.id, name: 'exc9 campaign',
      targets: ['clicker@corp.example', 'other-click@corp.example'] } });
  check('phishing campaign created', camp.status === 201, camp.text.slice(0, 200));
  const phishExc = await approveExc({ title: 'Phishing test account',
    reason: 'Security team test mailbox clicks every simulation',
    conditions: { user: 'clicker@corp.example', domain: 'corp.example', ruleId: '90800' } });
  const tokenFor = (email) => camp.json.targets.find((t) => t.email === email).token;
  await fetch(`${BASE}/api/phishing/track/${tokenFor('clicker@corp.example')}/click`);
  check('excepted phishing click suppressed, counted',
    !(await alertsFor('clicker@corp.example')).some((a) => a.ruleId === '90800') &&
    (await getExc(phishExc)).suppressedCount === 1);
  await fetch(`${BASE}/api/phishing/track/${tokenFor('other-click@corp.example')}/click`);
  check('non-excepted phishing click still alerts',
    (await alertsFor('other-click@corp.example')).some((a) => a.ruleId === '90800'));
  const phishStatus = (await req('GET', '/api/additions/phishing/status',
    { token: admin })).json;
  const campAfter = (phishStatus.campaigns || []).find((c) => c.id === camp.json.id);
  check('phishing click records remain as evidence',
    campAfter?.targets?.every((t) => t.clickedAt),
    JSON.stringify(campAfter?.targets).slice(0, 200));

  // ===== Compliance regression: rule-scoped suppression =================
  await req('POST', '/api/vulnerabilities', { token: admin, body: {
    cve: 'CVE-2099-10001', package: 'lowpkg', severity: 'LOW', agentId } });
  r = await req('POST', '/api/compliance/scan', { token: admin, body: {} });
  const vulnCheck1 = r.json.checks?.find((c) => c.id === 'vulnerability-management');
  check('compliance baseline scan: vulnerability-management PASS',
    r.status === 201 && vulnCheck1?.status === 'PASS',
    JSON.stringify(vulnCheck1).slice(0, 200));
  const compExc = await approveExc({ title: 'Vuln regression window',
    reason: 'Known high vuln under remediation plan',
    conditions: { ruleId: 'compliance-regression-vulnerability-management' } });
  const highVuln = await req('POST', '/api/vulnerabilities', { token: admin, body: {
    cve: 'CVE-2099-10002', package: 'highpkg', severity: 'HIGH', agentId } });
  r = await req('POST', '/api/compliance/scan', { token: admin, body: {} });
  check('compliance regression recorded in scan evidence',
    (r.json.regressions || []).some((x) => x.checkId === 'vulnerability-management'),
    JSON.stringify(r.json.regressions).slice(0, 300));
  check('excepted compliance regression alert suppressed, counted',
    !(await alertsFor('Compliance regression')).some(
      (a) => a.ruleId === 'compliance-regression-vulnerability-management') &&
    (await getExc(compExc)).suppressedCount === 1);
  // Non-matching regression: agent without OS/IP breaks asset-inventory.
  const agent2 = await req('POST', '/api/agents', { token: admin,
    body: { name: 'exc9-host-2' } });
  const agent2Id = agent2.json.id;
  r = await req('POST', '/api/compliance/scan', { token: admin, body: {} });
  check('non-excepted compliance regression still alerts',
    (await alertsFor('Compliance regression')).some(
      (a) => a.ruleId === 'compliance-regression-asset-inventory'),
    JSON.stringify(r.json.regressions).slice(0, 300));
  await req('PUT', `/api/agents/${agent2Id}`, { token: admin,
    body: { os: 'Linux', ip: '10.9.9.2' } });

  // ===== Exposure SLA: host + rule; suppressed recorded, idempotent ====
  const expExc = await approveExc({ title: 'Exposure SLA window',
    reason: 'High vuln on exc9-host-1 under remediation plan',
    conditions: { host: 'exc9-host-1', ruleId: '90621' } });
  await req('PUT', '/api/exposure/sla-policy', { token: admin, body: { highDays: 1 } });
  const highVuln2 = await req('POST', '/api/vulnerabilities', { token: admin, body: {
    cve: 'CVE-2099-10003', package: 'highpkg2', severity: 'HIGH', agentId: agent2Id } });
  r = await req('POST', '/api/exposure/sla/check', { token: admin, body: {} });
  check('excepted exposure SLA finding suppressed (not created)',
    (r.json.suppressed || []).some((x) => x.findingId === highVuln.json.id) &&
    !(r.json.created || []).some((x) => x.findingId === highVuln.json.id),
    JSON.stringify(r.json).slice(0, 400));
  check('non-excepted exposure SLA finding still alerts',
    (r.json.created || []).some((x) => x.findingId === highVuln2.json.id) &&
    (await alertsFor('Exposure SLA')).some((a) => a.ruleId === '90621'));
  check('exposure suppression counted once; re-check idempotent',
    (await getExc(expExc)).suppressedCount === 1 &&
    !(await req('POST', '/api/exposure/sla/check', { token: admin, body: {} }))
      .json.suppressed?.some((x) => x.findingId === highVuln.json.id) &&
    (await getExc(expExc)).suppressedCount === 1);

  // ===== Shadow-IT: per-asset IP check =================================
  const shadowExc = await approveExc({ title: 'Known unmanaged host',
    reason: 'Lab host 127.0.0.1 accepted',
    conditions: { sourceIp: '127.0.0.1', ruleId: '90900' } });
  r = await req('POST', '/api/additions/shadow/scan', { token: admin, body: {
    targets: ['127.0.0.1', '127.0.0.2'], ports: [PORT], authorized: true } });
  const shadowAlerts = (await alertsFor('Unmanaged Assets Discovered'))
    .filter((a) => a.ruleId === '90900');
  check('shadow-IT: excepted asset silenced, other asset still alerts',
    r.json.alertSuppressedAssets === 1 && shadowAlerts.length === 1 &&
    shadowAlerts[0].description.includes('127.0.0.2') &&
    !shadowAlerts[0].description.includes('127.0.0.1 ('),
    JSON.stringify(shadowAlerts.map((a) => a.description)).slice(0, 300));
  check('shadow suppression counted; scan/asset evidence remains',
    (await getExc(shadowExc)).suppressedCount === 1 &&
    (r.json.assets || []).some((a) => a.ip === '127.0.0.1'));
  r = await req('POST', '/api/additions/shadow/scan', { token: admin, body: {
    targets: ['127.0.0.1'], ports: [PORT], authorized: true } });
  check('shadow-IT all-excepted scan creates no new alert',
    r.json.alertSuppressedAssets === 1 &&
    (await alertsFor('Unmanaged Assets Discovered'))
      .filter((a) => a.ruleId === '90900').length === 1 &&
    (await getExc(shadowExc)).suppressedCount === 2);

  // ===== SCA: host + rule ==============================================
  const scaExc = await approveExc({ title: 'SCA hardening window',
    reason: 'CIS failures on exc9-host-1 under remediation',
    conditions: { host: 'exc9-host-1', ruleId: '90400' } });
  const scaScan = (key, id, checks) => req('POST', `/api/agents/${id}/telemetry`,
    { agentKey: key, body: { kind: 'sca', sca: {
      scanId: `sca-${crypto.randomBytes(4).toString('hex')}`,
      finishedAt: new Date().toISOString(), checks } } });
  const scaChecks = (a, b) => [
    { id: 'check-a', title: 'Exc9 Check A', result: a, evidence: 'e2e' },
    { id: 'check-b', title: 'Exc9 Check B', result: b, evidence: 'e2e' }];
  await scaScan(agentKey, agentId, scaChecks('PASSED', 'PASSED'));
  await scaScan(agentKey, agentId, scaChecks('FAILED', 'PASSED'));
  check('excepted SCA new-failure alert suppressed, counted',
    !(await alertsFor('Exc9 Check A')).some((a) => a.ruleId === '90400') &&
    (await getExc(scaExc)).suppressedCount === 1);
  const scaPolicies = (await req('GET', '/api/wazuh/sca', { token: admin })).json;
  check('SCA policy evidence remains, annotated',
    JSON.stringify(scaPolicies).includes('alertSuppressedByExceptionId'),
    JSON.stringify(scaPolicies).slice(0, 300));
  const enroll2 = await req('POST', '/api/agents/enroll', { body: {
    name: 'exc9-host-3', hostname: 'exc9-host-3', os: 'Linux', ip: '10.9.9.3',
    key: 'direct-exc-e2e-enroll-key' } });
  await scaScan(enroll2.json.agentKey, enroll2.json.agentId, scaChecks('PASSED', 'PASSED'));
  await scaScan(enroll2.json.agentKey, enroll2.json.agentId, scaChecks('PASSED', 'FAILED'));
  check('non-excepted host SCA failure still alerts',
    (await alertsFor('Exc9 Check B')).some((a) => a.ruleId === '90400'));

  // ===== DNS blocked query: host + domain + rule =======================
  const dnsExc = await approveExc({ title: 'Known blocked domain',
    reason: 'Test domain queried by automation',
    conditions: { host: 'exc9-host-1', domain: 'blocked-exc.example', ruleId: '90430' } });
  const dnsEvent = (domain, source = 'dnsmasq-log') => req(
    'POST', `/api/agents/${agentId}/telemetry`, { agentKey, body: { kind: 'dns',
      events: [{ domain, action: 'BLOCKED BY EYEOFHORUS DNS SHIELD',
        category: 'Blocked domain', clientIp: '10.9.9.50', source }] } });
  await dnsEvent('blocked-exc.example');
  check('excepted blocked DNS query suppressed, counted',
    !(await alertsFor('blocked-exc.example')).some((a) => a.ruleId === '90430') &&
    (await getExc(dnsExc)).suppressedCount === 1);
  const dnsLogs = (await req('GET', '/api/webroot/dns-logs', { token: admin })).json || [];
  check('DNS log evidence remains, annotated',
    dnsLogs.some((l) => l.domain === 'blocked-exc.example' &&
      l.alertSuppressedByExceptionId === dnsExc),
    JSON.stringify(dnsLogs).slice(0, 300));
  await dnsEvent('blocked-other.example');
  await dnsEvent('blocked-other.example');
  const dnsAlerts = (await alertsFor('blocked-other.example'))
    .filter((a) => a.ruleId === '90430');
  check('non-excepted blocked DNS query alerts, repeats dedupe',
    dnsAlerts.length === 1 && dnsAlerts[0].count === 2,
    JSON.stringify(dnsAlerts).slice(0, 300));
  await dnsEvent('verify-only.example', 'agent-verification');
  check('operator DNS verification event never alerts',
    !(await alertsFor('verify-only.example')).some((a) => a.ruleId === '90430'));

  // ===== IP blacklist notice: IPv6 CIDR + canonical exact ==============
  const ipExc = await approveExc({ title: 'Blacklist notice window',
    reason: 'Bulk blacklist import from approved feed',
    conditions: { sourceIp: '2001:db8::/32', ruleId: '80100' } });
  r = await req('POST', '/api/ip-lists/blacklist', { token: admin,
    body: { ip: '2001:db8::1' } });
  check('excepted IPv6 blacklist notice suppressed, entry + enforcement remain',
    r.json.alertSuppressed === true && r.json.blacklist.includes('2001:db8::1') &&
    !!r.json.enforcement &&
    !(await alertsFor('2001:db8::1')).some((a) => a.ruleId === '80100') &&
    (await getExc(ipExc)).suppressedCount === 1, r.text.slice(0, 300));
  r = await req('POST', '/api/ip-lists/blacklist', { token: admin,
    body: { ip: '2001:db9::1' } });
  check('non-excepted IPv6 blacklist notice still alerts',
    r.json.alertSuppressed === false &&
    (await alertsFor('2001:db9::1')).some((a) => a.ruleId === '80100'));
  const ipExc2 = await approveExc({ title: 'IPv6 exact canonical',
    reason: 'Canonical spelling match test',
    conditions: { sourceIp: '2001:db8:1::2', ruleId: '80100' } });
  r = await req('POST', '/api/ip-lists/blacklist', { token: admin,
    body: { ip: '2001:0db8:0001:0000:0000:0000:0000:0002' } });
  check('IPv6 spelling variant matches exact exception (canonical)',
    r.json.alertSuppressed === true && (await getExc(ipExc2)).suppressedCount === 1,
    r.text.slice(0, 200));

  // ===== System notices stay non-suppressible ==========================
  const deadExc = await approveExc({ title: 'Silence dead source',
    reason: 'Must not work: system notice',
    conditions: { host: 'exc9-dead-source', ruleId: '90500' } });
  const dead = await req('POST', '/api/data-health/sources', { token: admin, body: {
    name: 'exc9-dead-source', source: 'exc9-dead', expectedIntervalMinutes: 0.01 } });
  await new Promise((res) => setTimeout(res, 2600));
  r = await req('POST', '/api/data-health/sources/check', { token: admin, body: {} });
  check('dead log source alert NOT suppressible by exception',
    r.json.alertsCreated.length >= 1 &&
    (await alertsFor('exc9-dead-source')).some(
      (a) => a.rule === 'Log Source Dead (no telemetry)') &&
    (await getExc(deadExc)).suppressedCount === 0,
    JSON.stringify(r.json).slice(0, 300));
  const expiryGuardExc = await approveExc({ title: 'Silence expiry notice',
    reason: 'Must not work: governance notice',
    conditions: { host: 'exc9-owner', ruleId: '90630' } });
  const shortExc = await req('POST', '/api/exceptions', { token: op, body: {
    title: 'Exc9 short lived', scope: 'Endpoint', targetValue: 'exc9-short-host',
    owner: 'exc9-owner', reason: 'Expiry system-notice test',
    expiration: new Date(Date.now() + 2500).toISOString() } });
  await req('POST', `/api/exceptions/${shortExc.json.id}/approve`,
    { token: admin, body: {} });
  await new Promise((res) => setTimeout(res, 3200));
  r = await req('POST', '/api/exceptions/expire-check', { token: admin, body: {} });
  check('exception expiry alert NOT suppressible by exception',
    r.json.alertsCreated.length >= 1 &&
    (await alertsFor('Exc9 short lived')).some((a) => a.ruleId === '90630') &&
    (await getExc(expiryGuardExc)).suppressedCount === 0,
    JSON.stringify(r.json).slice(0, 300));

  const auditLog = (await req('GET', '/api/audit-log?limit=500',
    { token: admin })).json || [];
  check('suppressions audited (exception.suppressed)',
    auditLog.some((a) => a.action === 'exception.suppressed'));
} catch (e) {
  fail++;
  console.log('FAIL harness error', e?.stack || e, log.slice(-500));
} finally {
  await stop();
  stub.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\ndirect-alert-exceptions E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

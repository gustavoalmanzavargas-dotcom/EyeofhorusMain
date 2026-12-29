#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 13 compliance evidence-depth E2E (functional, localhost only):
// tenant-scoped evidence collection, attestation lifecycle
// (supersede/revoke/expire/history, only current counts), stale-PASS
// honesty (status STALE, CSV/depth/POA&M labelling), per-framework
// latest-assessing-scan state, scan content-hash chain + verify,
// evidence history/trend, scanId-targeted exports, viewer/operator RBAC,
// restart persistence. Expiry is proven with tiny TTL env overrides on a
// restarted server over the same DB -- no backdating, no fake evidence.
// Run: npm run build && node scripts/compliance-evidence-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

const PORT = 3521, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p13-compliance-'));
const baseEnv = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5621', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'p13-compliance-test-secret-0123456789abcdef',
  AGENT_ENROLLMENT_KEY: 'p13-compliance-enroll-key' };
delete baseEnv.GEMINI_API_KEY;

let srv = null, log = '';
function start(extra = {}) {
  srv = spawn('node', ['dist/server.cjs'],
    { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => log += d);
  srv.stderr.on('data', (d) => log += d);
}
async function stop() {
  if (!srv) return;
  const done = new Promise((r) => srv.once('exit', r));
  srv.kill('SIGTERM');
  await Promise.race([done, new Promise((r) => setTimeout(r, 5000))]);
  srv.kill('SIGKILL'); srv = null;
}
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
async function req(method, p, { token, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const checkOf = (scan, id) => scan.checks.find((c) => c.id === id);

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated compliance status 401',
    (await req('GET', '/api/compliance/status')).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));

  let st = (await req('GET', '/api/compliance/status', { token: admin })).json;
  check('honest NOT ASSESSED before any scan',
    st.assessed === false && st.frameworks.every((f) => f.status === 'NOT ASSESSED'));
  check('evidence zip before scan 409',
    (await req('GET', '/api/compliance/evidence.zip', { token: admin })).status === 409);
  let depth = (await req('GET', '/api/compliance/frameworks/cmmc/depth',
    { token: admin })).json;
  check('depth before scan: not assessed, no invented score',
    depth.assessed === false && depth.mappedControlScore === null &&
    depth.families.length === 0, JSON.stringify(depth).slice(0, 200));

  // Tenant + a severe vuln that belongs to default only.
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'p13-tenant', name: 'P13 Tenant' } });
  const vuln = await req('POST', '/api/vulnerabilities', { token: admin,
    body: { cve: 'CVE-2026-13001', severity: 'critical', status: 'Open' } });
  check('default-tenant critical vuln recorded', vuln.status === 201, vuln.text.slice(0, 200));

  // Default scan (soc2 only): hash, scope label, vuln FAIL from own record.
  let scan = (await req('POST', '/api/compliance/scan', { token: admin,
    body: { frameworks: ['soc2'] } })).json;
  check('scan 201 with content hash + evidence scope',
    /^[0-9a-f]{64}$/.test(scan.contentHash || '') &&
    scan.evidenceScope?.instanceId === 'default' &&
    scan.evidenceScope.tenantScoped.includes('vulnerabilities'),
    JSON.stringify(scan).slice(0,400));
  check('vulnerability-management FAIL from default record',
    checkOf(scan, 'vulnerability-management').status === 'FAIL',
    checkOf(scan, 'vulnerability-management').evidence);
  const soc2ScanId = scan.id;

  // Tenant scan: default's vuln/agents must not contaminate it.
  const tScanRes = await req('POST', '/api/compliance/scan', { token: admin,
    instance: 'p13-tenant', body: { frameworks: ['soc2'], instanceId: 'p13-tenant' } });
  const tScan = tScanRes.json;
  check('tenant scan stamped tenant', tScanRes.status === 201 &&
    tScan.instanceId === 'p13-tenant', tScanRes.text.slice(0, 200));
  check('tenant vuln check NOT ASSESSED (default critical vuln not counted)',
    checkOf(tScan, 'vulnerability-management').status === 'NOT_ASSESSED',
    checkOf(tScan, 'vulnerability-management').evidence);
  check('tenant asset inventory sees 0 agents (no cross-tenant inflation)',
    /0 agents enrolled/.test(checkOf(tScan, 'asset-inventory').evidence),
    checkOf(tScan, 'asset-inventory').evidence);

  // Framework depth for a framework never scanned in this instance.
  depth = (await req('GET', '/api/compliance/frameworks/cmmc/depth',
    { token: admin, instance: 'p13-tenant' })).json;
  check('depth for unscanned framework: NOT ASSESSED, no score/families',
    depth.assessed === false && depth.mappedControlScore === null &&
    depth.families.length === 0 && /No scan assessing/.test(depth.note),
    JSON.stringify(depth).slice(0, 250));

  // Per-framework status: iso-only scan must not erase soc2 assessment.
  const isoScan = (await req('POST', '/api/compliance/scan', { token: admin,
    body: { frameworks: ['iso27001'] } })).json;
  st = (await req('GET', '/api/compliance/status', { token: admin })).json;
  const soc2 = st.frameworks.find((f) => f.id === 'soc2');
  const iso = st.frameworks.find((f) => f.id === 'iso27001');
  const cmmc = st.frameworks.find((f) => f.id === 'cmmc');
  check('soc2 still ASSESSED from its own earlier scan',
    soc2.status === 'ASSESSED' && soc2.scanId === soc2ScanId, JSON.stringify(soc2));
  check('iso ASSESSED from latest scan; cmmc NOT ASSESSED',
    iso.status === 'ASSESSED' && iso.scanId === isoScan.id &&
    cmmc.status === 'NOT ASSESSED');
  check('hash chain links iso scan to soc2 scan',
    isoScan.previousScanHash === scan.contentHash &&
    /^[0-9a-f]{64}$/.test(isoScan.contentHash));

  // Verify + history + tenant isolation of both.
  let verify = (await req('GET', `/api/compliance/scans/${isoScan.id}/verify`,
    { token: admin })).json;
  check('scan verify: hashed, valid, chain valid',
    verify.hashed === true && verify.valid === true && verify.chainValid === true,
    JSON.stringify(verify));
  check('cross-tenant verify 404',
    (await req('GET', `/api/compliance/scans/${isoScan.id}/verify`,
      { token: admin, instance: 'p13-tenant' })).status === 404);
  let hist = (await req('GET',
    '/api/compliance/history?checkId=vulnerability-management',
    { token: admin })).json;
  check('history trend + per-check timeline trace to stored scans',
    hist.trend.length === 2 && hist.checkTimeline.length === 2 &&
    hist.checkTimeline.every((t) => t.status === 'FAIL') &&
    hist.trend.every((t) => /^[0-9a-f]{64}$/.test(t.contentHash || '')),
    JSON.stringify(hist).slice(0, 300));
  check('history unknown check 400',
    (await req('GET', '/api/compliance/history?checkId=nope',
      { token: admin })).status === 400);
  const tHist = (await req('GET', '/api/compliance/history',
    { token: admin, instance: 'p13-tenant' })).json;
  check('tenant history contains only tenant scans',
    tHist.trend.length === 1 && tHist.trend[0].instanceId === 'p13-tenant');

  // Attestation lifecycle: attest -> re-attest supersedes -> revoke.
  const attest = (note) => req('POST', '/api/compliance/attest', { token: admin,
    body: { framework: 'soc2', controlId: 'CC1.1', note, confirm: true,
      evidenceRef: 'HR handbook v3, onboarding records' } });
  let att = await attest('Code of conduct in HR handbook; onboarding acks filed.');
  check('attestation recorded with expiry + evidenceRef',
    att.status === 201 && att.json.attestation.status === 'current' &&
    !!att.json.attestation.expiresAt &&
    att.json.attestation.evidenceRef.includes('HR handbook'), att.text.slice(0, 200));
  att = await attest('Code of conduct re-issued 2026; acks re-collected.');
  st = (await req('GET', '/api/compliance/status', { token: admin })).json;
  check('re-attest supersedes, history preserved, one current',
    st.attestations.filter((a) => a.controlId === 'CC1.1').length === 1 &&
    st.attestationHistory.filter((a) => a.controlId === 'CC1.1').length === 2 &&
    st.attestationHistory.some((a) => a.state === 'superseded'),
    JSON.stringify(st.attestationHistory).slice(0, 300));
  const tStatus = (await req('GET', '/api/compliance/status',
    { token: admin, instance: 'p13-tenant' })).json;
  check('tenant sees none of default attestations',
    tStatus.attestations.length === 0 && tStatus.attestationHistory.length === 0);
  // Coverage counts the current attestation after a fresh soc2 scan.
  scan = (await req('POST', '/api/compliance/scan', { token: admin,
    body: { frameworks: ['soc2'] } })).json;
  check('summary attested=1 for soc2', scan.summary.soc2.attested === 1,
    JSON.stringify(scan.summary.soc2));
  const revoke = await req('POST', '/api/compliance/attest/revoke',
    { token: admin, body: { framework: 'soc2', controlId: 'CC1.1',
      confirm: true, reason: 'Handbook withdrawn pending rewrite' } });
  check('revoke recorded with reason', revoke.status === 200 &&
    revoke.json.attestation.status === 'revoked' &&
    /withdrawn/.test(revoke.json.attestation.revokeReason), revoke.text.slice(0, 200));
  st = (await req('GET', '/api/compliance/status', { token: admin })).json;
  check('revoked attestation no longer current, still in history',
    st.attestations.length === 0 &&
    st.attestationHistory.some((a) => a.state === 'revoked'));
  check('double revoke 404', (await req('POST', '/api/compliance/attest/revoke',
    { token: admin, body: { framework: 'soc2', controlId: 'CC1.1', confirm: true } })
  ).status === 404);
  scan = (await req('POST', '/api/compliance/scan', { token: admin,
    body: { frameworks: ['soc2'] } })).json;
  check('summary attested=0 after revoke', scan.summary.soc2.attested === 0,
    JSON.stringify(scan.summary.soc2));

  // Exports: scanId-targeted, tenant-scoped, bundle contents.
  const csv = await req('GET', `/api/compliance/export.csv?scanId=${soc2ScanId}`,
    { token: admin });
  check('CSV export of specific retained scan with expiry columns',
    csv.status === 200 && csv.text.startsWith('framework,control,check_id') &&
    csv.text.includes('evidence_expires_at') && csv.text.includes('NOT ASSESSED'),
    csv.text.slice(0, 200));
  check('cross-tenant CSV scanId 404',
    (await req('GET', `/api/compliance/export.csv?scanId=${soc2ScanId}`,
      { token: admin, instance: 'p13-tenant' })).status === 404);
  const zipRes = await fetch(`${BASE}/api/compliance/evidence.zip`, {
    headers: { Authorization: `Bearer ${admin}` } });
  const zipText = Buffer.from(await zipRes.arrayBuffer()).toString('latin1');
  check('evidence ZIP bundles history/audit/remediations + scan hash',
    zipRes.status === 200 && zipText.includes('history.json') &&
    zipText.includes('audit.json') && zipText.includes('remediations.json') &&
    zipText.includes('scanContentHash') && zipText.includes(scan.contentHash));

  // RBAC: operator cannot attest/revoke/scan; viewer cannot export.
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-p13@test.local', password: 'OperatorPass123!', role: 'operator' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-p13@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const op = await loginAs('op-p13@test.local', 'OperatorPass123!');
  const viewer = await loginAs('view-p13@test.local', 'ViewerPass123!');
  check('operator cannot attest/revoke/scan (403)',
    (await req('POST', '/api/compliance/attest', { token: op, body: {
      framework: 'soc2', controlId: 'CC1.4', note: 'training records exist',
      confirm: true } })).status === 403 &&
    (await req('POST', '/api/compliance/attest/revoke', { token: op, body: {
      framework: 'soc2', controlId: 'CC1.1', confirm: true } })).status === 403 &&
    (await req('POST', '/api/compliance/scan', { token: op,
      body: { frameworks: ['soc2'] } })).status === 403);
  check('viewer cannot export evidence (403), can read status/history',
    (await req('GET', '/api/compliance/evidence.zip', { token: viewer })).status === 403 &&
    (await req('GET', '/api/compliance/status', { token: viewer })).status === 200 &&
    (await req('GET', '/api/compliance/history', { token: viewer })).status === 200);

  // Restart with tiny TTLs: attestation + PASS evidence expire for real.
  await stop();
  start({ COMPLIANCE_ATTESTATION_TTL_DAYS: '0.00002',
    COMPLIANCE_EVIDENCE_TTL_CRITICAL_DAYS: '0.00002',
    COMPLIANCE_EVIDENCE_TTL_HIGH_DAYS: '0.00002',
    COMPLIANCE_EVIDENCE_TTL_MEDIUM_DAYS: '0.00002',
    COMPLIANCE_EVIDENCE_TTL_LOW_DAYS: '0.00002' });
  check('server ready after restart (tiny TTLs)', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  check('history survives restart',
    ((await req('GET', '/api/compliance/history', { token: admin2 })).json)
      .trend.length >= 4);
  att = await req('POST', '/api/compliance/attest', { token: admin2,
    body: { framework: 'soc2', controlId: 'CC1.4',
      note: 'Training completion records in LMS export.', confirm: true } });
  check('short-TTL attestation recorded', att.status === 201, att.text.slice(0, 200));
  scan = (await req('POST', '/api/compliance/scan', { token: admin2,
    body: { frameworks: ['soc2'] } })).json;
  check('scan under tiny TTL still hashes + counts fresh attestation',
    /^[0-9a-f]{64}$/.test(scan.contentHash || '') &&
    scan.summary.soc2.attested === 1, JSON.stringify(scan.summary.soc2));
  await sleep(2500); // TTL 0.00002d = 1.7s
  st = (await req('GET', '/api/compliance/status', { token: admin2 })).json;
  const soc2Stale = st.frameworks.find((f) => f.id === 'soc2');
  check('expired PASS evidence -> framework STALE, readiness not reliable',
    soc2Stale.status === 'STALE' && soc2Stale.summary.stalePass > 0 &&
    soc2Stale.summary.readinessReliable === false, JSON.stringify(soc2Stale));
  check('expired attestation not current, listed expired + in history',
    st.attestations.length === 0 && st.expiredAttestations.length === 1 &&
    st.attestationHistory.some((a) => a.state === 'expired'),
    JSON.stringify(st.expiredAttestations));
  depth = (await req('GET', '/api/compliance/frameworks/soc2/depth',
    { token: admin2 })).json;
  check('depth: stale PASS in POA&M, stale controls not passing',
    depth.stalePassChecks.length > 0 &&
    depth.poam.some((p) => p.status === 'PASS (stale evidence)') &&
    depth.mappedControlScore.staleControls > 0 &&
    depth.poam.some((p) => p.id === 'POAM-soc2-manual-CC1.4'),
    JSON.stringify(depth.mappedControlScore));
  const staleCsv = await req('GET', '/api/compliance/export.csv',
    { token: admin2 });
  check('CSV labels stale PASS + expired attestation',
    staleCsv.text.includes('PASS (STALE EVIDENCE') &&
    staleCsv.text.includes('SELF-ATTESTED (EXPIRED'), staleCsv.text.slice(0, 300));
  const cross = (await req('GET', '/api/compliance/cross-mapping',
    { token: admin2 })).json;
  check('cross-mapping leverage includes stale PASS re-collection',
    cross.leverageRanking.some((l) => l.status === 'PASS (stale evidence)'),
    JSON.stringify(cross.leverageRanking.slice(0, 2)));
  const pack = await req('POST', '/api/compliance/docs/generate',
    { token: admin2, body: { frameworks: ['soc2'] } });
  check('doc pack from stale scan carries stale warning',
    pack.status === 201 && !!pack.json.pack.staleWarning &&
    pack.json.pack.stalePassChecks.length > 0, pack.text.slice(0, 300));
} finally {
  await stop();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

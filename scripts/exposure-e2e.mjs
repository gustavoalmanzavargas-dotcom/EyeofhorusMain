#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Exposure risk prioritization E2E (Phase 7B).
// Boots the built server on a throwaway DB and verifies: honest empty /
// catalog-not-loaded state, KEV matching (a real entry fetched live from
// the CISA KEV catalog when reachable, imported through the operator IOC
// import; otherwise a clearly-labelled test entry and a SKIP line),
// CVSS computed from a recorded vector, unknown handling (no invented
// CVSS/criticality/exposure), asset profiles, SLA policy + breach/at-risk
// alert idempotency, pentest + unmanaged-asset findings, tenant isolation,
// viewer read-only, filters, closed-finding exclusion, restart persistence.
// Run: npm run build && node scripts/exposure-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3457, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-exposure-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5527', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  AGENT_ENROLLMENT_KEY: 'exposure-e2e-enroll-key' };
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
let pass = 0, fail = 0, skip = 0;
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

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated queue 401',
    (await req('GET', '/api/exposure/queue')).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));

  // Honest empty state: no findings, KEV catalog not loaded yet.
  let q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('empty queue, catalog-not-loaded stated',
    q.summary.total === 0 && q.kevCatalog.loaded === false &&
    /not loaded/i.test(q.kevCatalog.note), JSON.stringify(q.kevCatalog));

  // Agent with a public IP (operator-entered test fixture).
  const agent = await req('POST', '/api/agents', { token: admin,
    body: { name: 'exp-host-1', os: 'Linux', ip: '8.8.8.8' } });
  check('agent created', agent.status === 201, agent.text.slice(0, 200));
  const agentId = agent.json.id;

  // Real KEV entry, fetched live from CISA when reachable.
  let kevEntry = null, kevLive = false;
  try {
    const r = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { signal: AbortSignal.timeout(30000) });
    if (r.ok) {
      const data = await r.json();
      const past = (data.vulnerabilities || []).filter((v) =>
        v.cveID && v.dueDate && v.dueDate < '2024-01-01' &&
        v.knownRansomwareCampaignUse === 'Known');
      kevEntry = past[0] || (data.vulnerabilities || [])[0] || null;
      kevLive = !!kevEntry;
    }
  } catch { /* offline: labelled fallback below */ }
  if (!kevEntry) {
    skip++;
    console.log('SKIP live CISA KEV fetch unreachable; using labelled test catalog entry');
    kevEntry = { cveID: 'CVE-2099-0001', vendorProject: 'TestVendor',
      product: 'TestProduct', vulnerabilityName: 'Test vulnerability',
      dateAdded: '2020-01-02', dueDate: '2020-02-01',
      knownRansomwareCampaignUse: 'Known', requiredAction: 'Apply updates.',
      cwes: ['CWE-79'] };
  } else {
    console.log(`INFO live KEV entry ${kevEntry.cveID} due ${kevEntry.dueDate}`);
  }
  const imp = await req('POST', '/api/threat-feed/iocs', { token: admin, body: {
    type: 'cve', value: kevEntry.cveID, source: 'CISA KEV',
    threatType: 'Known Exploited Vulnerability', severity: 'HIGH',
    kev: { dateAdded: kevEntry.dateAdded, dueDate: kevEntry.dueDate,
      knownRansomwareCampaignUse: kevEntry.knownRansomwareCampaignUse === 'Known',
      vendorProject: kevEntry.vendorProject, product: kevEntry.product,
      vulnerabilityName: kevEntry.vulnerabilityName,
      requiredAction: kevEntry.requiredAction, cwes: kevEntry.cwes || [] },
  } });
  check('KEV catalog entry imported with catalog fields', imp.status === 201,
    imp.text.slice(0, 200));

  // Vuln A: KEV + CVSS vector only (no numeric score, no severity word).
  const vulnA = await req('POST', '/api/vulnerabilities', { token: admin, body: {
    cve: kevEntry.cveID, package: 'testpkg', agentId,
    cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } });
  check('KEV vuln created with first-seen stamp',
    vulnA.status === 201 && !!vulnA.json.firstSeenAt, vulnA.text.slice(0, 200));
  // Vuln B: not in catalog, severity word only.
  const vulnB = await req('POST', '/api/vulnerabilities', { token: admin, body: {
    cve: 'CVE-2099-12345', package: 'otherpkg', severity: 'HIGH' } });
  check('non-KEV vuln created', vulnB.status === 201, vulnB.text.slice(0, 200));
  // Vuln C: everything unknown.
  const vulnC = await req('POST', '/api/vulnerabilities', { token: admin, body: {
    cve: 'GHSA-test-unknown', package: 'mysterypkg' } });
  check('unknown vuln created', vulnC.status === 201, vulnC.text.slice(0, 200));
  check('invalid CVSS rejected, not stored',
    (await req('POST', '/api/vulnerabilities', { token: admin,
      body: { cve: 'CVE-2099-99999', cvssScore: 42 } })).status === 400);
  check('vuln for unknown agent 404',
    (await req('POST', '/api/vulnerabilities', { token: admin,
      body: { cve: 'CVE-2099-99998', agentId: 'ag-nope' } })).status === 404);

  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  const a = q.queue.find((i) => i.id === vulnA.json.id);
  const b = q.queue.find((i) => i.id === vulnB.json.id);
  const c = q.queue.find((i) => i.id === vulnC.json.id);
  check('catalog now loaded', q.kevCatalog.loaded === true && q.kevCatalog.entries >= 1);
  check('KEV vuln ranked first, P1, known-exploited with CISA due date',
    q.queue[0].id === vulnA.json.id && a.priority === 'P1' &&
    a.kev.status === 'known-exploited' && a.kev.dueDate === kevEntry.dueDate,
    JSON.stringify(a?.kev));
  check('CVSS 9.8 computed from recorded vector',
    a.severity.cvssScore === 9.8 &&
    a.severity.cvssSource === 'computed-from-vector',
    JSON.stringify(a?.severity));
  check('KEV SLA breached on CISA due date basis',
    a.sla.status === 'breached' && /CISA KEV due date/.test(a.sla.dueBasis),
    JSON.stringify(a?.sla));
  check('derived public-IP exposure labelled, criticality unknown',
    a.asset.internetExposure === 'public-ip-reported' &&
    a.asset.criticality === 'unknown' &&
    // 6 factors now (Phase 12 EPSS): known = kev/severity/age/exposure
    // plus EPSS only when FIRST returned a score for this CVE.
    a.completenessPct === Math.round(((a.epss?.score !== null && a.epss?.score !== undefined ? 5 : 4) / 6) * 100) &&
    a.factors.some((f) => f.key === 'epss' && f.max === 15) &&
    q.weights?.epss === 15 && /EPSS 15/.test(q.scoring),
    JSON.stringify({ asset: a?.asset, epss: a?.epss, completenessPct: a?.completenessPct }));
  check('non-KEV: not-in-catalog, no invented CVSS, word severity scored',
    b.kev.status === 'not-in-catalog' && b.severity.cvssScore === null &&
    b.severity.severityWord === 'HIGH' && b.sla.status === 'within-sla' &&
    b.score < a.score, JSON.stringify(b));
  check('unknown finding: honest unknowns, low completeness',
    c.kev.status === 'no-cve' && c.severity.cvssScore === null &&
    !c.severity.severityWord && c.completenessPct === 17 && c.priority === 'P4' &&
    c.epss?.status === 'no-cve' && c.epss?.score === null,
    JSON.stringify(c));

  // Asset profile raises score + completeness.
  check('invalid criticality 400', (await req('PUT',
    `/api/exposure/assets/${agentId}`,
    { token: admin, body: { criticality: 'enormous' } })).status === 400);
  const prof = await req('PUT', `/api/exposure/assets/${agentId}`,
    { token: admin, body: { criticality: 'critical', internetFacing: true } });
  check('asset profile saved', prof.status === 200 &&
    prof.json.profile.criticality === 'critical', prof.text.slice(0, 200));
  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  const a2 = q.queue.find((i) => i.id === vulnA.json.id);
  check('profile applied: completeness up (100% when EPSS known), score up',
    a2.completenessPct === (a2.epss?.score !== null && a2.epss?.score !== undefined ? 100 : 83) &&
    a2.score > a.score &&
    a2.asset.internetExposure === 'internet-facing',
    `${a.score} -> ${a2.score}`);
  const assets = (await req('GET', '/api/exposure/assets', { token: admin })).json;
  check('assets list carries profile',
    assets.assets.some((x) => x.agentId === agentId && x.criticality === 'critical'));

  // SLA policy: shrink HIGH to 1 day -> B at-risk; invalid rejected.
  check('invalid SLA policy 400', (await req('PUT', '/api/exposure/sla-policy',
    { token: admin, body: { highDays: 0 } })).status === 400);
  const pol = await req('PUT', '/api/exposure/sla-policy',
    { token: admin, body: { highDays: 1 } });
  check('SLA policy saved', pol.status === 200 && pol.json.slaPolicy.highDays === 1);
  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('B now at-risk under 1-day policy',
    q.queue.find((i) => i.id === vulnB.json.id).sla.status === 'at-risk');

  // SLA check: alerts created once, then idempotent.
  const sla1 = await req('POST', '/api/exposure/sla/check', { token: admin, body: {} });
  check('SLA check creates breach + at-risk alerts',
    sla1.status === 200 && sla1.json.created.length >= 2 &&
    sla1.json.created.some((x) => x.findingId === vulnA.json.id && x.stage === 'breached') &&
    sla1.json.created.some((x) => x.findingId === vulnB.json.id && x.stage === 'at-risk'),
    JSON.stringify(sla1.json));
  const sla2 = await req('POST', '/api/exposure/sla/check', { token: admin, body: {} });
  check('SLA check idempotent',
    sla2.json.created.length === 0 && sla2.json.alreadyAlerted >= 2,
    JSON.stringify(sla2.json));
  const events = (await req('GET', '/api/security-events', { token: admin })).json;
  const evList = Array.isArray(events) ? events : events.events || [];
  check('breach alert in security events (rule 90620, level 13)',
    evList.some((e) => e.ruleId === '90620' && e.level === 13),
    JSON.stringify(evList.map((e) => e.ruleId).slice(0, 10)));

  // Pentest finding + unmanaged shadow asset join the queue.
  const pf = await req('POST', '/api/pentest/findings', { token: admin, body: {
    title: 'Exposed admin interface', severity: 'critical', target: '8.8.4.4',
    evidence: 'test fixture', remediation: 'Restrict access.' } });
  check('pentest finding created', pf.status === 201, pf.text.slice(0, 200));
  const shadow = await req('POST', '/api/additions/shadow/scan', { token: admin,
    body: { targets: ['127.0.0.1'], ports: [PORT], authorized: true } });
  check('shadow scan finds console port unmanaged',
    shadow.status === 200 && shadow.json.assets?.length >= 1,
    shadow.text.slice(0, 200));
  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('queue includes pentest + unmanaged-asset kinds',
    q.summary.byKind.pentestFinding >= 1 && q.summary.byKind.unmanagedAsset >= 1,
    JSON.stringify(q.summary.byKind));
  const pfItem = q.queue.find((i) => i.kind === 'pentest-finding');
  check('pentest target public-IP exposure, no CVE invented',
    pfItem.asset.internetExposure === 'public-ip-reported' && pfItem.cve === null,
    JSON.stringify(pfItem?.asset));

  // Filters.
  const kevOnly = (await req('GET', '/api/exposure/queue?kev=true',
    { token: admin })).json;
  check('kev=true filter', kevOnly.queue.length >= 1 &&
    kevOnly.queue.every((i) => i.kev.status === 'known-exploited'));
  const breached = (await req('GET', '/api/exposure/queue?breached=true',
    { token: admin })).json;
  check('breached=true filter', breached.queue.some((i) => i.id === vulnA.json.id) &&
    breached.queue.every((i) => i.sla.status === 'breached'));

  // Tenant isolation + viewer read-only.
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'exp-tenant', name: 'Exposure Tenant' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-exp@test.local', password: 'OperatorPass123!',
    role: 'operator', instanceIds: ['exp-tenant'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-exp@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const op = await loginAs('op-exp@test.local', 'OperatorPass123!');
  const viewer = await loginAs('view-exp@test.local', 'ViewerPass123!');
  const opQ = (await req('GET', '/api/exposure/queue', { token: op })).json;
  check('tenant operator sees no default findings or pentest findings',
    opQ.summary.total === 0, JSON.stringify(opQ.summary));
  check('tenant operator cannot profile default agent (404)',
    (await req('PUT', `/api/exposure/assets/${agentId}`,
      { token: op, body: { criticality: 'low' } })).status === 404);
  check('viewer can read queue',
    (await req('GET', '/api/exposure/queue', { token: viewer })).status === 200);
  check('viewer cannot write profile or run SLA check (403)',
    (await req('PUT', `/api/exposure/assets/${agentId}`,
      { token: viewer, body: { criticality: 'low' } })).status === 403 &&
    (await req('POST', '/api/exposure/sla/check',
      { token: viewer, body: {} })).status === 403);

  // Closed findings leave the queue unless requested.
  await req('PUT', `/api/vulnerabilities/${vulnB.json.id}`,
    { token: admin, body: { status: 'Closed' } });
  q = (await req('GET', '/api/exposure/queue', { token: admin })).json;
  check('closed finding excluded by default',
    !q.queue.some((i) => i.id === vulnB.json.id));
  const qClosed = (await req('GET', '/api/exposure/queue?includeClosed=true',
    { token: admin })).json;
  check('includeClosed=true shows it',
    qClosed.queue.some((i) => i.id === vulnB.json.id));

  // Restart persistence: profile, policy, breach-alert dedupe survive.
  await stop(); start();
  check('server ready after restart', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  q = (await req('GET', '/api/exposure/queue', { token: admin2 })).json;
  const a3 = q.queue.find((i) => i.id === vulnA.json.id);
  check('queue + profile + KEV survive restart',
    !!a3 && a3.asset.criticality === 'critical' &&
    a3.kev.status === 'known-exploited' && q.slaPolicy.highDays === 1,
    JSON.stringify(a3?.asset));
  const sla3 = await req('POST', '/api/exposure/sla/check',
    { token: admin2, body: {} });
  check('breach alert not re-created after restart',
    !sla3.json.created.some((x) => x.findingId === vulnA.json.id),
    JSON.stringify(sla3.json));
} finally {
  await stop();
}
console.log(`\n${pass} passed, ${fail} failed, ${skip} skipped`);
process.exit(fail ? 1 : 0);

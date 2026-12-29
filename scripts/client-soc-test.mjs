// Phase 4E E2E: client self-service + SOC operations depth, with
// tenant-isolation checks (client A cannot see client B) across portal,
// users/invites, reports, tickets, handover, templates, evidence, SLA
// escalation, workload, MITRE coverage and license usage.
// Run: npm run build && node scripts/client-soc-test.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import crypto from 'crypto';

const PORT = 3421, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-client-soc-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT), SYSLOG_PORT: '5518',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'client-soc-test-secret-0123456789abcdef', AGENT_ENROLLMENT_KEY: 'global-enroll-key-test' };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
async function req(method, p, { token, key, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(key ? { 'x-agent-key': key } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;

try {
  for (let i = 0; i < 60; i++) { try { const r = await fetch(BASE + '/'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500)); }
  const admin = await loginAs('admin@test.local', 'AdminPass123!');
  check('admin login', !!admin);
  for (const [id, name] of [['client-a', 'Client A'], ['client-b', 'Client B']])
    await req('POST', '/api/instances', { token: admin, body: { id, name } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-a@test.local', password: 'OperatorPass123!', role: 'operator', instanceIds: ['client-a'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-b@test.local', password: 'ViewerPass123!', role: 'viewer', instanceIds: ['client-b'] } });
  const opA = await loginAs('op-a@test.local', 'OperatorPass123!');
  const viewB = await loginAs('view-b@test.local', 'ViewerPass123!');
  check('tenant users login', !!opA && !!viewB);

  // Seed tenant A: enrolled agent, critical alert, case. Tenant B: case only.
  const agent = await req('POST', '/api/agents', { token: admin, instance: 'client-a',
    body: { name: 'a-host-1', os: 'Linux' } });
  check('pre-register agent A', agent.status === 201, agent.text.slice(0, 200));
  const enroll = await req('POST', '/api/agents/enroll', { key: agent.json.key,
    body: { name: 'a-host-1', hostname: 'a-host-1', os: 'Linux', version: '0.5.0' } });
  check('enroll agent A', [200, 201].includes(enroll.status), enroll.text.slice(0, 200));
  const alertA = await req('POST', '/api/security-events', { token: admin, instance: 'client-a',
    body: { message: 'Failed password for root from 203.0.113.9', level: 12,
      rule: 'SSH brute force A', technique: 'T1110.001', tactic: 'Credential Access',
      host: { name: 'a-host-1' } } });
  check('ingest alert A', alertA.status === 201, alertA.text.slice(0, 200));
  const caseA = await req('POST', '/api/cases', { token: admin, instance: 'client-a',
    body: { title: 'Client A incident', priority: 'CRITICAL', owner: 'op-a@test.local' } });
  const caseB = await req('POST', '/api/cases', { token: admin, instance: 'client-b',
    body: { title: 'Client B secret incident', priority: 'HIGH', owner: 'view-b@test.local' } });
  check('seed cases', caseA.status === 201 && caseB.status === 201);

  // Portal isolation + correctness
  const portalA = await req('GET', '/api/client/portal', { token: opA });
  check('portal A counts', portalA.json?.endpoints?.total === 1 &&
    portalA.json?.alerts?.criticalOpen >= 1 && portalA.json?.cases?.open === 2, // manual + auto-case from critical alert
    JSON.stringify(portalA.json?.endpoints) + JSON.stringify(portalA.json?.cases));
  check('portal A does not leak B', !JSON.stringify(portalA.json).includes('Client B secret'));
  const portalB = await req('GET', '/api/client/portal', { token: viewB });
  check('portal B isolated', portalB.json?.endpoints?.total === 0 &&
    portalB.json?.cases?.open === 1 && !JSON.stringify(portalB.json).includes('Client A incident'),
    JSON.stringify(portalB.json?.endpoints));
  const portalCross = await req('GET', '/api/client/portal', { token: opA, instance: 'client-b' });
  check('cross-tenant portal request refused', portalCross.status === 403, String(portalCross.status));

  // License usage scoped per tenant (suite unconfigured, counts real)
  const usageA = await req('GET', '/api/suites/usage', { token: opA });
  const usageB = await req('GET', '/api/suites/usage', { token: viewB });
  check('suite usage A counts only A endpoints', usageA.json?.endpoints?.agentsEnrolled === 1,
    JSON.stringify(usageA.json?.endpoints));
  check('suite usage B counts zero', usageB.json?.endpoints?.billable === 0,
    JSON.stringify(usageB.json?.endpoints));
  const licenseB = await req('GET', '/api/suites/license', { token: viewB });
  check('license view redacted for client viewer',
    Array.isArray(licenseB.json?.history) && licenseB.json.history.length === 0 &&
    licenseB.json?.assignedBy === null);

  // Client users + invite flow
  const usersA = await req('GET', '/api/client/users', { token: opA });
  check('client users A scoped, no admin/B users',
    usersA.json?.some(u => u.email === 'op-a@test.local') &&
    !usersA.json?.some(u => u.email === 'view-b@test.local' || u.email === 'admin@test.local'),
    JSON.stringify(usersA.json));
  const invite = await req('POST', '/api/client/invites', { token: opA,
    body: { email: 'new-a@test.local', name: 'New A', role: 'viewer' } });
  check('invite created, token shown once, delivery honest',
    invite.status === 201 && !!invite.json.inviteToken &&
    invite.json.delivery?.configured === false, invite.text.slice(0, 300));
  const invitesB = await req('GET', '/api/client/invites', { token: viewB });
  check('invites isolated from B', !JSON.stringify(invitesB.json).includes('new-a@test.local'));
  const accept = await req('POST', '/api/client/invites/accept',
    { body: { token: invite.json.inviteToken, password: 'InvitedPass123!' } });
  check('invite accept creates confined login', accept.status === 201 &&
    accept.json.user?.role === 'viewer' &&
    JSON.stringify(accept.json.user?.instanceIds) === '["client-a"]', accept.text.slice(0, 200));
  const reuse = await req('POST', '/api/client/invites/accept',
    { body: { token: invite.json.inviteToken, password: 'InvitedPass123!' } });
  check('invite token single-use', reuse.status === 404, String(reuse.status));
  const invitedPortal = await req('GET', '/api/client/portal', { token: accept.json.token });
  check('invited user sees only A', invitedPortal.json?.cases?.open === 2 &&
    !JSON.stringify(invitedPortal.json).includes('Client B secret'));
  const promote = await req('PUT', `/api/client/users/${accept.json.user.uid}`,
    { token: opA, body: { role: 'operator' } });
  check('client operator can change client role', promote.status === 200 && promote.json.role === 'operator');
  const promoteAdmin = await req('PUT', `/api/client/users/${accept.json.user.uid}`,
    { token: opA, body: { role: 'admin' } });
  check('client operator cannot grant admin', promoteAdmin.status === 403);

  // Reports: generate in A, B cannot read/download; viewer can read own
  const report = await req('POST', '/api/additions/reports/generate', { token: opA, body: {} });
  check('report generated for A', report.status === 201 && !!report.json.report?.id,
    report.text.slice(0, 200));
  const reportId = report.json.report.id;
  const reportB = await req('GET', `/api/additions/reports/${reportId}.json`, { token: viewB });
  check('report download isolated from B', reportB.status === 404, String(reportB.status));
  // Role change above revoked the invite session (token version bump);
  // sign in fresh as the invited user, then downgrade check is via viewer B
  // isolation already covered -- here the invited operator reads own report.
  const invitedToken = await loginAs('new-a@test.local', 'InvitedPass123!');
  const reportViewer = await req('GET', `/api/additions/reports/${reportId}.md`,
    { token: invitedToken });
  check('client viewer can download own report', [200, 403].includes(reportViewer.status) &&
    reportViewer.status === 200, String(reportViewer.status));

  // Support tickets: not-configured honesty + isolation + comment/status
  const status = await req('GET', '/api/integrations/horus-support/status', { token: opA });
  check('horus support honestly not configured', status.json?.status !== 'configured',
    JSON.stringify(status.json).slice(0, 200));
  const ticket = await req('POST', '/api/support/tickets', { token: opA,
    body: { subject: 'A needs help', description: 'Please check a-host-1', priority: 'high' } });
  check('ticket created queued/not-configured', ticket.status === 201 &&
    ['queued', 'not_configured'].includes(ticket.json.syncStatus), ticket.text.slice(0, 300));
  const ticketsB = await req('GET', '/api/support/tickets', { token: viewB });
  check('tickets isolated from B', !JSON.stringify(ticketsB.json).includes('A needs help'));
  const comment = await req('POST', `/api/support/tickets/${ticket.json.id}/comments`,
    { token: opA, body: { comment: 'Any update?' } });
  check('ticket comment stored', comment.status === 200 &&
    comment.json.comments?.some(c => c.body === 'Any update?'));

  // Handover with real snapshot + ack + isolation
  const handover = await req('POST', '/api/soc/handover', { token: opA,
    body: { shift: 'Night', summary: 'Watch A incident', openItems: ['case'], watchItems: ['ssh'] } });
  check('handover snapshot from real queue', handover.status === 201 &&
    handover.json.snapshot?.openCases === 2 && handover.json.snapshot?.openAlerts >= 1,
    JSON.stringify(handover.json?.snapshot));
  const handoverB = await req('GET', '/api/soc/handover', { token: viewB });
  check('handover isolated from B', !JSON.stringify(handoverB.json).includes('Watch A incident'));
  const ack = await req('POST', `/api/soc/handover/${handover.json.id}/ack`, { token: opA, body: {} });
  check('handover ack', ack.status === 200 && ack.json.acknowledgedBy?.length === 1);

  // Templates: builtin instantiate + checklist + custom template isolation
  const templates = await req('GET', '/api/soc/case-templates', { token: opA });
  check('builtin templates listed', templates.json?.some(t => t.id === 'builtin-malware'));
  const fromTpl = await req('POST', '/api/soc/case-templates/builtin-malware/instantiate',
    { token: opA, body: { variables: { host: 'a-host-1' } } });
  check('template instantiates real case with checklist', fromTpl.status === 201 &&
    fromTpl.json.title.includes('a-host-1') && fromTpl.json.checklist?.length >= 5 &&
    fromTpl.json.instanceId === 'client-a', fromTpl.text.slice(0, 300));
  const checkItem = await req('POST',
    `/api/soc/cases/${fromTpl.json.id}/checklist/0`, { token: opA, body: { done: true } });
  check('checklist item toggles', checkItem.status === 200 && checkItem.json.checklist[0].done === true);
  const customTpl = await req('POST', '/api/soc/case-templates', { token: opA,
    body: { name: 'A-only template', priority: 'LOW', checklist: ['step'] } });
  const templatesB = await req('GET', '/api/soc/case-templates', { token: viewB });
  check('custom template isolated from B',
    customTpl.status === 201 && !JSON.stringify(templatesB.json).includes('A-only template'));

  // Evidence upload/hash/download/isolation
  const content = Buffer.from('evidence-bytes-for-case-a');
  const sha = crypto.createHash('sha256').update(content).digest('hex');
  const evidence = await req('POST', `/api/soc/cases/${caseA.json.id}/evidence`, { token: opA,
    body: { filename: 'log.txt', contentType: 'text/plain',
      contentBase64: content.toString('base64') } });
  check('evidence stored with sha256', evidence.status === 201 && evidence.json.sha256 === sha &&
    !evidence.json.contentBase64, evidence.text.slice(0, 200));
  const dl = await req('GET', `/api/soc/evidence/${evidence.json.id}/download`, { token: opA });
  check('evidence download verifies hash', dl.status === 200 && dl.text === content.toString() &&
    dl.headers.get('x-evidence-sha256') === sha);
  const dlB = await req('GET', `/api/soc/evidence/${evidence.json.id}/download`, { token: viewB });
  check('evidence isolated from B', dlB.status === 404, String(dlB.status));
  const evidenceCross = await req('POST', `/api/soc/cases/${caseB.json.id}/evidence`, { token: opA,
    body: { filename: 'x.txt', contentBase64: content.toString('base64') } });
  check('cannot attach evidence to B case', evidenceCross.status === 404);

  // SLA policy + escalation automation (wide at-risk window) + idempotent
  const policy = await req('PUT', '/api/soc/sla-policy', { token: admin, instance: 'client-a',
    body: { enabled: true, atRiskMinutes: 10080, escalateTo: 'lead@test.local', dispatch: true } });
  check('sla policy saved by admin', policy.status === 200, policy.text.slice(0, 200));
  const policyForbidden = await req('PUT', '/api/soc/sla-policy', { token: opA, body: { enabled: false } });
  check('sla policy admin-only', policyForbidden.status === 403);
  const run1 = await req('POST', '/api/soc/sla/run', { token: opA, body: {} });
  check('sla sweep escalates at-risk A records', run1.status === 200 &&
    run1.json.escalated?.length >= 1 &&
    run1.json.escalated.every(e => e.instanceId === 'client-a'),
    JSON.stringify(run1.json).slice(0, 400));
  check('sla escalation dispatch honest (no channels configured)',
    run1.json.escalated?.every(e => e.deliveries.length === 0 &&
      /No alert channel/.test(e.dispatchNote)));
  const run2 = await req('POST', '/api/soc/sla/run', { token: opA, body: {} });
  check('sla sweep idempotent per stage', run2.json.escalated?.length === 0,
    JSON.stringify(run2.json).slice(0, 200));
  const casesAfter = await req('GET', '/api/cases', { token: opA });
  check('escalated case reassigned to lead',
    casesAfter.json?.some(c => c.owner === 'lead@test.local'));

  // Workload from real data, scoped
  const workload = await req('GET', '/api/soc/workload', { token: opA });
  check('workload queue real + scoped', workload.json?.queue?.openCases === 3 &&
    workload.json?.queue?.openAlerts >= 1, JSON.stringify(workload.json?.queue));
  const workloadB = await req('GET', '/api/soc/workload', { token: viewB });
  check('workload B isolated', workloadB.json?.queue?.openCases === 1 &&
    !JSON.stringify(workloadB.json).includes('op-a@test.local'));

  // MITRE coverage from actual library; gaps honest; install flips covered
  const mitre1 = await req('GET', '/api/soc/mitre-coverage', { token: opA });
  check('mitre coverage from library with gaps', mitre1.json?.library?.rules >= 40 &&
    mitre1.json?.summary?.tacticsGap?.includes('Resource Development') &&
    mitre1.json?.tactics?.length === 14, JSON.stringify(mitre1.json?.summary));
  check('mitre observed technique shown', JSON.stringify(mitre1.json).includes('T1110.001'));
  const install = await req('POST', '/api/siem/library/install', { token: admin,
    instance: 'client-a', body: {} });
  check('library install A', install.status === 201 && install.json.rulesInstalled >= 40);
  const mitre2 = await req('GET', '/api/soc/mitre-coverage', { token: opA });
  check('mitre covered after install', mitre2.json?.summary?.techniquesCovered >= 30 &&
    mitre2.json?.library?.installedInScope >= 40, JSON.stringify(mitre2.json?.summary));
  const mitreB = await req('GET', '/api/soc/mitre-coverage', { token: viewB });
  check('mitre install state isolated per tenant', mitreB.json?.library?.installedInScope === 0);

  // Client viewer downloads own-instance report (RBAC allows scoped read)
  const reportBGen = await req('POST', '/api/additions/reports/generate',
    { token: admin, instance: 'client-b', body: {} });
  const reportBViewer = await req('GET',
    `/api/additions/reports/${reportBGen.json.report.id}.md`, { token: viewB });
  check('client viewer downloads own report', reportBViewer.status === 200,
    String(reportBViewer.status));

  // Viewer write guards
  const viewerWrite = await req('POST', '/api/soc/handover', { token: viewB, body: { summary: 'x' } });
  check('viewer cannot write handover', viewerWrite.status === 403, String(viewerWrite.status));
  // Restart persistence: portal/SOC module state survives (DB-backed).
  srv.kill('SIGTERM');
  await new Promise(r => setTimeout(r, 1000));
  const srv2 = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    for (let i = 0; i < 60; i++) { try { const r = await fetch(BASE + '/'); if (r.ok) break; } catch {}
      await new Promise(r => setTimeout(r, 500)); }
    const opA2 = await loginAs('op-a@test.local', 'OperatorPass123!');
    const handoverAfter = await req('GET', '/api/soc/handover', { token: opA2 });
    check('handover persists across restart',
      handoverAfter.json?.some(n => n.summary === 'Watch A incident'));
    const evidenceAfter = await req('GET', `/api/soc/cases/${caseA.json.id}/evidence`, { token: opA2 });
    check('evidence persists across restart', evidenceAfter.json?.[0]?.sha256 === sha);
    const portalAfter = await req('GET', '/api/client/portal', { token: opA2 });
    check('portal persists across restart', portalAfter.json?.endpoints?.total === 1);
  } finally {
    srv2.kill('SIGTERM');
    await new Promise(r => setTimeout(r, 800));
    try { srv2.kill('SIGKILL'); } catch {}
  }
} catch (e) {
  fail++; console.log('FAIL harness', e?.stack || e);
  console.log(log.slice(-2000));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => setTimeout(r, 800));
  try { srv.kill('SIGKILL'); } catch {}
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

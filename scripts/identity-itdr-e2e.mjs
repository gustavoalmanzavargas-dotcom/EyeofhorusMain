// Identity ITDR depth E2E (Phase 6B). Boots the built server on a
// throwaway SQLite DB and verifies, against localhost only:
//  - audit-log decoders: M365 unified audit (inbox rule / mailbox
//    forwarding), Graph directoryAudits (consent + scopes), Google
//    Workspace activity (OAuth grant, gmail forwarding), Windows
//    Security syslog lines (4769/4768/4624/4672/4648/4771/1102/4719)
//  - detections: external forwarding, suspicious inbox rule, MFA
//    fatigue success + push volume, golden-ticket / pass-the-hash /
//    overpass-the-hash heuristics, kerberoasting burst, pre-auth
//    failures, audit cleared/policy, reachable-from-any impossible
//    travel, token-after-password-reset, cross-user + revoked session
//    reuse, new privileged attack path (nested group graph)
//  - session revocation: needs-credentials honesty (409, not_performed,
//    local fingerprints still revoked) and performed revocation +
//    directoryAudits polling against a local MOCK Microsoft Graph
//    (real HTTP wire protocol; no real tenant, no real credentials)
// Run: npm run build && node scripts/identity-itdr-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http';

const PORT = 3437, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-itdr-'));
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
async function req(method, p, { token, body, headers } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(headers || {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* keep */ }
  return { status: r.status, json, text };
}
const nowIso = () => new Date().toISOString();
const minsAgo = (m) => new Date(Date.now() - m * 60000).toISOString();

// --- Mock Microsoft Graph (token, signIns, directoryAudits, revoke) -------
const mockCalls = [];
const mockHttp = http.createServer((rq, rs) => {
  let body = ''; rq.on('data', (d) => body += d); rq.on('end', () => {
    mockCalls.push({ method: rq.method, url: rq.url,
      auth: rq.headers.authorization || '' });
    const json = (o, code = 200) => { rs.writeHead(code,
      { 'Content-Type': 'application/json' }); rs.end(JSON.stringify(o)); };
    if (rq.url.includes('/oauth2/v2.0/token'))
      return json({ access_token: 'mock-graph-token' });
    if (rq.headers.authorization !== 'Bearer mock-graph-token') {
      rs.writeHead(401); return rs.end('{}');
    }
    if (rq.url.includes('/auditLogs/signIns'))
      return json({ value: [{ id: 'poll-signin-1',
        userPrincipalName: 'poll.user@tenant.example', status: { errorCode: 0 },
        ipAddress: '203.0.113.10', location: { countryOrRegion: 'US',
          geoCoordinates: { latitude: 33.75, longitude: -84.39 } },
        authenticationRequirement: 'multiFactorAuthentication',
        clientAppUsed: 'Browser', appDisplayName: 'Office 365',
        createdDateTime: nowIso() }] });
    if (rq.url.includes('/auditLogs/directoryAudits'))
      return json({ value: [{ id: 'poll-audit-1',
        activityDisplayName: 'Consent to application',
        category: 'ApplicationManagement', result: 'success',
        activityDateTime: nowIso(),
        initiatedBy: { user: { userPrincipalName: 'poll.consent@tenant.example',
          ipAddress: '203.0.113.11' } },
        targetResources: [{ displayName: 'MailSync', type: 'ServicePrincipal',
          modifiedProperties: [{ displayName: 'ConsentContext.Permissions',
            newValue: 'Mail.ReadWrite offline_access' }] }] }] });
    if (rq.url.includes('/revokeSignInSessions'))
      return json({ value: true });
    rs.writeHead(404); rs.end('{}');
  });
});
await new Promise((r) => mockHttp.listen(0, '127.0.0.1', r));
const mockBase = `http://127.0.0.1:${mockHttp.address().port}`;

const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5537', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'itdr-e2e-secret-at-least-32-chars-long!!',
  AGENT_ENROLLMENT_KEY: 'global-enroll-key-test',
  OUTBOUND_ALLOW_HOSTS: '127.0.0.1' };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => log += d); srv.stderr.on('data', (d) => log += d);

try {
  for (let i = 0; i < 60; i++) { try { const r = await fetch(BASE + '/'); if (r.ok) break; } catch { /* boot */ }
    await new Promise((r) => setTimeout(r, 500)); }
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token);
  const admin = login.json.token;
  const ev = (body) => req('POST', '/api/additions/identity/events', { token: admin, body });
  const syslog = (line) => req('POST', '/api/additions/identity/syslog',
    { token: admin, body: { line } });
  const detectionsOf = (r) => r.json?.detections ||
    (r.json?.results || []).flatMap((x) => x.detections || []);

  // Webhook connector for decoder pipeline tests.
  let r = await req('POST', '/api/additions/identity/connectors',
    { token: admin, body: { type: 'm365', mode: 'webhook', name: 'itdr-hook' } });
  check('webhook connector created', r.status === 201 && !!r.json.webhookSecret,
    JSON.stringify(r.json).slice(0, 200));
  const hookUrl = r.json.webhookUrl, hookSecret = r.json.webhookSecret;
  const hook = (body) => req('POST', hookUrl,
    { headers: { 'x-webhook-secret': hookSecret }, body });

  // --- M365 unified audit decoder ---
  r = await hook({ Operation: 'New-InboxRule', UserId: 'victim@corp.example',
    Workload: 'Exchange', ObjectId: 'victim@corp.example',
    CreationTime: nowIso(), ClientIP: '203.0.113.9',
    Parameters: [{ Name: 'Name', Value: 'RSS' },
      { Name: 'ForwardTo', Value: 'attacker@evil.example' },
      { Name: 'DeleteMessage', Value: 'True' }] });
  let dets = detectionsOf(r);
  check('unified-audit inbox rule decoded + external/suspicious detections',
    r.status === 201 && dets.includes('Inbox Rule Created') &&
    dets.includes('Suspicious Inbox Rule') &&
    dets.includes('External Mailbox Forwarding'), JSON.stringify(dets));
  check('decoder name recorded on event',
    r.json.results?.[0]?.event?.decoder === 'm365-unified-audit',
    JSON.stringify(r.json.results?.[0]?.event?.decoder));
  r = await hook({ Operation: 'Set-Mailbox', UserId: 'internal@corp.example',
    Workload: 'Exchange', CreationTime: nowIso(),
    Parameters: [{ Name: 'ForwardingSmtpAddress', Value: 'teammate@corp.example' }] });
  dets = detectionsOf(r);
  check('internal mailbox forwarding alerts base rule only',
    dets.includes('Mailbox Forwarding Rule') &&
    !dets.includes('External Mailbox Forwarding'), JSON.stringify(dets));

  // --- Graph directoryAudits decoder ---
  r = await hook({ activityDisplayName: 'Consent to application',
    category: 'ApplicationManagement', result: 'success',
    activityDateTime: nowIso(), id: 'ga-1',
    initiatedBy: { user: { userPrincipalName: 'consent@corp.example',
      ipAddress: '203.0.113.5' } },
    targetResources: [{ displayName: 'MailSync', type: 'ServicePrincipal',
      modifiedProperties: [{ displayName: 'ConsentContext.Permissions',
        newValue: 'Mail.ReadWrite offline_access' }] }] });
  dets = detectionsOf(r);
  check('graph consent decoded with high-risk scope',
    dets.includes('OAuth Consent Grant') && dets.includes('High-Risk OAuth Scope'),
    JSON.stringify(dets));

  // --- Google Workspace decoder ---
  r = await hook({ items: [{ actor: { email: 'g@corp.example' },
    ipAddress: '203.0.113.20', id: { time: nowIso(), uniqueQualifier: 'g-1' },
    events: [{ name: 'authorize', parameters: [
      { name: 'app_name', value: 'MailSync' },
      { name: 'scope', value: 'https://mail.google.com/' }] }] }] });
  dets = detectionsOf(r);
  check('google OAuth grant decoded with high-risk scope',
    dets.includes('OAuth Consent Grant') && dets.includes('High-Risk OAuth Scope'),
    JSON.stringify(dets));
  r = await hook({ items: [{ actor: { email: 'g2@corp.example' },
    ipAddress: '203.0.113.21', id: { time: nowIso(), uniqueQualifier: 'g-2' },
    events: [{ name: 'forwarding_enabled', parameters: [
      { name: 'forwarding_address', value: 'attacker@evil.example' }] }] }] });
  dets = detectionsOf(r);
  check('google gmail external forwarding detected',
    dets.includes('Mailbox Forwarding Rule') &&
    dets.includes('External Mailbox Forwarding'), JSON.stringify(dets));

  // --- Windows syslog decoders / Kerberos heuristics ---
  for (let i = 1; i <= 5; i++) {
    r = await syslog(`EventID=4769 TargetUserName=roast@corp.example ` +
      `ServiceName=svc${i} TicketEncryptionType=0x17 IpAddress=10.0.0.5`);
    if (i === 1) check('4769 RC4 kerberoasting detected',
      detectionsOf(r).includes('Kerberoasting'), JSON.stringify(detectionsOf(r)));
  }
  check('kerberoasting burst at 5 distinct services/10m',
    detectionsOf(r).includes('Kerberoasting Burst'), JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=4768 TargetUserName=gold@corp.example ' +
    'TicketEncryptionType=0x12 TicketLifetimeMinutes=43200 IpAddress=10.0.0.6');
  check('golden-ticket heuristic (30-day ticket lifetime)',
    detectionsOf(r).includes('Golden Ticket Heuristic'), JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=4624 TargetUserName=pth@corp.example LogonType=3 ' +
    'AuthenticationPackageName=NTLM WorkstationName=- IpAddress=10.0.0.7');
  check('possible pass-the-hash (NTLM type 3, no workstation)',
    detectionsOf(r).includes('Possible Pass-the-Hash'), JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=4672 SubjectUserName=over@corp.example IpAddress=10.0.0.8');
  check('special privileges assigned recorded',
    detectionsOf(r).includes('Special Privileges Assigned'), JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=4768 TargetUserName=over@corp.example ' +
    'TicketEncryptionType=0x17 IpAddress=10.0.0.8');
  check('overpass-the-hash heuristic (RC4 TGT, privileged)',
    detectionsOf(r).includes('Overpass-the-Hash Heuristic'), JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=4648 SubjectUserName=helpdesk@corp.example ' +
    'TargetUserName=svc-admin IpAddress=10.0.0.9');
  check('explicit credentials to privileged account',
    detectionsOf(r).includes('Explicit Credentials to Privileged Account'),
    JSON.stringify(detectionsOf(r)));
  for (let i = 0; i < 5; i++)
    r = await syslog('EventID=4771 TargetUserName=guess@corp.example IpAddress=10.0.0.10');
  check('kerberos pre-auth failures x5/10m',
    detectionsOf(r).includes('Kerberos Pre-Auth Failures'), JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=1102 SubjectUserName=wiper@corp.example');
  check('audit log cleared (1102)', detectionsOf(r).includes('Audit Log Cleared'),
    JSON.stringify(detectionsOf(r)));
  r = await syslog('EventID=4719 SubjectUserName=wiper@corp.example');
  check('audit policy changed (4719)', detectionsOf(r).includes('Audit Policy Changed'),
    JSON.stringify(detectionsOf(r)));
  r = await syslog('completely unparseable line with no fields');
  check('unparseable syslog line rejected 422', r.status === 422, String(r.status));

  // --- Impossible travel: reachable-from-any ---
  const atl = { lat: 33.75, lon: -84.39, country: 'US' };
  const lon = { lat: 51.5, lon: -0.12, country: 'GB' };
  const tok = { lat: 35.68, lon: 139.69, country: 'JP' };
  await ev({ user: 'travel@corp.example', type: 'login', ip: '198.51.100.1',
    ...atl, at: minsAgo(30) });
  await ev({ user: 'travel@corp.example', type: 'login', ip: '198.51.100.2',
    ...lon, at: minsAgo(25) });
  r = await ev({ user: 'travel@corp.example', type: 'login', ip: '198.51.100.3',
    ...lon, at: minsAgo(1) });
  check('reachable-from-any suppresses impossible travel',
    !r.json.detections.includes('Impossible Travel'),
    JSON.stringify(r.json.detections));
  r = await ev({ user: 'travel@corp.example', type: 'login', ip: '198.51.100.4',
    ...tok, at: nowIso() });
  check('unreachable from all recent points still alerts',
    r.json.detections.includes('Impossible Travel'),
    JSON.stringify(r.json.detections));

  // --- MFA fatigue success + push volume ---
  for (let i = 0; i < 3; i++)
    r = await ev({ user: 'fatigue@corp.example', type: 'mfa_push_denied',
      at: minsAgo(5 - i) });
  check('mfa fatigue (3 denials) detected',
    r.json.detections.includes('MFA Fatigue'), JSON.stringify(r.json.detections));
  r = await ev({ user: 'fatigue@corp.example', type: 'login',
    ip: '198.51.100.9', at: nowIso() });
  check('mfa fatigue success detected',
    r.json.detections.includes('MFA Fatigue Success'),
    JSON.stringify(r.json.detections));
  for (let i = 0; i < 5; i++)
    r = await ev({ user: 'pushy@corp.example', type: 'mfa_push_sent', at: minsAgo(4 - i) });
  check('mfa push volume (5 sent/10m) detected',
    r.json.detections.includes('MFA Push Volume') &&
    !r.json.detections.includes('MFA Fatigue'), JSON.stringify(r.json.detections));

  // --- Token after password reset / cross-user session ---
  await ev({ user: 'reset@corp.example', type: 'password_reset', at: minsAgo(10) });
  r = await ev({ user: 'reset@corp.example', type: 'login', ip: '198.51.100.10',
    sessionId: 'stale-token', sessionIssuedAt: minsAgo(120), at: nowIso() });
  check('token use after password reset detected',
    r.json.detections.includes('Token Use After Password Reset'),
    JSON.stringify(r.json.detections));
  await ev({ user: 'one@corp.example', type: 'login', ip: '198.51.100.11',
    sessionId: 'shared-session' });
  r = await ev({ user: 'two@corp.example', type: 'login', ip: '198.51.100.11',
    sessionId: 'shared-session' });
  check('cross-user session reuse detected',
    r.json.detections.includes('Cross-User Session Reuse'),
    JSON.stringify(r.json.detections));

  // --- Attack-path graph ---
  r = await req('POST', '/api/additions/identity/memberships',
    { token: admin, body: { memberships: [
      { principal: 'alice@corp.example', groups: ['Helpdesk'] },
      { principal: 'Helpdesk', principalType: 'group', groups: ['IT Admins'] },
      { principal: 'IT Admins', principalType: 'group', groups: ['Domain Admins'] },
      { principal: 'carol@corp.example', groups: ['All Staff'] },
    ] } });
  check('membership import finds nested privileged path',
    r.status === 201 && r.json.newPrivilegedPaths.some((p) =>
      p.user === 'alice@corp.example' && p.hops === 3 &&
      p.path.join('>').includes('Domain Admins')),
    JSON.stringify(r.json).slice(0, 400));
  check('user without privileged path not listed',
    !r.json.paths.some((p) => p.user === 'carol@corp.example'),
    JSON.stringify(r.json.paths));
  r = await req('GET',
    '/api/additions/identity/attack-paths?user=alice@corp.example', { token: admin });
  check('attack-paths endpoint filters by user',
    r.status === 200 && r.json.paths.length === 1 && r.json.membershipRecords >= 4,
    JSON.stringify(r.json).slice(0, 300));
  r = await ev({ user: 'bob@corp.example', type: 'group_membership',
    groups: ['Domain Admins'] });
  check('membership snapshot event alerts new privileged path',
    r.json.detections.includes('New Privileged Attack Path'),
    JSON.stringify(r.json.detections));

  // --- Revocation: needs-credentials honesty + local fingerprint revoke ---
  await ev({ user: 'revoke@corp.example', type: 'login', ip: '198.51.100.20',
    sessionId: 'revoke-me-session' });
  r = await req('POST', '/api/additions/identity/users/revoke-sessions',
    { token: admin, body: { user: 'revoke@corp.example',
      reason: 'suspected token theft' } });
  check('revocation without credentials = 409 not_performed, missing listed',
    r.status === 409 && r.json.revocation.status === 'not_performed' &&
    (r.json.revocation.missing || []).includes('tenantId'),
    JSON.stringify(r.json).slice(0, 400));
  r = await ev({ user: 'revoke@corp.example', type: 'login', ip: '198.51.100.21',
    sessionId: 'revoke-me-session' });
  check('revoked session reuse alerts even when provider call not performed',
    r.json.detections.includes('Revoked Session Reuse'),
    JSON.stringify(r.json.detections));

  // --- Mock Graph poll (signIns + directoryAudits) + performed revocation ---
  r = await req('POST', '/api/additions/identity/connectors',
    { token: admin, body: { type: 'm365', mode: 'poll', name: 'mock-tenant',
      config: { tenantId: 'mock-tenant-id', clientId: 'mock-client',
        clientSecret: 'mock-secret', loginBaseUrl: mockBase,
        graphBaseUrl: `${mockBase}/v1.0` } } });
  check('mock poll connector created', r.status === 201, JSON.stringify(r.json).slice(0, 200));
  const pollId = r.json.connector.id;
  r = await req('POST', `/api/additions/identity/connectors/${pollId}/poll`,
    { token: admin, body: {} });
  check('poll ingests sign-ins + directory audits',
    r.status === 200 && r.json.summary.signIns === 1 &&
    r.json.summary.directoryAuditEvents === 1 &&
    r.json.detections.includes('OAuth Consent Grant'),
    JSON.stringify(r.json).slice(0, 400));
  r = await req('POST', `/api/additions/identity/connectors/${pollId}/poll`,
    { token: admin, body: {} });
  check('re-poll dedupes by externalId',
    r.status === 200 && r.json.duplicatesSkipped >= 2 && r.json.eventsIngested === 0,
    JSON.stringify(r.json).slice(0, 300));
  r = await req('POST', '/api/additions/identity/users/revoke-sessions',
    { token: admin, body: { user: 'poll.user@tenant.example',
      connectorId: pollId, reason: 'e2e mock revocation' } });
  check('revocation performed via mock Graph',
    r.status === 200 && r.json.revocation.status === 'performed' &&
    /revokeSignInSessions accepted/.test(r.json.revocation.detail),
    JSON.stringify(r.json).slice(0, 400));
  check('mock Graph received authenticated revoke call',
    mockCalls.some((c) => c.method === 'POST' &&
      c.url.includes('/users/poll.user%40tenant.example/revokeSignInSessions') &&
      c.auth === 'Bearer mock-graph-token'),
    JSON.stringify(mockCalls.map((c) => c.url)));

  // --- Status / coverage surface ---
  r = await req('GET', '/api/additions/identity/status', { token: admin });
  check('status lists decoders, attack paths, revocations',
    r.status === 200 && r.json.decoders.length >= 5 &&
    r.json.attackPaths.usersWithPrivilegedPath >= 2 &&
    r.json.revocations.length >= 2, JSON.stringify(r.json).slice(0, 300));
  r = await req('GET', '/api/additions/identity/coverage', { token: admin });
  check('coverage includes phase-6B detections',
    r.json.detections.some((d) => d.rule === 'Golden Ticket Heuristic') &&
    r.json.detections.some((d) => d.rule === 'External Mailbox Forwarding'),
    JSON.stringify(r.json.detections?.length));
} catch (e) {
  fail++; console.log('FAIL exception', e.message, log.slice(-2000));
} finally {
  srv.kill('SIGTERM'); mockHttp.close();
  await new Promise((r) => setTimeout(r, 800));
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nidentity-itdr-e2e: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

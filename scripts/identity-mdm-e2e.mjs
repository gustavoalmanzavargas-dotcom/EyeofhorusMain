// Identity + MDM depth E2E (Phase 4C). Boots the built server on a
// throwaway SQLite DB and verifies, against localhost only:
//  - session/token anomalies, legacy auth, anonymizer, MFA downgrade,
//    high-risk OAuth scope, detection velocity, explainable risk
//    (categories/trend/confidence, privileged multiplier)
//  - just-in-time privileged-access workflow (self-approval denied,
//    approved grant matched, unapproved grant alerted, break-glass)
//  - credential-gated M365/Google/AD pollers against local MOCK directory
//    servers (real HTTP/LDAP wire protocol, fake tenant data only in the
//    mock), needs-credentials honesty, poll dedupe by externalId
//  - MDM policy depth, compliance grace->action state machine (auto-wipe
//    double-gate), managed-app records + install ack lifecycle,
//    wipe/lock supersede + history, Apple/Google program limits
// Run: npm run build && node scripts/identity-mdm-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http'; import net from 'net'; import crypto from 'crypto';

const PORT = 3431, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-idmdm-'));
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

// --- Mock M365 (Graph) + Google (Admin SDK Reports) -----------------------
const now = new Date().toISOString();
const mockHttp = http.createServer((rq, rs) => {
  let body = ''; rq.on('data', (d) => body += d); rq.on('end', () => {
    const json = (o) => { rs.writeHead(200, { 'Content-Type': 'application/json' }); rs.end(JSON.stringify(o)); };
    if (rq.url.includes('/oauth2/v2.0/token')) return json({ access_token: 'mock-graph-token' });
    if (rq.url.includes('/auditLogs/signIns')) {
      if (rq.headers.authorization !== 'Bearer mock-graph-token') { rs.writeHead(401); return rs.end('{}'); }
      return json({ value: [
        { id: 'signin-1', userPrincipalName: 'mock.user@tenant.example', status: { errorCode: 0 },
          ipAddress: '203.0.113.10', location: { countryOrRegion: 'US',
            geoCoordinates: { latitude: 33.75, longitude: -84.39 } },
          authenticationRequirement: 'multiFactorAuthentication', clientAppUsed: 'Browser',
          deviceDetail: { deviceId: 'dev-1', browser: 'Edge' },
          appDisplayName: 'Office 365', riskLevelDuringSignIn: 'none', createdDateTime: now },
        { id: 'signin-2', userPrincipalName: 'mock.legacy@tenant.example', status: { errorCode: 0 },
          ipAddress: '203.0.113.11', location: { countryOrRegion: 'US' },
          clientAppUsed: 'IMAP', appDisplayName: 'Exchange', createdDateTime: now },
      ] });
    }
    if (rq.url === '/google-token') {
      const assertion = new URLSearchParams(body).get('assertion') || '';
      return assertion.split('.').length === 3
        ? json({ access_token: 'mock-google-token' })
        : (rs.writeHead(400), rs.end('{}'));
    }
    if (rq.url.includes('/activity/users/all/applications/login'))
      return json({ items: [{ actor: { email: 'mock.google@workspace.example' },
        ipAddress: '203.0.113.20', id: { time: now, uniqueQualifier: 'g-1' },
        events: [{ name: 'login_success', parameters: [
          { name: 'is_second_factor', boolValue: true }, { name: 'login_type', value: 'saml' }] }] }] });
    rs.writeHead(404); rs.end('{}');
  });
});
await new Promise((r) => mockHttp.listen(0, '127.0.0.1', r));
const mockPort = mockHttp.address().port;

// --- Mock AD (LDAP BER: bind + search) ------------------------------------
const berLen = (n) => {
  if (n < 128) return Buffer.from([n]);
  const bytes = []; let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const ber = (tag, content) => Buffer.concat([Buffer.from([tag]), berLen(content.length), content]);
const berSeq = (parts) => ber(0x30, Buffer.concat(parts));
const berInt = (n) => ber(0x02, Buffer.from([n]));
const berEnum = (n) => ber(0x0a, Buffer.from([n]));
const berStr = (s) => ber(0x04, Buffer.from(s, 'utf8'));
const ldapEntry = (dn, attrs) => berSeq([berInt(2), ber(0x64, Buffer.concat([
  berStr(dn),
  berSeq(Object.entries(attrs).map(([k, vs]) =>
    berSeq([berStr(k), ber(0x31, Buffer.concat(vs.map(berStr)))]))),
]))]);
const ldapResult = (msgId, tag) => berSeq([berInt(msgId),
  ber(tag, Buffer.concat([berEnum(0), berStr(''), berStr('')]))]);
const fileTime = (ms) => String(Math.floor((ms + 11644473600000) * 10000));
const mockLdap = net.createServer((socket) => {
  let buf = Buffer.alloc(0), stage = 0;
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    // Each request arrives as one packet in this mock; respond per stage.
    if (buf.length < 2) return;
    buf = Buffer.alloc(0);
    if (stage === 0) { stage = 1; socket.write(ldapResult(1, 0x61)); return; }
    const old = Date.now() - 400 * 86400000;
    socket.write(Buffer.concat([
      ldapEntry('CN=Alice Admin,DC=example,DC=com', {
        sAMAccountName: ['alice.admin'], adminCount: ['1'],
        userAccountControl: ['66048'], // normal + password-never-expires
        lastLogonTimestamp: [fileTime(old)], pwdLastSet: [fileTime(old)],
        whenCreated: ['20200101000000.0Z'], memberOf: ['CN=Domain Admins,DC=example,DC=com'],
      }),
      ldapEntry('CN=Bob User,DC=example,DC=com', {
        sAMAccountName: ['bob.user'], adminCount: ['0'],
        userAccountControl: ['512'], lastLogonTimestamp: [fileTime(Date.now())],
        pwdLastSet: [fileTime(Date.now())], whenCreated: ['20200101000000.0Z'],
      }),
      ldapResult(2, 0x65),
    ]));
  });
});
await new Promise((r) => mockLdap.listen(0, '127.0.0.1', r));
const ldapPort = mockLdap.address().port;

const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT), SYSLOG_PORT: '5531',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'identity-mdm-e2e-secret-0123456789',
  AGENT_ENROLLMENT_KEY: 'global-enroll-key-test',
  OUTBOUND_ALLOW_HOSTS: '127.0.0.1' }; // mock directories on localhost only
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

  // --- Session/token anomalies ---
  let r = await ev({ user: 'sess@x.example', type: 'login', ip: '198.51.100.1',
    sessionId: 'raw-session-secret-1', deviceId: 'laptop-1', mfa: true,
    mfaMethod: 'authenticator', asn: 'AS64500', userAgent: 'BrowserA' });
  check('baseline session login, no detections', r.status === 201 && r.json.detections.length === 0,
    JSON.stringify(r.json).slice(0, 300));
  check('raw session id never stored (fingerprint only)',
    !JSON.stringify(r.json).includes('raw-session-secret-1') && !!r.json.event.sessionFingerprint);
  r = await ev({ user: 'sess@x.example', type: 'login', ip: '198.51.100.99',
    sessionId: 'raw-session-secret-1', deviceId: 'laptop-1' });
  check('session token reuse across IP detected', r.json.detections.includes('Session Token Reuse'),
    JSON.stringify(r.json.detections));
  r = await ev({ user: 'sess@x.example', type: 'login', ip: '198.51.100.2',
    sessionId: 's2', authMethod: 'IMAP basic auth', anonymizer: true,
    mfaMethod: 'sms', asn: 'AS64501', userAgent: 'BrowserB',
    sessionIssuedAt: new Date(Date.now() - 30 * 3600000).toISOString() });
  for (const d of ['Legacy Authentication', 'Anonymized Sign-in', 'MFA Method Downgrade',
    'Long-Lived Session', 'New ASN Sign-in', 'New User Agent Sign-in'])
    check(`detection: ${d}`, r.json.detections.includes(d), JSON.stringify(r.json.detections));
  check('detection velocity fires at 3+ rules/24h',
    r.json.detections.includes('Detection Velocity'), JSON.stringify(r.json.detections));
  check('risk explainable: categories + trend + confidence',
    r.json.risk.byCategory.session > 0 && typeof r.json.risk.trend7d === 'number' &&
    !!r.json.risk.confidence, JSON.stringify(r.json.risk).slice(0, 300));
  r = await ev({ user: 'sess@x.example', type: 'login', ip: '198.51.100.3', sessionId: 's3' });
  check('concurrent sessions (3 IPs/1h) detected',
    r.json.detections.includes('Concurrent Sessions'), JSON.stringify(r.json.detections));

  // --- OAuth scope + privileged multiplier ---
  r = await ev({ user: 'oauth@x.example', type: 'oauth_consent',
    scopes: ['Mail.ReadWrite', 'offline_access'], detail: 'consent to application MailSync' });
  check('high-risk OAuth scope detected',
    r.json.detections.includes('OAuth Consent Grant') &&
    r.json.detections.includes('High-Risk OAuth Scope'), JSON.stringify(r.json.detections));

  // --- JIT privileged-access workflow ---
  r = await ev({ user: 'unapproved@x.example', type: 'role_grant', role: 'Domain Admins' });
  check('unapproved privileged access alerted',
    r.json.detections.includes('Privilege Escalation') &&
    r.json.detections.includes('Unapproved Privileged Access'), JSON.stringify(r.json.detections));
  check('privileged multiplier applied to risk factors',
    r.json.risk.factors.some((f) => f.privilegedMultiplier === 1.5),
    JSON.stringify(r.json.risk.factors));
  const priv = await req('POST', '/api/additions/identity/privileged-requests', { token: admin,
    body: { user: 'jit@x.example', role: 'Domain Admins',
      justification: 'Patch domain controller tonight', durationHours: 2 } });
  check('JIT request created, directory grant honestly not performed',
    priv.status === 201 && priv.json.status === 'requested' &&
    /not_performed/.test(priv.json.directoryGrant), JSON.stringify(priv.json).slice(0, 300));
  r = await req('POST', `/api/additions/identity/privileged-requests/${priv.json.id}/approve`,
    { token: admin, body: {} });
  check('self-approval denied', r.status === 403, String(r.status));
  // Second admin approves.
  await req('POST', '/api/users', { token: admin, body: {
    email: 'admin2@test.local', password: 'AdminPass123!', role: 'admin' } });
  const login2 = await req('POST', '/api/auth/login',
    { body: { email: 'admin2@test.local', password: 'AdminPass123!' } });
  const admin2 = login2.json.token;
  r = await req('POST', `/api/additions/identity/privileged-requests/${priv.json.id}/approve`,
    { token: admin2, body: {} });
  check('second admin approves, expiry set',
    r.status === 200 && r.json.status === 'approved' && !!r.json.expiresAt,
    JSON.stringify(r.json).slice(0, 300));
  r = await ev({ user: 'jit@x.example', type: 'role_grant', role: 'Domain Admins' });
  check('approved grant matched (no escalation alert)',
    r.json.detections.includes('Approved Privileged Access') &&
    !r.json.detections.includes('Privilege Escalation'), JSON.stringify(r.json.detections));
  r = await req('POST', '/api/additions/identity/privileged-requests', { token: admin,
    body: { user: 'bg@x.example', role: 'Enterprise Admins',
      justification: 'Emergency forest recovery', durationHours: 1, breakGlass: true } });
  check('break-glass request recorded', r.status === 201 && r.json.breakGlass === true);
  const cov = await req('GET', '/api/additions/identity/coverage', { token: admin });
  check('coverage matrix: detections + needs-credentials sources',
    cov.status === 200 && cov.json.detections.length >= 12 &&
    cov.json.sources.some((s) => s.type === 'm365' && /needs-credentials/.test(s.note || '')),
    JSON.stringify(cov.json).slice(0, 300));
  const detail = await req('GET', '/api/additions/identity/users/detail?user=sess%40x.example',
    { token: admin });
  check('user risk detail with sessions + categories',
    detail.status === 200 && detail.json.sessions.length >= 3 &&
    detail.json.risk.byCategory.session > 0, JSON.stringify(detail.json).slice(0, 300));

  // --- Credential-gated pollers vs mocks ---
  const mkConn = async (body) =>
    (await req('POST', '/api/additions/identity/connectors', { token: admin, body })).json.connector;
  const noCred = await mkConn({ type: 'm365', mode: 'poll', name: 'no-creds' });
  r = await req('POST', `/api/additions/identity/connectors/${noCred.id}/poll`,
    { token: admin, body: {} });
  check('poll without credentials: 409 needs-credentials, no network call claimed',
    r.status === 409 && r.json.configured === false && r.json.missing.includes('clientSecret'),
    JSON.stringify(r.json));
  const m365 = await mkConn({ type: 'm365', mode: 'poll', name: 'mock-m365', config: {
    tenantId: 'mock-tenant', clientId: 'mock-client', clientSecret: 'mock-secret',
    loginBaseUrl: `http://127.0.0.1:${mockPort}`, graphBaseUrl: `http://127.0.0.1:${mockPort}/v1.0` } });
  r = await req('POST', `/api/additions/identity/connectors/${m365.id}/poll`,
    { token: admin, body: {} });
  check('mock M365 poll ingests sign-ins (legacy IMAP detected)',
    r.status === 200 && r.json.eventsIngested === 2 &&
    r.json.detections.includes('Legacy Authentication'), JSON.stringify(r.json));
  r = await req('POST', `/api/additions/identity/connectors/${m365.id}/poll`,
    { token: admin, body: {} });
  check('re-poll dedupes by externalId', r.status === 200 && r.json.duplicatesSkipped === 2 &&
    r.json.eventsIngested === 0, JSON.stringify(r.json));
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const google = await mkConn({ type: 'google', mode: 'poll', name: 'mock-google', config: {
    serviceAccountEmail: 'svc@mock.example', adminEmail: 'admin@workspace.example',
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    tokenUrl: `http://127.0.0.1:${mockPort}/google-token`,
    apiBaseUrl: `http://127.0.0.1:${mockPort}/admin/reports/v1` } });
  r = await req('POST', `/api/additions/identity/connectors/${google.id}/poll`,
    { token: admin, body: {} });
  check('mock Google poll ingests login event (signed JWT accepted by mock)',
    r.status === 200 && r.json.eventsIngested === 1, JSON.stringify(r.json));
  const ad = await mkConn({ type: 'ad', mode: 'poll', name: 'mock-ad', config: {
    url: `ldap://127.0.0.1:${ldapPort}`, bindDn: 'CN=svc,DC=example,DC=com',
    bindPassword: 'mock', baseDn: 'DC=example,DC=com', allowPlainLdap: true } });
  r = await req('POST', `/api/additions/identity/connectors/${ad.id}/poll`,
    { token: admin, body: {} });
  check('mock AD LDAPS/LDAP poll: privileged/dormant/stale summary',
    r.status === 200 && r.json.summary.usersScanned === 2 &&
    r.json.summary.privilegedAccounts === 1 &&
    r.json.summary.privilegedPasswordNeverExpires === 1 &&
    r.json.summary.privilegedDormant90d === 1 &&
    r.json.summary.stalePasswords365d === 1, JSON.stringify(r.json));

  // --- MDM policy depth + compliance actions ---
  const policy = (await req('POST', '/api/mdm/policies', { token: admin, body: {
    name: 'Phase4C policy', passcodeRequired: true, passcodeMinLength: 8,
    encryptionRequired: true, cameraAllowed: false, blockUsbDebugging: true,
    maxSecurityPatchAgeDays: 90, requiredApps: ['com.example.vpn'],
    complianceActions: ['notify', 'lock', 'wipe', 'conditional_access_block'],
    complianceGraceHours: 0, allowAutoWipe: false } })).json;
  check('policy depth fields stored',
    policy.cameraAllowed === false && policy.complianceGraceHours === 0 &&
    policy.complianceActions.includes('lock'), JSON.stringify(policy).slice(0, 300));
  const tok = (await req('POST', '/api/mdm/enrollment-tokens', { token: admin,
    body: { policyId: policy.id } })).json;
  const enroll = await req('POST', '/api/mdm/device/enroll', { body: {
    code: tok.enrollmentCode, name: 'phone-1', platform: 'android', osVersion: '14',
    inventory: { passcodeSet: true, passcodeLength: 4, encryptionEnabled: true,
      cameraEnabled: true, usbDebuggingEnabled: true, securityPatchAgeDays: 200,
      apps: [] } } });
  check('device enrolled non-compliant with depth violations',
    enroll.status === 201 && enroll.json.compliance.compliant === false &&
    enroll.json.compliance.violations.some((v) => /Camera/.test(v)) &&
    enroll.json.compliance.violations.some((v) => /Required app/.test(v)) &&
    enroll.json.compliance.violations.some((v) => /Security patch/.test(v)),
    JSON.stringify(enroll.json).slice(0, 500));
  const deviceId = enroll.json.deviceId, deviceSecret = enroll.json.deviceSecret;
  const dev = await req('GET', `/api/mdm/devices/${deviceId}`, { token: admin });
  check('grace 0 -> actioned; lock queued; auto-wipe skipped (double-gate)',
    dev.json.complianceState.state === 'actioned' &&
    dev.json.complianceState.actionsTaken.some((a) => a.action === 'lock' && a.commandId) &&
    dev.json.complianceState.actionsTaken.some((a) => a.action === 'wipe' && a.skipped),
    JSON.stringify(dev.json.complianceState));
  check('conditional access blocked with reasons',
    dev.json.conditionalAccess.decision === 'block' && dev.json.conditionalAccess.reasons.length > 0);
  const comp = await req('GET', '/api/mdm/compliance', { token: admin });
  check('compliance summary counts actioned device',
    comp.status === 200 && comp.json.actioned >= 1, JSON.stringify(comp.json).slice(0, 300));

  // --- Managed apps lifecycle ---
  const app = (await req('POST', '/api/mdm/apps', { token: admin, body: {
    name: 'Example VPN', packageId: 'com.example.vpn', platform: 'android',
    version: '2.1.0', minVersion: '2.0.0', assignment: 'required',
    deviceIds: [deviceId] } })).json;
  check('managed app record created with honest store note',
    !!app.id && /needs Gustavo/.test(app.note), JSON.stringify(app).slice(0, 300));
  const deploy = await req('POST', `/api/mdm/apps/${app.id}/deploy`,
    { token: admin, body: { type: 'install_app' } });
  check('app deploy queues install command',
    deploy.status === 201 && deploy.json.succeeded === 1, JSON.stringify(deploy.json));
  const checkin = await req('POST', '/api/mdm/device/checkin', { body: {
    deviceId, deviceSecret, inventory: { passcodeLength: 10, cameraEnabled: false,
      usbDebuggingEnabled: false, securityPatchAgeDays: 10 } } });
  const installCmd = (checkin.json.commands || []).find((c) => c.type === 'install_app');
  const lockCmd = (checkin.json.commands || []).find((c) => c.type === 'lock');
  check('check-in delivers lock + install commands', !!installCmd && !!lockCmd,
    JSON.stringify(checkin.json.commands));
  r = await req('POST', `/api/mdm/device/commands/${installCmd.id}/ack`, { body: {
    deviceId, deviceSecret, success: true, installedVersion: '2.1.0', result: 'installed' } });
  check('install ack recorded', r.status === 200 && r.json.command.status === 'acknowledged' &&
    r.json.command.history.some((h) => h.event === 'acknowledged'), JSON.stringify(r.json).slice(0, 300));
  const devApps = await req('GET', `/api/mdm/devices/${deviceId}/apps`, { token: admin });
  check('device app install record + inventory reconciled',
    devApps.json.appInstalls.some((x) => x.packageId === 'com.example.vpn' && x.status === 'installed'),
    JSON.stringify(devApps.json).slice(0, 300));
  const dev2 = await req('GET', `/api/mdm/devices/${deviceId}`, { token: admin });
  check('device compliant after fixes + required app installed',
    dev2.json.compliance.compliant === true &&
    dev2.json.complianceState.state === 'compliant',
    JSON.stringify(dev2.json.compliance));

  // --- Wipe/lock lifecycle: supersede + confirm + history ---
  r = await req('POST', `/api/mdm/devices/${deviceId}/commands`,
    { token: admin, body: { type: 'wipe' } });
  check('wipe without confirm refused', r.status === 400, String(r.status));
  const wipe1 = (await req('POST', `/api/mdm/devices/${deviceId}/commands`,
    { token: admin, body: { type: 'wipe', confirm: 'WIPE', scope: 'managed_data' } })).json;
  const wipe2 = (await req('POST', `/api/mdm/devices/${deviceId}/commands`,
    { token: admin, body: { type: 'wipe', confirm: 'WIPE', scope: 'full' } })).json;
  const cmds = await req('GET', `/api/mdm/commands?deviceId=${deviceId}`, { token: admin });
  const old = cmds.json.find((c) => c.id === wipe1.id);
  check('newer wipe supersedes pending wipe',
    old.status === 'cancelled' && old.supersededBy === wipe2.id &&
    old.history.some((h) => h.event === 'superseded'), JSON.stringify(old).slice(0, 300));
  check('wipe scope recorded', wipe2.payload.scope === 'full', JSON.stringify(wipe2.payload));
  r = await req('POST', `/api/mdm/commands/${wipe2.id}/cancel`, { token: admin, body: {} });
  check('pending wipe cancellable with history',
    r.status === 200 && r.json.command.history.some((h) => h.event === 'cancelled'));

  const status = await req('GET', '/api/mdm/status', { token: admin });
  check('status: capability matrix + needs-credentials programs',
    status.json.capabilityMatrix.ios.wipe === 'requires_program' &&
    status.json.platformPrograms.ios.status === 'needs-credentials' &&
    status.json.platformPrograms.android.missing.length > 0 &&
    status.json.managedApps === 1, JSON.stringify(status.json).slice(0, 400));

  console.log(`\nidentity-mdm-e2e: ${pass} passed, ${fail} failed`);
  if (fail) console.log(log.slice(-3000));
  process.exitCode = fail ? 1 : 0;
} finally {
  srv.kill('SIGTERM'); mockHttp.close(); mockLdap.close();
}

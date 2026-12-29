#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 17 E2E: (A) SAML encrypted assertions + Single Logout against a
// local mock IdP that signs AND encrypts real assertions (xml-crypto +
// xml-encryption, throwaway certs), SP/IdP-initiated SLO both bindings,
// unsigned logout refusal, session revocation; (B) per-tenant delivery
// config: tenant webhook override vs global vs tenant-disabled, masked
// secrets, alert dispatch + Oracle summary + test-send resolution,
// dead-letter redrive to the tenant destination, RBAC.
// Run: npm run build && node scripts/phase17-saml-delivery-e2e.mjs
import { spawn, execFileSync } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import zlib from 'zlib';
import { SignedXml } from 'xml-crypto';
import xmlenc from 'xml-encryption';

const APP_PORT = 3517, IDP_PORT = 3518, RCV_PORT = 3519;
const BASE = `http://127.0.0.1:${APP_PORT}`;
const IDP_ENTITY = `http://127.0.0.1:${IDP_PORT}/idp`;
const SP_ENTITY = `${BASE}/api/auth/saml/metadata`;
const ACS = `${BASE}/api/auth/saml/callback`;
const SLO_CB = `${BASE}/api/auth/saml/slo`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p17-'));
const mkCert = (name) => {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', path.join(tmp, `${name}-key.pem`),
    '-out', path.join(tmp, `${name}-cert.pem`),
    '-days', '2', '-subj', `/CN=${name}`], { stdio: 'ignore' });
  return {
    key: fs.readFileSync(path.join(tmp, `${name}-key.pem`), 'utf8'),
    cert: fs.readFileSync(path.join(tmp, `${name}-cert.pem`), 'utf8'),
  };
};
const idp = mkCert('mock-idp');
const spSign = mkCert('sp-signing');
const spEnc = mkCert('sp-encryption');
const b64 = (pem) => pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');

const EMAIL = 'operator@example.com';
const SESSION_INDEX = 'sess-17-abc';
let encryptAssertion = true;

function signedAssertion(inResponseTo) {
  const now = new Date();
  const iso = (d) => d.toISOString().replace(/\.\d+Z$/, 'Z');
  const id = `_${crypto.randomBytes(16).toString('hex')}`;
  const assertion =
    `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${iso(now)}">` +
    `<saml:Issuer>${IDP_ENTITY}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${EMAIL}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData InResponseTo="${inResponseTo}" NotOnOrAfter="${iso(new Date(now.getTime() + 5 * 60_000))}" Recipient="${ACS}"/>` +
    `</saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${iso(new Date(now.getTime() - 60_000))}" NotOnOrAfter="${iso(new Date(now.getTime() + 5 * 60_000))}">` +
    `<saml:AudienceRestriction><saml:Audience>${SP_ENTITY}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${iso(now)}" SessionIndex="${SESSION_INDEX}"><saml:AuthnContext>` +
    `<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>` +
    `</saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement>` +
    `<saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>${EMAIL}</saml:AttributeValue></saml:Attribute>` +
    `</saml:AttributeStatement></saml:Assertion>`;
  const sig = new SignedXml({
    privateKey: idp.key, publicCert: idp.cert,
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  });
  sig.addReference({
    xpath: "//*[local-name(.)='Assertion']",
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature',
      'http://www.w3.org/2001/10/xml-exc-c14n#'],
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
  });
  sig.computeSignature(assertion, {
    location: { reference: "//*[local-name(.)='Issuer']", action: 'after' },
  });
  return sig.getSignedXml();
}

const encryptXml = (xml) => new Promise((resolve, reject) => {
  xmlenc.encrypt(xml, {
    rsa_pub: spEnc.cert, pem: spEnc.cert,
    encryptionAlgorithm: 'http://www.w3.org/2009/xmlenc11#aes256-gcm',
    keyEncryptionAlgorithm: 'http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p',
  }, (err, result) => (err ? reject(err) : resolve(result)));
});

async function samlResponseB64(inResponseTo) {
  const signed = signedAssertion(inResponseTo);
  let assertionPart = signed;
  if (encryptAssertion) {
    const encryptedData = await encryptXml(signed);
    assertionPart =
      `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${encryptedData}</saml:EncryptedAssertion>`;
  }
  const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  const xml =
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
    `ID="_${crypto.randomBytes(16).toString('hex')}" Version="2.0" IssueInstant="${now}" Destination="${ACS}" InResponseTo="${inResponseTo}">` +
    `<saml:Issuer>${IDP_ENTITY}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    assertionPart + `</samlp:Response>`;
  return Buffer.from(xml).toString('base64');
}

// Signed Redirect-binding message (LogoutRequest/LogoutResponse).
function signedRedirect(param, xml, relayState = 'relay-17') {
  const msg = zlib.deflateRawSync(Buffer.from(xml)).toString('base64');
  const sigAlg = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
  const query = `${param}=${encodeURIComponent(msg)}` +
    `&RelayState=${encodeURIComponent(relayState)}` +
    `&SigAlg=${encodeURIComponent(sigAlg)}`;
  const signature = crypto.createSign('RSA-SHA256')
    .update(query).sign(idp.key, 'base64');
  return `${query}&Signature=${encodeURIComponent(signature)}`;
}
const logoutRequestXml = () => {
  const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  return `<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
    `ID="_${crypto.randomBytes(16).toString('hex')}" Version="2.0" IssueInstant="${now}" Destination="${SLO_CB}">` +
    `<saml:Issuer>${IDP_ENTITY}</saml:Issuer>` +
    `<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${EMAIL}</saml:NameID>` +
    `<samlp:SessionIndex>${SESSION_INDEX}</samlp:SessionIndex></samlp:LogoutRequest>`;
};
const logoutResponseXml = (inResponseTo) => {
  const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  return `<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
    `ID="_${crypto.randomBytes(16).toString('hex')}" Version="2.0" IssueInstant="${now}" Destination="${SLO_CB}" InResponseTo="${inResponseTo}">` +
    `<saml:Issuer>${IDP_ENTITY}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>`;
};

// Mock IdP SSO endpoint + delivery receivers.
const received = { global: [], tenantA: [], slackA: [] };
let tenantAStatus = 200;
const idpServer = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${IDP_PORT}`);
  if (url.pathname === '/sso') {
    const raw = zlib.inflateRawSync(
      Buffer.from(url.searchParams.get('SAMLRequest') || '', 'base64')).toString();
    const id = /ID="([^"]+)"/.exec(raw)?.[1] || '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ requestId: id, samlResponse: await samlResponseB64(id) }));
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => idpServer.listen(IDP_PORT, '127.0.0.1', r));
const rcvServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    const bucket = req.url === '/global' ? 'global'
      : req.url === '/tenant-a' ? 'tenantA' : 'slackA';
    received[bucket].push(body);
    res.writeHead(bucket === 'tenantA' ? tenantAStatus : 200,
      { 'Content-Type': 'application/json' });
    res.end('{}');
  });
});
await new Promise((r) => rcvServer.listen(RCV_PORT, '127.0.0.1', r));

const env = {
  ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
  SYSLOG_PORT: '5717', NEURAL_ENABLED: 'false', ALLOW_HTTP_OUTBOUND: 'true', ALLOW_PRIVATE_OUTBOUND: 'true',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase17-e2e-secret-0123456789abcdef', PUBLIC_BASE_URL: BASE,
  SAML_ENTRY_POINT: `http://127.0.0.1:${IDP_PORT}/sso`,
  SAML_IDP_ENTITY_ID: IDP_ENTITY, SAML_IDP_CERT: b64(idp.cert),
  SAML_PROVIDER_NAME: 'Mock SAML IdP', SAML_ALLOWED_DOMAINS: 'example.com',
  SAML_JIT_PROVISIONING: 'true',
  SAML_SP_PRIVATE_KEY: spSign.key, SAML_SP_CERT: spSign.cert,
  SAML_SP_ENCRYPTION_KEY: spEnc.key, SAML_SP_ENCRYPTION_CERT: spEnc.cert,
  SAML_REQUIRE_ENCRYPTED_ASSERTIONS: 'true',
  SAML_SLO_URL: `http://127.0.0.1:${IDP_PORT}/slo`,
};
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; });
srv.stderr.on('data', (d) => { log += d; });

const req = async (method, p, { token, body, instance, headers = {} } = {}) => {
  const r = await fetch(BASE + p, {
    method, redirect: 'manual',
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(instance ? { 'x-instance-id': instance } : {}), ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
};
async function samlLogin() {
  const start = await fetch(`${BASE}/api/auth/saml/start`, { redirect: 'manual' });
  const idpRes = await (await fetch(start.headers.get('location'))).json();
  const acs = await fetch(ACS, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ SAMLResponse: idpRes.samlResponse }).toString(),
  });
  const location = acs.headers.get('location') || '';
  const code = decodeURIComponent(/sso_code=([^&]+)/.exec(location)?.[1] || '');
  if (!code) return { location, token: null };
  const ex = await req('POST', '/api/auth/saml/exchange', { body: { code } });
  return { location, token: ex.json?.token, user: ex.json?.user };
}

try {
  let ready = false;
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) { ready = true; break; } } catch {}
    await sleep(500);
  }
  check('app boots', ready, log.slice(-500));

  // --- A: encrypted assertions -------------------------------------------
  const status = (await req('GET', '/api/auth/saml/status')).json;
  check('status: encrypted + required + SLO + signed requests',
    status.configured && status.encryptedAssertions &&
    status.requireEncryptedAssertions && status.singleLogout &&
    status.signedAuthnRequests, JSON.stringify(status));
  const meta = await (await fetch(`${BASE}/api/auth/saml/metadata`)).text();
  check('metadata advertises encryption KeyDescriptor + SLO service',
    meta.includes('use="encryption"') && meta.includes(b64(spEnc.cert)) &&
    meta.includes('SingleLogoutService') && meta.includes(SLO_CB),
    meta.slice(0, 300));

  encryptAssertion = false;
  const plain = await samlLogin();
  check('plaintext assertion refused when encryption required',
    !plain.token && plain.location.includes('sso_error='), plain.location);

  encryptAssertion = true;
  const login1 = await samlLogin();
  check('encrypted signed assertion logs in',
    !!login1.token && login1.user?.email === EMAIL, login1.location);
  const me1 = await req('GET', '/api/auth/me', { token: login1.token });
  check('encrypted-login session works', me1.status === 200);

  // --- A: SP-initiated SLO -------------------------------------------------
  const noAuth = await req('POST', '/api/auth/saml/logout', { body: {} });
  check('SP logout without token refused 401', noAuth.status === 401);
  const slo = await req('POST', '/api/auth/saml/logout',
    { token: login1.token, body: {} });
  check('SP-initiated logout returns IdP logout URL',
    slo.status === 200 && slo.json.sloConfigured &&
    String(slo.json.logoutUrl || '').startsWith(`http://127.0.0.1:${IDP_PORT}/slo`),
    slo.text.slice(0, 300));
  const logoutUrl = new URL(slo.json.logoutUrl);
  const logoutReqXml = zlib.inflateRawSync(
    Buffer.from(logoutUrl.searchParams.get('SAMLRequest') || '', 'base64')).toString();
  check('LogoutRequest carries NameID + SessionIndex, signed redirect',
    logoutReqXml.includes(EMAIL) && logoutReqXml.includes(SESSION_INDEX) &&
    !!logoutUrl.searchParams.get('Signature') &&
    !!logoutUrl.searchParams.get('SigAlg'), logoutReqXml.slice(0, 300));
  const meAfter = await req('GET', '/api/auth/me', { token: login1.token });
  check('local session revoked by SP logout', meAfter.status === 401);

  // IdP answers with a signed LogoutResponse (Redirect binding).
  const logoutReqId = /ID="([^"]+)"/.exec(logoutReqXml)?.[1] || '';
  const respQuery = signedRedirect('SAMLResponse', logoutResponseXml(logoutReqId));
  const sloCb = await fetch(`${SLO_CB}?${respQuery}`, { redirect: 'manual' });
  check('signed LogoutResponse accepted -> logged-out redirect',
    sloCb.status === 302 &&
    (sloCb.headers.get('location') || '').includes('sso_logged_out=1'),
    `${sloCb.status} ${sloCb.headers.get('location')}`);
  const sloReplay = await fetch(`${SLO_CB}?${respQuery}`, { redirect: 'manual' });
  check('LogoutResponse replay refused (InResponseTo consumed)',
    sloReplay.status === 400, String(sloReplay.status));

  // --- A: IdP-initiated SLO, unsigned refused then signed works ----------
  const login2 = await samlLogin();
  check('second encrypted login', !!login2.token);
  const unsignedQuery = `SAMLRequest=${encodeURIComponent(
    zlib.deflateRawSync(Buffer.from(logoutRequestXml())).toString('base64'))}&RelayState=x`;
  const unsigned = await fetch(`${SLO_CB}?${unsignedQuery}`, { redirect: 'manual' });
  check('unsigned IdP LogoutRequest refused', unsigned.status === 400,
    String(unsigned.status));
  const meStill = await req('GET', '/api/auth/me', { token: login2.token });
  check('session survives unsigned logout attempt', meStill.status === 200);
  const signedQuery = signedRedirect('SAMLRequest', logoutRequestXml());
  const idpSlo = await fetch(`${SLO_CB}?${signedQuery}`, { redirect: 'manual' });
  const idpSloLoc = idpSlo.headers.get('location') || '';
  check('signed IdP LogoutRequest -> LogoutResponse redirect to IdP',
    idpSlo.status === 302 &&
    idpSloLoc.startsWith(`http://127.0.0.1:${IDP_PORT}/slo`) &&
    idpSloLoc.includes('SAMLResponse='), `${idpSlo.status} ${idpSloLoc}`);
  const meGone = await req('GET', '/api/auth/me', { token: login2.token });
  check('IdP-initiated logout revokes local session', meGone.status === 401);

  // --- A: IdP-initiated SLO, POST binding (enveloped signature) ----------
  const login3 = await samlLogin();
  check('third encrypted login', !!login3.token);
  const postReq = logoutRequestXml();
  const postSig = new SignedXml({
    privateKey: idp.key, publicCert: idp.cert,
    signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
    canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
  });
  postSig.addReference({
    xpath: "//*[local-name(.)='LogoutRequest']",
    transforms: ['http://www.w3.org/2000/09/xmldsig#enveloped-signature',
      'http://www.w3.org/2001/10/xml-exc-c14n#'],
    digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
  });
  postSig.computeSignature(postReq, {
    location: { reference: "//*[local-name(.)='Issuer']", action: 'after' },
  });
  const postSlo = await fetch(SLO_CB, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      SAMLRequest: Buffer.from(postSig.getSignedXml()).toString('base64'),
      RelayState: 'relay-post',
    }).toString(),
  });
  check('POST-binding signed LogoutRequest accepted',
    postSlo.status === 302 &&
    (postSlo.headers.get('location') || '').includes('SAMLResponse='),
    `${postSlo.status} ${postSlo.headers.get('location')}`);
  const meGone3 = await req('GET', '/api/auth/me', { token: login3.token });
  check('POST SLO revokes local session', meGone3.status === 401);

  // --- B: per-tenant delivery config --------------------------------------
  const admin = (await req('POST', '/api/auth/login',
    { body: { email: 'admin@example.com', password: 'AdminPass123!' } })).json.token;
  check('admin login', !!admin);
  for (const [id, name] of [['tenant-a', 'Tenant A'], ['tenant-b', 'Tenant B']])
    await req('POST', '/api/instances', { token: admin, body: { id, name } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-a@example.com', password: 'OperatorPass123!',
    role: 'operator', instanceIds: ['tenant-a'] } });
  const opA = (await req('POST', '/api/auth/login',
    { body: { email: 'op-a@example.com', password: 'OperatorPass123!' } })).json.token;

  // Global webhook -> /global; tenant A override -> /tenant-a (+Slack);
  // tenant B explicitly disables the webhook.
  await req('PUT', '/api/config', { token: admin, body: {
    webhookUrl: `http://127.0.0.1:${RCV_PORT}/global`,
    webhookEnabled: true, alertThresholdLevel: 7 } });
  const putA = await req('PUT', '/api/alerting/delivery-config/tenant-a',
    { token: admin, body: {
      webhookUrl: `http://127.0.0.1:${RCV_PORT}/tenant-a`,
      chat: { enabled: true,
        slackWebhook: `http://127.0.0.1:${RCV_PORT}/slack-a`,
        minAlertLevel: 7 } } });
  check('tenant A override stored, source=tenant, secrets masked',
    putA.status === 200 && putA.json.source === 'tenant' &&
    !JSON.stringify(putA.json).includes('/tenant-a') &&
    !JSON.stringify(putA.json).includes('/slack-a') &&
    putA.json.channels.webhook.configured &&
    putA.json.channels.slack.configured, putA.text.slice(0, 400));
  const putB = await req('PUT', '/api/alerting/delivery-config/tenant-b',
    { token: admin, body: { webhookEnabled: false } });
  check('tenant B override disables webhook (channels say so)',
    putB.status === 200 && putB.json.channels.webhook.configured === false,
    putB.text.slice(0, 300));
  const badField = await req('PUT', '/api/alerting/delivery-config/tenant-a',
    { token: admin, body: { webhookUrll: 'https://example.com' } });
  check('unknown delivery field refused 400', badField.status === 400);
  const badUrl = await req('PUT', '/api/alerting/delivery-config/tenant-a',
    { token: admin, body: { webhookUrl: 'http://example.com/hook' } });
  check('non-loopback http webhook refused 400', badUrl.status === 400);
  const opRead = await req('GET', '/api/alerting/delivery-config/tenant-a',
    { token: opA });
  check('delivery config is admin-only (operator 403)', opRead.status === 403);
  const cfgView = await req('GET', '/api/config', { token: admin });
  check('GET /api/config masks tenant secrets too',
    !JSON.stringify(cfgView.json).includes('/tenant-a') &&
    !JSON.stringify(cfgView.json).includes('/slack-a') &&
    !JSON.stringify(cfgView.json).includes('/global'),
    cfgView.text.slice(0, 300));

  // Alert dispatch resolution: tenant A alert -> A webhook + A slack,
  // never global; tenant B alert -> nothing; default alert -> global.
  const mkAlert = (instance, rule) => req('POST', '/api/security-events', {
    token: admin, instance,
    body: { message: `${rule} probe`, level: 12, rule,
      technique: 'T1110.001', tactic: 'Credential Access',
      host: { name: `${instance}-host` } } });
  await mkAlert('tenant-a', 'Tenant A brute force');
  await sleep(800);
  check('tenant A alert delivered to tenant A webhook only',
    received.tenantA.some((b) => b.includes('Tenant A brute force')) &&
    !received.global.some((b) => b.includes('Tenant A brute force')),
    JSON.stringify(received).slice(0, 300));
  check('tenant A alert delivered to tenant A Slack',
    received.slackA.some((b) => b.includes('Tenant A brute force')));
  await mkAlert('tenant-b', 'Tenant B brute force');
  await sleep(800);
  check('tenant B alert sent nowhere (webhook disabled for tenant)',
    !received.global.some((b) => b.includes('Tenant B brute force')) &&
    !received.tenantA.some((b) => b.includes('Tenant B brute force')));
  await mkAlert('default', 'Default brute force');
  await sleep(800);
  check('default alert delivered to global webhook',
    received.global.some((b) => b.includes('Default brute force')) &&
    !received.tenantA.some((b) => b.includes('Default brute force')));

  // Test-send resolution + Oracle summary resolution.
  const testA = await req('POST', '/api/alerting/test', { token: admin,
    body: { channel: 'webhook', instanceId: 'tenant-a' } });
  check('test-send tenant A hits tenant A receiver',
    testA.json?.ok === true && testA.json.instanceId === 'tenant-a' &&
    received.tenantA.some((b) => b.includes('test alert')),
    testA.text.slice(0, 200));
  const summary = await req('GET',
    '/api/oracle/summaries/daily-briefing?lang=en',
    { token: admin, instance: 'tenant-a' });
  const summaryId = summary.json?.summaryId || summary.json?.id;
  const deliver = await req('POST', `/api/oracle/history/${summaryId}/deliver`,
    { token: admin, instance: 'tenant-a', body: { channels: ['webhook'] } });
  check('Oracle summary for tenant A delivered to tenant A webhook',
    deliver.json?.delivery?.results?.[0]?.ok === true &&
    received.tenantA.some((b) => b.includes('oracle-summary')),
    deliver.text.slice(0, 300));

  // Dead-letter redrive goes to the tenant destination, not global.
  tenantAStatus = 500;
  const failTest = await req('POST', '/api/alerting/test', { token: admin,
    body: { channel: 'webhook', instanceId: 'tenant-a' } });
  tenantAStatus = 200;
  check('tenant A test-send against failing receiver dead-letters',
    failTest.json?.ok === false && failTest.json?.deadLetter === true,
    failTest.text.slice(0, 300));
  const deliveries = await req('GET',
    '/api/alerting/deliveries?status=dead_letter', { token: admin });
  const dead = (deliveries.json?.deliveries || [])
    .find((d) => d.instanceId === 'tenant-a' && d.channel === 'webhook');
  check('dead letter recorded with tenant instance', !!dead,
    deliveries.text.slice(0, 300));
  const beforeGlobal = received.global.length;
  const redrive = await req('POST',
    `/api/alerting/deliveries/${dead.id}/redrive`, { token: admin, body: {} });
  check('redrive delivers to tenant A, global untouched',
    redrive.status === 200 && received.global.length === beforeGlobal,
    `${redrive.status} ${redrive.text.slice(0, 200)}`);

  // Removing the override returns the tenant to global config.
  const del = await req('DELETE', '/api/alerting/delivery-config/tenant-b',
    { token: admin });
  check('DELETE override -> source global, webhook configured again',
    del.status === 200 && del.json.source === 'global' &&
    del.json.channels.webhook.configured === true, del.text.slice(0, 300));
  const list = await req('GET', '/api/alerting/delivery-config',
    { token: admin });
  check('list shows per-instance sources',
    list.json?.instances?.find((i) => i.instanceId === 'tenant-a')?.source === 'tenant' &&
    list.json?.instances?.find((i) => i.instanceId === 'tenant-b')?.source === 'global',
    list.text.slice(0, 300));
} finally {
  srv.kill('SIGTERM');
  await Promise.race([new Promise((r) => srv.on('exit', r)), sleep(3000)]);
  idpServer.close(); rcvServer.close();
}
console.log(`\nphase17-saml-delivery: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

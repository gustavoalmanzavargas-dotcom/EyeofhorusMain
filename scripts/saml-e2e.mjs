#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// SAML SP end-to-end test against a local mock identity provider.
// The mock signs real assertions (enveloped XML signature, RSA-SHA256,
// exclusive C14N via xml-crypto) with a throwaway self-signed cert, so
// the server's signature/issuer/audience/InResponseTo/replay checks run
// for real. Requires openssl on PATH for the test cert.
// Run: npm run build && node scripts/saml-e2e.mjs
import { spawn, execFileSync } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import zlib from 'zlib';
import { SignedXml } from 'xml-crypto';

const APP_PORT = 3431, IDP_PORT = 3432;
const BASE = `http://127.0.0.1:${APP_PORT}`;
const IDP_ENTITY = `http://127.0.0.1:${IDP_PORT}/idp`;
const SP_ENTITY = `${BASE}/api/auth/saml/metadata`;
const ACS = `${BASE}/api/auth/saml/callback`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-saml-'));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', path.join(tmp, 'idp-key.pem'), '-out', path.join(tmp, 'idp-cert.pem'),
  '-days', '2', '-subj', '/CN=mock-idp'], { stdio: 'ignore' });
const idpKey = fs.readFileSync(path.join(tmp, 'idp-key.pem'), 'utf8');
const idpCert = fs.readFileSync(path.join(tmp, 'idp-cert.pem'), 'utf8');
const certB64 = idpCert.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');

let profile = { email: 'operator@example.com', name: 'Ollie Operator', groups: [] };
let opts = { sign: true, issuer: IDP_ENTITY, audience: SP_ENTITY };

function assertionXml(inResponseTo) {
  const now = new Date();
  const iso = (d) => d.toISOString().replace(/\.\d+Z$/, 'Z');
  const id = `_${crypto.randomBytes(16).toString('hex')}`;
  const groups = profile.groups.map((g) => `<saml:AttributeValue>${g}</saml:AttributeValue>`).join('');
  return `<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${iso(now)}">` +
    `<saml:Issuer>${opts.issuer}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${profile.email}</saml:NameID>` +
    `<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
    `<saml:SubjectConfirmationData InResponseTo="${inResponseTo}" NotOnOrAfter="${iso(new Date(now.getTime() + 5 * 60_000))}" Recipient="${ACS}"/>` +
    `</saml:SubjectConfirmation></saml:Subject>` +
    `<saml:Conditions NotBefore="${iso(new Date(now.getTime() - 60_000))}" NotOnOrAfter="${iso(new Date(now.getTime() + 5 * 60_000))}">` +
    `<saml:AudienceRestriction><saml:Audience>${opts.audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${iso(now)}"><saml:AuthnContext>` +
    `<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>` +
    `</saml:AuthnContext></saml:AuthnStatement>` +
    `<saml:AttributeStatement>` +
    `<saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>${profile.email}</saml:AttributeValue></saml:Attribute>` +
    `<saml:Attribute Name="displayName"><saml:AttributeValue>${profile.name}</saml:AttributeValue></saml:Attribute>` +
    (groups ? `<saml:Attribute Name="groups">${groups}</saml:Attribute>` : '') +
    `</saml:AttributeStatement></saml:Assertion>`;
}

function samlResponse(inResponseTo) {
  const assertion = assertionXml(inResponseTo);
  let signed = assertion;
  if (opts.sign) {
    const sig = new SignedXml({
      privateKey: idpKey,
      publicCert: idpCert,
      signatureAlgorithm: 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      canonicalizationAlgorithm: 'http://www.w3.org/2001/10/xml-exc-c14n#',
    });
    sig.addReference({
      xpath: "//*[local-name(.)='Assertion']",
      transforms: [
        'http://www.w3.org/2000/09/xmldsig#enveloped-signature',
        'http://www.w3.org/2001/10/xml-exc-c14n#',
      ],
      digestAlgorithm: 'http://www.w3.org/2001/04/xmlenc#sha256',
    });
    sig.computeSignature(assertion, {
      location: { reference: "//*[local-name(.)='Issuer']", action: 'after' },
    });
    signed = sig.getSignedXml();
  }
  const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  const xml = `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ` +
    `ID="_${crypto.randomBytes(16).toString('hex')}" Version="2.0" IssueInstant="${now}" Destination="${ACS}" InResponseTo="${inResponseTo}">` +
    `<saml:Issuer>${opts.issuer}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    signed + `</samlp:Response>`;
  return Buffer.from(xml).toString('base64');
}

// Mock IdP: receives the redirect-binding AuthnRequest, answers by
// "POSTing" (here: returning) the signed response for the test to relay.
const idp = http.createServer((req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${IDP_PORT}`);
  if (url.pathname === '/sso') {
    const raw = zlib.inflateRawSync(Buffer.from(url.searchParams.get('SAMLRequest') || '', 'base64')).toString();
    const id = /ID="([^"]+)"/.exec(raw)?.[1] || '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ requestId: id, samlResponse: samlResponse(id), acs: ACS }));
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => idp.listen(IDP_PORT, '127.0.0.1', r));

function bootApp(extraEnv) {
  const env = {
    ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: crypto.randomBytes(32).toString('hex'),
    PUBLIC_BASE_URL: BASE, ...extraEnv,
  };
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
// SP-initiated flow: start -> IdP -> ACS POST.
async function samlFlow(acsBody) {
  const start = await fetch(`${BASE}/api/auth/saml/start`, { redirect: 'manual' });
  const idpUrl = start.headers.get('location') || '';
  let body = acsBody;
  if (!body) {
    const idpRes = await (await fetch(idpUrl)).json();
    body = idpRes.samlResponse;
  }
  const acs = await fetch(ACS, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ SAMLResponse: body }).toString(),
  });
  return { start, idpUrl, body, location: acs.headers.get('location') || '' };
}
async function exchange(location) {
  const code = decodeURIComponent(/sso_code=([^&]+)/.exec(location)?.[1] || '');
  const r = await fetch(`${BASE}/api/auth/saml/exchange`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code }),
  });
  return { status: r.status, session: await r.json().catch(() => ({})) };
}

let app = bootApp({
  SAML_ENTRY_POINT: `http://127.0.0.1:${IDP_PORT}/sso`,
  SAML_IDP_ENTITY_ID: IDP_ENTITY,
  SAML_IDP_CERT: certB64,
  SAML_PROVIDER_NAME: 'Mock SAML IdP',
  SAML_ALLOWED_DOMAINS: 'example.com',
  SAML_JIT_PROVISIONING: 'true',
  SAML_ADMIN_GROUPS: 'horus-admins',
});
try {
  check('app boots', await waitReady(), app.log().slice(-500));
  const status = await (await fetch(`${BASE}/api/auth/saml/status`)).json();
  check('status configured + provider name', status.configured === true && status.providerName === 'Mock SAML IdP', JSON.stringify(status));
  const meta = await (await fetch(`${BASE}/api/auth/saml/metadata`)).text();
  check('SP metadata carries entityID + ACS', meta.includes(SP_ENTITY) && meta.includes(ACS), meta.slice(0, 200));

  profile = { email: 'operator@example.com', name: 'Ollie Operator', groups: [] };
  let flow = await samlFlow();
  check('start redirects to IdP with AuthnRequest', flow.idpUrl.startsWith(`http://127.0.0.1:${IDP_PORT}/sso`) && flow.idpUrl.includes('SAMLRequest='));
  check('ACS redirects with one-time exchange code (no token in URL)',
    flow.location.includes('sso_code=') && !flow.location.includes('token='), flow.location);
  const { session } = await exchange(flow.location);
  check('exchange yields JIT operator session', session.user?.email === 'operator@example.com' &&
    session.user?.role === 'operator' && !!session.token, JSON.stringify(session));
  const me = await fetch(`${BASE}/api/auth/me`, { headers: { Authorization: `Bearer ${session.token}` } });
  check('session token works on /api/auth/me', me.ok);
  const replayExchange = await exchange(flow.location);
  check('exchange code replay refused', replayExchange.status === 401);
  const replayAssertion = await samlFlow(flow.body);
  check('assertion replay refused (InResponseTo consumed)', replayAssertion.location.includes('sso_error='), replayAssertion.location);

  profile = { email: 'boss@example.com', name: 'Bea Boss', groups: ['horus-admins'] };
  flow = await samlFlow();
  const boss = await exchange(flow.location);
  check('admin group maps to admin role', boss.session.user?.role === 'admin', JSON.stringify(boss.session));

  // Refusals
  profile = { email: 'outsider@evil.example', name: 'Eve', groups: [] };
  flow = await samlFlow();
  check('disallowed domain refused', flow.location.includes('sso_error='), flow.location);

  profile = { email: 'operator@example.com', name: 'Ollie', groups: [] };
  opts = { sign: false, issuer: IDP_ENTITY, audience: SP_ENTITY };
  flow = await samlFlow();
  check('unsigned assertion refused', flow.location.includes('sso_error='), flow.location);

  opts = { sign: true, issuer: 'https://evil.example/idp', audience: SP_ENTITY };
  flow = await samlFlow();
  check('wrong issuer refused', flow.location.includes('sso_error='), flow.location);

  opts = { sign: true, issuer: IDP_ENTITY, audience: 'https://other-sp.example' };
  flow = await samlFlow();
  check('wrong audience refused', flow.location.includes('sso_error='), flow.location);
  opts = { sign: true, issuer: IDP_ENTITY, audience: SP_ENTITY };

  // Tamper after signing: swap the email inside the signed assertion.
  const start = await fetch(`${BASE}/api/auth/saml/start`, { redirect: 'manual' });
  const idpRes = await (await fetch(start.headers.get('location'))).json();
  const tampered = Buffer.from(
    Buffer.from(idpRes.samlResponse, 'base64').toString().replaceAll('operator@example.com', 'admin@example.com'),
  ).toString('base64');
  const acs = await fetch(ACS, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ SAMLResponse: tampered }).toString(),
  });
  check('tampered assertion refused', (acs.headers.get('location') || '').includes('sso_error='), acs.headers.get('location') || '');

  // Unsolicited (IdP-initiated) response: valid signature, unknown request ID.
  const unsolicited = samlResponse('_never-issued');
  const acs2 = await fetch(ACS, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ SAMLResponse: unsolicited }).toString(),
  });
  check('unsolicited response refused', (acs2.headers.get('location') || '').includes('sso_error='), acs2.headers.get('location') || '');
} finally {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
}

app = bootApp({});
try {
  check('app boots without SAML', await waitReady());
  const status = await (await fetch(`${BASE}/api/auth/saml/status`)).json();
  check('status unconfigured', status.configured === false, JSON.stringify(status));
  const start = await fetch(`${BASE}/api/auth/saml/start`, { redirect: 'manual' });
  check('start 501 when unconfigured', start.status === 501);
  const login = await fetch(`${BASE}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@example.com', password: 'AdminPass123!' }),
  });
  check('password login still works', login.ok);
} finally {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
  idp.close();
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

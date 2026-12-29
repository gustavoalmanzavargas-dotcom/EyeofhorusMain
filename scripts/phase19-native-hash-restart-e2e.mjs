#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 19 E2E: (A) Rust batch hash (horus-scan `hash`) golden-equal to
// JS, driving FIM baseline/check, canary check, snapshot manifest and
// rollback verification with honest engine recording + JS fallback;
// (B) SAML Single Logout session binding survives a console restart
// (SessionIndex still sent); (C) federation nonce replay is rejected
// after a console restart (persisted replay cache).
// Run: native/build.sh linux-x64 && npm run build &&
//      node scripts/phase19-native-hash-restart-e2e.mjs
import { spawn, spawnSync, execFileSync } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import zlib from 'zlib';
import { fileURLToPath } from 'url';
import { SignedXml } from 'xml-crypto';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = process.env.EOH_NATIVE_SCAN ||
  path.join(repo, 'agent/native/linux-x64/horus-scan');
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
if (!fs.existsSync(bin)) {
  console.error(`FAIL native binary missing: ${bin} (run native/build.sh linux-x64)`);
  process.exit(1);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p19-'));

// --- A: native batch hash ---------------------------------------------
process.env.EOH_NATIVE_SCAN = bin;
const agent = await import(path.join(repo, 'agent/eyeofhorus-agent.mjs'));
const t = agent.__test;
const dataDir = path.join(work, 'data');
fs.mkdirSync(path.join(dataDir, 'sub'), { recursive: true });
const files = [];
for (let i = 0; i < 60; i++) {
  const f = path.join(dataDir, i % 3 ? `f${i}.bin` : `sub/f${i}.bin`);
  fs.writeFileSync(f, crypto.randomBytes(1024 + i * 977));
  files.push(f);
}
fs.writeFileSync(path.join(dataDir, 'empty'), '');
files.push(path.join(dataDir, 'empty'));
const missing = path.join(dataDir, 'gone.bin');
const batch = await t.nativeHashFiles([...files, missing, dataDir]);
let hashBad = 0;
for (const f of files)
  if (batch.get(f)?.sha256 !== await t.hashFile(f) || batch.get(f)?.error) hashBad++;
check(`native batch hash golden-equal (${files.length} files)`, hashBad === 0,
  `mismatches=${hashBad}`);
check('native batch hash reports missing + directory per-file',
  batch.get(missing)?.error === 'not found' &&
  batch.get(dataDir)?.error === 'is a directory',
  JSON.stringify([batch.get(missing), batch.get(dataDir)]));

// FIM native: baseline, modify, check.
const fimCfg = {
  stateDir: path.join(work, 'fim-state'), fimPaths: [dataDir, path.join(dataDir, 'sub')],
  fimIntervalSec: 300,
};
fs.mkdirSync(fimCfg.stateDir, { recursive: true });
const base = await t.fimBaseline(fimCfg);
check('FIM baseline native engine + all files',
  base.hashEngine === 'rust-sidecar' && base.baselined === files.length,
  JSON.stringify(base).slice(0, 200));
fs.appendFileSync(files[5], 'tampered');
const fim = await t.fimCheck(fimCfg, { report: false });
check('FIM check native, exactly the modified file',
  fim.hashEngine === 'rust-sidecar' && fim.events.length === 1 &&
  fim.events[0].type === 'Modified' && fim.events[0].path === files[5],
  JSON.stringify(fim.events).slice(0, 300));
check('FIM status records hash engine',
  t.fimStatus(fimCfg).hashEngine === 'rust-sidecar');

// FIM JS fallback (separate process, sidecar off): identical hashes.
const jsState = path.join(work, 'fim-state-js');
fs.mkdirSync(jsState, { recursive: true });
const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
  const agent = await import(${JSON.stringify(path.join(repo, 'agent/eyeofhorus-agent.mjs'))});
  const cfg = { stateDir: ${JSON.stringify(jsState)},
    fimPaths: [${JSON.stringify(dataDir)}, ${JSON.stringify(path.join(dataDir, 'sub'))}], fimIntervalSec: 300 };
  console.log(JSON.stringify(await agent.__test.fimBaseline(cfg)));
`], { encoding: 'utf8', env: { ...process.env, EOH_NATIVE_SCAN: 'off' } });
const jsBase = JSON.parse(child.stdout.trim().split('\n').pop());
const nativeEntries = JSON.parse(fs.readFileSync(
  path.join(fimCfg.stateDir, 'fim-baseline.json'), 'utf8')).entries;
const jsEntries = JSON.parse(fs.readFileSync(
  path.join(jsState, 'fim-baseline.json'), 'utf8')).entries;
check('FIM JS fallback engine recorded + hashes identical to native',
  jsBase.hashEngine === 'js' &&
  Object.keys(jsEntries).length === Object.keys(nativeEntries).length &&
  Object.entries(jsEntries).every(([f, e]) => nativeEntries[f]?.sha256 === e.sha256),
  JSON.stringify(jsBase).slice(0, 200));

// Canary native: deploy, intact, tamper one, triggered.
const canCfg = { stateDir: path.join(work, 'can-state') };
fs.mkdirSync(canCfg.stateDir, { recursive: true });
const canDir = path.join(work, 'canary-dir');
await t.canaryDeploy(canCfg, { dirs: [canDir] });
const intact = await t.canaryCheck(canCfg, false);
check('canary intact via native hash',
  intact.intact === true && intact.hashEngine === 'rust-sidecar',
  JSON.stringify(intact).slice(0, 200));
const canState = JSON.parse(fs.readFileSync(
  path.join(canCfg.stateDir, 'canaries.json'), 'utf8'));
fs.appendFileSync(canState.files[0].path, 'encrypted!');
const tripped = await t.canaryCheck(canCfg, false);
check('canary tamper detected via native hash',
  tripped.intact === false && tripped.triggered.length === 1 &&
  tripped.triggered[0].path === canState.files[0].path,
  JSON.stringify(tripped.triggered));

// Snapshot + rollback native: snapshot dataDir, corrupt + delete,
// rollback restores and verifies.
const snapCfg = { stateDir: path.join(work, 'snap-state') };
fs.mkdirSync(snapCfg.stateDir, { recursive: true });
const snap = await t.snapshotCreate(snapCfg, { paths: [dataDir] });
check('snapshot manifest native-hashed',
  snap.hashEngine === 'rust-sidecar' && snap.files === files.length &&
  snap.errors.length === 0, JSON.stringify(snap).slice(0, 200));
const manifest = JSON.parse(fs.readFileSync(path.join(
  snapCfg.stateDir, 'snapshots', snap.snapshotId, 'manifest.json'), 'utf8'));
check('snapshot manifest hashes match sources',
  manifest.files.every((e) =>
    e.sha256 === crypto.createHash('sha256')
      .update(fs.readFileSync(e.source)).digest('hex')));
fs.writeFileSync(files[7], 'ransomware-was-here');
fs.unlinkSync(files[8]);
const rb = await t.rollbackRestore(snapCfg, { snapshotId: snap.snapshotId });
check('rollback restores + verifies via native hash',
  rb.hashEngine === 'rust-sidecar' && rb.restored === files.length &&
  rb.quarantined === 1 && rb.errors.length === 0,
  JSON.stringify(rb).slice(0, 300));
check('rolled-back content is the original',
  manifest.files.every((e) =>
    crypto.createHash('sha256').update(fs.readFileSync(e.source)).digest('hex') === e.sha256));

// --- B/C: console restart state ----------------------------------------
const APP_PORT = 3521, IDP_PORT = 3522;
const BASE = `http://127.0.0.1:${APP_PORT}`;
const IDP_ENTITY = `http://127.0.0.1:${IDP_PORT}/idp`;
const SP_ENTITY = `${BASE}/api/auth/saml/metadata`;
const ACS = `${BASE}/api/auth/saml/callback`;
const EMAIL = 'operator@example.com';
const SESSION_INDEX = 'sess-19-xyz';
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p19-srv-'));
execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
  '-keyout', path.join(tmp, 'idp-key.pem'), '-out', path.join(tmp, 'idp-cert.pem'),
  '-days', '2', '-subj', '/CN=mock-idp'], { stdio: 'ignore' });
const idpKey = fs.readFileSync(path.join(tmp, 'idp-key.pem'), 'utf8');
const idpCert = fs.readFileSync(path.join(tmp, 'idp-cert.pem'), 'utf8');
const b64 = (pem) => pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');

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
    privateKey: idpKey, publicCert: idpCert,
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
  const response =
    `<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ` +
    `ID="_${crypto.randomBytes(16).toString('hex')}" Version="2.0" ` +
    `IssueInstant="${iso(now)}" Destination="${ACS}" InResponseTo="${inResponseTo}">` +
    `<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">${IDP_ENTITY}</saml:Issuer>` +
    `<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
    sig.getSignedXml() + `</samlp:Response>`;
  return Buffer.from(response).toString('base64');
}
const idpServer = http.createServer((req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${IDP_PORT}`);
  if (url.pathname === '/sso') {
    const raw = zlib.inflateRawSync(
      Buffer.from(url.searchParams.get('SAMLRequest') || '', 'base64')).toString();
    const id = /ID="([^"]+)"/.exec(raw)?.[1] || '';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ samlResponse: signedAssertion(id) }));
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => idpServer.listen(IDP_PORT, '127.0.0.1', r));

const FED_SECRET = 'federation-secret-phase19-0123456789';
const env = {
  ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
  SYSLOG_PORT: '5721', NEURAL_ENABLED: 'false',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase19-test-jwt-secret-0123456789abcdef', PUBLIC_BASE_URL: BASE,
  SAML_ENTRY_POINT: `http://127.0.0.1:${IDP_PORT}/sso`,
  SAML_IDP_ENTITY_ID: IDP_ENTITY, SAML_IDP_CERT: b64(idpCert),
  SAML_ALLOWED_DOMAINS: 'example.com', SAML_JIT_PROVISIONING: 'true',
  SAML_SLO_URL: `http://127.0.0.1:${IDP_PORT}/slo`,
  FEDERATION_CHILD_ID: 'child-19', FEDERATION_CHILD_SECRET: FED_SECRET,
};
let srv = null, srvLog = '';
async function startServer() {
  srv = spawn('node', ['dist/server.cjs'], { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { srvLog += d; });
  srv.stderr.on('data', (d) => { srvLog += d; });
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await sleep(500);
  }
  return false;
}
async function stopServer() {
  if (!srv) return;
  const done = new Promise((r) => srv.once('exit', r));
  srv.kill('SIGTERM');
  await Promise.race([done, sleep(10000).then(() => srv.kill('SIGKILL'))]);
  srv = null;
  await sleep(300);
}
const req = async (method, p, { token, body, headers = {} } = {}) => {
  const r = await fetch(BASE + p, {
    method, redirect: 'manual',
    headers: { 'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};
function federationHeaders(nonce, timestamp) {
  const key = crypto.createHash('sha256').update(FED_SECRET).digest('hex');
  const signature = crypto.createHmac('sha256', key)
    .update(`child-19.${timestamp}.${nonce}.GET./api/federation/summary`).digest('hex');
  return {
    'x-eoh-federation-child': 'child-19',
    'x-eoh-federation-timestamp': String(timestamp),
    'x-eoh-federation-nonce': nonce,
    'x-eoh-federation-signature': signature,
  };
}

try {
  check('app boots', await startServer(), srvLog.slice(-400));
  const status = (await req('GET', '/api/auth/saml/status')).json;
  check('SAML status: SLO + persisted bindings',
    status.singleLogout && status.sessionBindingsPersisted === true,
    JSON.stringify(status));

  // SAML login, then restart BEFORE logout.
  const start = await fetch(`${BASE}/api/auth/saml/start`, { redirect: 'manual' });
  const idpRes = await (await fetch(start.headers.get('location'))).json();
  const acs = await fetch(ACS, {
    method: 'POST', redirect: 'manual',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ SAMLResponse: idpRes.samlResponse }).toString(),
  });
  const code = decodeURIComponent(
    /sso_code=([^&]+)/.exec(acs.headers.get('location') || '')?.[1] || '');
  const ex = await req('POST', '/api/auth/saml/exchange', { body: { code } });
  const token = ex.json?.token;
  check('SAML login before restart', !!token, acs.headers.get('location') || '');

  // Federation summary with nonce N, replay refused pre-restart.
  const ts = Math.floor(Date.now() / 1000);
  const fed1 = await req('GET', '/api/federation/summary',
    { headers: federationHeaders('nonce-19-a', ts) });
  check('federation summary signed request accepted', fed1.status === 200,
    `${fed1.status} ${fed1.text.slice(0, 200)}`);
  const fedReplay = await req('GET', '/api/federation/summary',
    { headers: federationHeaders('nonce-19-a', ts) });
  check('federation nonce replay refused (same process)',
    fedReplay.status === 401, String(fedReplay.status));

  await stopServer();
  check('app reboots on same database', await startServer(), srvLog.slice(-400));

  const fedAfter = await req('GET', '/api/federation/summary',
    { headers: federationHeaders('nonce-19-a', ts) });
  check('federation nonce replay refused AFTER restart (persisted)',
    fedAfter.status === 401, `${fedAfter.status} ${fedAfter.text.slice(0, 200)}`);
  const fedFresh = await req('GET', '/api/federation/summary',
    { headers: federationHeaders('nonce-19-b', Math.floor(Date.now() / 1000)) });
  check('fresh federation nonce accepted after restart', fedFresh.status === 200,
    String(fedFresh.status));

  const slo = await req('POST', '/api/auth/saml/logout', { token, body: {} });
  const logoutUrl = slo.json?.logoutUrl || '';
  const xml = logoutUrl ? zlib.inflateRawSync(Buffer.from(
    new URL(logoutUrl).searchParams.get('SAMLRequest') || '', 'base64')).toString() : '';
  check('SP logout after restart still carries SessionIndex (persisted binding)',
    slo.status === 200 && xml.includes(EMAIL) && xml.includes(SESSION_INDEX),
    `${slo.status} ${xml.slice(0, 300)}`);
  const meAfter = await req('GET', '/api/auth/me', { token });
  check('local session revoked by post-restart logout', meAfter.status === 401);
} finally {
  await stopServer();
  idpServer.close();
}
console.log(`\nphase19: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

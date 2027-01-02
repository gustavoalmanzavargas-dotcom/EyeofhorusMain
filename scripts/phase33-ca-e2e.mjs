// Phase 33 own Certificate Authority E2E. Boots the built server
// with TLS paths + a fresh CA dir (exactly what the one-click
// installers configure) and proves: root + issuing CA auto-generated
// (P-384, keys 0600, dir 0700), console TLS cert issued by the CA
// with the right SANs and chain, HTTPS verifies against the root
// and fails without it, first-admin + login, CA management API
// (fingerprint, root download contains NO private key, issued list),
// Deploy Agent scripts embed root + pin, the shipped agent enrolls
// (chain + pinned root) and receives an mTLS client certificate,
// heartbeat accepts the mTLS cert and rejects no-cert / wrong-CA /
// revoked / expired certs, server-cert renewal applies live, device
// removal revokes, code-signing script is honest when tooling is
// absent, and a legacy self-signed cert is backed up + replaced.
// Run: npm run build && node scripts/phase33-ca-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import https from 'https'; import crypto from 'crypto';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-ca-'));
const caDir = path.join(tmp, 'ca');
const tlsDir = path.join(tmp, 'tls');
fs.mkdirSync(tlsDir, { recursive: true });
const certFile = path.join(tlsDir, 'cert.pem');
const keyFile = path.join(tlsDir, 'key.pem');
const PORT = 3595;

function req(method, p, { token, body, headers = {}, ca, cert, key } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const r = https.request({
      host: '127.0.0.1', port: PORT, path: p, method,
      ...(ca ? { ca } : {}), ...(cert ? { cert, key } : {}),
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...headers,
      },
      timeout: 10000,
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null; try { json = JSON.parse(text); } catch { /* pem/html */ }
        resolve({ status: res.statusCode, json, text, headers: res.headers });
      });
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('timeout')));
    if (payload) r.write(payload);
    r.end();
  });
}
async function boot(extraEnv, port = PORT) {
  const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(port),
    SYSLOG_PORT: String(5600 + (port % 100)),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, `db-${port}.sqlite`),
    JWT_SECRET: 'phase33-test-secret-0123456789abcdef',
    EYEOFHORUS_CA_DIR: caDir,
    EYEOFHORUS_TLS_CERT: certFile, EYEOFHORUS_TLS_KEY: keyFile,
    ...extraEnv };
  delete env.ADMIN_EMAIL; delete env.ADMIN_PASSWORD;
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(() => r(), 3000); }); };
async function waitUp(ca) {
  for (let i = 0; i < 80; i++) {
    try { if ((await req('GET', '/api/health', { ca })).status === 200) return true; }
    catch { /* booting */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

const { srv, log } = await boot({});
// Root appears during boot; wait for health with it as trust anchor.
let rootPem = '';
for (let i = 0; i < 80 && !rootPem; i++) {
  try { rootPem = fs.readFileSync(path.join(caDir, 'root-ca.pem'), 'utf8'); }
  catch { await new Promise((r) => setTimeout(r, 500)); }
}
check('root CA auto-generated on first boot', !!rootPem, log().slice(-400));
const up = await waitUp(rootPem);
check('https console healthy verifying against root CA', up, log().slice(-400));
check('boot log announces internal CA', /Internal CA ready/.test(log()), log().slice(-300));

// CA material: hierarchy, algorithms, permissions.
const root = new crypto.X509Certificate(rootPem);
const issuingPem = fs.readFileSync(path.join(caDir, 'issuing-ca.pem'), 'utf8');
const issuing = new crypto.X509Certificate(issuingPem);
const leafPem = fs.readFileSync(certFile, 'utf8');
const leaf = new crypto.X509Certificate(leafPem);
check('root is self-signed CA', root.issuer === root.subject && root.ca === true);
check('issuing signed by root', issuing.issuer === root.subject && issuing.verify(root.publicKey) && issuing.ca === true);
check('console leaf issued by issuing CA', leaf.issuer === issuing.subject && leaf.verify(issuing.publicKey));
check('console cert file carries leaf+intermediate chain',
  (leafPem.match(/BEGIN CERTIFICATE/g) || []).length === 2);
check('leaf SANs cover localhost + 127.0.0.1',
  /DNS:localhost/.test(leaf.subjectAltName || '') && /IP Address:127\.0\.0\.1/.test(leaf.subjectAltName || ''),
  leaf.subjectAltName);
check('root key is ECDSA P-384',
  crypto.createPrivateKey(fs.readFileSync(path.join(caDir, 'root-ca-key.pem')))
    .asymmetricKeyDetails?.namedCurve === 'secp384r1');
for (const f of ['root-ca-key.pem', 'issuing-ca-key.pem', 'codesign-key.pem', 'registry.json']) {
  check(`${f} mode 600`, (fs.statSync(path.join(caDir, f)).mode & 0o777) === 0o600,
    (fs.statSync(path.join(caDir, f)).mode & 0o777).toString(8));
}
check('CA dir mode 700', (fs.statSync(caDir).mode & 0o777) === 0o700);
const codesign = new crypto.X509Certificate(
  fs.readFileSync(path.join(caDir, 'codesign-cert.pem'), 'utf8'));
check('code-signing cert issued by issuing CA',
  codesign.issuer === issuing.subject && codesign.verify(issuing.publicKey));
// openssl chain verification (independent implementation).
if (spawnSync('which', ['openssl']).status === 0) {
  const v = spawnSync('openssl', ['verify', '-CAfile', path.join(caDir, 'root-ca.pem'),
    '-untrusted', path.join(caDir, 'issuing-ca.pem'), certFile], { encoding: 'utf8' });
  check('openssl verify chain root->issuing->leaf', /: OK/.test(v.stdout), v.stdout + v.stderr);
}
// Without the root, verification must fail (private CA).
const noCa = await new Promise((resolve) => {
  const r = https.get({ host: '127.0.0.1', port: PORT, path: '/api/health', timeout: 5000 },
    (res) => resolve(`status ${res.statusCode}`));
  r.on('error', (e) => resolve(e.code || e.message));
});
check('verification without root fails', /SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO|UNABLE_TO_GET_ISSUER/.test(noCa), noCa);

// First admin + login over CA-issued HTTPS.
const created = await req('POST', '/api/auth/setup',
  { ca: rootPem, body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
check('create first admin 201', created.status === 201 && !!created.json.token,
  `${created.status} ${created.text.slice(0, 200)}`);
const login = await req('POST', '/api/auth/login',
  { ca: rootPem, body: { email: 'boss@test.local', password: 'ZebraAdmin123!' } });
check('login works', login.status === 200 && !!login.json.token, String(login.status));
const token = login.json.token;

// CA management API.
const caInfo = await req('GET', '/api/ca', { ca: rootPem, token });
check('GET /api/ca 200 with root fingerprint',
  caInfo.status === 200 && caInfo.json.root.fingerprint256 === root.fingerprint256,
  `${caInfo.status}`);
check('CA API lists root/issuing/server/codesign certs',
  ['root', 'issuing', 'server', 'codesign'].every((t) =>
    caInfo.json.certificates.some((c) => c.type === t)));
check('CA API never returns private keys', !/PRIVATE KEY/.test(caInfo.text));
const rootDl = await req('GET', '/api/ca/root.pem', { ca: rootPem, token });
check('root download is public cert only',
  rootDl.status === 200 && rootDl.text.includes('BEGIN CERTIFICATE') &&
  !rootDl.text.includes('PRIVATE KEY') &&
  new crypto.X509Certificate(rootDl.text).fingerprint256 === root.fingerprint256);
const caNoAuth = await req('GET', '/api/ca', { ca: rootPem });
check('CA API requires operator session', caNoAuth.status === 401, String(caNoAuth.status));

// Deploy Agent scripts embed root + pin.
const rootPin = caInfo.json.root.pinSha256;
const agent = await req('POST', '/api/agents',
  { ca: rootPem, token, body: { name: 'ca-endpoint', os: 'Linux' } });
check('create agent returns root pin', agent.status === 201 && agent.json.tlsPin === rootPin,
  `${agent.status} ${agent.json?.tlsPin} vs ${rootPin}`);
const sh = await req('GET', '/api/agent-installer.sh',
  { ca: rootPem, headers: { 'x-agent-key': agent.json.key } });
check('installer.sh embeds root CA + pin + cacert + caCertFile',
  sh.status === 200 && sh.text.includes(rootPin) && sh.text.includes('root-ca.pem') &&
  sh.text.includes('--cacert') && sh.text.includes('caCertFile') &&
  sh.text.includes(rootPem.trim().split('\n')[1]), String(sh.status));
const ps1 = await req('GET', '/api/agent-installer.ps1',
  { ca: rootPem, headers: { 'x-agent-key': agent.json.key } });
check('installer.ps1 embeds root CA + chain callback',
  ps1.status === 200 && ps1.text.includes(rootPin) && ps1.text.includes('root-ca.pem') &&
  ps1.text.includes('ExtraStore'), String(ps1.status));

// Shipped agent enrolls with chain + pinned root, receives mTLS cert.
const agentCfg = path.join(tmp, 'agent-config.json');
const rootFile = path.join(tmp, 'root-ca.pem');
fs.writeFileSync(rootFile, rootPem);
const enroll = spawnSync('node', ['agent/eyeofhorus-agent.mjs', 'enroll',
  '--server', `https://127.0.0.1:${PORT}`, '--key', agent.json.key,
  '--tls-pin', rootPin, '--ca-cert', rootFile,
  '--config', agentCfg], { encoding: 'utf8', timeout: 60000 });
check('agent enrolls via CA chain + pinned root', enroll.status === 0,
  (enroll.stderr + enroll.stdout).slice(-400));
const savedCfg = JSON.parse(fs.readFileSync(agentCfg, 'utf8'));
check('agent received + stored mTLS client cert/key',
  !!savedCfg.clientCertPem && !!savedCfg.clientKeyPem && !!savedCfg.caCertPem);
const clientCert = new crypto.X509Certificate(savedCfg.clientCertPem);
check('client cert bound to agent id + issued by issuing CA',
  clientCert.subject.includes(`CN=${agent.json.id}`) &&
  clientCert.issuer === issuing.subject && clientCert.verify(issuing.publicKey),
  clientCert.subject);
const agents = await req('GET', '/api/agents', { ca: rootPem, token });
const record = (agents.json || []).find((a) => a.id === agent.json.id);
check('agent Active with certSerial recorded',
  !!record && record.status === 'Active' &&
  record.certSerial === clientCert.serialNumber.toLowerCase(),
  JSON.stringify(record && { status: record.status, certSerial: record.certSerial }));

// mTLS heartbeat matrix.
const hb = (opts) => req('POST', `/api/agents/${agent.json.id}/heartbeat`,
  { ca: rootPem, headers: { 'x-agent-key': savedCfg.key }, body: {}, ...opts });
const hbGood = await hb({ cert: savedCfg.clientChainPem, key: savedCfg.clientKeyPem });
check('heartbeat with mTLS cert accepted', hbGood.status === 200, String(hbGood.status));
const hbNone = await hb({});
check('heartbeat without client cert rejected (cert issued)',
  hbNone.status === 401 && /mTLS/.test(hbNone.json?.error || ''), String(hbNone.status));
// Wrong CA: self-signed cert from the legacy generator.
const wrongCert = path.join(tmp, 'wrong-cert.pem');
const wrongKey = path.join(tmp, 'wrong-key.pem');
spawnSync('node', ['installer/gen-self-signed-cert.cjs',
  '--cert', wrongCert, '--key', wrongKey, '--hostname', agent.json.id], { encoding: 'utf8' });
const hbWrong = await hb({
  cert: fs.readFileSync(wrongCert, 'utf8'), key: fs.readFileSync(wrongKey, 'utf8') });
check('heartbeat with wrong-CA cert rejected',
  hbWrong.status === 401 && /not issued by the Cyverax Horus Shield CA/.test(hbWrong.json?.error || ''),
  `${hbWrong.status} ${hbWrong.json?.error}`);
// Expired: openssl-issued cert signed by the real issuing CA with the
// registered serial + CN, but an expired validity window.
if (spawnSync('which', ['openssl']).status === 0) {
  const csr = path.join(tmp, 'expired.csr');
  const expKey = path.join(tmp, 'expired-key.pem');
  const expCert = path.join(tmp, 'expired-cert.pem');
  spawnSync('openssl', ['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-nodes', '-keyout', expKey, '-out', csr, '-subj', `/O=Cyverax Horus Shield/CN=${agent.json.id}`],
    { encoding: 'utf8' });
  // openssl ca (x509 -req has no date options on OpenSSL 3.0) with
  // the registered serial, signed by the real issuing CA, expired.
  const dbDir = path.join(tmp, 'ca-db');
  fs.mkdirSync(path.join(dbDir, 'newcerts'), { recursive: true });
  fs.writeFileSync(path.join(dbDir, 'index.txt'), '');
  fs.writeFileSync(path.join(dbDir, 'serial'),
    `${clientCert.serialNumber.toUpperCase()}\n`);
  const cnf = path.join(tmp, 'ca.cnf');
  fs.writeFileSync(cnf, `[ ca ]
default_ca = myca
[ myca ]
database = ${dbDir}/index.txt
serial = ${dbDir}/serial
new_certs_dir = ${dbDir}/newcerts
certificate = ${caDir}/issuing-ca.pem
private_key = ${caDir}/issuing-ca-key.pem
default_md = sha384
policy = pol
[ pol ]
commonName = supplied
organizationName = optional
`);
  const sign = spawnSync('openssl', ['ca', '-batch', '-config', cnf,
    '-in', csr, '-out', expCert, '-startdate', '20200101000000Z',
    '-enddate', '20210101000000Z'], { encoding: 'utf8' });
  check('expired test cert minted', sign.status === 0 && fs.existsSync(expCert),
    sign.stderr?.slice(-300));
  if (fs.existsSync(expCert)) {
    const hbExpired = await hb({
      cert: fs.readFileSync(expCert, 'utf8'), key: fs.readFileSync(expKey, 'utf8') });
    check('heartbeat with expired cert rejected',
      hbExpired.status === 401 && /expired/.test(hbExpired.json?.error || ''),
      `${hbExpired.status} ${hbExpired.json?.error}`);
  }
}
// Revoked via API.
const revoke = await req('POST',
  `/api/ca/certificates/${clientCert.serialNumber.toLowerCase()}/revoke`,
  { ca: rootPem, token, body: { reason: 'phase33 test' } });
check('revoke agent cert via API', revoke.status === 200, String(revoke.status));
const hbRevoked = await hb({ cert: savedCfg.clientChainPem, key: savedCfg.clientKeyPem });
check('heartbeat with revoked cert rejected',
  hbRevoked.status === 401 && /revoked/.test(hbRevoked.json?.error || ''),
  `${hbRevoked.status} ${hbRevoked.json?.error}`);

// Server cert renewal applies live.
const beforeFp = leaf.fingerprint256;
const renew = await req('POST', '/api/ca/server-cert/renew', { ca: rootPem, token, body: {} });
check('server cert renewal 200 with new fingerprint',
  renew.status === 200 && renew.json.fingerprint256 !== beforeFp,
  `${renew.status} ${renew.text.slice(0, 200)}`);
const healthAfter = await req('GET', '/api/health', { ca: rootPem });
check('HTTPS still verifies against root after renewal', healthAfter.status === 200);
const leaf2 = new crypto.X509Certificate(fs.readFileSync(certFile, 'utf8'));
check('renewed leaf on disk matches API fingerprint',
  leaf2.fingerprint256 === renew.json.fingerprint256);

// Code-signing script honesty.
const dummy = path.join(tmp, 'dummy.exe');
fs.writeFileSync(dummy, 'MZ not a real PE');
const signRun = spawnSync('node', ['scripts/sign-code.mjs', dummy],
  { encoding: 'utf8', env: { ...process.env, EYEOFHORUS_CA_DIR: caDir } });
check('sign-code honest (SIGNED only with real tooling, else UNSIGNED exit 3)',
  (signRun.status === 0 && /SIGNED/.test(signRun.stdout)) ||
  (signRun.status === 3 && /UNSIGNED/.test(signRun.stderr)),
  `status=${signRun.status} out=${signRun.stdout} err=${signRun.stderr}`);

// Device removal revokes certs.
const agent2 = await req('POST', '/api/agents',
  { ca: rootPem, token, body: { name: 'ca-endpoint-2', os: 'Linux' } });
const enroll2 = await req('POST', '/api/agents/enroll', {
  ca: rootPem, headers: { 'x-agent-key': agent2.json.key },
  body: { name: 'ca-endpoint-2', hostname: 'ca-endpoint-2', key: agent2.json.key,
    machineId: 'phase33-machine-2' },
});
check('second agent enroll returns mtls bundle',
  enroll2.status === 201 && !!enroll2.json.mtls?.certPem, String(enroll2.status));
const serial2 = enroll2.json.mtls.serial;
const remove = await req('POST', `/api/agents/${agent2.json.id}/uninstall?force=true`,
  { ca: rootPem, token, body: { force: true } });
check('force device removal 200', remove.status === 200, String(remove.status));
const registry = JSON.parse(fs.readFileSync(path.join(caDir, 'registry.json'), 'utf8'));
const rec2 = registry.certificates.find((c) => c.serial === serial2);
check('device removal revoked its client cert', !!rec2?.revokedAt, JSON.stringify(rec2));

await stop(srv);

// Legacy self-signed migration: pre-seed old-style cert, fresh CA dir.
{
  const legacyCa = path.join(tmp, 'ca-legacy');
  const legacyCert = path.join(tmp, 'legacy-cert.pem');
  const legacyKey = path.join(tmp, 'legacy-key.pem');
  spawnSync('node', ['installer/gen-self-signed-cert.cjs',
    '--cert', legacyCert, '--key', legacyKey, '--hostname', 'legacy-host'],
    { encoding: 'utf8' });
  const legacyFp = new crypto.X509Certificate(
    fs.readFileSync(legacyCert, 'utf8')).fingerprint256;
  const { srv: srv2, log: log2 } = await boot(
    { EYEOFHORUS_CA_DIR: legacyCa, EYEOFHORUS_TLS_CERT: legacyCert,
      EYEOFHORUS_TLS_KEY: legacyKey }, PORT + 1);
  let newRoot = '';
  for (let i = 0; i < 80 && !newRoot; i++) {
    try { newRoot = fs.readFileSync(path.join(legacyCa, 'root-ca.pem'), 'utf8'); }
    catch { await new Promise((r) => setTimeout(r, 500)); }
  }
  // health on PORT+1 verifying against the new root
  let up2 = false;
  for (let i = 0; i < 80 && !up2; i++) {
    try {
      up2 = await new Promise((resolve) => {
        const r = https.get({ host: '127.0.0.1', port: PORT + 1,
          path: '/api/health', ca: newRoot, timeout: 5000 },
          (res) => resolve(res.statusCode === 200));
        r.on('error', () => resolve(false));
      });
    } catch { /* booting */ }
    if (!up2) await new Promise((r) => setTimeout(r, 500));
  }
  check('legacy install boots on CA-issued cert', up2, log2().slice(-300));
  check('legacy self-signed cert backed up',
    fs.existsSync(`${legacyCert}.pre-ca`) &&
    new crypto.X509Certificate(fs.readFileSync(`${legacyCert}.pre-ca`, 'utf8'))
      .fingerprint256 === legacyFp);
  const migrated = new crypto.X509Certificate(fs.readFileSync(legacyCert, 'utf8'));
  check('migrated leaf issued by Cyverax Horus Shield Issuing CA',
    /CN=Cyverax Horus Shield Issuing CA/.test(migrated.issuer), migrated.issuer);
  await stop(srv2);
}

console.log(`\nphase33 own CA: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

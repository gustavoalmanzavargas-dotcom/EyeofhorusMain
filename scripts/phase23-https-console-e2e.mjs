// Phase 23 HTTPS console E2E (updated phase 33: own CA). Boots the
// built server with a legacy self-signed cert from
// installer/gen-self-signed-cert.cjs; the console generates its own
// CA, backs the self-signed cert up, and serves a CA-issued cert.
// Proves: HTTPS serves the
// UI + first-run setup (weak refused, create 201, second 409, login),
// same-origin LAN Origin is CORS-allowed, plain HTTP does not answer
// on the TLS port, CA verification without the cert fails, agent
// creation returns the cert pin, Deploy Agent scripts embed the pin,
// the shipped agent enrolls with the pin and is refused pre-send with
// a wrong pin, a half-configured TLS env fails closed, and plain HTTP
// still works with no TLS env. Localhost only.
// Run: npm run build && node scripts/phase23-https-console-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import https from 'https';
import crypto from 'crypto';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-https-'));
const certFile = path.join(tmp, 'cert.pem');
const keyFile = path.join(tmp, 'key.pem');
const gen = spawnSync('node', ['installer/gen-self-signed-cert.cjs',
  '--cert', certFile, '--key', keyFile, '--hostname', 'horus-test',
  '--ip', '192.168.1.50'], { encoding: 'utf8' });
check('cert generator exits 0', gen.status === 0, gen.stderr);
const pin = (gen.stdout.match(/^PIN_SHA256=(.+)$/m) || [])[1];
const fingerprint = (gen.stdout.match(/^FINGERPRINT_SHA256=(.+)$/m) || [])[1];
check('cert generator prints pin + fingerprint', !!pin && !!fingerprint, gen.stdout);
check('key file mode 600', (fs.statSync(keyFile).mode & 0o777) === 0o600,
  (fs.statSync(keyFile).mode & 0o777).toString(8));
const gen2 = spawnSync('node', ['installer/gen-self-signed-cert.cjs',
  '--cert', certFile, '--key', keyFile], { encoding: 'utf8' });
check('cert kept on re-run (persist across upgrade)',
  /^KEPT=1$/m.test(gen2.stdout) && gen2.stdout.includes(`PIN_SHA256=${pin}`), gen2.stdout);

const PORT = 3591;
let ca = fs.readFileSync(certFile); // replaced with root CA after boot (phase 33)
function req(method, p, { token, body, headers = {}, host } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const r = https.request({
      host: '127.0.0.1', port: PORT, path: p, method, ca,
      headers: {
        'Content-Type': 'application/json',
        ...(host ? { Host: host } : {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...headers,
      },
      timeout: 10000,
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => {
        let json = null; try { json = JSON.parse(text); } catch { /* html */ }
        resolve({ status: res.statusCode, json, text, headers: res.headers });
      });
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('timeout')));
    if (payload) r.write(payload);
    r.end();
  });
}

async function boot(extraEnv, port) {
  const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(port),
    SYSLOG_PORT: String(5600 + (port % 100)),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, `db-${port}.sqlite`),
    JWT_SECRET: 'phase23-https-e2e-secret-at-least-32-chars-long',
    EYEOFHORUS_CA_DIR: path.join(tmp, 'ca'),
    ...extraEnv };
  delete env.ADMIN_EMAIL; delete env.ADMIN_PASSWORD;
  if (!extraEnv.EYEOFHORUS_TLS_CERT) delete env.EYEOFHORUS_TLS_CERT;
  if (!extraEnv.EYEOFHORUS_TLS_KEY) delete env.EYEOFHORUS_TLS_KEY;
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };

{
  const { srv, log } = await boot(
    { EYEOFHORUS_TLS_CERT: certFile, EYEOFHORUS_TLS_KEY: keyFile }, PORT);
  // Phase 33: legacy self-signed cert is replaced by a CA-issued one;
  // trust anchor + pin are now the root CA.
  let rootPem = '';
  for (let i = 0; i < 80 && !rootPem; i++) {
    try { rootPem = fs.readFileSync(path.join(tmp, 'ca', 'root-ca.pem'), 'utf8'); }
    catch { await new Promise((r) => setTimeout(r, 500)); }
  }
  ca = rootPem;
  const rootCert = new crypto.X509Certificate(rootPem);
  const rootPin = crypto.createHash('sha256')
    .update(rootCert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  const rootFingerprint = rootCert.fingerprint256;
  let up = false;
  for (let i = 0; i < 80 && !up; i++) {
    try { up = (await req('GET', '/api/health')).status === 200; } catch { /* booting */ }
    if (!up) await new Promise((r) => setTimeout(r, 500));
  }
  check('https console healthy (root CA as trust anchor)', up, log().slice(-400));
  check('log announces https scheme', log().includes(`https://0.0.0.0:${PORT}`), log().slice(-400));

  // Plain HTTP must not be served on the TLS port.
  const httpStatus = await new Promise((resolve) => {
    const r = spawnSync('curl', ['-s', '-o', '/dev/null', '-w', '%{http_code}',
      '--max-time', '5', `http://127.0.0.1:${PORT}/api/health`], { encoding: 'utf8' });
    resolve((r.stdout || '').trim());
  });
  check('plain HTTP refused on TLS port', httpStatus !== '200', httpStatus);

  // Without the cert as CA / pin, verification fails (self-signed).
  const noCa = await new Promise((resolve) => {
    const r = https.get({ host: '127.0.0.1', port: PORT, path: '/api/health', timeout: 5000 },
      (res) => resolve(`status ${res.statusCode}`));
    r.on('error', (e) => resolve(e.code || e.message));
  });
  check('unpinned CA verification fails on private CA', /SELF_SIGNED|UNABLE_TO_VERIFY|DEPTH_ZERO|UNABLE_TO_GET_ISSUER/.test(noCa), noCa);

  const root = await req('GET', '/');
  check('GET / serves UI over https', root.status === 200 && /<html/i.test(root.text), String(root.status));

  // First-run setup from a LAN origin: Host + Origin both the LAN
  // address, exactly as a browser on the LAN sends them.
  const lanHost = `192.168.1.50:${PORT}`;
  const st = await req('GET', '/api/auth/setup-status',
    { host: lanHost, headers: { Origin: `https://${lanHost}` } });
  check('setup-status via LAN origin', st.status === 200 && st.json.setupRequired === true,
    JSON.stringify(st.json));
  check('same-origin LAN Origin CORS-allowed',
    st.headers['access-control-allow-origin'] === `https://${lanHost}`,
    JSON.stringify(st.headers['access-control-allow-origin']));
  const cross = await req('GET', '/api/auth/setup-status',
    { headers: { Origin: 'https://evil.example.com' } });
  check('cross-origin not CORS-allowed',
    !cross.headers['access-control-allow-origin'],
    JSON.stringify(cross.headers['access-control-allow-origin']));

  const weak = await req('POST', '/api/auth/setup',
    { host: lanHost, headers: { Origin: `https://${lanHost}` },
      body: { email: 'boss@test.local', password: 'weak', termsAccepted: true } });
  check('weak password refused 400', weak.status === 400, String(weak.status));
  const created = await req('POST', '/api/auth/setup',
    { host: lanHost, headers: { Origin: `https://${lanHost}` },
      body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
  check('create first admin 201 over https', created.status === 201 && !!created.json.token,
    `${created.status} ${created.text.slice(0, 200)}`);
  const again = await req('POST', '/api/auth/setup',
    { body: { email: 'second@test.local', password: 'YetiAdmin123!' } });
  check('second setup 409', again.status === 409, String(again.status));
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'boss@test.local', password: 'ZebraAdmin123!' } });
  check('login works over https', login.status === 200 && !!login.json.token, String(login.status));
  const token = login.json.token;

  // Agent creation returns the pin; deploy scripts embed it.
  const agent = await req('POST', '/api/agents',
    { token, body: { name: 'https-endpoint', os: 'Linux' } });
  check('create agent 201 with root tlsPin', agent.status === 201 && agent.json.tlsPin === rootPin,
    `${agent.status} ${JSON.stringify(agent.json?.tlsPin)} vs ${rootPin}`);
  check('create agent tlsFingerprint is root fingerprint',
    agent.json.tlsFingerprint === rootFingerprint, String(agent.json.tlsFingerprint));
  const sh = await req('GET', '/api/agent-installer.sh',
    { headers: { 'x-agent-key': agent.json.key } });
  check('installer.sh embeds root pin + cert + cacert',
    sh.status === 200 && sh.text.includes(rootPin) &&
    sh.text.includes('BEGIN CERTIFICATE') && sh.text.includes('--cacert'),
    String(sh.status));
  const ps1 = await req('GET', '/api/agent-installer.ps1',
    { headers: { 'x-agent-key': agent.json.key } });
  check('installer.ps1 embeds root pin + fingerprint callback',
    ps1.status === 200 && ps1.text.includes(rootPin) &&
    ps1.text.includes(rootFingerprint.replace(/:/g, '')) &&
    ps1.text.includes('ServerCertificateValidationCallback'), String(ps1.status));

  // Shipped agent: wrong pin refused before sending, right pin enrolls.
  const agentCfg = path.join(tmp, 'agent-config.json');
  const badPin = spawnSync('node', ['agent/eyeofhorus-agent.mjs', 'enroll',
    '--server', `https://127.0.0.1:${PORT}`, '--key', agent.json.key,
    '--tls-pin', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    '--config', agentCfg], { encoding: 'utf8', timeout: 60000 });
  check('agent wrong pin refused', badPin.status !== 0 &&
    /pin mismatch/.test(badPin.stderr + badPin.stdout), badPin.stderr.slice(-300));
  const agentsAfterBad = await req('GET', '/api/agents', { token });
  const badRecord = (agentsAfterBad.json || []).find((a) => a.id === agent.json.id);
  check('wrong-pin attempt never reached console (still never connected)',
    !!badRecord && !badRecord.lastSeen, JSON.stringify(badRecord?.status));

  const rootFile = path.join(tmp, 'root-ca.pem');
  fs.writeFileSync(rootFile, rootPem);
  const goodPin = spawnSync('node', ['agent/eyeofhorus-agent.mjs', 'enroll',
    '--server', `https://127.0.0.1:${PORT}`, '--key', agent.json.key,
    '--tls-pin', rootPin, '--ca-cert', rootFile, '--config', agentCfg],
    { encoding: 'utf8', timeout: 60000 });
  check('agent enrolls with root pin + CA chain', goodPin.status === 0,
    (goodPin.stderr + goodPin.stdout).slice(-300));
  const agents = await req('GET', '/api/agents', { token });
  const record = (agents.json || []).find((a) => a.id === agent.json.id);
  check('agent Active after pinned enroll',
    !!record && record.status === 'Active' && !!record.lastSeen,
    JSON.stringify(record && { status: record.status, lastSeen: record.lastSeen }));
  const savedCfg = JSON.parse(fs.readFileSync(agentCfg, 'utf8'));
  check('agent config persists root tlsPin + mTLS cert', savedCfg.tlsPin === rootPin && !!savedCfg.clientCertPem);

  await stop(srv);
}

// Half-configured TLS fails closed.
{
  const { srv, log } = await boot({ EYEOFHORUS_TLS_CERT: certFile }, PORT + 1);
  const code = await new Promise((r) => { srv.on('exit', r); setTimeout(() => r('timeout'), 20000); });
  check('only cert set: startup fails closed', code !== 0 && code !== 'timeout' &&
    /must be set together/.test(log()), `code=${code} log=${log().slice(-300)}`);
  if (code === 'timeout') await stop(srv);
}
{
  // Phase 33: a missing cert file at the configured TLS path is
  // issued from the internal CA at boot (the installers record the
  // paths before first boot; the console mints CA + cert itself).
  const missingCert = path.join(tmp, 'missing.pem');
  const { srv, log } = await boot(
    { EYEOFHORUS_TLS_CERT: missingCert, EYEOFHORUS_TLS_KEY: keyFile }, PORT + 2);
  let issued = false;
  for (let i = 0; i < 60 && !issued; i++) {
    issued = fs.existsSync(missingCert) &&
      /CN=Cyverax Horus Shield Issuing CA/.test(
        new crypto.X509Certificate(fs.readFileSync(missingCert, 'utf8')).issuer);
    if (!issued) await new Promise((r) => setTimeout(r, 500));
  }
  check('missing cert file: CA issues it at boot', issued, log().slice(-300));
  await stop(srv);
}

// Plain HTTP still works with no TLS env.
{
  const { srv } = await boot({}, PORT + 3);
  let up = false;
  for (let i = 0; i < 80 && !up; i++) {
    try { up = (await fetch(`http://127.0.0.1:${PORT + 3}/api/health`)).ok; } catch { /* booting */ }
    if (!up) await new Promise((r) => setTimeout(r, 500));
  }
  check('plain HTTP still works without TLS env', up);
  await stop(srv);
}

console.log(`\nphase23 https console: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

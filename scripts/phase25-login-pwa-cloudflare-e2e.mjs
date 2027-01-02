// Phase 25 E2E: username-or-email login + friendly errors, favicon /
// PWA / mobile shell assets, Cloudflare Tunnel forwarded-host/proto
// handling, Origin/CSRF guard, HSTS spoof resistance, and the syslog
// privileged-port fallback. Boots the built server on localhost
// with throwaway SQLite databases; the syslog fallback is proven by
// binding port 514 as the unprivileged `nobody` user (EACCES ->
// honest 5514 fallback).
// Run: npm run build && node scripts/phase25-login-pwa-cloudflare-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http'; import dgram from 'dgram';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p25-'));

function req(port, method, p, { token, body, headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : null;
    const r = http.request({
      host: '127.0.0.1', port, path: p, method,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(payload ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
        ...headers,
      },
      timeout: 15000,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        const text = buf.toString('utf8');
        let json = null; try { json = JSON.parse(text); } catch { /* html/binary */ }
        resolve({ status: res.statusCode, json, text, buf, headers: res.headers });
      });
    });
    r.on('error', reject);
    r.on('timeout', () => r.destroy(new Error('timeout')));
    if (payload) r.write(payload);
    r.end();
  });
}

async function boot(port, extraEnv = {}) {
  const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(port),
    SYSLOG_PORT: String(5600 + (port % 100)),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, `db-${port}.sqlite`),
    JWT_SECRET: 'phase25-test-secret-at-least-32-chars-long!!',
    RATE_LIMIT_LOGIN_FAIL_MAX: '100',
    ...extraEnv };
  delete env.ADMIN_EMAIL; delete env.ADMIN_PASSWORD;
  delete env.EYEOFHORUS_TLS_CERT; delete env.EYEOFHORUS_TLS_KEY;
  if (!extraEnv.CLOUDFLARE_TUNNEL) delete env.CLOUDFLARE_TUNNEL;
  if (!extraEnv.TRUST_PROXY) delete env.TRUST_PROXY;
  if (!extraEnv.PUBLIC_BASE_URL) delete env.PUBLIC_BASE_URL;
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
  let up = false;
  for (let i = 0; i < 80 && !up; i++) {
    try { up = (await req(port, 'GET', '/api/health')).status === 200; } catch { /* booting */ }
    if (!up) await new Promise((r) => setTimeout(r, 500));
  }
  if (!up) throw new Error(`server on ${port} did not boot: ${log.slice(-600)}`);
  return { srv, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };

// ---------- Boot A: direct LAN (no proxy trust) ----------
{
  const PORT = 3595;
  const { srv } = await boot(PORT);
  try {
    const setup = await req(PORT, 'POST', '/api/auth/setup',
      { body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
    check('setup first admin 201', setup.status === 201 && !!setup.json.token,
      `${setup.status} ${setup.text.slice(0, 160)}`);
    const admin = setup.json.token;

    const byEmail = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'boss@test.local', password: 'ZebraAdmin123!' } });
    check('login by email', byEmail.status === 200 && !!byEmail.json.token, String(byEmail.status));
    const byUser = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'boss', password: 'ZebraAdmin123!' } });
    check('login by username (email local part)', byUser.status === 200, String(byUser.status));
    const byUpper = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'BOSS', password: 'ZebraAdmin123!' } });
    check('login username case-insensitive', byUpper.status === 200, String(byUpper.status));
    const legacy = await req(PORT, 'POST', '/api/auth/login',
      { body: { email: 'Boss@Test.Local', password: 'ZebraAdmin123!' } });
    check('legacy email field, case-insensitive', legacy.status === 200, String(legacy.status));

    const wrongPass = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'boss', password: 'WrongPass123!' } });
    const wrongUser = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'nosuchuser', password: 'WrongPass123!' } });
    check('wrong password generic 401', wrongPass.status === 401 &&
      /username\/email/.test(wrongPass.json.error), JSON.stringify(wrongPass.json));
    check('unknown username identical generic 401 (no enumeration)',
      wrongUser.status === 401 && wrongUser.json.error === wrongPass.json.error,
      JSON.stringify(wrongUser.json));

    // Ambiguous username: same local part on two domains.
    const mk = (email, name) => req(PORT, 'POST', '/api/users',
      { token: admin, body: { email, password: 'Operator123!', name } });
    check('create boss@other.local', (await mk('boss@other.local', 'OtherBoss')).status === 201);
    check('create solo@test.local', (await mk('solo@test.local', 'Solo')).status === 201);
    const ambiguous = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'boss', password: 'ZebraAdmin123!' } });
    check('ambiguous username fails generically', ambiguous.status === 401 &&
      ambiguous.json.error === wrongPass.json.error, `${ambiguous.status} ${ambiguous.text.slice(0, 120)}`);
    check('full email still works when username ambiguous',
      (await req(PORT, 'POST', '/api/auth/login',
        { body: { identifier: 'boss@test.local', password: 'ZebraAdmin123!' } })).status === 200);
    check('unambiguous username works',
      (await req(PORT, 'POST', '/api/auth/login',
        { body: { identifier: 'solo', password: 'Operator123!' } })).status === 200);

    // Origin guard + CORS.
    const evil = await req(PORT, 'POST', '/api/auth/login', {
      headers: { Origin: 'https://evil.example.com' },
      body: { identifier: 'solo', password: 'Operator123!' } });
    check('cross-origin login POST refused 403', evil.status === 403, String(evil.status));
    const sameOrigin = await req(PORT, 'POST', '/api/auth/login', {
      headers: { Origin: `http://127.0.0.1:${PORT}` },
      body: { identifier: 'solo', password: 'Operator123!' } });
    check('same-origin login POST allowed + CORS reflected',
      sameOrigin.status === 200 &&
      sameOrigin.headers['access-control-allow-origin'] === `http://127.0.0.1:${PORT}`,
      `${sameOrigin.status} ${sameOrigin.headers['access-control-allow-origin']}`);
    const spoofed = await req(PORT, 'POST', '/api/auth/login', {
      headers: { Origin: 'https://horus.example.com',
        'X-Forwarded-Host': 'horus.example.com', 'X-Forwarded-Proto': 'https' },
      body: { identifier: 'solo', password: 'Operator123!' } });
    check('spoofed forwarded host ignored without trust (403)',
      spoofed.status === 403, String(spoofed.status));
    const hstsSpoof = await req(PORT, 'GET', '/',
      { headers: { 'X-Forwarded-Proto': 'https' } });
    check('spoofed forwarded proto does not pin HSTS',
      !hstsSpoof.headers['strict-transport-security'],
      String(hstsSpoof.headers['strict-transport-security']));

    // PWA / favicon / mobile shell.
    const root = await req(PORT, 'GET', '/');
    check('index links manifest + favicon + theme + apple-touch',
      root.status === 200 &&
      root.text.includes('rel="manifest"') &&
      root.text.includes('/favicon.svg') &&
      root.text.includes('theme-color') &&
      root.text.includes('apple-touch-icon') &&
      root.text.includes('viewport-fit=cover'),
      root.text.slice(0, 200));
    const manifest = await req(PORT, 'GET', '/manifest.webmanifest');
    check('manifest served as manifest+json, standalone, maskable icon',
      manifest.status === 200 &&
      /application\/manifest\+json/.test(manifest.headers['content-type'] || '') &&
      manifest.json.display === 'standalone' &&
      manifest.json.icons.some((i) => i.purpose === 'maskable' && i.sizes === '512x512') &&
      manifest.json.icons.some((i) => i.sizes === '192x192'),
      `${manifest.status} ${manifest.headers['content-type']}`);
    for (const [p, magic] of [
      ['/icons/icon-192.png', 'png'], ['/icons/icon-512.png', 'png'],
      ['/icons/maskable-512.png', 'png'], ['/icons/apple-touch-icon.png', 'png'],
      ['/icons/favicon-32.png', 'png'],
    ]) {
      const r = await req(PORT, 'GET', p);
      check(`${p} is a real PNG`, r.status === 200 &&
        r.buf.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47])),
        `${r.status} ${r.buf.length}`);
    }
    const favSvg = await req(PORT, 'GET', '/favicon.svg');
    check('favicon.svg served', favSvg.status === 200 && favSvg.text.includes('<svg'),
      String(favSvg.status));
    const favIco = await req(PORT, 'GET', '/favicon.ico');
    check('favicon.ico served', favIco.status === 200 &&
      favIco.buf[0] === 0 && favIco.buf[1] === 0 && favIco.buf[2] === 1,
      `${favIco.status} ${favIco.buf.length}`);
    const sw = await req(PORT, 'GET', '/sw.js');
    check('service worker served, never caches /api',
      sw.status === 200 && sw.text.includes("startsWith('/api/')") &&
      sw.headers['cache-control'] === 'no-cache',
      `${sw.status} ${sw.headers['cache-control']}`);

    // Friendly client errors are in the shipped bundle; raw browser
    // wording is not.
    const asset = (root.text.match(/\/assets\/[^"]+\.js/) || [])[0];
    const bundle = asset ? await req(PORT, 'GET', asset) : { text: '' };
    check('bundle carries friendly network error, never raw Failed to fetch',
      bundle.text.includes('Could not reach the Cyverax Horus Shield server') &&
      !bundle.text.includes('Failed to fetch'),
      asset || 'no asset found');

    // Syslog status is honest in config.
    const config = await req(PORT, 'GET', '/api/config', { token: admin });
    check('config reports syslog listener status',
      config.status === 200 && config.json.syslogStatus &&
      config.json.syslogStatus.udp === 'listening' &&
      config.json.syslogStatus.port === 5600 + (PORT % 100),
      JSON.stringify(config.json.syslogStatus));

    // Canonical-account lockout: guessing via the username locks
    // the email form too; other accounts are unaffected.
    let lastWrong = null;
    for (let i = 0; i < 5; i++) {
      lastWrong = await req(PORT, 'POST', '/api/auth/login',
        { body: { identifier: 'solo', password: 'WrongPass123!' } });
    }
    check('five username failures are 401', lastWrong.status === 401, String(lastWrong.status));
    const lockedEmail = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'solo@test.local', password: 'Operator123!' } });
    check('correct email login locked out after username guessing (canonical bucket)',
      lockedEmail.status === 429 && !!lockedEmail.headers['retry-after'],
      `${lockedEmail.status} ${lockedEmail.text.slice(0, 120)}`);
    const otherOk = await req(PORT, 'POST', '/api/auth/login',
      { body: { identifier: 'boss@test.local', password: 'ZebraAdmin123!' } });
    check('other account unaffected by pair lockout', otherOk.status === 200,
      String(otherOk.status));
  } finally { await stop(srv); }
}

// ---------- Boot B: Cloudflare Tunnel ----------
{
  const PORT = 3596;
  const { srv, log } = await boot(PORT, {
    CLOUDFLARE_TUNNEL: 'true',
    PUBLIC_BASE_URL: 'https://horus.example.com',
  });
  try {
    const tunnelHeaders = {
      Host: `localhost:${PORT}`,
      Origin: 'https://horus.example.com',
      'X-Forwarded-Host': 'horus.example.com',
      'X-Forwarded-Proto': 'https',
      'X-Forwarded-For': '203.0.113.9',
    };
    const setup = await req(PORT, 'POST', '/api/auth/setup', {
      headers: tunnelHeaders,
      body: { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true } });
    check('tunnel setup via public hostname (origin Host is localhost)',
      setup.status === 201 &&
      setup.headers['access-control-allow-origin'] === 'https://horus.example.com',
      `${setup.status} ${setup.text.slice(0, 160)}`);
    check('HSTS sent on trusted tunnel HTTPS',
      /max-age=/.test(setup.headers['strict-transport-security'] || ''),
      String(setup.headers['strict-transport-security']));
    const login = await req(PORT, 'POST', '/api/auth/login', {
      headers: tunnelHeaders,
      body: { identifier: 'boss', password: 'ZebraAdmin123!' } });
    check('tunnel username login via public hostname',
      login.status === 200 && !!login.json.token, String(login.status));
    const evil = await req(PORT, 'POST', '/api/auth/login', {
      headers: { ...tunnelHeaders, Origin: 'https://evil.example.com' },
      body: { identifier: 'boss', password: 'ZebraAdmin123!' } });
    check('foreign Origin still refused behind tunnel', evil.status === 403,
      String(evil.status));
    check('real client IP from X-Forwarded-For reaches request log',
      log().includes('203.0.113.9'), log().slice(-300));
  } finally { await stop(srv); }
}

// ---------- Syslog privileged-port fallback ----------
{
  // Copy the listener module alone (no imports beyond dgram/net) so
  // it can run as `nobody` outside the repo's permissions. Node 24
  // strips the erasable TypeScript types natively.
  const src = fs.readFileSync('server/siem/syslog.ts', 'utf8');
  const modFile = path.join(tmp, 'syslog.ts');
  fs.writeFileSync(modFile, src);
  fs.chmodSync(tmp, 0o777); fs.chmodSync(modFile, 0o644);
  const child = `
    import { startSyslog, syslogStatus } from ${JSON.stringify(modFile)};
    const messages = [];
    const status = await startSyslog(514, (line) => messages.push(line));
    console.log('STATUS ' + JSON.stringify(status));
    // TCP probe (some sandboxes block unprivileged UDP sends).
    const net = await import('net');
    await new Promise((resolve) => {
      const conn = net.connect(status.port, '127.0.0.1', () => {
        conn.end('<13>phase25 fallback probe\\n', () => resolve());
      });
      conn.on('error', () => resolve());
    });
    await new Promise((r) => setTimeout(r, 600));
    console.log('MESSAGES ' + JSON.stringify(messages));
    console.log('FINAL ' + JSON.stringify(syslogStatus()));
    process.exit(0);
  `;
  const childFile = path.join(tmp, 'syslog-child.mjs');
  fs.writeFileSync(childFile, child);
  fs.chmodSync(childFile, 0o644);
  const spawnOpts = { stdio: ['ignore', 'pipe', 'pipe'] };
  if (process.getuid && process.getuid() === 0) {
    spawnOpts.uid = 65534; spawnOpts.gid = 65534; // nobody
  }
  const out = await new Promise((resolve) => {
    const proc = spawn('node', [childFile], spawnOpts);
    let text = '';
    proc.stdout.on('data', (d) => { text += d; });
    proc.stderr.on('data', (d) => { text += d; });
    proc.on('exit', () => resolve(text));
    setTimeout(() => { proc.kill('SIGKILL'); resolve(text); }, 20000);
  });
  const statusLine = (out.match(/^STATUS (.+)$/m) || [])[1];
  const status = statusLine ? JSON.parse(statusLine) : null;
  check('syslog 514 as unprivileged user falls back honestly to 5514',
    !!status && status.fallback === true && status.requestedPort === 514 &&
    status.port === 5514 && status.udp === 'listening' &&
    /CAP_NET_BIND_SERVICE/.test(status.error || ''),
    out.slice(0, 400));
  check('fallback listener actually receives syslog',
    out.includes('phase25 fallback probe'), out.slice(0, 400));
}

console.log(`\nPhase 25: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

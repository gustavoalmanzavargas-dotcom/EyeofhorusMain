// Phase 42 update-server/sign-code/installer caps + blocklist expiry +
// login identifier cap E2E (v0.42.0).
// Run: npm ci && npm run build && node scripts/phase42-update-sign-caps-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';
import { createUpdateServer, readFileCappedSync } from '../update-server/server.mjs';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p42-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.42.0',
  JSON.parse(read('package.json')).version === '0.42.0');

// --- Static guards ---
for (const p of ['update-server/server.mjs', 'update-server/cli.mjs',
  'installer/gen-self-signed-cert.cjs',
  'installer/windows/scripts/console-get.js',
  'installer/windows/scripts/ensure-db.js',
  'installer/linux/install.sh', 'installer/linux/eyeofhorusctl.sh',
  'installer/macos/install.sh', 'installer/macos/eyeofhorusctl.sh'])
  check(`no unbounded readFileSync in ${p}`,
    !read(p).split('\n').filter((l) => !l.trim().startsWith('//'))
      .join('\n').includes('readFileSync'));
const sign = read('scripts/sign-code.mjs');
const sites = [...sign.matchAll(/spawnSync\(/g)].map((m) => m.index)
  .filter((i) => !sign.slice(Math.max(0, i - 30), i).includes('import'));
check('sign-code spawnSync sites found', sites.length >= 5, String(sites.length));
check('every sign-code spawnSync bounded (timeout+maxBuffer or SPAWN_OPTS)',
  sites.every((i) => {
    const block = sign.slice(i, sign.indexOf(');', i));
    return block.includes('SPAWN_OPTS') ||
      (block.includes('timeout') && block.includes('maxBuffer'));
  }));
check('sign-code PFX cleanup in finally',
  /finally \{\s*\n\s*fs\.rmSync\(pfx/.test(sign));

// --- Update-server capped reads + corrupt state ---
const blob = path.join(tmp, 'blob.bin');
fs.writeFileSync(blob, Buffer.alloc(1000, 65));
check('update readFileCappedSync exact', readFileCappedSync(blob, 1000).length === 1000);
let threw = false;
try { readFileCappedSync(blob, 999); } catch { threw = true; }
check('update readFileCappedSync over refused', threw);

const mkData = (name) => {
  const d = path.join(tmp, name); fs.mkdirSync(d, { recursive: true }); return d;
};
// Corrupt state: refuse to start, file preserved byte-for-byte.
{
  const d = mkData('corrupt');
  fs.writeFileSync(path.join(d, 'state.json'), '{torn-json');
  let err = '';
  try { createUpdateServer({ dataDir: d, adminToken: 't' }); }
  catch (e) { err = e.message; }
  check('corrupt state refuses start (no silent reset)',
    /refusing to start with empty state/.test(err), err);
  check('corrupt state file preserved',
    fs.readFileSync(path.join(d, 'state.json'), 'utf8') === '{torn-json');
}
// Invalid shape + oversize state also refuse.
{
  const d = mkData('shape');
  fs.writeFileSync(path.join(d, 'state.json'), JSON.stringify({ releases: 'nope' }));
  let err = '';
  try { createUpdateServer({ dataDir: d, adminToken: 't' }); }
  catch (e) { err = e.message; }
  check('invalid-shape state refuses start', /invalid shape/.test(err), err);
}
{
  const d = mkData('bigstate');
  fs.writeFileSync(path.join(d, 'state.json'),
    JSON.stringify({ audit: [{ detail: 'x'.repeat(17 * 1024 * 1024) }] }));
  let err = '';
  try { createUpdateServer({ dataDir: d, adminToken: 't' }); }
  catch (e) { err = e.message; }
  check('oversize state refuses start', /read cap/.test(err), err);
}
// Oversize signing key refuses.
{
  const d = mkData('bigkey');
  fs.writeFileSync(path.join(d, 'signing-private-key.pem'),
    'x'.repeat(2 * 1024 * 1024));
  let err = '';
  try { createUpdateServer({ dataDir: d, adminToken: 't' }); }
  catch (e) { err = e.message; }
  check('oversize signing key refuses', /read cap/.test(err), err);
}
// Valid state loads; artifact serves, then oversize artifact refused 500.
{
  const d = mkData('good');
  const srv = createUpdateServer({ dataDir: d, adminToken: 'admintok' });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const artifact = Buffer.from('// agent\n');
  const pub = await fetch(`${base}/admin/releases`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer admintok' },
    body: JSON.stringify({ version: '1.2.3', channel: 'stable',
      artifactBase64: artifact.toString('base64') }) });
  check('update publish ok', pub.status === 201, String(pub.status));
  const got = await fetch(`${base}/artifacts/stable/1.2.3/eyeofhorus-agent.mjs`);
  check('artifact serves intact', got.status === 200 &&
    (await got.text()) === '// agent\n');
  const artFile = fs.readdirSync(path.join(d, 'artifacts'))[0];
  fs.writeFileSync(path.join(d, 'artifacts', artFile),
    Buffer.alloc(33 * 1024 * 1024, 66));
  const big = await fetch(`${base}/artifacts/stable/1.2.3/eyeofhorus-agent.mjs`);
  check('oversize artifact refused 500 (not buffered/served)',
    big.status === 500, String(big.status));
  srv.closeAllConnections?.();
  await new Promise((r) => srv.close(r));
  // Restart on the persisted valid state loads fine.
  const srv2 = createUpdateServer({ dataDir: d, adminToken: 'admintok' });
  check('valid persisted state reloads',
    srv2.updateState().releases.length === 1);
}

// --- Installer cert: oversize pair regenerates, then kept ---
{
  const cert = path.join(tmp, 'cert.pem'), key = path.join(tmp, 'key.pem');
  fs.writeFileSync(cert, 'x'.repeat(2 * 1024 * 1024));
  fs.writeFileSync(key, 'y'.repeat(2 * 1024 * 1024));
  const gen = () => spawnSync('node',
    [path.join(repo, 'installer/gen-self-signed-cert.cjs'),
     '--cert', cert, '--key', key],
    { encoding: 'utf8', timeout: 60000, maxBuffer: 1024 * 1024 });
  const r1 = gen();
  check('oversize cert/key pair regenerates (KEPT=0)',
    r1.status === 0 && r1.stdout.includes('KEPT=0'), r1.stdout + r1.stderr);
  const r2 = gen();
  check('regenerated pair kept on rerun (KEPT=1)',
    r2.status === 0 && r2.stdout.includes('KEPT=1'), r2.stdout + r2.stderr);
}

// --- sign-code PFX cleanup on failure and success (fake tools) ---
{
  const bin = path.join(tmp, 'fakebin'); fs.mkdirSync(bin);
  const ca = path.join(tmp, 'ca'); fs.mkdirSync(ca);
  fs.writeFileSync(path.join(ca, 'codesign-cert.pem'), 'cert');
  fs.writeFileSync(path.join(ca, 'codesign-key.pem'), 'key');
  const record = path.join(tmp, 'pfx-path.txt');
  // Fake openssl: create the -out file, record its path.
  fs.writeFileSync(path.join(bin, 'openssl'),
    `#!/bin/sh\nout=""\nprev=""\nfor a in "$@"; do [ "$prev" = "-out" ] && out="$a"; prev="$a"; done\n` +
    `printf pfx > "$out"\nprintf %s "$out" > "${record}"\nexit 0\n`, { mode: 0o755 });
  const exe = path.join(tmp, 'app.exe'); fs.writeFileSync(exe, 'MZ');
  const runSign = (signtoolExit) => {
    fs.writeFileSync(path.join(bin, 'signtool'),
      `#!/bin/sh\nexit ${signtoolExit}\n`, { mode: 0o755 });
    return spawnSync('node', [path.join(repo, 'scripts/sign-code.mjs'), exe], {
      encoding: 'utf8', timeout: 60000, maxBuffer: 1024 * 1024,
      env: { ...process.env, EYEOFHORUS_CA_DIR: ca,
        PATH: `${bin}:${process.env.PATH}` } });
  };
  const bad = runSign(1);
  const pfx1 = fs.readFileSync(record, 'utf8');
  check('signtool failure exits 3 UNSIGNED',
    bad.status === 3 && /UNSIGNED/.test(bad.stderr), bad.stdout + bad.stderr);
  check('PFX removed after signtool failure', !fs.existsSync(pfx1), pfx1);
  const good = runSign(0);
  const pfx2 = fs.readFileSync(record, 'utf8');
  check('signtool success signs', good.status === 0 &&
    /SIGNED/.test(good.stdout), good.stdout + good.stderr);
  check('PFX removed after signtool success', !fs.existsSync(pfx2), pfx2);
}

// --- Unit child (tsx): blocklist expiry + identifier cap ---
const unitFile = path.join(repo, 'scripts', '.phase42-unit.tmp.ts');
fs.writeFileSync(unitFile, `
import { validateBlocklistExpiry, MAX_BLOCKLIST_TOKEN_DAYS } from '../server/blocklistFeed';
import { MAX_LOGIN_IDENTIFIER_LENGTH, identifierTooLong } from '../server/auth';
const out = (k, v) => console.log(k + '=' + v);
const now = Date.now();
out('expiry-max-days', MAX_BLOCKLIST_TOKEN_DAYS === 3650);
out('expiry-far-refused', 'error' in validateBlocklistExpiry('9999-01-01T00:00:00.000Z', now));
out('expiry-just-over-refused',
  'error' in validateBlocklistExpiry(new Date(now + 3651 * 864e5).toISOString(), now));
out('expiry-at-max-ok',
  !('error' in validateBlocklistExpiry(new Date(now + 3650 * 864e5).toISOString(), now)));
out('expiry-past-ok', !('error' in validateBlocklistExpiry('2020-01-01T00:00:00.000Z', now)));
out('expiry-invalid-refused', 'error' in validateBlocklistExpiry('not-a-date', now));
out('id-cap', MAX_LOGIN_IDENTIFIER_LENGTH === 254);
out('id-over', identifierTooLong('x'.repeat(255)));
out('id-at-cap-ok', !identifierTooLong('x'.repeat(254)));
out('id-normal-ok', !identifierTooLong('admin@test.local'));
out('id-nonstring', identifierTooLong(undefined));
`);
try {
  const unit = spawnSync('npx', ['tsx', unitFile],
    { cwd: repo, encoding: 'utf8', timeout: 120_000, maxBuffer: 4 * 1024 * 1024 });
  const lines = Object.fromEntries((unit.stdout || '').split('\n')
    .filter((l) => l.includes('=')).map((l) => l.split('=')));
  for (const k of ['expiry-max-days', 'expiry-far-refused',
    'expiry-just-over-refused', 'expiry-at-max-ok', 'expiry-past-ok',
    'expiry-invalid-refused', 'id-cap', 'id-over', 'id-at-cap-ok',
    'id-normal-ok', 'id-nonstring'])
    check(`unit ${k}`, lines[k] === 'true',
      (unit.stdout + unit.stderr).slice(-400));
} finally { fs.rmSync(unitFile, { force: true }); }

// --- Booted console ---
const PORT = 3696;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5696',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase42-test-secret-0123456789abcdef' };
const srv = spawn('node', ['dist/server.cjs'], { cwd: repo, env,
  stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; });
srv.stderr.on('data', (d) => { log += d; });
let healthy = false;
for (let i = 0; i < 60 && !healthy; i++) {
  try { healthy = (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok; }
  catch { /* booting */ }
  if (!healthy) await sleep(500);
}
check('booted console healthy', healthy, log.slice(-300));
const req = async (method, p, body, token) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`, {
    method, headers: { 'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, text, json };
};
// Oversize identifier: generic 401, no scan, console unharmed.
const bigId = await req('POST', '/api/auth/login',
  { identifier: 'x'.repeat(100_000), password: 'AdminPass123!' });
check('oversize login identifier generic 401', bigId.status === 401,
  `${bigId.status} ${bigId.text.slice(0, 150)}`);
const login = await req('POST', '/api/auth/login',
  { email: 'admin@test.local', password: 'AdminPass123!' });
check('normal email login still works', !!login.json?.token);
const userLogin = await req('POST', '/api/auth/login',
  { identifier: 'admin', password: 'AdminPass123!' });
check('username login still works', !!userLogin.json?.token);
const token = login.json?.token;
// Blocklist expiry ceiling.
const far = await req('POST', '/api/perimeter/blocklist/feeds',
  { name: 'far-fw', format: 'pfsense', expiresAt: '9999-01-01T00:00:00.000Z' }, token);
check('blocklist expiresAt year 9999 refused 400',
  far.status === 400 && /3650/.test(far.text),
  `${far.status} ${far.text.slice(0, 200)}`);
const okExp = new Date(Date.now() + 3649 * 864e5).toISOString();
const okFeed = await req('POST', '/api/perimeter/blocklist/feeds',
  { name: 'ok-fw', format: 'pfsense', expiresAt: okExp }, token);
check('blocklist expiresAt within 3650d accepted',
  okFeed.status === 201, `${okFeed.status} ${okFeed.text.slice(0, 200)}`);
const clamped = await req('POST', '/api/perimeter/blocklist/feeds',
  { name: 'clamp-fw', format: 'pfsense', expiresInDays: 99999 }, token);
check('blocklist expiresInDays clamped to 3650d',
  clamped.status === 201 &&
  Date.parse(clamped.json?.expiresAt) <= Date.now() + 3650 * 864e5 + 60_000,
  `${clamped.status} ${clamped.json?.expiresAt}`);
const past = await req('POST', '/api/perimeter/blocklist/feeds',
  { name: 'past-fw', format: 'pfsense', expiresAt: '2020-01-01T00:00:00.000Z' }, token);
check('blocklist past expiresAt still allowed (expired token)',
  past.status === 201, `${past.status} ${past.text.slice(0, 150)}`);
check('console healthy at end',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

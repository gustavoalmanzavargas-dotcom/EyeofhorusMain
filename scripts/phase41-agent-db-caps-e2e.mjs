// Phase 41 agent bounds + DB timeout parity + limit/password caps
// E2E (v0.41.0): every agent spawnSync timeout+maxBuffer, MySQL/SQLite
// timeout parity, negative-limit clamp, capped local-file reads,
// 1024-char password cap.
// Run: npm ci && npm run build && node scripts/phase41-agent-db-caps-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p41-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.41.0',
  JSON.parse(read('package.json')).version === '0.41.0');

// Every agent spawnSync call site bounded: scan each call's option
// block (up to the closing ');') for timeout + maxBuffer.
const agent = read('agent/eyeofhorus-agent.mjs');
const sites = [...agent.matchAll(/spawnSync\(/g)].map((m) => m.index)
  .filter((i) => !agent.slice(Math.max(0, i - 30), i).includes('import'));
check('agent spawnSync sites found', sites.length >= 12, String(sites.length));
check('every agent spawnSync has timeout + maxBuffer', sites.every((i) => {
  const block = agent.slice(i, agent.indexOf(');', i));
  return block.includes('timeout') && block.includes('maxBuffer');
}));
check('no unbounded readFileSync in agent', !agent.includes('readFileSync'));
const serverSrc = ['server.ts', ...fs.readdirSync(path.join(repo, 'server'))
  .filter((f) => f.endsWith('.ts')).map((f) => `server/${f}`),
  ...fs.readdirSync(path.join(repo, 'server/neural'))
    .filter((f) => f.endsWith('.ts')).map((f) => `server/neural/${f}`)];
check('no unbounded readFileSync in console source', serverSrc.every((p) =>
  !read(p).split('\n').filter((l) => !l.trim().startsWith('//'))
    .join('\n').includes('readFileSync')));
check('mysql session timeouts + sqlite busy_timeout wired',
  read('server/db/config.ts').includes('mysqlSessionTimeoutStatements') &&
  read('server/db/config.ts').includes('sqliteBusyTimeoutMs') &&
  read('server/db/index.ts').includes('afterCreate') &&
  read('server/db/index.ts').includes('busy_timeout'));
check('password cap wired', read('server/auth.ts').includes('MAX_PASSWORD_LENGTH = 1024'));

// --- Unit child (tsx) ---
const unitFile = path.join(repo, 'scripts', '.phase41-unit.tmp.ts');
fs.writeFileSync(unitFile, `
import fs from 'fs';
import { readFileCappedSync, clampLimit } from '../server/security';
import { mysqlSessionTimeoutStatements, sqliteBusyTimeoutMs, resolveDbConfig } from '../server/db/config';
import { initDb, closeDb, getDb } from '../server/db/index';
import { MAX_PASSWORD_LENGTH, passwordTooLong, validateSetupPassword } from '../server/auth';
const out = (k, v) => console.log(k + '=' + v);
const f = process.argv[2];
fs.writeFileSync(f, Buffer.alloc(1000, 65));
out('read-exact', readFileCappedSync(f, 1000).length === 1000);
let threw = false;
try { readFileCappedSync(f, 999); } catch { threw = true; }
out('read-over-refused', threw);
out('read-small', readFileCappedSync(f, 2000).length === 1000);
out('clamp-negative', clampLimit(-1, 200, 1000) === 1);
out('clamp-negative-str', clampLimit('-5', 200, 1000) === 1);
out('clamp-zero-default', clampLimit(0, 200, 1000) === 200);
out('clamp-nan-default', clampLimit('x', 200, 1000) === 200);
out('clamp-over', clampLimit(99999, 200, 1000) === 1000);
out('clamp-normal', clampLimit(50, 200, 1000) === 50);
const stmts = mysqlSessionTimeoutStatements();
out('mysql-lock-wait', stmts.some((s) => s.includes('innodb_lock_wait_timeout = 120')));
out('mysql-exec-time', stmts.some((s) => s.includes('max_execution_time = 120000')));
out('mysql-stmt-time', stmts.some((s) => s.includes('max_statement_time = 120')));
process.env.DB_QUERY_TIMEOUT_MS = '0'; process.env.DB_STATEMENT_TIMEOUT_MS = '0';
out('mysql-zero-disables', mysqlSessionTimeoutStatements().length === 0);
delete process.env.DB_QUERY_TIMEOUT_MS; delete process.env.DB_STATEMENT_TIMEOUT_MS;
process.env.DB_CONNECT_TIMEOUT_MS = '60000';
out('sqlite-busy-capped-5s', sqliteBusyTimeoutMs() === 5000);
process.env.DB_CONNECT_TIMEOUT_MS = '2000';
out('sqlite-busy-tunable', sqliteBusyTimeoutMs() === 2000);
delete process.env.DB_CONNECT_TIMEOUT_MS;
process.env.DATABASE_URL = 'mysql://u:p@127.0.0.1:3306/eyeofhorus';
const my = resolveDbConfig();
out('mysql-connect-timeout', my.connection.connectTimeout === 10000);
out('mysql-keepalive', my.connection.enableKeepAlive === true);
delete process.env.DATABASE_URL;
out('pw-cap', MAX_PASSWORD_LENGTH === 1024 && passwordTooLong('x'.repeat(1025)) &&
  !passwordTooLong('x'.repeat(1024)));
out('pw-setup-over', /at most 1024/.test(validateSetupPassword('a@b.co', 'Aa1!' + 'x'.repeat(2000), 12) || ''));
out('pw-setup-ok', validateSetupPassword('admin@example.com', 'Str0ng!Passw0rd', 12) === null);
process.env.DB_CLIENT = 'better-sqlite3';
process.env.DB_FILENAME = process.argv[3];
await initDb();
const pragma = await getDb().raw('PRAGMA busy_timeout');
const val = Number(Object.values(pragma[0])[0]);
out('sqlite-pragma-live', val === 5000);
await closeDb();
`);
try {
  const unit = spawnSync('npx', ['tsx', unitFile,
    path.join(tmp, 'blob.bin'), path.join(tmp, 'unit.sqlite')],
    { cwd: repo, encoding: 'utf8', timeout: 120_000 });
  const lines = Object.fromEntries((unit.stdout || '').split('\n')
    .filter((l) => l.includes('=')).map((l) => l.split('=')));
  for (const k of ['read-exact', 'read-over-refused', 'read-small',
    'clamp-negative', 'clamp-negative-str', 'clamp-zero-default',
    'clamp-nan-default', 'clamp-over', 'clamp-normal', 'mysql-lock-wait',
    'mysql-exec-time', 'mysql-stmt-time', 'mysql-zero-disables',
    'sqlite-busy-capped-5s', 'sqlite-busy-tunable', 'mysql-connect-timeout',
    'mysql-keepalive', 'pw-cap', 'pw-setup-over', 'pw-setup-ok',
    'sqlite-pragma-live'])
    check(`unit ${k}`, lines[k] === 'true',
      (unit.stdout + unit.stderr).slice(-400));
} finally { fs.rmSync(unitFile, { force: true }); }

// --- Booted console ---
const PORT = 3695;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5695',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'p41-test-secret-at-least-32-chars-long!!' };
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
// Oversize login password: generic 401, console unharmed.
const bigLogin = await req('POST', '/api/auth/login',
  { email: 'admin@test.local', password: 'x'.repeat(100_000) });
check('oversize login password generic 401', bigLogin.status === 401,
  `${bigLogin.status} ${bigLogin.text.slice(0, 150)}`);
const login = await req('POST', '/api/auth/login',
  { email: 'admin@test.local', password: 'AdminPass123!' });
check('normal login still works', !!login.json?.token);
const token = login.json?.token;
// Oversize new passwords: honest 400 on change + user create.
const bigChange = await req('POST', '/api/auth/change-password',
  { currentPassword: 'AdminPass123!', newPassword: 'Aa1!' + 'x'.repeat(2000) }, token);
check('oversize change-password 400', bigChange.status === 400 &&
  /at most 1024/.test(bigChange.text), `${bigChange.status} ${bigChange.text.slice(0, 150)}`);
const bigUser = await req('POST', '/api/users',
  { email: 'big@test.local', password: 'Aa1!' + 'x'.repeat(2000) }, token);
check('oversize user-create password 400', bigUser.status === 400 &&
  /at most 1024/.test(bigUser.text), `${bigUser.status} ${bigUser.text.slice(0, 150)}`);
// Negative limit no longer bypasses the cap.
const items = Array.from({ length: 5 }, (_, i) => ({
  title: `p41 item ${i}`, rule: `p41 item ${i}`,
  message: 'routine login ok', level: 2, host: `ws-${i}` }));
const batch = await req('POST', '/api/neural/triage/batch', { items }, token);
check('triage batch creates actions', batch.status === 200, batch.text.slice(0, 200));
const neg = await req('GET', '/api/neural/actions?limit=-1', null, token);
check('negative limit clamped to 1', neg.json?.total >= 5 &&
  neg.json?.actions?.length === 1,
  `total=${neg.json?.total} returned=${neg.json?.actions?.length}`);
const over = await req('GET', '/api/neural/actions?limit=99999', null, token);
check('over limit clamped to cap, all returned under cap',
  over.json?.actions?.length === over.json?.total);
// Agent bundle streams intact with Content-Length.
const bundle = await fetch(`http://127.0.0.1:${PORT}/api/agent-bundle/eyeofhorus-agent.mjs`,
  { headers: { Authorization: `Bearer ${token}` } });
const bundleText = await bundle.text();
check('agent bundle streams intact', bundle.status === 200 &&
  bundleText.includes('AGENT_VERSION') &&
  Number(bundle.headers.get('content-length')) === Buffer.byteLength(bundleText),
  `${bundle.status} len=${bundleText.length}`);
check('console healthy at end',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

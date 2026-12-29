// Phase 38 outbound response-body caps E2E (v0.38.0).
// Run: npm ci && npm run build && node scripts/phase38-outbound-body-caps-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import http from 'http'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p38-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.39.0',
  JSON.parse(read('package.json')).version === '0.39.0');
// No unbounded body readers left on outbound paths (comments excluded
// by requiring a receiver name that is a fetch Response variable).
for (const f of ['server/oidc.ts', 'server/platform.ts', 'server/threatFeed.ts',
  'server/siem/scaleDepth.ts', 'agent/eyeofhorus-agent.mjs']) {
  const src = read(f).split('\n').filter((l) => !l.trim().startsWith('//')).join('\n');
  check(`${f} no res.json()/res.text()/arrayBuffer() buffering`,
    !/\b(?:res|r|getRes|dl)\.(?:json|text|arrayBuffer)\(\)/.test(src));
}
check('security exports capped readers',
  /export async function readBytesCapped/.test(read('server/security.ts')) &&
  /export async function readJsonCapped/.test(read('server/security.ts')));
check('agent caps console/feed/manifest bodies',
  read('agent/eyeofhorus-agent.mjs').includes('readTextCapped(res, AGENT_API_MAX_BYTES)') &&
  read('agent/eyeofhorus-agent.mjs').includes('readTextCapped(res, 512 * 1024)'));
check('zip writer drops traversal segments',
  read('server/zip.ts').includes("s !== '..'"));

// Mock upstream: chunked (no Content-Length) oversize JSON for both the
// federation child summary and the OIDC discovery document.
const big = '{"summary":{"pad":"' + 'x'.repeat(1_500_000) + '"}}';
const mock = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'application/json' }); // chunked
  res.write(big.slice(0, 700_000));
  res.end(big.slice(700_000));
});
await new Promise((r) => mock.listen(3682, '127.0.0.1', r));

const PORT = 3681;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5681',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase38-test-secret-0123456789abcdef',
  OIDC_ISSUER: 'http://127.0.0.1:3682', OIDC_CLIENT_ID: 'p38',
  OIDC_CLIENT_SECRET: 'p38-secret',
  OIDC_REDIRECT_URI: `http://127.0.0.1:${PORT}/api/auth/oidc/callback` };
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
const login = await (await fetch(`http://127.0.0.1:${PORT}/api/auth/login`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: 'admin@test.local', password: 'AdminPass123!' }),
})).json();
check('admin login', !!login.token);
const H = { Authorization: `Bearer ${login.token}`, 'Content-Type': 'application/json' };
const req = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`,
    { method, headers: H, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, text, json };
};

// Federation child streaming 1.5 MB chunked summary: refused by cap,
// recorded degraded, console unharmed.
const child = await req('POST', '/api/federation/children', {
  name: 'p38-child', childId: 'p38-child',
  secret: 'phase38-federation-secret-0123456789',
  baseUrl: 'http://127.0.0.1:3682', allowInsecureHttp: true });
check('oversize federation summary not accepted',
  child.status === 201 && child.json.poll && child.json.poll.accepted === false,
  child.text.slice(0, 300));
check('console healthy after oversize federation body',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

// OIDC discovery streaming oversize: start fails cleanly, no hang/OOM.
const start = await fetch(`http://127.0.0.1:${PORT}/api/auth/oidc/start`,
  { redirect: 'manual', signal: AbortSignal.timeout(15000) });
const startText = await start.text();
check('oversize OIDC discovery refused cleanly',
  start.status >= 300 && !startText.includes('x'.repeat(1000)),
  `${start.status} ${startText.slice(0, 200)}`);
check('console healthy after oversize OIDC body',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
mock.close();
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

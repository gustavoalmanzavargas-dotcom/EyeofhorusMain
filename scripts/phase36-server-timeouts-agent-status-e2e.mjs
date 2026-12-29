// Phase 36 server-timeouts + agent status-UI guard E2E (v0.36.0).
// Run: npm ci && npm run build && node scripts/phase36-server-timeouts-agent-status-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import net from 'net'; import http from 'http';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p36-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

// Static: tray clients + installer defaults + update-server bounds.
for (const f of ['agent/packaging/eyeofhorus-tray.py',
  'agent/packaging/eyeofhorus-tray.ps1',
  'agent/packaging/eyeofhorus-menubar.js'])
  check(`${f} sends X-Eyeofhorus-Status`, read(f).includes('X-Eyeofhorus-Status'));
for (const f of ['installer/linux/build.sh', 'installer/windows/build.sh'])
  check(`${f} VERSION defaults from package.json`,
    read(f).includes("require('$REPO_ROOT/package.json').version") &&
    !read(f).includes('VERSION:-0.27.0'));
check('package.json version is semver (phase 37: not hardcoded)',
  /^\d+\.\d+\.\d+$/.test(JSON.parse(read('package.json')).version));
{
  const { createUpdateServer } = await import(
    path.join(repo, 'update-server/server.mjs')).catch(() => ({}));
  if (createUpdateServer) {
    const s = createUpdateServer({ dataDir: path.join(tmp, 'update-data') });
    check('update-server timeouts/caps set',
      s.headersTimeout === 30000 && s.requestTimeout === 120000 &&
      s.maxHeadersCount === 100 && s.maxConnections === 256,
      `${s.headersTimeout}/${s.requestTimeout}/${s.maxHeadersCount}/${s.maxConnections}`);
  } else check('update-server importable', false);
}

// Booted console with short timeouts.
const PORT = 3661, SYSLOG = 5661;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: String(SYSLOG), SYSLOG_TCP_IDLE_MS: '800',
  HTTP_HEADERS_TIMEOUT_MS: '1500', HTTP_REQUEST_TIMEOUT_MS: '4000',
  HTTP_MAX_HEADERS: '10',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase36-test-secret-phase36-test-secret-0123456789' };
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
check('booted console healthy under timeouts', healthy, log.slice(-300));

const rawExchange = (payload, waitMs) => new Promise((resolve) => {
  const c = net.connect(PORT, '127.0.0.1', () => c.write(payload));
  let data = ''; const t0 = Date.now();
  c.on('data', (d) => { data += d; });
  c.on('error', () => {});
  c.on('close', () => resolve({ data, ms: Date.now() - t0, closed: true }));
  setTimeout(() => { c.destroy(); resolve({ data, ms: Date.now() - t0, closed: false }); }, waitMs);
});
// Slowloris: partial headers dripped, never completed.
{
  const r = await rawExchange('GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Drip: ', 6000);
  check('slowloris header drip cut by headersTimeout',
    r.closed && r.ms < 5000, `closed=${r.closed} ms=${r.ms} data=${r.data.slice(0, 80)}`);
}
// Oversized header count refused.
{
  const many = Array.from({ length: 30 }, (_, i) => `X-H${i}: v`).join('\r\n');
  const r = await rawExchange(
    `GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n${many}\r\nConnection: close\r\n\r\n`, 4000);
  check('oversized header count refused (431/400)',
    /HTTP\/1\.1 (431|400)/.test(r.data), r.data.slice(0, 120));
}
// Normal traffic still works after abuse.
check('health still ok after slowloris/header abuse',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

// Syslog TCP: idle disconnect + newline-free flood disconnect.
const syslogExchange = (send, waitMs) => new Promise((resolve) => {
  const c = net.connect(SYSLOG, '127.0.0.1', () => { if (send) c.write(send); });
  const t0 = Date.now(); c.on('error', () => {});
  c.on('close', () => resolve({ ms: Date.now() - t0, closed: true }));
  setTimeout(() => { c.destroy(); resolve({ ms: Date.now() - t0, closed: false }); }, waitMs);
});
{
  const r = await syslogExchange(null, 4000);
  check('syslog TCP idle connection disconnected', r.closed && r.ms < 3500,
    `closed=${r.closed} ms=${r.ms}`);
  const r2 = await syslogExchange('A'.repeat(200000), 4000);
  check('syslog newline-free flood disconnected', r2.closed,
    `closed=${r2.closed} ms=${r2.ms}`);
}
srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });

// Live agent status UI guard.
const consoleServer = http.createServer((req, res) => {
  req.on('data', () => {}); req.on('end', () => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(req.url === '/api/agents/enroll'
      ? { agentId: 'p36-agent' } : { commands: [] }));
  });
});
await new Promise((r) => consoleServer.listen(0, '127.0.0.1', r));
const statusPort = 18936;
const cfgPath = path.join(tmp, 'config.json');
fs.writeFileSync(cfgPath, JSON.stringify({
  server: `http://127.0.0.1:${consoleServer.address().port}`,
  key: 'eoh_reg_test', stateDir: path.join(tmp, 'state'), statusPort,
  watchdog: false, heartbeatSec: 5, scanPaths: [tmp], fimPaths: [],
  signatureIntervalHours: 9999, scanIntervalHours: 9999 }));
const agent = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
  { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, EOH_WATCHDOG: 'off' } });
let agentLog = ''; agent.stdout.on('data', (d) => { agentLog += d; });
agent.stderr.on('data', (d) => { agentLog += d; });
const reqStatus = (opts) => new Promise((resolve) => {
  const r = http.request({ host: '127.0.0.1', port: statusPort, ...opts },
    (res) => { let b = ''; res.on('data', (d) => { b += d; });
      res.on('end', () => resolve({ status: res.statusCode, body: b, headers: res.headers })); });
  r.on('error', () => resolve({ status: 0, body: '', headers: {} }));
  r.end();
});
let up = false;
for (let i = 0; i < 40 && !up; i++) {
  up = (await reqStatus({ path: '/api/status' })).status === 200;
  if (!up) await sleep(500);
}
check('agent status UI up, loopback GET ok', up, agentLog.slice(-300));
check('foreign Host (DNS rebinding) refused 403',
  (await reqStatus({ path: '/api/status',
    headers: { Host: 'evil.example.com' } })).status === 403);
check('cross-origin Origin refused 403',
  (await reqStatus({ path: '/api/status',
    headers: { Origin: 'https://evil.example.com' } })).status === 403);
check('scan without custom header refused 403 (CSRF)',
  (await reqStatus({ path: '/api/scan', method: 'POST' })).status === 403);
check('scan with custom header accepted 202',
  (await reqStatus({ path: '/api/scan', method: 'POST',
    headers: { 'X-Eyeofhorus-Status': '1' } })).status === 202);
{
  const page = await reqStatus({ path: '/' });
  check('status page 200 with CSP + nosniff + scan header in fetch',
    page.status === 200 && !!page.headers['content-security-policy'] &&
    page.headers['x-content-type-options'] === 'nosniff' &&
    page.body.includes('X-Eyeofhorus-Status'));
}
agent.kill('SIGKILL');
consoleServer.close();
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

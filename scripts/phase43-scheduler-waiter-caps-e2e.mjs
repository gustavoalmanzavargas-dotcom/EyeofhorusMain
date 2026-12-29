// Phase 43 scheduler overlap guards + agent waiter leak/caps + update CLI
// body caps + pentest HEAD body cancel E2E (v0.43.0).
// Run: npm ci && npm run build && node scripts/phase43-scheduler-waiter-caps-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import http from 'http'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p43-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.43.0',
  JSON.parse(read('package.json')).version === '0.43.0');

// --- Static guards: all four schedulers behind the guard, timers skip ---
for (const [file, guard, timerCall] of [
  ['server/platform.ts', 'dunningGuard', "runDunning('system', { skipIfBusy: true })"],
  ['server/integrations.ts', 'ticketQueueGuard', 'processTicketQueue(false, { skipIfBusy: true })'],
  ['server/exposure.ts', 'exposureSlaGuard', "'exposure-sla-automation', undefined"],
  ['server/clientSoc.ts', 'slaEscalationGuard', "'sla-automation', undefined"],
]) {
  const src = read(file);
  check(`${file} uses scheduler guard`, src.includes(guard) &&
    src.includes("from './schedulerGuard'"));
  check(`${file} timer skips when busy`, src.includes(timerCall) &&
    src.includes('skipIfBusy: true'));
}
const cli = read('update-server/cli.mjs');
check('update cli has no unbounded r.json()',
  !cli.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n').includes('.json()'));
check('update cli public-key timeout + cap',
  cli.includes("fetch(`${base}/public-key`") &&
  cli.includes('AbortSignal.timeout(15000)') &&
  cli.includes('MAX_PUBLIC_KEY_RESPONSE_BYTES'));
check('pentest HEAD body cancelled',
  /method: 'HEAD'[\s\S]{0,900}res\.body\?\.cancel\(\)/.test(read('server/pentest.ts')));

// --- Unit child (tsx): guard serialization/skip + waiter leak/caps ---
const unitFile = path.join(repo, 'scripts', '.phase43-unit.tmp.ts');
fs.writeFileSync(unitFile, `
import { createSchedulerGuard } from '../server/schedulerGuard';
import { restoreAgentChannel, serializeAgentChannel, resetAgentChannel,
  waitForCommand, cancelQueuedCommands, commandWaiterStats,
  COMMAND_HISTORY_CAP, MAX_WAITERS_PER_COMMAND, UNLOCK_TOKEN_CAP }
  from '../server/agentChannel';
const out = (k, v) => console.log(k + '=' + v);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Guard: concurrent manual runs serialize (max concurrency 1, call order).
{
  const g = createSchedulerGuard();
  let running = 0, maxRunning = 0; const order = [];
  const job = (n, ms) => g.run(async () => {
    running++; maxRunning = Math.max(maxRunning, running);
    await sleep(ms); order.push(n); running--; return n;
  });
  const results = await Promise.all([job(1, 60), job(2, 10), job(3, 10)]);
  out('guard-max-concurrency-1', maxRunning === 1);
  out('guard-call-order', order.join(',') === '1,2,3');
  out('guard-results', results.join(',') === '1,2,3');
  out('guard-idle-after', !g.busy() && g.queued() === 0);
}
// Guard: timer tick skips while busy, runs when idle; failure unwedges.
{
  const g = createSchedulerGuard();
  const slow = g.run(async () => { await sleep(80); return 'slow'; });
  const tick = await g.run(async () => 'tick', { skipIfBusy: true });
  out('guard-tick-skipped', tick && tick.skipped === true);
  out('guard-slow-completes', (await slow) === 'slow');
  const tick2 = await g.run(async () => 'tick2', { skipIfBusy: true });
  out('guard-tick-runs-idle', tick2 === 'tick2');
  let threw = false;
  try { await g.run(async () => { throw new Error('boom'); }); }
  catch { threw = true; }
  out('guard-failure-propagates', threw);
  out('guard-unwedged-after-failure',
    (await g.run(async () => 'after')) === 'after' && !g.busy());
}
// Waiter timeout deregisters (the leak): command never completes.
{
  resetAgentChannel();
  restoreAgentChannel({ commands: [{ id: 'cmd-1', agentId: 'a1',
    type: 'scan', status: 'queued', params: {} }], unlockTokens: [] });
  const w = waitForCommand('cmd-1', 30);
  out('waiter-registered', commandWaiterStats().waiters === 1);
  const got = await w;
  out('waiter-timeout-returns-command', got && got.id === 'cmd-1');
  out('waiter-deregistered-on-timeout',
    commandWaiterStats().waiters === 0 && commandWaiterStats().commands === 0);
}
// Cancel releases waiters immediately with cancelled status.
{
  resetAgentChannel();
  restoreAgentChannel({ commands: [{ id: 'cmd-2', agentId: 'a1',
    type: 'block_ip', status: 'queued', params: { ip: '203.0.113.9' } }],
    unlockTokens: [] });
  const w = waitForCommand('cmd-2', 60000);
  const n = cancelQueuedCommands('a1', 'block_ip', '203.0.113.9');
  const got = await w;
  out('cancel-count', n === 1);
  out('cancel-releases-waiter', got && got.status === 'cancelled');
  out('cancel-waiter-registry-empty', commandWaiterStats().waiters === 0);
  const again = await waitForCommand('cmd-2', 60000);
  out('cancelled-returns-immediately', again.status === 'cancelled' &&
    commandWaiterStats().waiters === 0);
}
// Per-command waiter cap: excess returns current command, not registered.
{
  resetAgentChannel();
  restoreAgentChannel({ commands: [{ id: 'cmd-3', agentId: 'a1',
    type: 'scan', status: 'queued', params: {} }], unlockTokens: [] });
  const waits = [];
  for (let i = 0; i < MAX_WAITERS_PER_COMMAND + 5; i++)
    waits.push(waitForCommand('cmd-3', 40));
  out('waiter-cap-enforced',
    commandWaiterStats().waiters === MAX_WAITERS_PER_COMMAND);
  await Promise.all(waits);
  out('waiter-cap-all-settle-clean', commandWaiterStats().waiters === 0);
}
// Restore caps: oversize/corrupt arrays truncated + validated.
{
  resetAgentChannel();
  const many = Array.from({ length: COMMAND_HISTORY_CAP + 500 }, (_, i) =>
    ({ id: 'cmd-' + i, agentId: 'a', type: 'scan', status: 'queued' }));
  const future = new Date(Date.now() + 3600e3).toISOString();
  const past = new Date(Date.now() - 3600e3).toISOString();
  const toks = [
    ...Array.from({ length: UNLOCK_TOKEN_CAP + 50 }, (_, i) =>
      ({ agentId: 'a' + i, tokenHash: 'h', used: false, expiresAt: future })),
    { agentId: 'used', used: true, expiresAt: future },
    { agentId: 'expired', used: false, expiresAt: past },
    null, 'junk', { noAgent: true },
  ];
  restoreAgentChannel({ commands: [...many, null, 'junk', { noId: 1 }],
    unlockTokens: toks });
  const s = serializeAgentChannel();
  out('restore-commands-capped', s.commands.length === COMMAND_HISTORY_CAP);
  out('restore-commands-valid-only',
    s.commands.every((c) => c && typeof c.id === 'string'));
  out('restore-tokens-capped', s.unlockTokens.length === UNLOCK_TOKEN_CAP);
  out('restore-tokens-live-only', s.unlockTokens.every((t) =>
    !t.used && Date.parse(t.expiresAt) > Date.now()));
  resetAgentChannel();
  out('reset-clears', serializeAgentChannel().commands.length === 0);
}
`);
try {
  const unit = spawnSync('npx', ['tsx', unitFile],
    { cwd: repo, encoding: 'utf8', timeout: 120_000, maxBuffer: 4 * 1024 * 1024 });
  const lines = Object.fromEntries((unit.stdout || '').split('\n')
    .filter((l) => l.includes('=')).map((l) => l.split('=')));
  for (const k of ['guard-max-concurrency-1', 'guard-call-order',
    'guard-results', 'guard-idle-after', 'guard-tick-skipped',
    'guard-slow-completes', 'guard-tick-runs-idle',
    'guard-failure-propagates', 'guard-unwedged-after-failure',
    'waiter-registered', 'waiter-timeout-returns-command',
    'waiter-deregistered-on-timeout', 'cancel-count',
    'cancel-releases-waiter', 'cancel-waiter-registry-empty',
    'cancelled-returns-immediately', 'waiter-cap-enforced',
    'waiter-cap-all-settle-clean', 'restore-commands-capped',
    'restore-commands-valid-only', 'restore-tokens-capped',
    'restore-tokens-live-only', 'reset-clears'])
    check(`unit ${k}`, lines[k] === 'true',
      (unit.stdout + unit.stderr).slice(-600));
} finally { fs.rmSync(unitFile, { force: true }); }

// --- Update CLI against a fake server: normal, oversize, hanging ---
{
  let mode = 'ok';
  const fake = http.createServer((req, res) => {
    if (mode === 'hang') return; // never answer: CLI timeout must fire
    if (mode === 'big') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ publicKeyPem: 'x'.repeat(200_000),
        releases: [], agents: [] }));
      return;
    }
    if (req.url === '/public-key') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ publicKeyPem: '-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----' }));
    } else {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ releases: [], agents: [],
        serverHoldsSigningKey: false, recentReports: [], audit: [] }));
    }
  });
  await new Promise((r) => fake.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${fake.address().port}`;
  // Async spawn: the fake server lives in this process, so spawnSync
  // would block its event loop and the CLI could never get a response.
  const runCli = (cmd, timeoutMs = 30000) => new Promise((resolve) => {
    const child = spawn('node',
      [path.join(repo, 'update-server/cli.mjs'), cmd, '--server', base],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const killer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.on('exit', (status) => { clearTimeout(killer);
      resolve({ status, stdout, stderr }); });
  });
  const okKey = await runCli('public-key');
  check('cli public-key ok', okKey.status === 0 &&
    okKey.stdout.includes('BEGIN PUBLIC KEY'), okKey.stdout + okKey.stderr);
  const okRel = await runCli('releases');
  check('cli releases ok', okRel.status === 0 &&
    okRel.stdout.includes('agents seen: 0'), okRel.stdout + okRel.stderr);
  mode = 'big';
  const bigKey = await runCli('public-key');
  check('cli public-key oversize refused', bigKey.status === 1 &&
    /too large/.test(bigKey.stderr), bigKey.stdout + bigKey.stderr);
  mode = 'hang';
  const t0 = Date.now();
  const hangKey = await runCli('public-key', 40000);
  check('cli public-key hangs bounded by timeout', hangKey.status === 1 &&
    Date.now() - t0 < 30000, `${hangKey.status} ${Date.now() - t0}ms`);
  fake.closeAllConnections?.();
  await new Promise((r) => fake.close(r));
}

// --- Booted console: manual scheduler endpoints still work ---
const PORT = 3697;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5697',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase43-test-secret-0123456789abcdef' };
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
const login = await req('POST', '/api/auth/login',
  { email: 'admin@test.local', password: 'AdminPass123!' });
check('admin login works', !!login.json?.token);
const token = login.json?.token;
// Concurrent manual dunning runs: both succeed, serialized, no error.
const [d1, d2] = await Promise.all([
  req('POST', '/api/billing/dunning/run', {}, token),
  req('POST', '/api/billing/dunning/run', {}, token),
]);
check('concurrent dunning runs both ok',
  d1.status === 200 && d2.status === 200 && Array.isArray(d1.json?.actions),
  `${d1.status}/${d2.status} ${d1.text.slice(0, 150)} log:${log.slice(-500)}`);
// Concurrent exposure SLA checks + SOC escalations (manual paths).
const [e1, e2] = await Promise.all([
  req('POST', '/api/exposure/sla/check', {}, token),
  req('POST', '/api/exposure/sla/check', {}, token),
]);
check('concurrent exposure sla-check both ok',
  e1.status === 200 && e2.status === 200,
  `${e1.status}/${e2.status} ${e1.text.slice(0, 200)}`);
const socPath = '/api/soc/sla/run';
const [s1, s2] = await Promise.all([
  req('POST', socPath, {}, token), req('POST', socPath, {}, token),
]);
check('concurrent sla escalations both ok',
  s1.status === 200 && s2.status === 200,
  `${s1.status}/${s2.status} ${s1.text.slice(0, 200)}`);
check('console healthy at end',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

// Behavioral-prevention E2E (Phase 4A). Boots the built server on a
// throwaway SQLite DB, runs the real agent daemon against it, plants
// real suspicious behaviors on this host, and verifies detection ->
// SOC alert/case routing, dry-run vs live prevention actions,
// quarantine, mass-rename/entropy, exploit posture, and SCA checks.
// Linux only (the live-tested agent path). Localhost only; every
// planted process/file is cleaned up.
// Run: npm run build && node scripts/prevention-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import crypto from 'crypto';

if (process.platform !== 'linux') {
  console.log('SKIP prevention-e2e: Linux only (Windows/macOS agent paths are untested on real machines)');
  process.exit(0);
}
const PORT = 3429, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-prev-'));
const watchDir = path.join(tmp, 'watch');
fs.mkdirSync(watchDir, { recursive: true });
for (let i = 0; i < 5; i++) fs.writeFileSync(path.join(watchDir, `doc${i}.txt`), 'hello '.repeat(50));

const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT), SYSLOG_PORT: '5529',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'prevention-e2e-secret-at-least-32-chars!!',
  AGENT_ENROLLMENT_KEY: 'global-enroll-key-test' };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let srvLog = ''; srv.stdout.on('data', (d) => srvLog += d); srv.stderr.on('data', (d) => srvLog += d);

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function req(method, p, { token, key, body } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(key ? { 'x-agent-key': key } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* keep */ }
  return { status: r.status, json, text };
}
const planted = [];
function plant(cmd, args) {
  const child = spawn(cmd, args, { stdio: 'ignore', detached: false });
  planted.push(child);
  return child;
}
const alive = (pid) => {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[0] !== 'Z'; // zombie = dead
  } catch { return false; }
};
async function waitFor(label, fn, timeoutMs = 40000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const v = await fn().catch(() => null);
    if (v) return v;
    await sleep(1000);
  }
  console.log(`TIMEOUT waiting for ${label}`);
  return null;
}

let agent = null;
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(BASE + '/'); if (r.ok) break; } catch { /* boot */ }
    await sleep(500);
  }
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token);
  const admin = login.json.token;

  const unauth = await req('GET', '/api/prevention/policy');
  check('policy requires operator auth', unauth.status === 401, String(unauth.status));
  const pol0 = await req('GET', '/api/prevention/policy', { token: admin });
  check('default policy monitor+dry-run, actions off',
    pol0.json?.policy?.mode === 'monitor' && pol0.json?.policy?.dryRun === true &&
    pol0.json?.policy?.killTree === false && pol0.json?.policy?.quarantineExe === false,
    JSON.stringify(pol0.json?.policy));

  // Real agent daemon, fast polling, no scheduled scans.
  const agentCfgPath = path.join(tmp, 'agent-config.json');
  fs.writeFileSync(agentCfgPath, JSON.stringify({
    server: BASE, key: 'global-enroll-key-test',
    stateDir: path.join(tmp, 'agent-state'), pollSec: 2, heartbeatSec: 5,
    inventorySec: 3600, scanIntervalHours: 0, scaIntervalHours: 0,
    signatureIntervalHours: 0, fimIntervalSec: 0, persistenceIntervalHours: 0,
    statusPort: 18929, updateCheckHours: 0,
  }));
  agent = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', agentCfgPath],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  let agentLog = ''; agent.stdout.on('data', (d) => agentLog += d);
  agent.stderr.on('data', (d) => agentLog += d);

  const agentRec = await waitFor('agent enroll', async () => {
    const r = await req('GET', '/api/agents', { token: admin });
    const list = Array.isArray(r.json) ? r.json : r.json?.agents || [];
    return list.find((a) => a.status === 'Active') || null;
  });
  check('agent enrolled + Active', !!agentRec, agentLog.slice(-500));
  const agentId = agentRec.id;

  const badKey = await req('POST', `/api/agents/${agentId}/prevention-event`,
    { key: 'global-enroll-key-test', body: { events: [] } });
  check('prevention-event rejects global key (per-agent only)', badKey.status === 401, String(badKey.status));

  // Policy: watch the test dir, poll fast; still monitor+dry-run.
  const put = await req('PUT', '/api/prevention/policy', { token: admin, body: { policy: {
    enabled: true, mode: 'monitor', dryRun: true, killTree: true, quarantineExe: true,
    minSeverityToAct: 7, pollSec: 2, watchDirs: [watchDir], massThreshold: 10 } } });
  check('policy update + push to online agent',
    put.status === 200 && put.json.pushedToOnlineAgents >= 1, JSON.stringify(put.json).slice(0, 200));
  // Wait until the agent's first prevention scan (with posture) has
  // landed: that scan baselines existing processes/files, so planting
  // before it would be baselined instead of detected.
  const baseline = await waitFor('agent prevention baseline (posture)', async () => {
    const r = await req('GET', '/api/prevention/posture', { token: admin });
    return Array.isArray(r.json) && r.json.length ? r.json[0] : null;
  }, 90000);
  check('agent prevention baseline + posture reported', !!baseline);
  await sleep(3000);

  // Plant behaviors (all harmless sleeps with suspicious shape):
  // 1) python spawns a shell (shell-by-non-shell, risky parent)
  const pyShell = plant('python3', ['-c',
    'import subprocess,time; subprocess.Popen(["bash","-c","sleep 90; echo done"]); time.sleep(90)']);
  // 2) download-pipe-to-shell cmdline shape (echo, nothing downloaded)
  plant('bash', ['-c', 'echo curl http://127.0.0.1:9/payload | sh; sleep 90; echo done']);
  // 3) credential access: holds /etc/shadow open (root in sandbox) /
  //    cmdline references it either way
  plant('python3', ['-c',
    'import time\ntry:\n f=open("/etc/shadow"); f.read(1)\nexcept Exception: pass\ntime.sleep(90)']);

  const events = await waitFor('behavioral events', async () => {
    const r = await req('GET', '/api/prevention/events', { token: admin });
    const kinds = new Set((r.json || []).map((e) => e.kind));
    return kinds.has('shell-spawned-by-nonshell') && kinds.has('download-pipe-shell') &&
      kinds.has('credential-access') ? r.json : null;
  }, 60000);
  check('shell-spawned-by-nonshell detected', !!events?.some((e) => e.kind === 'shell-spawned-by-nonshell'),
    JSON.stringify(events?.map((e) => e.kind)));
  check('download-pipe-shell detected', !!events?.some((e) => e.kind === 'download-pipe-shell'));
  check('credential-access detected', !!events?.some((e) => e.kind === 'credential-access'));
  const shellEv = events?.find((e) => e.kind === 'shell-spawned-by-nonshell');
  check('lineage recorded (python -> bash)',
    (shellEv?.lineage || []).map((p) => p.name).join('>').includes('python') &&
    shellEv?.parent?.name?.includes('python'),
    JSON.stringify(shellEv?.lineage));
  check('severity 7+ routed as escalated-to-gustavo',
    events?.filter((e) => e.severity >= 7).every((e) => e.disposition === 'escalated-to-gustavo') &&
    events?.some((e) => e.severity >= 7));
  check('dry-run action recorded, not executed (monitor mode)',
    events?.some((e) => e.action?.dryRun === true && e.action?.executed === false),
    JSON.stringify(events?.map((e) => e.action)));

  const alerts = await req('GET', '/api/security-events?search=BEHAVIORAL%20PREVENTION&limit=50',
    { token: admin });
  check('SOC alerts created at level>=12 for severity 7+',
    Array.isArray(alerts.json) && alerts.json.some((a) => a.level >= 12),
    JSON.stringify(alerts.json?.map((a) => [a.level, a.rule])).slice(0, 300));
  const cases = await req('GET', '/api/cases', { token: admin });
  check('auto-case opened for escalated prevention alert',
    Array.isArray(cases.json) && cases.json.some((c) => /Behavioral/i.test(c.title || '')),
    JSON.stringify(cases.json?.map((c) => c.title)).slice(0, 300));

  // Dry-run manual action leaves the process alive.
  const bashPid = shellEv?.process?.pid;
  const dry = await req('POST', '/api/prevention/action', { token: admin, body: {
    agentId, pid: bashPid, action: 'kill-tree', dryRun: true, waitSec: 20 } });
  check('manual dry-run action audited', dry.status === 200 && dry.json.dryRun === true &&
    dry.json.command?.result?.action?.dryRun === true, JSON.stringify(dry.json).slice(0, 300));
  check('dry-run did not kill the process', alive(bashPid));

  // Mass rename/entropy burst in the watched dir.
  for (let i = 0; i < 15; i++)
    fs.writeFileSync(path.join(watchDir, `doc${i}.txt.locked`), crypto.randomBytes(4096));
  const mass = await waitFor('mass-rename-entropy event', async () => {
    const r = await req('GET', '/api/prevention/events', { token: admin });
    return (r.json || []).find((e) => e.kind === 'mass-rename-entropy') || null;
  }, 30000);
  check('mass-rename/entropy burst detected', !!mass, mass?.detail || '');

  // Exploit posture reported by the agent.
  const posture = await waitFor('exploit posture', async () => {
    const r = await req('GET', '/api/prevention/posture', { token: admin });
    return Array.isArray(r.json) && r.json.length ? r.json[0] : null;
  }, 30000);
  const checkIds = (posture?.posture?.checks || []).map((c) => c.id);
  check('posture has ASLR + NX + ELF RELRO checks',
    checkIds.includes('exploit-aslr') && checkIds.includes('exploit-nx') &&
    checkIds.some((id) => id.startsWith('exploit-elf-')),
    checkIds.join(','));

  // SCA carries the exploit-mitigation checks too (agent CLI, same cfg).
  const sca = spawnSync('node', ['agent/eyeofhorus-agent.mjs', 'sca', '--config', agentCfgPath],
    { encoding: 'utf8', timeout: 120000 });
  let scaJson = null;
  try { scaJson = JSON.parse(sca.stdout); } catch { /* below */ }
  check('SCA includes exploit-mitigation checks',
    (scaJson?.checks || []).some((c) => c.id === 'exploit-nx') &&
    (scaJson?.checks || []).some((c) => c.id.startsWith('exploit-elf-')),
    (sca.stderr || sca.stdout || '').slice(0, 300));

  // Live prevent mode: auto kill-tree on a fresh shell-by-python, and
  // manual live kill+quarantine of a copied binary in /tmp.
  const put2 = await req('PUT', '/api/prevention/policy', { token: admin, body: { policy: {
    enabled: true, mode: 'prevent', dryRun: false, killTree: true, quarantineExe: true,
    minSeverityToAct: 7, pollSec: 2, watchDirs: [watchDir], massThreshold: 10 } } });
  check('prevent mode enabled', put2.status === 200 && put2.json.policy.mode === 'prevent');
  await sleep(4000);
  const py2 = plant('python3', ['-c',
    'import subprocess,time; p=subprocess.Popen(["bash","-c","sleep 91; echo done"]); print(p.pid,flush=True); time.sleep(91)']);
  const autoEv = await waitFor('auto prevention action executed', async () => {
    const r = await req('GET', '/api/prevention/events', { token: admin });
    return (r.json || []).find((e) => e.action?.executed === true &&
      e.kind === 'shell-spawned-by-nonshell') || null;
  }, 40000);
  check('auto kill-tree executed in prevent mode', !!autoEv, JSON.stringify(autoEv?.action));
  if (autoEv?.process?.pid) {
    await sleep(1000);
    check('target shell process is dead', !alive(autoEv.process.pid));
  }

  const evilPath = path.join(tmp, 'evil-sleep');
  fs.copyFileSync('/bin/sleep', evilPath);
  fs.chmodSync(evilPath, 0o755);
  const evil = plant(evilPath, ['62']);
  await sleep(500);
  const live = await req('POST', '/api/prevention/action', { token: admin, body: {
    agentId, pid: evil.pid, action: 'kill-tree-quarantine', dryRun: false,
    reason: 'e2e live action', waitSec: 20 } });
  check('live kill+quarantine executed', live.status === 200 && live.json.live === true &&
    live.json.command?.result?.action?.executed === true &&
    !!live.json.command?.result?.action?.quarantined,
    JSON.stringify(live.json).slice(0, 400));
  await sleep(500);
  check('quarantined executable removed from original path + process dead',
    !fs.existsSync(evilPath) && !alive(evil.pid));

  const status = await req('GET', '/api/prevention/status', { token: admin });
  check('status counts executed + dry-run actions',
    status.json?.actionsExecuted >= 1 && status.json?.actionsDryRun >= 1,
    JSON.stringify(status.json).slice(0, 300));
  check('honest limits stated in status', /polling/i.test(status.json?.limits || ''));

  void pyShell; void py2;
} catch (e) {
  fail++;
  console.log('FAIL exception', e.stack || e.message);
  console.log('server log tail:', srvLog.slice(-1000));
} finally {
  for (const c of planted) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  // Kill any planted sleeps the agent did not already kill.
  spawnSync('pkill', ['-f', 'sleep 9[0-2]']);
  if (agent) { try { agent.kill('SIGKILL'); } catch { /* gone */ } }
  try { srv.kill('SIGTERM'); } catch { /* gone */ }
  await sleep(1000);
  try { srv.kill('SIGKILL'); } catch { /* gone */ }
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nprevention-e2e: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

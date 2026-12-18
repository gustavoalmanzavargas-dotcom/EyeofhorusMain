#!/usr/bin/env node
// E2E proof for the separate update server + the real agent client:
//   keygen (CLI) -> publish signed update (CLI, offline signing) ->
//   agent pulls/verifies/applies/reports -> tampered manifest refused
//   (MITM proxy flips the signed version) -> tenant + % ring targeting ->
//   health-gated auto-halt + resume -> server-signed rollback applied ->
//   local backup rollback -> admin/agent auth enforced.
// Run: node update-server/test/e2e.mjs   (exit 0 = all pass)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { inRolloutBucket } from '../server.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-update-e2e-'));
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${extra ? ` — ${extra}` : ''}`);
  cond ? pass++ : fail++;
};
const run = (cmd, argv, opts = {}) => spawnSync(cmd, argv,
  { encoding: 'utf8', timeout: 120000, ...opts });

async function freePort() {
  return new Promise((resolve) => {
    const s = http.createServer().listen(0, '127.0.0.1', () => {
      const p = s.address().port; s.close(() => resolve(p));
    });
  });
}

const port = await freePort();
const base = `http://127.0.0.1:${port}`;
const adminToken = 'e2e-admin-token', agentToken = 'e2e-agent-token';
const env = { ...process.env, UPDATE_SERVER_URL: base, UPDATE_ADMIN_TOKEN: adminToken };
const cli = (...argv) => run(process.execPath,
  [path.join(repo, 'update-server/cli.mjs'), ...argv], { cwd: tmp, env });

// 1. keygen via CLI (offline signing keypair)
let r = cli('keygen', '--out-dir', tmp);
check('cli keygen', r.status === 0 && fs.existsSync(path.join(tmp, 'update-signing-private-key.pem')), r.stderr);
const pubPem = fs.readFileSync(path.join(tmp, 'update-signing-public-key.pem'), 'utf8');
check('private key is 0600',
  (fs.statSync(path.join(tmp, 'update-signing-private-key.pem')).mode & 0o777) === 0o600);

// 2. start the real server (offline-signing mode: public key only)
const server = spawn(process.execPath, [path.join(repo, 'update-server/server.mjs')], {
  env: { ...process.env, PORT: String(port), HOST: '127.0.0.1',
    UPDATE_DATA_DIR: path.join(tmp, 'data'), UPDATE_ADMIN_TOKEN: adminToken,
    UPDATE_AGENT_TOKEN: agentToken, UPDATE_SIGNING_PUBLIC_KEY_PEM: pubPem },
  stdio: ['ignore', 'pipe', 'pipe'] });
let serverLog = '';
server.stdout.on('data', (d) => { serverLog += d; });
server.stderr.on('data', (d) => { serverLog += d; });
try {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${base}/health`)).ok) break; } catch { /* boot */ }
    await new Promise((res) => setTimeout(res, 200));
  }
  const health = await (await fetch(`${base}/health`)).json();
  check('server health, offline-signing mode',
    health.ok && health.serverHoldsSigningKey === false && health.agentTokenRequired);
  const pk = await (await fetch(`${base}/public-key`)).json();
  check('public-key endpoint matches keygen', pk.publicKeyPem.trim() === pubPem.trim());

  // auth: admin + agent endpoints reject missing tokens
  check('admin API rejects no token',
    (await fetch(`${base}/admin/releases`)).status === 401);
  check('manifest rejects no agent token',
    (await fetch(`${base}/manifest?channel=stable`)).status === 401);

  // 3. publish v1.1.0 (agent source with bumped version), signed offline
  const agentSrc = fs.readFileSync(path.join(repo, 'agent/eyeofhorus-agent.mjs'), 'utf8');
  const mkArtifact = (v) => {
    const f = path.join(tmp, `agent-${v}.mjs`);
    fs.writeFileSync(f, agentSrc.replace("AGENT_VERSION = '1.0.0'", `AGENT_VERSION = '${v}'`));
    return f;
  };
  r = cli('publish', '--file', mkArtifact('1.1.0'), '--version', '1.1.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'), '--notes', 'e2e');
  check('cli publish signed 1.1.0', r.status === 0, r.stderr || r.stdout.slice(-200));

  // publish with a WRONG key is refused by the server
  const wrong = crypto.generateKeyPairSync('ed25519');
  const wrongKey = path.join(tmp, 'wrong.pem');
  fs.writeFileSync(wrongKey, wrong.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  r = cli('publish', '--file', mkArtifact('1.9.9'), '--version', '1.9.9', '--key', wrongKey);
  check('publish with wrong signing key refused', r.status !== 0 && /signature/.test(r.stderr), r.stderr);

  // immutable versions: same version, different bytes -> 409
  const tamperedArtifact = path.join(tmp, 'agent-1.1.0b.mjs');
  fs.writeFileSync(tamperedArtifact, `${fs.readFileSync(mkArtifact('1.1.0'), 'utf8')}\n//x\n`);
  r = cli('publish', '--file', tamperedArtifact, '--version', '1.1.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'));
  check('republish same version different hash refused (immutable)', r.status !== 0, r.stderr);

  // 4. real agent: install copy + config, check-update --apply
  const installDir = path.join(tmp, 'install');
  fs.mkdirSync(installDir, { recursive: true });
  const agentFile = path.join(installDir, 'eyeofhorus-agent.mjs');
  fs.copyFileSync(path.join(repo, 'agent/eyeofhorus-agent.mjs'), agentFile);
  const cfgPath = path.join(tmp, 'config.json');
  const writeCfg = (over = {}) => fs.writeFileSync(cfgPath, JSON.stringify({
    server: 'http://127.0.0.1:9', key: '', agentId: 'agent-e2e-1',
    instanceId: 'tenant-a', stateDir: path.join(tmp, 'state'),
    updateServerUrl: base, updateChannel: 'stable',
    updatePublicKeyPem: pubPem, updateToken: agentToken, ...over }));
  writeCfg();
  const agent = (...argv) => run(process.execPath, [agentFile, ...argv, '--config', cfgPath],
    { env: { ...process.env, EOH_UPDATE_NO_RESTART: '1' } });

  r = agent('check-update');
  let out = JSON.parse(r.stdout || '{}');
  check('agent sees signed update-available', out.state === 'update-available' &&
    out.toVersion === '1.1.0' && out.signatureValid === true, r.stdout);
  r = agent('check-update', '--apply');
  out = JSON.parse(r.stdout || '{}');
  check('agent applies update', out.state === 'applied' && out.toVersion === '1.1.0', r.stdout);
  check('agent file now 1.1.0',
    fs.readFileSync(agentFile, 'utf8').includes("AGENT_VERSION = '1.1.0'"));
  r = cli('status');
  check('agent reported applied to update server',
    r.stdout.includes('"state": "applied"') && r.stdout.includes('agent-e2e-1'), r.stdout.slice(-400));

  // 5. tampered manifest refused: MITM proxy flips version after signing
  r = cli('publish', '--file', mkArtifact('1.2.0'), '--version', '1.2.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'));
  check('publish 1.2.0', r.status === 0, r.stderr);
  const proxyPort = await freePort();
  const realManifest = await (await fetch(
    `${base}/manifest?channel=stable&agentId=agent-e2e-1&instanceId=tenant-a&currentVersion=1.1.0`,
    { headers: { 'x-update-token': agentToken } })).json();
  realManifest.version = '9.9.9'; // tamper after signing
  // Separate process: spawnSync(agent) blocks this process's event loop,
  // so an in-process tamper server could never answer the agent.
  const tamperFile = path.join(tmp, 'tampered-manifest.json');
  fs.writeFileSync(tamperFile, JSON.stringify(realManifest));
  const proxy = spawn(process.execPath, ['-e',
    "const http=require('http'),fs=require('fs');" +
    "const m=fs.readFileSync(process.argv[1],'utf8');" +
    "http.createServer((req,res)=>{res.writeHead(200,{'Content-Type':'application/json'});" +
    "res.end(req.url.startsWith('/manifest')?m:'{\"ok\":true}');})" +
    ".listen(Number(process.argv[2]),'127.0.0.1');",
    tamperFile, String(proxyPort)], { stdio: 'ignore' });
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`http://127.0.0.1:${proxyPort}/manifest`)).ok) break; }
    catch { await new Promise((res) => setTimeout(res, 100)); }
  }
  writeCfg({ updateServerUrl: `http://127.0.0.1:${proxyPort}` });
  r = agent('check-update', '--apply');
  out = JSON.parse(r.stdout || '{}');
  check('tampered manifest refused, nothing applied',
    out.state === 'refused' && out.signatureValid === false &&
    fs.readFileSync(agentFile, 'utf8').includes("AGENT_VERSION = '1.1.0'"), r.stdout + r.stderr + ' status=' + r.status);
  proxy.kill('SIGTERM');
  writeCfg();

  // 6. ring targeting: tenant allowlist, then % bucket
  r = cli('publish', '--file', mkArtifact('1.3.0'), '--version', '1.3.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'), '--tenants', 'tenant-b');
  check('publish 1.3.0 targeted at tenant-b only', r.status === 0, r.stderr);
  r = agent('check-update'); // agent is tenant-a
  out = JSON.parse(r.stdout || '{}');
  check('tenant-a agent not offered tenant-b release', out.state === 'up-to-date', r.stdout);
  writeCfg({ instanceId: 'tenant-b' });
  r = agent('check-update');
  out = JSON.parse(r.stdout || '{}');
  check('tenant-b agent offered release', out.state === 'update-available' && out.toVersion === '1.3.0', r.stdout);

  let inId = '', outId = '';
  for (let i = 0; i < 200 && (!inId || !outId); i++) {
    const id = `ring-agent-${i}`;
    if (inRolloutBucket(id, '1.3.0', 50)) inId ||= id; else outId ||= id;
  }
  r = cli('rollout', 'stable@1.3.0', '--percent', '50', '--tenants', '');
  // --tenants '' clears via empty list only if sent; CLI list('') is undefined,
  // so clear through the API directly to prove PATCH semantics too.
  await fetch(`${base}/admin/releases/${encodeURIComponent('stable@1.3.0')}/rollout`, {
    method: 'POST', headers: { Authorization: `Bearer ${adminToken}`,
      'Content-Type': 'application/json' },
    body: JSON.stringify({ rolloutPercent: 50, tenants: [] }) });
  writeCfg({ agentId: outId, instanceId: 'tenant-a' });
  r = agent('check-update'); out = JSON.parse(r.stdout || '{}');
  check('agent outside 50% ring not offered', out.state === 'up-to-date', `${outId} ${r.stdout}`);
  writeCfg({ agentId: inId, instanceId: 'tenant-a' });
  r = agent('check-update'); out = JSON.parse(r.stdout || '{}');
  check('agent inside 50% ring offered', out.state === 'update-available', `${inId} ${r.stdout}`);
  writeCfg();

  // 7. health-gated auto-halt: failures cross threshold -> rollout pauses
  r = cli('publish', '--file', mkArtifact('1.4.0'), '--version', '1.4.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'),
    '--min-reports', '3', '--failure-threshold', '0.5');
  check('publish 1.4.0 with health gate', r.status === 0, r.stderr);
  for (let i = 0; i < 3; i++) {
    await fetch(`${base}/report`, { method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-update-token': agentToken },
      body: JSON.stringify({ agentId: `fail-${i}`, instanceId: 'tenant-a',
        channel: 'stable', state: 'refused', fromVersion: '1.1.0',
        toVersion: '1.4.0', detail: 'e2e failure' }) });
  }
  r = cli('releases');
  check('rollout auto-halted on failure rate',
    /stable@1\.4\.0.*status=halted/.test(r.stdout) && r.stdout.includes('auto-halt'), r.stdout);
  const mRes = await fetch(`${base}/manifest?channel=stable&agentId=x&instanceId=tenant-a&currentVersion=1.1.0`,
    { headers: { 'x-update-token': agentToken } });
  check('halted release no longer offered (204)', mRes.status === 204);
  r = cli('resume', 'stable@1.4.0');
  check('admin resume re-activates', r.status === 0 && r.stdout.includes('"status": "active"'), r.stdout);
  r = cli('halt', 'stable@1.4.0', '--reason', 'e2e manual halt');
  check('admin manual halt', r.status === 0 && r.stdout.includes('e2e manual halt'), r.stdout);

  // 8. server-directed rollback: republish 1.0.0 as signed rollback
  r = cli('publish', '--file', mkArtifact('1.0.0'), '--version', '1.0.0', '--rollback',
    '--key', path.join(tmp, 'update-signing-private-key.pem'));
  check('publish signed rollback to 1.0.0', r.status === 0, r.stderr);
  r = agent('check-update', '--apply'); // agent file is 1.1.0
  out = JSON.parse(r.stdout || '{}');
  check('agent applies signed rollback', out.state === 'rolled-back' &&
    out.toVersion === '1.0.0' &&
    fs.readFileSync(agentFile, 'utf8').includes("AGENT_VERSION = '1.0.0'"), r.stdout);

  // unsigned downgrade cannot be forced: same manifest without rollback
  // flag at an older version is simply not offered as an apply.
  r = cli('publish', '--file', mkArtifact('0.9.0'), '--version', '0.9.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'));
  r = agent('check-update', '--apply');
  out = JSON.parse(r.stdout || '{}');
  check('older non-rollback manifest not applied', out.state === 'up-to-date' &&
    fs.readFileSync(agentFile, 'utf8').includes("AGENT_VERSION = '1.0.0'"), r.stdout);

  // 9. local backup rollback (agent-side, no server)
  r = cli('publish', '--file', mkArtifact('1.5.0'), '--version', '1.5.0',
    '--key', path.join(tmp, 'update-signing-private-key.pem'));
  r = agent('check-update', '--apply'); out = JSON.parse(r.stdout || '{}');
  check('apply 1.5.0 for local-rollback proof', out.state === 'applied', r.stdout);
  r = agent('rollback-update'); out = JSON.parse(r.stdout || '{}');
  check('local rollback restores previous build', out.state === 'rolled-back' &&
    fs.readFileSync(agentFile, 'utf8').includes("AGENT_VERSION = '1.0.0'"), r.stdout);

  // 10. admin UI serves EN/ES strings; checkin records agent
  const ui = await (await fetch(`${base}/admin`)).text();
  check('admin UI has EN+ES strings',
    ui.includes('Update Server') && ui.includes('Servidor de actualizaciones'));
  const ci = await fetch(`${base}/checkin`, { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-update-token': agentToken },
    body: JSON.stringify({ agentId: 'checkin-1', instanceId: 'tenant-a',
      version: '1.0.0', channel: 'stable' }) });
  check('checkin accepted', ci.ok);
} finally {
  server.kill('SIGTERM');
}
console.log(`\n${pass} passed, ${fail} failed (tmp ${tmp})`);
if (fail) console.log(serverLog.slice(-2000));
process.exit(fail ? 1 : 0);

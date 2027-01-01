#!/usr/bin/env node
// Phase 68 (functional only, no CI/audits): Oracle model catalog
// (Qwen/Llama/Mistral/Gemma/Phi/SmolLM, pinned SHA-256, license
// acceptance gates), GPU->RAM->basic honest tiers, automation builder
// (AI draft, dry-run stubbing, publish gate, approvals), severity
// 1-6 autonomous / 7+ human approval, Oracle agent tasks, mobile UI.
// Run: npm run build && node scripts/phase68-oracle-automation-e2e.mjs
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// --- static: catalog pins, gates, installer, UI, version ---
const oracleAi = read('server/oracleAi.ts');
for (const fam of ['Qwen', 'Llama', 'Mistral', 'Gemma', 'Phi', 'SmolLM'])
  check(`catalog family ${fam}`, oracleAi.includes(`family: '${fam}'`));
check('every catalog model pinned revision+bytes+sha256',
  (oracleAi.match(/revision: '[0-9a-f]{40}'/g) || []).length >= 7 &&
  (oracleAi.match(/sha256: '[0-9a-f]{64}'/g) || []).length >= 7 &&
  (oracleAi.match(/bytes: \d{9,}/g) || []).length >= 7);
check('license classes: permissive + acceptance-required (Llama/Gemma)',
  oracleAi.includes("license: 'Llama 3.2 Community License'") &&
  oracleAi.includes("license: 'Gemma Terms of Use'") &&
  oracleAi.includes('Built with Llama') &&
  (oracleAi.match(/licenseClass: 'acceptance-required'/g) || []).length === 2);
check('tier gate GPU->RAM->basic, forced fallback honest, cgroup aware',
  oracleAi.includes('export function selectTier') &&
  oracleAi.includes('cgroupLimitBytes') &&
  oracleAi.includes('refusing to claim GPU') &&
  oracleAi.includes('offloadedLayers'));
check('download resumable + sha verify + atomic rename',
  oracleAi.includes('Range: `bytes=${offset}-`') &&
  oracleAi.includes('SHA-256 mismatch') && oracleAi.includes('renameSync(part, dest)'));
check('sidecar localhost + random key + probe + circuit breaker + queue bound',
  oracleAi.includes("'--host', '127.0.0.1'") && oracleAi.includes('randomBytes(24)') &&
  oracleAi.includes('completion probe') && oracleAi.includes('circuit breaker') &&
  oracleAi.includes('MAX_QUEUE'));
const automation = read('server/automation.ts');
check('automation gates unlowerable + sev7 approval + dry-run stub',
  automation.includes('gates can be raised, never lowered') &&
  automation.includes('severity >= 7') && automation.includes('dry_run_stubbed') &&
  automation.includes('horus.automation/v1'));
const installer = read('installer/linux/install.sh');
check('installer oracle flags + detection + model dir outside app',
  installer.includes('--oracle-ai=') && installer.includes('--oracle-model=') &&
  installer.includes('--oracle-download') && installer.includes('ORACLE_MODEL_DIR'));
const buildSh = read('installer/linux/build.sh');
check('bundle pins llama.cpp cpu+vulkan digests',
  buildSh.includes('llama-$LLAMA_TAG-bin-ubuntu-x64.tar.gz') &&
  buildSh.includes('061607232572c2c2') && buildSh.includes('115680e1d8037b9a'));
const panel = read('components/views/OracleAutomationPanels.tsx');
check('mobile UI: approvals first, touch targets, model catalog, AI draft',
  panel.includes('Approvals waiting') && panel.includes('min-h-[40px]') &&
  panel.includes('I accept the') && panel.includes('Create automation with AI') &&
  panel.includes('Use best fit'));
check('version 0.68.0 everywhere current',
  JSON.parse(read('package.json')).version === '0.68.0' &&
  JSON.parse(read('mobile/package.json')).version === '0.68.0' &&
  read('index.html').includes('v=0.68.0-bc') &&
  read('App.tsx').includes('version="0.68.0"') &&
  read('public/sw.js').includes('0.68.0'));
const sidebar = read('components/Sidebar.tsx');
check('complete sidebar unchanged',
  ['Dashboard', 'SOC', 'SIEM', 'Incidents', 'Cases', 'Hunt', 'Automation',
   'Exposure', 'Assets', 'Endpoints / Sentinel', 'Clients', 'Intelligence',
   'Threat Map', 'Compliance', 'Integrations', 'Oracle', 'Reports', 'Billing',
   'Users', 'Settings', 'Help'].every((x) => sidebar.includes(`text: '${x}'`)));

// --- live boot ---
const PORT = 3472, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p67-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5708', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase68-test-secret-0123456789abcdef',
  THREAT_FEED_AUTO_REFRESH: 'false', EPSS_DISABLED: 'true',
  ORACLE_MODEL_DIR: path.join(tmp, 'models') };
delete env.GEMINI_API_KEY; delete env.SMTP_HOST;
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* */ }
  return { status: r.status, json, text };
};
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-400));
  const login = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  const admin = login.json?.token;
  check('admin login', !!admin, login.text.slice(0, 200));
  check('unauthenticated models/automations 401',
    (await req('GET', '/api/oracle/models', null)).status === 401 &&
    (await req('GET', '/api/automations', null)).status === 401);

  const models = await req('GET', '/api/oracle/models', admin);
  check('catalog: 7 models, families, pins, license, fit, best-fit field',
    models.status === 200 && models.json.models.length === 7 &&
    ['Qwen', 'Llama', 'Mistral', 'Gemma', 'Phi', 'SmolLM'].every((f) =>
      models.json.models.some((m) => m.family === f)) &&
    models.json.models.every((m) => /^[0-9a-f]{64}$/.test(m.sha256)
      && m.bytes > 1e9 && m.license && m.fit && m.downloadUrl.includes(m.revision)) &&
    'recommendedModelId' in models.json,
    models.text.slice(0, 300));
  const status = await req('GET', '/api/oracle/ai-status', admin);
  check('ai-status honest basic here (no model downloaded, reason shown)',
    status.status === 200 && status.json.tier === 'basic' &&
    /Basic/.test(status.json.tierLabel) && status.json.reason.length > 10 &&
    status.json.resources.ramTotalBytes > 0 &&
    /1-6/.test(status.json.severityPolicy),
    status.text.slice(0, 300));
  const llamaDl = await req('POST', '/api/oracle/models/llama-3.2-3b/download', admin, {});
  check('Llama download refused before license acceptance',
    llamaDl.status === 403 && /acceptance required/.test(llamaDl.json.error),
    llamaDl.text.slice(0, 200));
  const gemmaDl = await req('POST', '/api/oracle/models/gemma-3-4b/download', admin, {});
  check('Gemma download refused before license acceptance', gemmaDl.status === 403);
  const accept = await req('POST', '/api/oracle/models/llama-3.2-3b/accept-license',
    admin, { accepted: true });
  check('license acceptance recorded with who/when',
    accept.status === 200 && accept.json.acceptance.by === 'admin@example.com' &&
    !!accept.json.acceptance.at, accept.text.slice(0, 200));
  const badModel = await req('PUT', '/api/oracle/ai-config', admin,
    { mode: 'auto', modelId: 'nope' });
  check('unknown model rejected', badModel.status === 400);
  const forced = await req('PUT', '/api/oracle/ai-config', admin,
    { mode: 'gpu', modelId: 'qwen3-4b' });
  check('forced GPU without GPU/model stays basic with reason',
    forced.status === 200 && forced.json.tier === 'basic' &&
    forced.json.reason.length > 10, forced.text.slice(0, 300));
  await req('PUT', '/api/oracle/ai-config', admin, { mode: 'auto', modelId: 'qwen3-4b' });

  // Seed agent + critical alert (neural severity 7+ expected).
  const lic = await req('POST', '/api/master/licenses', admin,
    { instanceId: 'default', deviceLimit: 5, clientName: 'Phase67 Test' });
  check('paid license issued for test workspace', lic.status === 201,
    lic.text.slice(0, 200));
  const agentSeed = await req('POST', '/api/agents', admin,
    { name: 'phase68-host', os: 'Linux', ip: '10.0.0.9' });
  check('agent seeded', agentSeed.status === 201, agentSeed.text.slice(0, 200));
  const crit = await req('POST', '/api/security-events', admin, {
    message: 'Failed password for bob from 203.0.113.9 port 22 ssh2',
    level: 12, rule: 'SSH brute force phase68', technique: 'T1110.001',
    tactic: 'Credential Access', host: { name: 'phase68-host' },
    user: { name: 'bob' }, source_ip: '203.0.113.9' });
  check('critical alert seeded', crit.status === 201, crit.text.slice(0, 200));
  const critId = crit.json.id;
  const alerts = await req('GET', '/api/security-events?limit=20', admin);
  const critAlert = (alerts.json || []).find((a) => a.id === critId);
  console.log(`  (critical alert neural severity: ${critAlert?.neural?.severity ?? 'none'})`);

  // AI draft -> save -> dry-run -> publish -> enable -> run -> approvals.
  const draft = await req('POST', '/api/automations/ai-draft', admin, {
    ask: 'when a phishing alert hits, open a case, notify me, isolate the machine if severity is high' });
  check('AI draft validates, isolate behind per-run gate, method honest',
    draft.status === 200 && draft.json.validation.ok === true &&
    draft.json.def.nodes.some((n) => n.type === 'action.endpoint.isolate'
      && n.approval === 'per_run') &&
    /AI draft only/.test(draft.json.note), draft.text.slice(0, 300));
  const created = await req('POST', '/api/automations', admin,
    { def: draft.json.def, aiDrafted: true });
  check('automation draft saved unpublished+disabled',
    created.status === 201 && !created.json.automation.publishedVersion &&
    created.json.automation.enabled === false, created.text.slice(0, 200));
  const wfId = created.json.automation.id;
  const earlyPublish = await req('POST', `/api/automations/${wfId}/publish`, admin, {});
  check('publish refused before dry-run', earlyPublish.status === 409,
    earlyPublish.text.slice(0, 200));
  const dry = await req('POST', `/api/automations/${wfId}/dry-run`, admin,
    { alertId: critId });
  check('dry-run completes, writes stubbed with gates, nothing executed',
    dry.status === 200 && dry.json.run.status === 'completed' &&
    dry.json.run.nodeRuns.some((n) => n.status === 'dry_run_stubbed'
      && n.wouldDo?.gateWouldFire), dry.text.slice(0, 400));
  const published = await req('POST', `/api/automations/${wfId}/publish`, admin, {});
  check('publish after dry-run with gate summary',
    published.status === 200 && published.json.automation.publishedVersion >= 1 &&
    published.json.gateSummary.length > 0, published.text.slice(0, 200));
  await req('POST', `/api/automations/${wfId}/enable`, admin, { enabled: true });
  const run = await req('POST', `/api/automations/${wfId}/run`, admin,
    { alertId: critId });
  check('run pauses for approval (no autonomous write at sev 7+/disruptive)',
    run.status === 200 && run.json.run.status === 'waiting_approval',
    run.text.slice(0, 400));
  let approvals = (await req('GET', '/api/approvals', admin)).json.approvals
    .filter((a) => a.status === 'pending');
  check('approval inbox has pending item with expiry + admin requirement',
    approvals.length >= 1 && approvals[0].requiresAdmin === true &&
    !!approvals[0].expiresAt, JSON.stringify(approvals).slice(0, 300));
  let finalRun = run.json.run;
  for (let i = 0; i < 6 && finalRun.status === 'waiting_approval'; i++) {
    const pending = (await req('GET', '/api/approvals', admin)).json.approvals
      .find((a) => a.status === 'pending' && a.runId === finalRun.id);
    if (!pending) break;
    const decided = await req('POST', `/api/approvals/${pending.id}/decide`, admin,
      { approved: true });
    check(`approval ${i + 1} (${pending.label}) decided by admin`,
      decided.status === 200 && decided.json.approval.status === 'approved',
      decided.text.slice(0, 200));
    finalRun = decided.json.run;
  }
  check('run completes after approvals; isolate queued via Sentinel channel',
    finalRun.status === 'completed' &&
    finalRun.nodeRuns.some((n) => n.type === 'action.endpoint.isolate'
      && n.status === 'ok' && n.output?.queued === true),
    finalRun.status + ' ' + JSON.stringify(finalRun.nodeRuns.map((n) => [n.type, n.status, n.error || n.output?.queued])));

  // Gate lowering is rejected at validation.
  const lowered = await req('POST', '/api/automations', admin, { def: {
    schema: 'horus.automation/v1', name: 'bad gates',
    trigger: { type: 'trigger.manual' },
    nodes: [{ id: 'n1', type: 'action.endpoint.isolate', approval: 'none' }],
    edges: [] } });
  check('disruptive gate cannot be lowered', lowered.status === 400 &&
    /never lowered/.test(JSON.stringify(lowered.json)), lowered.text.slice(0, 200));

  // Agent task + chat stay honest on basic tier.
  const task = await req('POST', '/api/oracle/tasks', admin,
    { goal: 'investigate the latest critical alerts' });
  check('agent task bounded, tier labelled, sev7 escalates or done honestly',
    task.status === 201 && ['escalated', 'done'].includes(task.json.task.status) &&
    task.json.task.tier === 'basic' && task.json.task.steps.length >= 2,
    task.text.slice(0, 300));
  const chat = await req('POST', '/api/oracle/chat', admin,
    { query: 'what should I investigate first?' });
  check('chat answers on basic Oracle with tier note',
    chat.status === 200 && chat.json.reply.length > 20 &&
    (chat.json.tier === 'basic' || chat.json.source === 'local-extractive'),
    chat.text.slice(0, 300));
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase68: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

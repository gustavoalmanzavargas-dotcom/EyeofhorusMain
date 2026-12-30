#!/usr/bin/env node
// Phase 58 (functional only): SIEM runtime chain end-to-end
// (syslog TCP + JSON ingest -> threshold correlation -> alert ->
// auto-case -> assign/escalate/close, tenant isolation, invalid
// triage state refused with no mutation, unique case IDs, honest
// case-delete 404), signature degraded/stale honesty (console
// sanitizes + recomputes agent-reported sources; agent missing-db /
// degraded states), Sentinel loopback depth (off-controls are not
// "Protected", scan file/folder single-flight, quarantine
// list/restore/delete with overwrite refusal), trial/T&C invariants.
// Run: npm run build && node scripts/phase58-siem-signatures-sentinel-e2e.mjs
import { spawn } from 'node:child_process';
import net from 'node:net';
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

// ---------- static invariants ----------
const licensing = read('server/masterLicensing.ts');
check('trial exactly 2 months, one per client, paid per-endpoint, semver version',
  licensing.includes('TRIAL_MONTHS = 2') &&
  licensing.includes('already had its one free trial') &&
  /^\d+\.\d+\.\d+$/.test(JSON.parse(read('package.json')).version));
check('no 15-device lock claim for Horus; T&C legal remedies',
  !read('README.md').includes('15-device lock intact') &&
  /legal remedies/i.test(read('TERMS.md')));
check('static: unique case ids + closed triage vocabulary',
  !read('server.ts').includes('`CASE-${Date.now()}`') &&
  read('server.ts').includes('ALERT_STATUSES') &&
  read('server.ts').includes('CASE_STATUSES'));
check('static: console sanitizes signature sources; agent degraded states',
  read('server/agentChannel.ts').includes('sanitizeSignatureSources') &&
  read('agent/eyeofhorus-agent.mjs').includes('missing-db') &&
  read('agent/eyeofhorus-agent.mjs').includes('last-good DB in use'));

// ---------- live console ----------
const PORT = 3462, BASE = `http://127.0.0.1:${PORT}`, SYSLOG = 5698;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p58-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: String(SYSLOG), DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase58-test-secret-0123456789abcdef',
  AGENT_OFFLINE_AFTER_SEC: '15' };
let child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
let agentChild = null;
const req = async (method, p, token, body, headers = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, json, text };
};
const marker = `phase58-${process.pid}`;
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-300));
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json?.token;
  check('admin login', !!admin);

  // Threshold correlation over real syslog UDP: 2 events no fire, 3rd fires.
  const rule = await req('POST', '/api/rules', admin, {
    description: 'Phase58 burst', level: 12,
    condition: { field: 'message', operator: 'contains', value: marker },
    threshold: { count: 3, windowMinutes: 5, field: 'user' } });
  check('threshold rule created', rule.status === 201, rule.text.slice(0, 200));
  // TCP syslog (same listener/handler; UDP send is EPERM in some sandboxes).
  const sendSyslog = (msg) => new Promise((resolve, reject) => {
    const sock = net.connect(SYSLOG, '127.0.0.1', () => {
      const now = new Date();
      const mon = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][now.getMonth()];
      const pad = (n) => String(n).padStart(2, '0');
      const stamp = `${mon} ${String(now.getDate()).padStart(2, ' ')} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
      sock.end(`<38>${stamp} ws-p58 sshd[123]: ${msg}\n`, resolve);
    });
    sock.on('error', reject);
  });
  const burstAlerts = async () => {
    const r = await req('GET', '/api/security-events?limit=200', admin);
    return (r.json || []).filter((a) => a.rule === 'Phase58 burst');
  };
  await sendSyslog(`${marker} failed password for p58user from 198.51.100.58`);
  await sendSyslog(`${marker} failed password for p58user from 198.51.100.58`);
  await sleep(1200);
  check('syslog x2 below threshold: no correlation alert', (await burstAlerts()).length === 0);
  await sendSyslog(`${marker} failed password for p58user from 198.51.100.58`);
  let burst = [];
  for (let i = 0; i < 20 && !burst.length; i++) { await sleep(500); burst = await burstAlerts(); }
  check('syslog x3 threshold correlation fires alert', burst.length === 1,
    JSON.stringify(burst).slice(0, 200));
  const alert = burst[0];
  const cases1 = (await req('GET', '/api/cases', admin)).json || [];
  const autoCase = cases1.find((c) => (c.alertIds || []).includes(alert?.id));
  check('critical correlation alert auto-creates case', !!autoCase && alert.caseId === autoCase.id);

  // JSON batch: 5 critical distinct hosts -> 5 unique auto-case IDs.
  const batch = await req('POST', '/api/ingest/events', admin, { events:
    [0, 1, 2, 3, 4].map((i) => ({ rule: `Phase58 crit ${i}`,
      message: `${marker} crit ${i}`, level: 13,
      host: { name: `ws-p58-${i}` }, user: { name: `p58crit${i}` },
      timestamp: new Date().toISOString() })) });
  const critAlerts = batch.json?.alerts || [];
  const cases2 = (await req('GET', '/api/cases', admin)).json || [];
  const critCases = cases2.filter((c) =>
    critAlerts.some((a) => (c.alertIds || []).includes(a.id)));
  check('batch criticals: unique case IDs (no Date.now collision)',
    critAlerts.length === 5 && critCases.length === 5 &&
    new Set(critCases.map((c) => c.id)).size === 5,
    critCases.map((c) => c.id).join(','));

  // Triage chain: assign + escalate, invalid state refused, close.
  const esc = await req('PATCH', `/api/security-events/${alert.id}`, admin,
    { status: 'Escalated', assignee: 'analyst@example.com', note: 'escalating' });
  check('alert assign+escalate', esc.status === 200 &&
    esc.json.status === 'Escalated' && esc.json.assignee === 'analyst@example.com');
  const badStatus = await req('PATCH', `/api/security-events/${alert.id}`, admin,
    { status: 'Banana', assignee: 'mallory@example.com' });
  const afterBad = (await req('GET', `/api/security-events?search=${marker}`, admin)).json
    ?.find((a) => a.id === alert.id);
  check('invalid alert status 400 with no mutation',
    badStatus.status === 400 && afterBad?.status === 'Escalated' &&
    afterBad?.assignee === 'analyst@example.com');
  const badAck = await req('POST', `/api/security-events/${alert.id}/acknowledge`, admin,
    { status: 42 });
  check('non-string ack status 400', badAck.status === 400);
  const closed = await req('POST', `/api/security-events/${alert.id}/acknowledge`, admin,
    { status: 'closed' });
  check('alert close normalizes + SLA closed',
    closed.status === 200 && closed.json.status === 'Closed' &&
    closed.json.slaStatus === 'MET/CLOSED', JSON.stringify(closed.json).slice(0, 200));

  const caseEsc = await req('PUT', `/api/cases/${autoCase.id}`, admin,
    { status: 'ESCALATED', owner: 'lead@example.com', priority: 'CRITICAL',
      slaDueAt: '2099-01-01T00:00:00.000Z', dedupeKey: 'spoofed' });
  check('case escalate+assign; SLA/dedupe mass-assign ignored',
    caseEsc.status === 200 && caseEsc.json.status === 'ESCALATED' &&
    caseEsc.json.owner === 'lead@example.com' &&
    !String(caseEsc.json.slaDueAt).startsWith('2099') &&
    caseEsc.json.dedupeKey !== 'spoofed', caseEsc.text.slice(0, 300));
  const badCase = await req('PUT', `/api/cases/${autoCase.id}`, admin,
    { priority: 'WHATEVER', status: 'CLOSED' });
  const caseAfter = ((await req('GET', '/api/cases', admin)).json || [])
    .find((c) => c.id === autoCase.id);
  check('invalid case priority 400 with no mutation',
    badCase.status === 400 && caseAfter?.status === 'ESCALATED');
  const caseClose = await req('PUT', `/api/cases/${autoCase.id}`, admin, { status: 'closed' });
  check('case close normalizes', caseClose.status === 200 && caseClose.json.status === 'CLOSED');
  check('delete missing case 404 (no fake success)',
    (await req('DELETE', '/api/cases/CASE-nope', admin)).status === 404);
  check('delete real case then 404 again',
    (await req('DELETE', `/api/cases/${autoCase.id}`, admin)).status === 200 &&
    (await req('DELETE', `/api/cases/${autoCase.id}`, admin)).status === 404);

  // Tenant isolation across the whole chain.
  await req('POST', '/api/instances', admin, { name: 'Phase58 Tenant', id: 'phase58-tenant' });
  await req('POST', '/api/users', admin, { email: 'client@p58.test',
    password: 'ClientPass123!', role: 'admin', instanceIds: ['phase58-tenant'] });
  const client = (await req('POST', '/api/auth/login', null,
    { email: 'client@p58.test', password: 'ClientPass123!' })).json?.token;
  const clientAlerts = await req('GET', `/api/security-events?search=${marker}`, client);
  const clientCases = await req('GET', '/api/cases', client);
  const clientSearch = await req('GET', `/api/search?q=${marker}`, client);
  check('tenant sees none of master alerts/cases/search',
    !!client && (clientAlerts.json || []).length === 0 &&
    (clientCases.json || []).length === 0 &&
    (clientSearch.json?.alerts || []).length === 0);
  check('cross-tenant alert ack + case delete 404',
    (await req('POST', `/api/security-events/${critAlerts[0].id}/acknowledge`, client, {})).status === 404 &&
    (await req('DELETE', `/api/cases/${critCases[0].id}`, client)).status === 404);

  // Signatures console: agent claims fresh on a 10-day-old DB with an
  // inflated count; console must recompute stale + cap + degraded.
  const trial = await req('POST', '/api/master/trials', admin,
    { clientName: 'Phase58 Co', deviceLimit: 10 });
  check('2-month trial workspace for enrollment', trial.status === 201, trial.text.slice(0, 200));
  const created = await req('POST', '/api/agents', admin,
    { name: 'WS-P58-SIG', platform: 'linux' }, { 'x-instance-id': 'phase58-co' });
  const agentId = created.json?.id, agentKey = created.json?.key;
  check('agent pre-registered', created.status === 201 && !!agentKey, created.text.slice(0, 200));
  await req('POST', '/api/agents/enroll', null,
    { key: agentKey, agentId, name: 'WS-P58-SIG', hostname: 'WS-P58-SIG', platform: 'linux', machineId: 'machine-p58' });
  const oldIso = new Date(Date.now() - 10 * 86400e3).toISOString();
  const hb = await req('POST', `/api/agents/${agentId}/heartbeat`, null, {
    signatures: {
      clamav: { installed: true, totalSignatures: 9000000, dbUpdatedAt: oldIso },
      yara: { installed: true, ruleCount: 100, updatedAt: oldIso },
      hashIoc: { count: 0, configured: false },
      updatedAt: oldIso, stale: false,
      sources: [
        { name: 'ClamAV', kind: 'clamav', count: 999999999999, unit: 'signatures', updatedAt: oldIso, state: 'fresh' },
        { name: 'YARA', kind: 'yara', count: 100, unit: 'rules', updatedAt: oldIso, state: 'fresh' },
        { name: 'x'.repeat(500), kind: 'hashIoc', count: -5, unit: 'hashes', updatedAt: 'not-a-date', state: 'not-configured (free Auth-Key required)' },
      ] } }, { 'x-agent-key': agentKey });
  check('heartbeat accepted', hb.status === 200, hb.text.slice(0, 200));
  const sig = (await req('GET', '/api/signatures/status', admin, undefined, { 'x-instance-id': 'phase58-co' })).json;
  const clamSrc = sig?.sources?.find((s) => s.kind === 'clamav');
  const row = sig?.agents?.find((a) => a.agentId === agentId);
  check('console recomputes stale, caps count, degraded (never fresh on old DB)',
    sig?.degraded === true && sig?.counts?.degraded >= 1 &&
    clamSrc?.states?.stale === 1 && clamSrc?.maxCount === 100000000 &&
    clamSrc?.oldestUpdatedAt === oldIso &&
    row?.sources?.find((s) => s.kind === 'hashIoc')?.count === null &&
    row?.sources?.find((s) => s.kind === 'hashIoc')?.updatedAt === null,
    JSON.stringify(sig).slice(0, 400));
  check('agent online on fresh heartbeat', row?.online === true);

  // ---------- live agent loopback (Sentinel depth) ----------
  const agentDir = path.join(tmp, 'agent');
  fs.mkdirSync(path.join(agentDir, 'state'), { recursive: true });
  const hostsPath = path.join(agentDir, 'hosts');
  fs.writeFileSync(hostsPath, '127.0.0.1 localhost\n');
  // Seed quarantine vault + a degraded signature last-update record.
  const vaultDir = path.join(agentDir, 'state', 'quarantine-vault');
  fs.mkdirSync(vaultDir, { recursive: true });
  const qFile = path.join(tmp, 'quarantined-eicar.txt');
  fs.writeFileSync(path.join(vaultDir, 'q-p58.quarantined'), 'vault-bytes');
  fs.writeFileSync(path.join(agentDir, 'state', 'quarantine.json'), JSON.stringify([{
    id: 'q-p58', originalPath: qFile, vaultPath: path.join(vaultDir, 'q-p58.quarantined'),
    sha256: 'a'.repeat(64), reason: 'phase58 test', quarantinedAt: new Date().toISOString() }]));
  const sigDirPath = path.join(agentDir, 'state', 'signatures');
  fs.mkdirSync(path.join(sigDirPath, 'yara'), { recursive: true });
  fs.writeFileSync(path.join(sigDirPath, 'yara', 'kept.yar'), 'rule KeptRule { condition: true }\n');
  fs.writeFileSync(path.join(sigDirPath, 'yara-sources.json'), JSON.stringify({
    updatedAt: new Date().toISOString(), ruleCount: 1, sources: [],
    lastError: 'yara-forge: HTTP 503' }));
  fs.writeFileSync(path.join(sigDirPath, 'last-update.json'), JSON.stringify({
    at: new Date().toISOString(),
    clamav: { ok: false, error: 'freshclam exit 1' },
    yara: { ok: false, error: 'yara-forge: HTTP 503' }, hashIoc: null }));
  const cfgPath = path.join(agentDir, 'config.json');
  fs.writeFileSync(cfgPath, JSON.stringify({
    server: 'http://127.0.0.1:9', statusPort: 18919,
    agentId: 'phase58-test-agent', key: 'phase58-test-key',
    stateDir: path.join(agentDir, 'state'), dnsHostsPath: hostsPath,
    heartbeatSec: 3600, pollSec: 3600,
    sentinel: { firewall: true, webShield: true, realtime: false } }));
  agentChild = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
    { cwd: root, env: { ...process.env } });
  let agentLog = '';
  agentChild.stdout.on('data', (d) => { agentLog += d; });
  agentChild.stderr.on('data', (d) => { agentLog += d; });
  const ABASE = 'http://127.0.0.1:18919';
  let aStatus = null;
  for (let i = 0; i < 60 && !aStatus; i++) {
    try { aStatus = await (await fetch(`${ABASE}/api/status`)).json(); } catch { /* boot */ }
    if (!aStatus) await sleep(500);
  }
  check('sentinel: realtime OFF is attention, never Protected',
    aStatus?.state === 'attention' &&
    aStatus.alerts?.some((a) => /Realtime protection is OFF/.test(a.message)),
    agentLog.slice(-300) + JSON.stringify(aStatus?.alerts));
  check('sentinel: signature degraded/missing states honest',
    aStatus?.signatures?.degraded === true &&
    aStatus.signatures.sources.some((s) => s.kind === 'clamav' &&
      /not-installed|missing-db|degraded/.test(s.state)) &&
    aStatus.signatures.sources.some((s) => s.kind === 'yara' &&
      /not-installed|degraded/.test(s.state)),
    JSON.stringify(aStatus?.signatures?.sources));
  check('sentinel: quarantine listed without vault path',
    aStatus?.sentinel?.quarantine?.length === 1 &&
    aStatus.sentinel.quarantine[0].id === 'q-p58' &&
    !('vaultPath' in aStatus.sentinel.quarantine[0]));
  const hdr = { method: 'POST', headers: { 'X-Eyeofhorus-Status': '1', 'Content-Type': 'application/json' } };
  check('quarantine restore refused without guard header',
    (await fetch(`${ABASE}/api/quarantine/restore`, { method: 'POST' })).status === 403);
  // Restore refuses to overwrite an existing destination.
  fs.writeFileSync(qFile, 'fixed-version');
  const restoreBlocked = await (await fetch(`${ABASE}/api/quarantine/restore`,
    { ...hdr, body: JSON.stringify({ id: 'q-p58' }) })).json();
  check('quarantine restore refuses overwrite, entry kept',
    restoreBlocked.ok === false && /already exists/.test(restoreBlocked.error || '') &&
    fs.readFileSync(qFile, 'utf8') === 'fixed-version');
  fs.unlinkSync(qFile);
  const restored = await (await fetch(`${ABASE}/api/quarantine/restore`,
    { ...hdr, body: JSON.stringify({ id: 'q-p58' }) })).json();
  check('quarantine restore succeeds to clear path',
    restored.ok === true && fs.readFileSync(qFile, 'utf8') === 'vault-bytes');
  // Scan a chosen folder (EICAR inside) + single-flight + bad path.
  const scanDir = path.join(tmp, 'scanme');
  fs.mkdirSync(scanDir, { recursive: true });
  fs.writeFileSync(path.join(scanDir, 'eicar.txt'),
    'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
  const badPath = await fetch(`${ABASE}/api/scan`,
    { ...hdr, body: JSON.stringify({ path: path.join(tmp, 'does-not-exist') }) });
  check('scan path not found 400', badPath.status === 400);
  const [s1, s2] = await Promise.all([
    fetch(`${ABASE}/api/scan`, { ...hdr, body: JSON.stringify({ path: scanDir }) }).then((r) => r.json()),
    fetch(`${ABASE}/api/scan`, { ...hdr, body: JSON.stringify({ path: scanDir }) }).then((r) => r.json())]);
  check('scan file/folder single-flight',
    [s1, s2].filter((x) => x.started).length === 1 &&
    [s1, s2].filter((x) => x.alreadyRunning).length === 1, JSON.stringify([s1, s2]));
  let lastScan = null;
  for (let i = 0; i < 40; i++) {
    await sleep(500);
    const st = await (await fetch(`${ABASE}/api/status`)).json();
    if (!st.sentinel?.scanRunning && st.lastScan) { lastScan = st.lastScan; break; }
  }
  check('folder scan detects EICAR (real scan)',
    lastScan?.detections >= 1, JSON.stringify(lastScan));
  const page = await (await fetch(`${ABASE}/`)).text();
  check('sentinel page: scan path + quarantine controls, no optimizer/uninstall',
    page.includes('Scan path') && page.includes('/api/quarantine/restore') &&
    !page.includes('System Optimizer') &&
    page.includes('removal only from the web console'));
} finally {
  if (agentChild) agentChild.kill('SIGKILL');
  if (child) child.kill('SIGKILL');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase58-siem-signatures-sentinel: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

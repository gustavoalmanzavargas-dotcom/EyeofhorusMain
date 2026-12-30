#!/usr/bin/env node
// Phase 59 (functional only): SIEM ingest integrity (explicit-id
// idempotency with no correlation double-count, atomic malformed /
// oversized rejection counted as parser errors, stable pagination
// with tenant-scoped totals), signature degraded surfacing, Sentinel
// scan cancel + quarantine audit to console, trial/T&C invariants.
// Run: npm run build && node scripts/phase59-ingest-integrity-sentinel-e2e.mjs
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

// ---------- static invariants ----------
const licensing = read('server/masterLicensing.ts');
check('trial exactly 2 months, one per client, paid per-endpoint, v0.61.0',
  licensing.includes('TRIAL_MONTHS = 2') &&
  licensing.includes('already had its one free trial') &&
  JSON.parse(read('package.json')).version === '0.61.0');
check('no 15-device lock claim for Horus; T&C legal remedies',
  !read('README.md').includes('15-device lock intact') &&
  /legal remedies/i.test(read('TERMS.md')));
check('static: ingest idempotency + atomic validation + stable paging',
  read('server.ts').includes('ingest idempotency') &&
  read('server.ts').includes('nothing was ingested') &&
  read('server/siem/engine.ts').includes('sourceEventId'));
check('static: sentinel scan cancel + quarantine audit; degraded UI',
  read('agent/eyeofhorus-agent.mjs').includes('/api/scan/cancel') &&
  read('agent/eyeofhorus-agent.mjs').includes("kind: 'quarantine'") &&
  read('components/views/AgentsView.tsx').includes('degradedAgents') &&
  read('components/views/AgentsView.tsx').includes('oldestUpdatedAt'));

// ---------- live console ----------
const PORT = 3463, BASE = `http://127.0.0.1:${PORT}`, SYSLOG = 5699;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p59-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: String(SYSLOG), DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase59-test-secret-0123456789abcdef',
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
  return { status: r.status, json, text, headers: r.headers };
};
const marker = `phase59-${process.pid}`;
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

  // Idempotency vs threshold correlation: same producer id x3 must
  // count once (no fire); two more distinct ids reach the threshold.
  await req('POST', '/api/rules', admin, {
    description: 'Phase59 burst', level: 12,
    condition: { field: 'message', operator: 'contains', value: marker },
    threshold: { count: 3, windowMinutes: 5, field: 'user' } });
  const ev = (id) => ({ rule: 'p59-src', message: `${marker} failed password`,
    level: 5, host: { name: 'ws-p59' }, user: { name: 'p59user' },
    sourceEventId: id, timestamp: new Date().toISOString() });
  const first = await req('POST', '/api/ingest/events', admin, ev('evt-1'));
  const dup1 = await req('POST', '/api/ingest/events', admin, ev('evt-1'));
  const dup2 = await req('POST', '/api/ingest/events', admin, ev('evt-1'));
  check('redelivery returns duplicate + original event, no new alert',
    first.status === 201 && dup1.status === 200 && dup1.json?.duplicate === true &&
    dup2.json?.duplicate === true &&
    dup1.json?.event?.id === first.json?.eventId &&
    (dup1.json?.alerts || []).length === 0,
    JSON.stringify([first.status, dup1.json]).slice(0, 300));
  const burst = async () => ((await req('GET', '/api/security-events?limit=200', admin)).json || [])
    .filter((a) => a.rule === 'Phase59 burst');
  check('duplicate x2 does not double-count toward threshold', (await burst()).length === 0);
  const batchDup = await req('POST', '/api/ingest/events', admin,
    { events: [ev('evt-2'), ev('evt-2'), ev('evt-3')] });
  check('batch duplicate counted honestly (2 ingested, 1 duplicate)',
    batchDup.status === 201 && batchDup.json?.ingested === 2 &&
    batchDup.json?.duplicates === 1, batchDup.text.slice(0, 200));
  check('3 distinct events fire correlation exactly once', (await burst()).length === 1);

  // Same id in another tenant is NOT a duplicate.
  await req('POST', '/api/instances', admin, { name: 'Phase59 Tenant', id: 'phase59-tenant' });
  await req('POST', '/api/users', admin, { email: 'client@p59.test',
    password: 'ClientPass123!', role: 'admin', instanceIds: ['phase59-tenant'] });
  const client = (await req('POST', '/api/auth/login', null,
    { email: 'client@p59.test', password: 'ClientPass123!' })).json?.token;
  const clientEv = await req('POST', '/api/ingest/events', client, ev('evt-1'));
  check('same sourceEventId in another tenant ingests normally',
    !!client && clientEv.status === 201 && !clientEv.json?.duplicate,
    clientEv.text.slice(0, 200));
  const clientSearch = await req('GET', `/api/search?q=${marker}`, client);
  check('tenant search totals scoped to own events',
    clientSearch.json?.totals?.alerts === 1, JSON.stringify(clientSearch.json?.totals));

  // Atomic validation: malformed/oversized reject everything.
  const health0 = (await req('GET', '/api/data-health', admin)).json;
  const badBatch = await req('POST', '/api/ingest/events', admin, { events: [
    { rule: 'p59-bad', message: `${marker}-atomic should not store`, level: 5 },
    'not-an-object'] });
  const atomicSearch = await req('GET', `/api/search?q=${marker}-atomic`, admin);
  check('malformed batch 400 with NO partial mutation',
    badBatch.status === 400 && atomicSearch.json?.totals?.alerts === 0,
    badBatch.text.slice(0, 200));
  const oversized = await req('POST', '/api/ingest/events', admin,
    { message: `${marker}-big ${'x'.repeat(300 * 1024)}`, level: 5 });
  const notArray = await req('POST', '/api/ingest/events', admin, { events: 'nope' });
  const emptyBatch = await req('POST', '/api/ingest/events', admin, { events: [] });
  const badId = await req('POST', '/api/ingest/events', admin,
    { message: `${marker} bad id`, sourceEventId: { nested: true } });
  check('oversized 413; events-not-array/empty/bad-id 400',
    oversized.status === 413 && notArray.status === 400 &&
    emptyBatch.status === 400 && badId.status === 400,
    JSON.stringify([oversized.status, notArray.status, emptyBatch.status, badId.status]));
  const health1 = (await req('GET', '/api/data-health', admin)).json;
  check('rejections counted as parser errors; duplicates counted',
    health1.summary.parserErrors >= (health0.summary.parserErrors || 0) + 5 &&
    health1.summary.duplicates >= 3,
    JSON.stringify(health1.summary));

  // Stable pagination over a same-timestamp batch.
  const pageMarker = `${marker}-page`;
  const ts = new Date().toISOString();
  await req('POST', '/api/ingest/events', admin, { events:
    [0, 1, 2, 3, 4, 5, 6].map((i) => ({ rule: 'p59-page',
      message: `${pageMarker} item ${i}`, level: 5, timestamp: ts,
      host: { name: `ws-page-${i}` }, user: { name: `page${i}` } })) });
  const pages = [];
  let totalHeader = null;
  for (const offset of [0, 3, 6]) {
    const r = await req('GET',
      `/api/security-events?search=${pageMarker}&limit=3&offset=${offset}`, admin);
    totalHeader = r.headers.get('x-total-count');
    pages.push(...(r.json || []));
  }
  check('alert pagination: 7 same-ts, no dup/skip, X-Total-Count',
    pages.length === 7 && new Set(pages.map((a) => a.id)).size === 7 &&
    totalHeader === '7', `pages=${pages.length} total=${totalHeader}`);
  const searchPages = [];
  let searchTotals = null;
  for (const offset of [0, 3, 6]) {
    const r = await req('GET', `/api/search?q=${pageMarker}&limit=3&offset=${offset}`, admin);
    searchTotals = r.json?.totals;
    searchPages.push(...(r.json?.alerts || []));
  }
  check('search pagination: totals match, pages union exactly',
    searchTotals?.alerts === 7 && searchPages.length === 7 &&
    new Set(searchPages.map((a) => a.id)).size === 7,
    JSON.stringify(searchTotals));

  // Quarantine audit telemetry lands on the agent record.
  const trial = await req('POST', '/api/master/trials', admin,
    { clientName: 'Phase59 Co', deviceLimit: 10 });
  check('2-month trial workspace for enrollment', trial.status === 201, trial.text.slice(0, 200));
  const created = await req('POST', '/api/agents', admin,
    { name: 'WS-P59', platform: 'linux' }, { 'x-instance-id': 'phase59-co' });
  const agentId = created.json?.id, agentKey = created.json?.key;
  await req('POST', '/api/agents/enroll', null,
    { key: agentKey, agentId, name: 'WS-P59', hostname: 'WS-P59', platform: 'linux', machineId: 'machine-p59' });
  const audit = await req('POST', `/api/agents/${agentId}/telemetry`, null,
    { kind: 'quarantine', quarantine: { action: 'restore', id: 'q-p59',
      originalPath: '/tmp/p59-file.txt', at: new Date().toISOString(), source: 'sentinel' } },
    { 'x-agent-key': agentKey });
  const agents = (await req('GET', '/api/agents', admin, undefined,
    { 'x-instance-id': 'phase59-co' })).json || [];
  const row = (Array.isArray(agents) ? agents : agents.agents || [])
    .find((a) => a.id === agentId);
  check('quarantine restore audited to console agent record',
    audit.status === 200 &&
    row?.quarantineAudit?.some((q) => q.action === 'restore' && q.id === 'q-p59'),
    JSON.stringify(row?.quarantineAudit));

  // ---------- live agent loopback (scan cancel) ----------
  const agentDir = path.join(tmp, 'agent');
  fs.mkdirSync(path.join(agentDir, 'state'), { recursive: true });
  const hostsPath = path.join(agentDir, 'hosts');
  fs.writeFileSync(hostsPath, '127.0.0.1 localhost\n');
  const seededScanAt = '2026-01-01T00:00:00.000Z';
  fs.writeFileSync(path.join(agentDir, 'state', 'last-scan.json'), JSON.stringify({
    finishedAt: seededScanAt, filesScanned: 42, detections: [] }));
  const scanDir = path.join(tmp, 'many');
  fs.mkdirSync(scanDir, { recursive: true });
  for (let i = 0; i < 20000; i++)
    fs.writeFileSync(path.join(scanDir, `f${i}.txt`), `content ${i} ${'y'.repeat(200)}`);
  const cfgPath = path.join(agentDir, 'config.json');
  fs.writeFileSync(cfgPath, JSON.stringify({
    server: 'http://127.0.0.1:9', statusPort: 18920,
    agentId: 'phase59-test-agent', key: 'phase59-test-key',
    stateDir: path.join(agentDir, 'state'), dnsHostsPath: hostsPath,
    heartbeatSec: 3600, pollSec: 3600,
    sentinel: { firewall: true, webShield: true, realtime: true } }));
  agentChild = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
    { cwd: root, env: { ...process.env } });
  let agentLog = '';
  agentChild.stdout.on('data', (d) => { agentLog += d; });
  agentChild.stderr.on('data', (d) => { agentLog += d; });
  const ABASE = 'http://127.0.0.1:18920';
  let aStatus = null;
  for (let i = 0; i < 60 && !aStatus; i++) {
    try { aStatus = await (await fetch(`${ABASE}/api/status`)).json(); } catch { /* boot */ }
    if (!aStatus) await sleep(500);
  }
  check('sentinel status up', !!aStatus, agentLog.slice(-300));
  const hdr = { method: 'POST', headers: { 'X-Eyeofhorus-Status': '1', 'Content-Type': 'application/json' } };
  check('cancel with no scan running is honest',
    (await (await fetch(`${ABASE}/api/scan/cancel`, { ...hdr, body: '{}' })).json())
      .cancelling === false);
  check('cancel refused without guard header',
    (await fetch(`${ABASE}/api/scan/cancel`, { method: 'POST' })).status === 403);
  const started = await (await fetch(`${ABASE}/api/scan`,
    { ...hdr, body: JSON.stringify({ path: scanDir }) })).json();
  check('scan started', started.started === true, JSON.stringify(started));
  const cancel = await (await fetch(`${ABASE}/api/scan/cancel`,
    { ...hdr, body: '{}' })).json();
  check('cancel accepted while running', cancel.cancelling === true, JSON.stringify(cancel));
  let finalStatus = null;
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    const st = await (await fetch(`${ABASE}/api/status`)).json();
    if (!st.sentinel?.scanRunning && st.sentinel?.scanResult) { finalStatus = st; break; }
  }
  check('scan cancelled, slot freed, partial count honest',
    finalStatus?.sentinel?.scanResult?.cancelled === true &&
    finalStatus.sentinel.scanResult.filesScanned < 20000,
    JSON.stringify(finalStatus?.sentinel?.scanResult));
  check('cancelled scan does not overwrite last completed scan',
    finalStatus?.lastScan?.finishedAt === seededScanAt &&
    finalStatus?.lastScan?.filesScanned === 42,
    JSON.stringify(finalStatus?.lastScan));
  const page = await (await fetch(`${ABASE}/`)).text();
  check('sentinel page: cancel control, no optimizer/uninstall',
    page.includes('Cancel scan') && !page.includes('System Optimizer') &&
    page.includes('removal only from the web console'));
} finally {
  if (agentChild) agentChild.kill('SIGKILL');
  if (child) child.kill('SIGKILL');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase59-ingest-integrity-sentinel: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

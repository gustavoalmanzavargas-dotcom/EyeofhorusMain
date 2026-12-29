#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 8B E2E: Oracle summary persistence/history/search, scheduled
// daily briefing + shift handover with real delivery through the
// configured alerting channels (local webhook/Slack/Teams receivers +
// a local SMTP server; honest not-configured before that), and
// correlation scale (5,000 seeded alerts, entity-bucketed timing,
// pagination) with persisted incident clusters whose IDs stay stable
// across recomputes, growth, and restart. Tenant isolation + viewer
// read-only throughout.
// Run: npm run build && node scripts/oracle-correlation-scale-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import net from 'net';
import os from 'os';
import path from 'path';

const PORT = 3491, BASE = `http://127.0.0.1:${PORT}`;
const HOOK_PORT = 3492, SMTP_PORT = 3493;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p8b-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5591', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  DETECTION_INTERVAL_MS: '5000',
  // Neural triage off for this scale run: with it on, every escalated
  // alert queues a full state persist (neural KV is ~1.5MB), which
  // makes 5k API seeding take minutes (measured: batch 4 = 115s).
  // Correlation/Oracle behavior under test is independent of triage;
  // severity rationale is covered by oracle-summaries-e2e.
  NEURAL_ENABLED: 'false',
  ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true' };
delete env.GEMINI_API_KEY;

// Local delivery receivers (real HTTP + real SMTP conversation).
const received = { webhook: [], slack: [], teams: [], email: [] };
const hookServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    const bucket = req.url.startsWith('/slack') ? 'slack'
      : req.url.startsWith('/teams') ? 'teams' : 'webhook';
    received[bucket].push(json || body);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
});
const smtpServer = net.createServer((socket) => {
  let buf = '', inData = false, data = '';
  socket.on('error', () => {});
  socket.write('220 localhost ESMTP p8b-test\r\n');
  socket.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
      if (inData) {
        if (line === '.') {
          inData = false; received.email.push(data); data = '';
          socket.write('250 OK queued\r\n');
        } else data += line + '\n';
        continue;
      }
      const cmd = line.split(' ')[0].toUpperCase();
      if (cmd === 'EHLO' || cmd === 'HELO') socket.write('250 localhost\r\n');
      else if (cmd === 'MAIL' || cmd === 'RCPT' || cmd === 'RSET') socket.write('250 OK\r\n');
      else if (cmd === 'DATA') { inData = true; socket.write('354 End with . on its own line\r\n'); }
      else if (cmd === 'QUIT') { socket.write('221 Bye\r\n'); socket.end(); }
      else socket.write('250 OK\r\n');
    }
  });
});

let srv = null, log = '';
function start() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
}
async function stop() {
  if (!srv) return;
  const done = new Promise((r) => srv.once('exit', r));
  srv.kill('SIGTERM');
  await Promise.race([done, new Promise((r) => setTimeout(r, 8000))]);
  srv = null;
}
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, { token, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const poll = async (fn, timeoutMs = 30000) => {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    const v = await fn();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 1000));
  }
  return null;
};

try {
  await new Promise((r) => hookServer.listen(HOOK_PORT, '127.0.0.1', r));
  await new Promise((r) => smtpServer.listen(SMTP_PORT, '127.0.0.1', r));
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated history/schedules/clusters 401',
    (await req('GET', '/api/oracle/history')).status === 401 &&
    (await req('GET', '/api/oracle/schedules')).status === 401 &&
    (await req('GET', '/api/correlation/clusters')).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));

  const status0 = (await req('GET', '/api/oracle/status', { token: admin })).json;
  check('status: history/schedule capabilities, channels honestly not configured',
    status0.capabilities.includes('summary-history') &&
    status0.capabilities.includes('scheduled-briefing') &&
    status0.history.stored === 0 &&
    status0.deliveryChannels.webhook.configured === false &&
    status0.deliveryChannels.email.configured === false &&
    status0.deliveryChannels.slack.configured === false &&
    status0.deliveryChannels.pagerduty.configured === false &&
    status0.deliveryChannels.jira.configured === false,
    JSON.stringify(status0.deliveryChannels));

  // Seed real records.
  const crit = await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Failed password for alice from 203.0.113.9 port 22 ssh2',
    level: 12, rule: 'SSH brute force', technique: 'T1110.001',
    tactic: 'Credential Access', host: { name: 'p8-host-1' },
    user: { name: 'alice' }, source_ip: '203.0.113.9' } });
  const critId = crit.json.id;
  const manual = await req('POST', '/api/cases', { token: admin, body: {
    title: 'P8B incident', priority: 'HIGH', owner: '',
    description: 'Investigate SSH activity on p8-host-1',
    alertIds: [critId] } });
  const caseId = manual.json.id;
  check('seeded alert + case', crit.status === 201 && manual.status === 201);

  // Persistence + dedupe + history/search/retrieve.
  const cs1 = (await req('GET', `/api/oracle/summaries/case/${caseId}`,
    { token: admin })).json;
  check('case summary persisted with id + citations preserved',
    cs1.persisted === true && !!cs1.summaryId &&
    cs1.text.includes(`[alert:${critId}]`) &&
    cs1.citations.some((c) => c.type === 'alert' && c.id === critId),
    JSON.stringify(cs1).slice(0, 300));
  const cs2 = (await req('GET', `/api/oracle/summaries/case/${caseId}`,
    { token: admin })).json;
  check('identical summary deduplicates to same history record',
    cs2.summaryId === cs1.summaryId && cs2.deduplicated === true);
  const chat = (await req('POST', '/api/oracle/chat', { token: admin,
    body: { query: `Summarize case ${caseId}` } })).json;
  check('chat structured summary persisted (same record)',
    chat.summary?.summaryId === cs1.summaryId && chat.summary?.persisted === true);
  const hist = (await req('GET', '/api/oracle/history', { token: admin })).json;
  check('history lists persisted summaries with meta + snippet',
    hist.total >= 1 && hist.summaries.some((r) => r.id === cs1.summaryId &&
      r.kind === 'case' && r.snippet.length > 0), JSON.stringify(hist).slice(0, 300));
  const search = (await req('GET', '/api/oracle/history?q=p8-host-1',
    { token: admin })).json;
  check('history search finds by host in text/citations',
    search.summaries.some((r) => r.id === cs1.summaryId));
  check('history search no-match is honest empty, kind filter works',
    (await req('GET', '/api/oracle/history?q=zzz-no-such-thing',
      { token: admin })).json.total === 0 &&
    (await req('GET', '/api/oracle/history?kind=daily-briefing',
      { token: admin })).json.summaries.every((r) => r.kind === 'daily-briefing'));
  const retrieved = (await req('GET', `/api/oracle/history/${cs1.summaryId}`,
    { token: admin })).json;
  check('history retrieve returns full grounded text',
    retrieved.id === cs1.summaryId && retrieved.text === cs1.text &&
    retrieved.grounded === true);
  check('history unknown id 404, bad from 400',
    (await req('GET', '/api/oracle/history/oracle-nope',
      { token: admin })).status === 404 &&
    (await req('GET', '/api/oracle/history?from=not-a-date',
      { token: admin })).status === 400);

  // Schedule validation + honest not-configured delivery.
  check('schedule validation 400s (kind/channels/time/interval)',
    (await req('POST', '/api/oracle/schedules', { token: admin,
      body: { kind: 'weekly' } })).status === 400 &&
    (await req('POST', '/api/oracle/schedules', { token: admin,
      body: { kind: 'daily-briefing', channels: ['carrier-pigeon'] } })).status === 400 &&
    (await req('POST', '/api/oracle/schedules', { token: admin,
      body: { kind: 'daily-briefing', timeUtc: '25:99' } })).status === 400 &&
    (await req('POST', '/api/oracle/schedules', { token: admin,
      body: { kind: 'shift-handover', everyMinutes: 0 } })).status === 400);
  const disabled = (await req('POST', '/api/oracle/schedules', { token: admin,
    body: { kind: 'daily-briefing', timeUtc: '06:00', enabled: false,
      channels: ['webhook', 'email'], name: 'P8B not-configured probe' } })).json;
  const probeRun = (await req('POST',
    `/api/oracle/schedules/${disabled.id}/run-now`, { token: admin, body: {} })).json;
  check('run-now before channel config: persisted, delivery honest not-configured',
    !!probeRun.summary?.id && probeRun.delivery.results.length === 2 &&
    probeRun.delivery.results.every((r) => r.ok === false &&
      r.configured === false && /Not delivered/.test(r.error)),
    JSON.stringify(probeRun.delivery));
  check('nothing actually sent while not configured',
    received.webhook.length === 0 && received.email.length === 0);

  // Configure real delivery channels (local receivers).
  await req('PUT', '/api/config', { token: admin, body: {
    webhookEnabled: true, webhookUrl: `http://127.0.0.1:${HOOK_PORT}/hook`,
    alertThresholdLevel: 15, emailNotifications: true,
    adminEmail: 'soc@example.com' } });
  await req('PUT', '/api/integrations', { token: admin, body: {
    email: { host: '127.0.0.1', port: String(SMTP_PORT),
      from: 'oracle@example.com', to: 'soc@example.com' },
    chat: { enabled: true, minAlertLevel: '15',
      slackWebhook: `http://127.0.0.1:${HOOK_PORT}/slack`,
      teamsWebhook: `http://127.0.0.1:${HOOK_PORT}/teams` } } });
  const status1 = (await req('GET', '/api/oracle/status', { token: admin })).json;
  check('status: all summary channels now configured',
    ['webhook', 'email', 'slack', 'teams'].every(
      (c) => status1.deliveryChannels[c].configured === true),
    JSON.stringify(status1.deliveryChannels));

  // Scheduled daily briefing (catch-up: 00:00 UTC already passed today)
  // + scheduled shift handover (first run on next tick, history only).
  const daily = (await req('POST', '/api/oracle/schedules', { token: admin,
    body: { kind: 'daily-briefing', timeUtc: '00:00',
      channels: ['webhook', 'email', 'slack'], name: 'P8B daily' } })).json;
  check('daily schedule created with next run', daily.status !== 400 &&
    !!daily.id && !!daily.nextRunAt, JSON.stringify(daily).slice(0, 200));
  const handover = (await req('POST', '/api/oracle/schedules', { token: admin,
    body: { kind: 'shift-handover', everyMinutes: 720, hours: 12,
      channels: [], name: 'P8B handover' } })).json;
  const scheduledDaily = await poll(async () => {
    const h = (await req('GET',
      '/api/oracle/history?kind=daily-briefing&limit=20', { token: admin })).json;
    return h.summaries.find((r) => r.trigger === 'scheduled' &&
      r.scheduleId === daily.id);
  }, 40000);
  check('scheduled daily briefing generated + persisted by scheduler',
    !!scheduledDaily, log.slice(-300));
  check('scheduled briefing delivered via webhook+email+slack for real',
    received.webhook.some((w) => w?.type === 'oracle-summary' &&
      w.summary.id === scheduledDaily.id &&
      w.summary.text.includes('[alert:')) &&
    received.email.some((e) => /Eyeofhorus Oracle/.test(e) &&
      e.includes('Daily SOC briefing')) &&
    received.slack.some((s) => /Daily SOC briefing/.test(s?.text || '')),
    `hook=${received.webhook.length} email=${received.email.length} slack=${received.slack.length}`);
  const dailyAfter = (await req('GET', '/api/oracle/schedules',
    { token: admin })).json.schedules.find((s) => s.id === daily.id);
  check('schedule records last run + delivery results + next run',
    dailyAfter.lastSummaryId === scheduledDaily.id &&
    dailyAfter.lastDelivery.results.every((r) => r.ok === true) &&
    !!dailyAfter.nextRunAt, JSON.stringify(dailyAfter.lastDelivery));
  const scheduledHandover = await poll(async () => {
    const h = (await req('GET',
      '/api/oracle/history?kind=shift-handover&limit=20', { token: admin })).json;
    return h.summaries.find((r) => r.trigger === 'scheduled' &&
      r.scheduleId === handover.id);
  }, 40000);
  check('scheduled handover generated, history-only delivery stated',
    !!scheduledHandover &&
    /persisted to Oracle history only/.test(
      scheduledHandover.delivery?.note || ''),
    JSON.stringify(scheduledHandover?.delivery));

  // Manual run + re-deliver + ES schedule.
  const runNow = (await req('POST', `/api/oracle/schedules/${daily.id}/run-now`,
    { token: admin, body: {} })).json;
  check('run-now forces a fresh summary + delivery',
    !!runNow.summary?.id && runNow.summary.id !== scheduledDaily.id &&
    runNow.delivery.results.every((r) => r.ok === true));
  const deliver = (await req('POST',
    `/api/oracle/history/${cs1.summaryId}/deliver`,
    { token: admin, body: { channels: ['teams'] } })).json;
  check('history re-deliver via Teams for real',
    deliver.delivery.results[0].ok === true &&
    received.teams.some((t) => /Case summary/.test(t?.title || '')));
  check('deliver invalid channel 400',
    (await req('POST', `/api/oracle/history/${cs1.summaryId}/deliver`,
      { token: admin, body: { channels: ['carrier-pigeon'] } })).status === 400);
  const jiraNc = (await req('POST',
    `/api/oracle/history/${cs1.summaryId}/deliver`,
    { token: admin, body: { channels: ['jira', 'pagerduty'] } })).json;
  check('deliver via unconfigured jira/pagerduty honest not_configured',
    jiraNc.delivery.results.length === 2 && jiraNc.delivery.results.every(
      (r) => r.configured === false && r.statusLabel === 'not_configured'
        && !r.deliveryRecordId),
    JSON.stringify(jiraNc.delivery.results));
  const esSched = (await req('POST', '/api/oracle/schedules', { token: admin,
    body: { kind: 'shift-handover', everyMinutes: 720, lang: 'es',
      enabled: false, channels: [], name: 'P8B entrega ES' } })).json;
  const esRun = (await req('POST', `/api/oracle/schedules/${esSched.id}/run-now`,
    { token: admin, body: {} })).json;
  check('ES scheduled handover summary in Spanish',
    /Entrega de turno/.test(esRun.summary?.text || '') &&
    esRun.summary?.lang === 'es');
  check('history search finds ES summary',
    (await req('GET', '/api/oracle/history?q=Entrega%20de%20turno',
      { token: admin })).json.summaries.some((r) => r.id === esRun.summary.id));

  // Tenant isolation + viewer.
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'p8-tenant', name: 'P8 Tenant' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-p8@test.local', password: 'OperatorPass123!',
    role: 'operator', instanceIds: ['p8-tenant'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-p8@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const op = await loginAs('op-p8@test.local', 'OperatorPass123!');
  const viewer = await loginAs('view-p8@test.local', 'ViewerPass123!');
  check('tenant history/schedules empty, no default leak',
    (await req('GET', '/api/oracle/history', { token: op })).json.total === 0 &&
    (await req('GET', '/api/oracle/schedules', { token: op })).json.schedules.length === 0);
  check('tenant cannot retrieve/deliver/delete default history or schedules',
    (await req('GET', `/api/oracle/history/${cs1.summaryId}`,
      { token: op })).status === 404 &&
    (await req('POST', `/api/oracle/history/${cs1.summaryId}/deliver`,
      { token: op, body: { channels: ['webhook'] } })).status === 404 &&
    (await req('POST', `/api/oracle/schedules/${daily.id}/run-now`,
      { token: op, body: {} })).status === 404);
  check('viewer reads history/schedules, cannot create/run/deliver',
    (await req('GET', '/api/oracle/history', { token: viewer })).status === 200 &&
    (await req('GET', '/api/oracle/schedules', { token: viewer })).status === 200 &&
    (await req('POST', '/api/oracle/schedules', { token: viewer,
      body: { kind: 'daily-briefing' } })).status === 403 &&
    (await req('POST', `/api/oracle/schedules/${daily.id}/run-now`,
      { token: viewer, body: {} })).status === 403 &&
    (await req('POST', '/api/correlation/recompute',
      { token: viewer, body: {} })).status === 403);
  check('operator cannot delete history (admin-only delete)',
    (await req('DELETE', `/api/oracle/history/${cs1.summaryId}`,
      { token: op })).status === 403);

  // ---- Correlation scale: seed 5,000 alerts (100 groups x 50) ----
  // Stop per-alert email/webhook dispatch first (summary delivery is
  // already proven; alert dispatch thresholds are a separate surface).
  await req('PUT', '/api/config', { token: admin, body: {
    webhookEnabled: false, emailNotifications: false } });
  const GROUPS = 100, PER = 50, TOTAL = GROUPS * PER;
  const now = Date.now();
  let ingested = 0;
  const seedStart = Date.now();
  for (let batch = 0; batch < TOTAL / 500; batch++) {
    const events = [];
    for (let k = 0; k < 500; k++) {
      const n = batch * 500 + k;
      const g = Math.floor(n / PER), i = n % PER;
      events.push({
        // Level 4: AI-handled band (1-6), so seeding does not fire 5,000
        // severity-7+ escalations/webhooks; correlation scoring is
        // entity-based and independent of alert level.
        rule: `Scale rule ${g}`, message: `scale event ${g}-${i}`, level: 4,
        host: { name: `scale-host-${g}-${i}` },
        user: { name: `scale-user-${g}` },
        source_ip: `198.51.${g}.${i + 1}`,
        domainName: `scale-${g}.example`,
        technique: 'T1078', tactic: 'Initial Access',
        timestamp: new Date(now - (PER - i) * 20 * 60000).toISOString(),
      });
    }
    const r = await req('POST', '/api/ingest/events', { token: admin,
      body: { events } });
    if (r.status !== 201) throw new Error(`seed batch ${batch}: ${r.status} ${r.text.slice(0, 200)}`);
    ingested += r.json.ingested;
    console.log(`INFO seeded ${ingested}/${TOTAL} (${Date.now() - seedStart}ms)`);
  }
  const seedMs = Date.now() - seedStart;
  check(`seeded ${TOTAL} alerts via batch ingest`, ingested === TOTAL,
    `ingested=${ingested} seedMs=${seedMs}`);
  console.log(`INFO seedMs=${seedMs}`);

  const recompute = (await req('POST', '/api/correlation/recompute',
    { token: admin, body: {} })).json;
  console.log(`INFO recompute considered=${recompute.consideredAlerts} ` +
    `total=${recompute.totalAlerts} clusters=${recompute.clusterCount} ` +
    `buckets=${recompute.entityBuckets} pairs=${recompute.candidatePairs} ` +
    `computeMs=${recompute.computeMs} totalMs=${recompute.totalMs}`);
  check('default consideration is 5,000 alerts (not 500)',
    recompute.limit === 5000 && recompute.consideredAlerts === 5000 &&
    recompute.totalAlerts >= TOTAL, JSON.stringify(recompute).slice(0, 300));
  check('5k correlation finds the 100 seeded clusters, fast',
    recompute.clusterCount >= GROUPS && recompute.computeMs < 5000 &&
    recompute.entityBuckets > TOTAL,
    `clusters=${recompute.clusterCount} computeMs=${recompute.computeMs}`);
  const graph = (await req('GET', '/api/incident-graph', { token: admin })).json;
  check('graph paginated: 50 clusters/page, nodes bounded, truncation honest',
    graph.clusters.length === 50 && graph.clusterCount >= GROUPS &&
    graph.nextClusterOffset === 50 && graph.nodesTruncated === true &&
    graph.nodes.filter((n) => n.type === 'alert').length <= 525 &&
    graph.consideredAlerts === 5000,
    `clusters=${graph.clusters.length}/${graph.clusterCount} nodes=${graph.nodes.length}`);
  const graph2 = (await req('GET', '/api/incident-graph?clusterOffset=50',
    { token: admin })).json;
  check('graph cluster page 2 disjoint from page 1',
    graph2.clusters.length >= 50 &&
    !graph2.clusters.some((c) => graph.clusters.some((x) => x.id === c.id)));
  const paged = (await req('POST', '/api/correlation/recompute',
    { token: admin, body: { limit: 100, offset: 4900 } })).json;
  check('offset pagination reaches older alerts honestly',
    paged.consideredAlerts === 100 && paged.offset === 4900 &&
    paged.truncated === true && paged.nextOffset === 5000,
    JSON.stringify(paged).slice(0, 200));
  check('correlation limit validation (20000 max)',
    (await req('GET', '/api/incident-graph?limit=20001',
      { token: admin })).status === 400 &&
    (await req('GET', '/api/incident-graph?limit=20000',
      { token: admin })).status === 200);

  // Stable cluster + story IDs across growth.
  const stories1 = await req('GET',
    '/api/attack-discovery?storyLimit=500', { token: admin });
  const story1 = stories1.json.find((s) =>
    s.affectedEntities.users.includes('scale-user-7'));
  check('story for scale group 7 with stable cluster id + capped stages fields',
    !!story1 && !!story1.clusterId && story1.alertIds.length === PER &&
    story1.totalStages === PER && story1.clusterPersisted === true,
    JSON.stringify(story1).slice(0, 300));
  const joiner = await req('POST', '/api/ingest/events', { token: admin, body: {
    rule: 'Scale rule 7', message: 'scale event 7-joiner', level: 5,
    host: { name: 'scale-host-7-joiner' }, user: { name: 'scale-user-7' },
    source_ip: '198.51.7.250', domainName: 'scale-7.example',
    technique: 'T1078', tactic: 'Initial Access',
    timestamp: new Date().toISOString() } });
  const joinerId = (joiner.json.alerts || [joiner.json])[0].id;
  const stories2 = (await req('GET', '/api/attack-discovery?storyLimit=500',
    { token: admin })).json;
  const story2 = stories2.find((s) => s.alertIds.includes(joinerId));
  check('cluster + story IDs stable after cluster grows by one alert',
    !!story2 && story2.clusterId === story1.clusterId &&
    story2.id === story1.id && story2.alertIds.length === PER + 1,
    `${story1.id}/${story1.clusterId} -> ${story2?.id}/${story2?.clusterId}`);
  const clusterList = (await req('GET',
    `/api/correlation/clusters?q=${encodeURIComponent(story1.clusterId)}`,
    { token: admin })).json;
  check('persisted cluster registry searchable by stable id',
    clusterList.clusters.some((c) => c.id === story1.clusterId &&
      c.alertCount === PER + 1 && c.storyId === story1.id),
    JSON.stringify(clusterList).slice(0, 300));
  const clusterOne = (await req('GET',
    `/api/correlation/clusters/${story1.clusterId}`, { token: admin })).json;
  check('persisted cluster retrievable by id and by story id',
    clusterOne.id === story1.clusterId &&
    (await req('GET', `/api/correlation/clusters/${story1.id}`,
      { token: admin })).json.id === story1.clusterId);
  check('tenant cannot see default clusters',
    (await req('GET', `/api/correlation/clusters/${story1.clusterId}`,
      { token: op })).status === 404 &&
    (await req('GET', '/api/correlation/clusters',
      { token: op })).json.total === 0);

  // Restart: history, schedules, cluster registry all survive.
  await new Promise((r) => setTimeout(r, 1500));
  await stop(); start();
  check('server restarts', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  const histAfter = (await req('GET', `/api/oracle/history/${cs1.summaryId}`,
    { token: admin2 })).json;
  check('summary history survives restart with citations',
    histAfter.id === cs1.summaryId && histAfter.text.includes(`[alert:${critId}]`));
  const schedAfter = (await req('GET', '/api/oracle/schedules',
    { token: admin2 })).json.schedules;
  check('schedules survive restart with last run recorded',
    schedAfter.some((s) => s.id === daily.id &&
      s.lastSummaryId === runNow.summary.id));
  const stories3 = (await req('GET', '/api/attack-discovery?storyLimit=500',
    { token: admin2 })).json;
  const story3 = stories3.find((s) => s.alertIds.includes(joinerId));
  check('cluster + story IDs stable across restart',
    !!story3 && story3.clusterId === story1.clusterId &&
    story3.id === story1.id);
  const recompute2 = (await req('POST', '/api/correlation/recompute',
    { token: admin2, body: {} })).json;
  console.log(`INFO post-restart recompute computeMs=${recompute2.computeMs} ` +
    `considered=${recompute2.consideredAlerts} clusters=${recompute2.clusterCount}`);
  check('post-restart 5k recompute still fast + complete',
    recompute2.consideredAlerts === 5000 && recompute2.computeMs < 5000);

  // Admin delete history + schedule.
  check('admin deletes a history record + schedule',
    (await req('DELETE', `/api/oracle/history/${probeRun.summary.id}`,
      { token: admin2 })).status === 200 &&
    (await req('GET', `/api/oracle/history/${probeRun.summary.id}`,
      { token: admin2 })).status === 404 &&
    (await req('DELETE', `/api/oracle/schedules/${esSched.id}`,
      { token: admin2 })).status === 200);
} catch (e) {
  fail++; console.log('FAIL exception', e.message, log.slice(-600));
} finally {
  await stop();
  hookServer.close(); smtpServer.close();
  console.log(`\noracle-correlation-scale-e2e: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 12 E2E (mock-verified): PagerDuty (Events API v2 routing key)
// and Jira (REST issue create, basic auth email/token) as Oracle
// summary + SOAR delivery targets alongside webhook/SMTP/Slack/Teams.
// Covers honest not_configured without credentials, real payload shape
// at local mock receivers, failure -> persisted dead-letter -> redrive
// (incl. redrive while unconfigured sending nothing), PagerDuty retry
// vs Jira no-auto-retry, secret redaction when a destination echoes
// the credential back, ES summaries, SOAR actions, tenant/viewer
// isolation, and restart persistence. No real PagerDuty/Jira account
// is used or claimed; live delivery needs the operator's routing key
// / Jira site+email+token+project.
// Run: npm run build && node scripts/oracle-pagerduty-jira-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

const PD_KEY = 'fake-pagerduty-routing-key-0123456789';
const JIRA_TOKEN = 'fake-jira-api-token-0123456789';
const JIRA_EMAIL = 'soc-operator@example.com';
const JIRA_AUTH = Buffer.from(`${JIRA_EMAIL}:${JIRA_TOKEN}`).toString('base64');
const apiTexts = []; // every API response body, for secret-echo checks

// --- Mock receivers -------------------------------------------------------
// Failure modes deliberately echo the credential in the response body:
// the server must redact it from results/history instead of echoing it.
const pd = { mode: 'ok', hits: [] };
const pdServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    pd.hits.push({ url: req.url, method: req.method, json,
      idempotencyKey: req.headers['idempotency-key'] });
    if (pd.mode === 'ok') {
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'success', message: 'Event processed',
        dedup_key: json?.dedup_key }));
    } else {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'error',
        message: `mock failure echoing ${json?.routing_key || ''}` }));
    }
  });
});
const jira = { mode: 'ok', hits: [], created: 0 };
const jiraServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    jira.hits.push({ url: req.url, method: req.method, json,
      authorization: req.headers.authorization });
    if (jira.mode === 'ok') {
      jira.created += 1;
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id: String(10000 + jira.created),
        key: `SOC-${jira.created}` }));
    } else {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ errorMessages: [
        `mock failure echoing ${JIRA_TOKEN} ${req.headers.authorization || ''}`] }));
    }
  });
});
await new Promise((r) => pdServer.listen(0, '127.0.0.1', r));
await new Promise((r) => jiraServer.listen(0, '127.0.0.1', r));
const PD_PORT = pdServer.address().port;
const JIRA_PORT = jiraServer.address().port;

let portSeq = 3571;
async function boot(tmp) {
  const PORT = portSeq++;
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5700 + PORT % 100),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'e2e-test-secret-12-0123456789abcdef',
    ALERT_DELIVERY_RETRY_BASE_MS: '10',
    ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true',
    NEURAL_ENABLED: 'false',
    PAGERDUTY_EVENTS_URL: `http://127.0.0.1:${PD_PORT}/v2/enqueue` };
  for (const k of ['GEMINI_API_KEY', 'PAGERDUTY_KEY', 'JIRA_API_TOKEN',
    'JIRA_SITE_URL', 'JIRA_USER_EMAIL', 'JIRA_PROJECT_KEY', 'JIRA_ISSUE_TYPE',
    'SLACK_WEBHOOK_URL', 'TEAMS_WEBHOOK_URL', 'SMTP_HOST']) delete env[k];
  const srv = spawn('node', ['dist/server.cjs'],
    { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => log += d);
  srv.stderr.on('data', (d) => log += d);
  const BASE = `http://127.0.0.1:${PORT}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const req = async (method, p, { token, body } = {}) => {
    const r = await fetch(BASE + p, { method, headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await r.text(); apiTexts.push(text);
    let json = null; try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text };
  };
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  return { srv, req, admin: login.json?.token, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };
const adfText = (doc) => (doc?.content || [])
  .flatMap((p) => (p.content || []).map((c) => c.text || '')).join('\n');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-12-'));
let summaryId = null, pdDeadId = null, jiraDeadId = null;
{
  const { srv, req, admin, log } = await boot(tmp);
  check('admin login', !!admin, log().slice(-300));

  // --- Not configured: honest, sends nothing, records nothing ----------
  const status0 = (await req('GET', '/api/oracle/status', { token: admin })).json;
  check('status: pagerduty/jira honestly not configured with reasons',
    status0.deliveryChannels.pagerduty.configured === false
    && /routing key is not configured/.test(status0.deliveryChannels.pagerduty.detail)
    && status0.deliveryChannels.jira.configured === false
    && /missing site URL, user email, API token, project key/
      .test(status0.deliveryChannels.jira.detail),
    JSON.stringify(status0.deliveryChannels));
  await req('POST', '/api/agents', { token: admin,
    body: { name: 'oracle-host-1', os: 'Linux', ip: '10.0.0.7' } });
  await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Suspicious process on oracle-host-1', level: 12,
    rule: 'Suspicious process tree', tactic: 'Execution',
    host: { name: 'oracle-host-1' } } });
  const briefing = (await req('GET', '/api/oracle/summaries/daily-briefing',
    { token: admin })).json;
  summaryId = briefing.summaryId || briefing.id;
  check('daily briefing persisted', !!summaryId
    && /Daily SOC briefing/.test(briefing.title), JSON.stringify(briefing).slice(0, 200));
  const nc = (await req('POST', `/api/oracle/history/${summaryId}/deliver`,
    { token: admin, body: { channels: ['pagerduty', 'jira'] } })).json;
  check('deliver unconfigured pagerduty/jira: not_configured, no record',
    nc.delivery.results.length === 2 && nc.delivery.results.every((r) =>
      r.ok === false && r.configured === false
      && r.statusLabel === 'not_configured' && !r.deliveryRecordId),
    JSON.stringify(nc.delivery.results));
  check('nothing sent to mocks while unconfigured',
    pd.hits.length === 0 && jira.hits.length === 0);
  const list0 = await req('GET', '/api/oracle/deliveries', { token: admin });
  check('unconfigured attempts create no delivery history',
    list0.json.summary.total === 0);
  const schedNc = await req('POST', '/api/oracle/schedules', { token: admin,
    body: { kind: 'daily-briefing', timeUtc: '06:00', enabled: false,
      channels: ['pagerduty', 'jira'], name: 'P12 channels' } });
  check('schedule accepts pagerduty/jira channels', schedNc.status === 201
    && schedNc.json.channels.join(',') === 'pagerduty,jira',
    schedNc.text.slice(0, 200));
  const testNc = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'jira' } });
  check('alert test-send unconfigured jira honest 400',
    testNc.status === 400 && testNc.json.configured === false);

  // --- Configure both (autoTicket off, thresholds high: explicit
  // Oracle selection must still deliver) --------------------------------
  await req('PUT', '/api/integrations', { token: admin, body: {
    chat: { enabled: true, minAlertLevel: '15', pagerdutyKey: PD_KEY },
    jira: { siteUrl: `http://127.0.0.1:${JIRA_PORT}`,
      userEmail: JIRA_EMAIL, apiToken: JIRA_TOKEN, projectKey: 'SOC',
      issueType: 'Task', autoTicket: false, minAlertLevel: '15' } } });
  const integ = await req('GET', '/api/integrations', { token: admin });
  check('integrations GET masks both secrets',
    !integ.text.includes(PD_KEY) && !integ.text.includes(JIRA_TOKEN)
    && integ.json.chat.pagerdutyKey !== PD_KEY
    && integ.json.jira.apiToken !== JIRA_TOKEN);
  const status1 = (await req('GET', '/api/oracle/status', { token: admin })).json;
  check('status: pagerduty/jira configured, secrets absent',
    status1.deliveryChannels.pagerduty.configured === true
    && status1.deliveryChannels.jira.configured === true
    && !JSON.stringify(status1).includes(PD_KEY)
    && !JSON.stringify(status1).includes(JIRA_TOKEN));

  pd.mode = 'ok'; jira.mode = 'ok'; pd.hits = []; jira.hits = [];
  const ok = (await req('POST', `/api/oracle/history/${summaryId}/deliver`,
    { token: admin, body: { channels: ['pagerduty', 'jira'] } })).json;
  const byCh = Object.fromEntries(ok.delivery.results.map((r) => [r.channel, r]));
  check('oracle pagerduty+jira delivered + recorded',
    byCh.pagerduty.ok === true && byCh.pagerduty.status === 202
    && byCh.pagerduty.statusLabel === 'delivered' && !!byCh.pagerduty.deliveryRecordId
    && byCh.jira.ok === true && byCh.jira.status === 201
    && byCh.jira.statusLabel === 'delivered' && !!byCh.jira.deliveryRecordId,
    JSON.stringify(ok.delivery.results));
  const pdHit = pd.hits[0];
  check('pagerduty Events API v2 payload shape',
    pd.hits.length === 1 && pdHit.method === 'POST'
    && pdHit.url === '/v2/enqueue'
    && pdHit.json.routing_key === PD_KEY
    && pdHit.json.event_action === 'trigger'
    && pdHit.json.dedup_key === `eyeofhorus-oracle-${summaryId}`
    && /\[Cyverax Horus Shield Oracle\] Daily SOC briefing/.test(pdHit.json.payload.summary)
    && pdHit.json.payload.source === 'eyeofhorus-oracle'
    && ['critical', 'error'].includes(pdHit.json.payload.severity)
    && pdHit.json.payload.custom_details.type === 'oracle-summary'
    && pdHit.json.payload.custom_details.id === summaryId
    && pdHit.json.payload.custom_details.text.includes('[alert:')
    && !!pdHit.idempotencyKey,
    JSON.stringify(pdHit?.json).slice(0, 400));
  const jiraHit = jira.hits[0];
  check('jira REST issue-create payload + basic auth email/token',
    jira.hits.length === 1 && jiraHit.method === 'POST'
    && jiraHit.url === '/rest/api/3/issue'
    && jiraHit.authorization === `Basic ${JIRA_AUTH}`
    && jiraHit.json.fields.project.key === 'SOC'
    && jiraHit.json.fields.issuetype.name === 'Task'
    && /\[Cyverax Horus Shield Oracle\] Daily SOC briefing/.test(jiraHit.json.fields.summary)
    && jiraHit.json.fields.description.type === 'doc'
    && adfText(jiraHit.json.fields.description).includes('[alert:'),
    JSON.stringify(jiraHit?.json).slice(0, 400));

  // Scheduled run-now through both channels.
  const run = (await req('POST', `/api/oracle/schedules/${schedNc.json.id}/run-now`,
    { token: admin, body: {} })).json;
  check('schedule run-now delivers via pagerduty+jira',
    run.delivery.results.length === 2
    && run.delivery.results.every((r) => r.ok === true && r.deliveryRecordId),
    JSON.stringify(run.delivery.results));

  // --- PagerDuty failure -> dead letter -> redrive ----------------------
  pd.mode = 'dead'; pd.hits = [];
  const pdFail = (await req('POST', `/api/oracle/history/${summaryId}/deliver`,
    { token: admin, body: { channels: ['pagerduty'] } })).json;
  const pdFailR = pdFail.delivery.results[0];
  pdDeadId = pdFailR.deliveryRecordId;
  check('pagerduty 500 retries x3, dead-letter, echoed key redacted',
    pdFailR.ok === false && pdFailR.configured === true
    && pdFailR.statusLabel === 'dead_letter' && pdFailR.attempts === 3
    && pd.hits.length === 3 && !!pdDeadId
    && !JSON.stringify(pdFailR).includes(PD_KEY)
    && /\[redacted\]/.test(pdFailR.detail || ''),
    JSON.stringify(pdFailR));
  check('pagerduty retries keep one dedup_key + idempotency key',
    new Set(pd.hits.map((h) => h.json.dedup_key)).size === 1
    && new Set(pd.hits.map((h) => h.idempotencyKey)).size === 1);
  const rd1 = await req('POST', `/api/oracle/deliveries/${pdDeadId}/redrive`,
    { token: admin, body: {} });
  check('pagerduty redrive while dead: 502, attempts appended, still dead',
    rd1.status === 502 && rd1.json.statusLabel === 'dead_letter'
    && rd1.json.delivery.attempts.length === 6
    && rd1.json.delivery.redriveCount === 1, rd1.text.slice(0, 300));
  await req('PUT', '/api/integrations', { token: admin,
    body: { chat: { enabled: false } } });
  const hitsBefore = pd.hits.length;
  const rd2 = await req('POST', `/api/oracle/deliveries/${pdDeadId}/redrive`,
    { token: admin, body: {} });
  check('pagerduty redrive while disabled: 501, sends nothing',
    rd2.status === 501 && rd2.json.statusLabel === 'not_configured'
    && pd.hits.length === hitsBefore
    && rd2.json.delivery.attempts.length === 6, rd2.text.slice(0, 300));
  await req('PUT', '/api/integrations', { token: admin,
    body: { chat: { enabled: true } } });
  pd.mode = 'ok';
  const rd3 = await req('POST', `/api/oracle/deliveries/${pdDeadId}/redrive`,
    { token: admin, body: {} });
  check('pagerduty redrive after fix delivers same dedup_key',
    rd3.status === 200 && rd3.json.ok === true
    && rd3.json.delivery.status === 'delivered'
    && pd.hits[pd.hits.length - 1].json.dedup_key
      === `eyeofhorus-oracle-${summaryId}`, rd3.text.slice(0, 300));
  check('pagerduty redrive of delivered refused 409',
    (await req('POST', `/api/oracle/deliveries/${pdDeadId}/redrive`,
      { token: admin, body: {} })).status === 409);

  // --- Jira failure -> dead letter -> redrive (no auto-retry) ----------
  jira.mode = 'dead'; jira.hits = [];
  const jiraFail = (await req('POST', `/api/oracle/history/${summaryId}/deliver`,
    { token: admin, body: { channels: ['jira'] } })).json;
  const jiraFailR = jiraFail.delivery.results[0];
  jiraDeadId = jiraFailR.deliveryRecordId;
  check('jira 500 not auto-retried, dead-letter, echoed token/auth redacted',
    jiraFailR.ok === false && jiraFailR.attempts === 1
    && jira.hits.length === 1 && jiraFailR.statusLabel === 'dead_letter'
    && !!jiraDeadId && !JSON.stringify(jiraFailR).includes(JIRA_TOKEN)
    && !JSON.stringify(jiraFailR).includes(JIRA_AUTH)
    && /\[redacted\]/.test(jiraFailR.detail || ''),
    JSON.stringify(jiraFailR));
  const jrd1 = await req('POST', `/api/oracle/deliveries/${jiraDeadId}/redrive`,
    { token: admin, body: {} });
  check('jira redrive while dead: 502, one more attempt, still dead',
    jrd1.status === 502 && jrd1.json.delivery.attempts.length === 2
    && jira.hits.length === 2, jrd1.text.slice(0, 300));
  await req('PUT', '/api/integrations', { token: admin,
    body: { jira: { siteUrl: '' } } });
  const jrd2 = await req('POST', `/api/oracle/deliveries/${jiraDeadId}/redrive`,
    { token: admin, body: {} });
  check('jira redrive while unconfigured: 501, sends nothing',
    jrd2.status === 501 && jrd2.json.statusLabel === 'not_configured'
    && jira.hits.length === 2
    && jrd2.json.delivery.attempts.length === 2, jrd2.text.slice(0, 300));
  await req('PUT', '/api/integrations', { token: admin,
    body: { jira: { siteUrl: `http://127.0.0.1:${JIRA_PORT}` } } });
  jira.mode = 'ok';
  const createdBefore = jira.created;
  const jrd3 = await req('POST', `/api/oracle/deliveries/${jiraDeadId}/redrive`,
    { token: admin, body: {} });
  check('jira redrive after fix creates the issue, record delivered',
    jrd3.status === 200 && jrd3.json.ok === true
    && jrd3.json.delivery.status === 'delivered'
    && jira.created === createdBefore + 1, jrd3.text.slice(0, 300));

  // --- ES summary through both channels ---------------------------------
  const esSched = (await req('POST', '/api/oracle/schedules', { token: admin,
    body: { kind: 'shift-handover', everyMinutes: 720, hours: 12, lang: 'es',
      enabled: false, channels: ['pagerduty', 'jira'], name: 'P12 ES' } })).json;
  pd.hits = []; jira.hits = [];
  const esRun = (await req('POST', `/api/oracle/schedules/${esSched.id}/run-now`,
    { token: admin, body: {} })).json;
  check('ES handover delivered via pagerduty+jira in Spanish',
    esRun.delivery.results.every((r) => r.ok === true)
    && pd.hits[0].json.payload.custom_details.lang === 'es'
    && /Entrega de turno/.test(pd.hits[0].json.payload.summary)
    && /Entrega de turno/.test(adfText(jira.hits[0].json.fields.description)),
    JSON.stringify(esRun.delivery.results));

  // --- SOAR explicit pagerduty/jira actions ------------------------------
  pd.hits = []; jira.hits = [];
  const pb = (await req('POST', '/api/soar/playbooks', { token: admin, body: {
    name: 'P12 page and ticket', trigger: 'manual', actions: [
      { type: 'pagerduty', level: 13, message: 'SOAR page for {{alert.rule}}' },
      { type: 'jira', level: 13, message: 'SOAR ticket for {{alert.rule}}' },
    ] } })).json;
  const exec = (await req('POST', `/api/soar/playbooks/${pb.id}/execute`,
    { token: admin, body: {} })).json;
  check('SOAR pagerduty+jira actions deliver + record history',
    exec.success === true && exec.results.length === 2
    && exec.results.every((r) => r.ok === true && r.configured === true
      && r.delivery.deliveryRecordId && r.delivery.statusLabel === 'delivered')
    && pd.hits.length === 1 && jira.hits.length === 1
    && pd.hits[0].json.payload.severity === 'critical'
    && /P12 page and ticket/.test(jira.hits[0].json.fields.summary),
    JSON.stringify(exec.results).slice(0, 400));
  // SOAR jira failure dead-letters and redrives via admin history.
  jira.mode = 'dead';
  const pb2 = (await req('POST', '/api/soar/playbooks', { token: admin, body: {
    name: 'P12 jira only', trigger: 'manual',
    actions: [{ type: 'jira', level: 12, message: 'SOAR dead letter probe' }] } })).json;
  const exec2 = (await req('POST', `/api/soar/playbooks/${pb2.id}/execute`,
    { token: admin, body: {} })).json;
  const soarDeadId = exec2.results[0].delivery.deliveryRecordId;
  check('SOAR jira failure is a recorded dead letter, token redacted',
    exec2.success === false && exec2.results[0].ok === false
    && exec2.results[0].delivery.statusLabel === 'dead_letter' && !!soarDeadId
    && !JSON.stringify(exec2).includes(JIRA_TOKEN),
    JSON.stringify(exec2.results).slice(0, 400));
  jira.mode = 'ok';
  const soarRd = await req('POST',
    `/api/alerting/deliveries/${soarDeadId}/redrive`, { token: admin, body: {} });
  check('SOAR dead letter redrives via admin delivery history',
    soarRd.status === 200 && soarRd.json.ok === true
    && soarRd.json.delivery.status === 'delivered', soarRd.text.slice(0, 300));

  // Alert test-sends still work through both channels.
  const testPd = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'pagerduty' } });
  const testJira = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'jira' } });
  check('alert test-sends via pagerduty+jira delivered',
    testPd.json.ok === true && testJira.json.ok === true
    && pd.hits[pd.hits.length - 1].json.dedup_key === 'eyeofhorus-test');

  // --- Tenant/viewer isolation -------------------------------------------
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'tenant-b', name: 'Tenant B' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@b.local', password: 'OperatorPass123!', role: 'operator',
    instanceIds: ['tenant-b'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view@test.local', password: 'ViewerPass123!', role: 'viewer',
    instanceIds: ['default'] } });
  const op = (await req('POST', '/api/auth/login',
    { body: { email: 'op@b.local', password: 'OperatorPass123!' } })).json.token;
  const viewer = (await req('POST', '/api/auth/login',
    { body: { email: 'view@test.local', password: 'ViewerPass123!' } })).json.token;
  const crossList = await req('GET', '/api/oracle/deliveries', { token: op });
  const crossRd = await req('POST', `/api/oracle/deliveries/${pdDeadId}/redrive`,
    { token: op, body: {} });
  check('cross-tenant oracle deliveries hidden (empty list, 404 redrive)',
    crossList.json.deliveries.length === 0 && crossRd.status === 404);
  const viewDeliver = await req('POST',
    `/api/oracle/history/${summaryId}/deliver`,
    { token: viewer, body: { channels: ['pagerduty'] } });
  check('viewer cannot deliver via pagerduty', viewDeliver.status === 403,
    String(viewDeliver.status));
  await stop(srv);
}

// --- Restart persistence ---------------------------------------------------
{
  const { srv, req, admin } = await boot(tmp);
  const list = await req('GET', '/api/oracle/deliveries?limit=200',
    { token: admin });
  const pdRec = list.json.deliveries.find((d) => d.id === pdDeadId);
  const jiraRec = list.json.deliveries.find((d) => d.id === jiraDeadId);
  check('delivery history survives restart (both channels delivered)',
    !!pdRec && pdRec.channel === 'pagerduty' && pdRec.status === 'delivered'
    && pdRec.attempts.length === 7
    && !!jiraRec && jiraRec.channel === 'jira'
    && jiraRec.status === 'delivered' && jiraRec.attempts.length === 3,
    JSON.stringify(list.json.summary));
  const status = (await req('GET', '/api/oracle/status', { token: admin })).json;
  check('channel config survives restart, still masked',
    status.deliveryChannels.pagerduty.configured === true
    && status.deliveryChannels.jira.configured === true);
  await stop(srv);
}

check('secrets never echoed in any API response',
  !apiTexts.some((t) => t.includes(PD_KEY) || t.includes(JIRA_TOKEN)
    || t.includes(JIRA_AUTH)));

pdServer.close(); jiraServer.close();
console.log(`\noracle-pagerduty-jira E2E (mock-verified): ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

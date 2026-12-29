// Integrations reliability E2E (Phase 10C). Boots the built server on a
// throwaway SQLite DB with local mock receivers/upstreams and proves:
// outbound webhook retry/backoff with a stable Idempotency-Key,
// non-retryable 4xx, persistent delivery history + dead-letter +
// redrive (incl. duplicate-redrive refusal and admin-only access),
// honest not-configured channels, Horus Support ticket dead-letter
// after bounded attempts + manual/forced redrive, webhook conflict /
// stale / comment de-duplication, connector GET retry, health-check
// history, and Nexus action / NovaCloud provision idempotency.
// Localhost only. Run: npm run build &&
//   node scripts/integrations-reliability-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

// --- Mock receivers / upstreams -------------------------------------------
const mock = {
  flakyHits: 0, flakyKeys: [], deadHits: 0, deadOk: false, badHits: 0,
  horusHealthFails: 0, horusTicketFail: true, horusPatchFail: false,
  horusCreateKeys: [], horusStatus: 'open',
  nexusActionHits: 0, nexusDeviceFails: 0, nexusDeviceHits: 0,
  novaProvisionHits: 0,
};
const readBody = (req) => new Promise((resolve) => {
  let data = ''; req.on('data', (c) => { data += c; });
  req.on('end', () => { try { resolve(JSON.parse(data || '{}')); } catch { resolve({}); } });
});
const mockSrv = http.createServer(async (req, res) => {
  const url = req.url || '';
  const json = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(obj)); };
  await readBody(req);
  if (url === '/hook/flaky') {
    mock.flakyHits += 1;
    mock.flakyKeys.push(req.headers['idempotency-key'] || '');
    return mock.flakyHits < 3 ? json(500, { error: 'boom' }) : json(200, { ok: true });
  }
  if (url === '/hook/dead') {
    mock.deadHits += 1;
    return mock.deadOk ? json(200, { ok: true }) : json(500, { error: 'down' });
  }
  if (url === '/hook/bad') { mock.badHits += 1; return json(400, { error: 'bad request' }); }
  if (url === '/horus/api/health') {
    if (mock.horusHealthFails > 0) { mock.horusHealthFails -= 1; return json(503, {}); }
    return json(200, { ok: true });
  }
  if (url === '/horus/api/tickets' && req.method === 'POST') {
    mock.horusCreateKeys.push(req.headers['idempotency-key'] || '');
    return mock.horusTicketFail ? json(500, { error: 'support down' })
      : json(201, { id: 'remote-1', status: 'open' });
  }
  if (url.startsWith('/horus/api/tickets/') && req.method === 'PATCH') {
    return mock.horusPatchFail ? json(500, { error: 'patch down' }) : json(200, { ok: true });
  }
  if (url.startsWith('/horus/api/tickets/') && req.method === 'GET') {
    return json(200, { id: 'remote-1', status: mock.horusStatus, assignee: null, comments: [] });
  }
  if (url === '/nexus/api/actions') { mock.nexusActionHits += 1; return json(202, { jobId: 'job-1' }); }
  if (url === '/nexus/api/devices') {
    mock.nexusDeviceHits += 1;
    if (mock.nexusDeviceFails > 0) { mock.nexusDeviceFails -= 1; return json(502, {}); }
    return json(200, { devices: [{ id: 'dev-1', hostname: 'host-1' }] });
  }
  if (url === '/nova/api/instances' && req.method === 'POST') {
    mock.novaProvisionHits += 1; return json(201, { id: 'inst-1' });
  }
  return json(404, { error: 'mock: not found', url });
});
await new Promise((r) => mockSrv.listen(0, '127.0.0.1', r));
const MOCK = `http://127.0.0.1:${mockSrv.address().port}`;

// --- Boot Horus ------------------------------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-intrel-'));
const dbFile = path.join(tmp, 'test.db');
let portSeq = 3480;
async function boot() {
  const PORT = portSeq++;
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5700 + (PORT % 100)),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'intrel-test-secret-0123456789abcdef',
    ALLOW_PRIVATE_OUTBOUND: 'true',
    ALERT_DELIVERY_MAX_ATTEMPTS: '3', ALERT_DELIVERY_RETRY_BASE_MS: '20',
    HORUS_SUPPORT_URL: `${MOCK}/horus`, HORUS_SUPPORT_API_KEY: 'hs-key',
    HORUS_SUPPORT_WEBHOOK_SECRET: 'whsec-test',
    HORUS_SUPPORT_SYNC_MAX_ATTEMPTS: '3', HORUS_SUPPORT_SYNC_RETRY_BASE_MS: '20',
    INTEGRATIONS_SYNC_INTERVAL_MS: '60000', INTEGRATIONS_RETRY_BASE_MS: '20',
    NEXUS_RMM_URL: `${MOCK}/nexus`, NEXUS_RMM_API_KEY: 'nexus-key',
    NOVACLOUD_URL: `${MOCK}/nova`, NOVACLOUD_API_KEY: 'nova-key' };
  delete env.LIGHTNAS_URL; delete env.LIGHTNAS_API_KEY;
  delete env.SLACK_WEBHOOK_URL; delete env.TEAMS_WEBHOOK_URL;
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
  const BASE = `http://127.0.0.1:${PORT}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const req = async (method, p, { token, body, headers } = {}) => {
    const r = await fetch(BASE + p, { method, headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(headers || {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text };
  };
  return { srv, req, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };

let { srv, req } = await boot();
try {
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token, JSON.stringify(login.json));
  const admin = login.json.token;

  // --- Outbound webhook retry: 500, 500, 200 with one idempotency key ---
  await req('PUT', '/api/config', { token: admin, body: {
    webhookUrl: `${MOCK}/hook/flaky`, webhookEnabled: true, alertThresholdLevel: 7 } });
  const flaky = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'webhook' } });
  check('flaky webhook eventually delivered', flaky.status === 200 && flaky.json.ok === true,
    JSON.stringify(flaky.json));
  check('flaky webhook took 3 attempts', flaky.json.attempts === 3 && mock.flakyHits === 3,
    `attempts=${flaky.json.attempts} hits=${mock.flakyHits}`);
  check('idempotency key stable across retries',
    mock.flakyKeys.length === 3 && mock.flakyKeys[0] &&
    mock.flakyKeys.every((k) => k === mock.flakyKeys[0]), JSON.stringify(mock.flakyKeys));
  check('delivery recorded, not dead letter',
    !!flaky.json.deliveryRecordId && flaky.json.deadLetter === false, JSON.stringify(flaky.json));

  // --- Permanent failure -> dead letter -> redrive -----------------------
  await req('PUT', '/api/config', { token: admin, body: {
    webhookUrl: `${MOCK}/hook/dead`, webhookEnabled: true } });
  const dead = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'webhook' } });
  check('dead webhook fails after retries', dead.json.ok === false &&
    dead.json.attempts === 3 && dead.json.deadLetter === true, JSON.stringify(dead.json));
  const deadId = dead.json.deliveryRecordId;
  const list = await req('GET', '/api/alerting/deliveries?status=dead_letter', { token: admin });
  check('dead letter listed with history', list.status === 200 &&
    list.json.summary.deadLetter >= 1 &&
    list.json.deliveries.some((d) => d.id === deadId && d.attempts.length === 3),
    JSON.stringify(list.json?.summary));
  const redriveFail = await req('POST', `/api/alerting/deliveries/${deadId}/redrive`,
    { token: admin, body: {} });
  check('redrive against still-down receiver 502', redriveFail.status === 502 &&
    redriveFail.json.delivery.status === 'dead_letter' &&
    redriveFail.json.delivery.attempts.length === 6, JSON.stringify(redriveFail.json));
  mock.deadOk = true;
  const redriveOk = await req('POST', `/api/alerting/deliveries/${deadId}/redrive`,
    { token: admin, body: {} });
  check('redrive delivers once receiver recovers', redriveOk.status === 200 &&
    redriveOk.json.delivery.status === 'delivered' &&
    redriveOk.json.delivery.redriveCount === 2, JSON.stringify(redriveOk.json));
  const redriveAgain = await req('POST', `/api/alerting/deliveries/${deadId}/redrive`,
    { token: admin, body: {} });
  check('redrive of delivered refused 409 (no duplicate)', redriveAgain.status === 409,
    String(redriveAgain.status));

  // --- Non-retryable 4xx: single attempt, still a dead letter ------------
  await req('PUT', '/api/config', { token: admin, body: {
    webhookUrl: `${MOCK}/hook/bad`, webhookEnabled: true } });
  const bad = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'webhook' } });
  check('HTTP 400 not retried', bad.json.ok === false && bad.json.attempts === 1 &&
    mock.badHits === 1 && bad.json.deadLetter === true, JSON.stringify(bad.json));

  // --- Unconfigured channel: honest, nothing recorded --------------------
  const slack = await req('POST', '/api/alerting/test',
    { token: admin, body: { channel: 'slack' } });
  check('unconfigured slack honest', slack.status === 400 &&
    slack.json.configured === false && !slack.json.deliveryRecordId,
    JSON.stringify(slack.json));
  const slackList = await req('GET', '/api/alerting/deliveries?channel=slack', { token: admin });
  check('no invented slack delivery history', slackList.json.deliveries.length === 0);

  // --- Delivery history is admin-only -------------------------------------
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@test.local', password: 'OperatorPass123!', role: 'operator' } });
  const opLogin = await req('POST', '/api/auth/login',
    { body: { email: 'op@test.local', password: 'OperatorPass123!' } });
  const operator = opLogin.json.token;
  const opList = await req('GET', '/api/alerting/deliveries', { token: operator });
  check('operator cannot read delivery history', opList.status === 403, String(opList.status));
  const opRedrive = await req('POST', `/api/alerting/deliveries/${deadId}/redrive`,
    { token: operator, body: {} });
  check('operator cannot redrive', opRedrive.status === 403, String(opRedrive.status));

  // --- Ticket dead-letter after bounded attempts --------------------------
  const created = await req('POST', '/api/support/tickets', { token: admin, body: {
    subject: 'Printer down', description: 'It smokes.' } });
  check('ticket created queued on upstream failure', created.status === 201 &&
    created.json.syncStatus === 'queued' && created.json.syncAttempts === 1,
    JSON.stringify(created.json));
  const ticketId = created.json.id;
  check('ticket create carries idempotency key = ticket id',
    mock.horusCreateKeys[0] === ticketId, JSON.stringify(mock.horusCreateKeys));
  await req('POST', `/api/support/tickets/${ticketId}/sync`, { token: admin, body: {} });
  const third = await req('POST', `/api/support/tickets/${ticketId}/sync`,
    { token: admin, body: {} });
  check('ticket dead-letters at attempt bound', third.json.syncStatus === 'dead_letter' &&
    third.json.syncAttempts === 3 && third.json.nextRetryAt === null &&
    third.json.history.some((h) => h.action === 'sync-dead-letter'),
    JSON.stringify({ s: third.json.syncStatus, a: third.json.syncAttempts }));
  const agg = await req('GET', '/api/integrations/cyverax-nova/status', { token: admin });
  check('aggregate status counts dead letters',
    agg.json.supportTickets.deadLetter === 1, JSON.stringify(agg.json.supportTickets));
  // Forced sync re-drives the dead letter with a fresh budget.
  const forced = await req('POST', '/api/support/sync', { token: admin, body: {} });
  const afterForce = await req('GET', `/api/support/tickets/${ticketId}`, { token: admin });
  check('forced sync re-drives dead letter', forced.json.attempted >= 1 &&
    afterForce.json.syncStatus === 'queued' && afterForce.json.syncAttempts === 1,
    JSON.stringify({ f: forced.json, t: afterForce.json.syncStatus }));
  mock.horusTicketFail = false;
  const synced = await req('POST', `/api/support/tickets/${ticketId}/sync`,
    { token: admin, body: {} });
  check('ticket syncs once Horus Support recovers', synced.json.syncStatus === 'synced' &&
    synced.json.remoteId === 'remote-1', JSON.stringify(synced.json));

  // --- Webhook conflict / stale / comment dedupe --------------------------
  mock.horusPatchFail = true;
  const local = await req('PATCH', `/api/support/tickets/${ticketId}`, { token: admin,
    body: { status: 'in_progress' } });
  check('local status pending while PATCH fails', local.json.status === 'in_progress' &&
    local.json.pendingEvents.length === 1 && local.json.syncStatus === 'queued',
    JSON.stringify({ s: local.json.status, p: local.json.pendingEvents.length }));
  const wh = (body) => req('POST', '/api/support/webhook',
    { body, headers: { 'x-horus-support-secret': 'whsec-test' } });
  const conflict = await wh({ eventId: 'evt-1', externalId: ticketId, status: 'resolved',
    occurredAt: new Date().toISOString() });
  check('webhook does not overwrite pending local status', conflict.json.conflict === true &&
    conflict.json.status === 'in_progress', JSON.stringify(conflict.json));
  const c1 = await wh({ eventId: 'evt-2', externalId: ticketId,
    comment: { id: 'cmt-remote-1', author: 'support', body: 'Looking into it' } });
  const c2 = await wh({ eventId: 'evt-3', externalId: ticketId,
    comment: { id: 'cmt-remote-1', author: 'support', body: 'Looking into it' } });
  const afterComments = await req('GET', `/api/support/tickets/${ticketId}`, { token: admin });
  check('webhook comment de-duplicated by id', c1.json.ok === true &&
    c2.json.duplicateComment === true &&
    afterComments.json.comments.filter((c) => c.id === 'cmt-remote-1').length === 1,
    JSON.stringify(c2.json));
  check('ticket stays queued with pending events after webhook',
    afterComments.json.syncStatus === 'queued', afterComments.json.syncStatus);
  const stale = await wh({ eventId: 'evt-4', externalId: ticketId, status: 'closed',
    occurredAt: '2020-01-01T00:00:00.000Z' });
  check('stale webhook ignored', stale.json.stale === true &&
    stale.json.status === 'in_progress', JSON.stringify(stale.json));
  mock.horusPatchFail = false; mock.horusStatus = 'in_progress';
  const finalSync = await req('POST', `/api/support/tickets/${ticketId}/sync`,
    { token: admin, body: {} });
  check('pending status pushes and ticket syncs', finalSync.json.syncStatus === 'synced' &&
    finalSync.json.pendingEvents.length === 0 && finalSync.json.status === 'in_progress',
    JSON.stringify({ s: finalSync.json.syncStatus, st: finalSync.json.status }));

  // --- Health history + GET retry + honest not-configured -----------------
  mock.horusHealthFails = 1;
  const health = await req('POST', '/api/integrations/horus-support/health-check',
    { token: admin, body: {} });
  check('health GET retries transient 503', health.json.ok === true &&
    health.json.attempts === 2 && health.json.status === 'healthy',
    JSON.stringify(health.json));
  check('health history recorded', health.json.health.checksRecorded >= 1 &&
    health.json.health.consecutiveFailures === 0 && !!health.json.health.lastSuccessAt,
    JSON.stringify(health.json.health));
  const lnHealth = await req('POST', '/api/integrations/lightnas/health-check',
    { token: admin, body: {} });
  check('lightnas health honest not_configured, no request',
    lnHealth.json.status === 'not_configured' && lnHealth.json.attempts === 0 &&
    lnHealth.json.health.consecutiveFailures === 0, JSON.stringify(lnHealth.json));
  const lnStatus = await req('GET', '/api/integrations/lightnas/status', { token: admin });
  check('lightnas status not_configured with missing named',
    lnStatus.json.status === 'not_configured' && lnStatus.json.missing.length > 0 &&
    !!lnStatus.json.health, JSON.stringify(lnStatus.json.missing));

  // --- Connector GET retry (Nexus devices) --------------------------------
  mock.nexusDeviceFails = 2;
  const devices = await req('GET', '/api/integrations/nexus-rmm/devices', { token: admin });
  check('nexus devices GET retries to success', devices.status === 200 &&
    devices.json.devices.length === 1 && mock.nexusDeviceHits === 3,
    `status=${devices.status} hits=${mock.nexusDeviceHits}`);

  // --- Action / provision idempotency -------------------------------------
  const act1 = await req('POST', '/api/integrations/nexus-rmm/actions', { token: admin,
    body: { deviceId: 'dev-1', action: 'reboot', idempotencyKey: 'act-key-1' } });
  const act2 = await req('POST', '/api/integrations/nexus-rmm/actions', { token: admin,
    body: { deviceId: 'dev-1', action: 'reboot', idempotencyKey: 'act-key-1' } });
  check('nexus action idempotent on key', act1.status === 202 && act2.status === 200 &&
    act2.json.duplicate === true && act2.json.id === act1.json.id &&
    mock.nexusActionHits === 1, `hits=${mock.nexusActionHits}`);
  const prov1 = await req('POST', '/api/integrations/novacloud/provision', { token: admin,
    body: { name: 'horus-1', idempotencyKey: 'prov-key-1' } });
  const prov2 = await req('POST', '/api/integrations/novacloud/provision', { token: admin,
    body: { name: 'horus-1', idempotencyKey: 'prov-key-1' } });
  check('novacloud provision idempotent on key', prov1.status === 202 &&
    prov2.status === 200 && prov2.json.duplicate === true &&
    mock.novaProvisionHits === 1, `hits=${mock.novaProvisionHits}`);
} finally {
  await stop(srv);
}

// --- Persistence across restart -------------------------------------------
({ srv, req } = await boot());
try {
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const admin = login.json.token;
  const list = await req('GET', '/api/alerting/deliveries', { token: admin });
  check('delivery history survives restart', list.json.summary.total >= 3 &&
    list.json.summary.deadLetter >= 1, JSON.stringify(list.json.summary));
  const tickets = await req('GET', '/api/support/tickets', { token: admin });
  check('ticket state survives restart', tickets.json.length === 1 &&
    tickets.json[0].syncStatus === 'synced', JSON.stringify(tickets.json[0]?.syncStatus));
} finally {
  await stop(srv);
  mockSrv.close();
}

console.log(`\nintegrations-reliability-e2e: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

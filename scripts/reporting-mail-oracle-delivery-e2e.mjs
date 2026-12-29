#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 11A E2E (mock-verified): scheduled-report email carries the real
// generated PDF as a MIME attachment (bytes extracted from the captured
// SMTP DATA and validated), report delivery retries -> dead-letter ->
// redrive, honest not-configured labels, and Oracle briefing delivery
// history / dead-letter / redrive with tenant isolation + restart
// persistence. Receivers are local mocks (fake SMTP + HTTP webhook);
// no real SMTP/webhook credentials are used or claimed.
// Run: npm run build && node scripts/reporting-mail-oracle-delivery-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http'; import net from 'net'; import zlib from 'zlib';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

// --- Mock receivers -------------------------------------------------------
const smtp = { mode: 'accept', messages: [] };
const smtpServer = net.createServer((sock) => {
  let buf = '', inData = false, data = '';
  sock.on('error', () => {});
  sock.write('220 mock-smtp ready\r\n');
  sock.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
      if (inData) {
        if (line === '.') { inData = false; smtp.messages.push(data); data = ''; sock.write('250 queued\r\n'); }
        else data += line.replace(/^\.\./, '.') + '\n'; // SMTP dot-unstuffing
        continue;
      }
      if (/^EHLO/i.test(line)) sock.write('250 mock-smtp\r\n');
      else if (/^MAIL FROM/i.test(line)) sock.write('250 ok\r\n');
      else if (/^RCPT TO/i.test(line)) sock.write(smtp.mode === 'accept' ? '250 ok\r\n' : '550 mailbox unavailable\r\n');
      else if (/^DATA/i.test(line)) { inData = true; sock.write('354 go ahead\r\n'); }
      else if (/^QUIT/i.test(line)) { sock.write('221 bye\r\n'); sock.end(); }
      else sock.write('250 ok\r\n');
    }
  });
});
const hook = { mode: 'dead', hits: [] };
const hookServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    let json = null; try { json = JSON.parse(body); } catch {}
    hook.hits.push({ url: req.url, json, key: req.headers['idempotency-key'] });
    res.writeHead(hook.mode === 'ok' ? 200 : 500, { 'Content-Type': 'application/json' });
    res.end('{"ok":true}');
  });
});
await new Promise((r) => smtpServer.listen(0, '127.0.0.1', r));
await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
const SMTP_PORT = smtpServer.address().port;
const HOOK_PORT = hookServer.address().port;

/** Extract the PDF attachment bytes + decoded text part from raw MIME. */
function parseMime(raw) {
  const boundary = /boundary="([^"]+)"/.exec(raw)?.[1];
  if (!boundary) return { boundary: null };
  const parts = raw.split(`--${boundary}`).slice(1, -1);
  let text = '', pdf = null, pdfName = null, pdfType = null;
  for (const part of parts) {
    const [head, ...rest] = part.split('\n\n');
    const b64 = rest.join('\n\n').replace(/\s+/g, '');
    if (/Content-Type: text\/plain/.test(head)) text = Buffer.from(b64, 'base64').toString('utf8');
    if (/Content-Disposition: attachment/.test(head)) {
      pdf = Buffer.from(b64, 'base64');
      pdfName = /filename="([^"]+)"/.exec(head)?.[1];
      pdfType = /Content-Type: ([^;\n]+)/.exec(head)?.[1]?.trim();
    }
  }
  return { boundary, text, pdf, pdfName, pdfType };
}
function pdfInflated(buf) {
  if (!buf) return '';
  const s = buf.toString('latin1');
  return [...s.matchAll(/stream\n([\s\S]*?)\nendstream/g)]
    .map((m) => { try { return zlib.inflateSync(Buffer.from(m[1], 'latin1')).toString('latin1'); } catch { return ''; } })
    .join('\n');
}

let portSeq = 3561;
async function boot(tmp, extraEnv = {}) {
  const PORT = portSeq++;
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5700 + PORT % 100),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'e2e-test-secret-11a-0123456789abcdef',
    REPORT_DELIVERY_RETRY_MS: '10', REPORT_DELIVERY_ROUND_BASE_MS: '600000',
    ALERT_DELIVERY_RETRY_BASE_MS: '10',
    ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true',
    NEURAL_ENABLED: 'false', ...extraEnv };
  if (!extraEnv.SMTP_HOST) { delete env.SMTP_HOST; delete env.SMTP_PORT; }
  delete env.GEMINI_API_KEY;
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => log += d); srv.stderr.on('data', (d) => log += d);
  const BASE = `http://127.0.0.1:${PORT}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const req = async (method, p, { token, body, instance, raw } = {}) => {
    const r = await fetch(BASE + p, { method, headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(instance ? { 'x-instance-id': instance } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    if (raw) return { status: r.status, headers: r.headers, buf: Buffer.from(await r.arrayBuffer()) };
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text, headers: r.headers };
  };
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  return { srv, req, BASE, admin: login.json?.token, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };

// --- A: report PDF attachment + Oracle delivery history -------------------
const tmpA = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-11a-'));
let oracleDeliveryId = null, oracleSummaryId = null, reportScheduleId = null;
{
  const { srv, req, admin, log } = await boot(tmpA);
  check('admin login', !!admin, log().slice(-300));
  await req('PUT', '/api/config', { token: admin, body: {
    webhookEnabled: true, webhookUrl: `http://127.0.0.1:${HOOK_PORT}/hook`,
    alertThresholdLevel: 15, emailNotifications: true, adminEmail: 'soc@example.com' } });
  await req('PUT', '/api/integrations', { token: admin, body: {
    email: { host: '127.0.0.1', port: String(SMTP_PORT),
      from: 'reports@example.com', to: 'soc@example.com' } } });
  await req('POST', '/api/agents', { token: admin, body: { name: 'mail-host-1', os: 'Linux', ip: '10.0.0.9' } });
  await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Suspicious process on mail-host-1', level: 12,
    rule: 'Suspicious process tree', tactic: 'Execution', host: { name: 'mail-host-1' } } });

  // Scheduled report email carries the real PDF.
  smtp.mode = 'accept'; smtp.messages = [];
  const sched = await req('POST', '/api/additions/reports/schedules', { token: admin, body: {
    client: 'Attachment Client', emailTo: 'client@example.com', cadence: 'monthly',
    brandName: 'AttachBrand', brandAccent: '#123abc' } });
  reportScheduleId = sched.json.id;
  const run = await req('POST', `/api/additions/reports/schedules/${reportScheduleId}/run`,
    { token: admin, body: {} });
  check('scheduled run delivered with attachment metadata',
    run.status === 201 && run.json.delivery.ok === true
    && run.json.delivery.attachment?.contentType === 'application/pdf'
    && run.json.delivery.attachment?.filename === `eyeofhorus-report-${run.json.report.id}.pdf`
    && run.json.delivery.attachment?.bytes > 500,
    JSON.stringify(run.json.delivery).slice(0, 300));
  check('attempt labelled delivered with attachment recorded',
    run.json.attempts.length === 1 && run.json.attempts[0].statusLabel === 'delivered'
    && run.json.attempts[0].attachment?.bytes === run.json.delivery.attachment.bytes);
  const reportMail = smtp.messages.filter((m) => /Security Value Report/.test(m));
  check('exactly one report email captured by mock SMTP', reportMail.length === 1,
    `captured=${smtp.messages.length}`);
  const mime = parseMime(reportMail[0] || '');
  check('email is multipart/mixed with PDF attachment part',
    !!mime.boundary && mime.pdfName === `eyeofhorus-report-${run.json.report.id}.pdf`
    && mime.pdfType === 'application/pdf' && Buffer.isBuffer(mime.pdf));
  check('attachment bytes are a valid PDF (header/xref/EOF, size matches metadata)',
    mime.pdf?.toString('latin1').startsWith('%PDF-1.4')
    && mime.pdf.toString('latin1').includes('xref')
    && mime.pdf.toString('latin1').trimEnd().endsWith('%%EOF')
    && mime.pdf.length === run.json.delivery.attachment.bytes);
  check('attachment PDF content is the branded report',
    pdfInflated(mime.pdf).includes('Security Value Report')
    && pdfInflated(mime.pdf).includes('AttachBrand')
    && pdfInflated(mime.pdf).includes('Attachment Client'));
  check('text part states PDF attached + carries markdown',
    mime.text.includes('attached') && mime.text.includes('Attachment Client')
    && mime.text.includes('Data completeness'));
  const dl = await req('GET', `/api/additions/reports/${run.json.report.id}.pdf`,
    { token: admin, raw: true });
  check('attachment bytes identical to console PDF download',
    dl.status === 200 && dl.buf.equals(mime.pdf),
    `download=${dl.buf.length} attachment=${mime.pdf?.length}`);

  // Manual generate with emailTo also attaches.
  smtp.messages = [];
  const manual = await req('POST', '/api/additions/reports/generate', { token: admin, body: {
    client: 'Manual Client', emailTo: 'client@example.com' } });
  const manualMime = parseMime(smtp.messages[0] || '');
  check('manual report email also carries valid PDF attachment',
    manual.status === 201 && manual.json.delivery.ok === true
    && manualMime.pdf?.toString('latin1').startsWith('%PDF-')
    && manualMime.pdfName === `eyeofhorus-report-${manual.json.report.id}.pdf`);

  // Oracle: webhook dead (500), email ok, slack not configured.
  hook.mode = 'dead'; hook.hits = []; smtp.messages = [];
  const osched = await req('POST', '/api/oracle/schedules', { token: admin, body: {
    kind: 'daily-briefing', timeUtc: '06:00', name: '11A briefing',
    channels: ['webhook', 'email', 'slack'] } });
  const orun = await req('POST', `/api/oracle/schedules/${osched.json.id}/run-now`,
    { token: admin, body: {} });
  oracleSummaryId = orun.json.summary.id;
  const results = Object.fromEntries(orun.json.delivery.results.map((r) => [r.channel, r]));
  check('oracle webhook failure is dead-letter labelled + recorded',
    results.webhook.ok === false && results.webhook.configured === true
    && results.webhook.statusLabel === 'dead_letter' && results.webhook.deadLetter === true
    && !!results.webhook.deliveryRecordId && results.webhook.attempts === 3,
    JSON.stringify(results.webhook));
  check('oracle email delivered + recorded', results.email.ok === true
    && results.email.statusLabel === 'delivered' && !!results.email.deliveryRecordId
    && smtp.messages.some((m) => /Eyeofhorus Oracle/.test(m)));
  check('oracle slack honestly not_configured, nothing sent/recorded',
    results.slack.configured === false && results.slack.statusLabel === 'not_configured'
    && !results.slack.deliveryRecordId);
  oracleDeliveryId = results.webhook.deliveryRecordId;

  const list = await req('GET', '/api/oracle/deliveries', { token: admin });
  check('oracle delivery history persisted (2 configured, 1 dead letter)',
    list.status === 200 && list.json.summary.total === 2
    && list.json.summary.delivered === 1 && list.json.summary.deadLetter === 1
    && list.json.deliveries.every((d) => d.kind === 'oracle-summary'
      && d.summaryId === oracleSummaryId),
    JSON.stringify(list.json.summary));
  const deadOnly = await req('GET', '/api/oracle/deliveries?status=dead_letter', { token: admin });
  check('dead-letter filter returns only the webhook record',
    deadOnly.json.deliveries.length === 1
    && deadOnly.json.deliveries[0].id === oracleDeliveryId
    && deadOnly.json.deliveries[0].statusLabel === 'dead_letter'
    && deadOnly.json.deliveries[0].attempts.length === 3);
  const one = await req('GET', `/api/oracle/deliveries/${oracleDeliveryId}`, { token: admin });
  check('delivery record carries summary snapshot for redrive',
    one.status === 200 && one.json.summary?.id === oracleSummaryId
    && /Daily SOC briefing/.test(one.json.summary.title)
    && one.json.summary.text.length > 50);
  const adminList = await req('GET', '/api/alerting/deliveries?kind=oracle-summary', { token: admin });
  check('admin delivery history includes oracle kind',
    adminList.json.deliveries.length === 2
    && adminList.json.deliveries.every((d) => d.kind === 'oracle-summary'));

  // Redrive while still dead: attempts append, stays dead letter.
  const rd1 = await req('POST', `/api/oracle/deliveries/${oracleDeliveryId}/redrive`,
    { token: admin, body: {} });
  check('redrive against dead receiver 502, still dead letter, attempts appended',
    rd1.status === 502 && rd1.json.statusLabel === 'dead_letter'
    && rd1.json.delivery.attempts.length === 6 && rd1.json.delivery.redriveCount === 1,
    rd1.text.slice(0, 300));
  // Redrive while channel disabled: 501, nothing sent, attempts unchanged.
  await req('PUT', '/api/config', { token: admin, body: { webhookEnabled: false } });
  const hitsBefore = hook.hits.length;
  const rd2 = await req('POST', `/api/oracle/deliveries/${oracleDeliveryId}/redrive`,
    { token: admin, body: {} });
  check('redrive while not configured 501, sends nothing, stays dead letter',
    rd2.status === 501 && rd2.json.statusLabel === 'not_configured'
    && hook.hits.length === hitsBefore
    && rd2.json.delivery.status === 'dead_letter'
    && rd2.json.delivery.attempts.length === 6, rd2.text.slice(0, 300));
  // Fix destination, redrive delivers the same summary.
  await req('PUT', '/api/config', { token: admin, body: { webhookEnabled: true } });
  hook.mode = 'ok';
  const rd3 = await req('POST', `/api/oracle/deliveries/${oracleDeliveryId}/redrive`,
    { token: admin, body: {} });
  check('redrive after fix delivers, record delivered',
    rd3.status === 200 && rd3.json.ok === true && rd3.json.statusLabel === 'delivered'
    && rd3.json.delivery.status === 'delivered' && !!rd3.json.delivery.deliveredAt
    && hook.hits.some((h) => h.json?.summary?.id === oracleSummaryId),
    rd3.text.slice(0, 300));
  const rd4 = await req('POST', `/api/oracle/deliveries/${oracleDeliveryId}/redrive`,
    { token: admin, body: {} });
  check('redrive of delivered record refused 409 (no duplicate)', rd4.status === 409);
  const hist = await req('GET', `/api/oracle/history/${oracleSummaryId}`, { token: admin });
  check('summary record mirrors redrive attempts',
    (hist.json.deliveryAttempts || []).length >= 4
    && hist.json.delivery.results[0].ok === true,
    JSON.stringify((hist.json.deliveryAttempts || []).length));

  // Tenant isolation + viewer read-only on oracle deliveries.
  await req('POST', '/api/instances', { token: admin, body: { id: 'tenant-b', name: 'Tenant B' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@b.local', password: 'OperatorPass123!', role: 'operator', instanceIds: ['tenant-b'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view@test.local', password: 'ViewerPass123!', role: 'viewer', instanceIds: ['default'] } });
  const opLogin = await req('POST', '/api/auth/login', { body: { email: 'op@b.local', password: 'OperatorPass123!' } });
  const viewLogin = await req('POST', '/api/auth/login', { body: { email: 'view@test.local', password: 'ViewerPass123!' } });
  const crossList = await req('GET', '/api/oracle/deliveries', { token: opLogin.json.token });
  const crossGet = await req('GET', `/api/oracle/deliveries/${oracleDeliveryId}`, { token: opLogin.json.token });
  const crossRd = await req('POST', `/api/oracle/deliveries/${oracleDeliveryId}/redrive`,
    { token: opLogin.json.token, body: {} });
  check('cross-tenant oracle deliveries hidden (empty list, 404 get/redrive)',
    crossList.json.deliveries.length === 0 && crossGet.status === 404 && crossRd.status === 404);
  const viewList = await req('GET', '/api/oracle/deliveries', { token: viewLogin.json.token });
  const viewRd = await req('POST', `/api/oracle/deliveries/${oracleDeliveryId}/redrive`,
    { token: viewLogin.json.token, body: {} });
  check('viewer reads delivery history but cannot redrive',
    viewList.status === 200 && viewList.json.deliveries.length === 2 && viewRd.status === 403,
    `${viewList.status}/${viewRd.status}`);
  const unauth = await req('GET', '/api/oracle/deliveries');
  check('unauthenticated deliveries refused', unauth.status === 401);

  // Report delivery: exhaust rounds -> dead letter -> redrive.
  smtp.mode = 'reject-rcpt';
  const dsched = await req('POST', '/api/additions/reports/schedules', { token: admin, body: {
    client: 'Dead Letter Client', emailTo: 'client@example.com', cadence: 'weekly', dayOfWeek: 1 } });
  const did = dsched.json.id;
  let r = await req('POST', `/api/additions/reports/schedules/${did}/run`, { token: admin, body: {} });
  check('failing report delivery pending_retry with failed attempts',
    r.json.delivery.ok === false && r.json.pendingDelivery?.status === 'pending_retry'
    && r.json.pendingDelivery.rounds === 1
    && r.json.attempts.every((a) => a.statusLabel === 'failed' && a.attachment?.bytes > 500));
  for (let round = 2; round <= 5; round++) {
    r = await req('POST', `/api/additions/reports/schedules/${did}/retry-delivery`,
      { token: admin, body: {} });
  }
  check('after 5 rounds delivery is parked as dead letter',
    r.json.pendingDelivery === null && r.json.deadLetterDelivery?.status === 'dead_letter'
    && r.json.deadLetterDelivery.rounds === 5, JSON.stringify(r.json.deadLetterDelivery));
  const reports = await req('GET', '/api/additions/reports', { token: admin });
  const dsc = reports.json.schedules.find((x) => x.id === did);
  check('schedule history records dead-letter give-up',
    dsc.deadLetterDelivery?.status === 'dead_letter'
    && dsc.deliveryHistory.some((h) => h.gaveUp && h.statusLabel === 'dead_letter'));
  // Redrive while still failing: fresh round budget, back to pending.
  r = await req('POST', `/api/additions/reports/schedules/${did}/retry-delivery`,
    { token: admin, body: {} });
  check('dead-letter redrive starts fresh round budget',
    r.json.deadLetterDelivery === null && r.json.pendingDelivery?.rounds === 1
    && r.json.pendingDelivery?.status === 'pending_retry', JSON.stringify(r.json.pendingDelivery));
  smtp.mode = 'accept'; smtp.messages = [];
  r = await req('POST', `/api/additions/reports/schedules/${did}/retry-delivery`,
    { token: admin, body: {} });
  const redriveMime = parseMime(smtp.messages[0] || '');
  check('redriven report delivered with PDF attachment, dead letter cleared',
    r.json.delivery.ok === true && r.json.pendingDelivery === null
    && r.json.deadLetterDelivery === null
    && redriveMime.pdf?.toString('latin1').startsWith('%PDF-'));
  await stop(srv);
}

// --- A2: restart persistence ----------------------------------------------
{
  const { srv, req, admin } = await boot(tmpA);
  const list = await req('GET', '/api/oracle/deliveries', { token: admin });
  const rec = list.json.deliveries.find((d) => d.id === oracleDeliveryId);
  check('oracle delivery history survives restart (delivered, attempts kept)',
    !!rec && rec.status === 'delivered' && rec.attempts.length >= 7
    && rec.redriveCount === 3, JSON.stringify(rec && { s: rec.status, a: rec.attempts.length, r: rec.redriveCount }));
  const reports = await req('GET', '/api/additions/reports', { token: admin });
  check('report schedules/history survive restart',
    reports.json.schedules.some((x) => x.id === reportScheduleId
      && x.deliveryHistory.some((h) => h.statusLabel === 'delivered' && h.attachment?.bytes > 500)));
  await stop(srv);
}

// --- B: SMTP not configured: honest labels, no fake history ---------------
{
  const tmpB = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-11a-b-'));
  const { srv, req, admin } = await boot(tmpB);
  const sched = await req('POST', '/api/additions/reports/schedules', { token: admin, body: {
    client: 'No Smtp Client', emailTo: 'client@example.com', cadence: 'weekly', dayOfWeek: 1 } });
  const run = await req('POST', `/api/additions/reports/schedules/${sched.json.id}/run`,
    { token: admin, body: {} });
  check('report not-configured labelled honestly, pending as not_configured',
    run.json.delivery.ok === false && run.json.delivery.configured === false
    && run.json.attempts[0].statusLabel === 'not_configured'
    && run.json.pendingDelivery?.status === 'not_configured'
    && run.json.attempts[0].attachment?.contentType === 'application/pdf',
    JSON.stringify(run.json.attempts));
  const osched = await req('POST', '/api/oracle/schedules', { token: admin, body: {
    kind: 'shift-handover', everyMinutes: 720, hours: 12, name: '11A no-smtp',
    channels: ['email', 'webhook'] } });
  const orun = await req('POST', `/api/oracle/schedules/${osched.json.id}/run-now`,
    { token: admin, body: {} });
  check('oracle not-configured channels labelled, nothing claimed sent',
    orun.json.delivery.results.every((x) => x.ok === false
      && x.configured === false && x.statusLabel === 'not_configured'));
  const list = await req('GET', '/api/oracle/deliveries', { token: admin });
  check('unconfigured oracle attempts create no delivery history',
    list.json.summary.total === 0 && list.json.deliveries.length === 0);
  await stop(srv);
}

smtpServer.close(); hookServer.close();
console.log(`\nreporting-mail-oracle-delivery E2E (mock-verified): ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 13 E2E (mock-verified): reporting/Oracle delivery hardening on
// top of phase 11A/12 (PDF MIME attachment + Oracle delivery history
// already existed). Proves: RFC 2047 encoded subjects (accented client
// / Spanish briefing, no raw 8-bit headers), base64 plain bodies with
// SMTP-safe line lengths, webhook/Slack destination-URL secrets and
// the SMTP password redacted when a destination echoes them back,
// attachment outcome honesty (attached vs not_sent), and concurrent
// dead-letter redrives sending exactly once (others 409).
// Receivers are local mocks; no real credentials are used or claimed.
// Run: npm run build && node scripts/phase13-reporting-oracle-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http'; import net from 'net';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

const SMTP_PASSWORD = 'SMTPSECRET-pw-12345';
const WEBHOOK_SECRET = 'WEBHOOKSECRET123456';
const QUERY_SECRET = 'QUERYSECRET98765';
const SLACK_SECRET = 'SLACKSECRET12345';

// --- Mock SMTP (AUTH LOGIN; can echo the password in a rejection) ---
const smtp = { mode: 'accept', messages: [] };
const smtpServer = net.createServer((sock) => {
  let buf = '', inData = false, data = '', authStep = 0;
  sock.on('error', () => {});
  sock.write('220 mock-smtp ready\r\n');
  sock.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
      if (inData) {
        if (line === '.') { inData = false; smtp.messages.push(data); data = ''; sock.write('250 queued\r\n'); }
        else data += line.replace(/^\.\./, '.') + '\n';
        continue;
      }
      if (authStep === 1) { authStep = 2; sock.write('334 UGFzc3dvcmQ6\r\n'); }
      else if (authStep === 2) { authStep = 0; sock.write('235 authenticated\r\n'); }
      else if (/^EHLO/i.test(line)) sock.write('250 mock-smtp\r\n');
      else if (/^AUTH LOGIN/i.test(line)) { authStep = 1; sock.write('334 VXNlcm5hbWU6\r\n'); }
      else if (/^MAIL FROM/i.test(line)) sock.write('250 ok\r\n');
      else if (/^RCPT TO/i.test(line))
        sock.write(smtp.mode === 'accept' ? '250 ok\r\n'
          : `550 mailbox unavailable for password ${SMTP_PASSWORD}\r\n`);
      else if (/^DATA/i.test(line)) { inData = true; sock.write('354 go ahead\r\n'); }
      else if (/^QUIT/i.test(line)) { sock.write('221 bye\r\n'); sock.end(); }
      else sock.write('250 ok\r\n');
    }
  });
});

// --- Mock HTTP receiver: echoes the full request URL on failure ---
const hook = { mode: 'dead-echo', hits: [] };
const hookServer = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => { body += d; });
  req.on('end', () => {
    hook.hits.push(req.url);
    if (hook.mode === 'slow-ok') {
      setTimeout(() => { res.writeHead(200); res.end('{"ok":true}'); }, 700);
    } else {
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end(`destination error at http://127.0.0.1${req.url}`);
    }
  });
});
await new Promise((r) => smtpServer.listen(0, '127.0.0.1', r));
await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
const SMTP_PORT = smtpServer.address().port;
const HOOK_PORT = hookServer.address().port;

/** Decode an RFC 2047 subject (encoded-words, folding) to plain text. */
function decodeSubject(raw) {
  const head = raw.split('\n\n')[0];
  const m = /^Subject: ([\s\S]*?)(?:\n(?![ \t])|$)/m.exec(head);
  if (!m) return '';
  return m[1].replace(/\n[ \t]+/g, ' ')
    .replace(/=\?UTF-8\?B\?([^?]+)\?=/gi,
      (_, b64) => Buffer.from(b64, 'base64').toString('utf8'))
    .trim();
}
function parseMime(raw) {
  const boundary = /boundary="([^"]+)"/.exec(raw)?.[1];
  if (!boundary) return {};
  let text = '', pdf = null;
  for (const part of raw.split(`--${boundary}`).slice(1, -1)) {
    const [head, ...rest] = part.split('\n\n');
    const b64 = rest.join('\n\n').replace(/\s+/g, '');
    if (/Content-Type: text\/plain/.test(head)) text = Buffer.from(b64, 'base64').toString('utf8');
    if (/Content-Disposition: attachment/.test(head)) pdf = Buffer.from(b64, 'base64');
  }
  return { text, pdf };
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p13-'));
const PORT = 3571, BASE = `http://127.0.0.1:${PORT}`;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5771', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'e2e-test-secret-p13-0123456789abcdef',
  REPORT_DELIVERY_RETRY_MS: '10', ALERT_DELIVERY_RETRY_BASE_MS: '10',
  ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true',
  NEURAL_ENABLED: 'false' };
delete env.SMTP_HOST; delete env.SMTP_PORT; delete env.GEMINI_API_KEY;
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => log += d); srv.stderr.on('data', (d) => log += d);
const req = async (method, p, { token, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};

try {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const admin = login.json?.token;
  check('admin login', !!admin, log.slice(-300));

  await req('PUT', '/api/config', { token: admin, body: {
    webhookEnabled: true,
    webhookUrl: `http://127.0.0.1:${HOOK_PORT}/hook/${WEBHOOK_SECRET}?token=${QUERY_SECRET}`,
    alertThresholdLevel: 15, emailNotifications: true, adminEmail: 'soc@example.com' } });
  await req('PUT', '/api/integrations', { token: admin, body: {
    email: { host: '127.0.0.1', port: String(SMTP_PORT),
      username: 'reports@example.com', password: SMTP_PASSWORD,
      from: 'reports@example.com', to: 'soc@example.com' },
    chat: { enabled: true, minAlertLevel: '15',
      slackWebhook: `http://127.0.0.1:${HOOK_PORT}/services/T000/B000/${SLACK_SECRET}` } } });
  await req('POST', '/api/agents', { token: admin,
    body: { name: 'p13-host', os: 'Linux', ip: '10.0.0.13' } });
  await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Suspicious process on p13-host', level: 12,
    rule: 'Suspicious process tree', tactic: 'Execution', host: { name: 'p13-host' } } });

  // --- 1. Accented-client report: encoded subject + PDF attachment ---
  smtp.mode = 'accept'; smtp.messages = [];
  const sched = await req('POST', '/api/additions/reports/schedules', { token: admin, body: {
    client: 'José María Niño', emailTo: 'client@example.com', cadence: 'monthly' } });
  const run = await req('POST', `/api/additions/reports/schedules/${sched.json.id}/run`,
    { token: admin, body: {} });
  check('accented report delivered, attachmentOutcome=attached',
    run.status === 201 && run.json.delivery.ok === true
    && run.json.delivery.statusLabel === 'delivered'
    && run.json.delivery.attachmentOutcome === 'attached'
    && run.json.attempts[0].attachmentOutcome === 'attached',
    JSON.stringify(run.json.delivery).slice(0, 300));
  const reportMail = smtp.messages
    .find((m) => /Content-Disposition: attachment/.test(m)) || '';
  const reportHead = reportMail.split('\n\n')[0];
  check('report headers are pure ASCII (no raw 8-bit subject)',
    /^[\x00-\x7F]*$/.test(reportHead) && reportHead.includes('=?UTF-8?B?'),
    reportHead.slice(0, 200));
  check('decoded report subject is exact',
    decodeSubject(reportMail) === 'Security Value Report — José María Niño',
    decodeSubject(reportMail));
  const mime = parseMime(reportMail);
  check('report PDF attachment still valid + text part intact',
    mime.pdf?.toString('latin1').startsWith('%PDF-')
    && mime.pdf.length === run.json.delivery.attachment.bytes
    && mime.text.includes('José María Niño'));

  // --- 2. Oracle ES briefing: echoing destinations, redaction, body ---
  hook.mode = 'dead-echo'; hook.hits = []; smtp.messages = [];
  const osched = await req('POST', '/api/oracle/schedules', { token: admin, body: {
    kind: 'daily-briefing', timeUtc: '06:00', name: 'P13 briefing', lang: 'es',
    channels: ['webhook', 'slack', 'email'] } });
  const orun = await req('POST', `/api/oracle/schedules/${osched.json.id}/run-now`,
    { token: admin, body: {} });
  const results = Object.fromEntries(
    orun.json.delivery.results.map((r) => [r.channel, r]));
  check('oracle webhook+slack dead-lettered, email delivered (ES)',
    results.webhook.statusLabel === 'dead_letter'
    && results.slack.statusLabel === 'dead_letter'
    && results.email.ok === true && results.email.statusLabel === 'delivered',
    JSON.stringify(orun.json.delivery.results).slice(0, 400));
  const orunJson = JSON.stringify(orun.json);
  check('echoed webhook/slack URL secrets redacted from dispatch results',
    !orunJson.includes(WEBHOOK_SECRET) && !orunJson.includes(QUERY_SECRET)
    && !orunJson.includes(SLACK_SECRET) && orunJson.includes('[redacted]'));
  const list = await req('GET', '/api/oracle/deliveries', { token: admin });
  check('delivery history persisted without destination secrets',
    list.json.summary.total === 3 && list.json.summary.deadLetter === 2
    && !JSON.stringify(list.json).includes(WEBHOOK_SECRET)
    && !JSON.stringify(list.json).includes(SLACK_SECRET));
  const oracleMail = smtp.messages.find((m) => /Eyeofhorus Oracle/.test(m)) || '';
  check('oracle email subject RFC2047-encoded, headers ASCII',
    /^[\x00-\x7F]*$/.test(oracleMail.split('\n\n')[0])
    && decodeSubject(oracleMail).startsWith('[Cyverax Horus Shield Oracle]'),
    decodeSubject(oracleMail));
  const bodyB64 = oracleMail.split('\n\n').slice(1).join('\n\n').replace(/\s+/g, '');
  const decodedBody = Buffer.from(bodyB64, 'base64').toString('utf8');
  check('oracle plain body is base64 CTE and decodes to the briefing',
    /Content-Transfer-Encoding: base64/.test(oracleMail)
    && decodedBody.length > 100 && /p13-host|resumen|Resumen|briefing/i.test(decodedBody),
    decodedBody.slice(0, 200));
  check('all captured SMTP lines within 998-octet limit',
    smtp.messages.every((m) => m.split('\n')
      .every((l) => Buffer.byteLength(l) <= 998)));

  // --- 3. Concurrent redrives send exactly once ---
  hook.mode = 'slow-ok'; hook.hits = [];
  const webhookDeliveryId = results.webhook.deliveryRecordId;
  const redrives = await Promise.all([0, 1, 2].map(() =>
    req('POST', `/api/oracle/deliveries/${webhookDeliveryId}/redrive`,
      { token: admin, body: {} })));
  const statuses = redrives.map((r) => r.status).sort();
  check('concurrent redrives: one 200, two 409, receiver hit once',
    JSON.stringify(statuses) === '[200,409,409]'
    && hook.hits.filter((u) => u.includes(WEBHOOK_SECRET)).length === 1,
    `${statuses} hits=${JSON.stringify(hook.hits)}`);
  const rec = await req('GET', `/api/oracle/deliveries/${webhookDeliveryId}`,
    { token: admin });
  check('redrive recorded once (count 1, attempts 3+1, delivered)',
    rec.json.status === 'delivered' && rec.json.redriveCount === 1
    && rec.json.attempts.length === 4,
    JSON.stringify({ s: rec.json.status, r: rec.json.redriveCount, a: rec.json.attempts.length }));
  const hist = await req('GET', `/api/oracle/history/${orun.json.summary.id}`,
    { token: admin });
  check('summary mirror has exactly one redrive attempt (no fake mirrors)',
    (hist.json.deliveryAttempts || [])
      .filter((a) => a.redriveOf === webhookDeliveryId).length === 1);

  // --- 4. SMTP password echoed in rejection is redacted ---
  smtp.mode = 'reject-echo'; smtp.messages = [];
  const manual = await req('POST', '/api/additions/reports/generate', { token: admin, body: {
    client: 'Echo Client', emailTo: 'client@example.com' } });
  check('failed report delivery: attachmentOutcome=not_sent, labelled failed',
    manual.status === 201 && manual.json.delivery.ok === false
    && manual.json.delivery.statusLabel === 'failed'
    && manual.json.delivery.attachmentOutcome === 'not_sent'
    && manual.json.attempts.every((a) => a.attachmentOutcome === 'not_sent'));
  check('SMTP password redacted from attempts + response',
    !JSON.stringify(manual.json).includes(SMTP_PASSWORD)
    && manual.json.attempts[0].error.includes('[redacted]'),
    manual.json.attempts[0]?.error);

  // --- 5. Not-configured: honest label, attachment not sent ---
  await req('PUT', '/api/integrations', { token: admin, body: {
    email: { host: '', port: '', username: '', password: '',
      from: 'reports@example.com', to: 'soc@example.com' } } });
  const noSmtp = await req('POST', '/api/additions/reports/generate', { token: admin, body: {
    client: 'No Smtp Client', emailTo: 'client@example.com' } });
  check('not-configured report: honest label, attachmentOutcome=not_sent',
    noSmtp.json.delivery.configured === false
    && noSmtp.json.delivery.statusLabel === 'not_configured'
    && noSmtp.json.delivery.attachmentOutcome === 'not_sent'
    && noSmtp.json.attempts[0].statusLabel === 'not_configured',
    JSON.stringify(noSmtp.json.delivery).slice(0, 300));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
  smtpServer.close(); hookServer.close();
}
console.log(`\nphase13-reporting-oracle E2E (mock-verified): ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

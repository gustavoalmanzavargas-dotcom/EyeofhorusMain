// Reporting depth E2E (Phase 10B). Boots the built server on throwaway
// SQLite DBs with a local fake SMTP receiver and proves: real multi-page
// PDF generation from the stored report, per-client branding snapshot
// (schedule/request override beats console branding and survives later
// console changes), data-completeness honesty (empty/not-assessed/
// retention-partial sections), scheduled delivery retry + history +
// pending-delivery recovery without regenerating, honest not-configured
// delivery, concurrent run guard, and tenant isolation of downloads.
// Localhost only. Run: npm run build && node scripts/reporting-depth-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import net from 'net'; import zlib from 'zlib';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

// --- Fake SMTP: mode 'reject-rcpt' fails delivery, 'accept' succeeds ---
const smtp = { mode: 'reject-rcpt', messages: [], delayMs: 0 };
const smtpServer = net.createServer((sock) => {
  let buf = ''; let inData = false; let data = '';
  const send = (line) => setTimeout(() => sock.write(line + '\r\n'), smtp.delayMs);
  send('220 fake-smtp ready');
  sock.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
      if (inData) {
        if (line === '.') { inData = false; smtp.messages.push(data); data = ''; send('250 queued'); }
        else data += line + '\n';
        continue;
      }
      if (/^EHLO/i.test(line)) send('250 fake-smtp');
      else if (/^MAIL FROM/i.test(line)) send('250 ok');
      else if (/^RCPT TO/i.test(line)) send(smtp.mode === 'accept' ? '250 ok' : '550 mailbox unavailable');
      else if (/^DATA/i.test(line)) { inData = true; send('354 go ahead'); }
      else if (/^QUIT/i.test(line)) { send('221 bye'); sock.end(); }
      else send('250 ok');
    }
  });
  sock.on('error', () => {});
});
await new Promise((r) => smtpServer.listen(0, '127.0.0.1', r));
const SMTP_PORT = smtpServer.address().port;

let portSeq = 3520;
async function boot(extraEnv = {}) {
  const PORT = portSeq++;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-report-'));
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5700 + PORT % 100),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'reporting-depth-e2e-secret-0123456789abcdef',
    REPORT_DELIVERY_RETRY_MS: '10', REPORT_DELIVERY_ROUND_BASE_MS: '600000',
    ...extraEnv };
  if (!extraEnv.SMTP_HOST) { delete env.SMTP_HOST; delete env.SMTP_PORT; }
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
  return { srv, req, BASE, admin: login.json.token, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };

function pdfText(buf) {
  const s = buf.toString('latin1');
  const streams = [...s.matchAll(/stream\n([\s\S]*?)\nendstream/g)]
    .map((m) => { try { return zlib.inflateSync(Buffer.from(m[1], 'latin1')).toString('latin1'); } catch { return ''; } });
  return { raw: s, content: streams.join('\n'),
    pages: (s.match(/\/Type \/Page[^s]/g) || []).length };
}

// --- A: SMTP configured (failing first), branding, PDF, completeness ---
{
  const { srv, req, admin } = await boot({ SMTP_HOST: '127.0.0.1', SMTP_PORT: String(SMTP_PORT) });
  check('admin login', !!admin);

  // Empty-state report: honesty before any data exists.
  const empty = await req('POST', '/api/additions/reports/generate',
    { token: admin, body: { client: 'Empty Co', periodDays: 366 } });
  check('empty report generated', empty.status === 201, empty.text.slice(0, 200));
  const comp = Object.fromEntries((empty.json.report.dataCompleteness || []).map((c) => [c.section, c]));
  check('completeness: endpoints empty (not assessed as covered)', comp.endpoints?.status === 'empty', JSON.stringify(comp.endpoints));
  check('completeness: compliance not-assessed', comp.compliance?.status === 'not-assessed');
  check('completeness: shadow-it not-assessed', comp['shadow-it']?.status === 'not-assessed');
  check('completeness: vulnerabilities not-assessed', comp.vulnerabilities?.status === 'not-assessed');
  check('completeness: period > retention is partial', comp.detections?.status === 'partial'
    && /retention/.test(comp.detections.detail), JSON.stringify(comp.detections));
  check('report carries explicit period window',
    !!empty.json.report.periodFrom && !!empty.json.report.periodTo);
  check('markdown has completeness section',
    /## Data completeness/.test(empty.json.report.markdown)
    && /compliance \[not-assessed\]/.test(empty.json.report.markdown));

  // Console branding is the default; request override beats it.
  await req('PUT', '/api/branding', { token: admin, body: {
    orgName: 'ConsoleCo Security', primaryColor: 'emerald', hidePoweredBy: false } });
  const consoleBranded = await req('POST', '/api/additions/reports/generate',
    { token: admin, body: { client: 'Console Client' } });
  check('console branding applied by default',
    consoleBranded.json.report.branding.orgName === 'ConsoleCo Security'
    && consoleBranded.json.report.branding.accentHex === '#10b981'
    && consoleBranded.json.report.branding.source === 'console',
    JSON.stringify(consoleBranded.json.report.branding));

  // Seed real alerts with long distinct rules -> multi-page PDF.
  await req('POST', '/api/agents', { token: admin, body: { name: 'report-host-1', os: 'Linux', ip: '10.0.0.9' } });
  for (let i = 0; i < 10; i++) {
    await req('POST', '/api/security-events', { token: admin, body: {
      message: `Suspicious process tree variant ${i} on report-host-1 with encoded command line`,
      level: 12, rule: `Suspicious encoded PowerShell process tree variant number ${i} with long descriptive rule name for wrapping`,
      tactic: 'Execution', host: { name: 'report-host-1' } } });
  }
  const branded = await req('POST', '/api/additions/reports/generate', { token: admin, body: {
    client: 'Clínica Niño', periodDays: 30,
    branding: { orgName: 'ClientBrand MSSP', accent: 'crimson', hidePoweredBy: true } } });
  const rep = branded.json.report;
  check('request branding override wins + snapshotted',
    rep.branding.orgName === 'ClientBrand MSSP' && rep.branding.accentHex === '#dc2626'
    && rep.branding.hidePoweredBy === true && rep.branding.source === 'request',
    JSON.stringify(rep.branding));
  check('detections counted from seeded alerts', rep.detections.total >= 10, String(rep.detections.total));
  check('html is branded (org + accent)',
    rep.html.includes('ClientBrand MSSP') && rep.html.includes('#dc2626'));
  check('markdown hides powered-by when branded so',
    !/Generated by Cyverax Horus Shield/.test(rep.markdown) && /Prepared by ClientBrand MSSP/.test(rep.markdown));

  // Change console branding afterwards: stored report must not rebrand.
  await req('PUT', '/api/branding', { token: admin, body: {
    orgName: 'Changed Later LLC', primaryColor: 'amber', hidePoweredBy: false } });
  const pdfRes = await req('GET', `/api/additions/reports/${rep.id}.pdf`, { token: admin, raw: true });
  const pdf = pdfText(pdfRes.buf);
  check('pdf download 200 + content type + disposition',
    pdfRes.status === 200 && /application\/pdf/.test(pdfRes.headers.get('content-type') || '')
    && /\.pdf/.test(pdfRes.headers.get('content-disposition') || ''), String(pdfRes.status));
  check('pdf is a real PDF (header/xref/EOF)', pdf.raw.startsWith('%PDF-1.4')
    && pdf.raw.includes('xref') && pdf.raw.trimEnd().endsWith('%%EOF'));
  check('pdf is multi-page', pdf.pages >= 2, `pages=${pdf.pages}`);
  check('pdf text has title/client/completeness',
    pdf.content.includes('Security Value Report') && pdf.content.includes('Data completeness')
    && pdf.content.includes('Detections'));
  check('pdf keeps snapshot brand, not later console brand',
    pdf.content.includes('ClientBrand MSSP') && !pdf.content.includes('Changed Later LLC')
    && pdf.content.includes('0.863 0.149 0.149')); // crimson accent ops
  check('pdf footer page numbers, powered-by hidden',
    /Page 1 of \d+/.test(pdf.content) && !pdf.content.includes('Generated by Cyverax Horus Shield'));
  check('pdf renders Spanish accents (WinAnsi bytes)',
    pdf.content.includes('Cl\xednica Ni\xf1o'), 'accent bytes missing');
  check('pdf metadata title/author', pdf.raw.includes('/Title') && pdf.raw.includes('ClientBrand MSSP'));

  const csv = await req('GET', `/api/additions/reports/${rep.id}.csv`, { token: admin });
  check('csv carries branding + completeness rows',
    csv.text.includes('branding.orgName') && csv.text.includes('completeness.compliance'));
  const json = await req('GET', `/api/additions/reports/${rep.id}.json`, { token: admin });
  check('json carries branding + completeness + deliveries',
    json.json.branding.orgName === 'ClientBrand MSSP'
    && Array.isArray(json.json.dataCompleteness) && Array.isArray(json.json.deliveries));

  // Tenant isolation on the new PDF route.
  await req('POST', '/api/instances', { token: admin, body: { id: 'tenant-b', name: 'Tenant B' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@b.local', password: 'OperatorPass123!', role: 'operator', instanceIds: ['tenant-b'] } });
  const opLogin = await req('POST', '/api/auth/login',
    { body: { email: 'op@b.local', password: 'OperatorPass123!' } });
  const cross = await req('GET', `/api/additions/reports/${rep.id}.pdf`,
    { token: opLogin.json.token, raw: true });
  check('cross-tenant pdf download 404', cross.status === 404, String(cross.status));
  const unauth = await req('GET', `/api/additions/reports/${rep.id}.pdf`, { raw: true });
  check('unauthenticated pdf download refused', unauth.status === 401 || unauth.status === 403, String(unauth.status));

  // Scheduled delivery: SMTP rejecting -> in-run retries, pending, history.
  smtp.mode = 'reject-rcpt'; smtp.messages = [];
  const sched = await req('POST', '/api/additions/reports/schedules', { token: admin, body: {
    client: 'Scheduled Client', emailTo: 'client@example.com', cadence: 'monthly',
    brandName: 'ScheduleBrand', brandAccent: '#123abc', brandHidePoweredBy: true } });
  check('schedule created with per-client branding', sched.status === 201
    && sched.json.brandName === 'ScheduleBrand' && sched.json.brandAccent === '#123abc',
    sched.text.slice(0, 200));
  const sid = sched.json.id;
  const run1 = await req('POST', `/api/additions/reports/schedules/${sid}/run`, { token: admin, body: {} });
  check('schedule run generated branded report',
    run1.status === 201 && run1.json.report.branding.orgName === 'ScheduleBrand'
    && run1.json.report.branding.accentHex === '#123abc'
    && run1.json.report.branding.source === 'schedule', run1.text.slice(0, 300));
  check('failing delivery retried 3x in-run, honestly failed',
    run1.json.delivery.ok === false && run1.json.delivery.configured === true
    && run1.json.attempts.length === 3, JSON.stringify(run1.json.attempts));
  check('failed delivery stays pending (same report)',
    run1.json.pendingDelivery?.reportId === run1.json.report.id
    && run1.json.pendingDelivery.rounds === 1
    && !!run1.json.pendingDelivery.nextRetryAt, JSON.stringify(run1.json.pendingDelivery));
  const list1 = await req('GET', '/api/additions/reports', { token: admin });
  const sc1 = list1.json.schedules.find((x) => x.id === sid);
  const generatedBefore = list1.json.generated.length;
  check('delivery history recorded on schedule',
    sc1.deliveryHistory.length === 3 && sc1.pendingDelivery?.reportId === run1.json.report.id);
  const storedRep = list1.json.generated.find((x) => x.id === run1.json.report.id);
  check('delivery attempts recorded on report', storedRep.deliveries.length === 3);
  check('formats advertised incl pdf', list1.json.formats.includes('pdf'));

  // SMTP recovers: retry delivers the SAME report, no regeneration.
  smtp.mode = 'accept';
  const retry = await req('POST', `/api/additions/reports/schedules/${sid}/retry-delivery`,
    { token: admin, body: {} });
  check('retry-delivery succeeds after SMTP recovery',
    retry.status === 200 && retry.json.delivery.ok === true && retry.json.pendingDelivery === null,
    retry.text.slice(0, 300));
  check('retry delivered same report id', retry.json.reportId === run1.json.report.id);
  // Phase 11A: the email is multipart/mixed -- decode the base64 text
  // part for the markdown and verify the PDF attachment part exists.
  const mimeBoundary = /boundary="([^"]+)"/.exec(smtp.messages[0] || '')?.[1];
  const mimeParts = mimeBoundary
    ? smtp.messages[0].split(`--${mimeBoundary}`).slice(1, -1) : [];
  const textPart = mimeParts
    .filter((part) => /Content-Type: text\/plain/.test(part))
    .map((part) => Buffer.from(part.split('\n\n').slice(1).join('\n\n')
      .replace(/\s+/g, ''), 'base64').toString('utf8')).join('\n');
  const pdfPart = mimeParts.find((part) => /Content-Disposition: attachment/.test(part));
  const pdfBytes = pdfPart ? Buffer.from(
    pdfPart.split('\n\n').slice(1).join('\n\n').replace(/\s+/g, ''), 'base64') : null;
  check('email actually received with report content + PDF attachment',
    smtp.messages.length === 1 && textPart.includes('Scheduled Client')
    && textPart.includes('Data completeness')
    && pdfBytes?.toString('latin1').startsWith('%PDF-')
    && /application\/pdf/.test(pdfPart || ''),
    smtp.messages[0]?.slice(0, 200));
  const list2 = await req('GET', '/api/additions/reports', { token: admin });
  const sc2 = list2.json.schedules.find((x) => x.id === sid);
  check('pending cleared + history kept after success',
    !sc2.pendingDelivery && sc2.deliveryHistory.length === 4
    && sc2.deliveryHistory[3].ok === true);
  check('retry did not regenerate a report', list2.json.generated.length === generatedBefore);
  const retryAgain = await req('POST', `/api/additions/reports/schedules/${sid}/retry-delivery`,
    { token: admin, body: {} });
  check('retry with nothing pending is 409', retryAgain.status === 409, String(retryAgain.status));

  // Concurrent run-now: exactly one runs.
  smtp.delayMs = 250;
  const [c1, c2] = await Promise.all([
    req('POST', `/api/additions/reports/schedules/${sid}/run`, { token: admin, body: {} }),
    req('POST', `/api/additions/reports/schedules/${sid}/run`, { token: admin, body: {} }),
  ]);
  smtp.delayMs = 0;
  check('concurrent schedule runs: one 201, one 409',
    [c1.status, c2.status].sort().join(',') === '201,409', `${c1.status}/${c2.status}`);

  // Audit trail for report actions.
  const audit = await req('GET', '/api/audit-log', { token: admin });
  const entries = Array.isArray(audit.json) ? audit.json : (audit.json?.entries || []);
  check('audit: generate + schedule-run + delivery-retry logged',
    entries.some((e) => e.action === 'reports.generate')
    && entries.some((e) => e.action === 'reports.schedule-run')
    && entries.some((e) => e.action === 'reports.delivery-retry'),
    JSON.stringify(entries.slice(0, 3)));
  await stop(srv);
}

// --- B: SMTP not configured: honest failure, pending, no fake success ---
{
  const { srv, req, admin } = await boot({});
  const sched = await req('POST', '/api/additions/reports/schedules', { token: admin, body: {
    client: 'No Smtp Client', emailTo: 'client@example.com', cadence: 'weekly', dayOfWeek: 1 } });
  const run = await req('POST', `/api/additions/reports/schedules/${sched.json.id}/run`,
    { token: admin, body: {} });
  check('not-configured delivery reported honestly',
    run.status === 201 && run.json.delivery.ok === false
    && run.json.delivery.configured === false
    && /not configured/i.test(run.json.delivery.error || ''), run.text.slice(0, 300));
  check('not-configured: single attempt (no pointless in-run retries)',
    run.json.attempts.length === 1);
  check('not-configured delivery stays pending for later config',
    run.json.pendingDelivery?.reportId === run.json.report.id);
  const retry = await req('POST',
    `/api/additions/reports/schedules/${sched.json.id}/retry-delivery`, { token: admin, body: {} });
  check('retry while still unconfigured fails honestly, round increments',
    retry.status === 200 && retry.json.delivery.ok === false
    && retry.json.pendingDelivery?.rounds === 2, retry.text.slice(0, 300));
  // PDF still works with no branding configured at all.
  const pdfRes = await req('GET', `/api/additions/reports/${run.json.report.id}.pdf`,
    { token: admin, raw: true });
  const pdf = pdfText(pdfRes.buf);
  check('unbranded pdf renders with powered-by footer',
    pdfRes.status === 200 && pdf.content.includes('Generated by Cyverax Horus Shield')
    && /Page 1 of \d+/.test(pdf.content));
  await stop(srv);
}

smtpServer.close();
console.log(`\nreporting-depth E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

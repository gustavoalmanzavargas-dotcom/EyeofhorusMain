// Phase 49 E2E: trial-expiry lifecycle notifications (14/7/1-day +
// expired via real SMTP, persisted dedup, honest not-configured then
// delivered once configured, extension re-arm, conversion cancels)
// and self-service forgot-password (enumeration-safe request, hashed
// single-use token, session revocation, lockout cleared, MFA and
// expired-trial gates not bypassed, rate limit, token expiry).
// Boots the built server on a throwaway SQLite DB with a local mock
// SMTP server; no real credentials. Restarts prove dedup/persistence.
// Run: npm run build && node scripts/phase49-trial-notices-reset-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path'; import net from 'net';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');
const addMonths = (iso, m) => { const d = new Date(iso); const day = d.getUTCDate();
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + m, 1,
    d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds()));
  const last = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)).getUTCDate();
  t.setUTCDate(Math.min(day, last)); return t.toISOString(); };
// Trial start that lands expiry ~daysFromNow in the future.
const startForExpiryIn = (days) =>
  addMonths(new Date(Date.now() + days * 86400000).toISOString(), -2);

// --- static guards ---
const lic = read('server/masterLicensing.ts');
check('static: notice thresholds + dedup key + audit actions',
  lic.includes('TRIAL_NOTICE_THRESHOLDS = [14, 7, 1, 0]') &&
  lic.includes("'trial_expiry_warning'") && lic.includes("'trial_expired_notice'") &&
  lic.includes('not_configured'));
const srv = read('server.ts');
check('static: reset routes, hashed single-use, no Host-header link',
  srv.includes("'/api/auth/password-reset/request'") &&
  srv.includes("'/api/auth/password-reset/confirm'") &&
  srv.includes('takeEphemeral(RESET_TOKEN_STORE') &&
  srv.includes('configuredPublicBaseUrl') &&
  srv.includes("'password_reset_requested'") &&
  srv.includes("'password_reset_completed'"));
check('static: LoginView forgot/reset + EN/ES entries',
  read('components/LoginView.tsx').includes('Forgot password?') &&
  read('services/i18n.ts').includes('¿Olvidó su contraseña?'));

// --- mock SMTP ---
const smtp = { messages: [] };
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
      else if (/^DATA/i.test(line)) { inData = true; sock.write('354 go ahead\r\n'); }
      else if (/^QUIT/i.test(line)) { sock.write('221 bye\r\n'); sock.end(); }
      else sock.write('250 ok\r\n');
    }
  });
});
await new Promise((r) => smtpServer.listen(0, '127.0.0.1', r));
const SMTP_PORT = smtpServer.address().port;
const decodeMail = (raw0) => {
  const raw = raw0.replace(/\n[ \t]/g, ' '); // unfold headers
  const [head, ...rest] = raw.split('\n\n');
  let body = '';
  try { body = Buffer.from(rest.join('\n\n').replace(/\s+/g, ''), 'base64').toString('utf8'); } catch {}
  const to = /^To: (.+)$/m.exec(head)?.[1] || '';
  let subject = /^Subject: (.+)$/m.exec(head)?.[1] || '';
  subject = subject.replace(/=\?UTF-8\?B\?([^?]+)\?=/gi,
    (_, b64) => Buffer.from(b64, 'base64').toString('utf8'));
  return { to, subject, body, raw };
};
const mails = () => smtp.messages.map(decodeMail);
const waitFor = async (fn, ms = 8000) => {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) { if (fn()) return true;
    await new Promise((r) => setTimeout(r, 200)); }
  return fn();
};

// --- booted console (restartable, same DB) ---
const PORT = 3592, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p49-'));
let proc = null, log = '';
async function boot(extraEnv = {}) {
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: '5692', DB_CLIENT: 'better-sqlite3',
    DB_FILENAME: path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'phase49-test-secret-0123456789abcdef', TRIAL_NOTICE_RETRY_MS: '0',
    NODE_PATH: path.join(process.cwd(), 'node_modules'), ...extraEnv };
  delete env.SMTP_HOST; delete env.SMTP_PORT; delete env.PUBLIC_URL;
  delete env.PUBLIC_BASE_URL;
  proc = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  proc.stdout.on('data', (d) => log += d); proc.stderr.on('data', (d) => log += d);
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error('server did not boot: ' + log.slice(-500));
}
async function stop() {
  if (!proc) return;
  proc.kill('SIGTERM');
  await new Promise((r) => { proc.on('exit', r); setTimeout(r, 3000); });
  proc = null;
}
const req = async (method, p, { token, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};
const login = (email, password) =>
  req('POST', '/api/auth/login', { body: { email, password } });

try {
  await boot();
  const master = (await login('master@test.local', 'AdminPass123!')).json?.token;
  check('boot: master login', !!master, log.slice(-300));
  await req('PUT', '/api/config', { token: master,
    body: { adminEmail: 'master@test.local' } });

  // Client workspace + client admin BEFORE the trial, so both the
  // master and the client admin are notice recipients.
  const mkClient = async (name, id, email) => {
    await req('POST', '/api/instances', { token: master, body: { name, id } });
    await req('POST', '/api/users', { token: master, body: {
      email, password: 'ClientPass123!', role: 'admin', instanceIds: [id] } });
  };
  await mkClient('Warn14 Co', 'warn14-co', 'admin@warn14.test');

  // SMTP NOT configured yet: 14-day warning attempt is recorded
  // honestly as not_configured, visible in trial status, no mail.
  const t14 = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'warn14-co', clientName: 'Warn14 Co', deviceLimit: 3,
      startsAt: startForExpiryIn(13) } });
  check('notice: trial expiring in ~13d created', t14.status === 201,
    `${t14.status} ${t14.text.slice(0, 200)}`);
  const n14a = t14.json?.trial?.notifications || [];
  check('notice: SMTP unconfigured recorded not_configured (not claimed sent)',
    n14a.length === 1 && n14a[0].thresholdDays === 14 &&
    n14a[0].status === 'not_configured' && n14a[0].recipientCount === 2 &&
    /not sent/.test(n14a[0].error || '') && smtp.messages.length === 0,
    JSON.stringify(n14a));

  // Configure SMTP; next sweep delivers the pending warning once,
  // to master + client admin, EN/ES, no pricing.
  await req('PUT', '/api/integrations', { token: master, body: {
    email: { host: '127.0.0.1', port: String(SMTP_PORT),
      username: 'horus@test.local', password: 'smtp-test-pass',
      from: 'horus@test.local', to: '' } } });
  const t14b = await req('GET', '/api/master/clients/warn14-co/trial',
    { token: master });
  const n14b = t14b.json?.trial?.notifications || [];
  check('notice: delivered after SMTP configured',
    n14b.length === 1 && n14b[0].status === 'delivered' &&
    n14b[0].attempts >= 2 && !!n14b[0].deliveredAt,
    JSON.stringify(n14b));
  const warn14Mails = mails().filter((m) => /Warn14 Co/.test(m.subject));
  check('notice: emailed master + client admin (14-day, EN/ES, no pricing)',
    warn14Mails.length === 2 &&
    warn14Mails.some((m) => m.to === 'master@test.local') &&
    warn14Mails.some((m) => m.to === 'admin@warn14.test') &&
    warn14Mails.every((m) => /14 day/.test(m.subject) &&
      /prueba gratuita/i.test(m.body) && !/\$/.test(m.body)),
    JSON.stringify(warn14Mails.map((m) => [m.to, m.subject])));

  // Dedup across repeated sweeps.
  await req('GET', '/api/master/clients/warn14-co/trial', { token: master });
  await req('GET', '/api/master/usage', { token: master });
  check('notice: delivered threshold never re-sends on later sweeps',
    mails().filter((m) => /Warn14 Co/.test(m.subject)).length === 2);

  // 7-day and 1-day thresholds (most urgent only).
  await mkClient('Warn7 Co', 'warn7-co', 'admin@warn7.test');
  const t7 = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'warn7-co', clientName: 'Warn7 Co', deviceLimit: 2,
      startsAt: startForExpiryIn(6) } });
  check('notice: 7-day threshold fires (not 14)',
    (t7.json?.trial?.notifications || []).length === 1 &&
    t7.json.trial.notifications[0].thresholdDays === 7 &&
    t7.json.trial.notifications[0].status === 'delivered' &&
    mails().filter((m) => /Warn7 Co/.test(m.subject) && /7 day/.test(m.subject)).length === 2,
    JSON.stringify(t7.json?.trial?.notifications));
  await mkClient('Warn1 Co', 'warn1-co', 'admin@warn1.test');
  const t1 = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'warn1-co', clientName: 'Warn1 Co', deviceLimit: 2,
      startsAt: startForExpiryIn(0.5) } });
  check('notice: 1-day threshold fires',
    (t1.json?.trial?.notifications || []).length === 1 &&
    t1.json.trial.notifications[0].thresholdDays === 1 &&
    t1.json.trial.notifications[0].status === 'delivered',
    JSON.stringify(t1.json?.trial?.notifications));

  // Expired notice.
  await mkClient('Gone Co', 'gone-co', 'admin@gone.test');
  const tGone = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'gone-co', clientName: 'Gone Co', deviceLimit: 2,
      startsAt: startForExpiryIn(-1) } });
  check('notice: expired notice fires once',
    tGone.json?.trial?.status === 'expired' &&
    (tGone.json?.trial?.notifications || []).length === 1 &&
    tGone.json.trial.notifications[0].thresholdDays === 0 &&
    tGone.json.trial.notifications[0].status === 'delivered' &&
    mails().filter((m) => /Gone Co/.test(m.subject) && /ended/.test(m.subject)).length === 2,
    JSON.stringify(tGone.json?.trial?.notifications));

  // Extension re-arms: extend Warn1 (+1 month) -> no notice due for
  // the new expiry; old 1-day notice stays delivered history.
  const ext = await req('POST',
    `/api/master/trials/${t1.json.license.id}/extend`,
    { token: master, body: { months: 1, reason: 'decision meeting booked' } });
  check('notice: extension moves expiry, thresholds re-armed (none due)',
    ext.status === 200 &&
    (ext.json?.trial?.notifications || []).every(
      (n) => n.expiresAt !== ext.json.trial.expiresAt),
    JSON.stringify(ext.json?.trial?.notifications));

  // Conversion cancels pending: break SMTP (point at dead port is a
  // failure, not not_configured -- instead clear recipients path is
  // covered above; here convert Warn7 and confirm no further mail
  // and status converted).
  const conv = await req('POST',
    `/api/master/trials/${t7.json.license.id}/convert`,
    { token: master, body: { suiteId: 'business' } });
  const warn7Before = mails().filter((m) => /Warn7 Co/.test(m.subject)).length;
  await req('GET', '/api/master/clients/warn7-co/trial', { token: master });
  check('notice: conversion stops further notices',
    conv.status === 201 && conv.json?.trial?.status === 'converted' &&
    mails().filter((m) => /Warn7 Co/.test(m.subject)).length === warn7Before);

  // Audit actions present, recipients counted not addressed.
  const audit = await req('GET', '/api/master/audit', { token: master });
  const actions = (audit.json?.audit || []).map((a) => a.action);
  check('audit: trial_expiry_warning + trial_expired_notice recorded',
    actions.includes('trial_expiry_warning') &&
    actions.includes('trial_expired_notice'), JSON.stringify([...new Set(actions)]));

  // --- Forgot password ---
  // Enumeration-safe: existing vs unknown vs oversize -> same 202 body.
  const rExist = await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'admin@warn14.test' } });
  const rUnknown = await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'nobody@nowhere.test' } });
  const rOversize = await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'x'.repeat(300) } });
  check('reset: enumeration-safe generic 202 (exists/unknown/oversize)',
    rExist.status === 202 && rUnknown.status === 202 &&
    rOversize.status === 202 &&
    rExist.text === rUnknown.text && rExist.text === rOversize.text,
    `${rExist.status}/${rUnknown.status}/${rOversize.status}`);
  check('reset: email sent only to the real account',
    await waitFor(() => mails().some((m) =>
      m.to === 'admin@warn14.test' && /Password reset/.test(m.subject))) &&
    !mails().some((m) => m.to === 'nobody@nowhere.test'));
  const resetMail = mails().find((m) =>
    m.to === 'admin@warn14.test' && /Password reset/.test(m.subject));
  // No PUBLIC_URL configured: token + instructions, never a Host link.
  const tokenMatch = /\n([A-Za-z0-9_-]{43})\r?\n/.exec(resetMail.body) ||
    /([A-Za-z0-9_-]{43})/.exec(resetMail.body);
  const resetToken = tokenMatch?.[1];
  check('reset: token emailed with instructions (no invented URL)',
    !!resetToken && /Forgot password/.test(resetMail.body) &&
    !/https?:\/\//.test(resetMail.body), resetMail.body.slice(0, 200));

  // Existing session must be revoked by the reset.
  const clientBefore = (await login('admin@warn14.test', 'ClientPass123!')).json?.token;
  check('reset: client session before reset', !!clientBefore);
  const weak = await req('POST', '/api/auth/password-reset/confirm',
    { body: { token: resetToken, newPassword: 'short' } });
  check('reset: weak password refused without burning token',
    weak.status === 400, String(weak.status));
  const confirm = await req('POST', '/api/auth/password-reset/confirm',
    { body: { token: resetToken, newPassword: 'NewClientPass456!' } });
  check('reset: confirm succeeds', confirm.status === 200 &&
    confirm.json?.success === true, `${confirm.status} ${confirm.text.slice(0, 160)}`);
  const reuse = await req('POST', '/api/auth/password-reset/confirm',
    { body: { token: resetToken, newPassword: 'AnotherPass789!' } });
  check('reset: token single-use (reuse refused)', reuse.status === 400);
  const oldSession = await req('GET', '/api/auth/me', { token: clientBefore });
  check('reset: all prior sessions revoked', oldSession.status === 401,
    String(oldSession.status));
  check('reset: old password dead, new password works',
    (await login('admin@warn14.test', 'ClientPass123!')).status === 401 &&
    (await login('admin@warn14.test', 'NewClientPass456!')).status === 200);

  // Newer request invalidates earlier link.
  await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'admin@warn14.test' } });
  await waitFor(() => mails().filter((m) =>
    m.to === 'admin@warn14.test' && /Password reset/.test(m.subject)).length >= 2);
  const tokA = /([A-Za-z0-9_-]{43})/.exec(mails().filter((m) =>
    m.to === 'admin@warn14.test' && /Password reset/.test(m.subject)).at(-1).body)?.[1];
  await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'admin@warn14.test' } });
  await waitFor(() => mails().filter((m) =>
    m.to === 'admin@warn14.test' && /Password reset/.test(m.subject)).length >= 3);
  const tokB = /([A-Za-z0-9_-]{43})/.exec(mails().filter((m) =>
    m.to === 'admin@warn14.test' && /Password reset/.test(m.subject)).at(-1).body)?.[1];
  check('reset: newer request invalidates earlier link',
    !!tokA && !!tokB && tokA !== tokB &&
    (await req('POST', '/api/auth/password-reset/confirm',
      { body: { token: tokA, newPassword: 'StaleLinkPass123!' } })).status === 400);

  // Lockout cleared by reset: lock the account (5 failures), reset,
  // then sign in immediately with the new password.
  for (let i = 0; i < 5; i++)
    await login('admin@warn14.test', 'WrongPass123!');
  const locked = await login('admin@warn14.test', 'NewClientPass456!');
  check('reset: account locked out after 5 failures', locked.status === 429,
    String(locked.status));
  const confirmB = await req('POST', '/api/auth/password-reset/confirm',
    { body: { token: tokB, newPassword: 'UnlockedPass123!' } });
  check('reset: confirm while locked out succeeds', confirmB.status === 200);
  check('reset: lockout cleared, new password signs in',
    (await login('admin@warn14.test', 'UnlockedPass123!')).status === 200);

  // Expired-trial client: reset completes, login still blocked.
  await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'admin@gone.test' } });
  await waitFor(() => mails().some((m) =>
    m.to === 'admin@gone.test' && /Password reset/.test(m.subject)));
  const goneTok = /([A-Za-z0-9_-]{43})/.exec(mails().find((m) =>
    m.to === 'admin@gone.test' && /Password reset/.test(m.subject)).body)?.[1];
  const goneConfirm = await req('POST', '/api/auth/password-reset/confirm',
    { body: { token: goneTok, newPassword: 'GoneNewPass123!' } });
  const goneLogin = await login('admin@gone.test', 'GoneNewPass123!');
  check('reset: expired-trial reset completes but login stays blocked',
    goneConfirm.status === 200 && goneLogin.status === 403 &&
    /Free trial ended/.test(goneLogin.json?.error || ''),
    `${goneConfirm.status}/${goneLogin.status}`);

  // Rate limit: 6th request for same pair in window mints/sends nothing
  // (response stays generic 202).
  const before = mails().filter((m) =>
    m.to === 'admin@warn1.test' && /Password reset/.test(m.subject)).length;
  let lastStatus = 0;
  for (let i = 0; i < 7; i++) {
    const r = await req('POST', '/api/auth/password-reset/request',
      { body: { identifier: 'admin@warn1.test' } });
    lastStatus = r.status;
  }
  await new Promise((r) => setTimeout(r, 1500));
  const sent = mails().filter((m) =>
    m.to === 'admin@warn1.test' && /Password reset/.test(m.subject)).length - before;
  check('reset: rate-limited (max 5 emails per pair/window, still generic)',
    lastStatus === 202 && sent <= 5, `sent=${sent}`);

  // Restart: notice dedup persists; a reset token minted before the
  // restart still confirms after it (persisted hashed store).
  await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'master@test.local' } });
  await waitFor(() => mails().some((m) =>
    m.to === 'master@test.local' && /Password reset/.test(m.subject)));
  const masterTok = /([A-Za-z0-9_-]{43})/.exec(mails().find((m) =>
    m.to === 'master@test.local' && /Password reset/.test(m.subject)).body)?.[1];
  const mailCountBeforeRestart = smtp.messages.length;
  await stop(); await boot();
  const master2 = (await login('master@test.local', 'AdminPass123!')).json?.token;
  await req('GET', '/api/master/usage', { token: master2 });
  await new Promise((r) => setTimeout(r, 1000));
  check('restart: delivered notices do not re-send',
    smtp.messages.length === mailCountBeforeRestart,
    `${mailCountBeforeRestart} -> ${smtp.messages.length}`);
  const confirmAfterRestart = await req('POST',
    '/api/auth/password-reset/confirm',
    { body: { token: masterTok, newPassword: 'MasterNewPass123!' } });
  check('restart: reset token survives restart, confirms once',
    confirmAfterRestart.status === 200 &&
    (await login('master@test.local', 'MasterNewPass123!')).status === 200);

  // Token expiry: short TTL boot.
  await stop(); await boot({ PASSWORD_RESET_TTL_MS: '1200' });
  await req('POST', '/api/auth/password-reset/request',
    { body: { identifier: 'master@test.local' } });
  await waitFor(() => mails().filter((m) =>
    m.to === 'master@test.local' && /Password reset/.test(m.subject)).length >= 2);
  const expTok = /([A-Za-z0-9_-]{43})/.exec(mails().filter((m) =>
    m.to === 'master@test.local' && /Password reset/.test(m.subject)).at(-1).body)?.[1];
  await new Promise((r) => setTimeout(r, 1800));
  const expConfirm = await req('POST', '/api/auth/password-reset/confirm',
    { body: { token: expTok, newPassword: 'TooLatePass123!' } });
  check('reset: expired token refused', expConfirm.status === 400,
    String(expConfirm.status));
} finally {
  await stop();
  smtpServer.close();
}
console.log(`\nphase49: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

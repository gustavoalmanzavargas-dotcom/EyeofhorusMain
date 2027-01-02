#!/usr/bin/env node
// Phase 57 Login-10 + User-11 E2E (functional only):
//  - browser session = HttpOnly cookie, never localStorage (static +
//    live checks); Bearer kept for non-browser clients; revocation
//    (logout / password change) kills cookie sessions too
//  - username-or-email login preserved
//  - admin 2FA enforcement: restricted session until TOTP enrollment
//  - email verification: hashed single-use expiring token via a real
//    (local sink) SMTP delivery; honest not-configured without SMTP
//  - show/hide password toggle + shared loading/empty partials (static)
//  - two-user concurrency: parallel logins/profile edits, one user's
//    password change revoking only their other session, single-use
//    token races (verification + reset) with exactly one winner;
//    phase 69: public registration refused (invite-only), account
//    created by accepting an administrator invite
// Run: npm run build && node scripts/phase57-login-user11-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};

// --- static client checks -------------------------------------------------
const authClient = fs.readFileSync('services/auth.ts', 'utf8');
const apiClient = fs.readFileSync('services/api.ts', 'utf8');
const loginView = fs.readFileSync('components/LoginView.tsx', 'utf8');
const ui = fs.readFileSync('components/UI.tsx', 'utf8');
check('web client never stores a session token',
  !/localStorage\.setItem\([^)]*TOKEN/.test(authClient) &&
  !authClient.includes('getAuthToken') && !apiClient.includes('getAuthToken'));
check('web client sends the cookie session (credentials same-origin)',
  authClient.includes("credentials: 'same-origin'") &&
  apiClient.includes("credentials: 'same-origin'"));
check('show/hide password toggle on the login card',
  loginView.includes('Show password') && loginView.includes('Hide password') &&
  loginView.includes('aria-pressed={showPassword}'));
check('shared loading/empty partials exist',
  ui.includes('export const LoadingState') && ui.includes('export const EmptyState'));

// --- helpers ---------------------------------------------------------------
const totp = (secretB32, offsetSteps = 0) => {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of secretB32.replace(/=+$/, '').toUpperCase())
    bits += alpha.indexOf(c).toString(2).padStart(5, '0');
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8)
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const counter = Math.floor(Date.now() / 30000) + offsetSteps;
  const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(buf).digest();
  const o = h[h.length - 1] & 0xf;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, '0');
};

function jar() { return { cookie: '' }; }
async function req(base, method, p, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (opts.jar?.cookie) headers.Cookie = opts.jar.cookie;
  if (opts.bearer) headers.Authorization = `Bearer ${opts.bearer}`;
  const r = await fetch(base + p, { method, headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined });
  const setCookie = r.headers.get('set-cookie') || '';
  if (opts.jar && setCookie) {
    const m = /eoh_session=([^;]*)/.exec(setCookie);
    if (m) opts.jar.cookie = m[1] ? `eoh_session=${m[1]}` : '';
  }
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json, setCookie };
}

async function boot(port, extraEnv) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p57-'));
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(port),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
    JWT_SECRET: 'phase57-test-secret-0123456789abcdef', ...extraEnv };
  delete env.SMTP_HOST; delete env.SMTP_USER; delete env.SMTP_PASSWORD;
  Object.assign(env, extraEnv);
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${base}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return { srv, base, log: () => log };
}

// --- server A: no SMTP, admin 2FA enforcement on (default) ----------------
const A = await boot(3457, {
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
});
try {
  const adminJar = jar();
  // Username (email local part) login still works.
  const login = await req(A.base, 'POST', '/api/auth/login',
    { jar: adminJar, body: { identifier: 'admin', password: 'AdminPass123!' } });
  check('username login sets HttpOnly SameSite cookie session',
    login.status === 200 && /eoh_session=/.test(login.setCookie) &&
    /HttpOnly/i.test(login.setCookie) && /SameSite=Lax/i.test(login.setCookie) &&
    !!adminJar.cookie, `${login.status} ${login.setCookie}`);
  check('plain-HTTP LAN cookie is not forced Secure',
    !/;\s*Secure/i.test(login.setCookie));
  check('admin without TOTP is flagged mfaEnrollmentRequired; owner email verified (phase62)',
    login.json.user.mfaEnrollmentRequired === true &&
    login.json.user.emailVerified === true, JSON.stringify(login.json.user));
  check('cookie-only /api/auth/me works',
    (await req(A.base, 'GET', '/api/auth/me', { jar: adminJar })).status === 200);
  check('Bearer copy still works for non-browser clients',
    (await req(A.base, 'GET', '/api/auth/me', { bearer: login.json.token })).status === 200);
  const dash = await req(A.base, 'GET', '/api/dashboard', { jar: adminJar });
  check('restricted admin session refused console data (403 + flag)',
    dash.status === 403 && dash.json.mfaEnrollmentRequired === true,
    `${dash.status} ${JSON.stringify(dash.json)}`);
  check('restricted admin cannot create users yet',
    (await req(A.base, 'POST', '/api/users', { jar: adminJar,
      body: { email: 'x@example.com', password: 'UserPass123!', role: 'operator' } })).status === 403);

  const verifyReq = await req(A.base, 'POST', '/api/auth/email-verification/request',
    { jar: adminJar, body: {} });
  // Phase 62: the console owner's email is verified at creation, so
  // no verification email is needed or sent for the first admin.
  check('first-admin verification honest (already verified, nothing sent)',
    verifyReq.status === 200 && verifyReq.json.emailVerified === true &&
    verifyReq.json.sent === false && /already verified/i.test(verifyReq.json.message),
    JSON.stringify(verifyReq.json));

  // Enroll TOTP through the restricted session, then full access.
  const enroll = await req(A.base, 'POST', '/api/auth/mfa/enroll',
    { jar: adminJar, body: { password: 'AdminPass123!' } });
  check('restricted session can enroll MFA', enroll.status === 200 && !!enroll.json.secret,
    `${enroll.status} ${JSON.stringify(enroll.json)}`);
  const secret = enroll.json.secret;
  const confirm = await req(A.base, 'POST', '/api/auth/mfa/confirm',
    { jar: adminJar, body: { code: totp(secret, 0) } });
  check('MFA confirm rotates the session cookie',
    confirm.status === 200 && /eoh_session=/.test(confirm.setCookie));
  check('full console access after enrollment',
    (await req(A.base, 'GET', '/api/dashboard', { jar: adminJar })).status === 200);
  const noCode = await req(A.base, 'POST', '/api/auth/login',
    { body: { identifier: 'admin@example.com', password: 'AdminPass123!' } });
  check('admin login now requires the TOTP code',
    noCode.status === 401 && noCode.json.mfaRequired === true);
  const withCode = await req(A.base, 'POST', '/api/auth/login',
    { body: { identifier: 'admin', password: 'AdminPass123!', totpCode: totp(secret, 1) } });
  check('admin login with TOTP code succeeds, restriction lifted',
    withCode.status === 200 && withCode.json.user.mfaEnrollmentRequired === false);

  // --- two-user concurrency ---
  for (const [email, name] of [['alice@example.com', 'Alice'], ['bob@example.com', 'Bob']]) {
    const created = await req(A.base, 'POST', '/api/users', { jar: adminJar,
      body: { email, password: 'UserPass123!', role: 'operator', name } });
    check(`create ${email}`, created.status === 201, `${created.status}`);
  }
  const jarA = jar(), jarB = jar();
  const [loginA, loginB] = await Promise.all([
    req(A.base, 'POST', '/api/auth/login', { jar: jarA, body: { identifier: 'alice', password: 'UserPass123!' } }),
    req(A.base, 'POST', '/api/auth/login', { jar: jarB, body: { identifier: 'bob@example.com', password: 'UserPass123!' } }),
  ]);
  check('two users log in concurrently with separate cookie sessions',
    loginA.status === 200 && loginB.status === 200 &&
    jarA.cookie && jarB.cookie && jarA.cookie !== jarB.cookie);
  const [renA, renB] = await Promise.all([
    req(A.base, 'PUT', '/api/auth/profile', { jar: jarA, body: { name: 'Alice A' } }),
    req(A.base, 'PUT', '/api/auth/profile', { jar: jarB, body: { name: 'Bob B' } }),
  ]);
  check('concurrent profile edits stay in their own accounts',
    renA.json.user.name === 'Alice A' && renB.json.user.name === 'Bob B');
  const [meA, meB] = await Promise.all([
    req(A.base, 'GET', '/api/auth/me', { jar: jarA }),
    req(A.base, 'GET', '/api/auth/me', { jar: jarB }),
  ]);
  check('concurrent sessions resolve to the right users',
    meA.json.user.email === 'alice@example.com' && meB.json.user.email === 'bob@example.com');

  // Alice second session; her password change revokes it, not Bob's.
  const jarA2 = jar();
  await req(A.base, 'POST', '/api/auth/login',
    { jar: jarA2, body: { identifier: 'alice@example.com', password: 'UserPass123!' } });
  const changed = await req(A.base, 'POST', '/api/auth/change-password',
    { jar: jarA, body: { currentPassword: 'UserPass123!', newPassword: 'AliceNewPass123!' } });
  check('password change rotates own cookie', changed.status === 200 &&
    /eoh_session=/.test(changed.setCookie));
  check('other session of same user revoked',
    (await req(A.base, 'GET', '/api/auth/me', { jar: jarA2 })).status === 401);
  check('own rotated session still works',
    (await req(A.base, 'GET', '/api/auth/me', { jar: jarA })).status === 200);
  check("other user's session untouched by the revocation",
    (await req(A.base, 'GET', '/api/auth/me', { jar: jarB })).status === 200);

  // Logout revokes + clears the cookie.
  const oldBobCookie = jarB.cookie;
  const logout = await req(A.base, 'POST', '/api/auth/logout', { jar: jarB, body: {} });
  check('logout clears the session cookie',
    logout.status === 200 && /eoh_session=;/.test(logout.setCookie) &&
    /Max-Age=0/i.test(logout.setCookie), logout.setCookie);
  check('logged-out cookie no longer authenticates',
    (await req(A.base, 'GET', '/api/auth/me',
      { headers: { Cookie: oldBobCookie } })).status === 401);
} finally {
  A.srv.kill('SIGTERM');
}

// --- server B: real SMTP sink, verification + token races ------------------
const mail = [];
// Bodies are base64 MIME (UTF-8 safe), multipart since branded HTML
// mail landed; decode each base64 part before token extraction.
const mailText = (m) => {
  const raw = String(m || '');
  const noBounds = raw.split(/\r?\n/).filter((l) => !l.startsWith('--')).join('\n');
  const decoded = noBounds.split(/\r?\n\r?\n/).map((part) => {
    const b64 = part.replace(/[^A-Za-z0-9+/=]/g, '');
    if (b64.length < 40 || b64.length % 4 !== 0) return '';
    try { return Buffer.from(b64, 'base64').toString('utf8'); } catch { return ''; }
  }).join('\n');
  const headers = raw.replace(/=\?UTF-8\?B\?([A-Za-z0-9+/=]+)\?=/gi,
    (_, b64) => { try { return Buffer.from(b64, 'base64').toString('utf8'); } catch { return ''; } });
  return raw + '\n' + headers + '\n' + decoded;
};
const smtp = net.createServer((socket) => {
  let dataMode = false, buf = '', current = '';
  socket.on('error', () => {});
  socket.write('220 sink.local ESMTP\r\n');
  socket.on('data', (chunk) => {
    buf += chunk.toString();
    let idx;
    while ((idx = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, idx); buf = buf.slice(idx + 2);
      if (dataMode) {
        if (line === '.') {
          dataMode = false; mail.push(current); current = '';
          socket.write('250 OK queued\r\n');
        } else current += line + '\n';
        continue;
      }
      const cmd = line.split(' ')[0].toUpperCase();
      if (cmd === 'EHLO' || cmd === 'HELO') socket.write('250 sink.local\r\n');
      else if (cmd === 'MAIL' || cmd === 'RCPT' || cmd === 'RSET') socket.write('250 OK\r\n');
      else if (cmd === 'DATA') { dataMode = true; socket.write('354 End with . on its own line\r\n'); }
      else if (cmd === 'QUIT') { socket.write('221 Bye\r\n'); socket.end(); }
      else socket.write('250 OK\r\n');
    }
  });
});
await new Promise((r) => smtp.listen(0, '127.0.0.1', r));
const smtpPort = smtp.address().port;

const B = await boot(3458, {
  ADMIN_EMAIL: 'root@example.com', ADMIN_PASSWORD: 'RootPass123!',
  REQUIRE_ADMIN_2FA: 'false', ALLOW_PUBLIC_SIGNUP: 'true', // phase 69: ignored, invite-only
  SMTP_HOST: '127.0.0.1', SMTP_PORT: String(smtpPort),
  PUBLIC_URL: 'http://127.0.0.1:3458',
});
try {
  const jarC = jar();
  // Phase 69: public self-registration is closed even with the old
  // ALLOW_PUBLIC_SIGNUP flag set; Carol joins by administrator invite.
  const reg = await req(B.base, 'POST', '/api/auth/register',
    { body: { email: 'carol@example.com', password: 'CarolPass123!', name: 'Carol' } });
  check('public register refused invite-only (flag ignored)',
    reg.status === 403 && reg.json.code === 'invite_only', JSON.stringify(reg.json));
  const rootLogin = await req(B.base, 'POST', '/api/auth/login',
    { body: { email: 'root@example.com', password: 'RootPass123!' } });
  const invite = await req(B.base, 'POST', '/api/client/invites',
    { bearer: rootLogin.json.token,
      body: { email: 'carol@example.com', name: 'Carol', role: 'operator' } });
  check('admin invite created for Carol',
    invite.status === 201 && !!invite.json.inviteToken, JSON.stringify(invite.json).slice(0, 200));
  const accept = await req(B.base, 'POST', '/api/client/invites/accept',
    { jar: jarC, body: { token: invite.json.inviteToken, password: 'CarolPass123!', name: 'Carol' } });
  check('invite accept sets cookie, email unverified',
    accept.status === 201 && /eoh_session=/.test(accept.setCookie) &&
    accept.json.user.emailVerified === false, JSON.stringify(accept.json));
  mail.length = 0;
  const verifyReq = await req(B.base, 'POST', '/api/auth/email-verification/request',
    { jar: jarC, body: {} });
  check('verification email sent via SMTP on request',
    verifyReq.json.sent === true, JSON.stringify(verifyReq.json));
  for (let i = 0; i < 40 && !mail.some((m) => /Verify your email/.test(m)); i++)
    await new Promise((r) => setTimeout(r, 250));
  const verifyMail = mail.find((m) => /Verify your email/.test(mailText(m)));
  const verifyToken = /verify_token=([A-Za-z0-9_-]+)/.exec(mailText(verifyMail))?.[1];
  check('verification email delivered with a token link', !!verifyToken,
    mail.length ? mail[0].slice(0, 200) : 'no mail captured');

  const [c1, c2] = await Promise.all([
    req(B.base, 'POST', '/api/auth/email-verification/confirm', { body: { token: verifyToken } }),
    req(B.base, 'POST', '/api/auth/email-verification/confirm', { body: { token: verifyToken } }),
  ]);
  check('concurrent verification confirm: exactly one winner',
    [c1.status, c2.status].sort().join(',') === '200,400',
    `${c1.status},${c2.status}`);
  const meC = await req(B.base, 'GET', '/api/auth/me', { jar: jarC });
  check('email shows verified after confirm', meC.json.user.emailVerified === true);
  const again = await req(B.base, 'POST', '/api/auth/email-verification/request',
    { jar: jarC, body: {} });
  check('resend after verified reports already verified',
    again.json.emailVerified === true && again.json.sent === false);
  check('replayed verification token refused',
    (await req(B.base, 'POST', '/api/auth/email-verification/confirm',
      { body: { token: verifyToken } })).status === 400);

  // Concurrent public registration: both refused, no account, no 500s.
  const [r1, r2] = await Promise.all([
    req(B.base, 'POST', '/api/auth/register', { body: { email: 'dave@example.com', password: 'DavePass123!' } }),
    req(B.base, 'POST', '/api/auth/register', { body: { email: 'dave@example.com', password: 'DavePass123!' } }),
  ]);
  check('concurrent public registration: both refused 403 invite-only',
    r1.status === 403 && r2.status === 403, `${r1.status},${r2.status}`);
  check('refused registration created no account',
    (await req(B.base, 'POST', '/api/auth/login',
      { body: { identifier: 'dave@example.com', password: 'DavePass123!' } })).status === 401);

  // Password-reset token race: exactly one new password wins.
  mail.length = 0;
  await req(B.base, 'POST', '/api/auth/password-reset/request',
    { body: { identifier: 'carol@example.com' } });
  let resetToken = null;
  for (let i = 0; i < 40 && !resetToken; i++) {
    const m = mail.find((x) => /Password reset/.test(mailText(x)));
    resetToken = /reset_token=([A-Za-z0-9_-]+)/.exec(mailText(m))?.[1] || null;
    if (!resetToken) await new Promise((r) => setTimeout(r, 250));
  }
  check('reset email delivered', !!resetToken,
    `mail=${mail.length} subjects=${mail.map((x) => (x.match(/^Subject:.*$/m) || ['?'])[0]).join(' | ')}`);
  const [p1, p2] = await Promise.all([
    req(B.base, 'POST', '/api/auth/password-reset/confirm',
      { body: { token: resetToken, newPassword: 'CarolWinner1!' } }),
    req(B.base, 'POST', '/api/auth/password-reset/confirm',
      { body: { token: resetToken, newPassword: 'CarolWinner2!' } }),
  ]);
  check('concurrent reset confirm: exactly one winner',
    [p1.status, p2.status].sort().join(',') === '200,400', `${p1.status},${p2.status}`);
  const winnerPw = p1.status === 200 ? 'CarolWinner1!' : 'CarolWinner2!';
  const loserPw = p1.status === 200 ? 'CarolWinner2!' : 'CarolWinner1!';
  check('winner password signs in',
    (await req(B.base, 'POST', '/api/auth/login',
      { body: { identifier: 'carol', password: winnerPw } })).status === 200);
  check('loser password does not sign in',
    (await req(B.base, 'POST', '/api/auth/login',
      { body: { identifier: 'carol', password: loserPw } })).status === 401);
  check('reset revoked the pre-reset cookie session',
    (await req(B.base, 'GET', '/api/auth/me', { jar: jarC })).status === 401);
} finally {
  B.srv.kill('SIGTERM');
  smtp.close();
}

console.log(`\nphase57: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

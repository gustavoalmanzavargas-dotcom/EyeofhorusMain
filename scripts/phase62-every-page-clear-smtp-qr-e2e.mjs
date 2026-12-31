#!/usr/bin/env node
// Phase 62 (functional only): every page clear title/purpose, Dashboard
// title, SOC queues 7+ Gustavo / 1-6 AI, 2FA QR + recovery codes,
// verify-email loop fixed, SMTP discovery + branded templates, SIEM
// honest-live, Nova Horizon 9th connector, duplicate Settings gone.
// Run: npm run build && node scripts/phase62-every-page-clear-smtp-qr-e2e.mjs
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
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

// --- static ---
const ui = read('components/UI.tsx');
check('clear title/purpose map for primary pages',
  ui.includes("['Dashboard'") && ui.includes("['SOC'") && ui.includes("['SIEM'") &&
  ui.includes("['Integrations'") && ui.includes("['Settings'") &&
  ui.includes('export const PageShell') && ui.includes('export const KpiCard'));
const dash = read('components/views/DashboardView.tsx');
check('Dashboard title, no SOC Overview, no false Live pill',
  dash.includes("t('Dashboard')") && !dash.includes("t('SOC Overview')") &&
  dash.includes('Stored telemetry'));
const views = fs.readdirSync(path.join(root, 'components/views'))
  .filter((f) => f.endsWith('.tsx'));
const p8 = views.filter((f) => read(`components/views/${f}`).includes('className="p-8 space-y-'));
check('no old p-8 page shells remain', p8.length === 0, p8.join(','));
const sidebar = read('components/Sidebar.tsx');
check('duplicate Settings removed, single collapse control',
  !sidebar.includes('System Config') &&
  (sidebar.match(/text: 'Settings'/g) || []).length === 1 &&
  !read('components/Header.tsx').includes('System Settings'));
const siem = read('components/views/HorusSiemView.tsx');
check('SIEM honest-live states, no swallowed fetches',
  siem.includes('Promise.allSettled') && siem.includes('UNREACHABLE') &&
  siem.includes('STALE') && siem.includes('CONNECTING') &&
  !siem.includes('.catch(() => [])'));
const soc = read('components/views/HorusSuiteViews.tsx');
check('SOC queues severity 7+ Gustavo / 1-6 AI',
  soc.includes('Needs Gustavo (severity 7+)') &&
  soc.includes('AI handling (severity 1–6)') &&
  soc.includes('Nothing needs Gustavo right now'));
const acct = read('components/views/MyAccountView.tsx');
check('2FA QR local, steps, recovery codes UI, no third-party QR',
  acct.includes("from 'qrcode'") && acct.includes('Scan with your authenticator app') &&
  acct.includes('recovery codes') && !/api\.qr|qrserver|chart\.googleapis/.test(acct));
const integ = read('components/views/IntegrationsView.tsx');
check('Integrations: Email tab, discovery, B+C preview, Nova Horizon',
  integ.includes("label: 'Email (SMTP)'") && integ.includes('Smart discovery') &&
  integ.includes('/eyeofhorus-logo.png') && integ.includes('nova-horizon') &&
  !integ.includes('from-indigo-950'));
check('invariants: 2-month trial, T&C, v0.62.0, no 15-lock in dashboard',
  read('server/masterLicensing.ts').includes('TRIAL_MONTHS = 2') &&
  /legal remedies/i.test(read('TERMS.md')) &&
  JSON.parse(read('package.json')).version === '0.62.0' &&
  !dash.includes('15-device'));

// --- live ---
const PORT = 3466, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p62-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5702', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase62-test-secret-0123456789abcdef' };
delete env.SMTP_HOST;
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, json, text };
};
const totp = (secretB32) => {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of secretB32.replace(/=+$/, '').toUpperCase())
    bits += alpha.indexOf(c).toString(2).padStart(5, '0');
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8)
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
  const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(buf).digest();
  const o = h[h.length - 1] & 0xf;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6, '0');
};
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-300));
  const login = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  const admin = login.json?.token;
  check('owner admin login, email verified (no verify loop)',
    !!admin && login.json.user.emailVerified === true, login.text.slice(0, 200));
  const account = await req('GET', '/api/auth/account', admin);
  check('account: verified + smtpConfigured false (no nag state)',
    account.json?.user?.emailVerified === true &&
    account.json?.user?.emailVerification?.smtpConfigured === false,
    account.text.slice(0, 200));

  const suite = await req('GET', '/api/integrations/cyverax-nova/status', admin);
  const connectors = suite.json?.connectors || [];
  const horizon = connectors.find((c) => c.connector === 'novaHorizon');
  check('suite lists 9 incl. Nova Horizon not_configured',
    connectors.length === 9 && !!horizon && horizon.status !== 'configured',
    JSON.stringify(connectors.map((c) => c.connector)));
  const health = await req('POST', '/api/integrations/nova-horizon/health-check', admin, {});
  check('Nova Horizon health-check honest when unconfigured',
    health.status === 200 && health.json.status !== 'healthy', health.text.slice(0, 200));

  const gmail = await req('POST', '/api/integrations/email/discover', admin,
    { email: 'someone@gmail.com' });
  check('SMTP discovery known provider (Gmail)',
    gmail.json?.suggestion?.host === 'smtp.gmail.com' &&
    gmail.json?.suggestion?.port === 587, gmail.text.slice(0, 200));
  const custom = await req('POST', '/api/integrations/email/discover', admin,
    { email: 'soc@example.invalid' });
  check('SMTP discovery custom domain suggestion, nothing saved',
    !!custom.json?.suggestion?.host, custom.text.slice(0, 200));
  const badDiscover = await req('POST', '/api/integrations/email/discover', admin, { email: 'nope' });
  check('SMTP discovery rejects bad input', badDiscover.status === 400);
  const testMail = await req('POST', '/api/integrations/email/test', admin, { to: 'a@b.com' });
  check('SMTP test honest not-configured', testMail.status === 400 &&
    /not configured/i.test(testMail.json?.error || ''), testMail.text.slice(0, 200));
  const integrations = await req('GET', '/api/integrations', admin);
  check('email templates present (verify/reset/alert/test)',
    ['verify', 'reset', 'alert', 'test'].every((k) =>
      integrations.json?.email?.templates?.[k]?.subject),
    JSON.stringify(integrations.json?.email).slice(0, 200));

  const created = await req('POST', '/api/cases', admin,
    { title: 'Phase62 SOC case', priority: 'CRITICAL', owner: 'Gustavo', description: 'queue check' });
  check('SOC case create', created.status === 201, created.text.slice(0, 200));
  const cases = await req('GET', '/api/cases', admin);
  check('SOC cases list contains created case',
    Array.isArray(cases.json) && cases.json.some((c) => c.title === 'Phase62 SOC case'));

  // MFA: enroll -> wrong code stays pending -> right code + recovery codes
  const enroll = await req('POST', '/api/auth/mfa/enroll', admin, { password: 'AdminPass123!' });
  check('MFA enroll returns secret + otpauthUrl for QR',
    enroll.status === 200 && !!enroll.json.secret &&
    String(enroll.json.otpauthUrl).startsWith('otpauth://'));
  const wrong = await req('POST', '/api/auth/mfa/confirm', admin, { code: '000000' });
  check('MFA wrong code rejected, still pending', wrong.status === 401);
  const confirm = await req('POST', '/api/auth/mfa/confirm', admin,
    { code: totp(enroll.json.secret) });
  const codes = confirm.json?.recoveryCodes || [];
  check('MFA confirm returns 10 recovery codes once',
    confirm.status === 200 && codes.length === 10, confirm.text.slice(0, 200));
  const admin2 = confirm.json.token;
  const acct2 = await req('GET', '/api/auth/account', admin2);
  check('recovery codes remaining = 10, codes not re-displayed',
    acct2.json?.user?.recoveryCodesRemaining === 10 &&
    !JSON.stringify(acct2.json).includes(codes[0]));
  const noCode = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  check('login without MFA code refused', noCode.status === 401 && noCode.json.mfaRequired === true);
  const recoveryLogin = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!', mfaCode: codes[0] });
  check('recovery code logs in once', recoveryLogin.status === 200 && !!recoveryLogin.json.token,
    recoveryLogin.text.slice(0, 200));
  const reuse = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!', mfaCode: codes[0] });
  check('recovery code reuse rejected', reuse.status === 401);
  const regenBad = await req('POST', '/api/auth/mfa/recovery-codes/regenerate',
    recoveryLogin.json.token, { password: 'AdminPass123!', code: '000000' });
  check('regenerate needs current TOTP', regenBad.status === 401);
  // TOTP counters are single-use: wait for the next 30s window.
  await sleep(30500 - (Date.now() % 30000));
  const regen = await req('POST', '/api/auth/mfa/recovery-codes/regenerate',
    recoveryLogin.json.token, { password: 'AdminPass123!', code: totp(enroll.json.secret) });
  check('regenerate issues new set', regen.status === 200 &&
    (regen.json.recoveryCodes || []).length === 10 &&
    !regen.json.recoveryCodes.includes(codes[1]), regen.text.slice(0, 200));
  const oldCode = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!', mfaCode: codes[1] });
  check('old recovery codes dead after regenerate', oldCode.status === 401);

  const home = await (await fetch(BASE + '/')).text();
  const asset = home.match(/assets\/[^"]+\.js/)?.[0];
  check('index references JS bundle', !!asset, home.slice(0, 200));
  if (asset) {
    const bundle = await (await fetch(`${BASE}/${asset}`)).text();
    check('served bundle: Dashboard, SOC queues, Email SMTP, Nova Horizon, QR',
      bundle.includes('Needs Gustavo') && bundle.includes('Smart discovery') &&
      bundle.includes('nova-horizon') && !bundle.includes('SOC Overview'));
  }
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase62: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

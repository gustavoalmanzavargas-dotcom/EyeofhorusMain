#!/usr/bin/env node
// Phase 69 (functional only, no CI/audits): public rename to
// Cyverax Horus Shield (exact B+C logo kept, internal ids stable) +
// login fix: public registration removed from the UI and refused
// server-side (invite-only), invite acceptance + first-admin setup +
// username-or-email login preserved, compact login card, theme
// auto-detect (prefers-color-scheme, stored choice wins), language
// auto-detect (navigator/Intl, EN/ES, other locales fall back to EN)
// with no language selector on the login screen.
// Run: npm run build && node scripts/phase69-horus-shield-login-e2e.mjs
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

// --- static: rename, version, login UI, i18n/theme detect ---
check('version 0.69.0 lockstep + cache-bust',
  JSON.parse(read('package.json')).version === '0.69.0' &&
  JSON.parse(read('mobile/package.json')).version === '0.69.0' &&
  read('index.html').includes('v=0.69.0-bc') &&
  read('public/manifest.webmanifest').includes('v=0.69.0-bc') &&
  read('App.tsx').includes('version="0.69.0"') &&
  read('public/sw.js').includes('0.69.0'));
check('public name Cyverax Horus Shield (title/meta/PWA/login/sidebar/README)',
  read('index.html').includes('<title>Cyverax Horus Shield') &&
  read('index.html').includes('content="Cyverax Horus Shield —') &&
  JSON.parse(read('public/manifest.webmanifest')).name.startsWith('Cyverax Horus Shield') &&
  JSON.parse(read('metadata.json')).name === 'Cyverax Horus Shield' &&
  read('components/LoginView.tsx').includes("orgName || 'Cyverax Horus Shield'") &&
  read('components/Sidebar.tsx').includes('Cyverax Horus Shield — Dashboard') &&
  read('README.md').includes('<h1 align="center">Cyverax Horus Shield</h1>'));
check('no public Eye of Horus left in UI entry points',
  !read('index.html').includes('Eye of Horus') &&
  !read('components/LoginView.tsx').includes('Eye of Horus') &&
  !read('components/HorusLogo.tsx').includes('Eye of Horus') &&
  !read('public/manifest.webmanifest').includes('Eye of Horus'));
check('internal ids stable (package, logo asset, storage keys, invite prefix)',
  JSON.parse(read('package.json')).name === 'eye-of-horus' &&
  read('components/HorusLogo.tsx').includes('/eyeofhorus-logo.png?v=0.69.0-bc') &&
  read('services/i18n.ts').includes("'eoh_language'") &&
  read('App.tsx').includes("'eoh_theme_mode'") &&
  read('server/clientSoc.ts').includes('eoh_inv_'));
check('Horus Sentinel name kept',
  read('components/Sidebar.tsx').includes('Endpoints / Sentinel') &&
  /Horus Sentinel/.test(read('README.md') + read('agent/README.md')));
const loginView = read('components/LoginView.tsx');
check('login: no Register tab, no register client call',
  !loginView.includes('Register Account') && !loginView.includes('isSignUp') &&
  !read('services/auth.ts').includes("'/api/auth/register'"));
check('login: Accept Invite + first-admin + MFA + forgot/verify + SSO kept',
  loginView.includes("t('Accept Invite')") &&
  loginView.includes('setupFirstAdmin') && loginView.includes('acceptInvite') &&
  loginView.includes('mfaCode') && loginView.includes("t('Forgot password?')") &&
  loginView.includes('confirmEmailVerification') &&
  loginView.includes('fetchOidcStatus') && loginView.includes('fetchSamlStatus') &&
  loginView.includes('fetchLdapStatus'));
check('login: no language selector/tab',
  !loginView.includes('setLanguage') && !loginView.includes('Language / Idioma'));
check('login: compact card clear of edges (340px, 100vw-2.5rem)',
  loginView.includes('max-w-[340px]') && loginView.includes('w-[calc(100vw-2.5rem)]'));
check('theme: auto default from prefers-color-scheme, stored choice wins, toggle kept',
  read('App.tsx').includes("stored === 'dark' || stored === 'light' || stored === 'auto'") &&
  read('App.tsx').includes("matchMedia('(prefers-color-scheme: dark)')") &&
  loginView.includes("themeMode = 'auto'") &&
  loginView.includes("{ id: 'dark'") && loginView.includes("{ id: 'light'") &&
  loginView.includes("{ id: 'auto', label: 'System'"));
const i18n = read('services/i18n.ts');
check('language auto-detect wired (navigator.languages + Intl + fallback)',
  i18n.includes('navigator.languages') && i18n.includes('Intl.DateTimeFormat()') &&
  i18n.includes('detectLanguageFromLocales') && i18n.includes('SPANISH_REGIONS'));

// Language detect logic, exercised directly (same rules as i18n.ts).
const SPANISH_REGIONS = new Set(['ES','MX','AR','CO','CL','PE','VE','EC','GT','CU','BO','DO','HN','PY','SV','NI','CR','PA','UY','PR','GQ']);
const SPANISH_TIMEZONES = ['Europe/Madrid','America/Mexico_City','America/Bogota','America/Argentina'];
function detect(locales, timeZone = '') {
  for (const raw of locales) {
    const tag = String(raw || '').trim().replace(/_/g, '-');
    if (!tag) continue;
    const [lang, region] = tag.split('-');
    const primary = (lang || '').toLowerCase();
    if (primary === 'es') return 'es';
    if (primary === 'en') return 'en';
    if (region && SPANISH_REGIONS.has(region.toUpperCase())) return 'es';
  }
  if (SPANISH_TIMEZONES.some((tz) => timeZone === tz || timeZone.startsWith(tz + '/'))) return 'es';
  return 'en';
}
check('language detect: es-MX -> es, en-US -> en, fr-FR -> en fallback',
  detect(['es-MX', 'en-US']) === 'es' && detect(['en-US']) === 'en' &&
  detect(['fr-FR', 'fr']) === 'en' && detect(['ca-ES']) === 'es' &&
  detect(['de-DE'], 'Europe/Madrid') === 'es' && detect([]) === 'en');

// --- live boot: first-admin, register refused, invite, username login ---
const PORT = 3473, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p69-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5709', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase69-test-secret-0123456789abcdef',
  THREAT_FEED_AUTO_REFRESH: 'false', EPSS_DISABLED: 'true',
  // Old flag set on purpose: it must NOT reopen registration.
  ALLOW_PUBLIC_SIGNUP: 'true' };
delete env.ADMIN_EMAIL; delete env.ADMIN_PASSWORD; delete env.ALLOWED_USER_EMAILS;
delete env.GEMINI_API_KEY; delete env.SMTP_HOST;
const child = spawn('node', ['dist/server.cjs'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; child.stdout.on('data', (d) => { log += d; }); child.stderr.on('data', (d) => { log += d; });
const req = async (method, p, token, body) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch { /* */ }
  return { status: r.status, json, text };
};
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`${BASE}/api/ready`)).ok; } catch { /* boot */ }
    if (!ready) await sleep(500);
  }
  check('console ready', ready, log.slice(-400));

  const st = await req('GET', '/api/auth/setup-status');
  check('fresh install: first-admin setup required',
    st.status === 200 && st.json.setupRequired === true, st.text.slice(0, 200));

  const regFresh = await req('POST', '/api/auth/register', null,
    { email: 'sneak@test.local', password: 'SneakyPass123!', name: 'Sneak' });
  check('register refused on fresh install (old signup flag set)',
    regFresh.status === 403 && regFresh.json.code === 'invite_only' &&
    /invite-only/i.test(regFresh.json.error), regFresh.text.slice(0, 200));

  const setup = await req('POST', '/api/auth/setup', null,
    { email: 'boss@test.local', password: 'ZebraAdmin123!', name: 'Boss', termsAccepted: true });
  check('first-admin GUI setup works', setup.status === 201 && !!setup.json.token,
    setup.text.slice(0, 200));
  const admin = setup.json?.token;

  const setupAgain = await req('POST', '/api/auth/setup', null,
    { email: 'second@test.local', password: 'WombatAdmin123!', termsAccepted: true });
  check('first-admin setup closed after creation', setupAgain.status === 409,
    String(setupAgain.status));

  const regAfter = await req('POST', '/api/auth/register', null,
    { email: 'walkin@test.local', password: 'WalkinPass123!' });
  check('register refused after setup too',
    regAfter.status === 403 && regAfter.json.code === 'invite_only');
  check('refused registration created no login',
    (await req('POST', '/api/auth/login', null,
      { identifier: 'walkin@test.local', password: 'WalkinPass123!' })).status === 401);

  const byUsername = await req('POST', '/api/auth/login', null,
    { identifier: 'boss', password: 'ZebraAdmin123!' });
  check('login by username works', byUsername.status === 200 && !!byUsername.json.token);
  const byEmail = await req('POST', '/api/auth/login', null,
    { identifier: 'BOSS@test.local', password: 'ZebraAdmin123!' });
  check('login by email (case-insensitive) works', byEmail.status === 200);

  const invite = await req('POST', '/api/client/invites', admin,
    { email: 'invited@test.local', name: 'Invited', role: 'operator' });
  check('admin creates invite', invite.status === 201 && !!invite.json.inviteToken,
    invite.text.slice(0, 200));
  const accept = await req('POST', '/api/client/invites/accept', null,
    { token: invite.json.inviteToken, password: 'InvitedPass123!', name: 'Invited' });
  check('invite acceptance creates the login',
    accept.status === 201 && accept.json.user?.email === 'invited@test.local',
    accept.text.slice(0, 200));
  check('invited user can sign in by username',
    (await req('POST', '/api/auth/login', null,
      { identifier: 'invited', password: 'InvitedPass123!' })).status === 200);
  check('invite token single-use',
    (await req('POST', '/api/client/invites/accept', null,
      { token: invite.json.inviteToken, password: 'InvitedPass123!' })).status === 404);

  const home = await fetch(BASE + '/');
  const homeText = await home.text();
  check('served shell carries new name + cache-bust',
    homeText.includes('Cyverax Horus Shield') && homeText.includes('v=0.69.0-bc') &&
    !homeText.includes('Eye of Horus'));
} finally {
  child.kill('SIGTERM');
  await sleep(500);
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase69: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

#!/usr/bin/env node
// Phase 63 (functional only): MFA QR image first (inline SVG, manual
// key hidden backup, re-enroll rotates the secret), Dashboard title
// vs SOC distinct, compact login, version/cache-bust so upgrades
// show immediately, every-button inventory (no dead handlers), SIEM
// ingest -> search honest-live. No CI/audits (Gustavo skip).
// Run: npm run build && node scripts/phase63-qr-login-title-every-button-siem-e2e.mjs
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
const acct = read('components/views/MyAccountView.tsx');
check('MFA QR inline SVG first, no canvas/data-URL, no third-party QR',
  acct.includes('QRCode.create(') && acct.includes('<svg role="img"') &&
  acct.includes('Scan this QR code with your authenticator app') &&
  !acct.includes('toDataURL') && !/api\.qr|qrserver|chart\.googleapis/.test(acct));
check('manual key hidden behind details backup, rotate button present',
  acct.includes("Can't scan? Show the manual key") &&
  acct.indexOf('<details') < acct.indexOf('mfaSecret.secret.replace') &&
  acct.includes('Generate a new QR code (old one stops working)'));
const dash = read('components/views/DashboardView.tsx');
const ui = read('components/UI.tsx');
check('Dashboard title Dashboard, SOC distinct, no SOC Overview anywhere in views',
  dash.includes("t('Dashboard')") && ui.includes("['SOC',") &&
  !fs.readdirSync(path.join(root, 'components/views'))
    .filter((f) => f.endsWith('.tsx'))
    .some((f) => read(`components/views/${f}`).includes('SOC Overview')));
const login = read('components/LoginView.tsx');
check('login compact: max-w 360, viewport margins, smaller logo',
  login.includes('max-w-[360px]') && login.includes('w-[calc(100vw-2rem)]') &&
  login.includes('<HorusLogo size={52} />'));
check('cache-bust: shell no-cache, hashed assets immutable, SW update+reload',
  read('server.ts').includes("res.setHeader('Cache-Control', 'no-cache')") &&
  read('server.ts').includes('immutable') &&
  read('index.tsx').includes("updateViaCache: 'none'") &&
  read('index.tsx').includes('controllerchange') &&
  read('public/sw.js').includes('0.63.0'));
check('version 0.63.0 everywhere current',
  JSON.parse(read('package.json')).version === '0.63.0' &&
  JSON.parse(read('mobile/package.json')).version === '0.63.0' &&
  read('index.html').includes('v=0.63.0-bc') &&
  read('App.tsx').includes('version="0.63.0"'));
// Every-button inventory: no empty/no-op click handlers in the console.
const viewFiles = [
  ...fs.readdirSync(path.join(root, 'components/views')).filter((f) => f.endsWith('.tsx'))
    .map((f) => `components/views/${f}`),
  ...fs.readdirSync(path.join(root, 'components')).filter((f) => f.endsWith('.tsx'))
    .map((f) => `components/${f}`),
];
let buttons = 0; const dead = [];
for (const f of viewFiles) {
  const src = read(f);
  buttons += (src.match(/onClick=/g) || []).length;
  if (/onClick=\{\(\) => \{\}\}|onClick=\{\(\) => undefined\}/.test(src)) dead.push(f);
}
check(`every-button inventory: ${buttons} click handlers, none dead/no-op`,
  buttons > 300 && dead.length === 0, dead.join(','));
const siem = read('components/views/HorusSiemView.tsx');
check('SIEM honest-live states kept',
  siem.includes('Promise.allSettled') && siem.includes('UNREACHABLE') &&
  siem.includes('STALE') && !siem.includes('.catch(() => [])'));

// --- live ---
const PORT = 3467, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p63-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5703', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!',
  REQUIRE_ADMIN_2FA: 'false', JWT_SECRET: 'phase63-test-secret-0123456789abcdef' };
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
  return { status: r.status, json, text, headers: r.headers };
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
  const homeRes = await fetch(BASE + '/');
  const home = await homeRes.text();
  check('shell served no-cache with 0.63.0 icon bust',
    (homeRes.headers.get('cache-control') || '').includes('no-cache') &&
    home.includes('v=0.63.0-bc'), homeRes.headers.get('cache-control') || '');
  const asset = home.match(/assets\/[^"]+\.js/)?.[0];
  check('index references JS bundle', !!asset);
  if (asset) {
    const bundleRes = await fetch(`${BASE}/${asset}`);
    const bundle = await bundleRes.text();
    check('hashed bundle immutable-cached',
      (bundleRes.headers.get('cache-control') || '').includes('immutable'));
    check('served bundle: Dashboard, QR scan text, manual-key backup, no SOC Overview',
      bundle.includes('Scan this QR code') &&
      bundle.includes("Can't scan? Show the manual key") &&
      bundle.includes('Generate a new QR code') &&
      !bundle.includes('SOC Overview'));
  }
  const sw = await (await fetch(BASE + '/sw.js')).text();
  check('service worker is the 0.63.0 cache', sw.includes('0.63.0'));

  const loginRes = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  const admin = loginRes.json?.token;
  check('admin login', !!admin, loginRes.text.slice(0, 200));

  // MFA rotation: enroll, re-enroll -> new secret, old code dead.
  const e1 = await req('POST', '/api/auth/mfa/enroll', admin, { password: 'AdminPass123!' });
  const e2 = await req('POST', '/api/auth/mfa/enroll', admin, { password: 'AdminPass123!' });
  check('re-enroll rotates secret (exposed QR/key stops working)',
    e1.status === 200 && e2.status === 200 &&
    !!e1.json.secret && !!e2.json.secret && e1.json.secret !== e2.json.secret &&
    String(e2.json.otpauthUrl).startsWith('otpauth://'));
  const oldConfirm = await req('POST', '/api/auth/mfa/confirm', admin,
    { code: totp(e1.json.secret) });
  check('old (rotated-away) secret code rejected', oldConfirm.status === 401);
  const confirm = await req('POST', '/api/auth/mfa/confirm', admin,
    { code: totp(e2.json.secret) });
  check('new QR secret confirms, 10 recovery codes once',
    confirm.status === 200 && (confirm.json.recoveryCodes || []).length === 10,
    confirm.text.slice(0, 200));
  const admin2 = confirm.json.token || admin;
  const noCode = await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' });
  check('login without MFA code refused (no loop, code asked)',
    noCode.status === 401 && noCode.json.mfaRequired === true);

  // SIEM: ingest a real event, find it via search; honest empty too.
  const marker = 'phase63-siem-' + Date.now();
  const ingest = await req('POST', '/api/ingest/events', admin2, { events: [{
    rule: 'Phase63 SIEM probe', message: marker, level: 8,
    host: { name: 'p63-host' }, user: { name: 'p63-user' },
    timestamp: new Date().toISOString(),
  }] });
  check('SIEM ingest accepted', [200, 201, 202].includes(ingest.status),
    ingest.text.slice(0, 200));
  await sleep(800);
  const found = await req('GET', `/api/security-events?search=${marker}`, admin2);
  const rows = Array.isArray(found.json) ? found.json : (found.json?.events || []);
  check('SIEM search finds ingested event', rows.length >= 1,
    found.text.slice(0, 200));
  const empty = await req('GET', '/api/security-events?search=no-such-marker-p63', admin2);
  const emptyRows = Array.isArray(empty.json) ? empty.json : (empty.json?.events || []);
  check('SIEM honest empty for unknown marker', empty.status === 200 && emptyRows.length === 0);

  // SOC case button path still works end to end.
  const created = await req('POST', '/api/cases', admin2,
    { title: 'Phase63 SOC case', priority: 'CRITICAL', owner: 'Gustavo', description: 'button check' });
  check('SOC case create', created.status === 201, created.text.slice(0, 200));
} finally {
  child.kill('SIGTERM');
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase63: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

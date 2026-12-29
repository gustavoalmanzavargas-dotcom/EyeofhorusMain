#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 22 E2E: blocklist-feed auth-failure limit persists across
// console restarts (p22.lockout.feed-authfail); a valid feed token is
// unaffected by the failure bucket. Run: npm run build &&
// node scripts/phase22-persisted-feed-authfail-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';

const APP_PORT = 3442;
const BASE = `http://127.0.0.1:${APP_PORT}`;
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p22-'));
const dbFile = path.join(tmp, 'feed.db');
function bootApp() {
  const env = {
    ...process.env, NODE_ENV: 'production', PORT: String(APP_PORT),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile,
    JWT_SECRET: 'phase22-e2e-jwt-secret-0123456789abcdef',
    ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    BLOCKLIST_FEED_AUTH_FAILURE_LIMIT_PER_MIN: '3',
    BLOCKLIST_FEED_IP_RATE_LIMIT_PER_MIN: '1000',
    BLOCKLIST_FEED_RATE_LIMIT_PER_MIN: '1000',
  };
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
  return { srv, log: () => log };
}
async function waitReady() {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
async function stop(app) {
  app.srv.kill('SIGTERM');
  await new Promise((r) => app.srv.on('exit', r));
  await new Promise((r) => setTimeout(r, 300));
}
const req = async (method, p, { token, feedToken, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(feedToken ? { Authorization: `Bearer ${feedToken}` } : {}),
  }, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
};
const badFeed = () => req('GET', '/api/perimeter/blocklist/feed/plain',
  { feedToken: 'eoh_feed_guessguessguess' });

let app = bootApp();
try {
  check('app boots', await waitReady(), app.log().slice(-400));
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@example.com', password: 'AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token, login.text);
  const created = await req('POST', '/api/perimeter/blocklist/feeds',
    { token: login.json.token, body: { name: 'p22', format: 'plain' } });
  check('create feed token', created.status === 201 && !!created.json.token, created.text);
  const feedToken = created.json.token;
  const good = () => req('GET', '/api/perimeter/blocklist/feed/plain', { feedToken });
  check('valid token serves feed', (await good()).status === 200);

  const codes = [];
  for (let i = 0; i < 3; i++) codes.push((await badFeed()).status);
  check('3 bad tokens 401', codes.every((c) => c === 401), codes.join(','));
  const limited = await badFeed();
  check('4th bad token 429 + Retry-After',
    limited.status === 429 && Number(limited.headers.get('retry-after')) >= 1,
    String(limited.status));
  check('valid token unaffected by failure bucket', (await good()).status === 200);

  await stop(app);
  app = bootApp();
  check('app reboots', await waitReady(), app.log().slice(-400));
  const after = await badFeed();
  check('auth-failure limit survives restart 429', after.status === 429,
    String(after.status));
  check('valid token still serves after restart', (await good()).status === 200);
} finally { await stop(app).catch(() => {}); }

const dbBytes = fs.readFileSync(dbFile);
check('persisted bucket store present in DB',
  dbBytes.includes(Buffer.from('p22.lockout.feed-authfail')));
check('guessed token not in DB bytes',
  !dbBytes.includes(Buffer.from('eoh_feed_guessguessguess')));

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

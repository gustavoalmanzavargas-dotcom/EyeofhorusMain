// First-run admin setup E2E (Phase 9A). Boots the built server on
// throwaway SQLite DBs and proves: fresh DB with no admin shows setup
// required, weak passwords are refused, a concurrent race creates
// exactly one admin, setup is refused forever after (including across
// a restart), the created admin can sign in, an installer-seeded admin
// means no setup screen, the operator allowlist still applies, and
// attempts are rate-limited. Localhost only.
// Run: npm run build && node scripts/first-run-setup-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

let portSeq = 3460;
async function boot(extraEnv = {}, dbFile = null) {
  const PORT = portSeq++;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-setup-'));
  const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5600 + PORT % 100),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile || path.join(tmp, 'test.db'),
    JWT_SECRET: 'setup-e2e-secret-at-least-32-characters-long',
    ...extraEnv };
  delete env.ADMIN_EMAIL; delete env.ADMIN_PASSWORD; delete env.ALLOWED_USER_EMAILS;
  Object.assign(env, extraEnv);
  const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
  const BASE = `http://127.0.0.1:${PORT}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500));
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
  return { srv, req, BASE, dbFile: env.DB_FILENAME, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); }); };

// --- A: fresh DB, no admin -> setup -> login; refused after; restart ---
{
  const { srv, req, dbFile } = await boot();
  const st = await req('GET', '/api/auth/setup-status');
  check('fresh: setup required', st.status === 200 && st.json.setupRequired === true, JSON.stringify(st.json));
  check('fresh: password min length 12', st.json.passwordMinLength === 12, JSON.stringify(st.json));
  const unauth = await req('GET', '/api/agents');
  check('fresh: API still closed unauthenticated', unauth.status === 401, String(unauth.status));
  const reg = await req('POST', '/api/auth/register', { body: { email: 'sneak@test.local', password: 'SneakyPass123!' } });
  check('fresh: public register still disabled', reg.status === 403, String(reg.status));

  check('setup-status: terms version reported', st.json.termsVersion === '2026-12-28', JSON.stringify(st.json));
  const noTerms = await req('POST', '/api/auth/setup', { body: { email: 'boss@test.local', password: 'StrongPass123!' } });
  check('setup: refused 400 without Terms acceptance', noTerms.status === 400 && /Terms & Conditions/.test(noTerms.json.error || ''), JSON.stringify(noTerms.json));
  const badEmail = await req('POST', '/api/auth/setup', { body: { email: 'not-an-email', password: 'StrongPass123!', termsAccepted: true } });
  check('setup: invalid email 400', badEmail.status === 400, String(badEmail.status));
  const short = await req('POST', '/api/auth/setup', { body: { email: 'boss@test.local', password: 'Ab1!xyz', termsAccepted: true } });
  check('setup: short password 400', short.status === 400 && /at least 12/.test(short.json.error || ''), JSON.stringify(short.json));
  const twoClass = await req('POST', '/api/auth/setup', { body: { email: 'boss@test.local', password: 'alllowercase12', termsAccepted: true } });
  check('setup: two-class password 400', twoClass.status === 400 && /three of/.test(twoClass.json.error || ''), JSON.stringify(twoClass.json));
  const containsName = await req('POST', '/api/auth/setup', { body: { email: 'boss@test.local', password: 'BossPass123!x', termsAccepted: true } });
  check('setup: password containing email name 400', containsName.status === 400 && /email name/.test(containsName.json.error || ''), JSON.stringify(containsName.json));
  const st2 = await req('GET', '/api/auth/setup-status');
  check('setup: still open after refused attempts', st2.json.setupRequired === true);

  // Concurrent race: exactly one admin may be created.
  const [r1, r2] = await Promise.all([
    req('POST', '/api/auth/setup', { body: { email: 'alpha@test.local', password: 'ZebraAdmin123!', name: 'Alpha Admin', termsAccepted: true } }),
    req('POST', '/api/auth/setup', { body: { email: 'beta@test.local', password: 'YetiAdmin123!', termsAccepted: true } }),
  ]);
  const winners = [r1, r2].filter(r => r.status === 201);
  const losers = [r1, r2].filter(r => r.status === 409);
  check('race: exactly one setup wins', winners.length === 1 && losers.length === 1,
    `${r1.status}/${r2.status}`);
  const winner = winners[0].json;
  const winnerEmail = winner.user.email;
  const winnerPassword = winnerEmail === 'alpha@test.local' ? 'ZebraAdmin123!' : 'YetiAdmin123!';
  check('setup: winner is admin with token', winner.user.role === 'admin' && !!winner.token);
  const me = await req('GET', '/api/auth/me', { token: winner.token });
  check('setup: token works, role admin', me.status === 200 && me.json.user.role === 'admin', JSON.stringify(me.json));

  const st3 = await req('GET', '/api/auth/setup-status');
  check('after: setup no longer required', st3.json.setupRequired === false);
  const again = await req('POST', '/api/auth/setup', { body: { email: 'third@test.local', password: 'XrayAdmin123!', termsAccepted: true } });
  check('after: setup refused 409', again.status === 409 && again.json.setupRequired === false, String(again.status));
  const loserLogin = await req('POST', '/api/auth/login', { body: {
    email: winnerEmail === 'alpha@test.local' ? 'beta@test.local' : 'alpha@test.local',
    password: winnerEmail === 'alpha@test.local' ? 'YetiAdmin123!' : 'ZebraAdmin123!' } });
  check('race: loser account was not created', loserLogin.status === 401, String(loserLogin.status));
  const login = await req('POST', '/api/auth/login', { body: { email: winnerEmail, password: winnerPassword } });
  check('after: created admin can sign in', login.status === 200 && login.json.user.role === 'admin', String(login.status));

  const audit = await req('GET', '/api/audit-log', { token: winner.token });
  const entries = Array.isArray(audit.json) ? audit.json : (audit.json?.entries || audit.json?.auditLog || []);
  check('audit: create-admin logged with actor',
    entries.some(e => e.action === 'auth.setup.create-admin' && e.actor === winnerEmail),
    JSON.stringify(entries.slice(0, 3)));
  check('audit: refused setup logged',
    entries.some(e => e.action === 'auth.setup.refused'),
    JSON.stringify(entries.slice(0, 3)));
  await stop(srv);

  // Restart on the same DB: setup stays closed, login still works.
  const again2 = await boot({}, dbFile);
  const st4 = await again2.req('GET', '/api/auth/setup-status');
  check('restart: setup stays closed', st4.json.setupRequired === false);
  const setupAfterRestart = await again2.req('POST', '/api/auth/setup',
    { body: { email: 'fourth@test.local', password: 'WombatAdmin123!' } });
  check('restart: setup refused 409', setupAfterRestart.status === 409, String(setupAfterRestart.status));
  const login2 = await again2.req('POST', '/api/auth/login', { body: { email: winnerEmail, password: winnerPassword } });
  check('restart: admin sign-in still works', login2.status === 200, String(login2.status));
  await stop(again2.srv);
}

// --- B: installer-seeded admin -> no setup screen, flow unaffected ---
{
  const { srv, req } = await boot({ ADMIN_EMAIL: 'seeded@test.local', ADMIN_PASSWORD: 'SeededAdmin123!' });
  const st = await req('GET', '/api/auth/setup-status');
  check('seeded: setup not required', st.json.setupRequired === false, JSON.stringify(st.json));
  const setup = await req('POST', '/api/auth/setup', { body: { email: 'other@test.local', password: 'VioletAdmin123!', termsAccepted: true } });
  check('seeded: setup refused 409', setup.status === 409, String(setup.status));
  const login = await req('POST', '/api/auth/login', { body: { email: 'seeded@test.local', password: 'SeededAdmin123!' } });
  check('seeded: seeded admin sign-in works', login.status === 200 && login.json.user.role === 'admin', String(login.status));
  await stop(srv);
}

// --- C: operator allowlist still applies to setup ---
{
  const { srv, req } = await boot({ ALLOWED_USER_EMAILS: 'allowed@test.local' });
  const st = await req('GET', '/api/auth/setup-status');
  check('allowlist: setup required on fresh DB', st.json.setupRequired === true);
  const refused = await req('POST', '/api/auth/setup', { body: { email: 'outsider@test.local', password: 'UmbraAdmin123!', termsAccepted: true } });
  check('allowlist: non-allowlisted setup 403', refused.status === 403, String(refused.status));
  const ok = await req('POST', '/api/auth/setup', { body: { email: 'allowed@test.local', password: 'TangoAdmin123!', termsAccepted: true } });
  check('allowlist: allowlisted setup 201', ok.status === 201, String(ok.status));
  const login = await req('POST', '/api/auth/login', { body: { email: 'allowed@test.local', password: 'TangoAdmin123!' } });
  check('allowlist: created admin can sign in', login.status === 200, String(login.status));
  await stop(srv);
}

// --- D: rate limiting ---
{
  const { srv, req } = await boot();
  let last = null;
  for (let i = 0; i < 11; i++) {
    last = await req('POST', '/api/auth/setup', { body: { email: 'hammer@test.local', password: 'weak', termsAccepted: true } });
  }
  check('rate limit: 11th attempt in window 429', last.status === 429, String(last.status));
  const st = await req('GET', '/api/auth/setup-status');
  check('rate limit: no admin created by hammering', st.json.setupRequired === true);
  await stop(srv);
}

console.log(`\nfirst-run-setup E2E: ${pass}/${pass + fail} passed`);
process.exit(fail ? 1 : 0);

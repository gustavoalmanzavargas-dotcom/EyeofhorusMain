// Phase 14 E2E: 15-device unlicensed hard cap, signed-license raising,
// code-protection bundle integrity, and rate limiting / brute-force
// lockouts. Boots the built server on throwaway SQLite DBs, localhost
// only. Run: npm run build && node scripts/phase14-license-protection-ratelimit-e2e.mjs
import { spawn, execFileSync } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import crypto from 'crypto';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

let portSeq = 3470;
async function boot(extraEnv = {}, { cwd = process.cwd(), serverFile = 'dist/server.cjs', dbFile = null } = {}) {
  const PORT = portSeq++;
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p14-'));
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
    SYSLOG_PORT: String(5700 + PORT % 100),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: dbFile || path.join(tmp, 'test.db'),
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!',
    JWT_SECRET: 'phase14-test-jwt-secret-0123456789abcdef',
    AGENT_ENROLLMENT_KEY: 'phase14-enroll-key',
    NODE_PATH: path.join(process.cwd(), 'node_modules'),
    ...extraEnv };
  const srv = spawn('node', [serverFile], { env, cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
  const BASE = `http://127.0.0.1:${PORT}`;
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500));
  }
  const req = async (method, p, { token, key, body } = {}) => {
    const r = await fetch(BASE + p, { method, headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(key ? { 'x-agent-key': key } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined });
    const text = await r.text(); let json = null;
    try { json = JSON.parse(text); } catch {}
    return { status: r.status, json, text, headers: r.headers };
  };
  return { srv, req, BASE, dbFile: env.DB_FILENAME, log: () => log };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); }); };
const enroll = (req, n) => req('POST', '/api/agents/enroll', {
  key: 'phase14-enroll-key',
  body: { name: `cap-host-${n}`, machineId: `cap-machine-${n}`, key: 'phase14-enroll-key' } });

// --- A: unlicensed hard cap 15, 16th refused, existing keep working ---
{
  const { srv, req } = await boot();
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const admin = login.json.token;
  check('cap: admin login', login.status === 200 && !!admin);

  let st = await req('GET', '/api/master/license-status', { token: admin });
  check('cap: unlicensed status, limit 15, count 0',
    st.json.licenseStatus === 'unconfigured' && st.json.licensed === false &&
    st.json.devices.limit === 15 && st.json.devices.enrolled === 0,
    JSON.stringify(st.json).slice(0, 300));

  const enrolled = [];
  for (let i = 1; i <= 15; i++) {
    const r = await enroll(req, i);
    if (r.status === 201) enrolled.push(r.json);
  }
  check('cap: first 15 enrollments succeed', enrolled.length === 15, String(enrolled.length));

  const sixteenth = await enroll(req, 16);
  check('cap: 16th enrollment refused 403 with clear message',
    sixteenth.status === 403 && /limited to 15/.test(sixteenth.json.error || '') &&
    /existing devices keep working/i.test(sixteenth.json.error || ''),
    `${sixteenth.status} ${JSON.stringify(sixteenth.json).slice(0, 300)}`);
  check('cap: refusal carries usage 15/15',
    sixteenth.json.usage?.devices?.enrolled === 15 &&
    sixteenth.json.usage?.devices?.limit === 15);

  const hb = await req('POST', `/api/agents/${enrolled[0].agentId}/heartbeat`,
    { key: enrolled[0].agentKey, body: {} });
  check('cap: existing device heartbeat still works at cap', hb.status === 200, String(hb.status));
  const reenroll = await req('POST', '/api/agents/enroll', {
    key: enrolled[0].agentKey,
    body: { name: 'cap-host-1', machineId: 'cap-machine-1', key: enrolled[0].agentKey } });
  check('cap: existing device re-enroll still works at cap',
    reenroll.status === 201, `${reenroll.status} ${reenroll.text.slice(0, 200)}`);

  // Admin pre-registration cannot stockpile past the cap.
  const pre = await req('POST', '/api/agents', { token: admin, body: { name: 'stockpile-1' } });
  check('cap: admin pre-register refused at cap', pre.status === 403, String(pre.status));

  // MDM devices count toward the same cap.
  const tok = await req('POST', '/api/mdm/enrollment-tokens',
    { token: admin, body: { maxUses: 5 } });
  const mdm = await req('POST', '/api/mdm/device/enroll',
    { body: { code: tok.json.enrollmentCode, name: 'phone-1', platform: 'ios' } });
  check('cap: MDM enrollment refused at cap (same device pool)',
    mdm.status === 403 && /15/.test(mdm.json.error || ''),
    `${mdm.status} ${mdm.text.slice(0, 200)}`);

  // Editable suite assignment must NOT raise the cap.
  const suite = await req('PUT', '/api/suites/license',
    { token: admin, body: { suiteId: 'enterprise', tenantName: 'Cap Test' } });
  check('cap: suite assignment accepted as billing record', suite.status === 200, String(suite.status));
  const afterSuite = await enroll(req, 17);
  check('cap: suite assignment does NOT raise cap (signed license only)',
    afterSuite.status === 403, String(afterSuite.status));
  st = await req('GET', '/api/master/license-status', { token: admin });
  check('cap: status shows 15/15 atLimit, still unlicensed',
    st.json.devices.enrolled === 15 && st.json.devices.atLimit === true &&
    st.json.licensed === false, JSON.stringify(st.json.devices));

  // Signed license raises the limit.
  const lic = await req('POST', '/api/master/licenses', { token: admin, body: {
    instanceId: 'default', clientName: 'Cap Test', suiteId: 'enterprise',
    deviceLimit: 20, overagePolicy: 'refuse' } });
  check('license: signed license issued (limit 20)',
    lic.status === 201 && /^eoh_lic_/.test(lic.json.license.token || ''),
    `${lic.status} ${lic.text.slice(0, 200)}`);
  const val = await req('POST', '/api/master/licenses/validate',
    { token: admin, body: { token: lic.json.license.token } });
  check('license: token validates, usage limit 20',
    val.json.valid === true && val.json.usage.devices.limit === 20,
    JSON.stringify(val.json).slice(0, 300));
  const forged = await req('POST', '/api/master/licenses/validate', { token: admin,
    body: { token: lic.json.license.token.slice(0, -4) + 'AAAA' } });
  check('license: forged token rejected', forged.json.valid === false);
  const sixteenth2 = await enroll(req, 16);
  check('license: 16th enrollment succeeds under signed license',
    sixteenth2.status === 201, `${sixteenth2.status} ${sixteenth2.text.slice(0, 200)}`);
  st = await req('GET', '/api/master/license-status', { token: admin });
  check('license: status licensed 16/20',
    st.json.licensed === true && st.json.devices.enrolled === 16 &&
    st.json.devices.limit === 20, JSON.stringify(st.json.devices));

  // Revoke -> back to 15 cap; existing (16) keep working, new refused.
  const rev = await req('POST', `/api/master/licenses/${lic.json.license.id}/revoke`,
    { token: admin, body: { reason: 'phase14 test' } });
  check('license: revoke ok, note states 15 cap fallback',
    rev.status === 200 && /15-device/.test(rev.json.note || ''), rev.text.slice(0, 200));
  const afterRevoke = await enroll(req, 18);
  check('license: after revoke new enrollment refused at 15 cap',
    afterRevoke.status === 403 && /15/.test(afterRevoke.json.error || ''),
    String(afterRevoke.status));
  const hb2 = await req('POST', `/api/agents/${enrolled[0].agentId}/heartbeat`,
    { key: enrolled[0].agentKey, body: {} });
  check('license: existing devices keep working after revoke', hb2.status === 200);
  await stop(srv);
}

// --- B: rate limiting + brute-force lockouts + audit ---
{
  const { srv, req } = await boot({ RATE_LIMIT_TOKEN_MAX: '40' });
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const admin = login.json.token;

  // Per-credential API bucket: 40 authed requests OK-ish, then 429.
  let saw429 = false, retryAfter = '';
  for (let i = 0; i < 60 && !saw429; i++) {
    const r = await req('GET', '/api/master/license-status', { token: admin });
    if (r.status === 429) { saw429 = true; retryAfter = r.headers.get('retry-after') || ''; }
  }
  check('ratelimit: per-token API bucket -> 429 + Retry-After', saw429 && !!retryAfter);

  // Login pair lockout: 5 failures for one email, 6th locked out.
  let statuses = [];
  for (let i = 0; i < 6; i++) {
    const r = await req('POST', '/api/auth/login',
      { body: { email: 'victim@test.local', password: 'WrongPass123!' } });
    statuses.push(r.status);
    if (i === 5) check('ratelimit: login lockout 429 + Retry-After',
      r.status === 429 && !!r.headers.get('retry-after'), JSON.stringify(statuses));
  }
  check('ratelimit: first 5 login failures are 401',
    statuses.slice(0, 5).every(s => s === 401), JSON.stringify(statuses));

  // Enrollment credential guessing lockout: 20 failures, then even a
  // correct key is 429 from this IP until the window resets.
  let lastBad = 0;
  for (let i = 0; i < 20; i++) {
    const r = await req('POST', '/api/agents/enroll', {
      key: 'wrong-key', body: { name: `guess-${i}`, machineId: `guess-${i}`, key: 'wrong-key' } });
    lastBad = r.status;
  }
  check('ratelimit: bad enrollment keys are 401', lastBad === 401, String(lastBad));
  const locked = await enroll(req, 99);
  check('ratelimit: enrollment lockout 429 after failure burst',
    locked.status === 429 && !!locked.headers.get('retry-after'),
    `${locked.status} ${locked.text.slice(0, 200)}`);

  // Audit trail carries the lockouts (fresh token bucket via new login
  // is itself limited per-IP failures... admin login still allowed:
  // pair lockout is victim-scoped; IP failure bucket counts 401s from
  // login only, currently 5 < 10).
  const login2 = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  check('ratelimit: legitimate admin login still works', login2.status === 200,
    String(login2.status));
  // Token bucket is per credential fingerprint; new token = new bucket.
  const audit = await req('GET', '/api/audit-log', { token: login2.json.token });
  const entries = Array.isArray(audit.json) ? audit.json : [];
  check('ratelimit: audit log has rate-limited + login lockout entries',
    entries.some(e => e.action === 'security.rate-limited') &&
    entries.some(e => e.action === 'auth.login.locked-out'),
    JSON.stringify(entries.slice(0, 5)).slice(0, 400));
  await stop(srv);
}

// --- C: bundle protection (minify/watermark/manifest/tamper) ---
{
  const distFiles = fs.readdirSync('dist', { recursive: true }).map(String);
  check('protect: no source maps in dist', !distFiles.some(f => f.endsWith('.map')),
    distFiles.filter(f => f.endsWith('.map')).join(','));
  const serverSrc = fs.readFileSync('dist/server.cjs', 'utf8');
  check('protect: server bundle is minified (few long lines)',
    serverSrc.split('\n').length < 1000 && serverSrc.length / serverSrc.split('\n').length > 500, String(serverSrc.split('\n').length));

  const stage = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-stage-'));
  const appDir = path.join(stage, 'app');
  fs.mkdirSync(path.join(appDir, 'dist', 'assets'), { recursive: true });
  fs.mkdirSync(path.join(appDir, 'agent', 'packaging'), { recursive: true });
  fs.mkdirSync(path.join(appDir, 'agent', 'yara'), { recursive: true });
  fs.copyFileSync('dist/server.cjs', path.join(appDir, 'dist', 'server.cjs'));
  fs.copyFileSync('dist/index.html', path.join(appDir, 'dist', 'index.html'));
  for (const f of fs.readdirSync('dist/assets'))
    fs.copyFileSync(path.join('dist/assets', f), path.join(appDir, 'dist', 'assets', f));
  fs.copyFileSync('agent/eyeofhorus-agent.mjs', path.join(appDir, 'agent', 'eyeofhorus-agent.mjs'));
  fs.copyFileSync('agent/packaging/eyeofhorus-tray.sh', path.join(appDir, 'agent', 'packaging', 'eyeofhorus-tray.sh'));
  fs.copyFileSync('agent/packaging/build-linux-tarball.sh', path.join(appDir, 'agent', 'packaging', 'build-linux-tarball.sh'));
  execFileSync('node', ['scripts/protect-bundle.mjs', 'app', appDir],
    { env: { ...process.env, VERSION: '0.16.0' }, stdio: 'pipe' });

  const manifest = JSON.parse(fs.readFileSync(path.join(appDir, 'dist', 'integrity.json'), 'utf8'));
  const protectedServer = fs.readFileSync(path.join(appDir, 'dist', 'server.cjs'), 'utf8');
  const protectedAgent = fs.readFileSync(path.join(appDir, 'agent', 'eyeofhorus-agent.mjs'), 'utf8');
  check('protect: watermark banner in server + agent',
    protectedServer.includes(`Eyeofhorus ${manifest.watermark}`) &&
    protectedAgent.includes(`Eyeofhorus ${manifest.watermark}`), manifest.watermark);
  check('protect: agent minified (far fewer lines than source)',
    protectedAgent.split('\n').length < 500,
    String(protectedAgent.split('\n').length));
  check('protect: build scripts stripped from bundle, tray kept',
    !fs.existsSync(path.join(appDir, 'agent', 'packaging', 'build-linux-tarball.sh')) &&
    fs.existsSync(path.join(appDir, 'agent', 'packaging', 'eyeofhorus-tray.sh')));
  check('protect: LICENSE shipped in bundle', fs.existsSync(path.join(appDir, 'LICENSE')));
  const trailer = /\/\/eoh-integrity:([0-9a-f]{64}):/.exec(protectedServer);
  const manifestHash = crypto.createHash('sha256')
    .update(fs.readFileSync(path.join(appDir, 'dist', 'integrity.json'))).digest('hex');
  check('protect: trailer binds manifest digest', !!trailer && trailer[1] === manifestHash);

  // Boot the protected bundle: integrity verified.
  const good = await boot({}, { cwd: appDir, serverFile: path.join(appDir, 'dist', 'server.cjs') });
  const health = await good.req('GET', '/api/health');
  check('protect: protected bundle boots, integrity verified',
    health.json.integrity === 'verified' && health.json.watermark === manifest.watermark,
    JSON.stringify(health.json));
  const login = await good.req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const st = await good.req('GET', '/api/master/license-status', { token: login.json.token });
  check('protect: license-status reports verified integrity',
    st.json.integrity?.status === 'verified', JSON.stringify(st.json.integrity));
  await stop(good.srv);

  // Tamper with the bundled agent: next boot must report tampered and
  // treat the instance as unlicensed (cap message names integrity).
  fs.appendFileSync(path.join(appDir, 'agent', 'eyeofhorus-agent.mjs'), '\n// tampered\n');
  const bad = await boot({}, { cwd: appDir, serverFile: path.join(appDir, 'dist', 'server.cjs'),
    dbFile: good.dbFile });
  const health2 = await bad.req('GET', '/api/health');
  check('protect: tampered bundle detected at boot',
    health2.json.integrity === 'tampered', JSON.stringify(health2.json));
  const login2 = await bad.req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const st2 = await bad.req('GET', '/api/master/license-status', { token: login2.json.token });
  check('protect: tampered = unlicensed state, limit 15',
    st2.json.licenseStatus === 'tampered' && st2.json.licensed === false &&
    st2.json.devices.limit === 15, JSON.stringify(st2.json).slice(0, 300));
  await stop(bad.srv);
}

console.log(`\nPhase 14: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

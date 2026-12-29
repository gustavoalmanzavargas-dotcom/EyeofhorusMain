// Phase 48 E2E: 2-month free trial (Gustavo pitch offer, then paid).
// Master creates trial workspace+license (exactly 2 calendar months,
// UTC, day clamped), trial status visible master+client, enrollment
// within trial count, no re-trial, master-only capped audited
// extension, expiry stops service (enrollment/download/client login
// + console) with data preserved, conversion to paid in place.
// Boots the built server on a throwaway SQLite DB, localhost only.
// Run: npm run build && node scripts/phase48-trial-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');
const addMonths = (iso, m) => { const d = new Date(iso); const day = d.getUTCDate();
  const t = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + m, 1,
    d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds(), d.getUTCMilliseconds()));
  const last = new Date(Date.UTC(t.getUTCFullYear(), t.getUTCMonth() + 1, 0)).getUTCDate();
  t.setUTCDate(Math.min(day, last)); return t.toISOString(); };

// --- static guards ---
const lic = read('server/masterLicensing.ts');
check('static: trial terms (2 calendar months, +1 extension cap, no free tier)',
  lic.includes('TRIAL_MONTHS = 2') && lic.includes('TRIAL_MAX_EXTENSION_MONTHS = 1') &&
  lic.includes('addCalendarMonthsUtc') && lic.includes('UNLICENSED_DEVICE_LIMIT = 0'));
check('static: trial audit actions',
  ['trial_created', 'trial_expired', 'trial_extended', 'trial_converted']
    .every((a) => lic.includes(`action: '${a}'`)));
check('static: expiry stops agent reporting + re-enroll',
  read('server/agentChannel.ts').includes('trialExpiredSync') &&
  read('server.ts').includes('auth.login.trial-expired'));
check('static: UI trial banner (days remaining / ended / converted)',
  read('components/views/SuitesView.tsx').includes('Free trial') &&
  read('components/views/SuitesView.tsx').includes('daysRemaining'));

// --- booted console ---
const PORT = 3591;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p48-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5691', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase48-test-secret-0123456789abcdef',
  NODE_PATH: path.join(process.cwd(), 'node_modules') };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
const BASE = `http://127.0.0.1:${PORT}`;
for (let i = 0; i < 80; i++) {
  try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
  await new Promise(r => setTimeout(r, 500));
}
const req = async (method, p, { token, body, instance, key } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(key ? { 'x-agent-key': key } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};
try {
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'master@test.local', password: 'AdminPass123!' } });
  const master = login.json?.token;
  check('boot: master login', login.status === 200 && !!master, log.slice(-300));

  // Master creates trial workspace + license in one step.
  const tr = await req('POST', '/api/master/trials', { token: master,
    body: { clientName: 'Trial Co LLC', deviceLimit: 2 } });
  const trialId = tr.json?.license?.id;
  check('trial: master creates workspace+license', tr.status === 201 &&
    tr.json?.workspaceCreated === true && tr.json?.license?.kind === 'trial',
    `${tr.status} ${tr.text.slice(0, 200)}`);
  check('trial: exactly 2 calendar months',
    tr.json?.trial?.expiresAt === addMonths(tr.json?.trial?.startedAt, 2),
    `${tr.json?.trial?.startedAt} -> ${tr.json?.trial?.expiresAt}`);
  check('trial: status active, days remaining, $0',
    tr.json?.trial?.status === 'active' &&
    tr.json?.trial?.daysRemaining >= 58 && tr.json?.trial?.daysRemaining <= 62 &&
    tr.json?.usage?.licenseStatus === 'trial' &&
    tr.json?.usage?.monthly?.totalUsd === 0 &&
    /Free trial/.test(tr.json?.trial?.message || ''),
    JSON.stringify(tr.json?.trial));

  // Calendar clamping (backdated starts; also proves master backdate).
  const clamp1 = await req('POST', '/api/master/trials', { token: master,
    body: { clientName: 'Clamp Jan Co', deviceLimit: 1, startsAt: '2026-01-31T10:00:00.000Z' } });
  check('trial: Jan 31 + 2mo = Mar 31',
    clamp1.json?.trial?.expiresAt === '2026-03-31T10:00:00.000Z',
    clamp1.json?.trial?.expiresAt);
  const clamp2 = await req('POST', '/api/master/trials', { token: master,
    body: { clientName: 'Clamp Dec Co', deviceLimit: 1, startsAt: '2025-12-31T10:00:00.000Z' } });
  check('trial: Dec 31 + 2mo = Feb 28 (clamped)',
    clamp2.json?.trial?.expiresAt === '2026-02-28T10:00:00.000Z',
    clamp2.json?.trial?.expiresAt);
  const future = await req('POST', '/api/master/trials', { token: master,
    body: { clientName: 'Future Co', startsAt: new Date(Date.now() + 86400000).toISOString() } });
  check('trial: future start refused', future.status === 400, String(future.status));
  const dflt = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'default', deviceLimit: 5 } });
  check('trial: master workspace cannot trial', dflt.status === 400, String(dflt.status));

  // No re-trial.
  const again = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'trial-co-llc', deviceLimit: 99 } });
  check('trial: re-trial refused 409', again.status === 409, String(again.status));

  // Client admin sees trial status; cannot create/extend/convert.
  await req('POST', '/api/users', { token: master, body: {
    email: 'client@trial.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['trial-co-llc'] } });
  const clogin = await req('POST', '/api/auth/login',
    { body: { email: 'client@trial.test', password: 'ClientPass123!' } });
  const client = clogin.json?.token;
  check('trial: client login during trial', clogin.status === 200 && !!client);
  const cstatus = await req('GET', '/api/master/license-status', { token: client });
  check('trial: client sees trial status + expiry + days',
    cstatus.json?.licenseStatus === 'trial' &&
    cstatus.json?.trial?.status === 'active' &&
    cstatus.json?.trial?.daysRemaining > 0 && !!cstatus.json?.trial?.expiresAt,
    JSON.stringify(cstatus.json?.trial));
  const mstatus = await req('GET', '/api/master/clients/trial-co-llc/trial', { token: master });
  check('trial: master sees trial status',
    mstatus.json?.trial?.status === 'active' && mstatus.json?.trial?.deviceLimit === 2);
  for (const [name, p, body] of [
    ['create', '/api/master/trials', { clientName: 'Sneaky Trial Co' }],
    ['extend', `/api/master/trials/${trialId}/extend`, { months: 1, reason: 'please' }],
    ['convert', `/api/master/trials/${trialId}/convert`, {}]]) {
    const r = await req('POST', p, { token: client, body });
    check(`trial: client cannot ${name}`, r.status === 403, String(r.status));
  }

  // Enrollment within trial count (self-install), beyond refused.
  const dl = await req('POST', '/api/master/clients/trial-co-llc/agent-download',
    { token: client, body: {} });
  check('trial: client self-install download', dl.status === 201 && !!dl.json?.bindingToken,
    `${dl.status} ${dl.text.slice(0, 160)}`);
  const bind = dl.json?.bindingToken;
  const enroll = (n) => req('POST', '/api/agents/enroll',
    { body: { name: `trial-host-${n}`, machineId: `trial-machine-${n}`, key: bind } });
  const e1 = await enroll(1), e2 = await enroll(2), e3 = await enroll(3);
  check('trial: enrollment within trial count succeeds',
    e1.status === 201 && e2.status === 201, `${e1.status}/${e2.status}`);
  check('trial: enrollment beyond trial count refused (no overage)',
    e3.status === 403 && /Free-trial endpoint limit/.test(e3.json?.error || ''),
    `${e3.status} ${e3.text.slice(0, 200)}`);

  // Master extension: reason required, +1 month, then capped.
  const noReason = await req('POST', `/api/master/trials/${trialId}/extend`,
    { token: master, body: { months: 1 } });
  check('trial: extension requires audited reason', noReason.status === 400);
  const ext = await req('POST', `/api/master/trials/${trialId}/extend`,
    { token: master, body: { months: 1, reason: 'client evaluating, decision meeting booked' } });
  check('trial: master extension +1 calendar month',
    ext.status === 200 &&
    ext.json?.trial?.expiresAt === addMonths(tr.json.trial.expiresAt, 1),
    `${ext.status} ${ext.json?.trial?.expiresAt}`);
  const ext2 = await req('POST', `/api/master/trials/${trialId}/extend`,
    { token: master, body: { months: 1, reason: 'more please' } });
  check('trial: extension cap enforced (no indefinite trial)',
    ext2.status === 409, String(ext2.status));

  // Expired trial: service stops, data preserved.
  const past = new Date(Date.now() - 92 * 86400000).toISOString();
  const exp = await req('POST', '/api/master/trials', { token: master,
    body: { clientName: 'Expired Co', deviceLimit: 2, startsAt: past } });
  const expTrialId = exp.json?.license?.id;
  check('trial: backdated trial already expired',
    exp.status === 201 && exp.json?.trial?.status === 'expired' &&
    exp.json?.usage?.licenseStatus === 'trial_expired',
    `${exp.status} ${JSON.stringify(exp.json?.trial)}`);
  await req('POST', '/api/users', { token: master, body: {
    email: 'client@expired.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['expired-co'] } });
  const expLogin = await req('POST', '/api/auth/login',
    { body: { email: 'client@expired.test', password: 'ClientPass123!' } });
  check('expired: client login blocked with conversion message',
    expLogin.status === 403 && /Free trial ended/.test(expLogin.json?.error || '') &&
    /preserved/.test(expLogin.json?.error || ''),
    `${expLogin.status} ${expLogin.text.slice(0, 200)}`);
  const expDl = await req('POST', '/api/master/clients/expired-co/agent-download',
    { token: master, body: {} });
  check('expired: agent download minting blocked', expDl.status === 403, String(expDl.status));
  const expEnroll = await req('POST', '/api/agents/enroll', { token: master,
    instance: 'expired-co',
    body: { name: 'expired-host', machineId: 'expired-machine' } });
  check('expired: enrollment blocked with trial message',
    expEnroll.status === 403 && /Free trial ended/.test(expEnroll.json?.error || ''),
    `${expEnroll.status} ${expEnroll.text.slice(0, 200)}`);
  const masterStill = await req('GET', '/api/master/clients/expired-co/trial', { token: master });
  check('expired: master still sees workspace/trial (data preserved)',
    masterStill.status === 200 && masterStill.json?.trial?.status === 'expired');

  // Existing session: multi-workspace user blocked only in the
  // expired workspace; status read stays open with the message.
  await req('POST', '/api/users', { token: master, body: {
    email: 'multi@test.local', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['trial-co-llc', 'expired-co'] } });
  const mlogin = await req('POST', '/api/auth/login',
    { body: { email: 'multi@test.local', password: 'ClientPass123!' } });
  check('expired: multi-workspace login allowed (one workspace live)',
    mlogin.status === 200 && !!mlogin.json?.token);
  const blockedReq = await req('GET', '/api/agents',
    { token: mlogin.json?.token, instance: 'expired-co' });
  check('expired: console access blocked in expired workspace',
    blockedReq.status === 403 && /Free trial ended/.test(blockedReq.json?.error || ''),
    `${blockedReq.status} ${blockedReq.text.slice(0, 160)}`);
  const statusReq = await req('GET', '/api/master/license-status',
    { token: mlogin.json?.token, instance: 'expired-co' });
  check('expired: trial status read stays open (conversion message)',
    statusReq.status === 200 && statusReq.json?.trial?.status === 'expired',
    `${statusReq.status} ${JSON.stringify(statusReq.json?.trial)}`);
  const liveReq = await req('GET', '/api/agents',
    { token: mlogin.json?.token, instance: 'trial-co-llc' });
  check('expired: live workspace console still works', liveReq.status === 200);

  // Convert expired trial to paid: service resumes, same workspace.
  const conv = await req('POST', `/api/master/trials/${expTrialId}/convert`,
    { token: master, body: { suiteId: 'business' } });
  check('convert: expired trial converts to paid (limit preserved)',
    conv.status === 201 && conv.json?.license?.kind === 'paid' &&
    conv.json?.license?.deviceLimit === 2 &&
    conv.json?.trial?.status === 'converted' &&
    conv.json?.usage?.licenseStatus === 'active',
    `${conv.status} ${conv.text.slice(0, 200)}`);
  const expLogin2 = await req('POST', '/api/auth/login',
    { body: { email: 'client@expired.test', password: 'ClientPass123!' } });
  check('convert: client login works again', expLogin2.status === 200 && !!expLogin2.json?.token);
  const reTrial = await req('POST', '/api/master/trials', { token: master,
    body: { instanceId: 'expired-co', deviceLimit: 5 } });
  check('convert: no re-trial after conversion', reTrial.status === 409);
  const extConv = await req('POST', `/api/master/trials/${expTrialId}/extend`,
    { token: master, body: { months: 1, reason: 'x' } });
  check('convert: converted trial cannot extend', extConv.status === 409);

  // Convert active trial: endpoints preserved, heartbeat still works.
  const conv2 = await req('POST', `/api/master/trials/${trialId}/convert`,
    { token: master, body: { suiteId: 'business', deviceLimit: 5 } });
  check('convert: active trial converts, endpoints preserved',
    conv2.status === 201 && conv2.json?.usage?.devices?.enrolled === 2 &&
    conv2.json?.usage?.devices?.limit === 5 &&
    conv2.json?.usage?.monthly?.totalUsd > 0,
    `${conv2.status} ${JSON.stringify(conv2.json?.usage?.devices)}`);
  const hb = await req('POST', `/api/agents/${e1.json.agentId}/heartbeat`,
    { key: e1.json.agentKey, body: {} });
  check('convert: existing agent heartbeat works after conversion',
    hb.status === 200, String(hb.status));
  const agents = await req('GET', '/api/agents', { token: client });
  const names = (Array.isArray(agents.json) ? agents.json : agents.json?.agents || [])
    .map(a => a.name);
  check('convert: client still sees its endpoints',
    names.includes('trial-host-1') && names.length === 2, JSON.stringify(names));

  // Audit trail.
  const audit = await req('GET', '/api/master/audit', { token: master });
  const actions = (audit.json?.audit || []).map(a => a.action);
  check('audit: trial create/expire/extend/convert recorded',
    ['trial_created', 'trial_expired', 'trial_extended', 'trial_converted']
      .every(a => actions.includes(a)), JSON.stringify([...new Set(actions)]));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nphase48: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

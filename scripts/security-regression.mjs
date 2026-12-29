// Defensive regression tests (Workstream E). Boots the built server on a
// throwaway SQLite DB and exercises credential separation, tenant
// isolation, replay/state-machine guards, and abuse caps against
// localhost only. Run: npm run build && node scripts/security-regression.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import crypto from 'crypto';

const PORT = 3417, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-sec-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT), SYSLOG_PORT: '5514',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'test-secret-test-secret-test-secret',
  AGENT_ENROLLMENT_KEY: 'global-enroll-key-test' };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
let pass = 0, fail = 0;
const check = (name, cond, extra='') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
async function req(method, p, { token, key, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(key ? { 'x-agent-key': key } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
const totp = (secretB32) => { // RFC6238 SHA1, base32 secret
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = '';
  for (const c of secretB32.replace(/=+$/,'').toUpperCase()) bits += alpha.indexOf(c).toString(2).padStart(5,'0');
  const bytes = []; for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i,i+8),2));
  const counter = Math.floor(Date.now()/30000); const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', Buffer.from(bytes)).update(buf).digest();
  const o = h[h.length-1] & 0xf;
  return String(((h.readUInt32BE(o) & 0x7fffffff) % 1000000)).padStart(6,'0');
};
try {
  for (let i = 0; i < 60; i++) { try { const r = await fetch(BASE + '/'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500)); }
  const login = await req('POST', '/api/auth/login', { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token, JSON.stringify(login.json));
  const admin = login.json.token;
  check('CSP script-src self only', (login.headers.get('content-security-policy')||'').includes("script-src 'self'") &&
    !(login.headers.get('content-security-policy')||'').includes('unsafe-eval'));
  const map = await req('GET', '/assets/index.js.map', { token: admin });
  check('source map 404', map.status === 404, String(map.status));
  await req('POST', '/api/instances', { token: admin, body: { id: 'tenant-b', name: 'Tenant B' } });
  const op = await req('POST', '/api/users', { token: admin, body: {
    email: 'op@b.local', password: 'OperatorPass123!', role: 'operator', instanceIds: ['tenant-b'] } });
  check('create tenant-b operator', op.status === 201, JSON.stringify(op.json));
  const opLogin = await req('POST', '/api/auth/login', { body: { email: 'op@b.local', password: 'OperatorPass123!' } });
  const operator = opLogin.json.token;
  // Binding token for tenant-b
  const dl = await req('POST', '/api/master/clients/tenant-b/agent-download', { token: admin, body: {} });
  check('mint binding token', dl.status === 201 && !!dl.json.bindingToken, JSON.stringify(dl.json).slice(0,200));
  const binding = dl.json.bindingToken;
  // Enroll agent A (default, global key) and B (tenant-b, binding)
  const eA = await req('POST', '/api/agents/enroll', { key: 'global-enroll-key-test',
    body: { name: 'agent-a', machineId: 'machine-a', key: 'global-enroll-key-test' } });
  check('enroll A via global key', eA.status === 201 && !!eA.json.agentKey, JSON.stringify(eA.json).slice(0,200));
  const eB = await req('POST', '/api/agents/enroll', { body: { name: 'agent-b', machineId: 'machine-b', bindingToken: binding } });
  check('enroll B via binding into tenant-b', eB.status === 201 && eB.json.instanceId === 'tenant-b', JSON.stringify(eB.json).slice(0,200));
  const [idA, keyA, idB, keyB] = [eA.json.agentId, eA.json.agentKey, eB.json.agentId, eB.json.agentKey];
  // Credential separation on agent-self routes
  for (const [label, key] of [['binding', binding], ['global', 'global-enroll-key-test'], ['other-agent', keyB]]) {
    const hb = await req('POST', `/api/agents/${idA}/heartbeat`, { key, body: {} });
    check(`heartbeat rejects ${label} key`, hb.status === 401 || hb.status === 403, String(hb.status));
  }
  const hbOk = await req('POST', `/api/agents/${idA}/heartbeat`, { key: keyA, body: {} });
  check('heartbeat accepts own key', hbOk.status === 200, String(hbOk.status));
  const hbJwt = await req('POST', `/api/agents/${idA}/heartbeat`, { token: admin, body: {} });
  check('heartbeat rejects operator JWT', hbJwt.status === 401 || hbJwt.status === 403, String(hbJwt.status));
  // machineId hijack
  const hijack = await req('POST', '/api/agents/enroll', { key: 'global-enroll-key-test',
    body: { name: 'evil', machineId: 'machine-a', key: 'global-enroll-key-test' } });
  check('machineId hijack 409, no key leaked', hijack.status === 409 && !hijack.json.agentKey, JSON.stringify(hijack.json));
  const hijack2 = await req('POST', '/api/agents/enroll', { body: { name: 'evil2', machineId: 'machine-b', bindingToken: binding } });
  check('binding machineId hijack 409', hijack2.status === 409 && !hijack2.json.agentKey, String(hijack2.status));
  // Cross-tenant operator
  const crossInv = await req('GET', `/api/agents/${idA}/inventory`, { token: operator });
  check('cross-tenant inventory denied', crossInv.status === 404 || crossInv.status === 403, String(crossInv.status));
  const ownInv = await req('GET', `/api/agents/${idB}/inventory`, { token: operator });
  check('own-tenant inventory ok', ownInv.status === 200, String(ownInv.status));
  const crossCmd = await req('POST', `/api/agents/${idA}/commands`, { token: operator, body: { type: 'collect_inventory' } });
  check('cross-tenant command denied', crossCmd.status === 404 || crossCmd.status === 403, String(crossCmd.status));
  // Destructive actions need admin
  const un = await req('POST', `/api/agents/${idB}/uninstall`, { token: operator, body: {} });
  check('operator uninstall denied (admin)', un.status === 403, String(un.status));
  const ut = await req('POST', `/api/agents/${idB}/unlock-token`, { token: operator, body: {} });
  check('operator unlock-token denied (admin)', ut.status === 403, String(ut.status));
  const cfg = await req('GET', '/api/config', { token: operator });
  check('operator config denied (admin)', cfg.status === 403, String(cfg.status));
  // Command result identity + replay
  const cmd = await req('POST', `/api/agents/${idB}/commands`, { token: operator, body: { type: 'collect_inventory' } });
  const cmdId = cmd.json.command?.id || cmd.json.id;
  check('queue command', !!cmdId, JSON.stringify(cmd.json).slice(0,200));
  const resJwt = await req('POST', `/api/agents/${idB}/commands/${cmdId}/result`, { token: operator, body: { status: 'completed' } });
  check('command result rejects operator JWT', resJwt.status === 401 || resJwt.status === 403, String(resJwt.status));
  const resBind = await req('POST', `/api/agents/${idB}/commands/${cmdId}/result`, { key: binding, body: { status: 'completed' } });
  check('command result rejects binding', resBind.status === 401 || resBind.status === 403, String(resBind.status));
  const poll = await req('GET', `/api/agents/${idB}/commands`, { key: keyB });
  check('agent polls own commands', poll.status === 200, String(poll.status));
  const resOk = await req('POST', `/api/agents/${idB}/commands/${cmdId}/result`, { key: keyB, body: { status: 'completed', result: { ok: true } } });
  check('command result accepts own key', resOk.status === 200, String(resOk.status));
  const resReplay = await req('POST', `/api/agents/${idB}/commands/${cmdId}/result`, { key: keyB, body: { status: 'failed' } });
  check('command result replay 409', resReplay.status === 409, String(resReplay.status));
  // Mass assignment / prototype pollution
  const put = await req('PUT', `/api/agents/${idB}`, { token: operator,
    body: { name: 'agent-b2', instanceId: 'default', keyHash: 'x', role: 'admin' } });
  check('agent PUT mass-assignment blocked', put.status === 200 && put.json.instanceId === 'tenant-b', JSON.stringify(put.json).slice(0,200));
  const idEv = await req('POST', '/api/additions/identity/events', { token: operator,
    body: { user: '__proto__', type: 'login', instanceId: 'default' } });
  const idStatus = await req('GET', '/api/additions/identity/status', { token: admin, instance: 'default' });
  check('__proto__ identity ingest does not pollute / cross tenant',
    idEv.status === 201 && !(idStatus.json.events || []).some(e => e.user === '__proto__'),
    JSON.stringify(idStatus.json).slice(0,200));
  // Archive cross-tenant
  const arc = await req('POST', '/api/archive/messages', { token: operator,
    body: { raw: 'From: a@b.c\nTo: d@e.f\nSubject: tenant-b secret\n\nbody', instanceId: 'default' } });
  const arcId = arc.json.results?.[0]?.id;
  const arcCross = await req('GET', `/api/archive/messages/${arcId}`, { token: admin, instance: 'default' });
  check('archive cross-tenant read denied', arcCross.status === 404, String(arcCross.status));
  // Report cross-tenant
  const rep = await req('POST', '/api/additions/reports/generate', { token: operator, body: { instanceId: 'default' } });
  check('report generated in own tenant', rep.status === 201 && rep.json.report.instanceId === 'tenant-b', JSON.stringify(rep.json).slice(0,200));
  const repCross = await req('GET', `/api/additions/reports/${rep.json.report.id}.html`, { token: admin, instance: 'default' });
  check('report cross-tenant download denied', repCross.status === 404, String(repCross.status));
  // MFA: enroll requires password; confirm; replay; re-enroll requires current TOTP
  const mfaBad = await req('POST', '/api/auth/mfa/enroll', { token: operator, body: {} });
  check('MFA enroll without password denied', mfaBad.status === 401 || mfaBad.status === 403, String(mfaBad.status));
  const mfa = await req('POST', '/api/auth/mfa/enroll', { token: operator, body: { password: 'OperatorPass123!' } });
  const secret = mfa.json.secret || mfa.json.otpauth?.match(/secret=([A-Z2-7]+)/)?.[1];
  check('MFA enroll with password', mfa.status === 200 && !!secret, JSON.stringify(mfa.json).slice(0,200));
  const code1 = totp(secret);
  const conf = await req('POST', '/api/auth/mfa/confirm', { token: operator, body: { code: code1 } });
  check('MFA confirm', conf.status === 200, JSON.stringify(conf.json));
  const opTok2 = conf.json.token || operator;
  const replayLogin = await req('POST', '/api/auth/login', { body: { email: 'op@b.local', password: 'OperatorPass123!', totpCode: code1 } });
  check('TOTP replay at login denied', replayLogin.status === 401, String(replayLogin.status));
  const reEnroll = await req('POST', '/api/auth/mfa/enroll', { token: opTok2, body: { password: 'OperatorPass123!' } });
  check('MFA re-enroll without current TOTP denied', reEnroll.status === 401 || reEnroll.status === 403, String(reEnroll.status));
  // Session revocation on logout
  const lo = await req('POST', '/api/auth/logout', { token: opTok2, body: {} });
  const meAfter = await req('GET', '/api/auth/me', { token: opTok2 });
  check('logout revokes session', lo.status === 200 && meAfter.status === 401, `${lo.status}/${meAfter.status}`);
  // Binding revocation
  const payload = JSON.parse(Buffer.from(binding.replace(/^eoh_bind_/,'').split('.')[0] || '', 'base64url').toString() || '{}');
  if (payload.jti) {
    await req('POST', `/api/master/bindings/${payload.jti}/revoke`, { token: admin, body: {} });
    const eRev = await req('POST', '/api/agents/enroll', { body: { name: 'agent-c', machineId: 'machine-c', bindingToken: binding } });
    check('revoked binding enroll denied', eRev.status === 401 || eRev.status === 403, String(eRev.status));
  } else check('binding payload has jti', false, binding.slice(0,80));
  // SSRF: update-manifest / webhook config to loopback+metadata
  const ssrf = await req('POST', '/api/agent-updates/check-manifest', { token: admin,
    body: { updateServerUrl: 'http://169.254.169.254/latest/meta-data' } });
  check('SSRF metadata manifest denied', ssrf.status >= 400, String(ssrf.status));
  const ssrf2 = await req('PUT', '/api/additions/darkweb/config', { token: admin, body: { baseUrl: 'http://127.0.0.1:3417' } });
  check('SSRF loopback darkweb baseUrl denied', ssrf2.status === 400, String(ssrf2.status));
  // Decoder ReDoS
  const dec = await req('POST', '/api/decoders', { token: admin,
    body: { name: 'evil', pattern: '(a+)+$' } });
  check('ReDoS decoder pattern rejected', dec.status === 400, `${dec.status} ${JSON.stringify(dec.json).slice(0,120)}`);
  // Batch cap
  const batch = await req('POST', '/api/ingest/events', { token: admin,
    body: { events: Array.from({length: 501}, () => ({ message: 'x' })) } });
  check('ingest batch cap', batch.status === 400 || batch.status === 413 || (batch.json.accepted ?? 999) <= 500,
    `${batch.status} ${JSON.stringify(batch.json).slice(0,120)}`);
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) console.log(log.slice(-3000));
  process.exitCode = fail ? 1 : 0;
} finally { srv.kill('SIGTERM'); fs.rmSync(tmp, { recursive: true, force: true }); }

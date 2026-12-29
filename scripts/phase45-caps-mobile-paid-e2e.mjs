// Phase 45 E2E: bounded-work caps, Android/iOS shells reusing the
// mobile web build, paid per-endpoint tenancy (no 15-device lock, no
// free tier, client admins confined, master accounts protected,
// client self-install within paid count), expanded signature sources.
// Boots the built server on a throwaway SQLite DB, localhost only.
// Run: npm run build && node scripts/phase45-caps-mobile-paid-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

// --- static guards ---
const syslog = read('server/siem/syslog.ts');
check('static: syslog per-IP BoundedBucketMap, no clear-all quota reset',
  syslog.includes('SYSLOG_PER_IP_MAX_KEYS = 10000') &&
  syslog.includes('new BoundedBucketMap') && !syslog.includes('perIp.clear()'));
check('static: alert delivery attempt cap',
  read('server/alertDeliveries.ts').includes('MAX_ATTEMPTS_PER_RECORD = 50'));
check('static: threat-feed pending match cap + early flush',
  read('server/threatFeed.ts').includes('PENDING_MATCH_CAP = 1000'));
check('static: backup + archive timer single-flight',
  read('server/backup.ts').includes('schedulerTickRunning') &&
  read('server/archive.ts').includes('archiveTickRunning'));
check('static: ticket caps fail-closed',
  read('server/integrations.ts').includes('MAX_TICKETS = 5000') &&
  read('server/integrations.ts').includes('TICKET_PENDING_EVENTS_CAP = 1000'));
check('static: identity poll record caps',
  read('server/identityPoll.ts').includes('POLL_MAX_RECORDS = 500'));
check('static: unlock token cap',
  read('server/agentChannel.ts').includes('UNLOCK_TOKEN_CAP'));
const lic = read('server/masterLicensing.ts');
check('static: no free tier (unlicensed limit 0), paid message',
  lic.includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  lic.includes('no free endpoint tier') && !lic.includes('UNLICENSED_DEVICE_LIMIT = 15'));
check('static: master-admin tenancy enforcement',
  read('server.ts').includes('masterAdmin') &&
  read('server.ts').includes('master-side and other-client accounts are protected') &&
  read('server/suitesStore.ts').includes('isMasterAdmin'));
const agent = read('agent/eyeofhorus-agent.mjs');
check('static: signature sources (YARA-Forge, ThreatFox, URLhaus, DRL)',
  agent.includes('yara-forge-rules-') && agent.includes('threatfox-api.abuse.ch') &&
  agent.includes('urlhaus-api.abuse.ch') && agent.includes('DRL 1.1') &&
  agent.includes('unzipEntries') && agent.includes('ruleCount'));
const capCfg = JSON.parse(read('mobile/capacitor.config.json'));
check('static: mobile shells reuse mobile web build (dist), app id set',
  capCfg.webDir === '../dist' && capCfg.appId === 'com.cyverax.eyeofhorus');
check('static: native bridge honest not-configured hooks + connect screen',
  read('services/nativeBridge.ts').includes('not configured') &&
  read('services/nativeBridge.ts').includes('ensureConsoleConnected'));
check('static: server URL routing (web unchanged)',
  read('services/serverUrl.ts').includes('normalizeServerUrl') &&
  read('services/api.ts').includes('apiUrl('));
check('static: app origins allowed, session still required',
  read('server.ts').includes("'capacitor://localhost'") &&
  read('server.ts').includes("'https://localhost'"));
check('static: mobile README honest signing/device status',
  read('mobile/README.md').includes('real Android/iPhone device'));

// --- booted console: paid tenancy ---
const PORT = 3590;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p45-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5690', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase45-test-secret-0123456789abcdef', AGENT_ENROLLMENT_KEY: 'phase45-enroll-key',
  NODE_PATH: path.join(process.cwd(), 'node_modules') };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
const BASE = `http://127.0.0.1:${PORT}`;
for (let i = 0; i < 80; i++) {
  try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
  await new Promise(r => setTimeout(r, 500));
}
const req = async (method, p, { token, key, body, instance } = {}) => {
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
  const health = await req('GET', '/api/health');
  check('boot: health ok', health.status === 200, log.slice(-300));
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'master@test.local', password: 'AdminPass123!' } });
  const master = login.json?.token;
  check('boot: master login', login.status === 200 && !!master);

  // Unlicensed: no free endpoints.
  const tryEnroll = await req('POST', '/api/agents/enroll', {
    key: 'phase45-enroll-key',
    body: { name: 'h1', machineId: 'm1', key: 'phase45-enroll-key' } });
  check('paid: unlicensed enrollment refused 403',
    tryEnroll.status === 403 && /no free endpoint tier/i.test(tryEnroll.json?.error || ''),
    `${tryEnroll.status} ${tryEnroll.text.slice(0, 200)}`);

  // Master creates client workspace (business name) + client admin.
  const inst = await req('POST', '/api/instances', { token: master,
    body: { name: 'Acme Dental LLC', id: 'acme-dental' } });
  check('tenancy: master creates client workspace', inst.status === 201, inst.text.slice(0, 200));
  const inst2 = await req('POST', '/api/instances', { token: master,
    body: { name: 'Other Co', id: 'other-co' } });
  check('tenancy: master creates second client', inst2.status === 201);
  const cu = await req('POST', '/api/users', { token: master, body: {
    email: 'client@acme.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['acme-dental'] } });
  check('tenancy: master creates client admin', cu.status === 201, cu.text.slice(0, 200));
  const clogin = await req('POST', '/api/auth/login',
    { body: { email: 'client@acme.test', password: 'ClientPass123!' } });
  const client = clogin.json?.token;
  check('tenancy: client admin login', clogin.status === 200 && !!client);

  // Client admin limits.
  const mkInst = await req('POST', '/api/instances', { token: client,
    body: { name: 'Sneaky Co', id: 'sneaky' } });
  check('tenancy: client admin cannot create client/workspace',
    mkInst.status === 403, String(mkInst.status));
  const mkLic = await req('POST', '/api/master/licenses', { token: client, body: {
    instanceId: 'acme-dental', clientName: 'Acme', deviceLimit: 99 } });
  check('tenancy: client admin cannot issue license', mkLic.status === 403, String(mkLic.status));
  const users = await req('GET', '/api/users', { token: client });
  const visibleEmails = (users.json || []).map(u => u.email);
  check('tenancy: client admin user list excludes master + other clients',
    users.status === 200 && !visibleEmails.includes('master@test.local') &&
    visibleEmails.includes('client@acme.test'), JSON.stringify(visibleEmails));
  const masterUsers = await req('GET', '/api/users', { token: master });
  const masterId = (masterUsers.json || []).find(u => u.email === 'master@test.local')?.id;
  const delMaster = await req('DELETE', `/api/users/${masterId}`, { token: client });
  check('tenancy: client admin cannot delete master account',
    delMaster.status === 403, String(delMaster.status));
  const demoteMaster = await req('PUT', `/api/users/${masterId}`,
    { token: client, body: { role: 'viewer', disabled: true } });
  check('tenancy: client admin cannot demote/disable master account',
    demoteMaster.status === 403, String(demoteMaster.status));
  const crossInst = await req('GET', '/api/instances', { token: client });
  const crossIds = (crossInst.json || []).map(i => i.id);
  check('tenancy: client sees only own workspace',
    crossIds.length === 1 && crossIds[0] === 'acme-dental', JSON.stringify(crossIds));
  const crossReq = await req('GET', '/api/agents', { token: client, instance: 'other-co' });
  check('tenancy: cross-tenant instance selection refused',
    crossReq.status === 403, String(crossReq.status));

  // Client self-install: own workspace yes, other workspace no.
  const ownDl = await req('POST', '/api/master/clients/acme-dental/agent-download',
    { token: client, body: {} });
  check('tenancy: client can get own agent download (self-install)',
    ownDl.status === 201 && !!ownDl.json?.bindingToken, `${ownDl.status} ${ownDl.text.slice(0, 200)}`);
  const otherDl = await req('POST', '/api/master/clients/other-co/agent-download',
    { token: client, body: {} });
  check('tenancy: client cannot get other client agent download',
    otherDl.status === 403, String(otherDl.status));

  // Paid license: 2 endpoints for Acme; enrollment within count works
  // (binding token enrolls into the client workspace), beyond refused.
  const lic2 = await req('POST', '/api/master/licenses', { token: master, body: {
    instanceId: 'acme-dental', clientName: 'Acme Dental LLC',
    deviceLimit: 2, overagePolicy: 'refuse' } });
  check('paid: master issues 2-endpoint license', lic2.status === 201, lic2.text.slice(0, 200));
  const dl2 = await req('POST', '/api/master/clients/acme-dental/agent-download',
    { token: client, body: {} });
  const bind = dl2.json?.bindingToken;
  const enrollBound = (n) => req('POST', '/api/agents/enroll', {
    body: { name: `acme-host-${n}`, machineId: `acme-machine-${n}`, key: bind } });
  const e1 = await enrollBound(1);
  const e2 = await enrollBound(2);
  check('paid: enrollment within paid count succeeds (client self-install)',
    e1.status === 201 && e2.status === 201,
    `${e1.status}/${e2.status} ${e1.text.slice(0, 160)} ${e2.text.slice(0, 160)}`);
  const e3 = await enrollBound(3);
  check('paid: enrollment beyond paid count refused',
    e3.status === 403, `${e3.status} ${e3.text.slice(0, 200)}`);
  const usage = await req('GET', '/api/master/clients/acme-dental/usage', { token: client });
  check('paid: usage shows 2/2 for client workspace',
    usage.json?.devices?.enrolled === 2 && usage.json?.devices?.limit === 2,
    JSON.stringify(usage.json?.devices));
  const hb = await req('POST', `/api/agents/${e1.json.agentId}/heartbeat`,
    { key: e1.json.agentKey, body: {} });
  check('paid: existing device heartbeat works at limit', hb.status === 200, String(hb.status));
  const clientAgents = await req('GET', '/api/agents', { token: client });
  const agentNames = (Array.isArray(clientAgents.json) ? clientAgents.json
    : clientAgents.json?.agents || []).map(a => a.name);
  check('tenancy: client agent list scoped to own endpoints',
    agentNames.includes('acme-host-1') && agentNames.length === 2,
    JSON.stringify(agentNames));

  // Web console still serves (mobile web build reused by shells).
  const root = await fetch(BASE + '/');
  const rootText = await root.text();
  check('mobile: web console serves app shell', root.status === 200 && rootText.includes('<div id="root">'));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nphase45: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

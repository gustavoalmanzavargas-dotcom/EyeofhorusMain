#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 12 asset-register depth E2E (functional, localhost only):
// agents + MDM + shadow-IT unified live with manual/CSV records,
// identity-signal dedupe (serial/MAC/hostname/IP, no agent-vs-agent IP
// merge, no cross-tenant merge), owner/criticality/tags/lifecycle
// profiles, stale flagging + threshold, CSV import upsert + export
// (formula-injection guard), tenant isolation, viewer read-only,
// restart persistence.
// Run: npm run build && node scripts/assets-register-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

const PORT = 3512, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p12-assets-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5612', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'p12-assets-e2e-jwt-secret-0123456789abcdef',
  AGENT_ENROLLMENT_KEY: 'p12-assets-enroll-key' };
delete env.GEMINI_API_KEY;

let srv = null, log = '';
function start() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => log += d);
  srv.stderr.on('data', (d) => log += d);
}
async function stop() {
  if (!srv) return;
  const done = new Promise((r) => srv.once('exit', r));
  srv.kill('SIGTERM');
  await Promise.race([done, new Promise((r) => setTimeout(r, 5000))]);
  srv.kill('SIGKILL'); srv = null;
}
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
async function req(method, p, { token, body, agentKey, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(agentKey ? { 'x-agent-key': agentKey } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
const register = async (token, q = '') =>
  (await req('GET', `/api/assets-register${q}`, { token })).json;
const findBy = (reg, needle) => reg.assets.find((a) =>
  a.name === needle || a.hostname === needle ||
  a.sources.some((s) => s.name === needle));

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated register 401',
    (await req('GET', '/api/assets-register')).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));

  let reg = await register(admin);
  check('honest empty register', reg.summary.total === 0 && reg.assets.length === 0,
    JSON.stringify(reg.summary));

  // --- Agent source, with inventory identity signals (MAC + serial) ---
  const enroll = await req('POST', '/api/agents/enroll', { body: {
    name: 'p12-host-1', hostname: 'p12-host-1', os: 'Linux', ip: '10.12.0.5',
    machineId: 'p12-machine-1', key: 'p12-assets-enroll-key' } });
  check('agent enrolled', enroll.status === 201 && !!enroll.json.agentKey,
    enroll.text.slice(0, 200));
  const agentId = enroll.json.agentId, agentKey = enroll.json.agentKey;
  const inv = await req('POST', `/api/agents/${agentId}/inventory`, {
    agentKey, body: { inventory: {
      hardware: [{ type: 'System', name: 'TestBox', serial: 'SN-P12-001' }],
      network: [{ interface: 'eth0', type: 'ethernet', address: '10.12.0.5',
        mac: 'AA:BB:CC:12:00:01', gateway: '10.12.0.1' }],
      packages: [], processes: [] } } });
  check('agent inventory accepted', inv.status === 201, inv.text.slice(0, 200));

  // Second agent sharing the IP (NAT): IP alone must NOT merge agents.
  const enroll2 = await req('POST', '/api/agents/enroll', { body: {
    name: 'p12-host-2', hostname: 'p12-host-2', os: 'Linux', ip: '10.12.0.5',
    machineId: 'p12-machine-2', key: 'p12-assets-enroll-key' } });
  check('second agent enrolled (same IP)', enroll2.status === 201,
    enroll2.text.slice(0, 200));

  // --- MDM source: same serial as agent 1 -> strong dedupe ---
  const tok = (await req('POST', '/api/mdm/enrollment-tokens',
    { token: admin, body: { label: 'p12' } })).json;
  const mdm = await req('POST', '/api/mdm/device/enroll', { body: {
    code: tok.enrollmentCode, name: 'p12-phone-1', platform: 'android',
    osVersion: '14', serial: 'SNP12001', owner: 'mdm-owner@example.com',
    inventory: { hostname: 'p12-phone-1', wifiMac: 'aa-bb-cc-12-00-99' } } });
  check('MDM device enrolled', mdm.status === 201, mdm.text.slice(0, 200));

  // --- Shadow-IT source: scan finds the console itself, unmanaged ---
  const shadow = await req('POST', '/api/additions/shadow/scan',
    { token: admin, body: { targets: ['127.0.0.1'], ports: [PORT],
      authorized: true } });
  check('shadow scan finds console port',
    shadow.status === 200 && shadow.json.assets?.length >= 1,
    shadow.text.slice(0, 200));

  reg = await register(admin);
  const host1 = findBy(reg, 'p12-host-1');
  check('agent+MDM deduped by serial into one entry',
    !!host1 && host1.deduped && host1.dedupeConfidence === 'high' &&
    host1.dedupeSignals.includes('serial') &&
    host1.sources.some((s) => s.source === 'agent') &&
    host1.sources.some((s) => s.source === 'mdm'),
    JSON.stringify(host1).slice(0, 400));
  check('owner inherited from MDM record',
    host1.owner === 'mdm-owner@example.com', host1.owner);
  check('identity signals carried (mac/machineId/ip)',
    host1.identity.macs.includes('aa:bb:cc:12:00:01') &&
    host1.identity.machineIds.includes('p12-machine-1') &&
    host1.identity.ips.includes('10.12.0.5'),
    JSON.stringify(host1.identity));
  const host2 = findBy(reg, 'p12-host-2');
  check('same-IP agent NOT merged into host-1',
    !!host2 && host2.id !== host1.id && host2.sourceCount === 1,
    JSON.stringify(host2).slice(0, 300));
  const shadowEntry = reg.assets.find((a) =>
    a.sources.some((s) => s.source === 'shadow-it'));
  check('shadow-IT asset in register, unmanaged, open ports shown',
    !!shadowEntry && !shadowEntry.managed &&
    shadowEntry.sources[0].openPorts?.includes(PORT),
    JSON.stringify(shadowEntry).slice(0, 300));
  check('summary counts sources', reg.summary.bySource.agent === 2 &&
    reg.summary.bySource.mdm === 1 && reg.summary.bySource['shadow-it'] >= 1 &&
    reg.summary.deduped >= 1, JSON.stringify(reg.summary));

  // --- Profile: owner/criticality/tags/lifecycle on unified entry ---
  const prof = await req('PUT', `/api/assets-register/${host1.id}`,
    { token: admin, body: { owner: 'ops@example.com', criticality: 'high',
      tags: ['Prod', 'pci'], lifecycleStatus: 'in-service',
      notes: 'primary' } });
  check('profile update accepted', prof.status === 200 &&
    prof.json.asset.owner === 'ops@example.com' &&
    prof.json.asset.criticality === 'high' &&
    prof.json.asset.tags.includes('prod') &&
    prof.json.asset.lifecycleStatus === 'in-service',
    prof.text.slice(0, 300));
  check('invalid criticality refused',
    (await req('PUT', `/api/assets-register/${host1.id}`,
      { token: admin, body: { criticality: 'urgent' } })).status === 400);
  check('invalid lifecycle refused',
    (await req('PUT', `/api/assets-register/${host1.id}`,
      { token: admin, body: { lifecycleStatus: 'lost' } })).status === 400);

  // Exposure criticality is inherited when no register override exists.
  await req('PUT', `/api/exposure/assets/${enroll2.json.agentId}`,
    { token: admin, body: { criticality: 'critical' } });
  reg = await register(admin);
  check('exposure criticality inherited for host-2',
    findBy(reg, 'p12-host-2').criticality === 'critical',
    JSON.stringify(findBy(reg, 'p12-host-2')).slice(0, 300));

  // --- Manual record merging by IP against the shadow asset ---
  const manual = await req('POST', '/api/assets-register', { token: admin,
    body: { name: 'console-box', ip: '127.0.0.1', owner: 'infra@example.com',
      criticality: 'medium', lifecycleStatus: 'in-service' } });
  check('manual record created and merged with shadow asset by IP',
    manual.status === 201 && manual.json.asset?.deduped &&
    manual.json.asset.sources.some((s) => s.source === 'shadow-it') &&
    manual.json.asset.sources.some((s) => s.source === 'manual') &&
    manual.json.asset.owner === 'infra@example.com',
    manual.text.slice(0, 400));

  // --- CSV import: create, quoted cells, bad row, then upsert ---
  const old = new Date(Date.now() - 90 * 86400000).toISOString();
  const csv1 = [
    'name,hostname,ip,mac,serial,owner,criticality,tags,lifecycleStatus,lastSeenAt,notes',
    `p12-printer-1,p12-printer-1,10.12.0.50,AA:BB:CC:12:00:50,PRN-001,facilities@example.com,low,"office;floor-2",in-service,${old},"quoted, note"`,
    ',,10.12.0.99,,,,,,,,',
    'p12-bad-1,p12-bad-1,,,,,urgent,,,',
    '=cmd-injection,p12-evil-1,10.12.0.66,,,,unknown,,,,' ,
  ].join('\n');
  const imp1 = await req('POST', '/api/assets-register/import',
    { token: admin, body: { csv: csv1 } });
  check('CSV import created/skipped counts honest',
    imp1.status === 201 && imp1.json.created === 2 && imp1.json.skipped === 2 &&
    imp1.json.errors.length === 2, imp1.text.slice(0, 300));
  const csv2 = [
    'hostname,serial,owner,criticality',
    'p12-printer-1,PRN001,facilities-lead@example.com,medium',
  ].join('\n');
  const imp2 = await req('POST', '/api/assets-register/import',
    { token: admin, body: { csv: csv2 } });
  check('CSV re-import upserts by serial (no duplicate)',
    imp2.json.updated === 1 && imp2.json.created === 0,
    imp2.text.slice(0, 200));
  reg = await register(admin);
  const printers = reg.assets.filter((a) => a.hostname === 'p12-printer-1');
  check('exactly one printer entry after upsert, fields updated',
    printers.length === 1 && printers[0].owner === 'facilities-lead@example.com' &&
    printers[0].criticality === 'medium' &&
    printers[0].tags.includes('office'),
    JSON.stringify(printers).slice(0, 300));
  check('CSV import without name/hostname column refused',
    (await req('POST', '/api/assets-register/import',
      { token: admin, body: { csv: 'ip,owner\n10.0.0.1,x\n' } })).status === 400);

  // --- Stale flagging: printer last seen 90d ago, threshold 30d ---
  check('stale asset flagged with reason',
    printers[0].stale.isStale === true && printers[0].stale.ageDays >= 89 &&
    /threshold 30/.test(printers[0].stale.reason),
    JSON.stringify(printers[0].stale));
  check('fresh agent not stale', findBy(reg, 'p12-host-1').stale.isStale === false);
  const staleOnly = await register(admin, '?stale=true');
  check('stale=true filter', staleOnly.assets.length >= 1 &&
    staleOnly.assets.every((a) => a.stale.isStale) &&
    staleOnly.assets.some((a) => a.hostname === 'p12-printer-1'));
  // Threshold change re-judges; retired lifecycle is never stale.
  const setDays = await req('PUT', '/api/assets-register/settings',
    { token: admin, body: { staleAfterDays: 120 } });
  check('stale threshold saved', setDays.status === 200 &&
    setDays.json.staleAfterDays === 120);
  reg = await register(admin);
  check('printer no longer stale at 120-day threshold',
    findBy(reg, 'p12-printer-1').stale.isStale === false);
  await req('PUT', '/api/assets-register/settings',
    { token: admin, body: { staleAfterDays: 30 } });
  const printerId = findBy(await register(admin), 'p12-printer-1').id;
  await req('PUT', `/api/assets-register/${printerId}`,
    { token: admin, body: { lifecycleStatus: 'retired' } });
  reg = await register(admin);
  check('retired asset not flagged stale',
    findBy(reg, 'p12-printer-1').stale.isStale === false &&
    /retired/.test(findBy(reg, 'p12-printer-1').stale.reason));
  check('invalid staleAfterDays refused',
    (await req('GET', '/api/assets-register?staleAfterDays=99999',
      { token: admin })).status === 400);

  // --- Filters ---
  const bySource = await register(admin, '?source=mdm');
  check('source=mdm filter', bySource.assets.length === 1 &&
    bySource.assets[0].sources.some((s) => s.source === 'mdm'));
  const byTag = await register(admin, '?tag=pci');
  check('tag filter', byTag.assets.length === 1 &&
    byTag.assets[0].name === 'p12-host-1',
    JSON.stringify(byTag.assets.map((a) => [a.name, a.tags])));
  const byQ = await register(admin, '?q=printer');
  check('search filter', byQ.assets.length === 1);

  // --- CSV export: content, quoting, formula guard ---
  const exp = await req('GET', '/api/assets-register/export.csv',
    { token: admin });
  check('export is CSV attachment', exp.status === 200 &&
    /text\/csv/.test(exp.headers.get('content-type') || '') &&
    /asset-register\.csv/.test(exp.headers.get('content-disposition') || ''));
  check('export carries register rows + header',
    exp.text.startsWith('name,hostname,ip,mac,serial') &&
    exp.text.includes('p12-host-1') && exp.text.includes('ops@example.com') &&
    exp.text.includes('p12-printer-1'), exp.text.slice(0, 300));
  check('export formula-injection guard', exp.text.includes("'=cmd-injection"),
    exp.text.slice(0, 400));

  // --- Tenant isolation ---
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'p12-tenant', name: 'P12 Tenant' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-p12@test.local', password: 'OperatorPass123!',
    role: 'operator', instanceIds: ['p12-tenant'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-p12@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const op = await loginAs('op-p12@test.local', 'OperatorPass123!');
  const viewer = await loginAs('view-p12@test.local', 'ViewerPass123!');
  const opReg = await register(op);
  check('tenant operator sees no default-tenant assets',
    opReg.summary.total === 0, JSON.stringify(opReg.summary));
  check('tenant operator cannot profile default asset (404)',
    (await req('PUT', `/api/assets-register/${host1.id}`,
      { token: op, body: { owner: 'x@example.com' } })).status === 404);
  const opManual = await req('POST', '/api/assets-register', { token: op,
    body: { name: 'p12-host-1', hostname: 'p12-host-1', ip: '10.12.0.5',
      serial: 'SN-P12-001', owner: 'tenant@example.com' } });
  check('tenant manual record created in own tenant',
    opManual.status === 201 && opManual.json.record.instanceId === 'p12-tenant',
    opManual.text.slice(0, 200));
  const opReg2 = await register(op);
  check('identical identity in another tenant does not merge cross-tenant',
    opReg2.summary.total === 1 && opReg2.assets[0].sourceCount === 1 &&
    opReg2.assets[0].owner === 'tenant@example.com',
    JSON.stringify(opReg2.assets).slice(0, 300));
  const adminReg = await register(admin);
  check('default register unchanged by tenant record',
    !adminReg.assets.some((a) => a.owner === 'tenant@example.com'));
  const opExport = await req('GET', '/api/assets-register/export.csv',
    { token: op });
  check('tenant export scoped', opExport.text.includes('tenant@example.com') &&
    !opExport.text.includes('ops@example.com'));
  const opImport = await req('POST', '/api/assets-register/import',
    { token: op, body: { csv:
      'name,instanceId\ntenant-imported,default\n' } });
  const opReg3 = await register(op);
  check('CSV instanceId cannot write into another tenant',
    opImport.json.created === 1 &&
    opReg3.assets.some((a) => a.name === 'tenant-imported' &&
      a.instanceId === 'p12-tenant'),
    JSON.stringify(opReg3.assets.map((a) => [a.name, a.instanceId])));

  // --- Viewer read-only ---
  check('viewer can read register',
    (await req('GET', '/api/assets-register', { token: viewer })).status === 200);
  check('viewer cannot write/import/export (403)',
    (await req('PUT', `/api/assets-register/${host1.id}`,
      { token: viewer, body: { owner: 'v@example.com' } })).status === 403 &&
    (await req('POST', '/api/assets-register/import',
      { token: viewer, body: { csv: 'name\nx\n' } })).status === 403 &&
    (await req('GET', '/api/assets-register/export.csv',
      { token: viewer })).status === 403);

  // --- Delete: manual-only, live sources protected ---
  check('delete of agent-only entry refused 409',
    (await req('DELETE', `/api/assets-register/${findBy(adminReg, 'p12-host-2').id}`,
      { token: admin })).status === 409);
  const evil = findBy(await register(admin), 'p12-evil-1');
  const del = await req('DELETE', `/api/assets-register/${evil.id}`,
    { token: admin });
  check('manual/imported record deleted', del.status === 200 &&
    del.json.removedManualRecords === 1, del.text.slice(0, 200));
  check('deleted asset gone from register',
    !findBy(await register(admin), 'p12-evil-1'));

  // --- Restart persistence: manual records, overrides, threshold ---
  await stop(); start();
  check('server ready after restart', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  reg = await register(admin2);
  const host1After = findBy(reg, 'p12-host-1');
  check('register + dedupe + profile survive restart',
    !!host1After && host1After.deduped &&
    host1After.owner === 'ops@example.com' &&
    host1After.criticality === 'high' &&
    !!findBy(reg, 'p12-printer-1') && reg.staleAfterDays === 30,
    JSON.stringify(host1After).slice(0, 300));
} finally {
  await stop();
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

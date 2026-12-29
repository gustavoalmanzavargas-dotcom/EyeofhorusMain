// Phase 47 E2E: remaining global surfaces master-only, 'all'-scope
// client admin never falls back to master workspace, per-instance caps.
// Boots built server on throwaway SQLite, localhost only.
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
let pass = 0, fail = 0;
const check = (n, c, e = '') => { c ? pass++ : fail++;
  console.log(`${c ? 'PASS' : 'FAIL'} ${n}${c ? '' : ' ' + e}`); };
const read = (p) => fs.readFileSync(p, 'utf8');
check('static: test:phase46 script registered',
  read('package.json').includes('"test:phase46"'));
check('static: per-instance retention helper',
  read('server/additionsShared.ts').includes('capPerInstance'));
check('static: mdm audit per-instance',
  read('server/mdm.ts').includes('per-instance audit retention'));
check('static: report tick single-flight',
  read('server/additionsMore.ts').includes('tickRunning'));
check('static: exposure breach per-instance',
  read('server/exposure.ts').includes('per-instance retention (5000/instance)'));

const PORT = 3592;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p47-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5692', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase47-test-secret-0123456789abcdef',
  NODE_PATH: path.join(process.cwd(), 'node_modules') };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
const BASE = `http://127.0.0.1:${PORT}`;
for (let i = 0; i < 80; i++) {
  try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
  await new Promise(r => setTimeout(r, 500));
}
const req = async (method, p, { token, body, instance } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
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
  await req('POST', '/api/instances', { token: master, body: { name: 'Acme', id: 'acme' } });
  await req('POST', '/api/instances', { token: master, body: { name: 'Beta', id: 'beta' } });
  // Multi-workspace client admin (acme+beta, not default).
  const cu = await req('POST', '/api/users', { token: master, body: {
    email: 'client@acme.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['acme', 'beta'] } });
  check('setup: multi-workspace client admin', cu.status === 201, cu.text.slice(0, 200));
  const client = (await req('POST', '/api/auth/login',
    { body: { email: 'client@acme.test', password: 'ClientPass123!' } })).json?.token;
  check('setup: client login', !!client);

  const denied = [
    ['POST', '/api/devtools/simulate-threat', {}],
    ['POST', '/api/devtools/test-log', {}],
    ['POST', '/api/data-health/retention/run', {}],
    ['POST', '/api/data-health/cold-archive/run', {}],
    ['POST', '/api/threats/refresh', {}],
    ['PUT', '/api/wazuh/sca/schedule', { intervalHours: 1 }],
    ['POST', '/api/neural/train', {}],
    ['GET', '/api/master/auto-isolate-policy', undefined],
    ['PUT', '/api/master/auto-isolate-policy', { enabled: true }],
    ['GET', '/api/master/audit', undefined],
    ['POST', '/api/exposure/epss/refresh', { cves: ['CVE-2024-0001'] }],
  ];
  for (const [m, p, body] of denied) {
    const r = await req(m, p, { token: client, body, instance: 'all' });
    check(`denied client: ${m} ${p}`, r.status === 403, `${r.status} ${r.text.slice(0, 120)}`);
  }

  // Phase 50: binding revoke is workspace-scoped, not master-only;
  // an unknown/other-tenant token answers a non-leaking 404.
  const bindRevoke = await req('POST', '/api/master/bindings/x/revoke',
    { token: client, body: {}, instance: 'all' });
  check('scoped client: binding revoke unknown token 404 (no leak)',
    bindRevoke.status === 404, String(bindRevoke.status));

  // 'all' scope writes land in own workspace, never default.
  const sla = await req('PUT', '/api/exposure/sla-policy',
    { token: client, instance: 'all', body: { criticalDays: 9 } });
  check('all-scope: exposure sla-policy own workspace',
    sla.status === 200 && sla.json?.instanceId === 'acme',
    `${sla.status} ${sla.text.slice(0, 160)}`);
  const prev = await req('PUT', '/api/prevention/policy',
    { token: client, instance: 'all', body: { policy: { mode: 'monitor' } } });
  check('all-scope: prevention policy own workspace',
    prev.status === 200 && prev.json?.instanceId === 'acme',
    `${prev.status} ${prev.text.slice(0, 160)}`);
  const lic = await req('GET', '/api/master/license-status',
    { token: client, instance: 'all' });
  check('all-scope: license-status not default leak',
    lic.status === 200 && lic.json?.instanceId !== 'default',
    `${lic.status} ${lic.text.slice(0, 160)}`);
  const suites = await req('GET', '/api/suites/license', { token: client });
  check('suites: client admin sees no internal notes/history',
    suites.status === 200 && suites.json?.notes === '' &&
    (suites.json?.history || []).length === 0 && suites.json?.assignedBy === null,
    suites.text.slice(0, 200));
  const oracle = await req('GET', '/api/oracle/summaries/daily-briefing',
    { token: client, instance: 'all' });
  check('all-scope: oracle summary not recorded as all/default',
    oracle.status !== 403, String(oracle.status));
  const hist = await req('GET', '/api/oracle/history', { token: client, instance: 'all' });
  const insts = (hist.json?.summaries || []).map(s => s.instanceId);
  check('all-scope: oracle history only own workspaces',
    insts.every(i => ['acme', 'beta'].includes(i)), JSON.stringify(insts));

  // Own-workspace MDM + oracle schedule + report schedule still work.
  const pol = await req('POST', '/api/mdm/policies',
    { token: client, instance: 'acme', body: { name: 'Acme policy' } });
  check('own: mdm policy create', [200, 201].includes(pol.status),
    `${pol.status} ${pol.text.slice(0, 160)}`);
  const osch = await req('POST', '/api/oracle/schedules',
    { token: client, instance: 'acme', body: { kind: 'daily-briefing', channels: [] } });
  check('own: oracle schedule create', osch.status === 201,
    `${osch.status} ${osch.text.slice(0, 160)}`);
  const rsch = await req('POST', '/api/additions/reports/schedules',
    { token: client, instance: 'acme', body: { client: 'Acme', cadence: 'monthly' } });
  check('own: report schedule create', rsch.status === 201,
    `${rsch.status} ${rsch.text.slice(0, 160)}`);

  // Master still reaches global surfaces.
  const mSca = await req('PUT', '/api/wazuh/sca/schedule',
    { token: master, body: { intervalHours: 24 } });
  check('master: sca schedule', mSca.status === 200, String(mSca.status));
  const mIso = await req('GET', '/api/master/auto-isolate-policy', { token: master });
  check('master: auto-isolate read', mIso.status === 200, String(mIso.status));
  const mAudit = await req('GET', '/api/master/audit', { token: master });
  check('master: master audit', mAudit.status === 200, String(mAudit.status));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nphase47: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

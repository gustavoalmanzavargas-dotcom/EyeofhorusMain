// Phase 46 E2E: client-admin confinement. A client admin (admin only
// on a client workspace) is denied deployment-global surfaces (config,
// integrations, branding, billing, audit export/forwarding/verify,
// agent updates, threat feed, backup, CA, pentest, archive global
// jobs, darkweb key, signing-key rotate) and cross-tenant delivery
// config / alerting test, while its own workspace still works and the
// master admin still reaches the global surfaces.
// Boots the built server on a throwaway SQLite DB, localhost only.
// Run: npm run build && node scripts/phase46-client-admin-confinement-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

check('static: requireMasterAdmin gate exists',
  read('server/suitesStore.ts').includes('export function requireMasterAdmin'));
check('static: central masterOnly covers global surfaces',
  read('server.ts').includes("path.startsWith('/billing/')") &&
  read('server.ts').includes("path === '/threat-feed/config'") &&
  read('server.ts').includes("path.startsWith('/backup/')"));

const PORT = 3591;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p46-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5691', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase46-test-secret-0123456789abcdef',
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
  await req('POST', '/api/instances', { token: master, body: { name: 'Acme Dental LLC', id: 'acme-dental' } });
  await req('POST', '/api/instances', { token: master, body: { name: 'Other Co', id: 'other-co' } });
  const cu = await req('POST', '/api/users', { token: master, body: {
    email: 'client@acme.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['acme-dental'] } });
  check('setup: client admin created', cu.status === 201, cu.text.slice(0, 200));
  const clogin = await req('POST', '/api/auth/login',
    { body: { email: 'client@acme.test', password: 'ClientPass123!' } });
  const client = clogin.json?.token;
  check('setup: client admin login', clogin.status === 200 && !!client);

  // Global surfaces: client admin denied (403).
  const denied = [
    ['PUT', '/api/config', { serverName: 'pwned' }],
    ['PUT', '/api/branding', { orgName: 'Pwned' }],
    ['GET', '/api/integrations', undefined],
    ['PUT', '/api/integrations', { jira: { url: 'https://evil.example' } }],
    ['PUT', '/api/integrations/cyverax-nova/config', {}],
    ['POST', '/api/integrations/nexus-rmm/sync', {}],
    ['POST', '/api/support/sync', {}],
    ['GET', '/api/billing/invoices', undefined],
    ['POST', '/api/billing/invoices', { period: '2026-12' }],
    ['POST', '/api/billing/invoices/x/mark-paid', {}],
    ['POST', '/api/billing/invoices/x/void', {}],
    ['POST', '/api/billing/dunning/run', {}],
    ['GET', '/api/audit-log/export', undefined],
    ['GET', '/api/audit-log/forwarding', undefined],
    ['PUT', '/api/audit-log/forwarding', { host: 'evil.example', enabled: true }],
    ['POST', '/api/audit-log/forwarding/test', {}],
    ['GET', '/api/audit-log/verify', undefined],
    ['GET', '/api/agent-updates/config', undefined],
    ['PUT', '/api/agent-updates/config', { targetVersion: '9.9.9' }],
    ['POST', '/api/agent-updates/rollout', { version: '9.9.9', percent: 100 }],
    ['POST', '/api/agent-updates/rollback', { version: '0.0.1' }],
    ['POST', '/api/agent-updates/check-manifest', {}],
    ['POST', '/api/agent-updates/push', { action: 'apply' }],
    ['POST', '/api/threat-feed/config', { ttlDays: 1 }],
    ['POST', '/api/threat-feed/refresh', {}],
    ['POST', '/api/threat-feed/iocs', { value: '203.0.113.9', type: 'ip' }],
    ['DELETE', '/api/threat-feed/iocs/x', undefined],
    ['GET', '/api/backup/status', undefined],
    ['POST', '/api/backup/run', {}],
    ['GET', '/api/ca', undefined],
    ['POST', '/api/ca/server-cert/renew', {}],
    ['POST', '/api/ca/certificates/abc/revoke', {}],
    ['POST', '/api/perimeter/blocklist/signing-key/rotate', {}],
    ['GET', '/api/pentest/status', undefined],
    ['POST', '/api/pentest/scopes', { name: 'x', targets: ['other-co'] }],
    ['PUT', '/api/archive/imap', { host: 'evil.example' }],
    ['PUT', '/api/archive/retention-job', { enabled: true }],
    ['POST', '/api/archive/purge-expired', {}],
    ['PUT', '/api/additions/darkweb/config', { apiKey: 'evil' }],
    ['GET', '/api/suites/billing-export', undefined],
    ['PUT', '/api/suites/license', {}],
  ];
  for (const [m, p, body] of denied) {
    const r = await req(m, p, { token: client, body });
    check(`denied client: ${m} ${p}`, r.status === 403, `${r.status} ${r.text.slice(0, 120)}`);
  }

  // Cross-tenant confinement.
  const dcList = await req('GET', '/api/alerting/delivery-config', { token: client });
  const dcIds = (dcList.json?.instances || []).map(i => i.instanceId);
  check('confined: delivery-config list only own workspace',
    dcList.status === 200 && dcIds.length === 1 && dcIds[0] === 'acme-dental', JSON.stringify(dcIds));
  const dcOther = await req('PUT', '/api/alerting/delivery-config/other-co',
    { token: client, body: { webhookEnabled: false } });
  check('confined: delivery-config write other tenant denied', dcOther.status === 403, String(dcOther.status));
  const dcOtherGet = await req('GET', '/api/alerting/delivery-config/other-co', { token: client });
  check('confined: delivery-config read other tenant hidden', dcOtherGet.status === 404, String(dcOtherGet.status));
  const testOther = await req('POST', '/api/alerting/test',
    { token: client, body: { channel: 'webhook', instanceId: 'other-co' } });
  check('confined: alerting test other tenant denied', testOther.status === 403, String(testOther.status));
  const cfg = await req('GET', '/api/config', { token: client });
  check('confined: config read has no other-tenant delivery / global webhook',
    cfg.status === 200 && !('other-co' in (cfg.json?.deliveryByInstance || {})) &&
    !cfg.json?.webhookUrl, JSON.stringify(cfg.json?.deliveryByInstance));

  // Own workspace still works.
  const dcOwn = await req('PUT', '/api/alerting/delivery-config/acme-dental',
    { token: client, body: { alertThresholdLevel: 7 } });
  check('own: delivery-config write own workspace', dcOwn.status === 200, `${dcOwn.status} ${dcOwn.text.slice(0,160)}`);
  const testOwn = await req('POST', '/api/alerting/test',
    { token: client, body: { channel: 'webhook', instanceId: 'acme-dental' } });
  check('own: alerting test own workspace reaches handler (not 403)',
    testOwn.status !== 403, String(testOwn.status));
  const agents = await req('GET', '/api/agents', { token: client });
  check('own: agent list own workspace', agents.status === 200, String(agents.status));
  const auditOwn = await req('GET', '/api/audit-log', { token: client });
  check('own: audit log list scoped read', auditOwn.status === 200, String(auditOwn.status));
  const updStatus = await req('GET', '/api/agent-updates/status', { token: client });
  check('own: agent-updates status scoped read', updStatus.status === 200, String(updStatus.status));
  const dl = await req('POST', '/api/master/clients/acme-dental/agent-download',
    { token: client, body: {} });
  check('own: agent self-install download', dl.status === 201 && !!dl.json?.bindingToken, String(dl.status));

  // Master still works on global surfaces.
  const mCfg = await req('PUT', '/api/config', { token: master, body: { serverName: 'Horus Master' } });
  check('master: PUT config', mCfg.status === 200, String(mCfg.status));
  const mBrand = await req('PUT', '/api/branding', { token: master, body: { orgName: 'Cyverax' } });
  check('master: PUT branding', mBrand.status === 200, String(mBrand.status));
  const mInt = await req('GET', '/api/integrations', { token: master });
  check('master: GET integrations', mInt.status === 200, String(mInt.status));
  const mBill = await req('GET', '/api/billing/invoices', { token: master });
  check('master: GET billing invoices', mBill.status === 200, String(mBill.status));
  const mAudit = await req('GET', '/api/audit-log/verify', { token: master });
  check('master: audit verify', mAudit.status === 200, String(mAudit.status));
  const mFwd = await req('GET', '/api/audit-log/forwarding', { token: master });
  check('master: audit forwarding read', mFwd.status === 200, String(mFwd.status));
  const mUpd = await req('PUT', '/api/agent-updates/config', { token: master, body: { channel: 'stable' } });
  check('master: agent-updates config', mUpd.status === 200, String(mUpd.status));
  const mTf = await req('POST', '/api/threat-feed/config', { token: master, body: { ttlDays: 30 } });
  check('master: threat-feed config', mTf.status === 200, `${mTf.status} ${mTf.text.slice(0,120)}`);
  const mDc = await req('GET', '/api/alerting/delivery-config', { token: master });
  check('master: delivery-config all workspaces',
    (mDc.json?.instances || []).length >= 3, JSON.stringify((mDc.json?.instances||[]).map(i=>i.instanceId)));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nphase46: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

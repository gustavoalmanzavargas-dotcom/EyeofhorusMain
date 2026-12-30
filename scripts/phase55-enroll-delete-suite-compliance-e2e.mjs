// Phase 55 e2e: Windows enroll TLS/double-click, signatures auto-configure
// state, delete-means-deleted + tombstones, Cyverax Nova suite integrations,
// FedRAMP/FERPA/COPPA/CIPA NOT ASSESSED. Localhost only, mock upstreams.
// Run: npm run build && node scripts/phase55-enroll-delete-suite-compliance-e2e.mjs
import { spawn } from 'node:child_process';
import { readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(path.join(root, f), 'utf8');
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  if (cond) { pass++; console.log(`PASS ${name}`); }
  else { fail++; console.log(`FAIL ${name} ${extra}`); }
};

// ---------- static guards ----------
const installer = read('server/agentInstaller.ts');
const channel = read('server/agentChannel.ts');
const agent = read('agent/eyeofhorus-agent.mjs');
const agentsView = read('components/views/AgentsView.tsx');
const integrations = read('server/integrations.ts');
const integrationsView = read('components/views/IntegrationsView.tsx');
const catalog = read('server/complianceCatalog.ts');
check('static: leaf pin separate from root pin',
  read('server/tls.ts').includes('leafPinSha256') &&
  installer.includes('leafPinSha256') &&
  read('server/masterLicensing.ts').includes('pin.leafPinSha256'));
check('static: .cmd double-click, cacert root + pinned leaf fallback, hash verify, unique temp',
  installer.includes('--cacert') && installer.includes('--pinnedpubkey') && installer.includes('sha256//') &&
  installer.includes('installer.partial') && installer.includes('Get-FileHash') &&
  installer.includes('eoh-agent-%RANDOM%') && installer.includes('RunAs'));
check('static: no stale fixed-name script execution',
  !installer.includes('eoh-agent-installer.ps1') &&
  !agentsView.includes('Invoke-RestMethod') && !agentsView.includes('irm '));
check('static: installer fail-closed downloads + TLS first + UseBasicParsing',
  installer.includes('.partial-') && installer.includes('-UseBasicParsing') &&
  installer.indexOf('SecurityProtocol') < installer.indexOf('api/agent-bundle'));
check('static: WinSW service, no sc.exe create node service',
  installer.includes('EyeOfHorusAgentService') && !installer.includes('sc.exe create') &&
  read('agent/packaging/eyeofhorus-agent.nsi').includes('WinSW') &&
  !read('agent/packaging/eyeofhorus-agent.nsi').includes('sc::Create'));
check('static: ClamAV/YARA auto-configure with exit checks + freshclam',
  installer.includes('Cisco.ClamAV') && installer.includes('VirusTotal.YARA') &&
  installer.includes('clamav-1.5.5.win.x64.msi') &&
  installer.includes('update-signatures') && agent.includes('EOH_CLAMSCAN'));
check('static: agent per-engine signature stale + 410 self-uninstall',
  agent.includes('clamStale') && agent.includes('isRemovedError') &&
  agent.includes('handleConsoleRemoval') && agent.includes('authorized-shutdown'));
check('static: tombstones + finalizeRemoval + signatures status route',
  channel.includes('recordTombstone') && channel.includes('finalizeRemoval') &&
  channel.includes("'/api/signatures/status'") && !channel.includes('pendingRemoval: true'));
check('static: suite connectors all eight + UI tab',
  ['novaMdm', 'nexusCrm', 'nexusWorkspace', 'novaEngine', 'horusSupport',
   'nexusRmm', 'lightnas', 'novacloud'].every((k) => integrations.includes(k)) &&
  integrationsView.includes('Cyverax Nova Suite') && integrations.includes('in_tree'));
check('static: four compliance frameworks, no authorization claims',
  ['fedramp', 'ferpa', 'coppa', 'cipa'].every((k) => catalog.includes(`id: '${k}'`)) &&
  catalog.includes('NOT ASSESSED') && !/FedRAMP authorized(?!.*not)/i.test(catalog));
check('static: single sidebar collapse button (top, next to name)',
  (read('components/Sidebar.tsx').match(/Collapse Sidebar/g) || []).length === 2 &&
  !read('components/Header.tsx').includes('Collapse sidebar') &&
  !read('components/Sidebar.tsx').includes('Bottom Sticky'));
check('static: Horus SIEM monitoring view wired (stream/sources/HQL/dashboards/alerts/ingestion)',
  read('components/views/HorusSiemView.tsx').includes('HORUS SIEM') &&
  read('components/views/HorusSiemView.tsx').includes('getDataHealth') &&
  read('components/views/HorusSiemView.tsx').includes('executeHqlQuery') &&
  read('components/Sidebar.tsx').includes('HORUS SIEM') &&
  read('App.tsx').includes('horusSiem'));
check('static: no 15-device lock / trial / terms intact, semver version',
  read('server/masterLicensing.ts').includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  /legal remedies/i.test(read('services/terms.ts')) &&
  /^\d+\.\d+\.\d+$/.test(JSON.parse(read('package.json')).version));

// ---------- booted console ----------
const PORT = 3598;
const BASE = `http://127.0.0.1:${PORT}`;
const DB = `/tmp/eoh-phase55-${process.pid}.db`;
let log = '', child = null;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function req(method, p, { token, body, headers = {}, instance } = {}) {
  const res = await fetch(BASE + p, {
    method,
    headers: { 'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(instance ? { 'x-instance-id': instance } : {}), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: res.status, json, text, headers: res.headers };
}
async function waitReady() {
  for (let i = 0; i < 90; i++) {
    try { const r = await fetch(`${BASE}/api/health`); if (r.ok) return true; } catch { /* boot */ }
    await sleep(500);
  }
  return false;
}
// mock suite upstream
let mockHits = 0;
const mock = http.createServer((req2, res) => {
  mockHits++;
  res.setHeader('content-type', 'application/json');
  if (req2.url.startsWith('/api/health')) return res.end('{"status":"ok"}');
  if (req2.url.startsWith('/api/devices')) return res.end('{"devices":[{"id":"m1","name":"Mock Phone"}]}');
  if (req2.url.startsWith('/api/contacts')) return res.end('{"contacts":[{"id":"c1","name":"Mock Contact"}]}');
  if (req2.url.startsWith('/api/tickets') && req2.method === 'POST') {
    res.statusCode = 201; return res.end('{"id":"hs-1","status":"open"}');
  }
  res.statusCode = 404; res.end('{"error":"not found"}');
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const mockBase = `http://127.0.0.1:${mock.address().port}`;

try {
  const env = { ...process.env, PORT: String(PORT), NODE_ENV: 'production',
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: DB, SYSLOG_PORT: '5598',
    JWT_SECRET: 'phase55-test-secret-0123456789abcdef',
    ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    AGENT_ENROLLMENT_KEY: 'global-enroll-key-55', EYEOFHORUS_NO_TLS: '1' };
  for (const k of Object.keys(env)) {
    if (/^(HORUS_SUPPORT|NEXUS_RMM|LIGHTNAS|NOVACLOUD|NOVAMDM|NEXUS_CRM|NEXUS_WORKSPACE)_/.test(k)) delete env[k];
  }
  child = spawn('node', ['dist/server.cjs'], { cwd: root, env });
  child.stdout.on('data', (d) => { log += d; });
  child.stderr.on('data', (d) => { log += d; });
  check('server ready', await waitReady(), log.slice(-400));
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'master@test.local', password: 'AdminPass123!' } });
  const admin = login.json?.token;
  check('admin login', !!admin, login.text.slice(0, 200));
  const tr = await req('POST', '/api/master/trials', { token: admin,
    body: { clientName: 'Phase55 Co', deviceLimit: 10 } });
  check('trial workspace for enrollment', tr.status === 201, tr.text.slice(0, 200));
  const INST = 'phase55-co';

  // --- signatures status with no agents / never-connected ---
  let sig = (await req('GET', '/api/signatures/status', { token: admin, instance: INST })).json;
  check('signatures status route exists, empty fleet honest',
    sig && sig.counts?.total === 0 && /No agents/.test(sig.message), JSON.stringify(sig).slice(0, 200));
  const created = await req('POST', '/api/agents',
    { token: admin, instance: INST, body: { name: 'WIN-TEST-01', platform: 'windows' } });
  const agentId = created.json?.id, agentKey = created.json?.key;
  check('pre-register returns key + leaf/root fields',
    created.status === 201 && !!agentKey && 'tlsLeafPin' in created.json,
    created.text.slice(0, 200));
  sig = (await req('GET', '/api/signatures/status', { token: admin, instance: INST })).json;
  check('never-connected counted separately, never stale',
    sig.counts?.total === 1 && sig.counts?.neverConnected === 1 && sig.counts?.stale === 0 &&
    /Waiting for first agent connection/.test(sig.message), JSON.stringify(sig).slice(0, 300));
  const fleet = (await req('GET', '/api/master/agent-health', { token: admin, instance: INST })).json;
  check('fleet health never-connected not signature-stale',
    (fleet.summary?.neverConnected ?? fleet.neverConnected) === 1 && (fleet.summary?.signatureStale ?? fleet.signatureStale) === 0,
    JSON.stringify(fleet).slice(0,300));

  // --- .cmd download ---
  const cmdNoKey = await req('GET', '/api/agent-installer.cmd', { token: admin });
  check('.cmd without key refused', cmdNoKey.status === 400, cmdNoKey.text.slice(0, 120));
  const cmd = await req('GET', `/api/agent-installer.cmd?server=${encodeURIComponent(BASE)}`,
    { token: admin, headers: { 'x-agent-key': agentKey } });
  check('.cmd personalized: server+key embedded, unique temp, hash, no PowerShell for user',
    cmd.status === 200 && cmd.text.includes(BASE) && cmd.text.includes(agentKey) &&
    cmd.text.includes('%RANDOM%') && /Get-FileHash[^\n]*[0-9a-f]{64}/.test(cmd.text) &&
    cmd.text.includes('curl.exe') && !cmd.text.includes('eoh-agent.ps1'),
    cmd.text.slice(0, 300));
  const ps1 = await req('GET', '/api/agent-installer.ps1',
    { token: admin, headers: { 'x-agent-key': agentKey } });
  check('ps1 served with X-Content-SHA256 matching .cmd expectation',
    ps1.status === 200 && /^[0-9a-f]{64}$/.test(ps1.headers.get('x-content-sha256') || '') &&
    cmd.text.includes(ps1.headers.get('x-content-sha256')));

  // --- enroll + heartbeat, then delete-means-deleted ---
  const enroll = await req('POST', '/api/agents/enroll', {
    body: { key: agentKey, agentId, name: 'WIN-TEST-01', hostname: 'WIN-TEST-01', platform: 'windows', machineId: 'machine-55' } });
  check('enroll succeeds', [200,201].includes(enroll.status), enroll.text.slice(0, 200));
  const hb = await req('POST', `/api/agents/${agentId}/heartbeat`, {
    headers: { 'x-agent-key': agentKey },
    body: { signatures: { clamav: { installed: true }, yara: { installed: false }, stale: true } } });
  check('heartbeat accepted', hb.status === 200, hb.text.slice(0, 200));
  sig = (await req('GET', '/api/signatures/status', { token: admin, instance: INST })).json;
  check('missing YARA reported as missing AV, not protected',
    sig.counts?.missingAv === 1 && /missing ClamAV/.test(sig.message), JSON.stringify(sig).slice(0, 300));

  const del = await req('DELETE', `/api/agents/${agentId}`, { token: admin, instance: INST });
  check('delete hard-deletes immediately (200, not pending 202)',
    del.status === 200 && del.json?.removed === agentId, del.text.slice(0, 200));
  const agents = (await req('GET', '/api/agents', { token: admin, instance: INST })).json;
  check('deleted agent absent from Agents immediately',
    !JSON.stringify(agents).includes(agentId));
  const assets = (await req('GET', '/api/assets-register', { token: admin, instance: INST })).json;
  check('deleted agent absent from Asset Register agent source',
    !(assets.assets || []).some((a) => a.agentId === agentId && a.source === 'agent'),
    JSON.stringify(assets).slice(0, 300));
  const search = (await req('GET', '/api/search?q=WIN-TEST-01', { token: admin, instance: INST })).json;
  check('deleted agent absent from search agents',
    !(search.agents || []).some((a) => a.id === agentId), JSON.stringify(search).slice(0, 200));
  sig = (await req('GET', '/api/signatures/status', { token: admin, instance: INST })).json;
  check('deleted agent absent from signatures counts', sig.counts?.total === 0);
  const del2 = await req('DELETE', `/api/agents/${agentId}`, { token: admin, instance: INST });
  check('second delete idempotent', del2.status === 200 && del2.json?.alreadyRemoved === true,
    del2.text.slice(0, 200));

  // --- tombstone: no resurrection ---
  const hb2 = await req('POST', `/api/agents/${agentId}/heartbeat`, {
    headers: { 'x-agent-key': agentKey }, body: {} });
  check('old key heartbeat -> 410 removed', hb2.status === 410 && hb2.json?.removed === true,
    hb2.text.slice(0, 200));
  const enrollOld = await req('POST', '/api/agents/enroll', {
    body: { key: agentKey, agentId, name: 'WIN-TEST-01', hostname: 'WIN-TEST-01', platform: 'windows', machineId: 'machine-55' } });
  check('enroll with old key -> 410', enrollOld.status === 410, enrollOld.text.slice(0, 200));
  const enrollGlobal = await req('POST', '/api/agents/enroll', {
    body: { key: 'global-enroll-key-55', name: 'WIN-TEST-01', hostname: 'WIN-TEST-01', platform: 'windows', machineId: 'machine-55', instanceId: INST } });
  check('same machine via operator credential without fresh pre-register -> 410',
    enrollGlobal.status === 410, enrollGlobal.text.slice(0, 200));
  const created2 = await req('POST', '/api/agents',
    { token: admin, instance: INST, body: { name: 'WIN-TEST-01', platform: 'windows' } });
  const enroll2 = await req('POST', '/api/agents/enroll', {
    headers: { 'x-agent-key': created2.json.key },
    body: { key: created2.json.key, agentId: created2.json.id, name: 'WIN-TEST-01', hostname: 'WIN-TEST-01', platform: 'windows', machineId: 'machine-55' } });
  check('fresh pre-register re-deploy of same host succeeds (new id)',
    [200,201].includes(enroll2.status) && created2.json.id !== agentId, enroll2.text.slice(0, 200) + ' created2=' + created2.text.slice(0,200));
  await req('DELETE', `/api/agents/${created2.json.id}`, { token: admin, instance: INST });

  // --- suite integrations ---
  const suite = (await req('GET', '/api/integrations/cyverax-nova/status', { token: admin })).json;
  const conns = Object.fromEntries((suite.connectors || []).map((c) => [c.connector || c.key || c.id, c]));
  check('suite status lists all eight apps',
    ['horusSupport', 'nexusRmm', 'lightnas', 'novacloud', 'novaMdm', 'nexusCrm',
     'nexusWorkspace', 'novaEngine'].every((k) => k in conns),
    Object.keys(conns).join(','));
  check('unconfigured suite apps honest not_configured with missing named',
    conns.novaMdm?.status === 'not_configured' && conns.novaMdm.missing.length > 0 &&
    conns.nexusCrm?.status === 'not_configured' && conns.nexusWorkspace?.status === 'not_configured');
  check('Nova Engine in_tree with real pin, no env missing',
    conns.novaEngine?.status === 'in_tree' && conns.novaEngine.novaEnginePin === '0.2.2' &&
    (conns.novaEngine.missing || []).length === 0, JSON.stringify(conns.novaEngine));
  const hitsBefore = mockHits;
  const hcUnconf = await req('POST', '/api/integrations/nova-mdm/health-check', { token: admin });
  check('health-check unconfigured sends no request',
    hcUnconf.json?.status === 'not_configured' && mockHits === hitsBefore,
    hcUnconf.text.slice(0, 200));
  const proxyUnconf = await req('GET', '/api/integrations/nova-mdm/devices', { token: admin });
  check('MDM proxy 501 not_configured', proxyUnconf.status === 501);
  const badCfg = await req('PUT', '/api/integrations/cyverax-nova/config',
    { token: admin, body: { novaMdm: { apiKey: 'should-be-refused' } } });
  check('config PUT refuses apiKey (env-only secrets)', badCfg.status === 400,
    badCfg.text.slice(0, 200));
  const cfg = await req('PUT', '/api/integrations/cyverax-nova/config',
    { token: admin, body: { novaMdm: { baseUrl: mockBase }, nexusCrm: { baseUrl: mockBase },
      horusSupport: { baseUrl: mockBase } } });
  check('config PUT baseUrls accepted', cfg.status === 200, cfg.text.slice(0, 200));
  // keys are env-only: without env key, still not_configured -> set via restart is
  // out of scope here; verify missing names the key env var.
  const suite2 = (await req('GET', '/api/integrations/cyverax-nova/status', { token: admin })).json;
  check('baseUrl alone still not_configured, missing names key env',
    suite2.connectors.find((c) => (c.connector||c.key||c.id) === 'novaMdm')?.status === 'not_configured' &&
    suite2.connectors.find((c) => (c.connector||c.key||c.id) === 'novaMdm')?.missing.join(' ').includes('NOVAMDM_API_KEY'),
    JSON.stringify(suite2.connectors).slice(0, 300));
  const ticket = await req('POST', '/api/support/tickets',
    { token: admin, body: { subject: 'Phase55 test ticket', description: 'queued honestly' } });
  check('support ticket created, queued/not_configured labelled (not synced)',
    ticket.status === 201 && ['queued', 'not_configured'].includes((ticket.json.ticket || ticket.json).syncStatus),
    ticket.text.slice(0, 300));

  // --- compliance four frameworks ---
  let st = (await req('GET', '/api/compliance/status', { token: admin })).json;
  check('13 frameworks, new four NOT ASSESSED pre-scan',
    st.frameworks.length === 13 &&
    ['fedramp', 'ferpa', 'coppa', 'cipa'].every((id) =>
      st.frameworks.find((f) => f.id === id)?.status === 'NOT ASSESSED'),
    st.frameworks.map((f) => f.id).join(','));
  const scan = (await req('POST', '/api/compliance/scan',
    { token: admin, body: { frameworks: ['fedramp', 'ferpa', 'coppa', 'cipa'] } })).json;
  const checkOf = (id) => scan.checks.find((c) => c.id === id);
  check('scan covers 38 checks incl. web-content-filtering',
    scan.checks.length === 38 && !!checkOf('web-content-filtering'),
    String(scan.checks.length));
  check('CIPA filtering FAIL with empty blocklist (no invented filtering)',
    checkOf('web-content-filtering').status === 'FAIL',
    checkOf('web-content-filtering').evidence);
  check('summaries carry manual NOT ASSESSED counts, no compliant claim',
    ['fedramp', 'ferpa', 'coppa', 'cipa'].every((id) =>
      scan.summary[id].manualControls > 0 && scan.summary[id].attested === 0) &&
    !/compliant|certified|authorized/i.test(JSON.stringify(scan.summary)),
    JSON.stringify(scan.summary).slice(0, 400));
  const depth = (await req('GET', '/api/compliance/frameworks/fedramp/depth',
    { token: admin })).json;
  check('FedRAMP depth from 800-53 mapping with manual controls listed',
    depth.assessed === true && depth.families.length > 0 &&
    depth.poam.filter((m) => m.checkId === null).length >= 8 &&
    depth.poam.filter((m) => m.checkId === null).every((m) => m.status === 'NOT_ASSESSED'),
    JSON.stringify(depth).slice(0, 300));
  const att = await req('POST', '/api/compliance/attest', { token: admin,
    body: { framework: 'ferpa', controlId: '99.31-applicability',
      note: 'School determines applicability; DPA on file.', confirm: true,
      evidenceRef: 'DPA 2026' } });
  check('FERPA manual attestation recorded (self-attested)',
    att.status === 201 && att.json.attestation.status === 'current', att.text.slice(0, 200));
  const revoke = await req('POST', '/api/compliance/attest/revoke', { token: admin,
    body: { framework: 'ferpa', controlId: '99.31-applicability', confirm: true,
      reason: 'Withdrawn' } });
  check('revoke returns control to NOT ASSESSED', revoke.status === 200);
} finally {
  if (child) child.kill('SIGTERM');
  mock.close();
  await sleep(500);
  for (const suf of ['', '-wal', '-shm', '-journal']) rmSync(DB + suf, { force: true });
}
console.log(`\nPhase 55: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

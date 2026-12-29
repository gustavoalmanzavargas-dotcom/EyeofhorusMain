// Phase 53 E2E: BloodHound-lite AD graph import/path/findings, Sigma
// depth (re/cidr/numeric/exists/all/keywords/pattern/batch),
// multi-provider enrichment verdict (scored only from returned
// fields, not-configured listed), IOC match, Zeek conn.log ingest +
// flow analytics/beaconing, tenant isolation, viewer read-only,
// signature expansion, trial/Terms/no-15-lock guards.
// Boots the built server on a throwaway SQLite DB + localhost mock
// provider (ALLOW_PRIVATE_OUTBOUND=true); no real provider is called.
// Run: npm run build && node scripts/phase53-soc-depth-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

// --- static guards ---
const depthSrc = read('server/socDepth.ts');
const agentSrc = read('agent/eyeofhorus-agent.mjs');
check('static: bloodhound-lite + caps + severity routing',
  depthSrc.includes('parseGraphImport') &&
  depthSrc.includes('nodesPerInstance: 10000') &&
  depthSrc.includes("severity >= 7 ? 'gustavo' : 'ai'"));
check('static: 12 phase53 YARA files added (23 total urls)',
  ['gen_mimikatz', 'crime_ransom_generic', 'gen_webshells',
   'gen_metasploit_payloads', 'gen_powershell_empire', 'gen_gcti_sliver',
   'gen_impacket_tools', 'gen_kerberoast', 'gen_lnx_malware_indicators',
   'crime_mirai', 'gen_susp_lnk_files', 'expl_proxyshell']
    .every((f) => agentSrc.includes(f)) &&
  (agentSrc.match(/signature-base\/master\/yara\//g) || []).length >= 23);
check('static: no 15-device lock / trial / terms intact',
  read('server/masterLicensing.ts').includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  read('TERMS.md').includes('pursue all available legal remedies') &&
  JSON.parse(read('package.json')).version >= '0.53.0');

// --- mock provider ---
const mock = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => body += d);
  req.on('end', () => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url.startsWith('/vt/ip_addresses/'))
      return res.end(JSON.stringify({ data: { attributes: {
        last_analysis_stats: { malicious: 30, harmless: 60 },
        reputation: -20 } } }));
    if (req.url.startsWith('/abuse/check'))
      return res.end(JSON.stringify({ data: {
        abuseConfidenceScore: 87, totalReports: 42,
        countryCode: 'US', isp: 'Mock ISP' } }));
    if (req.url.startsWith('/misp/attributes/restSearch'))
      return res.end(JSON.stringify({ response: { Attribute: [
        { type: 'ip-dst', value: '203.0.113.9', uuid: 'm1' }] } }));
    res.statusCode = 404; res.end('{}');
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const mockBase = `http://127.0.0.1:${mock.address().port}`;

// --- booted console ---
const PORT = 3596, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p53-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5696', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase53-test-secret-phase53-test-secret',
  ALLOW_PRIVATE_OUTBOUND: 'true', SOC_PROVIDER_MIN_INTERVAL_MS: '0',
  NODE_PATH: path.join(process.cwd(), 'node_modules') };
for (const k of ['VIRUSTOTAL_API_KEY', 'ABUSEIPDB_API_KEY',
  'URLSCAN_API_KEY', 'ANYRUN_API_KEY', 'MISP_API_KEY', 'OPENCTI_API_KEY',
  'PUBLIC_URL', 'PUBLIC_BASE_URL']) delete env[k];
const srv = spawn('node', ['dist/server.cjs'],
  { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => log += d);
srv.stderr.on('data', (d) => log += d);
for (let i = 0; i < 80; i++) {
  try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
  await new Promise((r) => setTimeout(r, 500));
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
const login = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;

try {
  const master = await login('master@test.local', 'AdminPass123!');
  check('boot: master login', !!master, log.slice(-300));

  const depth0 = await req('GET', '/api/soc/depth/status', { token: master });
  check('depth status: no graph imported yet, honest note',
    depth0.json?.bloodhoundLite?.imported === false &&
    /does not collect/.test(depth0.json?.bloodhoundLite?.note || ''));

  // Multi-enrich before keys: not-configured, no invented score.
  const multi0 = await req('POST', '/api/soc/enrich/multi', { token: master,
    body: { kind: 'ip', value: '203.0.113.9' } });
  check('enrich/multi: not-configured verdict, score null',
    multi0.json?.verdict?.state === 'not-configured' &&
    multi0.json?.verdict?.score === null &&
    multi0.json?.results?.length === 2 &&
    multi0.json.results.every((r) => r.configured === false),
    multi0.text.slice(0, 300));

  // Configure VT + AbuseIPDB + MISP against the mock.
  const put = await req('PUT', '/api/integrations', { token: master, body: {
    virustotal: { apiKey: 'vt-test-key', baseUrl: `${mockBase}/vt` },
    abuseipdb: { apiKey: 'abuse-test-key', baseUrl: `${mockBase}/abuse` },
    misp: { apiKey: 'misp-test-key', baseUrl: `${mockBase}/misp` },
  } });
  check('integrations: provider sections accepted', put.status === 200);

  const multi = await req('POST', '/api/soc/enrich/multi', { token: master,
    body: { kind: 'ip', value: '203.0.113.9' } });
  check('enrich/multi: scored from returned fields only (max 87)',
    multi.json?.verdict?.state === 'scored' &&
    multi.json?.verdict?.score === 87 &&
    multi.json?.verdict?.severity === 9 &&
    multi.json?.verdict?.routedTo === 'gustavo' &&
    multi.json?.verdict?.signals?.length === 2,
    multi.text.slice(0, 400));
  const hist = await req('GET', '/api/soc/enrichments', { token: master });
  check('enrichments: history recorded', hist.json?.total >= 4);

  await req('POST', '/api/soc/sync', { token: master,
    body: { provider: 'misp' } });
  const match = await req('POST', '/api/soc/iocs/match', { token: master,
    body: { values: ['203.0.113.9', '198.51.100.1'] } });
  check('iocs/match: hit + miss against synced store',
    match.json?.matchedCount === 1 &&
    match.json.matches[0].matched === true &&
    match.json.matches[1].matched === false);

  // BloodHound-lite: generic nodes/edges import.
  const graph = {
    source: 'sharphound-test',
    nodes: [
      { id: 'alice', name: 'ALICE@CORP.LOCAL', type: 'User' },
      { id: 'helpdesk', name: 'HELPDESK@CORP.LOCAL', type: 'Group' },
      { id: 'ws01', name: 'WS01.CORP.LOCAL', type: 'Computer',
        properties: { unconstraineddelegation: true } },
      { id: 'svc-sql', name: 'SVC-SQL@CORP.LOCAL', type: 'User',
        properties: { hasspn: true, pwdneverexpires: true } },
      { id: 'bob', name: 'BOB@CORP.LOCAL', type: 'User',
        properties: { dontreqpreauth: true } },
      { id: 'da', name: 'DOMAIN ADMINS@CORP.LOCAL', type: 'Group' },
      { id: 'dc01', name: 'DC01.CORP.LOCAL', type: 'Computer',
        properties: { highvalue: true } },
      { id: 'mallory', name: 'MALLORY@CORP.LOCAL', type: 'User' },
    ],
    edges: [
      { source: 'alice', target: 'helpdesk', type: 'MemberOf' },
      { source: 'helpdesk', target: 'ws01', type: 'AdminTo' },
      { source: 'svc-sql', target: 'ws01', type: 'HasSession' },
      { source: 'helpdesk', target: 'svc-sql', type: 'ForceChangePassword' },
      { source: 'svc-sql', target: 'da', type: 'MemberOf' },
      { source: 'mallory', target: 'dc01', type: 'DCSync' },
      { source: 'alice', target: 'ghost', type: 'MemberOf' },
    ],
  };
  const imp = await req('POST', '/api/soc/graph/import', { token: master,
    body: graph });
  check('graph: import counts nodes/edges, drops dangling edge',
    imp.status === 201 && imp.json?.nodes === 8 &&
    imp.json?.edges === 6 && imp.json?.droppedEdges === 1,
    imp.text.slice(0, 300));
  check('graph: severity 9 routed to gustavo (dcsync/direct path)',
    imp.json?.severity === 9 && imp.json?.routedTo === 'gustavo');

  const path = await req('POST', '/api/soc/graph/path', { token: master,
    body: { from: 'ALICE@CORP.LOCAL' } });
  check('graph: shortest path alice -> Domain Admins in 3 hops',
    path.json?.path?.hops === 3 &&
    /DOMAIN ADMINS/.test(path.json?.path?.target?.name || '') &&
    path.json.path.steps[0].edge === 'MemberOf',
    path.text.slice(0, 400));
  const noPath = await req('POST', '/api/soc/graph/path', { token: master,
    body: { from: 'bob' } });
  check('graph: bob has no path, honest null',
    noPath.json?.path === null && /no control path/.test(noPath.json?.note || ''));
  const missing = await req('POST', '/api/soc/graph/path', { token: master,
    body: { from: 'nobody' } });
  check('graph: unknown node 404', missing.status === 404);

  const findings = await req('GET', '/api/soc/graph/findings',
    { token: master });
  const f = findings.json?.findings || {};
  check('findings: kerberoastable + asrep + unconstrained + dcsync',
    f.kerberoastable?.[0]?.name?.includes('SVC-SQL') &&
    f.asRepRoastable?.[0]?.name?.includes('BOB') &&
    f.unconstrainedDelegation?.[0]?.name?.includes('WS01') &&
    f.dcsyncPrincipals?.[0]?.name?.includes('MALLORY'),
    JSON.stringify(f).slice(0, 400));
  check('findings: principals with path to high-value counted',
    f.principalsWithPathCount >= 4 &&
    f.topLocalAdmins?.[0]?.name?.includes('HELPDESK'));

  // SharpHound collections shape re-import (replaces graph).
  const sharp = await req('POST', '/api/soc/graph/import', { token: master,
    body: {
      groups: [{ ObjectIdentifier: 'S-1-5-21-512',
        Properties: { name: 'DOMAIN ADMINS@CORP.LOCAL' },
        Members: [{ ObjectIdentifier: 'S-1-5-21-1101' }] }],
      users: [{ ObjectIdentifier: 'S-1-5-21-1101',
        Properties: { name: 'CAROL@CORP.LOCAL', hasspn: true } }],
    } });
  check('graph: SharpHound collections import (MemberOf from Members)',
    sharp.status === 201 && sharp.json?.nodes === 2 &&
    sharp.json?.edges === 1, sharp.text.slice(0, 300));
  const carol = await req('POST', '/api/soc/graph/path', { token: master,
    body: { from: 'CAROL@CORP.LOCAL' } });
  check('graph: carol 1 hop to Domain Admins', carol.json?.path?.hops === 1);

  // Sigma depth.
  const sigmaYaml = [
    'title: Phase53 Sigma Depth',
    'level: high',
    'detection:',
    '    selection_img:',
    '        Image|re: "(mimikatz|psexec).exe$"',
    '    selection_net:',
    '        SourceIp|cidr: 10.0.0.0/8',
    '        Bytes|gt: 1000000',
    '    selection_kw:',
    '        - sekurlsa',
    '    filter:',
    '        User|exists: false',
    '    condition: 1 of selection* and not filter',
  ].join('\n');
  const sig = await req('POST', '/api/soc/sigma/import', { token: master,
    body: { yaml: sigmaYaml } });
  check('sigma depth: import re/cidr/gt/exists/keywords, no unsupported',
    sig.status === 201 && (sig.json?.unsupported || []).length === 0,
    `${sig.status} ${sig.text.slice(0, 300)}`);
  const batch = await req('POST', '/api/soc/sigma/evaluate',
    { token: master, body: { events: [
      { Image: 'C:\\tools\\mimikatz.exe', User: 'alice' },
      { SourceIp: '10.4.5.6', Bytes: 2000000, User: 'alice' },
      { SourceIp: '8.8.8.8', Bytes: 2000000, User: 'alice' },
      { CommandLine: 'sekurlsa::logonpasswords', User: 'alice' },
      { Image: 'C:\\tools\\mimikatz.exe' },
    ] } });
  check('sigma depth: batch matches re/cidr+gt/keywords, misses outside cidr + exists-filter',
    batch.json?.totalEvents === 5 && batch.json?.matchedEvents === 3,
    batch.text.slice(0, 500));

  const sigmaAll = [
    'title: Phase53 Sigma All',
    'detection:',
    '    selection:',
    '        CommandLine|contains|all:',
    "            - 'powershell'",
    "            - '-enc'",
    '    condition: selection',
  ].join('\n');
  await req('POST', '/api/soc/sigma/import', { token: master,
    body: { yaml: sigmaAll } });
  const allHit = await req('POST', '/api/soc/sigma/evaluate',
    { token: master, body: { event: {
      CommandLine: 'powershell -enc AAAA', User: 'alice' } } });
  const allMiss = await req('POST', '/api/soc/sigma/evaluate',
    { token: master, body: { event: {
      CommandLine: 'powershell -file x.ps1', User: 'alice' } } });
  check('sigma depth: contains|all needs every value',
    allHit.json?.matched?.some((m) => m.title.includes('Sigma All')) &&
    !allMiss.json?.matched?.some((m) => m.title.includes('Sigma All')));

  // Zeek conn.log TSV + JSON, analytics + beaconing.
  const base = Math.floor(Date.now() / 1000) - 3600;
  const tsv = [
    '#separator \\x09',
    '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts',
    ...[0, 60, 120, 180, 240, 300].map((off, i) =>
      `${base + off}\tC${i}\t10.0.0.5\t5100${i}\t203.0.113.9\t443\ttcp\tssl\t1.0\t500\t1500\tSF\t5\t7`),
    `${base + 400}\tCx\t10.0.0.6\t52000\t8.8.8.8\t53\tudp\tdns\t0.1\t80\t120\tSF\t1\t1`,
  ].join('\n');
  const zeek = await req('POST', '/api/soc/flow/zeek', { token: master,
    body: { connLog: tsv } });
  check('zeek: TSV conn.log ingested', zeek.json?.added === 7,
    zeek.text.slice(0, 300));
  const zeekJson = await req('POST', '/api/soc/flow/zeek', { token: master,
    body: { connLog: JSON.stringify({ ts: base + 500,
      'id.orig_h': '10.0.0.7', 'id.orig_p': 53000,
      'id.resp_h': '198.51.100.7', 'id.resp_p': 80, proto: 'tcp',
      service: 'http', orig_bytes: 300, resp_bytes: 900,
      conn_state: 'SF' }) } });
  check('zeek: JSON conn.log ingested', zeekJson.json?.added === 1);
  const analytics = await req('GET', '/api/soc/flow/analytics',
    { token: master });
  check('flow analytics: totals/ports/talkers from ingested flows',
    analytics.json?.flows === 8 &&
    analytics.json?.topDstPorts?.[0]?.dstPort === 443 &&
    analytics.json?.topTalkers?.some((t) => t.ip === '203.0.113.9'),
    analytics.text.slice(0, 400));
  check('flow analytics: 60s beaconing candidate detected',
    analytics.json?.beaconingCandidates?.length === 1 &&
    analytics.json.beaconingCandidates[0].meanIntervalSeconds === 60 &&
    analytics.json.beaconingCandidates[0].contacts === 6);
  const conv = await req('GET', '/api/soc/flow/conversations',
    { token: master });
  check('flow conversations: aggregated by src->dst:port',
    conv.json?.conversations?.[0]?.flows === 6);

  // Tenant isolation + viewer.
  await req('POST', '/api/instances', { token: master,
    body: { name: 'Acme Dental LLC', id: 'acme-dental' } });
  await req('POST', '/api/users', { token: master, body: {
    email: 'client@acme.test', password: 'ClientPass123!', role: 'admin',
    instanceIds: ['acme-dental'] } });
  await req('POST', '/api/users', { token: master, body: {
    email: 'viewer@acme.test', password: 'ClientPass123!', role: 'viewer',
    instanceIds: ['acme-dental'] } });
  const client = await login('client@acme.test', 'ClientPass123!');
  const viewer = await login('viewer@acme.test', 'ClientPass123!');
  const clientGraph = await req('GET', '/api/soc/graph/findings',
    { token: client });
  check('tenant: client workspace has no master graph',
    clientGraph.json?.imported === false);
  const clientFlows = await req('GET', '/api/soc/flow/analytics',
    { token: client });
  check('tenant: client workspace sees no master flows',
    clientFlows.json?.flows === 0);
  const viewerImport = await req('POST', '/api/soc/graph/import',
    { token: viewer, body: graph });
  check('viewer: graph import refused (read-only)',
    viewerImport.status === 403);
} finally {
  srv.kill(); mock.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase53: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

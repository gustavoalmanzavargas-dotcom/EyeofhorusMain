// Phase 52 E2E: SOC/network parity (key-gated enrichment VT/AbuseIPDB/
// urlscan/ANY.RUN, MISP/OpenCTI sync, Sigma import/evaluate, case
// observables, flow ingest/search incl. NetFlow v5, service checks,
// IPAM, static PE/ELF analysis, agent DFIR job queueing, tenant
// isolation, viewer read-only, secrets masked, not-configured honesty).
// Boots the built server on a throwaway SQLite DB + a localhost mock
// provider (ALLOW_PRIVATE_OUTBOUND=true); no real provider is called.
// Run: npm run build && node scripts/phase52-soc-parity-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import http from 'http'; import net from 'net';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

// --- static guards ---
const socSrc = read('server/socParity.ts');
check('static: providers + not-configured + rate bound + caps',
  ['virustotal', 'abuseipdb', 'urlscan', 'anyrun', 'misp', 'opencti']
    .every((p) => socSrc.includes(p)) &&
  socSrc.includes('not-configured') &&
  socSrc.includes('SOC_PROVIDER_DAILY_CAP') &&
  socSrc.includes('CAPS'));
check('static: agent DFIR jobs + command types',
  read('agent/eyeofhorus-agent.mjs').includes('artifact_collect') &&
  read('agent/eyeofhorus-agent.mjs').includes('packet_capture') &&
  read('server/agentChannel.ts').includes("'artifact_collect'"));
check('static: no 15-device lock / trial terms intact',
  read('server/masterLicensing.ts').includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  read('TERMS.md').includes('pursue all available legal remedies'));

// --- mock provider ---
const seen = [];
const mock = http.createServer((req, res) => {
  let body = '';
  req.on('data', (d) => body += d);
  req.on('end', () => {
    seen.push({ method: req.method, url: req.url,
      headers: req.headers, body });
    res.setHeader('Content-Type', 'application/json');
    if (req.url.startsWith('/vt/ip_addresses/'))
      return res.end(JSON.stringify({ data: { attributes: {
        last_analysis_stats: { malicious: 3, harmless: 80 },
        reputation: -5 } } }));
    if (req.url.startsWith('/abuse/check'))
      return res.end(JSON.stringify({ data: {
        abuseConfidenceScore: 87, totalReports: 42,
        countryCode: 'US', isp: 'Mock ISP' } }));
    if (req.url === '/urlscan/scan/')
      return res.end(JSON.stringify({ uuid: 'mock-uuid-1',
        result: 'https://urlscan.io/result/mock-uuid-1/' }));
    if (req.url === '/anyrun/analysis' && req.method === 'POST')
      return res.end(JSON.stringify({ data: { taskid: 'mock-task-1' } }));
    if (req.url.startsWith('/misp/attributes/restSearch'))
      return res.end(JSON.stringify({ response: { Attribute: [
        { type: 'ip-dst', value: '203.0.113.9', uuid: 'm1' },
        { type: 'domain', value: 'evil.example', uuid: 'm2' },
        { type: 'ip-dst', value: '203.0.113.9', uuid: 'm1' }] } }));
    if (req.url === '/opencti/graphql')
      return res.end(JSON.stringify({ data: { indicators: { edges: [
        { node: { id: 'o1', name: 'x',
          pattern: "[ipv4-addr:value = '198.51.100.7']" } },
        { node: { id: 'o2', name: 'y',
          pattern: "[domain-name:value = 'bad.example']" } }] } } }));
    res.statusCode = 404; res.end('{}');
  });
});
await new Promise((r) => mock.listen(0, '127.0.0.1', r));
const mockBase = `http://127.0.0.1:${mock.address().port}`;

// --- booted console ---
const PORT = 3595, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p52-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5695', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase52-test-secret-0123456789abcdef',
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
const req = async (method, p, { token, body, headers = {} } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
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

  // Not-configured honesty before any keys.
  const status0 = await req('GET', '/api/soc/status', { token: master });
  check('status: all 6 providers not-configured without keys',
    status0.json?.providers?.length === 6 &&
    status0.json.providers.every((p) => p.configured === false),
    status0.text.slice(0, 200));
  const enrich0 = await req('POST', '/api/soc/enrich', { token: master,
    body: { provider: 'virustotal', kind: 'ip', value: '203.0.113.9' } });
  check('enrich: not-configured, no invented verdict',
    enrich0.json?.configured === false &&
    /not-configured/.test(enrich0.json?.error || '') &&
    !enrich0.json?.summary);

  // Configure providers against the mock (master-only integrations PUT).
  const put = await req('PUT', '/api/integrations', { token: master, body: {
    virustotal: { apiKey: 'vt-test-key', baseUrl: `${mockBase}/vt` },
    abuseipdb: { apiKey: 'abuse-test-key', baseUrl: `${mockBase}/abuse` },
    urlscan: { apiKey: 'urlscan-test-key', baseUrl: `${mockBase}/urlscan` },
    anyrun: { apiKey: 'anyrun-test-key', baseUrl: `${mockBase}/anyrun` },
    misp: { apiKey: 'misp-test-key', baseUrl: `${mockBase}/misp` },
    opencti: { apiKey: 'opencti-test-key', baseUrl: `${mockBase}/opencti` },
  } });
  check('integrations: provider sections accepted', put.status === 200,
    `${put.status} ${put.text.slice(0, 200)}`);
  const getInt = await req('GET', '/api/integrations', { token: master });
  check('integrations: provider keys masked on read',
    !getInt.text.includes('vt-test-key') &&
    !getInt.text.includes('misp-test-key') &&
    getInt.json?.virustotal?.baseUrl === `${mockBase}/vt`);

  const vt = await req('POST', '/api/soc/enrich', { token: master,
    body: { provider: 'virustotal', kind: 'ip', value: '203.0.113.9' } });
  check('vt: real provider summary + x-apikey sent',
    vt.json?.ok === true &&
    vt.json?.summary?.lastAnalysisStats?.malicious === 3 &&
    seen.some((s) => s.headers['x-apikey'] === 'vt-test-key'));
  const abuse = await req('POST', '/api/soc/enrich', { token: master,
    body: { provider: 'abuseipdb', kind: 'ip', value: '203.0.113.9' } });
  check('abuseipdb: confidence score from provider',
    abuse.json?.summary?.abuseConfidenceScore === 87);
  const us = await req('POST', '/api/soc/enrich', { token: master,
    body: { provider: 'urlscan', kind: 'url', value: 'https://example.com/' } });
  check('urlscan: submitted, pending, no fake verdict',
    us.json?.summary?.uuid === 'mock-uuid-1' &&
    us.json?.summary?.pending === true && !us.json?.summary?.verdicts);
  const ar = await req('POST', '/api/soc/enrich', { token: master,
    body: { provider: 'anyrun', kind: 'url', value: 'https://example.com/' } });
  check('anyrun: submitted task id, pending',
    ar.json?.summary?.taskId === 'mock-task-1' &&
    ar.json?.summary?.pending === true);
  const badKind = await req('POST', '/api/soc/enrich', { token: master,
    body: { provider: 'abuseipdb', kind: 'ip', value: 'not-an-ip' } });
  check('enrich: invalid indicator refused 400', badKind.status === 400);

  const misp = await req('POST', '/api/soc/sync', { token: master,
    body: { provider: 'misp' } });
  check('misp sync: fetched 3, deduped to 2 added',
    misp.json?.fetched === 3 && misp.json?.added === 2,
    misp.text.slice(0, 200));
  const octi = await req('POST', '/api/soc/sync', { token: master,
    body: { provider: 'opencti' } });
  check('opencti sync: STIX patterns parsed to IOCs',
    octi.json?.added === 2, octi.text.slice(0, 200));
  const iocs = await req('GET', '/api/soc/iocs?q=evil.example',
    { token: master });
  check('iocs: search finds synced indicator',
    iocs.json?.total === 1 && iocs.json.iocs[0].source === 'MISP');

  // Sigma import + evaluate.
  const sigmaYaml = [
    'title: Suspicious PowerShell Download',
    'id: 11111111-2222-3333-4444-555555555555',
    'level: high',
    'logsource:',
    '    product: windows',
    'detection:',
    '    selection:',
    '        Image|endswith: powershell.exe',
    '        CommandLine|contains:',
    "            - 'DownloadString'",
    "            - 'Invoke-Expression'",
    '    filter:',
    '        User: SYSTEM',
    '    condition: selection and not filter',
  ].join('\n');
  const sig = await req('POST', '/api/soc/sigma/import', { token: master,
    body: { yaml: sigmaYaml } });
  check('sigma: import with block list + modifiers',
    sig.status === 201 && sig.json?.title?.includes('PowerShell') &&
    sig.json?.selections?.selection?.length === 2,
    `${sig.status} ${sig.text.slice(0, 300)}`);
  const evalHit = await req('POST', '/api/soc/sigma/evaluate',
    { token: master, body: { event: {
      Image: 'C:\\Windows\\powershell.exe',
      CommandLine: 'powershell -c DownloadString http://x',
      User: 'alice' } } });
  check('sigma: matching event matches',
    evalHit.json?.matched?.length === 1);
  const evalMiss = await req('POST', '/api/soc/sigma/evaluate',
    { token: master, body: { event: {
      Image: 'C:\\Windows\\powershell.exe',
      CommandLine: 'powershell -c DownloadString http://x',
      User: 'SYSTEM' } } });
  check('sigma: filter excludes SYSTEM event',
    evalMiss.json?.matched?.length === 0);

  // Case observables + analyzer.
  const kase = await req('POST', '/api/cases', { token: master,
    body: { title: 'Phase52 case', priority: 'HIGH' } });
  const caseId = kase.json?.id;
  const obs = await req('POST', `/api/soc/cases/${caseId}/observables`,
    { token: master, body: { type: 'ip', value: '203.0.113.9' } });
  check('observable: added to case', obs.status === 201, obs.text.slice(0, 200));
  const analyzed = await req('POST',
    `/api/soc/observables/${obs.json.id}/analyze`,
    { token: master, body: { provider: 'abuseipdb' } });
  check('observable: analyzer enriches via provider',
    analyzed.json?.result?.summary?.abuseConfidenceScore === 87 &&
    analyzed.json?.observable?.analyses?.length === 1);

  // Flow JSON + NetFlow v5 binary + search.
  const flow = await req('POST', '/api/soc/flow/ingest', { token: master,
    body: { source: 'ipfix', records: [
      { srcIp: '10.0.0.5', dstIp: '203.0.113.9', srcPort: 51000,
        dstPort: 443, protocol: 6, bytes: 50000, packets: 40 },
      { bad: true }] } });
  check('flow: JSON ingest adds valid, rejects invalid',
    flow.json?.added === 1 && flow.json?.rejected === 1);
  const pkt = Buffer.alloc(24 + 48);
  pkt.writeUInt16BE(5, 0); pkt.writeUInt16BE(1, 2);
  pkt.writeUInt32BE(100000, 4);
  pkt.writeUInt32BE(Math.floor(Date.now() / 1000), 8);
  const rec = 24;
  pkt.set([10, 0, 0, 6], rec); pkt.set([198, 51, 100, 7], rec + 4);
  pkt.writeUInt32BE(10, rec + 16); pkt.writeUInt32BE(9000, rec + 20);
  pkt.writeUInt32BE(90000, rec + 24); pkt.writeUInt32BE(100000, rec + 28);
  pkt.writeUInt16BE(52000, rec + 32); pkt.writeUInt16BE(53, rec + 34);
  pkt[rec + 38] = 17;
  const nf = await req('POST', '/api/soc/flow/netflow5', { token: master,
    body: { packetBase64: pkt.toString('base64') } });
  check('flow: NetFlow v5 binary parsed', nf.json?.added === 1,
    nf.text.slice(0, 200));
  const search = await req('GET', '/api/soc/flow/search?port=443',
    { token: master });
  check('flow: search by port + top talkers',
    search.json?.total === 1 &&
    search.json?.topTalkers?.[0]?.bytes === 50000);

  // Service checks against localhost mock + this server.
  const tcpCheck = await req('POST', '/api/soc/checks', { token: master,
    body: { type: 'tcp', host: '127.0.0.1',
      port: mock.address().port, name: 'mock tcp' } });
  const tcpRun = await req('POST',
    `/api/soc/checks/${tcpCheck.json.id}/run`, { token: master, body: {} });
  check('check: tcp up with latency',
    tcpRun.json?.sample?.ok === true &&
    typeof tcpRun.json?.sample?.latencyMs === 'number');
  const dnsCheck = await req('POST', '/api/soc/checks', { token: master,
    body: { type: 'dns', host: 'localhost' } });
  const dnsRun = await req('POST',
    `/api/soc/checks/${dnsCheck.json.id}/run`, { token: master, body: {} });
  check('check: dns resolves localhost', dnsRun.json?.sample?.ok === true);
  const metaCheck = await req('POST', '/api/soc/checks', { token: master,
    body: { type: 'tcp', host: '169.254.169.254', port: 80 } });
  check('check: metadata target refused', metaCheck.status === 400);

  // IPAM.
  const subnet = await req('POST', '/api/soc/ipam/subnets',
    { token: master, body: { cidr: '10.20.0.0/24', name: 'office' } });
  check('ipam: subnet created', subnet.status === 201,
    subnet.text.slice(0, 200));
  const overlap = await req('POST', '/api/soc/ipam/subnets',
    { token: master, body: { cidr: '10.20.0.128/25' } });
  check('ipam: overlapping subnet refused 409', overlap.status === 409);
  const alloc = await req('POST', '/api/soc/ipam/allocations',
    { token: master, body: { subnetId: subnet.json.id,
      ip: '10.20.0.10', hostname: 'ws-01' } });
  check('ipam: allocation created', alloc.status === 201);
  const clash = await req('POST', '/api/soc/ipam/allocations',
    { token: master, body: { subnetId: subnet.json.id, ip: '10.20.0.10' } });
  check('ipam: duplicate IP refused 409', clash.status === 409);
  const outside = await req('POST', '/api/soc/ipam/allocations',
    { token: master, body: { subnetId: subnet.json.id, ip: '10.21.0.10' } });
  check('ipam: outside-subnet IP refused 400', outside.status === 400);

  // Static analysis: synthetic PE + ELF headers.
  const pe = Buffer.alloc(1024);
  pe.write('MZ', 0, 'latin1'); pe.writeUInt32LE(0x80, 0x3c);
  pe.write('PE\0\0', 0x80, 'latin1');
  pe.writeUInt16LE(0x8664, 0x84); pe.writeUInt16LE(1, 0x86);
  pe.writeUInt16LE(240, 0x94); pe.writeUInt16LE(0x20b, 0x98);
  const secOff = 0x98 + 240;
  pe.write('.text', secOff, 'latin1');
  pe.writeUInt32LE(100, secOff + 8); pe.writeUInt32LE(0x1000, secOff + 12);
  pe.writeUInt32LE(100, secOff + 16); pe.writeUInt32LE(512, secOff + 20);
  pe.writeUInt32LE(0x60000020, secOff + 36);
  pe.write('powershell DownloadString http://evil.example/x', 512, 'latin1');
  const peRes = await req('POST', '/api/soc/analyze/file', { token: master,
    body: { name: 'sample.exe', contentBase64: pe.toString('base64') } });
  check('static: PE parsed, section + suspicious strings',
    peRes.json?.format === 'PE' && peRes.json?.sections?.[0]?.name === '.text' &&
    peRes.json?.indicators?.some((i) => /suspicious strings/.test(i)),
    peRes.text.slice(0, 300));
  const elf = Buffer.alloc(256);
  elf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  elf.writeUInt16LE(2, 16); elf.writeUInt16LE(62, 18);
  const elfRes = await req('POST', '/api/soc/analyze/file', { token: master,
    body: { name: 'sample.elf', contentBase64: elf.toString('base64') } });
  check('static: ELF parsed honestly',
    elfRes.json?.format === 'ELF' && elfRes.json?.elf?.bits === 64);

  // Tenant isolation + viewer read-only.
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
  const clientIocs = await req('GET', '/api/soc/iocs', { token: client });
  check('tenant: client workspace sees none of master IOCs',
    clientIocs.json?.total === 0);
  const clientCase = await req('GET',
    `/api/soc/cases/${caseId}/observables`, { token: client });
  check('tenant: cross-tenant case observables 404',
    clientCase.status === 404);
  const viewerPost = await req('POST', '/api/soc/ipam/subnets',
    { token: viewer, body: { cidr: '10.30.0.0/24' } });
  check('viewer: read-only (POST refused)', viewerPost.status === 403);
  const clientCheck = await req('POST', '/api/soc/checks', { token: client,
    body: { type: 'tcp', host: '127.0.0.1', port: 9 } });
  check('tenant: client admin manages own checks',
    clientCheck.status === 201 &&
    clientCheck.json?.instanceId === 'acme-dental');
} finally {
  srv.kill(); mock.close();
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase52: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

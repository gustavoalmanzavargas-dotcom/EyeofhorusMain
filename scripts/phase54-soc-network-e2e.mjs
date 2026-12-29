// Phase 54 E2E: Suricata EVE + Zeek dns/http/ssl/notice ingest,
// network event search/analytics + IOC cross-check, PCAP summary,
// Sigma correlation (timeframe/count/distinct/grouped), MITRE
// coverage from Sigma tags, BloodHound owned paths, fleet hunt
// (no-agent honesty), signature expansion, trial/Terms/no-15-lock.
// Boots the built server on a throwaway SQLite DB; localhost only.
// Run: npm run build && node scripts/phase54-soc-network-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const read = (p) => fs.readFileSync(p, 'utf8');

// --- static guards ---
const netSrc = read('server/socNetwork.ts');
const agentSrc = read('agent/eyeofhorus-agent.mjs');
check('static: eve/zeek/pcap/correlate/mitre/owned/hunt + caps',
  ['parseEveText', 'parseZeekLog', 'parsePcap', 'correlateSigma',
   'mitreCoverage', 'owned-paths', 'agents/hunt',
   'eventsPerInstance: 10000'].every((s) => netSrc.includes(s)));
check('static: 12 phase54 YARA files added (35 total urls)',
  ['crime_emotet', 'crime_icedid', 'crime_ransom_conti',
   'crime_ransom_revil', 'crime_ryuk_ransomware',
   'crime_ransom_darkside', 'apt_eternalblue_non_wannacry',
   'expl_spring4shell', 'expl_citrix_netscaler',
   'hktl_bruteratel_c4', 'gen_fake_amsi_dll',
   'mal_ransom_esxi_attacks'].every((f) => agentSrc.includes(f)) &&
  (agentSrc.match(/signature-base\/master\/yara\//g) || []).length === 35);
check('static: no 15-device lock / trial / terms intact, v0.56.0',
  read('server/masterLicensing.ts').includes('UNLICENSED_DEVICE_LIMIT = 0') &&
  read('TERMS.md').includes('pursue all available legal remedies') &&
  JSON.parse(read('package.json')).version === '0.56.0');

// --- booted console ---
const PORT = 3597, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p54-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5697', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'master@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase54-test-secret-0123456789abcdef',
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
try {
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'master@test.local', password: 'AdminPass123!' } });
  check('login master admin', login.status === 200, login.text.slice(0, 200));
  const tok = login.json.token;

  const status = await req('GET', '/api/soc/network/status', { token: tok });
  check('network status empty honest',
    status.status === 200 && status.json.events === 0,
    JSON.stringify(status.json));
  const emptyAnalytics = await req('GET', '/api/soc/network/analytics',
    { token: tok });
  check('analytics empty store says so',
    emptyAnalytics.json.events === 0 &&
    /nothing has been ingested/.test(emptyAnalytics.json.note || ''));

  // Suricata EVE
  const eve = [
    { timestamp: '2026-12-28T10:00:00Z', event_type: 'alert',
      src_ip: '10.0.0.5', src_port: 4444, dest_ip: '203.0.113.9',
      dest_port: 443, proto: 'TCP', app_proto: 'tls',
      alert: { signature: 'ET MALWARE Cobalt Strike Beacon',
        category: 'Malware', severity: 1, signature_id: 2027865,
        action: 'allowed' } },
    { timestamp: '2026-12-28T10:01:00Z', event_type: 'dns',
      src_ip: '10.0.0.5', dest_ip: '8.8.8.8', proto: 'UDP',
      dns: { rrname: 'evil.example.com', rrtype: 'A',
        answers: [{ rdata: '203.0.113.9' }] } },
    { timestamp: '2026-12-28T10:02:00Z', event_type: 'http',
      src_ip: '10.0.0.6', dest_ip: '203.0.113.10', proto: 'TCP',
      http: { hostname: 'bad.example.net', url: '/gate.php',
        http_method: 'POST', status: 200, http_user_agent: 'curl/8' } },
    { timestamp: '2026-12-28T10:03:00Z', event_type: 'tls',
      src_ip: '10.0.0.6', dest_ip: '203.0.113.10', proto: 'TCP',
      tls: { sni: 'bad.example.net', version: 'TLS 1.2' } },
  ].map((e) => JSON.stringify(e)).join('\n') + '\nnot json\n';
  const eveRes = await req('POST', '/api/soc/network/eve',
    { token: tok, body: { text: eve } });
  check('eve ingest 4 added 1 rejected, 1 gustavo-routed',
    eveRes.status === 201 && eveRes.json.added === 4 &&
    eveRes.json.rejected === 1 && eveRes.json.gustavoRouted === 1,
    JSON.stringify(eveRes.json));

  // Zeek dns TSV + ssl JSON + notice
  const zeekDns = '#separator \\x09\n#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\tqtype_name\tanswers\n' +
    '1767000000\t10.0.0.7\t5353\t8.8.8.8\t53\tudp\tc2.example.org\tA\t203.0.113.9\n';
  const zd = await req('POST', '/api/soc/network/zeek',
    { token: tok, body: { logType: 'dns', text: zeekDns } });
  check('zeek dns TSV ingest', zd.status === 201 && zd.json.added === 1,
    JSON.stringify(zd.json));
  const zssl = await req('POST', '/api/soc/network/zeek', { token: tok,
    body: { logType: 'ssl', text: JSON.stringify({
      ts: 1767000060, 'id.orig_h': '10.0.0.7', 'id.resp_h': '203.0.113.9',
      server_name: 'c2.example.org', version: 'TLSv12',
      validation_status: 'self signed certificate' }) } });
  check('zeek ssl JSON ingest', zssl.status === 201 && zssl.json.added === 1);
  const znotice = await req('POST', '/api/soc/network/zeek', { token: tok,
    body: { logType: 'notice', text: JSON.stringify({
      ts: 1767000120, 'id.orig_h': '10.0.0.7', note: 'SSL::Invalid_Server_Cert',
      msg: 'invalid cert' }) } });
  check('zeek notice ingest', znotice.status === 201 && znotice.json.added === 1);
  const badType = await req('POST', '/api/soc/network/zeek',
    { token: tok, body: { logType: 'conn', text: 'x' } });
  check('zeek conn refused with pointer', badType.status === 400);

  const events = await req('GET',
    '/api/soc/network/events?minSeverity=7', { token: tok });
  check('events minSeverity=7: alert + notice',
    events.json.total === 2, JSON.stringify(events.json.total));
  const search = await req('GET',
    '/api/soc/network/events?q=cobalt', { token: tok });
  check('events text search', search.json.total === 1 &&
    search.json.events[0].severity === 9 &&
    search.json.events[0].routedTo === 'gustavo');
  const analytics = await req('GET', '/api/soc/network/analytics',
    { token: tok });
  check('analytics counts from ingested only',
    analytics.json.events === 7 && analytics.json.alerts === 2 &&
    analytics.json.gustavoRouted === 2 &&
    analytics.json.topSignatures.some((s) => s.value.includes('Cobalt')),
    JSON.stringify(analytics.json).slice(0, 300));

  // PCAP: build 3 packets (DNS query, TCP, UDP)
  const pcap = buildPcap();
  const pcapRes = await req('POST', '/api/soc/network/pcap',
    { token: tok, body: { pcapBase64: pcap.toString('base64'),
      ingestFlows: true } });
  check('pcap summary packets/protocols/dns/flows',
    pcapRes.status === 200 && pcapRes.json.packets === 3 &&
    pcapRes.json.dnsQueries[0]?.value === 'evil.example.com' &&
    pcapRes.json.flowsIngested === 3,
    JSON.stringify(pcapRes.json).slice(0, 300));
  const badPcap = await req('POST', '/api/soc/network/pcap',
    { token: tok, body: { pcapBase64: Buffer.from('nope').toString('base64') } });
  check('bad pcap refused', badPcap.status === 400);

  // Sigma import with tags/timeframe/aggregation + correlate + MITRE
  const yaml = [
    'title: Repeated Failed Logons',
    'id: 11111111-2222-3333-4444-555555555555',
    'level: high',
    'tags:',
    '  - attack.credential-access',
    '  - attack.t1110.001',
    'logsource:',
    '  product: windows',
    'detection:',
    '  selection:',
    '    EventID: 4625',
    '  timeframe: 5m',
    '  condition: selection | count() by TargetUserName > 3',
  ].join('\n');
  const imp = await req('POST', '/api/soc/sigma/import',
    { token: tok, body: { yaml } });
  check('sigma import keeps tags/timeframe',
    imp.status === 201 && imp.json.tags?.includes('attack.t1110.001') &&
    imp.json.timeframe === '5m', JSON.stringify(imp.json).slice(0, 300));
  const base = Date.parse('2026-12-28T11:00:00Z');
  const batch = [];
  for (let i = 0; i < 5; i++)
    batch.push({ EventID: 4625, TargetUserName: 'alice',
      ts: new Date(base + i * 30000).toISOString() });
  for (let i = 0; i < 2; i++)
    batch.push({ EventID: 4625, TargetUserName: 'bob',
      ts: new Date(base + i * 30000).toISOString() });
  batch.push({ EventID: 4624, TargetUserName: 'alice',
    ts: new Date(base).toISOString() });
  const corr = await req('POST', '/api/soc/sigma/correlate',
    { token: tok, body: { events: batch } });
  const hit = corr.json.results?.[0]?.hits?.[0];
  check('sigma correlate: alice fires (>3 in 5m), bob does not',
    corr.status === 200 && corr.json.hits === 1 &&
    hit?.group === 'alice' && hit?.count === 5 &&
    corr.json.results[0].timeframeSeconds === 300,
    JSON.stringify(corr.json).slice(0, 400));
  const mitre = await req('GET', '/api/soc/mitre/coverage', { token: tok });
  check('mitre coverage from tags only',
    mitre.json.techniqueCount === 1 &&
    mitre.json.techniques[0].technique === 'T1110.001' &&
    mitre.json.tactics[0].tactic === 'credential-access',
    JSON.stringify(mitre.json).slice(0, 300));

  // BloodHound owned paths
  const graph = await req('POST', '/api/soc/graph/import', { token: tok,
    body: { nodes: [
      { id: 'u1', name: 'alice', type: 'User' },
      { id: 'g1', name: 'Helpdesk', type: 'Group' },
      { id: 'da', name: 'Domain Admins', type: 'Group',
        properties: { highValue: true } }],
      edges: [
        { source: 'u1', target: 'g1', type: 'MemberOf' },
        { source: 'g1', target: 'da', type: 'GenericAll' }] } });
  check('graph import', graph.status === 201, JSON.stringify(graph.json));
  const owned = await req('POST', '/api/soc/graph/owned',
    { token: tok, body: { nodeIds: ['alice', 'ghost'] } });
  check('owned mark', owned.status === 200 && owned.json.owned.length === 2);
  const paths = await req('GET', '/api/soc/graph/owned-paths', { token: tok });
  check('owned path alice->DA 2 hops severity 10, ghost unknown',
    paths.json.paths[0].path?.hops === 2 &&
    paths.json.paths[0].severity === 10 &&
    paths.json.unknown.includes('ghost'),
    JSON.stringify(paths.json).slice(0, 400));

  // Fleet hunt with no agents: honest zero
  const hunt = await req('POST', '/api/soc/agents/hunt',
    { token: tok, body: { paths: ['/etc/passwd'] } });
  check('fleet hunt no agents queued=0 honest',
    hunt.status === 202 && hunt.json.queued === 0 &&
    /nothing was queued/.test(hunt.json.note || ''),
    JSON.stringify(hunt.json));
  const huntBad = await req('POST', '/api/soc/agents/hunt',
    { token: tok, body: {} });
  check('fleet hunt requires paths', huntBad.status === 400);

  // Unauthenticated refused
  const unauth = await req('GET', '/api/soc/network/events');
  check('unauthenticated refused', unauth.status === 401);
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => setTimeout(r, 500));
  try { srv.kill('SIGKILL'); } catch {}
  fs.rmSync(tmp, { recursive: true, force: true });
}
console.log(`\nphase54: ${pass} pass, ${fail} fail`);
if (fail) { console.log(log.slice(-2000)); process.exit(1); }

function buildPcap() {
  const packets = [];
  const eth = (type) => {
    const b = Buffer.alloc(14);
    b.fill(0xaa, 0, 6); b.fill(0xbb, 6, 12);
    b.writeUInt16BE(type, 12);
    return b;
  };
  const ipv4 = (proto, src, dst, payload) => {
    const h = Buffer.alloc(20);
    h[0] = 0x45;
    h.writeUInt16BE(20 + payload.length, 2);
    h[8] = 64; h[9] = proto;
    src.split('.').forEach((o, i) => { h[12 + i] = Number(o); });
    dst.split('.').forEach((o, i) => { h[16 + i] = Number(o); });
    return Buffer.concat([h, payload]);
  };
  const udp = (sport, dport, payload) => {
    const h = Buffer.alloc(8);
    h.writeUInt16BE(sport, 0); h.writeUInt16BE(dport, 2);
    h.writeUInt16BE(8 + payload.length, 4);
    return Buffer.concat([h, payload]);
  };
  const tcp = (sport, dport) => {
    const h = Buffer.alloc(20);
    h.writeUInt16BE(sport, 0); h.writeUInt16BE(dport, 2);
    h[12] = 0x50;
    return h;
  };
  // DNS query evil.example.com
  const dns = Buffer.alloc(12);
  dns.writeUInt16BE(0x1234, 0); dns.writeUInt16BE(0x0100, 2);
  dns.writeUInt16BE(1, 4);
  const qname = Buffer.concat(['evil', 'example', 'com'].map((l) =>
    Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]))
    .concat([Buffer.from([0, 0, 1, 0, 1])]));
  packets.push(Buffer.concat([eth(0x0800),
    ipv4(17, '10.0.0.5', '8.8.8.8', udp(5353, 53, Buffer.concat([dns, qname])))]));
  packets.push(Buffer.concat([eth(0x0800),
    ipv4(6, '10.0.0.5', '203.0.113.9', tcp(4444, 443))]));
  packets.push(Buffer.concat([eth(0x0800),
    ipv4(17, '10.0.0.6', '203.0.113.10', udp(1234, 53, Buffer.alloc(12)))]));
  const header = Buffer.alloc(24);
  header.writeUInt32BE(0xa1b2c3d4, 0);
  header.writeUInt16BE(2, 4); header.writeUInt16BE(4, 6);
  header.writeUInt32BE(65535, 16); header.writeUInt32BE(1, 20);
  const parts = [header];
  packets.forEach((p, i) => {
    const rec = Buffer.alloc(16);
    rec.writeUInt32BE(1767000000 + i, 0);
    rec.writeUInt32BE(p.length, 8);
    rec.writeUInt32BE(p.length, 12);
    parts.push(rec, p);
  });
  return Buffer.concat(parts);
}

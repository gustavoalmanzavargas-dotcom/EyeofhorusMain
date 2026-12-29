#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 6 SIEM/scale/threat-map depth E2E:
//  * perimeter blocklist export (pfSense/OPNsense/iptables/nftables/plain/JSON,
//    whitelist + non-public exclusion, viewer denial) -- export-only
//  * GeoIP keyless lookup + local private/documentation classification,
//    IOC geo enrichment accounting
//  * correlation rule pack 1.1.0 (76 rules / 25 decoders) firing on telemetry
//  * log-source health: HEALTHY vs DEAD + dead-source alert + cooldown
//  * cold-storage archival to a mock S3-compatible endpoint (SigV4 PUT,
//    gzip NDJSON, read-back SHA-256 verify, prune only after verify)
//  * saved-search sharing (private/shared/instance, owner-only edit/delete)
// Boots the built server on a throwaway DB. Public GeoIP lookup is
// network-dependent, so it asserts honest labelling, not a location.
// Run: npm run build && node scripts/siem-scale-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';
import zlib from 'zlib';

const PORT = 3446, BASE = `http://127.0.0.1:${PORT}`;
// Mock S3-compatible endpoint: stores objects, records SigV4 headers.
const s3Objects = new Map(); const s3Auth = [];
const s3 = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    s3Auth.push(req.headers.authorization || '');
    if (req.method === 'PUT') { s3Objects.set(req.url, Buffer.concat(chunks)); res.writeHead(200); res.end(); }
    else if (req.method === 'GET' && s3Objects.has(req.url)) {
      res.writeHead(200, { 'Content-Type': 'application/gzip' }); res.end(s3Objects.get(req.url));
    } else { res.writeHead(404); res.end('NoSuchKey'); }
  });
});
await new Promise((r) => s3.listen(0, '127.0.0.1', r));
const s3Port = s3.address().port;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p6c-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  EVENT_ARCHIVE_DIR: path.join(tmp, 'archive'),
  OUTBOUND_ALLOW_HOSTS: '127.0.0.1',
  COLD_ARCHIVE_S3_ACCESS_KEY: 'test-access-key',
  COLD_ARCHIVE_S3_SECRET_KEY: 'test-secret-key',
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex') };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, token, body) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!admin, log.slice(-300));
  await req('POST', '/api/users', admin, { email: 'op@example.com', password: 'Operator123!', role: 'operator' });
  await req('POST', '/api/users', admin, { email: 'view@example.com', password: 'Viewer123!', role: 'viewer' });
  const op = (await req('POST', '/api/auth/login', null,
    { email: 'op@example.com', password: 'Operator123!' })).json.token;
  const viewer = (await req('POST', '/api/auth/login', null,
    { email: 'view@example.com', password: 'Viewer123!' })).json.token;
  check('operator + viewer logins', !!op && !!viewer);

  // --- Perimeter blocklist export ---
  await req('POST', '/api/threat-feed/iocs', admin, { iocs: [
    { type: 'ip', value: '45.155.204.10', threatType: 'Botnet C2', severity: 'CRITICAL' },
    { type: 'cidr', value: '91.240.118.0/24', threatType: 'Hijacked Netblock', severity: 'HIGH' },
    { type: 'domain', value: 'evil-c2.example.com', threatType: 'C2', severity: 'HIGH' },
    { type: 'ip', value: '10.9.8.7', threatType: 'Internal', severity: 'HIGH' },
  ] });
  await req('POST', '/api/ip-lists/blacklist', admin, { ip: '185.220.101.5' });
  await req('POST', '/api/ip-lists/whitelist', admin, { ip: '45.155.204.10' });
  const summary = await req('GET', '/api/perimeter/blocklist', admin);
  check('blocklist summary honest export-only',
    summary.status === 200 && summary.json.formats.includes('nftables') &&
    /Export-only/.test(summary.json.note), JSON.stringify(summary.json).slice(0, 200));
  const pf = await req('GET', '/api/perimeter/blocklist/export?format=pfsense&source=both', admin);
  check('pfSense export: cidr+blacklist in, whitelisted/private/domain out',
    pf.status === 200 && pf.text.includes('91.240.118.0/24') && pf.text.includes('185.220.101.5') &&
    !pf.text.includes('45.155.204.10') && !pf.text.includes('10.9.8.7') &&
    !pf.text.includes('evil-c2') && /Export-only/.test(pf.text), pf.text.slice(0, 300));
  check('export counts in headers',
    pf.headers.get('x-blocklist-included') === '2' && Number(pf.headers.get('x-blocklist-skipped')) >= 3,
    `${pf.headers.get('x-blocklist-included')}/${pf.headers.get('x-blocklist-skipped')}`);
  await req('DELETE', '/api/ip-lists/whitelist/45.155.204.10', admin);
  const ipt = await req('GET', '/api/perimeter/blocklist/export?format=iptables&source=iocs', admin);
  check('iptables export is ipset script with IOC ip',
    ipt.text.includes('ipset create -exist eyeofhorus_block hash:net') &&
    ipt.text.includes('ipset add -exist eyeofhorus_block 45.155.204.10') &&
    ipt.text.includes('--match-set eyeofhorus_block'), ipt.text.slice(0, 200));
  const nft = await req('GET', '/api/perimeter/blocklist/export?format=nftables&source=both', admin);
  check('nftables export has interval set + drop chains',
    nft.text.includes('table inet eyeofhorus') && nft.text.includes('flags interval') &&
    nft.text.includes('91.240.118.0/24') && nft.text.includes('ip saddr @blocklist drop'));
  const opn = await req('GET', '/api/perimeter/blocklist/export?format=opnsense&source=blacklist', admin);
  check('OPNsense blacklist-only export', opn.text.includes('185.220.101.5') && !opn.text.includes('45.155.204.10'));
  const js = await req('GET', '/api/perimeter/blocklist/export?format=json&source=both', admin);
  check('JSON export parses with entries', js.json?.count >= 3 && js.json.entries.includes('45.155.204.10'));
  check('bad format 400', (await req('GET', '/api/perimeter/blocklist/export?format=cisco', admin)).status === 400);
  check('viewer cannot export blocklist',
    (await req('GET', '/api/perimeter/blocklist/export?format=pfsense', viewer)).status === 403);
  check('unauthenticated export 401',
    (await req('GET', '/api/perimeter/blocklist/export?format=pfsense', null)).status === 401);

  // --- GeoIP ---
  const geoPriv = await req('GET', '/api/geoip/lookup?ip=10.0.0.5', admin);
  check('private IP classified locally, no invented location',
    geoPriv.json.results[0].scope === 'private' && geoPriv.json.results[0].lat === null &&
    geoPriv.json.results[0].source === 'local-classification', JSON.stringify(geoPriv.json.results[0]));
  const geoDoc = await req('GET', '/api/geoip/lookup?ip=203.0.113.10', admin);
  check('documentation range classified honestly',
    geoDoc.json.results[0].scope === 'documentation' && geoDoc.json.results[0].accuracy === 'none');
  const geoPub = await req('POST', '/api/geoip/lookup', admin, { ips: ['8.8.8.8'] });
  const pub = geoPub.json.results[0];
  check('public IP lookup labelled with source + accuracy',
    pub.scope === 'public' && /ip-api/.test(pub.source) &&
    ['city', 'country-centroid', 'none'].includes(pub.accuracy) &&
    (pub.accuracy === 'none' ? pub.lat === null : typeof pub.lat === 'number'),
    JSON.stringify(pub));
  const enrich = await req('POST', '/api/threat-feed/geo/enrich', admin, { limit: 50 });
  check('IOC geo enrich accounting adds up',
    enrich.status === 200 && enrich.json.attempted >= 1 &&
    enrich.json.enriched + enrich.json.unlocated + enrich.json.nonPublic === enrich.json.attempted,
    JSON.stringify(enrich.json));

  // --- Correlation pack 1.1.0 ---
  const lib = await req('GET', '/api/siem/library', admin);
  check('library pack 1.1.0: 76 rules / 25 decoders',
    lib.json.rulePack.version === '1.1.0' && lib.json.rulePack.count === 76 &&
    lib.json.decoderPack.count === 25,
    JSON.stringify({ r: lib.json.rulePack, d: lib.json.decoderPack }).slice(0, 200));
  const install = await req('POST', '/api/siem/library/install', admin, {});
  check('library install', install.status === 201 && install.json.rulesInstalled === 76 && install.json.decodersInstalled === 25, JSON.stringify(install.json).slice(0, 200));
  const ingest = (message, extra = {}) => req('POST', '/api/ingest/events', admin,
    { message, host: { name: 'ws-1' }, level: 3, ...extra });
  await ingest('xmrig stratum+tcp://pool.example:3333 mining started');
  await ingest('webshell cmd.aspx uploaded to wwwroot');
  for (let i = 0; i < 5; i++)
    await ingest('MFA push prompt sent to user', { user: { name: 'alice' } });
  const alerts = (await req('GET', '/api/security-events?limit=200', admin)).json;
  const rulesFired = alerts.map((a) => a.rule);
  check('new MITRE rules fire (mining T1496, webshell T1505.003)',
    alerts.some((a) => a.technique === 'T1496') && alerts.some((a) => a.technique === 'T1505.003'),
    rulesFired.join(' | ').slice(0, 300));
  check('MFA fatigue threshold rule fires at 5 (T1621)',
    alerts.some((a) => a.technique === 'T1621'), rulesFired.join(' | ').slice(0, 300));
  const decTest = await req('POST', '/api/siem/library/test', admin, {
    samples: ['{"event_type":"alert","src_ip":"45.155.204.10","dest_ip":"10.0.0.9","src_port":4444,"dest_port":443,"alert":{"signature":"ET MALWARE Test","category":"Malware"}}'],
  });
  check('Suricata EVE decoder extracts src/dst',
    decTest.status === 200 && decTest.json.results[0].decoderMatched === 'Suricata EVE JSON (text)' && decTest.json.results[0].sourceIp === '45.155.204.10',
    JSON.stringify(decTest.json).slice(0, 300));

  // --- Log-source health / dead-source alerting ---
  const healthy = await req('POST', '/api/data-health/sources', admin,
    { name: 'REST ingest', source: 'rest', expectedIntervalMinutes: 60 });
  check('recently-seen source HEALTHY', healthy.status === 201 && healthy.json.status === 'HEALTHY',
    JSON.stringify(healthy.json));
  check('invalid source registration 400',
    (await req('POST', '/api/data-health/sources', admin, { name: 'x' })).status === 400);
  const dead = await req('POST', '/api/data-health/sources', admin,
    { name: 'Branch syslog', source: 'syslog-udp-branch', expectedIntervalMinutes: 0.01 });
  check('new silent source starts NEVER_SEEN', dead.json.status === 'NEVER_SEEN', JSON.stringify(dead.json));
  await new Promise((r) => setTimeout(r, 2600)); // > 3 x 0.01min
  const check1 = await req('POST', '/api/data-health/sources/check', admin, {});
  check('silent source DEAD + alert created',
    check1.json.dead >= 1 && check1.json.alertsCreated.length >= 1 &&
    check1.json.sources.find((x) => x.id === dead.json.id)?.status === 'DEAD',
    JSON.stringify(check1.json).slice(0, 300));
  const deadAlerts = (await req('GET', '/api/security-events?search=Log%20Source%20Dead', admin)).json;
  check('dead-source alert in SOC queue (T1562)',
    deadAlerts.some((a) => a.rule === 'Log Source Dead (no telemetry)' && a.technique === 'T1562'));
  const check2 = await req('POST', '/api/data-health/sources/check', admin, {});
  check('cooldown suppresses repeat dead-source alert', check2.json.alertsCreated.length === 0);
  const dh = await req('GET', '/api/data-health', admin);
  check('data-health carries expectedSources + dead count',
    Array.isArray(dh.json.expectedSources) && dh.json.deadSources >= 1);
  check('delete expected source',
    (await req('DELETE', `/api/data-health/sources/${dead.json.id}`, admin)).status === 200);

  // --- Cold-storage archival (mock S3) ---
  const cold0 = await req('GET', '/api/data-health/cold-archive', admin);
  check('cold archive not-configured honestly before config',
    cold0.json.configured === false && cold0.json.problems.length >= 1, JSON.stringify(cold0.json));
  check('cold run refused 501 when not configured',
    (await req('POST', '/api/data-health/cold-archive/run', admin, {})).status === 501);
  check('cold config http non-loopback refused',
    (await req('PUT', '/api/config', admin, { coldArchive: {
      enabled: true, endpoint: 'http://s3.example.com', bucket: 'b' } })).status === 400);
  const cfg = await req('PUT', '/api/config', admin, {
    logRetentionDays: 365,
    coldArchive: { enabled: true, endpoint: `http://127.0.0.1:${s3Port}`,
      bucket: 'cold-bucket', region: 'us-east-1', prefix: 'eyeofhorus/cold-archive/' },
  });
  check('cold config saved', cfg.status === 200 && cfg.json.coldArchive?.bucket === 'cold-bucket',
    JSON.stringify(cfg.json.coldArchive));
  const oldTs = new Date(Date.now() - 100 * 864e5).toISOString();
  await ingest('ancient event for cold archive', { timestamp: oldTs, level: 2 });
  const coldRun = await req('POST', '/api/data-health/cold-archive/run', op,
    { olderThanDays: 90, prune: true });
  check('operator cannot run cold archive', coldRun.status === 403);
  const cold = await req('POST', '/api/data-health/cold-archive/run', admin,
    { olderThanDays: 90, prune: true });
  check('cold upload verified + pruned',
    cold.status === 200 && cold.json.verified === true && cold.json.eventsArchived >= 1 &&
    cold.json.pruned >= 1 && cold.json.sha256 === cold.json.verifiedSha256,
    JSON.stringify(cold.json).slice(0, 300));
  const stored = [...s3Objects.values()][0];
  const plain = stored ? zlib.gunzipSync(stored).toString('utf8') : '';
  check('mock S3 received gzip NDJSON with the old event',
    plain.includes('ancient event for cold archive'));
  check('S3 requests SigV4-signed with env credentials',
    s3Auth.length >= 2 && s3Auth.every((a) => a.startsWith('AWS4-HMAC-SHA256 Credential=test-access-key/')),
    s3Auth[0] || 'none');
  const afterSearch = await req('GET', '/api/horus-search/events?search=ancient%20event', admin);
  check('pruned event gone from hot store', afterSearch.json.length === 0);
  const lifecycle = await req('GET', '/api/data-lifecycle', admin);
  check('lifecycle COLD tier reflects S3 config',
    lifecycle.json.find((t) => t.tier === 'COLD')?.storageMedium.includes('cold-bucket'),
    JSON.stringify(lifecycle.json.find((t) => t.tier === 'COLD')));

  // --- Saved-search sharing ---
  const priv = await req('POST', '/api/horus-search/saved-queries', admin,
    { name: 'Admin private hunt', query: 'FROM endpoint.events | LIMIT 5', visibility: 'private' });
  check('create private saved query (owner = account)',
    priv.status === 201 && priv.json.ownerEmail === 'admin@example.com' && priv.json.visibility === 'private');
  let opList = (await req('GET', '/api/horus-search/saved-queries', op)).json;
  check('private query invisible to operator', !opList.some((q) => q.id === priv.json.id));
  check('invalid sharedWith 400',
    (await req('POST', `/api/horus-search/saved-queries/${priv.json.id}/share`, admin,
      { visibility: 'shared', sharedWith: ['not-an-email'] })).status === 400);
  const shared = await req('POST', `/api/horus-search/saved-queries/${priv.json.id}/share`, admin,
    { visibility: 'shared', sharedWith: ['op@example.com'] });
  check('share with operator', shared.status === 200 && shared.json.sharedWith.includes('op@example.com'));
  opList = (await req('GET', '/api/horus-search/saved-queries', op)).json;
  check('shared query visible to operator, not mine',
    opList.some((q) => q.id === priv.json.id && q.mine === false && q.canEdit === false));
  const viewList = (await req('GET', '/api/horus-search/saved-queries', viewer)).json;
  check('shared query invisible to non-recipient viewer',
    !viewList.some((q) => q.id === priv.json.id));
  const run = await req('POST', `/api/horus-search/saved-queries/${priv.json.id}/run`, op, {});
  check('recipient can run shared query, run counted',
    run.status === 200 && run.json.savedQuery.runCount === 1 && run.json.result !== undefined,
    JSON.stringify(run.json).slice(0, 200));
  check('recipient cannot edit/delete owner query',
    (await req('PUT', `/api/horus-search/saved-queries/${priv.json.id}`, op, { name: 'hijack' })).status === 403 &&
    (await req('DELETE', `/api/horus-search/saved-queries/${priv.json.id}`, op)).status === 403);
  const own = await req('POST', '/api/horus-search/saved-queries', op,
    { name: 'Operator hunt', query: 'FROM endpoint.events | LIMIT 3', visibility: 'instance' });
  const adminList = (await req('GET', '/api/horus-search/saved-queries', admin)).json;
  check('instance query visible to admin', adminList.some((q) => q.id === own.json.id));
  check('owner can delete own query',
    (await req('DELETE', `/api/horus-search/saved-queries/${own.json.id}`, op)).status === 200);
  check('saved query validation 400',
    (await req('POST', '/api/horus-search/saved-queries', admin, { name: 'x' })).status === 400);
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
  s3.close();
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

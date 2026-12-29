#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 9C E2E (functional depth, no credentials/machines needed):
//  1. IPv6 end to end: IOC import/canonicalization (ip + CIDR, mapped
//     unwrap, invalid refused), ingest + message-embedded matching,
//     instance blacklist/whitelist + fleet command, perimeter blocklist
//     export (plain/iptables/nftables/JSON) with whitelist + non-public
//     overlap exclusion, STIX ipv6-addr, GeoIP local classification.
//  2. Agent offline-queue durability: persisted realtime queue restored
//     and delivered after restart, realtime events queued to disk while
//     the console is down, FIM flush race (event queued mid-flush
//     survives), corrupt state file quarantined not silently emptied.
//  3. Ingest persist shape fast path durability: in-place alert
//     mutation (acknowledge) and prepended alerts survive restart.
// Run: npm run build && node scripts/phase9-depth-e2e.mjs
import { spawn } from 'child_process';
import http from 'http';
import fs from 'fs'; import os from 'os'; import path from 'path';

const PORT = 3496, BASE = `http://127.0.0.1:${PORT}`;
const STUB_PORT = 3497;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p9c-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5596', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase9-depth-e2e-secret-0123456789abcdef',
  AGENT_ENROLLMENT_KEY: 'enroll-key-p9c',
  ALLOW_PRIVATE_OUTBOUND: 'true', ALLOW_HTTP_OUTBOUND: 'true',
  NEURAL_ENABLED: 'false' };
delete env.GEMINI_API_KEY;

let srv = null, log = '';
function start() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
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
async function req(method, p, { token, key, body } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(key ? { 'x-agent-key': key } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
async function waitReady() {
  for (let i = 0; i < 120; i++) {
    try { const r = await req('GET', '/api/health'); if (r.status === 200) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const login = async () =>
  (await req('POST', '/api/auth/login', { body: { email: 'admin@example.com', password: 'AdminPass123!' } })).json?.token;

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  const admin = await login();
  check('admin login', !!admin);

  // ---- 1. IPv6 IOC import / canonicalization ----
  const imp = await req('POST', '/api/threat-feed/iocs', { token: admin, body: { iocs: [
    '2001:0DB8:0000:0000:0000:0000:0000:0001',       // documentation v6, expanded
    '2606:4700:4700::1111',                          // public v6 exact
    '2001:4860:4860::/48',                           // public v6 CIDR (host bits zeroed)
    '2001:4860:4860:1234::99/48',                    // same CIDR, host bits set -> canonical dup
    '::ffff:198.51.100.23',                          // mapped -> 198.51.100.23
    '198.51.100.0/24',                               // v4 CIDR
    'fd00::5',                                       // ULA (non-public)
    'fe80::1',                                       // link-local (non-public)
    '2001:db8:abcd::/48',                            // documentation CIDR (non-public)
    ':::dead',                                       // invalid
    '010.1.2.3',                                     // leading-zero v4 refused
    '2001:4860::1/129',                              // bits out of range
    'fe80::1%eth0',                                  // zone id refused
  ] } });
  check('ioc import accepted valid, rejected invalid',
    imp.status === 201 && imp.json.rejected.length === 4, JSON.stringify(imp.json));
  const iocs = (await req('GET', '/api/threat-feed/iocs?limit=100', { token: admin })).json.iocs;
  const values = iocs.map((i) => `${i.type}:${i.value}`);
  check('v6 canonicalized (RFC5952) + mapped unwrapped + cidr network form',
    values.includes('ip:2001:db8::1') && values.includes('ip:2606:4700:4700::1111') &&
    values.includes('cidr:2001:4860:4860::/48') && values.includes('ip:198.51.100.23'),
    values.join(','));
  check('host-bits CIDR deduped to one canonical entry',
    values.filter((v) => v === 'cidr:2001:4860:4860::/48').length === 1, values.join(','));

  const match = async (body) =>
    (await req('POST', '/api/threat-feed/match-test', { token: admin, body })).json;
  check('v6 source inside v6 CIDR matches',
    (await match({ sourceIp: '2001:4860:4860:9999::42' })).hits
      .some((h) => h.value === '2001:4860:4860::/48'));
  check('v6 exact match with expanded spelling',
    (await match({ sourceIp: '2606:4700:4700:0000:0000:0000:0000:1111' })).matched);
  check('mapped v6 source matches unwrapped v4 IOC',
    (await match({ sourceIp: '::ffff:198.51.100.23' })).hits
      .some((h) => h.value === '198.51.100.23'));
  check('v6 embedded in message matches',
    (await match({ message: 'connection from 2606:4700:4700::1111 port 443' })).matched);
  check('v4 embedded in message inside v4 CIDR matches',
    (await match({ message: 'scan from 198.51.100.200 seen' })).hits
      .some((h) => h.value === '198.51.100.0/24'));
  check('unrelated v6 does not match',
    !(await match({ sourceIp: '2001:4860:4861::1' })).matched);

  // Ingest path: v6 IOC hit raises a Threat Intel alert.
  const ing = await req('POST', '/api/ingest/events', { token: admin, body: {
    message: 'beacon to c2', level: 5, rule: 'Beacon', agentName: 'host-1',
    srcip: '2001:4860:4860::777' } });
  check('ingest v6 IOC hit alerted', ing.status === 201 &&
    JSON.stringify(ing.json).includes('Threat Intel'), JSON.stringify(ing.json).slice(0, 300));

  // ---- ip-lists v6 + fleet command ----
  const enroll = await req('POST', '/api/agents', { token: admin, body: {
    name: 'p9c-agent' } });
  check('agent enroll', enroll.status === 201 || enroll.status === 200,
    `${enroll.status} ${JSON.stringify(enroll.json).slice(0, 200)}`);
  const bl = await req('POST', '/api/ip-lists/blacklist', { token: admin,
    body: { ip: '2606:4700:4700:0000:0000:0000:0000:2222' } });
  check('blacklist v6 stored canonical + fleet command queued',
    bl.status === 200 && bl.json.blacklist.includes('2606:4700:4700::2222') &&
    bl.json.enforcement.queued >= 1, JSON.stringify(bl.json).slice(0, 300));
  const blDup = await req('POST', '/api/ip-lists/blacklist', { token: admin,
    body: { ip: '2606:4700:4700::2222' } });
  check('blacklist v6 spelling variant is same entry', blDup.json.alreadyListed === true);
  const blBad = await req('POST', '/api/ip-lists/blacklist', { token: admin,
    body: { ip: '::ffff:999.1.1.1' } });
  check('blacklist invalid v6 refused 400', blBad.status === 400);
  const wl = await req('POST', '/api/ip-lists/whitelist', { token: admin,
    body: { ip: '2001:4860:4860::53' } });
  check('whitelist v6 stored canonical', wl.json.whitelist.includes('2001:4860:4860::53'));
  // Ingest from blacklisted v6 (variant spelling) raises level.
  const ingBl = await req('POST', '/api/ingest/events', { token: admin, body: {
    message: 'probe', level: 3, rule: 'Probe', agentName: 'host-1',
    srcip: '2606:4700:4700:0:0:0:0:2222' } });
  check('blacklisted v6 source level raised on ingest',
    ingBl.status === 201 && (ingBl.json.level >= 12 ||
      (ingBl.json.alerts || []).some((a) => a.level >= 12)),
    JSON.stringify(ingBl.json).slice(0, 300));

  // ---- perimeter blocklist export ----
  const plain = await req('GET', '/api/perimeter/blocklist/export?format=plain&source=both',
    { token: admin });
  check('plain export includes public v6 ip+cidr+blacklist, excludes non-public',
    plain.text.includes('2606:4700:4700::1111') &&
    plain.text.includes('2001:4860:4860::/48') === false && // covers whitelisted ::53
    plain.text.includes('2606:4700:4700::2222') &&
    !plain.text.includes('fd00::5') && !plain.text.includes('fe80::1') &&
    !plain.text.includes('2001:db8'), plain.text);
  const ipt = await req('GET', '/api/perimeter/blocklist/export?format=iptables&source=both',
    { token: admin });
  check('iptables export has inet6 ipset + ip6tables rules for v6',
    ipt.text.includes('family inet6') && ipt.text.includes('ip6tables') &&
    ipt.text.includes('eyeofhorus_block6') && ipt.text.includes('2606:4700:4700::1111'),
    ipt.text.slice(0, 400));
  const nft = await req('GET', '/api/perimeter/blocklist/export?format=nftables&source=both',
    { token: admin });
  check('nftables export has ipv6_addr set + ip6 saddr rule',
    nft.text.includes('type ipv6_addr') && nft.text.includes('ip6 saddr @blocklist6 drop'),
    nft.text.slice(0, 400));
  const jsonExp = await req('GET', '/api/perimeter/blocklist/export?format=json&source=both',
    { token: admin });
  check('json export entries canonical v6 present',
    (jsonExp.json.entries || []).includes('2606:4700:4700::1111'));

  // ---- STIX + GeoIP classification ----
  const stix = await req('GET', '/api/threat-feed/export/stix', { token: admin });
  check('STIX uses ipv6-addr for v6 indicators',
    stix.text.includes("[ipv6-addr:value = '2606:4700:4700::1111']") &&
    stix.text.includes("[ipv6-addr:value ISSUBSET '2001:4860:4860::/48']"),
    stix.text.slice(0, 300));
  const geo = await req('POST', '/api/geoip/lookup', { token: admin,
    body: { ips: ['fd00::5', 'fe80::1', 'not-an-ip'] } });
  const geoText = JSON.stringify(geo.json);
  check('geoip v6 non-public classified locally, invalid labelled',
    geoText.includes('private') && geoText.includes('link-local') &&
    geoText.includes('invalid'), geoText.slice(0, 400));

  // ---- 3. persist shape fast path durability ----
  const batch = Array.from({ length: 500 }, (_, i) => ({
    message: `p9c event ${i}`, level: 5, rule: 'P9C', agentName: 'host-1',
    srcip: '198.51.100.7' }));
  const seeded = await req('POST', '/api/ingest/events', { token: admin, body: { events: batch } });
  check('seed 500 alerting events', seeded.status === 201, String(seeded.status));
  const alerts1 = await req('GET', '/api/security-events?limit=5', { token: admin });
  const target = (alerts1.json.alerts || alerts1.json)[0];
  const ack = await req('POST', `/api/security-events/${target.id}/acknowledge`,
    { token: admin, body: { status: 'Acknowledged', note: 'p9c ack' } });
  check('acknowledge old alert (in-place mutation)', ack.status === 200, String(ack.status));
  const single = await req('POST', '/api/ingest/events', { token: admin, body: {
    message: 'p9c single after ack', level: 5, rule: 'P9C', agentName: 'host-1' } });
  check('single ingest after ack', single.status === 201);
  await stop(); start();
  check('server restarts', await waitReady(), log.slice(-300));
  const admin2 = await login();
  const alerts2 = await req('GET', '/api/security-events?limit=1000', { token: admin2 });
  const list2 = alerts2.json.alerts || alerts2.json;
  const acked = list2.find((a) => a.id === target.id);
  check('ack mutation + prepended alert survive restart (shape path durable)',
    acked?.status === 'Acknowledged' &&
    list2.some((a) => JSON.stringify(a).includes('p9c single after ack')),
    `acked=${JSON.stringify(acked).slice(0, 200)} total=${list2.length}`);
  const iocsAfter = (await req('GET', '/api/threat-feed/iocs?limit=100', { token: admin2 })).json.iocs;
  check('v6 IOCs survive restart',
    iocsAfter.some((i) => i.value === '2001:4860:4860::/48'));
  await stop();

  // ---- 2. Agent offline-queue durability (stub console) ----
  const received = [];
  let delayTelemetryMs = 0;
  const stub = http.createServer((rq, rs) => {
    let body = '';
    rq.on('data', (d) => { body += d; });
    rq.on('end', async () => {
      let json = null; try { json = JSON.parse(body); } catch {}
      received.push({ url: rq.url, json });
      if (delayTelemetryMs && rq.url.includes('/telemetry') && json?.kind === 'fim')
        await sleep(delayTelemetryMs);
      rs.writeHead(200, { 'Content-Type': 'application/json' });
      rs.end(JSON.stringify({ ok: true, commands: [] }));
    });
  });
  await new Promise((r) => stub.listen(STUB_PORT, '127.0.0.1', r));
  const agentDir = path.join(tmp, 'agent');
  const stateDir = path.join(agentDir, 'state');
  fs.mkdirSync(stateDir, { recursive: true });
  const cfgPath = path.join(agentDir, 'config.json');
  const writeCfg = (server) => fs.writeFileSync(cfgPath, JSON.stringify({
    server, key: 'agent-key-p9c', agentId: 'agent-p9c', stateDir,
    statusPort: 0, watchdog: false, pollSec: 2, heartbeatSec: 60,
    inventorySec: 3600, scanIntervalHours: 999, scaIntervalHours: 999,
    signatureIntervalHours: 999, fimIntervalSec: 3600,
    fimPaths: [path.join(agentDir, 'watched.txt')],
    scanPaths: [agentDir], dnsHostsPath: path.join(agentDir, 'hosts'),
  }));
  fs.writeFileSync(path.join(agentDir, 'watched.txt'), 'x');
  const runAgent = (args, timeoutMs = 30000) => new Promise((resolve) => {
    const p = spawn('node', ['agent/eyeofhorus-agent.mjs', ...args, '--config', cfgPath],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    p.stdout.on('data', (d) => { out += d; });
    p.stderr.on('data', (d) => { err += d; });
    const t = setTimeout(() => { p.kill('SIGKILL'); }, timeoutMs);
    p.once('exit', (code) => { clearTimeout(t); resolve({ code, out, err }); });
  });

  // 2a. Persisted realtime queue restored + delivered on next start.
  writeCfg(`http://127.0.0.1:${STUB_PORT}`);
  fs.writeFileSync(path.join(stateDir, 'realtime-queue.json'), JSON.stringify([
    { kind: 'realtime-file', severity: 8, detail: 'p9c restored event A', _qid: 'q-a' },
    { kind: 'realtime-file', severity: 7, detail: 'p9c restored event B (legacy, no qid)' },
  ]));
  const watchDir = path.join(tmp, 'watch');
  fs.mkdirSync(watchDir, { recursive: true });
  const rt1 = await runAgent(['realtime-watch', watchDir, '--seconds', '1']);
  const prevEvents = received.filter((r) => r.url.includes('/prevention-event'))
    .flatMap((r) => r.json?.events || []);
  check('realtime queue restored after restart and delivered (qids stripped)',
    prevEvents.some((e) => e.detail.includes('restored event A') && !('_qid' in e)) &&
    prevEvents.some((e) => e.detail.includes('restored event B')),
    JSON.stringify(prevEvents).slice(0, 300) + rt1.err.slice(-200));
  check('realtime queue file emptied after delivery',
    JSON.parse(fs.readFileSync(path.join(stateDir, 'realtime-queue.json'), 'utf8')).length === 0);

  // 2b. Console down: realtime event persists to disk, delivered later.
  writeCfg('http://127.0.0.1:9');
  const rt2Promise = runAgent(['realtime-watch', watchDir, '--seconds', '4']);
  await sleep(1200);
  fs.writeFileSync(path.join(watchDir, 'evil-p9c.sh'), '#!/bin/sh\necho p9c\n');
  await rt2Promise;
  const queuedOffline = JSON.parse(
    fs.readFileSync(path.join(stateDir, 'realtime-queue.json'), 'utf8'));
  check('realtime event queued to disk while console down',
    queuedOffline.some((e) => JSON.stringify(e).includes('evil-p9c.sh')),
    JSON.stringify(queuedOffline).slice(0, 300));
  received.length = 0;
  writeCfg(`http://127.0.0.1:${STUB_PORT}`);
  await runAgent(['realtime-watch', watchDir, '--seconds', '1']);
  const deliveredLater = received.filter((r) => r.url.includes('/prevention-event'))
    .flatMap((r) => r.json?.events || []);
  check('offline realtime event delivered after console returns',
    deliveredLater.some((e) => JSON.stringify(e).includes('evil-p9c.sh')),
    JSON.stringify(deliveredLater).slice(0, 300));

  // 2c. FIM flush race: event queued mid-flush survives.
  fs.writeFileSync(path.join(stateDir, 'fim-queue.json'), JSON.stringify([
    { type: 'Modified', file: '/etc/passwd', _qid: 'fim-1' }]));
  delayTelemetryMs = 1500;
  received.length = 0;
  const daemon = spawn('node', ['agent/eyeofhorus-agent.mjs', 'run', '--config', cfgPath],
    { stdio: ['ignore', 'pipe', 'pipe'] });
  let daemonLog = '';
  daemon.stdout.on('data', (d) => { daemonLog += d; });
  daemon.stderr.on('data', (d) => { daemonLog += d; });
  // Wait until the delayed fim telemetry is in flight, then queue another
  // event exactly as queueAppend would (same file shape, with _qid).
  for (let i = 0; i < 60 && !received.some((r) => r.json?.kind === 'fim'); i++) await sleep(250);
  const fimFile = path.join(stateDir, 'fim-queue.json');
  const midFlush = JSON.parse(fs.readFileSync(fimFile, 'utf8'));
  midFlush.push({ type: 'Modified', file: '/etc/shadow', _qid: 'fim-2' });
  fs.writeFileSync(fimFile, JSON.stringify(midFlush));
  await sleep(2500);
  daemon.kill('SIGKILL');
  const fimAfter = JSON.parse(fs.readFileSync(fimFile, 'utf8'));
  check('fim flush delivered snapshot, mid-flush queued event survived',
    received.some((r) => r.json?.kind === 'fim' &&
      JSON.stringify(r.json.events).includes('/etc/passwd')) &&
    fimAfter.length === 1 && fimAfter[0]._qid === 'fim-2',
    `after=${JSON.stringify(fimAfter)} log=${daemonLog.slice(-300)}`);
  delayTelemetryMs = 0;

  // 2d. Corrupt queue file quarantined, not silently emptied/overwritten.
  writeCfg('http://127.0.0.1:9'); // console down: tamper report queues locally
  fs.writeFileSync(path.join(stateDir, 'tamper-queue.json'), '{torn-json');
  await runAgent(['stop']); // refused (exit 3) + queued via queueAppend
  const quarantined = fs.readdirSync(stateDir)
    .filter((f) => f.startsWith('tamper-queue.json.corrupt-'));
  check('corrupt state file quarantined with evidence preserved',
    quarantined.length === 1 &&
    fs.readFileSync(path.join(stateDir, quarantined[0]), 'utf8') === '{torn-json',
    fs.readdirSync(stateDir).join(','));
  stub.close();
} catch (e) {
  fail++;
  console.log('FAIL exception', e?.stack || e, log.slice(-500));
} finally {
  await stop();
}
console.log(`\nphase9-depth: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

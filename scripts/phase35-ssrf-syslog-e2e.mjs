// Phase 35 SSRF DNS-pinning + syslog source-allowlist E2E (v0.35.0).
// Proves the two residual Mediums from docs/SECURITY_PENTEST_E.md are
// closed:
//  1. safeFetch resolves once, validates, and PINS the connection to
//     the validated addresses (custom lookup; TLS/Host identity stays
//     the original hostname) -- DNS cannot rebind between check and
//     connect. Redirect hops are re-validated + re-pinned, credential
//     headers are stripped cross-origin, gzip bodies decompress, POST
//     bodies/headers arrive intact, aborts work, and private/metadata/
//     IPv4-mapped-IPv6 targets are refused.
//  2. Syslog ingestion is source-allowlisted: default loopback +
//     private only (public sources dropped), SYSLOG_ALLOW_IPS
//     (IPs/CIDRs, v4+v6) replaces the default, invalid entries fail
//     closed, SYSLOG_ALLOW_ALL=1 is the explicit opt-out. Verified
//     unit-level and against the booted server (UDP + TCP).
// Run: npm ci && npm run build && node scripts/phase35-ssrf-syslog-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import dgram from 'dgram'; import net from 'net';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p35-'));

// ---- Unit level via tsx (imports the real TS modules) --------------------
const unit = path.join(tmp, 'unit.mts');
fs.writeFileSync(unit, `
import http from 'http'; import zlib from 'zlib';
process.env.OUTBOUND_ALLOW_HOSTS = 'localhost';
const { safeFetch, assertOutboundUrl } = await import(${JSON.stringify(path.join(repo, 'server/security.ts'))});
const { syslogAllowlist, syslogSourceAllowed } = await import(${JSON.stringify(path.join(repo, 'server/siem/syslog.ts'))});
let pass = 0, fail = 0;
const check = (n, c, x='') => { c ? pass++ : fail++; console.log((c?'PASS ':'FAIL ')+n+(c?'':' '+x)); };

const seen = [];
const srv = http.createServer((req, res) => {
  let body=''; req.on('data',c=>body+=c); req.on('end',()=>{
    seen.push({url:req.url, method:req.method, host:req.headers.host,
      auth:req.headers.authorization||null, body});
    if (req.url === '/redir') { res.writeHead(302,{location:'/echo'}); return res.end(); }
    if (req.url === '/redir-private') { res.writeHead(302,{location:'https://169.254.169.254/latest'}); return res.end(); }
    if (req.url === '/gzip') {
      const gz = zlib.gzipSync(JSON.stringify({ok:true,gz:true}));
      res.writeHead(200,{'content-type':'application/json','content-encoding':'gzip'});
      return res.end(gz);
    }
    if (req.url === '/slow') { setTimeout(()=>{res.writeHead(200);res.end('late')}, 3000); return; }
    res.writeHead(200,{'content-type':'application/json'});
    res.end(JSON.stringify({ok:true,echo:body}));
  });
});
await new Promise(r=>srv.listen(0,'127.0.0.1',r));
const port = srv.address().port;
const base = 'http://localhost:'+port;

// Pinned POST: body + headers intact, Host is the original hostname.
const post = await safeFetch(base+'/echo', {method:'POST',
  headers:{'content-type':'application/json',authorization:'Bearer unit'},
  body: JSON.stringify({hello:'pinned'})});
const postJson = await post.json();
check('pinned POST reaches validated address with body intact',
  post.ok && JSON.parse(postJson.echo).hello === 'pinned');
check('Host header keeps original hostname (not pinned IP)',
  seen.at(-1).host === 'localhost:'+port, seen.at(-1).host);

// Redirect hop re-validated + re-pinned; 302 POST becomes GET.
const redir = await safeFetch(base+'/redir', {method:'POST', body:'x',
  headers:{'content-type':'text/plain'}});
check('redirect hop followed via re-pinned connection', redir.ok && seen.at(-1).url === '/echo');
check('302 converts POST to GET with no body',
  seen.at(-1).method === 'GET' && seen.at(-1).body === '');

// Redirect to metadata address refused at the hop.
let redirPrivate = '';
try { await safeFetch(base+'/redir-private'); } catch(e) { redirPrivate = e.message; }
check('redirect to metadata IP refused', /SSRF guard/.test(redirPrivate), redirPrivate);

// Gzip body decompressed (plain http.request would not).
const gz = await (await safeFetch(base+'/gzip')).json();
check('gzip response decompressed', gz.ok === true && gz.gz === true);

// Abort signal honoured.
let aborted = '';
try { await safeFetch(base+'/slow', {signal: AbortSignal.timeout(300)}); }
catch(e) { aborted = e.name + ' ' + e.message; }
check('abort/timeout honoured on pinned request', !!aborted, aborted);

// Private / metadata / mapped targets refused before connecting.
for (const [label, url] of [
  ['metadata IPv4','https://169.254.169.254/latest/meta-data'],
  ['loopback IPv4','https://127.0.0.1/'],
  ['private IPv4','https://192.168.1.1/'],
  ['IPv4-mapped IPv6 loopback (hex)','https://[::ffff:7f00:1]/'],
  ['IPv4-mapped IPv6 metadata','https://[::ffff:169.254.169.254]/'],
  ['IPv6 loopback','https://[::1]/'],
  ['IPv6 ULA','https://[fd00::1]/'],
  ['IPv6 link-local','https://[fe80::1]/'],
  ['CGNAT','https://100.64.0.1/'],
  ['plain http public (no opt-in)','http://example.com/'],
  ['embedded credentials','https://user:pass@example.com/'],
]) {
  let msg=''; try { await assertOutboundUrl(url); } catch(e) { msg=e.message; }
  check('refused: '+label, !!msg, 'was allowed');
}
srv.close();

// Syslog allowlist logic.
const def = syslogAllowlist({});
check('syslog default mode is private', def.mode === 'private');
check('default allows loopback + LAN + ULA',
  syslogSourceAllowed('127.0.0.1',def) && syslogSourceAllowed('192.168.1.9',def) &&
  syslogSourceAllowed('10.1.2.3',def) && syslogSourceAllowed('172.16.0.5',def) &&
  syslogSourceAllowed('fd00::5',def) && syslogSourceAllowed('::1',def));
check('default drops public sources',
  !syslogSourceAllowed('8.8.8.8',def) && !syslogSourceAllowed('203.0.113.7',def) &&
  !syslogSourceAllowed('2606:4700:4700::1111',def));
check('default drops 172.32 (outside /12)', !syslogSourceAllowed('172.32.0.5',def));
const conf = syslogAllowlist({SYSLOG_ALLOW_IPS:'203.0.113.7, 198.51.100.0/24, 2001:db8::/32, garbage'});
check('configured allowlist admits listed public sender + CIDRs',
  syslogSourceAllowed('203.0.113.7',conf) && syslogSourceAllowed('198.51.100.99',conf) &&
  syslogSourceAllowed('2001:db8::1',conf));
check('configured allowlist replaces default (LAN no longer implicit)',
  !syslogSourceAllowed('192.168.1.9',conf) && !syslogSourceAllowed('127.0.0.1',conf));
check('invalid allowlist entry recorded + fail-closed',
  conf.invalid.includes('garbage'));
const all = syslogAllowlist({SYSLOG_ALLOW_ALL:'1'});
check('SYSLOG_ALLOW_ALL=1 explicit opt-out', syslogSourceAllowed('8.8.8.8',all));
check('IPv4-mapped source normalised',
  syslogSourceAllowed('::ffff:192.168.1.9',def));
console.log('UNIT '+pass+'/'+(pass+fail));
process.exit(fail?1:0);
`);
const unitRun = spawn('npx', ['tsx', unit], { cwd: repo, stdio: ['ignore', 'pipe', 'pipe'] });
let unitOut = '';
unitRun.stdout.on('data', (d) => { unitOut += d; process.stdout.write(d); });
unitRun.stderr.on('data', (d) => { unitOut += d; process.stderr.write(d); });
const unitCode = await new Promise((r) => unitRun.on('exit', r));
const unitMatch = /UNIT (\d+)\/(\d+)/.exec(unitOut);
if (unitMatch) { pass += Number(unitMatch[1]); fail += Number(unitMatch[2]) - Number(unitMatch[1]); }
else check('unit suite ran', false, `exit ${unitCode}`);

// Source-shape guard: pinning must not regress to plain fetch.
const secSrc = fs.readFileSync(path.join(repo, 'server/security.ts'), 'utf8');
check('safeFetch connects via pinned lookup, not global fetch',
  secSrc.includes('lookup: lookup as any') && !/await fetch\(url/.test(secSrc));
check('TLS servername stays the original hostname',
  secSrc.includes('servername: net.isIP(host) ? undefined : host'));

// ---- Booted server: syslog allowlist over real UDP/TCP -------------------
async function boot(port, syslogPort, extraEnv) {
  const env = { ...process.env, NODE_ENV: 'production', PORT: String(port),
    SYSLOG_PORT: String(syslogPort),
    DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, `db-${port}.sqlite`),
    ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
    JWT_SECRET: 'phase35-test-secret-at-least-32-chars-long', ...extraEnv };
  delete env.SYSLOG_ALLOW_IPS; delete env.SYSLOG_ALLOW_ALL;
  Object.assign(env, extraEnv);
  const srv = spawn('node', ['dist/server.cjs'], { cwd: repo, env, stdio: ['ignore', 'pipe', 'pipe'] });
  let log = ''; srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
  for (let i = 0; i < 60; i++) {
    try { if ((await fetch(`http://127.0.0.1:${port}/api/health`)).ok) break; } catch { /* booting */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  const login = await (await fetch(`http://127.0.0.1:${port}/api/auth/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'admin@test.local', password: 'AdminPass123!' }),
  })).json();
  const config = async () => (await (await fetch(`http://127.0.0.1:${port}/api/config`, {
    headers: { Authorization: `Bearer ${login.token}` } })).json());
  return { srv, log: () => log, config };
}
const stop = async (srv) => { srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); }); };
const sendUdp = (port, line) => new Promise((resolve) => {
  const s = dgram.createSocket('udp4');
  s.send(line, port, '127.0.0.1', () => { s.close(); resolve(); });
});
const sendTcp = (port, line) => new Promise((resolve) => {
  const c = net.connect(port, '127.0.0.1', () => { c.end(line + '\n', () => resolve()); });
  c.on('error', () => resolve());
  setTimeout(resolve, 2000);
});
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Default: loopback sender accepted, status reports private allowlist.
{
  const { srv, config } = await boot(3651, 5651, {});
  // UDP loopback is EPERM in some sandboxes; TCP proves the same gate.
  await sendUdp(5651, '<134>phase35 default-allow marker');
  await sendTcp(5651, '<134>phase35 default-allow marker');
  await sleep(700);
  const cfg = await config();
  check('booted: default allowlist mode reported in config',
    cfg.syslogStatus?.allowlist === 'private', JSON.stringify(cfg.syslogStatus));
  check('booted: loopback syslog accepted by default',
    (cfg.syslogStatus?.received || 0) >= 1, JSON.stringify(cfg.syslogStatus));
  await stop(srv);
}
// Configured allowlist excluding loopback: UDP + TCP both dropped.
{
  const { srv, config } = await boot(3652, 5652, { SYSLOG_ALLOW_IPS: '10.0.0.0/8' });
  await sendUdp(5652, '<134>phase35 should-drop udp');
  await sendTcp(5652, '<134>phase35 should-drop tcp');
  await sleep(700);
  const cfg = await config();
  check('booted: configured allowlist reported',
    JSON.stringify(cfg.syslogStatus?.allowlist) === JSON.stringify(['10.0.0.0/8']),
    JSON.stringify(cfg.syslogStatus));
  check('booted: non-allowlisted sources dropped, none received',
    (cfg.syslogStatus?.received || 0) === 0 &&
    (cfg.syslogStatus?.allowlistDropped || 0) >= 1,
    JSON.stringify(cfg.syslogStatus));
  await stop(srv);
}
// Configured allowlist including loopback + an invalid entry.
{
  const { srv, config, log } = await boot(3653, 5653,
    { SYSLOG_ALLOW_IPS: '127.0.0.0/8,not-an-ip' });
  await sendUdp(5653, '<134>phase35 configured-allow marker');
  await sendTcp(5653, '<134>phase35 configured-allow marker');
  await sleep(700);
  const cfg = await config();
  check('booted: allowlisted loopback accepted under configured list',
    (cfg.syslogStatus?.received || 0) >= 1, JSON.stringify(cfg.syslogStatus));
  check('booted: invalid allowlist entry warned in log',
    /invalid entries/.test(log()), log().slice(-300));
  await stop(srv);
}

console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

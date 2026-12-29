// Phase 39 raw-protocol socket caps E2E (v0.39.0).
// Run: npm ci && npm run build && node scripts/phase39-socket-caps-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import net from 'net'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p39-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.39.0',
  JSON.parse(read('package.json')).version === '0.39.0');
check('IMAP caps present', read('server/archive.ts').includes('IMAP_MAX_MESSAGE_BYTES') &&
  read('server/archive.ts').includes('IMAP_MAX_TOTAL_BYTES'));
check('LDAP buffer/response/depth caps present',
  read('server/ldap.ts').includes('LDAP response exceeds the size cap') &&
  read('server/ldap.ts').includes('depth > 32'));
check('AD poll BER caps present',
  read('server/identityPoll.ts').includes('AD_MAX_MESSAGE_BYTES') &&
  read('server/identityPoll.ts').includes('berDeclaredTotal'));
check('SMTP reply cap present',
  read('server/siem/alerting.ts').includes('SMTP response exceeds the size cap'));
check('banner grab keeps only cap',
  read('server/pentest.ts').includes(".slice(0, 1024)"));
check('https proxy CONNECT cap present',
  (read('server/security.ts').match(/Proxy CONNECT response too large/g) || []).length === 2);

// --- Mock IMAP: mode switches between good / giant literal / flood ---
let imapMode = 'good';
const eml = 'From: a@example.com\r\nTo: b@example.com\r\nSubject: p39\r\n' +
  'Message-ID: <p39@example.com>\r\n\r\nhello phase39\r\n';
const imap = net.createServer((sock) => {
  sock.on('error', () => {});
  if (imapMode === 'flood') { sock.write('x'.repeat(2 * 1024 * 1024)); return; }
  sock.write('* OK mock ready\r\n');
  let buf = '';
  sock.on('data', (d) => {
    buf += d.toString();
    let i;
    while ((i = buf.indexOf('\r\n')) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 2);
      if (line.startsWith('A001')) sock.write('A001 OK logged in\r\n');
      else if (line.startsWith('A002')) sock.write('* 1 EXISTS\r\nA002 OK selected\r\n');
      else if (line.startsWith('A003')) sock.write('* SEARCH 1\r\nA003 OK done\r\n');
      else if (line.startsWith('A004')) {
        if (imapMode === 'giant') sock.write('* 1 FETCH (BODY[] {99000000}\r\n');
        else sock.write(`* 1 FETCH (BODY[] {${Buffer.byteLength(eml)}}\r\n${eml})\r\nA004 OK done\r\n`);
      } else if (line.startsWith('A005')) { sock.write('A005 OK bye\r\n'); sock.end(); }
    }
  });
});
await new Promise((r) => imap.listen(3692, '127.0.0.1', r));

// --- Mock SMTP: greeting then endless multiline replies, no final line ---
const smtp = net.createServer((sock) => {
  sock.on('error', () => {});
  sock.write('220 mock\r\n');
  sock.on('data', () => { for (let i = 0; i < 100; i++) sock.write('250-'.padEnd(4096, 'x') + '\r\n'); });
});
await new Promise((r) => smtp.listen(3693, '127.0.0.1', r));

const PORT = 3691;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5691',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'p39-test-secret-at-least-32-characters-long' };
const srv = spawn('node', ['dist/server.cjs'], { cwd: repo, env,
  stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; });
srv.stderr.on('data', (d) => { log += d; });
let healthy = false;
for (let i = 0; i < 60 && !healthy; i++) {
  try { healthy = (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok; }
  catch { /* booting */ }
  if (!healthy) await sleep(500);
}
check('booted console healthy', healthy, log.slice(-300));
const login = await (await fetch(`http://127.0.0.1:${PORT}/api/auth/login`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ email: 'admin@test.local', password: 'AdminPass123!' }),
})).json();
check('admin login', !!login.token);
const H = { Authorization: `Bearer ${login.token}`, 'Content-Type': 'application/json' };
const req = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`,
    { method, headers: H, body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20000) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, text, json };
};

await req('PUT', '/api/archive/imap',
  { host: '127.0.0.1', port: 3692, secure: false, user: 'u@example.com' });
imapMode = 'good';
const good = await req('POST', '/api/archive/imap/sync', { password: 'pw', limit: 10 });
check('normal IMAP sync still archives',
  good.status === 200 && good.json.fetched === 1 && good.json.archived === 1,
  good.text.slice(0, 300));

imapMode = 'giant';
const giant = await req('POST', '/api/archive/imap/sync', { password: 'pw', limit: 10 });
check('giant IMAP literal refused from header',
  giant.status === 502 && /25 MB per-message cap/.test(giant.text),
  giant.text.slice(0, 300));

imapMode = 'flood';
const flood = await req('POST', '/api/archive/imap/sync', { password: 'pw', limit: 10 });
check('newline-free IMAP flood refused',
  flood.status === 502 && /size cap/.test(flood.text), flood.text.slice(0, 300));
check('console healthy after IMAP floods',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

// SMTP flood: configure email channel at mock, test-send must fail
// with the size cap instead of buffering multiline replies forever.
await req('PUT', '/api/integrations', { email: {
  host: '127.0.0.1', port: 3693, secure: false, starttls: false,
  from: 'horus@example.com', to: 'ops@example.com' } });
const mail = await req('POST', '/api/alerting/test', { channel: 'email' });
check('SMTP multiline flood refused by cap',
  mail.json && mail.json.ok === false && /size cap/.test(mail.text),
  mail.text.slice(0, 300));
check('console healthy after SMTP flood',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
imap.close(); smtp.close();
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

// Phase 37 export/output encoding E2E (v0.37.0).
// Run: npm ci && npm run build && node scripts/phase37-export-encoding-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p37-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

// Static guards.
check('package.json version 0.39.0',
  JSON.parse(read('package.json')).version === '0.39.0');
for (const f of ['agent/packaging/build-linux-tarball.sh',
  'agent/packaging/build-linux-deb.sh', 'agent/packaging/build-macos-pkg.sh',
  'agent/packaging/build-windows-exe.sh'])
  check(`${f} no stale version fallback`, !read(f).includes('echo 0.27.0'));
check('report CSV uses shared csvCell',
  read('server/additionsMore.ts').includes("import { csvCell } from './security'"));
check('asset register CSV uses shared csvCell',
  read('server/assetsRegister.ts').includes("import { csvCell } from './security'"));
check('platform no hardcoded 0.27.0 version',
  !/Eyeofhorus\|0\.27\.0|npm_package_version \|\| '0\.27\.0'/.test(read('server/platform.ts')));

// Booted console.
const PORT = 3671;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5671',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'phase37-test-secret-at-least-32-chars-long!!' };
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
check('admin login (username-or-email surface intact)', !!login.token);
const H = { Authorization: `Bearer ${login.token}`, 'Content-Type': 'application/json' };
const req = async (method, p, body) => {
  const r = await fetch(`http://127.0.0.1:${PORT}${p}`,
    { method, headers: H, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, text, json, headers: r.headers };
};

// Report with formula + newline client name -> CSV + audit exports.
const evilClient = '=2+2\n<13>1 forged-host eyeofhorus - x [eyeofhorus@0] forged';
const rep = await req('POST', '/api/additions/reports/generate',
  { client: evilClient, periodDays: 7 });
check('report generated', rep.status === 201, rep.text.slice(0, 200));
const csv = await req('GET', `/api/additions/reports/${rep.json.report.id}.csv`);
check('report CSV neutralises formula client cell',
  csv.status === 200 && csv.text.includes(`"'=2+2`), csv.text.slice(0, 300));
const syslog = await req('GET', '/api/audit-log/export?format=syslog&limit=100');
check('audit syslog export has no forged line',
  syslog.status === 200 &&
  !syslog.text.split('\n').some((l) => l.startsWith('<13>1 forged-host')),
  syslog.text.slice(0, 400));
check('audit syslog lines all start with PRI',
  syslog.text.trim().split('\n').every((l) => /^<\d+>1 /.test(l)),
  syslog.text.slice(0, 400));
const cef = await req('GET', '/api/audit-log/export?format=cef&limit=100');
check('audit CEF carries real version 0.39.0, no forged line',
  cef.status === 200 && cef.text.includes('CEF:0|Cyverax|Cyverax Horus Shield|0.39.0|') &&
  !cef.text.split('\n').some((l) => l.startsWith('<13>')),
  cef.text.slice(0, 300));

// Evidence with CRLF filename + text/html type.
const tpl = await req('POST', '/api/soc/case-templates/builtin-malware/instantiate',
  { variables: { host: 'p37-host' } });
check('case created from template', tpl.status === 201, tpl.text.slice(0, 200));
const content = Buffer.from('phase37-evidence');
const ev = await req('POST', `/api/soc/cases/${tpl.json.id}/evidence`, {
  filename: 'evil"\r\nX-Injected: 1.txt', contentType: 'text/html\r\nX-Injected: 1',
  contentBase64: content.toString('base64') });
check('evidence stored sanitised', ev.status === 201 &&
  !/[\r\n"]/.test(ev.json.filename) && ev.json.contentType === 'application/octet-stream',
  ev.text.slice(0, 300));
const dl = await req('GET', `/api/soc/evidence/${ev.json.id}/download`);
check('evidence downloads safely (no header injection, no-store)',
  dl.status === 200 && dl.text === 'phase37-evidence' &&
  !dl.headers.get('x-injected') &&
  (dl.headers.get('content-type') || '').includes('application/octet-stream') &&
  dl.headers.get('cache-control') === 'no-store' &&
  !/[\r\n]/.test(dl.headers.get('content-disposition') || ''),
  `${dl.status} ${dl.headers.get('content-disposition')}`);

// Archive mbox From_ escaping.
const arc = await req('POST', '/api/archive/messages', {
  raw: 'From: a@b.c\nTo: d@e.f\nSubject: p37\n\nhello\nFrom forged@example.com Thu Jan  1\nbody' });
check('archive message ingested', arc.status === 200 || arc.status === 201,
  arc.text.slice(0, 200));
const mbox = await req('POST', '/api/archive/export', { format: 'mbox' });
check('mbox export escapes From body line',
  mbox.status === 200 && mbox.text.includes('\n>From forged@example.com') &&
  !mbox.text.includes('\nFrom forged@example.com'),
  mbox.text.slice(0, 400));

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

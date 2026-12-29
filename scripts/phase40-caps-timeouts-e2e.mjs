// Phase 40 caps + timeouts E2E (v0.40.0): ZIP entry/size/total/name
// caps, gunzip bounds, StateStore deep-mutation guard, PostgreSQL
// timeouts, base64 pre-decode caps, S3 backup read-back stream cap.
// Run: npm ci && npm run build && node scripts/phase40-caps-timeouts-e2e.mjs
import { spawn, spawnSync } from 'child_process';
import fs from 'fs'; import http from 'http'; import os from 'os'; import path from 'path';
import { fileURLToPath } from 'url';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };
const repo = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p40-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const read = (p) => fs.readFileSync(path.join(repo, p), 'utf8');

check('package.json version 0.40.0',
  JSON.parse(read('package.json')).version === '0.40.0');
check('zip caps present', ['ZIP_MAX_ENTRIES', 'ZIP_MAX_NAME_BYTES',
  'ZIP_MAX_ENTRY_BYTES', 'ZIP_MAX_TOTAL_BYTES']
  .every((s) => read('server/zip.ts').includes(s)));
check('backup S3 read-back stream-capped, no arrayBuffer buffering',
  read('server/backup.ts').includes('readBytesCapped(res, maxResponseBytes)') &&
  !read('server/backup.ts').split('\n')
    .filter((l) => !l.trim().startsWith('//')).join('\n')
    .includes('res.arrayBuffer()'));
check('cold-archive gunzip bounded to plaintext length',
  read('server/siem/scaleDepth.ts').includes('maxOutputLength: Math.max(1, plain.length)'));
check('backup gunzip ratio-bounded',
  read('server/backup.ts').includes('plain.length * 100'));
check('pg timeouts wired',
  ['connectionTimeoutMillis', 'query_timeout', 'statement_timeout',
   'idle_in_transaction_session_timeout']
  .every((s) => read('server/db/config.ts').includes(s)) &&
  read('server/db/index.ts').includes('acquireTimeoutMillis'));
check('base64 pre-decode helper used on import paths',
  read('server/security.ts').includes('export function decodeBase64Capped') &&
  read('server/clientSoc.ts').includes('decodeBase64Capped(contentBase64') &&
  read('server/neural/routes.ts').includes('decodeBase64Capped(body.contentBase64'));

// --- Unit child (tsx): zip caps, base64 cap, db timeouts, deep mutation ---
const unitFile = path.join(repo, 'scripts', '.phase40-unit.tmp.ts');
fs.writeFileSync(unitFile, `
import { buildZip, ZIP_MAX_ENTRIES } from '../server/zip';
import { decodeBase64Capped } from '../server/security';
import { resolveDbConfig, dbTimeouts } from '../server/db/config';
import { initDb, closeDb } from '../server/db/index';
import { persistState, loadState } from '../server/db/stateStore';
const out = (k, v) => console.log(k + '=' + v);
const throws = (fn) => { try { fn(); return ''; } catch (e) { return e.message; } };
out('zip-ok', buildZip([{ name: 'a.txt', data: 'hello' }]).length > 0);
out('zip-entries', /entry count/.test(throws(() =>
  buildZip(Array.from({ length: ZIP_MAX_ENTRIES + 1 }, (_, i) =>
    ({ name: 'f' + i, data: '' }))))));
out('zip-name', /entry name exceeds/.test(throws(() =>
  buildZip([{ name: 'x'.repeat(2000) + '.txt', data: 'y' }]))));
out('zip-entry-size', /per-entry limit/.test(throws(() =>
  buildZip([{ name: 'big.bin', data: Buffer.alloc(129 * 1024 * 1024) }]))));
out('b64-ok', decodeBase64Capped(Buffer.from('abc').toString('base64'), 3)?.length === 3);
out('b64-over', decodeBase64Capped('A'.repeat(4000), 100) === null);
out('b64-ws', decodeBase64Capped(' YWI=\\n', 2)?.toString() === 'ab');
process.env.DATABASE_URL = 'postgres://u:p@db.local:5432/eyeofhorus';
const cfg = resolveDbConfig();
out('pg-connect-timeout', cfg.connection.connectionTimeoutMillis === 10000);
out('pg-query-timeout', cfg.connection.query_timeout === 120000);
out('pg-statement-timeout', cfg.connection.statement_timeout === 120000);
out('pg-idle-tx', cfg.connection.idle_in_transaction_session_timeout === 300000);
process.env.DB_QUERY_TIMEOUT_MS = '5000';
out('pg-env-override', dbTimeouts().queryMs === 5000);
delete process.env.DATABASE_URL; delete process.env.DB_QUERY_TIMEOUT_MS;
process.env.DB_CLIENT = 'better-sqlite3';
process.env.DB_FILENAME = process.argv[2];
await initDb();
const rec = { id: 'r1', a: { b: { c: { d: 'before' } } },
  items: [{ x: { y: 'before' } }] };
const kv = { wrap: { list: [{ id: 'k1', note: 'before', deep: { z: 1 } }] } };
await persistState({ collections: { things: [rec] }, kv });
rec.a.b.c.d = 'after-deep';            // depth-4 mutation (was missed)
rec.items[0].x.y = 'after-array';      // object-in-array mutation (was missed)
kv.wrap.list[0].note = 'after-kv';     // untracked KV field (was missed)
kv.wrap.list[0].deep.z = 2;            // nested-in-element mutation
await persistState({ collections: { things: [rec] }, kv });
const loaded = await loadState();
out('deep-record', loaded.collections.things[0].a.b.c.d === 'after-deep');
out('deep-array', loaded.collections.things[0].items[0].x.y === 'after-array');
out('deep-kv', loaded.kv.wrap.list[0].note === 'after-kv' &&
  loaded.kv.wrap.list[0].deep.z === 2);
await closeDb();
`);
try {
  const unit = spawnSync('npx', ['tsx', unitFile, path.join(tmp, 'unit.sqlite')],
    { cwd: repo, encoding: 'utf8', timeout: 120_000 });
  const lines = Object.fromEntries((unit.stdout || '').split('\n')
    .filter((l) => l.includes('=')).map((l) => l.split('=')));
  for (const k of ['zip-ok', 'zip-entries', 'zip-name', 'zip-entry-size',
    'b64-ok', 'b64-over', 'b64-ws', 'pg-connect-timeout', 'pg-query-timeout',
    'pg-statement-timeout', 'pg-idle-tx', 'pg-env-override',
    'deep-record', 'deep-array', 'deep-kv'])
    check(`unit ${k}`, lines[k] === 'true',
      (unit.stdout + unit.stderr).slice(-400));
} finally { fs.rmSync(unitFile, { force: true }); }

// --- Mock S3: PUT ok, GET streams chunked oversize (no Content-Length) ---
const objects = new Map();
const s3 = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    if (req.method === 'PUT') {
      objects.set(req.url, Buffer.concat(chunks));
      res.writeHead(200); res.end('');
    } else if (req.method === 'GET' && req.url.includes('eyeofhorus-backup')) {
      // Read-back balloon: far larger than the recorded backup, chunked.
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      res.write(Buffer.alloc(2 * 1024 * 1024, 65));
      res.end(Buffer.alloc(2 * 1024 * 1024, 66));
    } else if (req.method === 'GET') {
      const body = objects.get(req.url);
      if (body) { res.writeHead(200); res.end(body); }
      else { res.writeHead(404); res.end('no'); }
    } else { res.writeHead(204); res.end(''); }
  });
});
await new Promise((r) => s3.listen(3694, '127.0.0.1', r));

// --- Booted console ---
const PORT = 3693;
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5693',
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'db.sqlite'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'p40-test-secret-p40-test-secret-0123456789',
  BACKUP_DIR: path.join(tmp, 'backups'), OUTBOUND_ALLOW_HOSTS: '127.0.0.1',
  BACKUP_S3_ACCESS_KEY: 'p40-access', BACKUP_S3_SECRET_KEY: 'p40-secret' };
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
    { method, headers: H, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch { /* text */ }
  return { status: r.status, text, json };
};

// Evidence: oversize base64 refused 413 pre-decode; small file still works.
const kase = await req('POST', '/api/cases', { title: 'p40 case', priority: 'HIGH' });
check('case created', kase.status === 201, kase.text.slice(0, 200));
const bigEvidence = await req('POST', `/api/soc/cases/${kase.json.id}/evidence`,
  { filename: 'big.bin', contentBase64: 'A'.repeat(1_400_000) });
check('oversize evidence 413', bigEvidence.status === 413, bigEvidence.text.slice(0, 200));
const smallEvidence = await req('POST', `/api/soc/cases/${kase.json.id}/evidence`,
  { filename: 'note.txt', contentBase64: Buffer.from('evidence-bytes').toString('base64') });
check('small evidence still accepted', smallEvidence.status === 201,
  smallEvidence.text.slice(0, 200));

// Neural file score: oversize base64 refused, normal file scored.
// (The 16 MiB neural cap sits above the 2 MB JSON body limit, so the
// pre-decode refusal itself is unit-proven above; here a normal file
// must still score through the capped decoder.)
const scored = await req('POST', '/api/neural/score/file',
  { filename: 'note.txt', contentBase64: Buffer.from('hello world').toString('base64') });
check('neural file score still works', scored.status === 200,
  `${scored.status} ${scored.text.slice(0, 150)}`);

// Backup with ballooning S3 read-back: local completes, offsite failed
// honestly with the size cap -- never verified, console unharmed.
const preset = await req('POST', '/api/integrations/lightnas/backup-preset',
  { endpoint: 'http://127.0.0.1:3694', bucket: 'bkt', prefix: 'horus/' });
check('S3 preset applied', preset.status === 200, preset.text.slice(0, 200));
const run = await req('POST', '/api/backup/run', {});
check('backup local complete despite ballooning read-back',
  run.json?.status === 'complete' && run.json?.targets?.includes('local'),
  run.text.slice(0, 300));
check('offsite honestly failed on read-back cap, not verified',
  run.json?.offsite?.status === 'failed' &&
  /too large/i.test(run.json?.offsite?.detail || '') &&
  !run.json?.targets?.includes('s3'),
  JSON.stringify(run.json?.offsite));
check('console healthy after ballooning read-back',
  (await fetch(`http://127.0.0.1:${PORT}/api/health`)).ok);

srv.kill('SIGTERM');
await new Promise((r) => { srv.on('exit', r); setTimeout(r, 3000); });
s3.close();
fs.rmSync(tmp, { recursive: true, force: true });
console.log(`${pass}/${pass + fail}`);
process.exit(fail ? 1 : 0);

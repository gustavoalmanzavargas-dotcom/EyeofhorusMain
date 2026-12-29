#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Nova engine benchmark: boots the built server on a throwaway DB and
// measures, on this host, with one fixed workload:
//   startup-to-health, batch ingest ev/s, single ingest ev/s,
//   HQL query latency (p50/p95) over the ingested corpus,
//   neural triage batch throughput, correlation-style HQL aggregate,
//   RSS after load. Same script + same workload before/after a change;
//   numbers are wall-clock HTTP measurements, nothing is estimated.
// Usage: npm run build && node scripts/nova-bench.mjs [--label before]
//        [--events 5000] [--batch 100] [--out bench.json]
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(`--${n}`); return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : d; };
const LABEL = String(opt('label', 'run'));
const EVENTS = Math.max(100, Number(opt('events', 5000)));
const BATCH = Math.min(500, Math.max(1, Number(opt('batch', 100))));
const OUT = opt('out', '');
const PORT = 3900 + Math.floor(Math.random() * 80);

const pct = (s, p) => s.length ? s[Math.min(s.length - 1, Math.floor(p / 100 * s.length))] : 0;
const summ = (lat) => { const s = [...lat].sort((a, b) => a - b);
  return { n: lat.length, p50Ms: r1(pct(s, 50)), p95Ms: r1(pct(s, 95)), maxMs: r1(s[s.length - 1] || 0) }; };
const r1 = (x) => Math.round(x * 10) / 10;

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-nova-bench-'));
const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: String(5900 + PORT % 90), DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'bench.db'),
  JWT_SECRET: 'nova-bench-secret-nova-bench-secret-0123456789',
  ADMIN_EMAIL: 'bench@test.local', ADMIN_PASSWORD: 'ZebraBench123!' };
delete env.ALLOWED_USER_EMAILS;
const tBoot = performance.now();
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
const BASE = `http://127.0.0.1:${PORT}`;
async function req(method, p, { token, apiKey, body } = {}) {
  const t0 = performance.now();
  const r = await fetch(BASE + p, { method, headers: { 'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(apiKey ? { 'x-api-key': apiKey } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, ms: performance.now() - t0 };
}
const ev = (i) => ({ message: `nova-bench event ${i} failed password for user bench${i % 25} from 10.0.${i % 250}.${(i * 7) % 250}`,
  host: `bench-host-${i % 50}`, agentName: `bench-host-${i % 50}`, user: `bench${i % 25}`,
  level: 3 + (i % 5), category: 'authentication', source: 'nova-bench' });

try {
  let startupMs = 0;
  for (let i = 0; i < 120; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) { startupMs = performance.now() - tBoot; break; } } catch {}
    await new Promise(r => setTimeout(r, 250));
  }
  if (!startupMs) throw new Error('server did not become healthy: ' + log.slice(-500));
  const login = await req('POST', '/api/auth/login', { body: { email: 'bench@test.local', password: 'ZebraBench123!' } });
  if (login.status !== 200) throw new Error(`login ${login.status} ${JSON.stringify(login.json)}`);
  const token = login.json.token;
  const key = await req('POST', '/api/api-keys', { token, body: { name: 'nova-bench', scopes: ['ingest', 'neural'] } });
  if (key.status !== 201) throw new Error(`api-key ${key.status}`);
  const apiKey = key.json.token;

  // Batch ingest: EVENTS in batches of BATCH, sequential requests.
  const batchLat = []; let errors = 0;
  const tIngest = performance.now();
  for (let i = 0; i < EVENTS; i += BATCH) {
    const items = Array.from({ length: Math.min(BATCH, EVENTS - i) }, (_, k) => ev(i + k));
    const r = await req('POST', '/api/ingest/events', { apiKey, body: { events: items } });
    if (r.status >= 200 && r.status < 300) batchLat.push(r.ms); else errors++;
  }
  const ingestWall = performance.now() - tIngest;

  // Single-event ingest, 200 sequential.
  const singleLat = [];
  const tSingle = performance.now();
  for (let i = 0; i < 200; i++) {
    const r = await req('POST', '/api/security-events', { apiKey, body: ev(100000 + i) });
    if (r.status >= 200 && r.status < 300) singleLat.push(r.ms); else errors++;
  }
  const singleWall = performance.now() - tSingle;

  // HQL over the corpus: 30 runs of the same query (warm + measured).
  const hqlLat = []; let hqlHits = null;
  for (let i = 0; i < 30; i++) {
    const r = await req('POST', '/api/horus-search/hql', { token,
      body: { query: "FROM *\n| WHERE category == authentication\n| SORT timestamp DESC\n| LIMIT 100" } });
    if (r.status === 200) { hqlLat.push(r.ms); hqlHits = r.json.totalHits; } else errors++;
  }
  // Correlation-style aggregate over the corpus.
  const corrLat = [];
  for (let i = 0; i < 20; i++) {
    const r = await req('POST', '/api/horus-search/hql', { token,
      body: { query: "FROM *\n| WHERE level >= 5\n| GROUP BY host\n| LIMIT 50" } });
    if (r.status === 200) corrLat.push(r.ms); else errors++;
  }
  // Neural triage throughput: 4 batches of 100.
  const triLat = [];
  const tTri = performance.now();
  for (let b = 0; b < 4; b++) {
    const items = Array.from({ length: 100 }, (_, k) => ({ ...ev(b * 100 + k), rule: 'nova-bench triage', level: 4 }));
    const r = await req('POST', '/api/neural/triage/batch', { token, body: { items } });
    if (r.status === 200) triLat.push(r.ms); else errors++;
  }
  const triWall = performance.now() - tTri;
  const metrics = await req('GET', '/api/metrics', { token });

  const result = { label: LABEL, at: new Date().toISOString(),
    host: { platform: os.platform(), arch: os.arch(), cpus: os.cpus().length, node: process.version },
    workload: { events: EVENTS, batch: BATCH, singleEvents: 200, hqlRuns: 30, triageItems: 400 },
    startupMs: r1(startupMs),
    batchIngest: { eventsPerSec: r1(EVENTS / ingestWall * 1000), wallMs: r1(ingestWall), perBatch: summ(batchLat) },
    singleIngest: { eventsPerSec: r1(200 / singleWall * 1000), wallMs: r1(singleWall), perEvent: summ(singleLat) },
    hql: { ...summ(hqlLat), totalHits: hqlHits },
    correlationAggregate: summ(corrLat),
    triage: { itemsPerSec: r1(400 / triWall * 1000), wallMs: r1(triWall), perBatch100: summ(triLat) },
    rssMb: metrics.json?.process?.rssMb ?? null,
    heapUsedMb: metrics.json?.process?.heapUsedMb ?? null,
    stores: metrics.json?.stores ?? null,
    nova: metrics.json?.nova ?? null,
    persistQueue: metrics.json?.persistQueue ?? null,
    ingestLatency: metrics.json?.ingestLatency ?? null,
    errors };
  console.log(JSON.stringify(result, null, 2));
  if (OUT) fs.writeFileSync(OUT, JSON.stringify(result, null, 2));
  if (errors) process.exitCode = 1;
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
  fs.rmSync(tmp, { recursive: true, force: true });
}

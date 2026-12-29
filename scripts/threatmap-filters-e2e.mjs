#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Threat-map + event-filter depth E2E.
// Filters: validation, preview, Simulating counts without dropping,
// Active drops with measured bytes, operators, status transitions.
// Map: manual IOCs -> realtime-attacks with real confidence and
// server-side severity/source/search/minConfidence/observed filters,
// stats depth. Boots the built server on a throwaway DB.
// Run: npm run build && node scripts/threatmap-filters-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3444, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-tmf-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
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
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json };
}
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!admin, log.slice(-300));

  const ingest = (proc, msg) => req('POST', '/api/ingest/events', admin, {
    message: msg, process: { name: proc }, host: { name: 'ws-1' },
    source_ip: '10.0.0.9', level: 3,
  });
  // Seed stored events for preview.
  await ingest('VeeamAgent.exe', 'backup heartbeat ok');
  await ingest('VeeamAgent.exe', 'backup heartbeat ok 2');
  await ingest('sshd', 'login accepted');

  check('invalid operator 400', (await req('POST', '/api/event-filters', admin, {
    name: 'x', conditions: [{ field: 'process.name', operator: 'regex', value: '.*' }],
  })).status === 400);
  check('missing condition 400', (await req('POST', '/api/event-filters', admin,
    { name: 'x' })).status === 400);

  const preview = await req('POST', '/api/event-filters/preview', admin, {
    conditions: [{ field: 'process.name', operator: '==', value: 'VeeamAgent.exe' }],
  });
  check('preview counts stored matches, drops nothing',
    preview.status === 200 && preview.json.wouldFilter === 2 && preview.json.scanned >= 3,
    JSON.stringify(preview.json));

  const sim = await req('POST', '/api/event-filters', admin, {
    name: 'veeam noise', status: 'Simulating',
    conditions: [{ field: 'process.name', operator: '==', value: 'VeeamAgent.exe' }],
  });
  check('create simulating filter', sim.status === 201 && sim.json.status === 'Simulating',
    JSON.stringify(sim.json));
  const simIngest = await ingest('VeeamAgent.exe', 'backup heartbeat ok 3');
  check('simulating lets event through', simIngest.status < 300 &&
    !JSON.stringify(simIngest.json).includes('"filtered":true'),
    JSON.stringify(simIngest.json).slice(0, 200));
  let filters = (await req('GET', '/api/event-filters', admin)).json;
  let f = filters.find((x) => x.id === sim.json.id);
  check('simulated count measured, filtered still 0',
    f.simulatedCount === 1 && f.filteredCount === 0, JSON.stringify(f));

  await req('PUT', `/api/event-filters/${sim.json.id}`, admin, { status: 'Active' });
  const dropIngest = await ingest('VeeamAgent.exe', 'backup heartbeat ok 4');
  check('active filter drops matching event',
    JSON.stringify(dropIngest.json).includes('"filtered":true'),
    JSON.stringify(dropIngest.json).slice(0, 200));
  const keepIngest = await ingest('sshd', 'login accepted 2');
  check('non-matching event kept',
    !JSON.stringify(keepIngest.json).includes('"filtered":true'));
  filters = (await req('GET', '/api/event-filters', admin)).json;
  f = filters.find((x) => x.id === sim.json.id);
  check('measured filtered count/bytes, no invented GB/day',
    f.filteredCount === 1 && f.filteredBytes > 0 &&
    f.measuredReductionGbDay === null && !!f.lastFilteredAt, JSON.stringify(f));

  // Legacy string condition + numeric operator via preview.
  const legacy = await req('POST', '/api/event-filters/preview', admin,
    { condition: 'level >= 3' });
  check('legacy string condition with >= works',
    legacy.status === 200 && legacy.json.wouldFilter >= 3, JSON.stringify(legacy.json));
  check('bad status 400', (await req('PUT', `/api/event-filters/${sim.json.id}`, admin,
    { status: 'Whatever' })).status === 400);
  check('delete filter', (await req('DELETE', `/api/event-filters/${sim.json.id}`, admin)).status === 200);

  // --- Threat map ---
  const addIoc = (value, extra) => req('POST', '/api/threat-feed/iocs', admin,
    { type: 'ip', value, ...extra });
  await addIoc('203.0.113.10', { threatType: 'Botnet C2', malwareFamily: 'TestBot', severity: 'CRITICAL' });
  await addIoc('203.0.113.11', { threatType: 'Scanner', malwareFamily: '', severity: 'MEDIUM' });
  const attacks = (await req('GET', '/api/threats/realtime-attacks?limit=50', admin)).json.attacks;
  const mine = attacks.filter((a) => a.sourceIp.startsWith('203.0.113.'));
  check('map attacks carry real confidence (not null)',
    mine.length === 2 && mine.every((a) => typeof a.confidence === 'number' && a.confidence > 0),
    JSON.stringify(mine.map((a) => a.confidence)));
  check('observed flag present, false before telemetry match',
    mine.every((a) => a.observedInTelemetry === false));
  const crit = (await req('GET', '/api/threats/realtime-attacks?severity=CRITICAL', admin)).json.attacks;
  check('severity filter server-side',
    crit.some((a) => a.sourceIp === '203.0.113.10') &&
    !crit.some((a) => a.sourceIp === '203.0.113.11'));
  const searched = (await req('GET', '/api/threats/realtime-attacks?q=testbot', admin)).json.attacks;
  check('search filter server-side',
    searched.length >= 1 && searched.every((a) => a.sourceIp === '203.0.113.10'),
    JSON.stringify(searched.map((a) => a.sourceIp)));
  const highConf = (await req('GET', '/api/threats/realtime-attacks?minConfidence=99', admin)).json.attacks;
  check('minConfidence filter', highConf.every((a) => a.confidence >= 99));
  const observed = (await req('GET', '/api/threats/realtime-attacks?observedOnly=true', admin)).json.attacks;
  check('observedOnly excludes unobserved IOCs',
    !observed.some((a) => a.sourceIp.startsWith('203.0.113.')));

  // Ingest telemetry from the IOC IP -> observed + match counted.
  await req('POST', '/api/ingest/events', admin, {
    message: 'connection to c2', source_ip: '203.0.113.10',
    host: { name: 'ws-1' }, level: 5,
  });
  // Match recording is coalesced (2s) so intel matching never blocks ingest.
  await new Promise((r) => setTimeout(r, 2800));
  const after = (await req('GET', '/api/threats/realtime-attacks?q=203.0.113.10', admin)).json.attacks;
  check('IOC observed after telemetry match',
    after[0]?.observedInTelemetry === true && after[0]?.hits >= 1,
    JSON.stringify(after[0]).slice(0, 200));
  const stats = (await req('GET', '/api/threats/stats', admin)).json;
  check('stats depth: matches24h/observed/geoCoverage/bySeverity',
    stats.iocMatches24h >= 1 && stats.observedIocs >= 1 &&
    typeof stats.geoCoverage === 'number' && stats.bySeverity?.CRITICAL >= 1,
    JSON.stringify({ m: stats.iocMatches24h, o: stats.observedIocs, g: stats.geoCoverage }));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

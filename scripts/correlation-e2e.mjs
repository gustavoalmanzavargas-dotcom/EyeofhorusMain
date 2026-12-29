#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Incident-graph + attack-discovery correlation E2E (phase 7D-C).
// Real deterministic correlation over ingested alerts: cross-host chains
// via shared user/hash, technique-only must NOT link, time window gates
// linking, evidence/reasons on every edge, contain persists across a
// restart. Boots the built server on a throwaway DB.
// Run: npm run build && node scripts/correlation-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3451, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-corr-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(24).toString('hex') };
let srv, log = '';
const start = () => {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
};
const stop = async () => { if (srv) { srv.kill('SIGTERM'); await new Promise((r) => srv.on('exit', r)); srv = null; } };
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
const waitReady = async () => {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
};
try {
  start();
  check('server ready', await waitReady(), log.slice(-300));
  const admin = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!admin, log.slice(-300));

  check('graph unauthenticated 401', (await req('GET', '/api/incident-graph', null)).status === 401);
  const emptyGraph = (await req('GET', '/api/incident-graph', admin)).json;
  check('empty graph honest (no clusters/nodes invented)',
    emptyGraph.clusters.length === 0 && emptyGraph.totalAlerts === 0 &&
    emptyGraph.nodes.length === 0, JSON.stringify(emptyGraph).slice(0, 200));
  check('empty stories honest', (await req('GET', '/api/attack-discovery', admin)).json.length === 0);
  check('invalid windowHours 400',
    (await req('GET', '/api/incident-graph?windowHours=99999', admin)).status === 400);
  check('invalid limit 400',
    (await req('GET', '/api/attack-discovery?limit=0', admin)).status === 400);

  const now = Date.now();
  const at = (minAgo) => new Date(now - minAgo * 60000).toISOString();
  const HASH = 'a'.repeat(64);
  const ingest = async (body) => {
    const r = await req('POST', '/api/ingest/events', admin, body);
    const alerts = r.json.alerts || [r.json];
    return alerts.find((a) => a.rule === body.rule) || alerts[0];
  };
  // Cross-host chain: A1 -(user alice)-> A2 -(host ws-b)-> A3 -(hash)-> A4.
  const a1 = await ingest({ rule: 'Corr A1', message: 'corr event one', level: 10,
    host: { name: 'ws-a' }, user: { name: 'alice' }, source_ip: '198.51.100.1',
    technique: 'T1110', tactic: 'Credential Access', timestamp: at(120) });
  const a2 = await ingest({ rule: 'Corr A2', message: 'corr event two', level: 11,
    host: { name: 'ws-b' }, user: { name: 'alice' }, source_ip: '198.51.100.2',
    technique: 'T1078', tactic: 'Initial Access', timestamp: at(90) });
  const a3 = await ingest({ rule: 'Corr A3', message: 'corr event three', level: 12,
    host: { name: 'ws-b' }, user: { name: 'bob' }, source_ip: '198.51.100.3',
    dstip: '203.0.113.50', domainName: 'evil.example', hash: HASH,
    technique: 'T1003', tactic: 'Credential Access', timestamp: at(60) });
  const a4 = await ingest({ rule: 'Corr A4', message: 'corr event four', level: 13,
    host: { name: 'ws-c' }, user: { name: 'carol' }, source_ip: '198.51.100.4',
    hash: HASH, technique: 'T1048', tactic: 'Exfiltration', timestamp: at(30) });
  // Unrelated singleton + technique-only pair (must not link).
  const a5 = await ingest({ rule: 'Corr A5', message: 'corr event five', level: 8,
    host: { name: 'ws-z' }, user: { name: 'dave' }, source_ip: '198.51.100.5',
    technique: 'T1046', tactic: 'Discovery', timestamp: at(20) });
  const a6 = await ingest({ rule: 'Corr A6', message: 'corr event six', level: 8,
    host: { name: 'ws-y' }, user: { name: 'erin' }, source_ip: '198.51.100.6',
    technique: 'T1046', tactic: 'Discovery', timestamp: at(15) });
  // Same host, 10 days apart: outside 24h window, inside 720h.
  const a7 = await ingest({ rule: 'Corr A7', message: 'corr event seven', level: 9,
    host: { name: 'old-1' }, user: { name: 'frank' }, source_ip: '198.51.100.7',
    technique: 'T1053', tactic: 'Persistence', timestamp: at(10 * 24 * 60) });
  const a8 = await ingest({ rule: 'Corr A8', message: 'corr event eight', level: 9,
    host: { name: 'old-1' }, user: { name: 'grace' }, source_ip: '198.51.100.8',
    technique: 'T1053', tactic: 'Persistence', timestamp: at(5) });
  check('all ingested alerts created with ids',
    [a1, a2, a3, a4, a5, a6, a7, a8].every((a) => a && a.id),
    JSON.stringify([a1, a8]).slice(0, 200));
  check('alert carries correlation entities (dstip/domain/hash/event time)',
    a3.dstip === '203.0.113.50' && a3.domain === 'evil.example' && a3.hash === HASH &&
    !!a3.eventTimestamp, JSON.stringify(a3).slice(0, 300));

  const graph = (await req('GET', '/api/incident-graph', admin)).json;
  const chain = graph.clusters.find((c) => c.alertIds.includes(a1.id));
  check('cross-host chain is ONE cluster of 4 (user+host+hash links)',
    !!chain && chain.alertCount === 4 &&
    [a1, a2, a3, a4].every((a) => chain.alertIds.includes(a.id)),
    JSON.stringify(graph.clusters));
  check('cluster alertIds time-ordered',
    JSON.stringify(chain.alertIds) === JSON.stringify([a1.id, a2.id, a3.id, a4.id]),
    JSON.stringify(chain.alertIds));
  const corr = graph.edges.filter((e) => e.relation === 'correlated');
  const edgeBetween = (x, y) => corr.find((e) =>
    (e.fromAlertId === x.id && e.toAlertId === y.id) ||
    (e.fromAlertId === y.id && e.toAlertId === x.id));
  check('user link edge with score + reasons',
    !!edgeBetween(a1, a2) && edgeBetween(a1, a2).score >= 20 &&
    edgeBetween(a1, a2).reasons.some((r) => r.includes('shared user "alice"')),
    JSON.stringify(edgeBetween(a1, a2)));
  check('hash link edge strongest, names the hash',
    !!edgeBetween(a3, a4) && edgeBetween(a3, a4).score >= 40 &&
    edgeBetween(a3, a4).reasons.some((r) => r.startsWith('shared hash')),
    JSON.stringify(edgeBetween(a3, a4)));
  check('technique-only pair does NOT link', !edgeBetween(a5, a6));
  check('same host 10 days apart does NOT link at 24h window', !edgeBetween(a7, a8));
  check('singletons counted honestly', graph.singletonAlerts >= 4,
    `singletons=${graph.singletonAlerts} total=${graph.totalAlerts}`);
  check('graph method labeled deterministic, no attribution claim',
    /deterministic correlation/.test(graph.method) && /no actor attribution/.test(graph.method));
  const alertNode = graph.nodes.find((n) => n.alertId === a1.id);
  const singletonNode = graph.nodes.find((n) => n.alertId === a5.id);
  check('alert nodes flag correlated vs singleton',
    alertNode.correlated === true && singletonNode.correlated === false);
  check('entity nodes present (host/user/hash/domain)',
    ['host:ws-b', 'user:alice', `hash:${HASH}`, 'domain:evil.example']
      .every((id) => graph.nodes.some((n) => n.id === id)),
    JSON.stringify(graph.nodes.map((n) => n.id)).slice(0, 300));

  const wide = (await req('GET', '/api/incident-graph?windowHours=720', admin)).json;
  const wideCorr = wide.edges.filter((e) => e.relation === 'correlated');
  check('720h window links the 10-days-apart host pair',
    wideCorr.some((e) => [e.fromAlertId, e.toAlertId].includes(a7.id) &&
      [e.fromAlertId, e.toAlertId].includes(a8.id)), JSON.stringify(wide.clusters));
  const limited = (await req('GET', '/api/incident-graph?limit=2', admin)).json;
  check('limit truncation is honest',
    limited.truncated === true && limited.consideredAlerts === 2 &&
    limited.totalAlerts >= 8, JSON.stringify(limited).slice(0, 200));
  const highOnly = (await req('GET', '/api/incident-graph?minLevel=13', admin)).json;
  check('minLevel filter applied', highOnly.totalAlerts === 1 &&
    highOnly.clusters.length === 0, JSON.stringify(highOnly).slice(0, 200));

  const stories = (await req('GET', '/api/attack-discovery', admin)).json;
  const story = stories.find((s) => s.alertIds.includes(a1.id));
  check('one story for the chain, none for singletons/technique pair',
    !!story && stories.length === 1, JSON.stringify(stories.map((s) => s.title)));
  check('story stages time-ordered with alert ids',
    JSON.stringify(story.stages.map((s) => s.alertId)) ===
    JSON.stringify([a1.id, a2.id, a3.id, a4.id]));
  check('story entities: 3 users, 3 endpoints, hash + domain',
    story.affectedEntities.users.length === 3 &&
    story.affectedEntities.endpoints.length === 3 &&
    story.affectedEntities.hashes.includes(HASH) &&
    story.affectedEntities.domains.includes('evil.example'),
    JSON.stringify(story.affectedEntities));
  check('tactic progression in killchain order',
    JSON.stringify(story.tacticProgression) ===
    JSON.stringify(['Initial Access', 'Credential Access', 'Exfiltration']),
    JSON.stringify(story.tacticProgression));
  check('story correlation evidence + honest actor label',
    story.correlation.edgeCount >= 3 && story.correlation.averageLinkScore > 0 &&
    story.threatActor === 'Unknown (not attributed)' &&
    /not AI-generated/.test(story.summary), JSON.stringify(story.correlation));
  check('risk/confidence derived and bounded',
    story.riskScore > 0 && story.riskScore <= 100 &&
    ['MEDIUM', 'HIGH', 'CRITICAL'].includes(story.confidence),
    `${story.riskScore} ${story.confidence}`);
  check('recommended actions name real hosts/users/IPs',
    story.recommendedActions.some((x) => x.includes('ws-a')) &&
    story.recommendedActions.some((x) => x.includes('alice')),
    JSON.stringify(story.recommendedActions));

  const contained = await req('POST', `/api/attack-discovery/${story.id}/contain`, admin, {});
  check('contain creates case, status Contained, isolation honest',
    contained.status === 200 && contained.json.story.status === 'Contained' &&
    !!contained.json.case?.id && contained.json.endpointIsolation.performed === false,
    JSON.stringify(contained.json).slice(0, 300));
  const after = (await req('GET', '/api/attack-discovery', admin)).json
    .find((s) => s.alertIds.includes(a1.id));
  check('contained status retained on re-derive', after.status === 'Contained');
  const dash = (await req('GET', '/api/dashboard', admin)).json;
  check('linked alerts acknowledged with case id',
    dash.securityAlerts.filter((a) => story.alertIds.includes(a.id))
      .every((a) => a.status === 'Acknowledged' && a.caseId === contained.json.case.id));

  // Restart on the same DB: contained story must survive.
  await new Promise((r) => setTimeout(r, 1500)); // scheduleSaveState flush
  await stop(); start();
  check('server restarts', await waitReady(), log.slice(-300));
  const admin2 = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  const restored = (await req('GET', '/api/attack-discovery', admin2)).json
    .find((s) => s.alertIds.includes(a1.id));
  check('contained story survives restart', !!restored && restored.status === 'Contained',
    JSON.stringify(restored).slice(0, 200));
  const graph2 = (await req('GET', '/api/incident-graph', admin2)).json;
  check('graph cluster survives restart',
    graph2.clusters.some((c) => c.alertCount === 4));
} catch (e) {
  fail++; console.log('FAIL exception', e.message, log.slice(-500));
} finally {
  await stop();
  console.log(`\ncorrelation-e2e: ${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
}

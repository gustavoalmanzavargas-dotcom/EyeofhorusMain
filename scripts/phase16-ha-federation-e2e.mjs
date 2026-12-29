#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 16C HA/federation depth E2E: child health state machine
// (unknown/healthy/degraded/unreachable/disabled with recovery
// hysteresis), federation sync conflict handling (duplicate, stale,
// identity mismatch, instance change, malformed/inconsistent, clock skew,
// version regression, slow peer, auth/HTTP errors, duplicate peer
// registration), conflict acknowledgement, operator PATCH resolution,
// and the failover-readiness verdict (honest: no automatic failover).
//
// The peer is a MOCK child instance: it verifies the master's HMAC
// signature exactly like a real child, then returns controllable
// summaries/failures so every transition is driven by real poll outcomes.
// Run: npm run build && node scripts/phase16-ha-federation-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import http from 'http';
import os from 'os';
import path from 'path';

const MASTER = 3471, PEER = 3472, DEAD = 3473;
const SECRET = 'phase16c-shared-secret-0123456789';
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};

// --- Mock peer (child instance) ---------------------------------------------
let mode = 'ok';
let summarySeq = 0;
let lastSent = null;
let peerAgentsTotal = 10;
let peerVersion = '0.17.0';
let signatureChecks = 0;
function freshSummary(overrides = {}) {
  summarySeq += 1;
  return {
    version: peerVersion,
    summaryId: `sum-mock-${summarySeq}`,
    instanceId: 'inst-mock-peer-1',
    generatedAt: new Date().toISOString(),
    instances: 1,
    agents: { total: peerAgentsTotal, active: 8, stale: peerAgentsTotal - 8 },
    alerts: { total: 5, open: 3, criticalOpen: 1 },
    cases: { total: 4, open: 2 },
    compliance: { scanId: null, note: 'No compliance scan has run on this instance.' },
    suite: { suiteId: 'business', status: 'active', billableEndpoints: 10, monthlyTotalUsd: 2500 },
    ...overrides,
  };
}
const peerSrv = http.createServer((req, res) => {
  const send = (status, obj) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(obj));
  };
  if (req.url !== '/api/federation/summary') return send(404, { error: 'not found' });
  // Verify the master signature the same way a real child does:
  // HMAC-SHA256 keyed by sha256(secret) hex over the canonical string.
  const childId = req.headers['x-eoh-federation-child'];
  const timestamp = req.headers['x-eoh-federation-timestamp'];
  const nonce = req.headers['x-eoh-federation-nonce'];
  const signature = req.headers['x-eoh-federation-signature'];
  const key = crypto.createHash('sha256').update(SECRET).digest('hex');
  const expected = crypto.createHmac('sha256', key)
    .update(`${childId}.${timestamp}.${nonce}.GET./api/federation/summary`)
    .digest('hex');
  signatureChecks += 1;
  if (childId !== 'mock-child-1' || signature !== expected)
    return send(401, { error: 'Federation signature verification failed.' });

  const respond = () => {
    switch (mode) {
      case 'ok': lastSent = freshSummary(); return send(200, { childId, summary: lastSent });
      case 'slow':
        return setTimeout(() => {
          lastSent = freshSummary(); send(200, { childId, summary: lastSent });
        }, 700);
      case 'duplicate': return send(200, { childId, summary: lastSent });
      case 'stale':
        return send(200, { childId, summary: freshSummary({
          generatedAt: new Date(Date.now() - 3600000).toISOString() }) });
      case 'identity-mismatch':
        return send(200, { childId: 'someone-else', summary: freshSummary() });
      case 'instance-changed':
        return send(200, { childId, summary: freshSummary({
          instanceId: 'inst-a-different-instance' }) });
      case 'inconsistent':
        return send(200, { childId, summary: freshSummary({
          agents: { total: 2, active: 9, stale: 0 } }) });
      case 'malformed':
        return send(200, { childId, summary: freshSummary({
          alerts: { total: 'many', open: 3, criticalOpen: 1 } }) });
      case 'clock-skew':
        return send(200, { childId, summary: freshSummary({
          generatedAt: new Date(Date.now() + 3600000).toISOString() }) });
      case 'http500': return send(500, { error: 'mock child exploded' });
      default: return send(500, { error: `unknown mock mode ${mode}` });
    }
  };
  respond();
});
await new Promise((r) => peerSrv.listen(PEER, '127.0.0.1', r));

// --- Real master server -------------------------------------------------------
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p16c-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(MASTER),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'p16c-e2e-jwt-secret-0123456789abcdef',
  FEDERATION_SLOW_POLL_MS: '400',
  SYSLOG_PORT: String(MASTER + 1000) };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });

async function req(method, p, token, body, headers = {}) {
  const r = await fetch(`http://127.0.0.1:${MASTER}${p}`, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
const state = (child) => child?.health?.effectiveState;
try {
  let ready = false;
  for (let i = 0; i < 80 && !ready; i++) {
    try { ready = (await fetch(`http://127.0.0.1:${MASTER}/api/ready`)).ok; } catch {}
    if (!ready) await new Promise((r) => setTimeout(r, 500));
  }
  check('master ready', ready, log.slice(-400));
  const tok = (await req('POST', '/api/auth/login', null,
    { email: 'admin@example.com', password: 'AdminPass123!' })).json.token;
  check('admin login', !!tok);
  check('federation health unauth 401',
    (await req('GET', '/api/federation/health', null)).status === 401);
  check('federation conflicts unauth 401',
    (await req('GET', '/api/federation/conflicts', null)).status === 401);
  check('ha-status unauth 401',
    (await req('GET', '/api/platform/ha-status', null)).status === 401);

  const emptyHealth = await req('GET', '/api/federation/health', tok);
  check('health with no children: all counts zero + thresholds',
    emptyHealth.json.counts.healthy === 0 &&
    emptyHealth.json.thresholds.unreachableAfterConsecutiveTransportFailures === 3 &&
    emptyHealth.json.thresholds.recoveryCleanPollsRequired === 2,
    JSON.stringify(emptyHealth.json).slice(0, 300));

  // Register mock peer -> first poll healthy, totals include peer numbers.
  const reg = await req('POST', '/api/federation/children', tok,
    { name: 'Mock Peer', childId: 'mock-child-1',
      baseUrl: `http://127.0.0.1:${PEER}`, secret: SECRET, allowInsecureHttp: true });
  const childId = reg.json.child?.id;
  check('mock peer registered, first poll accepted + healthy',
    reg.status === 201 && reg.json.poll.ok === true &&
    reg.json.poll.accepted === true && state(reg.json.child) === 'healthy',
    JSON.stringify(reg.json).slice(0, 400));
  check('master signature verified by mock peer', signatureChecks >= 1);
  check('child secret never returned', !JSON.stringify(reg.json).includes(SECRET));
  const dash1 = await req('GET', '/api/federation/dashboard', tok);
  check('dashboard counts mock peer (10 agents), healthy, not partial',
    dash1.json.totals.agentsTotal === 10 && dash1.json.totals.childrenHealthy === 1 &&
    dash1.json.totals.partial === false && dash1.json.totals.instancesReporting === 2,
    JSON.stringify(dash1.json.totals));

  // Duplicate peer registration would double-count: refused as conflict.
  const dupPeer = await req('POST', '/api/federation/children', tok,
    { name: 'Same Peer Again', childId: 'mock-child-2',
      baseUrl: `http://127.0.0.1:${PEER}`, secret: SECRET, allowInsecureHttp: true });
  check('duplicate peer baseUrl 409 duplicate_peer',
    dupPeer.status === 409 && dupPeer.json.conflict === 'duplicate_peer',
    JSON.stringify(dupPeer.json));

  const poll = () => req('POST', `/api/federation/children/${childId}/poll`, tok, {});

  // Duplicate summary -> conflict, degraded, not counted as fresh.
  mode = 'duplicate';
  const dup = await poll();
  check('duplicate summary rejected as conflict, degraded',
    dup.json.poll.ok === false && dup.json.poll.reachable === true &&
    dup.json.poll.conflicts[0]?.type === 'duplicate_summary' &&
    state(dup.json.child) === 'degraded', JSON.stringify(dup.json).slice(0, 400));
  const conflicts1 = await req('GET', '/api/federation/conflicts', tok);
  check('conflicts endpoint lists active duplicate_summary',
    conflicts1.json.active >= 1 &&
    conflicts1.json.conflicts.some((c) => c.type === 'duplicate_summary' &&
      c.childId === 'mock-child-1'), JSON.stringify(conflicts1.json).slice(0, 300));
  const ack = await req('POST',
    `/api/federation/children/${childId}/conflicts/ack`, tok, {});
  check('ack records awareness but does NOT upgrade health',
    ack.json.acknowledged >= 1 && state(ack.json.child) === 'degraded',
    JSON.stringify(ack.json).slice(0, 300));
  const conflicts2 = await req('GET', '/api/federation/conflicts', tok);
  check('acked conflicts leave the active list', conflicts2.json.active === 0,
    JSON.stringify(conflicts2.json).slice(0, 200));

  // Clean poll recovers degraded -> healthy in one step.
  mode = 'ok';
  const recovered = await poll();
  check('clean poll recovers degraded -> healthy',
    recovered.json.poll.ok === true && state(recovered.json.child) === 'healthy');

  // Each fatal conflict type: reachable, rejected, degraded, last accepted
  // summary preserved (agents total stays 10 in the child record).
  for (const [m, type] of [
    ['stale', 'stale_summary'],
    ['identity-mismatch', 'identity_mismatch'],
    ['instance-changed', 'instance_changed'],
    ['inconsistent', 'inconsistent_summary'],
    ['malformed', 'malformed_summary'],
    ['clock-skew', 'clock_skew'],
  ]) {
    mode = m;
    const r = await poll();
    check(`${m} -> ${type} conflict, degraded, last summary kept`,
      r.json.poll.ok === false && r.json.poll.accepted === false &&
      r.json.poll.conflicts.some((c) => c.type === type) &&
      state(r.json.child) === 'degraded' &&
      r.json.child.lastSummary.agents.total === 10,
      JSON.stringify(r.json.poll).slice(0, 300));
    mode = 'ok';
    const back = await poll();
    check(`recovery after ${m}`, back.json.poll.ok === true &&
      state(back.json.child) === 'healthy');
  }

  // Version regression: accepted (fresh data) but degraded + conflict.
  peerVersion = '0.16.0'; peerAgentsTotal = 11; mode = 'ok';
  const regressed = await poll();
  check('version regression accepted but degraded with conflict',
    regressed.json.poll.ok === true && regressed.json.poll.accepted === true &&
    regressed.json.poll.conflicts.some((c) => c.type === 'version_regression') &&
    state(regressed.json.child) === 'degraded' &&
    regressed.json.child.lastSummary.agents.total === 11,
    JSON.stringify(regressed.json.poll).slice(0, 300));
  peerVersion = '0.17.0'; peerAgentsTotal = 10;
  await poll();

  // Slow peer: accepted but degraded.
  mode = 'slow';
  const slow = await poll();
  check('slow peer accepted but degraded (slow_peer)',
    slow.json.poll.ok === true && slow.json.poll.latencyMs >= 650 &&
    slow.json.poll.conflicts.some((c) => c.type === 'slow_peer') &&
    state(slow.json.child) === 'degraded',
    JSON.stringify(slow.json.poll).slice(0, 300));
  mode = 'ok';
  await poll();

  // HTTP 500: reachable but not syncing. Repeated errors stay degraded,
  // never unreachable, because the peer keeps answering.
  mode = 'http500';
  let httpErr;
  for (let i = 0; i < 3; i++) httpErr = await poll();
  check('peer HTTP 500 x3 stays degraded (reachable), not unreachable',
    httpErr.json.poll.reachable === true &&
    httpErr.json.poll.conflicts[0]?.type === 'peer_http_error' &&
    state(httpErr.json.child) === 'degraded',
    JSON.stringify(httpErr.json.child.health).slice(0, 300));

  // Wrong secret via PATCH: auth_rejected conflict, still degraded.
  const wrongSecret = await req('PATCH', `/api/federation/children/${childId}`, tok,
    { secret: 'wrong-secret-wrong-secret-012345' });
  check('PATCH wrong secret -> auth_rejected, degraded',
    wrongSecret.json.poll.ok === false &&
    wrongSecret.json.poll.conflicts[0]?.type === 'auth_rejected' &&
    state(wrongSecret.json.child) === 'degraded',
    JSON.stringify(wrongSecret.json.poll).slice(0, 300));
  mode = 'ok';
  const fixedSecret = await req('PATCH', `/api/federation/children/${childId}`, tok,
    { secret: SECRET });
  check('PATCH correct secret resolves auth conflict -> healthy',
    fixedSecret.json.poll.ok === true && state(fixedSecret.json.child) === 'healthy',
    JSON.stringify(fixedSecret.json.poll).slice(0, 300));

  // Transport failures: degraded, degraded, then unreachable at threshold.
  const toDead = await req('PATCH', `/api/federation/children/${childId}`, tok,
    { baseUrl: `http://127.0.0.1:${DEAD}`, allowInsecureHttp: true });
  check('1st transport failure -> degraded',
    toDead.json.poll.reachable === false && state(toDead.json.child) === 'degraded',
    JSON.stringify(toDead.json.child.health).slice(0, 300));
  const fail2 = await poll();
  check('2nd transport failure -> still degraded',
    state(fail2.json.child) === 'degraded' &&
    fail2.json.child.health.consecutiveFailures === 2);
  const fail3 = await poll();
  check('3rd transport failure -> unreachable',
    state(fail3.json.child) === 'unreachable' &&
    fail3.json.child.health.consecutiveFailures === 3 &&
    fail3.json.child.health.history.some((h) => h.to === 'unreachable'),
    JSON.stringify(fail3.json.child.health).slice(0, 400));
  const dashDown = await req('GET', '/api/federation/dashboard?cached=1', tok);
  check('cached dashboard: unreachable child excluded, partial, stale shown',
    dashDown.json.totals.partial === true &&
    dashDown.json.totals.childrenUnreachable === 1 &&
    dashDown.json.totals.agentsTotal === 0 &&
    dashDown.json.children[0].stale === true &&
    dashDown.json.children[0].summary.agents.total === 10,
    JSON.stringify(dashDown.json.totals));

  // Recovery hysteresis: first clean poll after unreachable is degraded
  // (recovering), second consecutive clean poll earns healthy.
  const back1 = await req('PATCH', `/api/federation/children/${childId}`, tok,
    { baseUrl: `http://127.0.0.1:${PEER}`, allowInsecureHttp: true });
  check('first clean poll after unreachable -> degraded (hysteresis)',
    back1.json.poll.ok === true && state(back1.json.child) === 'degraded' &&
    /hysteresis/.test(back1.json.child.health.lastTransitionReason),
    JSON.stringify(back1.json.child.health).slice(0, 400));
  const back2 = await poll();
  check('second consecutive clean poll -> healthy',
    back2.json.poll.ok === true && state(back2.json.child) === 'healthy');

  // Disable/enable lifecycle.
  const disabled = await req('PATCH', `/api/federation/children/${childId}`, tok,
    { enabled: false });
  check('disabled child reports disabled state',
    state(disabled.json.child) === 'disabled' && disabled.json.poll === null);
  check('polling a disabled child 409', (await poll()).status === 409);
  const dashDisabled = await req('GET', '/api/federation/dashboard?cached=1', tok);
  check('disabled child excluded from dashboard',
    dashDisabled.json.totals.childrenRegistered === 0 &&
    dashDisabled.json.totals.partial === false);
  const enabled = await req('PATCH', `/api/federation/children/${childId}`, tok,
    { enabled: true });
  check('re-enabled child polls and earns healthy',
    enabled.json.poll.ok === true && state(enabled.json.child) === 'healthy');

  // Health endpoint rollup + history is real.
  const health = await req('GET', '/api/federation/health', tok);
  check('health rollup: 1 healthy, transitions recorded',
    health.json.counts.healthy === 1 &&
    health.json.children[0].health.history.length >= 5 &&
    health.json.children[0].health.totalPolls >= 15,
    JSON.stringify(health.json.counts));

  // Local summary carries summaryId + instanceId for peer-side checks.
  await req('PUT', '/api/federation/identity', tok,
    { childId: 'master-as-child', secret: SECRET });
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(12).toString('base64url');
  const key = crypto.createHash('sha256').update(SECRET).digest('hex');
  const sig = crypto.createHmac('sha256', key)
    .update(`master-as-child.${ts}.${nonce}.GET./api/federation/summary`).digest('hex');
  const ownSummary = await req('GET', '/api/federation/summary', null, undefined, {
    'x-eoh-federation-child': 'master-as-child',
    'x-eoh-federation-timestamp': ts,
    'x-eoh-federation-nonce': nonce,
    'x-eoh-federation-signature': sig });
  check('local summary includes summaryId + instanceId',
    ownSummary.status === 200 && !!ownSummary.json.summary.summaryId &&
    !!ownSummary.json.summary.instanceId,
    JSON.stringify(ownSummary.json).slice(0, 300));

  // Failover readiness: SQLite + no replica => not_ready, blockers named,
  // automatic failover explicitly false, RTO honestly unknown.
  const ha = await req('GET', '/api/platform/ha-status', tok);
  const readiness = ha.json.readiness;
  check('readiness verdict not_ready on SQLite without replica',
    readiness.verdict === 'not_ready' &&
    readiness.blockers.some((b) => b.id === 'primary-db') &&
    readiness.blockers.some((b) => b.id === 'replica-configured'),
    JSON.stringify(readiness).slice(0, 400));
  check('readiness never claims automatic failover',
    readiness.automaticFailover === false &&
    /no built-in automatic failover/i.test(readiness.automaticFailoverNote));
  check('readiness RTO/data-loss honestly unknown without probe',
    readiness.recoveryTimeObjective === null &&
    readiness.estimatedDataLossSeconds === null);
  check('readiness checks cover probe/lag/secrets/backup/children/manager',
    ['replica-probe', 'replica-lag', 'shared-secrets', 'backup-evidence',
     'federation-children', 'external-failover-manager']
      .every((id) => readiness.checks.some((c) => c.id === id)),
    readiness.checks.map((c) => `${c.id}:${c.status}`).join(','));
  check('external failover manager is unknown, never assumed',
    readiness.checks.find((c) => c.id === 'external-failover-manager').status === 'unknown');
  check('federation children check passes with healthy mock peer',
    readiness.checks.find((c) => c.id === 'federation-children').status === 'pass');
  check('readiness does not leak secret values',
    !JSON.stringify(ha.json).includes(SECRET) &&
    !JSON.stringify(ha.json).includes(env.JWT_SECRET));
  const haProbe = await req('GET', '/api/platform/ha-status?probe=1', tok);
  check('probe without replica: honest failure, verdict stays not_ready',
    haProbe.json.probe.ok === false &&
    haProbe.json.readiness.verdict === 'not_ready' &&
    haProbe.json.readiness.checks
      .find((c) => c.id === 'replica-probe').status === 'fail');
} finally {
  srv.kill('SIGTERM');
  peerSrv.close();
}
console.log(`\nphase16-ha-federation-e2e: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

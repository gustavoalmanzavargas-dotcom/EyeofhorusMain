#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 28 E2E: DevTools threat simulation as a full-pipeline dry run.
// Proves the last 501 stub is now real AND safe: verdicts mirror the
// ingest pipeline (fallback alert, rule match, suppression, event
// filter, whitelist/blacklist, dedupe, auto-case, neural routing
// AI 1-6 / Gustavo 7+, SOAR would-fire), while NOTHING is stored and
// no ingestion/filter/suppression/neural counters move.
// Run: npm run build && node scripts/phase28-simulation-e2e.mjs
import { spawn } from 'child_process';
import fs from 'fs'; import os from 'os'; import path from 'path';

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => { cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`); };

const PORT = 3491;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-p28-'));
const env = { ...process.env, REQUIRE_ADMIN_2FA: 'false', NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5691', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  JWT_SECRET: 'p28-test-secret-not-a-real-credential',
  ADMIN_EMAIL: 'admin@p28.local', ADMIN_PASSWORD: 'P28AdminPass123!' };
delete env.ALLOWED_USER_EMAILS;
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', d => log += d); srv.stderr.on('data', d => log += d);
const BASE = `http://127.0.0.1:${PORT}`;
const req = async (method, p, { token, body } = {}) => {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
};
try {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) break; } catch {}
    await new Promise(r => setTimeout(r, 500));
  }
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@p28.local', password: 'P28AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token, String(login.status));
  const admin = login.json.token;
  const sim = (body, token = admin) =>
    req('POST', '/api/devtools/simulate-threat', { token, body });
  const snapshot = async () => {
    const m = (await req('GET', '/api/metrics', { token: admin })).json;
    const alerts = (await req('GET', '/api/security-events?limit=5000', { token: admin })).json;
    const cases = (await req('GET', '/api/cases', { token: admin })).json;
    return { events: m.stores.events, alerts: m.stores.alerts,
      ingestion: m.ingestion.total, suppressed: m.ingestion.suppressed,
      filtered: m.ingestion.filtered,
      alertCount: Array.isArray(alerts) ? alerts.length : -1,
      caseCount: Array.isArray(cases) ? cases.length : -1 };
  };

  // Auth + validation
  check('unauthenticated 401', (await sim({ message: 'x', level: 12 }, '')).status === 401);
  check('empty payload 400', (await sim({})).status === 400);
  check('level out of range 400', (await sim({ message: 'x', level: 99 })).status === 400);
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op@p28.local', password: 'P28Operator123!', role: 'operator' } });
  const opLogin = await req('POST', '/api/auth/login',
    { body: { email: 'op@p28.local', password: 'P28Operator123!' } });
  check('operator 403 (admin-only devtools)',
    (await sim({ message: 'x', level: 12 }, opLogin.json.token)).status === 403,
    String(opLogin.status));

  const before = await snapshot();

  // High level -> would-alert, severity 7+ routes to Gustavo, auto-case
  const hi = await sim({ message: 'ransomware encryption detected on file server',
    level: 14, host: 'fs-1', user: 'alice', srcip: '203.0.113.9', technique: 'T1486' });
  check('high level 200 dry-run', hi.status === 200 && hi.json.dryRun === true &&
    hi.json.persisted === false, JSON.stringify(hi.json).slice(0, 300));
  check('high level verdict would-alert', hi.json.verdict === 'would-alert', hi.json.verdict);
  const hiAlert = hi.json.wouldAlerts?.[0];
  check('high level neural severity 7+ -> gustavo',
    hiAlert?.neural?.severity >= 7 && /gustavo/.test(hiAlert.neural.route) &&
    hiAlert.neural.action === 'escalate', JSON.stringify(hiAlert?.neural));
  check('high level would auto-create case', hiAlert?.autoCase === true);

  // Low level, no rule -> no-alert
  const low = await sim({ message: 'routine heartbeat ok', level: 2, host: 'ws-9' });
  check('low level verdict no-alert', low.json.verdict === 'no-alert' &&
    low.json.wouldAlerts.length === 0, JSON.stringify(low.json).slice(0, 200));

  // Explicit alert at low level -> would-alert routed to AI (1-6)
  const expl = await sim({ message: 'operator posted test alert', level: 3,
    host: 'ws-9', explicitAlert: true });
  check('explicit low alert would-alert AI-routed',
    expl.json.verdict === 'would-alert' &&
    expl.json.wouldAlerts[0].neural.severity <= 6 &&
    /^ai/.test(expl.json.wouldAlerts[0].neural.route),
    JSON.stringify(expl.json.wouldAlerts?.[0]?.neural));

  // Rule match + SOAR would-fire (not executed)
  const rule = await req('POST', '/api/rules', { token: admin, body: {
    description: 'P28 marker rule', level: 11, ruleId: 'p28-rule',
    matchField: 'message', matchOperator: 'contains', matchValue: 'p28-marker' } });
  check('create rule', rule.status === 201, String(rule.status));
  const pb = await req('POST', '/api/soar/playbooks', { token: admin, body: {
    name: 'P28 playbook', trigger: { type: 'alert', minLevel: 10 },
    actions: [{ type: 'create_case', title: 'p28' }] } });
  check('create playbook', pb.status === 201, String(pb.status));
  const ruled = await sim({ message: 'p28-marker seen in telemetry', level: 5, host: 'ws-2' });
  check('rule match previewed', ruled.json.stages.matchedRules.some(r => r.ruleId === 'p28-rule'),
    JSON.stringify(ruled.json.stages.matchedRules));
  check('SOAR would-fire previewed, not executed',
    ruled.json.wouldAlerts.some(a => a.soarWouldFire.some(p => p.name === 'P28 playbook')),
    JSON.stringify(ruled.json.wouldAlerts).slice(0, 300));
  const pbs = (await req('GET', '/api/soar/playbooks', { token: admin })).json;
  const p28pb = (Array.isArray(pbs) ? pbs : []).find(p => p.name === 'P28 playbook');
  check('playbook executions still empty', !!p28pb && (p28pb.executions || []).length === 0);

  // Suppression preview, counter untouched
  const sup = await req('POST', '/api/suppression-rules', { token: admin, body: {
    name: 'p28 suppress', field: 'message', value: 'p28-suppress-me' } });
  check('create suppression', sup.status === 201, String(sup.status));
  const suppressed = await sim({ message: 'p28-suppress-me please', level: 13, host: 'ws-3' });
  check('suppression verdict', suppressed.json.verdict === 'suppressed' &&
    /suppression:/.test(suppressed.json.stages.suppression.reason),
    JSON.stringify(suppressed.json.stages.suppression));
  const sups = (await req('GET', '/api/suppression-rules', { token: admin })).json;
  const p28sup = (Array.isArray(sups) ? sups : []).find(s => s.name === 'p28 suppress');
  check('suppression counter untouched by dry run',
    !!p28sup && (p28sup.suppressedEventsCount || 0) === 0,
    JSON.stringify(p28sup));

  // Event filter preview: Active filter would drop low level, protected bypass at high
  const filt = await req('POST', '/api/event-filters', { token: admin, body: {
    name: 'p28 filter', status: 'Active',
    conditions: [{ field: 'message', operator: 'contains', value: 'p28-filter-me' }] } });
  check('create filter', filt.status === 201, JSON.stringify(filt.json).slice(0, 200));
  const filtered = await sim({ message: 'p28-filter-me noise', level: 3, host: 'ws-4' });
  check('filter verdict filtered', filtered.json.verdict === 'filtered' &&
    filtered.json.stages.eventFilters.some(f => f.effect === 'would-drop'),
    JSON.stringify(filtered.json.stages.eventFilters));
  const protectedSim = await sim({ message: 'p28-filter-me critical', level: 14, host: 'ws-4' });
  check('protected event bypasses filter preview',
    protectedSim.json.verdict === 'would-alert' &&
    protectedSim.json.stages.eventFilters.some(f => f.effect === 'protected-bypass'),
    JSON.stringify(protectedSim.json.stages.eventFilters));
  const filters = (await req('GET', '/api/event-filters', { token: admin })).json;
  const p28f = (Array.isArray(filters) ? filters : []).find(f => f.name === 'p28 filter');
  check('filter counters untouched by dry run',
    !!p28f && (p28f.filteredCount || 0) === 0 && (p28f.protectedBypassCount || 0) === 0,
    JSON.stringify(p28f).slice(0, 200));

  // Blacklist raises level; whitelist suppresses
  await req('POST', '/api/ip-lists/blacklist', { token: admin, body: { ip: '198.51.100.7' } });
  const bl = await sim({ message: 'connection attempt', level: 2, host: 'ws-5', srcip: '198.51.100.7' });
  check('blacklisted source would alert at raised level',
    bl.json.verdict === 'would-alert' && bl.json.event.level >= 12 &&
    bl.json.stages.ipLists.blacklisted === true, JSON.stringify(bl.json.event));
  await req('POST', '/api/ip-lists/whitelist', { token: admin, body: { ip: '198.51.100.8' } });
  // Blacklist-add is a real operator action that itself raises a
  // notice alert; snapshot after it so the purity check below
  // isolates simulation effects only.
  const afterIpLists = await snapshot();
  const wl = await sim({ message: 'known scanner', level: 13, host: 'ws-5', srcip: '198.51.100.8' });
  check('whitelisted source suppressed preview',
    wl.json.verdict === 'suppressed' && wl.json.stages.suppression.reason === 'whitelist',
    JSON.stringify(wl.json.stages.suppression));

  const preReal = await snapshot();
  check('all pre-ingest dry runs stored/counted nothing',
    preReal.events === before.events && preReal.alerts === afterIpLists.alerts &&
    preReal.caseCount === afterIpLists.caseCount &&
    preReal.ingestion === before.ingestion &&
    preReal.suppressed === before.suppressed && preReal.filtered === before.filtered,
    JSON.stringify({ before, afterIpLists, preReal }));

  // Dedupe preview: real ingest first, then simulation dedupes into it
  const real = await req('POST', '/api/security-events', { token: admin, body: {
    message: 'p28 dedupe real event', level: 12, host: 'ws-dedupe', user: 'bob',
    rule: 'P28 dedupe rule', ruleId: 'p28-dedupe' } });
  check('real ingest accepted', [200, 201, 202].includes(real.status), String(real.status));
  const mid = await snapshot();
  check('real ingest stored alert+event', mid.alerts > before.alerts && mid.events > before.events,
    JSON.stringify({ before, mid }));
  const dedup = await sim({ message: 'p28 dedupe real event again', level: 12,
    host: 'ws-dedupe', user: 'bob', rule: 'P28 dedupe rule', ruleId: 'p28-dedupe' });
  check('dedupe preview names existing alert',
    dedup.json.wouldAlerts.some(a => a.dedupe.wouldDedupe && a.dedupe.existingAlertId),
    JSON.stringify(dedup.json.wouldAlerts).slice(0, 300));

  // THE purity proof: after all simulations above (post-ingest ones
  // included), stores and ingestion counters equal the post-ingest
  // snapshot exactly -- simulations stored nothing and counted nothing.
  const after = await snapshot();
  check('dry runs stored nothing (events/alerts/cases)',
    after.events === mid.events && after.alerts === mid.alerts &&
    after.alertCount === mid.alertCount && after.caseCount === mid.caseCount,
    JSON.stringify({ mid, after }));
  check('dry runs moved no ingestion counters',
    after.ingestion === mid.ingestion && after.suppressed === mid.suppressed &&
    after.filtered === mid.filtered, JSON.stringify({ mid, after }));

  // Audit trail records the simulations (the one real record kept)
  const audit = await req('GET', '/api/audit-log', { token: admin });
  const entries = Array.isArray(audit.json) ? audit.json : (audit.json?.entries || []);
  check('simulation audit-logged',
    entries.some(e => e.action === 'devtools.simulate-threat'),
    JSON.stringify(entries.slice(0, 2)).slice(0, 200));
} finally {
  srv.kill('SIGTERM');
  await new Promise(r => { srv.on('exit', r); setTimeout(r, 3000); });
}
console.log(`\nPhase 28 simulation: ${pass} passed, ${fail} failed`);
if (fail) { console.log(log.slice(-3000)); process.exit(1); }

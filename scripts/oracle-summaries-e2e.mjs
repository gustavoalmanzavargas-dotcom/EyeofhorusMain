#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Oracle summarization depth E2E (Phase 7D-B).
// Boots the built server on a throwaway DB (no GEMINI_API_KEY) and
// verifies: honest not-configured status, honest empty state, case /
// incident summaries (timeline, entities, MITRE, severity rationale
// 1-6 AI vs 7+ Gustavo, grounded recommended actions, record-ID
// citations only), shift handover, daily SOC briefing (+previous-day
// delta, invalid/future date), entity/host/user risk narrative with
// stated derived-score formula, EN/ES, chat intents, tenant isolation,
// viewer read-only, restart persistence.
// Run: npm run build && node scripts/oracle-summaries-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3481, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-oracle-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5581', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  AGENT_ENROLLMENT_KEY: 'oracle-e2e-enroll-key' };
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
  await Promise.race([done, new Promise((r) => setTimeout(r, 8000))]);
  srv = null;
}
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, { token, body, instance } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text };
}
const loginAs = async (email, password) =>
  (await req('POST', '/api/auth/login', { body: { email, password } })).json?.token;
async function waitReady() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}
const todayUtc = new Date().toISOString().slice(0, 10);

try {
  start();
  check('server ready', await waitReady(), log.slice(-400));
  check('unauthenticated status/summary/chat 401',
    (await req('GET', '/api/oracle/status')).status === 401 &&
    (await req('GET', '/api/oracle/summaries/shift-handover')).status === 401 &&
    (await req('POST', '/api/oracle/chat', { body: { query: 'status' } })).status === 401);
  const admin = await loginAs('admin@example.com', 'AdminPass123!');
  check('admin login', !!admin, log.slice(-300));

  // Honest not-configured + empty state (nothing seeded yet).
  const status = (await req('GET', '/api/oracle/status', { token: admin })).json;
  check('status: Gemini not configured, extractive, severity policy, capabilities',
    status.gemini.configured === false && status.gemini.used === false &&
    /not set|not configured/i.test(status.gemini.note) &&
    status.source === 'local-extractive' && status.grounded === true &&
    /1-6/.test(status.severityPolicy) && /7\+/.test(status.severityPolicy) &&
    status.capabilities.includes('shift-handover') &&
    status.capabilities.includes('entity-risk'), JSON.stringify(status).slice(0, 300));
  const emptyHand = (await req('GET', '/api/oracle/summaries/shift-handover',
    { token: admin })).json;
  check('empty handover honest (empty, zero counts, no invented hosts)',
    emptyHand.empty === true && emptyHand.facts.windowAlerts === 0 &&
    emptyHand.facts.openSeverity7Plus === 0 &&
    /No matching stored records|nothing/i.test(emptyHand.text) &&
    !/oracle-host|win-dc|prod-server/i.test(emptyHand.text),
    emptyHand.text?.slice(0, 300));
  const emptyBrief = (await req('GET',
    `/api/oracle/summaries/daily-briefing?date=${todayUtc}`, { token: admin })).json;
  check('empty daily briefing honest + NOT ASSESSED compliance',
    emptyBrief.empty === true && emptyBrief.facts.windowAlerts === 0 &&
    /NOT ASSESSED/.test(emptyBrief.text) && /Previous day/.test(emptyBrief.text));
  check('unknown case/alert/entity 404, missing entity 400, bad date 400',
    (await req('GET', '/api/oracle/summaries/case/CASE-1', { token: admin })).status === 404 &&
    (await req('GET', '/api/oracle/summaries/alert/alert-nope', { token: admin })).status === 404 &&
    (await req('GET', '/api/oracle/summaries/entity?entity=ghost-host', { token: admin })).status === 404 &&
    (await req('GET', '/api/oracle/summaries/entity', { token: admin })).status === 400 &&
    (await req('GET', '/api/oracle/summaries/daily-briefing?date=18-12-2026', { token: admin })).status === 400);
  const future = (await req('GET', '/api/oracle/summaries/daily-briefing?date=2099-01-01',
    { token: admin })).json;
  check('future briefing is honest empty day', future.empty === true &&
    future.facts.windowAlerts === 0);

  // Seed real records through the API: agent, critical + related + low
  // alerts (full SIEM pipeline + neural triage), manual case with note.
  const agent = await req('POST', '/api/agents', { token: admin,
    body: { name: 'oracle-host-1', os: 'Linux', ip: '10.0.0.5' } });
  check('agent seeded', agent.status === 201, agent.text.slice(0, 200));
  const crit = await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Failed password for alice from 203.0.113.9 port 22 ssh2',
    level: 12, rule: 'SSH brute force', technique: 'T1110.001',
    tactic: 'Credential Access', host: { name: 'oracle-host-1' },
    user: { name: 'alice' }, source_ip: '203.0.113.9' } });
  check('critical alert seeded (level 12)', crit.status === 201 &&
    crit.json.level >= 12, crit.text.slice(0, 300));
  const critId = crit.json.id;
  const related = await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Successful login for alice from 203.0.113.9 after failures',
    level: 10, rule: 'SSH login after failures', technique: 'T1078',
    tactic: 'Initial Access', host: { name: 'oracle-host-1' },
    user: { name: 'alice' }, source_ip: '203.0.113.9' } });
  check('related alert seeded', related.status === 201, related.text.slice(0, 200));
  const low = await req('POST', '/api/security-events', { token: admin, body: {
    message: 'Routine software inventory completed on oracle-host-1',
    level: 3, rule: 'Inventory completed', host: { name: 'oracle-host-1' } } });
  check('low alert seeded', low.status === 201, low.text.slice(0, 200));

  const cases = (await req('GET', '/api/cases', { token: admin })).json;
  const autoCase = cases.find((x) => (x.alertIds || []).includes(critId));
  check('auto-case from critical alert exists', !!autoCase,
    JSON.stringify(cases).slice(0, 300));
  const manual = await req('POST', '/api/cases', { token: admin, body: {
    title: 'Oracle E2E incident', priority: 'HIGH', owner: '',
    description: 'Investigate SSH activity on oracle-host-1',
    alertIds: [critId, related.json.id, low.json.id] } });
  check('manual case seeded with linked alerts', manual.status === 201 &&
    manual.json.alertIds.length === 3, manual.text.slice(0, 300));
  const caseId = manual.json.id;
  await req('PUT', `/api/cases/${caseId}`, { token: admin,
    body: { note: 'Analyst verified the source IP with the network team.' } });

  // Known record IDs: every citation must resolve to a stored record.
  const known = new Set();
  for (const a of (await req('GET', '/api/security-events?limit=100', { token: admin })).json)
    known.add(`alert:${a.id}`);
  for (const x of (await req('GET', '/api/cases', { token: admin })).json)
    known.add(`case:${x.id}`);
  for (const a of (await req('GET', '/api/agents', { token: admin })).json)
    known.add(`agent:${a.id}`);
  const evs = (await req('GET', '/api/horus-search/events?limit=100', { token: admin })).json;
  for (const e of (Array.isArray(evs) ? evs : evs.events || [])) known.add(`event:${e.id}`);
  const citationsGrounded = (sum) =>
    sum.citations.length > 0 &&
    sum.citations.every((x) => known.has(`${x.type}:${x.id}`));

  // Case summary pipeline.
  const cs = (await req('GET', `/api/oracle/summaries/case/${caseId}`,
    { token: admin })).json;
  check('case summary: grounded, extractive, Gemini unused/not-configured',
    cs.kind === 'case' && cs.grounded === true &&
    cs.source === 'local-extractive' && cs.gemini.configured === false &&
    cs.gemini.used === false && citationsGrounded(cs),
    JSON.stringify(cs.citations));
  check('case summary facts: 3 linked alerts, severity 7+ present, MITRE/host/user/IP',
    cs.facts.linkedAlerts === 3 && cs.facts.severity7Plus >= 1 &&
    cs.facts.techniques.includes('T1110.001') &&
    cs.facts.hosts.includes('oracle-host-1') &&
    cs.facts.users.includes('alice') &&
    cs.facts.sourceIps.includes('203.0.113.9'), JSON.stringify(cs.facts));
  check('case summary text: timeline+note, entities, MITRE, severity rationale, citations',
    /Timeline/.test(cs.text) && /Analyst verified the source IP/.test(cs.text) &&
    /Entities/.test(cs.text) && /T1110\.001/.test(cs.text) &&
    /Severity rationale/.test(cs.text) && /7\+/.test(cs.text) &&
    /Gustavo/.test(cs.text) && cs.text.includes(`[alert:${critId}]`) &&
    cs.text.includes(`[case:${caseId}]`), cs.text.slice(0, 400));
  check('case summary actions grounded, no containment claimed',
    cs.recommendedActions.length >= 1 &&
    cs.recommendedActions.some((a) => a.priority === 'P1') &&
    cs.recommendedActions.every((a) => Array.isArray(a.citations)) &&
    !/has been isolated|was blocked|has been contained|remediation complete/i.test(cs.text),
    JSON.stringify(cs.recommendedActions).slice(0, 300));
  check('case summary limitations stated (no root cause claim)',
    cs.limitations.some((l) => /root cause/i.test(l)));

  // Alert/incident summary.
  const as = (await req('GET', `/api/oracle/summaries/alert/${critId}`,
    { token: admin })).json;
  check('alert summary: related correlation, linked case, severity rationale',
    as.kind === 'alert' && as.facts.relatedAlerts >= 1 &&
    !!as.facts.caseId && as.facts.severity >= 7 &&
    /correlated/i.test(as.text) && citationsGrounded(as),
    JSON.stringify(as.facts));

  // Shift handover + daily briefing over seeded window.
  const hand = (await req('GET', '/api/oracle/summaries/shift-handover?hours=12',
    { token: admin })).json;
  check('handover: window counts, attention 7+, handled section, citations grounded',
    hand.kind === 'shift-handover' && hand.empty === false &&
    hand.facts.windowAlerts >= 3 && hand.facts.openSeverity7Plus >= 1 &&
    hand.facts.windowCases >= 1 && /Needs attention/.test(hand.text) &&
    /Handled by the AI/.test(hand.text) && citationsGrounded(hand),
    JSON.stringify(hand.facts));
  const brief = (await req('GET',
    `/api/oracle/summaries/daily-briefing?date=${todayUtc}`, { token: admin })).json;
  check('daily briefing: today counts, previous-day delta, top rule/host/MITRE',
    brief.kind === 'daily-briefing' && brief.facts.windowAlerts >= 3 &&
    /Previous day/.test(brief.text) && /Top rules/.test(brief.text) &&
    brief.facts.topHosts.some((h) => h.name === 'oracle-host-1') &&
    brief.facts.topTechniques.some((t) => t.name === 'T1110.001') &&
    citationsGrounded(brief), JSON.stringify(brief.facts).slice(0, 300));

  // Entity risk narrative (host + user + IP), formula stated.
  const ent = (await req('GET',
    '/api/oracle/summaries/entity?entity=oracle-host-1&type=host',
    { token: admin })).json;
  check('entity host risk: derived score/tier, formula, counts, agent cited',
    ent.kind === 'entity' && ent.facts.alerts >= 3 &&
    ent.facts.riskScore > 0 && ent.facts.riskScore <= 100 &&
    ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(ent.facts.riskTier) &&
    /Derived risk score/.test(ent.text) && /not an ML model/.test(ent.text) &&
    ent.citations.some((x) => x.type === 'agent') && citationsGrounded(ent),
    JSON.stringify(ent.facts));
  const entUser = (await req('GET', '/api/oracle/summaries/entity?entity=alice&type=user',
    { token: admin })).json;
  check('entity user risk matches alice alerts only',
    entUser.facts.alerts >= 2 && entUser.facts.users.includes('alice'));
  const entIp = (await req('GET',
    '/api/oracle/summaries/entity?entity=203.0.113.9&type=ip', { token: admin })).json;
  check('entity IP risk matches source-IP alerts',
    entIp.facts.alerts >= 2 && entIp.facts.sourceIps.includes('203.0.113.9'));

  // EN/ES.
  const csEs = (await req('GET', `/api/oracle/summaries/case/${caseId}?lang=es`,
    { token: admin })).json;
  check('case summary ES: headings + severity policy in Spanish',
    csEs.lang === 'es' && /Cronología/.test(csEs.text) &&
    /Justificación de severidad/.test(csEs.text) && /Gustavo/.test(csEs.text) &&
    csEs.text.includes(`[alert:${critId}]`), csEs.text.slice(0, 300));
  const handEs = (await req('GET', '/api/oracle/summaries/shift-handover?lang=es',
    { token: admin })).json;
  check('handover ES', /Entrega de turno/.test(handEs.text) &&
    /Requiere atención/.test(handEs.text));
  const briefEs = (await req('GET', '/api/oracle/summaries/daily-briefing?lang=es',
    { token: admin })).json;
  check('daily briefing ES', /Informe diario del SOC/.test(briefEs.text));

  // Chat intents route into the same pipeline.
  const chat = async (query, lang) => (await req('POST', '/api/oracle/chat',
    { token: admin, body: { query, lang } })).json;
  const chatCase = await chat(`Summarize case ${caseId}`);
  check('chat case summary intent + structured summary + keyless note',
    chatCase.intent === 'case-summary' && chatCase.summary?.kind === 'case' &&
    chatCase.configured === false && /GEMINI_API_KEY is not set/.test(chatCase.note) &&
    chatCase.reply.includes(`[alert:${critId}]`));
  const chatHand = await chat('Give me the shift handover for the last 12 hours');
  check('chat handover intent', chatHand.intent === 'shift-handover' &&
    chatHand.summary?.facts.windowAlerts >= 3);
  const chatBrief = await chat('Daily SOC briefing please');
  check('chat daily briefing intent', chatBrief.intent === 'daily-briefing' &&
    chatBrief.summary?.kind === 'daily-briefing');
  const chatEnt = await chat('What is the host risk for oracle-host-1?');
  check('chat entity risk intent', chatEnt.intent === 'entity-risk' &&
    chatEnt.summary?.facts.entity === 'oracle-host-1');
  const chatMitre = await chat('Explain the most common MITRE technique in recent alerts');
  check('chat MITRE grounded counts', chatMitre.intent === 'mitre' &&
    /T1110\.001/.test(chatMitre.reply) && chatMitre.reply.includes('[alert:'));
  const chatPrio = await chat('What should I investigate first?');
  check('chat priority queue grounded', chatPrio.intent === 'priority' &&
    chatPrio.reply.includes(`[alert:${critId}]`));
  const chatUnknown = await chat('Summarize case CASE-9999999999999');
  check('chat unknown case honest, nothing invented',
    chatUnknown.intent === 'case-summary' && !chatUnknown.summary &&
    /not stored in this scope/.test(chatUnknown.reply));
  const chatEs = await chat('Dame la entrega de turno', 'es');
  check('chat ES handover', chatEs.intent === 'shift-handover' &&
    /Entrega de turno/.test(chatEs.reply));
  const chatGib = await chat('flibberty gibbet');
  check('chat unknown intent lists capabilities, no fabrication',
    /shift handover/.test(chatGib.reply) && /entity\/host risk/.test(chatGib.reply));

  // Tenant isolation + viewer read-only.
  await req('POST', '/api/instances', { token: admin,
    body: { id: 'oracle-tenant', name: 'Oracle Tenant' } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'op-oracle@test.local', password: 'OperatorPass123!',
    role: 'operator', instanceIds: ['oracle-tenant'] } });
  await req('POST', '/api/users', { token: admin, body: {
    email: 'view-oracle@test.local', password: 'ViewerPass123!', role: 'viewer' } });
  const op = await loginAs('op-oracle@test.local', 'OperatorPass123!');
  const viewer = await loginAs('view-oracle@test.local', 'ViewerPass123!');
  const opHand = (await req('GET', '/api/oracle/summaries/shift-handover',
    { token: op })).json;
  check('tenant operator handover empty, no default-tenant leak',
    opHand.empty === true && opHand.facts.windowAlerts === 0 &&
    !opHand.text.includes('oracle-host-1') && !opHand.text.includes(caseId));
  check('tenant operator case/alert/entity of default tenant 404',
    (await req('GET', `/api/oracle/summaries/case/${caseId}`, { token: op })).status === 404 &&
    (await req('GET', `/api/oracle/summaries/alert/${critId}`, { token: op })).status === 404 &&
    (await req('GET', '/api/oracle/summaries/entity?entity=oracle-host-1',
      { token: op })).status === 404);
  const opChat = (await req('POST', '/api/oracle/chat', { token: op,
    body: { query: `Summarize case ${caseId}` } })).json;
  check('tenant chat does not leak default case',
    !opChat.summary && /not stored in this scope/.test(opChat.reply) &&
    !opChat.reply.includes('oracle-host-1'));
  check('cross-tenant instance header refused',
    (await req('GET', '/api/oracle/summaries/shift-handover',
      { token: op, instance: 'default' })).status === 403);
  check('viewer can read summaries (GET), chat POST still 403',
    (await req('GET', '/api/oracle/summaries/shift-handover',
      { token: viewer })).status === 200 &&
    (await req('GET', `/api/oracle/summaries/case/${caseId}`,
      { token: viewer })).status === 200 &&
    (await req('POST', '/api/oracle/chat', { token: viewer,
      body: { query: 'status' } })).status === 403);

  // Restart persistence: summaries recompute from persisted records.
  await stop(); start();
  check('server ready after restart', await waitReady(), log.slice(-300));
  const admin2 = await loginAs('admin@example.com', 'AdminPass123!');
  const cs2 = (await req('GET', `/api/oracle/summaries/case/${caseId}`,
    { token: admin2 })).json;
  check('case summary survives restart with same linked alerts',
    cs2.facts?.linkedAlerts === 3 && cs2.text.includes(`[alert:${critId}]`));
} finally {
  await stop();
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

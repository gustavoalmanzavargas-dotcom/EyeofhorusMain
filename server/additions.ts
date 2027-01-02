// Approved additions, part 1: ransomware canary + rollback, identity
// monitoring, vulnerability + patch management, dark-web credential
// monitoring. Part 2 (phishing, shadow-IT, monthly report, insurance
// readiness) lives in additionsMore.ts. Everything here acts on real
// agent telemetry / real feeds or reports an honest not-configured /
// failed state -- no fabricated detections, scores, or patch results.
import crypto from 'crypto';
import { queueCommand, waitForCommand, isAgentOnline } from './agentChannel';
import {
  store, getCtx, setAdditionsContext, pushAlert, pushCase, uid, nowIso,
  cleanStr, cleanStrArray, haversineKm, sha256Hex, timingSafeEqualStr,
  compareVersions, isAdmin, requireOperator, type AdditionsContext,
  recInstance, inScopeAdd, scopedAdd, createInstanceAdd, findAgentScopedAdd, capPerInstance,
} from './additionsShared';
import { registerAdditionsMore } from './additionsMore';
import { safeFetch, readBodyCapped, assertOutboundUrl, safeMapKey, sanitizeValue } from './security';
import { pollIdentityConnector, pollMissingFields, revokeIdentitySessions } from './identityPoll';
import {
  decodeIdentityPayload, decodeSyslogLine, buildAttackPaths, isPrivilegedGroup,
} from './identityItdr';

async function queueAndWait(agent: any, type: string, params: any, waitSec: any, createdBy = '') {
  const cmd = queueCommand(getCtx(), agent, type, params, createdBy);
  const waitMs = Math.min(Math.max(Number(waitSec ?? 30), 0), 600) * 1000;
  if (waitMs > 0 && isAgentOnline(agent)) await waitForCommand(cmd.id, waitMs);
  return cmd;
}
function findAgent(id: string) {
  return getCtx().getAgents().find((a) => a.id === id || a.name === id);
}
function cmdReply(res: any, cmd: any, extra: any = {}) {
  if (cmd.status === 'completed') return res.json({ success: true, command: cmd, ...extra });
  if (cmd.status === 'failed')
    return res.status(502).json({ success: false, command: cmd, error: cmd.error || 'agent command failed', ...extra });
  return res.status(202).json({
    success: true, queued: true, command: cmd,
    message: cmd.agentOnlineAtQueue
      ? 'Command queued for agent; it has not finished yet.'
      : 'Agent is offline; command is queued and will run when it reconnects.',
    ...extra,
  });
}

// ---------------------------------------------------------------------------
// Ransomware canary + snapshot rollback
// ---------------------------------------------------------------------------
export async function canaryListHandler(req: any, res: any) {
  const s = await store.load();
  res.json(scopedAdd(req, s.canaries));
}
export async function canaryTriggerTestHandler(req: any, res: any) {
  // Real test: ask the agent to verify its canary files right now and
  // report intact/triggered. It does not fake a trigger.
  const s = await store.load();
  const rec = s.canaries.find((c) => c.id === req.params.id && inScopeAdd(req, c));
  if (!rec) return res.status(404).json({ error: 'Canary set not found' });
  const agent = findAgentScopedAdd(req, rec.agentId);
  if (!agent) return res.status(404).json({ error: 'Agent for this canary set no longer exists' });
  const cmd = await queueAndWait(agent, 'canary_check', {}, req.body?.waitSec ?? 30, req.auth?.email || '');
  if (cmd.status === 'completed') {
    await store.mutate((st) => {
      const r = st.canaries.find((c) => c.id === rec.id);
      if (r) { r.lastCheckedAt = nowIso(); r.lastCheck = cmd.result; }
    });
  }
  return cmdReply(res, cmd, { canary: rec });
}

function registerCanary(app: any) {
  app.get('/api/additions/canaries', canaryListHandler);
  app.get('/api/additions/canary-events', async (req: any, res: any) => {
    res.json(scopedAdd(req, (await store.load()).canaryEvents).slice(0, 200));
  });
  app.post('/api/additions/canaries/deploy', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScopedAdd(req, String(req.body?.agentId || ''));
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const dirs = cleanStrArray(req.body?.dirs, 20, 500);
    const autoIsolate = req.body?.autoIsolate !== false;
    const cmd = await queueAndWait(agent, 'canary_deploy',
      { dirs: dirs.length ? dirs : undefined, autoIsolate }, req.body?.waitSec ?? 30, req.auth?.email || '');
    let record: any = null;
    if (cmd.status === 'completed') {
      record = {
        id: uid('canary'), agentId: agent.id, agentName: agent.name,
        instanceId: agent.instanceId || 'default',
        files: cmd.result?.files || [], dirs: cmd.result?.dirs || dirs,
        autoIsolate, status: 'Armed', deployedAt: nowIso(), deployedBy: req.auth?.email || '',
        lastCheckedAt: null, lastCheck: null,
        limits: 'Canaries detect modification/encryption of the planted files and mass-change heuristics in watched dirs; they do not prevent encryption of other files. Rollback restores only files captured in a prior snapshot.',
      };
      await store.mutate((s) => { s.canaries.unshift(record); });
      pushAlert({
        agentId: agent.id, agentName: agent.name, tactic: 'Ransomware Defense',
        description: `Ransomware canaries armed on "${agent.name}" (${record.files.length} file(s) in ${(record.dirs || []).join(', ') || 'agent default dirs'}); auto-isolate ${autoIsolate ? 'ON' : 'OFF'}.`,
        level: 5, ruleId: '90400', rule: 'Ransomware Canary Deployed',
        exceptionContext: { source: 'canary', host: agent.name },
      });
      getCtx().saveState();
    }
    return cmdReply(res, cmd, { canary: record });
  });
  app.post('/api/additions/canaries/:id/check', canaryTriggerTestHandler);
  app.delete('/api/additions/canaries/:id', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const removed = await store.mutate((s) => {
      const before = s.canaries.length;
      s.canaries = s.canaries.filter((c) => !(c.id === req.params.id && inScopeAdd(req, c)));
      return before - s.canaries.length;
    });
    if (!removed) return res.status(404).json({ error: 'Canary set not found' });
    res.json({ success: true, note: 'Console record removed. Canary files remain on the endpoint until removed there; the agent stops reporting for a set it no longer holds only after its local state is cleared.' });
  });

  // Agent-reported trigger (per-agent key auth via server.ts exemption).
  app.post('/api/agents/:id/canary-event', async (req: any, res: any) => {
    const agent = findAgent(req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!req.auth?.agent || req.auth?.uid || req.auth?.agentId !== agent.id)
      return res.status(403).json({ error: 'Per-agent key for this agent required' });
    const kind = cleanStr(req.body?.kind, 60) || 'canary-modified';
    const detail = cleanStr(req.body?.detail, 1000);
    const files = cleanStrArray(req.body?.files, 100, 500);
    const event = {
      id: uid('cev'), instanceId: recInstance(agent),
      agentId: agent.id, agentName: agent.name, kind, detail, files,
      at: req.body?.at || nowIso(), receivedAt: nowIso(),
      stats: req.body?.stats ? sanitizeValue(req.body.stats, 0) : null,
    };
    const s = await store.load();
    const armed = s.canaries.filter((c) => c.agentId === agent.id);
    const autoIsolate = armed.some((c) => c.autoIsolate) || req.body?.autoIsolate === true;
    // Phase 9B: check the approved-exception gate BEFORE auto-isolate --
    // a suppressed canary trigger opens no alert/case and does not
    // isolate the host; the canary event record below remains evidence.
    // (pushAlert re-checks on the non-suppressed path; no double count,
    // a match is only counted by whichever check suppresses.)
    const canaryAlert: any = {
      agentId: agent.id, agentName: agent.name, instanceId: recInstance(agent),
      tactic: 'Ransomware', technique: 'T1486 Data Encrypted for Impact',
      description: `RANSOMWARE CANARY TRIGGERED on "${agent.name}": ${kind} — ${detail || files.join(', ')}`,
      level: 15, ruleId: '90410', rule: 'Ransomware Canary Triggered',
      exceptionContext: { source: 'canary', host: agent.name, path: files[0] || '' },
    };
    const suppressed = !!getCtx().exceptionSuppressesAlert?.(canaryAlert);
    let isolateCmd: any = null;
    if (!suppressed && autoIsolate && !agent.isolated) {
      isolateCmd = queueCommand(getCtx(), agent, 'isolate', { isolate: true }, 'canary-auto-isolate');
    }
    await store.mutate((st) => {
      st.canaryEvents.unshift(suppressed
        ? { ...event, suppressedByExceptionId: canaryAlert.suppressedByExceptionId || null }
        : event);
      st.canaryEvents = capPerInstance(st.canaryEvents, 500);
      for (const c of st.canaries.filter((x) => x.agentId === agent.id)) c.status = 'Triggered';
    });
    if (!suppressed) {
      pushAlert({ ...canaryAlert,
        description: `${canaryAlert.description}${isolateCmd ? ' Auto-isolate command queued.' : ''}` });
      pushCase(`Ransomware canary triggered on ${agent.name}`,
        `${kind}: ${detail}\nFiles: ${files.join(', ')}\n${isolateCmd ? 'Auto-isolate queued via command channel.' : 'Auto-isolate not enabled for this agent.'}`,
        agent, 'Critical');
    }
    getCtx().saveState();
    res.status(201).json({ success: true, event, suppressedByException: suppressed,
      autoIsolateQueued: !!isolateCmd, isolateCommandId: isolateCmd?.id || null });
  });

  // Snapshots (protected copies on the agent) + rollback.
  app.get('/api/additions/snapshots', async (req: any, res: any) => {
    res.json(scopedAdd(req, (await store.load()).snapshots).slice(0, 200));
  });
  app.post('/api/additions/snapshots', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScopedAdd(req, String(req.body?.agentId || ''));
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const paths = cleanStrArray(req.body?.paths, 50, 500);
    if (!paths.length) return res.status(400).json({ error: 'paths[] is required (files/dirs to capture into the protected snapshot store)' });
    const cmd = await queueAndWait(agent, 'snapshot_create', { paths }, req.body?.waitSec ?? 60, req.auth?.email || '');
    let record: any = null;
    if (cmd.status === 'completed') {
      record = {
        id: cmd.result?.snapshotId || uid('snap'), instanceId: recInstance(agent),
        agentId: agent.id, agentName: agent.name,
        paths, files: cmd.result?.files ?? null, bytes: cmd.result?.bytes ?? null,
        errors: cmd.result?.errors || [], createdAt: nowIso(), createdBy: req.auth?.email || '',
        limits: 'Agent-local protected copies (not immutable/off-host backup). Rollback restores these paths only; files created after the snapshot are not removed unless quarantine is used.',
      };
      await store.mutate((s) => { s.snapshots.unshift(record); });
    }
    return cmdReply(res, cmd, { snapshot: record });
  });
  app.post('/api/additions/snapshots/:id/rollback', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const snap = s.snapshots.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!snap) return res.status(404).json({ error: 'Snapshot not found' });
    const agent = findAgentScopedAdd(req, snap.agentId);
    if (!agent) return res.status(404).json({ error: 'Agent for this snapshot no longer exists' });
    const cmd = await queueAndWait(agent, 'rollback_restore',
      { snapshotId: snap.id, quarantineCurrent: req.body?.quarantineCurrent !== false },
      req.body?.waitSec ?? 60, req.auth?.email || '');
    if (cmd.status === 'completed') {
      pushAlert({
        agentId: agent.id, agentName: agent.name, tactic: 'Ransomware Recovery',
        description: `Rollback on "${agent.name}" from snapshot ${snap.id}: restored ${cmd.result?.restored ?? '?'} file(s), quarantined ${cmd.result?.quarantined ?? 0} current file(s).`,
        level: 10, ruleId: '90420', rule: 'Ransomware Rollback Executed',
        exceptionContext: { source: 'canary', host: agent.name },
      });
      getCtx().saveState();
    }
    return cmdReply(res, cmd, { snapshot: snap });
  });
}

// ---------------------------------------------------------------------------
// Identity monitoring (AD / Microsoft 365 / generic)
// ---------------------------------------------------------------------------
const PRIV_TYPES = ['role_grant', 'group_add_admin', 'privilege_escalation', 'admin_granted', 'add_member_admin'];
// Identity risk scoring: each detection adds points to the user's decaying
// risk score (7-day half-life, cap 100). Points are explainable -- every
// factor is recorded with rule + timestamp on the user record.
export const IDENTITY_RISK_POINTS: Record<string, number> = {
  'Impossible Travel': 40, 'Impossible Travel (country change)': 35,
  'Privilege Escalation': 35, 'MFA Disabled': 35, 'DCSync': 45,
  'Success After Brute Force': 40, 'Identity Brute Force': 25,
  'Password Spray': 30, 'Kerberoasting': 30, 'Token Replay': 40,
  'OAuth Consent Grant': 30, 'Mailbox Forwarding Rule': 30,
  'Service Principal Credential Added': 35, 'Suspicious Login': 30,
  'MFA Fatigue': 25, 'MFA Not Used': 20, 'Dormant Account Sign-in': 20,
  'Account Lockout': 15, 'New Country Sign-in': 10, 'New Device Sign-in': 10,
  'Off-Hours Sign-in': 8, 'New Identity Created': 5, 'Password Reset': 10,
  // Phase 4C: session/token + posture depth.
  'Session Token Reuse': 40, 'Concurrent Sessions': 20,
  'Long-Lived Session': 15, 'Legacy Authentication': 20,
  'Anonymized Sign-in': 25, 'New ASN Sign-in': 8, 'New User Agent Sign-in': 6,
  'MFA Method Downgrade': 25, 'High-Risk OAuth Scope': 35,
  'Unapproved Privileged Access': 35, 'Break-Glass Access': 30,
  'Detection Velocity': 10, 'Privileged Dormant Account Sign-in': 30,
  'Approved Privileged Access': 0,
  // Phase 6B ITDR depth.
  'External Mailbox Forwarding': 40, 'Inbox Rule Created': 20,
  'Suspicious Inbox Rule': 35, 'Transport Rule Forwarding': 35,
  'MFA Fatigue Success': 45, 'MFA Push Volume': 20,
  'Golden Ticket Heuristic': 50, 'Possible Pass-the-Hash': 40,
  'Overpass-the-Hash Heuristic': 40, 'Kerberoasting Burst': 40,
  'Kerberos Pre-Auth Failures': 20, 'Audit Log Cleared': 40,
  'Audit Policy Changed': 30, 'Explicit Credentials to Privileged Account': 25,
  'Revoked Session Reuse': 50, 'Token Use After Password Reset': 40,
  'Cross-User Session Reuse': 45, 'New Privileged Attack Path': 35,
  'Directory Object Modified': 20, 'Special Privileges Assigned': 10,
};
// Explainable risk categories: every factor carries its category so the
// console/API can show *why* a score is high, not just the number.
export const IDENTITY_RISK_CATEGORIES: Record<string, string> = {
  'Impossible Travel': 'session', 'Impossible Travel (country change)': 'session',
  'Token Replay': 'session', 'Session Token Reuse': 'session',
  'Concurrent Sessions': 'session', 'Long-Lived Session': 'session',
  'Anonymized Sign-in': 'session', 'Suspicious Login': 'session',
  'Privilege Escalation': 'privilege', 'Unapproved Privileged Access': 'privilege',
  'Break-Glass Access': 'privilege', 'DCSync': 'privilege',
  'Service Principal Credential Added': 'privilege',
  'Privileged Dormant Account Sign-in': 'privilege',
  'MFA Disabled': 'hygiene', 'MFA Not Used': 'hygiene',
  'MFA Method Downgrade': 'hygiene', 'Legacy Authentication': 'hygiene',
  'Dormant Account Sign-in': 'hygiene', 'New Identity Created': 'hygiene',
  'Password Reset': 'hygiene',
  'Identity Brute Force': 'credential-attack',
  'Success After Brute Force': 'credential-attack',
  'Password Spray': 'credential-attack', 'Account Lockout': 'credential-attack',
  'MFA Fatigue': 'credential-attack', 'Kerberoasting': 'credential-attack',
  'OAuth Consent Grant': 'consent', 'High-Risk OAuth Scope': 'consent',
  'Mailbox Forwarding Rule': 'consent',
  'New Country Sign-in': 'novelty', 'New Device Sign-in': 'novelty',
  'New ASN Sign-in': 'novelty', 'New User Agent Sign-in': 'novelty',
  'Off-Hours Sign-in': 'novelty', 'Detection Velocity': 'velocity',
  'Approved Privileged Access': 'privilege',
  'External Mailbox Forwarding': 'consent', 'Inbox Rule Created': 'consent',
  'Suspicious Inbox Rule': 'consent', 'Transport Rule Forwarding': 'consent',
  'MFA Fatigue Success': 'credential-attack', 'MFA Push Volume': 'credential-attack',
  'Golden Ticket Heuristic': 'credential-attack',
  'Possible Pass-the-Hash': 'credential-attack',
  'Overpass-the-Hash Heuristic': 'credential-attack',
  'Kerberoasting Burst': 'credential-attack',
  'Kerberos Pre-Auth Failures': 'credential-attack',
  'Audit Log Cleared': 'privilege', 'Audit Policy Changed': 'privilege',
  'Explicit Credentials to Privileged Account': 'privilege',
  'New Privileged Attack Path': 'privilege',
  'Directory Object Modified': 'privilege',
  'Special Privileges Assigned': 'privilege',
  'Revoked Session Reuse': 'session', 'Token Use After Password Reset': 'session',
  'Cross-User Session Reuse': 'session',
};
export function decayedRisk(risk: any, atMs = Date.now()) {
  const factors = (risk?.factors || []).map((f: any) => {
    const ageDays = Math.max(0, (atMs - Date.parse(f.at)) / 86400000);
    return { ...f, category: f.category || IDENTITY_RISK_CATEGORIES[f.rule] || 'other',
      decayedPoints: Math.round((Number(f.points) || 0) * Math.pow(0.5, ageDays / 7) * 10) / 10 };
  });
  const updatedMs = risk?.updatedAt ? Date.parse(risk.updatedAt) : atMs;
  const ageDays = Math.max(0, (atMs - updatedMs) / 86400000);
  const score = Math.min(100, Math.round((Number(risk?.score) || 0) *
    Math.pow(0.5, ageDays / 7) * 10) / 10);
  const byCategory: Record<string, number> = {};
  for (const f of factors) byCategory[f.category] =
    Math.round(((byCategory[f.category] || 0) + f.decayedPoints) * 10) / 10;
  // Trend: decayed factor mass now vs the same factors decayed to 7d ago
  // (factors younger than 7d contribute 0 to the earlier point).
  const weekAgo = factors.reduce((sum: number, f: any) => {
    const age = (atMs - 7 * 86400000 - Date.parse(f.at)) / 86400000;
    return age < 0 ? sum : sum + (Number(f.points) || 0) * Math.pow(0.5, age / 7);
  }, 0);
  return { score, level: identityRiskLevel(score), factors, byCategory,
    trend7d: Math.round((score - Math.min(100, weekAgo)) * 10) / 10,
    updatedAt: risk?.updatedAt || null,
    model: 'points per detection, 7-day half-life decay, cap 100; privileged users x1.5 (see IDENTITY_RISK_POINTS)' };
}
export function identityRiskLevel(score: number): string {
  return score >= 75 ? 'critical' : score >= 50 ? 'high' : score >= 25 ? 'medium' : 'low';
}
function connectorStatus(c: any): string {
  if (c.mode === 'poll') {
    const missing = pollMissingFields(c);
    if (missing.length) return `needs-credentials (missing ${missing.join(', ')})`;
    if (c.lastPollError) return `poll error: ${c.lastPollError}`;
    return c.lastPollAt ? `polling (last poll ${c.lastPollAt})` : 'configured (poll credentials present; not polled yet)';
  }
  return c.lastEventAt ? 'receiving events' : 'configured (waiting for first event)';
}
function publicConnector(c: any) {
  const { secretHash, config, ...rest } = c;
  const safeConfig = { ...(config || {}) };
  for (const k of ['clientSecret', 'privateKey', 'bindPassword'])
    if (safeConfig[k]) safeConfig[k] = '••••••••';
  return { ...rest, config: safeConfig, status: connectorStatus(c) };
}

/** Normalize + run identity detections + risk scoring. Returns detections. */
export async function ingestIdentityEvent(raw: any, source: string, instanceId = 'default'): Promise<{ event: any; detections: string[]; risk: any }> {
  const ev: any = {
    id: uid('idev'), instanceId, source,
    user: cleanStr(raw.user || raw.userPrincipalName || raw.account || raw.sAMAccountName, 200),
    type: cleanStr(raw.type || raw.eventType || raw.operation || 'login', 80).toLowerCase(),
    success: raw.success !== false && !/fail|denied/i.test(String(raw.result || raw.status || '')),
    ip: cleanStr(raw.ip || raw.ipAddress || raw.sourceIp, 60),
    country: cleanStr(raw.country || raw.location?.country, 60),
    lat: typeof raw.lat === 'number' ? raw.lat : (typeof raw.location?.lat === 'number' ? raw.location.lat : null),
    lon: typeof raw.lon === 'number' ? raw.lon : (typeof raw.location?.lon === 'number' ? raw.location.lon : null),
    mfa: typeof raw.mfa === 'boolean' ? raw.mfa : null,
    deviceId: cleanStr(raw.deviceId || raw.device?.id, 120),
    app: cleanStr(raw.app || raw.appDisplayName, 120),
    riskLevel: cleanStr(raw.riskLevel, 40),
    detail: cleanStr(raw.detail || raw.description || '', 500),
    // Phase 4C session/token context. Raw session/token ids are never
    // stored: only a truncated SHA-256 fingerprint, enough to correlate
    // reuse across IPs/devices without keeping a usable credential.
    sessionFingerprint: (raw.sessionId || raw.tokenId || raw.session_id)
      ? sha256Hex(String(raw.sessionId || raw.tokenId || raw.session_id)).slice(0, 24) : '',
    authMethod: cleanStr(raw.authMethod || raw.clientAppUsed || raw.authenticationProtocol || '', 80),
    userAgent: cleanStr(raw.userAgent || raw.user_agent || '', 200),
    asn: cleanStr(raw.asn || raw.autonomousSystemNumber || '', 40),
    anonymizer: raw.anonymizer === true || raw.isAnonymousProxy === true ||
      /tor|anonymous proxy|vpn/i.test(String(raw.ipRisk || raw.riskDetail || '')),
    mfaMethod: cleanStr(raw.mfaMethod || '', 60).toLowerCase(),
    privileged: raw.privileged === true || raw.isPrivileged === true,
    role: cleanStr(raw.role || raw.roleName || raw.group || '', 120),
    scopes: Array.isArray(raw.scopes) ? raw.scopes.map((x: any) => cleanStr(x, 120)).filter(Boolean).slice(0, 50)
      : cleanStr(raw.scope || raw.scopes || '', 500).split(/[\s,]+/).filter(Boolean).slice(0, 50),
    sessionIssuedAt: cleanStr(raw.sessionIssuedAt || raw.tokenIssuedAt || '', 60),
    externalId: cleanStr(raw.externalId || '', 200),
    // Phase 6B decoder fields (M365/Google audit + Windows events).
    decoder: cleanStr(raw.decoder || '', 60),
    eventId: cleanStr(raw.eventId || '', 20),
    logonType: cleanStr(raw.logonType ?? '', 20),
    authPackage: cleanStr(raw.authPackage || '', 60),
    ticketEncryption: cleanStr(raw.ticketEncryption || '', 60),
    ticketLifetimeMinutes: typeof raw.ticketLifetimeMinutes === 'number'
      ? raw.ticketLifetimeMinutes : null,
    serviceName: cleanStr(raw.serviceName || '', 160),
    targetUser: cleanStr(raw.targetUser || '', 200),
    group: cleanStr(raw.group || '', 160),
    workstation: cleanStr(raw.workstation || '', 120),
    forwardingAddress: cleanStr(raw.forwardingAddress || '', 200),
    groups: Array.isArray(raw.groups)
      ? raw.groups.map((g: any) => cleanStr(g, 160)).filter(Boolean).slice(0, 200) : [],
    principalType: cleanStr(raw.principalType || '', 20),
    at: raw.at || raw.timestamp || raw.createdDateTime || nowIso(),
    receivedAt: nowIso(),
  };
  if (!ev.user) throw new Error('identity event requires a user');
  const detections: string[] = [];
  // Phase 9B: identity alerts carry the user in agentName for display;
  // exception matching uses the true fields (user, source IP, and the
  // workstation as host when reported) so a host-scoped exception can
  // never match a username and a user-scoped one actually applies.
  const identityCtx = { source: 'identity', user: ev.user,
    sourceIp: ev.ip || '', host: ev.workstation || '' };
  const alert = (rule: string, level: number, description: string, technique = '') => {
    detections.push(rule);
    const stored = pushAlert({ instanceId, tactic: 'Identity', technique, description, level,
      ruleId: '90500', rule, agentName: ev.user, user: ev.user, srcip: ev.ip || '',
      exceptionContext: identityCtx });
    if (stored && level >= 12) pushCase(`Identity: ${rule} (${ev.user})`, description, null, 'Critical', instanceId);
  };
  let riskOut: any = null;
  await store.mutate((s) => {
    const userKey = safeMapKey(instanceId, ev.user);
    const prev = Object.prototype.hasOwnProperty.call(s.identity.users, userKey)
      ? s.identity.users[userKey] : { user: ev.user, instanceId };
    const atMs = Date.parse(ev.at) || Date.now();
    const isLogin = ev.type.includes('login') || ev.type.includes('sign');
    if (ev.privileged) prev.privileged = true;
    prev.eventCount = (prev.eventCount || 0) + 1;
    prev.sources = [...new Set([...(prev.sources || []), source])].slice(-10);
    // Just-in-time privileged access: an approved, unexpired request for
    // this user (role match when both name a role) makes a privilege
    // change expected; anything else is unapproved privileged access.
    s.identity.privilegedRequests ||= [];
    for (const r of s.identity.privilegedRequests)
      if (r.status === 'approved' && r.expiresAt && Date.parse(r.expiresAt) <= atMs) r.status = 'expired';
    const approvedGrant = s.identity.privilegedRequests.find((r: any) =>
      recInstance(r) === instanceId && r.status === 'approved' &&
      String(r.user).toLowerCase() === ev.user.toLowerCase() &&
      (!ev.role || !r.role || String(r.role).toLowerCase() === ev.role.toLowerCase()));
    if (isLogin) {
      if (ev.success) {
        if ((prev.failedLogins || []).filter((t: number) => atMs - t < 1800000).length >= 5)
          alert('Success After Brute Force', 14,
            `"${ev.user}" signed in successfully after >=5 failed sign-ins in 30 minutes (IP ${ev.ip || 'unknown'}). Possible credential compromise.`,
            'T1110 Brute Force');
        // Impossible travel, refined (phase 6B): compare against every
        // sign-in point in the prior 12h, not just the latest -- a user
        // with two devices (or a VPN exit that flaps) is reachable from
        // *some* recent point and must not alert. Alert only when the new
        // point is unreachable (>900 km/h) from ALL recent points, and
        // report the nearest one. Out-of-order events (at < lastLogin)
        // are evaluated against points before them and never move the
        // last-known location backwards (see state update below).
        const priorPoints = (prev.loginPoints || [])
          .filter((pt: any) => Date.parse(pt.at) < atMs &&
            atMs - Date.parse(pt.at) < 12 * 3600000);
        if (ev.lat != null && priorPoints.some((pt: any) => pt.lat != null)) {
          let nearest: any = null;
          let reachable = false;
          for (const pt of priorPoints) {
            if (pt.lat == null) continue;
            if (ev.ip && pt.ip && ev.ip === pt.ip) { reachable = true; break; }
            const km = haversineKm({ lat: pt.lat, lon: pt.lon },
              { lat: ev.lat, lon: ev.lon });
            const hours = Math.max((atMs - Date.parse(pt.at)) / 3600000, 0.001);
            if (km <= 100 || km / hours <= 900) { reachable = true; break; }
            if (!nearest || km < nearest.km)
              nearest = { km, hours, country: pt.country, ip: pt.ip };
          }
          if (!reachable && nearest)
            alert('Impossible Travel', 13,
              `"${ev.user}" signed in from ${ev.country || ev.ip} ${Math.round(nearest.km)} km from the nearest of ${priorPoints.length} sign-in(s) in the prior 12h (${nearest.country || nearest.ip}) after ${nearest.hours.toFixed(2)}h (${Math.round(nearest.km / nearest.hours)} km/h, unreachable from every recent point${ev.anonymizer ? '; source is anonymizer-flagged, which lowers location confidence' : ''}).`,
              'T1078 Valid Accounts');
        } else if (ev.country && priorPoints.length &&
            !priorPoints.some((pt: any) => pt.country === ev.country ||
              (ev.ip && pt.ip === ev.ip)) &&
            priorPoints.some((pt: any) => pt.country &&
              atMs - Date.parse(pt.at) < 3600000)) {
          alert('Impossible Travel (country change)', 12,
            `"${ev.user}" signed in from ${ev.country} within 1h of sign-in(s) from ${[...new Set(priorPoints.map((pt: any) => pt.country).filter(Boolean))].join(', ')} and no recent point in ${ev.country} (no coordinates supplied, country-level check).`,
            'T1078 Valid Accounts');
        }
        if (prev.lastLogin && atMs - Date.parse(prev.lastLogin) > 90 * 86400000) {
          alert('Dormant Account Sign-in', 11,
            `"${ev.user}" signed in after ${Math.round((atMs - Date.parse(prev.lastLogin)) / 86400000)} days dormant.`);
          if (prev.privileged)
            alert('Privileged Dormant Account Sign-in', 13,
              `Privileged account "${ev.user}" signed in after 90+ days dormant. Verify the account is still needed.`,
              'T1078.002 Domain Accounts');
        }
        if (prev.mfa === true && ev.mfa === false)
          alert('MFA Not Used', 12, `"${ev.user}" signed in without MFA after previously using MFA.`);
        if (ev.country && (prev.countries || []).length && !prev.countries.includes(ev.country))
          alert('New Country Sign-in', 9,
            `"${ev.user}" signed in from a new country (${ev.country}); previously seen: ${prev.countries.join(', ')}.`);
        if (ev.deviceId && (prev.devices || []).length && !prev.devices.includes(ev.deviceId))
          alert('New Device Sign-in', 9, `"${ev.user}" signed in from a new device (${ev.deviceId}).`);
        const hourUtc = new Date(atMs).getUTCHours();
        if ((prev.loginCount || 0) >= 5 && hourUtc < 5)
          alert('Off-Hours Sign-in', 8,
            `"${ev.user}" signed in at ${String(hourUtc).padStart(2, '0')}:00 UTC (off-hours window 00-04 UTC; tune per tenant timezone).`);
        if (/high/i.test(ev.riskLevel))
          alert('Suspicious Login', 12,
            `Directory reported high sign-in risk for "${ev.user}" (${ev.riskLevel}). ${ev.detail}`.trim(),
            'T1078 Valid Accounts');
        // --- Session/token anomalies (phase 4C) ---
        prev.sessions = (prev.sessions || [])
          .filter((x: any) => atMs - Date.parse(x.lastSeenAt) < 7 * 86400000).slice(-20);
        if (ev.sessionFingerprint) {
          // Revoked-session reuse: a fingerprint an operator revoked
          // (locally recorded even when the provider call was
          // needs-credentials) showing up again is token replay until
          // proven otherwise.
          if ((prev.revokedFingerprints || []).includes(ev.sessionFingerprint))
            alert('Revoked Session Reuse', 14,
              `A revoked session for "${ev.user}" was presented again from IP ${ev.ip || 'unknown'}. The session was revoked in Cyverax Horus Shield; treat as token replay and force re-authentication.`,
              'T1550.001 Application Access Token');
          // Cross-user reuse: same session fingerprint under another
          // tracked identity in this tenant.
          for (const other of Object.values(s.identity.users) as any[]) {
            if (other === prev || recInstance(other) !== instanceId) continue;
            if ((other.sessions || []).some((x: any) =>
                x.fingerprint === ev.sessionFingerprint)) {
              alert('Cross-User Session Reuse', 14,
                `Session fingerprint for "${ev.user}" was previously seen under "${other.user}". One session serving two identities indicates token theft or session fixation.`,
                'T1550.001 Application Access Token');
              break;
            }
          }
          const known = prev.sessions.find((x: any) => x.fingerprint === ev.sessionFingerprint);
          if (known && ((known.ip && ev.ip && known.ip !== ev.ip) ||
              (known.deviceId && ev.deviceId && known.deviceId !== ev.deviceId)))
            alert('Session Token Reuse', 14,
              `Session for "${ev.user}" was reused from a different ${known.ip !== ev.ip ? `IP (${known.ip} -> ${ev.ip})` : `device (${known.deviceId} -> ${ev.deviceId})`}. Possible token theft/replay.`,
              'T1550.001 Application Access Token');
          if (known) { known.lastSeenAt = ev.at; known.ip = ev.ip || known.ip;
            known.deviceId = ev.deviceId || known.deviceId; }
          else prev.sessions.push({ fingerprint: ev.sessionFingerprint, ip: ev.ip,
            deviceId: ev.deviceId, firstSeenAt: ev.at, lastSeenAt: ev.at });
          const activeIps = new Set(prev.sessions
            .filter((x: any) => atMs - Date.parse(x.lastSeenAt) < 3600000 && x.ip).map((x: any) => x.ip));
          if (activeIps.size >= 3)
            alert('Concurrent Sessions', 11,
              `"${ev.user}" has active sessions from ${activeIps.size} distinct IPs within 1 hour (${[...activeIps].join(', ')}).`,
              'T1078 Valid Accounts');
        }
        if (ev.sessionIssuedAt && atMs - Date.parse(ev.sessionIssuedAt) > 12 * 3600000)
          alert('Long-Lived Session', 10,
            `Session for "${ev.user}" is ${Math.round((atMs - Date.parse(ev.sessionIssuedAt)) / 3600000)}h old (policy window 12h). Require re-authentication.`);
        // Token issued before the last password reset still in use after
        // it: the reset did not kill the session (or it was replayed).
        if (ev.sessionIssuedAt && prev.passwordResetAt &&
            Date.parse(ev.sessionIssuedAt) < Date.parse(prev.passwordResetAt) &&
            atMs > Date.parse(prev.passwordResetAt))
          alert('Token Use After Password Reset', 13,
            `Session for "${ev.user}" was issued ${ev.sessionIssuedAt}, before the password reset at ${prev.passwordResetAt}, and is still in use. Revoke sessions for this user.`,
            'T1550.001 Application Access Token');
        // MFA fatigue that worked: success shortly after repeated denials.
        const recentDenials = (prev.mfaDenials || [])
          .filter((t: number) => atMs - t < 1800000 && t <= atMs);
        if (recentDenials.length >= 3)
          alert('MFA Fatigue Success', 14,
            `"${ev.user}" signed in successfully after ${recentDenials.length} denied MFA pushes in 30 minutes. Possible MFA fatigue approval -- verify with the user and revoke sessions if unrecognized.`,
            'T1621 Multi-Factor Authentication Request Generation');
        if (/imap|pop3?|smtp.*basic|basic auth|legacy|exchange activesync/i.test(ev.authMethod) && ev.mfa !== true)
          alert('Legacy Authentication', 11,
            `"${ev.user}" signed in via legacy/basic authentication (${ev.authMethod}) without MFA. Legacy protocols bypass MFA.`,
            'T1078 Valid Accounts');
        if (ev.anonymizer)
          alert('Anonymized Sign-in', 12,
            `"${ev.user}" signed in via an anonymizer/Tor/VPN-flagged source (IP ${ev.ip || 'unknown'}).`,
            'T1090 Proxy');
        if (ev.asn && (prev.asns || []).length && !prev.asns.includes(ev.asn))
          alert('New ASN Sign-in', 8,
            `"${ev.user}" signed in from a new network ASN (${ev.asn}); previously seen: ${prev.asns.join(', ')}.`);
        if (ev.userAgent && (prev.userAgents || []).length && !prev.userAgents.includes(ev.userAgent))
          alert('New User Agent Sign-in', 7,
            `"${ev.user}" signed in with a new user agent (${ev.userAgent.slice(0, 80)}).`);
        if (ev.mfaMethod && /sms|voice|phone/.test(ev.mfaMethod) &&
            (prev.mfaMethods || []).some((m: string) => /authenticator|fido|webauthn|passkey|hardware/.test(m)))
          alert('MFA Method Downgrade', 12,
            `"${ev.user}" used ${ev.mfaMethod} MFA after previously using a stronger method (${prev.mfaMethods.join(', ')}).`,
            'T1621 Multi-Factor Authentication Request Generation');
        if (ev.asn) prev.asns = [...new Set([...(prev.asns || []), ev.asn])].slice(-20);
        if (ev.userAgent) prev.userAgents = [...new Set([...(prev.userAgents || []), ev.userAgent])].slice(-20);
        if (ev.mfaMethod) prev.mfaMethods = [...new Set([...(prev.mfaMethods || []), ev.mfaMethod])].slice(-10);
        // Out-of-order guard: an older event must not move last-known
        // location/login backwards; it still joins the point history.
        if (!prev.lastLogin || atMs >= Date.parse(prev.lastLogin)) {
          prev.lastLogin = ev.at; prev.ip = ev.ip; prev.country = ev.country;
          prev.lat = ev.lat; prev.lon = ev.lon;
        }
        if (ev.mfa !== null) prev.mfa = ev.mfa;
        prev.loginPoints = [...(prev.loginPoints || []),
          { at: ev.at, ip: ev.ip, country: ev.country, lat: ev.lat, lon: ev.lon }]
          .filter((pt: any) => atMs - Date.parse(pt.at) < 7 * 86400000)
          .sort((a: any, b: any) => Date.parse(a.at) - Date.parse(b.at)).slice(-30);
        prev.failedLogins = [];
        prev.loginCount = (prev.loginCount || 0) + 1;
        if (ev.country) prev.countries = [...new Set([...(prev.countries || []), ev.country])].slice(-20);
        if (ev.deviceId) prev.devices = [...new Set([...(prev.devices || []), ev.deviceId])].slice(-20);
      } else {
        prev.failedLogins = [...(prev.failedLogins || []).filter((t: number) => atMs - t < 600000), atMs];
        if (prev.failedLogins.length >= 5)
          alert('Identity Brute Force', 12,
            `${prev.failedLogins.length} failed sign-ins for "${ev.user}" in 10 minutes (latest IP ${ev.ip || 'unknown'}).`,
            'T1110 Brute Force');
        // Password spray: one source failing against many distinct users.
        if (ev.ip) {
          const sprayUsers = new Set<string>([ev.user]);
          for (const e of s.identity.events) {
            if (e.instanceId === instanceId && e.ip === ev.ip && e.success === false &&
              atMs - Date.parse(e.at) < 600000) sprayUsers.add(e.user);
          }
          if (sprayUsers.size >= 5)
            alert('Password Spray', 13,
              `Source ${ev.ip} failed sign-ins against ${sprayUsers.size} distinct users in 10 minutes (latest "${ev.user}").`,
              'T1110.003 Password Spraying');
        }
      }
    }
    if (ev.type.includes('mfa_push') || /mfa push (denied|rejected|sent)|authenticator.*denied/i.test(ev.detail)) {
      const denied = /denied|rejected/i.test(ev.type) ||
        /mfa push (denied|rejected)|authenticator.*denied/i.test(ev.detail);
      prev.mfaPushes = [...(prev.mfaPushes || []).filter((t: number) => atMs - t < 600000), atMs];
      if (prev.mfaPushes.length >= 5)
        alert('MFA Push Volume', 12,
          `${prev.mfaPushes.length} MFA pushes sent to "${ev.user}" in 10 minutes. Push volume alone is a fatigue-attack signal even before denials.`,
          'T1621 Multi-Factor Authentication Request Generation');
      if (denied) {
        prev.mfaDenials = [...(prev.mfaDenials || []).filter((t: number) => atMs - t < 600000), atMs];
        if (prev.mfaDenials.length >= 3)
          alert('MFA Fatigue', 13,
            `${prev.mfaDenials.length} MFA pushes denied for "${ev.user}" in 10 minutes (possible MFA fatigue attack).`,
            'T1621 Multi-Factor Authentication Request Generation');
      }
    }
    if (PRIV_TYPES.some((t) => ev.type.includes(t)) || /added to.*(admin|domain admins)/i.test(ev.detail)) {
      prev.privileged = true;
      if (approvedGrant) {
        // Expected just-in-time grant: recorded, zero risk points, no case.
        detections.push('Approved Privileged Access');
        approvedGrant.usedAt = ev.at;
        pushAlert({ instanceId, tactic: 'Identity', technique: 'T1098 Account Manipulation',
          description: `Approved privileged access for "${ev.user}" (${approvedGrant.role || 'role'}, request ${approvedGrant.id}, approved by ${approvedGrant.approvedBy || 'operator'}, expires ${approvedGrant.expiresAt}).`,
          level: 5, ruleId: '90500', rule: 'Approved Privileged Access', agentName: ev.user,
          user: ev.user, srcip: ev.ip || '', exceptionContext: identityCtx });
      } else {
        alert('Privilege Escalation', 13,
          `Privilege change for "${ev.user}": ${ev.type} ${ev.detail}`.trim(), 'T1098 Account Manipulation');
        alert('Unapproved Privileged Access', 13,
          `Privileged access for "${ev.user}"${ev.role ? ` (${ev.role})` : ''} has no approved just-in-time request on file. Approve it in the privileged-access workflow or revoke it in the directory.`,
          'T1098 Account Manipulation');
      }
    }
    if (ev.type.includes('mfa_disabled') || ev.type.includes('mfa_removed') || /mfa.*(disabled|removed)/i.test(ev.detail))
      alert('MFA Disabled', 13, `MFA was disabled/removed for "${ev.user}". ${ev.detail}`.trim());
    if (ev.type.includes('account_created') || ev.type.includes('user_created'))
      alert('New Identity Created', 7, `New account "${ev.user}" created. ${ev.detail}`.trim());
    if (ev.type.includes('lockout') || /account.*locked out/i.test(ev.detail))
      alert('Account Lockout', 10, `Account "${ev.user}" was locked out. ${ev.detail}`.trim(), 'T1110 Brute Force');
    if (ev.type.includes('consent') || /consent to application|oauth.*consent/i.test(ev.detail)) {
      alert('OAuth Consent Grant', 12,
        `OAuth consent granted involving "${ev.user}". ${ev.detail}`.trim(), 'T1528 Steal Application Access Token');
      const risky = ev.scopes.filter((x: string) =>
        /mail\.(read|readwrite|send)|files\.readwrite|directory\.readwrite|rolemanagement|full_access|user\.readwrite\.all|application\.readwrite|group\.readwrite|sites\.fullcontrol|https:\/\/mail\.google\.com|gmail\.modify|drive$/i.test(x));
      if (risky.length)
        alert('High-Risk OAuth Scope', 13,
          `OAuth consent for "${ev.user}" includes high-risk scope(s): ${risky.join(', ')}. Review the application before it keeps mailbox/file access.`,
          'T1528 Steal Application Access Token');
    }
    // --- Phase 6B: mailbox / inbox-rule / transport-rule depth ---
    // External = forwarding domain differs from the user's own domain
    // (when both are known); unknown-domain forwarding still alerts at
    // the base level, never silently passes.
    const userDomain = /@([a-z0-9.-]+)$/i.exec(ev.user)?.[1]?.toLowerCase() || '';
    const fwdDomain = /@([a-z0-9.-]+)$/i.exec(ev.forwardingAddress)?.[1]?.toLowerCase() || '';
    const externalFwd = !!fwdDomain && !!userDomain && fwdDomain !== userDomain;
    if (ev.type.includes('mailbox_forward') || /inboxrule.*forward|forwardingsmtpaddress/i.test(ev.detail)) {
      alert('Mailbox Forwarding Rule', 12,
        `Mailbox forwarding configured for "${ev.user}"${ev.forwardingAddress ? ` to ${ev.forwardingAddress}` : ''}. ${ev.detail}`.trim(), 'T1114.003 Email Forwarding Rule');
      if (externalFwd)
        alert('External Mailbox Forwarding', 14,
          `Mailbox for "${ev.user}" forwards to an external domain (${ev.forwardingAddress}). Classic BEC/exfiltration persistence -- verify with the user and remove if unrecognized.`,
          'T1114.003 Email Forwarding Rule');
    }
    if (ev.type.includes('inbox_rule')) {
      alert('Inbox Rule Created', 11,
        `Inbox rule ${ev.type.includes('modified') ? 'modified' : 'created'} for "${ev.user}"${ev.forwardingAddress ? ` forwarding/redirecting to ${ev.forwardingAddress}` : ''}. ${ev.detail}`.trim(),
        'T1114.003 Email Forwarding Rule');
      if (externalFwd || /delete|markasread|move to.*(rss|archive|deleted)/i.test(ev.detail))
        alert('Suspicious Inbox Rule', 13,
          `Inbox rule for "${ev.user}" ${externalFwd ? `forwards externally to ${ev.forwardingAddress}` : 'deletes/hides mail'} -- a known BEC concealment pattern. ${ev.detail}`.trim(),
          'T1114.003 Email Forwarding Rule');
      if (externalFwd)
        alert('External Mailbox Forwarding', 14,
          `Inbox rule forwards "${ev.user}" mail to an external domain (${ev.forwardingAddress}). Verify with the user and remove if unrecognized.`,
          'T1114.003 Email Forwarding Rule');
    }
    if (ev.type.includes('transport_rule'))
      alert('Transport Rule Forwarding', 13,
        `Exchange transport rule created/modified by "${ev.user}"${ev.forwardingAddress ? ` redirecting/copying mail to ${ev.forwardingAddress}` : ''}. Org-wide mail-flow rules are high-impact persistence. ${ev.detail}`.trim(),
        'T1114.003 Email Forwarding Rule');
    if (ev.type.includes('service_principal_credential') || /add.*(password|certificate).*service principal/i.test(ev.detail))
      alert('Service Principal Credential Added', 13,
        `Credential added to a service principal by/for "${ev.user}". ${ev.detail}`.trim(), 'T1098.001 Additional Cloud Credentials');
    if (ev.type.includes('token_replay') || ev.type.includes('session_reuse') || /token replay|session.*reuse/i.test(ev.detail))
      alert('Token Replay', 14, `Possible session/token replay for "${ev.user}". ${ev.detail}`.trim(),
        'T1550.001 Application Access Token');
    if (ev.type.includes('suspicious'))
      alert('Suspicious Login', 12, `Suspicious sign-in for "${ev.user}". ${ev.detail}`.trim(), 'T1078 Valid Accounts');
    if ((ev.eventId === '4769' || /eventid[=:\s]+4769\b/i.test(ev.detail)) &&
        /(0x17|rc4)/i.test(`${ev.ticketEncryption} ${ev.detail}`))
      alert('Kerberoasting', 12, `Kerberos RC4 service ticket (4769) involving "${ev.user}"${ev.serviceName ? ` for service ${ev.serviceName}` : ''}. ${ev.detail}`.trim(),
        'T1558.003 Kerberoasting');
    if (ev.eventId === '4662' || /eventid[=:\s]+4662\b/i.test(ev.detail)) {
      if (/replicat|1131f6aa|19195a5b|89e95b76/i.test(ev.detail))
        alert('DCSync', 14, `Directory replication access (4662) by "${ev.user}" — possible DCSync. ${ev.detail}`.trim(),
          'T1003.006 DCSync');
    }
    if (ev.type.includes('password_reset') || ev.type.includes('password_changed')) {
      alert('Password Reset', 8, `Password reset/change for "${ev.user}". ${ev.detail}`.trim());
      prev.passwordResetAt = ev.at;
    }
    // --- Phase 6B: AD / Kerberos heuristics (event-ID based, labeled
    // as heuristics -- these are signals to investigate, not proof) ---
    const krbtgtInvolved = /krbtgt/i.test(`${ev.user} ${ev.serviceName} ${ev.targetUser}`);
    if ((ev.eventId === '4768' || ev.eventId === '4769' || ev.type.includes('kerberos')) &&
        ((ev.ticketLifetimeMinutes ?? 0) > 600 || krbtgtInvolved &&
          ev.eventId === '4769' && !/krbtgt/i.test(ev.user)))
      alert('Golden Ticket Heuristic', 14,
        `Kerberos ticket for "${ev.user}"${ev.serviceName ? ` (service ${ev.serviceName})` : ''} ${(ev.ticketLifetimeMinutes ?? 0) > 600 ? `has a ${ev.ticketLifetimeMinutes}-minute lifetime, beyond the default 10h domain maximum` : 'targets the krbtgt service via a service-ticket request'} -- golden-ticket indicator. Reset krbtgt twice and investigate. ${ev.detail}`.trim(),
        'T1558.001 Golden Ticket');
    if (ev.eventId === '4624' && /ntlm/i.test(ev.authPackage) &&
        (ev.logonType === '3' || ev.logonType === '9') &&
        (prev.privileged || !ev.workstation || ev.workstation === '-'))
      alert('Possible Pass-the-Hash', 13,
        `NTLM network logon (4624 type ${ev.logonType}) for "${ev.user}" from ${ev.ip || 'unknown IP'}${ev.workstation ? ` workstation ${ev.workstation}` : ' with no workstation name'}${prev.privileged ? ' on a privileged account' : ''}. NTLM network logons without a workstation are a pass-the-hash pattern; verify the source host. ${ev.detail}`.trim(),
        'T1550.002 Pass the Hash');
    if (ev.eventId === '4768' && /(0x17|rc4|des)/i.test(ev.ticketEncryption) &&
        prev.privileged)
      alert('Overpass-the-Hash Heuristic', 13,
        `Privileged account "${ev.user}" requested a TGT (4768) with weak encryption (${ev.ticketEncryption}). RC4/DES TGT requests for privileged accounts fit overpass-the-hash (NTLM hash -> Kerberos ticket); verify the source ${ev.ip || 'host'}. ${ev.detail}`.trim(),
        'T1550.002 Pass the Hash');
    if (ev.eventId === '4769' && ev.serviceName) {
      prev.ticketServices = [...(prev.ticketServices || [])
        .filter((x: any) => atMs - x.at < 600000),
        { service: ev.serviceName.toLowerCase(), at: atMs }];
      const distinct = new Set(prev.ticketServices.map((x: any) => x.service));
      if (distinct.size >= 5)
        alert('Kerberoasting Burst', 13,
          `"${ev.user}" requested service tickets for ${distinct.size} distinct services in 10 minutes (${[...distinct].slice(0, 8).join(', ')}). Ticket-harvesting burst consistent with kerberoasting.`,
          'T1558.003 Kerberoasting');
    }
    if (ev.eventId === '4771' || ev.type.includes('kerberos_preauth_failed')) {
      prev.preauthFailures = [...(prev.preauthFailures || [])
        .filter((t: number) => atMs - t < 600000), atMs];
      if (prev.preauthFailures.length >= 5)
        alert('Kerberos Pre-Auth Failures', 12,
          `${prev.preauthFailures.length} Kerberos pre-authentication failures (4771) for "${ev.user}" in 10 minutes from ${ev.ip || 'unknown IP'}. Password guessing against the KDC.`,
          'T1110 Brute Force');
    }
    if (ev.eventId === '1102' || ev.type.includes('audit_log_cleared'))
      alert('Audit Log Cleared', 14,
        `Security audit log was cleared by "${ev.user}" (1102). Evidence destruction -- investigate immediately. ${ev.detail}`.trim(),
        'T1070.001 Clear Windows Event Logs');
    if (ev.eventId === '4719' || ev.type.includes('audit_policy_changed'))
      alert('Audit Policy Changed', 12,
        `Audit policy changed by "${ev.user}" (4719). Attackers weaken auditing before acting. ${ev.detail}`.trim(),
        'T1562.002 Disable Windows Event Logging');
    if (ev.eventId === '4648' || ev.type.includes('explicit_credentials')) {
      const targetPriv = /admin|krbtgt|domain/i.test(ev.targetUser) ||
        Object.values(s.identity.users).some((u: any) =>
          recInstance(u) === instanceId && u.privileged &&
          String(u.user).toLowerCase() === ev.targetUser.toLowerCase());
      if (targetPriv)
        alert('Explicit Credentials to Privileged Account', 12,
          `"${ev.user}" used explicit credentials (4648) to log on as privileged account "${ev.targetUser}" from ${ev.ip || 'unknown IP'}. Verify this was authorized administration. ${ev.detail}`.trim(),
          'T1078.002 Domain Accounts');
    }
    if (ev.eventId === '4672' || ev.type.includes('special_privileges')) {
      prev.privileged = true;
      alert('Special Privileges Assigned', 9,
        `Special privileges assigned to new logon for "${ev.user}" (4672) from ${ev.ip || 'unknown IP'}. Privileged logon recorded for correlation. ${ev.detail}`.trim(),
        'T1078.002 Domain Accounts');
    }
    if (ev.eventId === '5136' || ev.type.includes('directory_object_modified'))
      alert('Directory Object Modified', 11,
        `Directory object modified by "${ev.user}" (5136). Watch for AdminSDHolder/GPO/ACL tampering. ${ev.detail}`.trim(),
        'T1098 Account Manipulation');
    // Group-membership snapshot carried on the event feeds the
    // attack-path graph; a NEW path to a privileged group alerts.
    if (ev.groups.length || ev.type.includes('group_membership')) {
      const principal = ev.user;
      const before = buildAttackPaths((s.identity.memberships || [])
        .filter((m: any) => recInstance(m) === instanceId));
      const hadPath = before.paths.some((p) =>
        p.user.toLowerCase() === principal.toLowerCase());
      s.identity.memberships = (s.identity.memberships || []).filter((m: any) =>
        !(recInstance(m) === instanceId &&
          String(m.principal).toLowerCase() === principal.toLowerCase()));
      s.identity.memberships.unshift({ principal,
        principalType: ev.principalType === 'group' ? 'group' : 'user',
        groups: ev.groups, instanceId, source, updatedAt: ev.at });
      s.identity.memberships = capPerInstance(s.identity.memberships, 5000);
      const after = buildAttackPaths(s.identity.memberships
        .filter((m: any) => recInstance(m) === instanceId));
      const newPath = after.paths.find((p) =>
        p.user.toLowerCase() === principal.toLowerCase());
      if (newPath && !hadPath)
        alert('New Privileged Attack Path', 13,
          `"${principal}" now has a group-membership path to a privileged group: ${newPath.path.join(' -> ')} (${newPath.hops} hop(s)). Review whether this nesting is intended.`,
          'T1098 Account Manipulation');
      if (newPath) prev.privileged = true;
    }
    if ((ev.type.includes('group_add')) && ev.group) {
      // Single group-add also updates the graph (union with known groups).
      const existing = (s.identity.memberships || []).find((m: any) =>
        recInstance(m) === instanceId &&
        String(m.principal).toLowerCase() === ev.user.toLowerCase());
      const groups = [...new Set([...(existing?.groups || []), ev.group])];
      s.identity.memberships = (s.identity.memberships || []).filter((m: any) => m !== existing);
      s.identity.memberships.unshift({ principal: ev.user,
        principalType: existing?.principalType || 'user', groups,
        instanceId, source, updatedAt: ev.at });
    }

    // --- Risk scoring (decaying, explainable) ---
    const prevRisk = prev.risk || { score: 0, factors: [], updatedAt: null };
    const ageDays = prevRisk.updatedAt ? Math.max(0, (atMs - Date.parse(prevRisk.updatedAt)) / 86400000) : 0;
    let score = (Number(prevRisk.score) || 0) * Math.pow(0.5, ageDays / 7);
    const factors = [...(prevRisk.factors || [])]
      .filter((f: any) => atMs - Date.parse(f.at) < 30 * 86400000);
    // Velocity: 3+ distinct detections in 24h is itself a signal (once/day).
    const recentRules = new Set(factors
      .filter((f: any) => atMs - Date.parse(f.at) < 86400000).map((f: any) => f.rule));
    for (const r of detections) if (r !== 'Approved Privileged Access') recentRules.add(r);
    if (recentRules.size >= 3 && !detections.includes('Detection Velocity') &&
        !factors.some((f: any) => f.rule === 'Detection Velocity' &&
          atMs - Date.parse(f.at) < 86400000)) {
      detections.push('Detection Velocity');
      pushAlert({ instanceId, tactic: 'Identity', technique: 'T1078 Valid Accounts',
        description: `"${ev.user}" triggered ${recentRules.size} distinct identity detections in 24h (${[...recentRules].join(', ')}).`,
        level: 11, ruleId: '90500', rule: 'Detection Velocity', agentName: ev.user,
        user: ev.user, srcip: ev.ip || '', exceptionContext: identityCtx });
    }
    const multiplier = prev.privileged ? 1.5 : 1;
    for (const rule of detections) {
      const points = Math.round((IDENTITY_RISK_POINTS[rule] ?? 5) * multiplier * 10) / 10;
      score += points;
      factors.unshift({ rule, points, at: ev.at,
        category: IDENTITY_RISK_CATEGORIES[rule] || 'other',
        ...(multiplier !== 1 && points ? { privilegedMultiplier: multiplier } : {}) });
    }
    if (isLogin && !ev.success) score += 2; // failed attempts nudge risk
    score = Math.min(100, Math.round(score * 10) / 10);
    prev.risk = {
      score, level: identityRiskLevel(score),
      factors: factors.slice(0, 50), updatedAt: ev.at,
      model: 'points per detection, 7-day half-life decay, cap 100; privileged users x1.5 (see IDENTITY_RISK_POINTS)',
    };
    riskOut = { ...decayedRisk(prev.risk, atMs),
      privileged: !!prev.privileged,
      confidence: (prev.eventCount || 0) >= 20 ? 'high' : (prev.eventCount || 0) >= 5 ? 'medium' : 'low',
      confidenceBasis: `${prev.eventCount || 0} identity event(s) from ${(prev.sources || []).length} source(s)` };
    if (score >= 75 && (!prev.riskAlertAt || atMs - Date.parse(prev.riskAlertAt) > 86400000)) {
      prev.riskAlertAt = ev.at;
      detections.push('Identity Risk Critical');
      const riskStored = pushAlert({ instanceId, tactic: 'Identity', technique: 'T1078 Valid Accounts',
        description: `Identity risk for "${ev.user}" reached ${score}/100 (critical). Top factors: ${factors.slice(0, 3).map((f: any) => `${f.rule} +${f.points}`).join(', ')}.`,
        level: 13, ruleId: '90510', rule: 'Identity Risk Critical', agentName: ev.user,
        user: ev.user, srcip: ev.ip || '', exceptionContext: identityCtx });
      if (riskStored) pushCase(`Identity risk critical: ${ev.user}`,
        `Risk score ${score}/100. Factors: ${factors.map((f: any) => `${f.rule} (+${f.points}, ${f.at})`).join('; ')}`,
        null, 'Critical', instanceId);
    }
    prev.lastEventAt = ev.at;
    prev.user = ev.user; prev.instanceId = instanceId;
    s.identity.users[userKey] = prev;
    s.identity.events.unshift({ ...ev, detections, riskScore: score });
    s.identity.events = capPerInstance(s.identity.events, 1000);
  });
  if (detections.length) getCtx().saveState();
  return { event: ev, detections, risk: riskOut };
}

function registerIdentity(app: any) {
  app.get('/api/additions/identity/status', async (req: any, res: any) => {
    const s = await store.load();
    res.json({
      connectors: scopedAdd(req, s.identity.connectors).map(publicConnector),
      events: scopedAdd(req, s.identity.events).slice(0, 100),
      trackedUsers: Object.values(s.identity.users).filter((u: any) => inScopeAdd(req, u)).length,
      riskyUsers: Object.values(s.identity.users).filter((u: any) => inScopeAdd(req, u))
        .map((u: any) => ({ user: u.user, privileged: !!u.privileged,
          risk: decayedRisk(u.risk || { score: 0, factors: [] }),
          lastLogin: u.lastLogin || null, country: u.country || '' }))
        .sort((a: any, b: any) => (b.risk.score || 0) - (a.risk.score || 0)).slice(0, 50),
      privilegedRequests: scopedAdd(req, s.identity.privilegedRequests || [])
        .map((r: any) => ({ ...r,
          status: r.status === 'approved' && r.expiresAt && Date.parse(r.expiresAt) <= Date.now()
            ? 'expired' : r.status })).slice(0, 50),
      detections: ['impossible-travel', 'privilege-escalation', 'dormant-account (90d)', 'mfa-off/not-used',
        'brute-force (5 fails/10m)', 'password-spray (5 users/10m per source)', 'success-after-brute-force',
        'mfa-fatigue (3 denials/10m)', 'new-country/new-device/off-hours sign-in', 'account-lockout',
        'oauth-consent-grant', 'mailbox-forwarding', 'service-principal-credential', 'token-replay',
        'kerberoasting (4769 RC4)', 'dcsync (4662 replication)', 'identity-risk-critical (>=75)',
        'session-token-reuse (same session, new IP/device)', 'concurrent-sessions (3+ IPs/1h)',
        'long-lived-session (>12h)', 'legacy-authentication', 'anonymized-sign-in',
        'new-asn/new-user-agent', 'mfa-method-downgrade', 'high-risk-oauth-scope',
        'unapproved-privileged-access (no JIT approval)', 'detection-velocity (3+ rules/24h)',
        'external-mailbox-forwarding', 'inbox-rule-created/suspicious-inbox-rule',
        'transport-rule-forwarding', 'mfa-fatigue-success', 'mfa-push-volume (5 pushes/10m)',
        'golden-ticket-heuristic (4768/4769 lifetime>10h or krbtgt service ticket)',
        'possible-pass-the-hash (NTLM 4624 type 3/9)', 'overpass-the-hash-heuristic (RC4 TGT, privileged)',
        'kerberoasting-burst (5 services/10m)', 'kerberos-pre-auth-failures (4771 x5/10m)',
        'audit-log-cleared (1102)', 'audit-policy-changed (4719)',
        'explicit-credentials-to-privileged (4648)', 'revoked-session-reuse',
        'token-use-after-password-reset', 'cross-user-session-reuse',
        'new-privileged-attack-path (group graph)'],
      decoders: ['m365-unified-audit (Operation/UserId/Parameters)',
        'm365-graph-directory-audit (activityDisplayName/targetResources)',
        'google-workspace-audit (actor/events/parameters)',
        'windows-security-event (EventID/EventData)', 'windows-syslog (KV/label lines)',
        'generic normalized JSON'],
      attackPaths: (() => { const g = buildAttackPaths(
          scopedAdd(req, s.identity.memberships || []));
        return { usersWithPrivilegedPath: g.usersWithPrivilegedPath,
          privilegedGroups: g.privilegedGroups, paths: g.paths.slice(0, 50),
          membershipRecords: scopedAdd(req, s.identity.memberships || []).length }; })(),
      revocations: scopedAdd(req, s.identity.revocations || []).slice(0, 50),
      riskModel: { points: IDENTITY_RISK_POINTS, decay: '7-day half-life', cap: 100,
        levels: 'low <25, medium 25-49, high 50-74, critical >=75' },
      limits: 'Webhook/syslog ingestion is live. Polling is credential-gated: M365 needs tenantId/clientId/clientSecret (Graph AuditLog.Read.All), Google needs a service account + domain-wide delegation (serviceAccountEmail/privateKey/adminEmail), AD needs LDAPS bind (url/bindDn/bindPassword/baseDn). Without credentials a poll connector reports needs-credentials and makes no network call.',
    });
  });
  app.post('/api/additions/identity/connectors', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const type = cleanStr(req.body?.type, 30) || 'generic';
    if (!['ad', 'm365', 'google', 'generic'].includes(type)) return res.status(400).json({ error: 'type must be ad, m365, google, or generic' });
    const mode = cleanStr(req.body?.mode, 20) || 'webhook';
    if (!['webhook', 'syslog', 'poll'].includes(mode)) return res.status(400).json({ error: 'mode must be webhook, syslog, or poll' });
    const secret = `eoh_idw_${crypto.randomBytes(18).toString('base64url')}`;
    const connector = {
      id: uid('idc'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      name: cleanStr(req.body?.name, 120) || `${type} connector`,
      type, mode, config: req.body?.config && typeof req.body.config === 'object'
        ? sanitizeValue(req.body.config, 0) : {},
      secretHash: sha256Hex(secret), createdAt: nowIso(), createdBy: req.auth?.email || '',
      lastEventAt: null, eventsReceived: 0,
    };
    await store.mutate((s) => { s.identity.connectors.unshift(connector); });
    res.status(201).json({
      connector: publicConnector(connector),
      webhookSecret: secret,
      webhookUrl: `/api/additions/identity/webhook/${connector.id}`,
      note: 'Send events as JSON POST with header x-webhook-secret. The secret is shown once; only its hash is stored.',
    });
  });
  app.delete('/api/additions/identity/connectors/:id', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const n = await store.mutate((s) => {
      const b = s.identity.connectors.length;
      s.identity.connectors = s.identity.connectors.filter((c) => !(c.id === req.params.id && inScopeAdd(req, c)));
      return b - s.identity.connectors.length;
    });
    if (!n) return res.status(404).json({ error: 'Connector not found' });
    res.json({ success: true });
  });
  app.get('/api/additions/identity/users', async (req: any, res: any) => {
    const s = await store.load();
    const users = Object.values(s.identity.users).filter((u: any) => inScopeAdd(req, u))
      .map((u: any) => ({ user: u.user, instanceId: u.instanceId, lastLogin: u.lastLogin || null,
        lastEventAt: u.lastEventAt || null, country: u.country || '', countries: u.countries || [],
        devices: (u.devices || []).length, mfa: u.mfa ?? null, loginCount: u.loginCount || 0,
        privileged: !!u.privileged, eventCount: u.eventCount || 0,
        activeSessions: (u.sessions || []).filter((x: any) =>
          Date.now() - Date.parse(x.lastSeenAt) < 3600000).length,
        risk: decayedRisk(u.risk || { score: 0, factors: [] }) }))
      .sort((a: any, b: any) => (b.risk.score || 0) - (a.risk.score || 0));
    res.json(users);
  });

  // --- Phase 4C: per-user risk detail, detection coverage, JIT workflow ---
  app.get('/api/additions/identity/users/detail', async (req: any, res: any) => {
    const user = cleanStr(req.query.user, 200);
    if (!user) return res.status(400).json({ error: 'user query parameter is required' });
    const s = await store.load();
    const u = Object.values(s.identity.users).find((x: any) =>
      inScopeAdd(req, x) && String(x.user).toLowerCase() === user.toLowerCase());
    if (!u) return res.status(404).json({ error: 'Identity not tracked yet (no events received for this user)' });
    res.json({ user: u.user, instanceId: recInstance(u), privileged: !!u.privileged,
      lastLogin: u.lastLogin || null, country: u.country || '', countries: u.countries || [],
      devices: u.devices || [], asns: u.asns || [], mfa: u.mfa ?? null,
      mfaMethods: u.mfaMethods || [], loginCount: u.loginCount || 0,
      eventCount: u.eventCount || 0, sources: u.sources || [],
      sessions: (u.sessions || []).map((x: any) => ({ ...x,
        active: Date.now() - Date.parse(x.lastSeenAt) < 3600000 })),
      risk: decayedRisk(u.risk || { score: 0, factors: [] }),
      confidence: (u.eventCount || 0) >= 20 ? 'high' : (u.eventCount || 0) >= 5 ? 'medium' : 'low',
      recentEvents: scopedAdd(req, s.identity.events)
        .filter((e: any) => String(e.user).toLowerCase() === user.toLowerCase()).slice(0, 50),
      privilegedRequests: scopedAdd(req, s.identity.privilegedRequests || [])
        .filter((r: any) => String(r.user).toLowerCase() === user.toLowerCase()) });
  });
  app.get('/api/additions/identity/coverage', async (req: any, res: any) => {
    const s = await store.load();
    const events = scopedAdd(req, s.identity.events);
    const observed: Record<string, number> = {};
    for (const e of events) for (const d of e.detections || []) observed[d] = (observed[d] || 0) + 1;
    const catalog: Array<[string, string, string]> = [
      ['Impossible Travel', 'login with lat/lon', 'webhook/poll (M365 geo)'],
      ['Session Token Reuse', 'login with sessionId/tokenId', 'webhook (IdP session id); pollers do not expose raw session ids'],
      ['Concurrent Sessions', 'login with sessionId/tokenId + ip', 'webhook'],
      ['Long-Lived Session', 'login with sessionIssuedAt', 'webhook'],
      ['Legacy Authentication', 'login with authMethod/clientAppUsed', 'webhook/poll (M365 clientAppUsed)'],
      ['Anonymized Sign-in', 'login with anonymizer/ipRisk flag', 'webhook (IdP risk fields)'],
      ['MFA Method Downgrade', 'login with mfaMethod history', 'webhook'],
      ['High-Risk OAuth Scope', 'consent event with scopes', 'webhook (Graph audit consent events)'],
      ['Privilege Escalation', 'role/group grant event', 'webhook/syslog/poll (AD)'],
      ['Unapproved Privileged Access', 'privilege event without JIT approval', 'built-in workflow'],
      ['Identity Brute Force', 'failed logins', 'all sources'],
      ['Password Spray', 'failed logins with ip', 'all sources'],
      ['MFA Fatigue', 'mfa_push denial events', 'webhook'],
      ['Kerberoasting', 'syslog 4769 RC4 detail', 'syslog'],
      ['DCSync', 'syslog 4662 replication detail', 'syslog'],
      ['Detection Velocity', '3+ distinct detections/24h', 'built-in'],
      ['External Mailbox Forwarding', 'forwarding rule with external address', 'webhook decoder (M365 unified audit Set-Mailbox/New-InboxRule, Google gmail forwarding)'],
      ['Suspicious Inbox Rule', 'inbox rule forwarding externally or deleting/hiding mail', 'webhook decoder (M365 unified audit)'],
      ['MFA Fatigue Success', 'mfa_push denials then successful login', 'webhook'],
      ['Golden Ticket Heuristic', '4768/4769 with ticket lifetime or krbtgt service', 'syslog/webhook decoder (Windows events)'],
      ['Possible Pass-the-Hash', '4624 NTLM logon type 3/9 + workstation/privilege context', 'syslog/webhook decoder (Windows events)'],
      ['Overpass-the-Hash Heuristic', '4768 RC4/DES TGT for privileged account', 'syslog/webhook decoder (Windows events)'],
      ['Kerberoasting Burst', '4769 for 5+ distinct services/10m', 'syslog/webhook decoder (Windows events)'],
      ['Audit Log Cleared', '1102', 'syslog/webhook decoder (Windows events)'],
      ['Revoked Session Reuse', 'sessionId/tokenId matching a revoked fingerprint', 'webhook + built-in revocation records'],
      ['New Privileged Attack Path', 'group memberships (nested) reaching a privileged group', 'AD poll memberOf, membership import, group events'],
    ];
    const connectors = scopedAdd(req, s.identity.connectors);
    res.json({
      detections: catalog.map(([rule, requires, source]) => ({
        rule, requires, source, enabled: true,
        riskPoints: IDENTITY_RISK_POINTS[rule] ?? null,
        category: IDENTITY_RISK_CATEGORIES[rule] || 'other',
        observedInRetainedEvents: observed[rule] || 0 })),
      sources: ['ad', 'm365', 'google', 'generic'].map((type) => {
        const list = connectors.filter((c: any) => c.type === type);
        return { type, connectors: list.length,
          statuses: list.map((c: any) => connectorStatus(c)),
          credentialGated: type !== 'generic',
          note: list.length ? undefined
            : type === 'generic' ? 'No generic webhook connector yet.'
            : `No ${type} connector configured: needs-credentials, no directory data is being polled.` };
      }),
      retainedEvents: events.length,
      limits: 'Coverage is only as deep as the fields each source sends: session/token ' +
        'anomalies need sessionId/tokenId in webhook events (directory pollers expose ' +
        'sign-in records, not raw session tokens). Real M365/Google/AD polling needs ' +
        'Gustavo\'s tenant/domain credentials; without them poll connectors report ' +
        'needs-credentials and make no network call.',
    });
  });
  // Just-in-time privileged access: request -> approve/deny -> time-boxed
  // grant window -> expire/revoke. This records and time-boxes the
  // approval and matches directory privilege events against it; actually
  // granting/removing the role in AD/M365/Google needs directory write
  // credentials (needs-Gustavo) and is never claimed here.
  app.get('/api/additions/identity/privileged-requests', async (req: any, res: any) => {
    const s = await store.load();
    res.json(scopedAdd(req, s.identity.privilegedRequests || []).map((r: any) => ({ ...r,
      status: r.status === 'approved' && r.expiresAt && Date.parse(r.expiresAt) <= Date.now()
        ? 'expired' : r.status })));
  });
  app.post('/api/additions/identity/privileged-requests', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const user = cleanStr(req.body?.user, 200);
    const role = cleanStr(req.body?.role, 120);
    const justification = cleanStr(req.body?.justification, 1000);
    if (!user || !role || justification.length < 10)
      return res.status(400).json({ error: 'user, role, and justification (>=10 chars) are required' });
    const durationHours = Math.min(Math.max(Number(req.body?.durationHours) || 4, 1), 72);
    const breakGlass = req.body?.breakGlass === true;
    const request = { id: uid('privreq'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      user, role, justification, durationHours, breakGlass,
      status: 'requested', requestedBy: req.auth?.email || '', requestedAt: nowIso(),
      approvedBy: '', decidedAt: null, expiresAt: null, usedAt: null,
      directoryGrant: 'not_performed (needs directory write credentials; approval is recorded and matched against privilege events)' };
    await store.mutate((s) => { s.identity.privilegedRequests ||= [];
      s.identity.privilegedRequests.unshift(request);
      s.identity.privilegedRequests = capPerInstance(s.identity.privilegedRequests, 500); });
    if (breakGlass) {
      const bgStored = pushAlert({ instanceId: request.instanceId, tactic: 'Identity',
        technique: 'T1078.002 Domain Accounts', level: 13, ruleId: '90520',
        rule: 'Break-Glass Access', agentName: user, user,
        description: `Break-glass privileged access requested for "${user}" (${role}) by ${request.requestedBy}: ${justification}`,
        exceptionContext: { source: 'identity', user } });
      if (bgStored) pushCase(`Break-glass access: ${user} (${role})`, justification, null, 'Critical', request.instanceId);
      getCtx().saveState();
    }
    getCtx().audit(req, 'identity.privileged-request', `${user} ${role} ${durationHours}h${breakGlass ? ' break-glass' : ''}`);
    res.status(201).json(request);
  });
  app.post('/api/additions/identity/privileged-requests/:id/:action', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const action = req.params.action;
    if (!['approve', 'deny', 'revoke'].includes(action))
      return res.status(400).json({ error: 'action must be approve, deny, or revoke' });
    if (!isAdmin(req))
      return res.status(403).json({ error: 'Privileged-access decisions require an admin' });
    const result = await store.mutate((s) => {
      s.identity.privilegedRequests ||= [];
      const r = s.identity.privilegedRequests.find((x: any) =>
        x.id === req.params.id && inScopeAdd(req, x));
      if (!r) return { code: 404, error: 'Privileged-access request not found' };
      if (action === 'approve' || action === 'deny') {
        if (r.status !== 'requested')
          return { code: 409, error: `Request is ${r.status}; only requested can be decided` };
        if (r.requestedBy && req.auth?.email && r.requestedBy === req.auth.email && !r.breakGlass)
          return { code: 403, error: 'Self-approval is not allowed (break-glass requests are alerted and cased instead)' };
        r.status = action === 'approve' ? 'approved' : 'denied';
        r.approvedBy = req.auth?.email || ''; r.decidedAt = nowIso();
        if (action === 'approve')
          r.expiresAt = new Date(Date.now() + r.durationHours * 3600000).toISOString();
      } else {
        if (r.status !== 'approved' && r.status !== 'requested')
          return { code: 409, error: `Request is ${r.status}; only requested/approved can be revoked` };
        r.status = 'revoked'; r.decidedAt = nowIso(); r.approvedBy = req.auth?.email || r.approvedBy;
      }
      return { code: 200, request: r };
    });
    if (result.code !== 200) return res.status(result.code).json({ error: result.error });
    getCtx().audit(req, `identity.privileged-${action}`, `${result.request.user} ${result.request.role}`);
    res.json(result.request);
  });

  // --- Phase 6B: identity attack-path graph + session revocation ---
  app.get('/api/additions/identity/attack-paths', async (req: any, res: any) => {
    const s = await store.load();
    const memberships = scopedAdd(req, s.identity.memberships || []);
    const graph = buildAttackPaths(memberships);
    const userFilter = cleanStr(req.query.user, 200).toLowerCase();
    res.json({
      ...graph,
      paths: userFilter
        ? graph.paths.filter((p) => p.user.toLowerCase() === userFilter)
        : graph.paths,
      membershipRecords: memberships.length,
      limits: 'Graph is built only from ingested memberships (AD poll memberOf, ' +
        'membership import, group-add/snapshot events). Nested groups resolve ' +
        'when group principals are ingested; a user with no path here may ' +
        'still reach privilege through memberships never sent to Eyeofhorus.',
    });
  });
  // Operator import of directory memberships (e.g. an AD/Graph export):
  // [{principal, principalType?: user|group, groups: []}]. Replaces the
  // record for each named principal in this tenant; new privileged
  // paths are detected by diffing the graph before/after.
  app.post('/api/additions/identity/memberships', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const list = Array.isArray(req.body?.memberships) ? req.body.memberships.slice(0, 1000) : [];
    if (!list.length)
      return res.status(400).json({ error: 'memberships[] is required: [{principal, principalType?, groups[]}]' });
    const instanceId = createInstanceAdd(req, req.body?.instanceId);
    const cleaned = list.map((m: any) => ({
      principal: cleanStr(m?.principal || m?.user, 200),
      principalType: m?.principalType === 'group' ? 'group' : 'user',
      groups: (Array.isArray(m?.groups) ? m.groups : [])
        .map((g: any) => cleanStr(g, 160)).filter(Boolean).slice(0, 200),
      instanceId, source: 'operator-import', updatedAt: nowIso(),
    })).filter((m: any) => m.principal);
    if (!cleaned.length) return res.status(400).json({ error: 'No valid membership records (principal required)' });
    const outcome = await store.mutate((st) => {
      st.identity.memberships ||= [];
      const scoped = st.identity.memberships.filter((m: any) => recInstance(m) === instanceId);
      const beforePaths = new Set(buildAttackPaths(scoped).paths
        .map((p) => p.user.toLowerCase()));
      const names = new Set(cleaned.map((m: any) => m.principal.toLowerCase()));
      st.identity.memberships = st.identity.memberships.filter((m: any) =>
        !(recInstance(m) === instanceId &&
          names.has(String(m.principal).toLowerCase())));
      st.identity.memberships.unshift(...cleaned);
      st.identity.memberships = capPerInstance(st.identity.memberships, 5000);
      const graph = buildAttackPaths(st.identity.memberships
        .filter((m: any) => recInstance(m) === instanceId));
      const newPaths = graph.paths.filter((p) => !beforePaths.has(p.user.toLowerCase()));
      return { graph, newPaths };
    });
    for (const p of outcome.newPaths) {
      const pathStored = pushAlert({ instanceId, tactic: 'Identity',
        technique: 'T1098 Account Manipulation', level: 13, ruleId: '90500',
        rule: 'New Privileged Attack Path', agentName: p.user, user: p.user,
        description: `"${p.user}" now has a group-membership path to a privileged group: ${p.path.join(' -> ')} (${p.hops} hop(s)). Review whether this nesting is intended.`,
        exceptionContext: { source: 'identity', user: p.user } });
      if (pathStored) pushCase(`Identity: New Privileged Attack Path (${p.user})`,
        `Path: ${p.path.join(' -> ')}`, null, 'Critical', instanceId);
    }
    if (outcome.newPaths.length) getCtx().saveState();
    getCtx().audit(req, 'identity.memberships-import',
      `${cleaned.length} record(s), ${outcome.newPaths.length} new privileged path(s)`);
    res.status(201).json({ success: true, imported: cleaned.length,
      newPrivilegedPaths: outcome.newPaths,
      usersWithPrivilegedPath: outcome.graph.usersWithPrivilegedPath,
      paths: outcome.graph.paths.slice(0, 100) });
  });
  // Session revocation: admin-only. Picks the named connector or the
  // first configured m365/google connector in scope; the provider call
  // is credential-gated (needs-credentials = recorded not_performed,
  // HTTP 409, never claimed). Locally, known session fingerprints are
  // marked revoked either way, so reuse alerts even if the provider
  // call could not be made.
  app.post('/api/additions/identity/users/revoke-sessions', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    if (!isAdmin(req))
      return res.status(403).json({ error: 'Session revocation requires an admin' });
    const user = cleanStr(req.body?.user, 200);
    const reason = cleanStr(req.body?.reason, 500);
    if (!user) return res.status(400).json({ error: 'user is required' });
    const s = await store.load();
    const connectors = scopedAdd(req, s.identity.connectors);
    const connector = req.body?.connectorId
      ? connectors.find((c: any) => c.id === req.body.connectorId)
      : connectors.find((c: any) => ['m365', 'google'].includes(c.type) &&
          !pollMissingFields(c).length) ||
        connectors.find((c: any) => ['m365', 'google', 'ad'].includes(c.type));
    const instanceId = connector ? recInstance(connector)
      : createInstanceAdd(req, req.body?.instanceId);
    const record: any = { id: uid('revoke'), instanceId, user, reason,
      connectorId: connector?.id || '', provider: connector?.type || 'none',
      requestedBy: req.auth?.email || '', requestedAt: nowIso(),
      status: 'not_performed', detail: '' };
    if (!connector) {
      record.detail = 'No Microsoft 365 or Google Workspace connector exists in this ' +
        'tenant; session revocation needs directory credentials. Nothing was performed ' +
        'at the provider (local fingerprints still marked revoked below).';
    } else {
      try {
        const result = await revokeIdentitySessions(connector, user);
        record.status = result.performed ? 'performed' : 'not_performed';
        record.provider = result.provider;
        record.detail = result.detail;
        if (result.missing) record.missing = result.missing;
      } catch (e: any) {
        record.status = 'failed';
        record.detail = `Provider revocation failed: ${e.message}`;
      }
    }
    await store.mutate((st) => {
      st.identity.revocations ||= [];
      st.identity.revocations.unshift(record);
      st.identity.revocations = capPerInstance(st.identity.revocations, 500);
      const key = safeMapKey(instanceId, user);
      const tracked = st.identity.users[key] ||
        Object.values(st.identity.users).find((u: any) =>
          recInstance(u) === instanceId &&
          String(u.user).toLowerCase() === user.toLowerCase());
      if (tracked) {
        tracked.revokedFingerprints = [...new Set([
          ...(tracked.revokedFingerprints || []),
          ...(tracked.sessions || []).map((x: any) => x.fingerprint)])].slice(-50);
        tracked.sessions = [];
        tracked.sessionsRevokedAt = record.requestedAt;
      }
    });
    pushAlert({ instanceId, tactic: 'Identity',
      technique: 'T1550.001 Application Access Token',
      level: record.status === 'performed' ? 10 : 12, ruleId: '90530',
      rule: record.status === 'performed'
        ? 'Sessions Revoked' : 'Session Revocation Not Performed',
      agentName: user, user,
      description: `Session revocation for "${user}" by ${record.requestedBy}: ${record.status}. ${record.detail}${reason ? ` Reason: ${reason}` : ''}`,
      exceptionContext: { source: 'identity', user } });
    getCtx().saveState();
    getCtx().audit(req, 'identity.revoke-sessions',
      `${user} via ${record.provider}: ${record.status}`);
    res.status(record.status === 'performed' ? 200
      : record.status === 'failed' ? 502 : 409)
      .json({ success: record.status === 'performed', revocation: record });
  });

  // Credential-gated directory poll (M365 Graph / Google Reports / AD LDAPS).
  app.post('/api/additions/identity/connectors/:id/poll', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const c = s.identity.connectors.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!c) return res.status(404).json({ error: 'Connector not found' });
    if (c.mode !== 'poll')
      return res.status(400).json({ error: `Connector mode is "${c.mode}"; polling requires mode "poll" with directory credentials.` });
    try {
      const result = await pollIdentityConnector(c);
      if (!result.configured) {
        await store.mutate((st) => {
          const cc = st.identity.connectors.find((x) => x.id === c.id);
          if (cc) cc.lastPollError = `needs-credentials (missing ${(result.missing || []).join(', ')})`;
        });
        return res.status(409).json({ success: false, configured: false, missing: result.missing,
          error: `Connector is not configured: missing ${(result.missing || []).join(', ')}. No network call was made.` });
      }
      // Dedupe by provider externalId so re-polling an overlapping window
      // does not re-alert / double-count risk for the same sign-in.
      const seen = new Set((await store.load()).identity.events
        .filter((e: any) => recInstance(e) === recInstance(c) && e.externalId)
        .map((e: any) => e.externalId));
      const ingested: any[] = [];
      let duplicatesSkipped = 0;
      for (const item of result.events.slice(0, 500)) {
        if (item.externalId && seen.has(item.externalId)) { duplicatesSkipped++; continue; }
        try { ingested.push(await ingestIdentityEvent(item, `${c.type}-poll:${c.name}`, recInstance(c)));
          if (item.externalId) seen.add(item.externalId); }
        catch (e: any) { ingested.push({ error: e.message }); }
      }
      // AD poll memberships refresh the attack-path graph for this tenant.
      if (Array.isArray(result.summary?.memberships) && result.summary.memberships.length) {
        await store.mutate((st) => {
          st.identity.memberships = (st.identity.memberships || []).filter((m: any) =>
            !(recInstance(m) === recInstance(c) && m.source === `poll:${c.id}`));
          for (const m of result.summary.memberships.slice(0, 1000))
            st.identity.memberships.unshift({ principal: cleanStr(m.principal, 200),
              principalType: 'user',
              groups: (m.groups || []).map((g: any) => cleanStr(g, 160)).filter(Boolean),
              instanceId: recInstance(c), source: `poll:${c.id}`, updatedAt: nowIso() });
          st.identity.memberships = capPerInstance(st.identity.memberships, 5000);
        });
      }
      await store.mutate((st) => {
        const cc = st.identity.connectors.find((x) => x.id === c.id);
        if (cc) {
          cc.lastPollAt = nowIso(); cc.lastPollError = null; cc.lastEventAt = nowIso();
          cc.eventsReceived = (cc.eventsReceived || 0) + ingested.filter((r: any) => !r.error).length;
          cc.lastPollSummary = result.summary
            ? { ...result.summary, memberships: undefined,
                membershipCount: result.summary.memberships?.length || 0 } : null;
        }
      });
      getCtx().audit(req, 'identity.poll', `${c.type} ${c.name}: ${ingested.length} events`);
      res.json({ success: true, configured: true,
        summary: result.summary ? { ...result.summary, memberships: undefined,
          membershipCount: result.summary.memberships?.length || 0 } : result.summary,
        eventsIngested: ingested.filter((r: any) => !r.error).length, duplicatesSkipped,
        detections: ingested.flatMap((r: any) => r.detections || []) });
    } catch (e: any) {
      await store.mutate((st) => {
        const cc = st.identity.connectors.find((x) => x.id === c.id);
        if (cc) cc.lastPollError = String(e?.message || e).slice(0, 500);
      });
      res.status(502).json({ success: false, configured: true, error: `Directory poll failed: ${e.message}` });
    }
  });
  // Public webhook (secret-authenticated; exempted in server.ts middleware).
  app.post('/api/additions/identity/webhook/:id', async (req: any, res: any) => {
    const s = await store.load();
    const c = s.identity.connectors.find((x) => x.id === req.params.id);
    if (!c) return res.status(404).json({ error: 'Connector not found' });
    if (!timingSafeEqualStr(sha256Hex(req.get('x-webhook-secret') || ''), String(c.secretHash || '')))
      return res.status(401).json({ error: 'Invalid webhook secret' });
    const items = Array.isArray(req.body) ? req.body : [req.body];
    const results = [];
    for (const item of items.slice(0, 100)) {
      // Phase 6B decoders: provider audit shapes (M365 unified audit,
      // Graph directoryAudits, Google Workspace activity, Windows
      // Security events) expand to normalized events; anything else is
      // ingested as the generic normalized shape.
      const decoded = decodeIdentityPayload(item);
      for (const ev of decoded || [item]) {
        try { results.push(await ingestIdentityEvent(ev, `${c.type}:${c.name}`, recInstance(c))); }
        catch (e: any) { results.push({ error: e.message }); }
      }
    }
    await store.mutate((st) => {
      const cc = st.identity.connectors.find((x) => x.id === c.id);
      if (cc) { cc.lastEventAt = nowIso(); cc.eventsReceived += results.filter((r: any) => !r.error).length; }
    });
    res.status(201).json({ success: true, results });
  });
  // Operator/API ingest of a normalized event or a raw syslog line.
  app.post('/api/additions/identity/events', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    try {
      const decoded = decodeIdentityPayload(req.body || {});
      if (decoded) {
        const results = [];
        for (const ev of decoded)
          results.push(await ingestIdentityEvent(ev, 'operator-api',
            createInstanceAdd(req, req.body?.instanceId)));
        return res.status(201).json({ success: true, decoded: decoded.length,
          results, detections: results.flatMap((r: any) => r.detections || []) });
      }
      const r = await ingestIdentityEvent(req.body || {}, 'operator-api', createInstanceAdd(req, req.body?.instanceId));
      res.status(201).json({ success: true, ...r });
    } catch (e: any) { res.status(400).json({ error: e.message }); }
  });
  app.post('/api/additions/identity/syslog', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const lines = Array.isArray(req.body?.lines)
      ? req.body.lines.map((l: any) => cleanStr(l, 4000)).filter(Boolean).slice(0, 100)
      : [cleanStr(req.body?.line, 4000)].filter(Boolean);
    if (!lines.length) return res.status(400).json({ error: 'line (or lines[]) is required' });
    // Phase 6B decoder: Windows Security event lines (EventID + KV/label
    // fields: logon type, auth package, ticket encryption/lifetime,
    // service, member/group, workstation) and JSON audit lines. Lines
    // with no extractable user are rejected, never invented.
    const results = [];
    for (const line of lines) {
      const decoded = decodeSyslogLine(line);
      if (!decoded) {
        results.push({ error: 'Could not extract a user from the syslog line; nothing ingested.',
          line: line.slice(0, 200) });
        continue;
      }
      for (const ev of decoded) {
        const r = await ingestIdentityEvent(ev, 'syslog',
          createInstanceAdd(req, req.body?.instanceId));
        results.push({ parsed: { user: ev.user, eventId: ev.eventId || '',
          ip: ev.ip || '', type: ev.type, decoder: ev.decoder }, ...r });
      }
    }
    if (results.every((r: any) => r.error))
      return res.status(422).json({ error: results[0].error, results });
    res.status(201).json({ success: true, results,
      parsed: results.find((r: any) => r.parsed)?.parsed,
      detections: results.flatMap((r: any) => r.detections || []) });
  });
}

// ---------------------------------------------------------------------------
// Vulnerability scanning (OSV) + patch management via agent
// ---------------------------------------------------------------------------
const ECOSYSTEM_BY_OS: [RegExp, string][] = [
  [/ubuntu/i, 'Ubuntu'], [/debian/i, 'Debian'], [/alpine/i, 'Alpine'],
  [/rocky|alma|centos|rhel|red hat/i, 'Rocky Linux'], [/suse|sles/i, 'openSUSE'],
  [/windows/i, ''], [/darwin|macos|mac os/i, ''],
];
async function osvScan(packages: any[], ecosystem: string) {
  const pkgs = packages.slice(0, 1000);
  const matches: any[] = [];
  for (let start = 0; start < pkgs.length; start += 200) {
    const chunk = pkgs.slice(start, start + 200);
    const queries = chunk.map((p) => ({
      package: { name: p.name, ecosystem }, version: p.version || undefined,
    }));
    const res = await safeFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries }), signal: AbortSignal.timeout(60000),
    });
    if (!res.ok)
      throw new Error(`OSV querybatch returned HTTP ${res.status}: ${(await readBodyCapped(res, 100_000).catch(() => '')).slice(0, 200)}`);
    const data: any = JSON.parse(await readBodyCapped(res, 5_000_000));
    (data.results || []).forEach((r: any, i: number) => {
      for (const v of r.vulns || [])
        matches.push({ package: chunk[i].name, installedVersion: chunk[i].version || '', id: v.id });
    });
  }
  // Enrich up to 100 unique vulns with summary/severity/fixed version.
  const byId = new Map<string, any>();
  for (const m of matches) if (!byId.has(m.id)) byId.set(m.id, null);
  const enrichIds = [...byId.keys()].slice(0, 100);
  for (let i = 0; i < enrichIds.length; i += 20) {
    await Promise.all(enrichIds.slice(i, i + 20).map(async (id) => {
      try {
        const r = await safeFetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`,
          { signal: AbortSignal.timeout(15000) });
        if (r.ok) byId.set(id, JSON.parse(await readBodyCapped(r, 1_000_000)));
      } catch { /* keep id-only record, honestly unenriched */ }
    }));
  }
  return matches.map((m) => {
    const v = byId.get(m.id);
    const cve = (v?.aliases || []).find((a: string) => a.startsWith('CVE-')) || m.id;
    let fixedVersion = '';
    for (const aff of v?.affected || [])
      for (const range of aff.ranges || [])
        for (const e of range.events || []) if (e.fixed) fixedVersion = e.fixed;
    const sev = v?.database_specific?.severity || '';
    // OSV severity[].score is a CVSS vector string; keep it verbatim so the
    // exposure queue can compute the base score from the recorded vector
    // instead of losing it behind the severity word.
    const cvssVector = (v?.severity || [])
      .map((x: any) => String(x?.score || ''))
      .find((x: string) => /CVSS:[23]|AV:[NALP]\//.test(x)) || '';
    return { ...m, cve, summary: v?.summary || '', severity: sev, cvssVector, fixedVersion, source: 'OSV (api.osv.dev)' };
  });
}
function recordVulnMatches(agent: any, matches: any[], source: string) {
  const vulns = getCtx().getVulns();
  let created = 0, updated = 0;
  for (const m of matches) {
    const existing = vulns.find((v) => v.cve === m.cve && v.package === m.package && v.agentId === agent.id);
    const rec = {
      instanceId: recInstance(agent), cve: m.cve, severity: m.severity || '',
      cvssVector: m.cvssVector || '',
      cvssScore: m.cvssScore !== null && m.cvssScore !== undefined && m.cvssScore !== '' &&
        Number.isFinite(Number(m.cvssScore)) ? Number(m.cvssScore) : null,
      package: m.package,
      installedVersion: m.installedVersion || '', fixedVersion: m.fixedVersion || '',
      summary: m.summary || '', agentId: agent.id, agentName: agent.name,
      affected_agents: 1, source, lastSeenAt: nowIso(),
    };
    if (existing) { Object.assign(existing, rec); if (/^patched/i.test(existing.status || '')) existing.status = 'Open (re-detected)'; updated++; }
    else { vulns.unshift({ id: uid('vuln'), status: 'Open', firstSeenAt: nowIso(), ...rec }); created++; }
  }
  return { created, updated };
}

function registerVuln(app: any) {
  app.get('/api/additions/vuln/status', async (req: any, res: any) => {
    const s = await store.load();
    res.json({
      scans: scopedAdd(req, s.vulnScans).slice(0, 50), patchJobs: scopedAdd(req, s.patchJobs).slice(0, 50),
      feed: 'OSV (api.osv.dev) querybatch by ecosystem; local-feed matching for air-gapped use',
      limits: 'OSV matching is by package name+version in the selected ecosystem; distro backported fixes can cause false positives (version strings do not always reflect security backports). Windows/macOS packages have no OSV ecosystem here and are reported as unscannable, not clean.',
    });
  });
  app.post('/api/additions/vuln/scan', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScopedAdd(req, String(req.body?.agentId || ''));
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    // Optionally refresh inventory first so the package list is current.
    if (req.body?.refreshInventory) {
      const cmd = await queueAndWait(agent, 'collect_inventory', {}, req.body?.waitSec ?? 60, req.auth?.email || '');
      if (cmd.status === 'failed') return res.status(502).json({ error: `Inventory refresh failed: ${cmd.error}` });
      if (cmd.status !== 'completed') return cmdReply(res, cmd, { note: 'Inventory refresh queued; re-run scan when it completes.' });
    }
    const packages = (getCtx().getInventories()[agent.id]?.packages || [])
      .filter((p: any) => p?.name);
    if (!packages.length)
      return res.status(409).json({ error: `No package inventory for "${agent.name}" yet. Collect inventory from the agent first (refreshInventory:true).` });
    let ecosystem = cleanStr(req.body?.ecosystem, 60);
    if (!ecosystem) {
      const hit = ECOSYSTEM_BY_OS.find(([re]) => re.test(agent.os || ''));
      ecosystem = hit ? hit[1] : '';
    }
    if (!ecosystem)
      return res.status(422).json({ error: `No OSV ecosystem for OS "${agent.os || 'unknown'}". Pass ecosystem explicitly (e.g. Debian, Ubuntu, Alpine) or use local-feed matching. Nothing was scanned; the host is not reported clean.` });
    const scan: any = {
      id: uid('vscan'), instanceId: recInstance(agent), agentId: agent.id, agentName: agent.name, ecosystem,
      packagesScanned: Math.min(packages.length, 1000), startedAt: nowIso(),
      source: 'OSV (api.osv.dev)', status: 'running',
    };
    try {
      const matches = await osvScan(packages, ecosystem);
      const { created, updated } = recordVulnMatches(agent, matches, scan.source);
      Object.assign(scan, { status: 'completed', finishedAt: nowIso(), matches: matches.length, created, updated });
      await store.mutate((s) => { s.vulnScans.unshift(scan); });
      if (matches.length) {
        pushAlert({
          agentId: agent.id, agentName: agent.name, tactic: 'Vulnerability Management',
          description: `Vulnerability scan of "${agent.name}" (${ecosystem}, ${scan.packagesScanned} packages via OSV) found ${matches.length} match(es); ${created} new record(s).`,
          level: 9, ruleId: '90600', rule: 'Vulnerabilities Detected',
          exceptionContext: { source: 'vuln-scan', host: agent.name },
        });
        getCtx().saveState();
      }
      res.json({ success: true, scan, matches: matches.slice(0, 200) });
    } catch (e: any) {
      Object.assign(scan, { status: 'failed', finishedAt: nowIso(), error: e.message });
      await store.mutate((s) => { s.vulnScans.unshift(scan); });
      res.status(502).json({ success: false, scan, error: `OSV scan failed: ${e.message}. No results were recorded as clean.` });
    }
  });
  // Air-gapped / local CVE feed matching against a supplied package list.
  app.post('/api/additions/vuln/match', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const packages = Array.isArray(req.body?.packages) ? req.body.packages.slice(0, 1000) : [];
    const feed = Array.isArray(req.body?.feed) ? req.body.feed.slice(0, 5000) : [];
    if (!packages.length || !feed.length)
      return res.status(400).json({ error: 'packages[] and feed[] are required (feed entries: {package, cve, fixedVersion, severity?})' });
    const agent = req.body?.agentId ? findAgentScopedAdd(req, String(req.body.agentId)) : null;
    if (req.body?.agentId && !agent) return res.status(404).json({ error: 'Agent not found' });
    const matches: any[] = [];
    for (const p of packages) for (const f of feed) {
      if (String(f.package).toLowerCase() !== String(p.name).toLowerCase()) continue;
      const cmp = f.fixedVersion ? compareVersions(String(p.version || ''), String(f.fixedVersion)) : null;
      const extra = { severity: f.severity || '', cvssVector: f.cvssVector || '',
        cvssScore: f.cvssScore ?? null };
      if (cmp === null) { matches.push({ package: p.name, installedVersion: p.version, cve: f.cve, fixedVersion: f.fixedVersion || '', ...extra, note: 'version unparseable; flagged for manual review' }); }
      else if (cmp < 0) matches.push({ package: p.name, installedVersion: p.version, cve: f.cve, fixedVersion: f.fixedVersion, ...extra });
    }
    let recorded = null;
    if (agent) recorded = recordVulnMatches(agent, matches, 'local-feed');
    const scan = {
      id: uid('vscan'), instanceId: agent ? recInstance(agent) : createInstanceAdd(req, req.body?.instanceId),
      agentId: agent?.id || '', agentName: agent?.name || '',
      ecosystem: 'local-feed', packagesScanned: packages.length, feedEntries: feed.length,
      startedAt: nowIso(), finishedAt: nowIso(), status: 'completed',
      matches: matches.length, source: 'local-feed (operator-supplied)',
    };
    await store.mutate((s) => { s.vulnScans.unshift(scan); });
    res.json({ success: true, scan, matches, recorded });
  });

  // Real patching through the agent command channel. A vulnerability is
  // only marked Patched when the agent reports a post-patch version that
  // reaches the fixed version (or, with no fixed version known, it is
  // marked 'Patch command completed' -- never silently 'Patched').
  app.post('/api/additions/vuln/:id/patch', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const vuln = getCtx().getVulns().find((v) => v.id === req.params.id && inScopeAdd(req, v));
    if (!vuln) return res.status(404).json({ error: 'Vulnerability not found' });
    const agent = findAgentScopedAdd(req, String(req.body?.agentId || vuln.agentId || ''));
    if (!agent) return res.status(404).json({ error: 'Agent not found (pass agentId)' });
    if (!vuln.package) return res.status(400).json({ error: 'Vulnerability record has no package to patch' });
    const job: any = {
      id: uid('patch'), instanceId: recInstance(agent), vulnId: vuln.id, cve: vuln.cve, package: vuln.package,
      agentId: agent.id, agentName: agent.name, status: 'queued',
      createdAt: nowIso(), createdBy: req.auth?.email || '',
    };
    const cmd = await queueAndWait(agent, 'patch_package',
      { package: vuln.package }, req.body?.waitSec ?? 120, req.auth?.email || '');
    job.commandId = cmd.id;
    if (cmd.status === 'completed') {
      job.status = 'completed'; job.finishedAt = nowIso(); job.result = cmd.result;
      const after = cmd.result?.afterVersion || '';
      const cmp = vuln.fixedVersion && after ? compareVersions(after, vuln.fixedVersion) : null;
      if (cmp !== null && cmp >= 0) vuln.status = 'Patched (agent-verified)';
      else if (cmp !== null && cmp < 0) vuln.status = 'Open (patch did not reach fixed version)';
      else vuln.status = 'Patch command completed (unverified)';
      vuln.installedVersion = after || vuln.installedVersion;
      vuln.patchedAt = nowIso();
      pushAlert({
        agentId: agent.id, agentName: agent.name, tactic: 'Vulnerability Management',
        description: `Patch of ${vuln.package} on "${agent.name}" for ${vuln.cve}: ${cmd.result?.beforeVersion || '?'} -> ${after || '?'} via ${cmd.result?.via || 'agent'}; status now "${vuln.status}".`,
        level: 7, ruleId: '90610', rule: 'Package Patched Via Agent',
        exceptionContext: { source: 'vuln-scan', host: agent.name },
      });
      getCtx().saveState();
    } else if (cmd.status === 'failed') {
      job.status = 'failed'; job.error = cmd.error; job.finishedAt = nowIso();
      vuln.status = 'Open (patch failed)';
    } else {
      vuln.status = 'Patch queued (agent offline/pending)';
    }
    await store.mutate((s) => { s.patchJobs.unshift(job); });
    return cmdReply(res, cmd, { patchJob: job, vulnerability: vuln });
  });
}

// ---------------------------------------------------------------------------
// Dark-web credential monitoring (breach-check API; no dark-web scraping)
// ---------------------------------------------------------------------------
function registerDarkweb(app: any) {
  const masked = async (req: any) => {
    const s = await store.load();
    const key = s.darkweb.config.apiKey || process.env.HIBP_API_KEY || '';
    return {
      configured: !!key,
      apiKeyMasked: isAdmin(req) && key ? `••••${key.slice(-4)}` : '',
      baseUrl: isAdmin(req) ? s.darkweb.config.baseUrl : '',
      domains: scopedAdd(req, s.darkweb.domains), checks: scopedAdd(req, s.darkweb.checks).slice(0, 100),
      limits: 'Uses a breach-check API (Have I Been Pwned v3 shape) with your API key. Without a key it reports not-configured and checks nothing. It does not scrape dark-web forums/marketplaces.',
    };
  };
  app.get('/api/additions/darkweb/status', async (req: any, res: any) => res.json(await masked(req)));
  app.put('/api/additions/darkweb/config', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    if (!isAdmin(req) || req.auth?.masterAdmin !== true) return res.status(403).json({ error: 'Forbidden: master-admin only. The breach-check API key is deployment-global.' });
    if (req.body?.baseUrl) {
      try { await assertOutboundUrl(cleanStr(req.body.baseUrl, 300)); }
      catch (e: any) { return res.status(400).json({ error: e.message }); }
    }
    await store.mutate((s) => {
      if (typeof req.body?.apiKey === 'string') s.darkweb.config.apiKey = req.body.apiKey.trim();
      if (req.body?.baseUrl) s.darkweb.config.baseUrl = cleanStr(req.body.baseUrl, 300).replace(/\/$/, '');
      if (req.body?.userAgent) s.darkweb.config.userAgent = cleanStr(req.body.userAgent, 120);
    });
    res.json(await masked(req));
  });
  app.post('/api/additions/darkweb/domains', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const domain = cleanStr(req.body?.domain, 200).toLowerCase();
    if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(domain)) return res.status(400).json({ error: 'Valid domain required' });
    const rec: any = { id: uid('dwd'), instanceId: createInstanceAdd(req, req.body?.instanceId), domain, addedAt: nowIso(), addedBy: req.auth?.email || '', lastCheckedAt: null, lastResult: null };
    await store.mutate((s) => {
      if (!s.darkweb.domains.some((d) => d.domain === domain && recInstance(d) === rec.instanceId)) s.darkweb.domains.unshift(rec);
    });
    res.status(201).json(rec);
  });
  app.delete('/api/additions/darkweb/domains/:id', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    await store.mutate((s) => { s.darkweb.domains = s.darkweb.domains.filter((d) => !(d.id === req.params.id && inScopeAdd(req, d))); });
    res.json({ success: true });
  });
  app.post('/api/additions/darkweb/check', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const key = s.darkweb.config.apiKey || process.env.HIBP_API_KEY || '';
    if (!key)
      return res.status(501).json({
        configured: false,
        error: 'Dark-web credential monitoring is not configured: set a Have I Been Pwned API key (PUT /api/additions/darkweb/config) or HIBP_API_KEY. Nothing was checked.',
      });
    const email = cleanStr(req.body?.email, 200);
    const domain = cleanStr(req.body?.domain, 200).toLowerCase();
    if (!email && !domain) return res.status(400).json({ error: 'email or domain is required' });
    const base = s.darkweb.config.baseUrl.replace(/\/$/, '');
    const url = email
      ? `${base}/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`
      : `${base}/breacheddomain/${encodeURIComponent(domain)}`;
    const check: any = { id: uid('dwc'), instanceId: createInstanceAdd(req, req.body?.instanceId), target: email || domain, kind: email ? 'email' : 'domain', at: nowIso(), by: req.auth?.email || '' };
    try {
      const r = await safeFetch(url, {
        headers: { 'hibp-api-key': key, 'User-Agent': s.darkweb.config.userAgent || 'Cyverax Horus Shield' },
        signal: AbortSignal.timeout(20000),
      });
      if (r.status === 404) Object.assign(check, { status: 'clean', breaches: [] });
      else if (r.ok) {
        const data: any = JSON.parse(await readBodyCapped(r, 1_000_000));
        const breaches = Array.isArray(data) ? data : Object.keys(data || {});
        Object.assign(check, { status: breaches.length ? 'exposed' : 'clean', breaches: breaches.slice(0, 100) });
      } else {
        const text = (await readBodyCapped(r, 100_000).catch(() => '')).slice(0, 300);
        Object.assign(check, { status: 'failed', error: `Breach API HTTP ${r.status}: ${text}` });
      }
    } catch (e: any) {
      Object.assign(check, { status: 'failed', error: e.message });
    }
    await store.mutate((st) => {
      st.darkweb.checks.unshift(check);
      const d = st.darkweb.domains.find((x) => x.domain === domain && recInstance(x) === check.instanceId);
      if (d) { d.lastCheckedAt = check.at; d.lastResult = check.status; }
    });
    if (check.status === 'exposed') {
      const dwUser = check.kind === 'email' ? check.target : '';
      const dwDomain = check.kind === 'domain' ? check.target
        : String(check.target).split('@')[1] || '';
      const dwStored = pushAlert({
        instanceId: check.instanceId, tactic: 'Dark Web Monitoring', technique: 'T1589 Gather Victim Identity Information',
        description: `Credential exposure for ${check.target}: found in ${check.breaches.length} breach(es) via breach-check API. Force password reset + MFA review.`,
        level: 12, ruleId: '90700', rule: 'Breached Credentials Found',
        user: dwUser, domain: dwDomain,
        exceptionContext: { source: 'dark-web', user: dwUser, domain: dwDomain },
      });
      if (dwStored) pushCase(`Breached credentials: ${check.target}`,
        `Found in ${check.breaches.length} breach(es). Force reset, revoke sessions, confirm MFA.`, null, 'High', check.instanceId);
      getCtx().saveState();
    }
    res.status(check.status === 'failed' ? 502 : 200).json({ success: check.status !== 'failed', check });
  });
}

export function registerAdditionsRoutes(app: any, ctx: AdditionsContext) {
  setAdditionsContext(ctx);
  registerCanary(app);
  registerIdentity(app);
  registerVuln(app);
  registerDarkweb(app);
  registerAdditionsMore(app);
}

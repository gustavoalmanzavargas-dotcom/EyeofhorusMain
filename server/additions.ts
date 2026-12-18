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
  recInstance, inScopeAdd, scopedAdd, createInstanceAdd, findAgentScopedAdd,
} from './additionsShared';
import { registerAdditionsMore } from './additionsMore';
import { safeFetch, readBodyCapped, assertOutboundUrl, safeMapKey, sanitizeValue } from './security';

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
    let isolateCmd: any = null;
    if (autoIsolate && !agent.isolated) {
      isolateCmd = queueCommand(getCtx(), agent, 'isolate', { isolate: true }, 'canary-auto-isolate');
    }
    await store.mutate((st) => {
      st.canaryEvents.unshift(event);
      st.canaryEvents = st.canaryEvents.slice(0, 500);
      for (const c of st.canaries.filter((x) => x.agentId === agent.id)) c.status = 'Triggered';
    });
    pushAlert({
      agentId: agent.id, agentName: agent.name, tactic: 'Ransomware',
      technique: 'T1486 Data Encrypted for Impact',
      description: `RANSOMWARE CANARY TRIGGERED on "${agent.name}": ${kind} — ${detail || files.join(', ')}${isolateCmd ? ' Auto-isolate command queued.' : ''}`,
      level: 15, ruleId: '90410', rule: 'Ransomware Canary Triggered',
    });
    pushCase(`Ransomware canary triggered on ${agent.name}`,
      `${kind}: ${detail}\nFiles: ${files.join(', ')}\n${isolateCmd ? 'Auto-isolate queued via command channel.' : 'Auto-isolate not enabled for this agent.'}`,
      agent, 'Critical');
    getCtx().saveState();
    res.status(201).json({ success: true, event, autoIsolateQueued: !!isolateCmd, isolateCommandId: isolateCmd?.id || null });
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
function connectorStatus(c: any): string {
  if (c.mode === 'poll') {
    const cfg = c.config || {};
    const missing = ['tenantId', 'clientId', 'clientSecret'].filter((k) => !cfg[k]);
    return missing.length ? `needs-credentials (missing ${missing.join(', ')})` : 'configured (poll credentials present; ingestion via webhook/syslog until Graph/AD polling is wired with these credentials)';
  }
  return c.lastEventAt ? 'receiving events' : 'configured (waiting for first event)';
}
function publicConnector(c: any) {
  const { secretHash, config, ...rest } = c;
  const safeConfig = { ...(config || {}) };
  if (safeConfig.clientSecret) safeConfig.clientSecret = '••••••••';
  return { ...rest, config: safeConfig, status: connectorStatus(c) };
}

/** Normalize + run identity detections. Returns alerts created. */
export async function ingestIdentityEvent(raw: any, source: string, instanceId = 'default'): Promise<{ event: any; detections: string[] }> {
  const ev = {
    id: uid('idev'), instanceId, source,
    user: cleanStr(raw.user || raw.userPrincipalName || raw.account || raw.sAMAccountName, 200),
    type: cleanStr(raw.type || raw.eventType || raw.operation || 'login', 80).toLowerCase(),
    success: raw.success !== false && !/fail|denied/i.test(String(raw.result || raw.status || '')),
    ip: cleanStr(raw.ip || raw.ipAddress || raw.sourceIp, 60),
    country: cleanStr(raw.country || raw.location?.country, 60),
    lat: typeof raw.lat === 'number' ? raw.lat : (typeof raw.location?.lat === 'number' ? raw.location.lat : null),
    lon: typeof raw.lon === 'number' ? raw.lon : (typeof raw.location?.lon === 'number' ? raw.location.lon : null),
    mfa: typeof raw.mfa === 'boolean' ? raw.mfa : null,
    detail: cleanStr(raw.detail || raw.description || '', 500),
    at: raw.at || raw.timestamp || raw.createdDateTime || nowIso(),
    receivedAt: nowIso(),
  };
  if (!ev.user) throw new Error('identity event requires a user');
  const detections: string[] = [];
  const alert = (rule: string, level: number, description: string, technique = '') => {
    detections.push(rule);
    pushAlert({ instanceId, tactic: 'Identity', technique, description, level, ruleId: '90500', rule, agentName: ev.user });
    if (level >= 12) pushCase(`Identity: ${rule} (${ev.user})`, description, null, 'Critical', instanceId);
  };
  await store.mutate((s) => {
    // Prototype-pollution safe key: a username of '__proto__' must never
    // resolve to (or assign) Object.prototype.
    const userKey = safeMapKey(instanceId, ev.user);
    const prev = Object.prototype.hasOwnProperty.call(s.identity.users, userKey)
      ? s.identity.users[userKey] : { user: ev.user, instanceId };
    const atMs = Date.parse(ev.at) || Date.now();
    if (ev.type.includes('login') || ev.type.includes('sign')) {
      if (ev.success) {
        // Impossible travel: distance / elapsed time > 900 km/h.
        if (prev.lastLogin && prev.lat != null && ev.lat != null) {
          const km = haversineKm({ lat: prev.lat, lon: prev.lon }, { lat: ev.lat, lon: ev.lon });
          const hours = Math.max((atMs - Date.parse(prev.lastLogin)) / 3600000, 0.001);
          if (km > 100 && km / hours > 900)
            alert('Impossible Travel', 13,
              `"${ev.user}" signed in from ${ev.country || ev.ip} ${Math.round(km)} km from previous sign-in (${prev.country || prev.ip}) after ${hours.toFixed(2)}h (${Math.round(km / hours)} km/h).`,
              'T1078 Valid Accounts');
        } else if (prev.country && ev.country && prev.country !== ev.country && prev.lastLogin &&
          atMs - Date.parse(prev.lastLogin) < 3600000) {
          alert('Impossible Travel (country change)', 12,
            `"${ev.user}" signed in from ${ev.country} within 1h of a sign-in from ${prev.country} (no coordinates supplied, country-level check).`,
            'T1078 Valid Accounts');
        }
        if (prev.lastLogin && atMs - Date.parse(prev.lastLogin) > 90 * 86400000)
          alert('Dormant Account Sign-in', 11,
            `"${ev.user}" signed in after ${Math.round((atMs - Date.parse(prev.lastLogin)) / 86400000)} days dormant.`);
        if (prev.mfa === true && ev.mfa === false)
          alert('MFA Not Used', 12, `"${ev.user}" signed in without MFA after previously using MFA.`);
        prev.lastLogin = ev.at; prev.ip = ev.ip; prev.country = ev.country;
        prev.lat = ev.lat; prev.lon = ev.lon; if (ev.mfa !== null) prev.mfa = ev.mfa;
        prev.failedLogins = [];
      } else {
        prev.failedLogins = [...(prev.failedLogins || []).filter((t: number) => atMs - t < 600000), atMs];
        if (prev.failedLogins.length >= 5)
          alert('Identity Brute Force', 12,
            `${prev.failedLogins.length} failed sign-ins for "${ev.user}" in 10 minutes (latest IP ${ev.ip || 'unknown'}).`,
            'T1110 Brute Force');
      }
    }
    if (PRIV_TYPES.some((t) => ev.type.includes(t)) || /added to.*(admin|domain admins)/i.test(ev.detail))
      alert('Privilege Escalation', 13,
        `Privilege change for "${ev.user}": ${ev.type} ${ev.detail}`.trim(), 'T1098 Account Manipulation');
    if (ev.type.includes('mfa_disabled') || ev.type.includes('mfa_removed') || /mfa.*(disabled|removed)/i.test(ev.detail))
      alert('MFA Disabled', 13, `MFA was disabled/removed for "${ev.user}". ${ev.detail}`.trim());
    if (ev.type.includes('account_created') || ev.type.includes('user_created'))
      alert('New Identity Created', 7, `New account "${ev.user}" created. ${ev.detail}`.trim());
    prev.lastEventAt = ev.at;
    prev.user = ev.user; prev.instanceId = instanceId;
    s.identity.users[userKey] = prev;
    s.identity.events.unshift({ ...ev, detections });
    s.identity.events = s.identity.events.slice(0, 1000);
  });
  if (detections.length) getCtx().saveState();
  return { event: ev, detections };
}

function registerIdentity(app: any) {
  app.get('/api/additions/identity/status', async (req: any, res: any) => {
    const s = await store.load();
    res.json({
      connectors: scopedAdd(req, s.identity.connectors).map(publicConnector),
      events: scopedAdd(req, s.identity.events).slice(0, 100),
      trackedUsers: Object.values(s.identity.users).filter((u: any) => inScopeAdd(req, u)).length,
      detections: ['impossible-travel', 'privilege-escalation', 'dormant-account (90d)', 'mfa-off/not-used', 'brute-force (5 fails/10m)'],
      limits: 'Webhook/syslog ingestion is live. Direct AD (LDAP/event-log) and Microsoft Graph polling require tenant/domain credentials and network access to the directory; a poll connector without credentials reports needs-credentials and ingests nothing.',
    });
  });
  app.post('/api/additions/identity/connectors', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const type = cleanStr(req.body?.type, 30) || 'generic';
    if (!['ad', 'm365', 'generic'].includes(type)) return res.status(400).json({ error: 'type must be ad, m365, or generic' });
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
      try { results.push(await ingestIdentityEvent(item, `${c.type}:${c.name}`, recInstance(c))); }
      catch (e: any) { results.push({ error: e.message }); }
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
      const r = await ingestIdentityEvent(req.body || {}, 'operator-api', createInstanceAdd(req, req.body?.instanceId));
      res.status(201).json({ success: true, ...r });
    } catch (e: any) { res.status(400).json({ error: e.message }); }
  });
  app.post('/api/additions/identity/syslog', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const line = cleanStr(req.body?.line, 4000);
    if (!line) return res.status(400).json({ error: 'line is required' });
    // AD Windows Event / generic syslog field extraction (real parsing of
    // the supplied line; unparseable lines are rejected, not invented).
    const user = /Account Name:\s*([A-Za-z0-9._@\\-]+)/i.exec(line)?.[1] ||
      /(?:sAMAccountName|user|account)[=:\s]+([A-Za-z0-9._@\\-]+)/i.exec(line)?.[1] || '';
    const eventId = /EventID[=:\s]+(\d+)/i.exec(line)?.[1] || '';
    const ip = /(?:src|source|IP Address|ip)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})/i.exec(line)?.[1] || '';
    const typeById: Record<string, string> = {
      '4624': 'login', '4625': 'login_failed', '4720': 'account_created',
      '4728': 'group_add_admin', '4732': 'group_add_admin', '4756': 'group_add_admin',
      '4672': 'privilege_escalation',
    };
    if (!user) return res.status(422).json({ error: 'Could not extract a user from the syslog line; nothing ingested.', line: line.slice(0, 200) });
    const r = await ingestIdentityEvent({
      user, ip, type: typeById[eventId] || 'login',
      success: eventId !== '4625', detail: line.slice(0, 500),
    }, 'syslog', createInstanceAdd(req, req.body?.instanceId));
    res.status(201).json({ success: true, parsed: { user, eventId, ip }, ...r });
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
    const sev = v?.database_specific?.severity ||
      (v?.severity?.[0]?.score ? `CVSS ${v.severity[0].score}` : '');
    return { ...m, cve, summary: v?.summary || '', severity: sev, fixedVersion, source: 'OSV (api.osv.dev)' };
  });
}
function recordVulnMatches(agent: any, matches: any[], source: string) {
  const vulns = getCtx().getVulns();
  let created = 0, updated = 0;
  for (const m of matches) {
    const existing = vulns.find((v) => v.cve === m.cve && v.package === m.package && v.agentId === agent.id);
    const rec = {
      instanceId: recInstance(agent), cve: m.cve, severity: m.severity || '', package: m.package,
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
      if (cmp === null) { matches.push({ package: p.name, installedVersion: p.version, cve: f.cve, fixedVersion: f.fixedVersion || '', severity: f.severity || '', note: 'version unparseable; flagged for manual review' }); }
      else if (cmp < 0) matches.push({ package: p.name, installedVersion: p.version, cve: f.cve, fixedVersion: f.fixedVersion, severity: f.severity || '' });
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
    if (!isAdmin(req)) return res.status(403).json({ error: 'Admin required to set the breach-check API key' });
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
        headers: { 'hibp-api-key': key, 'User-Agent': s.darkweb.config.userAgent || 'Eyeofhorus' },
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
      pushAlert({
        instanceId: check.instanceId, tactic: 'Dark Web Monitoring', technique: 'T1589 Gather Victim Identity Information',
        description: `Credential exposure for ${check.target}: found in ${check.breaches.length} breach(es) via breach-check API. Force password reset + MFA review.`,
        level: 12, ruleId: '90700', rule: 'Breached Credentials Found',
      });
      pushCase(`Breached credentials: ${check.target}`,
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

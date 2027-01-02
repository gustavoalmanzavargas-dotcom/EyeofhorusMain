import crypto from 'crypto';
import { publicBaseUrl } from './proxy';
import { decodeBase64Capped, safeContentType, safeDownloadFilename } from './security';
import type { Express } from 'express';
import {
  KvStore, asyncRoute, cleanStr, nowIso, sha256Hex, uid,
} from './suitesStore';
import {
  createAuthUser, findAuthUserByEmail, issueToken, listAuthUsers, updateAuthUser, setSessionCookie,
  MAX_PASSWORD_LENGTH, passwordTooLong,
} from './auth';
import { getPasswordMinLength } from './compliance';
import { computeUsage, getLicense } from './suites';
import { mdmDeviceCount } from './mdm';
import { LIBRARY_RULES } from './siem/packs';
import { slaFields } from './siem/engine';
import { dispatchAlert, sendEmail } from './siem/alerting';
import { createSchedulerGuard } from './schedulerGuard';

// ---------------------------------------------------------------------------
// Phase 4E: client self-service portal + SOC operations depth.
//
// Client portal: tenant-scoped summary (agents/alerts/cases/vulns/license
// usage computed only from the caller's instance(s)), client user
// invite/roles flow (invite tokens are hash-stored, shown once, expire,
// and create a real login confined to the invited instance), and the
// data behind client-visible reports + Horus Support ticket status
// (those records live in additions/integrations and are already
// instance-scoped; the portal view reads them through their APIs).
//
// SOC depth: shift handover notes with a real queue snapshot, case
// templates (built-in definitions + operator-created) that instantiate
// real cases with checklists, evidence attachments (upload/store/SHA-256,
// hash verified on download), SLA breach/at-risk escalation automation
// (idempotent per stage, real alert-channel dispatch with honest
// not-configured deliveries), analyst workload/queue metrics computed
// from stored alerts/cases, and a MITRE ATT&CK coverage map generated
// from the actual rule library + installed rules + observed alerts,
// with uncovered tactics shown as gaps. Nothing here invents data:
// empty queues, missing licenses and unconfigured channels say so.
// ---------------------------------------------------------------------------

export interface ClientSocContext {
  getAgents: () => any[];
  getAlerts: () => any[];
  getCases: () => any[];
  getVulns: () => any[];
  getInstances: () => any[];
  getRules: () => any[];
  getDetectionRules: () => any[];
  saveState: () => Promise<void> | void;
  audit: (req: any, action: string, detail?: string) => void;
  getSystemConfig: () => any;
  getIntegrationsConfig: () => any;
  addDirectoryUser: (account: { id: string; email: string; name: string }, role: string) => void;
  allowedUserEmails: string[];
}

interface ClientSocState {
  invites: any[];
  handoverNotes: any[];
  caseTemplates: any[];
  evidence: any[];
  slaPolicies: Record<string, any>;
  slaEscalations: any[];
}

const store = new KvStore<ClientSocState>('client_soc_v1', () => ({
  invites: [], handoverNotes: [], caseTemplates: [], evidence: [],
  slaPolicies: {}, slaEscalations: [],
}));

const recInstance = (r: any): string => String(r?.instanceId || 'default');
const roleOf = (req: any): string => String(req.auth?.role || 'viewer');
const isAdmin = (req: any) => roleOf(req) === 'admin';
const isMasterAdmin = (req: any) => req.auth?.masterAdmin === true;
const isOperator = (req: any) => isAdmin(req) || roleOf(req) === 'operator';

/** Instance ids the caller may see; null = every instance (admin 'all'). */
function scopeIds(req: any): string[] | null {
  if (isMasterAdmin(req)) return req.instanceId === 'all' ? null : [req.instanceId || 'default'];
  const allowed: string[] = req.auth?.instanceIds?.length ? req.auth.instanceIds : ['default'];
  return req.instanceId && req.instanceId !== 'all' ? [req.instanceId] : allowed;
}
const inScopeIds = (ids: string[] | null, r: any) => ids === null || ids.includes(recInstance(r));
const scopedTo = (req: any, list: any[]) => {
  const ids = scopeIds(req);
  return (list || []).filter((r) => inScopeIds(ids, r));
};
function canAccessInstance(req: any, instanceId: string): boolean {
  const ids = scopeIds(req);
  if (ids !== null) return ids.includes(instanceId);
  return true; // admin viewing all
}
/** Resolve + validate a target instance for a create/write. */
function targetInstance(ctx: ClientSocContext, req: any, requested: unknown): string | null {
  const wanted = cleanStr(requested, 100) ||
    (req.instanceId && req.instanceId !== 'all' ? req.instanceId : 'default');
  if (!ctx.getInstances().some((i) => i.id === wanted)) return null;
  if (!isMasterAdmin(req)) {
    const allowed: string[] = req.auth?.instanceIds?.length ? req.auth.instanceIds : ['default'];
    if (!allowed.includes(wanted)) return null;
  }
  return wanted;
}
function requireOperator(req: any, res: any): boolean {
  if (isOperator(req)) return true;
  res.status(403).json({ error: 'Forbidden: operator role required for this action.' });
  return false;
}
const cleanList = (v: unknown, maxItems = 50, maxLen = 500): string[] =>
  Array.isArray(v) ? v.map((x) => cleanStr(x, maxLen)).filter(Boolean).slice(0, maxItems) : [];

const BUILTIN_TEMPLATES = [
  {
    id: 'builtin-malware', builtin: true, name: 'Malware detection triage',
    priority: 'HIGH', titleTemplate: 'Malware triage: {{host}}',
    description: 'Endpoint AV/EDR reported malware. Confirm quarantine, scope spread, eradicate, verify clean rescan.',
    checklist: ['Confirm detection + quarantine state on the agent', 'Identify file hash and check threat-intel lookup',
      'Search fleet for the same hash/indicator', 'Isolate host if spread is suspected',
      'Eradicate + clean rescan verified', 'Record root cause and close with evidence attached'],
  },
  {
    id: 'builtin-credential-attack', builtin: true, name: 'Credential attack investigation',
    priority: 'CRITICAL', titleTemplate: 'Credential attack: {{user}}',
    description: 'Brute force / password spray / impossible travel against an account. Contain the account, hunt for success, reset credentials.',
    checklist: ['Confirm whether any authentication succeeded', 'Block/blacklist source IPs',
      'Force password reset + revoke sessions', 'Verify MFA enrolment for the account',
      'Hunt for post-auth activity (mailbox rules, new devices)', 'Document timeline and close'],
  },
  {
    id: 'builtin-ransomware', builtin: true, name: 'Ransomware response',
    priority: 'CRITICAL', titleTemplate: 'Ransomware response: {{host}}',
    description: 'Canary trip or encryption indicators. Isolate first, preserve evidence, restore from verified backup.',
    checklist: ['Isolate the host from the console', 'Preserve evidence (attach logs/screenshots with hashes)',
      'Scope: other hosts with canary/encryption indicators', 'Identify patient zero and entry vector',
      'Restore from Tier 3 backup and verify integrity', 'Client notification + insurance evidence pack'],
  },
  {
    id: 'builtin-phishing', builtin: true, name: 'Phishing report handling',
    priority: 'MEDIUM', titleTemplate: 'Phishing report: {{subject}}',
    description: 'User-reported or simulated phishing. Remove the message fleet-wide, check clicks/credential submission, train.',
    checklist: ['Collect message headers + URLs/attachments', 'Search mailboxes for the same campaign and purge',
      'Check click/credential-submission telemetry', 'Reset credentials for anyone who submitted',
      'Block sender/domain/URL indicators', 'Send targeted training to affected users'],
  },
];

const MITRE_TACTICS = [
  'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
  'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access',
  'Discovery', 'Lateral Movement', 'Collection', 'Command and Control',
  'Exfiltration', 'Impact',
];

const DEFAULT_SLA_POLICY = {
  enabled: true, atRiskMinutes: 60, escalateTo: '',
  bumpPriorityOnBreach: true, dispatch: true,
};
function slaPolicyFor(state: ClientSocState, instanceId: string) {
  return { ...DEFAULT_SLA_POLICY, ...(state.slaPolicies[instanceId] || {}) };
}

const isClosed = (status: unknown) => /closed|resolved/i.test(String(status || ''));

/**
 * SLA escalation sweep. Idempotent per record per stage (at-risk, then
 * breached): each stage fires once, reassigns to the policy escalation
 * owner when configured, bumps case priority on breach, writes the
 * audit trail, and dispatches through the real alert channels.
 * Deliveries record honest not-configured results.
 */
const slaEscalationGuard = createSchedulerGuard();
export async function runSlaEscalations(
  ctx: ClientSocContext, actor: string, onlyIds?: string[] | null,
  opts?: { skipIfBusy?: boolean },
): Promise<{ checked: number; escalated: any[] }> {
  // Phase 43: 5-minute sweep + manual run serialized; overlapping runs both
  // saw the stage unrecorded, double-dispatched, double-bumped priority,
  // and appended duplicate notes/audit entries.
  return slaEscalationGuard.run(
    () => runSlaEscalationsOnce(ctx, actor, onlyIds),
    { skipIfBusy: !!opts?.skipIfBusy }) as Promise<{ checked: number; escalated: any[] }>;
}
async function runSlaEscalationsOnce(
  ctx: ClientSocContext, actor: string, onlyIds?: string[] | null,
): Promise<{ checked: number; escalated: any[] }> {
  const state = await store.load();
  const escalated: any[] = [];
  let checked = 0;
  const consider = async (kind: 'case' | 'alert', rec: any) => {
    const instanceId = recInstance(rec);
    if (onlyIds && !onlyIds.includes(instanceId)) return;
    if (isClosed(rec.status) || /acknowledged/i.test(String(rec.status || ''))) return;
    const policy = slaPolicyFor(state, instanceId);
    if (!policy.enabled) return;
    checked += 1;
    const sla = slaFields(kind === 'case' ? (rec.priority || 'MEDIUM') : rec.level,
      rec.createdAt || rec.timestamp, rec.status);
    const stage = sla.slaRemainingMinutes < 0 ? 'breached'
      : sla.slaRemainingMinutes <= Number(policy.atRiskMinutes ?? 60) ? 'at-risk' : null;
    if (!stage) return;
    rec.slaEscalationStages ||= {};
    if (rec.slaEscalationStages[stage]) return;
    rec.slaEscalationStages[stage] = nowIso();
    const ownerField = kind === 'case' ? 'owner' : 'assignee';
    const previousOwner = rec[ownerField] || '';
    if (policy.escalateTo && (stage === 'breached' || !previousOwner))
      rec[ownerField] = policy.escalateTo;
    let priorityBump = '';
    if (kind === 'case' && stage === 'breached' && policy.bumpPriorityOnBreach) {
      const order = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
      const idx = order.indexOf(String(rec.priority || 'MEDIUM').toUpperCase());
      if (idx >= 0 && idx < order.length - 1) {
        priorityBump = `${order[idx]} -> ${order[idx + 1]}`;
        rec.priority = order[idx + 1];
      }
    }
    const detail = `SLA ${stage} (${sla.slaTimer}); owner ${previousOwner || 'unassigned'}` +
      ` -> ${rec[ownerField] || 'unassigned'}${priorityBump ? `; priority ${priorityBump}` : ''}`;
    (rec.notes ||= []).push({ timestamp: nowIso(), author: actor, text: `SLA escalation: ${detail}` });
    (rec.auditTrail ||= []).push({ timestamp: nowIso(), actor, action: `sla-${stage}`, detail });
    let deliveries: any[] = [];
    if (policy.dispatch) {
      deliveries = await dispatchAlert({
        id: `sla-${rec.id}-${stage}`, level: stage === 'breached' ? 13 : 11,
        rule: `SLA ${stage}: ${kind} ${rec.id}`,
        description: `${kind === 'case' ? rec.title : rec.description || rec.rule} — ${detail}`,
        agentName: rec.agentName || rec.agent || '', technique: rec.technique || '',
        timestamp: nowIso(), instanceId,
      }, ctx.getSystemConfig(), ctx.getIntegrationsConfig()).catch((e: any) =>
        [{ channel: 'dispatch', ok: false, configured: true, error: String(e?.message || e) }]);
    }
    escalated.push({
      id: uid('slaesc'), at: nowIso(), actor, kind, recordId: rec.id, instanceId,
      stage, slaTimer: sla.slaTimer, previousOwner, owner: rec[ownerField] || '',
      priorityBump: priorityBump || null, deliveries,
      dispatchNote: policy.dispatch
        ? (deliveries.length ? 'Dispatched to configured channels (see deliveries).'
          : 'No alert channel is configured/enabled for this level; escalation recorded in-console only.')
        : 'Dispatch disabled in SLA policy; escalation recorded in-console only.',
    });
  };
  for (const c of ctx.getCases()) await consider('case', c);
  for (const a of ctx.getAlerts()) await consider('alert', a);
  if (escalated.length) {
    await store.mutate((s) => {
      s.slaEscalations = [...escalated, ...s.slaEscalations].slice(0, 500);
    });
    await ctx.saveState();
  }
  return { checked, escalated };
}

export function registerClientSocRoutes(app: Express, ctx: ClientSocContext): void {
  // Background SLA sweep (manual run endpoint below shares the code).
  const intervalMs = Math.max(60000, Number(process.env.SLA_ESCALATION_INTERVAL_MS || 300000));
  const timer = setInterval(() => {
    runSlaEscalations(ctx, 'sla-automation', undefined,
      { skipIfBusy: true }).catch((e) =>
      console.warn('[Cyverax Horus Shield] SLA escalation sweep failed:', e?.message || e));
  }, intervalMs);
  timer.unref?.();

  // --- Client portal summary (tenant-scoped correctness) -----------------
  app.get('/api/client/portal', asyncRoute(async (req: any, res) => {
    const ids = scopeIds(req);
    const agents = scopedTo(req, ctx.getAgents());
    const alerts = scopedTo(req, ctx.getAlerts());
    const cases = scopedTo(req, ctx.getCases());
    const vulns = scopedTo(req, ctx.getVulns());
    const openAlerts = alerts.filter((a) => !isClosed(a.status) && !/acknowledged/i.test(a.status || ''));
    const openCases = cases.filter((c) => !isClosed(c.status));
    const usage = await computeUsage(
      { getAgents: ctx.getAgents, getMdmDeviceCount: (list?: string[] | null) => mdmDeviceCount(list) },
      ids);
    const license = await getLicense();
    const instances = ctx.getInstances()
      .filter((i) => ids === null || ids.includes(i.id))
      .map((i) => ({ id: i.id, name: i.name, status: i.status || 'Active' }));
    res.json({
      generatedAt: nowIso(),
      scope: { instanceIds: ids, allInstances: ids === null, role: roleOf(req) },
      instances,
      endpoints: {
        total: agents.length,
        online: agents.filter((a) => /active|online/i.test(a.status || '')).length,
        offline: agents.filter((a) => /offline/i.test(a.status || '')).length,
        neverConnected: agents.filter((a) => /never/i.test(a.status || '')).length,
        isolated: agents.filter((a) => /isolat/i.test(a.status || '')).length,
      },
      alerts: {
        total: alerts.length, open: openAlerts.length,
        criticalOpen: openAlerts.filter((a) => Number(a.level) >= 12).length,
        unassignedOpen: openAlerts.filter((a) => !a.assignee).length,
        recent: alerts.slice(0, 10).map((a) => ({
          id: a.id, timestamp: a.timestamp || a.createdAt, level: a.level,
          rule: a.rule, description: a.description, status: a.status,
          agentName: a.agentName || a.agent || '', instanceId: recInstance(a),
        })),
      },
      cases: {
        total: cases.length, open: openCases.length,
        breached: openCases.filter((c) =>
          slaFields(c.priority || 'MEDIUM', c.createdAt, c.status).slaStatus === 'BREACHED').length,
        recentOpen: openCases.slice(0, 10).map((c) => ({
          id: c.id, title: c.title, priority: c.priority, status: c.status,
          owner: c.owner || '', instanceId: recInstance(c),
          ...slaFields(c.priority || 'MEDIUM', c.createdAt, c.status),
        })),
      },
      vulnerabilities: {
        total: vulns.length,
        open: vulns.filter((v) => !/^patched/i.test(v.status || '')).length,
      },
      license: {
        status: usage.licenseStatus,
        suite: usage.suite ? { id: usage.suite.id, name: usage.suite.name } : null,
        termEnd: license.termEnd,
        usage,
        note: usage.licenseStatus === 'unconfigured'
          ? 'No Cyverax suite is assigned to this deployment yet; endpoint counts above are real, billing is not configured.'
          : 'Usage counts only endpoints in your client instance(s).',
      },
    });
  }));

  // --- Client users + invite/roles flow ----------------------------------
  app.get('/api/client/users', asyncRoute(async (req: any, res) => {
    const ids = scopeIds(req);
    const accounts = await listAuthUsers();
    const visible = accounts.filter((a) => {
      const mine: string[] = a.instanceIds?.length ? a.instanceIds : ['default'];
      if (!isAdmin(req) && a.role === 'admin') return false;
      return ids === null || mine.some((id) => ids.includes(id));
    });
    res.json(visible.map((a) => ({
      id: a.id, name: a.name, email: a.email, role: a.role,
      disabled: a.disabled, mfaEnabled: !!a.mfaEnabled,
      instanceIds: a.instanceIds?.length ? a.instanceIds : ['default'],
      createdAt: a.createdAt,
    })));
  }));

  app.put('/api/client/users/:id', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const accounts = await listAuthUsers();
    const target = accounts.find((a) => a.id === req.params.id);
    if (!target) { res.status(404).json({ error: 'User not found.' }); return; }
    const targetInstances: string[] = target.instanceIds?.length ? target.instanceIds : ['default'];
    if (!isMasterAdmin(req)) {
      const targetIsMaster = target.role === 'admin' &&
        (!target.instanceIds?.length || target.instanceIds.includes('default'));
      if (targetIsMaster) {
        res.status(403).json({ error: 'Forbidden: master-side accounts are protected; client admins cannot modify them.' });
        return;
      }
      if (!isAdmin(req) && target.role === 'admin') {
        res.status(403).json({ error: 'Forbidden: client admins cannot modify administrator accounts.' });
        return;
      }
      const allowed: string[] = req.auth?.instanceIds?.length ? req.auth.instanceIds : ['default'];
      if (!targetInstances.every((id) => allowed.includes(id))) {
        res.status(403).json({ error: 'Forbidden: that user also belongs to another client instance; an administrator must modify them.' });
        return;
      }
    }
    const patch: any = {};
    if (req.body?.role !== undefined) {
      const role = cleanStr(req.body.role, 30).toLowerCase();
      if (!['operator', 'viewer', 'admin'].includes(role)) {
        res.status(400).json({ error: 'role must be operator, viewer, or admin.' }); return;
      }
      if (role === 'admin' && !isAdmin(req)) {
        res.status(403).json({ error: 'Forbidden: only an administrator can grant the admin role.' }); return;
      }
      patch.role = role;
    }
    if (req.body?.disabled !== undefined) patch.disabled = !!req.body.disabled;
    if (target.id === req.auth?.uid && (patch.disabled || (patch.role && patch.role !== roleOf(req)))) {
      res.status(400).json({ error: 'You cannot disable or change the role of your own account here.' }); return;
    }
    if (target.role === 'admin' && (patch.disabled || (patch.role && patch.role !== 'admin')) &&
        accounts.filter((a) => a.role === 'admin' && !a.disabled).length <= 1) {
      res.status(400).json({ error: 'Cannot disable or demote the last active administrator.' }); return;
    }
    const updated = await updateAuthUser(target.id, patch);
    ctx.audit(req, 'client.user.update', `${target.email} role=${patch.role ?? target.role} disabled=${patch.disabled ?? target.disabled}`);
    res.json({ id: updated?.id, email: updated?.email, role: updated?.role, disabled: updated?.disabled });
  }));

  const publicInvite = (inv: any) => {
    const { tokenHash, ...rest } = inv;
    return { ...rest, expired: inv.status === 'pending' && Date.parse(inv.expiresAt) <= Date.now() };
  };
  app.get('/api/client/invites', asyncRoute(async (req: any, res) => {
    const state = await store.load();
    res.json(scopedTo(req, state.invites).map(publicInvite));
  }));
  app.post('/api/client/invites', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const email = cleanStr(req.body?.email, 200).toLowerCase();
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      res.status(400).json({ error: 'A valid email address is required.' }); return;
    }
    const role = cleanStr(req.body?.role, 30).toLowerCase() || 'viewer';
    if (!['operator', 'viewer', 'admin'].includes(role)) {
      res.status(400).json({ error: 'role must be operator, viewer, or admin.' }); return;
    }
    if (role === 'admin' && !isAdmin(req)) {
      res.status(403).json({ error: 'Forbidden: only an administrator can invite an admin.' }); return;
    }
    const instanceId = targetInstance(ctx, req, req.body?.instanceId);
    if (!instanceId) {
      res.status(403).json({ error: 'Forbidden: unknown client instance, or no access to it.' }); return;
    }
    if (await findAuthUserByEmail(email)) {
      res.status(409).json({ error: 'An account with this email already exists; adjust its role/instances instead of inviting.' });
      return;
    }
    const state = await store.load();
    if (state.invites.some((i) => i.email === email && i.instanceId === instanceId &&
        i.status === 'pending' && Date.parse(i.expiresAt) > Date.now())) {
      res.status(409).json({ error: 'A pending invite already exists for this email and client instance; revoke it first.' });
      return;
    }
    const token = `eoh_inv_${crypto.randomBytes(24).toString('base64url')}`;
    const days = Math.min(30, Math.max(1, Number(req.body?.expiresDays) || 7));
    const invite = {
      id: uid('inv'), email, name: cleanStr(req.body?.name, 200), role, instanceId,
      status: 'pending', tokenHash: sha256Hex(token),
      createdBy: req.auth?.email || '', createdAt: nowIso(),
      expiresAt: new Date(Date.now() + days * 86400000).toISOString(),
      acceptedAt: null as string | null, delivery: null as any,
    };
    const base = publicBaseUrl(req);
    const acceptPath = `/?invite=${encodeURIComponent(token)}`;
    const emailCfg = ctx.getIntegrationsConfig()?.email || {};
    invite.delivery = await sendEmail({
      ...emailCfg, to: email,
      subject: 'You are invited to Cyverax Horus Shield',
      body: `You have been invited to the Cyverax Horus Shield console for client instance "${instanceId}" ` +
        `with role "${role}".\n\nAccept the invitation and set your password:\n` +
        `${base ? base + acceptPath : acceptPath + ' (open this path on your Cyverax Horus Shield console)'}\n\n` +
        `The invitation expires at ${invite.expiresAt}.`,
    }, { level: 0, rule: 'Client invite' });
    await store.mutate((s) => { s.invites.unshift(invite); });
    ctx.audit(req, 'client.invite.create', `${email} -> ${instanceId} (${role})`);
    res.status(201).json({
      invite: publicInvite(invite),
      // Shown exactly once; only the hash is stored.
      inviteToken: token, acceptPath,
      delivery: invite.delivery,
      warning: ctx.allowedUserEmails.length && !ctx.allowedUserEmails.includes(email)
        ? 'ALLOWED_USER_EMAILS is set and does not include this email; the invited user will be blocked until it is added.'
        : undefined,
    });
  }));
  app.post('/api/client/invites/:id/revoke', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    let found: any = null;
    await store.mutate((s) => {
      const inv = s.invites.find((i) => i.id === req.params.id && canAccessInstance(req, i.instanceId));
      if (inv && inv.status === 'pending') { inv.status = 'revoked'; found = inv; }
    });
    if (!found) { res.status(404).json({ error: 'Pending invite not found.' }); return; }
    ctx.audit(req, 'client.invite.revoke', found.email);
    res.json({ success: true, invite: publicInvite(found) });
  }));
  // Public accept (auth middleware exempts this path): the invite token
  // is the credential. Creates a real login confined to the instance.
  app.post('/api/client/invites/accept', asyncRoute(async (req: any, res) => {
    const token = cleanStr(req.body?.token, 300);
    const password = String(req.body?.password || '');
    const minLen = Math.max(8, getPasswordMinLength());
    if (!token) { res.status(400).json({ error: 'Invite token is required.' }); return; }
    if (password.length < minLen) {
      res.status(400).json({ error: `Password must be at least ${minLen} characters long.` }); return;
    }
    if (passwordTooLong(password)) {
      res.status(400).json({ error: `Password must be at most ${MAX_PASSWORD_LENGTH} characters long.` }); return;
    }
    const state = await store.load();
    const invite = state.invites.find((i) => i.tokenHash === sha256Hex(token));
    if (!invite || invite.status !== 'pending') {
      res.status(404).json({ error: 'Invite not found, already used, or revoked.' }); return;
    }
    if (Date.parse(invite.expiresAt) <= Date.now()) {
      res.status(410).json({ error: 'This invite has expired; ask your administrator for a new one.' }); return;
    }
    if (await findAuthUserByEmail(invite.email)) {
      res.status(409).json({ error: 'An account with this email already exists; sign in instead.' }); return;
    }
    const account = await createAuthUser({
      email: invite.email, password,
      name: cleanStr(req.body?.name, 200) || invite.name || undefined,
      role: invite.role, instanceIds: [invite.instanceId],
    });
    ctx.addDirectoryUser(account, invite.role);
    await store.mutate((s) => {
      const inv = s.invites.find((i) => i.id === invite.id);
      if (inv) { inv.status = 'accepted'; inv.acceptedAt = nowIso(); }
    });
    const sessionToken = await issueToken(account);
    setSessionCookie(req, res, sessionToken);
    res.status(201).json({
      token: sessionToken,
      user: { email: account.email, name: account.name, uid: account.id,
        role: account.role, instanceIds: [invite.instanceId],
        emailVerified: false, mfaEnrollmentRequired: false },
    });
  }));

  // --- SOC shift handover notes ------------------------------------------
  app.get('/api/soc/handover', asyncRoute(async (req: any, res) => {
    const state = await store.load();
    res.json(scopedTo(req, state.handoverNotes));
  }));
  app.post('/api/soc/handover', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const summary = cleanStr(req.body?.summary, 10000);
    if (!summary) { res.status(400).json({ error: 'summary is required.' }); return; }
    const instanceId = targetInstance(ctx, req, req.body?.instanceId);
    if (!instanceId) { res.status(403).json({ error: 'Forbidden: unknown client instance, or no access to it.' }); return; }
    const inInst = (r: any) => recInstance(r) === instanceId;
    const openCases = ctx.getCases().filter((c) => inInst(c) && !isClosed(c.status));
    const openAlerts = ctx.getAlerts().filter((a) =>
      inInst(a) && !isClosed(a.status) && !/acknowledged/i.test(a.status || ''));
    const note = {
      id: uid('handover'), instanceId,
      shift: cleanStr(req.body?.shift, 100) || 'Shift handover',
      summary, openItems: cleanList(req.body?.openItems),
      watchItems: cleanList(req.body?.watchItems),
      createdBy: req.auth?.email || '', createdAt: nowIso(),
      acknowledgedBy: [] as any[],
      // Real queue snapshot at handover time, not hand-typed numbers.
      snapshot: {
        openCases: openCases.length,
        breachedCases: openCases.filter((c) =>
          slaFields(c.priority || 'MEDIUM', c.createdAt, c.status).slaStatus === 'BREACHED').length,
        openAlerts: openAlerts.length,
        criticalOpenAlerts: openAlerts.filter((a) => Number(a.level) >= 12).length,
        unassignedAlerts: openAlerts.filter((a) => !a.assignee).length,
        openCaseIds: openCases.slice(0, 25).map((c) => c.id),
      },
    };
    await store.mutate((s) => { s.handoverNotes.unshift(note); s.handoverNotes = s.handoverNotes.slice(0, 500); });
    ctx.audit(req, 'soc.handover.create', note.id);
    res.status(201).json(note);
  }));
  app.post('/api/soc/handover/:id/ack', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    let note: any = null;
    await store.mutate((s) => {
      note = s.handoverNotes.find((n) => n.id === req.params.id && canAccessInstance(req, n.instanceId));
      if (note && !note.acknowledgedBy.some((a: any) => a.by === req.auth?.email))
        note.acknowledgedBy.push({ by: req.auth?.email || '', at: nowIso() });
    });
    if (!note) { res.status(404).json({ error: 'Handover note not found.' }); return; }
    res.json(note);
  }));

  // --- Case templates ------------------------------------------------------
  app.get('/api/soc/case-templates', asyncRoute(async (req: any, res) => {
    const state = await store.load();
    res.json([...BUILTIN_TEMPLATES, ...scopedTo(req, state.caseTemplates)]);
  }));
  app.post('/api/soc/case-templates', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const name = cleanStr(req.body?.name, 200);
    if (!name) { res.status(400).json({ error: 'name is required.' }); return; }
    const instanceId = targetInstance(ctx, req, req.body?.instanceId);
    if (!instanceId) { res.status(403).json({ error: 'Forbidden: unknown client instance, or no access to it.' }); return; }
    const priority = cleanStr(req.body?.priority, 20).toUpperCase();
    const template = {
      id: uid('tpl'), builtin: false, instanceId, name,
      priority: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(priority) ? priority : 'MEDIUM',
      titleTemplate: cleanStr(req.body?.titleTemplate, 300) || name,
      description: cleanStr(req.body?.description, 5000),
      checklist: cleanList(req.body?.checklist, 50, 300),
      defaultOwner: cleanStr(req.body?.defaultOwner, 200),
      createdBy: req.auth?.email || '', createdAt: nowIso(),
    };
    await store.mutate((s) => { s.caseTemplates.unshift(template); });
    res.status(201).json(template);
  }));
  app.delete('/api/soc/case-templates/:id', asyncRoute(async (req: any, res) => {
    // Admin-only via RBAC middleware (all deletes).
    let removed = false;
    await store.mutate((s) => {
      const before = s.caseTemplates.length;
      s.caseTemplates = s.caseTemplates.filter((t) =>
        !(t.id === req.params.id && canAccessInstance(req, t.instanceId)));
      removed = s.caseTemplates.length !== before;
    });
    if (!removed) { res.status(404).json({ error: 'Template not found (built-in templates cannot be deleted).' }); return; }
    res.json({ success: true });
  }));
  app.post('/api/soc/case-templates/:id/instantiate', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const state = await store.load();
    const template = BUILTIN_TEMPLATES.find((t) => t.id === req.params.id) ||
      state.caseTemplates.find((t) => t.id === req.params.id && canAccessInstance(req, t.instanceId));
    if (!template) { res.status(404).json({ error: 'Template not found.' }); return; }
    const instanceId = targetInstance(ctx, req,
      req.body?.instanceId || (template as any).instanceId);
    if (!instanceId) { res.status(403).json({ error: 'Forbidden: unknown client instance, or no access to it.' }); return; }
    const vars = (req.body?.variables && typeof req.body.variables === 'object')
      ? req.body.variables : {};
    const fill = (text: string) => text.replace(/\{\{(\w+)\}\}/g,
      (_m, key) => cleanStr(vars[key], 200) || `{{${key}}}`);
    const createdAt = nowIso();
    const newCase: any = {
      id: `CASE-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      title: fill(template.titleTemplate), priority: template.priority, status: 'OPEN',
      owner: cleanStr(req.body?.owner, 200) || (template as any).defaultOwner || req.auth?.email || '',
      description: fill(template.description || ''), createdAt, instanceId,
      alertIds: Array.isArray(req.body?.alertIds)
        ? req.body.alertIds.filter((id: string) => ctx.getAlerts().some((a) =>
            a.id === id && recInstance(a) === instanceId))
        : [],
      templateId: template.id,
      checklist: (template.checklist || []).map((item: string) => ({ item, done: false, doneBy: '', doneAt: null })),
      notes: [], auditTrail: [{ timestamp: createdAt, actor: req.auth?.email || '',
        action: 'created from template', detail: template.name }],
    };
    Object.assign(newCase, slaFields(newCase.priority, createdAt, newCase.status));
    ctx.getCases().unshift(newCase);
    await ctx.saveState();
    ctx.audit(req, 'soc.case.from-template', `${template.id} -> ${newCase.id}`);
    res.status(201).json(newCase);
  }));
  app.post('/api/soc/cases/:id/checklist/:index', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const found = ctx.getCases().find((c) => c.id === req.params.id && canAccessInstance(req, recInstance(c)));
    if (!found || !Array.isArray(found.checklist)) {
      res.status(404).json({ error: 'Case with a checklist not found.' }); return;
    }
    const idx = Number(req.params.index);
    if (!Number.isInteger(idx) || idx < 0 || idx >= found.checklist.length) {
      res.status(400).json({ error: 'Checklist index out of range.' }); return;
    }
    found.checklist[idx].done = req.body?.done !== false;
    found.checklist[idx].doneBy = found.checklist[idx].done ? (req.auth?.email || '') : '';
    found.checklist[idx].doneAt = found.checklist[idx].done ? nowIso() : null;
    (found.auditTrail ||= []).push({ timestamp: nowIso(), actor: req.auth?.email || '',
      action: 'checklist', detail: `${found.checklist[idx].done ? 'done' : 'reopened'}: ${found.checklist[idx].item}` });
    await ctx.saveState();
    res.json(found);
  }));

  // --- Evidence attachments (upload / store / hash) ------------------------
  const MAX_EVIDENCE_BYTES = 1_000_000;
  const publicEvidence = (e: any) => { const { contentBase64, ...rest } = e; return rest; };
  app.post('/api/soc/cases/:id/evidence', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const found = ctx.getCases().find((c) => c.id === req.params.id && canAccessInstance(req, recInstance(c)));
    if (!found) { res.status(404).json({ error: 'Case not found.' }); return; }
    const filename = safeDownloadFilename(cleanStr(req.body?.filename, 300), '');
    const contentBase64 = String(req.body?.contentBase64 || '');
    if (!filename || !contentBase64) {
      res.status(400).json({ error: 'filename and contentBase64 are required.' }); return;
    }
    // Phase 40: refuse oversize from the ENCODED length, before decoding
    // allocates the full buffer.
    const bytes = decodeBase64Capped(contentBase64, MAX_EVIDENCE_BYTES);
    if (!bytes) {
      res.status(413).json({ error: `Evidence exceeds the ${MAX_EVIDENCE_BYTES}-byte per-file limit (stored in the database).` });
      return;
    }
    if (!bytes.length) { res.status(400).json({ error: 'Evidence content is empty.' }); return; }
    // Reject non-canonical base64 that Buffer would silently mangle.
    if (bytes.toString('base64').replace(/=+$/, '') !== contentBase64.replace(/\s/g, '').replace(/=+$/, '')) {
      res.status(400).json({ error: 'contentBase64 is not valid base64.' }); return;
    }
    const evidence = {
      id: uid('evd'), caseId: found.id, instanceId: recInstance(found), filename,
      contentType: safeContentType(req.body?.contentType),
      description: cleanStr(req.body?.description, 1000),
      sizeBytes: bytes.length, sha256: sha256Hex(bytes),
      uploadedBy: req.auth?.email || '', uploadedAt: nowIso(),
      contentBase64: bytes.toString('base64'),
    };
    await store.mutate((s) => { s.evidence.unshift(evidence); });
    (found.auditTrail ||= []).push({ timestamp: nowIso(), actor: req.auth?.email || '',
      action: 'evidence attached', detail: `${filename} sha256=${evidence.sha256}` });
    await ctx.saveState();
    ctx.audit(req, 'soc.evidence.upload', `${found.id} ${filename} ${evidence.sha256}`);
    res.status(201).json(publicEvidence(evidence));
  }));
  app.get('/api/soc/cases/:id/evidence', asyncRoute(async (req: any, res) => {
    const state = await store.load();
    res.json(state.evidence
      .filter((e) => e.caseId === req.params.id && canAccessInstance(req, e.instanceId))
      .map(publicEvidence));
  }));
  app.get('/api/soc/evidence/:id/download', asyncRoute(async (req: any, res) => {
    const state = await store.load();
    const evidence = state.evidence.find((e) =>
      e.id === req.params.id && canAccessInstance(req, e.instanceId));
    if (!evidence) { res.status(404).json({ error: 'Evidence not found.' }); return; }
    const bytes = decodeBase64Capped(String(evidence.contentBase64 || ''),
      Math.max(1, Number(evidence.sizeBytes) || MAX_EVIDENCE_BYTES));
    if (!bytes) {
      res.status(500).json({ error: 'Stored evidence exceeds its recorded size; download refused.' });
      return;
    }
    if (sha256Hex(bytes) !== evidence.sha256) {
      res.status(500).json({ error: 'Stored evidence failed its SHA-256 integrity check; download refused.' });
      return;
    }
    // Re-sanitise at download: legacy records may carry CRLF/quote in
    // filename or a header-breaking contentType (phase 37).
    res.setHeader('Content-Type', safeContentType(evidence.contentType));
    res.setHeader('Content-Disposition',
      `attachment; filename="${safeDownloadFilename(evidence.filename, 'evidence')}"`);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Evidence-Sha256', evidence.sha256);
    res.send(bytes);
  }));
  app.delete('/api/soc/evidence/:id', asyncRoute(async (req: any, res) => {
    let removed: any = null;
    await store.mutate((s) => {
      removed = s.evidence.find((e) => e.id === req.params.id && canAccessInstance(req, e.instanceId));
      if (removed) s.evidence = s.evidence.filter((e) => e.id !== removed.id);
    });
    if (!removed) { res.status(404).json({ error: 'Evidence not found.' }); return; }
    ctx.audit(req, 'soc.evidence.delete', `${removed.caseId} ${removed.filename} ${removed.sha256}`);
    res.json({ success: true });
  }));

  // --- SLA policy + escalation automation ----------------------------------
  app.get('/api/soc/sla-policy', asyncRoute(async (req: any, res) => {
    const state = await store.load();
    const instanceId = req.instanceId && req.instanceId !== 'all' ? req.instanceId
      : (req.allowedInstances?.[0] || req.auth?.instanceIds?.[0] || 'default');
    res.json({ instanceId, policy: slaPolicyFor(state, instanceId),
      escalations: scopedTo(req, state.slaEscalations).slice(0, 50) });
  }));
  app.put('/api/soc/sla-policy', asyncRoute(async (req: any, res) => {
    if (!isAdmin(req)) {
      res.status(403).json({ error: 'Forbidden: administrator role required to change the SLA escalation policy.' });
      return;
    }
    const instanceId = targetInstance(ctx, req, req.body?.instanceId);
    if (!instanceId) { res.status(400).json({ error: 'Unknown client instance.' }); return; }
    const policy = {
      enabled: req.body?.enabled !== false,
      atRiskMinutes: Math.min(10080, Math.max(0, Number(req.body?.atRiskMinutes ?? 60) || 0)),
      escalateTo: cleanStr(req.body?.escalateTo, 200),
      bumpPriorityOnBreach: req.body?.bumpPriorityOnBreach !== false,
      dispatch: req.body?.dispatch !== false,
    };
    await store.mutate((s) => { s.slaPolicies[instanceId] = policy; });
    ctx.audit(req, 'soc.sla-policy.update', instanceId);
    res.json({ instanceId, policy });
  }));
  app.post('/api/soc/sla/run', asyncRoute(async (req: any, res) => {
    if (!requireOperator(req, res)) return;
    const result = await runSlaEscalations(ctx, req.auth?.email || 'operator', scopeIds(req));
    ctx.audit(req, 'soc.sla.run', `checked=${result.checked} escalated=${result.escalated.length}`);
    res.json({ success: true, ...result });
  }));

  // --- Analyst workload / queue metrics (real stored data) -----------------
  app.get('/api/soc/workload', asyncRoute(async (req: any, res) => {
    const alerts = scopedTo(req, ctx.getAlerts());
    const cases = scopedTo(req, ctx.getCases());
    const byAnalyst = new Map<string, any>();
    const row = (name: string) => {
      const key = name || 'Unassigned';
      if (!byAnalyst.has(key)) byAnalyst.set(key, {
        analyst: key, openAlerts: 0, criticalOpenAlerts: 0, acknowledgedAlerts: 0,
        closedAlerts: 0, openCases: 0, breachedCases: 0, atRiskCases: 0,
        closedCases: 0, ackMinutesTotal: 0, ackCount: 0,
      });
      return byAnalyst.get(key);
    };
    let oldestOpen: any = null;
    for (const a of alerts) {
      const r = row(a.assignee || a.acknowledgedBy || '');
      if (isClosed(a.status)) r.closedAlerts += 1;
      else if (/acknowledged/i.test(a.status || '')) r.acknowledgedAlerts += 1;
      else {
        r.openAlerts += 1;
        if (Number(a.level) >= 12) r.criticalOpenAlerts += 1;
        const created = Date.parse(a.createdAt || String(a.timestamp || '').replace(' ', 'T'));
        if (created && (!oldestOpen || created < oldestOpen.createdMs))
          oldestOpen = { kind: 'alert', id: a.id, createdMs: created };
      }
      const created = Date.parse(a.createdAt || String(a.timestamp || '').replace(' ', 'T'));
      const acked = Date.parse(a.acknowledgedAt || '');
      if (created && acked && acked >= created) {
        r.ackMinutesTotal += (acked - created) / 60000; r.ackCount += 1;
      }
    }
    for (const c of cases) {
      const r = row(c.owner || '');
      if (isClosed(c.status)) { r.closedCases += 1; continue; }
      r.openCases += 1;
      const sla = slaFields(c.priority || 'MEDIUM', c.createdAt, c.status);
      if (sla.slaStatus === 'BREACHED') r.breachedCases += 1;
      else if (sla.slaStatus === 'AT RISK') r.atRiskCases += 1;
      const created = Date.parse(c.createdAt || '');
      if (created && (!oldestOpen || created < oldestOpen.createdMs))
        oldestOpen = { kind: 'case', id: c.id, createdMs: created };
    }
    const analysts = [...byAnalyst.values()].map(({ ackMinutesTotal, ackCount, ...r }) => ({
      ...r,
      avgAckMinutes: ackCount ? Math.round((ackMinutesTotal / ackCount) * 10) / 10 : null,
      ackSamples: ackCount,
      load: r.openAlerts + r.openCases,
    })).sort((a, b) => b.load - a.load);
    res.json({
      generatedAt: nowIso(), analysts,
      queue: {
        openAlerts: analysts.reduce((n, a) => n + a.openAlerts, 0),
        openCases: analysts.reduce((n, a) => n + a.openCases, 0),
        breachedCases: analysts.reduce((n, a) => n + a.breachedCases, 0),
        unassigned: analysts.find((a) => a.analyst === 'Unassigned')?.load || 0,
        oldestOpen: oldestOpen ? {
          kind: oldestOpen.kind, id: oldestOpen.id,
          ageMinutes: Math.round((Date.now() - oldestOpen.createdMs) / 60000),
        } : null,
      },
      note: 'Computed from stored alerts/cases in your instance scope; acknowledgement averages cover alerts with recorded ack timestamps only.',
    });
  }));

  // --- MITRE ATT&CK coverage from the actual rule library ------------------
  app.get('/api/soc/mitre-coverage', asyncRoute(async (req: any, res) => {
    const ids = scopeIds(req);
    const installedDetections = scopedTo(req, ctx.getDetectionRules());
    const installedRules = scopedTo(req, ctx.getRules());
    const alerts = scopedTo(req, ctx.getAlerts());
    const installedLibraryIds = new Set(
      installedDetections.map((r: any) => r.libraryId).filter(Boolean));
    type Tech = {
      technique: string; tactic: string; libraryRules: string[];
      installedRules: string[]; observedAlerts: number; status: string;
    };
    const techniques = new Map<string, Tech>();
    const ensure = (technique: string, tactic: string): Tech => {
      const key = technique.toUpperCase();
      if (!techniques.has(key)) techniques.set(key, {
        technique: key, tactic: tactic || '', libraryRules: [],
        installedRules: [], observedAlerts: 0, status: 'gap',
      });
      const t = techniques.get(key)!;
      if (!t.tactic && tactic) t.tactic = tactic;
      return t;
    };
    for (const rule of LIBRARY_RULES) {
      const t = ensure(rule.mitre.technique, rule.mitre.tactic);
      t.libraryRules.push(rule.name);
      if (installedLibraryIds.has(rule.libraryId)) t.installedRules.push(rule.name);
    }
    for (const rule of installedDetections) {
      const technique = rule.mitre?.technique || rule.technique;
      if (!technique) continue;
      const t = ensure(String(technique), rule.mitre?.tactic || rule.tactic || '');
      if (!rule.libraryId && !t.installedRules.includes(rule.name || rule.id))
        t.installedRules.push(rule.name || rule.id);
    }
    for (const rule of installedRules) {
      const technique = rule.mitre?.technique || rule.technique;
      if (!technique) continue;
      const t = ensure(String(technique), rule.mitre?.tactic || rule.tactic || '');
      const name = rule.description || rule.name || rule.id;
      if (!t.installedRules.includes(name)) t.installedRules.push(name);
    }
    for (const alert of alerts) {
      if (!alert.technique) continue;
      ensure(String(alert.technique), alert.tactic || '').observedAlerts += 1;
    }
    for (const t of techniques.values()) {
      t.status = t.installedRules.length ? 'covered'
        : t.libraryRules.length ? 'library-available-not-installed'
        : t.observedAlerts ? 'observed-no-rule' : 'gap';
    }
    const tactics = MITRE_TACTICS.map((tactic) => {
      const techs = [...techniques.values()].filter((t) => t.tactic === tactic)
        .sort((a, b) => a.technique.localeCompare(b.technique));
      const covered = techs.filter((t) => t.status === 'covered').length;
      return {
        tactic, techniques: techs, covered,
        libraryAvailable: techs.filter((t) => t.status === 'library-available-not-installed').length,
        observedNoRule: techs.filter((t) => t.status === 'observed-no-rule').length,
        status: covered ? 'covered' : techs.length ? 'partial' : 'gap',
      };
    });
    const otherTechniques = [...techniques.values()]
      .filter((t) => !MITRE_TACTICS.includes(t.tactic));
    res.json({
      generatedAt: nowIso(), scopeInstanceIds: ids,
      library: {
        rules: LIBRARY_RULES.length,
        installedInScope: LIBRARY_RULES.filter((r) => installedLibraryIds.has(r.libraryId)).length,
        techniques: new Set(LIBRARY_RULES.map((r) => r.mitre.technique)).size,
      },
      summary: {
        tacticsCovered: tactics.filter((t) => t.status === 'covered').length,
        tacticsPartial: tactics.filter((t) => t.status === 'partial').length,
        tacticsGap: tactics.filter((t) => t.status === 'gap').map((t) => t.tactic),
        techniquesCovered: [...techniques.values()].filter((t) => t.status === 'covered').length,
        techniquesReferenced: techniques.size,
      },
      tactics, otherTechniques,
      note: 'Coverage is generated from the built-in rule library, rules installed in your instance scope, ' +
        'and techniques observed on stored alerts. It is not a percentage of the full ATT&CK matrix: ' +
        'techniques no rule references are not enumerated, and tactics with no library/installed rule are shown as gaps.',
    });
  }));
}

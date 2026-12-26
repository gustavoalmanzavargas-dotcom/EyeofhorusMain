// Behavioral prevention depth (NGAV, Phase 4A + Phase 6A agent depth).
//
// Phase 6A adds agent-side real-time file monitoring (inotify via
// fs.watch on Linux; ReadDirectoryChangesW/FSEvents code paths on
// Windows/macOS, untested), deep string/YARA scanning, browser
// credential-store access detection, script-log ingestion (shell
// history/audit tail; PowerShell ScriptBlock 4104 on Windows,
// untested), removable-media mount events, process-memory anomalies,
// PID-reuse-safe verified kill-tree, and a mutual self-protection
// watchdog. All of it is userland: no kernel driver/minifilter/ESF,
// no AMSI provider; short-lived processes between polls and files
// created+deleted between notification and inspection can be missed,
// and root/admin can kill agent + watchdog.
//
// The endpoint agent polls the process table (Linux /proc, Windows CIM,
// macOS ps), tracks parent-child lineage, and evaluates transparent
// heuristics: shell spawned by a non-shell, download-pipe-to-shell
// chains, credential-access attempts (shadow / LSASS-equivalents), and
// mass file-rename / high-entropy bursts in watched directories
// (building on the ransomware canaries). Exploit-mitigation posture
// (ASLR/NX/RELRO/PIE/stack-canary on Linux; Get-Mitigation on Windows;
// SIP/Gatekeeper on macOS) is reported by the agent and also surfaced
// through SCA checks.
//
// Prevention actions (kill process tree, quarantine executable) are
// policy-gated per instance: the default policy is monitor + dry-run,
// so nothing is killed or quarantined until an operator explicitly
// switches the policy to prevent mode and enables the action. Every
// detection and every action (including dry-run "would have" actions)
// is stored here, audit-logged, and pushed through the normal SOC
// pipeline (createAlertFromEvent -> neural severity triage: severity
// 1-6 AI-handled, 7+ escalates to Gustavo + auto-case).
//
// Honest limits: this is userland polling, not a kernel driver /
// minifilter / ESF client. Short-lived processes between polls can be
// missed, a local admin/root can tamper with the agent, and Windows /
// macOS paths are implemented + syntax-validated but untested on real
// machines (unsigned), exactly like the rest of the agent.
import crypto from 'crypto';
import { KvStore, uid, nowIso, cleanStr, cleanStrArray } from './suitesStore';
import { queueCommand, waitForCommand, isAgentOnline, type AgentChannelContext } from './agentChannel';
import { sanitizeValue } from './security';

export interface PreventionContext extends AgentChannelContext {
  audit: (req: any, action: string, detail: string) => void;
  /** Normal SOC pipeline entry (server.ts createAlertFromEvent):
   *  dedupe, auto-case at level>=12, neural severity routing 1-6/7+,
   *  dispatch/escalation, SOAR triggers. */
  createAlert: (event: any, ruleInfo: any) => any;
}

export interface PreventionPolicy {
  enabled: boolean;
  /** 'monitor' = detect + alert only. 'prevent' = actions may run. */
  mode: 'monitor' | 'prevent';
  /** When true, actions are recorded as would-have-done, never executed. */
  dryRun: boolean;
  killTree: boolean;
  quarantineExe: boolean;
  /** Minimum severity (1-10) before a prevention action may run. */
  minSeverityToAct: number;
  pollSec: number;
  rules: {
    shellSpawn: boolean;
    downloadPipeShell: boolean;
    credentialAccess: boolean;
    massRenameEntropy: boolean;
    realtimeFile: boolean;
    deepScan: boolean;
    browserCredential: boolean;
    scriptLogging: boolean;
    removableMedia: boolean;
  };
  /** Extra directories for the real-time file monitor (agent defaults
   *  to temp drop zones + canary/watch dirs when empty). */
  realtimeDirs: string[];
  /** Explicit script-log files to tail (agent defaults to shell
   *  history/audit logs; PowerShell 4104 on Windows). */
  scriptLogPaths: string[];
  /** Process names / exe paths that never trigger or get acted on. */
  allowlist: string[];
  /** Extra directories watched for mass-rename/entropy (agent also
   *  watches its canary dirs). */
  watchDirs: string[];
  massThreshold: number;
  updatedAt: string | null;
  updatedBy: string;
}

export const DEFAULT_POLICY: PreventionPolicy = {
  enabled: true,
  mode: 'monitor',
  dryRun: true,
  killTree: false,
  quarantineExe: false,
  minSeverityToAct: 7,
  pollSec: 5,
  rules: {
    shellSpawn: true,
    downloadPipeShell: true,
    credentialAccess: true,
    massRenameEntropy: true,
    realtimeFile: true,
    deepScan: true,
    browserCredential: true,
    scriptLogging: true,
    removableMedia: true,
  },
  allowlist: [],
  watchDirs: [],
  realtimeDirs: [],
  scriptLogPaths: [],
  massThreshold: 20,
  updatedAt: null,
  updatedBy: '',
};

interface PreventionState {
  policies: Record<string, PreventionPolicy>; // by instanceId
  events: any[];        // behavioral detections + action audit (capped)
  posture: Record<string, any>; // latest exploit-mitigation posture by agentId
}

const store = new KvStore<PreventionState>('prevention_v1', () => ({
  policies: {}, events: [], posture: {},
}));

let ctxRef: PreventionContext | null = null;
export function setPreventionContext(ctx: PreventionContext) { ctxRef = ctx; }
function ctx(): PreventionContext {
  if (!ctxRef) throw new Error('prevention context not initialized');
  return ctxRef;
}

const recInstance = (r: any): string => String(r?.instanceId || 'default');
function inScope(req: any, r: any): boolean {
  const c: any = ctx();
  if (c.inScope) return c.inScope(req, r);
  if (req?.instanceId === 'all') return true;
  return recInstance(r) === (req?.instanceId || 'default');
}
function reqInstance(req: any): string {
  if (req?.instanceId && req.instanceId !== 'all') return req.instanceId;
  const allowed: string[] = req?.allowedInstances?.length ? req.allowedInstances
    : (req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
  const want = typeof req?.body?.instanceId === 'string' ? req.body.instanceId : '';
  return want && (req?.auth?.masterAdmin === true || allowed.includes(want)) ? want : allowed[0];
}
function findAgentScoped(req: any, id: string): any | undefined {
  const agent = ctx().getAgents().find((a) => a.id === id || a.name === id);
  return agent && inScope(req, agent) ? agent : undefined;
}
function requireOperator(req: any, res: any): boolean {
  if (req.auth?.agent && !req.auth?.uid) {
    res.status(403).json({ error: 'Operator session required for this action' });
    return false;
  }
  return true;
}

export function normalizePolicy(raw: any, prev?: PreventionPolicy): PreventionPolicy {
  const base = { ...DEFAULT_POLICY, ...(prev || {}), rules: { ...DEFAULT_POLICY.rules, ...(prev?.rules || {}) } };
  if (!raw || typeof raw !== 'object') return base;
  const bool = (v: any, d: boolean) => (typeof v === 'boolean' ? v : d);
  const num = (v: any, d: number, lo: number, hi: number) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : d;
  };
  return {
    enabled: bool(raw.enabled, base.enabled),
    mode: raw.mode === 'prevent' ? 'prevent' : raw.mode === 'monitor' ? 'monitor' : base.mode,
    dryRun: bool(raw.dryRun, base.dryRun),
    killTree: bool(raw.killTree, base.killTree),
    quarantineExe: bool(raw.quarantineExe, base.quarantineExe),
    minSeverityToAct: num(raw.minSeverityToAct, base.minSeverityToAct, 1, 10),
    pollSec: num(raw.pollSec, base.pollSec, 2, 300),
    rules: {
      shellSpawn: bool(raw.rules?.shellSpawn, base.rules.shellSpawn),
      downloadPipeShell: bool(raw.rules?.downloadPipeShell, base.rules.downloadPipeShell),
      credentialAccess: bool(raw.rules?.credentialAccess, base.rules.credentialAccess),
      massRenameEntropy: bool(raw.rules?.massRenameEntropy, base.rules.massRenameEntropy),
      realtimeFile: bool(raw.rules?.realtimeFile, base.rules.realtimeFile),
      deepScan: bool(raw.rules?.deepScan, base.rules.deepScan),
      browserCredential: bool(raw.rules?.browserCredential, base.rules.browserCredential),
      scriptLogging: bool(raw.rules?.scriptLogging, base.rules.scriptLogging),
      removableMedia: bool(raw.rules?.removableMedia, base.rules.removableMedia),
    },
    allowlist: raw.allowlist !== undefined ? cleanStrArray(raw.allowlist, 200, 300) : base.allowlist,
    watchDirs: raw.watchDirs !== undefined ? cleanStrArray(raw.watchDirs, 50, 500) : base.watchDirs,
    realtimeDirs: raw.realtimeDirs !== undefined ? cleanStrArray(raw.realtimeDirs, 20, 500) : base.realtimeDirs,
    scriptLogPaths: raw.scriptLogPaths !== undefined ? cleanStrArray(raw.scriptLogPaths, 20, 500) : base.scriptLogPaths,
    massThreshold: num(raw.massThreshold, base.massThreshold, 3, 1000),
    updatedAt: base.updatedAt,
    updatedBy: base.updatedBy,
  };
}

export async function policyFor(instanceId: string): Promise<PreventionPolicy> {
  const s = await store.load();
  return normalizePolicy(s.policies[instanceId] || null);
}

/** Severity 1-10 -> SOC alert level. 7+ must reach level>=12 so the
 *  pipeline auto-opens a case and neural triage escalates it. */
export function severityToSocLevel(sev: number): number {
  if (sev >= 9) return 15;
  if (sev >= 7) return 12;
  if (sev >= 5) return 9;
  if (sev >= 3) return 6;
  return 3;
}

const RULE_META: Record<string, { ruleId: string; rule: string; technique: string; tactic: string }> = {
  'shell-spawned-by-nonshell': { ruleId: '90510', rule: 'Behavioral: shell spawned by non-shell', technique: 'T1059 Command and Scripting Interpreter', tactic: 'Execution' },
  'download-pipe-shell': { ruleId: '90520', rule: 'Behavioral: download piped to shell', technique: 'T1105 Ingress Tool Transfer', tactic: 'Command and Control' },
  'credential-access': { ruleId: '90530', rule: 'Behavioral: credential access attempt', technique: 'T1003 OS Credential Dumping', tactic: 'Credential Access' },
  'mass-rename-entropy': { ruleId: '90540', rule: 'Behavioral: mass rename / high-entropy file burst', technique: 'T1486 Data Encrypted for Impact', tactic: 'Impact' },
  'prevention-action': { ruleId: '90550', rule: 'Behavioral prevention action', technique: 'T1059 Command and Scripting Interpreter', tactic: 'Execution' },
  'browser-credential-access': { ruleId: '90560', rule: 'NGAV: browser credential-store access', technique: 'T1555.003 Credentials from Web Browsers', tactic: 'Credential Access' },
  'process-memory-anomaly': { ruleId: '90570', rule: 'NGAV: process-memory anomaly (deleted exe / memfd / RWX)', technique: 'T1055 Process Injection', tactic: 'Defense Evasion' },
  'realtime-file': { ruleId: '90580', rule: 'NGAV: real-time file monitor suspicious file', technique: 'T1105 Ingress Tool Transfer', tactic: 'Command and Control' },
  'deep-scan': { ruleId: '90590', rule: 'NGAV: deep string/YARA scan indicators', technique: 'T1204 User Execution', tactic: 'Execution' },
  'script-log': { ruleId: '90600', rule: 'NGAV: script-log suspicious command', technique: 'T1059 Command and Scripting Interpreter', tactic: 'Execution' },
  'removable-media': { ruleId: '90610', rule: 'NGAV: removable-media mount', technique: 'T1091 Replication Through Removable Media', tactic: 'Lateral Movement' },
};

function fingerprint(agentId: string, e: any): string {
  return crypto.createHash('sha256').update([
    agentId, e.kind, e.process?.name || '', e.parent?.name || '',
    String(e.process?.cmdline || '').slice(0, 200), e.detail || '',
  ].join('|')).digest('hex').slice(0, 32);
}

/** Record agent-reported behavioral events: dedupe (10 min), store,
 *  route through the SOC pipeline with severity 1-6 AI / 7+ escalate. */
export async function ingestPreventionEvents(agent: any, rawEvents: any[], posture?: any) {
  const events = (Array.isArray(rawEvents) ? rawEvents : []).slice(0, 100);
  const recorded: any[] = [];
  let deduped = 0;
  const s = await store.load();
  for (const raw of events) {
    if (!raw || typeof raw !== 'object') continue;
    const kind = cleanStr(raw.kind, 60);
    if (!RULE_META[kind]) continue;
    const severity = Math.min(10, Math.max(1, Math.round(Number(raw.severity) || 3)));
    const ev: any = {
      id: uid('prev'),
      instanceId: recInstance(agent),
      agentId: agent.id, agentName: agent.name,
      kind, severity,
      disposition: severity >= 7 ? 'escalated-to-gustavo' : 'ai-handled',
      detail: cleanStr(raw.detail, 1000),
      process: raw.process ? sanitizeValue(raw.process, 0) : null,
      parent: raw.parent ? sanitizeValue(raw.parent, 0) : null,
      lineage: Array.isArray(raw.lineage) ? sanitizeValue(raw.lineage.slice(0, 12), 0) : [],
      files: cleanStrArray(raw.files, 50, 500),
      action: raw.action ? sanitizeValue(raw.action, 0) : null,
      deepScan: raw.deepScan ? sanitizeValue(raw.deepScan, 0) : null,
      at: cleanStr(raw.at, 40) || nowIso(),
      receivedAt: nowIso(),
    };
    ev.fingerprint = fingerprint(agent.id, ev);
    const recent = s.events.find((x) => x.fingerprint === ev.fingerprint &&
      Date.now() - Date.parse(x.receivedAt) < 10 * 60 * 1000);
    if (recent && !ev.action?.executed) { deduped++; continue; }
    recorded.push(ev);
  }
  if (recorded.length || posture) {
    await store.mutate((st) => {
      for (const ev of recorded) st.events.unshift(ev);
      st.events = st.events.slice(0, 1000);
      if (posture && typeof posture === 'object') {
        st.posture[agent.id] = {
          agentId: agent.id, agentName: agent.name, instanceId: recInstance(agent),
          reportedAt: nowIso(), posture: sanitizeValue(posture, 0),
        };
      }
    });
  }
  // SOC pipeline: one alert per recorded event (pipeline dedupes storms,
  // neural triage routes severity 1-6 to AI handling, 7+ escalates and
  // level>=12 auto-opens a case).
  for (const ev of recorded) {
    const meta = RULE_META[ev.kind];
    const lineage = (ev.lineage || []).map((p: any) => p.name).filter(Boolean).join(' -> ');
    const actionText = ev.action
      ? ` Prevention action: ${ev.action.type} ${ev.action.dryRun ? '(dry-run, not executed)' : ev.action.executed ? 'EXECUTED' : 'not executed'}${ev.action.detail ? ` — ${ev.action.detail}` : ''}.`
      : '';
    try {
      const out = ctx().createAlert({
        id: ev.id, instanceId: ev.instanceId, agentId: ev.agentId,
        agentName: ev.agentName, host: { name: ev.agentName },
        user: { name: ev.process?.user || '' },
        // Real reported process/file so security-exception conditions
        // (process/path) match prevention alerts as they do ingest.
        process: ev.process?.name ? { name: ev.process.name } : undefined,
        file: ev.files?.[0] ? { path: ev.files[0], hash: '' } : undefined,
        timestamp: ev.at || ev.receivedAt,
        message: `BEHAVIORAL PREVENTION [severity ${ev.severity}/10, ${ev.disposition}] on "${ev.agentName}": ${meta.rule}. ${ev.detail}` +
          `${lineage ? ` Lineage: ${lineage}.` : ''}${actionText}`,
        level: severityToSocLevel(ev.severity),
        ingestionSource: 'behavioral-prevention',
      }, { rule: meta.rule, ruleId: meta.ruleId, level: severityToSocLevel(ev.severity),
           technique: meta.technique, tactic: meta.tactic });
      ev.alertId = out?.alert?.id || null;
      ev.caseId = out?.alert?.caseId || null;
      ev.suppressedByExceptionId = out?.suppressed ? (out.exceptionId || null) : null;
    } catch (e: any) {
      ev.alertError = String(e?.message || e);
    }
  }
  if (recorded.length) { await store.save(); ctx().saveState(); }
  return { recorded, deduped };
}

/** Telemetry / command-result hooks (wired in server.ts). */
export function handlePreventionTelemetry(agent: any, body: any) {
  if (body?.kind === 'prevention') {
    ingestPreventionEvents(agent, body.events || [], body.posture)
      .catch((e) => console.warn('[prevention] telemetry ingest failed:', e?.message || e));
  }
}
export function handlePreventionCommandResult(agent: any, cmd: any) {
  if ((cmd.type === 'prevention_scan' || cmd.type === 'prevention_action' ||
       cmd.type === 'deep_scan' || cmd.type === 'script_log_scan' ||
       cmd.type === 'removable_scan') && cmd.result) {
    // The agent also POSTs events itself when enrolled; ingest here too
    // so console-triggered scans are never lost (fingerprint dedupe
    // keeps this to one record).
    ingestPreventionEvents(agent, cmd.result.events || [], cmd.result.posture)
      .catch((e) => console.warn('[prevention] command-result ingest failed:', e?.message || e));
  }
}

async function queueAndWait(agent: any, type: string, params: any, waitSec: any, createdBy = '') {
  const cmd = queueCommand(ctx(), agent, type, params, createdBy);
  const waitMs = Math.min(Math.max(Number(waitSec ?? 30), 0), 600) * 1000;
  if (waitMs > 0 && isAgentOnline(agent)) await waitForCommand(cmd.id, waitMs);
  return cmd;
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

export function registerPreventionRoutes(app: any, context: PreventionContext) {
  setPreventionContext(context);

  // Console: policy + events + posture.
  app.get('/api/prevention/policy', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const instanceId = reqInstance(req);
    res.json({ instanceId, policy: await policyFor(instanceId),
      defaults: DEFAULT_POLICY,
      note: 'Default is monitor + dry-run: detections alert, nothing is killed/quarantined until mode=prevent, dryRun=false and the action toggle are all set.' });
  });
  app.put('/api/prevention/policy', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const instanceId = reqInstance(req);
    const prev = await policyFor(instanceId);
    const next = normalizePolicy(req.body?.policy || req.body, prev);
    next.updatedAt = nowIso();
    next.updatedBy = req.auth?.email || '';
    await store.mutate((s) => { s.policies[instanceId] = next; });
    ctx().audit(req, 'prevention.policy.update',
      `${instanceId}: mode=${next.mode} dryRun=${next.dryRun} killTree=${next.killTree} quarantineExe=${next.quarantineExe} minSeverity=${next.minSeverityToAct} enabled=${next.enabled}`);
    // Push to online agents in the instance immediately; agents also
    // re-fetch on their policy interval, so offline agents converge.
    let pushed = 0;
    for (const agent of ctx().getAgents().filter((a) => recInstance(a) === instanceId && isAgentOnline(a))) {
      queueCommand(ctx(), agent, 'prevention_policy', { policy: next }, req.auth?.email || '');
      pushed++;
    }
    res.json({ success: true, instanceId, policy: next, pushedToOnlineAgents: pushed });
  });
  app.get('/api/prevention/events', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    const limit = Math.min(500, Math.max(1, Number(req.query.limit) || 200));
    res.json(s.events.filter((e) => inScope(req, e)).slice(0, limit));
  });
  app.get('/api/prevention/posture', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const s = await store.load();
    res.json(Object.values(s.posture).filter((p: any) => inScope(req, p)));
  });
  app.get('/api/prevention/status', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const instanceId = reqInstance(req);
    const s = await store.load();
    const events = s.events.filter((e) => inScope(req, e));
    res.json({
      instanceId, policy: await policyFor(instanceId),
      eventCount: events.length,
      escalated: events.filter((e) => e.severity >= 7).length,
      actionsExecuted: events.filter((e) => e.action?.executed).length,
      actionsDryRun: events.filter((e) => e.action?.dryRun).length,
      postureAgents: Object.values(s.posture).filter((p: any) => inScope(req, p)).length,
      byKind: events.reduce((acc: any, e: any) => { acc[e.kind] = (acc[e.kind] || 0) + 1; return acc; }, {}),
      limits: 'Userland only (Linux live-tested; Windows/macOS implemented, untested on real machines, unsigned): process polling + fs.watch real-time file notifications (inotify on Linux), deep string/YARA scanning, browser credential-store and script-log detection, removable-media polling, mutual watchdog. Not a kernel driver/minifilter/ESF client and no AMSI provider: short-lived processes between polls can be missed, file events can coalesce under burst load, and local admin/root can kill agent + watchdog.',
    });
  });

  // Console: run one behavior scan now (evaluates current processes,
  // including ones started before the agent), or a manual prevention
  // action against a pid (dry-run unless explicitly confirmed live).
  app.post('/api/prevention/scan', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(req, String(req.body?.agentId || ''));
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const policy = await policyFor(recInstance(agent));
    const cmd = await queueAndWait(agent, 'prevention_scan',
      { policy, includeExisting: req.body?.includeExisting !== false },
      req.body?.waitSec ?? 30, req.auth?.email || '');
    if (cmd.status === 'completed')
      await ingestPreventionEvents(agent, cmd.result?.events || [], cmd.result?.posture);
    ctx().audit(req, 'prevention.scan', `${agent.name}: ${cmd.status}, ${(cmd.result?.events || []).length} event(s)`);
    return cmdReply(res, cmd);
  });
  app.post('/api/prevention/action', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(req, String(req.body?.agentId || ''));
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const pid = Number(req.body?.pid);
    if (!Number.isInteger(pid) || pid <= 1)
      return res.status(400).json({ error: 'pid (integer > 1) is required' });
    const action = req.body?.action === 'quarantine' ? 'quarantine'
      : req.body?.action === 'kill-tree-quarantine' ? 'kill-tree-quarantine' : 'kill-tree';
    // Live execution requires BOTH dryRun:false in the request and a
    // policy that permits prevention; otherwise the agent dry-runs.
    const policy = await policyFor(recInstance(agent));
    const live = req.body?.dryRun === false && policy.mode === 'prevent' && !policy.dryRun;
    const cmd = await queueAndWait(agent, 'prevention_action',
      { pid, action, dryRun: !live, reason: cleanStr(req.body?.reason, 300) || 'console prevention action' },
      req.body?.waitSec ?? 30, req.auth?.email || '');
    if (cmd.status === 'completed')
      await ingestPreventionEvents(agent, cmd.result?.events || [], cmd.result?.posture);
    ctx().audit(req, 'prevention.action',
      `${agent.name} pid=${pid} action=${action} ${live ? 'LIVE' : 'dry-run'}: ${cmd.status}`);
    return cmdReply(res, cmd, { live, dryRun: !live });
  });

  // Console: NGAV depth commands (Phase 6A). Deep-scan one file,
  // scan script logs now, scan removable media now, or read the
  // real-time monitor + watchdog status from the agent.
  const ngavCommand = (type: string, buildParams: (req: any) => any, auditAction: string) =>
    async (req: any, res: any) => {
      if (!requireOperator(req, res)) return;
      const agent = findAgentScoped(req, String(req.body?.agentId || ''));
      if (!agent) return res.status(404).json({ error: 'Agent not found' });
      const params = buildParams(req);
      if (params === null) return res.status(400).json({ error: 'path (absolute file path on the agent) is required' });
      const cmd = await queueAndWait(agent, type, params,
        req.body?.waitSec ?? 60, req.auth?.email || '');
      if (cmd.status === 'completed')
        await ingestPreventionEvents(agent, cmd.result?.events || []);
      ctx().audit(req, auditAction, `${agent.name}: ${cmd.status}`);
      return cmdReply(res, cmd);
    };
  app.post('/api/prevention/deep-scan', ngavCommand('deep_scan', (req) => {
    const p = cleanStr(req.body?.path, 1000);
    return p ? { path: p } : null;
  }, 'prevention.deep-scan'));
  app.post('/api/prevention/script-log-scan', ngavCommand('script_log_scan',
    (req) => ({ includeExisting: !!req.body?.includeExisting }), 'prevention.script-log-scan'));
  app.post('/api/prevention/removable-scan', ngavCommand('removable_scan',
    (req) => ({ includeExisting: !!req.body?.includeExisting }), 'prevention.removable-scan'));
  app.post('/api/prevention/realtime-status', ngavCommand('realtime_status',
    () => ({}), 'prevention.realtime-status'));

  // Agent self-routes (per-agent key enforced by server.ts middleware).
  app.get('/api/agents/:id/prevention-policy', async (req: any, res: any) => {
    const agent = ctx().getAgents().find((a) => a.id === req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!req.auth?.agent || req.auth?.uid || req.auth?.agentId !== agent.id)
      return res.status(403).json({ error: 'Per-agent key for this agent required' });
    res.json({ policy: await policyFor(recInstance(agent)) });
  });
  app.post('/api/agents/:id/prevention-event', async (req: any, res: any) => {
    const agent = ctx().getAgents().find((a) => a.id === req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!req.auth?.agent || req.auth?.uid || req.auth?.agentId !== agent.id)
      return res.status(403).json({ error: 'Per-agent key for this agent required' });
    const events = Array.isArray(req.body?.events) ? req.body.events
      : req.body?.kind ? [req.body] : [];
    const out = await ingestPreventionEvents(agent, events, req.body?.posture);
    res.status(201).json({ success: true, recorded: out.recorded.length, deduped: out.deduped,
      events: out.recorded.map((e) => ({ id: e.id, kind: e.kind, severity: e.severity,
        disposition: e.disposition, alertId: e.alertId || null, caseId: e.caseId || null,
        suppressedByExceptionId: e.suppressedByExceptionId || null })) });
  });
}

// Agent daemon command channel + AV/tamper server side (Workstream 1).
//
// Extracted from server.ts so parallel workstreams touch server.ts only at
// small delegation hooks. Owns: enrollment/auto-promotion, heartbeat +
// offline sweeper, inventory/telemetry intake, the command queue
// (scan/quarantine/kill/isolate/live-query/update-signatures/uninstall/...),
// detection -> alert/incident creation, tamper events, console-issued
// one-time unlock tokens, console device removal, and the Deploy Agent
// installer scripts that install the real daemon in agent/.
import { normalizeIp } from './ipUtil';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { checkEnrollmentGate, getAutoIsolatePolicySync, verifyBindingTokenSync, trialExpiredSync } from './masterLicensing';
import { updateDirectiveFor } from './agentUpdates';
import { addFeedback } from './neural/engine';
import { EICAR_SHA256 } from './neural/features';
import { agentKeyMatches, sha256Hex, withLock, sanitizeValue } from './security';
import { agentTlsPin } from './tls';
import { installerPs1, installerCmd } from './agentInstaller';
import { issueAgentCert, revokeAgentCerts } from './ca';

export interface AgentChannelContext {
  getAgents: () => any[];
  setAgents: (agents: any[]) => void;
  getAlerts: () => any[];
  getCases: () => any[];
  getInventories: () => Record<string, any>;
  setInventories: (inv: Record<string, any>) => void;
  getIpLists: () => { blacklist: string[]; whitelist: string[] };
  getIpListsFor?: (instanceId: string) => { blacklist: string[]; whitelist: string[] };
  inScope?: (req: any, record: any) => boolean;
  getCdbLists: () => any[];
  getInstances?: () => any[];
  saveState: () => Promise<void> | void;
  scheduleSaveState?: () => void;
  sanitizeAgent: (agent: any) => any;
  generateSecret: (prefix: string, bytes?: number) => string;
  // Phase-2 hooks (server/scaDnsPacks.ts): agent-scheduled SCA results and
  // DNS events arrive via telemetry; command results for sca_scan/dns_*
  // are persisted through the same callbacks.
  onAgentTelemetry?: (agent: any, body: any) => void;
  onCommandResult?: (agent: any, cmd: any) => void;
  getScaIntervalHours?: () => number;
  // Phase-3: agent FIM events + persistence/foothold records live in
  // server.ts collections (persisted via snapshotState).
  getFimEvents?: () => any[];
  getFootholds?: () => any[];
  // Phase 8A: approved security exceptions apply to agent-channel alerts
  // exactly as to ingest alerts. server.ts supplies the matcher (counter
  // + audit recorded there); true = suppress this alert (do not store).
  exceptionSuppressesAlert?: (alert: any) => boolean;
}

const OFFLINE_AFTER_MS = Math.max(15, Number(process.env.AGENT_OFFLINE_AFTER_SEC || 90)) * 1000;
const SIGNATURE_STALE_MS = 48 * 3600 * 1000;
// Phase 58: agent-reported per-source signature rows are untrusted
// input to the console (a compromised/buggy agent must not poison the
// fleet view with inflated counts, invented states, or a "fresh"
// claim on an old database). Sanitize shape, cap counts, validate
// dates, and recompute staleness server-side from updatedAt for the
// required engines (ClamAV/YARA): an old DB is stale no matter what
// state the agent asserted.
export function sanitizeSignatureSources(raw: any): any[] {
  if (!Array.isArray(raw)) return [];
  const str = (v: any, max: number) =>
    typeof v === 'string' ? v.slice(0, max) : '';
  const num = (v: any) =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0
      ? Math.min(Math.floor(v), 100_000_000) : null;
  const date = (v: any) => {
    const t = typeof v === 'string' ? Date.parse(v) : NaN;
    return Number.isFinite(t) ? new Date(t).toISOString() : null;
  };
  return raw.slice(0, 12).map((src: any) => {
    const kind = str(src?.kind, 40) || 'unknown';
    const updatedAt = date(src?.updatedAt);
    let state = str(src?.state, 120) || 'unknown';
    if ((kind === 'clamav' || kind === 'yara') &&
        !/not-installed|missing|degraded/i.test(state) &&
        (!updatedAt || Date.now() - Date.parse(updatedAt) > SIGNATURE_STALE_MS))
      state = 'stale';
    return {
      name: str(src?.name, 160) || kind, kind,
      count: num(src?.count), unit: str(src?.unit, 40),
      files: num(src?.files), updatedAt, state,
    };
  });
}
export const COMMAND_TYPES = [
  'scan', 'quarantine_file', 'quarantine_restore', 'quarantine_delete', 'quarantine_list',
  'kill_process', 'isolate', 'release_isolation', 'block_ip', 'flush_dns',
  'live_query', 'collect_inventory', 'update_signatures', 'uninstall',
  'canary_deploy', 'canary_check', 'snapshot_create', 'rollback_restore', 'patch_package',
  'check_update', 'apply_update', 'rollback_update',
  'sca_scan', 'dns_block', 'dns_unblock', 'dns_status',
  'fim_baseline', 'fim_check', 'fim_status', 'persistence_scan',
  'foothold_quarantine', 'unblock_ip',
  'prevention_scan', 'prevention_action', 'prevention_policy',
  'deep_scan', 'script_log_scan', 'removable_scan', 'realtime_status',
  'artifact_collect', 'packet_capture',
] as const;

// Built-in live-query packs: a catalog of real queries the agent can run
// (not telemetry, not results). Every query uses supported tables only.
export const LIVE_QUERY_PACKS = [
  { id: 'pack-persistence-hunt', name: 'Persistence / Foothold Hunt',
    description: 'Autostart entries (systemd/cron/Run keys/tasks/launchd) with heuristic threat scores, highest first.',
    targetCategory: 'Incident Forensics', defaultIntervalSeconds: 3600,
    sqlQuery: 'SELECT mechanism, location, command, executable_path, threat_score, status FROM persistence ORDER BY threat_score DESC LIMIT 100' },
  { id: 'pack-listening-ports', name: 'Listening Ports',
    description: 'Every listening socket with its owning process, for exposed-service review.',
    targetCategory: 'Lateral Movement', defaultIntervalSeconds: 900,
    sqlQuery: 'SELECT protocol, state, local, process FROM listening_ports LIMIT 200' },
  { id: 'pack-outbound-connections', name: 'Established Outbound Connections',
    description: 'Established TCP connections with remote endpoints and owning pid (C2 hunting).',
    targetCategory: 'Lateral Movement', defaultIntervalSeconds: 900,
    sqlQuery: "SELECT protocol, local_address, local_port, remote_address, remote_port, state, pid FROM network_connections WHERE state = 'ESTAB' LIMIT 200" },
  { id: 'pack-suspicious-processes', name: 'Suspicious Interpreter Processes',
    description: 'Shells and LOLBins currently running (PowerShell, cmd, vssadmin, rundll32, bash, curl, wget).',
    targetCategory: 'Ransomware Triage', defaultIntervalSeconds: 600,
    sqlQuery: 'SELECT pid, name, path, cmdline, uid FROM processes WHERE name IN ("powershell.exe", "cmd.exe", "vssadmin.exe", "rundll32.exe", "bash", "curl", "wget") LIMIT 100' },
  { id: 'pack-fim-status', name: 'File Integrity Status',
    description: 'FIM baseline size, last check, and change count per agent.',
    targetCategory: 'Compliance & Baseline', defaultIntervalSeconds: 3600,
    sqlQuery: 'SELECT baseline_at, baseline_files, last_check_at, last_event_count, missing FROM fim_status' },
  { id: 'pack-scheduled-tasks', name: 'Scheduled Tasks / Cron',
    description: 'Scheduled tasks (Windows) or cron + launchd/systemd autostart entries (Linux/macOS).',
    targetCategory: 'Incident Forensics', defaultIntervalSeconds: 3600,
    sqlQuery: 'SELECT * FROM scheduled_tasks LIMIT 200' },
  { id: 'pack-quarantine', name: 'Quarantine Vault Contents',
    description: 'Files currently held in each agent quarantine vault, with hashes.',
    targetCategory: 'Ransomware Triage', defaultIntervalSeconds: 3600,
    sqlQuery: 'SELECT id, original_path, sha256, reason, quarantined_at FROM quarantine LIMIT 100' },
  { id: 'pack-system-baseline', name: 'System Baseline',
    description: 'Hostname, OS, agent version, uptime and memory per endpoint.',
    targetCategory: 'Compliance & Baseline', defaultIntervalSeconds: 86400,
    sqlQuery: 'SELECT hostname, os, arch, agent_version, uptime_sec, ip, cpu_cores, total_mem_gb FROM system_info' },
];

let commands: any[] = [];
let unlockTokens: any[] = [];
// Phase 55 delete-means-deleted: persisted tombstones. Deleting an
// agent removes the record from agents[] immediately (every list,
// count, register, search, dashboard and licensing view derives from
// agents[], so it disappears everywhere at once) and records a
// tombstone so the still-running daemon cannot resurrect itself:
// agent-self routes answer 410 Gone {removed:true} (the daemon
// self-uninstalls on 410), and enrollment with the old per-agent key
// or the same machineId via a binding/global credential is refused
// 410 until an admin creates a FRESH pre-registration for that host
// (intentional re-deploy works, silent resurrection does not).
export interface AgentTombstone {
  agentId: string; instanceId: string; keyHash: string;
  certSerial: string; machineIdHash: string; hostname: string;
  deletedAt: string; deletedBy: string; mode: string;
}
let tombstones: AgentTombstone[] = [];
export const TOMBSTONE_CAP = 10000;
export const TOMBSTONE_MAX_AGE_MS = 180 * 24 * 3600 * 1000;
function pruneTombstones() {
  const cutoff = Date.now() - TOMBSTONE_MAX_AGE_MS;
  tombstones = tombstones
    .filter((t) => Date.parse(t.deletedAt) > cutoff)
    .slice(-TOMBSTONE_CAP);
}
export function recordTombstone(agent: any, deletedBy: string, mode: string) {
  pruneTombstones();
  tombstones = tombstones.filter((t) => t.agentId !== agent.id);
  tombstones.push({
    agentId: String(agent.id),
    instanceId: agent.instanceId || 'default',
    keyHash: agent.keyHash || (agent.key ? sha256Hex(agent.key) : ''),
    certSerial: agent.certSerial || '',
    machineIdHash: agent.machineId ? sha256Hex(String(agent.machineId)) : '',
    hostname: agent.hostname || agent.name || '',
    deletedAt: nowIso(), deletedBy: deletedBy || '', mode,
  });
  pruneTombstones();
}
export function tombstoneForAgentId(id: string): AgentTombstone | null {
  pruneTombstones();
  return tombstones.find((t) => t.agentId === id) || null;
}
export function tombstoneForKey(key: string): AgentTombstone | null {
  if (!key) return null;
  pruneTombstones();
  const hash = sha256Hex(key);
  return tombstones.find((t) => t.keyHash && t.keyHash === hash) || null;
}
export function tombstoneForMachine(machineId: string): AgentTombstone | null {
  if (!machineId) return null;
  pruneTombstones();
  const hash = sha256Hex(String(machineId).slice(0, 200));
  return tombstones.find((t) => t.machineIdHash && t.machineIdHash === hash) || null;
}
export function clearMachineTombstones(machineId: string) {
  if (!machineId) return;
  const hash = sha256Hex(String(machineId).slice(0, 200));
  tombstones = tombstones.filter((t) => t.machineIdHash !== hash);
}
interface CommandWaiter { resolve: (cmd: any) => void; timer: any }
const waiters = new Map<string, CommandWaiter[]>();

// Retained command history cap. Fleet-wide pushes (e.g. an IP blacklist
// entry queued to every agent in an instance) need headroom well above
// a single-agent action history; oldest records drop first.
export const COMMAND_HISTORY_CAP = 2000;
// Phase 43: waiter + restored-state caps. A waiter whose command never
// completed (cancelled, dropped from history, agent never returned) used
// to stay registered forever after its timeout fired, so the map grew
// without bound over the process lifetime.
export const MAX_WAITERS_PER_COMMAND = 32;
export const MAX_WAITER_COMMANDS = 4096;
export const UNLOCK_TOKEN_CAP = 10000;

export function serializeAgentChannel() {
  pruneTombstones();
  return { tombstones: tombstones.slice(-TOMBSTONE_CAP),
    commands: commands.slice(0, COMMAND_HISTORY_CAP),
    unlockTokens: unlockTokens
      .filter((t) => t && !t.used && Date.parse(t.expiresAt) > Date.now())
      .slice(0, UNLOCK_TOKEN_CAP) };
}
export function restoreAgentChannel(data: any) {
  // Phase 43: restored state is capped/validated like live state. The DB
  // row (or a restored backup) is not trusted to be within the caps the
  // live paths enforce; an oversize/corrupt array must not be adopted
  // whole into memory or crash later lookups on non-object entries.
  if (Array.isArray(data?.commands))
    commands = data.commands
      .filter((c: any) => c && typeof c === 'object' && typeof c.id === 'string')
      .slice(0, COMMAND_HISTORY_CAP);
  if (Array.isArray(data?.tombstones)) {
    tombstones = data.tombstones
      .filter((t: any) => t && typeof t === 'object' &&
        typeof t.agentId === 'string' && typeof t.deletedAt === 'string')
      .slice(-TOMBSTONE_CAP);
    pruneTombstones();
  }
  if (Array.isArray(data?.unlockTokens))
    unlockTokens = data.unlockTokens
      .filter((tok: any) => tok && typeof tok === 'object' &&
        typeof tok.agentId === 'string' && !tok.used &&
        Date.parse(tok.expiresAt) > Date.now())
      .slice(0, UNLOCK_TOKEN_CAP);
}
export function resetAgentChannel() {
  commands = []; unlockTokens = []; tombstones = [];
  for (const list of waiters.values())
    for (const w of list) { clearTimeout(w.timer); w.resolve(undefined); }
  waiters.clear();
}
/** Test/ops visibility into the waiter registry size. */
export function commandWaiterStats() {
  let total = 0;
  for (const list of waiters.values()) total += list.length;
  return { commands: waiters.size, waiters: total };
}

function nowIso() { return new Date().toISOString(); }
function alertStamp() {
  return {
    time: new Date().toTimeString().split(' ')[0],
    timestamp: nowIso().replace('T', ' ').substring(0, 19),
  };
}
export function isAgentOnline(agent: any): boolean {
  return !!agent?.lastSeen && Date.now() - Date.parse(agent.lastSeen) <= OFFLINE_AFTER_MS;
}
export function enrichAgent(ctx: AgentChannelContext, agent: any): any {
  const clean = ctx.sanitizeAgent(agent);
  const sigUpdated = agent?.signatures?.updatedAt || null;
  const neverConnected = !agent?.lastSeen;
  // Phase 55: a never-connected pre-registration is NOT "signatures
  // stale/missing" -- it is waiting for its installer. Stale is only
  // for agents that have reported; per-engine state (agent-reported
  // signatures.stale) wins over the single updatedAt age.
  const signatureStale = neverConnected ? false
    : typeof agent?.signatures?.stale === 'boolean' ? agent.signatures.stale
    : !sigUpdated || Date.now() - Date.parse(sigUpdated) > SIGNATURE_STALE_MS;
  return {
    ...clean,
    online: isAgentOnline(agent),
    neverConnected,
    signatureStale,
  };
}
/** One shared finalize for every removal path (console delete,
 *  uninstall ack, unlock-token redeem): tombstone + record removal +
 *  inventory drop + queued-command/unlock-token purge + cert revoke +
 *  audit alert naming the actor. Caller persists (saveState). */
export function finalizeRemoval(ctx: AgentChannelContext, agent: any,
  actor: string, mode: string) {
  recordTombstone(agent, actor, mode);
  revokeAgentCerts(agent.id, `device removed (${mode})`);
  ctx.setAgents(ctx.getAgents().filter((a) => a.id !== agent.id));
  delete ctx.getInventories()[agent.id];
  commands = commands.filter((c) => c.agentId !== agent.id);
  unlockTokens = unlockTokens.filter((t) => t.agentId !== agent.id);
  pushAlert(ctx, {
    agentId: agent.id, agentName: agent.name,
    instanceId: agent.instanceId || 'default', tactic: 'Agent Management',
    description: `Device "${agent.name}" removed from the console by ` +
      `${actor || 'operator'} (${mode}); record deleted everywhere and ` +
      'tombstoned so the daemon cannot re-enroll itself.',
    level: 7, ruleId: '80121', rule: 'Console Device Removed',
  });
}
// Returns true when the alert was stored, false when an approved
// security exception suppressed it (Phase 8A: agent-channel alerts are
// exception-checked like ingest alerts; the suppression counter/audit
// are recorded by the server.ts matcher). Callers that also open a case
// or auto-isolate must key off this so a suppressed detection does not
// still page a human through the side door.
function pushAlert(ctx: AgentChannelContext, alert: any): boolean {
  const candidate = {
    id: `al-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    ...alertStamp(),
    technique: '', tactic: '', level: 3, ruleId: '', rule: '',
    ...alert,
    instanceId: alert.instanceId || 'default',
    agent: alert.agentName || alert.agent || '',
    Mitre: alert.technique || alert.Mitre || '',
  };
  if (ctx.exceptionSuppressesAlert?.(candidate)) return false;
  delete candidate.exceptionContext;
  delete candidate.exceptionChecked;
  ctx.getAlerts().unshift(candidate);
  return true;
}
function pushCase(ctx: AgentChannelContext, title: string, description: string, agent: any, severity = 'High') {
  ctx.getCases().unshift({
    id: `case-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    title, description, severity, status: 'Open',
    agentId: agent?.id || '', agentName: agent?.name || '',
    instanceId: agent?.instanceId || 'default',
    createdAt: nowIso(), source: 'eyeofhorus-agent',
  });
}
export function handleDetections(ctx: AgentChannelContext, agent: any, detections: any[], source: string) {
  let created = 0;
  const alerted: any[] = [];
  for (const d of detections || []) {
    const dupe = ctx.getAlerts().some((a) =>
      a.agentId === agent.id && a.sha256 && d.sha256 && a.sha256 === d.sha256 && a.filePath === d.path);
    if (dupe) continue;
    const stored = pushAlert(ctx, {
      agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
      tactic: 'Malware Detection',
      description: `Malware detected on "${agent.name}": ${d.signature} (${d.engine}) at ${d.path}${d.sha256 ? ` sha256=${d.sha256}` : ''}`,
      level: d.severity === 'critical' ? 14 : 12,
      ruleId: '91000', rule: `Endpoint AV Detection (${source})`,
      filePath: d.path, sha256: d.sha256 || '', signature: d.signature, engine: d.engine,
      ...(Array.isArray(d.features) ? { features: d.features } : {}),
    });
    // Excepted detection (approved trusted hash/path/host/...): no alert,
    // no case, no auto-isolate, no malware training sample -- the scan
    // result itself remains the record, and the exception counter/audit
    // recorded the suppression.
    if (!stored) continue;
    alerted.push(d);
    // Real labeled training sample for the neural engine: measured file
    // features only (no file content). EICAR is a test file, never training.
    if (Array.isArray(d.features) && d.sha256 &&
        String(d.sha256).toLowerCase() !== EICAR_SHA256) {
      try {
        addFeedback('malware', d.features.map(Number), 1,
          /hash-ioc|malwarebazaar/i.test(String(d.engine || ''))
            ? 'threat-feed-ioc-detection' : 'agent-detection',
          String(d.sha256), d.signature || '', { deferRetrain: true, silent: true });
      } catch { /* training intake must never break detection handling */ }
    }
    created++;
  }
  // Auto-isolate policy (Workstream A): a qualifying critical detection
  // queues host isolation automatically; audited here, released only
  // from the console. Honest limit: if the agent cannot apply firewall
  // rules (no nft/pf/netsh, unprivileged), the command fails visibly and
  // the host is NOT marked isolated.
  const policy = getAutoIsolatePolicySync();
  const qualifying = alerted.filter((d: any) =>
    d.severity === 'critical' || (policy.minSeverity === 'high' && d.severity === 'high'));
  if (created > 0 && policy.enabled && qualifying.length && !agent.isolated && !agent.autoIsolatePending) {
    const cmd = queueCommand(ctx, agent, 'isolate',
      { isolate: true, auto: true, reason: `auto-isolate policy: ${qualifying.map((d: any) => d.signature).join(', ')}` },
      'auto-isolate-policy');
    agent.autoIsolatePending = { at: nowIso(), commandId: cmd.id,
      signatures: qualifying.map((d: any) => d.signature) };
    pushAlert(ctx, {
      agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
      tactic: 'XDR Active Response',
      description: `AUTO-ISOLATE triggered on "${agent.name}" by critical detection (${qualifying.map((d: any) => `${d.signature} at ${d.path}`).join('; ')}). Isolation command ${cmd.id} queued; release from the console.`,
      level: 14, ruleId: '90210', rule: 'Auto-Isolate On Critical Detection',
    });
  }
  if (created > 0) {
    pushCase(ctx,
      `Malware detection on ${agent.name}`,
      `${created} detection(s) via ${source}: ${alerted.map((d) => `${d.signature} at ${d.path}`).join('; ').slice(0, 1000)}`,
      agent, 'Critical');
  }
  return created;
}
function applyTelemetry(agent: any, t: any) {
  if (!t || typeof t !== 'object') return;
  if (t.version) agent.version = String(t.version);
  if (t.ip) agent.ip = String(t.ip);
  if (t.os) agent.os = String(t.os);
  if (t.hostname) agent.hostname = String(t.hostname);
  if (t.signatures) agent.signatures = t.signatures;
  if (t.protection) agent.protection = t.protection;
  if (t.lastScan) agent.lastScan = t.lastScan;
  if (typeof t.quarantineCount === 'number') agent.quarantineCount = t.quarantineCount;
  if (t.update && typeof t.update === 'object') agent.updateStatus = { ...(agent.updateStatus || {}), ...t.update };
  if (t.sca) agent.sca = t.sca;
  if (t.prevention && typeof t.prevention === 'object') agent.prevention = t.prevention;
  if (t.fim && typeof t.fim === 'object') agent.fim = t.fim;
  if (t.persistence && typeof t.persistence === 'object') agent.persistence = t.persistence;
  if (Array.isArray(t.dnsBlocklist)) agent.dnsBlocklist = t.dnsBlocklist;
  agent.telemetry = {
    uptimeSec: t.uptimeSec ?? agent.telemetry?.uptimeSec ?? null,
    loadAvg: t.loadAvg ?? agent.telemetry?.loadAvg ?? null,
    memUsedPct: t.memUsedPct ?? agent.telemetry?.memUsedPct ?? null,
  };
  agent.lastSeen = nowIso();
  agent.status = agent.isolated ? 'Isolated' : 'Active';
}
function applyScanResult(ctx: AgentChannelContext, agent: any, scan: any) {
  if (!scan || typeof scan !== 'object') return 0;
  agent.lastScan = {
    finishedAt: scan.finishedAt || nowIso(),
    cancelled: !!scan.cancelled,
    filesScanned: scan.filesScanned ?? null,
    detections: Array.isArray(scan.detections) ? scan.detections.length : 0,
    enginesUsed: scan.enginesUsed || [],
    errors: scan.errors || [],
  };
  if (scan.signatures) agent.signatures = scan.signatures;
  if (Array.isArray(scan.knownGoodSamples)) {
    // Capped, features-only known-good files from this scan (real benign
    // training data). Retained on the agent for harvest; deduped by hash.
    const seen = new Set((agent.knownGoodSamples || []).map((g: any) => g.sha256));
    agent.knownGoodSamples = [...(agent.knownGoodSamples || []),
      ...scan.knownGoodSamples.filter((g: any) =>
        g?.sha256 && Array.isArray(g.features) && !seen.has(g.sha256))].slice(-200);
    for (const g of agent.knownGoodSamples) {
      try {
        addFeedback('malware', g.features.map(Number), 0, 'agent-known-good-scan',
          String(g.sha256), g.name || '', { deferRetrain: true, silent: true });
      } catch { /* see above */ }
    }
  }
  if (Array.isArray(scan.quarantined)) {
    agent.quarantine = [...(agent.quarantine || []),
      ...scan.quarantined.filter((q: any) => q.id)];
    agent.quarantineCount = agent.quarantine.length;
  }
  return handleDetections(ctx, agent, scan.detections || [], 'agent scan');
}

// Agent FIM events -> console FIM collection + SOC alerts. Deduped by the
// agent-generated event id so queue replays cannot double-alert.
export function ingestFimEvents(ctx: AgentChannelContext, agent: any, events: any[]) {
  const store = ctx.getFimEvents?.();
  let created = 0;
  for (const e of (events || []).slice(0, 500)) {
    if (!e?.path || !e?.type) continue;
    const record = {
      id: String(e.id || `fim-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`),
      timestamp: String(e.timestamp || nowIso().replace('T', ' ').substring(0, 19)),
      agent: agent.name, agentId: agent.id,
      type: String(e.type).slice(0, 50), path: String(e.path).slice(0, 1000),
      beforeSha256: String(e.beforeSha256 || ''), afterSha256: String(e.afterSha256 || ''),
      beforeSize: e.beforeSize ?? null, afterSize: e.afterSize ?? null,
      beforeMode: String(e.beforeMode || ''), afterMode: String(e.afterMode || ''),
      source: 'agent-fim', instanceId: agent.instanceId || 'default',
    };
    if (store?.some((x: any) => x.id === record.id)) continue;
    store?.unshift(record);
    created++;
    pushAlert(ctx, {
      agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
      tactic: 'Defense Evasion', technique: 'T1565 Data Manipulation',
      description: `File integrity ${record.type} on "${agent.name}": ${record.path}` +
        (record.afterSha256 ? ` sha256 ${record.beforeSha256 || '(new)'} -> ${record.afterSha256}` : ''),
      level: record.type === 'Deleted' ? 12 : 10,
      ruleId: '90400', rule: `FIM ${record.type}`, filePath: record.path,
      sha256: record.afterSha256 || record.beforeSha256,
    });
  }
  if (store && store.length > 5000) store.length = 5000;
  return created;
}
// Agent persistence inventory -> foothold records, upserted by
// agent+location+mechanism+command. A foothold that reappears after
// quarantine is re-flagged (the quarantine did not stick); one that
// disappears from a fresh scan is marked Audited/gone, never deleted
// silently. Suspicious (score >= 50, matching the agent) raises an
// alert + case once per scan appearance.
export function ingestPersistence(ctx: AgentChannelContext, agent: any, result: any) {
  const store = ctx.getFootholds?.();
  const footholds = Array.isArray(result?.footholds) ? result.footholds.slice(0, 1000) : [];
  agent.persistence = { scannedAt: result?.scannedAt || nowIso(),
    footholds: footholds.length,
    suspicious: footholds.filter((f: any) => f.status === 'Suspicious').length };
  if (!store) return { upserted: 0, suspicious: agent.persistence.suspicious };
  const seenKeys = new Set<string>();
  let alerts = 0;
  for (const f of footholds) {
    const key = `${agent.id}|${f.location}|${f.mechanism}|${f.command || ''}`;
    seenKeys.add(key);
    const existing = store.find((x: any) =>
      `${x.agentId}|${x.location}|${x.mechanism}|${x.command || ''}` === key);
    const record = {
      id: existing?.id || String(f.id || `fh-${crypto.randomBytes(8).toString('hex')}`),
      agentId: agent.id, agentName: agent.name,
      location: String(f.location || '').slice(0, 500),
      mechanism: String(f.mechanism || '').slice(0, 200),
      command: String(f.command || '').slice(0, 1000),
      executablePath: String(f.executablePath || '').slice(0, 1000),
      threatScore: Math.max(0, Math.min(100, Number(f.threatScore) || 0)),
      reasons: Array.isArray(f.reasons) ? f.reasons.slice(0, 10).map(String) : [],
      mitreTechnique: String(f.mitreTechnique || 'T1547 Boot or Logon Autostart Execution'),
      instanceId: agent.instanceId || 'default',
      firstSeenAt: existing?.firstSeenAt || nowIso(),
      lastSeenAt: nowIso(), present: true,
      status: f.status === 'Suspicious' ? 'Suspicious' : 'Audited',
      ...(existing?.status === 'Quarantined'
        ? { reappearedAfterQuarantineAt: nowIso() } : {}),
      quarantine: existing?.quarantine || null,
    };
    if (existing) Object.assign(existing, record);
    else store.unshift(record);
    if (record.status === 'Suspicious' && existing?.status !== 'Suspicious') {
      const stored = pushAlert(ctx, {
        agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
        tactic: 'Persistence', technique: 'T1547 Boot or Logon Autostart Execution',
        description: `Suspicious persistence foothold on "${agent.name}" (score ${record.threatScore}: ` +
          `${record.reasons.join('; ')}): ${record.mechanism} at ${record.location} -> ${record.executablePath}`,
        level: 12, ruleId: '90500', rule: 'Suspicious Persistence Foothold',
        filePath: record.executablePath,
      });
      // Excepted foothold: record stays in the foothold inventory, but
      // no alert/case (suppression counted + audited on the exception).
      if (stored) {
        alerts++;
        pushCase(ctx, `Suspicious persistence foothold on ${agent.name}`,
          `${record.mechanism} at ${record.location}: ${record.command} (score ${record.threatScore})`,
          agent, 'High');
      }
    }
  }
  for (const x of store) {
    if (x.agentId !== agent.id) continue;
    const key = `${x.agentId}|${x.location}|${x.mechanism}|${x.command || ''}`;
    if (!seenKeys.has(key) && x.present !== false) {
      x.present = false;
      if (x.status !== 'Quarantined') x.status = 'Audited';
      x.lastSeenAt = x.lastSeenAt || nowIso();
    }
  }
  if (store.length > 5000) store.length = 5000;
  return { upserted: footholds.length, suspicious: agent.persistence.suspicious, alerts };
}

export function queueCommand(ctx: AgentChannelContext, agent: any, type: string, params: any,
  createdBy = '', opts: { save?: boolean } = {}) {
  const cmd = {
    id: `cmd-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`,
    agentId: agent.id, agentName: agent.name, type, params: params || {},
    status: 'queued', createdAt: nowIso(), createdBy,
    deliveredAt: null as string | null, completedAt: null as string | null,
    result: null as any, error: null as string | null,
    agentOnlineAtQueue: isAgentOnline(agent),
  };
  commands.unshift(cmd);
  commands = commands.slice(0, COMMAND_HISTORY_CAP);
  // Fleet pushes queue one command per agent; persisting the full state
  // per command made that O(fleet) full writes. Batch callers pass
  // save:false and persist once (their request write-through does).
  if (opts.save !== false) ctx.saveState();
  return cmd;
}

/** Is an identical command already queued/delivered for this agent?
 *  Fleet pushes dedupe on this so re-adding a blacklist entry does not
 *  stack duplicate block commands on every endpoint. */
export function hasPendingCommand(agentId: string, type: string, ip?: string): boolean {
  return commands.some((c) => c.agentId === agentId && c.type === type &&
    (c.status === 'queued' || c.status === 'delivered') &&
    (ip === undefined || c.params?.ip === ip));
}

/** Cancel still-queued (not yet delivered) commands of one type for an
 *  agent/IP. Fleet IP pushes use this so a newer block supersedes a
 *  queued unblock (and vice versa) instead of the agent executing both
 *  in queue order and ending in the stale state. Delivered commands
 *  cannot be recalled and are left alone. Returns how many cancelled. */
export function cancelQueuedCommands(agentId: string, type: string, ip?: string): number {
  let cancelled = 0;
  for (const c of commands) {
    if (c.agentId !== agentId || c.type !== type || c.status !== 'queued') continue;
    if (ip !== undefined && c.params?.ip !== ip) continue;
    c.status = 'cancelled';
    c.completedAt = nowIso();
    c.error = 'Superseded by a newer fleet IP-list change before delivery.';
    cancelled++;
    // Phase 43: a cancelled command will never complete, so release its
    // waiters now instead of leaving them to time out (and leak).
    resolveWaiters(c);
  }
  return cancelled;
}
export function waitForCommand(id: string, timeoutMs: number): Promise<any> {
  const existing = commands.find((c) => c.id === id);
  if (!existing || ['completed', 'failed', 'cancelled'].includes(existing.status))
    return Promise.resolve(existing);
  const list = waiters.get(id) || [];
  // Phase 43: bounded waiters. Past the caps the caller gets the current
  // (honest, still-queued) command immediately and can poll; registering
  // unbounded closures/timers per command is never the right answer.
  if (list.length >= MAX_WAITERS_PER_COMMAND ||
      (!waiters.has(id) && waiters.size >= MAX_WAITER_COMMANDS))
    return Promise.resolve(existing);
  return new Promise((resolve) => {
    const waiter: CommandWaiter = {
      resolve,
      timer: setTimeout(() => {
        // Phase 43: deregister on timeout. Previously the waiter stayed
        // in the map forever when the command never completed.
        const cur = waiters.get(id);
        if (cur) {
          const i = cur.indexOf(waiter);
          if (i >= 0) cur.splice(i, 1);
          if (!cur.length) waiters.delete(id);
        }
        resolve(commands.find((c) => c.id === id));
      }, Math.max(0, timeoutMs)),
    };
    list.push(waiter);
    waiters.set(id, list);
  });
}
function resolveWaiters(cmd: any) {
  const list = waiters.get(cmd.id) || [];
  waiters.delete(cmd.id);
  for (const w of list) { clearTimeout(w.timer); w.resolve(cmd); }
}

// Offline sweeper: a host that stops heartbeating must not show Active
// forever. Runs on an interval from registerAgentRoutes().
export function sweepOfflineAgents(ctx: AgentChannelContext) {
  let changed = false;
  for (const agent of ctx.getAgents()) {
    if (!agent.lastSeen) continue;
    const offline = Date.now() - Date.parse(agent.lastSeen) > OFFLINE_AFTER_MS;
    if (offline && (agent.status === 'Active' || agent.status === 'Isolated')) {
      agent.status = 'Disconnected';
      changed = true;
      pushAlert(ctx, {
        agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'Agent Connectivity',
        description: `Endpoint "${agent.name}" stopped heartbeating (last seen ${agent.lastSeen}); marked Disconnected.`,
        level: 7, ruleId: '80110', rule: 'Endpoint Agent Offline',
      });
    }
  }
  if (changed) ctx.saveState();
  return changed;
}

function findAgent(ctx: AgentChannelContext, id: string) {
  return ctx.getAgents().find((a) => a.id === id || a.name === id);
}
/** Operator lookup: cross-tenant agents are invisible (404), never
 *  reachable by id/name from another instance. */
function findAgentScoped(ctx: AgentChannelContext, req: any, id: string) {
  const agent = findAgent(ctx, id);
  if (!agent) return undefined;
  if (req?.auth?.agent && !req?.auth?.uid) return req.auth.agentId === agent.id ? agent : undefined;
  if (ctx.inScope) return ctx.inScope(req, agent) ? agent : undefined;
  return agent;
}
function commandResponse(ctx: AgentChannelContext, res: any, cmd: any, extra: any = {}) {
  if (cmd.status === 'completed') return res.json({ success: true, command: cmd, ...extra });
  if (cmd.status === 'failed')
    return res.status(502).json({ success: false, command: cmd, error: cmd.error || 'agent command failed', ...extra });
  return res.status(202).json({
    success: true, queued: true, command: cmd,
    message: cmd.agentOnlineAtQueue
      ? `Command queued for agent; it has not finished yet (poll /api/agents/${cmd.agentId}/commands/${cmd.id}).`
      : 'Agent is offline; command is queued and will run when it reconnects.',
    ...extra,
  });
}
async function queueAndWait(ctx: AgentChannelContext, agent: any, type: string, params: any, waitSec: any, createdBy = '') {
  const cmd = queueCommand(ctx, agent, type, params, createdBy);
  const waitMs = Math.min(Math.max(Number(waitSec ?? 30), 0), 600) * 1000;
  if (waitMs > 0 && isAgentOnline(agent)) await waitForCommand(cmd.id, waitMs);
  return commands.find((c) => c.id === cmd.id) || cmd;
}

// ---------------------------------------------------------------------------
// Deploy Agent installer scripts (install the real daemon, as a service)
// ---------------------------------------------------------------------------
export function agentBundleDir(): string | null {
  const candidates = [
    process.env.AGENT_BUNDLE_DIR || '',
    path.join(process.cwd(), 'agent'),
    path.join(process.cwd(), '..', 'agent'),
    path.join(__dirname, '..', 'agent'),
    path.join(__dirname, 'agent'),
  ].filter(Boolean);
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'eyeofhorus-agent.mjs'))) return dir;
  }
  return null;
}
const bundleHashCache = new Map<string, string>();
const BUNDLE_FILES: Record<string, string> = {
  'eyeofhorus-agent.mjs': 'eyeofhorus-agent.mjs',
  'yara/eyeofhorus.yar': path.join('yara', 'eyeofhorus.yar'),
  'packaging/eyeofhorus-tray.ps1': path.join('packaging', 'eyeofhorus-tray.ps1'),
  'packaging/eyeofhorus-tray.sh': path.join('packaging', 'eyeofhorus-tray.sh'),
  'packaging/eyeofhorus-menubar.js': path.join('packaging', 'eyeofhorus-menubar.js'),
  'packaging/eyeofhorus-tray.py': path.join('packaging', 'eyeofhorus-tray.py'),
  'packaging/eyeofhorus-agent-status.desktop': path.join('packaging', 'eyeofhorus-agent-status.desktop'),
  'packaging/eyeofhorus-agent-tray.desktop': path.join('packaging', 'eyeofhorus-agent-tray.desktop'),
  // Horus logo desktop icons (tray/menu-bar/launcher, status dot),
  // generated by scripts/generate-icons.mjs at build time.
  ...Object.fromEntries([
    'eyeofhorus.ico', 'eyeofhorus-protected.ico', 'eyeofhorus-attention.ico',
    'eyeofhorus-offline.ico', 'eyeofhorus.png', 'eyeofhorus-protected.png',
    'eyeofhorus-attention.png', 'eyeofhorus-offline.png', 'eyeofhorus-64.png',
    'eyeofhorus-protected-64.png', 'eyeofhorus-attention-64.png',
    'eyeofhorus-offline-64.png', 'eyeofhorus-menubar.png',
    'eyeofhorus-menubar-protected.png', 'eyeofhorus-menubar-attention.png',
    'eyeofhorus-menubar-offline.png', 'eyeofhorus.icns',
  ].map((f) => [`packaging/icons/${f}`, path.join('packaging', 'icons', f)])),
  // Phase 18 native scan sidecar per endpoint platform. Optional
  // accelerator: deploy scripts treat a 404 as JS-scanner fallback.
  'native/linux-x64/horus-scan': path.join('native', 'linux-x64', 'horus-scan'),
  'native/linux-arm64/horus-scan': path.join('native', 'linux-arm64', 'horus-scan'),
  'native/windows-x64/horus-scan.exe': path.join('native', 'windows-x64', 'horus-scan.exe'),
  'native/macos-arm64/horus-scan': path.join('native', 'macos-arm64', 'horus-scan'),
  'native/macos-x64/horus-scan': path.join('native', 'macos-x64', 'horus-scan'),
};
function installerSh(): string {
  // Own CA (phase 33): embed the ROOT CA certificate + root pin so
  // curl downloads verify the console chain (--cacert root) and the
  // agent verifies chain + pinned root for enroll/heartbeat, then
  // presents its per-agent mTLS client certificate. Legacy
  // self-signed consoles embed the leaf cert/pin instead. Empty
  // over HTTP or with an operator public-CA cert.
  const pin = agentTlsPin();
  const embeddedPin = pin?.pinSha256 || '';
  const embeddedCert = pin?.certPem || '';
  const caIssued = pin?.caIssued ? '1' : '';
  return `#!/usr/bin/env bash
# Cyverax Horus Shield agent installer for Linux & macOS.
# Installs the real endpoint daemon (enroll + heartbeat + inventory +
# command channel + AV scanner + tamper lock) as a service:
#   Linux: systemd unit eyeofhorus-agent (root) or user prefix + nohup
#   macOS: launchd daemon com.eyeofhorus.agent (root; untested on real Mac)
# Tamper lock: local uninstall/stop is refused without a console-issued
# unlock token. Honest limit: root/admin can ultimately remove any
# userland agent; attempts are reported to the SOC.
set -e
SERVER_URL="\${EOH_SERVER:-http://localhost:3000}"
REG_KEY="\${EOH_KEY:-}"
SERVER_URL="\${SERVER_URL%/}"
if [ -z "$REG_KEY" ]; then echo "[!] EOH_KEY (registration key) is required" >&2; exit 2; fi
# Console TLS trust (embedded by the console; EOH_TLS_PIN overrides).
# CA-issued console: TLS_PIN is the root CA pin and the embedded
# certificate is the root CA -- downloads and the agent verify the
# full chain to that root. Legacy self-signed: leaf pin/cert.
TLS_PIN="\${EOH_TLS_PIN:-${embeddedPin}}"
CA_ISSUED="${caIssued}"
CA_CERT_FILE=""

OS_NAME="$(uname -s)"
if [ "$(id -u)" = "0" ]; then
  INSTALL_DIR="/opt/eyeofhorus-agent"
  if [ "$OS_NAME" = "Darwin" ]; then CONFIG_DIR="/Library/Application Support/EyeOfHorusAgent"; else CONFIG_DIR="/etc/eyeofhorus-agent"; fi
else
  INSTALL_DIR="$HOME/.local/share/eyeofhorus-agent"
  CONFIG_DIR="$HOME/.config/eyeofhorus-agent"
  echo "[!] Not root: installing to user prefix. Service/tamper protection is weaker; re-run with sudo for a system service."
fi
mkdir -p "$INSTALL_DIR/yara" "$CONFIG_DIR/state"
CURL_TLS_ARGS=()
if [ -n "$TLS_PIN" ]; then
  case "$SERVER_URL" in
    https://*)
      if [ "$TLS_PIN" = "${embeddedPin}" ] && [ -n "${embeddedCert ? '1' : ''}" ]; then
        if [ -n "$CA_ISSUED" ]; then
          cat > "$CONFIG_DIR/root-ca.pem" <<'EOH_ROOT_CA'
${embeddedCert}EOH_ROOT_CA
          CA_CERT_FILE="$CONFIG_DIR/root-ca.pem"
          CURL_TLS_ARGS=(--cacert "$CONFIG_DIR/root-ca.pem")
        else
          cat > "$CONFIG_DIR/console-cert.pem" <<'EOH_CONSOLE_CERT'
${embeddedCert}EOH_CONSOLE_CERT
          CURL_TLS_ARGS=(--cacert "$CONFIG_DIR/console-cert.pem")
        fi
      else
        # Operator-supplied pin without the embedded cert: -k disables
        # CA verification only; the pinned public key is still checked.
        CURL_TLS_ARGS=(-k --pinnedpubkey "sha256//$TLS_PIN")
      fi
      ;;
    *) echo "[!] EOH_TLS_PIN is set but EOH_SERVER is not https; refusing plaintext downgrade" >&2; exit 2 ;;
  esac
fi

# Self-contained runtime: prefer EOH_NODE, then a previously bundled
# runtime, then a system Node >= 18; otherwise download the pinned
# Node.js runtime from nodejs.org, verify its SHA-256 against the
# official SHASUMS256.txt value pinned here, and install it under
# $INSTALL_DIR/runtime so the endpoint needs no pre-installed Node.
NODE_BIN="\${EOH_NODE:-}"
if [ -z "$NODE_BIN" ] && [ -x "$INSTALL_DIR/runtime/node/bin/node" ]; then
  NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
fi
if [ -z "$NODE_BIN" ]; then
  SYS_NODE="$(command -v node || true)"
  if [ -n "$SYS_NODE" ] && [ "$("$SYS_NODE" -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)" -ge 18 ]; then
    NODE_BIN="$SYS_NODE"
  fi
fi
if [ -z "$NODE_BIN" ]; then
  NODE_VERSION="24.22.1"
  case "$OS_NAME/$(uname -m)" in
    Linux/x86_64)  NODE_PLAT="linux-x64";    NODE_SHA="eb6728e77c576a35162c122c45ccadf224d89ff00abc8dae46cc2897c6002d7c" ;;
    Linux/aarch64|Linux/arm64) NODE_PLAT="linux-arm64"; NODE_SHA="33c37be234ba8bee041961047b19160f4d7d0f164e8e246f78bdd10feff148b3" ;;
    Darwin/arm64)  NODE_PLAT="darwin-arm64"; NODE_SHA="89c682593d76cd44233fa53b1563264e7de9cbb189cad169135c5b4fadfbc0a7" ;;
    Darwin/x86_64) NODE_PLAT="darwin-x64";   NODE_SHA="d132557e7ee2b85af08b0c8c34338e65c6430f2238d01f727728ef42dc83b035" ;;
    *) echo "[!] No bundled Node runtime for $OS_NAME/$(uname -m); install Node.js >= 18 or set EOH_NODE=/path/to/node" >&2; exit 2 ;;
  esac
  echo "[+] No Node.js >= 18 found; downloading pinned Node $NODE_VERSION ($NODE_PLAT) runtime"
  NODE_TMP="$(mktemp -d)"
  curl -fsSL "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-$NODE_PLAT.tar.gz" -o "$NODE_TMP/node.tar.gz"
  if command -v sha256sum >/dev/null 2>&1; then
    echo "$NODE_SHA  $NODE_TMP/node.tar.gz" | sha256sum -c - >/dev/null
  elif command -v shasum >/dev/null 2>&1; then
    echo "$NODE_SHA  $NODE_TMP/node.tar.gz" | shasum -a 256 -c - >/dev/null
  else
    echo "[!] Neither sha256sum nor shasum found; cannot verify Node runtime. Install Node.js >= 18 manually." >&2; exit 2
  fi
  mkdir -p "$INSTALL_DIR/runtime/node/bin" "$NODE_TMP/extract"
  # Extract only the runtime binary + licence (full tarball is ~400MB).
  tar -xzf "$NODE_TMP/node.tar.gz" -C "$NODE_TMP/extract" --strip-components=1 \
    "node-v$NODE_VERSION-$NODE_PLAT/bin/node" "node-v$NODE_VERSION-$NODE_PLAT/LICENSE"
  cp "$NODE_TMP/extract/bin/node" "$INSTALL_DIR/runtime/node/bin/node"
  cp "$NODE_TMP/extract/LICENSE" "$INSTALL_DIR/runtime/node/LICENSE" || true
  chmod 755 "$INSTALL_DIR/runtime/node/bin/node"
  rm -rf "$NODE_TMP"
  NODE_BIN="$INSTALL_DIR/runtime/node/bin/node"
  echo "[+] Bundled Node runtime installed: $("$NODE_BIN" --version) at $NODE_BIN"
fi
NODE_MAJOR="$("$NODE_BIN" -p 'process.versions.node.split(".")[0]')"
if [ "$NODE_MAJOR" -lt 18 ]; then echo "[!] Node.js >= 18 required (found $("$NODE_BIN" --version))" >&2; exit 2; fi
echo "[+] Downloading agent daemon from $SERVER_URL"
curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/eyeofhorus-agent.mjs" -o "$INSTALL_DIR/eyeofhorus-agent.mjs"
curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/yara/eyeofhorus.yar" -o "$INSTALL_DIR/yara/eyeofhorus.yar" || true
chmod 755 "$INSTALL_DIR/eyeofhorus-agent.mjs"
# Native scan sidecar (phase 18, Rust): parallel hash/feature/deep scan.
# Optional -- if the console bundle has no binary for this platform the
# agent uses the identical JS scanner.
case "$OS_NAME/$(uname -m)" in
  Linux/x86_64) NATIVE_PLAT="linux-x64" ;;
  Linux/aarch64|Linux/arm64) NATIVE_PLAT="linux-arm64" ;;
  Darwin/arm64) NATIVE_PLAT="macos-arm64" ;;
  Darwin/x86_64) NATIVE_PLAT="macos-x64" ;;
  *) NATIVE_PLAT="" ;;
esac
if [ -n "$NATIVE_PLAT" ]; then
  mkdir -p "$INSTALL_DIR/native"
  if curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/native/$NATIVE_PLAT/horus-scan" -o "$INSTALL_DIR/native/horus-scan"; then
    chmod 755 "$INSTALL_DIR/native/horus-scan"
    echo "[+] Native scan sidecar installed ($NATIVE_PLAT)"
  else
    rm -f "$INSTALL_DIR/native/horus-scan"
    echo "[!] No native scan sidecar for $NATIVE_PLAT in console bundle; agent will use the JS scanner"
  fi
fi
# Horus logo desktop icons (tray/menu-bar/launcher status dot).
mkdir -p "$INSTALL_DIR/icons"
for ICON in eyeofhorus.png eyeofhorus-64.png eyeofhorus-protected-64.png eyeofhorus-attention-64.png eyeofhorus-offline-64.png eyeofhorus-menubar.png eyeofhorus-menubar-protected.png eyeofhorus-menubar-attention.png eyeofhorus-menubar-offline.png eyeofhorus.icns; do
  curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/packaging/icons/$ICON" -o "$INSTALL_DIR/icons/$ICON" || true
done
# macOS menu-bar app (user-session LaunchAgent; Horus logo always in
# the menu bar; status only, cannot stop/uninstall the agent).
if [ "$OS_NAME" = "Darwin" ]; then
  curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/packaging/eyeofhorus-menubar.js" -o "$INSTALL_DIR/eyeofhorus-menubar.js" || true
  if curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/packaging/eyeofhorus-tray.sh" -o "$INSTALL_DIR/eyeofhorus-tray.sh"; then
    chmod 755 "$INSTALL_DIR/eyeofhorus-tray.sh"
    if [ "$(id -u)" = "0" ]; then TRAY_DIR="/Library/LaunchAgents"; else TRAY_DIR="$HOME/Library/LaunchAgents"; fi
    mkdir -p "$TRAY_DIR"
    cat > "$TRAY_DIR/com.eyeofhorus.agent.tray.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent.tray</string>
  <key>ProgramArguments</key><array>
    <string>/bin/bash</string><string>$INSTALL_DIR/eyeofhorus-tray.sh</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
PLIST
    echo "[+] macOS menu-bar app LaunchAgent installed (Horus logo; starts at user login; untested on real Mac)"
  fi
fi

# Linux tray + launcher (Horus logo, autostart at login; status only).
if [ "$OS_NAME" = "Linux" ]; then
  if curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/packaging/eyeofhorus-tray.py" -o "$INSTALL_DIR/eyeofhorus-tray.py"; then
    chmod 755 "$INSTALL_DIR/eyeofhorus-tray.py"
    if [ "$(id -u)" = "0" ]; then
      ICON_BASE=/usr/share/icons/hicolor; APP_DIR=/usr/share/applications; AUTOSTART_DIR=/etc/xdg/autostart
    else
      ICON_BASE="$HOME/.local/share/icons/hicolor"; APP_DIR="$HOME/.local/share/applications"; AUTOSTART_DIR="$HOME/.config/autostart"
    fi
    mkdir -p "$ICON_BASE/256x256/apps" "$ICON_BASE/64x64/apps" "$APP_DIR" "$AUTOSTART_DIR"
    cp "$INSTALL_DIR/icons/eyeofhorus.png" "$ICON_BASE/256x256/apps/eyeofhorus.png" 2>/dev/null || true
    cp "$INSTALL_DIR/icons/eyeofhorus-64.png" "$ICON_BASE/64x64/apps/eyeofhorus.png" 2>/dev/null || true
    curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/packaging/eyeofhorus-agent-status.desktop" -o "$APP_DIR/eyeofhorus-agent-status.desktop" || true
    if curl -fsSL "\${CURL_TLS_ARGS[@]}" -H "x-agent-key: $REG_KEY" "$SERVER_URL/api/agent-bundle/packaging/eyeofhorus-agent-tray.desktop" -o "$AUTOSTART_DIR/eyeofhorus-agent-tray.desktop"; then
      sed -i "s|^Exec=.*|Exec=$INSTALL_DIR/eyeofhorus-tray.py|" "$AUTOSTART_DIR/eyeofhorus-agent-tray.desktop" || true
    fi
    echo "[+] Linux tray + launcher installed (Horus logo; tray starts at login)"
  fi
fi

# AV engine: install ClamAV + YARA when a package manager is available.
if [ "\${EOH_SKIP_AV_INSTALL:-}" != "1" ] && ! command -v clamscan >/dev/null 2>&1; then
  echo "[+] ClamAV not found; attempting install (set EOH_SKIP_AV_INSTALL=1 to skip)"
  if [ "$(id -u)" = "0" ] && command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq clamav clamav-freshclam yara || echo "[!] ClamAV install failed; agent will run hash/YARA engines and report ClamAV missing"
  elif [ "$(id -u)" = "0" ] && command -v dnf >/dev/null 2>&1; then
    dnf install -y clamav clamav-update yara || echo "[!] ClamAV install failed; agent will report it missing"
  elif [ "$(id -u)" = "0" ] && command -v apk >/dev/null 2>&1; then
    apk add --no-cache clamav yara || echo "[!] ClamAV install failed; agent will report it missing"
  elif command -v brew >/dev/null 2>&1; then
    brew install clamav yara || echo "[!] ClamAV install failed; agent will report it missing"
  else
    echo "[!] No supported package manager/root; install ClamAV manually (docs/AGENT.md). Agent reports it missing until then."
  fi
fi
# Phase 55: verify the AV binaries actually landed (package manager
# success is not proof); report plainly, never claim protected.
if command -v clamscan >/dev/null 2>&1; then echo "[+] ClamAV: $(clamscan --version 2>/dev/null | head -1)"; else echo "[!] ClamAV NOT installed; agent will report it missing (host not AV-protected yet)"; fi
if command -v freshclam >/dev/null 2>&1; then echo "[+] freshclam present"; else echo "[!] freshclam NOT installed; ClamAV signatures cannot update"; fi
if command -v yara >/dev/null 2>&1; then echo "[+] YARA: $(yara --version 2>/dev/null | head -1)"; else echo "[!] YARA NOT installed; agent will report it missing"; fi

cat > "$CONFIG_DIR/config.json" <<EOF
{
  "server": "$SERVER_URL",
  "tlsPin": "$TLS_PIN",
  "caCertFile": "$CA_CERT_FILE",
  "key": "$REG_KEY",
  "instanceId": "\${EOH_INSTANCE_ID:-}",
  "licenseId": "\${EOH_LICENSE_ID:-}",
  "updateServerUrl": "\${EOH_UPDATE_SERVER:-}",
  "installDir": "$INSTALL_DIR",
  "stateDir": "$CONFIG_DIR/state"
}
EOF
chmod 600 "$CONFIG_DIR/config.json" || true
echo "[+] Enrolling with console (auto-promotes this host into Agents)"
"$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" enroll --config "$CONFIG_DIR/config.json"
echo "[+] Updating AV signatures (freshclam + YARA rules; can take a few minutes)"
"$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" update-signatures --config "$CONFIG_DIR/config.json" || echo "[!] Signature update did not complete; agent retries on schedule and reports the real per-engine state"

if [ "$(id -u)" = "0" ] && [ "$OS_NAME" = "Linux" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  PROXY_ENV_LINES=""
  for v in HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; do
    val="$(printenv "$v" || true)"
    if [ -n "$val" ]; then PROXY_ENV_LINES="$PROXY_ENV_LINES
Environment=$v=$val"; fi
  done
  if [ -n "$PROXY_ENV_LINES" ]; then PROXY_ENV_LINES="$PROXY_ENV_LINES
Environment=NODE_USE_ENV_PROXY=1"; fi
  cat > /etc/systemd/system/eyeofhorus-agent.service <<EOF
[Unit]
Description=Cyverax Horus Shield endpoint agent (tamper-locked; uninstall from web console)
After=network-online.target
Wants=network-online.target
[Service]
Type=simple
ExecStart=$NODE_BIN $INSTALL_DIR/eyeofhorus-agent.mjs run --config $CONFIG_DIR/config.json
Restart=always
RestartSec=5
$PROXY_ENV_LINES
# Tamper resistance: a plain stop is refused by the daemon and reported;
# systemd escalates to SIGKILL after TimeoutStopSec and Restart brings it back.
TimeoutStopSec=20
[Install]
WantedBy=multi-user.target
EOF
  chmod 600 /etc/systemd/system/eyeofhorus-agent.service
  systemctl daemon-reload
  systemctl enable --now eyeofhorus-agent.service
  echo "[✓] systemd service eyeofhorus-agent enabled and started"
elif [ "$(id -u)" = "0" ] && [ "$OS_NAME" = "Darwin" ]; then
  cat > /Library/LaunchDaemons/com.eyeofhorus.agent.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.eyeofhorus.agent</string>
  <key>ProgramArguments</key><array>
    <string>$NODE_BIN</string>
    <string>$INSTALL_DIR/eyeofhorus-agent.mjs</string>
    <string>run</string><string>--config</string><string>$CONFIG_DIR/config.json</string>
  </array>
  <key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/eyeofhorus-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/eyeofhorus-agent.log</string>
</dict></plist>
EOF
  launchctl bootout system/com.eyeofhorus.agent 2>/dev/null || true
  launchctl bootstrap system /Library/LaunchDaemons/com.eyeofhorus.agent.plist
  echo "[✓] launchd daemon com.eyeofhorus.agent loaded (macOS path not live-tested by vendor)"
else
  nohup "$NODE_BIN" "$INSTALL_DIR/eyeofhorus-agent.mjs" run --config "$CONFIG_DIR/config.json" >> "$CONFIG_DIR/agent.log" 2>&1 &
  echo "[✓] Agent daemon started in background (pid $!); no service manager available in this environment"
fi
echo "[✓] Cyverax Horus Shield agent installed. Status UI: http://127.0.0.1:8917"
echo "    Uninstall only from the web console (tamper lock)."
`;
}
// ---------------------------------------------------------------------------
// Routes. Returns handlers for the legacy route slots in server.ts so those
// stay one-line delegations; everything new is registered here.
// ---------------------------------------------------------------------------
export function registerAgentRoutes(app: any, ctx: AgentChannelContext) {
  const sweeper = setInterval(() => { try { sweepOfflineAgents(ctx); } catch (e) { console.error('[Cyverax Horus Shield] offline sweeper:', e); } }, 15000);
  sweeper.unref?.();
  sweepOfflineAgents(ctx);

  const requireOperator = (req: any, res: any) => {
    if (!req.auth?.uid) {
      res.status(403).json({ error: 'Operator session required for this action' });
      return false;
    }
    return true;
  };
  const requireAdmin = (req: any, res: any) => {
    if (!requireOperator(req, res)) return false;
    if (req.auth?.role !== 'admin') {
      res.status(403).json({ error: 'Forbidden: administrator role required' });
      return false;
    }
    return true;
  };
  // Agent-self routes: ONLY the agent's own per-agent key (verified in
  // server.ts middleware, which pins req.auth.agentId). Binding/global
  // keys and operator JWTs are not agent credentials.
  const requireAgentSelf = (req: any, res: any, agent: any) => {
    if (req.auth?.agent && !req.auth?.uid && req.auth.agentId === agent.id &&
        !req.auth.viaGlobalKey && !req.auth.boundInstanceId) return true;
    res.status(403).json({ error: 'Per-agent key for this agent required' });
    return false;
  };

  // --- Enrollment / auto-promotion ---
  const enrollInner = async (req: any, res: any) => {
    const { name, hostname, ip, os, key, hardware, version, machineId, telemetry } = req.body || {};
    const resolvedName = String(name || hostname || '').slice(0, 200);
    if (!resolvedName) return res.status(400).json({ error: 'name or hostname is required for enrollment.' });
    const rawKey = String(key || req.get('x-agent-key') || '');
    const bound = verifyBindingTokenSync(req.body?.bindingToken || req.body?.licenseToken || rawKey);
    // Credential identity, as pinned by server.ts middleware. A binding or
    // global key proves tenant/enrollment rights only -- it is NOT proof
    // of being an existing agent.
    const isBindingOrGlobal = !!(bound || req.auth?.viaGlobalKey);
    const agents = ctx.getAgents();
    let agent = !isBindingOrGlobal && rawKey
      ? agents.find((a) => agentKeyMatches(a, rawKey)) : undefined;
    const authenticatedAsAgent = !!agent;
    // Phase 55 tombstone: old per-agent key can never re-enroll.
    if (!agent && rawKey && tombstoneForKey(rawKey)) {
      return res.status(410).json({ removed: true,
        error: 'This device was removed from the console by an administrator. ' +
          'Enrollment with its old key is refused; an admin must create a ' +
          'fresh pre-registration to re-deploy this host.' });
    }
    // Same machine via binding/global/operator credential after a
    // delete is resurrection, not re-deploy, unless an admin created a
    // fresh pre-registration (that record authenticates by its own new
    // per-agent key above, so `agent` is set in the legitimate case).
    if (!agent && machineId && tombstoneForMachine(String(machineId))) {
      return res.status(410).json({ removed: true,
        error: 'This device was removed from the console by an administrator. ' +
          'Silent re-enrollment is refused; an admin must create a fresh ' +
          'pre-registration (Deploy Agent) to re-deploy this host.' });
    }
    if (!agent && machineId) {
      const byMachine = agents.find((a) => a.machineId && a.machineId === String(machineId).slice(0, 200));
      if (byMachine) {
        // Identity-hijack guard: matching an existing agent by machineId
        // (or hostname) must never return/rotate its per-agent key or
        // mutate its record. Reinstalls must present the per-agent key,
        // or an admin removes the record first.
        return res.status(409).json({
          error: 'This device is already enrolled. Re-enrollment requires its per-agent key; ' +
            'an administrator can remove the existing device record to allow a fresh enrollment.',
          agentId: byMachine.id,
        });
      }
    }
    const isNew = !agent;
    let targetInstance: string;
    if (bound) targetInstance = bound.instanceId;
    else if (agent) targetInstance = agent.instanceId || 'default';
    else if (req.auth?.uid) {
      // Operator-driven enroll: tenant from the operator's scope only.
      targetInstance = req.instanceId && req.instanceId !== 'all' ? req.instanceId
        : ((ctx.getInstances?.() || []).some((i) => i.id === req.body.instanceId)
          ? req.body.instanceId : 'default');
    } else if (req.auth?.viaGlobalKey) {
      // Shared enrollment key: body instanceId is not trusted beyond a
      // known instance (global key is a deployment-wide credential).
      targetInstance = (ctx.getInstances?.() || []).some((i) => i.id === req.body.instanceId)
        ? req.body.instanceId : 'default';
    } else {
      return res.status(401).json({ error: 'Unauthorized: enrollment credential required' });
    }
    if (agent && bound && (agent.instanceId || 'default') !== bound.instanceId) {
      return res.status(403).json({ error: 'This device is already enrolled to a different client; the binding token does not match its tenant.' });
    }
    if (agent && req.auth?.uid && ctx.inScope && !ctx.inScope(req, agent)) {
      return res.status(404).json({ error: 'Agent not found' });
    }
    // Licensing gate under the enroll lock (see enroll wrapper): concurrent
    // enrollments cannot both pass the seat check.
    // Phase 48: trial ended -> service stops. New enrollment is
    // refused by the gate below; an already-enrolled agent
    // re-enrolling is refused here too (paid expiry is unchanged:
    // existing devices keep working). Data preserved for conversion.
    const trialEnded = trialExpiredSync(targetInstance);
    if (trialEnded && agent?.lastSeen)
      return res.status(403).json({ error: `${trialEnded.message} Agent re-enrollment is refused.`, trial: trialEnded });
    let gate: any = null;
    if (!agent || !agent.lastSeen) {
      gate = await checkEnrollmentGate(agents, targetInstance);
      if (!gate.allowed) return res.status(gate.status).json({ error: gate.error, usage: gate.usage });
    }
    let issuedKey: string | null = null;
    if (!agent) {
      issuedKey = ctx.generateSecret('eoh_reg_');
      agent = {
        id: `ag-${crypto.randomBytes(6).toString('hex')}`,
        name: resolvedName, ip: '', os: '', version: '', status: 'Active',
        dateAdded: nowIso().split('T')[0],
        key: '', keyHash: sha256Hex(issuedKey),
        lastSeen: null, machineId: machineId ? String(machineId).slice(0, 200) : '',
        isolated: false, instanceId: targetInstance,
      };
      agents.unshift(agent);
    }
    if (!agent.keyHash && !agent.key) {
      // Legacy record with no credential: only its authenticated owner
      // (impossible here) or a fresh mint on first connect. Mint + return
      // once; stored hashed.
      issuedKey = ctx.generateSecret('eoh_reg_');
      agent.keyHash = sha256Hex(issuedKey);
    }
    if (gate) { agent.licenseId = gate.licenseId || bound?.licenseId || agent.licenseId || null;
      agent.licenseOverage = !!gate.overage; }
    agent.name = resolvedName;
    agent.hostname = String(hostname || resolvedName).slice(0, 200);
    if (ip || req.ip) agent.ip = String(ip || req.ip).slice(0, 100);
    if (os) agent.os = String(os).slice(0, 200);
    if (version) agent.version = String(version).slice(0, 100);
    if (machineId && (isNew || authenticatedAsAgent)) agent.machineId = String(machineId).slice(0, 200);
    agent.status = agent.isolated ? 'Isolated' : 'Active';
    agent.lastSeen = nowIso();
    if (telemetry) applyTelemetry(agent, sanitizeValue(telemetry, 0));

    const inventories = ctx.getInventories();
    const existing = inventories[agent.id] || { hardware: [], network: [], packages: [], processes: [] };
    const reportedHardware: any[] = [];
    if (hardware?.cpuName || hardware?.cores) reportedHardware.push({
      type: 'CPU', name: hardware?.cpuName || '', cores: hardware?.cores || '',
      threads: hardware?.threads || '', total: hardware?.cores ? `${hardware.cores} Cores` : '', used: '',
    });
    if (hardware?.ram) reportedHardware.push({ type: 'RAM', name: '', cores: '', threads: '', total: hardware.ram, used: '' });
    if (hardware?.disk) reportedHardware.push({ type: 'Disk', name: '', cores: '', threads: '', total: hardware.disk, used: '' });
    inventories[agent.id] = {
      hardware: reportedHardware.length ? reportedHardware : existing.hardware || [],
      network: agent.ip ? [{ interface: '', type: '', address: agent.ip, mac: '', gateway: '' }] : existing.network || [],
      packages: Array.isArray(req.body.packages) && req.body.packages.length
        ? sanitizeValue(req.body.packages.slice(0, 2000), 0) : existing.packages || [],
      processes: Array.isArray(req.body.processes) && req.body.processes.length
        ? sanitizeValue(req.body.processes.slice(0, 1000), 0) : existing.processes || [],
    };
    if (isNew) {
      pushAlert(ctx, {
        agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
        tactic: 'Agent Enrollment',
        description: `Endpoint "${agent.name}"${agent.ip ? ` (${agent.ip})` : ''} enrolled and auto-promoted into the console.`,
        level: 3, ruleId: '80100', rule: 'Endpoint Agent Registration Succeeded',
      });
    }
    // mTLS client certificate from the internal CA (phase 33), bound
    // to this agent id. Any previous certificate for the device is
    // revoked first, so exactly one live client cert exists per
    // agent. The private key is returned once, over this enrollment
    // connection; only the public registry record stays server-side.
    let mtls: any = null;
    try {
      revokeAgentCerts(agent.id, 'superseded by re-enrollment');
      mtls = issueAgentCert(agent.id, agent.name);
      agent.certSerial = mtls.serial;
      agent.certExpiresAt = mtls.expiresAt;
    } catch (e: any) {
      console.error('[Cyverax Horus Shield] agent cert issuance failed:', e.message);
    }
    if (machineId) clearMachineTombstones(String(machineId));
    ctx.saveState();
    return res.status(201).json({
      success: true, agent: enrichAgent(ctx, agent), agentId: agent.id,
      mtls,
      // Plaintext per-agent key is returned exactly once, only when newly
      // minted for a brand-new agent. Existing agents keep their key; it
      // is never echoed back (stored hashed at rest).
      agentKey: issuedKey,
      message: isNew ? 'Agent enrolled and auto-promoted' : 'Agent re-enrolled',
      instanceId: agent.instanceId || 'default',
      licenseOverage: !!agent.licenseOverage,
      updateDirective: updateDirectiveFor(agent),
      scanResult: null,
    });
  };
  // Serialize enrollment so licensing seat checks + machineId uniqueness
  // cannot race (two concurrent enrolls both passing the gate).
  const enroll = (req: any, res: any) => withLock('agent-enroll', () => enrollInner(req, res));

  const heartbeat = (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not registered' });
    if (!requireAgentSelf(req, res, agent)) return;
    const trialEnded = trialExpiredSync(agent.instanceId || 'default');
    if (trialEnded)
      return res.status(403).json({ error: `${trialEnded.message} Agent reporting is stopped.`, trial: trialEnded });
    applyTelemetry(agent, sanitizeValue(req.body || {}, 0));
    agent.lastSeen = nowIso();
    agent.status = agent.isolated ? 'Isolated' : 'Active';
    // Coalesced persistence (<=1s): heartbeats must not each pay a full
    // state-diff write at fleet scale (phase 4D).
    if (ctx.scheduleSaveState) ctx.scheduleSaveState(); else ctx.saveState();
    return res.json({ success: true, status: agent.status, lastSeen: agent.lastSeen, online: true,
      updateDirective: updateDirectiveFor(agent),
      scaIntervalHours: ctx.getScaIntervalHours ? ctx.getScaIntervalHours() : undefined });
  };

  const createAgent = async (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    if (!req.body.name) return res.status(400).json({ error: 'name is required to register an agent.' });
    const instanceId = req.instanceId && req.instanceId !== 'all' ? req.instanceId
      : ((ctx.getInstances?.() || []).some((i) => i.id === req.body.instanceId)
        ? req.body.instanceId : 'default');
    const plainKey = ctx.generateSecret('eoh_reg_');
    const newAgent: any = {
      id: `ag-${crypto.randomBytes(6).toString('hex')}`,
      name: String(req.body.name).slice(0, 200), ip: String(req.body.ip || '').slice(0, 100),
      os: String(req.body.os || '').slice(0, 200),
      version: String(req.body.version || '').slice(0, 100), status: 'Never connected',
      dateAdded: nowIso().split('T')[0], key: '', keyHash: sha256Hex(plainKey),
      lastSeen: null as string | null, machineId: '', isolated: false,
      instanceId,
    };
    // Pre-registration counts toward the device cap (Phase 14): an
    // admin cannot stockpile never-connected records past the limit
    // and then enroll them all. Existing devices are unaffected.
    const gate = await checkEnrollmentGate(ctx.getAgents(), instanceId,
      { countPreRegistered: true });
    if (!gate.allowed) return res.status(gate.status).json({ error: gate.error, usage: gate.usage });
    ctx.getAgents().unshift(newAgent);
    ctx.getInventories()[newAgent.id] = { hardware: [], network: [], packages: [], processes: [] };
    ctx.saveState();
    // Plaintext key shown exactly once to the creating admin.
    const pin = agentTlsPin();
    return res.status(201).json({ ...ctx.sanitizeAgent(newAgent), key: plainKey, scanResult: null,
      tlsPin: pin?.pinSha256 || null, tlsFingerprint: pin?.fingerprint256 || null,
      tlsLeafPin: pin?.leafPinSha256 || null,
      tlsLeafFingerprint: pin?.leafFingerprint256 || null,
      tlsCaIssued: !!pin?.caIssued });
  };

  // --- Console actions wired to the command channel (were 501) ---
  const scan = async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const cmd = await queueAndWait(ctx, agent, 'scan', {
      paths: Array.isArray(req.body?.paths) ? req.body.paths : undefined,
      quarantineDetections: !!req.body?.quarantineDetections,
    }, req.body?.waitSec ?? 55, req.auth?.email || '');
    return commandResponse(ctx, res, cmd, {
      agent: enrichAgent(ctx, agent),
      scanResult: cmd.status === 'completed' ? cmd.result : null,
    });
  };
  const isolate = async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const isolateIt = req.body?.isolate !== false;
    const cmd = await queueAndWait(ctx, agent, isolateIt ? 'isolate' : 'release_isolation',
      { isolate: isolateIt }, req.body?.waitSec ?? 30, req.auth?.email || '');
    if (cmd.status === 'completed') {
      pushAlert(ctx, {
        agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'XDR Active Response',
        description: isolateIt
          ? `Endpoint "${agent.name}" isolated via agent firewall rules (${cmd.result?.via || 'agent'}); console channel kept open.`
          : `Isolation released on "${agent.name}".`,
        level: 12, ruleId: '90200', rule: isolateIt ? 'Host Isolation Engaged' : 'Host Isolation Released',
      });
      ctx.saveState();
    }
    return commandResponse(ctx, res, cmd, { agent: enrichAgent(ctx, agent) });
  };
  const xdrAction = async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const { action, target } = req.body || {};
    if (action === 'block_ip') {
      if (!target) return res.status(400).json({ error: 'target IP is required for block_ip.' });
      const canonicalTarget = normalizeIp(String(target));
      if (!canonicalTarget)
        return res.status(400).json({ error: 'target must be a valid IP address (IPv4 or IPv6).' });
      const ipLists = ctx.getIpListsFor ? ctx.getIpListsFor(agent.instanceId || 'default') : ctx.getIpLists();
      if (!ipLists.blacklist.includes(canonicalTarget)) {
        ipLists.blacklist.unshift(canonicalTarget);
        const cdb = ctx.getCdbLists().find((c) => (c.instanceId || 'default') === (agent.instanceId || 'default') &&
          (c.id === 'cdb-1' || c.name === 'blacklisted-ips'));
        if (cdb) { cdb.entries = ipLists.blacklist; cdb.entriesCount = ipLists.blacklist.length; }
      }
      const cmd = await queueAndWait(ctx, agent, 'block_ip', { ip: canonicalTarget }, req.body?.waitSec ?? 20, req.auth?.email || '');
      pushAlert(ctx, {
        agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'XDR Active Response',
        description: cmd.status === 'completed'
          ? `IP '${canonicalTarget}' blocked on endpoint "${agent.name}" (${cmd.result?.via}) and added to the server blacklist.`
          : `IP '${canonicalTarget}' added to the server blacklist; endpoint block ${cmd.status}${cmd.error ? `: ${cmd.error}` : ''}.`,
        level: 12, ruleId: '90300', rule: 'IP Blocked (XDR)',
      });
      ctx.saveState();
      return res.json({
        success: cmd.status !== 'failed', action, target: canonicalTarget, command: cmd,
        endpointBlocked: cmd.status === 'completed', agent: enrichAgent(ctx, agent),
        ...(cmd.status === 'failed' ? { error: cmd.error } : {}),
      });
    }
    const typeByAction: Record<string, string> = {
      kill_process: 'kill_process', quarantine_file: 'quarantine_file', flush_dns: 'flush_dns',
      isolate: 'isolate', release_isolation: 'release_isolation',
      scan: 'scan', update_signatures: 'update_signatures',
    };
    const type = typeByAction[action];
    if (!type) return res.status(400).json({ error: `unsupported XDR action '${action || ''}'; supported: ${Object.keys(typeByAction).join(', ')}, block_ip` });
    if ((type === 'kill_process' || type === 'quarantine_file') && !target)
      return res.status(400).json({ error: `target is required for ${action} (${type === 'kill_process' ? 'pid or process name' : 'file path'})` });
    const params = type === 'kill_process' ? { target }
      : type === 'quarantine_file' ? { path: target }
      : {};
    const cmd = await queueAndWait(ctx, agent, type, params, req.body?.waitSec ?? 30, req.auth?.email || '');
    if (cmd.status === 'completed') {
      pushAlert(ctx, {
        agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'XDR Active Response',
        description: `XDR action ${action}${target ? ` on '${target}'` : ''} executed on "${agent.name}".`,
        level: 10, ruleId: '90310', rule: `XDR Action ${action}`,
      });
      ctx.saveState();
    }
    return commandResponse(ctx, res, cmd, { action, target, agent: enrichAgent(ctx, agent) });
  };
  const liveQuery = async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const query = String(req.body?.query || '').slice(0, 4000);
    if (!query) return res.status(400).json({ error: 'query is required' });
    const targets: string[] = Array.isArray(req.body?.targetAgents)
      ? req.body.targetAgents.slice(0, 50).map(String) : [];
    let agents = targets.length
      ? targets.map((t) => findAgentScoped(ctx, req, t)).filter(Boolean)
      : ctx.getAgents().filter((a) => isAgentOnline(a) && (!ctx.inScope || ctx.inScope(req, a)));
    if (!agents.length)
      return res.status(409).json({
        success: false, id: null, query, targetAgents: targets, executedAt: null,
        status: 'Not executed', rows: [],
        error: targets.length ? 'None of the target agents exist.' : 'No online agents to query. Deploy an agent first.',
      });
    const perAgent: any[] = [];
    const rows: any[] = [];
    for (const agent of agents) {
      const cmd = await queueAndWait(ctx, agent, 'live_query', { query }, req.body?.waitSec ?? 30, req.auth?.email || '');
      if (cmd.status === 'completed') {
        for (const row of (cmd.result?.rows || []).slice(0, 500)) rows.push({ agent: agent.name, ...sanitizeValue(row, 0) });
        perAgent.push({ agentId: agent.id, agentName: agent.name, status: 'completed', rows: cmd.result?.rows?.length || 0 });
      } else {
        perAgent.push({ agentId: agent.id, agentName: agent.name, status: cmd.status, error: cmd.error || 'timed out waiting for agent' });
      }
    }
    const completed = perAgent.filter((p) => p.status === 'completed').length;
    return res.json({
      success: completed > 0,
      id: `lq-${Date.now()}`, query,
      targetAgents: agents.map((a) => a.id),
      executedAt: nowIso(),
      status: completed === perAgent.length ? 'Completed' : completed > 0 ? 'Partial' : 'Failed',
      rows, perAgent,
      ...(completed === 0 ? { error: perAgent.map((p) => `${p.agentName}: ${p.error}`).join('; ') } : {}),
    });
  };

  // Console device removal (phase 55: delete means deleted,
  // everywhere, immediately). Any state -- online, offline,
  // never-connected -- hard-deletes the record now via finalizeRemoval
  // (tombstone + purge + cert revoke + audit). There is no
  // pendingRemoval ghost waiting on an ack that may never come: the
  // daemon learns of the removal on its next heartbeat/poll as
  // 410 Gone and self-uninstalls (service + files). force is accepted
  // for back-compat and no longer changes behavior. A second delete
  // is idempotent (200 alreadyRemoved), not a re-queue.
  const removeDevice = async (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) {
      const tomb = tombstoneForAgentId(String(req.params.id));
      if (tomb && (!ctx.inScope || ctx.inScope(req, tomb)))
        return res.json({ success: true, removed: tomb.agentId,
          alreadyRemoved: true,
          message: 'Device was already removed from the console.' });
      return res.status(404).json({ error: 'Agent not found' });
    }
    const wasOnline = isAgentOnline(agent);
    const neverConnected = !agent.lastSeen;
    finalizeRemoval(ctx, agent, req.auth?.email || '',
      wasOnline ? 'console delete (online; daemon self-uninstalls on 410)'
        : neverConnected ? 'console delete (never connected)'
        : 'console delete (offline; daemon self-uninstalls on reconnect 410)');
    ctx.saveState();
    return res.json({
      success: true, removed: agent.id, recordOnly: false,
      uninstallSignalled: wasOnline, neverConnected,
      message: neverConnected
        ? `Device "${agent.name}" removed from the console. It had never connected.`
        : `Device "${agent.name}" removed from the console everywhere. ` +
          'The agent daemon self-uninstalls when it next contacts the ' +
          'console (410 Gone) and cannot re-enroll itself.',
    });
  };

  const installerShHandler = (req: any, res: any) => {
    if (!agentBundleDir())
      return res.status(503).json({ error: 'Agent bundle not found on server (agent/eyeofhorus-agent.mjs missing); cannot serve Deploy Agent installer.' });
    res.setHeader('Content-Type', 'text/x-shellscript');
    return res.send(installerSh());
  };
  const installerPs1Handler = (req: any, res: any) => {
    if (!agentBundleDir())
      return res.status(503).json({ error: 'Agent bundle not found on server (agent/eyeofhorus-agent.mjs missing); cannot serve Deploy Agent installer.' });
    const body = installerPs1();
    res.setHeader('Content-Type', 'text/plain');
    res.setHeader('X-Content-SHA256',
      crypto.createHash('sha256').update(body).digest('hex'));
    return res.send(body);
  };
  // Personalized double-click Windows launcher (phase 55). Auth is the
  // installer-route credential (per-agent/binding/global key header,
  // or operator session + the created agent's key in x-agent-key).
  const installerCmdHandler = (req: any, res: any) => {
    if (!agentBundleDir())
      return res.status(503).json({ error: 'Agent bundle not found on server (agent/eyeofhorus-agent.mjs missing); cannot serve Deploy Agent installer.' });
    const key = String(req.get('x-agent-key') || req.query.key || '');
    if (!key)
      return res.status(400).json({ error: 'x-agent-key header (the created agent key) is required to personalize the Windows installer.' });
    let server = String(req.query.server || '');
    try {
      const u = new URL(server);
      if (!['http:', 'https:'].includes(u.protocol)) throw new Error('protocol');
      server = u.origin;
    } catch {
      const host = String(req.get('host') || '');
      server = host ? `${req.protocol}://${host}` : '';
    }
    if (!server)
      return res.status(400).json({ error: 'server query parameter (console origin) is required.' });
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition',
      'attachment; filename="EyeofhorusAgentSetup.cmd"');
    return res.send(installerCmd({
      server, key,
      instanceId: String(req.query.instanceId || ''),
      licenseId: String(req.query.licenseId || ''),
    }));
  };
  const inventoryGet = (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    return res.json(ctx.getInventories()[agent.id] || { hardware: [], network: [], packages: [], processes: [] });
  };
  const inventoryPost = (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!requireAgentSelf(req, res, agent)) return;
    const id = agent.id;
    const inventories = ctx.getInventories();
    if (req.body?.inventory && typeof req.body.inventory === 'object') {
      const inv = req.body.inventory;
      inventories[id] = {
        hardware: Array.isArray(inv.hardware) ? sanitizeValue(inv.hardware.slice(0, 200), 0) : [],
        network: Array.isArray(inv.network) ? sanitizeValue(inv.network.slice(0, 200), 0) : [],
        packages: Array.isArray(inv.packages) ? sanitizeValue(inv.packages.slice(0, 5000), 0) : [],
        processes: Array.isArray(inv.processes) ? sanitizeValue(inv.processes.slice(0, 2000), 0) : [],
        collectedAt: inv.collectedAt || nowIso(),
      };
      if (agent) { agent.lastSeen = nowIso(); agent.status = agent.isolated ? 'Isolated' : 'Active'; }
      ctx.saveState();
      return res.status(201).json(inventories[id]);
    }
    const { category, item } = req.body || {};
    if (!inventories[id]) inventories[id] = { hardware: [], network: [], packages: [], processes: [] };
    if (['hardware', 'network', 'packages', 'processes'].includes(category) &&
        Array.isArray(inventories[id][category])) {
      if (inventories[id][category].length >= 5000)
        return res.status(413).json({ error: 'Inventory category is full' });
      inventories[id][category].unshift(sanitizeValue(item, 0));
      ctx.saveState();
      return res.status(201).json(inventories[id]);
    }
    return res.status(400).json({ error: 'Invalid inventory category' });
  };

  // --- New routes ---
  // AV signature status (phase 55): the Agents banner probes this; it
  // aggregates agent-REPORTED per-engine state only. Never-connected
  // agents are counted separately, never as stale.
  app.get('/api/signatures/status', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agents = ctx.getAgents()
      .filter((a) => !ctx.inScope || ctx.inScope(req, a));
    const rows = agents.map((a) => {
      const neverConnected = !a.lastSeen;
      const sig = a.signatures || null;
      const stale = neverConnected ? false
        : typeof sig?.stale === 'boolean' ? sig.stale
        : !sig?.updatedAt ||
          Date.now() - Date.parse(sig.updatedAt) > SIGNATURE_STALE_MS;
      const missingAv = !neverConnected &&
        (!sig?.clamav?.installed || !sig?.yara?.installed);
      return {
        agentId: a.id, name: a.name, online: isAgentOnline(a),
        neverConnected, stale, missingAv,
        clamav: sig?.clamav ? { installed: !!sig.clamav.installed,
          version: sig.clamav.version || null,
          totalSignatures: sig.clamav.totalSignatures ?? null,
          dbUpdatedAt: sig.clamav.dbUpdatedAt || null } : null,
        yara: sig?.yara ? { installed: !!sig.yara.installed,
          ruleFiles: sig.yara.ruleFiles ?? null,
          ruleCount: sig.yara.ruleCount ?? null,
          updatedAt: sig.yara.updatedAt || null } : null,
        hashIoc: sig?.hashIoc ? { count: sig.hashIoc.count ?? 0,
          configured: !!sig.hashIoc.configured,
          updatedAt: sig.hashIoc.updatedAt || null } : null,
        // Phase 57 per-source real counts/freshness as reported by
        // the agent (never invented server-side).
        sources: sanitizeSignatureSources(sig?.sources),
        updatedAt: sig?.updatedAt || null,
      };
    });
    const connected = rows.filter((r) => !r.neverConnected);
    const counts = {
      total: rows.length,
      online: rows.filter((r) => r.online).length,
      neverConnected: rows.filter((r) => r.neverConnected).length,
      stale: connected.filter((r) => r.stale).length,
      missingAv: connected.filter((r) => r.missingAv).length,
      fresh: connected.filter((r) => !r.stale && !r.missingAv).length,
      degraded: connected.filter((r) => r.stale || r.missingAv ||
        (r as any).sources.some((src: any) =>
          /stale|missing|not-installed|degraded/i.test(String(src.state || '')))).length,
    };
    const dbTimes = connected.map((r) => r.clamav?.dbUpdatedAt)
      .filter(Boolean).sort() as string[];
    const message = counts.total === 0
      ? 'No agents registered yet — signature status unknown until an agent connects.'
      : connected.length === 0
      ? 'Waiting for first agent connection — signature status unknown (never-connected agents are not stale).'
      : counts.missingAv > 0
      ? `AV signatures: ${counts.missingAv} connected agent(s) missing ClamAV and/or YARA, ${counts.stale} stale, ${counts.fresh} fresh.`
      : counts.stale > 0
      ? `AV signatures: ${counts.stale} connected agent(s) stale (>48h), ${counts.fresh} fresh.`
      : `AV signatures fresh on ${counts.fresh} connected agent(s) (ClamAV + YARA).`;
    // Aggregate per-source counts across connected agents: the max
    // real count any connected agent reports, plus how many report
    // it -- a fleet total would double-count shared signatures.
    const sourceAgg = new Map<string, any>();
    for (const r of connected) for (const src of (r as any).sources || []) {
      const key = String(src.kind || src.name || '');
      if (!key) continue;
      const cur = sourceAgg.get(key) || { kind: key, name: src.name,
        unit: src.unit || '', maxCount: null, agentsReporting: 0,
        newestUpdatedAt: null, oldestUpdatedAt: null,
        degradedAgents: 0, states: {} as Record<string, number> };
      cur.agentsReporting++;
      if (typeof src.count === 'number')
        cur.maxCount = cur.maxCount == null ? src.count : Math.max(cur.maxCount, src.count);
      if (src.updatedAt && (!cur.newestUpdatedAt || src.updatedAt > cur.newestUpdatedAt))
        cur.newestUpdatedAt = src.updatedAt;
      if (src.updatedAt && (!cur.oldestUpdatedAt || src.updatedAt < cur.oldestUpdatedAt))
        cur.oldestUpdatedAt = src.updatedAt;
      if (/stale|missing|not-installed|not-configured|degraded/i.test(String(src.state || '')))
        cur.degradedAgents++;
      const st = String(src.state || 'unknown');
      cur.states[st] = (cur.states[st] || 0) + 1;
      sourceAgg.set(key, cur);
    }
    return res.json({
      engine: 'ClamAV + YARA + abuse.ch hashes', counts, message,
      sources: [...sourceAgg.values()],
      updatedAt: dbTimes.length ? dbTimes[0] : null,
      newestDbUpdatedAt: dbTimes.length ? dbTimes[dbTimes.length - 1] : null,
      stale: counts.stale > 0 || counts.missingAv > 0,
      degraded: counts.degraded > 0,
      agents: rows,
    });
  });

  app.get('/api/agent-bundle/*splat', (req: any, res: any) => {
    const rel = Array.isArray(req.params.splat) ? req.params.splat.join('/') : String(req.params.splat || '');
    const mapped = BUNDLE_FILES[rel];
    const dir = agentBundleDir();
    if (!mapped || !dir) return res.status(404).json({ error: 'agent bundle file not found' });
    const file = path.join(dir, mapped);
    let size = -1;
    try { size = fs.statSync(file).size; } catch { /* missing below */ }
    if (size < 0) return res.status(404).json({ error: 'agent bundle file not found' });
    // Phase 41: stream with a hard cap instead of buffering the whole
    // bundle file (native sidecars included) into memory per request.
    if (size > 256 * 1024 * 1024)
      return res.status(413).json({ error: 'agent bundle file exceeds the 256 MiB serve cap' });
    if (rel.startsWith('native/') || rel.startsWith('packaging/icons/')) {
      // Binary sidecar / icon: serve bytes, never utf8-mangled text.
      res.setHeader('Content-Type', rel.endsWith('.png') ? 'image/png'
        : rel.endsWith('.ico') ? 'image/x-icon' : 'application/octet-stream');
    } else {
      res.setHeader('Content-Type', rel.endsWith('.mjs') ? 'text/javascript' : 'text/plain');
    }
    res.setHeader('Content-Length', String(size));
    // Phase 55: content hash so installers verify before renaming a
    // .partial download into place (cached by path+mtime+size).
    try {
      const st = fs.statSync(file);
      const cacheKey = `${file}:${st.mtimeMs}:${st.size}`;
      let hash = bundleHashCache.get(cacheKey);
      if (!hash) {
        hash = crypto.createHash('sha256')
          .update(fs.readFileSync(file)).digest('hex');
        if (bundleHashCache.size > 64) bundleHashCache.clear();
        bundleHashCache.set(cacheKey, hash);
      }
      res.setHeader('X-Content-SHA256', hash);
    } catch { /* hash is advisory; size check still applies */ }
    return fs.createReadStream(file).pipe(res);
  });

  app.get('/api/agents/:id/commands', (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (req.auth?.agent && !req.auth?.uid) {
      if (!requireAgentSelf(req, res, agent)) return;
      const deliverable = commands.filter((c) => c.agentId === agent.id &&
        (c.status === 'queued' ||
          (c.status === 'delivered' && c.deliveredAt && Date.now() - Date.parse(c.deliveredAt) > 120000)));
      for (const cmd of deliverable.slice(0, 10)) { cmd.status = 'delivered'; cmd.deliveredAt = nowIso(); }
      if (deliverable.length) ctx.saveState();
      return res.json({ commands: deliverable.slice(0, 10) });
    }
    if (!requireOperator(req, res)) return;
    if (ctx.inScope && !ctx.inScope(req, agent))
      return res.status(404).json({ error: 'Agent not found' });
    return res.json({ commands: commands.filter((c) => c.agentId === agent.id).slice(0, 100) });
  });
  app.post('/api/agents/:id/commands', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const type = String(req.body?.type || '');
    if (!(COMMAND_TYPES as readonly string[]).includes(type))
      return res.status(400).json({ error: `unsupported command type '${type}'; supported: ${COMMAND_TYPES.join(', ')}` });
    if (['uninstall', 'kill_process', 'quarantine_delete', 'rollback_restore',
      'apply_update', 'rollback_update', 'patch_package', 'foothold_quarantine',
      'fim_baseline'].includes(type) &&
      !requireAdmin(req, res)) return;
    const cmd = await queueAndWait(ctx, agent, type, sanitizeValue(req.body?.params || {}, 0), req.body?.waitSec ?? 0, req.auth?.email || '');
    return commandResponse(ctx, res, cmd, { agent: enrichAgent(ctx, agent) });
  });
  app.get('/api/agents/:id/commands/:commandId', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const cmd = commands.find((c) => c.id === req.params.commandId && c.agentId === agent.id);
    if (!cmd) return res.status(404).json({ error: 'Command not found' });
    return res.json({ command: cmd });
  });
  app.post('/api/agents/:id/commands/:commandId/result', (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!requireAgentSelf(req, res, agent)) return;
    const cmd = commands.find((c) => c.id === req.params.commandId && c.agentId === agent.id);
    if (!cmd) return res.status(404).json({ error: 'Command not found' });
    if (!['queued', 'delivered'].includes(cmd.status))
      return res.status(409).json({ error: `Command already ${cmd.status}; result replay refused.` });
    if (!['completed', 'failed'].includes(String(req.body?.status || 'completed')))
      return res.status(400).json({ error: 'status must be completed or failed' });
    cmd.status = req.body?.status === 'failed' ? 'failed' : 'completed';
    if (cmd.status === 'failed' && cmd.type === 'isolate' && agent.autoIsolatePending) {
      pushAlert(ctx, { agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
        tactic: 'XDR Active Response', level: 14, ruleId: '90211', rule: 'Auto-Isolate Failed',
        description: `Auto-isolate FAILED on "${agent.name}": ${req.body?.error || 'agent could not apply isolation'}. Host is NOT isolated; intervene from the console.` });
      delete agent.autoIsolatePending;
    }
    cmd.result = sanitizeValue(req.body?.result ?? null, 0);
    cmd.error = req.body?.error ? String(req.body.error).slice(0, 2000) : null;
    cmd.completedAt = nowIso();
    agent.lastSeen = nowIso();
    // Side effects from real agent results.
    if (cmd.status === 'completed' && ctx.onCommandResult &&
        ['sca_scan', 'dns_block', 'dns_unblock'].includes(cmd.type)) {
      try { ctx.onCommandResult(agent, cmd); } catch (e) { console.error('[Cyverax Horus Shield] sca/dns result hook:', e); }
    }
    if (cmd.status === 'completed') {
      if (cmd.type === 'scan') applyScanResult(ctx, agent, cmd.result);
      if (cmd.type === 'update_signatures' && cmd.result?.signatures) agent.signatures = cmd.result.signatures;
      if (cmd.type === 'isolate') { agent.isolated = true; agent.status = 'Isolated';
        if (agent.autoIsolatePending) { agent.autoIsolated = { ...agent.autoIsolatePending, isolatedAt: nowIso() }; delete agent.autoIsolatePending; } }
      if (cmd.type === 'release_isolation') { agent.isolated = false; agent.status = 'Active';
        delete agent.autoIsolated; delete agent.autoIsolatePending; }
      if (['check_update', 'apply_update', 'rollback_update'].includes(cmd.type) && cmd.result) {
        agent.updateStatus = { state: cmd.result.state || cmd.type, fromVersion: cmd.result.fromVersion || null,
          toVersion: cmd.result.toVersion || cmd.result.version || null,
          signatureValid: typeof cmd.result.signatureValid === 'boolean' ? cmd.result.signatureValid : null,
          detail: cmd.result.detail || '', at: nowIso() };
        if ((cmd.result.state === 'applied' || cmd.result.state === 'rolled-back') && agent.updateStatus.toVersion)
          agent.version = agent.updateStatus.toVersion;
      }
      if (cmd.type === 'quarantine_file' && cmd.result?.id) {
        agent.quarantine = [cmd.result, ...(agent.quarantine || []).filter((q: any) => q.id !== cmd.result.id)];
        agent.quarantineCount = agent.quarantine.length;
      }
      if ((cmd.type === 'quarantine_restore' || cmd.type === 'quarantine_delete') && cmd.result?.id) {
        agent.quarantine = (agent.quarantine || []).filter((q: any) => q.id !== cmd.result.id);
        agent.quarantineCount = agent.quarantine.length;
      }
      if (cmd.type === 'fim_check' && Array.isArray(cmd.result?.events))
        ingestFimEvents(ctx, agent, sanitizeValue(cmd.result.events, 0));
      if ((cmd.type === 'fim_baseline' || cmd.type === 'fim_check') && cmd.result)
        agent.fim = { ...(agent.fim || {}), lastCheckAt: cmd.result.checkedAt || nowIso(),
          baselineFiles: cmd.result.filesChecked ?? cmd.result.baselined ?? agent.fim?.baselineFiles ?? 0,
          lastEventCount: cmd.result.events?.length ?? 0,
          missing: cmd.result.missing || [], errors: (cmd.result.errors || []).slice(0, 20) };
      if (cmd.type === 'persistence_scan' && cmd.result)
        ingestPersistence(ctx, agent, sanitizeValue(cmd.result, 0));
      if (cmd.type === 'foothold_quarantine' && cmd.result) {
        const store = ctx.getFootholds?.() || [];
        const fh = store.find((x: any) => x.id === (cmd.params?.footholdId || cmd.result.footholdId));
        if (fh) {
          fh.status = 'Quarantined'; fh.present = false;
          fh.quarantine = { at: cmd.result.quarantinedAt || nowIso(),
            disabled: !!cmd.result.disabled, backup: cmd.result.backup || null,
            quarantinedFile: cmd.result.quarantined || null,
            quarantineSkipped: cmd.result.quarantineSkipped || null,
            notes: cmd.result.notes || [] };
        }
        if (cmd.result.quarantined?.id) {
          agent.quarantine = [cmd.result.quarantined,
            ...(agent.quarantine || []).filter((q: any) => q.id !== cmd.result.quarantined.id)];
          agent.quarantineCount = agent.quarantine.length;
        }
        pushAlert(ctx, {
          agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default',
          tactic: 'Persistence', technique: 'T1547 Boot or Logon Autostart Execution',
          description: `Foothold quarantined on "${agent.name}": ${cmd.params?.mechanism || ''} at ` +
            `${cmd.params?.location || ''} (persistence disabled: ${!!cmd.result.disabled}` +
            `${cmd.result.quarantineSkipped ? `; ${cmd.result.quarantineSkipped}` : ''}).`,
          level: 12, ruleId: '90510', rule: 'Persistence Foothold Quarantined',
          filePath: cmd.params?.executablePath || '',
        });
      }
      if (cmd.type === 'quarantine_list' && Array.isArray(cmd.result?.entries)) {
        agent.quarantine = cmd.result.entries;
        agent.quarantineCount = cmd.result.entries.length;
      }
      if (cmd.type === 'uninstall') {
        // Phase 55: same finalize as console delete (tombstone etc.).
        finalizeRemoval(ctx, agent, 'agent uninstall ack',
          'console uninstall acked');
      }
    }
    ctx.saveState();
    resolveWaiters(cmd);
    return res.json({ success: true, command: cmd });
  });

  app.post('/api/agents/:id/telemetry', (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!requireAgentSelf(req, res, agent)) return;
    const trialEnded = trialExpiredSync(agent.instanceId || 'default');
    if (trialEnded)
      return res.status(403).json({ error: `${trialEnded.message} Agent reporting is stopped.`, trial: trialEnded });
    let detectionsCreated = 0;
    let fimCreated = 0;
    let persistenceResult: any = null;
    if (req.body?.kind === 'scan' && req.body.scan) detectionsCreated = applyScanResult(ctx, agent, sanitizeValue(req.body.scan, 0));
    else if (req.body?.kind === 'quarantine' && req.body.quarantine &&
        ['restore', 'delete'].includes(req.body.quarantine.action)) {
      // Phase 59: Sentinel quarantine restore/delete audited to the
      // console (capped trail on the agent record; the vault entry
      // itself is already gone locally, so this is the record).
      const q = sanitizeValue(req.body.quarantine, 0);
      agent.quarantineAudit = [...(agent.quarantineAudit || []), {
        action: q.action, id: String(q.id || '').slice(0, 200),
        originalPath: q.originalPath ? String(q.originalPath).slice(0, 1024) : null,
        at: q.at && !isNaN(Date.parse(q.at)) ? q.at : nowIso(),
        source: String(q.source || 'agent').slice(0, 50),
      }].slice(-100);
      agent.quarantineCount = Math.max(0, (agent.quarantineCount || 1) - 1);
    }
    else if (req.body?.kind === 'fim' && Array.isArray(req.body.events))
      fimCreated = ingestFimEvents(ctx, agent, sanitizeValue(req.body.events.slice(0, 500), 0));
    else if (req.body?.kind === 'persistence' && req.body.persistence)
      persistenceResult = ingestPersistence(ctx, agent, sanitizeValue(req.body.persistence, 0));
    else if ((req.body?.kind === 'sca' || req.body?.kind === 'dns') && ctx.onAgentTelemetry) {
      try { ctx.onAgentTelemetry(agent, req.body); } catch (e) { console.error('[Cyverax Horus Shield] sca/dns telemetry hook:', e); }
    }
    else applyTelemetry(agent, sanitizeValue(req.body || {}, 0));
    agent.lastSeen = nowIso();
    ctx.saveState();
    return res.json({ success: true, detectionsCreated, fimCreated, persistence: persistenceResult });
  });
  app.post('/api/agents/:id/tamper-event', (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!requireAgentSelf(req, res, agent)) return;
    const tamperAlertStored = pushAlert(ctx, {
      agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'Tamper Protection',
      description: `Tamper attempt on "${agent.name}": ${req.body?.kind || 'unknown'} — ${req.body?.detail || 'no detail'} (reported ${req.body?.at || nowIso()}).`,
      level: 14, ruleId: '80130', rule: 'Agent Tamper Attempt Blocked',
    });
    if (tamperAlertStored) pushCase(ctx, `Agent tamper attempt on ${agent.name}`,
      `${req.body?.kind || 'tamper'}: ${req.body?.detail || ''}`, agent, 'Critical');
    ctx.saveState();
    return res.status(201).json({ success: true });
  });

  // Console-issued one-time unlock token for local uninstall.
  app.post('/api/agents/:id/unlock-token', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const token = ctx.generateSecret('eoh_unlock_', 18);
    const ttlMinutes = Math.min(Math.max(Number(req.body?.ttlMinutes || 60), 5), 240);
    // Phase 45: prune used/expired tokens on issue (serialize/restore
    // already capped them, the live list never shrank) and hard-cap.
    unlockTokens = unlockTokens
      .filter((t) => !t.used && Date.parse(t.expiresAt) > Date.now() &&
        t.agentId !== agent.id)
      .slice(-(UNLOCK_TOKEN_CAP - 1));
    unlockTokens.push({
      agentId: agent.id,
      tokenHash: crypto.createHash('sha256').update(token).digest('hex'),
      expiresAt: new Date(Date.now() + ttlMinutes * 60000).toISOString(),
      used: false, issuedBy: req.auth?.email || '', issuedAt: nowIso(),
    });
    pushAlert(ctx, {
      agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'Agent Management',
      description: `One-time local-uninstall unlock token issued for "${agent.name}" by ${req.auth?.email || 'operator'} (expires in ${ttlMinutes} minutes).`,
      level: 7, ruleId: '80123', rule: 'Agent Unlock Token Issued',
    });
    ctx.saveState();
    return res.status(201).json({ success: true, token, expiresAt: unlockTokens[unlockTokens.length - 1].expiresAt, agentId: agent.id });
  });
  app.post('/api/agents/:id/unlock/verify', (req: any, res: any) => {
    const agent = findAgent(ctx, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!requireAgentSelf(req, res, agent)) return;
    const presented = String(req.body?.token || '');
    const hash = crypto.createHash('sha256').update(presented).digest('hex');
    const record = unlockTokens.find((t) => t.agentId === agent.id && !t.used &&
      String(t.tokenHash).length === hash.length &&
      crypto.timingSafeEqual(Buffer.from(String(t.tokenHash)), Buffer.from(hash)));
    if (!record || Date.parse(record.expiresAt) <= Date.now())
      return res.json({ valid: false });
    record.used = true;
    pushAlert(ctx, {
      agentId: agent.id, agentName: agent.name, instanceId: agent.instanceId || 'default', tactic: 'Agent Management',
      description: `Unlock token redeemed for local uninstall of "${agent.name}".`,
      level: 7, ruleId: '80124', rule: 'Agent Unlock Token Redeemed',
    });
    // The daemon removes itself after redeeming; finalize the console
    // record the same way as a console delete (tombstone + revoke).
    finalizeRemoval(ctx, agent, record.issuedBy || 'unlock token',
      'unlock token redeemed');
    ctx.saveState();
    return res.json({ valid: true });
  });

  app.post('/api/agents/:id/uninstall', removeDevice);
  app.get('/api/agents/:id/quarantine', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    return res.json({ entries: agent.quarantine || [], reportedCount: agent.quarantineCount ?? (agent.quarantine || []).length });
  });
  app.post('/api/agents/:id/quarantine', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const agent = findAgentScoped(ctx, req, req.params.id);
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    if (!req.body?.path) return res.status(400).json({ error: 'path is required' });
    const cmd = await queueAndWait(ctx, agent, 'quarantine_file', { path: req.body.path }, req.body?.waitSec ?? 30, req.auth?.email || '');
    return commandResponse(ctx, res, cmd, { agent: enrichAgent(ctx, agent) });
  });
  for (const action of ['restore', 'delete'] as const) {
    app.post(`/api/agents/:id/quarantine/:quarantineId/${action}`, async (req: any, res: any) => {
      if (!requireAdmin(req, res)) return;
      const agent = findAgentScoped(ctx, req, req.params.id);
      if (!agent) return res.status(404).json({ error: 'Agent not found' });
      const cmd = await queueAndWait(ctx, agent, action === 'restore' ? 'quarantine_restore' : 'quarantine_delete',
        { id: req.params.quarantineId }, req.body?.waitSec ?? 30, req.auth?.email || '');
      return commandResponse(ctx, res, cmd, { agent: enrichAgent(ctx, agent) });
    });
  }

  // --- Phase 3: FIM + footholds + live-query packs ---
  app.get('/api/live-query/packs', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    return res.json(LIVE_QUERY_PACKS);
  });
  app.get('/api/live-query/tables', (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    return res.json({ tables: ['processes', 'packages', 'services', 'listening_ports',
      'network_connections', 'process_open_sockets', 'users', 'system_info', 'interfaces',
      'routes', 'mounts', 'logged_in_users', 'persistence', 'startup_items',
      'scheduled_tasks', 'quarantine', 'fim_status', 'fim_events', 'hash', 'file',
      'shadow_copies', 'dns_cache'],
      grammar: 'SELECT cols|*|COUNT(*) FROM table [WHERE col op value [AND ...]] [ORDER BY col [ASC|DESC]] [LIMIT n] [OFFSET n]; op: = != <> > >= < <= LIKE IN (...)' });
  });
  for (const action of ['baseline', 'check', 'status'] as const) {
    app.post(`/api/agents/:id/fim/${action}`, async (req: any, res: any) => {
      if (action === 'baseline' ? !requireAdmin(req, res) : !requireOperator(req, res)) return;
      const agent = findAgentScoped(ctx, req, req.params.id);
      if (!agent) return res.status(404).json({ error: 'Agent not found' });
      const cmd = await queueAndWait(ctx, agent, `fim_${action}`,
        action === 'baseline' && Array.isArray(req.body?.paths) ? { paths: req.body.paths.slice(0, 100) } : {},
        req.body?.waitSec ?? 30, req.auth?.email || '');
      return commandResponse(ctx, res, cmd, { agent: enrichAgent(ctx, agent) });
    });
  }
  app.post('/api/huntress/footholds/scan', async (req: any, res: any) => {
    if (!requireOperator(req, res)) return;
    const targets: string[] = Array.isArray(req.body?.targetAgents)
      ? req.body.targetAgents.slice(0, 50).map(String) : [];
    const agents = targets.length
      ? targets.map((t) => findAgentScoped(ctx, req, t)).filter(Boolean)
      : ctx.getAgents().filter((a) => isAgentOnline(a) && (!ctx.inScope || ctx.inScope(req, a)));
    if (!agents.length)
      return res.status(409).json({ success: false,
        error: targets.length ? 'None of the target agents exist.' : 'No online agents to scan for footholds. Deploy an agent first.' });
    const perAgent: any[] = [];
    for (const agent of agents) {
      const cmd = await queueAndWait(ctx, agent, 'persistence_scan', {},
        req.body?.waitSec ?? 45, req.auth?.email || '');
      perAgent.push({ agentId: agent.id, agentName: agent.name, status: cmd.status,
        footholds: cmd.result?.footholds?.length ?? null,
        suspicious: cmd.result?.footholds?.filter((f: any) => f.status === 'Suspicious').length ?? null,
        ...(cmd.error ? { error: cmd.error } : {}) });
    }
    const completed = perAgent.filter((x) => x.status === 'completed').length;
    return res.json({ success: completed > 0, perAgent,
      footholds: (ctx.getFootholds?.() || [])
        .filter((f: any) => !ctx.inScope || ctx.inScope(req, f)) });
  });
  // Real foothold quarantine (was 501): admin-only, runs on the agent via
  // the command channel; the record flips to Quarantined only when the
  // agent confirms it disabled the persistence entry / quarantined the file.
  app.post('/api/huntress/footholds/:id/quarantine', async (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const store = ctx.getFootholds?.() || [];
    const fh = store.find((x: any) => x.id === req.params.id &&
      (!ctx.inScope || ctx.inScope(req, x)));
    if (!fh) return res.status(404).json({ error: 'Foothold not found' });
    if (fh.status === 'Quarantined' && fh.present === false)
      return res.status(409).json({ error: 'Foothold is already quarantined and no longer present on the agent.' });
    const agent = findAgentScoped(ctx, req, fh.agentId);
    if (!agent) return res.status(404).json({ error: 'Agent for this foothold no longer exists' });
    if (!isAgentOnline(agent))
      return res.status(409).json({ success: false, offline: true,
        error: `Agent "${agent.name}" is offline; foothold quarantine runs on the endpoint and cannot be faked server-side. Reconnect the agent and retry.` });
    const cmd = await queueAndWait(ctx, agent, 'foothold_quarantine', {
      footholdId: fh.id, location: fh.location, mechanism: fh.mechanism,
      command: fh.command, executablePath: fh.executablePath,
    }, req.body?.waitSec ?? 45, req.auth?.email || '');
    if (cmd.status === 'failed')
      return res.status(502).json({ success: false, command: cmd, foothold: fh,
        error: cmd.error || 'agent foothold quarantine failed' });
    if (cmd.status !== 'completed')
      return res.status(202).json({ success: true, queued: true, command: cmd, foothold: fh,
        message: 'Foothold quarantine queued; record updates when the agent acks.' });
    const alert = ctx.getAlerts().find((a: any) => a.ruleId === '90510' && a.agentId === agent.id);
    return res.json({ success: true, command: cmd, foothold: fh, alert: alert || null });
  });

  return {
    enroll, heartbeat, createAgent, scan, isolate, xdrAction, liveQuery,
    removeDevice, installerShHandler, installerPs1Handler, installerCmdHandler,
    inventoryGet, inventoryPost,
  };
}

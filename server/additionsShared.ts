// Shared plumbing for the approved-additions workstream (ransomware
// canary/rollback, identity monitoring, vuln+patch, dark-web monitoring,
// phishing simulation/training, shadow-IT discovery, monthly client
// report, cyber-insurance readiness). State persists as one app_state KV
// value through the existing DB layer (see suitesStore.KvStore), so no
// server.ts snapshot changes are needed.
import crypto from 'crypto';
import { KvStore, uid, nowIso, cleanStr, cleanStrArray } from './suitesStore';
import type { AgentChannelContext } from './agentChannel';

export { uid, nowIso, cleanStr, cleanStrArray };

export interface AdditionsContext extends AgentChannelContext {
  getVulns: () => any[];
  getConfig: () => { systemConfig: any; integrationsConfig: any };
  audit: (req: any, action: string, detail: string) => void;
}

export interface AdditionsState {
  canaries: any[];        // deployed canary sets per agent
  canaryEvents: any[];    // trigger / mass-encryption events
  snapshots: any[];       // agent-side protected-copy snapshots (metadata)
  identity: {
    connectors: any[];    // AD / M365 / generic webhook+syslog connectors
    events: any[];        // normalized identity events (capped)
    users: Record<string, any>; // last-seen state per user for detections
    privilegedRequests?: any[]; // just-in-time privileged-access workflow records
    memberships?: any[];    // group-membership records for attack-path graph
    revocations?: any[];    // session-revocation actions (performed or not)
  };
  vulnScans: any[];
  patchJobs: any[];
  darkweb: {
    config: { apiKey: string; baseUrl: string; userAgent: string };
    domains: any[];
    checks: any[];
  };
  phishing: {
    templates: any[];
    campaigns: any[];
    training: any[];
    completions: any[];
  };
  shadow: { scans: any[]; assets: any[]; saas: any[] };
  reports: { schedules: any[]; generated: any[] };
  insurance: { answers: Record<string, any>; assessments: any[] };
}

export const store = new KvStore<AdditionsState>('additions_v1', () => ({
  canaries: [], canaryEvents: [], snapshots: [],
  identity: { connectors: [], events: [], users: {}, privilegedRequests: [],
    memberships: [], revocations: [] },
  vulnScans: [], patchJobs: [],
  darkweb: { config: { apiKey: '', baseUrl: 'https://haveibeenpwned.com/api/v3', userAgent: 'Cyverax Horus Shield' }, domains: [], checks: [] },
  phishing: { templates: [], campaigns: [], training: [], completions: [] },
  shadow: { scans: [], assets: [], saas: [] },
  reports: { schedules: [], generated: [] },
  insurance: { answers: {}, assessments: [] },
}));

let ctxRef: AdditionsContext | null = null;
export function setAdditionsContext(ctx: AdditionsContext) { ctxRef = ctx; }
export function getCtx(): AdditionsContext {
  if (!ctxRef) throw new Error('additions context not initialized');
  return ctxRef;
}

// Phase 9B: additions direct alerts (identity/canary/dark-web/phishing/
// shadow-IT/vuln) are exception-checked exactly like ingest and
// agent-channel alerts. Callers pass `exceptionContext` with the true
// per-path fields (identity user is not a host, dark-web target is a
// user/domain, shadow-IT IPs are checked per asset). Returns true when
// stored, false when an approved exception suppressed it -- callers
// that also open a case or auto-act must key off this so a suppressed
// detection does not page a human through the side door. The
// underlying record (identity/canary event, breach check, campaign
// click, shadow scan) remains as evidence either way.
export function pushAlert(alert: any): boolean {
  const ctx = getCtx();
  if (!alert.instanceId && alert.agentId)
    alert.instanceId = ctx.getAgents().find((a) => a.id === alert.agentId)?.instanceId || 'default';
  const candidate: any = {
    id: `al-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    time: new Date().toTimeString().split(' ')[0],
    timestamp: nowIso().replace('T', ' ').substring(0, 19),
    technique: '', tactic: '', level: 3, ruleId: '', rule: '',
    ...alert,
    instanceId: alert.instanceId || 'default',
    agent: alert.agentName || alert.agent || '',
    Mitre: alert.technique || alert.Mitre || '',
  };
  if (ctx.exceptionSuppressesAlert?.(candidate)) return false;
  delete candidate.exceptionContext;
  delete candidate.exceptionChecked;
  delete candidate.systemNotice;
  ctx.getAlerts().unshift(candidate);
  return true;
}
export function pushCase(title: string, description: string, agent: any, severity = 'High', instanceId?: string) {
  getCtx().getCases().unshift({
    id: `case-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
    title, description, severity, status: 'Open',
    agentId: agent?.id || '', agentName: agent?.name || '',
    instanceId: instanceId || agent?.instanceId || 'default',
    createdAt: nowIso(), source: 'eyeofhorus-additions',
  });
}

export function esc(s: any): string {
  return String(s ?? '').replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c] as string));
}
export function haversineKm(a: { lat: number; lon: number }, b: { lat: number; lon: number }): number {
  const R = 6371, dLat = (b.lat - a.lat) * Math.PI / 180, dLon = (b.lon - a.lon) * Math.PI / 180;
  const h = Math.sin(dLat / 2) ** 2 +
    Math.cos(a.lat * Math.PI / 180) * Math.cos(b.lat * Math.PI / 180) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}
export function sha256Hex(v: string): string {
  return crypto.createHash('sha256').update(v).digest('hex');
}
export function timingSafeEqualStr(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  return crypto.timingSafeEqual(Buffer.from(sha256Hex(a)), Buffer.from(sha256Hex(b)));
}
/** Dotted-version compare for package/CVE fixed-version checks. Returns -1/0/1, or null if unparseable. */
export function compareVersions(a: string, b: string): number | null {
  const norm = (v: string) => String(v || '').replace(/^[0-9]+:/, '').split(/[-+~]/)[0]
    .split('.').map((p) => (/^\d+$/.test(p) ? Number(p) : NaN));
  const pa = norm(a), pb = norm(b);
  if (!pa.length || pa.some(isNaN) || pb.some(isNaN)) return null;
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return 0;
}
export const isAdmin = (req: any) => req.auth?.role === 'admin';
export function requireOperator(req: any, res: any): boolean {
  if (req.auth?.agent && !req.auth?.uid) {
    res.status(403).json({ error: 'Operator session required for this action' });
    return false;
  }
  return true;
}

// --- Tenant scoping (Workstream E) ------------------------------------------
// Records created before instance stamping have no instanceId and belong
// to 'default' only; they are never visible to other tenants.
export const recInstance = (r: any): string => String(r?.instanceId || 'default');
export function reqInstance(req: any): string {
  // Phase 47: 'all' for a multi-workspace client admin must never fall
  // back to the master ('default') workspace; use its first allowed
  // workspace (body instanceId honoured only inside the allowed set).
  if (req?.instanceId && req.instanceId !== 'all') return req.instanceId;
  const allowed: string[] = req?.allowedInstances?.length ? req.allowedInstances
    : (req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
  const want = typeof req?.body?.instanceId === 'string' ? req.body.instanceId : '';
  return want && (req?.auth?.masterAdmin === true || allowed.includes(want))
    ? want : allowed[0];
}
/** Phase 47: retain at most `cap` newest records per instance (list is
 *  newest-first). A global slice let one tenant's volume evict another
 *  tenant's evidence; per-instance retention never does. */
export function capPerInstance<T extends { instanceId?: string }>(
  list: T[], cap: number): T[] {
  const kept = new Map<string, number>();
  return (list || []).filter((r) => {
    const inst = recInstance(r);
    const n = (kept.get(inst) || 0) + 1;
    kept.set(inst, n);
    return n <= cap;
  });
}
export function inScopeAdd(req: any, r: any): boolean {
  if (req?.instanceId === 'all')
    return !req.allowedInstances || req.allowedInstances.includes(recInstance(r));
  return recInstance(r) === reqInstance(req);
}
export const scopedAdd = (req: any, list: any[]) => (list || []).filter((r) => inScopeAdd(req, r));
/** Instance to stamp on a new record: body value honoured only for a
 *  super-admin viewing 'all'; tenant operators write to their own tenant. */
export function createInstanceAdd(req: any, requested?: unknown): string {
  const want = typeof requested === 'string' && /^[A-Za-z0-9._-]{1,100}$/.test(requested) ? requested : '';
  if (req?.auth?.masterAdmin === true && req?.instanceId === 'all') return want || 'default';
  if (req?.instanceId && req.instanceId !== 'all') return req.instanceId;
  const allowed: string[] = req?.allowedInstances?.length ? req.allowedInstances
    : (req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
  return want && allowed.includes(want) ? want : allowed[0];
}
export function findAgentScopedAdd(req: any, id: string): any | undefined {
  const agent = getCtx().getAgents().find((a) => a.id === id || a.name === id);
  if (!agent) return undefined;
  const ctx: any = getCtx();
  if (ctx.inScope) return ctx.inScope(req, agent) ? agent : undefined;
  return inScopeAdd(req, agent) ? agent : undefined;
}

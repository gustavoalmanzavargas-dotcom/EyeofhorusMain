// Asset register depth (Phase 12).
//
// One tenant-scoped register unified live from the sources the console
// already holds -- enrolled agents (+ their reported inventory identity
// signals), MDM devices, shadow-IT discovered assets -- plus operator
// manual / CSV-imported records persisted here. Nothing is copied into a
// second inventory that can drift: agent/MDM/shadow rows are read from
// their owning stores on every request, and this module persists only
// (a) manual/imported records, (b) operator profile overrides
// (owner/criticality/tags/lifecycle/notes) keyed by identity signals so
// they survive source churn, and (c) the per-tenant stale threshold.
//
// Dedupe: records in the same tenant are unioned when they share an
// identity signal -- serial, machineId, or MAC (strong); a non-generic
// hostname (medium); or an IP when at least one side is a discovered /
// imported record (shadow-IT or manual), never agent-vs-agent or
// MDM-vs-MDM on IP alone (NAT/DHCP reuse must not merge two managed
// devices). Every merged entry reports which signals matched and a
// dedupe confidence; unmatched fields stay empty/unknown, never invented.
//
// Stale: an entry is stale when its newest last-seen across sources is
// older than the tenant threshold (default 30 days), or it has never
// been seen and was first recorded longer ago than the threshold.
// Retired/decommissioned lifecycle entries are not flagged stale.
// Manual/imported lastSeenAt is operator-supplied and labelled as such.
import crypto from 'crypto';
import { KvStore, nowIso, cleanStr, cleanStrArray, uid } from './suitesStore';
import {
  store as additionsStore, recInstance, inScopeAdd, scopedAdd,
  createInstanceAdd, requireOperator,
} from './additionsShared';
import { listMdmDevicesForAssets } from './mdm';
import { listExposureAssetProfiles } from './exposure';

export interface AssetsRegisterContext {
  getAgents: () => any[];
  getInventories: () => Record<string, any>;
  inScope: (req: any, rec: any) => boolean;
  scoped: (req: any, list: any[]) => any[];
  audit: (req: any, action: string, detail?: string) => void;
}

export const CRITICALITIES = ['critical', 'high', 'medium', 'low', 'unknown'];
export const LIFECYCLES = ['in-service', 'spare', 'maintenance', 'retired',
  'decommissioned', 'unknown'];
const DEFAULT_STALE_DAYS = 30;

interface ManualAsset {
  id: string; instanceId: string; origin: 'manual' | 'csv-import';
  name: string; hostname: string; ip: string; mac: string; serial: string;
  machineId: string; os: string; assetType: string;
  owner: string; criticality: string; tags: string[];
  lifecycleStatus: string; notes: string;
  firstSeenAt: string; lastSeenAt: string | null; // operator-supplied
  createdAt: string; updatedAt: string; createdBy: string;
}
interface ProfileOverride {
  id: string; instanceId: string; matchKeys: string[];
  owner?: string; criticality?: string; tags?: string[];
  lifecycleStatus?: string; notes?: string;
  updatedAt: string; updatedBy: string;
}
interface RegisterState {
  manual: ManualAsset[];
  overrides: ProfileOverride[];
  staleDaysByInstance: Record<string, number>;
}
const store = new KvStore<RegisterState>('assets_register_v1', () => ({
  manual: [], overrides: [], staleDaysByInstance: {},
}));
function normalize(s: RegisterState): RegisterState {
  s.manual ||= []; s.overrides ||= []; s.staleDaysByInstance ||= {};
  return s;
}

// --- Identity-signal normalization -----------------------------------------
const GENERIC_HOSTNAMES = new Set(['localhost', 'unknown', 'unnamed device',
  'device', 'host', 'pc', 'desktop', 'laptop', 'android', 'iphone', 'ipad']);
const normHost = (v: unknown): string => {
  const h = cleanStr(v, 255).toLowerCase().replace(/\.$/, '');
  const short = h.split('.')[0];
  if (!h || GENERIC_HOSTNAMES.has(h) || GENERIC_HOSTNAMES.has(short)) return '';
  return h;
};
const normSerial = (v: unknown): string => {
  const s = cleanStr(v, 200).toUpperCase().replace(/[\s-]/g, '');
  // Placeholder serials reported by firmware must not merge fleets.
  if (!s || ['UNKNOWN', 'NONE', 'NA', 'NOTAPPLICABLE', 'TOBEFILLEDBYOEM',
    'DEFAULTSTRING', 'SYSTEMSERIALNUMBER', '0', '00000000'].includes(s)) return '';
  return s;
};
const normMac = (v: unknown): string => {
  const hex = cleanStr(v, 50).toLowerCase().replace(/[^0-9a-f]/g, '');
  if (!/^[0-9a-f]{12}$/.test(hex)) return '';
  if (hex === '000000000000' || hex === 'ffffffffffff') return '';
  // Locally-administered / randomized MACs still identify one interface
  // at a point in time; keep them, confidence is reported honestly.
  return hex.match(/.{2}/g)!.join(':');
};
const normIp = (v: unknown): string => {
  const s = cleanStr(v, 100).toLowerCase();
  return /^[0-9a-f:.]+$/.test(s) && (s.includes('.') || s.includes(':')) ? s : '';
};
const normId = (v: unknown): string => cleanStr(v, 200).toLowerCase();
const parseTime = (v: unknown): number | null => {
  if (!v) return null;
  const t = new Date(String(v)).getTime();
  return Number.isFinite(t) ? t : null;
};
const isoOrNull = (t: number | null): string | null =>
  t === null ? null : new Date(t).toISOString();

// --- Source records ----------------------------------------------------------
interface SourceRec {
  source: 'agent' | 'mdm' | 'shadow-it' | 'manual' | 'csv-import';
  sourceId: string; instanceId: string;
  name: string; hostname: string; os: string; assetType: string;
  status: string; managed: boolean;
  owner: string; criticality: string; tags: string[];
  lifecycleStatus: string; notes: string;
  serials: string[]; machineIds: string[]; macs: string[];
  hostnames: string[]; ips: string[];
  firstSeenAt: number | null; lastSeenAt: number | null;
  openPorts?: number[]; mdmCompliant?: boolean | null;
  lastSeenSource: string;
}
const uniq = (xs: string[]) => [...new Set(xs.filter(Boolean))];

function agentRec(agent: any, inventory: any, profile: any): SourceRec {
  const inv = inventory || {};
  const macs = uniq((inv.network || []).map((n: any) => normMac(n?.mac)));
  const ips = uniq([normIp(agent.ip),
    ...(inv.network || []).map((n: any) => normIp(n?.address))]);
  const serials = uniq([
    normSerial(agent.serial), normSerial(agent.serialNumber),
    ...(inv.hardware || []).map((h: any) =>
      normSerial(h?.serial || h?.serialNumber)),
  ]);
  return {
    source: 'agent', sourceId: String(agent.id),
    instanceId: recInstance(agent),
    name: cleanStr(agent.name, 200) || cleanStr(agent.hostname, 200),
    hostname: normHost(agent.hostname || agent.name),
    os: cleanStr(agent.os, 200), assetType: 'endpoint',
    status: cleanStr(agent.status, 50) || 'unknown', managed: true,
    owner: cleanStr(agent.owner, 200),
    criticality: profile?.criticality || 'unknown',
    tags: cleanStrArray(agent.tags, 50, 80),
    lifecycleStatus: 'unknown', notes: '',
    serials, machineIds: uniq([normId(agent.machineId)]), macs,
    hostnames: uniq([normHost(agent.hostname), normHost(agent.name)]), ips,
    firstSeenAt: parseTime(agent.dateAdded),
    lastSeenAt: parseTime(agent.lastSeen),
    lastSeenSource: agent.lastSeen ? 'agent heartbeat/inventory' : 'never reported',
  };
}
function mdmRec(d: any): SourceRec {
  const inv = d.identity || {};
  return {
    source: 'mdm', sourceId: String(d.id), instanceId: recInstance(d),
    name: cleanStr(d.name, 200),
    hostname: normHost(inv.hostname || d.name),
    os: [cleanStr(d.platform, 50), cleanStr(d.osVersion, 50)]
      .filter(Boolean).join(' '),
    assetType: 'mobile-device',
    status: d.retired ? 'retired' : 'enrolled', managed: true,
    owner: cleanStr(d.owner, 200), criticality: 'unknown', tags: [],
    lifecycleStatus: d.retired ? 'retired' : 'unknown', notes: '',
    serials: uniq([normSerial(d.serial), normSerial(inv.serial)]),
    machineIds: uniq([normId(inv.machineId), normId(inv.deviceId)]),
    macs: uniq([normMac(inv.mac), normMac(inv.macAddress),
      normMac(inv.wifiMac), normMac(inv.ethernetMac)]),
    hostnames: uniq([normHost(inv.hostname), normHost(d.name)]),
    ips: uniq([normIp(inv.ip), normIp(inv.ipAddress)]),
    firstSeenAt: parseTime(d.enrolledAt),
    lastSeenAt: parseTime(d.lastCheckinAt),
    mdmCompliant: typeof d.compliant === 'boolean' ? d.compliant : null,
    lastSeenSource: d.lastCheckinAt ? 'MDM check-in' : 'never checked in',
  };
}
function shadowRec(a: any): SourceRec {
  return {
    source: 'shadow-it', sourceId: String(a.id), instanceId: recInstance(a),
    name: cleanStr(a.hostname, 200) || cleanStr(a.agentName, 200) ||
      cleanStr(a.ip, 100),
    hostname: normHost(a.hostname || a.agentName),
    os: cleanStr(a.os, 200), assetType: 'discovered-host',
    status: a.managed ? 'managed (per scan)' : 'unmanaged', managed: !!a.managed,
    owner: '', criticality: 'unknown', tags: [],
    lifecycleStatus: 'unknown', notes: '',
    serials: uniq([normSerial(a.serial)]),
    machineIds: uniq([normId(a.machineId)]),
    macs: uniq([normMac(a.mac), normMac(a.macAddress)]),
    hostnames: uniq([normHost(a.hostname), normHost(a.agentName)]),
    ips: uniq([normIp(a.ip)]),
    firstSeenAt: parseTime(a.firstSeenAt),
    lastSeenAt: parseTime(a.lastSeenAt),
    openPorts: Array.isArray(a.openPorts)
      ? a.openPorts.map(Number).filter((p: number) => p > 0 && p < 65536) : [],
    lastSeenSource: 'shadow-IT discovery scan',
  };
}
function manualRec(m: ManualAsset): SourceRec {
  return {
    source: m.origin, sourceId: m.id, instanceId: recInstance(m),
    name: m.name, hostname: normHost(m.hostname || m.name), os: m.os,
    assetType: m.assetType || 'asset', status: 'recorded', managed: false,
    owner: m.owner, criticality: m.criticality || 'unknown',
    tags: m.tags || [], lifecycleStatus: m.lifecycleStatus || 'unknown',
    notes: m.notes,
    serials: uniq([normSerial(m.serial)]),
    machineIds: uniq([normId(m.machineId)]),
    macs: uniq([normMac(m.mac)]),
    hostnames: uniq([normHost(m.hostname), normHost(m.name)]),
    ips: uniq([normIp(m.ip)]),
    firstSeenAt: parseTime(m.firstSeenAt),
    lastSeenAt: parseTime(m.lastSeenAt),
    lastSeenSource: m.lastSeenAt
      ? 'operator-supplied (manual/CSV record)' : 'not recorded',
  };
}

// --- Dedupe (union-find within one tenant) -----------------------------------
const STRONG: Array<[keyof SourceRec, string]> = [
  ['serials', 'serial'], ['machineIds', 'machineId'], ['macs', 'mac'],
];
function matchSignals(a: SourceRec, b: SourceRec): string[] {
  const hits: string[] = [];
  for (const [field, label] of STRONG) {
    const bs = new Set(b[field] as string[]);
    if ((a[field] as string[]).some((v) => bs.has(v))) hits.push(label);
  }
  if (a.hostnames.some((h) => b.hostnames.includes(h))) hits.push('hostname');
  const discovered = (r: SourceRec) =>
    r.source === 'shadow-it' || r.source === 'manual' || r.source === 'csv-import';
  if ((discovered(a) || discovered(b)) &&
      a.ips.some((ip) => b.ips.includes(ip))) hits.push('ip');
  return hits;
}
const matchKeysOf = (recs: SourceRec[]): string[] => uniq(recs.flatMap((r) => [
  `src:${r.source}:${r.sourceId}`,
  ...r.serials.map((v) => `serial:${v}`),
  ...r.machineIds.map((v) => `machineId:${v}`),
  ...r.macs.map((v) => `mac:${v}`),
  ...r.hostnames.map((v) => `hostname:${v}`),
  ...r.ips.map((v) => `ip:${v}`),
]));
// Profile overrides key on source refs + strong/hostname signals only.
// IP is excluded: two managed assets behind one NAT address do not merge
// in the register, so an IP-keyed override must not bleed across them.
const overrideKeysOf = (recs: SourceRec[]): string[] =>
  matchKeysOf(recs).filter((k) => !k.startsWith('ip:'));

export interface RegisterEntry { [k: string]: any }

function buildEntries(recs: SourceRec[], state: RegisterState,
                      staleDaysFor: (instanceId: string) => number,
                      now = Date.now()): RegisterEntry[] {
  const parent = recs.map((_, i) => i);
  const find = (i: number): number =>
    parent[i] === i ? i : (parent[i] = find(parent[i]));
  const matched = new Map<string, Set<string>>(); // root-pair evidence
  for (let i = 0; i < recs.length; i++) {
    for (let j = i + 1; j < recs.length; j++) {
      if (recs[i].instanceId !== recs[j].instanceId) continue; // never cross-tenant
      const hits = matchSignals(recs[i], recs[j]);
      if (!hits.length) continue;
      const ri = find(i), rj = find(j);
      if (ri !== rj) parent[rj] = ri;
      const key = `${Math.min(i, j)}:${Math.max(i, j)}`;
      matched.set(key, new Set(hits));
    }
  }
  const groups = new Map<number, number[]>();
  recs.forEach((_, i) => {
    const r = find(i);
    groups.set(r, [...(groups.get(r) || []), i]);
  });
  const entries: RegisterEntry[] = [];
  for (const idxs of groups.values()) {
    const group = idxs.map((i) => recs[i]);
    const instanceId = group[0].instanceId;
    const signals = new Set<string>();
    for (const i of idxs) for (const j of idxs) {
      if (i >= j) continue;
      matched.get(`${i}:${j}`)?.forEach((s) => signals.add(s));
    }
    const keys = matchKeysOf(group);
    const overrideKeys = overrideKeysOf(group);
    const override = state.overrides.find((o) =>
      recInstance(o) === instanceId &&
      o.matchKeys.some((k) => overrideKeys.includes(k)));
    const pick = <T,>(fn: (r: SourceRec) => T, usable: (v: T) => boolean): T | undefined => {
      // Managed sources first (agent, then MDM), then discovered/imported.
      const order = ['agent', 'mdm', 'shadow-it', 'manual', 'csv-import'];
      const sorted = [...group].sort((x, y) =>
        order.indexOf(x.source) - order.indexOf(y.source));
      for (const r of sorted) { const v = fn(r); if (usable(v)) return v; }
      return undefined;
    };
    const firstSeen = group.map((r) => r.firstSeenAt)
      .filter((t): t is number => t !== null);
    const lastSeen = group.map((r) => r.lastSeenAt)
      .filter((t): t is number => t !== null);
    const lastSeenAt = lastSeen.length ? Math.max(...lastSeen) : null;
    const firstSeenAt = firstSeen.length ? Math.min(...firstSeen) : null;
    const lifecycleStatus = override?.lifecycleStatus ||
      pick((r) => r.lifecycleStatus, (v) => v !== 'unknown') || 'unknown';
    const staleAfterDays = staleDaysFor(instanceId);
    const ageBasis = lastSeenAt ?? firstSeenAt;
    const ageDays = ageBasis === null ? null
      : Math.floor((now - ageBasis) / 86400000);
    const retired = lifecycleStatus === 'retired' ||
      lifecycleStatus === 'decommissioned';
    const isStale = !retired && ageDays !== null && ageDays > staleAfterDays;
    const idSeed = `${instanceId}|${[...keys].sort().join('|')}`;
    entries.push({
      id: `asset-${crypto.createHash('sha256').update(idSeed).digest('hex').slice(0, 20)}`,
      instanceId,
      name: pick((r) => r.name, Boolean) || '',
      hostname: pick((r) => r.hostname, Boolean) || '',
      os: pick((r) => r.os, Boolean) || '',
      assetType: pick((r) => r.assetType, Boolean) || 'asset',
      managed: group.some((r) => r.managed),
      owner: override?.owner ?? pick((r) => r.owner, Boolean) ?? '',
      criticality: override?.criticality ||
        pick((r) => r.criticality, (v) => v !== 'unknown') || 'unknown',
      tags: uniq([...(override?.tags || []),
        ...group.flatMap((r) => r.tags)]),
      lifecycleStatus,
      notes: override?.notes ?? pick((r) => r.notes, Boolean) ?? '',
      profileUpdatedAt: override?.updatedAt || null,
      profileUpdatedBy: override?.updatedBy || null,
      identity: {
        serials: uniq(group.flatMap((r) => r.serials)),
        machineIds: uniq(group.flatMap((r) => r.machineIds)),
        macs: uniq(group.flatMap((r) => r.macs)),
        hostnames: uniq(group.flatMap((r) => r.hostnames)),
        ips: uniq(group.flatMap((r) => r.ips)),
      },
      sources: group.map((r) => ({
        source: r.source, sourceId: r.sourceId, name: r.name,
        status: r.status, managed: r.managed,
        firstSeenAt: isoOrNull(r.firstSeenAt),
        lastSeenAt: isoOrNull(r.lastSeenAt),
        lastSeenSource: r.lastSeenSource,
        ...(r.openPorts?.length ? { openPorts: r.openPorts } : {}),
        ...(r.mdmCompliant !== undefined ? { mdmCompliant: r.mdmCompliant } : {}),
      })),
      sourceCount: group.length,
      deduped: group.length > 1,
      dedupeSignals: [...signals],
      dedupeConfidence: group.length === 1 ? 'single-source'
        : [...signals].some((s) => ['serial', 'machineId', 'mac'].includes(s))
          ? 'high' : 'medium',
      firstSeenAt: isoOrNull(firstSeenAt),
      lastSeenAt: isoOrNull(lastSeenAt),
      stale: {
        isStale, staleAfterDays, ageDays,
        reason: retired ? `lifecycle is ${lifecycleStatus}; not flagged stale`
          : ageDays === null ? 'no first/last-seen evidence recorded'
          : isStale
            ? `${lastSeenAt === null ? 'never seen; first recorded' : 'last seen'} ${ageDays} day(s) ago, threshold ${staleAfterDays} day(s)`
            : `seen within the ${staleAfterDays}-day threshold`,
      },
    });
  }
  return entries.sort((a, b) =>
    Number(b.stale.isStale) - Number(a.stale.isStale) ||
    String(a.name).localeCompare(String(b.name)));
}

// --- CSV (RFC 4180) -----------------------------------------------------------
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [], cell = '', quoted = false;
  const src = text.replace(/^\uFEFF/, '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') { cell += '"'; i++; } else quoted = false;
      } else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(cell); cell = '';
      if (row.some((v) => v.trim() !== '')) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((v) => v.trim() !== '')) rows.push(row);
  return rows;
}
const csvCell = (v: unknown): string => {
  let s = String(v ?? '');
  // Spreadsheet formula-injection guard.
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
const EXPORT_COLUMNS = ['name', 'hostname', 'ip', 'mac', 'serial', 'machineId',
  'os', 'assetType', 'owner', 'criticality', 'tags', 'lifecycleStatus',
  'managed', 'sources', 'firstSeenAt', 'lastSeenAt', 'stale', 'notes',
  'instanceId'] as const;
function entryToCsvRow(e: RegisterEntry): string[] {
  const byCol: Record<string, string> = {
    name: e.name, hostname: e.hostname, ip: e.identity.ips.join(';'),
    mac: e.identity.macs.join(';'), serial: e.identity.serials.join(';'),
    machineId: e.identity.machineIds.join(';'), os: e.os,
    assetType: e.assetType, owner: e.owner, criticality: e.criticality,
    tags: e.tags.join(';'), lifecycleStatus: e.lifecycleStatus,
    managed: String(e.managed),
    sources: e.sources.map((s: any) => `${s.source}:${s.sourceId}`).join(';'),
    firstSeenAt: e.firstSeenAt || '', lastSeenAt: e.lastSeenAt || '',
    stale: String(e.stale.isStale), notes: e.notes, instanceId: e.instanceId,
  };
  return EXPORT_COLUMNS.map((c) => byCol[c] ?? '');
}

// --- Validation helpers -------------------------------------------------------
function cleanTags(v: unknown): string[] {
  const raw = Array.isArray(v) ? v
    : typeof v === 'string' ? v.split(/[;,]/) : [];
  return uniq(raw.map((t) => cleanStr(t, 80).toLowerCase())).slice(0, 50);
}
function validateProfile(body: any): { error?: string; patch: any } {
  const patch: any = {};
  if (body?.owner !== undefined) patch.owner = cleanStr(body.owner, 200);
  if (body?.criticality !== undefined) {
    const c = cleanStr(body.criticality, 20).toLowerCase();
    if (!CRITICALITIES.includes(c))
      return { error: `criticality must be ${CRITICALITIES.join('|')}`, patch };
    patch.criticality = c;
  }
  if (body?.lifecycleStatus !== undefined) {
    const l = cleanStr(body.lifecycleStatus, 30).toLowerCase()
      .replace(/[\s_]+/g, '-');
    if (!LIFECYCLES.includes(l))
      return { error: `lifecycleStatus must be ${LIFECYCLES.join('|')}`, patch };
    patch.lifecycleStatus = l;
  }
  if (body?.tags !== undefined) patch.tags = cleanTags(body.tags);
  if (body?.notes !== undefined) patch.notes = cleanStr(body.notes, 2000);
  return { patch };
}
const wrap = (fn: (req: any, res: any) => Promise<void>) =>
  (req: any, res: any, next: any) => { fn(req, res).catch(next); };

export function registerAssetsRegisterRoutes(app: any,
                                             ctx: AssetsRegisterContext): void {
  async function collect(req: any, staleOverride?: number) {
    const state = normalize(await store.load());
    const additions = await additionsStore.load();
    const profiles = await listExposureAssetProfiles().catch(() => ({}));
    const mdmDevices = await listMdmDevicesForAssets().catch(() => []);
    const inventories = ctx.getInventories();
    const recs: SourceRec[] = [
      ...ctx.scoped(req, ctx.getAgents()).map((a: any) =>
        agentRec(a, inventories[a.id], (profiles as any)[a.id])),
      ...scopedAdd(req, mdmDevices).map(mdmRec),
      ...scopedAdd(req, additions.shadow?.assets || []).map(shadowRec),
      ...scopedAdd(req, state.manual).map(manualRec),
    ];
    const staleDaysFor = (instanceId: string) =>
      staleOverride ?? state.staleDaysByInstance[instanceId] ?? DEFAULT_STALE_DAYS;
    return { state, entries: buildEntries(recs, state, staleDaysFor) };
  }
  const staleOverrideOf = (req: any): number | undefined | null => {
    if (req.query?.staleAfterDays === undefined) return undefined;
    const n = Number(req.query.staleAfterDays);
    return Number.isFinite(n) && n >= 0 && n <= 3650 ? Math.floor(n) : null;
  };
  const summaryOf = (entries: RegisterEntry[]) => ({
    total: entries.length,
    managed: entries.filter((e) => e.managed).length,
    unmanaged: entries.filter((e) => !e.managed).length,
    stale: entries.filter((e) => e.stale.isStale).length,
    deduped: entries.filter((e) => e.deduped).length,
    bySource: Object.fromEntries(['agent', 'mdm', 'shadow-it', 'manual',
      'csv-import'].map((s) => [s, entries.filter((e) =>
        e.sources.some((x: any) => x.source === s)).length])),
    byCriticality: Object.fromEntries(CRITICALITIES.map((c) =>
      [c, entries.filter((e) => e.criticality === c).length])),
    byLifecycle: Object.fromEntries(LIFECYCLES.map((l) =>
      [l, entries.filter((e) => e.lifecycleStatus === l).length])),
    withoutOwner: entries.filter((e) => !e.owner).length,
  });
  const LIMITS = 'Register is unified live from agents, MDM devices, and ' +
    'shadow-IT scan records plus manual/CSV records; it creates no new ' +
    'discovery. Dedupe merges on serial/machineId/MAC (high confidence), ' +
    'non-generic hostname, or IP only against a discovered/imported ' +
    'record (medium) -- verify medium-confidence merges before acting. ' +
    'Stale is judged from recorded last-seen evidence only; a device ' +
    'that never reported has no last-seen to judge.';

  app.get('/api/assets-register', wrap(async (req, res) => {
    const staleOverride = staleOverrideOf(req);
    if (staleOverride === null)
      return res.status(400).json({ error: 'staleAfterDays must be 0-3650' });
    const { state, entries } = await collect(req, staleOverride);
    const q = cleanStr(req.query?.q, 200).toLowerCase();
    const source = cleanStr(req.query?.source, 30);
    const criticality = cleanStr(req.query?.criticality, 20).toLowerCase();
    const lifecycle = cleanStr(req.query?.lifecycleStatus, 30).toLowerCase();
    const owner = cleanStr(req.query?.owner, 200).toLowerCase();
    const tag = cleanStr(req.query?.tag, 80).toLowerCase();
    const stale = cleanStr(req.query?.stale, 10).toLowerCase();
    const filtered = entries.filter((e) =>
      (!q || JSON.stringify(e).toLowerCase().includes(q)) &&
      (!source || e.sources.some((s: any) => s.source === source)) &&
      (!criticality || e.criticality === criticality) &&
      (!lifecycle || e.lifecycleStatus === lifecycle) &&
      (!owner || e.owner.toLowerCase().includes(owner)) &&
      (!tag || e.tags.includes(tag)) &&
      (!stale || String(e.stale.isStale) === stale));
    const instanceId = req.instanceId && req.instanceId !== 'all'
      ? req.instanceId : 'default';
    res.json({
      assets: filtered, summary: summaryOf(entries),
      filteredCount: filtered.length,
      staleAfterDays: staleOverride ??
        state.staleDaysByInstance[instanceId] ?? DEFAULT_STALE_DAYS,
      staleAfterDaysInstanceId: instanceId, limits: LIMITS,
    });
  }));

  app.get('/api/assets-register/export.csv', wrap(async (req, res) => {
    const staleOverride = staleOverrideOf(req);
    if (staleOverride === null)
      return res.status(400).json({ error: 'staleAfterDays must be 0-3650' });
    const { entries } = await collect(req, staleOverride);
    const csv = [EXPORT_COLUMNS.join(','),
      ...entries.map((e) => entryToCsvRow(e).map(csvCell).join(','))]
      .join('\r\n') + '\r\n';
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition',
      'attachment; filename="asset-register.csv"');
    res.send(csv);
  }));

  app.put('/api/assets-register/settings', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const n = Number(req.body?.staleAfterDays);
    if (!Number.isFinite(n) || n < 0 || n > 3650)
      return res.status(400).json({ error: 'staleAfterDays must be 0-3650' });
    const instanceId = createInstanceAdd(req, req.body?.instanceId);
    await store.mutate((s) => {
      normalize(s).staleDaysByInstance[instanceId] = Math.floor(n);
    });
    ctx.audit(req, 'assets-register.settings',
      `${instanceId}: staleAfterDays=${Math.floor(n)}`);
    res.json({ success: true, instanceId, staleAfterDays: Math.floor(n) });
  }));

  // Create a manual register record (assets no source reports: printers,
  // network gear, spares). Dedupe still applies against live sources.
  app.post('/api/assets-register', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const name = cleanStr(req.body?.name, 200) ||
      cleanStr(req.body?.hostname, 200);
    if (!name)
      return res.status(400).json({ error: 'name (or hostname) is required' });
    const { error, patch } = validateProfile(req.body);
    if (error) return res.status(400).json({ error });
    const lastSeenAt = req.body?.lastSeenAt
      ? isoOrNull(parseTime(req.body.lastSeenAt)) : null;
    if (req.body?.lastSeenAt && !lastSeenAt)
      return res.status(400).json({ error: 'lastSeenAt must be a valid date/time' });
    const rec: ManualAsset = {
      id: uid('assetrec'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      origin: 'manual', name,
      hostname: cleanStr(req.body?.hostname, 255),
      ip: cleanStr(req.body?.ip, 100), mac: cleanStr(req.body?.mac, 50),
      serial: cleanStr(req.body?.serial, 200),
      machineId: cleanStr(req.body?.machineId, 200),
      os: cleanStr(req.body?.os, 200),
      assetType: cleanStr(req.body?.assetType, 80) || 'asset',
      owner: patch.owner || '', criticality: patch.criticality || 'unknown',
      tags: patch.tags || [], lifecycleStatus: patch.lifecycleStatus || 'unknown',
      notes: patch.notes || '',
      firstSeenAt: nowIso(), lastSeenAt,
      createdAt: nowIso(), updatedAt: nowIso(),
      createdBy: req.auth?.email || '',
    };
    await store.mutate((s) => { normalize(s).manual.unshift(rec); });
    ctx.audit(req, 'assets-register.create', `${rec.name} (${rec.instanceId})`);
    const { entries } = await collect(req);
    res.status(201).json({
      success: true, record: rec,
      asset: entries.find((e) => e.sources.some((s: any) =>
        s.sourceId === rec.id)) || null,
    });
  }));

  // CSV import: upserts manual records (matched within the tenant by
  // serial/MAC/machineId/hostname/IP), never touches agent/MDM/shadow
  // source records -- those merge at read time through dedupe.
  app.post('/api/assets-register/import', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const csv = typeof req.body?.csv === 'string' ? req.body.csv : '';
    if (!csv.trim())
      return res.status(400).json({ error: 'csv text is required ({csv: "..."})' });
    if (csv.length > 1024 * 1024)
      return res.status(413).json({ error: 'CSV exceeds the 1 MB import cap' });
    const rows = parseCsv(csv);
    if (rows.length < 2)
      return res.status(400).json({ error: 'CSV needs a header row and at least one data row' });
    if (rows.length - 1 > 1000)
      return res.status(413).json({ error: 'CSV import is capped at 1000 rows' });
    const aliases: Record<string, string> = {
      name: 'name', asset: 'name', assetname: 'name', hostname: 'hostname',
      host: 'hostname', ip: 'ip', ipaddress: 'ip', mac: 'mac',
      macaddress: 'mac', serial: 'serial', serialnumber: 'serial',
      machineid: 'machineId', os: 'os', operatingsystem: 'os',
      platform: 'os', assettype: 'assetType', type: 'assetType',
      owner: 'owner', criticality: 'criticality', tags: 'tags',
      lifecyclestatus: 'lifecycleStatus', lifecycle: 'lifecycleStatus',
      status: 'lifecycleStatus', notes: 'notes', note: 'notes',
      lastseenat: 'lastSeenAt', lastseen: 'lastSeenAt',
      instanceid: 'instanceId', tenant: 'instanceId',
    };
    const headers = rows[0].map((h) =>
      aliases[h.trim().toLowerCase().replace(/[^a-z0-9]/g, '')] || '');
    if (!headers.includes('name') && !headers.includes('hostname'))
      return res.status(400).json({
        error: 'CSV header must include a name or hostname column',
        recognizedColumns: [...new Set(Object.values(aliases))] });
    const result = { created: 0, updated: 0, skipped: 0,
      errors: [] as Array<{ row: number; error: string }> };
    await store.mutate((s) => {
      normalize(s);
      rows.slice(1).forEach((cells, idx) => {
        const rowNo = idx + 2;
        const get = (field: string) => {
          const i = headers.indexOf(field);
          return i >= 0 ? cleanStr(cells[i], 2000) : '';
        };
        const name = get('name') || get('hostname');
        if (!name) {
          result.skipped++;
          result.errors.push({ row: rowNo, error: 'missing name/hostname' });
          return;
        }
        const { error, patch } = validateProfile({
          owner: get('owner') || undefined,
          criticality: get('criticality') || undefined,
          lifecycleStatus: get('lifecycleStatus') || undefined,
          tags: get('tags') || undefined, notes: get('notes') || undefined,
        });
        if (error) {
          result.skipped++;
          result.errors.push({ row: rowNo, error });
          return;
        }
        const lastSeenRaw = get('lastSeenAt');
        const lastSeenAt = lastSeenRaw ? isoOrNull(parseTime(lastSeenRaw)) : null;
        if (lastSeenRaw && !lastSeenAt) {
          result.skipped++;
          result.errors.push({ row: rowNo, error: 'invalid lastSeenAt' });
          return;
        }
        const instanceId = createInstanceAdd(req, get('instanceId') || undefined);
        const incoming: ManualAsset = {
          id: uid('assetrec'), instanceId, origin: 'csv-import', name,
          hostname: get('hostname'), ip: get('ip'), mac: get('mac'),
          serial: get('serial'), machineId: get('machineId'), os: get('os'),
          assetType: get('assetType') || 'asset',
          owner: patch.owner || '', criticality: patch.criticality || 'unknown',
          tags: patch.tags || [],
          lifecycleStatus: patch.lifecycleStatus || 'unknown',
          notes: patch.notes || '', firstSeenAt: nowIso(), lastSeenAt,
          createdAt: nowIso(), updatedAt: nowIso(),
          createdBy: req.auth?.email || '',
        };
        const inc = manualRec(incoming);
        const existing = s.manual.find((m) =>
          recInstance(m) === instanceId &&
          matchSignals(manualRec(m), inc).length > 0);
        if (existing) {
          // Update only fields the CSV actually supplies.
          for (const f of ['name', 'hostname', 'ip', 'mac', 'serial',
            'machineId', 'os', 'assetType', 'owner', 'notes'] as const) {
            if (incoming[f]) (existing as any)[f] = incoming[f];
          }
          if (patch.criticality) existing.criticality = patch.criticality;
          if (patch.lifecycleStatus)
            existing.lifecycleStatus = patch.lifecycleStatus;
          if (patch.tags?.length) existing.tags = patch.tags;
          if (lastSeenAt) existing.lastSeenAt = lastSeenAt;
          existing.updatedAt = nowIso();
          result.updated++;
        } else {
          s.manual.unshift(incoming);
          result.created++;
        }
      });
    });
    ctx.audit(req, 'assets-register.import',
      `created=${result.created} updated=${result.updated} skipped=${result.skipped}`);
    res.status(201).json({ success: true, ...result,
      note: 'Imported records merge with agent/MDM/shadow-IT sources at ' +
        'read time through identity-signal dedupe; source records are ' +
        'never modified by import.' });
  }));

  // Profile update for any unified entry (override keyed by identity
  // signals). Cross-tenant ids are a plain 404.
  app.put('/api/assets-register/:id', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const { error, patch } = validateProfile(req.body);
    if (error) return res.status(400).json({ error });
    if (!Object.keys(patch).length)
      return res.status(400).json({
        error: 'Provide at least one of: owner, criticality, tags, lifecycleStatus, notes' });
    const { entries } = await collect(req);
    const entry = entries.find((e) => e.id === req.params.id);
    if (!entry) return res.status(404).json({ error: 'Asset not found' });
    const keys = overrideKeysOf(entry.sources.map((s: any) => ({
      source: s.source, sourceId: s.sourceId,
      serials: entry.identity.serials, machineIds: entry.identity.machineIds,
      macs: entry.identity.macs, hostnames: entry.identity.hostnames,
      ips: entry.identity.ips,
    } as SourceRec)));
    await store.mutate((s) => {
      normalize(s);
      const existing = s.overrides.find((o) =>
        recInstance(o) === entry.instanceId &&
        o.matchKeys.some((k) => keys.includes(k)));
      if (existing) {
        Object.assign(existing, patch, {
          matchKeys: uniq([...existing.matchKeys, ...keys]),
          updatedAt: nowIso(), updatedBy: req.auth?.email || '',
        });
      } else {
        s.overrides.unshift({
          id: uid('assetprofile'), instanceId: entry.instanceId,
          matchKeys: keys, ...patch,
          updatedAt: nowIso(), updatedBy: req.auth?.email || '',
        });
      }
    });
    ctx.audit(req, 'assets-register.profile',
      `${entry.name}: ${JSON.stringify(patch)}`);
    const after = await collect(req);
    res.json({ success: true,
      asset: after.entries.find((e) => e.id === entry.id) || null });
  }));

  // Delete removes only manual/imported records in the entry; live
  // agent/MDM/shadow sources are owned by their modules.
  app.delete('/api/assets-register/:id', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const { entries } = await collect(req);
    const entry = entries.find((e) => e.id === req.params.id);
    if (!entry) return res.status(404).json({ error: 'Asset not found' });
    const manualIds = entry.sources
      .filter((s: any) => s.source === 'manual' || s.source === 'csv-import')
      .map((s: any) => s.sourceId);
    if (!manualIds.length)
      return res.status(409).json({
        error: 'This entry has no manual/imported record to delete; ' +
          'agent, MDM, and shadow-IT sources are removed in their own modules.' });
    await store.mutate((s) => {
      normalize(s);
      s.manual = s.manual.filter((m) => !manualIds.includes(m.id));
    });
    ctx.audit(req, 'assets-register.delete',
      `${entry.name}: removed ${manualIds.length} manual record(s)`);
    res.json({ success: true, removedManualRecords: manualIds.length,
      remainingSources: entry.sources.length - manualIds.length });
  }));
}

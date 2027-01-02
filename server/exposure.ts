// Exposure risk prioritization (Phase 7, workstream B).
//
// One prioritized queue over the real findings the console already holds:
//   * vulnerability records (OSV scan / local-feed match / operator-entered),
//   * open penetration-test findings (suite entitlement respected),
//   * unmanaged shadow-IT assets with open ports.
// Each finding is scored 0-100 from evidence only:
//   * CISA KEV presence (25) -- matched against the KEV catalog already
//     ingested by the threat feed (server/threatFeed.ts), including the
//     catalog's own due date and known-ransomware-campaign flag;
//   * CVSS / severity (25) -- a recorded numeric CVSS score, a CVSS v2/v3
//     vector (base score computed from the vector, never guessed), or the
//     recorded severity word;
//   * FIRST EPSS exploit probability (15) -- keyless api.first.org score
//     fetched/cached per CVE (server/epss.ts); points = EPSS x 15, the
//     percentile is shown for context but not double-scored. No published
//     score / offline with no cache = unknown, never zero risk;
//   * age vs remediation SLA clock (15) -- per-instance SLA policy in days,
//     with the CISA KEV due date capping the clock for KEV findings;
//   * asset criticality (10) -- operator-set per agent;
//   * internet exposure (10) -- operator-set per agent, or derived signals
//     labelled by source (agent reports a public IP, shadow scan reached
//     open ports, pentest target is a public host).
//
// Honesty rules: unknown inputs score 0 and are reported as unknown with a
// completeness percentage -- no CVSS, EPSS, criticality, or exposure value
// is ever invented. If the KEV catalog has not been loaded yet, KEV status is
// "catalog-not-loaded", not "not exploited". Reading the queue creates no
// alerts; SLA breach/at-risk alerts are created by the explicit check
// endpoint and a background sweep, idempotently per finding+stage+due date.
import { KvStore, nowIso, cleanStr } from './suitesStore';
import { getKevCatalog, type KevEntry } from './threatFeed';
import { listPentestFindingsForExposure } from './pentest';
import {
  store as additionsStore, recInstance, inScopeAdd, scopedAdd,
} from './additionsShared';
import { isPublicIp } from './siem/scaleDepth';
import { getEpssScores, epssNoCve, normalizeCve, type EpssInfo } from './epss';
import { createSchedulerGuard } from './schedulerGuard';

export interface ExposureContext {
  getAgents: () => any[];
  getVulns: () => any[];
  getInventories: () => Record<string, any>;
  inScope: (req: any, rec: any) => boolean;
  scoped: (req: any, list: any[]) => any[];
  createAlert: (event: any, ruleInfo: any) => any;
  saveState: () => void;
  audit: (req: any, action: string, detail?: string) => void;
}

export type Criticality = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export interface AssetProfile {
  agentId: string; instanceId: string;
  criticality: Criticality;
  internetFacing: boolean | null; // null = operator has not said
  updatedAt: string; updatedBy: string;
}
export interface SlaPolicy {
  kevDays: number; criticalDays: number; highDays: number;
  mediumDays: number; lowDays: number; unknownDays: number;
  atRiskHours: number;
}
export const DEFAULT_SLA_POLICY: SlaPolicy = {
  kevDays: 14, criticalDays: 14, highDays: 30, mediumDays: 90,
  lowDays: 180, unknownDays: 30, atRiskHours: 72,
};
interface ExposureState {
  assetProfiles: Record<string, AssetProfile>;
  slaPolicies: Record<string, SlaPolicy>;
  breachAlerts: Record<string, {
    findingId: string; kind: string; instanceId: string; stage: string;
    dueAt: string; alertedAt: string; alertId: string;
  }>;
}
const store = new KvStore<ExposureState>('exposure_v1', () => ({
  assetProfiles: {}, slaPolicies: {}, breachAlerts: {},
}));

/** Operator asset profiles by agent id, for the asset register (Phase 12)
 *  to inherit criticality instead of forking a second profile store. */
export async function listExposureAssetProfiles():
  Promise<Record<string, AssetProfile>> {
  return (await store.load()).assetProfiles || {};
}

// ---------------------------------------------------------------------------
// CVSS parsing. Numeric score if recorded; otherwise compute the base score
// from a recorded v3.x / v2 vector (deterministic FIRST formulas). A
// severity word is used only when no CVSS value exists. Nothing is invented:
// unparseable/absent input returns nulls and the factor is reported unknown.
// ---------------------------------------------------------------------------
export function cvssV3BaseScore(vector: string): number | null {
  const m: Record<string, string> = {};
  for (const part of vector.split('/')) {
    const [k, v] = part.split(':');
    if (k && v) m[k] = v;
  }
  const AV: any = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const AC: any = { L: 0.77, H: 0.44 };
  const UI: any = { N: 0.85, R: 0.62 };
  const C: any = { H: 0.56, L: 0.22, N: 0 };
  if (!(m.AV in AV) || !(m.AC in AC) || !(m.UI in UI) ||
      !(m.C in C) || !(m.I in C) || !(m.A in C) || !['U', 'C'].includes(m.S))
    return null;
  const PR: any = m.S === 'U' ? { N: 0.85, L: 0.62, H: 0.27 }
    : { N: 0.85, L: 0.68, H: 0.5 };
  if (!(m.PR in PR)) return null;
  const iscBase = 1 - (1 - C[m.C]) * (1 - C[m.I]) * (1 - C[m.A]);
  const isc = m.S === 'U' ? iscBase
    : Math.min(7.52 * (iscBase - 0.029) - 3.25 * Math.pow(Math.max(iscBase - 0.02, 0), 15), 0.915);
  const impact = m.S === 'U' ? 6.42 * isc : 7.52 * (isc - 0.029) - 3.25 * Math.pow(Math.max(isc - 0.02, 0), 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV[m.AV] * AC[m.AC] * PR[m.PR] * UI[m.UI];
  const raw = m.S === 'U' ? Math.min(impact + exploitability, 10)
    : Math.min(1.08 * (impact + exploitability), 10);
  // FIRST round-up to one decimal.
  const intInput = Math.round(raw * 100000);
  return intInput % 10000 === 0 ? intInput / 100000
    : (Math.floor(intInput / 10000) + 1) / 10;
}
export function cvssV2BaseScore(vector: string): number | null {
  const m: Record<string, string> = {};
  for (const part of vector.replace(/^\(|\)$/g, '').split('/')) {
    const [k, v] = part.split(':');
    if (k && v) m[k] = v;
  }
  const AV: any = { L: 0.395, A: 0.646, N: 1.0 };
  const AC: any = { H: 0.35, M: 0.61, L: 0.71 };
  const AU: any = { M: 0.45, S: 0.56, N: 0.704 };
  const CIA: any = { N: 0, P: 0.275, C: 0.66 };
  if (!(m.AV in AV) || !(m.AC in AC) || !(m.Au in AU) ||
      !(m.C in CIA) || !(m.I in CIA) || !(m.A in CIA)) return null;
  const impact = 10.41 * (1 - (1 - CIA[m.C]) * (1 - CIA[m.I]) * (1 - CIA[m.A]));
  if (impact === 0) return 0;
  const exploitability = 20 * AV[m.AV] * AC[m.AC] * AU[m.Au];
  const f = impact === 0 ? 0 : 1.176;
  const raw = ((0.6 * impact) + (0.4 * exploitability) - 1.5) * f;
  return Math.round(raw * 10) / 10;
}
export interface SeverityInfo {
  cvssScore: number | null;
  cvssSource: 'recorded-score' | 'computed-from-vector' | null;
  cvssVector: string | null;
  severityWord: string | null; // CRITICAL|HIGH|MEDIUM|LOW|NONE
}
export function parseSeverity(rec: any): SeverityInfo {
  let cvssScore: number | null = null;
  let cvssSource: SeverityInfo['cvssSource'] = null;
  let cvssVector: string | null = null;
  const numeric = [rec?.cvssScore, rec?.cvss, rec?.baseScore]
    .filter((v) => v !== null && v !== undefined && v !== '')
    .map(Number).find((n) => Number.isFinite(n) && n >= 0 && n <= 10);
  if (numeric !== undefined) { cvssScore = numeric; cvssSource = 'recorded-score'; }
  const texts = [rec?.cvssVector, rec?.severity, rec?.cvss_vector]
    .filter((v) => typeof v === 'string') as string[];
  for (const text of texts) {
    const v3 = /CVSS:3\.[01]\/[A-Z]{1,2}:[A-Z](?:\/[A-Z]{1,2}:[A-Z]){7}/i.exec(text);
    const v2 = /(?:CVSS:2\.0\/)?\(?AV:[LAN]\/AC:[HML]\/Au:[MSN]\/C:[NPC]\/I:[NPC]\/A:[NPC]\)?/i.exec(text);
    if (v3) {
      cvssVector = v3[0].toUpperCase();
      if (cvssScore === null) {
        const computed = cvssV3BaseScore(cvssVector.replace(/^CVSS:3\.[01]\//, ''));
        if (computed !== null) { cvssScore = computed; cvssSource = 'computed-from-vector'; }
      }
      break;
    }
    if (v2) {
      cvssVector = v2[0].toUpperCase();
      if (cvssScore === null) {
        const computed = cvssV2BaseScore(cvssVector.replace(/^CVSS:2\.0\//, ''));
        if (computed !== null) { cvssScore = computed; cvssSource = 'computed-from-vector'; }
      }
      break;
    }
    const bare = /CVSS(?:\s*v?[23](?:\.\d)?)?\s*[:=]?\s*(\d+(?:\.\d+)?)/i.exec(text);
    if (bare && cvssScore === null) {
      const n = Number(bare[1]);
      if (n >= 0 && n <= 10) { cvssScore = n; cvssSource = 'recorded-score'; }
    }
  }
  let severityWord: string | null = null;
  const wordText = texts.join(' ').toUpperCase();
  if (/\bCRITICAL\b/.test(wordText)) severityWord = 'CRITICAL';
  else if (/\bHIGH\b/.test(wordText)) severityWord = 'HIGH';
  else if (/\b(MEDIUM|MODERATE)\b/.test(wordText)) severityWord = 'MEDIUM';
  else if (/\bLOW\b/.test(wordText)) severityWord = 'LOW';
  else if (/\b(NONE|INFO|INFORMATIONAL)\b/.test(wordText)) severityWord = 'NONE';
  if (!severityWord && cvssScore !== null)
    severityWord = cvssScore >= 9 ? 'CRITICAL' : cvssScore >= 7 ? 'HIGH'
      : cvssScore >= 4 ? 'MEDIUM' : cvssScore > 0 ? 'LOW' : 'NONE';
  return { cvssScore, cvssSource, cvssVector, severityWord };
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------
export interface Factor {
  key: string; points: number; max: number; known: boolean; detail: string;
}
const CRITICALITY_POINTS: Record<string, number> = {
  critical: 10, high: 7, medium: 4, low: 1,
};
const SEVERITY_WORD_POINTS: Record<string, number> = {
  CRITICAL: 25, HIGH: 20, MEDIUM: 13, LOW: 6, NONE: 0,
};
// Transparent factor weights (sum 100). EPSS joined in Phase 12 by
// rebalancing KEV 30->25, CVSS/severity 30->25, age/SLA 20->15.
export const EXPOSURE_WEIGHTS = {
  kev: 25, severity: 25, epss: 15, ageSla: 15,
  assetCriticality: 10, internetExposure: 10,
} as const;
function slaDaysFor(policy: SlaPolicy, sev: SeverityInfo, kev: boolean): number {
  if (kev) return policy.kevDays;
  switch (sev.severityWord) {
    case 'CRITICAL': return policy.criticalDays;
    case 'HIGH': return policy.highDays;
    case 'MEDIUM': return policy.mediumDays;
    case 'LOW': case 'NONE': return policy.lowDays;
    default: return policy.unknownDays;
  }
}
export interface QueueItem {
  id: string; kind: 'vulnerability' | 'pentest-finding' | 'unmanaged-asset';
  title: string; cve: string | null; package: string | null;
  agentId: string | null; agentName: string | null; target: string | null;
  instanceId: string; status: string; source: string;
  score: number; priority: 'P1' | 'P2' | 'P3' | 'P4';
  completenessPct: number;
  kev: { status: 'known-exploited' | 'not-in-catalog' | 'catalog-not-loaded' | 'no-cve';
    dateAdded: string | null; dueDate: string | null;
    knownRansomwareCampaignUse: boolean | null;
    vendorProject: string | null; product: string | null };
  severity: SeverityInfo & { recorded: string };
  epss: EpssInfo;
  firstSeenAt: string | null; ageDays: number | null;
  sla: { policyDays: number; dueAt: string | null; dueBasis: string;
    status: 'breached' | 'at-risk' | 'within-sla' | 'unknown-age';
    remainingHours: number | null };
  asset: { criticality: Criticality; criticalitySource: string;
    internetExposure: 'internet-facing' | 'public-ip-reported' |
      'network-reachable' | 'not-internet-facing' | 'unknown';
    exposureSource: string };
  factors: Factor[];
  fixedVersion: string | null; summary: string;
}

interface BuildOpts {
  req: any | null; // null = internal all-instance sweep
  includeClosed: boolean;
}
async function buildQueue(ctx: ExposureContext, opts: BuildOpts) {
  const [state, kevCatalog, pentest, additions] = await Promise.all([
    store.load(), getKevCatalog(), listPentestFindingsForExposure(),
    additionsStore.load().catch(() => null),
  ]);
  const req = opts.req;
  const inScope = (rec: any) => !req || ctx.inScope(req, rec);
  const agents = ctx.getAgents().filter(inScope);
  const agentById = new Map(agents.map((a) => [a.id, a]));
  const agentByName = new Map(agents.map((a) => [String(a.name || '').toLowerCase(), a]));
  const inventories = ctx.getInventories() || {};
  const now = Date.now();
  const items: QueueItem[] = [];
  const notes: string[] = [];

  const policyFor = (instanceId: string): SlaPolicy =>
    ({ ...DEFAULT_SLA_POLICY, ...(state.slaPolicies[instanceId] || {}) });

  const assetFor = (agent: any | null, fallbackTarget?: string) => {
    const profile = agent ? state.assetProfiles[agent.id] : undefined;
    const criticality: Criticality = profile?.criticality || 'unknown';
    let internetExposure: QueueItem['asset']['internetExposure'] = 'unknown';
    let exposureSource = 'not recorded';
    if (profile && profile.internetFacing === true) {
      internetExposure = 'internet-facing';
      exposureSource = `operator-set by ${profile.updatedBy || 'operator'}`;
    } else if (profile && profile.internetFacing === false) {
      internetExposure = 'not-internet-facing';
      exposureSource = `operator-set by ${profile.updatedBy || 'operator'}`;
    } else if (agent?.ip && isPublicIp(String(agent.ip))) {
      internetExposure = 'public-ip-reported';
      exposureSource = `agent reports public IP ${agent.ip} (NAT/firewall posture not verified)`;
    } else if (fallbackTarget && isPublicIp(fallbackTarget)) {
      internetExposure = 'public-ip-reported';
      exposureSource = 'finding target is a public IP address';
    } else if (agent) {
      const shadow = (additions?.shadow?.assets || []).find((a: any) =>
        a.agentName === agent.name || (agent.ip && a.ip === agent.ip));
      const net = inventories[agent.id]?.network || [];
      const publicIface = net.find((n: any) => n?.address && isPublicIp(String(n.address)));
      if (publicIface) {
        internetExposure = 'public-ip-reported';
        exposureSource = `inventory interface ${publicIface.interface || ''} has public IP ${publicIface.address}`;
      } else if (shadow?.openPorts?.length) {
        internetExposure = 'network-reachable';
        exposureSource = `shadow-IT scan reached open port(s) ${shadow.openPorts.join(', ')} from the console server (not proof of internet exposure)`;
      }
    }
    return {
      criticality,
      criticalitySource: profile ? `operator-set by ${profile.updatedBy || 'operator'}` : 'not recorded',
      internetExposure, exposureSource,
    };
  };

  // FIRST EPSS for every CVE in scope (vulns + pentest findings), one
  // batched cached lookup. Failure degrades to honest not-available.
  const pentestScopeOkEarly = !req || !req.instanceId ||
    req.instanceId === 'default' || req.instanceId === 'all';
  const candidateCves: string[] = [];
  for (const v of ctx.getVulns().filter(inScope)) {
    if (!opts.includeClosed && /^(patched|fixed|closed|resolved)/i.test(String(v.status || ''))) continue;
    const c = normalizeCve(v.cve); if (c) candidateCves.push(c);
  }
  if (pentest.entitled && pentestScopeOkEarly) {
    for (const f of pentest.findings) {
      const open = f.status === 'open' || f.status === 'in_progress';
      if (!opts.includeClosed && !open) continue;
      const m = /CVE-\d{4}-\d{4,}/i.exec(`${f.title} ${f.evidence || ''}`);
      const c = normalizeCve(m?.[0]); if (c) candidateCves.push(c);
    }
  }
  const epssLookup = await getEpssScores(candidateCves);
  const epssFor = (cve: string | null): EpssInfo =>
    cve ? (epssLookup.byCve.get(cve) || epssNoCve()) : epssNoCve();

  const finish = (base: Omit<QueueItem, 'score' | 'priority' | 'completenessPct' | 'factors' | 'sla'> & {
    kevEntry: KevEntry | null; policy: SlaPolicy;
  }): QueueItem => {
    const { kevEntry, policy, ...rest } = base;
    const factors: Factor[] = [];
    // KEV (25)
    if (rest.kev.status === 'known-exploited') {
      const ransomware = kevEntry?.knownRansomwareCampaignUse === true;
      factors.push({ key: 'kev', max: 25, known: true,
        points: ransomware ? 25 : 21,
        detail: `In CISA KEV catalog (added ${kevEntry?.dateAdded || 'date not recorded'}, due ${kevEntry?.dueDate || 'not recorded'})` +
          (ransomware ? '; known ransomware campaign use' : '') });
    } else if (rest.kev.status === 'not-in-catalog') {
      factors.push({ key: 'kev', max: 25, known: true, points: 0,
        detail: `Not in the loaded CISA KEV catalog (${kevCatalog.total} entries)` });
    } else if (rest.kev.status === 'catalog-not-loaded') {
      factors.push({ key: 'kev', max: 25, known: false, points: 0,
        detail: 'KEV catalog not loaded yet (refresh the threat feed); absence is not evidence' });
    } else {
      factors.push({ key: 'kev', max: 25, known: false, points: 0,
        detail: 'Finding has no CVE id to match against KEV' });
    }
    // CVSS / severity (25)
    const sev = rest.severity;
    if (sev.cvssScore !== null) {
      factors.push({ key: 'severity', max: 25, known: true,
        points: Math.round((sev.cvssScore / 10) * 25 * 10) / 10,
        detail: `CVSS ${sev.cvssScore} (${sev.cvssSource === 'computed-from-vector'
          ? `computed from recorded vector ${sev.cvssVector}` : 'recorded score'})` });
    } else if (sev.severityWord) {
      factors.push({ key: 'severity', max: 25, known: true,
        points: SEVERITY_WORD_POINTS[sev.severityWord] ?? 0,
        detail: `Recorded severity ${sev.severityWord}; no CVSS score/vector recorded (none invented)` });
    } else {
      factors.push({ key: 'severity', max: 25, known: false, points: 0,
        detail: 'No CVSS score, vector, or severity word recorded (none invented)' });
    }
    // FIRST EPSS exploit probability (15): points = EPSS x 15 exactly.
    // Percentile is context only (not double-scored). Unknown scores 0
    // and lowers completeness; it is never read as zero risk.
    if (rest.epss.score !== null) {
      factors.push({ key: 'epss', max: 15, known: true,
        points: Math.round(rest.epss.score * 15 * 10) / 10,
        detail: `FIRST EPSS ${rest.epss.score} (${(rest.epss.score * 100).toFixed(2)}% exploit probability` +
          `${rest.epss.percentile !== null ? `, percentile ${(rest.epss.percentile * 100).toFixed(1)}` : ''}` +
          `${rest.epss.date ? `, dated ${rest.epss.date}` : ''}) x 15` +
          (rest.epss.stale ? `; cached ${rest.epss.fetchedAt?.slice(0, 10) || ''} (stale)` : '') });
    } else {
      factors.push({ key: 'epss', max: 15, known: false, points: 0,
        detail: `EPSS not available: ${rest.epss.detail}` });
    }
    // Age / SLA (15)
    const policyDays = slaDaysFor(policy, sev, rest.kev.status === 'known-exploited');
    let dueAt: string | null = null;
    let dueBasis = 'unknown first-seen time';
    let slaStatus: QueueItem['sla']['status'] = 'unknown-age';
    let remainingHours: number | null = null;
    if (rest.firstSeenAt && Number.isFinite(Date.parse(rest.firstSeenAt))) {
      const first = Date.parse(rest.firstSeenAt);
      let due = first + policyDays * 864e5;
      dueBasis = `${policyDays}-day ${rest.kev.status === 'known-exploited' ? 'KEV' : (sev.severityWord || 'unknown-severity')} SLA from first seen`;
      const kevDue = kevEntry?.dueDate ? Date.parse(`${kevEntry.dueDate}T23:59:59Z`) : NaN;
      if (Number.isFinite(kevDue) && kevDue < due) {
        due = kevDue;
        dueBasis = `CISA KEV due date ${kevEntry!.dueDate} (earlier than the ${policyDays}-day policy clock)`;
      }
      dueAt = new Date(due).toISOString();
      remainingHours = Math.round(((due - now) / 3600e3) * 10) / 10;
      slaStatus = remainingHours < 0 ? 'breached'
        : remainingHours <= policy.atRiskHours ? 'at-risk' : 'within-sla';
    }
    if (slaStatus === 'unknown-age') {
      factors.push({ key: 'age-sla', max: 15, known: false, points: 0,
        detail: 'First-seen time not recorded; SLA clock cannot start' });
    } else {
      const elapsedRatio = rest.ageDays !== null && policyDays > 0
        ? rest.ageDays / policyDays : 0;
      const points = slaStatus === 'breached' ? 15
        : slaStatus === 'at-risk' ? 11
        : elapsedRatio >= 0.5 ? 8 : elapsedRatio >= 0.25 ? 4 : 2;
      factors.push({ key: 'age-sla', max: 15, known: true, points,
        detail: slaStatus === 'breached'
          ? `SLA breached by ${Math.abs(Math.round((remainingHours || 0) / 24 * 10) / 10)} day(s); age ${rest.ageDays} day(s)`
          : `${slaStatus}; ${Math.round((remainingHours || 0) / 24 * 10) / 10} day(s) left; age ${rest.ageDays} day(s)` });
    }
    // Asset criticality (10)
    factors.push(rest.asset.criticality === 'unknown'
      ? { key: 'asset-criticality', max: 10, known: false, points: 0,
          detail: 'Asset criticality not recorded (set it in the exposure queue)' }
      : { key: 'asset-criticality', max: 10, known: true,
          points: CRITICALITY_POINTS[rest.asset.criticality] ?? 0,
          detail: `Asset criticality ${rest.asset.criticality} (${rest.asset.criticalitySource})` });
    // Internet exposure (10)
    const exposurePoints: Record<string, number> = {
      'internet-facing': 10, 'public-ip-reported': 8,
      'network-reachable': 5, 'not-internet-facing': 0,
    };
    factors.push(rest.asset.internetExposure === 'unknown'
      ? { key: 'internet-exposure', max: 10, known: false, points: 0,
          detail: 'Internet exposure not recorded and no derived signal found' }
      : { key: 'internet-exposure', max: 10, known: true,
          points: exposurePoints[rest.asset.internetExposure] ?? 0,
          detail: `${rest.asset.internetExposure}: ${rest.asset.exposureSource}` });

    const score = Math.round(Math.min(100,
      factors.reduce((sum, f) => sum + f.points, 0)) * 10) / 10;
    const priority: QueueItem['priority'] =
      score >= 75 || (rest.kev.status === 'known-exploited' && slaStatus === 'breached') ? 'P1'
      : score >= 55 ? 'P2' : score >= 35 ? 'P3' : 'P4';
    const completenessPct = Math.round(
      (factors.filter((f) => f.known).length / factors.length) * 100);
    return {
      ...rest, score, priority, completenessPct, factors,
      sla: { policyDays, dueAt, dueBasis, status: slaStatus, remainingHours },
    };
  };

  const kevFor = (cveRaw: any) => {
    const cve = typeof cveRaw === 'string' && /^CVE-\d{4}-\d{4,}$/i.test(cveRaw.trim())
      ? cveRaw.trim().toUpperCase() : null;
    if (!cve) return { cve: null, entry: null, kev: {
      status: 'no-cve' as const, dateAdded: null, dueDate: null,
      knownRansomwareCampaignUse: null, vendorProject: null, product: null } };
    const entry = kevCatalog.entries.get(cve) || null;
    if (entry) return { cve, entry, kev: {
      status: 'known-exploited' as const, dateAdded: entry.dateAdded,
      dueDate: entry.dueDate,
      knownRansomwareCampaignUse: entry.knownRansomwareCampaignUse,
      vendorProject: entry.vendorProject, product: entry.product } };
    return { cve, entry: null, kev: {
      status: kevCatalog.total > 0 ? 'not-in-catalog' as const : 'catalog-not-loaded' as const,
      dateAdded: null, dueDate: null, knownRansomwareCampaignUse: null,
      vendorProject: null, product: null } };
  };
  const ageOf = (iso: any) => {
    const t = typeof iso === 'string' ? Date.parse(iso) : NaN;
    return Number.isFinite(t)
      ? { firstSeenAt: new Date(t).toISOString(),
          ageDays: Math.max(0, Math.round(((now - t) / 864e5) * 10) / 10) }
      : { firstSeenAt: null, ageDays: null };
  };
  const isClosedVuln = (v: any) =>
    /^(patched|fixed|closed|resolved)/i.test(String(v.status || ''));

  // Vulnerability records
  for (const v of ctx.getVulns().filter(inScope)) {
    if (!opts.includeClosed && isClosedVuln(v)) continue;
    const agent = (v.agentId && agentById.get(v.agentId)) ||
      (v.agentName && agentByName.get(String(v.agentName).toLowerCase())) || null;
    const { cve, entry, kev } = kevFor(v.cve);
    const sev = parseSeverity(v);
    const { firstSeenAt, ageDays } = ageOf(v.firstSeenAt || v.createdAt || v.discoveredAt);
    items.push(finish({
      id: String(v.id), kind: 'vulnerability',
      title: [cve || v.cve || 'Vulnerability', v.package ? `in ${v.package}` : '']
        .filter(Boolean).join(' '),
      cve, package: v.package || null,
      agentId: agent?.id || v.agentId || null,
      agentName: agent?.name || v.agentName || null,
      target: null, instanceId: recInstance(v),
      status: String(v.status || 'Open'), source: String(v.source || 'operator-entered'),
      kev, epss: epssFor(cve), severity: { ...sev, recorded: String(v.severity || '') },
      firstSeenAt, ageDays, asset: assetFor(agent),
      fixedVersion: v.fixedVersion || null, summary: String(v.summary || ''),
      kevEntry: entry, policy: policyFor(recInstance(v)),
    }));
  }

  // Penetration-test findings. They carry no instance stamp in the pentest
  // module, so they are only surfaced in the default/all scope -- never
  // leaked into a named tenant's queue. Suite entitlement is respected.
  const pentestScopeOk = !req || !req.instanceId ||
    req.instanceId === 'default' || req.instanceId === 'all';
  if (!pentest.entitled) {
    notes.push('Penetration-test findings are not included: the active suite does not include penetration testing.');
  } else if (!pentestScopeOk) {
    notes.push('Penetration-test findings carry no tenant stamp and are shown only in the default/all-instances scope.');
  } else {
    for (const f of pentest.findings) {
      const open = f.status === 'open' || f.status === 'in_progress';
      if (!opts.includeClosed && !open) continue;
      const cveMatch = /CVE-\d{4}-\d{4,}/i.exec(`${f.title} ${f.evidence || ''}`);
      const { cve, entry, kev } = kevFor(cveMatch?.[0]);
      const sev = parseSeverity({ severity: f.severity });
      const { firstSeenAt, ageDays } = ageOf(f.createdAt);
      const agent = f.target
        ? agents.find((a) => a.ip === f.target ||
            String(a.name || '').toLowerCase() === String(f.target).toLowerCase()) || null
        : null;
      items.push(finish({
        id: String(f.id), kind: 'pentest-finding', title: String(f.title || 'Pentest finding'),
        cve, package: null, agentId: agent?.id || null,
        agentName: agent?.name || null, target: f.target || null,
        instanceId: 'default', status: String(f.status || 'open'),
        source: `penetration test (${f.source || 'manual'})`,
        kev, epss: epssFor(cve), severity: { ...sev, recorded: String(f.severity || '') },
        firstSeenAt, ageDays, asset: assetFor(agent, f.target),
        fixedVersion: null, summary: String(f.remediation || ''),
        kevEntry: entry, policy: policyFor('default'),
      }));
    }
  }

  // Unmanaged shadow-IT assets with open ports.
  const shadowAssets = additions?.shadow?.assets || [];
  for (const a of (req ? scopedAdd(req, shadowAssets) : shadowAssets)) {
    if (a.managed || !(a.openPorts || []).length) continue;
    const { firstSeenAt, ageDays } = ageOf(a.firstSeenAt);
    const sev = parseSeverity({});
    items.push(finish({
      id: String(a.id), kind: 'unmanaged-asset',
      title: `Unmanaged asset ${a.ip} (open port(s) ${(a.openPorts || []).join(', ')})`,
      cve: null, package: null, agentId: null, agentName: null,
      target: String(a.ip || ''), instanceId: recInstance(a),
      status: 'Open', source: 'shadow-IT discovery scan',
      kev: kevFor(null).kev, epss: epssNoCve(), severity: { ...sev, recorded: '' },
      firstSeenAt, ageDays,
      asset: {
        criticality: 'unknown', criticalitySource: 'unmanaged asset; no profile',
        internetExposure: isPublicIp(String(a.ip || ''))
          ? 'public-ip-reported' : 'network-reachable',
        exposureSource: isPublicIp(String(a.ip || ''))
          ? 'asset address is a public IP with open ports reached by the scan'
          : `shadow-IT scan reached open port(s) ${(a.openPorts || []).join(', ')} from the console server (not proof of internet exposure)`,
      },
      fixedVersion: null,
      summary: 'No agent manages this asset; enroll it or remove it from the network.',
      kevEntry: null, policy: policyFor(recInstance(a)),
    }));
  }

  items.sort((x, y) => y.score - x.score ||
    (x.sla.remainingHours ?? Infinity) - (y.sla.remainingHours ?? Infinity) ||
    String(x.id).localeCompare(String(y.id)));
  return { items, notes, kevCatalog, state, epssMeta: epssLookup.meta };
}

function summarize(items: QueueItem[]) {
  const count = (fn: (i: QueueItem) => boolean) => items.filter(fn).length;
  return {
    total: items.length,
    byPriority: {
      P1: count((i) => i.priority === 'P1'), P2: count((i) => i.priority === 'P2'),
      P3: count((i) => i.priority === 'P3'), P4: count((i) => i.priority === 'P4'),
    },
    byKind: {
      vulnerability: count((i) => i.kind === 'vulnerability'),
      pentestFinding: count((i) => i.kind === 'pentest-finding'),
      unmanagedAsset: count((i) => i.kind === 'unmanaged-asset'),
    },
    kevKnownExploited: count((i) => i.kev.status === 'known-exploited'),
    kevCatalogNotLoaded: count((i) => i.kev.status === 'catalog-not-loaded'),
    slaBreached: count((i) => i.sla.status === 'breached'),
    slaAtRisk: count((i) => i.sla.status === 'at-risk'),
    slaUnknownAge: count((i) => i.sla.status === 'unknown-age'),
    unknownCvss: count((i) => i.severity.cvssScore === null && !i.severity.severityWord),
    unknownCriticality: count((i) => i.asset.criticality === 'unknown'),
    unknownExposure: count((i) => i.asset.internetExposure === 'unknown'),
    epssAvailable: count((i) => i.epss.score !== null),
    epssNotAvailable: count((i) => i.cve !== null && i.epss.score === null),
    epssHigh: count((i) => (i.epss.score ?? 0) >= 0.1),
    epssStale: count((i) => i.epss.stale && i.epss.score !== null),
  };
}

const LIMITS = 'Scores use only recorded/fetched evidence: CISA KEV catalog presence (threat-feed ingestion), ' +
  'recorded CVSS score/vector or severity word, FIRST EPSS exploit probability fetched keyless from api.first.org ' +
  'and cached (stale values labelled), first-seen age against the SLA policy, ' +
  'operator-set asset criticality, and operator-set or derived internet-exposure signals. ' +
  'Unknown inputs score 0 and lower completeness; no CVSS, EPSS, criticality, or exposure value is invented, ' +
  'and a missing EPSS score means not available, never zero risk. EPSS is a probability estimate, not proof of exploitation. ' +
  'A public IP reported by an agent does not prove inbound internet reachability (NAT/firewall posture is not verified). ' +
  'KEV absence means "not in the loaded catalog", never "not exploited".';

// ---------------------------------------------------------------------------
// SLA breach / at-risk alerting (idempotent per finding + stage + due date)
// ---------------------------------------------------------------------------
const exposureSlaGuard = createSchedulerGuard();
export async function runExposureSlaCheck(
  ctx: ExposureContext, actor: string, onlyInstanceId?: string,
  opts?: { skipIfBusy?: boolean },
): Promise<any> {
  // Phase 43: hourly sweep + manual check serialized; overlapping runs both
  // saw breachAlerts[key] unset and created duplicate SLA alerts.
  return exposureSlaGuard.run(
    () => runExposureSlaCheckOnce(ctx, actor, onlyInstanceId),
    { skipIfBusy: !!opts?.skipIfBusy });
}
async function runExposureSlaCheckOnce(
  ctx: ExposureContext, actor: string, onlyInstanceId?: string,
) {
  const { items } = await buildQueue(ctx, { req: null, includeClosed: false });
  const due = items.filter((i) =>
    (i.sla.status === 'breached' || i.sla.status === 'at-risk') &&
    (!onlyInstanceId || i.instanceId === onlyInstanceId));
  const created: any[] = [];
  const suppressed: any[] = [];
  let alreadyAlerted = 0;
  for (const item of due) {
    const stage = item.sla.status;
    const key = `${item.kind}:${item.id}:${stage}:${item.sla.dueAt}`;
    const state = await store.load();
    if (state.breachAlerts[key]) { alreadyAlerted++; continue; }
    const breached = stage === 'breached';
    // Phase 9B: exception-checked (server.ts wrapper) on the true
    // per-finding fields -- host only when an agent is known, the
    // target as source IP or domain when it is one -- so an unmanaged
    // asset's IP never masquerades as a hostname.
    const target = String(item.target || '');
    const { alert, suppressed: wasSuppressed, exceptionId } = ctx.createAlert({
      id: `exposure-sla-${item.id}-${stage}-${Date.parse(item.sla.dueAt || '')}`,
      instanceId: item.instanceId,
      agentId: item.agentId || '', agentName: item.agentName || item.target || '',
      host: { name: item.agentName || item.target || '' },
      message: `Exposure SLA ${stage}: ${item.title}` +
        `${item.agentName ? ` on ${item.agentName}` : item.target ? ` (${item.target})` : ''} ` +
        `is ${breached ? `past its remediation due date ${item.sla.dueAt}` : `due ${item.sla.dueAt} (at risk)`} ` +
        `(${item.sla.dueBasis}; age ${item.ageDays} day(s); priority ${item.priority}, score ${item.score}` +
        `${item.kev.status === 'known-exploited' ? '; CISA KEV known-exploited' : ''}` +
        `${item.epss.score !== null ? `; FIRST EPSS ${item.epss.score}` : '; EPSS not available'}). ` +
        `Work it from the HORUS EXPOSURE prioritized queue.`,
      level: breached ? 13 : 11,
      exceptionContext: { source: 'exposure', host: item.agentName || '',
        sourceIp: /^\d{1,3}(\.\d{1,3}){3}$/.test(target) || target.includes(':') ? target : '',
        domain: /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(target) ? target.toLowerCase() : '' },
    }, {
      rule: `Exposure SLA ${stage}: ${item.cve || item.title}`.slice(0, 200),
      ruleId: breached ? '90620' : '90621',
      level: breached ? 13 : 11,
      tactic: 'Vulnerability Management',
    });
    await store.mutate((s) => {
      s.breachAlerts[key] = {
        findingId: item.id, kind: item.kind, instanceId: item.instanceId,
        stage, dueAt: item.sla.dueAt || '', alertedAt: nowIso(),
        alertId: alert?.id || '',
        // Suppressed by an approved exception: recorded so hourly sweeps
        // do not re-count the same suppression; the finding stays in
        // the queue as evidence and a later stage/due date re-evaluates.
        ...(wasSuppressed ? { suppressedByExceptionId: exceptionId || null } : {}),
      };
      // Phase 47: per-instance retention (5000/instance); one tenant's
      // breach volume must not evict another tenant's alert markers.
      const instKeys = Object.keys(s.breachAlerts)
        .filter((k) => (s.breachAlerts[k].instanceId || 'default') === item.instanceId);
      if (instKeys.length > 5000) {
        instKeys.sort((a, b) => s.breachAlerts[a].alertedAt.localeCompare(s.breachAlerts[b].alertedAt));
        for (const k of instKeys.slice(0, instKeys.length - 5000)) delete s.breachAlerts[k];
      }
    });
    if (wasSuppressed) suppressed.push({ findingId: item.id, kind: item.kind, stage,
      instanceId: item.instanceId, exceptionId: exceptionId || null, title: item.title });
    else created.push({ findingId: item.id, kind: item.kind, stage,
      instanceId: item.instanceId, alertId: alert?.id || '', title: item.title });
  }
  if (created.length || suppressed.length) ctx.saveState();
  return { checked: items.length, due: due.length, created, suppressed, alreadyAlerted, actor };
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------
function scopedInstanceId(req: any): string {
  if (req?.instanceId && req.instanceId !== 'all') return req.instanceId;
  const allowed: string[] = req?.allowedInstances?.length ? req.allowedInstances
    : (req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
  const want = typeof req?.body?.instanceId === 'string' ? req.body.instanceId : '';
  return want && (req?.auth?.masterAdmin === true || allowed.includes(want))
    ? want : allowed[0];
}
export function registerExposureRoutes(app: any, ctx: ExposureContext) {
  const requireOperator = (req: any, res: any): boolean => {
    if (req.auth?.agent && !req.auth?.uid) {
      res.status(403).json({ error: 'Operator session required for this action' });
      return false;
    }
    return true;
  };
  const wrap = (fn: (req: any, res: any) => Promise<void>) =>
    (req: any, res: any) => fn(req, res).catch((e: any) =>
      res.status(500).json({ error: e?.message || 'exposure request failed' }));

  // Background SLA sweep; the manual endpoint below shares the code.
  const intervalMs = Math.max(60000,
    Number(process.env.EXPOSURE_SLA_INTERVAL_MS || 3600000));
  const timer = setInterval(() => {
    runExposureSlaCheck(ctx, 'exposure-sla-automation', undefined,
      { skipIfBusy: true }).catch((e) =>
      console.warn('[Cyverax Horus Shield] Exposure SLA sweep failed:', e?.message || e));
  }, intervalMs);
  timer.unref?.();

  app.get('/api/exposure/queue', wrap(async (req, res) => {
    const includeClosed = req.query?.includeClosed === 'true';
    const { items, notes, kevCatalog, state, epssMeta } =
      await buildQueue(ctx, { req, includeClosed });
    const priority = cleanStr(req.query?.priority, 4).toUpperCase();
    const kind = cleanStr(req.query?.kind, 30);
    const q = cleanStr(req.query?.q, 200).toLowerCase();
    let filtered = items;
    if (['P1', 'P2', 'P3', 'P4'].includes(priority))
      filtered = filtered.filter((i) => i.priority === priority);
    if (kind) filtered = filtered.filter((i) => i.kind === kind);
    if (req.query?.kev === 'true')
      filtered = filtered.filter((i) => i.kev.status === 'known-exploited');
    if (req.query?.breached === 'true')
      filtered = filtered.filter((i) => i.sla.status === 'breached');
    const minEpss = Number(req.query?.minEpss);
    if (req.query?.minEpss !== undefined && Number.isFinite(minEpss))
      filtered = filtered.filter((i) => i.epss.score !== null && i.epss.score >= minEpss);
    if (q) filtered = filtered.filter((i) =>
      `${i.title} ${i.cve || ''} ${i.package || ''} ${i.agentName || ''} ${i.target || ''}`
        .toLowerCase().includes(q));
    const limit = Math.min(1000, Math.max(1, Number(req.query?.limit) || 200));
    const instanceId = req.instanceId && req.instanceId !== 'all'
      ? req.instanceId : 'default';
    res.json({
      generatedAt: nowIso(),
      summary: summarize(items),
      filteredTotal: filtered.length,
      queue: filtered.slice(0, limit),
      kevCatalog: {
        loaded: kevCatalog.total > 0, entries: kevCatalog.total,
        lastOkAt: kevCatalog.lastOkAt, lastRefreshAt: kevCatalog.lastRefreshAt,
        lastError: kevCatalog.lastError,
        note: kevCatalog.total > 0
          ? 'KEV presence is matched against the catalog ingested by the threat feed.'
          : 'KEV catalog not loaded yet; refresh the threat feed (POST /api/threat-feed/refresh). KEV status is unknown, not negative.',
      },
      epss: epssMeta,
      weights: EXPOSURE_WEIGHTS,
      slaPolicy: { ...DEFAULT_SLA_POLICY, ...(state.slaPolicies[instanceId] || {}) },
      slaPolicyInstanceId: instanceId,
      scoring: 'KEV 25 + CVSS/severity 25 + FIRST EPSS 15 (EPSS x 15; percentile shown, not double-scored) + age/SLA 15 + asset criticality 10 + internet exposure 10 = 100. ' +
        'P1 >= 75 (or KEV + SLA breached), P2 >= 55, P3 >= 35, else P4.',
      notes, limits: LIMITS,
    });
  }));

  // FIRST EPSS lookup / operator refresh. Read is queue-scoped by CVE id
  // only (EPSS itself is public data); refresh forces a re-fetch past TTL.
  app.get('/api/exposure/epss', wrap(async (req, res) => {
    const cves = cleanStr(req.query?.cve, 2000).split(',').map((c) => c.trim()).filter(Boolean);
    if (!cves.length || cves.length > 200)
      return res.status(400).json({ error: 'Provide ?cve=CVE-YYYY-NNNN[,CVE-...] (max 200)' });
    const invalid = cves.filter((c) => !normalizeCve(c));
    if (invalid.length)
      return res.status(400).json({ error: `Invalid CVE id(s): ${invalid.slice(0, 5).join(', ')}` });
    const lookup = await getEpssScores(cves);
    res.json({ generatedAt: nowIso(), epss: lookup.meta,
      results: cves.map((c) => ({ cve: normalizeCve(c), ...lookup.byCve.get(normalizeCve(c)!) })),
      limits: LIMITS });
  }));

  app.post('/api/exposure/epss/refresh', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const supplied = Array.isArray(req.body?.cves) ? req.body.cves.slice(0, 500) : null;
    let cves: string[];
    if (supplied) {
      cves = supplied.map((c: any) => normalizeCve(c)).filter(Boolean) as string[];
      if (!cves.length)
        return res.status(400).json({ error: 'cves must contain at least one valid CVE id' });
    } else {
      // Refresh every CVE currently in the caller's queue scope.
      const { items } = await buildQueue(ctx, { req, includeClosed: false });
      cves = [...new Set(items.map((i) => i.cve).filter(Boolean) as string[])];
    }
    const lookup = await getEpssScores(cves, { force: true });
    ctx.audit(req, 'exposure.epss-refresh',
      `${lookup.meta.requested} CVE(s), ${lookup.meta.available} with EPSS, ${lookup.meta.fetchFailed} fetch-failed`);
    res.json({ success: true, epss: lookup.meta,
      results: cves.map((c) => ({ cve: c, ...lookup.byCve.get(c) })),
      note: 'Scores are exactly what FIRST EPSS returned; CVEs with no published score stay not-available.' });
  }));

  app.get('/api/exposure/assets', wrap(async (req, res) => {
    const state = await store.load();
    const agents = ctx.scoped(req, ctx.getAgents());
    res.json({
      assets: agents.map((a) => {
        const profile = state.assetProfiles[a.id] || null;
        return {
          agentId: a.id, agentName: a.name, ip: a.ip || '', os: a.os || '',
          status: a.status || '', instanceId: recInstance(a),
          criticality: profile?.criticality || 'unknown',
          internetFacing: profile ? profile.internetFacing : null,
          profileUpdatedAt: profile?.updatedAt || null,
          profileUpdatedBy: profile?.updatedBy || null,
          derivedExposure: a.ip && isPublicIp(String(a.ip))
            ? 'public-ip-reported' : 'unknown',
        };
      }),
      limits: 'Criticality and internet-facing are operator-set; unknown stays unknown until set. ' +
        'A reported public IP is a derived signal, not proof of inbound reachability.',
    });
  }));

  app.put('/api/exposure/assets/:agentId', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const agent = ctx.getAgents().find((a) =>
      (a.id === req.params.agentId || a.name === req.params.agentId) &&
      ctx.inScope(req, a));
    if (!agent) return res.status(404).json({ error: 'Agent not found' });
    const criticality = cleanStr(req.body?.criticality, 20).toLowerCase();
    if (criticality && !['critical', 'high', 'medium', 'low', 'unknown'].includes(criticality))
      return res.status(400).json({ error: 'criticality must be critical|high|medium|low|unknown' });
    if (req.body?.internetFacing !== undefined &&
        ![true, false, null].includes(req.body.internetFacing))
      return res.status(400).json({ error: 'internetFacing must be true, false, or null (unknown)' });
    const profile = await store.mutate((s) => {
      const prev = s.assetProfiles[agent.id];
      const next: AssetProfile = {
        agentId: agent.id, instanceId: recInstance(agent),
        criticality: (criticality || prev?.criticality || 'unknown') as Criticality,
        internetFacing: req.body?.internetFacing !== undefined
          ? req.body.internetFacing : (prev ? prev.internetFacing : null),
        updatedAt: nowIso(), updatedBy: req.auth?.email || '',
      };
      s.assetProfiles[agent.id] = next;
      return next;
    });
    ctx.audit(req, 'exposure.asset-profile',
      `${agent.name}: criticality=${profile.criticality} internetFacing=${profile.internetFacing}`);
    res.json({ success: true, profile });
  }));

  app.put('/api/exposure/sla-policy', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    const instanceId = scopedInstanceId(req);
    const fields: Array<keyof SlaPolicy> = ['kevDays', 'criticalDays', 'highDays',
      'mediumDays', 'lowDays', 'unknownDays', 'atRiskHours'];
    const patch: Partial<SlaPolicy> = {};
    for (const f of fields) {
      if (req.body?.[f] === undefined) continue;
      const n = Number(req.body[f]);
      const max = f === 'atRiskHours' ? 24 * 30 : 365;
      if (!Number.isFinite(n) || n < 1 || n > max)
        return res.status(400).json({ error: `${f} must be between 1 and ${max}` });
      patch[f] = Math.round(n);
    }
    if (!Object.keys(patch).length)
      return res.status(400).json({ error: `Provide at least one of: ${fields.join(', ')}` });
    const policy = await store.mutate((s) => {
      s.slaPolicies[instanceId] = {
        ...DEFAULT_SLA_POLICY, ...(s.slaPolicies[instanceId] || {}), ...patch,
      };
      return s.slaPolicies[instanceId];
    });
    ctx.audit(req, 'exposure.sla-policy', `${instanceId}: ${JSON.stringify(patch)}`);
    res.json({ success: true, instanceId, slaPolicy: policy,
      note: 'KEV findings use the earlier of kevDays from first seen and the CISA KEV due date.' });
  }));

  app.post('/api/exposure/sla/check', wrap(async (req, res) => {
    if (!requireOperator(req, res)) return;
    // Phase 47: a multi-workspace client admin in 'all' scope checks
    // only its own workspaces, never every tenant (undefined = all).
    const onlyInstanceId = req.instanceId && req.instanceId !== 'all'
      ? req.instanceId
      : (req.auth?.masterAdmin === true ? undefined : scopedInstanceId(req));
    const result = await runExposureSlaCheck(
      ctx, req.auth?.email || 'operator', onlyInstanceId);
    ctx.audit(req, 'exposure.sla-check',
      `${result.created.length} alert(s) created, ${result.alreadyAlerted} already alerted`);
    res.json({ success: true, ...result,
      note: 'Alerts are idempotent per finding + stage (at-risk, then breached) + due date.' });
  }));
}

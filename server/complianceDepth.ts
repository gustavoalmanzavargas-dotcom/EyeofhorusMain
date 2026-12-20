// Compliance depth: cross-framework mapping analytics, evidence freshness,
// and scan-to-scan regression detection. Pure functions over the catalog
// and stored scans -- no evidence is invented here; every number derives
// from CHECKS/MANUAL_CONTROLS mappings or a real scan record.
import {
  CHECKS, FRAMEWORKS, MANUAL_CONTROLS, type FrameworkId,
} from './complianceCatalog';

const SEV_WEIGHT: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };

/** An attestation only counts while it is the current record for its
 *  control AND inside its TTL. Superseded/revoked/expired attestations are
 *  history, never coverage. Legacy records (no status/expiresAt) are
 *  treated as current with expiry derived from `at` + TTL. */
export function attestationState(a: any, now = new Date()): 'current' | 'expired' | 'superseded' | 'revoked' {
  if (a?.status === 'superseded' || a?.status === 'revoked') return a.status;
  const expires = a?.expiresAt ? Date.parse(a.expiresAt)
    : Date.parse(a?.at || '') + ATTESTATION_TTL_DAYS() * 86400000;
  return Number.isFinite(expires) && now.getTime() > expires ? 'expired' : 'current';
}
export const currentAttestations = (list: any[] = [], now = new Date()) =>
  list.filter((a) => attestationState(a, now) === 'current');

/** PASS checks in a scan whose evidence TTL has elapsed. A stale PASS is
 *  historical fact, not current assurance: it must not be relied on,
 *  counted as passing, or hidden from the gap list. */
export function stalePassChecks(scan: any, now = new Date(), framework?: string): any[] {
  return (scan?.checks || []).filter((c: any) => c.status === 'PASS'
    && (!framework || c.mappings?.[framework])
    && c.evidenceExpiresAt && now.getTime() > Date.parse(c.evidenceExpiresAt));
}

/** Evidence time-to-live by check severity: how long a PASS may be relied
 *  on before it must be re-collected. Policy, stated openly; overridable
 *  per severity via COMPLIANCE_EVIDENCE_TTL_<SEVERITY>_DAYS. */
export function evidenceTtlDays(severity: string): number {
  const env = Number(process.env[`COMPLIANCE_EVIDENCE_TTL_${severity.toUpperCase()}_DAYS`]);
  if (env > 0) return env;
  return ({ critical: 7, high: 30, medium: 90, low: 180 } as Record<string, number>)[severity] ?? 90;
}
export const ATTESTATION_TTL_DAYS = () =>
  Number(process.env.COMPLIANCE_ATTESTATION_TTL_DAYS) || 365;

/** Cross-mapping analytics: which checks carry which frameworks, where
 *  frameworks overlap (shared evidence), and -- given a scan -- which
 *  failing checks buy the most framework coverage when fixed (leverage). */
export function crossMapping(latestScan?: any) {
  const perCheck = CHECKS.map((c) => {
    const frameworks = Object.keys(c.mappings) as FrameworkId[];
    const controls = Object.values(c.mappings).reduce((a, v) => a + (v?.length || 0), 0);
    const scanCheck = latestScan?.checks?.find((x: any) => x.id === c.id);
    const stale = !!scanCheck && scanCheck.status === 'PASS' && scanCheck.evidenceExpiresAt
      && Date.now() > Date.parse(scanCheck.evidenceExpiresAt);
    return {
      checkId: c.id, title: c.title, category: c.category, severity: c.severity,
      status: stale ? 'PASS (stale evidence)' : (scanCheck?.status || 'NOT_ASSESSED'),
      staleEvidence: stale,
      frameworks, frameworkCount: frameworks.length, controlCount: controls,
      mappings: c.mappings,
      remediationKind: c.remediation.kind,
      leverage: scanCheck && (scanCheck.status !== 'PASS' || stale)
        ? SEV_WEIGHT[c.severity] * frameworks.length : 0,
    };
  });
  const perFramework = FRAMEWORKS.map((f) => {
    const mapped = CHECKS.filter((c) => c.mappings[f.id]);
    const controls = new Map<string, string[]>();
    for (const c of mapped) for (const ctl of c.mappings[f.id] || [])
      controls.set(ctl, [...(controls.get(ctl) || []), c.id]);
    return {
      framework: f.id, name: f.name,
      mappedChecks: mapped.length,
      mappedControls: controls.size,
      manualControls: MANUAL_CONTROLS[f.id].length,
      // Controls evidenced by exactly one check are single points of failure.
      singleEvidenceControls: [...controls.entries()]
        .filter(([, checks]) => checks.length === 1)
        .map(([control, checks]) => ({ control, checkId: checks[0] })),
      controls: [...controls.entries()].map(([control, checks]) => ({ control, checks })),
    };
  });
  const overlap: any[] = [];
  for (let i = 0; i < FRAMEWORKS.length; i++) {
    for (let j = i + 1; j < FRAMEWORKS.length; j++) {
      const a = FRAMEWORKS[i].id, b = FRAMEWORKS[j].id;
      const setA = new Set(CHECKS.filter((c) => c.mappings[a]).map((c) => c.id));
      const setB = new Set(CHECKS.filter((c) => c.mappings[b]).map((c) => c.id));
      const shared = [...setA].filter((id) => setB.has(id));
      const union = new Set([...setA, ...setB]).size;
      overlap.push({ pair: [a, b], sharedChecks: shared.length,
        jaccard: union ? Math.round((shared.length / union) * 10000) / 10000 : 0,
        sharedCheckIds: shared });
    }
  }
  overlap.sort((x, y) => y.jaccard - x.jaccard);
  const leverageRanking = perCheck.filter((c) => c.leverage > 0)
    .sort((a, b) => b.leverage - a.leverage)
    .map((c) => ({ checkId: c.checkId, title: c.title, severity: c.severity,
      status: c.status, leverage: c.leverage, frameworksImproved: c.frameworks,
      remediationKind: c.remediationKind,
      note: c.staleEvidence
        ? 'PASS evidence has expired; re-run the scan to re-collect it before relying on this check.'
        : `Fixing this one check evidences controls in ${c.frameworkCount} framework(s) at once.` }));
  return {
    checks: perCheck, frameworks: perFramework, overlap,
    leverageRanking,
    basedOnScan: latestScan ? { id: latestScan.id, finishedAt: latestScan.finishedAt } : null,
    note: latestScan
      ? 'Leverage = severity weight x frameworks mapped, for non-PASS checks in the latest scan. ' +
        'Mapping shows shared evidence, not certification: each framework still needs its assessor.'
      : 'No scan yet: mapping structure only, leverage ranking needs a scan. Run POST /api/compliance/scan.',
  };
}

/** Evidence freshness: age of the latest scan, per-check expiry against
 *  severity TTLs, stale PASS evidence that must not be relied on, and
 *  attestation/doc-pack age. Historical scans are never mutated; stale
 *  evidence is flagged for re-collection. */
export function evidenceFreshness(input: {
  latestScan?: any; attestations?: any[]; docPacks?: any[]; now?: Date;
}) {
  const now = input.now || new Date();
  const scan = input.latestScan;
  if (!scan) {
    return { assessed: false, status: 'not-assessed',
      note: 'No compliance scan has run; there is no evidence whose freshness could be measured.' };
  }
  const collectedAt = Date.parse(scan.finishedAt);
  const ageDays = Math.max(0, (now.getTime() - collectedAt) / 86400000);
  const checks = (scan.checks || []).map((c: any) => {
    const ttl = evidenceTtlDays(c.severity);
    const expiresAt = new Date(collectedAt + ttl * 86400000).toISOString();
    const freshness = ageDays > ttl ? 'expired' : ageDays > ttl * 0.75 ? 'expiring-soon' : 'fresh';
    return { checkId: c.id, title: c.title, severity: c.severity, status: c.status,
      collectedAt: scan.finishedAt, evidenceTtlDays: ttl, expiresAt, freshness,
      relyOnEvidence: !(c.status === 'PASS' && freshness === 'expired') };
  });
  const stalePass = checks.filter((c: any) => c.status === 'PASS' && c.freshness === 'expired');
  const expiringSoon = checks.filter((c: any) => c.freshness === 'expiring-soon');
  const attestations = (input.attestations || []).map((a: any) => {
    const age = Math.max(0, (now.getTime() - Date.parse(a.at)) / 86400000);
    const st = attestationState(a, now);
    return { framework: a.framework, controlId: a.controlId, at: a.at,
      expiresAt: a.expiresAt || new Date(Date.parse(a.at) + ATTESTATION_TTL_DAYS() * 86400000).toISOString(),
      state: st,
      ageDays: Math.round(age * 10) / 10, ttlDays: ATTESTATION_TTL_DAYS(),
      freshness: st === 'current' ? 'fresh' : 'expired',
      note: 'Self-attested/unverified; expired attestations should be re-attested with current evidence.' };
  });
  const latestPack = (input.docPacks || [])[0] || null;
  const status = stalePass.length ? 'stale-evidence'
    : expiringSoon.length ? 'expiring-soon' : 'fresh';
  return {
    assessed: true, status,
    scanId: scan.id, collectedAt: scan.finishedAt,
    ageDays: Math.round(ageDays * 100) / 100,
    checks, stalePass, expiringSoon, attestations,
    expiredAttestations: attestations.filter((a: any) => a.freshness === 'expired'),
    docPack: latestPack ? { id: latestPack.id, generatedAt: latestPack.generatedAt,
      ageDays: Math.round(((now.getTime() - Date.parse(latestPack.generatedAt)) / 86400000) * 100) / 100,
      basedOnScanId: latestPack.scanId,
      current: latestPack.scanId === scan.id } : null,
    recommendation: stalePass.length
      ? `${stalePass.length} PASS result(s) rest on expired evidence; re-run the scan before relying on them or showing them to an auditor.`
      : expiringSoon.length
        ? 'Some evidence expires within 25% of its TTL; schedule a re-scan.'
        : 'Evidence is within its freshness TTLs.',
    policy: 'Evidence TTL by severity: critical 7d, high 30d, medium 90d, low 180d ' +
      '(COMPLIANCE_EVIDENCE_TTL_<SEVERITY>_DAYS overrides); attestations 365d.',
  };
}

export interface Regression {
  checkId: string; title: string; severity: string;
  from: string; to: string;
  kind: 'regression' | 'evidence-loss' | 'improvement' | 'new-gap' | 'unchanged-fail';
  frameworks: string[];
}

/** Scan-to-scan diff: PASS->FAIL regressions, PASS->NOT_ASSESSED evidence
 *  loss, FAIL->PASS improvements, readiness deltas per framework. */
export function scanRegressions(previous: any, current: any) {
  if (!previous || !current) {
    return { comparable: false, regressions: [] as Regression[], improvements: [] as Regression[],
      note: !current ? 'No scan yet.' : 'Only one scan retained; regressions need a previous scan to compare against.' };
  }
  const prevById = new Map<string, any>((previous.checks || []).map((c: any) => [c.id, c]));
  const regressions: Regression[] = []; const improvements: Regression[] = [];
  for (const c of current.checks || []) {
    const prev = prevById.get(c.id);
    if (!prev || prev.status === c.status) continue;
    const base = { checkId: c.id, title: c.title, severity: c.severity,
      from: prev.status, to: c.status,
      frameworks: Object.keys(c.mappings || {}) };
    if (prev.status === 'PASS' && c.status === 'FAIL')
      regressions.push({ ...base, kind: 'regression' });
    else if (prev.status === 'PASS' && c.status === 'NOT_ASSESSED')
      regressions.push({ ...base, kind: 'evidence-loss' });
    else if (prev.status === 'FAIL' && c.status === 'PASS')
      improvements.push({ ...base, kind: 'improvement' });
    else if (prev.status === 'NOT_ASSESSED' && c.status === 'FAIL')
      regressions.push({ ...base, kind: 'new-gap' });
  }
  const frameworkDeltas: Record<string, any> = {};
  for (const fw of current.frameworks || []) {
    const cur = current.summary?.[fw]; const prev = previous.summary?.[fw];
    if (!cur) continue;
    frameworkDeltas[fw] = {
      readinessPercent: cur.readinessPercent,
      readinessDelta: prev && cur.readinessPercent !== null && prev.readinessPercent !== null
        ? cur.readinessPercent - prev.readinessPercent : null,
      passDelta: prev ? cur.pass - prev.pass : null,
      failDelta: prev ? cur.fail - prev.fail : null,
    };
  }
  const sevRank = (r: Regression) => SEV_WEIGHT[r.severity] || 0;
  regressions.sort((a, b) => sevRank(b) - sevRank(a));
  return {
    comparable: true,
    previousScan: { id: previous.id, finishedAt: previous.finishedAt },
    currentScan: { id: current.id, finishedAt: current.finishedAt },
    regressions, improvements, frameworkDeltas,
    alertWorthy: regressions.filter((r) => r.kind === 'regression' &&
      (r.severity === 'critical' || r.severity === 'high')),
    note: 'PASS->FAIL is a regression; PASS->NOT_ASSESSED is evidence loss (collector/agent stopped ' +
      'reporting); NOT_ASSESSED->FAIL is a newly visible gap, not necessarily a new weakness.',
  };
}

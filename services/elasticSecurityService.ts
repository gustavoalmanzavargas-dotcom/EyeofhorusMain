import { 
  HscEvent, 
  HqlSavedQuery, 
  HqlQueryResult, 
  TimelineItem, 
  EntityRiskProfile, 
  HorusDetectionRule,
  SuppressionRule,
  SecurityException,
  EventFilterPolicy,
  LiveQueryPack,
  LiveQueryResult,
  AttackDiscoveryStory,
  MlAnomalyRecord,
  LogSourceHealth,
  DataLifecyclePolicy,
  SecurityContentPack
} from '../types';
import { novaCache } from '../server/nova/engine';

// =========================================================================
// 70. HORUS SECURITY COMMON SCHEMA (HSC) DATASET
// No seed/demo records: every collection below starts empty and only
// contains records created through the API or loaded from the database.
// =========================================================================
export let hscEvents: HscEvent[] = [];

// =========================================================================
// 55. HQL (HORUS QUERY LANGUAGE) SAVED QUERIES & SAMPLES
// =========================================================================
export let hqlSavedQueries: HqlSavedQuery[] = [];

// =========================================================================
// HQL QUERY EVALUATOR (Original Cyverax Query Parser & Execution Engine)
// Nova core (phase 26): queries compile ONCE into a plan (parsed
// predicates, pre-split field paths, pre-lowered comparison values)
// cached in the Nova TTL/LRU cache; execution then runs the compiled
// predicates over the corpus instead of re-splitting/regexing the
// condition text for every event (the old hot path). Semantics are
// unchanged: same grammar, same alias map, same result shape.
// =========================================================================
const HQL_ALIASES: Record<string, string> = { user: 'user.name', host: 'host.name', srcip: 'source_ip',
  ip: 'source_ip', process: 'process.name', category: 'event.category', action: 'event.action',
  outcome: 'event.outcome', dataset: 'event.dataset', technique: 'threat.technique',
  tactic: 'threat.tactic', severity: 'risk.severity', level: 'event.severity' };

type HqlPredicate = (e: any) => boolean;
interface HqlPlan {
  dataset: string | null;
  predicates: HqlPredicate[];
  timeranges: Array<{ cutoff?: number; from?: number; to?: number; relativeMs?: number }>;
  limit: number; sortField: string; sortDir: string;
  groupByFields: string[]; statsField: string | null; correlateField: string | null;
}

function hqlFieldGetter(field: string): (e: any) => any {
  const path = (HQL_ALIASES[field] || field).split('.');
  return (e: any) => {
    let cur = e;
    for (const p of path) {
      if (cur === undefined || cur === null) { cur = undefined; break; }
      cur = cur[p];
    }
    return cur !== undefined ? cur : e?.fields?.[field];
  };
}

function compileHqlCondition(condition: string): HqlPredicate {
  const splitTop = (text: string, kw: string) => {
    const parts: string[] = []; let depth = 0, quote = '', cur = '';
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (quote) { cur += ch; if (ch === quote) quote = ''; continue; }
      if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
      if (ch === '(') depth++; if (ch === ')') depth--;
      if (depth === 0 && text.slice(i, i + kw.length + 2).toUpperCase() === ` ${kw} `) {
        parts.push(cur); cur = ''; i += kw.length + 1; continue;
      }
      cur += ch;
    }
    parts.push(cur); return parts;
  };
  const orParts = splitTop(condition, 'OR');
  if (orParts.length > 1) {
    const subs = orParts.map(p => compileHqlCondition(p.trim()));
    return (e) => subs.some(fn => fn(e));
  }
  const andParts = splitTop(condition, 'AND');
  if (andParts.length > 1) {
    const subs = andParts.map(p => compileHqlCondition(p.trim()));
    return (e) => subs.every(fn => fn(e));
  }
  let cond = condition.trim();
  if (cond.startsWith('(') && cond.endsWith(')')) cond = cond.slice(1, -1).trim();
  const m = /^([\w.]+)\s*(==|!=|>=|<=|>|<|CONTAINS)\s*(.+)$/i.exec(cond);
  if (!m) return () => false;
  const [, field, opRaw, rawRight] = m;
  const right = rawRight.trim().replace(/^["']|["']$/g, '');
  const rightLower = right.toLowerCase();
  const op = opRaw.toUpperCase();
  const get = hqlFieldGetter(field);
  if (op === 'CONTAINS') return (e) => String(get(e) ?? '').toLowerCase().includes(rightLower);
  if (op === '==') return (e) => String(get(e) ?? '').toLowerCase() === rightLower;
  if (op === '!=') return (e) => String(get(e) ?? '').toLowerCase() !== rightLower;
  const dateRight = Date.parse(right);
  const numRight = Number(right);
  const isTimestamp = field === 'timestamp';
  return (e) => {
    const val = get(e);
    const dateVal = isTimestamp ? Date.parse(String(val)) : NaN;
    const a = !isNaN(dateVal) && !isNaN(dateRight) ? dateVal : Number(val);
    const b = !isNaN(dateVal) && !isNaN(dateRight) ? dateRight : numRight;
    if (isNaN(a) || isNaN(b)) return false;
    return op === '>=' ? a >= b : op === '<=' ? a <= b : op === '>' ? a > b : a < b;
  };
}

function compileHqlPlan(queryString: string): HqlPlan {
  const lines = String(queryString || '').split('\n').map(l => l.trim())
    .filter(l => l.length > 0 && !l.startsWith('#'));
  const plan: HqlPlan = { dataset: null, predicates: [], timeranges: [],
    limit: 100, sortField: 'timestamp', sortDir: 'DESC',
    groupByFields: [], statsField: null, correlateField: null };
  for (const line of lines) {
    const cleanLine = line.startsWith('|') ? line.substring(1).trim() : line;
    const upper = cleanLine.toUpperCase();
    if (upper.startsWith('FROM')) {
      const dataset = cleanLine.substring(4).trim().toLowerCase();
      if (dataset !== '*' && dataset !== 'all') plan.dataset = dataset;
    } else if (upper.startsWith('WHERE')) {
      plan.predicates.push(compileHqlCondition(cleanLine.substring(5).trim()));
    } else if (upper.startsWith('TIMERANGE') || upper.startsWith('TIME RANGE')) {
      const spec = cleanLine.replace(/^time\s?range/i, '').trim();
      const last = /^last\s+(\d+(?:\.\d+)?)\s*(m|min|h|hr|d|day)/i.exec(spec);
      if (last) {
        const mult: any = { m: 6e4, min: 6e4, h: 36e5, hr: 36e5, d: 864e5, day: 864e5 };
        // Relative ranges stay relative in the cached plan; the
        // cutoff is computed per execution, never frozen in cache.
        plan.timeranges.push({ relativeMs: Number(last[1]) * mult[last[2].toLowerCase()] });
      } else {
        const range = /^(\S+)\s+TO\s+(\S+)$/i.exec(spec);
        if (range) plan.timeranges.push({ from: Date.parse(range[1]), to: Date.parse(range[2]) });
      }
    } else if (upper.startsWith('GROUP BY')) {
      plan.groupByFields = cleanLine.substring(8).trim().split(',').map(s => s.trim()).filter(Boolean);
    } else if (upper.startsWith('STATS')) {
      const by = /count\s*\(\s*\)\s*(?:by\s+([\w.]+))?/i.exec(cleanLine);
      plan.statsField = by?.[1] || plan.groupByFields[0] || 'event.category';
    } else if (upper.startsWith('CORRELATE')) {
      plan.correlateField = cleanLine.substring(9).trim().split(/\s+/)[0] || 'host';
    } else if (upper.startsWith('SORT')) {
      const parts = cleanLine.substring(4).trim().split(/\s+/);
      plan.sortField = parts[0] || 'timestamp'; plan.sortDir = (parts[1] || 'DESC').toUpperCase();
    } else if (upper.startsWith('LIMIT')) {
      const lim = parseInt(cleanLine.substring(5).trim(), 10);
      if (!isNaN(lim)) plan.limit = lim;
    }
  }
  return plan;
}

const hqlPlanCache = novaCache<HqlPlan>({
  name: 'hql-plans', maxEntries: 256, defaultTtlMs: 10 * 60 * 1000,
});

export function evaluateHqlQuery(queryString: string, sourceEvents?: any[]): HqlQueryResult {
  const startTime = Date.now();
  const plan = hqlPlanCache.getOrCompute(String(queryString || ''),
    () => compileHqlPlan(queryString), { tags: ['hql-plan'] });
  const source = sourceEvents ?? hscEvents;
  const now = Date.now();
  const ranges = plan.timeranges.map(r => r.relativeMs !== undefined
    ? { from: now - r.relativeMs, to: Infinity }
    : { from: r.from ?? -Infinity, to: r.to ?? Infinity });
  let results: any[] = [];
  for (const e of source) {
    if (plan.dataset) {
      const ds = String(e.event?.dataset || '').toLowerCase();
      if (!(ds.includes(plan.dataset) || plan.dataset.includes(ds))) continue;
    }
    let ok = true;
    for (const p of plan.predicates) if (!p(e)) { ok = false; break; }
    if (!ok) continue;
    if (ranges.length) {
      const t = Date.parse(e.timestamp);
      for (const r of ranges) if (!(t >= r.from && t <= r.to)) { ok = false; break; }
      if (!ok) continue;
    }
    results.push(e);
  }
  const totalHits = results.length;

  const aggregate = (field: string) => {
    const get = hqlFieldGetter(field);
    const buckets = new Map<string, number>();
    for (const e of results) {
      const key = String(get(e) ?? '(none)');
      buckets.set(key, (buckets.get(key) || 0) + 1);
    }
    return { field, buckets: [...buckets].map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count) };
  };
  const aggregations: any[] = [];
  for (const f of plan.groupByFields) aggregations.push(aggregate(f));
  if (plan.statsField && !plan.groupByFields.includes(plan.statsField))
    aggregations.push(aggregate(plan.statsField));
  if (plan.correlateField) {
    const agg = aggregate(plan.correlateField);
    agg.buckets = agg.buckets.filter(b => b.count >= 2);
    aggregations.push({ ...agg, correlated: true });
  }

  // STATS/GROUP BY/CORRELATE return aggregation rows, not raw events.
  // (Nova: aggregation queries skip the full-corpus sort entirely.)
  const aggField = plan.statsField || plan.groupByFields[0] || plan.correlateField;
  if (aggField) {
    const agg = aggregations.find(a => a.field === aggField) || aggregate(aggField);
    const rows = agg.buckets.slice(0, plan.limit).map(b => ({ [aggField]: b.key, count: b.count }));
    return { columns: [aggField, 'count'], rows, totalHits,
      executionTimeMs: Date.now() - startTime, aggregations } as HqlQueryResult;
  }

  // Decorate-sort-undecorate: the sort key is read once per row, not
  // once per comparison.
  const getSort = hqlFieldGetter(plan.sortField);
  const decorated = results.map(e => ({ e, k: getSort(e) }));
  const asc = plan.sortDir === 'ASC';
  decorated.sort((a, b) => a.k === b.k ? 0
    : asc ? (a.k > b.k ? 1 : -1) : (a.k < b.k ? 1 : -1));
  const rows = decorated.slice(0, plan.limit).map(({ e }) => ({
    timestamp: e.timestamp, category: e.event.category, action: e.event.action,
    outcome: e.event.outcome, host: e.host?.name || '', user: e.user?.name || '',
    process: e.process?.name || '', threat: e.threat?.indicator || '',
    technique: e.threat?.technique || '', riskScore: e.risk?.score ?? null,
    severity: e.risk?.severity || '', raw: e,
  }));
  return {
    columns: ['timestamp','category','action','outcome','host','user','process','threat','technique','riskScore','severity'],
    rows, totalHits, executionTimeMs: Date.now() - startTime,
    ...(aggregations.length ? { aggregations } : {}),
  } as HqlQueryResult;
}

function getNestedValue(obj: any, path: string): any {
  if (!obj || !path) return undefined;
  const parts = path.split('.');
  let current = obj;
  for (const p of parts) {
    if (current === undefined || current === null) return undefined;
    current = current[p];
  }
  return current;
}

// =========================================================================
// 57. HORUS TIMELINE INVESTIGATION WORKSPACE
// =========================================================================
export let timelineItems: TimelineItem[] = [];

// =========================================================================
// 58. ENTITY ANALYTICS & UEBA (USER & HOST RISK PROFILES)
// =========================================================================
export let entityProfiles: EntityRiskProfile[] = [];

// =========================================================================
// 59, 60 & 84. DETECTION RULES LIBRARY & DETECTION-AS-CODE
// =========================================================================
export let detectionRules: HorusDetectionRule[] = [];

// =========================================================================
// 61, 62 & 63. ALERT SUPPRESSION, EXCEPTIONS & EVENT FILTERING
// =========================================================================
export let suppressionRules: SuppressionRule[] = [];

export let securityExceptions: SecurityException[] = [];

export let eventFilters: EventFilterPolicy[] = [];

// =========================================================================
// 64. HORUS LIVE QUERY (OSQUERY ENDPOINT INTERROGATION)
// =========================================================================
export let liveQueryPacks: LiveQueryPack[] = [];

// =========================================================================
// 66. HORUS ATTACK DISCOVERY (AI-COALESCED ATTACK STORIES)
// =========================================================================
export let attackDiscoveryStories: AttackDiscoveryStory[] = [];

// =========================================================================
// 67. MACHINE LEARNING SECURITY ANALYTICS
// =========================================================================
export let mlAnomalies: MlAnomalyRecord[] = [];

// =========================================================================
// 73. DATA INGESTION HEALTH & 74. DATA LIFECYCLE
// =========================================================================
export let logSourceHealth: LogSourceHealth[] = [];

export let dataLifecycles: DataLifecyclePolicy[] = [];

// =========================================================================
// 85 & 86. SECURITY CONTENT PACKS & MARKETPLACE
// =========================================================================
export let securityContentPacks: SecurityContentPack[] = [];

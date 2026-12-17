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
// =========================================================================
export function evaluateHqlQuery(queryString: string, sourceEvents?: any[]): HqlQueryResult {
  const startTime = Date.now();
  let results = [...(sourceEvents ?? hscEvents)];
  const lines = String(queryString || '').split('\n').map(l => l.trim())
    .filter(l => l.length > 0 && !l.startsWith('#'));
  let limit = 100, sortField = 'timestamp', sortDir = 'DESC';
  let groupByFields: string[] = [];
  let statsField: string | null = null;
  let correlateField: string | null = null;

  const fieldVal = (e: any, field: string): any => {
    const aliases: Record<string,string> = { user:'user.name', host:'host.name', srcip:'source_ip',
      ip:'source_ip', process:'process.name', category:'event.category', action:'event.action',
      outcome:'event.outcome', dataset:'event.dataset', technique:'threat.technique',
      tactic:'threat.tactic', severity:'risk.severity', level:'event.severity' };
    const v = getNestedValue(e, aliases[field] || field);
    return v !== undefined ? v : e.fields?.[field];
  };
  const evalCondition = (e: any, condition: string): boolean => {
    // Split on top-level OR first, then AND (AND binds tighter).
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
    if (orParts.length > 1) return orParts.some(p => evalCondition(e, p.trim()));
    const andParts = splitTop(condition, 'AND');
    if (andParts.length > 1) return andParts.every(p => evalCondition(e, p.trim()));
    let cond = condition.trim();
    if (cond.startsWith('(') && cond.endsWith(')')) cond = cond.slice(1, -1).trim();
    const m = /^([\w.]+)\s*(==|!=|>=|<=|>|<|CONTAINS)\s*(.+)$/i.exec(cond);
    if (!m) return false;
    const [, field, opRaw, rawRight] = m;
    const right = rawRight.trim().replace(/^["']|["']$/g, '');
    const val = fieldVal(e, field);
    const op = opRaw.toUpperCase();
    if (op === 'CONTAINS') return String(val ?? '').toLowerCase().includes(right.toLowerCase());
    if (op === '==') return String(val ?? '').toLowerCase() === right.toLowerCase();
    if (op === '!=') return String(val ?? '').toLowerCase() !== right.toLowerCase();
    // Numeric or date comparison (timestamps compare as dates).
    const dateVal = field === 'timestamp' ? Date.parse(String(val)) : NaN;
    const dateRight = Date.parse(right);
    const a = !isNaN(dateVal) && !isNaN(dateRight) ? dateVal : Number(val);
    const b = !isNaN(dateVal) && !isNaN(dateRight) ? dateRight : Number(right);
    if (isNaN(a) || isNaN(b)) return false;
    return op === '>=' ? a >= b : op === '<=' ? a <= b : op === '>' ? a > b : a < b;
  };

  for (const line of lines) {
    const cleanLine = line.startsWith('|') ? line.substring(1).trim() : line;
    const upper = cleanLine.toUpperCase();
    if (upper.startsWith('FROM')) {
      const dataset = cleanLine.substring(4).trim().toLowerCase();
      if (dataset !== '*' && dataset !== 'all') {
        results = results.filter(e => e.event.dataset.toLowerCase().includes(dataset) || dataset.includes(e.event.dataset.toLowerCase()));
      }
    } else if (upper.startsWith('WHERE')) {
      const condition = cleanLine.substring(5).trim();
      results = results.filter(e => evalCondition(e, condition));
    } else if (upper.startsWith('TIMERANGE') || upper.startsWith('TIME RANGE')) {
      // | TIMERANGE last 24h   | TIMERANGE 2026-01-01 TO 2026-01-02
      const spec = cleanLine.replace(/^time\s?range/i, '').trim();
      const last = /^last\s+(\d+(?:\.\d+)?)\s*(m|min|h|hr|d|day)/i.exec(spec);
      if (last) {
        const mult: any = { m: 6e4, min: 6e4, h: 36e5, hr: 36e5, d: 864e5, day: 864e5 };
        const cutoff = Date.now() - Number(last[1]) * mult[last[2].toLowerCase()];
        results = results.filter(e => Date.parse(e.timestamp) >= cutoff);
      } else {
        const range = /^(\S+)\s+TO\s+(\S+)$/i.exec(spec);
        if (range) results = results.filter(e => {
          const t = Date.parse(e.timestamp);
          return t >= Date.parse(range[1]) && t <= Date.parse(range[2]);
        });
      }
    } else if (upper.startsWith('GROUP BY')) {
      groupByFields = cleanLine.substring(8).trim().split(',').map(s => s.trim()).filter(Boolean);
    } else if (upper.startsWith('STATS')) {
      const by = /count\s*\(\s*\)\s*(?:by\s+([\w.]+))?/i.exec(cleanLine);
      statsField = by?.[1] || groupByFields[0] || 'event.category';
    } else if (upper.startsWith('CORRELATE')) {
      correlateField = cleanLine.substring(9).trim().split(/\s+/)[0] || 'host';
    } else if (upper.startsWith('SORT')) {
      const parts = cleanLine.substring(4).trim().split(/\s+/);
      sortField = parts[0] || 'timestamp'; sortDir = (parts[1] || 'DESC').toUpperCase();
    } else if (upper.startsWith('LIMIT')) {
      const lim = parseInt(cleanLine.substring(5).trim(), 10);
      if (!isNaN(lim)) limit = lim;
    }
  }

  results.sort((a, b) => {
    const valA = fieldVal(a, sortField), valB = fieldVal(b, sortField);
    if (valA === valB) return 0;
    return sortDir === 'ASC' ? (valA > valB ? 1 : -1) : (valA < valB ? 1 : -1);
  });
  const totalHits = results.length;

  const aggregate = (field: string) => {
    const buckets = new Map<string, number>();
    for (const e of results) {
      const key = String(fieldVal(e, field) ?? '(none)');
      buckets.set(key, (buckets.get(key) || 0) + 1);
    }
    return { field, buckets: [...buckets].map(([key, count]) => ({ key, count }))
      .sort((a, b) => b.count - a.count) };
  };
  const aggregations: any[] = [];
  for (const f of groupByFields) aggregations.push(aggregate(f));
  if (statsField && !groupByFields.includes(statsField)) aggregations.push(aggregate(statsField));
  if (correlateField) {
    const agg = aggregate(correlateField);
    agg.buckets = agg.buckets.filter(b => b.count >= 2);
    aggregations.push({ ...agg, correlated: true });
  }

  // STATS/GROUP BY/CORRELATE return aggregation rows, not raw events.
  const aggField = statsField || groupByFields[0] || correlateField;
  if (aggField) {
    const agg = aggregations.find(a => a.field === aggField) || aggregate(aggField);
    const rows = agg.buckets.slice(0, limit).map(b => ({ [aggField]: b.key, count: b.count }));
    return { columns: [aggField, 'count'], rows, totalHits,
      executionTimeMs: Date.now() - startTime, aggregations } as HqlQueryResult;
  }

  const rows = results.slice(0, limit).map(e => ({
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

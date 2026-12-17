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
export function evaluateHqlQuery(queryString: string): HqlQueryResult {
  const startTime = Date.now();
  let results = [...hscEvents];

  const lines = queryString
    .split('\n')
    .map(l => l.trim())
    .filter(l => l.length > 0 && !l.startsWith('#'));

  let limit = 100;
  let sortField = 'timestamp';
  let sortDir = 'DESC';
  let groupByFields: string[] = [];

  for (const line of lines) {
    const cleanLine = line.startsWith('|') ? line.substring(1).trim() : line;

    if (cleanLine.toUpperCase().startsWith('FROM')) {
      const dataset = cleanLine.substring(4).trim().toLowerCase();
      if (dataset !== '*' && dataset !== 'all') {
        results = results.filter(e => e.event.dataset.toLowerCase().includes(dataset) || dataset.includes(e.event.dataset.toLowerCase()));
      }
    } else if (cleanLine.toUpperCase().startsWith('WHERE')) {
      const condition = cleanLine.substring(5).trim();
      
      // Simple condition parsers
      if (condition.includes('==')) {
        const [left, right] = condition.split('==').map(s => s.trim().replace(/^["']|["']$/g, ''));
        results = results.filter(e => {
          const val = getNestedValue(e, left);
          return String(val).toLowerCase() === right.toLowerCase();
        });
      } else if (condition.toUpperCase().includes('CONTAINS')) {
        const parts = condition.split(/CONTAINS/i).map(s => s.trim().replace(/^["']|["']$/g, ''));
        const [left, right] = parts;
        results = results.filter(e => {
          const val = getNestedValue(e, left);
          return String(val || '').toLowerCase().includes(right.toLowerCase());
        });
      } else if (condition.includes('>=')) {
        const [left, right] = condition.split('>=').map(s => s.trim());
        const num = parseFloat(right);
        results = results.filter(e => {
          const val = getNestedValue(e, left);
          return typeof val === 'number' && val >= num;
        });
      } else if (condition.includes('>')) {
        const [left, right] = condition.split('>').map(s => s.trim());
        const num = parseFloat(right);
        results = results.filter(e => {
          const val = getNestedValue(e, left);
          return typeof val === 'number' && val > num;
        });
      }
    } else if (cleanLine.toUpperCase().startsWith('GROUP BY')) {
      const fields = cleanLine.substring(8).trim().split(',').map(s => s.trim());
      groupByFields = fields;
    } else if (cleanLine.toUpperCase().startsWith('SORT')) {
      const parts = cleanLine.substring(4).trim().split(' ');
      sortField = parts[0] || 'timestamp';
      sortDir = (parts[1] || 'DESC').toUpperCase();
    } else if (cleanLine.toUpperCase().startsWith('LIMIT')) {
      const lim = parseInt(cleanLine.substring(5).trim(), 10);
      if (!isNaN(lim)) limit = lim;
    }
  }

  // Sort
  results.sort((a, b) => {
    const valA = getNestedValue(a, sortField);
    const valB = getNestedValue(b, sortField);
    if (valA === valB) return 0;
    if (sortDir === 'ASC') {
      return valA > valB ? 1 : -1;
    }
    return valA < valB ? 1 : -1;
  });

  const totalHits = results.length;
  const sliced = results.slice(0, limit);

  // Flatten for table display
  const rows = sliced.map(e => ({
    timestamp: e.timestamp,
    category: e.event.category,
    action: e.event.action,
    outcome: e.event.outcome,
    host: e.host?.name || '',
    user: e.user?.name || '',
    process: e.process?.name || '',
    threat: e.threat?.indicator || '',
    technique: e.threat?.technique || '',
    riskScore: e.risk?.score ?? null,
    severity: e.risk?.severity || '',
    raw: e
  }));

  const columns = ['timestamp', 'category', 'action', 'outcome', 'host', 'user', 'process', 'threat', 'technique', 'riskScore', 'severity'];
  const executionTimeMs = Date.now() - startTime;

  return {
    columns,
    rows,
    totalHits,
    executionTimeMs
  };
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

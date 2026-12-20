// Event-filter depth (phase 5): structured conditions, real operators,
// validation, simulating mode, and measured (never estimated) savings.
//
// Before: a filter was one legacy string "field == value" or
// "field contains value", unvalidated, with estimatedReductionGbDay
// permanently 0 and no UI to create one. Now:
//   - conditions: [{ field, operator, value }] combined with AND
//     (legacy condition strings still parse, incl. new operators).
//   - operators: ==, !=, contains, notContains, startsWith, endsWith,
//     >, >=, <, <=, in / notIn (comma list), cidr / notCidr (IP fields,
//     v4+v6), exists, notExists. No regex (ReDoS surface).
// Phase 13 depth: protected-event bypass (Active filters never drop
// level>=12 or blacklisted-source events), optional expiry,
// measured simulated bytes + protected-bypass counters, savings rate
// denominated in accumulated Active time only, unknown legacy statuses
// fail safe to Disabled (never drop).
//   - status Active drops + counts; Simulating counts would-drop events
//     but lets them through (dry-run before enforcing); Disabled is inert.
//   - filteredCount / filteredBytes / simulatedCount / lastFilteredAt are
//     measured at ingest; savings shown in the console come from those
//     counters, not an estimate.

import { parseIp, parseIpCidr } from './ipUtil';

export interface FilterCondition { field: string; operator: string; value?: string }
export const FILTER_OPERATORS = [
  '==', '!=', 'contains', 'notContains', 'startsWith', 'endsWith',
  '>', '>=', '<', '<=', 'in', 'notIn', 'cidr', 'notCidr',
  'exists', 'notExists',
];
/** Events at/above this level are never dropped by an event filter. */
export const FILTER_PROTECTED_LEVEL = 12;
/** Per-instance cap so ingest matching stays bounded; stated in the API. */
export const MAX_EVENT_FILTERS_PER_INSTANCE = 200;
export const FILTER_STATUSES = ['Active', 'Simulating', 'Disabled'];

const FIELD_RE = /^[A-Za-z0-9_][A-Za-z0-9_.]{0,79}$/;

export function parseConditionString(raw: string): FilterCondition | null {
  const m = /^([\w.]+)\s*(==|!=|>=|<=|>|<|notContains|contains|startsWith|endsWith|notIn|in|notCidr|cidr)\s*(.+)$/i
    .exec(String(raw || '').trim());
  if (!m) return null;
  const opRaw = m[2].toLowerCase();
  const operator = FILTER_OPERATORS.find((o) => o.toLowerCase() === opRaw) || m[2];
  return { field: m[1], operator, value: m[3].trim().replace(/^"|"$/g, '') };
}

export function validateConditions(input: any): { conditions: FilterCondition[] } | { error: string } {
  let list: any[] = [];
  if (Array.isArray(input?.conditions) && input.conditions.length) list = input.conditions;
  else if (typeof input?.condition === 'string' && input.condition.trim()) {
    const parsed = parseConditionString(input.condition);
    if (!parsed) {
      return { error: 'Condition must look like "field == value" (operators: ' +
        FILTER_OPERATORS.join(', ') + '), or send conditions: [{field, operator, value}].' };
    }
    list = [parsed];
  } else {
    return { error: 'A condition is required: conditions: [{field, operator, value}] or condition: "field == value".' };
  }
  if (list.length > 10) return { error: 'At most 10 conditions per filter (combined with AND).' };
  const conditions: FilterCondition[] = [];
  for (const c of list) {
    const field = String(c?.field || '').trim();
    const operator = FILTER_OPERATORS.find(
      (o) => o.toLowerCase() === String(c?.operator || '').trim().toLowerCase());
    if (!FIELD_RE.test(field)) return { error: `Invalid filter field "${field}".` };
    if (!operator) {
      return { error: `Invalid operator "${c?.operator}". Use one of: ${FILTER_OPERATORS.join(', ')}.` };
    }
    const value = c?.value === undefined || c?.value === null ? '' : String(c.value).slice(0, 500);
    if (!['exists', 'notExists'].includes(operator) && value === '') {
      return { error: `Operator ${operator} on ${field} needs a value.` };
    }
    if (['cidr', 'notCidr'].includes(operator) && !parseIpCidr(value)) {
      return { error: `Operator ${operator} on ${field} needs a valid CIDR value (e.g. 10.0.0.0/8 or 2001:db8::/32).` };
    }
    if (['in', 'notIn'].includes(operator) &&
        !value.split(',').map((x) => x.trim()).filter(Boolean).length) {
      return { error: `Operator ${operator} on ${field} needs a comma-separated list with at least one entry.` };
    }
    conditions.push({ field, operator, value });
  }
  return { conditions };
}

export function canonicalCondition(conditions: FilterCondition[]): string {
  return conditions.map((c) => ['exists', 'notExists'].includes(c.operator)
    ? `${c.field} ${c.operator}` : `${c.field} ${c.operator} ${c.value}`).join(' AND ');
}

function matchOne(actual: any, operator: string, value: string): boolean {
  if (operator === 'exists') return actual !== undefined && actual !== null && actual !== '' &&
    !(Array.isArray(actual) && actual.length === 0);
  if (operator === 'notExists') return actual === undefined || actual === null || actual === '' ||
    (Array.isArray(actual) && actual.length === 0);
  if (actual === undefined || actual === null)
    return ['!=', 'notContains', 'notIn', 'notCidr'].includes(operator);
  // Array-valued fields (e.g. tags): positive operators match if ANY
  // element matches; negative operators require NO element to match.
  if (Array.isArray(actual)) {
    const negative: Record<string, string> = {
      '!=': '==', notContains: 'contains', notIn: 'in', notCidr: 'cidr',
    };
    if (negative[operator])
      return actual.every((el) => !matchOne(el, negative[operator], value));
    return actual.some((el) => matchOne(el, operator, value));
  }
  const a = String(actual).toLowerCase();
  const v = value.toLowerCase();
  switch (operator) {
    case '==': return a === v;
    case '!=': return a !== v;
    case 'contains': return a.includes(v);
    case 'notContains': return !a.includes(v);
    case 'notIn': return !v.split(',').map((x) => x.trim()).filter(Boolean).includes(a);
    case 'cidr': case 'notCidr': {
      const ip = parseIp(String(actual)); const net = parseIpCidr(value);
      if (!ip || !net || ip.family !== net.family) return operator === 'notCidr';
      const inside = ip.value >= net.start && ip.value <= net.end;
      return operator === 'cidr' ? inside : !inside;
    }
    case 'startsWith': return a.startsWith(v);
    case 'endsWith': return a.endsWith(v);
    case 'in': return v.split(',').map((x) => x.trim()).filter(Boolean).includes(a);
    case '>': case '>=': case '<': case '<=': {
      const an = Number(actual), vn = Number(value);
      if (!Number.isFinite(an) || !Number.isFinite(vn)) return false;
      return operator === '>' ? an > vn : operator === '>=' ? an >= vn
        : operator === '<' ? an < vn : an <= vn;
    }
    default: return false;
  }
}

export function filterConditionsOf(filter: any): FilterCondition[] {
  if (Array.isArray(filter?.conditions) && filter.conditions.length) return filter.conditions;
  const parsed = parseConditionString(String(filter?.condition || ''));
  return parsed ? [parsed] : [];
}

export function eventMatchesFilter(
  filter: any, event: any, getField: (e: any, f: string) => any,
): boolean {
  const conditions = filterConditionsOf(filter);
  if (!conditions.length) return false;
  return conditions.every((c) => matchOne(getField(event, c.field), c.operator, c.value || ''));
}

/** Effective status: expired filters are inert; an unknown legacy status
 *  fails safe to Disabled so a corrupt record can never drop events. */
export function filterEffectiveStatus(filter: any, nowMs = Date.now()): string {
  if (filter?.expiresAt && Date.parse(filter.expiresAt) <= nowMs) return 'Expired';
  return FILTER_STATUSES.includes(filter?.status) ? filter.status : 'Disabled';
}
export function filterIsExpired(filter: any, nowMs = Date.now()): boolean {
  return !!(filter?.expiresAt && Date.parse(filter.expiresAt) <= nowMs);
}
/** Validate an optional expiresAt: future, at most 366 days out. */
export function validateFilterExpiry(input: any):
  { expiresAt: string | null } | { error: string } {
  if (input === undefined || input === null || input === '') return { expiresAt: null };
  const ms = Date.parse(String(input));
  if (!Number.isFinite(ms)) return { error: 'expiresAt must be an ISO-8601 timestamp.' };
  if (ms <= Date.now()) return { error: 'expiresAt must be in the future.' };
  if (ms - Date.now() > 366 * 864e5)
    return { error: 'expiresAt must be at most 366 days out; review the filter instead of parking it forever.' };
  return { expiresAt: new Date(ms).toISOString() };
}
/** Accumulated time the filter has actually spent Active (ms), including
 *  the current Active stretch. Legacy records without tracking fall back
 *  to age since creation ONLY while Active, and say so via the caller. */
export function filterActiveMs(filter: any, nowMs = Date.now()): number {
  let ms = Number(filter.activeMs || 0);
  if (filterEffectiveStatus(filter, nowMs) === 'Active') {
    const since = Date.parse(filter.activeSince || filter.countersResetAt ||
      filter.createdAt || '');
    if (Number.isFinite(since)) ms += Math.max(0, nowMs - since);
  }
  return ms;
}

/** Measured savings view: bytes actually dropped, plus a per-day rate
 *  only once the filter has a full day of accumulated Active time
 *  (time spent Simulating/Disabled/Expired never inflates the rate). */
export function filterSavings(filter: any): {
  filteredCount: number; filteredBytes: number; simulatedCount: number;
  simulatedBytes: number; protectedBypassCount: number;
  activeDays: number; measuredReductionGbDay: number | null;
  savingsBasis: string;
} {
  const filteredBytes = Number(filter.filteredBytes || 0);
  const activeDays = filterActiveMs(filter) / 864e5;
  return {
    filteredCount: Number(filter.filteredCount || 0),
    filteredBytes,
    simulatedCount: Number(filter.simulatedCount || 0),
    simulatedBytes: Number(filter.simulatedBytes || 0),
    protectedBypassCount: Number(filter.protectedBypassCount || 0),
    activeDays: Math.round(activeDays * 1000) / 1000,
    measuredReductionGbDay: activeDays >= 1
      ? Math.round((filteredBytes / activeDays / 1e9) * 1000) / 1000 : null,
    savingsBasis: activeDays >= 1
      ? 'measured dropped bytes / accumulated Active days'
      : 'not assessed: less than one accumulated Active day; no rate extrapolated',
  };
}

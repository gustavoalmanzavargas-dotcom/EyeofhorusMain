// Event-filter depth (phase 5): structured conditions, real operators,
// validation, simulating mode, and measured (never estimated) savings.
//
// Before: a filter was one legacy string "field == value" or
// "field contains value", unvalidated, with estimatedReductionGbDay
// permanently 0 and no UI to create one. Now:
//   - conditions: [{ field, operator, value }] combined with AND
//     (legacy condition strings still parse, incl. new operators).
//   - operators: ==, !=, contains, startsWith, endsWith, >, >=, <, <=,
//     in (comma list), exists, notExists. No regex (ReDoS surface).
//   - status Active drops + counts; Simulating counts would-drop events
//     but lets them through (dry-run before enforcing); Disabled is inert.
//   - filteredCount / filteredBytes / simulatedCount / lastFilteredAt are
//     measured at ingest; savings shown in the console come from those
//     counters, not an estimate.

export interface FilterCondition { field: string; operator: string; value?: string }
export const FILTER_OPERATORS = [
  '==', '!=', 'contains', 'startsWith', 'endsWith',
  '>', '>=', '<', '<=', 'in', 'exists', 'notExists',
];
export const FILTER_STATUSES = ['Active', 'Simulating', 'Disabled'];

const FIELD_RE = /^[A-Za-z0-9_][A-Za-z0-9_.]{0,79}$/;

export function parseConditionString(raw: string): FilterCondition | null {
  const m = /^([\w.]+)\s*(==|!=|>=|<=|>|<|contains|startsWith|endsWith|in)\s*(.+)$/i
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
    conditions.push({ field, operator, value });
  }
  return { conditions };
}

export function canonicalCondition(conditions: FilterCondition[]): string {
  return conditions.map((c) => ['exists', 'notExists'].includes(c.operator)
    ? `${c.field} ${c.operator}` : `${c.field} ${c.operator} ${c.value}`).join(' AND ');
}

function matchOne(actual: any, operator: string, value: string): boolean {
  if (operator === 'exists') return actual !== undefined && actual !== null && actual !== '';
  if (operator === 'notExists') return actual === undefined || actual === null || actual === '';
  if (actual === undefined || actual === null) return operator === '!=';
  const a = String(actual).toLowerCase();
  const v = value.toLowerCase();
  switch (operator) {
    case '==': return a === v;
    case '!=': return a !== v;
    case 'contains': return a.includes(v);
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

/** Measured savings view: bytes actually dropped, plus a per-day rate
 *  only once the filter has a full day of history (no extrapolation). */
export function filterSavings(filter: any): {
  filteredCount: number; filteredBytes: number; simulatedCount: number;
  measuredReductionGbDay: number | null;
} {
  const filteredBytes = Number(filter.filteredBytes || 0);
  const created = Date.parse(filter.createdAt || '');
  const ageDays = Number.isFinite(created) ? (Date.now() - created) / 864e5 : 0;
  return {
    filteredCount: Number(filter.filteredCount || 0),
    filteredBytes,
    simulatedCount: Number(filter.simulatedCount || 0),
    measuredReductionGbDay: ageDays >= 1
      ? Math.round((filteredBytes / ageDays / 1e9) * 1000) / 1000 : null,
  };
}

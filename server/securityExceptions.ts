// Security-exception enforcement (Phase 7D-A, completed Phase 8A).
//
// An exception is a time-bound, approved risk acceptance that suppresses
// SIEM alerts for events matching ALL of its stated conditions. Lifecycle:
//   Pending Approval --approve(admin)--> Active --expiry sweep--> Expired
//   Pending Approval --reject(admin)--> Rejected
//   Active/Pending   --revoke(admin)--> Revoked
// Only Active exceptions inside their validity window suppress anything.
// Pending/Rejected/Revoked/Expired records never suppress (previously any
// status other than Revoked/Expired applied, with a single field match and
// lazy expiry only when an event or list request happened by).
//
// Matching is AND across every stated condition: legacy scope/targetValue
// (or explicit field) plus optional conditions {ruleId, rule, host, user,
// sourceIp (exact or CIDR), destinationIp (exact or CIDR), process, hash,
// path, domain, technique}. Rule-scoped exceptions are enforced twice: at
// ingest when the event itself carries the rule, and per-alert in the rule
// engine, so an exception for rule A never silences rule B on the same
// event. Nothing here invents data: counters only move on real matches.
// Phase 9B: the same matcher now also gates the direct-alert paths
// (identity/canary/dark-web/phishing/shadow-IT, SCA/DNS, exposure and
// compliance regressions, manual IP-blacklist notices) via per-path
// normalized fields in server.ts; system/governance notices (exception
// expiry, dead log source, neural drift) stay non-suppressible. IP
// conditions accept IPv4 and IPv6, exact (canonical, so spelling
// variants and IPv4-mapped forms match) or CIDR.
import { parseIp, parseIpCidr, ipInRange } from './ipUtil';

export const EXCEPTION_STATUSES = [
  'Pending Approval', 'Active', 'Rejected', 'Revoked', 'Expired',
] as const;

export const EXCEPTION_SCOPES = [
  'Endpoint', 'Detection Rule', 'Trusted App', 'Trusted Hash',
  'Network Excluded', 'Path Excluded', 'User',
] as const;

const SCOPE_FIELD: Record<string, string> = {
  Endpoint: 'host', 'Detection Rule': 'rule', 'Trusted App': 'process',
  'Trusted Hash': 'hash', 'Network Excluded': 'srcip',
  'Path Excluded': 'path', User: 'user',
};

export const CONDITION_KEYS = [
  'ruleId', 'rule', 'host', 'user', 'sourceIp', 'destinationIp',
  'process', 'hash', 'path', 'domain', 'technique',
] as const;

const MAX_DURATION_MS = 366 * 864e5; // exceptions are time-bound, max ~1y

/** Parse an expiration/valid-from value. A bare date (YYYY-MM-DD, what the
 *  console date picker historically sent) means end of that UTC day for
 *  expiration and start of that UTC day for validFrom. Returns ms or NaN. */
export function parseExceptionTime(value: any, kind: 'expiration' | 'validFrom'): number {
  const s = String(value || '').trim();
  if (!s) return NaN;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s))
    return Date.parse(`${s}T${kind === 'expiration' ? '23:59:59.999' : '00:00:00.000'}Z`);
  return Date.parse(s);
}

/** Exact IP or CIDR containment (IPv4 and IPv6, canonical comparison so
 *  spelling variants / IPv4-mapped forms of one address match; families
 *  never cross-match). Non-IP values compare as strings. */
export function ipMatches(actual: any, expected: string): boolean {
  const a = String(actual || '').trim();
  const e = String(expected || '').trim();
  if (!a || !e) return false;
  if (e.includes('/')) {
    const range = parseIpCidr(e);
    const ip = parseIp(a);
    return !!range && !!ip && ipInRange(ip, range);
  }
  const pa = parseIp(a), pe = parseIp(e);
  if (pa && pe) return pa.family === pe.family && pa.canonical === pe.canonical;
  return a.toLowerCase() === e.toLowerCase();
}

function eventField(event: any, field: string): any {
  switch (field) {
    case 'host': case 'hostname': return event?.host?.name || event?.agentName;
    case 'user': case 'username': return event?.user?.name;
    case 'srcip': case 'source_ip': case 'sourceIp': case 'ip': return event?.source_ip || event?.source?.ip;
    case 'dstip': case 'destination_ip': case 'destinationIp': return event?.destination?.ip;
    case 'process': return event?.process?.name;
    case 'hash': return event?.file?.hash;
    case 'path': case 'filePath': return event?.file?.path;
    case 'domain': return event?.destination?.domain;
    case 'rule': return event?.rule;
    case 'ruleId': return event?.ruleId;
    case 'technique': return event?.threat?.technique;
    case 'tactic': return event?.threat?.tactic;
    case 'category': return event?.event?.category;
    case 'message': return event?.message;
    default: {
      let cur: any = event;
      for (const p of String(field).split('.')) { if (cur == null) return undefined; cur = cur[p]; }
      return cur === undefined ? event?.fields?.[field] : cur;
    }
  }
}

const eq = (actual: any, expected: string) =>
  actual !== undefined && actual !== null && actual !== '' &&
  String(actual).toLowerCase() === String(expected).toLowerCase();
/** Rule/message/path match by containment (operators write substrings);
 *  everything else is exact (case-insensitive), IPs exact-or-CIDR. */
function valueMatches(event: any, field: string, expected: string): boolean {
  if (field === 'srcip' || field === 'sourceIp' || field === 'ip')
    return ipMatches(eventField(event, 'srcip'), expected);
  if (field === 'dstip' || field === 'destinationIp')
    return ipMatches(eventField(event, 'dstip'), expected);
  const actual = eventField(event, field);
  if (['rule', 'message', 'description', 'path'].includes(field)) {
    const hay = String(actual ?? (field === 'rule' ? event?.message : '') ?? '');
    return hay !== '' && hay.toLowerCase().includes(String(expected).toLowerCase());
  }
  return eq(actual, expected);
}

/** All matchers stated on a record: legacy scope/target (or field) first,
 *  then each conditions entry. Empty array = matches nothing, ever. */
export function exceptionMatchers(exc: any): Array<{ field: string; value: string }> {
  const out: Array<{ field: string; value: string }> = [];
  const target = String(exc?.targetValue || exc?.value || '').trim();
  if (target) {
    const field = String(exc?.field || SCOPE_FIELD[exc?.scope] || 'message');
    out.push({ field, value: target });
  }
  const cond = exc?.conditions;
  if (cond && typeof cond === 'object') {
    for (const key of CONDITION_KEYS) {
      const v = String(cond[key] || '').trim();
      if (v) out.push({ field: key, value: v });
    }
  }
  return out;
}

export function exceptionHasRuleCondition(exc: any): boolean {
  return exceptionMatchers(exc).some((m) => m.field === 'ruleId' || m.field === 'rule');
}

/** True when the record is Active and `atMs` is inside its validity
 *  window. A parseable expiration is mandatory for enforcement. */
export function exceptionActiveAt(exc: any, atMs: number): boolean {
  if (!/^active$/i.test(String(exc?.status || ''))) return false;
  // Phase 8A: no silent grandfathering. An Active record without a
  // parseable expiration (legacy, pre-workflow) suppresses nothing, even
  // before the migration sweep flips it to Expired; same for an
  // unparseable validFrom. Every enforceable exception is time-bound.
  const until = parseExceptionTime(exc?.expiration, 'expiration');
  if (!Number.isFinite(until) || atMs > until) return false;
  const fromRaw = exc?.validFrom || exc?.startsAt;
  if (fromRaw) {
    const from = parseExceptionTime(fromRaw, 'validFrom');
    if (!Number.isFinite(from) || atMs < from) return false;
  }
  return true;
}

/** Why an Active/Pending record is a legacy record the migration sweep
 *  must expire instead of grandfathering, or null when it conforms to
 *  the current governance rules (parseable expiration at most 366 days
 *  out, parseable validFrom before expiration). New requests can never
 *  produce these states (validateExceptionInput), so a hit here is a
 *  pre-workflow or hand-edited record. */
export function legacyExceptionReason(exc: any, nowMs = Date.now()): string | null {
  if (!/^(active|pending approval)$/i.test(String(exc?.status || ''))) return null;
  const until = parseExceptionTime(exc?.expiration, 'expiration');
  if (!Number.isFinite(until))
    return String(exc?.expiration || '').trim()
      ? 'invalid-expiration' : 'no-expiration';
  if (until - nowMs > MAX_DURATION_MS) return 'expiration-beyond-366-days';
  const fromRaw = exc?.validFrom || exc?.startsAt;
  if (fromRaw) {
    const from = parseExceptionTime(fromRaw, 'validFrom');
    if (!Number.isFinite(from)) return 'invalid-validFrom';
    if (from >= until) return 'invalid-window';
  }
  return null;
}

/** Separation of duties (Phase 8A): the requester (or last editor, who
 *  becomes the requester of the re-approval) cannot approve their own
 *  exception. Compared by account id when recorded, else by email
 *  (legacy records carry email only). A record with no recorded
 *  requester cannot match, so a legacy Pending request with a valid
 *  expiration can still be approved -- by an admin who is then recorded
 *  as approver. */
export function isSelfApproval(exc: any, approverEmail: any, approverId?: any): boolean {
  if (approverId && exc?.requestedById &&
      String(approverId) === String(exc.requestedById)) return true;
  const approver = String(approverEmail || '').trim().toLowerCase();
  const requester = String(exc?.requestedBy || '').trim().toLowerCase();
  return !!approver && !!requester && approver === requester;
}

/** Does this exception suppress this event (optionally for a specific
 *  rule about to alert)? Rule conditions are checked against the rule
 *  being evaluated when given, else against the event's own rule fields;
 *  an event with no rule identity does not satisfy a rule condition at
 *  ingest time -- the per-alert check in the rule engine decides. */
export function matchSecurityException(
  event: any, exc: any, ruleInfo?: { ruleId?: any; rule?: any } | null,
): boolean {
  const eventMs = Date.parse(event?.timestamp) || Date.now();
  if (!exceptionActiveAt(exc, eventMs)) return false;
  const matchers = exceptionMatchers(exc);
  if (!matchers.length) return false;
  for (const m of matchers) {
    if (m.field === 'ruleId') {
      const actual = ruleInfo?.ruleId ?? event?.ruleId;
      if (!eq(actual, m.value)) return false;
    } else if (m.field === 'rule') {
      const actual = ruleInfo?.rule ?? event?.rule;
      if (!actual || !String(actual).toLowerCase().includes(m.value.toLowerCase()))
        return false;
    } else if (!valueMatches(event, m.field, m.value)) return false;
  }
  return true;
}

/** Record a real suppression on the exception (counter + last-seen). */
export function recordExceptionSuppression(exc: any, event: any): void {
  exc.suppressedCount = (Number(exc.suppressedCount) || 0) + 1;
  exc.lastSuppressedAt = new Date().toISOString();
  exc.lastSuppressedEventId = event?.id || null;
}

export interface ExceptionInput {
  title: string; scope: string; targetValue: string; field: string;
  conditions: Record<string, string>; owner: string; reason: string;
  validFrom: string; expiration: string;
}

/** Validate + normalize a create/edit payload. Returns {value} or {error}.
 *  Status/approval fields in the payload are never honored here: callers
 *  own the lifecycle, so a requester cannot self-activate via the body. */
export function validateExceptionInput(body: any, nowMs = Date.now()):
  { value: ExceptionInput } | { error: string } {
  const title = String(body?.title || '').trim().slice(0, 200);
  if (!title) return { error: 'Exception title is required.' };
  const reason = String(body?.reason || '').trim().slice(0, 2000);
  if (!reason) return { error: 'Business justification (reason) is required for a security exception.' };
  const scope = String(body?.scope || '').trim();
  if (scope && !(EXCEPTION_SCOPES as readonly string[]).includes(scope))
    return { error: `Scope must be one of: ${EXCEPTION_SCOPES.join(', ')}.` };
  const targetValue = String(body?.targetValue || body?.value || '').trim().slice(0, 500);
  const field = String(body?.field || '').trim().slice(0, 80);
  const conditions: Record<string, string> = {};
  if (body?.conditions !== undefined) {
    if (!body.conditions || typeof body.conditions !== 'object' || Array.isArray(body.conditions))
      return { error: 'conditions must be an object.' };
    for (const [k, v] of Object.entries(body.conditions)) {
      if (!(CONDITION_KEYS as readonly string[]).includes(k))
        return { error: `Unknown exception condition "${k}". Allowed: ${CONDITION_KEYS.join(', ')}.` };
      const s = String(v ?? '').trim().slice(0, 500);
      if (s) conditions[k] = s;
    }
  }
  for (const key of ['sourceIp', 'destinationIp'] as const) {
    const v = conditions[key];
    if (v && v.includes('/') && !parseIpCidr(v))
      return { error: `Condition ${key} "${v}" is not a valid IPv4 or IPv6 CIDR.` };
  }
  if (scope === 'Network Excluded' && targetValue.includes('/') &&
      !parseIpCidr(targetValue))
    return { error: `Target "${targetValue}" is not a valid IPv4 or IPv6 CIDR.` };
  const probe = { scope, targetValue, field, conditions };
  if (!exceptionMatchers(probe).length)
    return { error: 'At least one matcher is required: targetValue (with scope/field) or a conditions entry.' };
  const expiration = String(body?.expiration || '').trim();
  if (!expiration)
    return { error: 'Expiration is required: security exceptions are time-bound.' };
  const until = parseExceptionTime(expiration, 'expiration');
  if (!Number.isFinite(until)) return { error: `Expiration "${expiration}" is not a valid date/time.` };
  if (until <= nowMs) return { error: 'Expiration must be in the future.' };
  if (until - nowMs > MAX_DURATION_MS)
    return { error: 'Expiration is more than 366 days out: exceptions must be re-approved at least yearly.' };
  const validFrom = String(body?.validFrom || body?.startsAt || '').trim();
  if (validFrom) {
    const from = parseExceptionTime(validFrom, 'validFrom');
    if (!Number.isFinite(from)) return { error: `validFrom "${validFrom}" is not a valid date/time.` };
    if (from >= until) return { error: 'validFrom must be before expiration.' };
  }
  return {
    value: {
      title, scope, targetValue, field, conditions,
      owner: String(body?.owner || '').trim().slice(0, 200),
      reason, validFrom, expiration,
    },
  };
}

/** Transition Active/Pending records past expiration to Expired.
 *  Returns the records that newly expired (callers alert/audit those that
 *  were Active, i.e. actually suppressing until now). Idempotent. */
export function expireSecurityExceptions(list: any[], nowMs = Date.now()): any[] {
  const newly: any[] = [];
  for (const exc of list || []) {
    if (!/^(active|pending approval)$/i.test(String(exc?.status || ''))) continue;
    // Legacy migration (Phase 8A): Active/Pending records that do not
    // conform to current governance (no/invalid expiration, expiration
    // more than 366 days out, invalid window) are expired by the sweep
    // with the reason recorded -- never silently grandfathered. Renewal
    // is an edit (full validation) plus approval by a different admin.
    const legacy = legacyExceptionReason(exc, nowMs);
    const until = parseExceptionTime(exc?.expiration, 'expiration');
    if (!legacy && (!Number.isFinite(until) || until > nowMs)) continue;
    exc.expiredFromStatus = exc.status;
    exc.status = 'Expired';
    exc.expiredAt = new Date(nowMs).toISOString();
    exc.expiredReason = legacy || 'expiration-passed';
    if (legacy) exc.legacyMigration = { reason: legacy, at: exc.expiredAt };
    newly.push(exc);
  }
  return newly;
}

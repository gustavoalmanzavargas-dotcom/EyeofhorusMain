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
// Phase 16B: IPv4-mapped IPv6 CIDRs (::ffff:192.0.2.0/120) match their
// IPv4 range; exact-IP conditions/targets are validated (a garbage
// "IP" is rejected at request time and never string-matches at
// enforcement time); legacy status spellings ("approved", "pending",
// "Active ", "pending_approval", ...) canonicalize so the sweep and
// the approve/reject/revoke transitions can reach those records
// instead of leaving them stuck forever; the whole validity window
// (validFrom/approval -> expiration) is capped at 366 days, not just
// expiration-from-now, so a backdated validFrom cannot create a
// multi-year window; and an Active record without approval provenance
// (approvedBy + approvedAt, approver != requester) suppresses nothing
// and is expired by the migration sweep -- no silent grandfathering.
import { parseIp, parseIpCidr, ipInRange } from './ipUtil';

export const EXCEPTION_STATUSES = [
  'Pending Approval', 'Active', 'Rejected', 'Revoked', 'Expired',
] as const;
export type ExceptionStatus = typeof EXCEPTION_STATUSES[number];

/** Canonical lifecycle status for a stored record (phase 16B). Records
 *  written by the current workflow always carry an EXCEPTION_STATUSES
 *  value; pre-workflow/hand-edited records may carry spelling variants
 *  ("Active ", "ACTIVE", "pending_approval", "PendingApproval") or
 *  legacy synonyms ("approved"/"enabled" for Active, "pending"/
 *  "requested" for Pending Approval, "denied", "disabled"). Those used
 *  to fall through every exact-status check: never suppressing (safe)
 *  but also never expiring and impossible to approve/reject/revoke via
 *  the API (409) -- stuck records an operator could neither use nor
 *  clear. Canonicalizing makes them reachable by the sweep and the
 *  transitions; it does not grandfather them, because enforcement and
 *  the legacy sweep still demand expiration, window, IP-matcher, and
 *  approval-provenance conformance (below). Unknown statuses return
 *  null: they never suppress and are left for an operator edit, which
 *  returns the record to Pending Approval under full validation. */
export function canonicalExceptionStatus(raw: any): ExceptionStatus | null {
  const s = String(raw || '').trim()
    .replace(/([a-z])([A-Z])/g, '$1 $2')
    .toLowerCase().replace(/[_\-\s]+/g, ' ').trim();
  switch (s) {
    case 'active': case 'approved': case 'enabled': return 'Active';
    case 'pending approval': case 'pending': case 'awaiting approval':
    case 'requested': case 'in review': return 'Pending Approval';
    case 'rejected': case 'denied': return 'Rejected';
    case 'revoked': case 'disabled': case 'inactive': return 'Revoked';
    case 'expired': return 'Expired';
    default: return null;
  }
}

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
 *  spelling variants / IPv4-mapped forms of one address match, incl.
 *  mapped CIDRs and a v6 range covering the mapped block). Phase 16B:
 *  no string fallback -- an IP condition matches only real IP
 *  addresses, so a legacy record whose "IP" is garbage ("999.1.1.1",
 *  "not-an-ip") can never suppress an event whose source field carries
 *  the same garbage string. */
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
  return !!pa && !!pe && pa.family === pe.family && pa.canonical === pe.canonical;
}

/** Canonical form of an exact-IP-or-CIDR matcher value, or null when it
 *  is neither (phase 16B validation/canonicalization). */
export function canonicalIpMatcher(value: string): string | null {
  const v = String(value || '').trim();
  if (!v) return null;
  return v.includes('/') ? parseIpCidr(v)?.canonical ?? null
    : parseIp(v)?.canonical ?? null;
}

const IP_MATCHER_FIELDS = new Set([
  'srcip', 'source_ip', 'sourceIp', 'ip',
  'dstip', 'destination_ip', 'destinationIp',
]);

/** True when any IP matcher stated on the record is not a valid exact
 *  IP or CIDR (legacy/hand-edited records; new requests are rejected
 *  by validateExceptionInput instead). */
export function hasInvalidIpMatcher(exc: any): boolean {
  return exceptionMatchers(exc).some((m) =>
    IP_MATCHER_FIELDS.has(m.field) && !canonicalIpMatcher(m.value));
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

/** Approval provenance (phase 16B): an Active record must show who
 *  approved it and when, and the approver must not be the requester
 *  (separation of duties). The approve route has always written
 *  approvedBy/approvedById/approvedAt, so a record without them was
 *  never approved through the workflow -- it is a pre-workflow or
 *  hand-edited record and must not suppress anything. Returns the
 *  legacy reason, or null when provenance is sound. */
export function approvalProvenanceReason(exc: any): string | null {
  const approvedBy = String(exc?.approvedBy || '').trim();
  const approvedById = String(exc?.approvedById || '').trim();
  const approvedAt = Date.parse(String(exc?.approvedAt || ''));
  if ((!approvedBy && !approvedById) || !Number.isFinite(approvedAt))
    return 'no-approval-provenance';
  if (isSelfApproval(exc, approvedBy, approvedById)) return 'self-approved';
  return null;
}

/** Start of the validity window for duration purposes: explicit
 *  validFrom when stated, else the approval time. NaN when a stated
 *  validFrom is unparseable; null when neither is recorded. */
function windowStartMs(exc: any): number | null {
  const fromRaw = exc?.validFrom || exc?.startsAt;
  if (fromRaw) return parseExceptionTime(fromRaw, 'validFrom');
  const approvedAt = Date.parse(String(exc?.approvedAt || ''));
  return Number.isFinite(approvedAt) ? approvedAt : null;
}

/** True when the record is Active and `atMs` is inside its validity
 *  window. A parseable expiration is mandatory for enforcement. */
export function exceptionActiveAt(exc: any, atMs: number): boolean {
  if (canonicalExceptionStatus(exc?.status) !== 'Active') return false;
  // Phase 8A: no silent grandfathering. An Active record without a
  // parseable expiration (legacy, pre-workflow) suppresses nothing, even
  // before the migration sweep flips it to Expired; same for an
  // unparseable validFrom. Every enforceable exception is time-bound.
  const until = parseExceptionTime(exc?.expiration, 'expiration');
  if (!Number.isFinite(until) || atMs > until) return false;
  // Phase 16B: same for approval provenance and for a validity window
  // longer than 366 days (backdated validFrom / ancient approval with
  // a far expiration): suppresses nothing even before the sweep.
  if (approvalProvenanceReason(exc)) return false;
  const start = windowStartMs(exc);
  if (start !== null && (!Number.isFinite(start) || until - start > MAX_DURATION_MS))
    return false;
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
 *  out, validity window at most 366 days, parseable validFrom before
 *  expiration, valid IP matchers, and -- for Active -- approval
 *  provenance with separation of duties). New requests can never
 *  produce these states (validateExceptionInput + the approve route),
 *  so a hit here is a pre-workflow or hand-edited record. Status
 *  spelling variants canonicalize first (phase 16B), so an "approved"
 *  or "pending_approval" record is swept like any other. */
export function legacyExceptionReason(exc: any, nowMs = Date.now()): string | null {
  const status = canonicalExceptionStatus(exc?.status);
  if (status !== 'Active' && status !== 'Pending Approval') return null;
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
  const start = windowStartMs(exc);
  if (start !== null && Number.isFinite(start) && until - start > MAX_DURATION_MS)
    return 'window-beyond-366-days';
  if (hasInvalidIpMatcher(exc)) return 'invalid-ip-matcher';
  if (status === 'Active') {
    const provenance = approvalProvenanceReason(exc);
    if (provenance) return provenance;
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
  // Phase 16B: IP matchers must be a valid exact IP or CIDR (previously
  // only CIDR-shaped values were checked, so an exact "999.1.1.1" or
  // "not-an-ip" was accepted and stored). Valid values are stored
  // canonicalized (spelling variants, IPv4-mapped forms, and CIDR host
  // bits normalized) so the record shows exactly what will match.
  for (const key of ['sourceIp', 'destinationIp'] as const) {
    const v = conditions[key];
    if (!v) continue;
    const canonical = canonicalIpMatcher(v);
    if (!canonical)
      return { error: `Condition ${key} "${v}" is not a valid IPv4 or IPv6 address or CIDR.` };
    conditions[key] = canonical;
  }
  let canonicalTarget = targetValue;
  const targetField = field || SCOPE_FIELD[scope] || '';
  if (targetValue && IP_MATCHER_FIELDS.has(targetField)) {
    const canonical = canonicalIpMatcher(targetValue);
    if (!canonical)
      return { error: `Target "${targetValue}" is not a valid IPv4 or IPv6 address or CIDR.` };
    canonicalTarget = canonical;
  }
  const probe = { scope, targetValue: canonicalTarget, field, conditions };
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
    // Phase 16B: the whole window is capped, not just expiration-from-
    // now -- a validFrom years in the past plus an expiration 300 days
    // out used to pass, creating a multi-year (retroactive) window.
    if (until - from > MAX_DURATION_MS)
      return { error: 'Validity window (validFrom to expiration) is more than 366 days: exceptions must be re-approved at least yearly.' };
  }
  return {
    value: {
      title, scope, targetValue: canonicalTarget, field, conditions,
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
    const status = canonicalExceptionStatus(exc?.status);
    if (status !== 'Active' && status !== 'Pending Approval') continue;
    // Legacy migration (Phase 8A + 16B): Active/Pending records (incl.
    // status spelling variants) that do not conform to current
    // governance (no/invalid expiration, expiration or whole window
    // more than 366 days, invalid window/IP matcher, Active without
    // approval provenance) are expired by the sweep with the reason
    // recorded -- never silently grandfathered. Renewal is an edit
    // (full validation) plus approval by a different admin.
    const legacy = legacyExceptionReason(exc, nowMs);
    const until = parseExceptionTime(exc?.expiration, 'expiration');
    if (!legacy && (!Number.isFinite(until) || until > nowMs)) {
      // Conforming record with a legacy status spelling: normalize the
      // stored status so the console/API show the canonical lifecycle
      // state (enforcement already canonicalizes on every match).
      if (exc.status !== status) exc.status = status;
      continue;
    }
    exc.expiredFromStatus = exc.status;
    exc.status = 'Expired';
    exc.expiredAt = new Date(nowMs).toISOString();
    exc.expiredReason = legacy || 'expiration-passed';
    if (legacy) exc.legacyMigration = { reason: legacy, at: exc.expiredAt };
    newly.push(exc);
  }
  return newly;
}

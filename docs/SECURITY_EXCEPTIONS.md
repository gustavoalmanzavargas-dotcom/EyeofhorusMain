# Security Exceptions

A security exception is a **time-bound, approved risk acceptance** that
suppresses SIEM alerts for events matching **all** of its stated
conditions. It is enforced in the ingestion pipeline
(`server/securityExceptions.ts`, wired in `server.ts` and
`server/siem/engine.ts`), not just stored.

## Lifecycle

```
request (operator or admin) ──► Pending Approval ──approve (admin)──► Active
                                      │                                 │
                                      ├──reject (admin)──► Rejected     ├──expiry sweep──► Expired
                                      └──revoke (admin)──► Revoked ◄────┘ (revoke, admin)
```

- **Pending Approval** suppresses nothing. Status/approval fields in a
  request body are ignored, so nobody can self-activate.
- **Active** is the only status that suppresses, and only inside its
  validity window (`validFrom` … `expiration`, compared against the
  event timestamp).
- **Expired**: a sweep (background timer, list reads, and
  `POST /api/exceptions/expire-check`) flips Active/Pending records past
  expiration to `Expired`. A record that was Active raises one
  **Security Exception Expired** alert (rule `90630`, level 8); the sweep
  is idempotent, so no repeat alerts. Matching events alert again
  immediately at expiration, sweep or not, because matching checks the
  window on every event.
- **Rejected / Revoked** never suppress. Revoked records cannot be
  edited; submit a new request.
- **Editing** an Active, Expired, or Rejected record returns it to
  Pending Approval — renewal or scope change needs fresh approval.
  Suppression counters are preserved across edits.

## Matching

Every stated condition must match (AND):

- Legacy scope/target: `Endpoint` (host), `Detection Rule` (rule name),
  `Trusted App` (process), `Trusted Hash` (file hash),
  `Network Excluded` (source IP or IPv4 CIDR), `Path Excluded`
  (file path), `User` — or an explicit `field` + `targetValue`.
- Optional `conditions`: `ruleId`, `rule`, `host`, `user`, `sourceIp`
  (exact or CIDR), `destinationIp` (exact or CIDR), `process`, `hash`,
  `path`, `domain`, `technique`.

Enforcement points, in order:

1. **Whole-event** at ingest (after decoders/CDB/filters): a match stores
   the event in HSC with `suppressed: true`, `suppressionReason`, and
   `exceptionId`, and creates no alert.
2. **Per-alert** in the rule engine, IOC alerting, the threshold
   fallback, and scheduled detection runs: an exception scoped to rule A
   silences rule A's alert on an event while rule B on the same event
   still alerts. The stored event gains a `suppressedAlerts` entry. If
   every would-be alert was excepted, the generic fallback does not
   resurrect one.

Exceptions are instance-scoped: an exception in one instance never
suppresses another instance's events.

## Governance rules

- Title, business justification (`reason`), at least one matcher, and a
  future `expiration` are required. Expiration may be at most 366 days
  out — exceptions are re-approved at least yearly. A bare date
  (`YYYY-MM-DD`) means end of that UTC day.
- Operators may request and edit; **only administrators** approve,
  reject, revoke, delete, or force an expiry check. Viewers are
  read-only. (An administrator who requested an exception can approve
  their own request; `requestedBy`/`approvedBy` are recorded honestly —
  deployments wanting separation of duties should use a second admin.)
- Legacy Active records created before this workflow (no expiration)
  stay enforceable until revoked or edited; editing one subjects it to
  the full validation + approval flow.

## Audit

Every transition writes an operator audit-log entry
(`exception.request/approve/reject/revoke/update/delete/expire`) and an
entry on the record's own `auditTrail`. Suppressions increment
`suppressedCount`/`lastSuppressedAt` exactly; `exception.suppressed`
audit entries are throttled to one per exception per minute (with the
count since the last entry) so a noisy excepted source cannot evict the
audit log. Each suppressed event itself remains in HSC as evidence.

## API

| Route | Who | Purpose |
|---|---|---|
| `GET /api/exceptions?status=` | any role | List (runs expiry sweep first) |
| `POST /api/exceptions` | operator/admin | Request (→ Pending Approval) |
| `PUT /api/exceptions/:id` | operator/admin | Edit (→ Pending Approval) |
| `POST /api/exceptions/:id/approve` | admin | Approve `{note}` |
| `POST /api/exceptions/:id/reject` | admin | Reject `{note}` |
| `POST /api/exceptions/:id/revoke` | admin | Revoke `{note}` |
| `POST /api/exceptions/expire-check` | admin | Run expiry sweep now |
| `DELETE /api/exceptions/:id` | admin | Delete |

Console: **Alert Suppression → Security Exceptions** tab (request form
with optional narrowing conditions, approve/reject/revoke actions,
suppression counters, EN/ES).

## Verification

`npm run build && npm run test:exceptions` boots the built server on a
throwaway database and exercises the lifecycle against live ingest
(51 checks: pending/rejected/revoked/expired/future-window records do
not suppress; approved matching events are suppressed, stored, counted,
and audited; rule-scoped, CIDR, tenant isolation, RBAC, expiry alert,
restart persistence).

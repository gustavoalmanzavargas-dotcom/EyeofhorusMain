# Security Exceptions

A security exception is a **time-bound, approved risk acceptance** that
suppresses SIEM alerts for events matching **all** of its stated
conditions. It is enforced in the ingestion pipeline, on agent-channel
alerts, on behavioral-prevention alerts, and on SOAR-created alerts
(`server/securityExceptions.ts`, wired in `server.ts`,
`server/siem/engine.ts`, and `server/agentChannel.ts`), not just stored.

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
- **Expired**: a sweep (at boot, background timer, list reads, and
  `POST /api/exceptions/expire-check`) flips Active/Pending records past
  expiration to `Expired`. A record that was Active raises one
  **Security Exception Expired** alert (rule `90630`, level 8); the sweep
  is idempotent, so no repeat alerts. Matching events alert again
  immediately at expiration, sweep or not, because matching checks the
  window on every event.
- **Legacy migration (no silent grandfathering)**: Active/Pending
  records that do not conform to current governance — no expiration,
  an unparseable expiration, an expiration more than 366 days out, or
  an invalid validity window — are expired by the same sweep with
  `legacyMigration.reason` recorded, an `exception.legacy-expire`
  audit entry, and (if the record was Active) the rule-`90630` alert.
  An Active record without a parseable expiration suppresses nothing
  even before the sweep runs. Renewal is an edit with a valid
  expiration (full validation) plus approval by a different
  administrator.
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
3. **Agent-channel alerts** (AV detections, FIM, persistence footholds,
   tamper, enrollment/offline/isolation/XDR/unlock/removal notices):
   checked with the same matcher over the alert's real reported fields
   (host, user, IPs, process, hash, path, domain, technique code, rule
   id/name). A suppressed detection opens no case and does not trigger
   auto-isolate or a malware training sample; the scan/FIM/foothold
   record itself remains as evidence, and the suppression is counted
   and audited on the exception. Behavioral-prevention agent events
   are checked the same way (the prevention record carries
   `suppressedByExceptionId`).
4. **SOAR-created alerts** (`create_alert` playbook action): routed
   through the ingestion pipeline with the full matching context —
   fields the action states, else the originating alert's host, user,
   IPs, domain, process, hash, path, and technique. The rule identity
   is the SOAR alert's own, so a rule-scoped exception does not leak
   between the triggering alert and the SOAR alert. The execution
   result reports `suppressed: true` with the `exceptionId` instead of
   an `alertId`; the suppressed event is stored in HSC as evidence.
   Other SOAR actions (notify/webhook/create_case/agent_command) are
   explicit playbook steps and are not exception-gated.

Exceptions are instance-scoped: an exception in one instance never
suppresses another instance's events.

## Governance rules

- Title, business justification (`reason`), at least one matcher, and a
  future `expiration` are required. Expiration may be at most 366 days
  out — exceptions are re-approved at least yearly. A bare date
  (`YYYY-MM-DD`) means end of that UTC day.
- Operators may request and edit; **only administrators** approve,
  reject, revoke, delete, or force an expiry check. Viewers are
  read-only.
- **Separation of duties**: the requester — or the last editor, who
  becomes the requester for re-approval — cannot approve their own
  exception (`403`, audited as `exception.approve-denied` plus an
  `approve-denied-self` trail entry). A different administrator must
  approve, so a deployment needs at least two administrators (or an
  operator requester plus one administrator) to activate an exception.
  Rejecting or revoking your own request remains allowed (the safe
  direction). A legacy Pending record with no recorded requester and a
  valid expiration can be approved by any administrator, who is then
  recorded as approver.

## Audit

Every transition writes an operator audit-log entry
(`exception.request/approve/approve-denied/reject/revoke/update/delete/
expire/legacy-expire`) and an entry on the record's own `auditTrail`. Suppressions increment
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
throwaway database and exercises the lifecycle against live ingest,
the agent channel, prevention events, and SOAR playbooks (pending/
rejected/revoked/expired/future-window records do not suppress;
approved matching events are suppressed, stored, counted, and audited;
rule-scoped, CIDR, tenant isolation, RBAC, expiry alert, restart
persistence; separation of duties incl. editor-as-requester; excepted
AV/FIM/persistence/tamper/prevention alerts with no case/auto-isolate
side effects; SOAR suppression incl. originating-alert context; legacy
no-expiration/far-future records seeded in the DB and expired by the
migration sweep with audit + alert, then renewed).

## Honest limits

- Direct-alert paths outside ingest/agent-channel/prevention/SOAR
  (additions identity/canary/dark-web/phishing/shadow-IT alerts,
  SCA/DNS pack alerts, exposure/compliance-regression alerts, manual
  IP-blacklist notices, and system notices such as exception-expiry
  and dead-log-source alerts) are not exception-checked; their fields
  are not normalized to the matcher shape (e.g. identity alerts carry
  the user in the agent-name field), so blind matching would
  mis-suppress. System/governance notices are deliberately not
  suppressible by the exceptions they report on.
- Suppression audit entries remain throttled to one per exception per
  minute; counters and stored evidence are exact.
- IPv4 CIDR only.

# Security Exceptions

A security exception is a **time-bound, approved risk acceptance** that
suppresses SIEM alerts for events matching **all** of its stated
conditions. It is enforced in the ingestion pipeline, on agent-channel
alerts, on behavioral-prevention alerts, on SOAR-created alerts, and
(Phase 9B) on the direct-alert paths that bypass ingest — identity,
canary, dark-web, phishing, shadow-IT, SCA, DNS blocked queries,
exposure SLA, compliance regressions, IOC retro-hunt, and manual
IP-blacklist notices (`server/securityExceptions.ts`, wired in
`server.ts`, `server/siem/engine.ts`, `server/agentChannel.ts`,
`server/additions*.ts`, `server/scaDnsPacks.ts`, and
`server/exposure.ts`), not just stored.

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
  an unparseable expiration, an expiration more than 366 days out, an
  invalid validity window, a whole validity window (validFrom or
  approval → expiration) longer than 366 days, an invalid IP matcher,
  or (Active only) missing approval provenance / self-approval — are
  expired by the same sweep with `legacyMigration.reason` recorded,
  an `exception.legacy-expire` audit entry, and (if the record was
  Active) the rule-`90630` alert. A non-conforming Active record
  suppresses nothing even before the sweep runs. Renewal is an edit
  with a valid expiration (full validation) plus approval by a
  different administrator. Legacy status spellings (`approved`,
  `enabled`, `pending`, `pending_approval`, `Active `, …) canonicalize
  to the lifecycle statuses above, so those records are reachable by
  the sweep and by approve/reject/revoke instead of being stuck;
  conforming ones are normalized to the canonical spelling, unknown
  statuses never suppress and are left for an operator edit.
- **Rejected / Revoked** never suppress. Revoked records cannot be
  edited; submit a new request.
- **Editing** an Active, Expired, or Rejected record returns it to
  Pending Approval — renewal or scope change needs fresh approval.
  Suppression counters are preserved across edits.

## Matching

Every stated condition must match (AND):

- Legacy scope/target: `Endpoint` (host), `Detection Rule` (rule name),
  `Trusted App` (process), `Trusted Hash` (file hash),
  `Network Excluded` (source IP or CIDR, IPv4 or IPv6), `Path Excluded`
  (file path), `User` — or an explicit `field` + `targetValue`.
- Optional `conditions`: `ruleId`, `rule`, `host`, `user`, `sourceIp`
  (exact or CIDR, IPv4 or IPv6; addresses compare canonically, so
  spelling variants and IPv4-mapped forms match — including mapped
  CIDRs such as `::ffff:192.0.2.0/120` for `192.0.2.0/24`, and a v6
  range covering the mapped block such as `::/0` also covers IPv4
  sources), `destinationIp` (exact or CIDR), `process`, `hash`,
  `path`, `domain`, `technique`. IP matchers must be valid addresses
  or CIDRs: an invalid exact IP (`999.1.1.1`, `not-an-ip`, a zone id)
  is rejected at request time, valid values are stored canonicalized,
  and enforcement never falls back to string comparison for IP fields.
  An ambiguous mapped CIDR prefix (33–95) is refused rather than
  widened past the IPv4 space it names.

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
5. **Direct alerts** (Phase 9B): identity, canary (deploy/trigger/
   rollback), dark-web breach, phishing click, shadow-IT, SCA
   new-failure, DNS blocked-query, exposure-SLA, compliance-regression,
   IOC retro-hunt, and manual IP-blacklist alerts are checked with the
   same matcher over **per-path normalized fields** — identity matches
   on the true user/source IP/workstation (the username in the alert's
   agent-name field never matches as a host), dark-web on the target
   user/domain, phishing on the clicking user/domain/source IP,
   shadow-IT per unmanaged asset IP (one excepted asset does not
   silence the rest), SCA/DNS on host (+ domain/client IP for DNS),
   exposure on host or target IP/domain, compliance on scanned host +
   regression rule, IP-blacklist on the listed IP itself. A suppressed
   direct alert opens no case and triggers no auto-action (a canary
   trigger does not auto-isolate); the underlying record (identity
   event, canary event, breach check, campaign click, shadow scan,
   SCA policy, DNS log, exposure finding, compliance scan, blacklist
   entry + fleet block) remains as evidence, annotated where the
   record shape allows, and the suppression is counted and audited.
   Operator verification events (DNS block/unblock checks) are not
   detections and never alert.

Exceptions are instance-scoped: an exception in one instance never
suppresses another instance's events.

## Governance rules

- Title, business justification (`reason`), at least one matcher, and a
  future `expiration` are required. Expiration may be at most 366 days
  out and the whole validity window (`validFrom` → `expiration`) at
  most 366 days — a backdated `validFrom` cannot create a multi-year
  or retroactive window. Exceptions are re-approved at least yearly.
  A bare date (`YYYY-MM-DD`) means end of that UTC day.
- **Approval provenance**: an Active record must carry `approvedBy` +
  `approvedAt` from the approve route, with approver ≠ requester.
  Active records without that provenance (pre-workflow or hand-edited)
  suppress nothing and are expired by the migration sweep.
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
`npm run test:phase16-exceptions` covers the Phase 16B gaps: mapped
CIDR matching/canonicalization, invalid exact-IP rejection,
multi-year-window rejection, legacy status variants, and
no-provenance/self-approved/multi-year/invalid-IP legacy records
expired by the sweep. `npm run test:direct-exceptions` covers every Phase 9B direct-alert
path suppressed vs non-matching still alerting (incl. identity
user/host non-conflation, shadow-IT per-asset, DNS dedupe, IPv6
CIDR/canonical-exact blacklist notices), evidence retention, counters,
and system notices staying non-suppressible.

## Honest limits

- System/governance notices — exception-expiry, dead-log-source, and
  neural-model-drift alerts — are deliberately not suppressible by the
  exceptions they report on.
- A rule-scoped exception silences only that rule: e.g. an identity
  exception for rule `90500` does not silence a separate Identity Risk
  Critical (`90510`) alert for the same user. Scope by user/host
  without a rule condition to cover every rule for that subject.
- Exposure SLA suppressions are recorded per finding+stage+due date
  (like alerted ones), so an excepted finding does not re-alert for
  that stage after the exception expires; the next stage or due date
  re-evaluates. The finding remains in the exposure queue throughout.
- Suppression audit entries remain throttled to one per exception per
  minute; counters and stored evidence are exact.

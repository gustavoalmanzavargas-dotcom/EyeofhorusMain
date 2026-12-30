# Phase 58 (v0.58.0): SIEM runtime, signature degraded honesty, Sentinel depth

Design unchanged, no fake data, functional verification only.
Licensing unchanged: paid per-endpoint, exactly one 2-month free
trial per client, no free tier, no 15-device lock in Horus
(NexusRMM only), Terms & Conditions unchanged, own-CA internal
trust only, AI severity 1-6 / Gustavo 7+, only the top
sidebar-collapse control, Sentinel removal only from the web
console/SOC, no System Optimizer.

## SIEM runtime chain + triage integrity

Verified end to end against a booted console
(`scripts/phase58-siem-signatures-sentinel-e2e.mjs`, 37 checks):
syslog (TCP; same listener/handler as UDP) and JSON ingest ->
threshold correlation rule (2 events below threshold fire nothing,
the 3rd fires) -> alert -> auto-case -> assign/escalate -> close,
with a second tenant seeing none of the alerts, cases, or search
results and cross-tenant ack/delete returning 404.

Real gaps found by that runtime pass and fixed:

- **RFC3164 syslog timestamps** carry no year; the bare
  `Jan  1 00:00:00` was stamped months in the past, so
  threshold-correlation windows and timelines silently excluded
  real syslog events. `parseSyslog` now resolves to the current
  year (stepping back a year when that lands >1 day in the
  future, e.g. a Dec 31 log read on Jan 1).
- **Closed triage vocabulary.** Alert ack/PATCH and case
  create/update accepted any status/priority string (breaking SLA
  closed-state, dedupe reopen, and status filters). Statuses and
  priorities are now allowlisted with legacy spellings normalized
  (`closed` -> `Closed`/`CLOSED`); invalid values return 400 with
  **no mutation**. Assignee/owner/title/description/note are
  type- and length-capped.
- **Case mass-assignment closed.** Case update whitelists
  title/owner/description/status/priority/alertIds; SLA clocks,
  `dedupeKey`, and other internals can no longer be spoofed.
- **Honest case delete.** Deleting a missing or cross-tenant case
  returned fake success; it now returns 404 (and audits real
  deletes).
- **Unique case IDs.** Auto-case, manual case, and
  attack-discovery case IDs were `CASE-<Date.now()>` and collided
  under batch criticals in the same millisecond; they now carry a
  random suffix (proven with 5 simultaneous criticals).

## Signatures: degraded is never "fresh"

- **Console** (`/api/signatures/status`): agent-reported per-source
  rows are untrusted input and are now sanitized (shape, string
  caps, count caps, valid dates) with staleness **recomputed
  server-side** from `updatedAt` for ClamAV/YARA — an agent
  claiming `fresh` on a 10-day-old database is reported `stale`.
  Per-source aggregates gain `oldestUpdatedAt` and
  `degradedAgents`; counts gain `degraded`, and the response
  carries a top-level `degraded` flag.
- **Agent**: distinct `missing-db` (ClamAV installed, no database)
  and `missing-rules` (YARA installed, no rules) states instead of
  a generic stale. A failed/partial last update records
  `last-update.json`; while it is newer than the last-good
  database/rules, the source reports
  `degraded (last update failed; last-good DB in use)`.
- **Partial updates keep last-good and do not advance freshness.**
  YARA: `ruleCount` is counted from the `.yar` files actually on
  disk after the merge, `updatedAt` advances only when every
  source succeeded, and failures stay visible as `lastError`.
  abuse.ch hashes: same rule across MalwareBazaar/ThreatFox/
  URLhaus — partial success keeps last-good hashes, freshness does
  not advance, state is degraded. abuse.ch without a free Auth-Key
  remains honestly not-configured.

## Horus Sentinel depth (loopback app)

- **Off controls are never "Protected."** Realtime/firewall/
  WebShield off, degraded signatures, or a stale console heartbeat
  now produce attention alerts and an `attention` state.
- **Scan a chosen file/folder** from the Scan page (header-guarded
  `POST /api/scan {path}`, path must exist), single-flight with an
  honest `alreadyRunning` reply; scan running state is in status.
- **Quarantine list/restore/delete** from Sentinel over the same
  vault the console commands use. Status lists entries without
  exposing vault paths; restore **refuses to overwrite** a file
  that now exists at the original path (entry kept); delete is
  confirm-gated in the UI. No local uninstall/stop was added —
  removal remains console-only.

## Verification

- `tsc --noEmit` clean; `npm run build` clean (Linux).
- Phase-58 e2e: 37/37. Phase-57 sentinel/signatures/SIEM 24/24,
  phase-57 login/user-11 40/40, phase-48 trial 42/42, phase-49
  trial notices 33/33. Phase-55: 51 pass, 1 fail — its static
  check still pins v0.56.0 (pre-existing stale pin, same pattern
  as earlier phases).
- Honest limits: Windows/macOS unsigned/un-notarized; Gtk/macOS
  Sentinel windows and the container upgrade/test are Gustavo-side
  real-device verification; SMTP/Google/integration keys pending;
  UDP syslog send is EPERM in the sandbox, so the e2e drives the
  same syslog listener over TCP. Not full production.

# Scale, load, backup drills, upgrades, reporting, accessibility, i18n

Workstream E (phase 3). Everything below was measured or executed against
real running builds; limits are stated where proof stops.

## Load harness and measured numbers

`scripts/load-harness.mjs` (`npm run load-test`) drives a running instance
through its real API: single-event ingest, batch ingest, console reads at
volume, and a concurrent mixed phase. It creates real data — throwaway
instances only.

Measured 2026-12-18 on the shared sandbox VM (SQLite, 5,000 ingested
events, batch 100, concurrency 10, 50 reads/phase; other build workers
shared the CPU, so treat absolutes as indicative and the before/after
delta as the signal). "Before" is v0.4.0 (`2f8a06b`); "after" is this
workstream.

| Phase | Before | After |
|---|---|---|
| Ingest single x300 sequential | 60.8 ev/s, p50 13.2 ms | 137.7 ev/s, p50 4.4 ms |
| Ingest batch 100/req (4,700 events) | 347 ev/s, p50 690 ms/req | 906 ev/s, p50 363 ms/req |
| GET /api/dashboard x50 | p50 95 ms | p50 22 ms |
| GET /api/security-events x50 | p50 86 ms | p50 27 ms |
| POST /api/horus-search/hql x50 | p50 2,394 ms | p50 97 ms |
| Mixed ingest+dashboard x200 @10 | 10.1 req/s, p50 796 ms | 157.8 req/s, p50 53 ms |

Notes: the before-HQL query was the one-line form (0 rows) and the
after-HQL query the multi-line form (50 rows); a same-query sequential
check at ~5,100 stored events went from ~600 ms to ~16 ms. Zero request
errors in both runs.

### What was slow, and what changed

1. **Every mutating request rewrote the entire state to the database**
   (delete + re-insert every row of ~38 collections) before responding.
   At 5,000 stored SIEM events that alone cost ~600 ms per POST —
   including read-only POSTs like HQL queries (the query itself took
   4 ms). Persistence is now **diffed**: only new/changed rows are
   upserted, only removed rows deleted, unchanged collections/KV keys
   untouched, row order preserved without renumbering. SIEM events and
   the audit log (immutable, prepend-only records) take a fast path that
   writes just the new rows. Read-only POSTs (HQL, log tester, hash
   lookup, Oracle chat, login, detection test) no longer wait for
   persistence; their audit entry still persists asynchronously.
2. **Dashboard embedded every alert** (213 KB at 50 alerts, unbounded).
   It now embeds the latest 100 plus `securityAlertsTotal`.
   `GET /api/security-events` is bounded (default 1,000, `?limit=` up to
   5,000, `?offset=`, `X-Total-Count` header).
3. Audit-trail persists are coalesced (≤1 s behind) instead of one state
   write per request.
4. **Neural state was one KV blob** (phase 8C): every triage/escalation
   appended an action/escalation record and bumped counters, so every
   mutating request re-serialized and rewrote the whole blob — models,
   snapshots, samples, up to 5,000 actions and 1,000 escalations
   (~700 KB at 500 escalations, multi-MB at caps) — and each escalation
   completion queued another full persist. Neural persistence is now
   split: cold models/samples/snapshots in KV (fingerprint-skipped on
   the ingest path), tiny runtime counters in KV, and action/
   escalation/drift records as per-record diffed collections with
   prepend/append fast paths. Escalation/dispatch/SOAR completion
   persists coalesce through the ≤1 s scheduled save (the alert itself
   is still write-through persisted by its ingest request; a crash in
   that second can lose delivery receipts, never the alert). Host/user
   rarity features no longer rescan the whole event corpus per score —
   counts are maintained incrementally with exact rebuild fallback.
   `/api/metrics` persist queue now reports a last-write breakdown
   (collections/KV/commit ms, rows written/deleted, KV keys written).
5. **Per-escalation full-state diff** (phase 16): even diffed, a full
   persist signature-scans every stored alert/case record, so each
   escalating alert paid O(stored state) — measured ~33 ms of
   collections diff (writing ~1 row) at 5,000 alerts/events, plus a
   duplicate handler save and the audit trail's coalesced full save.
   The hot paths now persist **incrementally**: REST ingest and neural
   triage await a partial persist of exactly what they mutated
   (append-only event/action/escalation/drift collections, record-level
   upserts for created/deduped alerts and auto-cases, neural/ingestion
   KV), escalation/dispatch completions batch through a 250 ms
   coalescing window (early flush at 50 pending alerts; delivery
   receipts upsert onto the alert by id), scoring coalesces the same
   way, and the audit trail's post-response save diffs only the audit
   log + chain anchor. Full and partial writes share one queue and
   coalesce (a pending full snapshot subsumes pending partial work);
   partial writes retain the diff baseline for unscanned collections,
   so the next full persist stays row-sized. Until a full persist has
   established the baseline in a process (first mutation after a
   restart) and after a retention prune (deletions are not
   incremental), incremental saves fall back to a full persist.
   Measured on SQLite at 5,000 stored alerts/events: single escalating
   ingest p50 43 ms → 8 ms, neural triage p50 42 ms → 6 ms, with zero
   full-state writes across bursts of either. `/api/metrics` reports
   `fullWrites`/`partialWrites`/`recordUpserts` and each write's
   `scope`/`collectionsScanned` so a regression is visible.

### Honest scale limits

- Single-instance, in-memory read model: stored SIEM events cap at
  50,000 (`hscEvents`), audit log at 2,000. This is a small/medium
  deployment profile, not a clustered SIEM.
- Batch ingest (`POST /api/ingest/events`, ≤500/request) is the
  high-throughput path; single-event ingest still pays per-request
  pipeline + persistence cost.
- Numbers above are SQLite on a shared VM. PostgreSQL (the bundled
  production database) was not load-measured in this pass.
- Change detection fingerprints records two levels deep; mutating a
  record deeper than that in place would not persist until another field
  changes (documented in `server/db/stateStore.ts`).

## Backup / restore drill

`scripts/backup-drill.mjs` (`npm run backup-drill`) proves the Tier 3
backup round-trips: marker case → backup → restore-test (AES-256-GCM
decrypt + SHA-256 + row counts) → delete marker → restore → restart →
verify marker is back. Run it against a throwaway instance on a schedule
you choose; restore replaces the whole database.

The drill found a real bug: after a restore, the audit trail's
post-response persist wrote the stale in-memory state back over the
restored database, silently undoing the restore. Fixed: after a restore,
write-through freezes and mutating requests get `503 restartRequired`
until the server restarts and reloads from the restored database.

Verified live at 6,619 document rows: backup 709,046 bytes, restore-test
PASS, mutation refused post-restore, marker present after restart.

Phase 11 drill automation: every completed backup is restore-drilled
immediately (`autoDrillOnBackup`, default on) and the latest complete
backup is re-drilled on `drillIntervalHours` (default weekly;
`GET /api/backup/drills`, drill summary on `GET /api/backup/status`).
A drill is no longer decrypt-only: the payload is validated
(format/version/columns/primary keys/JSON/duplicate emails, no-enabled-
admin warning) and actually inserted into a throwaway scratch SQLite
database with the real keys and read back (`mode: scratch-db`; if the
native SQLite driver is unavailable on the platform it reports
`validation-only` explicitly). `POST /api/backup/backups/:id/restore-test`
runs the same drill manually. Disaster recovery on a fresh console:
`POST /api/backup/import` (admin, raw `.eohbk` body) decrypts,
validates and drills a downloaded backup before registering it —
wrong key/corrupt/duplicate files register nothing. A real restore
first takes a pre-restore safety backup of the current database and
carries its record into the restored database, so a wrong restore is
undoable after restart (`skipSafetyBackup:true` overrides explicitly).

## Upgrade path

`scripts/upgrade-test.sh <old-build-dir> <new-build-dir>` boots the old
build on a fresh database, seeds a case + SIEM event + agent via the API,
then boots the new build on the same database and verifies login, data,
search, and readiness. Verified **v0.3.0 → current**: 11/11 PASS.

Upgrades remain: back up first, deploy the new build on the same data
directory/database, migrations run on boot, keep `JWT_SECRET` stable.
Migrations are forward-only; rollback = restore the pre-upgrade backup
and start the previous build. Installer in-place upgrade (re-running the
installer) keeps data and secrets; that path was not re-exercised in this
pass beyond the database-level test above.

## Scheduled reporting

Client value reports now schedule **daily, weekly, or monthly**
(existing monthly schedules keep working), with per-schedule period,
`nextRunAt`, run-now, and enable/disable from the console
(Advanced Protection Additions → Monthly Report) or API:

- `POST /api/additions/reports/schedules` `{client, cadence, dayOfMonth|dayOfWeek, periodDays, emailTo}`
- `PATCH /api/additions/reports/schedules/:id` (enable/disable, cadence, email)
- `POST /api/additions/reports/schedules/:id/run`
- Downloads: `GET /api/additions/reports/:id.html|.md|.json|.csv`
  (authenticated; the console now downloads with the session token —
  the previous plain links returned 401)

The scheduler ticks hourly and runs each schedule at most once per UTC
day / ISO week / calendar month; delivery results (including honest
SMTP-not-configured failures) are recorded on the schedule. Reports are
generated from live data only; compliance says "not assessed" when no
scan has run. There is still no server-side PDF renderer — HTML is
print/PDF-ready.

## Accessibility

No visual design changes. Added: skip-to-content link, `<main>` landmark
target, keyboard-operable sidebar navigation (real buttons,
`aria-expanded`, `aria-current`), labelled icon buttons/menus/search,
modal `role="dialog"` + `aria-modal` + Escape-to-close + focus
management, table header `scope="col"`, login label association +
`autocomplete`, `role="alert"`/`role="status"` for errors/loading/
toasts, visible `:focus-visible` outline, and `prefers-reduced-motion`
support. Not done: full screen-reader audit of every view, chart
text alternatives (Recharts), and colour-contrast remediation beyond
the existing palette.

## EN/ES coverage

Spanish now covers navigation, header, login, page titles, table
headers, shared components, and the static body copy / headings /
buttons / options / human placeholders of every view (804 dictionary
entries; 678 checked UI strings). `scripts/i18n-check.mjs`
(`npm run i18n-check`) fails if any `t()` string, PageHeader title, or
table header lacks a Spanish entry, so new copy cannot silently ship
English-only. Dynamic/server-supplied strings and technical examples
(URLs, DNs, hashes, query syntax) intentionally stay as-is.

## Phase 4D: proven scale + threat-intel depth (2026-12-18)

### Multi-agent simulation + sustained ingest

`scripts/agent-simulation.mjs` (`npm run agent-sim`) enrolls N simulated
agents through the real enrollment route (server-issued per-agent keys),
runs concurrent heartbeat rounds, per-agent ingest, a sustained batch
ingest window, and console reads. Measured on the shared sandbox VM
(SQLite, 120 agents, concurrency 30, batch 50, 20 s sustained; absolutes
indicative, before/after delta is the signal). "Before" is v0.5.0
(`aa5fe79`); "after" is this phase. Zero request errors in both runs
(the before-run's only errors were `GET /api/metrics` 404s — the endpoint
did not exist yet).

| Phase | Before | After |
|---|---|---|
| Enroll x120 | 99.6/s, p50 83.5 ms | 152.8/s, p50 57.8 ms |
| Heartbeat x120 @30 (3 rounds) | 150–226/s, p50 86–157 ms | 726–1,082/s, p50 15–21 ms |
| Agent ingest 5 ev/agent x120 | 121 ev/s, p50 297 ms/req | 181 ev/s, p50 212 ms/req |
| Sustained ingest batch 50, 20 s | 383 ev/s, p50 896 ms/req | 899 ev/s, p50 389 ms/req |
| GET /api/metrics x20 | 404 (did not exist) | p50 7.4 ms |

Note: dashboard reads are not compared — the after-run ingested ~2.3x
more events in the sustained window, so its store was larger.

### Bottlenecks found and fixed

1. **Retention scan on every event.** `pruneRetention()` walked every
   stored event with `Date.parse` inside each `ingestEvent` call.
   Now throttled (≤1/min on the ingest path), scheduled
   (`retentionIntervalHours`, default 24), forced on config change /
   manual run, and a single partition pass.
2. **Heartbeat write-through.** Every heartbeat waited for a full
   state-diff persist before responding. Heartbeats (liveness only) now
   persist via the coalesced scheduled save (≤1 s behind; a crash loses
   at most the last second of lastSeen/telemetry, never acknowledged
   work). Enrollment and all other mutations keep write-through.
3. **IOC match recording** rewrote the whole persisted IOC set per
   matched event; records are now coalesced for up to 2 s. The IOC
   match index is rebuilt only when the IOC set changes, not per
   status/list call.
4. **CIDR matching** was a linear scan over 1,763 Spamhaus netblocks
   per event (retro-hunt over 10,000 events took ~a minute). CIDRs are
   now sorted intervals with binary search + prefix-max-end walk-back;
   the same E2E (two retro-hunts over 10,000 events at 15.6k IOCs)
   completes in ~9 s total.

### Backpressure + metrics

- Ingest admission control (`server/scale.ts`): `INGEST_MAX_CONCURRENT`
  (default 32), `INGEST_MAX_QUEUE` (256), `INGEST_QUEUE_TIMEOUT_MS`
  (10,000). Overflow gets `429` + `Retry-After: 2` with queue metrics in
  the body. The slot is held until the response finishes (including the
  persist wait). Honest limit: the pipeline itself is synchronous on one
  thread, so at default limits the queue rarely forms — the limiter is
  the guardrail for persist-bound bursts and tuned-down limits; its
  admit/queue/reject/timeout logic is unit-verified.
- `GET /api/metrics`: ingest queue (in-flight, depth, admitted,
  rejected full/timeout, max depth, avg wait), per-event pipeline
  latency histogram (bucket p50/p95/p99 labelled approximate), persist
  write-queue counters (queued/coalesced/completed/errors, avg/max
  write ms), ingestion counters by source, store sizes vs caps,
  retention state, process memory/uptime.

### Retention + archival job

Config: `logRetentionDays` (existing), `retentionArchiveEnabled`
(default true), `retentionIntervalHours` (default 24) via
`PUT /api/config`. Pruned events are appended to
`$EVENT_ARCHIVE_DIR/events-YYYY-MM-DD.ndjson` (default
`./data/event-archive/`) with a SHA-256 manifest
(`manifest.ndjson`) **before** removal; if the archive write fails,
nothing is pruned and the error is returned. `POST
/api/data-health/retention/run` forces a run; `GET
/api/data-health/retention` reports last run + archive inventory.
Verified E2E: 10-day-old event archived (manifest + sha256), removed
from the store, archive totals recorded.

### DB index/query audit

Hot paths audited with SQLite `EXPLAIN QUERY PLAN` at 20,416 document
rows: state load (`documents ORDER BY collection, sort_order`) uses
`documents_collection_order_idx`; diff deletes (`collection + id IN`)
use the PK; `app_state` by key uses its PK; auth by email/id covered.
Migration `004_scale_indexes` adds `documents(collection, updated_at)`
(recency/verification queries) and `auth_users(created_at)` (operator
list ordering) — both verified index-backed after migration. No index
on the JSON `data` payload by design: the read model is in-memory, and
a payload index would only tax writes.

### Threat-intel depth

- New keyless feeds, each verified live 2026-12-18 (counts from the
  live refresh): OpenPhish (600 url+host IOCs), Spamhaus DROP (1,763
  CIDR netblocks), ipsum level 3 (5,000 IPs, capped), Tor bulk exit
  list (1,349 IPs, MEDIUM, labelled anonymity context — not proof of
  malice), CISA KEV (1,853 CVEs). Combined with existing feeds the
  store held 15,632 IOCs (11,433 ip / 1,763 cidr / 1,854 cve / 300 url /
  282 domain). URLhaus/ThreatFox/MalwareBazaar remain honestly
  `not-configured` without an abuse.ch Auth-Key.
- New IOC types `cidr` (any IP inside the netblock matches) and `cve`
  (telemetry naming the CVE matches), manual import included.
- Aging/decay + confidence: computed per IOC (source reliability base +
  corroboration across feeds + observed hits, decayed by age since
  last seen; `decayHalfLifeDays` default 14, `minConfidence` gate
  default 0 — both via `POST /api/threat-feed/config`). Status reports
  aging + confidence buckets; the IOC list carries
  confidence/ageDays/decayFactor. Expired IOCs score 0 and never match.
- Retro-hunt: `POST /api/threat-feed/retro-hunt {days, limit}` matches
  current IOCs against historical stored events and alerts
  (*Threat Intel IOC Match (retro-hunt)*, rule 90601) only for events
  not already IOC-alerted — idempotent on re-run (verified).
- STIX 2.1 sharing export: `GET /api/threat-feed/export/stix`
  (`?type=&minConfidence=&limit=`) generates a bundle from real stored
  IOCs only — indicators with STIX patterns (incl. CIDR `ISSUBSET`),
  computed confidence, validity window, source references; CVEs as
  vulnerability objects. `scripts/scale-intel-test.mjs` is the E2E
  (22 checks + 7 live-feed checks, all passing).

### Honest limits

- Still single-instance, in-memory read model, 50,000-event cap.
  ~900 ev/s sustained batch ingest and ~1,000 heartbeats/s are proven
  on SQLite/shared VM; PostgreSQL was not load-measured in this phase,
  and neither was a real 100+ host fleet (agents are simulated through
  the real API with real keys, but from one host/IP — raise
  `RATE_LIMIT_API_MAX` for single-IP fleets behind NAT).
- Intel is public-feed depth, not a proprietary/global intel network;
  Tor exits and ipsum entries are context signals with lower base
  confidence, and confidence is a transparent heuristic, not a
  calibrated probability.

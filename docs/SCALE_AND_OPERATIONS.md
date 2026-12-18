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

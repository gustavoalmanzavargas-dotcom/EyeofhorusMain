# Phase 44 — bounded queues, bucket scan budget (v0.44.0)

Design unchanged; no UI change. Closes the post-phase-43 audit backlog.

## The gaps

- **Scheduler manual-run queue unbounded** (`server/schedulerGuard.ts`,
  phase 43): timer ticks skipped while busy, but every manual trigger
  appended a closure to the serial chain. Looping a manual endpoint
  (dunning, ticket sync, exposure SLA, SOC escalations) while a run
  was slow queued runs — and their captured arguments — without bound.
- **Ephemeral-store mutation queue unbounded**
  (`server/ephemeralStore.ts`, phase 20): mutations per store
  serialized on a promise chain with no pending cap. Each mutation
  does a full-list load + save, so a flood minting mutations (failed
  logins / feed-auth failures hit persisted buckets; SSO starts mint
  flows) faster than the chain drains grew memory and latency
  without bound. Idle store queues also retained their last result.
- **BoundedBucketMap full-map scan per new key**
  (`server/boundedBuckets.ts`, phase 31): when the map was full,
  every new key scanned the entire map looking for an expired bucket
  to evict. With the default 100,000-key bound, a fresh-key flood
  turned each denied request into an O(maxKeys) scan — a CPU DoS on
  top of the memory bound phase 31 added.

Already bounded and verified in the audit (no change): identity
polling, `BoundedCacheMap`, and the phase-43 caps.

## The fix

- New `server/boundedQueue.ts`: `BoundedSerialQueue` — at most
  `maxPending` tasks running + queued, excess `run()` calls reject
  immediately with `QueueFullError` (HTTP 429, `QUEUE_FULL`) and
  never enqueue; a failed task never wedges the chain.
- Scheduler guard runs on it with `SCHEDULER_MAX_ACTIVE = 8` per job.
  Excess manual triggers surface as an honest 429 + `Retry-After`
  (new `errorHandler` branch in `server/hardening.ts`); the queued
  runs ahead re-check the same idempotency markers, so refusing to
  queue another identical sweep loses nothing. Timer ticks still
  skip while busy.
- Ephemeral-store mutations run on it with
  `EPHEMERAL_MAX_PENDING = 256` per store. Every caller already
  handles a rejection honestly: `putEphemeralIfAbsent`/`takeEphemeral`
  fail closed, persisted-bucket callers keep counting on their
  in-memory mirror, and `putEphemeral` (SSO flow start) surfaces the
  error instead of pretending the flow was stored. Idle store queues
  are dropped from the map; `ephemeralQueueStats()` reports
  stores/pending/cumulative rejections.
- `BoundedBucketMap` tracks an earliest-`resetAt` lower bound: while
  nothing can be expired, a new key is denied in O(1) with no scan.
  When expiry is possible, the eviction scan examines at most
  `BUCKET_SCAN_BUDGET = 2048` entries per `trySet`, resuming where
  the last scan stopped (rotating cursor), so per-request work is
  constant. A new key may be denied while expired buckets sit beyond
  this request's scan budget; the cursor advances on every attempt
  and the periodic `sweepExpired()` still reclaims everything, so
  the denial is transient and fail-closed — a live bucket is still
  never evicted, and existing keys always update. Metrics gained
  `scannedEntries`.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase44` (`scripts/phase44-queue-scan-caps-e2e.mjs`):
static guards (bounded queue wired into scheduler guard and
ephemeral store with caps, idle-queue cleanup, no unbounded promise
chain left, bucket scan budget/cursor, 429 error branch); unit child
(queue cap/serialization/429 shape/rejected count/failure unwedge;
guard manual cap at 8 + tick skip + drain recovery; bucket map
full-of-live denies with zero scanned entries, live buckets never
evicted, existing-key update when full, expired-beyond-budget
admission within a few budgeted attempts, full-cycle earliest
exactness, sweep reclaim); booted console (failed login then good
login through the bounded ephemeral queue, concurrent manual
dunning/exposure/SLA runs under the cap all succeed, health).

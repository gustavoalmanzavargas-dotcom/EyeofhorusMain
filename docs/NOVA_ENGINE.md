# Nova Engine core (phase 26)

The Nova Engine is the shared core layer that makes Horus work
smoother, faster, better and secure: bounded pipelines with
backpressure, caching with honest TTL/invalidation, a coalescing
scheduler, resilience primitives, observability, and the learned
white-noise policy. Gustavo's direction (2026-12-21): **one unified
engine for all his apps and future apps** — except Nexus
Workspace/NovaNexus, which keeps its own engine — living in its own
repo/package, versioned, integrated into Cyverax Horus Shield and NexusRMM
first with benchmarks, then LightNas, ReForge, NovaCloud, CRM, MDM,
Horus Support, etc.

Until the shared package publishes, Horus carries the core in
`server/nova/engine.ts` behind the adapter contract in
`server/nova/adapter.ts`. That contract is the extractable surface:
when the shared package lands, Horus swaps the implementation behind
it with no call-site changes and no divergent duplicate core.

**Version pinning:** shared package publishes semver releases; each
app pins an **exact** version (no `^`/`~` ranges) recorded in
`NOVA_ENGINE_PIN` (`server/nova/adapter.ts`, currently
`in-tree (pre-shared-package)`), so a benchmarked build is
reproducible. Upgrades are deliberate: bump pin → run
`scripts/nova-bench.mjs` before/after on the same host → ship with
the numbers in the release notes. `NOVA_ADAPTER_VERSION` (currently
1) bumps only when the adapter contract itself changes.

## What runs on Nova in Horus today

| Path | Nova piece | Bound / TTL |
|---|---|---|
| Ingest admission (`server/scale.ts`) | Bounded queue, slot admission | `INGEST_MAX_CONCURRENT` 32, queue 256, 10 s timeout, honest 429 |
| Neural triage batch | Bounded queue, concurrency 4 | queue 1024, 60 s timeout, honest 429 + Retry-After |
| HQL queries | Compiled-plan TTL/LRU cache | 256 plans, 10 min TTL; relative TIMERANGE stays relative |
| Rule regexes | Compiled-regex cache | 512 entries, 10 min TTL; stateful `g`/`y` never cached |
| White-noise profiles | TTL cache + tag invalidation on analyst feedback | 30 s TTL, invalidated immediately on feedback |
| SIEM background jobs | Coalescing scheduler (one timer, no overlap) | run/skip/error metrics |
| Alert delivery (webhook family) | Per channel+origin circuit breaker | opens after 10 consecutive failures, 30 s cooldown, half-open probe |
| Score batch | Cooperative event-loop yielding | every 64 items |

Plus hot-path work: alert dedupe index (was an O(alerts) scan with
`Date.parse` per alert), one JSON serialization per ingested event
(was 2–3), rule records iterated directly (normalized view built
only on match), HQL aggregation queries skip the full-corpus sort,
sort keys read once per row.

**Observability:** `GET /api/metrics` → `nova` (queues, caches with
hit rates, scheduler jobs, circuit breakers, health checks,
white-noise thresholds) and `deployment` (mode + agent TLS mode).
Every counter is measured in-process; nothing is estimated.

**Host-owned hooks** (`server/nova/adapter.ts`): licensing/
protection, updates, and security (rate-limit/lockout/audit) hook
shapes are defined in the adapter; enforcement stays with the host
app (Horus keeps its 15-device cap, code protection and rate limits
exactly as before — untouched by this phase).

## Learned white-noise suppression

Profiles are learned **only from real analyst dispositions** on
stored alerts (`neuralFeedback.disposition` / `disposition`, strict
label parser). Synthetic seed data never feeds them, and
AI-suppressed alerts never teach the policy (feedback-loop guard).
A profile may downgrade auto-handle → suppress only when **all**
hold:

- ≥ 8 real dispositions (`NOVA_WHITENOISE_MIN_COUNT`),
- false-positive rate ≥ 0.9 (`NOVA_WHITENOISE_MIN_FP_RATE`),
- Wilson lower bound (95%) ≥ 0.6 (`NOVA_WHITENOISE_MIN_WILSON`) —
  small samples cannot look certain,
- **zero true positives** — a confirmed-positive profile is never
  suppressed,
- neural severity 1–6 — **7+ always escalates to Gustavo**.

Rule+host profiles are preferred; a host profile blocked by true
positives does not fall through to the rule-wide profile.
Suppression is auditable: profile stats are recorded on the alert
(`neural.whiteNoise`), in the neural action log, and the alert is
retained. `GET /api/neural/white-noise` reports thresholds, every
profile with eligibility/blocked reason, and how many alerts the
policy itself suppressed (model-caused suppressions are not counted
as policy suppressions). `NOVA_WHITENOISE_ENABLED=false` disables.

## Benchmarks (measured, single sandbox host)

`scripts/nova-bench.mjs`, same workload before (v0.26.0) and after
(Nova), interleaved pairs on the same 4-CPU sandbox host, fresh DB
each run: 5,000 batch-ingested events (batches of 100), 200 single
ingests, 30 HQL queries + 20 correlation aggregates over the 5,200
stored events, 400 triage items. Host variance is large; both pairs
are shown, nothing cherry-picked.

| Metric | Before 1 | After 1 | Before 2 | After 2 |
|---|---|---|---|---|
| Batch ingest ev/s | 1,098 | 1,246 | 1,387 | 1,288 |
| Single ingest ev/s | 83 | 108 | 134 | 115 |
| **HQL p50 ms** | **83.2** | **11.8** | **60.7** | **8.2** |
| **Correlation aggregate p50 ms** | **38.8** | **8.7** | **19.5** | **4.2** |
| Triage items/s | 786 | 1,348 | 1,465 | 982 |
| Startup to health ms | 1,731 | 1,961 | 1,398 | 1,674 |
| RSS after load MB | 320 | 313 | 326 | 306 |

Honest read: **HQL ≈7× and correlation aggregates ≈5× faster,
consistently** (compiled plans + no aggregation sort). Ingest and
triage throughput are within host noise in this workload — the
ingest pipeline itself averages ~0.4 ms/event; persistence
(SQLite transaction per request) dominates, which Nova does not
change. Startup is not improved. Earlier single-run baselines
(ingest ~899 ev/s, HQL p50 ~97 ms) are consistent with the
before-column range.

## Deployment modes

See [DEPLOYMENT.md](DEPLOYMENT.md): direct LAN, own domain behind
any reverse proxy, Cloudflare Tunnel, any provider. Phase 26
hardening: forwarded headers are honoured only from trusted peers
(list-form `TRUST_PROXY` / tunnel loopback), and agent enrollment
through a public hostname uses CA verification instead of embedding
the local self-signed pin (which would have broken public
enrollment).


## Phase 27 (v0.28.0): shared-engine vendor pin + proprietary licensing

Cyverax Horus Shield vendor-pins `@cyverax/nova-engine@0.1.0` at exact commit
`b20758d544efd0ecce92a732ba0473755982579a` (Ceyeberkepp/NovaEngine has
no tag/release, so this is a vendor-pin, not a registry pin) under
`vendor/nova-engine/` with per-file SHA-256 hashes in `PIN.json`.
`server/nova/adapter.ts` re-exports the shared primitives and the
neural triage severity decision now runs through the shared
`SeverityRouter` (AI 1-6, human 7+). Host hot paths keep the in-tree
core where its coalescing/queue-timeout semantics exceed shared
v0.1.0; that divergence is deliberate and documented, not a fork to
grow. `/api/metrics` reports `enginePin`, `engineCommit`, and
`engineSource`.

Licensing (Gustavo, 2026-12-21): Nova Engine, Cyverax Horus Shield, and
NexusRMM are proprietary, all rights reserved, not open source.
Repositories staying public grants no license. The 15-device
unlicensed lock, code protection, and rate limits are unchanged.

## Phase 29 (v0.29.1): Nova Engine v0.2.1 vendor pin

Cyverax Horus Shield vendor-pins `@cyverax/nova-engine@0.2.1` at exact commit
`118513c78254c791bcc30b3cf8202bf8012fe17f` (Ceyeberkepp/NovaEngine
main), superseding the v0.1.0/b20758d pin from phase 27, under
`vendor/nova-engine/` with per-file SHA-256 hashes in `PIN.json`
(`dist/` built with `tsc` from the pinned tree; upstream tests
28/28). `/api/metrics` reports `enginePin` 0.2.1, the new
`engineCommit`, and `engineSource`.

What v0.2.1 fixes in the shared engine:

- **RateLimiter strictly bounded:** the bucket map never exceeds
  `maxKeys` (LRU eviction, refreshed on every `allow()`); a fresh-key
  flood can no longer grow memory past the bound. Invalid
  (non-finite/non-positive) cost or config denies and never mints
  tokens past capacity.
- **BoundedPipeline queue capacity:** FIFO slot reservations mean
  queued work can never exceed configured capacity under submit
  floods/reentrancy; stats gain `waiting`.

Native Rust/C/Go components in upstream `native/` are not vendored
or integrated into Horus in this release (same as v0.28.0/v0.29.0);
host hot paths keep the in-tree core where its semantics exceed the
shared surface. Design unchanged, no fake data, 15-device lock,
code protection, and rate limits intact. Proprietary, all rights
reserved, not open source.

## Phase 30 (v0.30.0): shared BoundedPipeline in the host

Neural triage and score batches run on the vendored shared
`BoundedPipeline` (reject policy) via `server/nova/sharedPipeline.ts`:
atomic batch admission (oversized batch → 429, nothing runs),
queue-wait timeout with cancel-before-start, ordered results, and
measured `nova.sharedPipelines` metrics in `/api/metrics`. Ingest
admission/caches/scheduler/breakers remain in-tree where their
semantics exceed shared v0.2.2. See `docs/PHASE30.md`.

The vendor pin was updated in the same release to
`@cyverax/nova-engine@0.2.2` at exact commit
`7744e91769f89e737a8f464dd4a1e41ad4711fa9` (upstream tests 32/32):
`BoundedPipeline` wait backpressure now bounds parked waiters
(`maxWaiters`, default = capacity; beyond it `QueueFullError`,
stats gain `peakWaiting`), and `RateLimiter` eviction only evicts
fully-refilled buckets — under a fresh-key flood new keys are
denied fail-closed instead of resetting a victim's quota.
Native Rust/C/Go components remain not vendored/integrated.

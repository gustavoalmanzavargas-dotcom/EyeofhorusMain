# Phase 30 (v0.30.0): neural batches on the shared Nova BoundedPipeline

The vendored shared Nova Engine (`@cyverax/nova-engine@0.2.2`,
Ceyeberkepp/NovaEngine@7744e91, pin updated in this release from
the phase-29 v0.2.1 pin: bounded pipeline waiters, fail-closed
rate-limiter eviction) — its
`BoundedPipeline` was only exercised by the pin test — the neural
triage batch still ran on the in-tree `BoundedQueue` and
`POST /api/neural/score/batch` ran as a sequential loop. Gustavo's
direction is one unified engine for all his apps, so both batch
paths now run on the shared pipeline.

## What changed

- `server/nova/sharedPipeline.ts` — host wrapper over the vendored
  `BoundedPipeline` (reject policy): `submit<T>(fn)` resolves with
  the job result; queue-full rejects `SharedPipelineFullError`;
  a job waiting longer than `queueTimeoutMs` rejects
  `SharedPipelineTimeoutError` and is **cancelled before it starts**,
  so a timed-out triage item never escalates after the 429. Running
  jobs are never preempted (the deadline bounds queueing only, as
  before).
- **Atomic batch admission** (`submitBatch`): if the whole batch
  does not fit the bound right now, none of it runs and the route
  returns 429 + `Retry-After: 2`. Previously a mid-batch queue-full
  could leave earlier items already escalated, so a client retry
  would duplicate them. Admission check + submission happen in one
  synchronous turn, so concurrent batches cannot interleave.
- `POST /api/neural/triage/batch` (concurrency 4, capacity 1024,
  60 s queue timeout; `NOVA_TRIAGE_*` env) and
  `POST /api/neural/score/batch` (same defaults; `NOVA_SCORE_*`
  env) both run on shared pipelines, results in request order.
  On a timeout-429 the triage route persists completed work before
  responding.
- `GET /api/metrics` → `nova.sharedPipelines`: per-pipeline limits,
  in-flight/queued/peak, submitted/completed/failed,
  rejected-full/timeout, cancelled-before-start, plus the shared
  pipeline's own snapshot. All measured, nothing estimated.
- Severity routing unchanged: **AI handles 1–6, severity 7+ always
  escalates to Gustavo** (shared `SeverityRouter`, phase 27).

Design unchanged, no fake data, 15-device unlicensed lock, code
protection and rate limits intact. Proprietary, all rights
reserved, not open source.

Also fixed while building the release: staged directories built
under a setgid parent kept mode 2755 (`chmod 755` does not clear
setgid on directories), which `dpkg-deb` rejects and tarballs
should not ship. Every `normalize_modes` now clears setgid
(`chmod g-s`) before setting 755.

## Verification

`scripts/phase30-shared-pipeline-e2e.mjs` (`npm run test:phase30`,
after `npm run build`): unit checks on the real wrapper (ordered
results, concurrency bound, atomic oversized-batch rejection runs
nothing, queue-wait timeout cancels before start while the running
job completes, handler errors propagate) plus a live server
(triage/score batches ordered with honest severity routing,
oversized batches → 429 + Retry-After with zero items triaged,
shared-pipeline metrics counted, engine pin 0.2.2).

## Honest limits

Ingest admission, HQL/regex caches, the coalescing scheduler and
circuit breakers still use the in-tree Nova core where its semantics
(priority lanes, slot admission, tag invalidation, coalescing)
exceed the shared v0.2.2 surface; that divergence remains deliberate
and documented in `docs/NOVA_ENGINE.md`. Native Rust/C/Go Nova
components are not vendored/integrated. Production-ready claim
remains **Linux self-hosted console + Linux endpoints only**;
Windows/macOS installers/agents are unsigned/un-notarized and
untested on real machines. Integrations/SAML/OIDC remain
mock-verified pending real keys/IdP registration.

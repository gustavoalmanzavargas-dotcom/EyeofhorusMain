# Phase 43 — scheduler overlap guards, agent waiter leak/caps, update-CLI body caps, pentest HEAD cancel (v0.43.0)

Design unchanged; no UI change. Closes the post-phase-42 audit backlog.

## The gaps

- **Scheduler overlap, no in-flight guard** — four jobs each have a timer
  and a manual trigger sharing one implementation, and each checks
  "already done?" before an awaited dispatch, then records afterwards:
  - *Dunning* (`server/platform.ts`, 6 h timer + `POST /api/billing/dunning/run`):
    overlapping runs both passed the stage check and double-posted the
    dunning webhook for the same invoice/stage.
  - *Horus Support ticket queue* (`server/integrations.ts`, 30 s timer +
    manual sync): overlapping runs pushed the same pending events twice,
    and the later `store.mutate` replaced the whole ticket collection,
    clobbering the earlier run's updates.
  - *Exposure SLA* (`server/exposure.ts`, hourly + `POST /api/exposure/sla/check`):
    both runs saw `breachAlerts[key]` unset and created duplicate alerts.
  - *Client SOC SLA escalations* (`server/clientSoc.ts`, 5 min +
    `POST /api/soc/sla/run`): double dispatch, double priority bump,
    duplicate notes/audit entries for the same stage.
- **Agent-channel waiter leak** (`server/agentChannel.ts`): `waitForCommand`
  resolved on timeout but left the waiter registered in the map forever
  when the command never completed (cancelled, dropped from history, agent
  never returned) — unbounded growth over the process lifetime, and no cap
  on waiters per command or commands waited on. Cancelled commands never
  released their waiters at all.
- **Restore caps**: `restoreAgentChannel` adopted the persisted
  commands/unlockTokens arrays whole — no cap, no entry validation — while
  every live path enforces `COMMAND_HISTORY_CAP`. A bloated or corrupt DB
  row / restored backup was loaded unbounded.
- **Update-server CLI** (`update-server/cli.mjs`): `public-key` fetched with
  no timeout and unbounded `r.json()`; `api()` also used unbounded
  `r.json()`. A wrong/hostile `UPDATE_SERVER_URL` could stream an endless
  body into memory or hang the CLI forever.
- **Pentest HEAD** (`server/pentest.ts`): the header check never cancelled
  the response body; a target streaming bytes on a HEAD response held the
  socket/pool slot until the timeout.

Already bounded and verified in the audit (no change): capped reads,
agent spawns, most outbound fetches, Nova queues.

## The fix

- New `server/schedulerGuard.ts`: per-job single-flight guard. Manual runs
  serialize in call order (each re-checks idempotency markers, so a queued
  run is a no-op for work already recorded); timer ticks pass
  `skipIfBusy` and skip instead of piling up when a run outlasts its
  interval. A failed run never wedges the chain.
- Waiters carry their timer; timeout and cancel deregister them, cancel
  releases waiters immediately, `cancelled` returns immediately from
  `waitForCommand`, and registration is capped (32 per command, 4,096
  commands — excess callers get the current still-queued command and can
  poll). `resetAgentChannel` releases all waiters.
- Restore validates entries (objects with string id/agentId), drops
  used/expired unlock tokens, and caps commands at `COMMAND_HISTORY_CAP`
  (2,000) and unlock tokens at 10,000; serialize caps tokens the same way.
- CLI reads every response through a streaming capped reader (API 32 MiB,
  public-key 64 KiB, declared-length pre-check + mid-stream cancel),
  public-key gets a 15 s timeout, non-OK/missing-PEM responses error
  honestly instead of printing `undefined`.
- Pentest HEAD check cancels the body before returning headers.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations/SAML remain not-configured
until their URLs/keys/IdP are provided. Linux self-hosted / Linux
endpoints only for production claims.

## Tests

`npm run test:phase43` (`scripts/phase43-scheduler-waiter-caps-e2e.mjs`):
static guards (all four schedulers guarded, timers skip, no unbounded
CLI `r.json()`, HEAD cancel); unit child (guard serialization max-
concurrency 1 + call order, tick skip/idle, failure unwedges; waiter
timeout deregistration, cancel release, per-command cap, restore
caps/validation); update CLI against a fake server (normal public-key/
releases, oversize refused, hanging server bounded by timeout); booted
console (concurrent manual dunning / exposure SLA / SOC SLA runs all
succeed serialized). Plus `test:security` and prior-phase regressions
run before release.

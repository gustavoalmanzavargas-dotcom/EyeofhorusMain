# Cyverax Nova integrations — the full suite (8 apps)

**Cyverax Solutions** builds the **Cyverax Nova** stack. **Cyverax Horus Shield
(Horus)** is its SOC/XDR/SIEM backbone; this document covers how Horus
connects to the other Cyverax Nova products. Implementation:
`server/integrations.ts` plus the console **Integrations → Cyverax
Nova Suite** tab (same design; status/config/test per app and the
HorusSupport ticket surface).

Honest status: every connector here is **connection-ready**. Horus ships
the API clients, queue/retry, webhook receiver, config surface, health
checks, and deploy manifest, verified against local mock servers. A
connector goes live when Gustavo provides its URL + key (and, for Nexus
RMM/NovaCloud, confirms the API spec). Until then it reports
`not_configured` and names exactly what is missing — nothing pretends to
be connected, and no data is invented.

## Configuration model

- **Secrets are environment-only** (API keys, webhook secret, S3
  credentials). They are never stored in the database, never returned by
  the API, and the config endpoint refuses to accept them.
- **Non-secret config** (base URL, endpoint paths, auth style, timeout,
  enabled) is admin-settable via
  `PUT /api/integrations/cyverax-nova/config` and persisted. Base URLs
  can also come from the environment (below); admin config wins.
- Auth style per connector: `Authorization: Bearer <key>` (default) or
  `x-api-key: <key>` (`authHeader: "x-api-key"`).
- Status: `GET /api/integrations/cyverax-nova/status` (all eight) or
  `GET /api/integrations/<slug>/status` (horus-support, nexus-rmm,
  lightnas, novacloud, nova-mdm, nexus-crm, nexus-workspace,
  nova-engine).
  Health: `POST /api/integrations/<slug>/health-check` (admin) — returns
  `healthy`, `auth_failed`, `unreachable`, or `not_configured` honestly.

| Connector | URL env | Key env | Default paths |
|---|---|---|---|
| Horus Support | `HORUS_SUPPORT_URL` | `HORUS_SUPPORT_API_KEY` (+ `HORUS_SUPPORT_WEBHOOK_SECRET`) | `/api/tickets`, `/api/health` |
| Nexus RMM | `NEXUS_RMM_URL` | `NEXUS_RMM_API_KEY` | `/api/devices`, `/api/monitoring`, `/api/actions`, `/api/health` |
| LightNas | `LIGHTNAS_URL` | `LIGHTNAS_API_KEY` (+ `BACKUP_S3_ACCESS_KEY`/`BACKUP_S3_SECRET_KEY` for backup) | `/api/inventory`, `/api/health` |
| NovaCloud | `NOVACLOUD_URL` | `NOVACLOUD_API_KEY` | `/api/instances`, `/api/health` |
| NovaMDM | `NOVAMDM_URL` | `NOVAMDM_API_KEY` | `/api/devices`, `/api/state`, `/api/health` |
| Nexus CRM | `NEXUS_CRM_URL` | `NEXUS_CRM_API_KEY` | `/api/contacts`, `/api/companies`, `/api/deals`, `/api/health` |
| Nexus Workspace | `NEXUS_WORKSPACE_URL` | `NEXUS_WORKSPACE_API_KEY` | `/api/health` (health/status only; Workspace keeps its own engine) |
| Nova Engine | — (in-process library) | — | Reports the real pin/adapter (`in_tree`); no URL/key exists and none is faked |

NovaMDM devices and Nexus CRM contacts/companies/deals are read-only
proxies (`GET /api/integrations/nova-mdm/devices`,
`GET /api/integrations/nexus-crm/{contacts,companies,deals}`): 501
`not_configured` until URL + key are set, 502 on upstream failure. No
write actions are guessed for MDM/CRM/Workspace. **Gustavo must
provide** each deployed app's base URL + API key (env) to go live;
HorusSupport additionally needs confirmation it implements the ticket
contract below.

## Horus Support — customer tickets inside Horus

Customers (authenticated users scoped to their client instance/tenant)
create tickets inside Horus; tickets flow to Horus Support where Cyverax
works them; status syncs back. Customers only see their own client's
tickets — scoping is enforced server-side on every route.

| Route | Who | What |
|---|---|---|
| `POST /api/support/tickets` | customer/operator | Create ticket `{subject, description, category?, priority?, deviceId?, incidentId?}`. Device/incident must belong to the caller's client instance. Sync is attempted immediately; on failure the ticket stays visibly `queued`/`not_configured` with the error and retry time. |
| `GET /api/support/tickets` (`?status=`) | customer/operator | List own client's tickets. |
| `GET /api/support/tickets/:id` | customer/operator | One ticket (404 outside your client). |
| `PATCH /api/support/tickets/:id` | customer/operator | `{status}` and/or `{comment}`; synced to Horus Support. Statuses: `open`, `in_progress`, `pending_customer`, `resolved`, `closed`. |
| `POST /api/support/tickets/:id/comments` | customer/operator | Add a comment; synced. |
| `POST /api/support/tickets/:id/sync` | customer/operator | Retry sync + pull status now. |
| `POST /api/support/sync` | admin | Process the whole outbox now (also runs automatically every `INTEGRATIONS_SYNC_INTERVAL_MS`, default 30s, with exponential backoff). |
| `POST /api/support/webhook` | Horus Support | Status/comment callbacks (below). |

Ticket fields include `instanceId` (the client), `deviceId`/`deviceName`,
`incidentId` (case/alert), `remoteId` (Horus Support's id), `syncStatus`
(`queued` | `synced` | `not_configured` | `dead_letter`), `syncAttempts`
(consecutive failed attempts; reset by a successful sync),
`lastSyncError`, `nextRetryAt`, comments, and a full history.

### Contract Horus Support must implement (Ceyeberkepp/HorusSupport)

Horus Support may not be finished yet; this is the exact contract Horus
already speaks, so Horus Support can be built/confirmed against it:

- `GET /api/health` → 200 JSON. Auth: the configured API key header.
- `POST /api/tickets` with
  `{externalId, source:"eyeofhorus", company, stack, clientId, instanceId,
  subject, description, category, priority, status, deviceId, deviceName,
  incidentId, requester, createdAt, comments[]}`
  → 2xx JSON containing the new ticket id: `{ "id": "...", "status": "open" }`.
  A 2xx without an `id` is treated as an invalid response and retried —
  Horus never marks a ticket synced without Horus Support's id.
  `externalId` is Horus's ticket id; Horus Support should treat repeat
  POSTs with the same `externalId` as the same ticket (idempotent create),
  because queue retries can re-send after a lost response.
- `PATCH /api/tickets/:remoteId` with `{externalId, status, events[],
  comments[]}` → 2xx. Applies customer status changes/comments.
- `GET /api/tickets/:remoteId` → `{id, status, assignee?, comments[]?}`
  (or `{ticket: {...}}`). Horus polls this for open tickets as the
  fallback when no webhook arrives. Comment ids must be stable so Horus
  can de-duplicate.
- **Webhook back to Horus:** `POST <horus>/api/support/webhook` with
  header `x-horus-support-secret: <HORUS_SUPPORT_WEBHOOK_SECRET>` and
  `{eventId, externalId, remoteId, status?, assignee?, comment?: {id,
  author, body}}`. `eventId` makes delivery idempotent (duplicates are
  acknowledged, not re-applied). Unknown tickets get a 404, bad secret a
  401, and Horus refuses webhooks entirely (501) until the secret is set.

**Gustavo must provide:** Horus Support's deployed base URL, its API key,
the shared webhook secret, and confirmation HorusSupport implements (or
will implement) the contract above — especially idempotent create on
`externalId`.

## Nexus RMM — generic REST connector (spec unconfirmed)

The exact Nexus RMM API is **not confirmed**, so Horus ships a generic,
configurable REST connector rather than guessing silently:

| Route | Who | What |
|---|---|---|
| `GET /api/integrations/nexus-rmm/devices` | operator | Proxy `GET <rmm>/api/devices`. |
| `GET /api/integrations/nexus-rmm/monitoring` | operator | Proxy `GET <rmm>/api/monitoring`. |
| `POST /api/integrations/nexus-rmm/sync` | admin | Fetch RMM devices, match to Horus agents by id/hostname, report matched/unmatched. Read-only: nothing in Horus is created or overwritten. |
| `POST /api/integrations/nexus-rmm/actions` | admin | `{deviceId, action, params?}` → `POST <rmm>/api/actions`; every attempt is logged with its honest result. |

Unconfigured → 501 naming what's missing; auth rejection/unreachable →
502 with the classification. Paths and auth style are configurable
(`paths.devices` etc.) so the connector can be pointed at the real API
without code changes if it is REST+JSON.

**Gustavo must provide the Nexus RMM API spec:** base URL + API key, auth
scheme (Bearer vs `x-api-key` vs other), device list shape (id + hostname
fields), monitoring payload shape, action endpoint + action vocabulary
(reboot, script run, patch, …) and whether actions are synchronous or
job-based. Until then this connector is connection-ready only.

## LightNas — Tier 3 backup target + inventory hook

LightNas (hypervisor/NAS) exposes an S3-compatible endpoint, so it plugs
into the existing Tier 3 backup module (`server/backup.ts`, SigV4,
path-style `endpoint/bucket/key`):

| Route | Who | What |
|---|---|---|
| `POST /api/integrations/lightnas/backup-preset` | admin | `{endpoint, bucket, region?, prefix?}` — applies the LightNas S3 preset to Tier 3 backup and records it. Reports whether `BACKUP_S3_*` credentials are set. |
| `POST /api/integrations/lightnas/backup-test` | admin | Writes + deletes a probe object on the configured S3 target; honest `healthy`/`auth_failed`/`unreachable`/`not_configured`. |
| `GET /api/integrations/lightnas/inventory` | operator | Live hypervisor/NAS inventory from `GET <lightnas>/api/inventory` (VMs/containers/shares/hosts counts + raw payload). Horus stores only the last-sync summary. |

Then the normal backup flow applies: `POST /api/backup/run`,
restore-tests, retention (see `docs/SUITES.md`).

**Gustavo must provide:** the LightNas S3 endpoint URL + bucket, S3
access/secret keys (env), and — for the inventory hook — the LightNas API
base URL/key and its inventory endpoint shape.

## NovaCloud — deployment surface

Horus deploys on NovaCloud, which runs on rented bare metal (OVHcloud
first). See `deploy/novacloud/README.md` for the full runbook and
`deploy/novacloud/manifest.json` + `docker-compose.yml` for the stack.

| Route | Who | What |
|---|---|---|
| `GET /api/integrations/novacloud/deploy-manifest` | operator | The Horus-on-NovaCloud manifest (services, required env, networking, LightNas backup). Validate files with `node scripts/validate-deploy-manifest.mjs`. |
| `GET /api/integrations/novacloud/instances` | operator | Proxy `GET <novacloud>/api/instances`. |
| `POST /api/integrations/novacloud/provision` | admin | `{name, plan?, region?, image?}` → `POST <novacloud>/api/instances` with the manifest name; every attempt logged with its honest result. |

**Gustavo must provide:** NovaCloud API base URL + key, the provisioning
payload spec (plans/regions/images, async job model), and the OVH
bare-metal hosts. Until then: connection-ready, manifest-validated, not
live-provisioned.

## Reliability depth (Phase 10C)

Outbound alerting channels and the Cyverax Nova connectors share one
rule: transient failures retry with bounded backoff, permanent failures
stay visible, and nothing is silently dropped or double-executed.

- **Alert webhook/Slack/Teams/PagerDuty delivery** retries transient
  failures (network error, HTTP 408/429/5xx) up to
  `ALERT_DELIVERY_MAX_ATTEMPTS` (default 3) with exponential backoff +
  jitter from `ALERT_DELIVERY_RETRY_BASE_MS` (default 1000), honoring a
  capped `Retry-After`. Every attempt carries the same
  `Idempotency-Key` / `X-Eyeofhorus-Delivery-Id`. HTTP 4xx (other than
  408/429) is not retried. Jira issue-create and SMTP email are
  deliberately not auto-retried (a retry can duplicate the ticket/mail
  and neither honors an idempotency key).
- **PagerDuty/Jira Oracle + SOAR targets (Phase 12):** PagerDuty
  (Events API v2 `trigger`, routing key from chat integrations;
  `PAGERDUTY_EVENTS_URL` env-only endpoint override for the EU
  region) and Jira (REST `POST /rest/api/3/issue`, basic auth user
  email + API token, configured project/issue type) are Oracle
  summary channels (`pagerduty`/`jira` on schedules and
  `POST /api/oracle/history/:id/deliver`) and explicit SOAR playbook
  actions (`{type:'pagerduty'}` / `{type:'jira'}`), alongside
  webhook/SMTP/Slack/Teams. They only send when explicitly selected;
  alert thresholds and Jira `autoTicket` do not gate an explicit
  selection. PagerDuty summary severity derives from the summary
  facts (7+ = critical, level-12+ = error, otherwise info) with a
  stable per-summary `dedup_key`. Without credentials both report
  honest `not_configured` (missing fields named, values never shown)
  and send/record nothing. Routing key, API token, and the basic-auth
  value are redacted from delivery results/history/API responses even
  if the destination echoes them. Mock-verified by
  `scripts/oracle-pagerduty-jira-e2e.mjs`; live delivery needs the
  operator's PagerDuty routing key and Jira site/email/token/project.
- **Delivery history + dead letters:** every configured alert dispatch,
  test-send, SOAR pagerduty/jira action, and Oracle briefing/handover
  dispatch (kind
  `oracle-summary`, Phase 11A) is recorded persistently with
  per-attempt results (`GET /api/alerting/deliveries`, admin-only,
  `?status=&channel=&kind=&limit=`; Oracle records are also
  tenant-scoped at `GET /api/oracle/deliveries`). Retention is 200
  records per kind-group. Scheduled-report email carries the generated
  PDF as a real MIME attachment; report deliveries retry, park as a
  schedule dead letter after 5 rounds, and redrive via the schedule
  retry-delivery endpoint (see `docs/ADDITIONS.md`).
  A final failure is a dead letter; `POST
  /api/alerting/deliveries/:id/redrive` (admin) re-sends it against the
  channel's *current* configuration (destination secrets are never
  stored in the history). Re-driving an already-delivered record is
  refused (409) so recovery cannot double-send — including concurrent
  redrives of the same record, which are serialized so exactly one
  sends (Phase 13); if the channel is no
  longer configured the redrive sends nothing and says so (501).
  Unconfigured channels are never recorded as attempted. Destination
  secrets echoed back by a receiver (webhook/Slack/Teams URLs,
  PagerDuty routing key, Jira token, SMTP password) are redacted from
  results and history.
- **Ticket sync dead-letter:** Horus Support ticket sync retries with
  jittered exponential backoff (`HORUS_SUPPORT_SYNC_RETRY_BASE_MS`,
  default 30s, capped 30m) and dead-letters after
  `HORUS_SUPPORT_SYNC_MAX_ATTEMPTS` consecutive failures (default 8)
  instead of retrying forever. The timer leaves dead letters parked; a
  manual `POST /api/support/tickets/:id/sync`, a forced admin
  `POST /api/support/sync`, or a new customer update re-drives one with
  a fresh budget. Creates send `Idempotency-Key: <ticket id>` (plus
  `externalId`); pending events carry ids and only the events an attempt
  actually carried are cleared, so an update landing mid-sync is never
  dropped.
- **Webhook conflict/stale handling:** the Horus Support webhook
  de-duplicates by `eventId` and by comment id, ignores stale
  out-of-order events (`occurredAt`/`updatedAt` at or before the last
  applied remote event), and never overwrites a pending local status
  change or marks a ticket `synced` while local events are still owed
  upstream; conflicts are recorded in the ticket history and reported
  as `conflict: true`.
- **Connector reads + health:** idempotent connector GETs (health,
  devices, monitoring, inventory, instances, ticket status pull) retry
  transient failures (`INTEGRATIONS_GET_MAX_ATTEMPTS`, default 3;
  `INTEGRATIONS_RETRY_BASE_MS`, default 250). Writes are never
  auto-retried. Health checks keep a capped history (20 per connector)
  exposed as `health` on connector status: checks recorded,
  consecutive failures (not-configured checks do not count), last
  success/failure times. A reachable health endpoint without an API key
  reports `healthy` *and* `configured: false` with what is missing.
- **Action/provision idempotency:** `POST
  /api/integrations/nexus-rmm/actions` and `POST
  /api/integrations/novacloud/provision` accept a client
  `idempotencyKey`; a repeat with the same key after a success returns
  the original result (`duplicate: true`) without re-executing, and the
  key is forwarded upstream as `Idempotency-Key`. A prior failure does
  not block a retry with the same key.

Verified by `scripts/integrations-reliability-e2e.mjs`
(`npm run test:integrations-reliability`) against local mock receivers:
flaky/dead/400 webhook receivers, dead-letter redrive, ticket
dead-letter + redrive, webhook conflict/stale/dedupe, GET retry,
health history, action/provision idempotency, restart persistence.


## What "verified" means here

Verified live against local mock servers (not the real products, which
aren't deployed yet): ticket create → sync to mock Horus Support →
status back via webhook and via polling; queue + retry when Horus Support
is unreachable, then delivery when it returns; connector health and
auth-failure honesty for Nexus RMM/NovaCloud; LightNas preset applied →
S3 probe → real Tier 3 backup uploaded to an S3 mock; deploy manifest
validated. Real-product verification happens when Gustavo supplies the
URLs/keys/specs above.

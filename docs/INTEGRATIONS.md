# Cyverax Nova integrations — Horus Support, Nexus RMM, LightNas, NovaCloud

**Cyverax Solutions** builds the **Cyverax Nova** stack. **Eyeofhorus
(Horus)** is its SOC/XDR/SIEM backbone; this document covers how Horus
connects to the other Cyverax Nova products. Implementation:
`server/integrations.ts` (backend/API only — no console design changes).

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
- Status: `GET /api/integrations/cyverax-nova/status` (all four) or
  `GET /api/integrations/{horus-support,nexus-rmm,lightnas,novacloud}/status`.
  Health: `POST /api/integrations/<slug>/health-check` (admin) — returns
  `healthy`, `auth_failed`, `unreachable`, or `not_configured` honestly.

| Connector | URL env | Key env | Default paths |
|---|---|---|---|
| Horus Support | `HORUS_SUPPORT_URL` | `HORUS_SUPPORT_API_KEY` (+ `HORUS_SUPPORT_WEBHOOK_SECRET`) | `/api/tickets`, `/api/health` |
| Nexus RMM | `NEXUS_RMM_URL` | `NEXUS_RMM_API_KEY` | `/api/devices`, `/api/monitoring`, `/api/actions`, `/api/health` |
| LightNas | `LIGHTNAS_URL` | `LIGHTNAS_API_KEY` (+ `BACKUP_S3_ACCESS_KEY`/`BACKUP_S3_SECRET_KEY` for backup) | `/api/inventory`, `/api/health` |
| NovaCloud | `NOVACLOUD_URL` | `NOVACLOUD_API_KEY` | `/api/instances`, `/api/health` |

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
(`queued` | `synced` | `not_configured` | `failed`), `syncAttempts`,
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

## What "verified" means here

Verified live against local mock servers (not the real products, which
aren't deployed yet): ticket create → sync to mock Horus Support →
status back via webhook and via polling; queue + retry when Horus Support
is unreachable, then delivery when it returns; connector health and
auth-failure honesty for Nexus RMM/NovaCloud; LightNas preset applied →
S3 probe → real Tier 3 backup uploaded to an S3 mock; deploy manifest
validated. Real-product verification happens when Gustavo supplies the
URLs/keys/specs above.

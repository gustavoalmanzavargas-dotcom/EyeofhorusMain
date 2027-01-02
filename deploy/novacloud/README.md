# Deploying Cyverax Horus Shield on NovaCloud (Cyverax Solutions — Cyverax Nova stack)

Deployment plan (Gustavo, 2026-12-17): rent bare-metal servers (OVHcloud
first, cheap) → install **NovaCloud** (Cyverax's cloud platform) on them →
use NovaCloud to provision/run full **Cyverax Horus Shield (Horus)** instances.
No Cyverax-owned data center yet; rent until revenue justifies one.

Honest status: the NovaCloud provisioning API is **connection-ready, not
live-verified** — Horus has the API client (`/api/integrations/novacloud/*`),
this manifest, and this runbook. It becomes live when Gustavo provides the
NovaCloud API URL/key and confirms the provisioning payload spec
(see `docs/INTEGRATIONS.md`).

## Files

- `manifest.json` — machine-readable deploy manifest (services, required
  env, networking, backup). Also served at
  `GET /api/integrations/novacloud/deploy-manifest`.
- `docker-compose.yml` — the stack NovaCloud runs inside an instance:
  Cyverax Horus Shield app + PostgreSQL 16, healthchecks, named volumes, no
  committed secrets (every secret is an environment variable).

Validate both any time with:

```sh
node scripts/validate-deploy-manifest.mjs
```

## Runbook

1. **Rent the host.** OVHcloud bare metal, Linux x64, enough RAM/disk for
   PostgreSQL + app + agent telemetry. Record the host in NovaCloud.
2. **Install NovaCloud** on the host per NovaCloud's own installer; create
   the tenant/project that will own Horus instances.
3. **Provision the Horus instance** through NovaCloud (or, until the
   NovaCloud API is live, manually on the host):
   `POST /api/integrations/novacloud/provision` from an existing Horus
   admin session, with `{ "name": "<client>-horus", "plan": "...",
   "region": "..." }`. The request and its honest result are logged.
4. **Set secrets** in the NovaCloud secret store / instance environment —
   never in git: `JWT_SECRET` (≥32 chars), `ADMIN_EMAIL`,
   `ADMIN_PASSWORD`, `POSTGRES_PASSWORD`, and any integration keys
   (`HORUS_SUPPORT_*`, `NEXUS_RMM_*`, `LIGHTNAS_*`, `BACKUP_S3_*`,
   `EYEOFHORUS_BACKUP_KEY` escrowed outside the host).
5. **Start the stack** from the repo root:
   `docker compose -f deploy/novacloud/docker-compose.yml up -d --build`
6. **Verify:** `GET /api/ready` returns 200, admin login works, dashboard
   is honestly empty, `GET /api/integrations/cyverax-nova/status` shows
   each connector configured or names what is missing.
7. **TLS + domain:** put a reverse proxy (Caddy/nginx) in front of port
   3000, publish only 443, set `TRUST_PROXY=1` and `CORS_ORIGINS` to the
   console origin. PostgreSQL stays bound to localhost.
8. **Backups:** apply the LightNas Tier 3 preset
   (`POST /api/integrations/lightnas/backup-preset`), run
   `POST /api/integrations/lightnas/backup-test`, enable scheduled
   backups, and do one restore test before calling the instance live.
9. **Clients:** create each client as an instance/tenant in Horus, assign
   its suite/license, and hand out per-client agent installers/scripts
   bound to that client.

## Terraform-style alternative

If NovaCloud later exposes a Terraform provider, the same manifest maps
1:1: one `novacloud_instance` (image `eyeofhorus`, plan/region from the
manifest), one volume for `eyeofhorus-postgres`, one for `eyeofhorus-data`,
security group allowing 443 inbound only, and the `requiredEnv` list as
sensitive variables. Until that provider exists, the compose stack above
is the deployable artifact — this note is a mapping, not a claim that a
provider exists today.

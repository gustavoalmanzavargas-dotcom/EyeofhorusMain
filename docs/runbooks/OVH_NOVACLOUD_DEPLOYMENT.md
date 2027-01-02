# Runbook: OVH bare metal + NovaCloud deployment of Horus

Owner: Cyverax operations (Gustavo until a second operator is named).
Scope: renting a bare-metal host, putting NovaCloud on it, and running
Cyverax Horus Shield (Horus) instances on top — the master instance first, then
client instances. Companion files: `deploy/novacloud/README.md`
(stack + manifest), `docs/INTEGRATIONS.md` (connector status),
`docs/MASTER_LICENSING.md` (licenses/agent distribution).

**Honest status (do not skip):** the NovaCloud provisioning API is
connection-ready, not live-verified. Until Gustavo provides the
NovaCloud API URL/key and confirms the provisioning payload spec,
provision instances manually on the host with the compose stack below
and record what was done. Nothing in this runbook requires claiming
NovaCloud automation works before it has been exercised end to end.

## 0. Prerequisites / decisions (Gustavo)

- [ ] OVHcloud account + payment method; region chosen (data-residency
      promise to clients must match the region actually rented).
- [ ] Domain for the console (e.g. `horus.<domain>`) and DNS access.
- [ ] NovaCloud installer + API URL/key, or explicit decision to run
      the manual compose path first.
- [ ] Secret escrow location outside the host (password manager /
      sealed envelope): `JWT_SECRET`, `POSTGRES_PASSWORD`,
      `ADMIN_PASSWORD`, `EYEOFHORUS_BACKUP_KEY`,
      `MASTER_LICENSE_PRIVATE_KEY_PEM` (master instance — losing it
      invalidates issued license tokens).
- [ ] Offsite backup target (LightNas S3 preset or any S3-compatible
      bucket) + credentials.

## 1. Rent and harden the host

1. Rent OVH bare metal, Linux x64, sized for PostgreSQL + app + agent
   telemetry for the planned client count. Record: host id, region,
   IPs, renewal date, cost — in the ops register, not only in OVH.
2. Install a current LTS Linux; apply updates; create a named admin
   user with SSH keys; disable SSH password login and direct root
   login; enable automatic security updates.
3. Firewall (host-level, default deny inbound):
   - `443/tcp` — console (reverse proxy).
   - `22/tcp` — SSH, restricted to operator IPs / VPN where possible.
   - Syslog ingestion port (default `514`, `SYSLOG_PORT` /
     System Config) — open **only** to client source IPs that send
     syslog; never world-open. Prefer a high unprivileged port behind
     the firewall rule.
   - PostgreSQL (`5432`) and the app port (`3000`) stay bound to
     localhost / compose network. Never publish them.
4. Time sync on (NTP); hostname set; disk encryption decision recorded
   (provider option vs LUKS) — client data lives here.

## 2. Install NovaCloud

1. Install NovaCloud per its own installer on the host.
2. Create the tenant/project that owns Horus instances; create the
   operator accounts (least privilege; Gustavo = owner).
3. Record the NovaCloud API base URL and issue an API key for Horus
   (`NOVACLOUD_URL` / `NOVACLOUD_API_KEY`). Store the key in escrow.
4. If NovaCloud is not ready: proceed with step 3's manual path and
   log the deviation; revisit when the API is live. Do not block a
   client launch on NovaCloud automation.

## 3. Provision a Horus instance

Preferred (once NovaCloud API is live-verified): from an existing
Horus admin session,
`POST /api/integrations/novacloud/provision`
`{"name":"<client>-horus","plan":"...","region":"..."}` — every attempt
and its honest result are logged in Horus.

Manual path (works today), from the repo root on the host/instance:

```sh
node scripts/validate-deploy-manifest.mjs   # manifest + compose sanity
# secrets via environment / NovaCloud secret store, never in git:
#   JWT_SECRET (>=32 chars) ADMIN_EMAIL ADMIN_PASSWORD POSTGRES_PASSWORD
#   DATABASE_URL (compose wires it) PUBLIC_URL=https://horus.<domain>
docker compose -f deploy/novacloud/docker-compose.yml up -d --build
```

Optional env as needed: `GEMINI_API_KEY`, `AGENT_ENROLLMENT_KEY`,
`CORS_ORIGINS` (the console origin), `TRUST_PROXY=1` (only behind the
TLS proxy), `HORUS_SUPPORT_*`, `NEXUS_RMM_*`, `LIGHTNAS_*`,
`BACKUP_S3_*`, `EYEOFHORUS_BACKUP_KEY`, `UPDATE_*` (see `.env.example`
for the full list). Master instance only: pin
`MASTER_LICENSE_PRIVATE_KEY_PEM` from escrow.

## 4. TLS + domain

1. Reverse proxy (Caddy or nginx) in front of `127.0.0.1:3000`;
   publish only `443`; automatic certificate renewal verified, expiry
   alert set (calendar or monitoring — a lapsed cert locks out every
   client and agent).
2. Set `PUBLIC_URL=https://horus.<domain>` so client-bound agent
   install scripts point at the right console.
3. Confirm HTTP redirects to HTTPS and security headers are present
   (the app sets CSP/frame/nosniff headers; the proxy must not strip
   them).

## 5. Verify before calling it live (all must pass)

- [ ] `GET /api/ready` → 200; `GET /api/health` → 200.
- [ ] Admin login works; dashboard is honestly empty (no seeded data).
- [ ] Unauthenticated `GET /api/agents` → 401.
- [ ] `GET /api/integrations/cyverax-nova/status` — each connector
      either configured or naming exactly what is missing.
- [ ] Public signup is off (default) / allowlist set as intended.
- [ ] Test agent enrolled from a throwaway host, heartbeat visible,
      then removed from the console (tamper lock: local uninstall
      refused; console uninstall succeeds).
- [ ] Backup: apply LightNas Tier 3 preset
      (`POST /api/integrations/lightnas/backup-preset`) or configure
      S3 target; run one backup; run **restore-test**; confirm
      `EYEOFHORUS_BACKUP_KEY` is escrowed outside the host.
- [ ] Alerting: send a test through each configured channel
      (webhook/Slack/Teams/PagerDuty/email/Jira) and confirm receipt;
      unconfigured channels must report not-configured, not success.
- [ ] Severity 7+ escalation destination set (`NEURAL_ESCALATION_WEBHOOK_URL`
      or system webhook) and a test escalation received by Gustavo.

## 6. Day-2 operations on the host

- **Updates:** pull the new release, rebuild compose, `up -d`; verify
  `/api/ready` + login + one agent heartbeat after every update.
  Database migrations run on boot; take a backup **before** updating.
- **Rollback:** restore the pre-update backup (admin + `confirm:
  "RESTORE"`, then restart) and redeploy the previous image/tag.
  Record the incident; do not silently re-attempt.
- **Capacity:** watch disk (telemetry + email archive grow in the
  database), PostgreSQL size, and agent count per instance. Plan the
  next host before disk passes ~70%.
- **Access reviews:** quarterly — OVH, NovaCloud, Horus admin
  accounts, SSH keys, API keys (`GET /api/api-keys` last-used).
- **Renewals:** OVH host, domain, certificates — one register with
  dates and owners; a missed host renewal is a client outage.

## Failure modes worth rehearsing

| Failure | First checks |
|---|---|
| Console down | proxy → app container logs → `/api/ready` → PostgreSQL healthcheck |
| Agents stop reporting | DNS/TLS cert expiry, firewall change, `PUBLIC_URL` mismatch, update-server directive |
| Disk full | archive/telemetry growth, backup retention, Docker volumes |
| Lost master license key | restore `MASTER_LICENSE_PRIVATE_KEY_PEM` from escrow; without it, re-issue licenses |
| Host lost | new host → steps 1–5 → restore latest offsite backup → re-point DNS → agents reconnect on heartbeat |

# Master licensing, client-bound agents, auto-isolate, updates, health

Gustavo's main Horus instance is the **master**. Clients are instances
(tenants). The super-admin is the existing unscoped `admin` role;
client admins are operator/viewer accounts assigned to one instance and
only ever see their own license, usage, downloads, and agent health
(enforced server-side in `server/masterLicensing.ts`).

## Licenses

- `POST /api/master/licenses` (super-admin) — issue a signed license for a
  client: `{instanceId, clientName, suiteId: business|enterprise,
  deviceLimit?, overagePolicy: refuse|allow_overage, overageRateUsd?,
  termMonths?}`. Defaults come from the suite (Business: 10 devices,
  $75/extra; Enterprise: 50, $55/extra). Returns the license including
  its signed token (shown in full only here).
- `GET /api/master/licenses` — scoped list with status + live usage.
- `POST /api/master/licenses/:id/revoke` (master admin) — the client
  returns to no paid per-endpoint license, so new enrollment is
  refused (phase 45: no free tier); enrolled agents keep reporting
  until removed from the console.
- `POST /api/master/licenses/validate` `{token}` — signature + expiry +
  revocation + usage check.
- `GET /api/master/public-key` — Ed25519 public key. Tokens verify
  **offline**: signature over `eoh1.<kind>.<payload-base64url>`, payload
  carries licenseId/instanceId/suite/limit/policy/expiry. The private
  key is generated on first boot and stored in the database, or pinned
  via `MASTER_LICENSE_PRIVATE_KEY_PEM` (recommended for the master
  instance; back it up — losing it invalidates issued tokens).
- `GET /api/master/usage` / `GET /api/master/clients/:id/usage` — usage
  checks/reporting: enrolled vs limit, remaining, overage devices, and
  monthly base + overage + total USD.
- `GET /api/master/audit` (super-admin) — issue/revoke/overage/refusal/
  policy audit trail.

**Enrollment enforcement (phase 45 paid model):** clients pay per
endpoint. The master admin (Gustavo — admin on the main/default
workspace) creates each client workspace under its business name and
issues its signed license; the license `deviceLimit` is the paid
endpoint count (agents + MDM devices; admin pre-registration counts
too, re-enrolling a known device never consumes a second seat). At
the paid limit, `refuse` licenses reject enrollment with 403 and the
usage numbers; `allow_overage` licenses admit the device, flag it
`licenseOverage`, audit it, and bill it at the license rate.
**There is no free tier and no 15-device lock in Horus** (that lock
is NexusRMM-only): without a valid signed license — unconfigured,
expired, or revoked — the limit is 0 and new enrollment is refused
with a clear paid-license message; existing devices keep working.
Clients may install their own agents into their own workspace
(client-bound agent download) within their paid count. Client
admins (admin assigned only to client workspace(s)) are confined to
those workspaces: they cannot create clients/workspaces, issue or
revoke licenses, or delete/demote/disable master-side accounts.
`GET /api/master/license-status` reports enrolled vs paid limit
plus honest license/integrity state for the console UI.

**Code protection (Phase 14):** shipped bundles contain minified
production JS, no source maps, and no source tree; every protected
file carries a proprietary banner with a per-release watermark
(version + source commit), and `dist/integrity.json` records SHA-256
hashes bound to the server bundle by a trailer digest
(`scripts/protect-bundle.mjs`, verified by `server/integrity.ts`). A
bundle that fails the integrity check is treated as **unlicensed**
(no paid endpoints; new enrollment refused) and says so in the
usage API/UI — existing devices
keep working and nothing is deleted (no destructive traps). Honest
limit: this is tamper-evidence/deterrence, not unbreakable protection;
a host-level attacker can patch the checker or regenerate a consistent
manifest. Code signing (Windows/macOS) remains pending.

**Rate limiting (Phase 14):** per-IP and per-credential API buckets,
failure-based brute-force lockouts on login (per IP+email and per IP)
and on agent/MDM enrollment + installer credential guessing, tight
buckets on session/command surfaces (login, MFA, change-password,
SSO/LDAP login, command dispatch, live-query, agent unlock verify —
Cyverax Horus Shield has no SSH terminal), honest `429` + `Retry-After`, and
audit-log entries for lockouts (`server/hardening.ts`).

## 2-month free trial (phase 48)

Gustavo's pitch: free for 2 months, then paid per-endpoint. A trial
is a signed license of kind `trial` — exactly 2 calendar months
(UTC, day clamped to month end), master-set endpoint count, overage
refused, $0. `POST /api/master/trials {clientName|instanceId,
deviceLimit?, suiteId?, startsAt?}` (master only) creates the client
workspace if needed and issues the trial. **One trial per client
ever** (re-trial 409, also after conversion); the only extension is
`POST /api/master/trials/:id/extend {months, reason}`, master-only,
audited, capped at +1 calendar month total. Trial status (expiry
date, days remaining, endpoint count) shows in usage/license-status,
`GET /api/master/clients/:id/trial`, and the Suites license view for
both master and client. At expiry the service stops unless
converted: enrollment/re-enrollment, agent heartbeat/telemetry,
agent-download minting, API-key ingest, client login and console
access are refused with a conversion message; workspace, endpoints
and data are preserved. `POST /api/master/trials/:id/convert`
(master only) issues the paid license in place — same workspace and
endpoints — during or after the trial; issuing a paid license
directly also converts. Trial create/expire/extend/convert are
audited. See [PHASE48.md](PHASE48.md).

## Client-bound agent distribution

`POST /api/master/clients/:instanceId/agent-download` `{ttlDays?, label?}`
returns per-OS direct download URLs (linux/macos/windows) and one-line
scripts:

```bash
curl -fsSL "https://<console>/api/master/agent-download/linux?token=eoh_bind_…" | sudo bash
```
```powershell
# Windows: download eyeofhorus-agent-install.cmd from the binding
# download link and double-click it (approve the admin prompt).
# No PowerShell needed; delete the .cmd after install (contains token).
```

The binding token is signed, tenant+license pinned, expiring, and
revocable (`POST /api/master/bindings/:jti/revoke`, super-admin). It is
embedded in the downloaded installer, doubles as the enrollment
credential for the installer/bundle routes, and the host auto-enrolls
into the right client whatever instance it claims. Treat it like a
credential until it expires. `PUBLIC_URL` sets the console base URL in
generated scripts (else the request host is used).

## Auto-isolate

`GET/PUT /api/master/auto-isolate-policy` (PUT super-admin):
`{enabled, minSeverity: critical|high}` — **on by default for critical
detections**. A qualifying detection queues the existing `isolate`
command, raises a level-14 audit alert + case, and marks the agent
`autoIsolatePending`/`autoIsolated`. Release is from the console
(Agents → release isolation). Honest limit: if the agent cannot apply
firewall rules (no nft/pf/netsh, unprivileged), the command fails, an
`Auto-Isolate Failed` alert fires, and the host is **not** marked
isolated.

## Agent health

`GET /api/master/agent-health` (scoped) and `…/:id` — per-agent score
0–100 from real reported data only: heartbeat age (40), signature
freshness (25), version compliance vs target (20), protection state
(15: tamper lock, ClamAV, hash-IOC/YARA). Unknown data scores 0 with
the reason in `components[]`; nothing is invented. Summary includes
online/isolated/stale counts and healthy/degraded/critical bands. The
Agents view shows the fleet summary strip.

## Update framework connection

The update server is a **separate system** (not in this instance). The
connection is ready on both sides:

- Console: `GET/PUT /api/agent-updates/config` (PUT super-admin) —
  `updateServerUrl`, `channel`, `targetVersion`, `rolloutPercent`,
  `rollbackVersion`, `signingPublicKeyPem`, `checkIntervalHours`
  (or env `UPDATE_SERVER_URL`, `UPDATE_CHANNEL`,
  `UPDATE_TARGET_VERSION`, `UPDATE_SIGNING_PUBLIC_KEY_PEM`).
- `POST /api/agent-updates/rollout {version, percent}` — staged rollout;
  bucketing is deterministic per agent+version.
- `POST /api/agent-updates/rollback {version}` — agents newer than that
  are directed to restore their backed-up previous build.
- `POST /api/agent-updates/push {action: check|apply|rollback, agentIds?}`
  — push now over the command channel (scoped to your clients).
- `GET /api/agent-updates/status` — per-agent version compliance.
- `POST /api/agent-updates/check-manifest` — console fetches the update
  server's manifest and Ed25519-verifies it, catching a bad signer early.
- Agents get the directive (URL + pinned public key + rollout action) on
  heartbeat/enroll, poll `GET <updateServer>/manifest?channel=…`, verify
  the **signed manifest** and artifact **SHA-256** before staging,
  syntax-check the staged build, back up the running build, swap,
  report to `POST /api/agents/:id/update-report`, and restart. Bad
  signature/hash = refused + reported, never applied. CLI:
  `eyeofhorus-agent check-update [--apply]`, `rollback-update`.
- Health-gated apply/rollback (phase 11): the swap is atomic, the
  artifact is size-capped (32 MB, streamed) and its embedded
  `AGENT_VERSION` must match the manifest (mis-published artifacts are
  refused), and the backed-up build is hash-recorded. An update reports
  `applied-pending-confirmation` — the console does **not** move the
  agent's recorded version — until a daemon on the new build enrolls
  and heartbeats, which reports `applied` (same for rollback). A
  top-of-file boot shim counts boots of an unconfirmed build; past the
  budget (`EOH_UPDATE_MAX_BOOT_ATTEMPTS`, default 3) it restores the
  previous build, preserves the failed build under
  `updates/failed-<version>/`, restarts, and reports
  `auto-rolled-back`. Per-agent `updateHistory` (last 20) is on
  `GET /api/agent-updates/status`; compliance shows
  `update-pending-confirmation` / `auto-rolled-back`. Limit: a build
  that crashes inside Node module loading itself (before the shim)
  still needs the service manager/watchdog to resurrect it.

Manifest format the separate update server must serve:

```json
{ "version": "1.1.0", "channel": "stable",
  "url": "https://updates.example/artifact/eyeofhorus-agent.mjs",
  "sha256": "<hex>", "releasedAt": "<iso>",
  "signature": "<base64 Ed25519 over canonical JSON of the 5 fields above, in that order>" }
```

Local proof server (dev only, not production):
`node scripts/update-test-server.mjs` — see its header. `BAD_SIGNATURE=1`
proves refusal.

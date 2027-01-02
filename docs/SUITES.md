# Cyverax Suites — licensing, MDM, email archiving, Tier 3 backup, penetration testing

Cyverax Horus Shield is the backbone of Cyverax's high-end protection-as-a-service.
Console: **Admin & Settings → Cyverax Suites & Services**. APIs are under
`/api/suites`, `/api/mdm`, `/api/archive`, `/api/backup`, `/api/pentest`
(operator-authenticated; MDM device endpoints and the archive journaling
webhook carry their own token/secret auth).

## Suites

| Suite | Included endpoints | Price | Extra endpoint | Includes |
|---|---|---|---|---|
| Cyverax Business | 10 | $2,500/mo | $75/mo | SIEM integration + monitoring, EDR, MDM, intense logging, email archiving, Tier 3 backup, 24/7 support |
| Cyverax Enterprise | 50 | $4,500/mo | $55/mo | Everything in Business + 24/7 remote support + annual penetration testing |

- Endpoint counting uses **real enrolled agents** (pre-registered agents that
  never connected are listed separately and not billed) **plus enrolled MDM
  devices**. Overage and the monthly total are computed live
  (`GET /api/suites/usage`).
- Feature gating is enforced once a suite is assigned: e.g. penetration
  testing returns 403 on Business; an expired term blocks suite features.
  An instance with no suite assigned is explicitly `unconfigured`
  (evaluation / not yet provisioned) rather than pretending to be licensed.
- **Billing**: local invoices from measured usage with PDF + dunning
  (`/api/billing/*`, Suites > Billing & Platform). Stripe collection is
  connection-ready: set `STRIPE_SECRET_KEY` + `STRIPE_WEBHOOK_SECRET` to
  sync invoices to Stripe and reconcile webhooks; without keys,
  `paymentProcessing: not_configured` and payment is collected externally.
  `GET /api/suites/billing-export?format=csv|json` still produces invoice
  lines. See docs/PLATFORM.md. Assigning/changing a suite is admin-only
  (`PUT /api/suites/license`).

## MDM

Real: enrollment codes with QR-style payload (`eyeofhorus://mdm/enroll?...`,
hash-only storage, expiry/use limits), device inventory from check-ins,
policies (passcode required/min length, encryption required, app
allow/block lists, OS floor), server-side compliance evaluation, and a
command queue (lock / wipe with confirmation / locate / retire / message)
delivered on device check-in with acknowledgements.

Phase 4C depth: policy fields for passcode age/length, screen-lock
timeout, camera/Bluetooth, Wi-Fi SSID allow list, VPN required, security
patch age, unknown sources / USB debugging / developer mode / screen
capture blocks, backup required, required apps — all evaluated server-side
from self-reported inventory. Compliance state machine
(compliant -> grace window -> actioned): policy `complianceActions`
(notify / lock / wipe / retire / conditional_access_block) queue real
commands after `complianceGraceHours`; auto-wipe additionally requires
`allowAutoWipe:true` or it is skipped and audited. Managed-app records
(`/api/mdm/apps`, required/available/blocked, min version, group/device
assignment) deploy install/remove/update commands whose device
acknowledgements become the install record and reconcile inventory.
Wipe/lock lifecycle: scope (full/managed_data), newer pending wipe/lock
supersedes the older, full per-command history. `GET /api/mdm/status`
carries a per-platform capability matrix and the exact missing
Apple/Google program credentials; `GET /api/mdm/compliance` summarizes
grace/actioned devices.

Honest limits: forced lock/wipe/locate on stock iOS/Android requires Apple
Business Manager + APNs MDM certificates (iOS) or Android Enterprise
(Android). Those programs are **not configured** (needs Cyverax/Gustavo
enrollment + certificates). Until then this runs the unmanaged-agent path:
a device check-in client that reports inventory and executes commands the
platform allows. `GET /api/mdm/status` states this in-product.

## Email archiving

Ingestion: `.eml`/`mbox` upload (JSON or `text/plain`, 25 MB cap),
journaling webhook (`POST /api/archive/ingest/webhook`, `x-archive-token`),
and IMAP sync (host/user/mailbox configured via API; password supplied per
sync or `ARCHIVE_IMAP_PASSWORD`, never stored). Messages are deduplicated
and integrity-checked by SHA-256, full-text searchable, exportable as
`.eml`/`mbox`/JSON. Retention policies stamp an immutable retention date at
ingest; deletion before that date is refused, and legal holds block
deletion/purge indefinitely.

Honest limits: raw messages are stored base64 in the app database — right
for small/medium archives; very large mailboxes should move to object
storage (storage decision for Gustavo).

## Tier 3 backup

Scheduled (in-process scheduler), AES-256-GCM encrypted logical dump of the
whole database (documents, app_state, auth_users), gzipped, with daily /
weekly / monthly retention tiers (a tier set to 0 is disabled). Targets:
local directory and/or any S3-compatible bucket, including a LightNas
endpoint via the preset (SigV4; credentials from `BACKUP_S3_ACCESS_KEY` /
`BACKUP_S3_SECRET_KEY` env only; endpoint https, or http for loopback / a
LAN host allowlisted via `OUTBOUND_ALLOW_HOSTS`). Offsite state is reported
honestly as `not_configured` / `missing_credentials` / `ready`
(`GET /api/backup/status` → `offsite`); an upload is only counted when the
object is read back from the remote target and its SHA-256 matches, and a
failed upload leaves the local backup complete with `offsite.status:
"failed"` rather than claiming offsite safety. Restore-test decrypts,
parses and verifies row counts + file hash without touching live data;
`POST /api/backup/backups/:id/restore-test {source:"remote"}` drills the
remote object itself (auto-drill after an offsite backup and scheduled
drills prefer the remote copy), so a corrupt/missing offsite object is
detected while the local file still exists. Retention and manual delete
remove the remote object first and keep the record (with the error shown)
if that fails, instead of orphaning it; `DELETE ...?force=true` deletes
local-only and reports `remoteOrphaned`. A real restore
(admin + `confirm: "RESTORE"`) replaces database contents and requires a
server restart to reload in-memory state. Mock-S3 proof:
`npm run test:phase17-backup` (SigV4-verifying in-process endpoint).

Key management: set `EYEOFHORUS_BACKUP_KEY` (base64/hex 32-byte key or
passphrase) and **escrow it outside the server** — without it, backups
cannot be restored. If unset, a local 0600 key file is generated so backups
still run, but that only protects the backup media, not the server. The
console shows which mode is active.

## Penetration testing (Enterprise)

Scope definition, mandatory authorization acknowledgment (who authorized,
statement, expiry) before any scan, annual scheduling/due tracking,
findings tracker (severity, evidence, remediation, status; automated +
manual), and Markdown/JSON report generation.

Built-in checks are **safe and non-destructive only**: DNS resolution, TCP
connect to in-scope ports, banner read, TLS certificate/protocol
inspection, HTTP security-header checks. No exploitation, brute force, or
payloads. Scans only touch targets/ports named in the authorized scope.
Deeper manual testing is recorded as findings by the tester.

## Needs-Gustavo

- Stripe account + `STRIPE_SECRET_KEY` / `STRIPE_WEBHOOK_SECRET` for live
  in-product collection (test keys first); until then invoices are local.
- Apple Business Manager + APNs MDM certificate and Android Enterprise
  enrollment for forced iOS/Android MDM control.
- Offsite S3-compatible storage + credentials, and escrow of
  `EYEOFHORUS_BACKUP_KEY` outside the server.
- Object-storage decision if email archives outgrow the app database.

# SIEM library, SOAR library, identity risk & threat feed

Phase-3 workstream C. All of this is server-side and design-neutral: no
console layout changes, no fabricated data. Library items are *definitions*;
they only act on real ingested telemetry.

## Decoder + MITRE rule packs (`server/siem/packs.ts`)

- 25 decoders (pack 1.1.0): sshd (failed/accepted/invalid), sudo, PAM,
  Windows Security, Windows process creation, nginx/apache combined, CEF,
  firewall deny, DNS query, AWS CloudTrail JSON, Entra/M365 sign-in JSON,
  GCP audit JSON, hash, Suricata EVE JSON, Palo Alto PAN-OS, FortiGate,
  Cisco ASA deny, Okta System Log JSON, Google Workspace audit JSON,
  Kubernetes audit JSON, Zeek conn JSON, Sysmon network (Event 3), Postfix.
- 76 detection rules (pack 1.1.0; phase-6 expansion adds MFA fatigue,
  golden/silver ticket, AS-REP roasting, pass-the-hash, WinRM, SSH
  tunneling, proxy/Tor, DNS C2, web shell, registry Run keys, WMI
  subscriptions, BITS, DLL side-loading, masquerading, timestomping,
  browser credential theft, keylogging, screen capture, cloud-storage
  exfiltration, cryptomining, data destruction, service stop, container
  escape, Kubernetes secrets, token theft, firewall-rule add, netsh
  portproxy, trust-store cert add, RDP brute force, SMB admin shares), each with a real condition and MITRE tactic/technique;
  several use threshold correlation (e.g. SSH brute force = 5 failures/5m
  per source IP, password spray volume, firewall deny burst).
- `GET /api/siem/library` — catalog + installed counts.
- `POST /api/siem/library/install` (admin) — idempotent per instance
  (`libraryId`); library decoders are prepended (first match wins).
- `POST /api/siem/library/test` — dry-run samples through
  normalize → library decoders → library rules with threshold counts across
  the sample set. Nothing is ingested or persisted.
- `npx tsx scripts/siem-pipeline-test.ts` — 31 assertions over the real
  engine, including ReDoS-safety of every library pattern.

Limits: a starter pack, not a full Sigma/Wazuh ruleset. Rules match message
text/decoded fields; sources that send structured JSON should map fields via
decoders or the ingest API.

## SOAR playbook library (`server/soarLibrary.ts`)

- 10 templates: ransomware containment, IOC block+case, brute-force
  response, identity-compromise triage, malware scan+case, critical-alert
  case+notify, manual isolate/release (approval-gated), kill process
  (approval-gated), acknowledge+case.
- `GET /api/soar/library`, `POST /api/soar/library/install` (admin,
  idempotent).
- Executor actions (all real): `create_alert`, `create_case`,
  `acknowledge_alert`, `webhook`, `notify` (configured alerting channels;
  honest error when none configured), `block_ip` (instance blacklist,
  enforced in the ingestion pipeline), `agent_command` (queued on the agent
  command channel; offline agents report queued), `approval` (pauses in
  `pending_approval`).
- `POST /api/soar/playbooks/:id/executions/:execId/approve` (admin) resumes
  or rejects (`{approved:false}`) a gated execution.
- Auto-triggers: `trigger {type:'alert', minLevel, ruleContains, technique}`
  fire on matching new alerts; SOAR-created alerts never re-trigger.
- `{{alert.rule}}` etc. placeholders substitute from the real alert record.

Limits: account disable in IdPs is intentionally not automated (no
directory write credentials assumed); `block_ip` is a platform blacklist,
not a network-firewall push.

## Identity detections + risk scoring (`server/additions.ts`, `server/identityPoll.ts`)

Detections: impossible travel (geo + country), brute force, password spray
(≥5 users/10m per source), success-after-brute-force, MFA fatigue
(≥3 denials/10m), MFA not used/disabled, dormant account, new country, new
device, off-hours (00–04 UTC), privilege escalation, account created/lockout,
OAuth consent grant, mailbox forwarding, service-principal credential,
token replay, suspicious/high-risk sign-in, Kerberoasting (4769 RC4),
DCSync (4662 replication), password reset.

Risk: per-user score 0–100, points per detection (see
`IDENTITY_RISK_POINTS`), 7-day half-life decay, every factor recorded.
≥75 raises *Identity Risk Critical* alert + case (max once/24h/user).
`GET /api/additions/identity/users` returns users sorted by risk;
`GET /api/additions/identity/status` includes top risky users + risk model.

Connectors (`POST /api/additions/identity/connectors`, type
`ad|m365|google|generic`, mode `webhook|syslog|poll`):

- Webhook: per-connector secret (`x-webhook-secret`), shown once.
- Poll (credential-gated; `POST .../connectors/:id/poll`, admin):
  - **M365**: `tenantId/clientId/clientSecret` → Microsoft Graph
    `auditLogs/signIns` (app permission `AuditLog.Read.All`).
  - **Google**: `serviceAccountEmail/privateKey/adminEmail` → Admin SDK
    Reports login activity (domain-wide delegation,
    `admin.reports.audit.readonly`).
  - **AD**: `url` (`ldaps://…`), `bindDn/bindPassword/baseDn` → LDAPS simple
    bind + subtree search (minimal BER client, read-only). Emits change
    events (accounts created / lockouts since last poll) plus a summary
    (privileged accounts, password-never-expires, disabled, locked).
    Plain `ldap://` is refused unless `allowPlainLdap:true`.
- Without credentials a poll connector reports `needs-credentials` and
  makes **no** network call; poll errors surface the provider error.
  Secrets are masked in API responses.

Limits: AD polling is verified against a mock LDAPS server, not a real
domain controller; first AD poll is a baseline (no historical events);
off-hours uses UTC.

## Persistent threat feed + IOC matching (`server/threatFeed.ts`)

- IOCs persist in the DB (`threat_feed_v1`): ip/domain/url/sha256/md5/cidr/cve,
  first/last seen, expiry (default 30d TTL for feed IOCs; manual IOCs
  no-expiry unless `ttlDays` given), hit counts, match log. Survives restart.
- Public keyless feeds: abuse.ch Feodo Tracker, SANS ISC/DShield,
  Emerging Threats compromised-ips, blocklist.de, OpenPhish (phishing
  URLs), Spamhaus DROP (CIDR netblocks), ipsum level 3, Tor bulk exit
  list (MEDIUM, anonymity context), CISA KEV (known-exploited CVEs).
  All verified live 2026-12-18; see docs/SCALE_AND_OPERATIONS.md.
- Credential-gated (abuse.ch Auth-Key via `ABUSE_CH_AUTH_KEY` env or
  `POST /api/threat-feed/config`, admin): URLhaus, ThreatFox,
  MalwareBazaar. Without a key they report `not-configured` and fetch
  nothing. (abuse.ch gated URLhaus downloads in 2025/26 — HTTP 410 without
  a key, verified live.)
- `GET /api/threat-feed/status|iocs|matches`,
  `POST /api/threat-feed/refresh` (admin), `POST /api/threat-feed/iocs`
  (manual add / bulk JSON / CSV-text import), `DELETE /api/threat-feed/iocs/:id`
  (admin), `POST /api/threat-feed/match-test` (dry run),
  `POST /api/threat-feed/retro-hunt` (current IOCs vs historical events,
  idempotent alerts), `GET /api/threat-feed/export/stix` (STIX 2.1
  bundle from real IOCs). Confidence decays with IOC age
  (`decayHalfLifeDays`, `minConfidence` in feed config).
- Matching runs in the ingestion pipeline: source/destination IP, domain
  (incl. subdomains), URL, and file hash from structured fields and message
  text. A hit raises the event to level ≥12 (14 for CRITICAL IOCs), tags
  `event.threatIntel`, records the match, and creates a
  *Threat Intel IOC Match* alert (which SOAR auto-triggers can act on).
- Existing map endpoints (`/api/threats/realtime-attacks|stats|pulse|refresh`)
  now read the persistent store instead of the old in-memory cache.

Limits: matching is only as good as the feeds + telemetry fields present;
GeoIP enrichment is best-effort (ip-api.com) for map display; no live
perimeter enforcement is claimed — blocking happens via SOAR
`block_ip`/agent actions and the export-only firewall blocklists below.

## Perimeter blocklist export + GeoIP (phase 6, `server/siem/scaleDepth.ts`)

- `GET /api/perimeter/blocklist` — summary (formats, IOC/blacklist/
  whitelist counts, honest export-only note).
- `GET /api/perimeter/blocklist/export?format=pfsense|opnsense|iptables|
  nftables|plain|json&source=iocs|blacklist|both&minConfidence=&
  includeNonPublic=` — downloadable blocklist rendered from real IOCs
  (expired excluded) and/or the instance IP blacklist. pfSense/OPNsense
  formats are URL-table alias files (one IP/CIDR per line); iptables is
  an ipset restore script; nftables is an interval set + drop chains.
  Whitelisted and (by default) private/reserved/documentation addresses
  are excluded; non-IP indicators are counted in `X-Blocklist-Skipped`,
  never silently dropped. Viewer role cannot export. **Export-only:**
  Cyverax Horus Shield has no live firewall control channel — the firewall's own
  alias scheduler or the operator applies the file.
- Signed auto-pollable feed (phase 7A, `server/blocklistFeed.ts`,
  `docs/BLOCKLIST_FEED.md`): `GET /api/perimeter/blocklist/feed[/:format]`
  with a per-instance admin-issued feed token (hash-stored, shown once,
  fixed source/min-confidence scope; header or `?token=` auth for
  URL-table pollers), strong ETag + `If-None-Match`/`If-Modified-Since`
  304s, Ed25519 signature + content-SHA-256 headers (verify with
  `scripts/verify-blocklist-feed.mjs` against the pinned public key from
  `GET /api/perimeter/blocklist/signing-key`), per-token/IP/auth-failure
  rate limits, and audit entries for token lifecycle and every fetch.
  Whitelist/non-public exclusion is by range overlap and cannot be
  disabled by the token holder.
- `GET|POST /api/geoip/lookup` — keyless ip-api.com lookup for public IPs
  (only the queried IPs are sent); private/reserved/documentation ranges
  are classified locally (exact RFC ranges) and never sent out. Every
  result carries `source` + `accuracy` (`city` / coarse
  `country-centroid` from the bundled centroid table when only a country
  is known / `none` — no location is invented).
- `POST /api/threat-feed/geo/enrich` — operator-triggered enrichment of
  IP IOCs lacking coordinates; results persist on the IOC with
  source/accuracy and surface on the threat map (`geoSource`,
  `geoAccuracy`).

## Log-source health, cold archival, saved-search sharing (phase 6)

- Expected log sources: `GET|POST /api/data-health/sources`,
  `PUT|DELETE /api/data-health/sources/:id`,
  `POST /api/data-health/sources/check`. Register ingestion source keys
  (e.g. `syslog-udp`, `rest`, `wazuh`) with an expected interval;
  evaluation against real ingestion counters yields HEALTHY (≤1×
  interval), DELAYED (≤3×), DEAD (>3× silent, or never seen past 3×),
  NEVER_SEEN, DISABLED. DEAD raises a *Log Source Dead* alert (T1562)
  at most once per `logSourceAlertCooldownHours` (default 6); the
  background job checks on the detection interval. `GET /api/data-health`
  carries `expectedSources` + `deadSources`.
- Cold-storage archival: `GET /api/data-health/cold-archive`,
  `POST /api/data-health/cold-archive/run` (admin;
  `{olderThanDays, prune}`), config via `PUT /api/config`
  `{coldArchive:{enabled,endpoint,bucket,region,prefix}}` (https, http
  loopback only) with env-only credentials
  (`COLD_ARCHIVE_S3_ACCESS_KEY/SECRET_KEY`, falling back to
  `BACKUP_S3_*`). Uploads one gzip NDJSON object (SigV4, no SDK), then
  reads it back and compares SHA-256; pruning happens only when
  `prune:true` **and** verification passed. When cold archival is
  enabled, the retention job uploads pruned events first and aborts the
  prune on any failure. Unconfigured = honest 501, nothing uploaded.
  Mock-S3-verified in `scripts/siem-scale-e2e.mjs`; a live bucket is an
  operator configuration step.
- Saved searches: `visibility` private (owner only) / shared (owner +
  `sharedWith` emails) / instance (whole instance; legacy records keep
  this). Owner is the authenticated account. `PUT|DELETE
  /api/horus-search/saved-queries/:id` and `POST .../:id/share` are
  owner-or-admin; `POST .../:id/run` executes for anyone with access
  and counts runs.

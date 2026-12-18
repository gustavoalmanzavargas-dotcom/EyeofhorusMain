# SIEM library, SOAR library, identity risk & threat feed

Phase-3 workstream C. All of this is server-side and design-neutral: no
console layout changes, no fabricated data. Library items are *definitions*;
they only act on real ingested telemetry.

## Decoder + MITRE rule packs (`server/siem/packs.ts`)

- 15 decoders: sshd (failed/accepted/invalid), sudo, PAM, Windows Security,
  Windows process creation, nginx/apache combined, CEF, firewall deny, DNS
  query, AWS CloudTrail JSON, Entra/M365 sign-in JSON, GCP audit JSON, hash.
- 46 detection rules, each with a real condition and MITRE tactic/technique;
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
GeoIP enrichment is best-effort (ip-api.com) for map display; no perimeter
enforcement is claimed — blocking happens via SOAR `block_ip`/agent actions.

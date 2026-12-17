# EYE OF HORUS — FEATURE MATRIX

Honest capability status as of the 2026-12-17 completeness audit and
client-finish pass. Status means:

- **WORKING** — real end to end today.
- **PARTIAL** — real records/UI, but the underlying engine or
  enforcement is incomplete; the console says so where it matters.
- **IN PROGRESS** — being built in the current build-out (agent
  daemon/command channel, AV scanner, endpoint response).
  Not usable yet; actions return an honest not-implemented result.
- **PLANNED** — not started.

Nothing below claims production readiness for the SOC+XDR+SIEM+
advanced-protection product definition until the IN PROGRESS rows
land and are verified.

| Module | Capability | Status |
|---|---|---|
| Console & auth | Local operator accounts (argon2 + JWT), registration gating, dark/light/auto theme, EN/ES core navigation | **WORKING** |
| Databases | PostgreSQL primary; MySQL/MariaDB and SQLite live-tested; SQL Server compile-verified only | **WORKING** (MSSQL: verify on your instance) |
| Installers | Linux one-click (bundled PostgreSQL), live-tested; Windows one-click built/inspected, needs a real-Windows test; unsigned | **PARTIAL** |
| Offline styling | Tailwind bundled at build time; console fully styled with no CDN/network | **WORKING** |
| Branding | Server-persisted org name/subtitle/logo/accent applied to login + sidebar | **WORKING** |
| HORUS COMMAND | Dashboard counts/charts from stored alerts; threat-feed map (abuse.ch/SANS IOCs, observed only — no perimeter enforcement) | **PARTIAL** |
| HORUS SOC | Cases CRUD; alert list/inspect/acknowledge/notes/delete; notifications with server read state; SLA/auto-case | **WORKING** (SLA/auto-case per SOC loop) |
| HORUS HUNT / Search | HQL parser + Discover over the HSC dataset; saved queries | **PARTIAL** (dataset population + GROUP BY/correlation **IN PROGRESS**) |
| SIEM ingestion | REST + syslog ingestion, normalization/decoders, CDB lists, suppression/exception enforcement, rule engine + scheduled detection evaluation, correlation | **WORKING** (server-side; endpoint collection depends on agent daemon below) |
| Detection content | Rules/decoders/CDB/suppression/exceptions, enforced by the ingestion pipeline; DevTools tests the real decoder + rule matching | **WORKING** |
| HORUS AUTOMATE (SOAR) | Playbook execution (server-side actions; endpoint actions still need the agent command channel) | **PARTIAL** |
| HORUS ORACLE | Gemini assistant when `GEMINI_API_KEY` is set; honest not-configured reply otherwise | **PARTIAL** |
| HORUS EXPOSURE | Vulnerability records; "Mark Patched" updates the record only (no endpoint patching) | **PARTIAL** |
| HORUS ASSETS | Agent inventory records (reported at enroll + manual records) | **PARTIAL** |
| Agents | Pre-register + one-command enroll (hostname/OS/IP reported once); heartbeat endpoint exists | Enroll **PARTIAL**; persistent daemon, heartbeat/offline, command channel, tamper lock, per-OS desktop agents **IN PROGRESS** |
| AV scanner | ClamAV/freshclam signatures, YARA/hash IOCs, on-demand/scheduled scans, quarantine, EICAR proof | **IN PROGRESS** (no scanner yet; scan returns not-implemented; signature freshness UI shows not-configured) |
| XDR response | Block IP adds to server blacklist (record only); isolate/kill/quarantine/DNS-flush | Block-IP record **PARTIAL**; endpoint actions **IN PROGRESS** |
| Footholds & canaries | Lists returned by server; quarantine action | **IN PROGRESS** |
| Web & DNS shield | DNS log list; domain block; local hash lookup (unknown ≠ clean) | **PARTIAL** / block **IN PROGRESS** |
| SCA CIS | Policy/check lists; Wazuh XML rules export (authenticated) | Export **WORKING**; scanning **IN PROGRESS** |
| MITRE ATT&CK | Stored alerts grouped by caller-supplied tactic/technique | **PARTIAL** |
| Compliance | Built-in automation: framework catalog, host scan, gap list, one-click remediation, attestation, doc-pack generation; NOT ASSESSED until a scan runs | **WORKING** (host checks; agent-collected evidence pending daemon) |
| Alerting | Webhook/email/Slack/Teams/PagerDuty/Jira senders wired into the pipeline (secrets masked) | **WORKING** when configured |
| Identity & access | Real login accounts (create/disable/delete removes login), role enforcement (viewer read-only, admin gates), API-key ingest scoping | **WORKING** |
| Integrations | LDAPS/SAML/Jira/chat/syslog/cloud config storage; connection tests | Config **PARTIAL**; execution **IN PROGRESS** |
| Multi-instance | Instance records + per-account instance access control | **PARTIAL** (full MSSP tenancy **PLANNED**) |
| Suites / MDM / Archive / Backup / Pentest | Cyverax suites + licensing, MDM, email archiving, Tier-3 backup, penetration testing modules | **PARTIAL** (landed 2026-12-17; verify per module) |
| HORUS AWARE | Security awareness training & phishing simulations | **PLANNED** |

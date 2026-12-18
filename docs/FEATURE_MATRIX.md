# EYE OF HORUS — FEATURE MATRIX

Honest capability status as of the 2026-12-17 completeness audit and
client-finish pass. Status means:

- **WORKING** — real end to end today.
- **PARTIAL** — real records/UI, but the underlying engine or
  enforcement is incomplete; the console says so where it matters.
- **IN PROGRESS** — being built in the current build-out.
  Not usable yet; actions return an honest not-implemented result.
- **PLANNED** — not started.

Rows are labeled WORKING only where verified end to end (Linux);
Windows/macOS rows stay PARTIAL until tested on real machines.

| Module | Capability | Status |
|---|---|---|
| Console & auth | Local operator accounts (argon2 + JWT), registration gating, dark/light/auto theme, EN/ES core navigation | **WORKING** |
| Databases | PostgreSQL primary; MySQL/MariaDB, SQLite and SQL Server 2022 live-tested (2026-12-17: migrations/admin/login/enroll/ingest/restart) | **WORKING** |
| Installers | Linux one-click (bundled PostgreSQL + Node), live-tested; Windows one-click built/inspected, needs a real-Windows test; macOS one-click arm64 tarball (bundled PostgreSQL + Node, launchd) built/inspected on Linux; Intel x64 bundle + .pkg build on a Mac (argon2 has no darwin-x64 prebuild), needs a real-Mac test; Windows/macOS unsigned/un-notarized | **PARTIAL** |
| Offline styling | Tailwind bundled at build time; console fully styled with no CDN/network | **WORKING** |
| Branding | Server-persisted org name/subtitle/logo/accent applied to login + sidebar | **WORKING** |
| HORUS COMMAND | Dashboard counts/charts from stored alerts; threat-feed map (abuse.ch/SANS IOCs, observed only — no perimeter enforcement) | **PARTIAL** |
| HORUS SOC | Cases CRUD; alert list/inspect/acknowledge/notes/delete; notifications with server read state; SLA/auto-case | **WORKING** (SLA/auto-case per SOC loop) |
| HORUS HUNT / Search | HQL parser (AND/OR/time/GROUP BY/STATS/CORRELATE) + Discover over the HSC dataset populated by ingestion; saved queries | **WORKING** |
| SIEM ingestion | REST + syslog ingestion, normalization/decoders, CDB lists, suppression/exception enforcement, rule engine + scheduled detection evaluation, correlation | **WORKING** (server-side; endpoint collection depends on agent daemon below) |
| Detection content | Rules/decoders/CDB/suppression/exceptions, enforced by the ingestion pipeline; DevTools tests the real decoder + rule matching | **WORKING** |
| Content-pack marketplace | Versioned catalog shipped in repo (`content-packs/`, SHA-256 integrity verified against catalog index before install/update); install applies detection rules (live in ingestion), SOAR playbooks, dashboard saved queries and compliance checklists; uninstall removes exactly what install added; update re-applies when catalog version is newer | **WORKING** (self-hosted catalog; no external marketplace/payment) |
| HORUS AUTOMATE (SOAR) | Playbook execution (server-side actions; endpoint actions still need the agent command channel) | **PARTIAL** |
| HORUS ORACLE | Gemini assistant when `GEMINI_API_KEY` is set; honest not-configured reply otherwise | **PARTIAL** |
| HORUS EXPOSURE | Vulnerability records; "Mark Patched" updates the record only (no endpoint patching) | **PARTIAL** |
| HORUS ASSETS | Agent inventory records (reported at enroll + manual records) | **PARTIAL** |
| Agents | Pre-register + one-command deploy (download or script, instance/license-bound); persistent daemon, heartbeat/offline tracking, inventory/telemetry, command channel, tamper-locked uninstall (console-only / unlock token) | **WORKING** on Linux (live-tested); Windows agent installer built/inspected, needs real-Windows test; macOS agent tarball arm64/x64 built/inspected (.pkg on a Mac, notarization pending); agent packages bundle their own pinned Node runtime — no Node required on endpoint |
| AV scanner | ClamAV/freshclam signatures, YARA/hash IOCs, on-demand/scheduled scans, quarantine vault, EICAR proof, signature freshness in console | **WORKING** where ClamAV/YARA are installed on the endpoint (honest not-configured otherwise); abuse.ch hash-IOC feed needs an Auth-Key for full coverage |
| XDR response | Block IP (server blacklist record); isolate/release, kill process, quarantine, DNS-flush via agent command channel; auto-isolate policy | **WORKING** via Linux agent (isolate needs a firewall-permitted host to prove end to end); Windows/macOS pending real-machine tests |
| Footholds & canaries | Ransomware canaries via agent (deploy/check/trigger, snapshot rollback); persistent-foothold list | Canaries **WORKING** (detect, not prevent); foothold quarantine **IN PROGRESS** (honest 501) |
| Web & DNS shield | Agent-enforced domain blocking (managed hosts-file sinkhole, exact host + www, rollback on unblock, blocklist sync for offline agents), DNS logs from agent verification + dnsmasq log parsing where present; local hash lookup (unknown ≠ clean) | **WORKING** on Linux agent with stated limits: hosts-file enforcement covers system-resolver lookups only — DNS-over-HTTPS, direct-IP traffic and other subdomains bypass it; needs root/Administrator on the endpoint (honest failure otherwise); Windows/macOS paths implemented, pending real-machine tests |
| SCA CIS | Agent-side CIS-style checks on the endpoint host (SSH, password policy, firewall, updates, auditd/logging, sysctls, file permissions, accounts, legacy services; Windows/macOS subsets), evidence-based PASSED/FAILED/NOT ASSESSED per check, on-demand via command channel + agent-scheduled (console-configurable interval), persisted policies + scan history; Wazuh XML rules export (authenticated) | **WORKING** on Linux agent (live-verified); score excludes NOT ASSESSED; Windows/macOS check subsets implemented, pending real-machine tests |
| MITRE ATT&CK | Stored alerts grouped by caller-supplied tactic/technique | **PARTIAL** |
| Compliance | Built-in automation: framework catalog, host scan, gap list, one-click remediation, attestation, doc-pack generation; NOT ASSESSED until a scan runs | **WORKING** (host checks; agent-collected evidence pending daemon) |
| Alerting | Webhook/email/Slack/Teams/PagerDuty/Jira senders wired into the pipeline (secrets masked) | **WORKING** when configured |
| Identity & access | Real login accounts (create/disable/delete removes login), role enforcement (viewer read-only, admin gates), API-key ingest scoping | **WORKING** |
| Integrations | Cyverax Nova: Horus Support tickets (sync/webhook/queue), Nexus RMM connector, LightNas backup preset, NovaCloud manifest; LDAPS/SAML/Jira/chat config storage | **PARTIAL** — connection-ready, honest not-configured until URLs/keys provided; SSO login **IN PROGRESS** |
| Cyverax Nova integrations | Horus Support tickets (queue/retry/webhook), Nexus RMM REST connector, LightNas Tier-3 S3 preset + inventory hook, NovaCloud provisioning surface + deploy manifest (`docs/INTEGRATIONS.md`) | **PARTIAL** — connection-ready, mock-verified; live when Gustavo provides URLs/keys/API specs |
| Multi-instance / master licensing | Per-instance scoping, signed license tokens, per-client device limits enforced at enrollment (refuse or suite overage), client-bound agent download/scripts, agent health, update-framework channel (signed manifests, staged rollout/rollback) | **WORKING** server-side; separate update server + client tenancy polish **PARTIAL** |
| Suites / MDM / Archive / Backup / Pentest | Cyverax suites + per-instance licensing/overage; MDM enrollment/policy/commands plus device groups with inherited policy, attestation records (self-reported platform claims kept separate from a verified key-possession challenge), command expiry/retry/cancel, inventory history, conditional-access decision flag, bulk actions, MDM audit trail; email archiving (ingest incl. Message-ID dedupe, attachment inventory, subject/body/attachment search, scheduled retention job, legal holds blocking deletion and export, export manifests, per-instance journaling webhook tokens with HMAC/idempotency replay protection, scheduled integrity job); Tier-3 encrypted backup + restore test; external+internal penetration-testing module | **WORKING** server-side; native iOS/Android MDM and Apple App Attest / Play Integrity verification need Apple/Google programs; conditional access is a decision flag an IdP must consume; payment collection needs payment-provider keys |
| HORUS AWARE | Phishing simulation campaigns + training completions (no credential harvesting) | **WORKING** (needs SMTP to send) |
| Neural engine / AI triage | Self-hosted ML malware classification, isolation-forest anomaly, severity 1–10 (1–6 AI-handled, 7+ escalate); train/validation/test split with validation-tuned threshold; honest test + real-data-only metrics incl. FPR in model cards and console panel; real-data harvesting (analyst/case dispositions, agent detections/quarantine, known-good scans, IOC detections); synthetic bootstrap separated, auto phase-out/removable; model versioning + rollback; drift monitoring | **WORKING** (bootstrap seed until real labels accumulate — stated in model cards; EICAR is an evaluation probe, not training data) |
| Identity / dark-web / shadow-IT | AD/M365/generic identity detections, breach monitoring, shadow-IT + SaaS discovery | **PARTIAL** (needs connector credentials / breach-API key; honest not-configured otherwise) |
| Vuln + patch | Package inventory vs OSV, agent patch_package, Patched only when agent-verified | **WORKING** on Linux (OSV backport false positives possible) |
| Client reporting / insurance | Monthly client report (HTML/MD, schedule/SMTP), cyber-insurance readiness over assessed evidence only | **WORKING** |

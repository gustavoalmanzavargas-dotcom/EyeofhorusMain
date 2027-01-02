<p align="center"><img src="docs/assets/eyeofhorus-logo.svg" alt="Cyverax Horus Shield" width="180" /></p>

<h1 align="center">Cyverax Horus Shield</h1>
<p align="center"><strong>SOC · XDR · SIEM</strong> — Cyverax security operations console</p>


Proprietary software — active development. Cyverax Horus Shield is not open source. Development/evaluation access does not grant production-use rights. A valid Cyverax Horus Shield license is required for authorized production, commercial, or continued licensed use. See LICENSE and TERMS.md (Terms & Conditions, also shown in the console and accepted at first-run setup).

Cyverax Horus Shield is a self-hosted cloud-console application. A fresh installation starts with an empty inventory backed by **PostgreSQL** (Microsoft SQL Server, MySQL/MariaDB, and SQLite are also supported); it does not load demonstration infrastructure. There is no Firebase or other cloud dependency — authentication and all data live in your own database.

## Licensing

Cyverax Horus Shield is privately developed proprietary software. Source availability in this repository does **not** grant permission to copy, redistribute, modify, sublicense, resell, host for third parties, or deploy the software outside expressly authorized development/evaluation use.

The current builds are for authorized development and testing. Production, commercial, enterprise, hosted-service, redistribution, and other operational use require a valid license or separate written authorization from the software owner.

## 🛡️ Core Capabilities

> **Honest status (2026-12-17):** Cyverax Horus Shield is under active build-out
> toward a SOC + XDR + SIEM + advanced-protection platform. The
> console, auth, databases, installers, branding, cases, SIEM
> ingestion/correlation, alerting senders, RBAC enforcement,
> compliance automation, Cyverax suites/licensing, MDM, email
> archiving, Tier 3 backup, penetration-testing module, and the
> endpoint agent daemon/command channel with AV scanning and tamper
> lock, master licensing/client-bound distribution, neural severity
> triage, and the advanced-protection additions work today on Linux
> (live-tested). Cyverax Nova integrations are connection-ready and
> report not-configured until their endpoints/keys are provided. Windows/macOS agent and
> installer builds are produced and inspected but still need test
> runs on real Windows/macOS machines, and installers/agents are
> unsigned until signing/notarization certificates are in place.
> Anything not yet real returns an honest not-implemented /
> not-configured result. See
> [`docs/FEATURE_MATRIX.md`](docs/FEATURE_MATRIX.md) and
> [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) (Cyverax Nova integrations:
> Horus Support tickets, Nexus RMM, LightNas backup, NovaCloud deployment)
> for the
> per-feature truth table — nothing there is labeled production
> unless it is verified working.

- **Self-hosted console**: Local operator accounts (argon2 + JWT), PostgreSQL-first storage (PostgreSQL/MySQL/SQLite/SQL Server live-tested), one-click Linux/Windows/macOS installers with bundled PostgreSQL, fully styled offline (Tailwind bundled, no CDN), dark/light/auto themes, username-or-email sign-in, installable PWA (logo favicon/maskable icons, offline shell, never caches `/api`), mobile-responsive console (off-canvas nav on phones), EN/ES console (navigation, titles, table headers, and static body copy of every view; `npm run i18n-check` guards coverage), keyboard/screen-reader accessibility basics (skip link, labelled controls, dialog semantics, focus-visible, reduced motion). Operations runbooks: [`docs/runbooks/`](docs/runbooks/README.md) (OVH/NovaCloud deployment, client onboarding, suite delivery, severity escalation).
- **Threat-feed map & dashboard**: Dashboard counts from stored alerts; global map of **real IOCs only** from verified keyless feeds (abuse.ch Feodo, SANS DShield, Emerging Threats, blocklist.de, OpenPhish, Spamhaus DROP, ipsum, Tor exit list, CISA KEV + FIRST EPSS context; URLhaus/ThreatFox/MalwareBazaar with an abuse.ch Auth-Key). No simulated attacks, no invented coordinates/countries — country-only IOCs are listed, never plotted; source + timestamp + freshness are labelled on the map, with honest empty/stale states. See [docs/THREAT-MAP.md](docs/THREAT-MAP.md).
- **Signed firewall blocklist feed**: Per-instance, admin-issued feed tokens let a pfSense/OPNsense URL-table alias or a Linux cron job auto-poll the current IOC + instance-blacklist entries (pfSense/OPNsense/iptables/nftables/plain/JSON) with ETag conditional GET and an Ed25519 signature header verifiable offline (`scripts/verify-blocklist-feed.mjs`); whitelist and non-public ranges — including CIDRs that merely overlap them — are always excluded, fetches are rate-limited and audit-logged. Still export-only: the polling firewall/host applies the file. See [`docs/BLOCKLIST_FEED.md`](docs/BLOCKLIST_FEED.md).
- **SIEM + SOC**: REST/syslog ingestion with normalization, CDB lists, suppression/exception enforcement, rule engine and scheduled detection evaluation, correlation, alert acknowledge/notes, cases, and webhook/email/Slack/Teams/PagerDuty/Jira alerting when configured.
- **Horus Search (HQL)**: Query parser and Discover explorer over the HSC dataset populated by ingestion, with saved queries.
- **Endpoint agent**: Pre-register and deploy with one command from the console (direct download or install script, bound to the instance/license); the persistent agent daemon heartbeats with offline tracking, ships inventory/telemetry, executes console commands (scan, quarantine, isolate, kill process, live query, FIM baseline/check, persistence scan + foothold quarantine, uninstall), monitors file integrity and autostart persistence (suspicious footholds alert and can be quarantined from the console), scans with ClamAV/freshclam signatures + YARA/hash IOCs, shows a tray/status presence on Windows/macOS, and is tamper-locked — local uninstall is refused, uninstall happens from the web console (or a console-issued unlock token). Linux agent packages (tarball + .deb) are live-tested; the Windows agent installer is built/inspected and needs a real-Windows test; macOS agent tarballs (arm64/x64) are built/inspected and the .pkg builds on a Mac. Agent packages are self-contained — they bundle a pinned Node.js runtime, so no Node is required on the endpoint (the Deploy Agent flow downloads + checksum-verifies the same pinned runtime when the endpoint has none).
- **Neural engine + AI triage**: Self-hosted ML (malware classification beyond signatures, behavioral anomaly detection) and severity 1–10 scoring wired into the alert pipeline — severity 1–6 is AI-triaged/suppressed (retained and searchable, every action audit-logged), 7+ escalates with full context. Bootstrap models train on a labeled synthetic seed corpus until real analyst labels accumulate; model cards say so. Gemini-backed Oracle chat/log parser remain optional (`GEMINI_API_KEY`); Oracle structured summaries (case/incident, shift handover, daily SOC briefing, entity risk) are keyless, extractive, and cite stored record IDs (`docs/ORACLE.md`).
- **Behavioral prevention (NGAV)**: Agent process-behavior monitoring with parent-child lineage (shell-by-non-shell, download-pipe-to-shell, credential-access, mass-rename/entropy heuristics), exploit-mitigation posture (ASLR/NX/RELRO, also in SCA), real-time file monitoring (inotify/fs.watch), deep string/YARA scanning, browser credential-store + script-log detection, removable-media events, process-memory anomalies, verified kill-tree, mutual watchdog, and policy-gated kill-tree/quarantine actions — monitor + dry-run by default, severity 1–6 AI-handled / 7+ escalated through the SOC pipeline. Linux agent live-verified; Windows/macOS paths implemented, untested on real machines, unsigned; userland polling + file notifications, not a kernel driver/minifilter/ESF (no AMSI provider).
- **Advanced protection additions**: Ransomware canaries with snapshot rollback, identity monitoring (impossible travel, privilege escalation, dormant/MFA-off accounts), vulnerability + agent-verified patch management with KEV/CVSS/FIRST-EPSS/SLA exposure risk prioritization (docs/EXPOSURE.md), dark-web credential monitoring (needs breach-API key), phishing simulation + training, shadow-IT discovery, monthly client reports, and cyber-insurance readiness scoring.
- **Cyverax Nova integrations (connection-ready)**: Horus Support tickets inside the console with sync/webhook status return, Nexus RMM connector, LightNas Tier 3 backup preset, and NovaCloud deployment manifest/runbook. Each reports honest not-configured until its URL/keys are provided; see `docs/INTEGRATIONS.md`.
- **Branding**: Server-persisted organization name, login subtitle, custom logo, and accent applied to the login screen and sidebar. Multi-instance access control with per-instance scoping, master licensing (signed license tokens, per-client device limits enforced at enrollment, overage per suite), client-bound agent distribution, agent health reporting, and an update-framework channel (signed manifests, staged rollout/rollback) backed by the separate update server in [`update-server/`](update-server/README.md) (standalone deployable: offline Ed25519 signing CLI, rollout rings with tenant targeting, health-gated auto-halt, signed rollback, Docker).

---

## 🚀 Technology Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS, Lucide Icons, Recharts
- **Backend & Middleware**: Node.js, Express, Vite
- **AI Intelligence**: Google GenAI SDK (`@google/genai`)
- **Database & Auth**: PostgreSQL (primary) / Microsoft SQL Server / MySQL / MariaDB / SQLite via Knex; local operator accounts with argon2-hashed passwords and server-issued JWT sessions

---

## Nova Engine core

Bounded pipelines with backpressure, compiled HQL plan caching,
coalescing scheduler, circuit breakers, health/observability in
`/api/metrics`, and learned white-noise suppression from real
analyst dispositions (severity 1–6 only; 7+ always escalates).
Deployment on a LAN, your own domain behind any reverse proxy, a
Cloudflare Tunnel, or any provider: see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and
[docs/NOVA_ENGINE.md](docs/NOVA_ENGINE.md) (with measured
before/after benchmarks).

**Phase 60 (v0.60.0):** Apple HIG Liquid Glass redesign (Gustavo
approved 2026-12-30) + locked B+C Cyverax Horus Shield logo -- complete
sidebar (Dashboard, SOC, SIEM, Incidents, Cases, Hunt, Automation,
Exposure, Assets, Endpoints/Sentinel, Clients, Intelligence,
Threat Map, Compliance, Integrations, Oracle, Reports, Billing,
Users, Settings, Help; secondary tools under More tools), glass
cards/toolbar/popovers/modals in dark, light and system themes,
aligned grids, ⌘K search, and real Cases/Assets/Threat Map/
Reports/Billing/Help windows on the existing APIs (no fake data).
The exact B+C falcon-eye shield logo (assets/eyeofhorus-logo.png.b64,
never redrawn) now drives sidebar, login, favicon, PWA, Windows
tray, macOS menu bar/.icns, Linux launcher and Sentinel icons;
docs/assets/social-preview.svg is the GitHub social-preview asset.
See [docs/PHASE60.md](docs/PHASE60.md).

**Phase 69 (v0.69.0):** Cyverax Horus Shield rename + invite-only
login -- public name is Cyverax Horus Shield everywhere (UI, login,
sidebar, title/meta, PWA, README, installer/Sentinel labels) with the
exact approved B+C logo unchanged and Horus Sentinel keeping its
name; internal ids (repo, package, asset filenames, `eoh_*` keys,
`/api` paths) stay stable. Public registration is removed: no
Register tab and `POST /api/auth/register` refuses everyone
(invite-only; first-admin setup or an administrator invite creates
accounts). Compact login card, theme auto-detect from
`prefers-color-scheme` (manual Dark/Light/System toggle kept, stored
choice wins), language auto-detect from browser/Intl locale with no
language tab on login (EN/ES today, other locales fall back to
English). See [docs/PHASE69.md](docs/PHASE69.md).

**Phase 68 (v0.68.0):** Oracle local-model catalog + automation
builder -- Oracle basic always available; operator may download a
pinned, SHA-256-verified GGUF model (Qwen3 4B/8B, Llama 3.2 3B,
Mistral 7B, Gemma 3 4B, Phi-4 Mini, SmolLM3 3B) with license shown
(Llama/Gemma need explicit acceptance) and run it on GPU when VRAM
fits, else system RAM, else basic -- honest tier status, never
faked. Bundled llama.cpp sidecar (localhost only). n8n-like
automation builder in Automation: AI drafts from a plain-language
ask, human dry-runs/publishes/enables, approval inbox (severity 7+
always Gustavo/admin), Oracle agent tasks. Mobile approvals/status
first. See [docs/PHASE67.md](docs/PHASE67.md).

**Phase 66 (v0.66.0):** Horus Search CSV export -- Discover only
had a JSON dump of the loaded page. The filtered SIEM events now
export as server-side CSV through the same shared filter and
instance scope as the list (bounded, formula-injection safe), the
events list gained offset pagination with an honest total count,
and an Export CSV button sits beside Export JSON. B+C logo,
complete sidebar, Dashboard title, compact login and 2FA QR
unchanged. See [docs/PHASE66.md](docs/PHASE66.md).

**Phase 65 (v0.65.0):** AI-parsed record ingest fixed -- the
Data Health & Schema "Ingest parsed record" button POSTed to a
GET-only route and always failed with 404, storing nothing. It
now runs the full ingest pipeline in the operator's instance
scope with honest duplicate/filtered/suppressed answers, and
the nested HSC fields the parser emits (severity, dataset,
host, user domain, process, source port, MITRE threat) are
preserved instead of silently dropped to level 0. B+C logo,
complete sidebar, Dashboard title, compact login and 2FA QR
unchanged. See [docs/PHASE65.md](docs/PHASE65.md).

**Phase 64 (v0.64.0):** Deploy New Security Agent modal fixed --
typing no longer closes it (the shared modal re-ran its focus
effect on every keystroke and focused the close button, so
Space/Enter closed it; backdrop close now needs press+release on
the backdrop, the first field is focused on open, and a refused
registration shows its reason inline). Dashboard Global Threat
Map card fixed -- it inherited the full map's persisted
closed/collapsed state, so its canvas never drew and the card was
blank; it now always renders, merges a geoOnly IOC page when the
first page has no coordinates, refreshes silently, and keeps the
honest empty state as a small banner over the visible map. Full
Threat Map rebuilt in the approved Apple HIG Liquid Glass design
(dark/light, glass cards, segmented severity filter, clear title,
every control kept); B+C logo and complete sidebar unchanged.
Real IOCs only, nothing simulated. See
[docs/PHASE64.md](docs/PHASE64.md).

**Phase 63 (v0.63.0):** MFA enrollment QR fixed for real screens --
the QR code is rendered first as a large inline SVG image (no canvas
or data-URL step that can silently leave only secret text), the
manual key and setup URL are hidden behind "Can't scan?" as backup
only, and starting enrollment again (or "Generate a new QR code")
rotates the secret so a previously shown QR/key stops working.
Dashboard title is "Dashboard"; SOC is its own separate page.
Login card is compact (360px max, viewport margins, smaller logo).
Cache-bust: the app shell is served no-cache, hashed bundles are
immutable, and the service worker checks for updates on load and
reloads once when a new version takes control, so an upgraded
console never keeps showing the previous version. Every-button
inventory (no dead handlers) and SIEM ingest/search verified at
runtime. See [docs/PHASE63.md](docs/PHASE63.md).

**Phase 62 (v0.62.0):** every page clear -- sidebar-matching title,
one-line purpose, KPI row and compact empty guidance in the approved
Apple Liquid Glass design (dark/light/system, complete sidebar, B+C
logo, compact login). Dashboard title is "Dashboard". SOC queues:
severity 7+ needs Gustavo, severity 1-6 handled by AI, cases below.
2FA enrollment shows a locally generated QR code first, numbered
steps, manual key and 10 single-use recovery codes (shown once).
Verify-email loop fixed: first admin verified at creation, existing
owner healed, no nag when SMTP is not configured. Integrations >
Email (SMTP): smart discovery (known provider / MX suggestion),
SMTP form, branded B+C templates (verify/reset/alert/test) with
preview and real test send. SIEM honest-live (CONNECTING / LIVE /
STALE / UNREACHABLE, failures never swallowed). Nova Horizon added
as the 9th suite connector. Duplicate Settings removed.
See [docs/PHASE62.md](docs/PHASE62.md).

**Phase 61 (v0.61.0):** dashboard rebuilt to the approved light SOC
mock -- "SOC Overview" header with Live pill, Refresh and Create
Incident, one compact KPI row (Total Alerts, Critical Alerts, Auth
Failures, Endpoints Online, all real stored telemetry), aligned
Events Ingested / Alerts by Severity / compact Global Threat Map
cards, Recent Incidents + Top Attack Vectors + Endpoints by Volume.
The old HORUS COMMAND header, full-width threat map on top and giant
"No data yet" panels are gone; empty states are one compact line.
Slim one-line 2FA banner; first run follows the system theme.
See [docs/PHASE61.md](docs/PHASE61.md).

**Phase 59 (v0.59.0):** SIEM ingest integrity + Sentinel depth --
ingest idempotency (an explicit producer `sourceEventId` redelivery
returns the original event with no duplicate alert/case and no
double-count toward correlation thresholds; identical telemetry
without an id still counts), atomic ingest validation (malformed
or oversized items reject the whole request with nothing ingested,
counted as parser errors in data-health), stable search/alert
pagination with tenant-scoped totals (same-timestamp batches page
with no dup/skip), signature degraded/oldest-source surfacing in
the Agents view, Sentinel scan cancel (cooperative, partial scan
reported cancelled and never overwrites the last completed scan),
and Sentinel quarantine restore/delete audited to the console.
See [docs/PHASE59.md](docs/PHASE59.md).

**Phase 58 (v0.58.0):** SIEM runtime chain verified end to end
(syslog UDP + JSON ingest -> threshold correlation -> alert ->
auto-case -> assign/escalate/close, tenant isolation), closed
alert/case triage vocabulary (invalid status/priority refused with
no mutation, case mass-assignment closed, honest case-delete 404,
unique case IDs under batch criticals), signature degraded honesty
(console sanitizes and recomputes agent-reported per-source
freshness; partial/failed updates keep last-good databases and
report degraded, never fresh; missing-db/missing-rules states),
and Horus Sentinel depth (off controls are never "Protected",
scan a chosen file/folder single-flight, quarantine
list/restore/delete from Sentinel with restore overwrite refusal;
removal still only from the web console/SOC, no System Optimizer).
See [docs/PHASE58.md](docs/PHASE58.md).

**Phase 57 (v0.57.0):** Horus Sentinel Linux/macOS resizable desktop
window parity (Gtk window + tray on Linux, NSWindow/WKWebView +
menu bar on macOS, same pages/themes/logo colors as Windows, real
loopback telemetry, firewall/WebShield/realtime controls, no System
Optimizer, removal only from the web console/SOC), per-source
signature counts + freshness in console and Sentinel (ClamAV,
YARA Neo23x0 + YARA-Forge, abuse.ch hash feeds key-gated honestly,
built-in EICAR; update single-flight), runtime SIEM
ingest->search->alert and every-button verification. Login-10 +
User-11 fixes -- browser session
moved from localStorage to an HttpOnly cookie (Bearer kept for
non-browser API/native clients, revocation unchanged), admin
two-factor enforcement (restricted session until TOTP enrollment;
`REQUIRE_ADMIN_2FA=false` break-glass), email verification with
hashed single-use expiring tokens and an honest not-configured state
when SMTP is missing, show/hide password toggle, shared
loading/empty-state partials, and two-user concurrency tests. See
[docs/PHASE57.md](docs/PHASE57.md).

**Phase 56 (v0.56.0):** Horus Sentinel desktop endpoint app
(regular resizable window, real Horus logo/colors, dark/light/system
themes, green Protected / realtime / heartbeat / last scan /
signatures / alerts, Settings + Advanced Settings with real
firewall/WebShield/realtime controls applied by the agent service,
no System Optimizer, removal only from the web console/SOC,
tamper-locked, tray logo always), graph database core for attack
paths/identity/assets (standalone, NovaCloud-provisioned, or hybrid
sync; not hard-coupled), Oracle AI scoped to the Horus system only
(ticketing is HorusSupport, integrated both ways), and a full
every-view/button audit. See [docs/PHASE56.md](docs/PHASE56.md).

**Phase 55 (v0.55.0):** Windows enrollment fixed (leaf-vs-root TLS
pin bug, double-click `EyeofhorusAgentSetup.cmd` — no PowerShell for
the user, fail-closed hash-verified downloads, WinSW service that
actually starts, ClamAV/YARA auto-configure with honest per-engine
signature state), delete-means-deleted everywhere immediately with
tombstones (daemon self-uninstalls on 410, cannot resurrect), Cyverax
Nova suite integrations for all eight apps (HorusSupport tickets,
NexusRMM, NovaMDM, Nexus CRM, NovaCloud, LightNas, Nexus Workspace,
Nova Engine in-tree) with a console suite tab, and compliance
frameworks FedRAMP/FERPA/COPPA/CIPA as honest NOT ASSESSED readiness
evidence (no compliant/certified/authorized claims). Design
unchanged; paid per-endpoint with the exactly-2-month trial, no free
tier, no 15-device lock in Horus, Terms & Conditions unchanged. See
[docs/PHASE55.md](docs/PHASE55.md).

**Phase 54 (v0.54.0):** SOC/network depth II — Suricata EVE JSON
ingest (alert/dns/http/tls/flow/fileinfo/anomaly) and Zeek
dns/http/ssl/notice/x509/files/weird log ingest (JSON or TSV) into a
bounded tenant-scoped network-event store with search, IOC
cross-check and analytics (top signatures/domains/DNS/HTTP
hosts+status/TLS SNI+versions; severity routed AI 1-6, Gustavo 7+),
classic-PCAP summary parser (Ethernet/IPv4/IPv6/TCP/UDP/ICMP + DNS
query names, optional flow ingest; not session reconstruction),
Sigma correlation (timeframe + count/count-distinct aggregation,
grouped sliding window over a submitted batch), MITRE ATT&CK
coverage from imported Sigma `attack.*` tags only, BloodHound-lite
owned-principal paths to high-value targets, fleet artifact hunt
(bounded artifact collection queued to many in-scope agents), and
twelve more verified YARA signature files (35 total). Design
unchanged; paid per-endpoint with the exactly-2-month trial, no
free tier, no 15-device lock in Horus, and Terms & Conditions
unchanged. See [docs/PHASE54.md](docs/PHASE54.md).

**Phase 53 (v0.53.0):** BloodHound-lite / Sigma / enrichment / flow
depth — AD graph import (SharpHound/BloodHound export) with shortest
attack-path and tier-0 reachability findings (kerberoastable,
AS-REP roastable, unconstrained delegation, DCSync, local-admin
reach; computed only from the imported graph, no domain collection),
Sigma depth (re/cidr/numeric/exists/all modifiers, keywords
selections, `all/1 of <pattern>`, batch evaluate), multi-provider
enrichment verdict scored only from fields providers actually
returned (not-configured providers listed, never scored), IOC match,
Zeek conn.log ingest + flow analytics (conversations, talkers,
beaconing candidates from real ingested flows), and twelve more
verified YARA signature files. Design unchanged; paid per-endpoint
with the exactly-2-month trial and Terms & Conditions unchanged.
See [docs/PHASE53.md](docs/PHASE53.md).

**Phase 52 (v0.52.0):** SOC/network parity depth — key-gated
enrichment (VirusTotal, AbuseIPDB, urlscan.io, ANY.RUN submit/status;
honest not-configured without keys, no invented verdicts), MISP +
OpenCTI indicator sync into a bounded tenant-scoped IOC store, Sigma
rule import (documented subset, unsupported parts reported) +
evaluation, case observables with analyzer hooks, flow ingest
(NetFlow v5 binary + normalized v9/IPFIX/sFlow JSON) + search,
service checks (TCP/HTTP/DNS/ICMP/SNMPv2c-GET, bounded samples),
IPAM subnets/allocations with conflict validation, static PE/ELF
analysis (Ghidra-lite: sections/entropy/imports/strings, no
execution), agent artifact-collection (Velociraptor-lite) and
packet-capture (Wireshark-lite via tcpdump when present) jobs, and
expanded YARA signature sources. Design unchanged; paid per-endpoint
with the exactly-2-month trial and Terms & Conditions unchanged.
See [docs/PHASE52.md](docs/PHASE52.md).

**Phase 51 (v0.51.0):** API-key lifecycle bounds — at most 50
retained API keys per workspace (`API_KEY_MAX_PER_INSTANCE`
override; create past the cap refused 409, existing keys keep
working, none silently evicted, revoked keys count until deleted),
metadata-only list via explicit allowlist (hash/internal fields
cannot leak, plaintext shown once at create/rotate, list bounded at
500), client-admin own-workspace / master any-workspace scoping
parity with cross-tenant update/rotate/delete answering the same
404 as an unknown key, non-empty valid `scopes` required when
present, atomic update validation, and the session TTL clamped
fail-safe (`AUTH_TOKEN_TTL_HOURS` invalid → 12h, finite → 1–168h,
enforced on verify too). Design unchanged. See
[docs/PHASE51.md](docs/PHASE51.md).

**Phase 50 (v0.50.0):** Client self-install binding lifecycle —
client admins list (metadata only, tokens never stored) and revoke
agent binding tokens for their own workspace without waiting on the
master (cross-tenant revoke answers the same 404 as an unknown
token), bindings are bounded (20 active per workspace, 500 retained,
expired/revoked pruned, active tokens never evicted, mint past the
cap refused 429), minting returns seat/license readiness with an
honest warning when no trial/paid license is active yet or the
endpoint limit is reached (pre-license staging mint still works; no
free tier), revokes are audited, and the trial-expiry audit sweep is
single-flight coalesced across hourly/boot/lazy reads. Design
unchanged. See [docs/PHASE50.md](docs/PHASE50.md).

**Phase 49 (v0.49.0):** Trial-expiry lifecycle notifications
(14/7/1-day + expired warnings by real SMTP to the master admin and
client workspace admins, persisted dedup, honest not-configured
state visible in trial status until SMTP is configured, extension
re-arms, conversion cancels) and self-service forgot-password
(enumeration-safe request, hashed single-use 1-hour token, session
revocation, lockout cleared, MFA and expired-trial gates not
bypassed), EN/ES. Design unchanged. See
[docs/PHASE49.md](docs/PHASE49.md).

**Phase 45 (v0.45.0):** Bounded-work caps (syslog per-IP map, alert
redrive attempts, threat-feed pending matches, backup/archive timer
single-flight, ticket/identity-poll/agent-token caps), Android + iOS
app shells reusing the mobile web build with native hooks on top
(desktop agent/tray stays separate; store signing is operator-side),
paid per-endpoint tenancy replacing the 15-device lock (no free
tier; master admin creates client workspaces + signed licenses,
client admins confined to their workspace and cannot remove
master-side accounts, clients may self-install agents within their
paid count), and more virus signatures (YARA-Forge package +
signature-base + abuse.ch MalwareBazaar/ThreatFox/URLhaus hash IOCs
with an Auth-Key, real counted rules, source/freshness labeled).
Design unchanged. See [docs/PHASE45.md](docs/PHASE45.md).

**Phase 44 (v0.44.0):** Bounded queues, bucket scan budget. Manual
scheduler triggers (dunning, ticket sync, exposure SLA, SOC
escalations) queued without bound behind a slow run, and so did
ephemeral-store mutations (persisted lockout/rate buckets, SSO
flows) behind their serialized full-list load/save; both now run on
a bounded serial queue (8 active per scheduler job, 256 pending per
ephemeral store) and excess work rejects as an honest 429 instead
of enqueueing — ephemeral callers fail closed or keep counting on
their in-memory mirror. The rate-limit bucket map scanned its whole
100,000-key map on every new key while full; it now denies in O(1)
while nothing can be expired and otherwise scans at most 2,048
entries per request on a rotating cursor, still never evicting a
live bucket. Design unchanged.
See [docs/PHASE44.md](docs/PHASE44.md).

**Phase 43 (v0.43.0):** Scheduler overlap guards, agent waiter leak,
update-CLI body caps, pentest HEAD body cancel. Dunning, the Horus
Support ticket queue, exposure SLA checks, and client SOC SLA
escalations each had a timer and a manual trigger with no in-flight
guard — overlapping runs could double-dispatch webhooks/alerts and
clobber each other's writes; runs are now serialized per job (timer
ticks skip while busy, manual runs queue and re-check idempotency).
Agent command waiters deregister on timeout/cancel and are capped
(32/command, 4,096 commands), and restored command/unlock-token state
is capped and validated; the update-server CLI reads every response
body capped (public-key also gained a 15 s timeout); and the pentest
HEAD check cancels the response body. Design unchanged.
See [docs/PHASE43.md](docs/PHASE43.md).

**Phase 42 (v0.42.0):** Update-server/sign-code/installer caps,
blocklist expiry ceiling, login identifier cap. The update server and
its CLI read the signing key, state, and artifacts capped (1/16/32
MiB) instead of buffering whole files, and a corrupt state file now
refuses to start with the file preserved instead of silently resetting
to empty; `sign-code` child processes all carry timeouts/output caps
and the transient signtool PFX is removed in a `finally` on failure
too; installer cert/key reads are capped; a blocklist feed token's
explicit `expiresAt` can no longer park it past the 3,650-day ceiling
`expiresInDays` already had; and login identifiers are capped at 254
characters so an unauthenticated oversize identifier cannot force a
full user-table scan. Design unchanged.
See [docs/PHASE42.md](docs/PHASE42.md).

**Phase 41 (v0.41.0):** Agent bounds, database timeout parity,
limit/password caps. Every agent `spawnSync` probe now carries a
timeout and output cap; MySQL/MariaDB get session statement/lock
timeouts and SQLite a bounded busy_timeout (PostgreSQL/SQL Server
were bounded in phase 40); a negative list limit can no longer
bypass the result cap (`slice(0, -1)` returned all-but-one rows);
local files are read capped or streamed instead of buffered whole
(console certs/registry/packs/bundle/backup/legacy state, agent
config/state/hosts/logs/update files, chunked hashing/copying); and
passwords are capped at 1,024 characters so an unauthenticated login
attempt cannot force argon2 to hash megabytes (existing passwords
longer than that must be reset by an admin). Design unchanged.
See [docs/PHASE41.md](docs/PHASE41.md).

**Phase 40 (v0.40.0):** Caps + database timeouts. The evidence ZIP
writer now refuses oversize before writing headers (4,096 entries,
1,024-byte names, 128 MiB/entry, 256 MiB total — classic-ZIP UInt16/
UInt32 fields can no longer overflow); cold-archive read-back gunzip
is bounded to the exact plaintext length and backup decompression to
a 100:1 ratio; the StateStore change fingerprint is recursive
(depth 6, budgeted, hash fallback), so deep in-place mutations are
persisted instead of silently dropped; PostgreSQL gets connect/
query/statement/idle/pool-acquire timeouts (env-tunable); base64
imports (evidence, neural files, archive parts) are refused from the
encoded length before decoding; and S3 backup read-back is
stream-capped at the exact recorded backup size. Design unchanged.
See [docs/PHASE40.md](docs/PHASE40.md).

**Phase 39 (v0.39.0):** Raw-protocol socket caps. Phase 38 capped
outbound HTTP bodies; the non-HTTP socket clients buffered without
limit — IMAP archive sync (per-message 25 MB, matching the upload cap,
plus total/line caps), the LDAP login client and AD identity poll
(16 MB BER message cap, nesting/element caps, bounded pending buffer,
queued messages, responses and entries), SMTP alert replies (64 KB),
the pentest banner grab, and the https-proxy CONNECT handshake (16 KB
+ timeout, matching the plain-proxy path). A misbehaving or
compromised upstream server can no longer OOM or stack-overflow the
console by streaming; oversize is an honest refusal. Design unchanged.
See [docs/PHASE39.md](docs/PHASE39.md).

**Phase 38 (v0.38.0):** Outbound response-body caps. Every outbound
HTTP body read is now capped while streaming — OIDC discovery/JWKS/
token, Stripe, federation child polls, GeoIP, S3 cold-archive
read-back, and on the agent the console API (fetch + pinned-TLS),
hash/YARA feeds and the signed update manifest. Before, several
paths buffered `res.json()`/`res.text()` without limit and a chunked
or gzip-expanding upstream bypassed the Content-Length check, so a
compromised/misbehaving upstream could OOM the console or endpoint
agent; oversize is now an honest refusal. The evidence ZIP writer
also drops `../`/drive-letter entry-name segments. Design unchanged.
See [docs/PHASE38.md](docs/PHASE38.md).

**Phase 37 (v0.37.0):** Export/output encoding audit. The client
report CSV and asset-register CSV now use the shared spreadsheet
formula-injection guard (space/tab-led and `|`/`%`-led cells included);
audit CEF/syslog export and forwarding single-line every field (a
newline in an audit detail/actor could forge extra syslog records in
the export and the forwarded stream) with RFC 5424 structured-data
escaping, and report the real product version instead of a stale
hardcoded `0.27.0` (federation summary too); SOC evidence download
re-sanitises stored filename/Content-Type so legacy CRLF/quote values
cannot break or inject response headers; mbox export escapes `From `
body lines so a message cannot forge an extra archived message;
agent packaging scripts fail instead of falling back to a stale
version. Design unchanged. See [docs/PHASE37.md](docs/PHASE37.md).

**Phase 36 (v0.36.0):** Every listening socket is bounded against
slowloris/connection-holding: console HTTP(S) headers 30 s, whole
request 120 s, socket inactivity 120 s, max 100 headers, max 1000
connections (all env-tunable); syslog TCP idle disconnect + oversize
chunk refusal; update-server timeouts/caps. The agent local status
UI (`127.0.0.1:8917`) now requires a loopback `Host`, refuses
cross-origin `Origin`, and requires `X-Eyeofhorus-Status: 1` for
Scan now — a web page the user visits can no longer trigger a scan
(CSRF) or read status via DNS rebinding; tray/menu-bar clients send
the header. Installer build scripts default `VERSION` from
`package.json`. Design unchanged. See [docs/PHASE36.md](docs/PHASE36.md).

**Phase 35 (v0.35.0):** SSRF guard pins each outbound connection
(and redirect hop) to the DNS-validated addresses — no rebinding
between check and connect; syslog ingestion is source-allowlisted
(default loopback + private only, `SYSLOG_ALLOW_IPS` CIDRs replace
it, `SYSLOG_ALLOW_ALL=1` explicit opt-out). See
[docs/PHASE35.md](docs/PHASE35.md).

**Phase 34 (v0.34.0):** Threat-map feed health is collapsible and
the explanation overlay is removed; console health probes trust the
own-CA root. Design otherwise unchanged.

**Phase 33 (v0.33.0):** Cyverax Horus Shield has **its own Certificate
Authority**. On first install/boot the console generates an internal
root CA (ECDSA P-384, 10 years) + issuing intermediate (P-384,
5 years) in `<config>/ca` (keys mode 600, never exposed by API/UI)
and issues from it: the console TLS server certificate (SANs
localhost/hostname/LAN IPs/public hostname, auto-renewed; legacy
self-signed certs are backed up and replaced), per-agent **mTLS
client certificates** on enrollment (bound to the agent id, revoked
on device removal/re-enrollment; wrong-CA/revoked/expired certs are
refused), and a code-signing certificate with a signing pipeline
(`scripts/sign-code.mjs`). Deploy Agent installers embed the root CA
+ pin, so agents verify the chain with no manual step and no TLS
bypass. Admins manage it in System Configuration → Certificate
Authority (fingerprints, issued certs, revoke, renew, root download)
and install root trust on workstations with
`scripts/install-root-ca.sh` / `.ps1`. Honest limit: internal trust
only — browsers/endpoints must install the root; SmartScreen and
Gatekeeper public trust still need paid OV/EV + Apple Developer ID.
See [docs/CA.md](docs/CA.md) and [docs/PHASE33.md](docs/PHASE33.md).

**Phase 32 (v0.32.0):** Sidebar navigation no longer jumps back to
the top on click. `NavGroup`/`NavItem` were defined inside
`Sidebar`'s render, so every render (a click changes the current
view; the 30s agent refresh re-renders too) created new component
types and React remounted the whole nav subtree, clamping the
sidebar's scroll position to 0 and dropping focus. They now live at
module scope (DOM nodes persist), the nav scroll position is saved
and restored across view changes/group toggles/collapse/reload, and
group open/closed state persists. Design unchanged — same markup,
classes, and items. See [docs/PHASE32.md](docs/PHASE32.md).

**Phase 31 (v0.31.0):** Every host bucket/cache map is now strictly
bounded and fail-closed, matching the shared Nova Engine limiter:
rate-limit, lockout-mirror, login-pair, setup, and blocklist-feed
buckets never exceed `RATE_LIMIT_MAX_KEYS` (default 100000) — a
fresh-key/token-rotation flood gets honest 429 + Retry-After instead
of growing console memory, and a live bucket is never evicted (that
would reset its quota/lockout). The alert dedupe index and feed
render cache are bounded oldest-evict caches. Measured in
`/api/metrics` (`buckets`). See [docs/PHASE31.md](docs/PHASE31.md).

**Phase 30 (v0.30.0):** Neural triage and score batches now run on
the **shared** Nova Engine `BoundedPipeline` (vendored v0.2.2,
Ceyeberkepp/NovaEngine@7744e91 — bounded pipeline waiters and
fail-closed rate-limiter eviction, so a fresh-key flood cannot
reset a client's quota)
instead of the in-tree queue / sequential loop: bounded concurrency
(4), reject-policy backpressure with honest 429 + Retry-After,
atomic batch admission (an oversized batch runs nothing, so a retry
cannot duplicate escalations), queue-wait timeout that cancels
before start, and measured per-pipeline metrics in `/api/metrics`
(`nova.sharedPipelines`). Severity routing unchanged (AI 1–6,
7+ escalates to Gustavo). See [docs/PHASE30.md](docs/PHASE30.md).

**Phase 29 (v0.29.1):** Nova Engine vendor pin updated to
`@cyverax/nova-engine@0.2.1` (Ceyeberkepp/NovaEngine@118513c): the
shared `RateLimiter` is now strictly bounded at `maxKeys` (LRU
eviction; invalid cost/config denies instead of minting tokens) and
`BoundedPipeline` uses FIFO slot reservations so queued work can
never exceed configured capacity under submit floods. Design
unchanged, no fake data. See
[docs/NOVA_ENGINE.md](docs/NOVA_ENGINE.md).

**Phase 28 (v0.29.0):** DevTools threat simulation is a full-pipeline
dry run — decoders, filters, suppression/exceptions, IOCs, rules,
dedupe, neural severity routing (AI 1–6, Gustavo 7+) and SOAR
would-fire, computed with the ingest pipeline's own helpers while
storing nothing and moving no counters. See
[docs/PHASE28.md](docs/PHASE28.md).

## 📦 Getting Started

### One-click installers (v0.64.0)

The fastest way to run Cyverax Horus Shield: download an installer from the
[v0.64.0 GitHub Release](https://github.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/releases/tag/v0.64.0).
Each installer is fully self-contained — **PostgreSQL is always bundled
and installed with the app**, along with the Node.js runtime, so there
are no prerequisites and nothing is downloaded at install time. The
installer generates per-install database and session secrets, installs
Cyverax Horus Shield as a service, and finishes at the web UI over **HTTPS**:
`https://<lan-ip>:3000` (also `https://localhost:3000`; app port
**3000**). The certificate is issued by Cyverax Horus Shield's own internal CA,
generated on the host at first boot, so your browser will warn until
you install the root CA certificate (System Configuration →
Certificate Authority → Download root CA certificate; the installer
prints the root SHA-256 fingerprint to verify). Agents deployed from
the console embed and pin that root automatically and present mTLS
client certificates.
Pass `--no-tls` (Linux/macOS) / `-NoTls` (Windows setup) for plain
HTTP behind your own TLS reverse proxy. No installer asks for or
seeds an admin account and there is no install token: **open the web UI
and create the first administrator there** (email + password, click
create). That setup screen closes permanently once the first admin
exists — complete it immediately, because whoever opens an unconfigured
console first can claim that account; do not expose the console
publicly before setup is done.
The bundled PostgreSQL listens on **127.0.0.1:55432 only** — it is not
reachable from the network.

**Windows** — download `eyeofhorus-0.64.0-windows-x64-setup.exe` and
double-click it. Approve the administrator prompt and finish the wizard,
then create the first admin in the web UI (above); program files go to
`%ProgramFiles%\Cyverax Horus Shield`, data and configuration to
`%ProgramData%\Cyverax Horus Shield`, and Cyverax Horus Shield runs as Windows services
that start on boot, with a Start Menu shortcut to the web UI. Control
the services from the Windows Services console. To uninstall, use
**Settings → Apps → Cyverax Horus Shield** (or the uninstaller in the Start Menu
folder) and choose whether to keep or remove the data in
`%ProgramData%\Cyverax Horus Shield`. Control it with
`scripts\eyeofhorusctl.ps1 status|health|restart|logs|backup|restore|doctor`
in the install folder.

**Linux** (x86_64, glibc) — one-click, downloads the latest release,
verifies its SHA-256, and installs (system-wide as root, `~/eyeofhorus`
as a regular user). The console serves **HTTPS at
`https://<lan-ip>:3000`** with a certificate issued by its own
internal CA (browser warning until the root CA is installed);
first-run GUI setup works from LAN IPs:

Bare Debian/Ubuntu container/VM with no curl yet (the official
one-liner — installs curl first, then Cyverax Horus Shield):

```bash
apt-get update && apt-get install -y curl ca-certificates && curl -fsSL https://raw.githubusercontent.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/main/install.sh | sh
```

Already have curl:

```bash
curl -fsSL https://raw.githubusercontent.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/main/install.sh | sh
```

wget variant (bare Debian/Ubuntu):

```bash
apt-get update && apt-get install -y wget ca-certificates && wget -qO- https://raw.githubusercontent.com/gustavoalmanzavargas-dotcom/EyeofhorusMain/main/install.sh | sh
```

Or manually download `eyeofhorus-0.64.0-linux-x64.tar.gz`, extract it,
and run the installer:

```bash
tar -xzf eyeofhorus-0.64.0-linux-x64.tar.gz
cd eyeofhorus-0.64.0-linux-x64
sudo ./install.sh            # system install + systemd services
# or, without root:  ./install.sh --prefix ~/eyeofhorus
```

A system install puts program files in `/opt/eyeofhorus`, the
PostgreSQL data in `/var/lib/eyeofhorus`, and configuration/secrets in
`/etc/eyeofhorus/eyeofhorus.env` (mode 600); a `--prefix` install keeps
everything under that one directory. Control it with
`/opt/eyeofhorus/bin/eyeofhorusctl status|health|start|stop|restart|logs|backup|restore|upgrade|doctor`
(systemd installs also respond to
`systemctl status eyeofhorus eyeofhorus-postgres`). Uninstall with
`sudo /opt/eyeofhorus/uninstall.sh`, which asks whether to keep or
remove the data (`--keep-data` / `--remove-data`); keeping the data
lets a later reinstall pick up where you left off. Re-running the
installer upgrades in place and keeps existing data and secrets. See
[`installer/linux/README.md`](installer/linux/README.md) for options
(custom ports, no-systemd mode, upgrade/repair + backup behavior).

> **Verification status:** the Linux installer has been live-tested
> end to end (install, sign-in, service control, uninstall). The
> Windows installer has been built and its contents inspected, but
> still needs a test run on a real Windows machine — please report any
> issues you hit.

**macOS** (Apple Silicon `arm64`; Intel `x64` bundle builds on an Intel
Mac — upstream argon2 has no darwin-x64 prebuild) — download
`eyeofhorus-0.64.0-macos-arm64.tar.gz`, extract it, and run
`sudo ./install.sh` for a system install with launchd daemons
(`com.eyeofhorus.postgres`, `com.eyeofhorus.console`), or
`./install.sh --prefix ~/eyeofhorus` without admin rights. Program files go
to `/Library/Eyeofhorus`, data/config to
`/Library/Application Support/Eyeofhorus`, logs to `/Library/Logs/Eyeofhorus`.
Control with `sudo /Library/Eyeofhorus/bin/eyeofhorusctl status|health|restart|logs|backup|restore|doctor`;
uninstall with `sudo /Library/Eyeofhorus/uninstall.sh` (keep/remove data).
A `.pkg` installer builds on a Mac (`installer/macos/build.sh`). See
[`installer/macos/README.md`](installer/macos/README.md).

> **Verification status (macOS):** the macOS bundles are built and inspected
> (Mach-O architecture, launchd plists, contents, checksums) but still need a
> test run on a real Mac, and they are unsigned/un-notarized until an Apple
> Developer ID is available — Gatekeeper will warn on first open.

Agent packages (`eyeofhorus-agent-0.64.0-linux-x64.tar.gz`,
`eyeofhorus-agent_0.64.0_amd64.deb`,
`eyeofhorus-agent-0.64.0-windows-x64-setup.exe`,
`eyeofhorus-agent-0.64.0-macos-arm64.tar.gz` / `-macos-x64`) are
self-contained with a bundled Node.js runtime; normally you deploy agents
from the console's Deploy Agent flow, which binds each agent to its
instance and license. See [`docs/AGENT.md`](docs/AGENT.md).

Prefer to run it yourself? Docker Compose, your own database, and
bare-metal options follow below.

### Supported databases

| Database | Status | Connection |
|----------|--------|------------|
| **PostgreSQL 13+** | **Primary / recommended** | `DATABASE_URL=postgres://user:pass@host:5432/eyeofhorus` |
| Microsoft SQL Server 2019+ | Supported | `DATABASE_URL=sqlserver://user:pass@host:1433/eyeofhorus` |
| MySQL 8+ / MariaDB 10.6+ | Supported | `DATABASE_URL=mysql://user:pass@host:3306/eyeofhorus` |
| SQLite | Supported (small / self-hosted, zero-setup default) | `DATABASE_URL=sqlite:./data/eyeofhorus.sqlite` |

One Knex-based data layer and one migration set run on all four; migrations
apply automatically on boot. Instead of `DATABASE_URL` you can set
`DB_CLIENT` (`pg` | `mssql` | `mysql2` | `better-sqlite3`) plus
`DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASSWORD`.
With nothing configured, the app uses a local SQLite file at
`./data/eyeofhorus.sqlite` so it boots out of the box.

### Development

```bash
npm install
cp .env.example .env   # set DATABASE_URL + ADMIN_EMAIL/ADMIN_PASSWORD
npm run dev
```

Local databases via Docker Compose (PostgreSQL by default; SQL Server and
MySQL under profiles):

```bash
docker compose up -d postgres
DATABASE_URL=postgres://eyeofhorus:eyeofhorus@localhost:5432/eyeofhorus npm run dev

docker compose --profile mssql up -d mssql     # then CREATE DATABASE eyeofhorus;
docker compose --profile mysql up -d mysql
```

### First-run admin

Operator accounts are local (email + argon2-hashed password in the
database). Create the first admin any of these ways:

**Option 0: web console (no secrets to prepare).** Start the server
without `ADMIN_EMAIL`/`ADMIN_PASSWORD`, open the console, and it shows
a first-run setup screen: enter the administrator email and a strong
password (12+ characters, at least three of lowercase/uppercase/
numbers/symbols), click **Create Administrator & Sign In**, and you are
in. Setup is open only while no admin exists, is rate-limited and
audit-logged, and closes permanently the moment the first admin is
created. This is the default path for every one-click installer
(Linux/Windows/macOS): install finishes, you open the web UI, create
the first administrator, and you are in. On upgrade/repair the existing
account is kept and setup stays closed.

```bash
# Option 1: seed from environment on boot
ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='choose-a-strong-password' npm run dev

# Option 2: CLI (also supports --reset-password)
npm run create-admin -- --email you@example.com --password 'choose-a-strong-password'
```

Public sign-up is **closed (invite-only)**. Accounts are created by
first-admin setup or by accepting an administrator's invite;
`POST /api/auth/register` refuses everyone.
Set `JWT_SECRET` explicitly in production -- it is required there (in development one is generated and
stored in the database).

### Production deployment

Production mode (`NODE_ENV=production`) validates its configuration at
boot and **refuses to start** with a clear error if `JWT_SECRET` (minimum
32 characters) or an explicit database (`DATABASE_URL`, or `DB_CLIENT` +
`DB_*`) is missing -- it will not silently fall back to the zero-setup
SQLite file or a database-stored signing secret. Public sign-up is
closed (invite-only) in every mode.

#### Option A: Docker Compose with PostgreSQL (recommended)

```bash
# 1. Generate secrets. POSTGRES_PASSWORD must be URL-safe (letters, digits,
#    - and _ are safest) because it is embedded in DATABASE_URL.
export JWT_SECRET="$(openssl rand -base64 48)"
export POSTGRES_PASSWORD='<choose-a-strong-password>'
export ADMIN_EMAIL='you@example.com'
export ADMIN_PASSWORD='<choose-a-strong-admin-password>'

# 2. Build and start app + PostgreSQL
docker compose up -d --build

# 3. Verify: liveness, then readiness (database check)
curl http://localhost:3000/api/health
curl http://localhost:3000/api/ready
```

Open http://localhost:3000 and sign in with the admin account. The admin
is seeded from `ADMIN_EMAIL`/`ADMIN_PASSWORD` on first boot only; later
boots never overwrite its password, so you may unset `ADMIN_PASSWORD`
after first sign-in. `APP_PORT` changes the published port. Database
ports are bound to `127.0.0.1` only -- PostgreSQL is reachable from the
app over the internal Compose network, not from the internet. Logs are
structured JSON on stdout: `docker compose logs -f app`. Stop with
`docker compose down` (add `-v` only to delete the database volume).

Keep `JWT_SECRET` stable across restarts/upgrades: changing it signs out
every operator. Store it (and `POSTGRES_PASSWORD`) in your secret manager,
never in git.

#### Option B: Docker image against your own database

```bash
docker build -t eyeofhorus .
docker run -d --name eyeofhorus -p 3000:3000 \
  -e NODE_ENV=production \
  -e JWT_SECRET="$(openssl rand -base64 48)" \
  -e DATABASE_URL='postgres://eyeofhorus:<password>@db-host:5432/eyeofhorus' \
  -e ADMIN_EMAIL='you@example.com' -e ADMIN_PASSWORD='<strong password>' \
  eyeofhorus
```

The image runs as a non-root user and carries a `/api/health`
healthcheck. For SQLite, mount a volume at `/app/data` and set
`DB_CLIENT=better-sqlite3` + `DB_FILENAME=/app/data/eyeofhorus.sqlite`
instead of `DATABASE_URL`.

#### Option C: Bare metal / VM (Node.js 20+)

```bash
npm ci
npm run build
NODE_ENV=production \
JWT_SECRET="$(openssl rand -base64 48)" \
DATABASE_URL='postgres://eyeofhorus:<password>@db-host:5432/eyeofhorus' \
ADMIN_EMAIL='you@example.com' ADMIN_PASSWORD='<strong password>' \
npm start
```

Run it under your process supervisor (systemd, etc.); the server shuts
down gracefully on SIGTERM/SIGINT (drains connections, closes the
database pool). The first admin can also be created/reset with the CLI
(not available inside the production image -- use the env seed there, or
run the CLI from a checkout pointed at the same database):

```bash
npm run create-admin -- --email you@example.com --password '<strong password>'
npm run create-admin -- --email you@example.com --password '<new password>' --reset-password
```

#### Other databases

One Knex data layer and one migration set serve all four databases;
migrations apply automatically on boot.

- **Microsoft SQL Server 2019+**: create the database first
  (`CREATE DATABASE eyeofhorus;` -- the app creates tables, not the
  database), then
  `DATABASE_URL='sqlserver://eyeofhorus:<password>@db-host:1433/eyeofhorus'`.
  For TLS set `DB_SSL=true` (plus `DB_TRUST_SERVER_CERTIFICATE=true` only
  for self-signed dev certificates). Local test instance:
  `docker compose --profile mssql up -d mssql`.
  **Live-tested 2026-12-17** against a real Microsoft SQL Server 2022
  (16.0.4335.5, Developer Edition on Linux): migrations, admin seed,
  sign-in, agent enrollment, SIEM ingest with API key (bogus key
  rejected), neural training, and restart persistence all passed with
  no dialect fixes needed. Still validate TLS/certificate settings
  against your own instance before production use.
- **MySQL 8+ / MariaDB 10.6+**:
  `DATABASE_URL='mysql://eyeofhorus:<password>@db-host:3306/eyeofhorus'`.
  Prefer `DB_SSL=true`; on a trusted network without TLS, MySQL 8's
  `caching_sha2_password` auth additionally needs
  `DB_ALLOW_PUBLIC_KEY_RETRIEVAL=true`. Local test instance:
  `docker compose --profile mysql up -d mysql`.
- **SQLite**: small/single-host installs only. In production it must be
  explicit: `DB_CLIENT=better-sqlite3` and
  `DB_FILENAME=/path/to/eyeofhorus.sqlite` on persistent storage.

Run **one app instance** per database. State is held in memory and
written through to the database, and rate limiting is per-process, so
multiple replicas would diverge; scale vertically or put the single
instance behind a reverse proxy.

#### Reverse proxy / TLS

Terminate TLS at a reverse proxy you control (Caddy, nginx, Traefik, a
cloud load balancer) and forward to the app port. Then set
`TRUST_PROXY=1` (one proxy hop; or a comma-separated list of proxy
IPs/subnets) so client IPs (rate limiting) and the forwarded scheme
(HSTS) are honoured. **Never** set `TRUST_PROXY` when clients can reach
the app directly -- they could spoof their IP. Example (Caddy):

```
console.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

With `TRUST_PROXY=1` the app sends `Strict-Transport-Security` on HTTPS
requests, plus CSP/`X-Frame-Options: DENY`/`nosniff` and friends on every
response. If the console is served from a different origin than the API,
allowlist it with `CORS_ORIGINS=https://console.example.com`.

**Cloudflare Tunnel** is supported directly: run `cloudflared` beside
the console, point the public hostname at `https://localhost:3000`
(`noTLSVerify` for the self-signed origin), and set
`CLOUDFLARE_TUNNEL=true` + `PUBLIC_BASE_URL=https://<hostname>`.
Forwarded host/proto/IP are then trusted from loopback only, sign-in
works on the public hostname with no CORS allowlist entry, HSTS is
sent, and generated links use the public hostname. Finish first-run
setup before exposing the tunnel. Full guide, including what does
not go through the tunnel (syslog UDP, agents):
[`docs/CLOUDFLARE.md`](docs/CLOUDFLARE.md).

#### Backup and restore

PostgreSQL (scripts wrap `pg_dump`/`pg_restore`, custom format):

```bash
DATABASE_URL='postgres://eyeofhorus:<password>@db-host:5432/eyeofhorus' \
  ./scripts/backup-postgres.sh            # writes backups/eyeofhorus-<ts>.dump

# Restore (stop the app first; this replaces current data):
docker compose stop app
DATABASE_URL='postgres://eyeofhorus:<password>@db-host:5432/eyeofhorus' \
  ./scripts/restore-postgres.sh backups/eyeofhorus-<ts>.dump
docker compose start app
curl http://localhost:3000/api/ready
```

With Compose you can also dump from inside the database container:
`docker compose exec -T postgres pg_dump -U eyeofhorus -Fc eyeofhorus > backup.dump`.

Other databases: SQL Server -- `BACKUP DATABASE eyeofhorus TO DISK = '...'`
/ `RESTORE DATABASE ... WITH REPLACE` via sqlcmd/SSMS; MySQL/MariaDB --
`mysqldump --single-transaction eyeofhorus > backup.sql` /
`mysql eyeofhorus < backup.sql`; SQLite -- stop the app (or use
`sqlite3 eyeofhorus.sqlite ".backup backup.sqlite"`) and copy the file.

Backups contain operator password hashes and API-key hashes: encrypt
them and control access like the database itself, keep copies off-host,
and test a restore before you need one. The built-in Tier 3 backup
(scheduled, AES-256-GCM, local/S3 targets) has a drill that proves the
round-trip: `npm run backup-drill` against a throwaway instance. After a
Tier 3 restore, restart the server — mutations are refused with
`503 restartRequired` until in-memory state reloads from the restored
database.

#### Upgrades and migration safety

1. Take a backup (above) and note the current image/tag.
2. Deploy the new build (`docker compose up -d --build`, or `npm ci &&
   npm run build` + restart). Database migrations run automatically on
   boot; watch the logs and check `/api/ready`.
3. Rollback: migrations are forward-only. To roll back, restore the
   pre-upgrade backup and start the previous build. Restoring an older
   backup into a newer release is safe (migrations re-apply); the reverse
   is not.
4. Keep `JWT_SECRET` unchanged across upgrades unless you intend to sign
   everyone out.
5. `scripts/upgrade-test.sh <old-build> <new-build>` rehearses the
   in-place upgrade on a throwaway database (verified v0.3.0 → current).

Scale/load numbers, the load harness, scheduled reporting
(daily/weekly/monthly, HTML/MD/JSON/CSV), and honest limits:
[`docs/SCALE_AND_OPERATIONS.md`](docs/SCALE_AND_OPERATIONS.md).

#### Health, logging, limits

- `GET /api/health` -- liveness (process up, no dependencies, no data).
- `GET /api/ready` -- readiness (also checks the database; 503 if it
  cannot answer). Point load-balancer/orchestrator readiness here.
- Logs: one JSON object per line (request logs include method, path
  without query string, status, duration, request id; secrets are never
  logged). `REQUEST_LOG=false` disables request logs.
- Rate limits per client IP: 30/15 min on login+register, 900/15 min on
  the rest of `/api` (probes and agent heartbeat/inventory exempt);
  tune with `RATE_LIMIT_AUTH_MAX` / `RATE_LIMIT_API_MAX` /
  `RATE_LIMIT_WINDOW_MS`. Request bodies are capped by `BODY_LIMIT`
  (default `2mb`, oversized requests get 413).

### Environment reference

`.env.example` is the complete, commented list. Summary:

| Variable | Required in production | Purpose |
|----------|------------------------|---------|
| `NODE_ENV=production` | yes | Enables fail-fast config validation + HSTS |
| `JWT_SECRET` | **yes** (32+ chars) | Session signing secret (`AUTH_SECRET` alias) |
| `DATABASE_URL` | **yes** (or `DB_CLIENT`+`DB_*`) | PostgreSQL/SQL Server/MySQL/SQLite connection |
| `DB_SSL`, `DB_SSL_REJECT_UNAUTHORIZED`, `DB_TRUST_SERVER_CERTIFICATE`, `DB_ALLOW_PUBLIC_KEY_RETRIEVAL` | no | Database TLS options |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` / `ADMIN_NAME` | first boot (or `create-admin` CLI, or the web first-run setup screen) | Seed the first admin |
| `ALLOWED_USER_EMAILS`, `ALLOWED_USER_UIDS` | no | Operator allowlist (sign-up is invite-only) |
| `AUTH_TOKEN_TTL_HOURS` | no (12) | Session lifetime, clamped 1–168h (invalid → 12) |
| `API_KEY_MAX_PER_INSTANCE` | no (50) | Retained API keys per workspace cap (409 past it) |
| `AGENT_ENROLLMENT_KEY` | no | Shared agent enrollment key |
| `CORS_ORIGINS` | no | Cross-origin browser allowlist |
| `TRUST_PROXY` | behind a proxy | Trust `X-Forwarded-*` from your proxy (see above) |
| `CLOUDFLARE_TUNNEL`, `PUBLIC_BASE_URL` | behind a tunnel | Cloudflare Tunnel mode + public hostname for generated links (see `docs/CLOUDFLARE.md`) |
| `SYSLOG_FALLBACK_PORT` | no | Fallback when syslog 514 is refused EACCES (default 5514; 0 disables) |
| `SYSLOG_ALLOW_IPS` / `SYSLOG_ALLOW_ALL` | no | Syslog source allowlist: default loopback+private only; `SYSLOG_ALLOW_IPS` (IPs/CIDRs) replaces it, `SYSLOG_ALLOW_ALL=1` accepts any source |
| `BODY_LIMIT`, `RATE_LIMIT_*`, `REQUEST_LOG`, `CONTENT_SECURITY_POLICY`, `SHUTDOWN_TIMEOUT_MS` | no | Hardening knobs (see `.env.example`) |
| `GEMINI_API_KEY` | no | Server-only AI triaging key |
| `WEBHOOK_URL`, `LDAPS_BIND_PASSWORD`, `SAML_IDP_CERTIFICATE`, `JIRA_API_TOKEN`, `JIRA_SITE_URL`, `JIRA_USER_EMAIL`, `JIRA_PROJECT_KEY`, `JIRA_ISSUE_TYPE`, `SLACK_WEBHOOK_URL`, `TEAMS_WEBHOOK_URL`, `PAGERDUTY_KEY`, `PAGERDUTY_EVENTS_URL` | no | Initial integration secrets/config (secrets masked in API; `PAGERDUTY_EVENTS_URL` overrides the Events API v2 endpoint, e.g. EU region) |
| `PORT` | no (3000) | Listen port |

---

© Cyverax Security. All rights reserved.

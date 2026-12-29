# Phase 55 (v0.55.0): Windows enroll fix, delete-means-deleted, suite integrations, FedRAMP/FERPA/COPPA/CIPA

Design unchanged. No fake data. Paid per-endpoint, exactly 2-month
trial, no free tier, no 15-device lock in Horus (RMM only), Terms &
Conditions with legal-remedies language unchanged. Own CA is internal
trust only (not public signing/notarization, not FIPS-validated).

## Windows enrollment (the TLS / stale-script / 0-of-1-online failure)

Root causes fixed: bootstrap hashed the LEAF cert against the ROOT CA
fingerprint (always false on own-CA consoles); `;`-chained download
ran a stale fixed-name script on failure; `sc.exe create` with raw
node.exe (not SCM-aware) registered a service that never ran; the
signatures banner probed a route that did not exist; ClamAV winget
failures were silent, PATH never refreshed, YARA never installed, and
the agent only searched PATH (SYSTEM service PATH lacks ClamAV).

- `server/tls.ts` `agentTlsPin()` also returns leaf pin/fingerprint;
  bootstrap/curl `--pinnedpubkey` use the leaf, chain/agent use root.
- New personalized `EyeofhorusAgentSetup.cmd`
  (`GET /api/agent-installer.cmd`, also the client binding Windows
  download): double-click, UAC self-elevate, unique temp dir,
  `curl.exe --cacert <embedded root> --tlsv1.2` (pinned-leaf fallback
  for SAN mismatch), size + SHA-256 verify, internal PowerShell run,
  exit-code check, pause with plain error. User never opens
  PowerShell. Unsigned — SmartScreen/MOTW may prompt (More info →
  Run anyway). File contains the credential; UI says delete it after.
- Installer hardening: TLS 1.2|1.3 before any download,
  `-UseBasicParsing`, fail-closed `.partial` + hash
  (`X-Content-SHA256`) + rename downloads, enroll/signature/service
  exit codes checked, service via pinned WinSW 2.12.0 (also in the
  NSIS agent package), success only after service RUNNING + status
  endpoint answers (60s), tray logo registration kept.
- AV auto-configure: winget `Cisco.ClamAV` + `VirusTotal.YARA` with
  exit-code checks, PATH refresh, known-path verify, pinned official
  ClamAV 1.5.5 MSI fallback, YARA copied to `yara-bin`, then agent
  `update-signatures` (freshclam + YARA rules). Degraded is reported
  plainly, never "protected". Linux installer verifies binaries and
  runs signature update after enroll too.
- Agent `which()`: env overrides + known Windows paths, cached.
  `signatureStatus()`: per-engine state; `stale` if ClamAV or YARA
  missing/no DB/>48h; `updatedAt` is the oldest required engine.
- New `GET /api/signatures/status` aggregating agent-reported state;
  never-connected agents are "waiting for installer", never stale
  (Agents banner, fleet health, enrichAgent).

## Delete means deleted (all areas, immediately)

Console delete in any state hard-deletes the record at once (Agents,
Asset Register agent source, fleet/health, search, dashboard
topAgents, licensing counts, compliance and new reports all derive
from `agents[]`) via one `finalizeRemoval()`: persisted tombstone
(agentId/instance/keyHash/certSerial/machineIdHash/hostname/actor),
inventory drop, queued-command + unlock-token purge, cert revoke,
audit alert. No pending-removal ghost. Agent-self routes answer
410 Gone for tombstoned id/key; enrollment with the old key or same
machineId via binding/global credential is refused 410 until an admin
creates a fresh pre-registration (intentional re-deploy works, silent
resurrection does not). Daemon on 410 writes authorized-shutdown,
self-uninstalls service+files, exits; binding token cleared after
enroll. Second delete is idempotent. Historical alerts/reports stay
as evidence; shadow-IT/manual asset rows stay as their own labelled
sources. UI confirms, then refreshes agents + fleet + signatures +
Asset Register.

## Cyverax Nova suite integrations (all eight apps)

Backend connectors added: NovaMDM, Nexus CRM, Nexus Workspace
(health/status), Nova Engine (`in_tree` pin/adapter, no fake remote),
joining HorusSupport, NexusRMM, LightNas, NovaCloud. Aggregate/per-app
status, master-admin config (keys env-only, refused in body),
health-checks, read-only NovaMDM devices + Nexus CRM
contacts/companies/deals proxies (501 not-configured / 502 upstream).
Console Integrations → Cyverax Nova Suite tab: eight cards
(configured/not-configured/in-tree, missing named, last health,
needs-from-Gustavo), admin base-URL/auth/health-path form + test
connection, HorusSupport ticket counts/list/create/comment/status/
sync with queued/not-configured labelled plainly. No suite app is
live-connected until Gustavo deploys it and sets URL + key env;
HorusSupport live sync is unproven against real HorusSupport.

## Compliance: FedRAMP, FERPA, COPPA, CIPA (NOT ASSESSED)

13 frameworks. New four start NOT ASSESSED; scans only evidence
mapped automated checks (FedRAMP = SP 800-53 mapping, parameter
values not assessed; FERPA/COPPA only true safeguard checks; CIPA
only the new real DNS-filtering check). Everything else is manual
controls (NOT ASSESSED until self-attested, unverified, expiring,
tenant-isolated). Applicability is the operator/school determination.
No compliant/certified/authorized wording anywhere. Gaps named:
no FIPS-validated crypto, no 3PAO/ATO, no education-record /
parental-consent / age-screening workflow, filtering efficacy
unassessed.

## Honest limits

Real-Windows double-click test is Gustavo's machine (built/inspected
on Linux). Win/Mac unsigned/un-notarized, mobile untested on real
devices, provider/integration keys pending, not full production.
Trial offerable once Gustavo upgrades/tests his container.

Sidebar: single collapse/expand button at the top next to the Eye of
Horus name (Gustavo); search-bar-side and bottom Collapse Sidebar
buttons removed. Collapsed state is a visible icon rail on every
screen size so that one button stays reachable.

Horus SIEM monitoring (Gustavo): HORUS SOC is criteria/incident/case
only, so a labeled **HORUS SIEM** view (Horus Suite nav, after HORUS
SOC) adds SIEM monitoring — live log/event stream (5s refresh,
pause/resume, search + severity filter, click for raw event),
dashboards (category/host/severity/hour from real events), search/HQL,
alerts, and sources & ingestion health (real pipeline counters,
per-source status/rate/parser errors/last event, dead expected
sources). Data: HSC events + security alerts + /api/data-health.
Empty states say nothing ingested yet; nothing simulated.

Button/route audit: all 43 sidebar views resolve to App cases; no
button without a handler; API paths checked against server routes.
Fixed one dead call: clearNotifications hit a non-existent
/notifications/clear — now marks read via the real
/notifications/read. Client Portal & SOC Ops tabs (portal/users/
reports/soc/mitre) read tenant-scoped APIs with honest empty states.
Desktop: tray/menu-bar logo always present with Protected/Attention/
Offline dot (docs/DESKTOP_TRAY.md), clean status popover, desktop
separate from mobile (mobile shells reuse the mobile web app).

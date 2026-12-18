# Approved additions (2026-12-17)

Eight modules under **Advanced Protection Additions** in the console,
implemented in `server/additions.ts`, `server/additionsMore.ts`, and the
endpoint agent (`agent/eyeofhorus-agent.mjs`). State persists in the
database (`additions_v1` app-state value). No fabricated data: every
module acts on real telemetry/feeds or reports an honest
not-configured / NOT ASSESSED / failed state.

## 1. Ransomware canary + rollback
- `POST /api/additions/canaries/deploy {agentId, dirs?, autoIsolate}` —
  agent plants canary files (default: Documents/Desktop/home), records
  SHA-256, checks every 10s in the daemon.
- Trigger (canary modified/deleted, or ≥20 high-entropy /
  ransomware-extension files changed in 60s in watched dirs) →
  `POST /api/agents/:id/canary-event` → level-15 alert + critical case +
  auto-isolate command when enabled.
- `POST /api/additions/snapshots {agentId, paths}` captures protected
  copies on the agent; `POST /api/additions/snapshots/:id/rollback`
  quarantines current (changed) files and restores, hash-verified.
- **Limits:** canaries detect, they do not prevent encryption of other
  files. Snapshots are agent-local protected copies, not immutable or
  off-host backup; rollback restores only snapshotted paths.

## 2. Identity monitoring (AD / Microsoft 365)
- Connectors: `POST /api/additions/identity/connectors {type: ad|m365|generic, mode: webhook|syslog|poll}`.
  Webhook ingestion at `POST /api/additions/identity/webhook/:id` with
  `x-webhook-secret` (shown once, hash stored). Syslog lines via
  `POST /api/additions/identity/syslog` (Windows Event IDs 4624/4625/
  4720/4728/4732/4756/4672 parsed).
- Detections: impossible travel (coordinates >900 km/h, or country
  change <1h), privilege escalation, dormant account (90d), MFA
  disabled/not-used, brute force (5 fails/10m).
- **Limits:** direct AD/Graph polling needs tenant/domain credentials
  and directory network access; a `poll` connector without credentials
  reports `needs-credentials` and ingests nothing.
- Phase 4C depth: session/token anomalies (same session fingerprint from a
  new IP/device, 3+ concurrent IPs/hour, >12h sessions; raw session ids are
  never stored, only a truncated SHA-256 fingerprint), legacy/basic auth,
  anonymized sign-in, new ASN/user-agent, MFA method downgrade, high-risk
  OAuth scopes, detection velocity (3+ rules/24h). Risk is explainable by
  category with 7-day trend + confidence basis; privileged users score
  x1.5. `GET /api/additions/identity/coverage` maps each detection to the
  fields/source it needs and which sources are needs-credentials.
  Just-in-time privileged access (`/api/additions/identity/privileged-requests`):
  request with justification -> second-admin approve/deny (self-approval
  refused; break-glass alerts+cases) -> time-boxed grant window matched
  against directory privilege events (approved = recorded, unapproved =
  alerted) -> expire/revoke. Granting/removing the role in the directory
  itself needs directory write credentials and is not claimed. Polling
  dedupes by provider externalId; AD summary adds privileged
  password-never-expires / dormant-90d / stale-password-365d counts.
  Verified against local mock M365/Google/AD servers
  (`scripts/identity-mdm-e2e.mjs`, 44/44) — not a real tenant/domain.

## 3. Vulnerability + patch management
- `POST /api/additions/vuln/scan {agentId, ecosystem?, refreshInventory}`
  matches the agent's real package inventory against OSV
  (api.osv.dev querybatch + enrichment). Unknown ecosystem (e.g.
  Windows) → 422, never reported clean.
- `POST /api/additions/vuln/match {packages, feed}` for air-gapped
  local CVE feeds (version-compared).
- `POST /api/additions/vuln/:id/patch` dispatches `patch_package` to the
  agent (apt-get/dnf/yum/apk/brew/winget). Status becomes
  `Patched (agent-verified)` only when the post-patch version reaches
  the fixed version. Record-only patching was removed: `PUT
  /api/vulnerabilities/:id` refuses Patched/Fixed.
- **Limits:** distro backports can cause OSV false positives.

## 4. Dark-web credential monitoring
- Breach-check API (Have I Been Pwned v3 shape): set key via
  `PUT /api/additions/darkweb/config` (admin) or `HIBP_API_KEY`;
  monitor domains; `POST /api/additions/darkweb/check {email|domain}`.
  Exposures raise alert + case.
- **Limits:** without a key → 501 not-configured, nothing checked. No
  dark-web scraping is performed.

## 5. Phishing simulation + training
- Templates (`{{name}}`, `{{link}}`), campaigns with per-target tokens,
  launch via configured SMTP (honest not-sent state without it),
  open/click/report tracking at `/api/phishing/track/:token/*`.
  Landing page is educational and collects **no credentials**.
- Training modules + completion records; per-campaign click/report rates.
- **Limits:** open-pixel tracking depends on mail-client image loading.

## 6. Shadow-IT / asset discovery
- `POST /api/additions/shadow/scan {targets, ports?, authorized:true}` —
  TCP connect scan from the server, capped 512 hosts/32 ports, compared
  against managed agent IPs; unmanaged assets alert.
- `POST /api/additions/shadow/saas-logs {text|lines, allowlist?}` —
  SaaS discovery from supplied DNS/proxy logs.
- **Limits:** server-vantage scan only; not a full internal sweep
  unless the server is on that network.

## 7. Monthly client value report
- `POST /api/additions/reports/generate {client, instanceId, periodDays, emailTo?}`
  from real alerts/cases/endpoints/vulns/compliance/phishing data;
  PDF-ready HTML + Markdown (`/api/additions/reports/:id.html|.md`).
- Schedules (`POST /api/additions/reports/schedules`) run monthly,
  email via SMTP when configured, delivery result recorded honestly.

## 8. Cyber-insurance readiness
- `GET /api/additions/insurance` — evidence-based checks (MFA, EDR
  coverage, patching, backup, training, logging) + attested answers
  (`PUT /api/additions/insurance/answers`) mapped to common carrier
  requirements. Score covers assessed items only; the rest are
  `NOT ASSESSED`, never counted as met. Not a guarantee of insurability.

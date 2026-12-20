# Exposure Risk Prioritization

One prioritized queue over the real findings the console already holds,
surfaced at the top of **HORUS EXPOSURE** (Vulnerability Management & CVEs)
and via `GET /api/exposure/queue`.

## What is in the queue

- **Vulnerability records** — OSV package scans, local-feed matches, and
  operator-entered records (tenant-scoped).
- **Open penetration-test findings** — only when the active suite includes
  penetration testing (or no suite is assigned yet, matching the pentest
  module's own gate). Pentest findings carry no tenant stamp, so they are
  shown only in the default / all-instances scope, never inside a named
  tenant's queue.
- **Unmanaged shadow-IT assets** with open ports from authorized scans.

Closed/patched findings are excluded unless `?includeClosed=true`.

## Scoring (0–100, evidence only)

| Factor | Max | Source |
|---|---|---|
| CISA KEV presence | 25 | Matched against the KEV catalog ingested by the threat feed (`POST /api/threat-feed/refresh`), including the catalog's due date and known-ransomware-campaign flag (21, +4 when ransomware use is known) |
| CVSS / severity | 25 | Recorded numeric CVSS score, or base score computed from a recorded CVSS v2/v3 vector, or the recorded severity word (CRITICAL 25 / HIGH 20 / MEDIUM 13 / LOW 6) |
| FIRST EPSS | 15 | Exploit probability (0–1, next 30 days) fetched keyless from `https://api.first.org/data/v1/epss` per CVE and cached in the DB (24h TTL, `EPSS_TTL_HOURS`); points = EPSS × 15 exactly. The EPSS percentile and model date are shown for context but not double-scored |
| Age vs SLA clock | 15 | First-seen age against the per-instance SLA policy (below); breached 15 / at-risk 11 / ≥50% elapsed 8 / ≥25% 4 / else 2 |
| Asset criticality | 10 | Operator-set per agent (critical 10 / high 7 / medium 4 / low 1) |
| Internet exposure | 10 | Operator-set internet-facing (10), or derived signals labelled by source: agent/inventory reports a public IP (8), shadow scan reached open ports from the console server (5) |

Priority: **P1** ≥ 75 (or KEV + SLA breached), **P2** ≥ 55, **P3** ≥ 35,
else **P4**. Every queue item carries its factor breakdown and an
evidence-completeness percentage.

### Honest unknowns

Unknown inputs score 0 and are reported as unknown — no CVSS score,
EPSS score, criticality, or exposure value is ever invented. EPSS states
are explicit per finding: `available`, `available-stale` (cached value
past TTL or refresh failed, labelled with its fetch date),
`not-available` (FIRST publishes no score for that CVE — re-checked
after 6h, `EPSS_NEGATIVE_TTL_HOURS`), `fetch-failed` (offline/API error
with no cache), `disabled` (`EPSS_DISABLED=true`), and `no-cve`. A
missing EPSS score is never zero risk, and EPSS itself is a probability
estimate, not proof of exploitation. If the KEV catalog has
not been loaded yet, KEV status is `catalog-not-loaded`, not "not
exploited"; absence from a loaded catalog means "not in the catalog",
never "not exploited". A public IP reported by an agent does not prove
inbound internet reachability (NAT/firewall posture is not verified), and
shadow-scan reachability is from the console server's network position.

## SLA clocks and breach alerts

Default remediation policy (days from first seen, per instance,
`PUT /api/exposure/sla-policy`): KEV 14, critical 14, high 30, medium 90,
low 180, unknown severity 30; at-risk window 72 hours. For KEV findings
the due date is the **earlier** of the policy clock and CISA's catalog
due date. Records without a first-seen time report `unknown-age` and no
clock runs (operator-entered records are stamped at entry; backdating is
not accepted).

`POST /api/exposure/sla/check` (and an hourly background sweep,
`EXPOSURE_SLA_INTERVAL_MS`) creates alerts through the normal pipeline
(neural triage, dispatch, auto-case): level 13 / rule `90620` on breach,
level 11 / rule `90621` at risk. Alerting is idempotent per finding +
stage + due date and survives restarts. Reading the queue creates no
alerts.

## API

- `GET /api/exposure/queue?priority=P1&kev=true&breached=true&minEpss=0.1&kind=vulnerability&q=&limit=&includeClosed=true`
  (response carries `weights`, per-item `epss`, and an `epss` meta block:
  source, requested/available/not-available/fetch-failed/stale counts,
  last fetch/OK/error, TTL)
- `GET /api/exposure/epss?cve=CVE-YYYY-NNNN[,CVE-...]` — EPSS lookup (max 200)
- `POST /api/exposure/epss/refresh` — operator force-refresh past TTL,
  for `{ cves: [...] }` or, with no body, every CVE in the caller's queue
- `GET /api/exposure/assets` — agents with their operator-set profile
- `PUT /api/exposure/assets/:agentId` — `{ criticality, internetFacing }`
  (`internetFacing: null` = unknown)
- `PUT /api/exposure/sla-policy` — per-instance SLA days / at-risk hours
- `POST /api/exposure/sla/check` — run the breach/at-risk sweep now

Viewer role is read-only; writes require the `write:remediation` access
policy for non-admin operators. Queue reads require `read:events`.

## Limits

- KEV matching is by exact CVE id; findings without a CVE id cannot match.
- OSV severity words and vectors are only as good as the OSV record;
  distro backports can still cause false-positive vulnerability records.
- Asset criticality and internet-facing are operator assertions; derived
  exposure signals are labelled and are not reachability proof.
- EPSS needs outbound HTTPS to `api.first.org` (keyless) unless scores
  are already cached; offline, uncached CVEs show EPSS not-available.
  `EPSS_API_BASE_URL` can point at a mirror (operator env only; fetches
  still pass the SSRF guard). EPSS covers CVEs FIRST scores — findings
  without a CVE id, or CVEs FIRST has not scored, get no EPSS factor.

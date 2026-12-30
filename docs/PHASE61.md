# Phase 61 (v0.61.0): dashboard to the approved SOC design

Gustavo approved 2026-12-30 ("go ahead anyway") after his updated
server still showed the old dashboard: HORUS COMMAND header, the
full threat map dominating the top, and giant "No data yet" panels.
v0.60 had restyled the shell/sidebar but left `DashboardView` in the
old layout. This phase rebuilds the dashboard itself to the approved
light SOC mock; nothing else was redesigned.

- **Dashboard** (`components/views/DashboardView.tsx`): Apple HIG
  Liquid Glass, "SOC Overview" + subtitle + Live pill, Refresh and
  Create Incident (opens Cases) actions, one compact KPI row —
  Total Alerts (with last-24h count + real sparkline), Critical
  Alerts (severity dot breakdown), Auth Failures, Endpoints Online
  (Sentinel fleet) — then aligned Events Ingested / Alerts by
  Severity (donut) / compact Global Threat Map cards, then Recent
  Incidents (latest stored alerts) + Top Attack Vectors (MITRE
  tactics) + Endpoints by Volume. No invented MTTR, blocked-threat
  counters or analyst roster: the server does not measure those.
- **Compact threat card** (`WorldAttackMap compact`): same real
  verified-feed IOC canvas at card height with plotted/unplotted
  counts and a View Map link; filters, feed health, stream and
  country panels stay in the full Threat Map window. It no longer
  dominates the dashboard and cannot be closed into a stale bar
  there.
- **Empty states**: one compact line per card; KPI values show the
  real stored count (0 on a fresh server), never giant
  "No data yet" text.
- **Server** (`GET /api/dashboard`): adds real `severity` buckets
  (critical ≥12, high 9–11, medium 6–8, low <6), `last24h`,
  `agentsTotal`, `agentsOnline` from scoped stored records.
- **Shell**: slim one-line 2FA banner with a direct My Account
  action; first run follows the system theme (dark/light/system
  segmented control unchanged, saved choice still wins). Complete
  sidebar, exact locked B+C logo (login/favicon/sidebar/PWA/tray/
  Sentinel/GitHub), compact login (max 400px, edge margins) and
  scrollable nav are unchanged from v0.60 and re-verified.
- Invariants unchanged: no fake data, paid per-endpoint, exactly
  2-month trial, no free tier, no 15-device lock in Horus, Oracle
  Horus-system only, Sentinel removal console-only, T&C/legal
  remedies, own-CA internal only, AI severity 1–6 / Gustavo 7+.
  Not full production: Win/Mac unsigned/un-notarized, real-device
  and container upgrade Gustavo-side, keys pending.

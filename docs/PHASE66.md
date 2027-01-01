# Phase 66 (v0.66.0) — Horus Search CSV export + pagination

Every-button/SIEM verification: the route audit (frontend calls vs
server routes) found no remaining dead buttons — the one apparent
miss (`/api/integrations/horus-support/status`) is served by the
templated connector-status route. The real gap was in Horus
Search: Discover could only dump the loaded page as JSON; there
was no way to export the filtered SIEM events as CSV, and the
events list had no offset pagination.

## What changed

- **`GET /api/horus-search/events/export.csv`** (new): CSV of the
  filtered Discover events (search/category/severity), using one
  shared `filterHscEvents` helper with the list endpoint so the
  export cannot drift from what the operator sees. Same instance
  scope as the list, bounded at 5,000 rows, `x-total-count`
  header, attachment filename `eyeofhorus-search-events.csv`.
  Columns: timestamp, id, category, action, outcome, dataset,
  severity level, risk severity/score, host/IP, user/domain,
  process/PID, source/destination IP+port, threat
  indicator/technique/tactic, message. Cells are quoted and
  spreadsheet formula-injection safe (a cell starting with
  `= + - @` or a control character is apostrophe-prefixed, so an
  attacker-controlled log line cannot run as a formula).
- **Offset pagination**: `GET /api/horus-search/events` accepts
  `offset` (bounded) and returns `x-total-count`; the response
  stays a plain array, so existing callers are unchanged.
- **UI**: "Export CSV" button beside "Export JSON" in Horus
  Search, exporting with the current Discover filters and
  surfacing the server's error message on failure. Design
  unchanged; B+C logo, complete sidebar, Dashboard title,
  compact login, 2FA QR untouched.
- **Version/cache-bust:** 0.66.0 everywhere (package, mobile,
  shell, logo/manifest icon bust, service worker cache).

## Verification

`scripts/phase66-search-csv-export-e2e.mjs`
(`npm run test:phase66` after `npm run build`), functional only:
static route/filter/UI/version/sidebar checks; live boot — admin
login, two real ingested records (one with a formula-looking
message, one with quotes/commas), offset pages without overlap
with honest total-count, CSV header/rows/attachment, formula
cell neutralized, no-match export header-only, unauthenticated
export 401. `tsc --noEmit` and production build clean (see PR).

Invariants unchanged: AI severity 1–6 / Gustavo 7+, Oracle
Horus-only (HorusSupport is ticketing), paid per-endpoint with
exactly a 2-month trial, no free tier, no 15-device lock in
Horus, no fake data, own-CA internal trust only, Sentinel
removal from console/SOC only.

## Honest limits

Linux runtime-verified (live server boot in the e2e). Gustavo's
upgraded container is the visual check. Windows/macOS installers
and Sentinel are unsigned/un-notarized and untested on real
machines. Not full production; the 2-month trial is offerable
once Gustavo upgrades and tests his container.

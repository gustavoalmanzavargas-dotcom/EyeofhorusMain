# Phase 63 (v0.63.0) — QR / login / title / cache-bust, every-button + SIEM runtime

Fixes from Gustavo's screenshots of his running console (MFA showed
secret text with no scannable QR, Dashboard still read "SOC
Overview", login card hit the screen edges). Root cause class: the
old QR path was an async canvas/data-URL image that could silently
fail and leave only the manual secret, and an upgraded console could
keep serving the previous version's shell from cache.

## What changed

- **MFA enrollment (My Account):** the QR code is now rendered
  first, large and centered, as inline SVG modules generated
  locally and synchronously (`QRCode.create`) — no canvas, no
  data-URL, no third-party QR service, so the image always paints.
  The manual key and setup URL are hidden behind "Can't scan? Show
  the manual key" as backup only; the secret is no longer displayed
  by default. Starting enrollment again — including the new
  "Generate a new QR code (old one stops working)" button —
  rotates the pending secret server-side, so a previously shown
  QR/key (for example one captured in a screenshot) stops working;
  only the newest code confirms. Recovery codes unchanged (10,
  single-use, shown once).
- **Dashboard vs SOC:** Dashboard page title is "Dashboard"
  (purpose: your security at a glance); SOC is its own separate
  sidebar page with its severity queues (7+ Gustavo, 1–6 AI).
  No "SOC Overview" title remains in any view.
- **Login:** compact card — 360px max width, `calc(100vw - 2rem)`
  with viewport margins so it never touches the edges, smaller
  logo, tighter padding. Design, B+C logo, dark/light/system and
  complete sidebar unchanged.
- **Version / cache-bust:** the app shell (`index.html` and SPA
  fallback) is served `Cache-Control: no-cache`; hashed JS/CSS
  bundles are `immutable`; the service worker cache is versioned
  to 0.63.0, registration uses `updateViaCache: 'none'` + an
  explicit update check on load, and the page reloads once when a
  new worker takes control. An upgraded console therefore shows
  the new version immediately instead of stale screens. Icon /
  manifest / logo URLs carry `?v=0.63.0-bc`.
- **Every-button + SIEM (functional only, no CI/audits):**
  inventory of all console click handlers (no dead/no-op
  handlers), SIEM honest-live states kept (CONNECTING / LIVE /
  STALE / UNREACHABLE, failures never swallowed), and a runtime
  ingest → search proof with an honest-empty check.

## Verification

`scripts/phase63-qr-login-title-every-button-siem-e2e.mjs`
(`npm run test:phase63` after `npm run build`): static checks for
the QR/manual-key/login/title/cache rules plus a live boot —
shell no-cache + bundle immutable headers, served bundle contents,
MFA enroll → re-enroll rotation (old secret code rejected, new
secret confirms, recovery codes issued), login refused without a
code, SIEM ingest found by search, honest empty, SOC case create.

SMTP configuration, branded templates and smart discovery from
v0.62 are unchanged. Invariants unchanged: B+C logo exact,
complete sidebar, dark/light/system, AI severity 1–6 / Gustavo
7+, Oracle Horus-only (HorusSupport is ticketing), paid
per-endpoint with exactly a 2-month trial, no free tier, no
15-device lock in Horus, no fake data, own-CA internal trust
only, Sentinel removal from console/SOC only.

## Honest limits

Linux runtime-verified only. Windows/macOS installers and
Sentinel are unsigned/un-notarized and untested on real machines.
SMTP/integrations go live only with Gustavo's credentials/keys
entered in the GUI. Not full production; the 2-month trial is
offerable once Gustavo upgrades and tests his container.

# Phase 64 (v0.64.0) — Deploy Agent modal typing + Threat Map render/design

Fixes from Gustavo's running console: typing in the "Deploy New
Security Agent" modal closed it, the Dashboard Global Threat Map
card was blank, and the full Threat Map still carried the old
pre-redesign style.

## Root causes

- **Modal typing closes it:** callers pass inline `onClose`
  closures, so the callback identity changed on every render —
  including every keystroke in the agent-name field. The shared
  `Modal` open effect depended on `onClose`, so each keystroke ran
  its cleanup (restore focus to the opener) and then re-ran the
  effect, which focused the close (×) button. The next Space or
  Enter then "clicked" close. The backdrop also closed on any
  click whose release landed outside, so drag-selecting text in
  the input and releasing outside closed the modal too.
- **Blank compact map:** the Dashboard card reused the full Threat
  Map's persisted `horus_threat_map_closed` /
  `horus_threat_map_collapsed` localStorage state. Once the full
  map had been closed or collapsed, the compact card's canvas
  resize/render effects early-returned, so the card stayed blank
  even with real IOCs stored. A centered empty-state panel also
  covered the whole compact map, and the first IOC page could
  carry no coordinates while older stored IOCs did.

## What changed

- **Modal (shared, every window):** latest `onClose` kept in a
  ref; the open effect runs only on open/close. On open, the
  first field is focused so typing works immediately; focus is
  never stolen again while open. Backdrop close requires press
  and release both on the backdrop. Escape still closes; focus
  returns to the opener on close.
- **Deploy Agent modal:** a refused registration (for example no
  license/trial for the workspace — Horus has no free tier) now
  shows the server's message inline in the modal instead of
  failing silently.
- **Dashboard compact Global Threat Map:** never inherits the
  full map's closed/collapsed state; canvas always sizes and
  draws. Fetches a larger IOC page and, if that page has no
  plotted coordinates but more IOCs are stored, merges a
  `geoOnly` page (same filters, deduped) so real IOCs plot
  instead of a blank card. Silent 60s refresh keeps IOCs current.
  Landmass/marker contrast raised in dark and light; markers get
  a white halo. The honest empty state is a small bottom banner
  with the Sync action — the map stays visible behind it. No
  simulated attacks, no invented coordinates: IOCs without
  GeoIP coordinates are counted as unplotted, never placed.
- **Full Threat Map:** rebuilt in the approved Apple HIG Liquid
  Glass design — glass cards at 20px radius, clear "Global
  Threat Map" title (no shouty duplicate header), Apple-blue
  primary actions, pill segmented severity filter, glass filter /
  feed-health / stream / origin-countries panels, glass IOC
  inspector sheet ("Threat IOC details"). Every control kept:
  severity filter, pause/sound/speed/fullscreen/collapse/close,
  server-side IOC filters, per-feed health, sync, stream,
  top origin countries, inspector with block-IP. Dark, light and
  system themes; B+C logo and the complete sidebar unchanged.
- **Version/cache-bust:** 0.64.0 everywhere (package, mobile,
  shell, logo/manifest icon bust, service worker cache), same
  no-cache shell + immutable hashed bundle behavior as v0.63.

## Verification

`scripts/phase64-modal-threatmap-e2e.mjs`
(`npm run test:phase64` after `npm run build`), functional only:
static checks for the modal/map/design/version rules; a real
React + jsdom DOM test that opens the modal with an inline
`onClose`, types `prod k8s 01` keystroke by keystroke, and
asserts the modal stays open with focus and value intact,
press-inside/release-outside does not close, and a real backdrop
press+release closes once; then a live boot — shell/bundle
checks, admin login, honest license refusal on the modal's
register path, honest-empty map data with provenance, a stored
IOC listed but unplotted without coordinates, `geoOnly` page
returning only plotted IOCs, feed-health stats present.

Invariants unchanged: B+C logo exact, complete sidebar,
dark/light/system, AI severity 1–6 / Gustavo 7+, Oracle
Horus-only (HorusSupport is ticketing), paid per-endpoint with
exactly a 2-month trial, no free tier, no 15-device lock in
Horus, no fake data, own-CA internal trust only, Sentinel
removal from console/SOC only.

## Honest limits

Linux runtime-verified (DOM test in jsdom, live server boot);
the map canvas itself was not screenshot-verified in a real
browser in this phase — Gustavo's upgraded container is the
visual check. Windows/macOS installers and Sentinel are
unsigned/un-notarized and untested on real machines. Not full
production; the 2-month trial is offerable once Gustavo
upgrades and tests his container.

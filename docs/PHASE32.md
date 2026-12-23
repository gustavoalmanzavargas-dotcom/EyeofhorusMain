# Phase 32 (v0.32.0): sidebar click no longer jumps to the top

Gustavo's report (2026-12-22): clicking a sidebar item always sends
the sidebar back to the top, losing his place in the long nav.

## Root cause

`NavGroup` and `NavItem` were defined **inside** `Sidebar`'s render
function. Every render therefore created brand-new component types,
and React unmounted/remounted the entire nav subtree instead of
updating it. Renders happen on every sidebar click (App's
`currentView` changes) and every 30 seconds (agent refresh). When
the scrollable `<nav>` lost its children for a commit, the browser
clamped its `scrollTop` to 0 — the sidebar jumped to the top — and
the clicked button's DOM node was destroyed, dropping keyboard
focus to `<body>`.

## Fix (design unchanged)

- `NavGroup`/`NavItem` hoisted to module scope in
  `components/Sidebar.tsx`, receiving state via a small context.
  Same markup, classes, icons, items, and order; DOM nodes now
  persist across renders, so scroll position and focus survive.
- Belt-and-braces scroll preservation: the nav's `scrollTop` is
  saved on scroll (and in `sessionStorage`) and restored in a layout
  effect after view changes, group toggles, collapse/expand, and
  reload — a click can never send the sidebar to the top even if
  content height changes underneath it.
- Group open/closed state (`eoh_sidebar_modules` in localStorage)
  now survives navigation and reloads. First-run defaults are
  exactly the pre-fix defaults.
- No other behavior change: one-click installer with GUI first-admin
  (no token/seeded admin), `https://<ip>:3000`, curl bootstrap in
  the one-liner, 15-device unlicensed lock, Nova Engine v0.2.2 pin,
  username-or-email login, favicon/PWA/mobile, real-source threat
  map, and severity routing (AI 1–6, Gustavo 7+) are untouched.
  Proprietary, all rights reserved, not open source.

## Verification

`scripts/phase32-sidebar-scroll-e2e.mjs` (`npm run test:phase32`)
renders the real `Sidebar` component in jsdom (new dev-only
dependency; shipped bundles install `--omit=dev`, so it never
ships), expands the bottom ADMIN & SETTINGS group, scrolls the nav
to 640, and clicks bottom items. 22/22 pass: scroll preserved,
clicked button is the same DOM node (no remount), focus survives,
`aria-current` moves, group stays expanded and persists, a
simulated scroll clamp is recovered by the restore guard, and a
fresh mount (reload) restores group state and scroll position.

Against the pre-fix `Sidebar.tsx` the same test fails 12 checks —
including DOM-node identity and focus, which is the remount that
clamps real-browser scroll. Honest limit: jsdom has no layout, so
its `scrollTop` is a plain property and does not itself clamp; the
node-identity/focus checks are the proof the remount is gone. A
real-browser visual check on Gustavo's container after upgrade is
still the final confirmation.

## Full-production audit (2026-12-22)

Fixable-in-sandbox gaps found and fixed: the sidebar remount above
(the only nested-component definition in the console shell). The
remaining `501` responses in the server are honest not-configured
refusals (SAML/OIDC/LDAP/Stripe/HIBP/integrations without operator
keys, alerting channels without configuration), not unwired stubs —
retro-hunt, for example, is wired in `server.ts`. Nothing was
faked to close them.

Production-ready claim remains **Linux self-hosted console + Linux
endpoints only**. Still blocking "full production" everywhere, and
not fixable from the sandbox:

- Windows/macOS console installers and agents are
  unsigned/un-notarized and untested on real Windows/Mac hardware
  (needs code-signing cert / Apple Developer ID + real machines).
- Integrations, SAML/OIDC SSO, and MDM are mock-verified only;
  they need real provider keys and IdP registration.
- Public hosting/domain/TLS (beyond the self-signed LAN cert and
  Cloudflare Tunnel support) and 24/7 SOC staffing are operational
  decisions on Gustavo's side.
- His live container upgrade to this release and real-laptop agent
  tests remain his to run; live containers were not touched.

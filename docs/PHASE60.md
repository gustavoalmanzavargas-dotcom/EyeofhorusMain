# Phase 60 (v0.60.0): Liquid Glass redesign + locked B+C logo

Gustavo approved 2026-12-30 from the SOC/SIEM/Hunt/Clients/Oracle/
Intelligence mocks and the merged B+C logo sheet.

- **Design system** (`index.css`): Apple HIG Liquid Glass — SF-style
  type, translucent glass surfaces over a blue/cyan ambient
  gradient, aligned 20px cards, pill selection, Apple-blue primary
  actions, glass toolbar/popovers/modals/toasts, quiet tables.
  Existing views keep real data/behaviour; their shared surfaces
  are restyled so every window, tab and side panel matches.
  Dark, Light and System themes via the toolbar segmented control.
- **Sidebar**: Dashboard, SOC, SIEM, Incidents, Cases, Hunt,
  Automation, Exposure, Assets, Endpoints/Sentinel, Clients,
  Intelligence, Threat Map, Compliance, Integrations, Oracle,
  Reports, Billing, Users, Settings, Help — in that order, logo
  once top-left, only collapse control next to the Cyverax Horus Shield
  name, nav filter, real Sentinel fleet + user footer, real
  critical-alert/endpoint badges. Secondary tools under More tools.
- **New real windows** (`components/views/GlassViews.tsx`): Cases
  (`/api/cases` CRUD), Assets (asset register), Threat Map (live
  verified feeds), Reports (`/api/additions/reports` generate +
  PDF/HTML/MD/JSON/CSV + schedules), Billing (`/api/billing/*` +
  `/api/master/license-status`; paid per-endpoint, exactly
  2-month trial, no free tier, no 15-device lock in Horus), Help.
- **Locked B+C logo**: exact extracted transparent master in
  `assets/eyeofhorus-logo.png.b64` (base64 text — the GitHub
  connector cannot push binaries), never redrawn.
  `scripts/generate-icons.mjs` decodes/downscales it into sidebar/
  login (`/eyeofhorus-logo.png`), favicon, PWA + maskable +
  apple-touch icons, Windows tray `.ico`, Linux hicolor, macOS
  menu-bar + `.icns`, Sentinel status variants, and exact SVG
  wrappers. `docs/assets/eyeofhorus-logo.svg` is the README logo;
  `docs/assets/social-preview.svg` (1280x640) is the GitHub social
  preview asset — GitHub has no API to set it: repo Settings ->
  Social preview -> Edit -> upload a PNG render of that asset.
- Invariants unchanged: Oracle is Horus-system only (not
  ticketing), Sentinel removal console-only, no system optimizer,
  T&C/legal remedies, own-CA internal only, AI severity 1-6 /
  Gustavo 7+. Not full production: Win/Mac unsigned/un-notarized,
  real-device/container upgrade Gustavo-side, keys pending.

- Compact login/home (Gustavo 2026-12-30, his updated server):
  login card max 400px with 20-32px edge margins at every width,
  64px logo; dashboard max 1380px with wider side margins —
  neither touches the screen edges. Exact B+C logo everywhere
  (login/favicon/sidebar/PWA/tray/Sentinel/GitHub), old
  corporate/sapphire shield presets removed, favicon/logo
  cache-busted (`?v=0.60.0-bc`) and service-worker shell cache
  bumped so an upgraded server cannot serve the old favicon.

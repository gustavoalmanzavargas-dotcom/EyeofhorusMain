# Phase 56 (v0.56.0): Horus Sentinel desktop, graph core, Oracle scope

## Horus Sentinel (desktop endpoint app)
- Windows: `agent/packaging/eyeofhorus-tray.ps1` is now the Horus
  Sentinel desktop app — a regular resizable window (~1120x760,
  minimum 900x600, minimize/maximize, taskbar presence, remembers
  size/position), opened by double-clicking the tray logo or the
  Start Menu "Horus Sentinel" entry. Closing minimizes to the tray;
  the real Horus logo (shipped icon assets generated from
  `components/HorusLogo.tsx`, never redrawn) is always in the tray
  with a green Protected / amber Attention / red Offline dot.
- Pages: Status, Protection, Scan, Signatures, Alerts, Settings,
  Advanced Settings, About. All values come from the agent loopback
  API (`GET /api/status`, now including `sentinel` settings/realtime/
  removal state); View alerts opens the real Alerts page; pop-up
  notifications fire on state transitions (toggleable).
- Themes: Dark / Light / System in the Horus logo colors (cyan
  #22D3EE, sky #38BDF8, blue #2563EB on slate #0B0F19).
- Settings: start with Windows (HKCU Run `HorusSentinel`, old
  `EyeOfHorusAgentTray` entry migrated away), notifications,
  minimize-to-tray, theme — real per-user prefs.
- Advanced Settings: Firewall, WebShield, Realtime protection.
  These POST to the agent's header-guarded loopback
  `POST /api/settings`; the elevated agent service applies them
  (Windows Firewall all profiles / macOS socketfilterfw / ufw;
  WebShield suspends and restores the DNS sinkhole list; realtime
  starts/stops the file watchers), persists them in config, and
  reports per-control success or the real error — a failed control
  does not flip. Turning protection off asks for confirmation.
  `POST /api/signatures/update` runs the real signature update
  (single-flight, result in status).
- No System Optimizer. No local uninstall/stop anywhere: removal is
  only from the web console/SOC, tamper-locked (NSIS uninstaller
  still refuses; agent self-uninstalls only on console removal).
- Linux tray and macOS menu-bar carry the Horus Sentinel name/state
  wording; the full resizable window is Windows-first (stated
  honestly — Linux/macOS desktop windows are not claimed).
- Honest limit: inspected/built on Linux, NOT live-tested on real
  Windows; unsigned (SmartScreen expected until code signing).

## Graph database core (`server/graphCore.ts`)
- Bounded (20k nodes / 60k edges per workspace), tenant-scoped
  property graph for attack paths, identity, and assets. Rebuild
  ingests only real stored records (agents, alerts, cases, entity
  profiles) with `props.source` citations; admins can add manual
  nodes/edges. Queries: status/stats/nodes/neighbors, shortest
  directed attack path (BFS; honest `found:false` with reason).
- Deployment: `standalone` (embedded, default), `novacloud`
  (NovaCloud graph service provisions the instance; Horus records
  the endpoint), `hybrid` (embedded + sync). Not hard-coupled:
  standalone needs no NovaCloud; sync without an endpoint reports
  `not-configured` and never fakes success. Sync is HTTPS JSON
  `POST {endpoint}/graph/sync`, bearer token from
  `EOH_GRAPH_SYNC_TOKEN` (never stored in graph state).
- Console: Graph Core tab in Horus Attack Discovery (status,
  rebuild, path query). State persists in the kv store and clears
  on reset-data.

## Oracle AI scope
- Oracle is for the Horus system only (SOC/SIEM, agents, alerts,
  security cases, compliance). Ticketing is HorusSupport,
  integrated both ways: ticket-shaped questions get an explicit
  redirect (`intent: ticketing-redirect`, EN/ES), the case intent no
  longer swallows "ticket", and the Gemini system prompt carries
  the same boundary. Severity policy unchanged (AI 1-6, Gustavo 7+).

## Every-view/button verification
- Static audit in the phase56 e2e: every `<button>` in
  `components/**` + `App.tsx` has an `onClick` or submit type
  (no dead buttons), across all views. Dead/stub behavior found by
  the audit is fixed, not hidden.

## Invariants kept
Design unchanged except Gustavo-directed Sentinel/graph/Oracle
scope; no fake data; paid per-endpoint, exactly 2-month free trial
(one per client ever, then paid same workspace), no free tier, no
15-device lock in Horus (NexusRMM only); T&C/license in-app; own CA
internal trust only; one-click installer unchanged. Not full
production: Windows/macOS unsigned/un-notarized, untested on real
hardware/mobile.

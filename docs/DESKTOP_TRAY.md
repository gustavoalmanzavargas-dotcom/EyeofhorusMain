# Desktop tray / menu-bar logo (v0.32.1)

Gustavo's direction (2026-12-23): the Horus logo on the application
status right bar in Windows — logo always visible in the Windows
tray, a clean, easy desktop endpoint app.

## What shipped

**Windows (primary)** — `agent/packaging/eyeofhorus-tray.ps1`
- The Horus logo itself is always present in the system tray (right
  status bar) while the user is logged in. No more generic shield
  (that remains only as a broken-install fallback if the icon files
  are missing).
- Status dot baked into the logo: **green = Protected**,
  **amber = Attention** (isolated, stale/missing signatures, not
  enrolled, heartbeat failing, detections, suspicious autostart),
  **red = Offline** (agent status service unreachable).
- Multi-size `.ico` (16/20/24/32/40/48/64/128/256, PNG-embedded) per
  state, generated from the logo geometry by
  `scripts/generate-icons.mjs` — no binary blobs in git, every build
  and agent packaging script regenerates them.
- Hover tooltip: `Cyverax Horus Shield - Protected/Attention/Offline - <device>`.
- Left click opens a clean status popover: logo header, big
  Protected/Attention/Offline, device, OS, agent version, last
  heartbeat, last scan, signatures updated, real alerts list, and
  **Scan now / Open console / View alerts** (plus Refresh, Agent
  status page, Close). Buttons disable honestly when the agent is
  offline, there is no console URL, or there are no alerts to view.
- Right-click menu: Open status, Scan now, Open console, Close tray
  icon (agent keeps running). Balloon only on state transitions.
- Autostart at login: HKLM Run from the NSIS installer / console
  Deploy Agent, plus per-user HKCU Run self-heal in the tray itself.
  Single instance per session. The installer and Start Menu shortcut
  carry the Horus logo too, and the tray starts right after install.
- Honest Windows limit: Windows decides whether a tray icon sits on
  the bar or in the overflow (^) area; no supported API can force
  promotion. The icon is always present either way — pin it via
  Settings > Personalization > Taskbar > Other system tray icons.

**Agent status API** — `GET http://127.0.0.1:8917/api/status` now
also serves `state` (protected|attention; offline is tray-side when
unreachable), `alerts[]` derived from live telemetry, `enrolled`,
`consoleUrl`, and `lastHeartbeatAt` recorded from real console
heartbeats (null after a daemon restart until the next heartbeat —
never invented). `POST /api/scan` unchanged.

**macOS** — `eyeofhorus-menubar.js` (JXA, no Xcode/binary needed):
Horus logo always in the menu bar with the same status dot; menu
shows device, agent version, last heartbeat/scan and alerts, with
Scan now / Open console / View alerts / status page. Launched at
login by the existing `com.eyeofhorus.agent.tray` LaunchAgent via
`eyeofhorus-tray.sh`, which falls back to the notification poller if
the menu-bar app cannot run. `.icns` ships in the agent packages.

**Linux** — `eyeofhorus-tray.py` (AppIndicator/StatusIcon): Horus
logo in the tray with status dot, same menu/actions, autostart
`.desktop` at login; the Agent Status launcher now uses
`Icon=eyeofhorus` (hicolor 256/64 installed by .deb, tarball install
and console Deploy Agent) instead of the generic `security-high`.
If PyGObject is missing the tray exits quietly and the launcher
still opens the status page.

**Unchanged:** agent service/daemon, tamper lock (no stop/uninstall
in any tray), 15-device unlicensed lock, one-click installers,
Nova Engine pin, console design.

## Verification

`npm run test:desktop-tray` (`scripts/desktop-tray-e2e.mjs`), 46/46:
icon bytes parsed per state (ICO sizes incl. 256, PNG status-dot
pixels green/amber/red, menu-bar 36px, ICNS container), tray/
menu-bar/launcher wiring, packaging + Deploy Agent icon shipping,
and a live agent against a fake console proving `/api/status`
state/alerts/lastHeartbeatAt/consoleUrl and `POST /api/scan`.

Honest limits: the Windows, macOS and Linux tray GUIs were **not**
run on real Windows/Mac/desktop hardware in the sandbox and the
Windows/macOS packages remain unsigned/un-notarized. First real
check: install the Windows agent, confirm the Horus logo is in the
tray with a green/amber dot, click it for the popover, and pin it
on the taskbar if Windows put it in the overflow area.

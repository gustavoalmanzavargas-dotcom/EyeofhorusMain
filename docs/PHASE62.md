# Phase 62 (v0.62.0): every page clear, SOC queues, 2FA QR, SMTP, honest SIEM

Gustavo approved 2026-12-30/31 ("go ahead") after v0.61 screenshots:
pages confusing/old/empty, Dashboard titled "SOC Overview", SIEM /
Integrations / Compliance still old style, 2FA with no QR, repeated
verify-email prompts, no SMTP GUI, Nova Horizon missing from
Integrations, duplicate Settings.

- **Every page** (`components/UI.tsx` PAGE_META + PageHeader /
  PageShell / KpiCard): title matches the sidebar label exactly, one
  plain purpose line under it, approved Apple Liquid Glass shell
  (`max-w-[1500px] p-5 md:p-7`, glass cards, pill buttons, segmented
  filters) in dark/light/system, KPI cards from real fetched data,
  compact empty states that say what will appear and the first
  action. No ALL-CAPS jargon titles reach the screen. Complete
  sidebar, exact locked B+C logo, compact login (max 400px) and the
  single top collapse control are unchanged.
- **Dashboard**: H1 is "Dashboard" (not "SOC Overview"); the pill
  says "Stored telemetry", not a false Live.
- **SOC**: clear queues — "Needs Gustavo (severity 7+)", "AI
  handling (severity 1–6)", Cases, All alerts — KPI cards click to
  their queue, real alerts/cases only, errors shown (never
  console-swallowed), create-case modal, status change, delete with
  confirm. "Nothing needs Gustavo right now" when the 7+ queue is
  empty.
- **2FA QR** (My Account): numbered steps 1–5, QR code generated
  locally in the browser (secret never sent to a third-party QR
  service) on a white card that scans in dark theme, manual key
  grouped in 4s with copy, setup URL collapsed. Confirm issues 10
  single-use recovery codes (hashes only stored, plaintext shown
  once, copy/download + "I saved these"); login accepts a recovery
  code in place of TOTP and consumes it; regenerate needs password
  + current code and kills the old set; disable clears codes.
- **Verify-email loop fixed**: first admin (and env-seeded admin) is
  verified at creation; existing installs heal the earliest admin
  (console owner) once at boot; unverified + no SMTP shows one quiet
  line, never an amber nag; unverified + SMTP configured shows the
  resend banner; master admin can mark a user verified
  (`POST /api/users/:id/verify-email`, audit-logged).
- **Email (SMTP) GUI** (Integrations > Email): smart discovery —
  known-provider settings (Gmail, Outlook, Yahoo, iCloud, Zoho,
  Proton) or an MX-based suggestion for custom domains, with IMAP
  hints; suggestion only, never auto-saved. SMTP host/port/SSL/
  STARTTLS/username/password/from/recipient form (password
  write-only, masked on read). Branded B+C templates for verify /
  reset / alert / test: editable subject/body with
  `{{link}} {{token}} {{email}}`, live preview with the B+C logo,
  sent as multipart/alternative (plain text + branded HTML; logo
  image only from the operator's own public console URL). Real test
  send reports the actual SMTP result.
- **SIEM honest-live**: per-source `Promise.allSettled`, failures
  named in the error line, last-good data kept and labelled. Badge:
  PAUSED / CONNECTING… / LIVE (only when the events fetch succeeded
  within 10s; "LIVE · no events yet" when empty) / STALE with last
  successful refresh / UNREACHABLE. "Updated" is last success only.
- **Nova Horizon**: 9th suite connector in Integrations
  (`NOVA_HORIZON_URL` / `NOVA_HORIZON_API_KEY`, health/status only,
  honest not-configured until deployed). Nova Horizon is the suite
  entrance on NovaCloud; Horus reports its status and protects it.
  The Horizon → Horus direction lives in the novahorizon repo.
- **Duplicate Settings removed**: sidebar More-tools "System Config"
  and the header profile-menu "System Settings" are gone; the one
  Settings entry remains.
- Invariants unchanged: no fake data, paid per-endpoint, exactly
  2-month trial one per client, no free tier, no 15-device lock in
  Horus, Oracle Horus-system only (HorusSupport is ticketing),
  severity AI 1–6 / Gustavo 7+, Sentinel removal console-only, T&C
  legal remedies, own-CA internal only, threat map real verified
  feeds only. Not full production: Win/Mac unsigned/un-notarized,
  real-device/container upgrade Gustavo-side, suite connectors and
  SMTP live only once Gustavo deploys/configures them.

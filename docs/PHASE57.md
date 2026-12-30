# Phase 57 (v0.57.0): Login-10 + User-11 fixes

From the 2026-12-29 login-checklist / user-number-11 audit. Design
unchanged (minimal fields), no fake data, Terms & Conditions and the
2-month-trial / no-15-device-lock licensing rules untouched,
installer GUI setup unchanged (no token/seed prompt).

## Browser session: localStorage JWT -> HttpOnly cookie

Authentication (password / MFA / SSO proof) is now separate from the
session that follows it. Sign-in (local, LDAP, OIDC/SAML exchange,
invite accept, first-run setup, registration) sets the session as
the `eoh_session` cookie: `HttpOnly`, `SameSite=Lax`, `Path=/`,
`Max-Age` = session TTL (12h default, clamped 1-168h), `Secure`
whenever the request actually arrived over HTTPS (directly or via a
trusted proxy) or `SESSION_COOKIE_SECURE=true`. Plain-HTTP LAN
consoles are not forced Secure, so they keep working.

The web console never stores or reads the session token: the
pre-phase-57 `eoh_auth_token` localStorage copy is deleted on
sign-in/sign-out, and every API call uses
`credentials: 'same-origin'`. Login JSON still carries a token copy
and Bearer auth still works for non-browser API/native clients; the
web client deliberately ignores that copy. Revocation is unchanged
and covers both transports: `token_version` is checked on every
request, so logout, password change, MFA change, disable, and role
change kill every outstanding session. Password/MFA changes rotate
the cookie; logout clears it. Mutating cookie requests are
CSRF-guarded by `SameSite=Lax` plus the existing foreign-Origin
guard. Username-or-email login is preserved.

## Admin two-factor enforcement

An admin account without TOTP enrolled now gets a **restricted
session**: sign-in succeeds (refusing it would lock the console
permanently, since enrollment needs a session), but the API serves
only self-service routes (`/auth/me`, `/auth/account`, profile,
change-password, MFA enrollment, email-verification request, logout)
and refuses everything else with `403 mfaEnrollmentRequired`. The
console routes a restricted admin to My Account with a banner;
enrolling lifts the restriction immediately. Disabling MFA as an
admin re-enters the restricted state. `REQUIRE_ADMIN_2FA=false` is
the documented break-glass opt-out (the repo's older e2e harnesses,
whose fixture admins have no TOTP, set it explicitly; enforcement
itself is proven by the phase-57 e2e).

## Email verification

New `email_verified_at` column (migration 005; existing accounts
start honestly unverified, nothing is backfilled). Verification
uses the same token discipline as password reset: 32 random bytes,
stored only hash-keyed, single-use, latest-link-only, 24-hour
expiry (`EMAIL_VERIFICATION_TTL_MS`, clamped 1min-7days),
rate-limited confirm, link built only from a configured public
console URL. Registration and first-run setup attempt delivery and
report the honest result; My Account shows verified/unverified
state with a resend button; the login card accepts `?verify_token=`
or a pasted token. An OIDC `email_verified=true` claim also marks
the address verified (a false claim was already refused).

**Honest no-SMTP state:** when email delivery is not configured, no
token is minted and the response says so plainly. Verification is
tracked and surfaced, never a sign-in gate, so a no-SMTP console is
never locked out. Real delivery needs Gustavo's SMTP configuration
(Integrations > Email or `SMTP_HOST`); Google/OIDC sign-in likewise
still needs his client ID/secret — the flow is ready, the keys are
his to supply.

## Show/hide password, loading/empty partials

Every password field on the login card (sign-in, setup, reset) has
an eye toggle with `aria-label`/`aria-pressed`, EN/ES. Shared
`LoadingState` / `EmptyState` partials in `components/UI.tsx`
(same design tokens); `Table` gained opt-in `loading` /
`emptyMessage` props, and My Account uses the partials for its
loading and empty-activity states. Views that do not opt in are
unchanged.

## Two-user concurrency (user number 11)

`scripts/phase57-login-user11-e2e.mjs` (40 checks) proves, against
real booted servers: concurrent logins with separate cookie
sessions, concurrent profile edits staying in their own accounts,
one user's password change revoking only their other session,
logout revocation, single-use verification-token and reset-token
races with exactly one winner (delivery through a real local SMTP
sink), and a duplicate-registration race. That race previously
returned 500 for the loser; registration and admin user-creation
now return the same clean 409 as a sequential duplicate.

## Verification

- `tsc --noEmit` clean; `npm run build` clean (Linux).
- Phase-57 e2e: 40/40. My Account e2e 17/17, first-run setup
  32/32.
- i18n check: same 85 pre-existing missing Spanish entries before
  and after; all 18 new strings have Spanish entries.
- `test:security` 31 passed / 11 failed — identical on unmodified
  v0.56.0 main (enrollment license gating), not introduced here.
  Phase-25 e2e has 2 pre-existing syslog-module failures.
- Not claimed: production readiness beyond this Linux build;
  Windows/macOS, real SMTP provider, and Google/OIDC keys remain
  Gustavo-side verification.

## Integrations banner/tab UI fix (2026-12-29 screenshot)

Enterprise Integrations banner: gradient is now opaque
(indigo-950/purple-950/gray-900; the old 40%/30% translucent stops
let the light page wash out the white ENTERPRISE SUITE / Identity &
Connectors / description text), badge/label/description raised to
indigo-100/gray-200/gray-100, and the banner is boxed
(`w-full min-w-0 box-border`, text column `min-w-0 flex-1`) inside
the page margin so its left/bottom edge is not clipped against the
sidebar. The integration tab row now wraps (`flex-wrap`, gap)
instead of `overflow-x-auto`, so AWS / GCP Cloud Connectors is fully
visible with no horizontal scrollbar. Design otherwise unchanged;
Cyverax Nova Suite Horus Support / Nexus RMM Not configured and
environment-only API key wording unchanged. Regression:
`scripts/integrations-banner-ui-check.mjs`.

## Sentinel Linux/macOS parity + signatures + SIEM verification (2026-12-29)

- **Linux:** `agent/packaging/eyeofhorus-tray.py` now opens a regular
  resizable Horus Sentinel Gtk window (1120x760, minimum 900x600)
  with the same pages as Windows — Status, Protection, Scan,
  Signatures, Alerts, Settings (dark/light/system theme),
  Advanced Settings (firewall/WebShield/realtime switches with
  turn-off confirmation; a failed control does not flip), About.
  Closing hides to the tray; the tray logo always stays; the
  Horus Sentinel launcher (`--window`) and autostart entries carry
  the Sentinel name. No System Optimizer, no local uninstall.
- **macOS:** menu-bar app gains "Open Horus Sentinel": a resizable
  NSWindow (1120x760, minimum 900x600) hosting the agent loopback
  Sentinel app in WKWebView; close hides back to the menu bar.
- **Loopback Sentinel app:** the agent status page is now the full
  Sentinel app (same pages/themes/logo colors, real `/api/status`
  telemetry, header-guarded controls, real logo asset at
  `/logo.png`), shared by macOS and the browser status page.
- **Signatures:** per-source real counts + freshness in Sentinel and
  console (`signatures.sources`: ClamAV total signatures from CVD
  headers, YARA counted rules/files, abuse.ch hash count with
  honest not-configured state without a free Auth-Key, built-in
  EICAR). Console `/api/signatures/status` aggregates max real
  count + reporting agents per source (no fleet double-count).
  `updateSignatures` is single-flight across Sentinel button,
  console command, CLI and schedule.
- **Verification:** `scripts/phase57-sentinel-signatures-siem-e2e.mjs`
  — static parity checks, live agent loopback (status sources,
  Sentinel page, settings guard, signature-update single-flight,
  EICAR scan), live console SIEM ingest -> search -> alert,
  every-button audit, only-top sidebar collapse, trial/T&C
  invariants. Honest limits: Gtk window and macOS NSWindow not
  live-tested on a real Linux desktop/Mac in the sandbox;
  Windows/macOS unsigned/un-notarized; not full production.
  Paid per-endpoint, exactly 2-month trial, no free tier, no
  15-device lock in Horus, T&C unchanged.

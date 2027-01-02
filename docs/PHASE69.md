# Phase 69 (v0.69.0) — Cyverax Horus Shield rename + invite-only login

## Rename
- Public product name is now **Cyverax Horus Shield** everywhere public:
  console UI, login, sidebar, page title/meta, PWA manifest/icons
  labels, README/docs, TERMS/LICENSE, installer and Sentinel public
  labels, email templates, tray/menu-bar headers, social preview text.
- The exact approved B+C logo is unchanged (same locked asset,
  `assets/eyeofhorus-logo.png.b64`; geometry never redrawn). Only
  surrounding text/aria labels changed; the social-preview wordmark
  font size shrank so the longer name fits.
- **Horus Sentinel** keeps its name.
- Internal identifiers stay stable for compatibility and are not
  public branding: repository `EyeofhorusMain`, package name
  `eye-of-horus`, asset filenames (`eyeofhorus-logo.png`, agent and
  installer filenames), service/user/path names, `eoh_*` storage keys,
  invite token prefix `eoh_inv_`, and `/api` paths.

## Login fix
- **Public registration removed**: the Register tab is gone from the
  login card and `POST /api/auth/register` now refuses everyone with
  `403 { code: "invite_only" }` — including when the old
  `ALLOW_PUBLIC_SIGNUP` flag or an allowlist entry is present (the flag
  is ignored; compliance/hardening reporting says so honestly).
- Accounts are created only by first-admin GUI setup (zero-admins
  gate, closes permanently) or by accepting an administrator's invite
  (Accept Invite tab / `?invite=` link). Username-or-email login, MFA
  code step + QR enrollment, forgot-password, email verification, and
  OIDC/SAML/LDAP (when configured) are unchanged.
- Smaller, prettier compact login card (340px max, clear of the edges
  at 360/390/1280), approved redesign and exact B+C logo, dark/light/
  system themes.
- **Theme auto-detect**: first visit follows `prefers-color-scheme`
  (System/auto); the Dark/Light/System toggle remains and a stored
  manual choice wins.
- **Language auto-detect, no language tab on login**: detected from
  `navigator.languages`/`navigator.language`, then the Intl locale and
  region (e.g. `es-*`, `*-MX`/`*-ES` → Spanish; `en-*` → English),
  with the Intl time zone as a tiebreak. A stored manual choice from
  the in-app header still wins. Only EN/ES translations exist today,
  so other locales honestly fall back to English.

## Verification
- `scripts/phase69-horus-shield-login-e2e.mjs` (`npm run test:phase69`):
  rename/version/cache-bust, no Register tab or language selector,
  compact card, theme/language detect rules, live boot proving
  register refused (fresh + after setup, old flag set), first-admin
  setup works and closes, invite acceptance works and is single-use,
  username and email login both work, served shell carries the new
  name.
- Licensing unchanged: proprietary, paid per endpoint, exactly
  2-month free trial where issued, no free tier, no 15-device lock
  (that lock is NexusRMM only). Windows/macOS builds remain unsigned /
  un-notarized and untested on real machines; not full production.

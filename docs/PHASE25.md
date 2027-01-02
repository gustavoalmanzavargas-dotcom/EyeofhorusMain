# Phase 25 — login, favicon/PWA, mobile, Cloudflare Tunnel, syslog 514, threat-map real data (v0.26.0)

Triggered by a real install report: the HTTPS console at
`https://<lan-ip>:3000` was fast and `setup-status` answered, but
browser sign-in showed the raw browser error **"Failed to fetch"**,
and the syslog listener failed to bind 514 as the service user.
Diagnosis: the client already used relative same-origin `/api`
paths (no baked-in base URL), so the raw message was a transport
failure surfaced verbatim; the same-origin CORS check compared the
browser Origin against the raw `Host` header, which breaks behind
a Cloudflare Tunnel / reverse proxy whose origin Host differs from
the public hostname; HSTS trusted a raw `X-Forwarded-Proto` header
(spoofable by direct clients); and 514 is privileged, so the
unprivileged service user got `EACCES` with no capability grant and
no fallback.

## Sign-in

- **Username or email**: sign-in accepts the full email, the email
  local part, or a single-token display name, case-insensitively
  (`identifier` field; legacy `email`/`username` still accepted).
  An ambiguous username (same local part on two domains) fails
  with the identical generic 401 as a wrong password — no account
  enumeration — and the operator uses the full email.
- **Lockouts key on the canonical account**, so guessing via the
  username and via the email share one persisted pair bucket;
  unresolved identifiers lock out identically.
- **Friendly errors, never raw**: network failures and non-JSON
  proxy responses surface an actionable message ("Could not reach
  the Cyverax Horus Shield server… check network/VPN/Cloudflare Tunnel"),
  with a 20 s request timeout. The shipped bundle contains no
  "Failed to fetch" string (asserted in the phase-25 E2E).
- **MFA code step** in the sign-in form when the server answers
  `mfaRequired` (previously there was no way to enter a code).

## Cloudflare Tunnel / reverse proxy (`server/proxy.ts`, `docs/CLOUDFLARE.md`)

- `CLOUDFLARE_TUNNEL=true` trusts forwarded host/proto/IP from
  **loopback only** (cloudflared beside the console); explicit
  `TRUST_PROXY` still wins. Direct LAN clients cannot spoof.
- Same-origin CORS and the new **Origin/CSRF guard** (mutating
  `/api` requests with a foreign Origin are refused 403; SAML
  ACS/SLO exempt, they authenticate by signed assertion) compare
  against the forwarded-aware effective host, so sign-in works on
  the tunnel hostname even with an origin Host override, with no
  `CORS_ORIGINS` entry needed.
- **HSTS** now keys off `req.secure` only — direct TLS, or
  forwarded proto from a *trusted* proxy. A spoofed header from a
  direct client no longer pins HSTS.
- **Generated links** (agent downloads, client invites, phishing
  tracking, master licensing) use `PUBLIC_BASE_URL` or the
  validated effective origin, never a raw Host header.
- The console uses polling, not WebSockets; tunnels pass upgrades
  through regardless. Syslog UDP and agent addressing notes are in
  `docs/CLOUDFLARE.md`.

## Favicon / PWA / mobile

- Logo-derived favicon (SVG + ICO + PNG), `manifest.webmanifest`
  (standalone, theme/background, 192/512 `any` + 512 `maskable`
  icons), apple-touch-icon, theme-color (dark/light), and a
  conservative service worker: `/api/*` is never cached,
  navigations are network-first, only shell assets are cached.
  PNG/ICO icons are generated at build time from the
  `HorusLogo.tsx` geometry by `scripts/generate-icons.mjs`
  (zero dependencies; no binary blobs in the repo).
- Mobile: off-canvas navigation with backdrop below `md`,
  full-width content, shrinking header search, viewport-capped
  dropdowns, `100dvh` + safe-area insets, 16 px form text (no iOS
  focus zoom), larger touch targets. Desktop design unchanged.

## Syslog 514

- systemd installs grant `AmbientCapabilities` +
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` to the service
  user (and drop `NoNewPrivileges`, which would clear ambient
  caps). Direct/container installs get `setcap` on the bundled
  Node binary after the final chmod pass. Docker Compose adds
  the container-scoped `ip_unprivileged_port_start=0` sysctl.
- If the grant is unavailable, the listener **falls back to 5514**
  (`SYSLOG_FALLBACK_PORT`, 0 disables) and reports
  `requestedPort`/`fallback`/error honestly in status, logs, and
  System Config — ingestion keeps working, never silently dead.

## Verification

- Phase-25 E2E 38/38: username/email/case/legacy sign-in,
  ambiguous-username generic failure, canonical lockout across
  username→email, Origin guard (foreign 403, same-origin allowed,
  spoofed forwarded host ignored without trust), HSTS spoof
  resistance, manifest/icons/favicon/SW serving + content types,
  friendly-error bundle check, syslog status in config, tunnel
  setup+login via public hostname with localhost origin Host,
  HSTS + real client IP behind the tunnel, and the 514→5514
  fallback proven as user `nobody` with a live message received
  on the fallback port.
- Regressions: phase-23 HTTPS 28/28, phase-21 lockout 15/15,
  phase-24 rate buckets 24/24, first-run setup 30/30, security
  regression 42/42, SAML 20/20, my-account/MFA 17/17, typecheck,
  production build, i18n clean.

## Threat map: real data only (Gustavo, 2026-12-21)

- No simulated attacks and no invented geography: country-centroid
  plotting removed — a marker exists only where ip-api.com returned
  real coordinates; country-only IOCs are listed with lat/lng null
  and `geoAccuracy: "country-only"` (legacy centroid points are
  stripped by the API). No target/arc/intercept is drawn; pulses
  cycle stored IOCs and the overlay says so.
- Source + timestamp + freshness on the map: header/overlay/per-feed
  health strip from the new `dataProvenance`/`feedHealth` envelope
  (sources actually present, last successful update, per-feed
  stale/down/not-configured with real errors), honest empty state
  with a working **Sync verified feeds** button (it now actually
  POSTs the refresh and reports per-feed results), `STALE FEED
  DATA` badge instead of pretending live.
- CISA KEV + FIRST EPSS context beside the map (catalog count,
  latest dateAdded, highest EPSS in the newest-KEV sample with model
  date); CVEs are never plotted. Scheduled auto-refresh (default
  every 6 h, `THREAT_FEED_AUTO_REFRESH=false` to disable) so the map
  does not silently go stale. Dead browser-direct feed service
  removed. Detail: docs/THREAT-MAP.md.

## Honest limits

- PWA install prompts need a secure context (HTTPS console,
  localhost, or tunnel hostname); plain-HTTP LAN installs get the
  favicon/manifest but no service worker.
- The tunnel path is verified against forwarded-header simulation
  on localhost, not a live Cloudflare account; `cloudflared`
  itself is operator-installed.
- Windows/macOS installers/agents remain unsigned/un-notarized and
  untested on real machines, as before. Syslog 514 on macOS still
  needs privilege (launchd runs as root for system installs) or
  the 5514 fallback; Windows services can bind 514 directly.
- Threat-map GeoIP is ip-api.com's estimate, not a device location;
  feeds need outbound HTTPS (air-gapped installs show empty/stale
  honestly). EPSS sample is the 25 newest KEV CVEs.
- Design unchanged otherwise; 15-device unlicensed lock, code
  protection, rate limits, one-click GUI first-admin, and
  HTTPS-by-default untouched.

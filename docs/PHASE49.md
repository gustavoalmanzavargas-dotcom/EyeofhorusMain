# Phase 49 — Trial-expiry warnings + forgot password (v0.49.0)

Design unchanged. No fake data.

Phase 48 trials stopped service at expiry with no advance warning,
and there was no self-service password reset. Both bite the first
real trial client: surprise cutoff, and a locked-out client admin
needing the master to reset them manually.

## Trial-expiry lifecycle notifications

- The hourly trial sweep (plus lazy checks on trial-status reads)
  emails warnings at **14, 7 and 1 day(s) remaining** and once
  **expired**, via the real SMTP client (`server/siem/alerting.ts`
  `sendEmail`, integrations email / `SMTP_*` config). Only the most
  urgent due threshold fires — a trial created or backdated inside
  a window gets that window's notice, not a stack of stale ones.
- Recipients: the master admin email (`systemConfig.adminEmail`,
  falling back to the configured alert recipient) plus the client
  workspace's enabled admin users, one email each (addresses are
  not disclosed to each other, and are never stored — only a count
  and SHA-256 hashes of delivered recipients).
- Delivery state is persisted per trial + threshold + expiry date:
  a delivered threshold never re-sends (including across restarts);
  an extension changes the expiry date and **re-arms** thresholds
  for the new date; conversion or revocation cancels pending
  notices. A partial delivery retries only the recipients who did
  not get it.
- Honest not-configured: if the SMTP host or all recipients are
  missing, the attempt is recorded as `not_configured` and exposed
  in the trial status API (`trial.notifications[]`, also shown in
  the Suites license banner) so it is visible the warning did
  **not** go out; it is retried on later sweeps (hourly by default,
  `TRIAL_NOTICE_RETRY_MS`) once configured. SMTP refusals record
  `failed` the same way. Nothing is ever claimed sent that was not.
- Audit: `trial_expiry_warning` / `trial_expired_notice` with
  threshold, recipient count and delivery result, in the master
  audit and license history. Email body (EN/ES) carries only the
  client name, expiry date, days remaining, endpoint count and the
  convert instruction — no pricing or private business detail.

## Self-service password reset

- Login screen: **Forgot password?** (EN/ES) → request form, and a
  reset form reached from the emailed link (`?reset_token=…`,
  stripped from the address bar after reading) or by pasting the
  token. Same card/design as sign-in.
- `POST /api/auth/password-reset/request {identifier}`:
  enumeration-safe — the identical generic 202 body whether the
  account exists, is disabled, SMTP is unconfigured, the workspace
  trial has expired, or the request is rate-limited (5 per
  IP+identifier and 20 per IP per 15 minutes, persisted buckets).
  Minting/sending happens after the response so timing does not
  enumerate. Identifier cap 254 (phase 42).
- Token: 32 random bytes, only its SHA-256 hash stored (ephemeral
  store: hashed key, encrypted value), **1-hour expiry**
  (`PASSWORD_RESET_TTL_MS`), single-use, bounded store (1,000,
  expired pruned, fail closed), restart-safe. A newer request
  invalidates earlier links for the same account. Tokens are
  minted only when SMTP is deliverable; an undelivered token is
  deleted. The email link uses only a configured public console
  URL (`PUBLIC_URL` / `PUBLIC_BASE_URL`) — never the Host header
  (host-header poisoning); without one, the email carries the token
  plus plain instructions.
- `POST /api/auth/password-reset/confirm {token, newPassword}`:
  password policy enforced (operator minimum, 1024 cap phase 41)
  without burning the token on a policy refusal; confirm is
  rate-limited per IP. Success hashes with argon2, bumps
  `tokenVersion` (all sessions revoked), and clears the account's
  login lockout on every address (per-account cleared-at marker;
  pre-reset failures stop counting, new failures start a fresh
  window). MFA enrollment is unchanged — reset never bypasses MFA
  at login, and an expired-trial client can reset but login stays
  blocked by the phase 48 trial gate.
- Audit: `password_reset_requested` / `password_reset_sent` /
  `password_reset_not_configured` / `password_reset_delivery_failed`
  / `password_reset_rate_limited` / `password_reset_completed`
  (never the token or password).
- EN/ES: all new UI strings translated; the 22 previously missing
  Spanish entries (phase 48 trial banner + own-CA settings) were
  also filled, so `npm run i18n-check` passes again.

## Verified

`scripts/phase49-trial-notices-reset-e2e.mjs` (33 checks, booted
server + local mock SMTP, restarts): not-configured recorded and
visible then delivered once SMTP configured to master + client
admin, 14/7/1/expired thresholds, dedup across sweeps and restart,
extension re-arm, conversion stops notices, audit actions;
enumeration-safe reset responses, token email without invented
URL, weak-password refusal, single-use, session revocation,
newer-link invalidation, lockout cleared, expired-trial login
still blocked, rate limit, token survives restart, expired token
refused. Regression: phase 48 (42 checks) and phase 46 (66 checks)
pass; `tsc --noEmit` and `i18n-check` pass.

## Limits unchanged

SMTP must be configured by the operator for warnings/resets to
actually send (the console now says so honestly when it is not).
Windows/macOS unsigned and untested on real hardware, own CA is
internal trust only (not SmartScreen/Gatekeeper), integration
keys/IdP/APNs/FCM/signing pending, mobile untested on real
devices, not full production. Desktop agent+tray separate from
mobile; Android/iPhone shells reuse the mobile web build.

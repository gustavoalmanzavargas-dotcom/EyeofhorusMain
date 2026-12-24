# Phase 36 — server timeouts, agent status-UI guard, syslog TCP bounds (v0.36.0)

Design unchanged; no UI change. Closes sandbox-fixable production
gaps found auditing every listening socket in the product.

## Console HTTP(S) server (`server/hardening.ts`, `applyServerTimeouts`)

Node defaults left a slowloris client 60 s to drip headers and 300 s
to drip a request body, with unlimited concurrent connections and up
to 2000 headers. Now bounded (env-tunable, see `.env.example`):
headers 30 s, whole request 120 s, keep-alive 5 s, socket inactivity
120 s, max 100 headers, max 1000 concurrent connections
(`HTTP_MAX_CONNECTIONS=0` = unlimited for very large fleets).
`requestTimeout` bounds receiving the request, not sending a large
download; the socket timeout is inactivity, so flowing
downloads/exports are unaffected. There is no SSE/long-poll surface.
Malformed/oversized-header requests get a plain `400` + close and a
log line instead of a silent destroy. Node's own
`headersTimeout`/`requestTimeout` do not cut a byte-at-a-time drip
(verified on Node 24 — each drip resets socket inactivity), so
per-socket deadlines are enforced explicitly: complete headers
within the headers budget of connect (TLS handshake included) and
of each keep-alive response, complete body within the request
budget. The agent status UI and update server enforce the same
deadlines.

## Agent local status UI (`127.0.0.1:8917`)

Loopback bind alone did not stop a web page the user visits from
reaching this UI: a cross-origin form/fetch could `POST /api/scan`
(CSRF), and DNS rebinding could read `/api/status` (hostname, console
URL, protection state). Now:

- `Host` must be loopback (`127.0.0.1`/`localhost`/`[::1]`, with the
  status port) — a rebinding attack sends the attacker's hostname.
- Any `Origin` header must be the status UI's own origin.
- `POST /api/scan` requires `X-Eyeofhorus-Status: 1` — a cross-origin
  simple request cannot set a custom header, and its preflight gets
  no CORS grant. The status page and all tray/menu-bar clients
  (Linux Python, Windows PowerShell, macOS menu bar) send it.
- Security headers (`nosniff`, frame-deny, no-referrer, no-store,
  CSP on the page), GET-only status/page routes, HTML-escaped
  hostname/console/agent-id interpolation, and server
  timeouts/connection cap (32).

Note: a local process running as the user can still call the status
UI — that is the same trust level as the tray itself; this closes
the browser/rebinding path, not local-user access.

## Syslog TCP + update server

- Syslog TCP connections idle/dripping past `SYSLOG_TCP_IDLE_MS`
  (default 10 min) are disconnected so they cannot hold one of the
  100 connection slots forever; a single chunk over 1 MiB is refused
  before buffering. Legit senders reconnect transparently.
- The standalone update server gets the same header/request/socket
  timeouts, 100-header cap, and a 256-connection cap.

## Release hygiene

- `installer/linux/build.sh` and `installer/windows/build.sh` default
  `VERSION` from `package.json` (was stale `0.27.0`, so a manual
  build shipped mislabeled bundles); `package-lock.json` root
  version synced; README installer links updated to v0.36.0.

## Honest limits (unchanged)

Windows/macOS installers/agents are unsigned/un-notarized and still
need real-machine test runs; the own CA is internal trust only (no
SmartScreen/Gatekeeper); integrations remain not-configured until
their URLs/keys are provided.

## Tests

`npm run test:phase36` (`scripts/phase36-server-timeouts-agent-status-e2e.mjs`):
booted console with short timeouts (slowloris header drip cut,
oversized header count refused, normal health/login-surface traffic
unaffected), live agent status UI (foreign Host 403, cross-origin
Origin 403, scan without header 403, scan with header 202, status
200), tray clients carry the header, syslog TCP idle disconnect +
oversize-chunk refusal on the booted server, update-server timeout
properties, installer version defaults. Plus `test:security`,
`test:phase35`, `test:phase33`, desktop-tray e2e.

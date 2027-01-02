# Signed firewall blocklist feed (phase 7A)

Cyverax Horus Shield serves its current IP/CIDR blocklist — threat-feed IOCs plus
the per-instance IP blacklist — as a **signed, auto-pollable feed** that
a pfSense/OPNsense URL-table alias scheduler, or a cron job on a Linux
host, can fetch without an operator session.

This is still **export-only**: Cyverax Horus Shield serves a signed file; the
firewall/host that polls it applies it. Nothing pushes rules to a
perimeter device, and no block is claimed enforced until the polling
device loads the file.

## Issue a feed token (admin)

Console: **CDB Lists & IP Blacklist** → *Signed firewall feed* card, or
the API (admin session required; operators/viewers cannot issue tokens):

```sh
curl -X POST https://horus.example.com/api/perimeter/blocklist/feeds \
  -H "Authorization: Bearer <admin-session-token>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"edge-fw-1","format":"pfsense","source":"both","expiresInDays":365}'
```

The response contains the token and a ready-to-paste `feedUrl`
**exactly once**; only its SHA-256 hash is stored. A token is bound to
one instance plus a fixed `source` (`iocs` | `blacklist` | `both`) and
`minConfidence`. The poller may choose a rendering format per request
but cannot widen source/confidence/instance, and cannot re-include
non-public ranges — those requests fail with `400`.

Manage tokens with `GET /api/perimeter/blocklist/feeds`,
`POST /api/perimeter/blocklist/feeds/:id/rotate` (old token dies
immediately), and `DELETE /api/perimeter/blocklist/feeds/:id` (revoke).

## Poll the feed

```
GET /api/perimeter/blocklist/feed[/:format]
```

Formats: `pfsense`, `opnsense`, `iptables` (ipset script), `nftables`,
`plain`, `json`. Authenticate with any one of:

- `Authorization: Bearer eoh_feed_...` (preferred),
- `x-feed-token: eoh_feed_...`,
- `?token=eoh_feed_...` — for pfSense/OPNsense URL tables, which
  cannot set headers. **HTTPS only**: a query token over plain HTTP is
  visible on the wire and in proxy logs. (Cyverax Horus Shield's own request log
  never records query strings, and audit entries never contain tokens.)

### pfSense / OPNsense

Create a URL Table (IPs) alias pointing at
`https://horus.example.com/api/perimeter/blocklist/feed/pfsense?token=eoh_feed_...`
(pfSense) or `.../feed/opnsense?token=...` (OPNsense), set the alias
update frequency, and reference the alias in a block rule. `#` comment
header lines are ignored by both.

### Linux cron (iptables/ipset or nftables)

```sh
# /etc/cron.d/eyeofhorus-blocklist -- verify before applying
*/15 * * * * root EYEOFHORUS_FEED_TOKEN=eoh_feed_... \
  node /opt/eyeofhorus/scripts/verify-blocklist-feed.mjs \
    --url https://horus.example.com/api/perimeter/blocklist/feed/iptables \
    --public-key-file /etc/eyeofhorus/blocklist-signing-key.pem \
    --out /tmp/eyeofhorus-blocklist.sh && sh /tmp/eyeofhorus-blocklist.sh
```

Review the rendered script once before scheduling it; it creates and
flushes the `eyeofhorus_block` ipset and inserts INPUT/FORWARD DROP
rules if missing. The nftables format replaces table `inet eyeofhorus`
(`nft -f file`).

## Conditional GET (ETag)

Responses carry a strong `ETag` (the body's SHA-256), `Last-Modified`,
and `Cache-Control: private, max-age=60, must-revalidate`. The body is
only re-rendered when the entry set actually changes, so sending
`If-None-Match: <etag>` (or `If-Modified-Since`) returns `304` with no
body between IOC refreshes. Poll every 5–15 minutes; the defaults
allow 60 requests/minute per token.

## Signature verification

Every `200` and `304` response carries:

- `X-Eyeofhorus-Signature: ed25519=<base64>` — Ed25519 signature over
  the **exact response body bytes**,
- `X-Eyeofhorus-Key-Id` — SHA-256 fingerprint of the public key,
- `X-Eyeofhorus-Content-SHA256` — body hash (also the ETag),
- `X-Blocklist-Included` / `X-Blocklist-Skipped` entry counts.

Get the public key once, as an authenticated operator, and pin it
out-of-band on each poller:

```sh
curl https://horus.example.com/api/perimeter/blocklist/signing-key \
  -H "Authorization: Bearer <operator-session-token>"
# -> { "algorithm": "Ed25519", "keyId": "...", "publicKeyPem": "..." }
```

Verify with the shipped zero-dependency script (Node ≥ 18), as in the
cron example above, or any Ed25519 verifier over the raw body. Do not
fetch the public key from the same unauthenticated channel as the feed.

### Key custody and rotation

By default the Ed25519 private key is generated once and persisted with
the rest of the server state in the database — protect database backups
accordingly. For operator custody, supply your own key via
`BLOCKLIST_FEED_SIGNING_KEY` (PKCS#8 PEM; `\n`-escaped single-line form
accepted). `POST /api/perimeter/blocklist/signing-key/rotate` (admin)
replaces a stored key; previously distributed public keys then stop
verifying, so redistribute the new public key to pollers first.

## What is excluded, always

- Whitelisted addresses — including a CIDR that merely **covers** a
  whitelisted host (the whole prefix is skipped; a firewall set cannot
  carve holes in a prefix).
- Non-public ranges (RFC1918, loopback, link-local, CGNAT,
  documentation, benchmark, multicast, reserved; IPv6 ULA, link-local,
  loopback, multicast, documentation, discard/Teredo/6to4) — including
  CIDRs that merely **overlap** them. IPv4 and IPv6 indicators are both
  served, canonicalized; the iptables format emits an `inet6` ipset +
  `ip6tables` rules and nftables an `ipv6_addr` set for IPv6 entries.
- Expired IOCs, IOCs below the token's `minConfidence`, and non-IP
  indicators (domain/URL/hash/CVE), which an IP firewall cannot
  enforce. Skips are counted in `X-Blocklist-Skipped`, never silent.
- Other instances' blacklists/whitelists. (The IOC store itself is
  deployment-global; per-instance scoping applies to the IP lists.)

## Rate limits and audit

Per-minute fixed windows (in-process; they multiply by replica count
behind a load balancer — rate-limit at the reverse proxy too if you run
replicas):

| Limit | Env | Default |
|---|---|---|
| Per feed token | `BLOCKLIST_FEED_RATE_LIMIT_PER_MIN` | 60 |
| Per client IP (feed route) | `BLOCKLIST_FEED_IP_RATE_LIMIT_PER_MIN` | 240 |
| Failed auth per client IP | `BLOCKLIST_FEED_AUTH_FAILURE_LIMIT_PER_MIN` | 30 |

Exceeding a limit returns `429` with `Retry-After`. Token creation,
rotation, revocation, every fetch (`200` and `304`), auth failures, and
rate limiting are written to the operator audit log
(`perimeter.blocklist.feed.*`), scoped to the token's instance, without
token values.

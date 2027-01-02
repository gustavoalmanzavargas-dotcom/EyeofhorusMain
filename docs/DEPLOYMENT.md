# Deployment modes — Horus outside your network

Cyverax Horus Shield works the same on a LAN, on your own domain, behind any
reverse proxy, through a Cloudflare Tunnel, or on any VPS/cloud
provider. There are no LAN-only assumptions: agents poll the console
over HTTPS (no websockets to proxy), generated links use
`PUBLIC_BASE_URL`, and forwarded headers are honoured only from
proxies you explicitly trust.

> **Before exposing any public hostname:** finish first-run setup
> (create the first administrator in the web UI) first. Whoever opens
> an unconfigured console first can claim that account.

`GET /api/metrics` reports the active mode under `deployment`
(`direct` / `cloudflare-tunnel` / `reverse-proxy`, plus how agents
verify TLS), so you can confirm what the server believes.

## Mode 1 — Direct (LAN / VPN / VPS with its own certificate)

Default one-click install: console at `https://<ip>:3000` with a
self-signed certificate. Agents pin that certificate (the Deploy
Agent script embeds the pin; a pin mismatch refuses to send
credentials). With a CA-issued cert (`EYEOFHORUS_TLS_CERT` /
`EYEOFHORUS_TLS_KEY` pointing at a real pair) agents use normal CA
verification and no pin is embedded. No proxy env needed. Do not
expose the self-signed console port directly to the internet —
use Mode 2 or 3 for a public hostname.

## Mode 2 — Own domain behind a reverse proxy (any provider)

Terminate public TLS at your proxy (nginx, Caddy, Traefik, a cloud
load balancer — anything), forward to the console, and set:

```bash
TRUST_PROXY=loopback          # or the proxy's IP/subnet, e.g. 172.18.0.0/16
PUBLIC_BASE_URL=https://horus.example.com
```

`TRUST_PROXY` accepts a comma-separated list of proxy IPs/subnets
(`loopback`, `linklocal`, `uniquelocal` also work). List form is the
secure form: forwarded headers (`X-Forwarded-Host/-Proto/-For`) are
honoured **only** when the socket peer is in that list, so a direct
client cannot spoof its host/scheme/IP. `TRUST_PROXY=1` (hop count)
also works but cannot identify the proxy by address — with that
form, firewall the console port so only the proxy can reach it.

Your proxy must forward `Host`, `X-Forwarded-Host`,
`X-Forwarded-Proto` and `X-Forwarded-For`. Example (nginx):

```nginx
server {
  listen 443 ssl;
  server_name horus.example.com;
  # ssl_certificate ... (Let's Encrypt etc.)
  location / {
    proxy_pass https://127.0.0.1:3000;
    proxy_ssl_verify off;  # self-signed origin cert, same host
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
  }
}
```

Caddy needs no header config (it sets forwarded headers itself);
just `reverse_proxy https://127.0.0.1:3000 { transport http { tls_insecure_skip_verify } }`
for the self-signed origin, plus the two env vars above.

**Agent enrollment through the public hostname:** with
`PUBLIC_BASE_URL=https://…` set in a proxy/tunnel mode, Deploy Agent
scripts no longer embed the local self-signed pin — agents enroll
against `https://horus.example.com` with normal CA verification
(the certificate they actually see). `EYEOFHORUS_AGENT_PIN=always`
forces pin embedding (only correct if your proxy passes the console
certificate through untouched); `=never` forces CA verification.

## Mode 3 — Cloudflare Tunnel

See [CLOUDFLARE.md](CLOUDFLARE.md). Short form:

```bash
CLOUDFLARE_TUNNEL=true
PUBLIC_BASE_URL=https://horus.example.com
```

Tunnel mode trusts forwarded headers from loopback only
(`cloudflared` runs beside the console); a LAN client connecting
directly cannot spoof them. Agent enrollment through the tunnel
hostname uses CA verification as in Mode 2.

## Notes that apply to every mode

- **No websockets:** console and agents use HTTPS request/poll, so
  any HTTP reverse proxy or tunnel works without upgrade config.
- **Syslog** (UDP/TCP 514, fallback 5514) is a separate listener —
  tunnels/proxies for HTTP do not carry it; keep it on the LAN/VPN
  or forward it explicitly at the network layer.
- **HSTS** is only sent when the effective scheme is trusted HTTPS;
  a spoofed `X-Forwarded-Proto` from an untrusted peer cannot pin it.
- **Origin/CSRF guard** compares the browser Origin against the
  effective (forwarded-aware, peer-checked) host, so same-origin
  sign-in works identically on LAN IP, proxy hostname and tunnel
  hostname, while foreign origins are refused.
- **Generated links** (invites, feed URLs, OIDC/SAML callbacks) use
  `PUBLIC_BASE_URL` when set — set it in every public mode.

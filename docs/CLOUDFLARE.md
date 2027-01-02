# Cloudflare Tunnel support

Cyverax Horus Shield can be reached through a [Cloudflare
Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/)
(`cloudflared`) so the console gets a public hostname with a real
certificate — no inbound ports opened, and the PWA/service worker
and WebAuthn-style secure-context features work as they do on
`https://<lan-ip>:3000`. Direct LAN access keeps working at the
same time; nothing about the one-click install changes.

> **Before you expose the tunnel:** finish first-run setup (create
> the first administrator in the web UI) *before* the public
> hostname resolves. Whoever opens an unconfigured console first
> can claim that account. Consider putting
> [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/policies/access/)
> in front of the hostname as a second gate.

## 1. Point the tunnel at the console

`cloudflared` runs on the same host/container network as Eye of
Horus and forwards the public hostname to the local console port.
The installed console serves HTTPS with a self-signed certificate,
so the origin connection needs `noTLSVerify` (the tunnel-to-origin
hop stays on the host; Cloudflare terminates the public TLS):

```yaml
# ~/.cloudflared/config.yml
tunnel: <tunnel-id>
credentials-file: /etc/cloudflared/<tunnel-id>.json
ingress:
  - hostname: horus.example.com
    service: https://localhost:3000
    originRequest:
      noTLSVerify: true   # self-signed origin certificate
  - service: http_status:404
```

Alternatively install with `--no-tls` and use
`service: http://localhost:3000` — only do that when the console
port is not reachable from the LAN, because plain HTTP would then
be exposed locally too. The HTTPS origin above is the recommended
default: LAN access stays encrypted and certificate-pinned for
agents either way.

WebSockets: the console uses HTTP polling (no WebSocket channel),
and Cloudflare Tunnel passes upgrade requests through, so nothing
extra is required if a future surface adds one. Long-lived agent
polling and large uploads follow normal Cloudflare proxy limits;
agent enrollment/heartbeat traffic is small JSON.

## 2. Tell Cyverax Horus Shield it is behind the tunnel

Add to the console environment (`/etc/eyeofhorus/eyeofhorus.env`
for a system install, `<prefix>/etc/eyeofhorus.env` for a prefix
install, or your compose/`docker run` environment) and restart
(`eyeofhorusctl restart`):

```ini
CLOUDFLARE_TUNNEL=true
PUBLIC_BASE_URL=https://horus.example.com
```

What this does:

- **Forwarded headers are trusted from loopback only.**
  `CLOUDFLARE_TUNNEL=true` trusts `X-Forwarded-For/-Proto/-Host`
  only when the connection comes from the same host (cloudflared),
  so a LAN client connecting directly cannot spoof its IP, scheme,
  or host. An explicit `TRUST_PROXY` (hop count or proxy list)
  overrides this if your topology differs.
- **Real client IPs** reach rate limiting, login lockouts, and the
  audit log instead of every request appearing to come from
  `127.0.0.1`.
- **Same-origin sign-in works on the public hostname.** The
  browser `Origin` is compared against the forwarded host, so
  login works even if cloudflared is configured with an origin
  Host override. No `CORS_ORIGINS` entry is needed for the
  console's own hostname.
- **HSTS** is sent on tunnel HTTPS requests (and only when the
  forwarded scheme is trusted — a spoofed `X-Forwarded-Proto` from
  a direct client cannot pin HSTS onto a plain-HTTP install).
- **Generated links** (agent downloads, client invites, phishing
  simulation tracking, master-licensing distribution) use
  `PUBLIC_BASE_URL` instead of whatever Host a request carried.
  Set the same value for OIDC/SAML redirect URIs
  (`OIDC_REDIRECT_URI` / `SAML_CALLBACK_URL` derive from
  `PUBLIC_BASE_URL` when unset).

## 3. What does *not* go through the tunnel

- **Syslog (UDP/TCP 514)** is not HTTP; Cloudflare Tunnel does not
  proxy arbitrary UDP. Point syslog senders at the LAN address
  (or the honest 5514 fallback if the service user lacks
  `CAP_NET_BIND_SERVICE` — see System Config → listener status).
- **Endpoint agents** enroll and heartbeat over HTTPS and *can*
  use the tunnel hostname, but the console-issued deploy scripts
  pin the self-signed origin certificate; agents deployed for the
  LAN address keep using it. Deploy agents against one canonical
  address (LAN IP or tunnel hostname) and keep it stable.
- **The bundled PostgreSQL** stays on `127.0.0.1` and is never
  exposed by the tunnel.

## Troubleshooting sign-in

The sign-in form always calls the relative same-origin
`/api/auth/login`, so it works identically on the LAN IP, a
reverse-proxy hostname, and the tunnel hostname — there is no
baked-in base URL. If sign-in reports *"Could not reach the Eye
of Horus server"*, the browser genuinely could not complete the
request: check `cloudflared` is running, the tunnel hostname
resolves, and `eyeofhorusctl status` is healthy on the host.
An *"unexpected response (HTTP 502…)"* message means the tunnel
reached something that is not the console (wrong origin port, or
the service is down).

// Reverse-proxy / Cloudflare Tunnel awareness (phase 25).
//
// The console is reached three ways: directly on the LAN
// (https://<lan-ip>:3000, self-signed), behind a reverse proxy the
// operator controls, or through a Cloudflare Tunnel (cloudflared on
// the same host forwarding the public hostname to the local console).
// Forwarded headers (X-Forwarded-Host / -Proto / -For) are only
// honoured when the operator has opted in with TRUST_PROXY (or the
// CLOUDFLARE_TUNNEL=true convenience, which trusts loopback only --
// cloudflared connects from the same host). Without that opt-in a
// client could spoof its scheme/host/IP, so every helper here falls
// back to the raw socket/Host values and ignores forwarded headers
// entirely. Express's own `trust proxy` setting (installed by
// hardening.ts from the same parse) governs req.ip / req.protocol /
// req.secure; this module adds the host side Express does not cover
// (X-Forwarded-Host) plus the Origin/CSRF guard and the public base
// URL used in generated links, so a tunnel hostname works even when
// cloudflared is configured with an origin Host override such as
// localhost:3000 (previously the same-origin CORS check compared the
// browser Origin against the raw Host header and login POSTs from
// the public hostname were blocked, surfacing as "Failed to fetch").

export interface ProxyConfig {
  /** Value for Express `trust proxy` (false = trust nothing). */
  trustProxy: boolean | number | string[];
  /** True when forwarded headers may be honoured at all. */
  trusted: boolean;
  /** True when CLOUDFLARE_TUNNEL=true was set. */
  cloudflareTunnel: boolean;
}

function boolEnv(name: string): boolean {
  return /^(1|true|yes)$/i.test(process.env[name] || '');
}

/**
 * Parse TRUST_PROXY / CLOUDFLARE_TUNNEL once. TRUST_PROXY accepts
 * 1/true/yes (one hop), a hop count, or a comma-separated list of
 * proxy IPs/subnets/named ranges (loopback, linklocal, uniquelocal).
 * CLOUDFLARE_TUNNEL=true alone trusts loopback only: cloudflared
 * runs beside the console, so only same-host connections may present
 * forwarded headers -- a LAN client connecting directly cannot spoof
 * them. An explicit TRUST_PROXY always wins over the convenience.
 */
export function proxyConfig(): ProxyConfig {
  const cloudflareTunnel = boolEnv('CLOUDFLARE_TUNNEL');
  const raw = (process.env.TRUST_PROXY || '').trim();
  if (raw && !/^(0|false|no)$/i.test(raw)) {
    if (/^(1|true|yes)$/i.test(raw))
      return { trustProxy: 1, trusted: true, cloudflareTunnel };
    if (/^\d+$/.test(raw))
      return { trustProxy: parseInt(raw, 10), trusted: true, cloudflareTunnel };
    return {
      trustProxy: raw.split(',').map((s) => s.trim()).filter(Boolean),
      trusted: true,
      cloudflareTunnel,
    };
  }
  if (cloudflareTunnel)
    return { trustProxy: ['loopback'], trusted: true, cloudflareTunnel };
  return { trustProxy: false, trusted: false, cloudflareTunnel };
}

/** A syntactically plausible Host header value (name/IP[:port]). */
export function isValidHost(host: string): boolean {
  if (!host || host.length > 255) return false;
  // No whitespace, slashes, credentials, or header-injection characters.
  if (/[\s/\\@<>"'`]/.test(host)) return false;
  return /^[A-Za-z0-9.\-_:[\]]+$/.test(host);
}

function firstHeader(req: any, name: string): string {
  const value = req?.headers?.[name];
  const text = Array.isArray(value) ? value[0] : value;
  return String(text || '').split(',')[0].trim();
}

/**
 * The host the browser actually used: X-Forwarded-Host when a
 * trusted proxy presented a valid one, otherwise the raw Host.
 */
export function effectiveHost(req: any): string {
  if (proxyConfig().trusted) {
    const forwarded = firstHeader(req, 'x-forwarded-host');
    if (forwarded && isValidHost(forwarded)) return forwarded;
  }
  const host = String(req?.headers?.host || '');
  return isValidHost(host) ? host : '';
}

/**
 * The scheme the browser actually used. req.protocol already
 * reflects X-Forwarded-Proto when Express trust proxy is on and
 * ignores it otherwise, so it is safe to use directly; it is
 * validated to http/https either way.
 */
export function effectiveProtocol(req: any): 'http' | 'https' {
  return req?.protocol === 'https' ? 'https' : 'http';
}

/**
 * Public base URL for generated links (agent downloads, invites,
 * feed URLs): PUBLIC_BASE_URL when configured (the canonical public
 * origin, e.g. https://horus.example.com behind a tunnel), else the
 * effective protocol+host of this request. Never built from a raw,
 * unvalidated Host header.
 */
export function publicBaseUrl(req: any): string {
  const configured = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (configured) {
    try {
      const url = new URL(configured);
      if (url.protocol === 'http:' || url.protocol === 'https:')
        return `${url.protocol}//${url.host}`;
    } catch { /* fall through to the request-derived origin */ }
  }
  const host = effectiveHost(req);
  return host ? `${effectiveProtocol(req)}://${host}` : '';
}

/**
 * True when a browser Origin header belongs to this console: its
 * host matches the effective (forwarded-aware) host, or the exact
 * origin is allowlisted in CORS_ORIGINS. Non-browser requests send
 * no Origin and are not judged here.
 */
export function originAllowed(req: any, corsOrigins: string[]): boolean {
  const origin = firstHeader(req, 'origin');
  if (!origin) return true;
  if (corsOrigins.includes(origin)) return true;
  try {
    const url = new URL(origin);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    const host = effectiveHost(req);
    return !!host && url.host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

// Cross-origin POSTs that are legitimate by design and authenticate
// by their own credential/signature instead of the browser session:
// the SAML ACS + SLO callbacks are form-POSTed by the IdP from its
// own origin. Everything else mutating under /api with a foreign
// Origin is refused (CSRF / DNS-rebinding defence; the session token
// lives in localStorage, so this is defence in depth, and it also
// stops a random website from probing the LAN console).
const ORIGIN_GUARD_EXEMPT = [
  /^\/api\/auth\/saml\/callback$/,
  /^\/api\/auth\/saml\/slo$/,
];

/**
 * Express middleware: refuse mutating /api requests whose Origin is
 * present but foreign. Same-origin console traffic (LAN IP, tunnel
 * hostname, reverse-proxy hostname) and non-browser clients (agents,
 * webhooks, API keys -- no Origin header) pass untouched.
 */
export function originGuard(corsOrigins: string[]) {
  return (req: any, res: any, next: any) => {
    if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
    if (!String(req.path || '').startsWith('/api/')) return next();
    if (ORIGIN_GUARD_EXEMPT.some((re) => re.test(req.path))) return next();
    if (originAllowed(req, corsOrigins)) return next();
    return res.status(403).json({
      error: 'Forbidden: cross-origin request refused. Open the console from its own address and try again.',
    });
  };
}

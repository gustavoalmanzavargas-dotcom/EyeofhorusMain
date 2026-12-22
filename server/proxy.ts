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


/** Is this socket peer inside the trusted-proxy set? Only meaningful
 *  for list-form TRUST_PROXY / CLOUDFLARE_TUNNEL (loopback): a direct
 *  LAN client must not be able to present forwarded headers just
 *  because tunnel mode is on (phase 26 hardening -- previously the
 *  host helper trusted X-Forwarded-Host from ANY peer once trusted
 *  mode was enabled, while Express only governed ip/protocol).
 *  Hop-count form (TRUST_PROXY=1) cannot identify the proxy by
 *  address; it keeps Express semantics and the operator must ensure
 *  only the proxy can reach the console port (documented). */
export function peerIsTrustedProxy(req: any): boolean {
  const cfg = proxyConfig();
  if (!cfg.trusted) return false;
  if (!Array.isArray(cfg.trustProxy)) return true; // hop-count form
  const peer = String(req?.socket?.remoteAddress || req?.connection?.remoteAddress || '')
    .replace(/^::ffff:/i, '');
  if (!peer) return false;
  return cfg.trustProxy.some((entry) => ipMatchesTrustEntry(peer, entry));
}

function ipToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const part of parts) {
    const v = Number(part);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}
function ipMatchesTrustEntry(peer: string, entryRaw: string): boolean {
  const entry = entryRaw.trim().toLowerCase();
  const isV6 = peer.includes(':');
  if (entry === 'loopback')
    return peer === '::1' || peer.startsWith('127.');
  if (entry === 'linklocal')
    return peer.startsWith('169.254.') || /^fe[89ab]/i.test(peer);
  if (entry === 'uniquelocal')
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(peer) || /^f[cd]/i.test(peer);
  if (entry.includes('/')) {
    const [base, bitsRaw] = entry.split('/');
    const bits = Number(bitsRaw);
    if (isV6 || base.includes(':')) return false; // v6 CIDR: exact/named only
    const peerInt = ipToInt(peer); const baseInt = ipToInt(base);
    if (peerInt === null || baseInt === null || !(bits >= 0 && bits <= 32)) return false;
    if (bits === 0) return true;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return (peerInt & mask) === (baseInt & mask);
  }
  return peer.toLowerCase() === entry;
}

export interface DeploymentMode {
  mode: 'direct' | 'cloudflare-tunnel' | 'reverse-proxy';
  publicBaseUrl: string;
  /** How agents verify the console TLS certificate:
   *  pin-self-signed = direct self-signed console, pin embedded;
   *  public-ca = TLS terminated by tunnel/proxy with a CA cert,
   *  agents use normal CA verification and NO pin is embedded
   *  (embedding the local self-signed pin would break enrollment
   *  through the public hostname); plain-http = no TLS. */
  agentTls: 'pin-self-signed' | 'public-ca' | 'plain-http';
  detail: string;
}
export function deploymentMode(): DeploymentMode {
  const cfg = proxyConfig();
  const configured = (process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  const mode = cfg.cloudflareTunnel ? 'cloudflare-tunnel'
    : cfg.trusted ? 'reverse-proxy' : 'direct';
  const pinOverride = (process.env.EYEOFHORUS_AGENT_PIN || '').trim().toLowerCase();
  const publicHttps = /^https:\/\//i.test(configured);
  const agentTls = pinOverride === 'always' ? 'pin-self-signed'
    : pinOverride === 'never' ? 'public-ca'
    : (mode !== 'direct' && publicHttps) ? 'public-ca'
    : 'pin-self-signed';
  return {
    mode, publicBaseUrl: configured, agentTls,
    detail: mode === 'direct'
      ? 'Direct console access (LAN/VPN); agents pin the self-signed console certificate.'
      : `${mode === 'cloudflare-tunnel' ? 'Cloudflare Tunnel' : 'Reverse proxy'} deployment; ` +
        (agentTls === 'public-ca'
          ? 'public TLS is CA-verified, agent pin is not embedded.'
          : 'agent pin embedded (set PUBLIC_BASE_URL to the public https origin for CA verification).'),
  };
}

/**
 * The host the browser actually used: X-Forwarded-Host when a
 * trusted proxy presented a valid one, otherwise the raw Host.
 */
export function effectiveHost(req: any): string {
  if (proxyConfig().trusted && peerIsTrustedProxy(req)) {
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

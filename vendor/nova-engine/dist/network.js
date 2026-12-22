// Public-network primitives (Gustavo standing requirement 2026-12-21):
// every app must work OUTSIDE his LAN — own domain, Cloudflare Tunnel, any
// reverse proxy / provider. No LAN-only assumptions: public hostname, TLS
// termination at the proxy, forwarded headers handled SAFELY (only trusted
// when the deployment says so — spoofed X-Forwarded-* from direct clients is
// a classic auth/redirect bypass), secure cookies, safe redirects, websockets.
function header(req, name) {
    const v = req.headers[name] ?? req.headers[name.toLowerCase()];
    const s = Array.isArray(v) ? v[0] : v;
    return s?.split(",")[0]?.trim() || undefined; // first hop = original client-facing value
}
const HOST_RE = /^[a-zA-Z0-9.-]+(:\d{1,5})?$/;
/** Resolve the origin the BROWSER sees, for absolute URLs, redirects, cookies, WS. */
export function resolvePublicOrigin(req, cfg) {
    if (cfg.publicBaseUrl) {
        const u = new URL(cfg.publicBaseUrl);
        const protocol = u.protocol === "https:" ? "https" : "http";
        return { origin: u.origin, protocol, host: u.host, isPublicHttps: protocol === "https", source: "config" };
    }
    let protocol = req.socketEncrypted ? "https" : "http";
    let host = req.host ?? header(req, "host") ?? "localhost";
    let source = "direct";
    if (cfg.trustProxy) {
        const fProto = header(req, "x-forwarded-proto");
        const fHost = header(req, "x-forwarded-host");
        if (fProto === "https" || fProto === "http") {
            protocol = fProto;
            source = "forwarded";
        }
        if (fHost && HOST_RE.test(fHost) && (!cfg.allowedHosts?.length || cfg.allowedHosts.includes(fHost))) {
            host = fHost;
            source = "forwarded";
        }
    }
    if (!HOST_RE.test(host))
        host = "localhost";
    return { origin: `${protocol}://${host}`, protocol, host, isPublicHttps: protocol === "https", source };
}
/** Real client IP: X-Forwarded-For only when trustProxy, else socket address. */
export function clientIp(req, cfg) {
    if (cfg.trustProxy) {
        const xff = header(req, "x-forwarded-for");
        if (xff)
            return xff;
        const cf = header(req, "cf-connecting-ip"); // Cloudflare Tunnel / proxied DNS
        if (cf)
            return cf;
    }
    return req.remoteAddress ?? "unknown";
}
/** Secure cookies whenever the public origin is HTTPS (incl. TLS terminated at
 *  Cloudflare/proxy) — the LAN-IP self-signed case stays usable over http. */
export function sessionCookieOptions(origin, opts = {}) {
    return { secure: origin.isPublicHttps, httpOnly: true, sameSite: opts.sameSite ?? "Lax", path: "/", maxAgeSeconds: opts.maxAgeSeconds };
}
export function serializeCookie(name, value, o) {
    let s = `${name}=${encodeURIComponent(value)}; Path=${o.path}; HttpOnly; SameSite=${o.sameSite}`;
    if (o.secure)
        s += "; Secure";
    if (o.maxAgeSeconds !== undefined)
        s += `; Max-Age=${o.maxAgeSeconds}`;
    return s;
}
/** Safe post-login redirect: only same-origin paths, never open-redirect. */
export function safeRedirectPath(input, fallback = "/") {
    if (!input)
        return fallback;
    if (!input.startsWith("/") || input.startsWith("//") || input.includes("\\") || /[\r\n]/.test(input))
        return fallback;
    return input;
}
export function absoluteUrl(origin, path) {
    return origin.origin + safeRedirectPath(path.startsWith("/") ? path : "/" + path);
}
/** ws:// or wss:// URL matching the public origin (tunnel/proxy friendly). */
export function websocketUrl(origin, path) {
    return (origin.protocol === "https" ? "wss://" : "ws://") + origin.host + safeRedirectPath(path.startsWith("/") ? path : "/" + path);
}
/** CORS/origin check against the public origin + explicit allowlist. */
export function isAllowedOrigin(originHeader, origin, extraAllowed = []) {
    if (!originHeader)
        return true; // same-origin / non-browser request
    return originHeader === origin.origin || extraAllowed.includes(originHeader);
}

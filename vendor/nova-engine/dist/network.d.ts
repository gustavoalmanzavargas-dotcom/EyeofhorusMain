export interface ProxyConfig {
    /** Trust X-Forwarded-Proto/Host/For. Set true ONLY behind a proxy/tunnel
     *  that strips client-supplied forwarded headers (Cloudflare Tunnel,
     *  nginx/Caddy/Traefik correctly configured). Default false = safe. */
    trustProxy: boolean;
    /** Canonical public base URL, e.g. https://horus.cyverax.com — wins over headers. */
    publicBaseUrl?: string;
    /** Allowed public hostnames; forwarded Host outside this list is ignored. */
    allowedHosts?: string[];
}
export interface RequestLike {
    headers: Record<string, string | string[] | undefined>;
    /** Socket-level facts (not headers): what the server actually saw. */
    socketEncrypted?: boolean;
    host?: string;
}
export interface PublicOrigin {
    origin: string;
    protocol: "http" | "https";
    host: string;
    isPublicHttps: boolean;
    source: "config" | "forwarded" | "direct";
}
/** Resolve the origin the BROWSER sees, for absolute URLs, redirects, cookies, WS. */
export declare function resolvePublicOrigin(req: RequestLike, cfg: ProxyConfig): PublicOrigin;
/** Real client IP: X-Forwarded-For only when trustProxy, else socket address. */
export declare function clientIp(req: RequestLike & {
    remoteAddress?: string;
}, cfg: ProxyConfig): string;
export interface CookieOptions {
    secure: boolean;
    httpOnly: boolean;
    sameSite: "Lax" | "Strict" | "None";
    path: string;
    maxAgeSeconds?: number;
}
/** Secure cookies whenever the public origin is HTTPS (incl. TLS terminated at
 *  Cloudflare/proxy) — the LAN-IP self-signed case stays usable over http. */
export declare function sessionCookieOptions(origin: PublicOrigin, opts?: {
    maxAgeSeconds?: number;
    sameSite?: CookieOptions["sameSite"];
}): CookieOptions;
export declare function serializeCookie(name: string, value: string, o: CookieOptions): string;
/** Safe post-login redirect: only same-origin paths, never open-redirect. */
export declare function safeRedirectPath(input: string | null | undefined, fallback?: string): string;
export declare function absoluteUrl(origin: PublicOrigin, path: string): string;
/** ws:// or wss:// URL matching the public origin (tunnel/proxy friendly). */
export declare function websocketUrl(origin: PublicOrigin, path: string): string;
/** CORS/origin check against the public origin + explicit allowlist. */
export declare function isAllowedOrigin(originHeader: string | undefined, origin: PublicOrigin, extraAllowed?: string[]): boolean;

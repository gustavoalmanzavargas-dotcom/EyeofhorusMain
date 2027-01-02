import crypto from 'crypto';
import type { Server } from 'http';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { closeDb, getDb } from './db/index';
import { getEphemeral, hitPersistedBucket, mutateEphemeral } from './ephemeralStore';
import { proxyConfig } from './proxy';
import { BoundedBucketMap, maxKeysFromEnv } from './boundedBuckets';

// ---------------------------------------------------------------------------
// Production hardening: security headers, request size limits, rate
// limiting, structured logging, non-leaking error handling, health vs
// readiness, production environment validation, and graceful shutdown.
//
// Everything lives in this module so server.ts only needs a handful of
// one-line hooks (installHardening / validateProductionEnv /
// readinessHandler / apiNotFound / errorHandler / installGracefulShutdown).
// No new dependencies: the rate limiter and logger are intentionally small
// implementations suitable for the single-instance self-hosted deployment
// this app targets. Phase 20: the failure-based brute-force lockouts
// (login + enrollment) persist their buckets in the database, so a
// restart or second replica does not hand an attacker a fresh guessing
// budget. Phase 24: the tight credential/session/command buckets
// (auth, sso, command) persist the same way -- they are low-volume, so
// a database write per hit is cheap, and a restart no longer resets
// them either. Only the general per-IP/per-credential API buckets stay
// in-process (high-churn: persisting every API request would serialize
// all traffic through one app_state row; per-process limits multiplying
// by replica count is the documented trade-off -- move those to the
// reverse proxy for multi-replica deployments).
// ---------------------------------------------------------------------------

export function isProduction(): boolean {
  return process.env.NODE_ENV === 'production';
}

function boolEnv(name: string): boolean {
  return /^(1|true|yes)$/i.test(process.env[name] || '');
}

function intEnv(name: string, fallback: number): number {
  const parsed = parseInt(process.env[name] || '', 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

// --- Structured logging (JSON lines, secrets redacted) ---------------------

const SECRET_FIELD = /secret|password|passwd|token|api[-_]?key|authorization|cookie|credential/i;

function redact(value: unknown, depth = 0): unknown {
  if (depth > 4 || value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((v) => redact(v, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    out[key] = SECRET_FIELD.test(key) ? '[redacted]' : redact(v, depth + 1);
  }
  return out;
}

/** One JSON object per line on stdout/stderr; never logs secret values. */
export function log(level: 'info' | 'warn' | 'error', message: string, fields: Record<string, unknown> = {}): void {
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    msg: message,
    ...(redact(fields) as Record<string, unknown>),
  });
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
}

// --- Production environment validation --------------------------------------

/**
 * Fail fast with a clear, actionable message when production configuration
 * is missing or unsafe, instead of booting into a silently insecure state
 * (e.g. falling back to a throwaway SQLite file or a database-stored JWT
 * secret). In development this only warns.
 */
export function validateProductionEnv(): void {
  const problems: string[] = [];
  const warnings: string[] = [];

  const jwtSecret = process.env.JWT_SECRET || process.env.AUTH_SECRET || '';
  if (!jwtSecret) {
    problems.push(
      'JWT_SECRET is not set. Generate one (e.g. `openssl rand -base64 48`) and set it in the ' +
        'environment; without it the signing secret is stored in the database, so a database ' +
        'leak would let anyone forge operator sessions.'
    );
  } else if (jwtSecret.length < 32) {
    problems.push('JWT_SECRET is too short (minimum 32 characters). Use `openssl rand -base64 48`.');
  }

  const hasDatabaseUrl = !!(process.env.DATABASE_URL || '').trim();
  const hasExplicitDbClient = !!(process.env.DB_CLIENT || '').trim();
  if (!hasDatabaseUrl && !hasExplicitDbClient) {
    problems.push(
      'No database is configured: set DATABASE_URL (recommended, PostgreSQL: ' +
        'postgres://user:password@host:5432/eyeofhorus) or DB_CLIENT + DB_HOST/DB_NAME/DB_USER/' +
        'DB_PASSWORD. Refusing to silently fall back to the zero-setup SQLite file in production; ' +
        'for a deliberate small SQLite install set DB_CLIENT=better-sqlite3 and DB_FILENAME explicitly.'
    );
  }

  const adminEmail = (process.env.ADMIN_EMAIL || '').trim();
  const adminPassword = process.env.ADMIN_PASSWORD || '';
  if (!!adminEmail !== !!adminPassword) {
    problems.push(
      'ADMIN_EMAIL and ADMIN_PASSWORD must be set together (both seed the first admin on boot), ' +
        'or neither (then create the first admin in the web UI first-run setup, or with ' +
        '`npm run create-admin`).'
    );
  } else if (adminPassword && adminPassword.length < 12) {
    warnings.push('ADMIN_PASSWORD is shorter than 12 characters; use a stronger admin password.');
  } else if (!adminEmail) {
    warnings.push(
      'ADMIN_EMAIL/ADMIN_PASSWORD are not set (the normal installer path). If no admin account ' +
        'exists yet, open the web UI and create the first administrator in the first-run setup ' +
        'screen; do that immediately and do not expose the console publicly before setup, ' +
        'because whoever opens it first can claim that account.'
    );
  }

  if (boolEnv('ALLOW_PUBLIC_SIGNUP')) {
    warnings.push(
      'ALLOW_PUBLIC_SIGNUP is set but ignored: public self-registration is closed ' +
        '(invite-only since phase 69). Remove it to avoid confusion.'
    );
  }
  if ((process.env.CORS_ORIGINS || '').split(',').map((o) => o.trim()).includes('*')) {
    warnings.push(
      'CORS_ORIGINS contains "*": wildcard origins are not honoured (cross-origin access must ' +
        'list explicit origins, e.g. CORS_ORIGINS=https://console.example.com).'
    );
  }
  const publicBaseUrl = (process.env.PUBLIC_BASE_URL || '').trim();
  if (publicBaseUrl && !/^https?:\/\/[^\s/]+\/?$/.test(publicBaseUrl)) {
    warnings.push(
      'PUBLIC_BASE_URL should be a bare origin like https://horus.example.com (no path); ' +
        'generated links fall back to the request host until it is fixed.'
    );
  }
  if (boolEnv('CLOUDFLARE_TUNNEL') && !publicBaseUrl) {
    warnings.push(
      'CLOUDFLARE_TUNNEL=true without PUBLIC_BASE_URL: set PUBLIC_BASE_URL=https://<your-tunnel-hostname> ' +
        'so generated links (agent downloads, invites, SSO) use the public hostname.'
    );
  }
  const port = process.env.PORT;
  if (port && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)) {
    problems.push(`PORT="${port}" is not a valid TCP port (1-65535).`);
  }

  for (const warning of warnings) log('warn', `Configuration warning: ${warning}`);

  if (!isProduction()) {
    if (problems.length) {
      log('warn', 'Development mode: the following would block a production boot', { problems });
    }
    return;
  }
  if (problems.length) {
    throw new Error(
      'Refusing to start in production with incomplete/unsafe configuration:\n' +
        problems.map((p) => `  - ${p}`).join('\n') +
        '\nSee .env.example and the Production deployment section of README.md.'
    );
  }
  log('info', 'Production configuration validated', {
    database: hasDatabaseUrl ? 'DATABASE_URL' : `DB_CLIENT=${process.env.DB_CLIENT}`,
    adminSeed: adminEmail ? 'ADMIN_EMAIL/ADMIN_PASSWORD' : 'existing account / create-admin CLI',
    publicSignup: false, // invite-only since phase 69; env flag ignored
    trustProxy: process.env.TRUST_PROXY || (proxyConfig().cloudflareTunnel ? 'loopback (CLOUDFLARE_TUNNEL)' : 'false'),
  });
}

// --- Security headers --------------------------------------------------------

// The console still loads Tailwind from its CDN (index.html) with an inline
// tailwind.config script, and React/Recharts use inline styles, so the CSP
// must allow that CDN plus inline script/style for the UI to render exactly
// Tailwind is bundled at build time, so no inline/eval scripts are needed.
// Tighten script-src to 'self' once Tailwind is bundled. Operators can
// replace the whole policy with CONTENT_SECURITY_POLICY.
const DEFAULT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "worker-src 'self'",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');
// Phase 68 Horizon embed: exact-origin allowlist only (no wildcards).
// When configured, frame-ancestors names those origins + 'self' and
// X-Frame-Options is dropped (it cannot express an allowlist).
function embedOrigins(): string[] {
  return (process.env.HORIZON_EMBED_ORIGINS || '').split(',')
    .map((s) => s.trim()).filter(Boolean).filter((o) => {
      if (o.includes('*')) return false;
      try { const u = new URL(o); return u.origin === o &&
        (u.protocol === 'https:' || (u.protocol === 'http:' &&
          ['localhost', '127.0.0.1'].includes(u.hostname))); }
      catch { return false; }
    });
}
function csp(): string {
  if (process.env.CONTENT_SECURITY_POLICY) return process.env.CONTENT_SECURITY_POLICY;
  const origins = embedOrigins();
  if (!origins.length) return DEFAULT_CSP;
  return DEFAULT_CSP.replace("frame-ancestors 'none'",
    `frame-ancestors 'self' ${origins.join(' ')}`);
}

function securityHeaders(req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (!embedOrigins().length) res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Content-Security-Policy', csp());
  // HSTS only when the request actually arrived over HTTPS. req.secure
  // is true for direct TLS, and for X-Forwarded-Proto: https only when
  // Express trust proxy is configured (server/proxy.ts) -- a raw
  // forwarded header from an untrusted client must never be able to
  // pin HSTS onto a plain-HTTP LAN install (phase 25).
  if (isProduction() && req.secure) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
}

// --- Request logging ---------------------------------------------------------

function requestLogger(req: Request, res: Response, next: NextFunction): void {
  const requestId = crypto.randomUUID();
  (req as any).requestId = requestId;
  res.setHeader('X-Request-Id', requestId);
  if (process.env.REQUEST_LOG === 'false') return next();
  const started = Date.now();
  // Capture now: req.path is mount-relative by the time 'finish' fires.
  const path = req.path;
  res.on('finish', () => {
    // Liveness/readiness probes would drown the log; everything else is
    // logged without the query string (it can carry keys/tokens).
    if (path === '/api/health' || path === '/api/ready') return;
    log(res.statusCode >= 500 ? 'error' : 'info', 'request', {
      requestId,
      method: req.method,
      path,
      status: res.statusCode,
      durationMs: Date.now() - started,
      ip: req.ip,
    });
  });
  next();
}

// --- Rate limiting (fixed window; tight buckets persisted, phase 24) --------
//
// Phase 14: limits are per-IP AND per-credential (a hash fingerprint of
// the presented bearer/API/agent token -- never the raw token), with
// failure-based lockouts on credential/enrollment surfaces so a fleet
// behind one NAT address is not punished for successful enrollments
// while credential guessing is throttled hard. Every 429 is logged and,
// once server.ts registers the hook, written to the operator audit log.
// Cyverax Horus Shield has no SSH/remote-terminal surface; the equivalent session
// surfaces (login, MFA, change-password, SSO/LDAP login, agent unlock
// verify, operator command dispatch, live-query execute) get the tight
// buckets below. Phase 24 persists the tight auth/sso/command buckets
// (and ldap.ts persists its per-IP+username attempts); only the
// general API buckets remain in-process, so multi-replica deployments
// must also limit those at the reverse proxy (see header note).

type AuditHook = (req: Request, action: string, detail: string) => void;
let rateLimitAuditHook: AuditHook | null = null;
export function setRateLimitAuditHook(fn: AuditHook): void { rateLimitAuditHook = fn; }

// Phase 31: every bucket map is strictly bounded (fail-closed for new
// keys when full of unexpired buckets; see boundedBuckets.ts), and
// measured here for /api/metrics.
const bucketRegistry = new Map<string, BoundedBucketMap>();
function registerBuckets(scope: string): BoundedBucketMap {
  const buckets = new BoundedBucketMap(maxKeysFromEnv('RATE_LIMIT_MAX_KEYS', 100000));
  bucketRegistry.set(scope, buckets);
  return buckets;
}
export function rateLimitBucketMetrics(): Record<string, ReturnType<BoundedBucketMap['metrics']>> {
  return Object.fromEntries([...bucketRegistry].map(([scope, b]) => [scope, b.metrics()]));
}

function auditRateLimited(req: Request, scope: string, max: number, windowMs: number): void {
  log('warn', 'rate limit exceeded', { ip: req.ip, method: req.method, path: req.path, scope, max, windowMs });
  try {
    rateLimitAuditHook?.(req, 'security.rate-limited',
      `${scope} limit ${max}/${Math.round(windowMs / 1000)}s exceeded from ${req.ip || 'unknown'} on ${req.method} ${req.path}`);
  } catch { /* auditing must never break the response */ }
}

/** Non-reversible fingerprint of the presented credential, for bucketing. */
function credentialFingerprint(req: Request): string | null {
  const presented = String(req.headers.authorization || '') ||
    String(req.headers['x-api-key'] || '') || String(req.headers['x-agent-key'] || '');
  if (!presented) return null;
  return crypto.createHash('sha256').update(presented).digest('hex').slice(0, 16);
}

interface RateLimitOptions {
  windowMs: number;
  max: number;
  scope: string;
  /** Requests matching this are not counted (e.g. health probes). */
  skip?: (req: Request) => boolean;
  /** Bucket key; default per-IP. */
  keyFn?: (req: Request) => string | null;
  /**
   * Phase 24: persist the bucket in app_state (store
   * `p24.rate.<scope>`, SHA-256-hashed key, AES-256-GCM value via
   * ephemeralStore) so a restart or second replica does not reset it.
   * Only for low-volume tight buckets; the in-memory bucket remains
   * the mirror/fallback if the database is briefly unavailable and
   * the effective count is the max of both.
   */
  persist?: boolean;
}

function rateLimit({ windowMs, max, scope, skip, keyFn, persist }: RateLimitOptions) {
  const buckets = registerBuckets(scope);
  const sweep = setInterval(() => { buckets.sweepExpired(); }, windowMs);
  sweep.unref?.();

  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    if (skip?.(req)) return next();
    const key = keyFn ? keyFn(req) : (req.ip || req.socket.remoteAddress || 'unknown');
    if (!key) return next();
    const now = Date.now();
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
      if (!buckets.trySet(key, bucket, now)) {
        // Phase 31 fail-closed: map full of unexpired buckets (fresh-key
        // flood). Deny the new key; never evict a live bucket, which
        // would reset that client's quota.
        const retryAfter = Math.max(1, Math.ceil(windowMs / 1000));
        res.setHeader('Retry-After', String(retryAfter));
        res.setHeader('RateLimit-Limit', String(max));
        res.setHeader('RateLimit-Remaining', '0');
        res.setHeader('RateLimit-Reset', String(retryAfter));
        auditRateLimited(req, `${scope}-bucket-full`, max, windowMs);
        res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.', retryAfterSeconds: retryAfter });
        return;
      }
    }
    bucket.count += 1;
    if (persist) {
      // Write through before deciding: after a restart the mirror
      // starts at 1 but the persisted count carries the earned
      // budget. Count merges by max so concurrent replicas cannot
      // under-count each other away (ephemeralStore). A database
      // failure falls back to the mirror -- the handlers behind
      // these buckets need the database anyway.
      try {
        const persisted = await hitPersistedBucket(
          `p24.rate.${scope}`, key, windowMs, bucket.count, 5000);
        if (persisted.count > bucket.count) bucket.count = persisted.count;
        // The persisted window is authoritative (it may have started
        // before this process did).
        bucket.resetAt = persisted.resetAt;
      } catch { /* mirror keeps counting; see header note */ }
    }
    if (bucket.count > max) {
      const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      res.setHeader('RateLimit-Limit', String(max));
      res.setHeader('RateLimit-Remaining', '0');
      res.setHeader('RateLimit-Reset', String(retryAfter));
      auditRateLimited(req, scope, max, windowMs);
      res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.', retryAfterSeconds: retryAfter });
      return;
    }
    next();
  };
}

/**
 * Failure-based lockout: only 401/403 responses count. Once `max`
 * failures land in the window, further attempts get an honest 429 +
 * Retry-After until the window resets -- even with correct credentials
 * from that IP, which is the point of a brute-force lockout. Successful
 * requests never count, so legitimate fleet enrollment/login traffic
 * behind NAT is unaffected until guessing starts.
 */
function failureLockout({ windowMs, max, scope }: { windowMs: number; max: number; scope: string }) {
  // Phase 20: buckets persist in app_state (hashed IP key, encrypted
  // value; server/ephemeralStore.ts) and are read fresh on every
  // attempt -- login/enrollment volume is low, and a restart or second
  // replica must not reset an earned lockout. The in-memory mirror is
  // the fallback if the database is briefly unavailable (the login /
  // enrollment handlers themselves need the database, so a database
  // outage already fails those requests; the mirror keeps counting).
  const storeKey = `p20.lockout.${scope}`;
  const mirror = registerBuckets(`${scope}-mirror`);
  const sweep = setInterval(() => { mirror.sweepExpired(); }, windowMs);
  sweep.unref?.();
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    let bucket = mirror.get(key);
    if (bucket && bucket.resetAt <= now) { mirror.delete(key); bucket = undefined; }
    const persisted = await getEphemeral<{ count: number; resetAt: number }>(
      storeKey, key, 5000).catch(() => null);
    if (persisted && persisted.resetAt > now &&
        (!bucket || persisted.count > bucket.count)) {
      bucket = persisted;
      // Mirror is a fallback only; the persisted bucket stays
      // authoritative if the bounded mirror is full (phase 31).
      mirror.trySet(key, bucket, now);
    }
    if (bucket && bucket.count >= max) {
      const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfter));
      auditRateLimited(req, scope, max, windowMs);
      res.status(429).json({
        error: 'Too many failed attempts from this address. Locked out temporarily; try again later.',
        retryAfterSeconds: retryAfter,
      });
      return;
    }
    res.on('finish', () => {
      if (res.statusCode !== 401 && res.statusCode !== 403) return;
      const t = Date.now();
      let b = mirror.get(key);
      if (!b || b.resetAt <= t) {
        b = { count: 0, resetAt: t + windowMs };
        // If the bounded mirror is full the persisted write below
        // still records the failure authoritatively (phase 31).
        mirror.trySet(key, b, t);
      }
      b.count += 1;
      if (b.count === max) auditRateLimited(req, `${scope}-lockout-engaged`, max, windowMs);
      // Write through (serialized per store); the persisted count is
      // the max of the stored and mirrored counts within the window,
      // so concurrent replicas cannot under-count each other away.
      const mirrorCount = b.count;
      const mirrorResetAt = b.resetAt;
      void mutateEphemeral<{ count: number; resetAt: number }>(
        storeKey, key, 5000, (current) => {
          const base = current && current.resetAt > t
            ? current : { count: 0, resetAt: mirrorResetAt };
          const nextBucket = {
            count: Math.max(base.count + 1, mirrorCount),
            resetAt: Math.max(base.resetAt, mirrorResetAt),
          };
          return { value: nextBucket, expiresAtMs: nextBucket.resetAt };
        }).catch(() => { /* mirror keeps counting; see header note */ });
    });
    next();
  };
}

// Agent heartbeat/inventory is machine traffic authenticated by per-agent
// keys and can be frequent from many hosts behind one NAT address, so it is
// exempt from the general API limit (enrollment/installer are not).
// (Paths here are mount-relative: the limiter is mounted on /api.)
const AGENT_MACHINE_TRAFFIC = /^\/agents\/[^/]+\/(heartbeat|inventory)$/;

// --- Install -----------------------------------------------------------------

/**
 * Install all hardening middleware. Call immediately after `express()` and
 * before CORS/routes. Includes the JSON/urlencoded body parsers with size
 * limits, so server.ts must not add its own `express.json()`.
 *
 * TRUST_PROXY: leave unset when the app is reached directly. Set it only
 * when a reverse proxy you control terminates client connections in front
 * of the app (see README "Reverse proxy / TLS"): TRUST_PROXY=1 trusts one
 * proxy hop for req.ip / X-Forwarded-* (rate limiting and HSTS depend on
 * it); a comma-separated list of proxy IPs/subnets is also accepted.
 * Trusting proxies you do not control lets clients spoof their IP.
 */
export function installHardening(app: Express): void {
  app.disable('x-powered-by');

  // Shared parse with server/proxy.ts: TRUST_PROXY, or
  // CLOUDFLARE_TUNNEL=true (trust loopback only -- cloudflared runs
  // beside the console). This governs req.ip / req.protocol /
  // req.secure; forwarded-host + Origin handling lives in proxy.ts.
  app.set('trust proxy', proxyConfig().trustProxy);

  app.use(securityHeaders);
  app.use(requestLogger);

  const windowMs = intEnv('RATE_LIMIT_WINDOW_MS', 15 * 60 * 1000);
  // Credential/session endpoints get a much tighter budget than the
  // general API (the login handler additionally lockouts per IP+email
  // on failures). Covers login/register/setup, MFA, change-password
  // and the SSO/LDAP login surfaces.
  app.use(
    ['/api/auth/login', '/api/auth/register', '/api/auth/setup',
     '/api/auth/mfa', '/api/auth/change-password', '/api/auth/ldap/login'],
    rateLimit({ windowMs, max: intEnv('RATE_LIMIT_AUTH_MAX', 30), scope: 'auth', persist: true })
  );
  // SSO flow endpoints (status/start/callback/exchange, ACS) are
  // multi-request by design; a looser bucket still bounds abuse.
  app.use(
    ['/api/auth/oidc', '/api/auth/saml'],
    rateLimit({ windowMs, max: intEnv('RATE_LIMIT_SSO_MAX', 300), scope: 'sso', persist: true })
  );
  // Brute-force lockouts (failures only): credential guessing on login
  // and enrollment/installer/MDM-enroll credential guessing.
  app.use(
    ['/api/auth/login', '/api/auth/ldap/login'],
    failureLockout({ windowMs, max: intEnv('RATE_LIMIT_LOGIN_FAIL_MAX', 10), scope: 'login-failures' })
  );
  app.use(
    ['/api/agents/enroll', '/api/agent-installer.sh', '/api/agent-installer.ps1',
     '/api/agent-installer.cmd',
     '/api/agent-bundle', '/api/master/agent-download', '/api/mdm/device/enroll',
     '/api/client/invites/accept'],
    failureLockout({ windowMs, max: intEnv('RATE_LIMIT_ENROLL_FAIL_MAX', 20), scope: 'enrollment-failures' })
  );
  // Operator session/command surfaces (no SSH terminal exists in
  // Cyverax Horus Shield; these are the remote-action equivalents): command
  // dispatch, live-query execution, agent unlock verification.
  const commandLimiter = rateLimit({
    windowMs, max: intEnv('RATE_LIMIT_COMMAND_MAX', 120), scope: 'command', persist: true,
    keyFn: (req) => {
      const fp = credentialFingerprint(req);
      return fp ? `tok:${fp}` : `ip:${req.ip || 'unknown'}`;
    },
  });
  app.use((req, res, next) => {
    const isCommandSurface = req.method === 'POST' && (
      /^\/api\/agents\/[^/]+\/commands$/.test(req.path) ||
      /^\/api\/agents\/[^/]+\/unlock\/verify$/.test(req.path) ||
      req.path === '/api/live-query/execute');
    return isCommandSurface ? commandLimiter(req, res, next) : next();
  });
  // General API: per-IP bucket plus per-credential bucket, so one
  // abusive token cannot hide behind a shared NAT IP budget and one IP
  // cannot rotate tokens past the IP budget. Deliberately NOT
  // persisted (phase 24): every API request would serialize through
  // one app_state row. These bound volume, not credential guessing --
  // the guessing surfaces above all persist.
  const apiSkip = (req: Request) =>
    (req.method === 'GET' && (req.path === '/health' || req.path === '/ready')) ||
    AGENT_MACHINE_TRAFFIC.test(req.path);
  app.use('/api', rateLimit({
    windowMs, max: intEnv('RATE_LIMIT_API_MAX', 900), scope: 'api-ip', skip: apiSkip,
  }));
  app.use('/api', rateLimit({
    windowMs, max: intEnv('RATE_LIMIT_TOKEN_MAX', 900), scope: 'api-token', skip: apiSkip,
    keyFn: (req) => {
      const fp = credentialFingerprint(req);
      return fp ? `tok:${fp}` : null;
    },
  }));

  const bodyLimit = process.env.BODY_LIMIT || '2mb';
  app.use(express.json({ limit: bodyLimit,
    // Keep the raw body for signature-verified webhooks (Stripe).
    verify: (req: any, _res: any, buf: Buffer) => { req.rawBody = buf; } }));
  app.use(express.urlencoded({ extended: false, limit: bodyLimit }));
}

// --- Health vs readiness -------------------------------------------------------

/**
 * Readiness probe (GET /api/ready): unlike /api/health (process liveness,
 * no dependencies), this verifies the database answers, so orchestrators /
 * load balancers only route traffic to instances that can actually serve.
 * Returns no internal detail on failure.
 */
export async function readinessHandler(_req: Request, res: Response): Promise<void> {
  try {
    await Promise.race([
      getDb().raw('select 1'),
      new Promise((_, reject) => setTimeout(() => reject(new Error('database check timed out')), 2000)),
    ]);
    res.json({ status: 'ready', database: 'ok', time: new Date().toISOString() });
  } catch (err) {
    log('error', 'readiness check failed', { error: err instanceof Error ? err.message : String(err) });
    res.status(503).json({ status: 'not_ready', database: 'unavailable' });
  }
}

// --- 404 + error handling ------------------------------------------------------

/** JSON 404 for unknown /api routes (instead of the SPA index.html). */
export function apiNotFound(_req: Request, res: Response): void {
  res.status(404).json({ error: 'Not found' });
}

/**
 * Final error handler: clients get a generic message (plus correct status
 * for body-parser failures); internals go to the server log only, keyed by
 * the X-Request-Id returned to the client.
 */
export function errorHandler(err: any, req: Request, res: Response, next: NextFunction): void {
  if (res.headersSent) return next(err);
  const requestId = (req as any).requestId;
  if (err?.type === 'entity.too.large' || err?.status === 413) {
    log('warn', 'request body too large', { requestId, method: req.method, path: req.path, ip: req.ip });
    res.status(413).json({ error: 'Request body too large' });
    return;
  }
  if (err instanceof SyntaxError && (err as any).status === 400 && 'body' in err) {
    res.status(400).json({ error: 'Malformed JSON in request body' });
    return;
  }
  // Phase 44: bounded-queue refusals (scheduler manual-run cap,
  // ephemeral-store mutation cap) are honest backpressure, not 500s.
  if (err?.status === 429 && err?.code === 'QUEUE_FULL') {
    log('warn', 'queue full', { requestId, method: req.method, path: req.path, ip: req.ip });
    res.setHeader('Retry-After', '5');
    res.status(429).json({
      error: 'Too many queued operations. Please wait a moment and try again.',
      retryAfterSeconds: 5,
    });
    return;
  }
  log('error', 'unhandled error', {
    requestId,
    method: req.method,
    path: req.path,
    error: err instanceof Error ? err.message : String(err),
    stack: isProduction() ? undefined : err instanceof Error ? err.stack : undefined,
  });
  res.status(500).json({ error: 'Internal server error', requestId });
}

// --- HTTP server timeouts / connection caps (phase 36) -----------------------
//
// Node's defaults leave a slowloris client 60 s to drip headers and
// 300 s to drip a request body, with unlimited concurrent connections
// and up to 2000 headers -- each held socket pins memory/file
// descriptors on a self-hosted console that may sit on a LAN or behind
// a tunnel. Bound all of it (env-tunable for large fleets / slow
// links; 0 disables maxConnections). requestTimeout bounds receiving
// the request, not sending a large download; the socket timeout is
// inactivity, so a flowing download/export is unaffected. There is no
// SSE/long-poll surface to break.
export function applyServerTimeouts(server: Server): void {
  const requestMs = intEnv('HTTP_REQUEST_TIMEOUT_MS', 120000);
  const headersMs = Math.min(intEnv('HTTP_HEADERS_TIMEOUT_MS', 30000), requestMs);
  server.headersTimeout = headersMs;
  server.requestTimeout = requestMs;
  server.keepAliveTimeout = intEnv('HTTP_KEEPALIVE_TIMEOUT_MS', 5000);
  server.timeout = intEnv('HTTP_SOCKET_TIMEOUT_MS', 120000);
  server.maxHeadersCount = intEnv('HTTP_MAX_HEADERS', 100);
  const maxConnRaw = parseInt(process.env.HTTP_MAX_CONNECTIONS || '', 10);
  server.maxConnections = Number.isFinite(maxConnRaw) && maxConnRaw >= 0
    ? maxConnRaw : 1000;
  // Node's headersTimeout/requestTimeout alone do not cut a client
  // that drips a byte at a time (verified on Node 24: the parser
  // timers only fire on socket inactivity, which each drip resets).
  // Enforce real per-socket deadlines: complete headers within
  // headersMs of connect (TLS handshake included) and of each
  // keep-alive response, and a complete request body within
  // requestMs of the headers. Response time is not bounded here --
  // large downloads are governed by socket inactivity above.
  server.on('connection', (socket: any) => {
    let timer: NodeJS.Timeout | null = null;
    const arm = (ms: number) => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        log('warn', 'http slowloris deadline exceeded; closing socket');
        try { socket.destroy(); } catch { /* gone */ }
      }, ms);
      timer.unref?.();
    };
    const disarm = () => { if (timer) { clearTimeout(timer); timer = null; } };
    socket.__eohArmHeaders = () => arm(headersMs);
    socket.__eohArmBody = () => arm(requestMs);
    socket.__eohDisarm = disarm;
    socket.on('close', disarm);
    arm(headersMs);
  });
  server.on('request', (req: any, res: any) => {
    const socket = req.socket;
    socket.__eohArmBody?.();
    req.on('end', () => socket.__eohDisarm?.());
    res.on('finish', () => {
      if (!socket.destroyed && res.shouldKeepAlive !== false)
        socket.__eohArmHeaders?.();
      else socket.__eohDisarm?.();
    });
  });
  // Malformed/oversized-header requests get a plain 400 and a closed
  // socket instead of Node's default silent destroy, so probes are
  // visible in the log without leaking internals.
  server.on('clientError', (err: any, socket: any) => {
    log('warn', 'http client error', { code: err?.code || 'unknown' });
    try {
      if (socket.writable && !socket.destroyed)
        socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      else socket.destroy();
    } catch { try { socket.destroy(); } catch { /* gone */ } }
  });
}

// --- Graceful shutdown -----------------------------------------------------------

/**
 * On SIGTERM/SIGINT (docker stop, systemd, Kubernetes): stop accepting new
 * connections, let in-flight requests finish, close the database pool,
 * then exit 0. A hard timeout forces exit if a connection hangs.
 */
export function installGracefulShutdown(server: Server): void {
  let shuttingDown = false;
  const shutdown = (signal: string, exitCode: number) => {
    if (shuttingDown) return;
    shuttingDown = true;
    log('info', 'shutting down', { signal });
    const force = setTimeout(() => {
      log('error', 'graceful shutdown timed out; forcing exit');
      process.exit(exitCode === 0 ? 1 : exitCode);
    }, intEnv('SHUTDOWN_TIMEOUT_MS', 10000));
    force.unref?.();
    server.close(async () => {
      try {
        await closeDb();
        log('info', 'shutdown complete (database closed)');
      } catch (err) {
        log('error', 'error closing database during shutdown', {
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        clearTimeout(force);
        process.exit(exitCode);
      }
    });
    // Drop idle keep-alive sockets so close() is not held open by them.
    (server as any).closeIdleConnections?.();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM', 0));
  process.on('SIGINT', () => shutdown('SIGINT', 0));
  process.on('unhandledRejection', (reason) => {
    log('error', 'unhandled promise rejection', {
      error: reason instanceof Error ? reason.message : String(reason),
    });
  });
  process.on('uncaughtException', (err) => {
    log('error', 'uncaught exception', { error: err.message, stack: isProduction() ? undefined : err.stack });
    shutdown('uncaughtException', 1);
  });
}

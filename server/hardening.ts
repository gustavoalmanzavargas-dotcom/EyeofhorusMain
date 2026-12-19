import crypto from 'crypto';
import type { Server } from 'http';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import { closeDb, getDb } from './db/index';

// ---------------------------------------------------------------------------
// Production hardening: security headers, request size limits, rate
// limiting, structured logging, non-leaking error handling, health vs
// readiness, production environment validation, and graceful shutdown.
//
// Everything lives in this module so server.ts only needs a handful of
// one-line hooks (installHardening / validateProductionEnv /
// readinessHandler / apiNotFound / errorHandler / installGracefulShutdown).
// No new dependencies: the rate limiter and logger are intentionally small
// in-process implementations suitable for the single-instance self-hosted
// deployment this app targets. If Eyeofhorus is ever run as multiple
// replicas behind a load balancer, move rate limiting to the reverse
// proxy (or a shared store) -- per-process limits would multiply by the
// replica count.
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
      'ALLOW_PUBLIC_SIGNUP=true: anyone who can reach this server can create an operator ' +
        'account. Turn it off unless public registration is intended.'
    );
  }
  if ((process.env.CORS_ORIGINS || '').split(',').map((o) => o.trim()).includes('*')) {
    warnings.push(
      'CORS_ORIGINS contains "*": wildcard origins are not honoured (cross-origin access must ' +
        'list explicit origins, e.g. CORS_ORIGINS=https://console.example.com).'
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
    publicSignup: boolEnv('ALLOW_PUBLIC_SIGNUP'),
    trustProxy: process.env.TRUST_PROXY || 'false',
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
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join('; ');

function securityHeaders(req: Request, res: Response, next: NextFunction): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Content-Security-Policy', process.env.CONTENT_SECURITY_POLICY || DEFAULT_CSP);
  // HSTS only when the request actually arrived over HTTPS (directly or via
  // a trusted reverse proxy) so plain-HTTP local installs are not broken.
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  if (isProduction() && (req.secure || forwardedProto === 'https')) {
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

// --- Rate limiting (in-process fixed window) ---------------------------------

interface RateLimitOptions {
  windowMs: number;
  max: number;
  /** Requests matching this are not counted (e.g. health probes). */
  skip?: (req: Request) => boolean;
}

function rateLimit({ windowMs, max, skip }: RateLimitOptions) {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [key, bucket] of buckets) if (bucket.resetAt <= now) buckets.delete(key);
  }, windowMs);
  sweep.unref?.();

  return (req: Request, res: Response, next: NextFunction): void => {
    if (skip?.(req)) return next();
    const now = Date.now();
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    bucket.count += 1;
    const remaining = Math.max(0, max - bucket.count);
    res.setHeader('RateLimit-Limit', String(max));
    res.setHeader('RateLimit-Remaining', String(remaining));
    res.setHeader('RateLimit-Reset', String(Math.ceil((bucket.resetAt - now) / 1000)));
    if (bucket.count > max) {
      res.setHeader('Retry-After', String(Math.ceil((bucket.resetAt - now) / 1000)));
      log('warn', 'rate limit exceeded', { ip: key, method: req.method, path: req.path, max, windowMs });
      res.status(429).json({ error: 'Too many requests. Please wait a moment and try again.' });
      return;
    }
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

  const trustProxy = (process.env.TRUST_PROXY || '').trim();
  if (trustProxy && !/^(0|false|no)$/i.test(trustProxy)) {
    if (/^(1|true|yes)$/i.test(trustProxy)) app.set('trust proxy', 1);
    else if (/^\d+$/.test(trustProxy)) app.set('trust proxy', parseInt(trustProxy, 10));
    else app.set('trust proxy', trustProxy.split(',').map((s) => s.trim()).filter(Boolean));
  } else {
    app.set('trust proxy', false);
  }

  app.use(securityHeaders);
  app.use(requestLogger);

  const windowMs = intEnv('RATE_LIMIT_WINDOW_MS', 15 * 60 * 1000);
  // Credential endpoints get a much tighter budget than the general API
  // (the login handler additionally limits per IP+email).
  app.use(
    ['/api/auth/login', '/api/auth/register', '/api/auth/setup'],
    rateLimit({ windowMs, max: intEnv('RATE_LIMIT_AUTH_MAX', 30) })
  );
  app.use(
    '/api',
    rateLimit({
      windowMs,
      max: intEnv('RATE_LIMIT_API_MAX', 900),
      skip: (req) =>
        (req.method === 'GET' && (req.path === '/health' || req.path === '/ready')) ||
        AGENT_MACHINE_TRAFFIC.test(req.path),
    })
  );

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
  log('error', 'unhandled error', {
    requestId,
    method: req.method,
    path: req.path,
    error: err instanceof Error ? err.message : String(err),
    stack: isProduction() ? undefined : err instanceof Error ? err.stack : undefined,
  });
  res.status(500).json({ error: 'Internal server error', requestId });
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

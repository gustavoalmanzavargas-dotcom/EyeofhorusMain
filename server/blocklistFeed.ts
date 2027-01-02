// Signed, auto-pollable firewall blocklist feed (phase 7, workstream A).
//
// The phase-6 perimeter export (GET /api/perimeter/blocklist/export) needs
// an operator session, which a pfSense/OPNsense URL-table alias scheduler
// or a cron'd curl on a Linux host cannot hold. This module adds the
// machine-facing equivalent:
//
//   * Per-instance feed tokens (admin-issued, shown once, SHA-256 hash
//     stored -- same pattern as API keys / agent keys). A token is bound
//     to ONE instance plus a fixed source/min-confidence scope; the
//     poller cannot widen it with query parameters.
//   * GET /api/perimeter/blocklist/feed[/:format] serving the current
//     IOC + instance-blacklist entries in pfSense / OPNsense / iptables /
//     nftables / plain / JSON formats (rendering reuses
//     buildFirewallBlocklist, so whitelist + non-public exclusion --
//     including CIDRs that merely overlap the whitelist or a non-public
//     range -- is identical to the operator export and cannot be turned
//     off by the token holder).
//   * Strong ETag + Last-Modified with If-None-Match / If-Modified-Since
//     conditional GET (304), so frequent polling is cheap. The rendered
//     body is cached per token+format and only re-rendered (new
//     Generated timestamp, new ETag) when the entry set actually changes.
//   * Ed25519 signature over the exact response body
//     (X-Eyeofhorus-Signature: ed25519=<base64>, plus key id and body
//     SHA-256 headers). Verify offline with scripts/verify-blocklist-feed.mjs
//     and the public key from GET /api/perimeter/blocklist/signing-key;
//     see docs/BLOCKLIST_FEED.md. The signing key is generated once and
//     persisted with the rest of the server state, or supplied via
//     BLOCKLIST_FEED_SIGNING_KEY (PEM) for operator key custody.
//   * Per-token, per-IP, and auth-failure rate limits (429 +
//     Retry-After), and an audit-log entry for token lifecycle, every
//     fetch (200 and 304), auth failures, and rate limiting. Token
//     values are never logged or audited.
//
// Honesty: this is still export-only. Cyverax Horus Shield serves a signed file;
// the firewall/host that polls it applies it. Nothing here pushes rules
// to a perimeter device or claims a block was enforced there.
import crypto from 'crypto';
import {
  buildFirewallBlocklist, FIREWALL_FORMATS, type FirewallFormat,
} from './siem/scaleDepth';
import { listIocs, iocConfidence } from './threatFeed';
import { createInstanceId } from './security';
import { hitPersistedBucket } from './ephemeralStore';
import { BoundedBucketMap, BoundedCacheMap, maxKeysFromEnv } from './boundedBuckets';

/** Phase 42: feed-token expiry ceiling. expiresInDays was already
 *  clamped to 3650 days, but an explicit expiresAt was accepted
 *  unclamped -- a token could be parked effectively forever
 *  (e.g. year 9999), defeating the intended maximum lifetime.
 *  Past dates stay allowed (an already-expired token, as before). */
export const MAX_BLOCKLIST_TOKEN_DAYS = 3650;
export function validateBlocklistExpiry(input: unknown, nowMs = Date.now()):
  { expiresAt: string } | { error: string } {
  const ms = Date.parse(String(input));
  if (!Number.isFinite(ms)) return { error: 'expiresAt must be an ISO timestamp.' };
  if (ms > nowMs + MAX_BLOCKLIST_TOKEN_DAYS * 864e5)
    return { error: `expiresAt must be at most ${MAX_BLOCKLIST_TOKEN_DAYS} days out; ` +
      'rotate the feed token instead of parking it forever.' };
  return { expiresAt: new Date(ms).toISOString() };
}

export interface BlocklistFeedToken {
  id: string;
  name: string;
  instanceId: string;
  format: FirewallFormat;
  source: 'iocs' | 'blacklist' | 'both';
  minConfidence: number;
  tokenHash: string;
  prefix: string;
  createdAt: string;
  createdBy: string;
  expiresAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
  useCount: number;
}

interface FeedState {
  tokens: BlocklistFeedToken[];
  signingPrivateKeyPem: string;
  signingKeyCreatedAt: string;
}

let state: FeedState = { tokens: [], signingPrivateKeyPem: '', signingKeyCreatedAt: '' };

/** Snapshot for the DB state store (fresh copies so nested token-field
 *  mutations -- lastUsedAt/useCount -- are always re-fingerprinted). */
export function getBlocklistFeedState(): FeedState {
  return {
    tokens: state.tokens.map((t) => ({ ...t })),
    signingPrivateKeyPem: state.signingPrivateKeyPem,
    signingKeyCreatedAt: state.signingKeyCreatedAt,
  };
}
export function setBlocklistFeedState(next: any): void {
  if (!next || typeof next !== 'object') return;
  state = {
    tokens: Array.isArray(next.tokens)
      ? next.tokens.filter((t: any) => t && typeof t.tokenHash === 'string' && t.id)
      : [],
    signingPrivateKeyPem: typeof next.signingPrivateKeyPem === 'string' ? next.signingPrivateKeyPem : '',
    signingKeyCreatedAt: typeof next.signingKeyCreatedAt === 'string' ? next.signingKeyCreatedAt : '',
  };
  renderCache.clear();
}
/** Reset-data: revoke every feed token; the signing key is kept so
 *  already-distributed public keys stay valid for future tokens. */
export function clearBlocklistFeedTokens(): void {
  state.tokens = [];
  renderCache.clear();
}

// ---------------------------------------------------------------------------
// Signing key (Ed25519)
// ---------------------------------------------------------------------------
function envSigningKeyPem(): string {
  const raw = process.env.BLOCKLIST_FEED_SIGNING_KEY || '';
  return raw.includes('\\n') ? raw.replace(/\\n/g, '\n') : raw;
}
let cachedKey: { pem: string; priv: crypto.KeyObject; pubPem: string; keyId: string } | null = null;
function signingKey(): { priv: crypto.KeyObject; pubPem: string; keyId: string; source: 'env' | 'stored' | 'generated' } {
  const fromEnv = envSigningKeyPem();
  let pem = fromEnv || state.signingPrivateKeyPem;
  let source: 'env' | 'stored' | 'generated' = fromEnv ? 'env' : 'stored';
  if (!pem) {
    const pair = crypto.generateKeyPairSync('ed25519');
    pem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    state.signingPrivateKeyPem = pem;
    state.signingKeyCreatedAt = new Date().toISOString();
    source = 'generated';
  }
  if (!cachedKey || cachedKey.pem !== pem) {
    const priv = crypto.createPrivateKey(pem);
    if (priv.asymmetricKeyType !== 'ed25519')
      throw new Error('BLOCKLIST_FEED_SIGNING_KEY / stored signing key is not an Ed25519 private key.');
    const pub = crypto.createPublicKey(priv);
    const pubPem = pub.export({ type: 'spki', format: 'pem' }) as string;
    const der = pub.export({ type: 'spki', format: 'der' }) as Buffer;
    const keyId = crypto.createHash('sha256').update(der).digest('hex');
    cachedKey = { pem, priv, pubPem, keyId };
  }
  return { priv: cachedKey.priv, pubPem: cachedKey.pubPem, keyId: cachedKey.keyId, source };
}
export function blocklistSigningKeyInfo() {
  const k = signingKey();
  return {
    algorithm: 'Ed25519',
    keyId: k.keyId,
    publicKeyPem: k.pubPem,
    source: k.source,
    createdAt: k.source === 'env' ? null : (state.signingKeyCreatedAt || null),
    signatureHeader: 'X-Eyeofhorus-Signature: ed25519=<base64 signature over the exact response body>',
    verifyScript: 'scripts/verify-blocklist-feed.mjs',
    docs: 'docs/BLOCKLIST_FEED.md',
  };
}

// ---------------------------------------------------------------------------
// Rate limiting (fixed window, same model as hardening.ts). The
// per-token/per-IP poll buckets are in-process (high-churn polling;
// per-process limits multiply by replica count behind a load balancer).
// Phase 22: the auth-failure bucket additionally persists in app_state
// via ephemeralStore (store p22.lockout.feed-authfail, SHA-256-hashed
// IP key, encrypted value), read/written on every failed attempt, so a
// restart or second replica does not reset an earned guessing limit.
// The in-memory bucket remains the mirror/fallback if the database is
// briefly unavailable; the effective count is the max of both.
// ---------------------------------------------------------------------------
// Phase 31: strictly bounded, fail-closed for new keys when full of
// unexpired buckets (the old sweep only removed expired entries, so a
// fresh-key flood inside one 60 s window grew the map without bound).
const buckets = new BoundedBucketMap(maxKeysFromEnv('RATE_LIMIT_MAX_KEYS', 100000));
function hitBucket(key: string, max: number): { limited: boolean; remaining: number; resetSeconds: number; count: number } {
  const now = Date.now();
  let b = buckets.get(key);
  if (!b || b.resetAt <= now) {
    b = { count: 0, resetAt: now + 60_000 };
    if (!buckets.trySet(key, b, now))
      return { limited: true, remaining: 0, resetSeconds: 60, count: max + 1 };
  }
  b.count += 1;
  return {
    limited: b.count > max,
    remaining: Math.max(0, max - b.count),
    resetSeconds: Math.max(1, Math.ceil((b.resetAt - now) / 1000)),
    count: b.count,
  };
}
const intEnv = (name: string, fallback: number) => {
  const n = parseInt(process.env[name] || '', 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
};

// ---------------------------------------------------------------------------
// Render cache: identical entry set -> identical body/ETag/signature,
// so conditional GETs actually return 304 between IOC refreshes.
// ---------------------------------------------------------------------------
interface Rendered {
  canonicalHash: string; content: string; contentType: string; filename: string;
  included: number; skipped: number; generatedAt: string;
  sha256: string; signature: string; keyId: string;
}
const renderCache = new BoundedCacheMap<Rendered>(maxKeysFromEnv('RENDER_CACHE_MAX_KEYS', 1000)); // phase 31 bounded

function sanitizeToken(t: BlocklistFeedToken) {
  const { tokenHash, ...rest } = t;
  return {
    ...rest,
    status: t.revokedAt ? 'Revoked'
      : t.expiresAt && Date.parse(t.expiresAt) <= Date.now() ? 'Expired' : 'Active',
    feedPath: `/api/perimeter/blocklist/feed/${t.format}`,
  };
}

export interface BlocklistFeedCtx {
  audit: (req: any, action: string, detail?: string) => void;
  scheduleSaveState: () => void;
  ipListsFor: (instanceId: string) => { blacklist: string[]; whitelist: string[] };
  instanceExists: (id: string) => boolean;
}

export function registerBlocklistFeedRoutes(app: any, ctx: BlocklistFeedCtx): void {
  const requireAdmin = (req: any, res: any): boolean => {
    if (req.auth?.role === 'admin') return true;
    res.status(403).json({ error: 'Forbidden: administrator role required' });
    return false;
  };
  // Tokens visible/manageable from this request: the selected instance,
  // or every instance for an admin who selected 'all'.
  const inManageScope = (req: any, t: BlocklistFeedToken) =>
    req.instanceId === 'all'
      ? req.auth?.masterAdmin === true ||
        (req.allowedInstances || []).includes(t.instanceId)
      : t.instanceId === createInstanceId(req);

  // --- Signing key (public half; operator-readable, viewer-denied in RBAC)
  app.get('/api/perimeter/blocklist/signing-key', (req: any, res: any) => {
    const before = state.signingPrivateKeyPem;
    const info = blocklistSigningKeyInfo();
    if (state.signingPrivateKeyPem !== before) ctx.scheduleSaveState();
    res.json(info);
  });
  app.post('/api/perimeter/blocklist/signing-key/rotate', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    if (req.auth?.masterAdmin !== true)
      return res.status(403).json({ error: 'Forbidden: master-admin only. The blocklist signing key is deployment-global.' });
    if (envSigningKeyPem())
      return res.status(409).json({
        error: 'Signing key is supplied via BLOCKLIST_FEED_SIGNING_KEY; rotate it in the environment and restart. The stored key is not in use.',
      });
    const pair = crypto.generateKeyPairSync('ed25519');
    state.signingPrivateKeyPem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    state.signingKeyCreatedAt = new Date().toISOString();
    cachedKey = null;
    renderCache.clear(); // signatures change with the key
    ctx.audit(req, 'perimeter.blocklist.signing-key.rotate',
      'new Ed25519 key; previously distributed public keys no longer verify');
    res.json(blocklistSigningKeyInfo());
  });

  // --- Token management (admin-only; also enforced in server.ts RBAC) ---
  app.get('/api/perimeter/blocklist/feeds', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    res.json({
      feeds: state.tokens.filter((t) => inManageScope(req, t)).map(sanitizeToken),
      formats: FIREWALL_FORMATS,
      signingKey: (() => { const i = blocklistSigningKeyInfo(); return { algorithm: i.algorithm, keyId: i.keyId, source: i.source }; })(),
      note: 'Feed tokens are shown once at creation/rotation and stored only as SHA-256 hashes. ' +
        'Pollers authenticate with Authorization: Bearer <token>, x-feed-token, or ?token= ' +
        '(query form is for pfSense/OPNsense URL tables, which cannot set headers -- HTTPS only). ' +
        'Whitelist and non-public ranges are always excluded; the token holder cannot widen its scope.',
    });
  });

  const issueToken = (req: any, t: BlocklistFeedToken) => {
    const raw = `eoh_feed_${crypto.randomBytes(32).toString('base64url')}`;
    t.tokenHash = crypto.createHash('sha256').update(raw).digest('hex');
    t.prefix = `${raw.slice(0, 17)}…`;
    return {
      ...sanitizeToken(t),
      token: raw, // shown exactly once; only the hash is stored
      feedUrl: `/api/perimeter/blocklist/feed/${t.format}?token=${encodeURIComponent(raw)}`,
      headerAuth: `Authorization: Bearer ${raw}`,
    };
  };

  app.post('/api/perimeter/blocklist/feeds', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const name = String(req.body?.name || '').trim().slice(0, 120);
    if (!name) return res.status(400).json({ error: 'A feed name is required (e.g. the firewall hostname).' });
    const format = String(req.body?.format || 'pfsense').toLowerCase() as FirewallFormat;
    if (!FIREWALL_FORMATS.includes(format))
      return res.status(400).json({ error: `format must be one of: ${FIREWALL_FORMATS.join(', ')}` });
    const source = String(req.body?.source || 'both').toLowerCase();
    if (!['iocs', 'blacklist', 'both'].includes(source))
      return res.status(400).json({ error: 'source must be iocs, blacklist, or both' });
    const minConfidence = Math.max(0, Math.min(100, Number(req.body?.minConfidence) || 0));
    // Instance binding: the admin's selected instance, or an explicit
    // existing instance when 'all' is selected. Never a free-form id.
    let instanceId = createInstanceId(req);
    if (req.instanceId === 'all' && typeof req.body?.instanceId === 'string' && req.body.instanceId) {
      // Phase 46: a client admin may bind a feed only to its own workspace(s).
      const allowed: string[] = req.allowedInstances?.length ? req.allowedInstances
        : (req.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
      if (req.auth?.masterAdmin !== true && !allowed.includes(req.body.instanceId))
        return res.status(403).json({ error: 'Forbidden: feed tokens are confined to your own workspace.' });
      instanceId = req.body.instanceId;
    }
    if (!ctx.instanceExists(instanceId))
      return res.status(400).json({ error: `Unknown instance: ${instanceId}` });
    if (state.tokens.filter((t) => t.instanceId === instanceId && !t.revokedAt).length >= 100)
      return res.status(413).json({ error: 'This instance already has 100 active feed tokens; revoke one first.' });
    let expiresAt: string | null = null;
    if (req.body?.expiresAt) {
      const v = validateBlocklistExpiry(req.body.expiresAt);
      if ('error' in v) return res.status(400).json({ error: v.error });
      expiresAt = v.expiresAt;
    } else if (Number(req.body?.expiresInDays) > 0) {
      const days = Math.min(MAX_BLOCKLIST_TOKEN_DAYS, Number(req.body.expiresInDays));
      expiresAt = new Date(Date.now() + days * 864e5).toISOString();
    }
    const token: BlocklistFeedToken = {
      id: `feed-${crypto.randomUUID()}`,
      name, instanceId, format, source: source as BlocklistFeedToken['source'],
      minConfidence, tokenHash: '', prefix: '',
      createdAt: new Date().toISOString(), createdBy: req.auth?.email || '',
      expiresAt, revokedAt: null, lastUsedAt: null, useCount: 0,
    };
    const issued = issueToken(req, token);
    state.tokens.unshift(token);
    ctx.audit(req, 'perimeter.blocklist.feed.create',
      `${name} instance=${instanceId} format=${format} source=${source} minConfidence=${minConfidence}` +
      `${expiresAt ? ` expires=${expiresAt}` : ''} (token value not logged)`);
    res.status(201).json(issued);
  });

  app.post('/api/perimeter/blocklist/feeds/:id/rotate', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const t = state.tokens.find((x) => x.id === req.params.id && inManageScope(req, x));
    if (!t) return res.status(404).json({ error: 'Feed token not found' });
    if (t.revokedAt) return res.status(409).json({ error: 'Feed token is revoked; create a new one instead of rotating.' });
    const issued = issueToken(req, t); // old token stops working immediately
    renderCache.delete(`${t.id}|${t.format}`);
    ctx.audit(req, 'perimeter.blocklist.feed.rotate', `${t.name} instance=${t.instanceId} (token value not logged)`);
    res.json(issued);
  });

  app.delete('/api/perimeter/blocklist/feeds/:id', (req: any, res: any) => {
    if (!requireAdmin(req, res)) return;
    const t = state.tokens.find((x) => x.id === req.params.id && inManageScope(req, x));
    if (!t) return res.status(404).json({ error: 'Feed token not found' });
    if (!t.revokedAt) {
      t.revokedAt = new Date().toISOString();
      ctx.audit(req, 'perimeter.blocklist.feed.revoke', `${t.name} instance=${t.instanceId}`);
    }
    res.json(sanitizeToken(t));
  });

  // --- The pollable feed itself (token-authenticated; bypasses the
  // operator-session middleware in server.ts, authenticates here) ---
  const feedHandler = async (req: any, res: any) => {
    const ip = String(req.ip || req.socket?.remoteAddress || 'unknown');
    const ipLimit = intEnv('BLOCKLIST_FEED_IP_RATE_LIMIT_PER_MIN', 240);
    const ipHit = hitBucket(`feed-ip:${ip}`, ipLimit);
    if (ipHit.limited) {
      res.setHeader('Retry-After', String(ipHit.resetSeconds));
      ctx.audit(req, 'perimeter.blocklist.feed.rate-limited', `ip=${ip} scope=ip`);
      ctx.scheduleSaveState();
      return res.status(429).json({ error: 'Too many feed requests from this address. Poll less often or use conditional GET (If-None-Match).' });
    }
    const presented = [
      /^Bearer\s+(\S+)$/i.exec(req.get('authorization') || '')?.[1] || '',
      String(req.get('x-feed-token') || ''),
      String(req.query?.token || ''),
    ].filter(Boolean);
    const failAuth = async (reason: string) => {
      const failLimit = intEnv('BLOCKLIST_FEED_AUTH_FAILURE_LIMIT_PER_MIN', 30);
      const hit = hitBucket(`feed-authfail:${ip}`, failLimit);
      // Phase 22: write through to the persisted bucket and let the
      // persisted count decide too -- after a restart the in-memory
      // mirror starts at zero but the earned limit must not.
      let limited = hit.limited;
      let resetSeconds = hit.resetSeconds;
      try {
        const persisted = await hitPersistedBucket(
          'p22.lockout.feed-authfail', ip, 60_000, hit.count, 5000);
        if (persisted.count > failLimit) {
          limited = true;
          resetSeconds = Math.max(1,
            Math.ceil((persisted.resetAt - Date.now()) / 1000));
        }
      } catch { /* mirror keeps counting; see rate-limit note above */ }
      req.instanceId = 'default';
      ctx.audit(req, 'perimeter.blocklist.feed.auth-failed', `ip=${ip} reason=${reason}`);
      ctx.scheduleSaveState();
      if (limited) {
        res.setHeader('Retry-After', String(resetSeconds));
        return res.status(429).json({ error: 'Too many failed feed authentication attempts. Try again later.' });
      }
      res.setHeader('WWW-Authenticate', 'Bearer');
      return res.status(401).json({ error: 'Unauthorized: valid blocklist feed token required' });
    };
    if (!presented.length || new Set(presented).size !== 1)
      return await failAuth(presented.length ? 'conflicting-tokens' : 'missing-token');
    const hash = crypto.createHash('sha256').update(presented[0]).digest('hex');
    const token = state.tokens.find((t) =>
      t.tokenHash.length === hash.length &&
      crypto.timingSafeEqual(Buffer.from(t.tokenHash), Buffer.from(hash)));
    if (!token) return await failAuth('unknown-token');
    if (token.revokedAt) return await failAuth('revoked-token');
    if (token.expiresAt && Date.parse(token.expiresAt) <= Date.now()) return await failAuth('expired-token');

    req.auth = { feedToken: true, feedTokenId: token.id, feedTokenName: token.name, role: 'feed-token' };
    req.instanceId = token.instanceId;

    const tokenLimit = intEnv('BLOCKLIST_FEED_RATE_LIMIT_PER_MIN', 60);
    const tokenHit = hitBucket(`feed-token:${token.id}`, tokenLimit);
    res.setHeader('X-RateLimit-Limit', String(tokenLimit));
    res.setHeader('X-RateLimit-Remaining', String(tokenHit.remaining));
    res.setHeader('X-RateLimit-Reset', String(tokenHit.resetSeconds));
    if (tokenHit.limited) {
      res.setHeader('Retry-After', String(tokenHit.resetSeconds));
      ctx.audit(req, 'perimeter.blocklist.feed.rate-limited', `${token.name} ip=${ip} scope=token`);
      ctx.scheduleSaveState();
      return res.status(429).json({ error: 'Feed rate limit exceeded for this token. Poll less often or use conditional GET (If-None-Match).' });
    }

    // Scope is fixed at issuance: a poller may pick a rendering format
    // but cannot widen source/confidence/instance or re-include
    // non-public ranges.
    const format = String(req.params.format || req.query.format || token.format).toLowerCase() as FirewallFormat;
    if (!FIREWALL_FORMATS.includes(format))
      return res.status(400).json({ error: `format must be one of: ${FIREWALL_FORMATS.join(', ')}` });
    if (req.query.source && String(req.query.source).toLowerCase() !== token.source)
      return res.status(400).json({ error: 'source is fixed by the feed token and cannot be overridden per-request' });
    if (req.query.minConfidence !== undefined && Number(req.query.minConfidence) !== token.minConfidence)
      return res.status(400).json({ error: 'minConfidence is fixed by the feed token and cannot be overridden per-request' });
    if (req.query.instanceId && String(req.query.instanceId) !== token.instanceId)
      return res.status(400).json({ error: 'instance is fixed by the feed token and cannot be overridden per-request' });
    if (/^(true|1)$/i.test(String(req.query.includeNonPublic || '')))
      return res.status(400).json({ error: 'non-public ranges are always excluded from the signed feed' });

    const lists = ctx.ipListsFor(token.instanceId);
    const entries: any[] = [];
    if (token.source !== 'blacklist') {
      for (const ioc of await listIocs()) {
        const confidence = iocConfidence(ioc).confidence;
        if (confidence <= 0) continue; // expired IOCs never serve
        if (token.minConfidence && confidence < token.minConfidence) continue;
        entries.push({ value: ioc.value, type: ioc.type, source: ioc.source,
          severity: ioc.severity, confidence, hits: ioc.hits });
      }
    }
    if (token.source !== 'iocs')
      for (const ipAddr of lists.blacklist)
        entries.push({ value: ipAddr, type: 'ip', source: 'instance-blacklist', severity: 'HIGH' });

    // Canonical render (fixed timestamp) decides whether anything that
    // reaches the firewall actually changed; only then re-render with a
    // fresh Generated time and re-sign.
    const canonical = buildFirewallBlocklist(entries, format, {
      whitelist: lists.whitelist, excludeNonPublic: true,
      instanceId: token.instanceId, generatedAt: '1970-01-01T00:00:00.000Z',
    });
    const canonicalHash = crypto.createHash('sha256').update(canonical.content).digest('hex');
    const cacheKey = `${token.id}|${format}`;
    let rendered = renderCache.get(cacheKey);
    if (!rendered || rendered.canonicalHash !== canonicalHash) {
      const generatedAt = new Date().toISOString();
      const out = buildFirewallBlocklist(entries, format, {
        whitelist: lists.whitelist, excludeNonPublic: true,
        instanceId: token.instanceId, generatedAt,
      });
      const key = signingKey();
      if (key.source === 'generated') ctx.scheduleSaveState();
      rendered = {
        canonicalHash, content: out.content, contentType: out.contentType,
        filename: out.filename, included: out.included, skipped: out.skipped.length,
        generatedAt,
        sha256: crypto.createHash('sha256').update(out.content).digest('hex'),
        signature: crypto.sign(null, Buffer.from(out.content), key.priv).toString('base64'),
        keyId: key.keyId,
      };
      renderCache.set(cacheKey, rendered);
    }

    const etag = `"${rendered.sha256}"`;
    res.setHeader('ETag', etag);
    res.setHeader('Last-Modified', new Date(rendered.generatedAt).toUTCString());
    res.setHeader('Cache-Control', 'private, max-age=60, must-revalidate');
    res.setHeader('Vary', 'Authorization, X-Feed-Token');
    res.setHeader('X-Eyeofhorus-Signature', `ed25519=${rendered.signature}`);
    res.setHeader('X-Eyeofhorus-Key-Id', rendered.keyId);
    res.setHeader('X-Eyeofhorus-Content-SHA256', rendered.sha256);
    res.setHeader('X-Blocklist-Included', String(rendered.included));
    res.setHeader('X-Blocklist-Skipped', String(rendered.skipped));
    res.setHeader('X-Blocklist-Instance', token.instanceId);
    res.setHeader('X-Blocklist-Format', format);

    token.lastUsedAt = new Date().toISOString();
    token.useCount += 1;

    const ifNoneMatch = String(req.get('if-none-match') || '');
    const etagMatches = ifNoneMatch.split(',').map((s) => s.trim().replace(/^W\//, ''))
      .some((s) => s === '*' || s === etag);
    const ifModifiedSince = Date.parse(String(req.get('if-modified-since') || ''));
    const notModified = etagMatches ||
      (!ifNoneMatch && Number.isFinite(ifModifiedSince) &&
        Math.floor(Date.parse(rendered.generatedAt) / 1000) <= Math.floor(ifModifiedSince / 1000));
    if (notModified) {
      ctx.audit(req, 'perimeter.blocklist.feed.not-modified',
        `${token.name} format=${format} included=${rendered.included} ip=${ip}`);
      ctx.scheduleSaveState();
      return res.status(304).end();
    }
    ctx.audit(req, 'perimeter.blocklist.feed.fetch',
      `${token.name} format=${format} included=${rendered.included} skipped=${rendered.skipped} ip=${ip}`);
    ctx.scheduleSaveState();
    res.setHeader('Content-Type', rendered.contentType);
    return res.send(rendered.content);
  };
  app.get('/api/perimeter/blocklist/feed', feedHandler);
  app.get('/api/perimeter/blocklist/feed/:format', feedHandler);
}

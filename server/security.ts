// Central defensive helpers (Workstream E pen-test fixes).
// Strict credential separation + tenant/agent authorization live in
// server.ts middleware; modules use these helpers for scope checks,
// mass-assignment stripping, SSRF-safe outbound fetches, decoder-regex
// safety, and CSV/XML output encoding. No design/UI surface here.
import crypto from 'crypto';
import dns from 'dns/promises';
import net from 'net';
import { novaCache } from './nova/engine';

export const MAX_BATCH = 500;

export function sha256Hex(v: string): string {
  return crypto.createHash('sha256').update(v).digest('hex');
}
export function timingSafeEqualStr(a: unknown, b: unknown): boolean {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  return crypto.timingSafeEqual(
    crypto.createHash('sha256').update(a).digest(),
    crypto.createHash('sha256').update(b).digest());
}
/** Agent keys are stored only as SHA-256 hashes (keyHash); legacy
 *  plaintext `key` records are migrated on load and never returned. */
export function agentKeyMatches(agent: any, presented: unknown): boolean {
  if (!agent || typeof presented !== 'string' || !presented) return false;
  if (agent.keyHash) return timingSafeEqualStr(sha256Hex(presented), String(agent.keyHash));
  if (agent.key) return timingSafeEqualStr(presented, String(agent.key)); // pre-migration only
  return false;
}
export function hashAgentKeyInPlace(agent: any): boolean {
  if (!agent || typeof agent !== 'object') return false;
  let changed = false;
  if (agent.key && !agent.keyHash) { agent.keyHash = sha256Hex(String(agent.key)); changed = true; }
  if (agent.key) { agent.key = ''; changed = true; }
  return changed;
}

// --- Tenant scoping ---------------------------------------------------------
export const recordInstance = (r: any): string => String(r?.instanceId || 'default');
export function inScopeReq(req: any, r: any): boolean {
  if (!req) return false;
  if (req.instanceId === 'all') {
    return !req.allowedInstances || req.allowedInstances.includes(recordInstance(r));
  }
  // Agent/API-key principals carry a pinned instanceId on req as well.
  return recordInstance(r) === (req.instanceId || 'default');
}
export const scopedReq = (req: any, list: any[]) => (list || []).filter((r) => inScopeReq(req, r));
/** Instance for a newly created record. Body instanceId is honoured only
 *  for a super-admin who selected 'all' (or that exact instance); a
 *  tenant operator can never write into another tenant via the body. */
export function createInstanceId(req: any, requested?: unknown): string {
  const reqInst = req?.instanceId || 'default';
  const want = typeof requested === 'string' && /^[A-Za-z0-9._-]{1,100}$/.test(requested) ? requested : '';
  if (req?.auth?.role === 'admin') {
    if (reqInst === 'all') return want || 'default';
    return reqInst;
  }
  if (reqInst !== 'all') return reqInst;
  const allowed: string[] = req?.allowedInstances?.length ? req.allowedInstances
    : (req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default']);
  return want && allowed.includes(want) ? want : allowed[0];
}
export function findScopedAgent(req: any, agents: any[], id: unknown): any | null {
  const key = String(id || '');
  if (!key) return null;
  const agent = (agents || []).find((a) => a.id === key || a.name === key);
  if (!agent) return null;
  // Agent principals are pinned to themselves in middleware; operators
  // must be in the agent's tenant scope. Admin 'all' spans tenants.
  if (req?.auth?.agent && !req?.auth?.uid) return req.auth.agentId === agent.id ? agent : null;
  return inScopeReq(req, agent) ? agent : null;
}

// --- Mass assignment --------------------------------------------------------
const PROTECTED_FIELDS = new Set([
  '__proto__', 'constructor', 'prototype',
  'id', 'instanceId', 'instanceIds', 'key', 'keyHash', 'token', 'tokenHash',
  'secret', 'secretHash', 'password', 'password_hash', 'role', 'roleId',
  'disabled', 'mfaEnabled', 'mfa_secret', 'mfaSecret', 'licenseId',
  'licenseOverage', 'agentId', 'createdBy', 'issuedBy', 'revokedAt',
  'pendingRemoval', 'isolated', 'autoIsolated', 'autoIsolatePending',
]);
/** Copy of `body` with tenant/security/identity fields stripped, deep
 *  enough to stop __proto__/constructor pollution via nested objects. */
export function stripProtected(body: any, extra: string[] = []): any {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {};
  const deny = new Set([...PROTECTED_FIELDS, ...extra]);
  const out: any = {};
  for (const [k, v] of Object.entries(body)) {
    if (deny.has(k)) continue;
    out[k] = sanitizeValue(v, 0);
  }
  return out;
}
export function sanitizeValue(v: any, depth: number): any {
  if (depth > 6) return null;
  if (Array.isArray(v)) return v.slice(0, 1000).map((x) => sanitizeValue(x, depth + 1));
  if (v && typeof v === 'object') {
    const out: any = {};
    for (const [k, val] of Object.entries(v)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      out[k] = sanitizeValue(val, depth + 1);
    }
    return out;
  }
  return v;
}
/** Safe dynamic-object key: never collides with Object.prototype members. */
export const safeMapKey = (instanceId: string, user: string) =>
  `${instanceId}\u0000${user}`;

// --- Output encoding --------------------------------------------------------
export function xmlEscape(v: unknown): string {
  return String(v ?? '').replace(/[<>&"']/g, (c) =>
    ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;', "'": '&apos;' }[c] as string));
}
/** CSV cell: quote, double quotes, and neutralise spreadsheet formula
 *  injection (=, +, -, @, tab/CR-led cells) with a leading apostrophe. */
export function csvCell(v: unknown): string {
  let s = String(v ?? '');
  if (/^[\t\r ]*[=+\-@|%]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

// --- Decoder / rule regex safety (ReDoS) ------------------------------------
/** Reject patterns prone to catastrophic backtracking: nested quantifiers
 *  over groups, quantified alternation groups, backreferences, and very
 *  long patterns. Applied at decoder/rule write time and again at use. */
export function regexSafetyError(pattern: unknown): string | null {
  const p = String(pattern ?? '');
  if (!p) return null;
  if (p.length > 300) return 'pattern exceeds 300 characters';
  if (/\\[1-9]/.test(p)) return 'backreferences are not allowed in decoder/rule patterns';
  // (a+)+, (a*)*, (a|aa)+, ([^x]+)* style nested quantification.
  if (/\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d)/.test(p))
    return 'nested quantifiers are not allowed (catastrophic-backtracking risk)';
  if (/\((?:[^()\\]|\\.)*\|(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d)/.test(p))
    return 'quantified alternation groups are not allowed (catastrophic-backtracking risk)';
  if (/(?:[+*]|\{\d+,\d*\})\s*(?:[+*]|\{\d)/.test(p.replace(/\\\S/g, '')))
    return 'stacked quantifiers are not allowed';
  try { new RegExp(p); } catch (e: any) { return `invalid regex: ${e.message}`; }
  return null;
}
// Nova core (phase 26): compiled-regex cache. Rule matching used to
// re-run the safety scan + RegExp construction for every rule on
// every event. Patterns are cached by pattern+flags in a bounded
// Nova TTL/LRU cache (10 min TTL); stateful flags (g/y, which carry
// lastIndex) are never cached. Safety verdicts are cached too --
// a refused pattern stays refused until TTL expiry.
const regexCache = novaCache<{ re: RegExp | null }>({
  name: 'compiled-regex', maxEntries: 512, defaultTtlMs: 10 * 60 * 1000,
});
export function safeRegExp(pattern: unknown, flags = 'i'): RegExp | null {
  const cacheable = !/[gy]/.test(flags);
  const key = `${flags}\n${String(pattern)}`;
  if (cacheable) {
    const hit = regexCache.get(key);
    if (hit) return hit.re;
  }
  let re: RegExp | null = null;
  if (!regexSafetyError(pattern)) {
    try { re = new RegExp(String(pattern), flags); } catch { re = null; }
  }
  if (cacheable) regexCache.set(key, { re }, { tags: ['regex'] });
  return re;
}

// --- SSRF-safe outbound fetch ------------------------------------------------
function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) || a >= 224;
  }
  const v = ip.toLowerCase();
  return v === '::1' || v === '::' || v.startsWith('fe8') || v.startsWith('fe9') ||
    v.startsWith('fea') || v.startsWith('feb') || v.startsWith('fc') || v.startsWith('fd') ||
    v.startsWith('ff') || v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') ||
    v.startsWith('::ffff:192.168.') || v.startsWith('::ffff:169.254.');
}
export function privateOutboundAllowed(hostname: string): boolean {
  if (/^(1|true|yes)$/i.test(process.env.ALLOW_PRIVATE_OUTBOUND || '')) return true;
  const allow = (process.env.OUTBOUND_ALLOW_HOSTS || '')
    .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  return allow.includes(hostname.toLowerCase());
}
/** Validate an admin/operator-supplied outbound URL: http(s) only, no
 *  credentials in URL, no loopback/private/link-local/metadata targets
 *  (DNS-resolved, so rebinding names are caught at check time) unless the
 *  operator explicitly allowlists private egress for internal systems
 *  (ALLOW_PRIVATE_OUTBOUND / OUTBOUND_ALLOW_HOSTS). Residual: DNS can
 *  still rebind between check and connect; pinning is documented in
 *  docs/SECURITY_PENTEST_E.md. */
export async function assertOutboundUrl(raw: string): Promise<URL> {
  let url: URL;
  try { url = new URL(raw); } catch { throw new Error('Outbound URL is not a valid URL'); }
  if (!['http:', 'https:'].includes(url.protocol))
    throw new Error('Outbound URL must be http(s)');
  if (url.username || url.password)
    throw new Error('Outbound URL must not embed credentials');
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (!host) throw new Error('Outbound URL has no host');
  if (privateOutboundAllowed(host)) return url;
  if (url.protocol === 'http:' && !/^(1|true|yes)$/i.test(process.env.ALLOW_HTTP_OUTBOUND || ''))
    throw new Error('Outbound URL must be https (set ALLOW_HTTP_OUTBOUND=true or allowlist the host for an internal http endpoint)');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') ||
      host.endsWith('.internal'))
    throw new Error('Outbound URL resolves to a local/internal host (SSRF guard)');
  const addrs = net.isIP(host) ? [{ address: host }] : await dns.lookup(host, { all: true });
  if (!addrs.length || addrs.some((a) => isPrivateIp(a.address)))
    throw new Error('Outbound URL resolves to a private/reserved address (SSRF guard)');
  return url;
}
export async function safeFetch(rawUrl: string, init: RequestInit = {}, maxBytes = 2_000_000): Promise<Response> {
  let url = await assertOutboundUrl(rawUrl);
  for (let hop = 0; hop <= 3; hop++) {
    const res = await fetch(url, { ...init, redirect: 'manual' });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('location');
      if (!loc || hop === 3) throw new Error('Outbound redirect refused (SSRF guard)');
      const next = new URL(loc, url);
      // Never forward credentials/keys across origins on redirect.
      if (next.origin !== url.origin && init.headers) {
        const h = new Headers(init.headers as any);
        h.delete('authorization'); h.delete('x-api-key'); h.delete('hibp-api-key');
        init = { ...init, headers: h };
      }
      if ((res.status === 301 || res.status === 302 || res.status === 303) &&
          init.method && init.method !== 'GET' && init.method !== 'HEAD')
        init = { ...init, method: 'GET', body: undefined };
      url = await assertOutboundUrl(next.toString());
      continue;
    }
    // Cap body size for callers that read it as text/json via clone-safe path:
    // we return the response; content-length is checked when present.
    const len = Number(res.headers.get('content-length') || 0);
    if (len > maxBytes) throw new Error('Outbound response too large');
    return res;
  }
  throw new Error('Outbound redirect refused (SSRF guard)');
}
/** Read a fetch body with a hard cap (streaming). */
export async function readBodyCapped(res: Response, maxBytes = 2_000_000): Promise<string> {
  if (!res.body) return (await res.text()).slice(0, maxBytes);
  const reader = (res.body as any).getReader();
  const chunks: Buffer[] = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { try { await reader.cancel(); } catch {} throw new Error('Outbound response too large'); }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks).toString('utf8');
}

// --- Simple in-process mutex (enrollment / licensing races) -----------------
const locks = new Map<string, Promise<void>>();
export async function withLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const prev = locks.get(key) || Promise.resolve();
  let release!: () => void;
  const mine = new Promise<void>((r) => { release = r; });
  locks.set(key, prev.then(() => mine));
  await prev;
  try { return await fn(); } finally { release(); }
}

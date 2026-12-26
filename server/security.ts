// Central defensive helpers (Workstream E pen-test fixes).
// Strict credential separation + tenant/agent authorization live in
// server.ts middleware; modules use these helpers for scope checks,
// mass-assignment stripping, SSRF-safe outbound fetches, decoder-regex
// safety, and CSV/XML output encoding. No design/UI surface here.
import crypto from 'crypto';
import dns from 'dns/promises';
import fs from 'fs';
import http from 'http';
import https from 'https';
import net from 'net';
import tls from 'tls';
import zlib from 'zlib';
import { Readable } from 'stream';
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
  if (req?.auth?.masterAdmin === true) {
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
/** Collapse CR/LF/control chars so a stored field can never forge extra
 *  lines in a line-oriented export or forwarded log stream (syslog/CEF). */
export function singleLine(v: unknown, max = 2000): string {
  return String(v ?? '').replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, max);
}
/** Download filename safe for a Content-Disposition header: no quotes,
 *  CR/LF or other controls (Node throws on those, permanently breaking
 *  the download), no path separators. Legacy stored names are cleaned
 *  at download time too, not only at upload. */
export function safeDownloadFilename(v: unknown, fallback = 'download'): string {
  const cleaned = String(v ?? '')
    .replace(/[\u0000-\u001f\u007f"\\/]/g, '_').trim().slice(0, 300);
  return cleaned && cleaned !== '.' && cleaned !== '..' ? cleaned : fallback;
}
/** Stored Content-Type safe to echo in a response header: a strict
 *  type/subtype (+ optional charset) or octet-stream. Stops CRLF header
 *  injection / stored text/html from an uploader-chosen type. */
export function safeContentType(v: unknown): string {
  const s = String(v ?? '').trim().toLowerCase();
  return /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+(;\s*charset=[a-z0-9._-]+)?$/.test(s)
    && !s.startsWith('text/html') ? s : 'application/octet-stream';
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
// Phase 35: the connection is PINNED to the addresses validated here.
// safeFetch resolves the hostname once, rejects private/reserved
// answers, then connects through a custom DNS lookup that can only
// return those validated addresses -- so a hostile DNS server cannot
// rebind the name to an internal address between check and connect
// (the DNS-rebinding TOCTOU residual from docs/SECURITY_PENTEST_E.md).
// TLS SNI + certificate validation still use the original hostname,
// and the Host header is the original host, so virtual hosting and
// signed requests (e.g. S3 SigV4 host) behave as with plain fetch.
function ipv4Private(a: number, b: number, c: number): boolean {
  return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127) || a >= 224 ||
    (a === 192 && b === 0 && c === 0);
  // 198.18.0.0/15 (benchmarking) is deliberately NOT blocked: fake-IP
  // proxies on some networks answer public names from that range, and
  // it is not a LAN/metadata target.
}
function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b, c] = ip.split('.').map(Number);
    return ipv4Private(a, b, c);
  }
  const v = ip.toLowerCase().replace(/^\[|\]$/g, '');
  // IPv4-mapped / compatible forms, dotted or hex (::ffff:7f00:1).
  const mapped = /^::(?:ffff:)?(\d+\.\d+\.\d+\.\d+)$/.exec(v);
  if (mapped) { const [a, b, c] = mapped[1].split('.').map(Number); return ipv4Private(a, b, c); }
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(v);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return ipv4Private(hi >> 8, hi & 0xff, lo >> 8);
  }
  if (v === '::1' || v === '::' || /^0+:0+:0+:0+:0+:0+:0+:0*1$/.test(v)) return true;
  const first = parseInt(v.split(':')[0] || '0', 16);
  return (first & 0xffc0) === 0xfe80 || // fe80::/10 link-local
    (first & 0xfe00) === 0xfc00 || // fc00::/7 unique-local
    (first & 0xff00) === 0xff00 || // ff00::/8 multicast
    v.startsWith('2001:db8:') || v === '2001:db8::'; // documentation
}
export function privateOutboundAllowed(hostname: string): boolean {
  if (/^(1|true|yes)$/i.test(process.env.ALLOW_PRIVATE_OUTBOUND || '')) return true;
  const allow = (process.env.OUTBOUND_ALLOW_HOSTS || '')
    .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  return allow.includes(hostname.toLowerCase());
}
interface ResolvedOutbound { url: URL; addresses: Array<{ address: string; family: number }> }
/** Validate an admin/operator-supplied outbound URL and resolve it ONCE:
 *  http(s) only, no credentials in URL, no loopback/private/link-local/
 *  metadata targets unless the operator explicitly allowlists private
 *  egress for internal systems (ALLOW_PRIVATE_OUTBOUND /
 *  OUTBOUND_ALLOW_HOSTS). The returned addresses are what safeFetch
 *  pins the connection to. */
async function resolveOutboundUrl(raw: string, opts: { allowHttp?: boolean } = {}): Promise<ResolvedOutbound> {
  let url: URL;
  try { url = new URL(raw); } catch { throw new Error('Outbound URL is not a valid URL'); }
  if (!['http:', 'https:'].includes(url.protocol))
    throw new Error('Outbound URL must be http(s)');
  if (url.username || url.password)
    throw new Error('Outbound URL must not embed credentials');
  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host) throw new Error('Outbound URL has no host');
  const allowed = privateOutboundAllowed(host);
  if (!allowed) {
    if (url.protocol === 'http:' && !opts.allowHttp && !/^(1|true|yes)$/i.test(process.env.ALLOW_HTTP_OUTBOUND || ''))
      throw new Error('Outbound URL must be https (set ALLOW_HTTP_OUTBOUND=true or allowlist the host for an internal http endpoint)');
    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') ||
        host.endsWith('.internal'))
      throw new Error('Outbound URL resolves to a local/internal host (SSRF guard)');
  }
  let addresses: Array<{ address: string; family: number }>;
  if (net.isIP(host)) addresses = [{ address: host, family: net.isIP(host) }];
  else {
    try { addresses = await dns.lookup(host, { all: true }); }
    catch (e: any) { throw new Error(`Outbound host does not resolve (${e?.code || e?.message || 'DNS error'})`); }
  }
  if (!addresses.length)
    throw new Error('Outbound URL resolves to a private/reserved address (SSRF guard)');
  if (!allowed && addresses.some((a) => isPrivateIp(a.address)))
    throw new Error('Outbound URL resolves to a private/reserved address (SSRF guard)');
  return { url, addresses };
}
export async function assertOutboundUrl(raw: string): Promise<URL> {
  return (await resolveOutboundUrl(raw)).url;
}
async function bodyBytes(body: any): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined;
  if (typeof body === 'string') return Buffer.from(body);
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString());
  if (typeof Blob !== 'undefined' && body instanceof Blob)
    return Buffer.from(await body.arrayBuffer());
  throw new Error('Outbound request body type is not supported by the SSRF-safe fetch');
}
/** Operator proxy from the environment (HTTPS_PROXY/HTTP_PROXY, the
 *  same variables Node's fetch honours with NODE_USE_ENV_PROXY).
 *  Returns null for NO_PROXY matches and for loopback/private
 *  (allowlisted internal) targets, which must connect directly. */
function proxyFor(url: URL, addresses: Array<{ address: string }>): URL | null {
  // Match Node fetch semantics: proxy env vars are honoured only
  // when the operator enabled NODE_USE_ENV_PROXY.
  if (!/^(1|true|yes)$/i.test(process.env.NODE_USE_ENV_PROXY || '')) return null;
  const host = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') ||
      host.endsWith('.local') || host.endsWith('.internal')) return null;
  if (addresses.length && addresses.every((a) => isPrivateIp(a.address))) return null;
  const noProxy = (process.env.NO_PROXY || process.env.no_proxy || '')
    .split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  for (const entry of noProxy) {
    if (entry === '*') return null;
    const bare = entry.replace(/^\./, '').split(':')[0];
    if (host === bare || host.endsWith(`.${bare}`)) return null;
  }
  const raw = url.protocol === 'https:'
    ? (process.env.HTTPS_PROXY || process.env.https_proxy ||
       process.env.ALL_PROXY || process.env.all_proxy)
    : (process.env.HTTP_PROXY || process.env.http_proxy ||
       process.env.ALL_PROXY || process.env.all_proxy);
  if (!raw) return null;
  try {
    const proxy = new URL(raw);
    return ['http:', 'https:'].includes(proxy.protocol) ? proxy : null;
  } catch { return null; }
}
/** CONNECT tunnel through the operator proxy to a VALIDATED IP, so
 *  pinning holds even behind a proxy (the proxy never resolves the
 *  target name). TLS is then layered with the original hostname. */
function proxyTunnel(proxy: URL, ip: string, port: number, host: string): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const target = net.isIPv6(ip) ? `[${ip}]:${port}` : `${ip}:${port}`;
    const auth = proxy.username
      ? `Proxy-Authorization: Basic ${Buffer.from(
          `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password || '')}`
        ).toString('base64')}\r\n` : '';
    const connect = () => {
      const sock = net.connect(Number(proxy.port || 8080), proxy.hostname, () => {
        sock.write(`CONNECT ${target} HTTP/1.1\r\nHost: ${host}:${port}\r\n${auth}` +
          'Proxy-Connection: keep-alive\r\n\r\n');
      });
      let buf = Buffer.alloc(0);
      const onData = (d: Buffer) => {
        buf = Buffer.concat([buf, d]);
        const end = buf.indexOf('\r\n\r\n');
        if (end === -1) { if (buf.length > 16384) { clearTimeout(timer); sock.destroy(); reject(new Error('Proxy CONNECT response too large')); } return; }
        clearTimeout(timer);
        sock.off('data', onData);
        const statusLine = buf.subarray(0, end).toString('latin1').split('\r\n')[0];
        if (!/^HTTP\/1\.[01] 200\b/.test(statusLine)) {
          sock.destroy();
          reject(new Error(`Proxy CONNECT refused: ${statusLine.slice(0, 120)}`));
          return;
        }
        const rest = buf.subarray(end + 4);
        if (rest.length) sock.unshift(rest);
        sock.setTimeout(0);
        resolve(sock);
      };
      sock.on('data', onData);
      sock.once('error', reject);
      const timer = setTimeout(() => { sock.destroy(); reject(new Error('Proxy CONNECT timed out')); }, 15000);
    };
    if (proxy.protocol === 'https:') {
      const tlsSock = tls.connect({
        host: proxy.hostname, port: Number(proxy.port || 443),
        servername: net.isIP(proxy.hostname) ? undefined : proxy.hostname,
      }, () => {
        // Reuse the plain path by tunnelling over the TLS socket.
        const target2 = target;
        tlsSock.write(`CONNECT ${target2} HTTP/1.1\r\nHost: ${host}:${port}\r\n${auth}` +
          'Proxy-Connection: keep-alive\r\n\r\n');
        let buf = Buffer.alloc(0);
        const onData = (d: Buffer) => {
          buf = Buffer.concat([buf, d]);
          const end = buf.indexOf('\r\n\r\n');
          // Phase 39: the https-proxy path had neither the 16 KB cap
          // nor the timeout the plain-proxy path has.
          if (end === -1) {
            if (buf.length > 16384) { clearTimeout(timer); tlsSock.destroy(); reject(new Error('Proxy CONNECT response too large')); }
            return;
          }
          clearTimeout(timer);
          tlsSock.off('data', onData);
          const statusLine = buf.subarray(0, end).toString('latin1').split('\r\n')[0];
          if (!/^HTTP\/1\.[01] 200\b/.test(statusLine)) {
            tlsSock.destroy(); reject(new Error(`Proxy CONNECT refused: ${statusLine.slice(0, 120)}`)); return;
          }
          const rest = buf.subarray(end + 4);
          if (rest.length) tlsSock.unshift(rest);
          resolve(tlsSock as unknown as net.Socket);
        };
        tlsSock.on('data', onData);
      });
      const timer = setTimeout(() => { tlsSock.destroy(); reject(new Error('Proxy CONNECT timed out')); }, 15000);
      tlsSock.once('error', (e) => { clearTimeout(timer); reject(e); });
    } else connect();
  });
}
/** One HTTP(S) request connected only to the validated addresses. */
async function pinnedRequest(
  target: ResolvedOutbound, init: RequestInit,
): Promise<Response> {
  const { url, addresses } = target;
  // Behind an operator proxy, pre-establish a CONNECT tunnel to a
  // validated IP (trying each validated address in turn); direct
  // connections pin via the custom lookup below.
  if ((init.signal as any)?.aborted)
    throw (init.signal as any).reason || new Error('Outbound request aborted');
  let tunnel: net.Socket | null = null;
  const proxy = proxyFor(url, addresses);
  if (proxy) {
    const port = url.port ? Number(url.port) : (url.protocol === 'https:' ? 443 : 80);
    const host0 = url.hostname.replace(/^\[|\]$/g, '');
    let lastErr: any = null;
    for (const a of addresses) {
      try { tunnel = await proxyTunnel(proxy, a.address, port, host0); break; }
      catch (e) { lastErr = e; }
    }
    if (!tunnel) throw lastErr || new Error('Proxy CONNECT failed');
    if (url.protocol === 'https:') {
      tunnel = await new Promise<net.Socket>((resolve, reject) => {
        const tlsSock = tls.connect({
          socket: tunnel!, servername: net.isIP(host0) ? undefined : host0,
        }, () => resolve(tlsSock as unknown as net.Socket));
        tlsSock.once('error', reject);
      });
    }
  }
  return new Promise((resolve, reject) => {
    const host = url.hostname.replace(/^\[|\]$/g, '');
    const headers = new Headers(init.headers as any);
    // Identity encoding unless the caller asked otherwise: plain
    // http.request does not auto-decompress like fetch does.
    if (!headers.has('accept-encoding')) headers.set('accept-encoding', 'identity');
    const headerObj: Record<string, string> = {};
    headers.forEach((v, k) => { headerObj[k] = v; });
    // Custom lookup: Node asks DNS for `host`; answer ONLY with the
    // addresses validated above, whatever DNS would say now.
    const lookup = (_hostname: string, options: any, callback: any) => {
      if (typeof options === 'function') { callback = options; options = {}; }
      const wantFamily = options?.family || 0;
      const pool = wantFamily
        ? addresses.filter((a) => a.family === wantFamily) : addresses;
      const usable = pool.length ? pool : addresses;
      if (options?.all) callback(null, usable.map((a) => ({ ...a })));
      else callback(null, usable[0].address, usable[0].family);
    };
    // With a proxy tunnel the socket is already TLS-wrapped for
    // https targets, so speak plain HTTP over it (https.request
    // would wrap TLS a second time and hang).
    const lib = tunnel ? http : (url.protocol === 'https:' ? https : http);
    const req = lib.request({
      protocol: url.protocol,
      hostname: host,
      port: url.port ? Number(url.port) : undefined,
      path: `${url.pathname}${url.search}`,
      method: (init.method || 'GET').toUpperCase(),
      headers: headerObj,
      lookup: lookup as any,
      ...(tunnel ? { createConnection: () => tunnel } : {}),
      // TLS identity stays the original hostname, not the pinned IP.
      servername: net.isIP(host) ? undefined : host,
      agent: false,
    } as any, (res) => {
      const outHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) v.forEach((x) => outHeaders.append(k, x));
        else outHeaders.set(k, v);
      }
      let stream: any = res;
      const enc = String(res.headers['content-encoding'] || '').toLowerCase();
      if (enc === 'gzip' || enc === 'x-gzip') stream = res.pipe(zlib.createGunzip());
      else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
      else if (enc === 'br') stream = res.pipe(zlib.createBrotliDecompress());
      if (stream !== res) {
        outHeaders.delete('content-encoding');
        outHeaders.delete('content-length');
        stream.on('error', () => res.destroy());
      }
      const status = res.statusCode || 502;
      const nullBody = [204, 205, 304].includes(status);
      resolve(new Response(nullBody ? null : (Readable.toWeb(stream) as any), {
        status, statusText: res.statusMessage || '', headers: outHeaders,
      }));
    });
    const signal: any = init.signal;
    const onAbort = () => req.destroy(signal?.reason || new Error('Outbound request aborted'));
    if (signal) {
      if (signal.aborted) { onAbort(); }
      else signal.addEventListener('abort', onAbort, { once: true });
      req.on('close', () => signal.removeEventListener?.('abort', onAbort));
    }
    req.on('error', reject);
    bodyBytes(init.body).then((bytes) => {
      if (bytes && bytes.length) {
        if (!headers.has('content-length')) req.setHeader('Content-Length', String(bytes.length));
        req.end(bytes);
      } else req.end();
    }, reject);
  });
}
export async function safeFetch(rawUrl: string, init: RequestInit = {}, maxBytes = 2_000_000,
  // allowHttp is for fixed, code-chosen http-only endpoints (ip-api
  // GeoIP); private/reserved rejection + pinning still apply. Never
  // pass it for operator-supplied URLs.
  opts: { allowHttp?: boolean } = {}): Promise<Response> {
  let target = await resolveOutboundUrl(rawUrl, opts);
  for (let hop = 0; hop <= 3; hop++) {
    const res = await pinnedRequest(target, init);
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('location');
      try { await res.body?.cancel(); } catch { /* already closed */ }
      if (!loc || hop === 3) throw new Error('Outbound redirect refused (SSRF guard)');
      const next = new URL(loc, target.url);
      // Never forward credentials/keys across origins on redirect.
      if (next.origin !== target.url.origin && init.headers) {
        const h = new Headers(init.headers as any);
        h.delete('authorization'); h.delete('x-api-key'); h.delete('hibp-api-key');
        init = { ...init, headers: h };
      }
      if ((res.status === 301 || res.status === 302 || res.status === 303) &&
          init.method && init.method !== 'GET' && init.method !== 'HEAD') {
        const h = new Headers(init.headers as any);
        h.delete('content-length'); h.delete('content-type');
        init = { ...init, method: 'GET', body: undefined, headers: h };
      }
      // Redirect target is re-validated AND re-pinned from scratch.
      target = await resolveOutboundUrl(next.toString(), opts);
      continue;
    }
    const len = Number(res.headers.get('content-length') || 0);
    if (len > maxBytes) {
      try { await res.body?.cancel(); } catch { /* already closed */ }
      throw new Error('Outbound response too large');
    }
    return res;
  }
  throw new Error('Outbound redirect refused (SSRF guard)');
}
/** Read a fetch body with a hard cap (streaming, phase 38). The cap is
 *  enforced on bytes actually received -- a chunked/gzipped upstream
 *  with no (or a lying) Content-Length cannot balloon memory, which a
 *  header check alone (safeFetch) or res.json()/res.text() allows. */
export async function readBytesCapped(res: Response, maxBytes = 2_000_000): Promise<Buffer> {
  const declared = Number(res.headers.get('content-length') || 0);
  if (declared > maxBytes) {
    try { await res.body?.cancel(); } catch { /* already closed */ }
    throw new Error('Outbound response too large');
  }
  if (!res.body) return Buffer.alloc(0);
  const reader = (res.body as any).getReader();
  const chunks: Buffer[] = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) { try { await reader.cancel(); } catch {} throw new Error('Outbound response too large'); }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}
export async function readBodyCapped(res: Response, maxBytes = 2_000_000): Promise<string> {
  return (await readBytesCapped(res, maxBytes)).toString('utf8');
}
/** Capped JSON body; throws on oversize/non-JSON (callers catch). */
export async function readJsonCapped(res: Response, maxBytes = 2_000_000): Promise<any> {
  return JSON.parse(await readBodyCapped(res, maxBytes));
}

// --- Base64 pre-decode cap (phase 40) ---------------------------------------
// Buffer.from(s, 'base64') allocates the full decoded buffer before any
// length check can run, so an oversize import/evidence/scan payload was
// decoded first and refused second. Check the encoded length first:
// decoded bytes <= maxBytes needs at most ceil(maxBytes/3)*4 non-space
// characters. Returns null (allocating nothing large) when over cap.
export function decodeBase64Capped(value: string, maxBytes: number): Buffer | null {
  const maxChars = Math.ceil(maxBytes / 3) * 4;
  let nonSpace = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c === 32 || c === 9 || c === 10 || c === 13) continue;
    if (++nonSpace > maxChars) return null;
  }
  const buf = Buffer.from(value, 'base64');
  return buf.length <= maxBytes ? buf : null;
}

// --- Local-file read cap + limit clamp (phase 41) ---------------------------
// fs.readFileSync on a local path buffered the whole file with no bound:
// a substituted/huge cert, registry, manifest, pack or legacy-state file
// could OOM the console at boot or on a request. Read at most maxBytes+1
// through a descriptor (stat size alone lies for /proc and growing
// files) and refuse honestly past the cap.
export function readFileCappedSync(file: string, maxBytes: number): Buffer {
  const fd = fs.openSync(file, 'r');
  try {
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const want = Math.min(64 * 1024, maxBytes + 1 - total);
      if (want <= 0) break;
      const buf = Buffer.alloc(want);
      const n = fs.readSync(fd, buf, 0, want, null);
      if (n === 0) break;
      chunks.push(buf.subarray(0, n));
      total += n;
      if (total > maxBytes) break;
    }
    if (total > maxBytes)
      throw new Error(`local file ${file} exceeds the ${maxBytes}-byte read cap; refusing to load it`);
    return Buffer.concat(chunks, total);
  } finally { fs.closeSync(fd); }
}

/** Clamp a caller-supplied list limit into [1, max]. A negative limit
 *  used to pass Math.min(max, limit) untouched and slice(0, -1)
 *  returned all-but-one rows -- a cap bypass. Non-numeric/0 -> def. */
export function clampLimit(value: unknown, def: number, max: number): number {
  const n = Math.floor(Number(value));
  if (!Number.isFinite(n) || n === 0) return Math.min(Math.max(1, def), max);
  return Math.min(max, Math.max(1, n));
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

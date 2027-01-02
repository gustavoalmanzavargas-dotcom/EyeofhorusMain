import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import tls from 'tls';
import {
  consumeTotp, createAuthUser, findAuthUserByEmail, findAuthUserById,
  getMfaState, issueToken, updateAuthUser, setSessionCookie, mfaEnrollmentRequired,
} from './auth';
import { hitPersistedBucket } from './ephemeralStore';
import { readFileCappedSync } from './security';
import { resolveSsoTenant, type TenantLookup } from './tenantClaim';

// ---------------------------------------------------------------------------
// LDAPS / Active Directory bind login (real LDAPv3 wire protocol).
//
// Implemented directly on Node net/tls sockets (BER encoding, simple bind,
// subtree search) so there is no extra dependency to audit. Configuration
// is environment-only (operator-supplied directory + credentials):
//
//   LDAP_URL                ldaps://dc01.corp.example:636  (required)
//                           Plain ldap:// is REFUSED unless
//                           LDAP_ALLOW_PLAINTEXT=true is set explicitly
//                           (a warning is logged and reported in status);
//                           there is never a silent TLS->plaintext fallback.
//   LDAP_BASE_DN            dc=corp,dc=example            (required)
//   -- pick ONE bind strategy --
//   LDAP_BIND_DN            service account DN for search-then-bind
//   LDAP_BIND_PASSWORD      service account password
//   LDAP_USER_DN_TEMPLATE   direct bind, e.g.
//                           uid={username},ou=people,dc=corp,dc=example
//                           or {username}@corp.example (AD UPN)
//   -- optional --
//   LDAP_PROVIDER_NAME      login button label (default "LDAP")
//   LDAP_USER_FILTER        default
//                           (|(uid={username})(mail={username})
//                            (sAMAccountName={username})
//                            (userPrincipalName={username}))
//                           {username} is RFC 4515-escaped before use.
//   LDAP_EMAIL_ATTRIBUTE    default "mail" (falls back to
//                           userPrincipalName, an email-shaped username,
//                           then username@LDAP_EMAIL_DOMAIN)
//   LDAP_EMAIL_DOMAIN       domain used to build an email from a bare
//                           username when the directory returns none
//   LDAP_NAME_ATTRIBUTE     default "displayName" (falls back to cn)
//   LDAP_GROUP_ATTRIBUTE    default "memberOf" (AD style)
//   LDAP_GROUP_BASE_DN      if set, groups are also found by searching
//   LDAP_GROUP_FILTER       default "(member={dn})"; {dn} and {username}
//                           are escaped. Group DNs + cn values are used.
//   LDAP_ADMIN_GROUPS       ";"-separated group DNs or cn names -> admin
//   LDAP_GROUP_ROLE_MAP     JSON, e.g.
//                           {"CN=Horus Admins,DC=corp,DC=example":"admin",
//                            "horus-viewers":"viewer"}
//   LDAP_REQUIRED_GROUPS    ";"-separated; if set the user must be in
//                           at least one of these groups to sign in
//   LDAP_GROUP_ROLE_STRICT  "true": mapped role is applied exactly,
//                           including demoting an existing admin. Default
//                           off (mapping promotes / assigns on JIT only,
//                           matching OIDC/SAML; admins are never demoted
//                           by a directory change alone).
//   LDAP_DEFAULT_ROLE       role for JIT accounts with no group mapping
//                           (admin|operator|viewer, default operator)
//   LDAP_ALLOWED_DOMAINS    comma list of email domains allowed via LDAP
//   LDAP_JIT_PROVISIONING   "true" to auto-create the operator account on
//                           first LDAP login (default OFF: the account
//                           must already exist, so directory access alone
//                           never grants console access)
//   LDAP_TLS_CA_FILE        PEM CA bundle for verifying the directory
//                           certificate (internal AD CA). Verification is
//                           ON by default against the system roots.
//   LDAP_TLS_SERVERNAME     override the TLS server name checked against
//                           the certificate (default: URL hostname)
//   LDAP_TLS_REJECT_UNAUTHORIZED  "false" disables certificate
//                           verification (logged warning; not recommended)
//   LDAP_TIMEOUT_MS         connect/operation timeout (default 10000)
//
// Security properties:
//   - Empty passwords are refused before any bind is sent (LDAP treats a
//     simple bind with an empty password as an unauthenticated bind on
//     many servers -- the classic auth-bypass trap).
//   - Username/filter/DN values are escaped (RFC 4515 / RFC 4514), so a
//     crafted username cannot widen the search filter.
//   - Search-then-bind requires exactly one matching entry.
//   - Failures are generic ("invalid credentials"); directory errors are
//     502 without internal detail. Passwords are never logged/audited.
//   - Per-IP+username rate limiting and audit entries on every outcome.
//   - Local MFA, when enabled on the account, is still required.
//   - Disabled local accounts stay disabled; ALLOWED_USER_EMAILS gating
//     in server.ts is applied exactly as for password login.
// ---------------------------------------------------------------------------

export interface LdapDeps {
  allowedUserEmails: string[];
  normalizeRole: (role: string) => string;
  ensureDirectoryUser: (account: any, roleId: string) => void;
  audit: (req: any, action: string, detail?: any) => void;
  tenantLookup?: TenantLookup;
}

interface LdapConfig {
  url: URL;
  secure: boolean;
  plaintextAllowed: boolean;
  baseDn: string;
  bindDn: string;
  bindPassword: string;
  userDnTemplate: string;
  providerName: string;
  userFilter: string;
  emailAttribute: string;
  emailDomain: string;
  nameAttribute: string;
  groupAttribute: string;
  groupBaseDn: string;
  groupFilter: string;
  adminGroups: string[];
  groupRoleMap: Map<string, string>;
  requiredGroups: string[];
  groupRoleStrict: boolean;
  defaultRole: string;
  allowedDomains: string[];
  jitProvisioning: boolean;
  tenantAttribute: string;
  tlsCa: string | null;
  tlsServername: string;
  tlsRejectUnauthorized: boolean;
  timeoutMs: number;
}

const truthy = (v?: string) => /^(true|1|yes)$/i.test((v || '').trim());
const semiList = (v?: string) => (v || '').split(';').map((s) => s.trim().toLowerCase()).filter(Boolean);
const commaList = (v?: string) => (v || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);

let warnedPlaintext = false;
let warnedInsecureTls = false;

function ldapConfig(): LdapConfig | null {
  const rawUrl = (process.env.LDAP_URL || '').trim();
  const baseDn = (process.env.LDAP_BASE_DN || '').trim();
  if (!rawUrl || !baseDn) return null;
  let url: URL;
  try { url = new URL(rawUrl); } catch { return null; }
  if (url.protocol !== 'ldaps:' && url.protocol !== 'ldap:') return null;
  if (!url.hostname) return null;
  const secure = url.protocol === 'ldaps:';
  const plaintextAllowed = truthy(process.env.LDAP_ALLOW_PLAINTEXT);
  if (!secure && !plaintextAllowed) return null; // no plaintext fallback
  if (!secure && !warnedPlaintext) {
    warnedPlaintext = true;
    console.warn('[Cyverax Horus Shield] WARNING: LDAP_ALLOW_PLAINTEXT=true and LDAP_URL uses ldap:// -- ' +
      'directory bind passwords will cross the network UNENCRYPTED. Use ldaps:// in production.');
  }
  const bindDn = (process.env.LDAP_BIND_DN || '').trim();
  const bindPassword = process.env.LDAP_BIND_PASSWORD || '';
  const userDnTemplate = (process.env.LDAP_USER_DN_TEMPLATE || '').trim();
  if (bindDn && !bindPassword) return null; // empty service password = unauthenticated bind
  if (!bindDn && !userDnTemplate) return null;
  if (userDnTemplate && !userDnTemplate.includes('{username}')) return null;

  const groupRoleMap = new Map<string, string>();
  const rawMap = (process.env.LDAP_GROUP_ROLE_MAP || '').trim();
  if (rawMap) {
    try {
      const parsed = JSON.parse(rawMap);
      for (const [group, role] of Object.entries(parsed)) {
        const r = String(role).toLowerCase();
        if (['admin', 'operator', 'viewer'].includes(r)) groupRoleMap.set(group.trim().toLowerCase(), r);
      }
    } catch { return null; } // misconfigured mapping must not silently widen access
  }
  const defaultRoleRaw = (process.env.LDAP_DEFAULT_ROLE || 'operator').trim().toLowerCase();
  const tlsRejectUnauthorized = !/^(false|0|no)$/i.test((process.env.LDAP_TLS_REJECT_UNAUTHORIZED || '').trim());
  if (secure && !tlsRejectUnauthorized && !warnedInsecureTls) {
    warnedInsecureTls = true;
    console.warn('[Cyverax Horus Shield] WARNING: LDAP_TLS_REJECT_UNAUTHORIZED=false -- the directory ' +
      'certificate will NOT be verified. Prefer LDAP_TLS_CA_FILE with your internal CA.');
  }
  let tlsCa: string | null = null;
  const caFile = (process.env.LDAP_TLS_CA_FILE || '').trim();
  if (caFile) {
    try { tlsCa = readFileCappedSync(caFile, 1024 * 1024).toString('utf8'); } catch { return null; }
    if (!tlsCa.includes('BEGIN CERTIFICATE')) return null;
  }
  const timeoutMs = Math.min(60000, Math.max(1000, Number(process.env.LDAP_TIMEOUT_MS) || 10000));
  return {
    url, secure, plaintextAllowed, baseDn, bindDn, bindPassword, userDnTemplate,
    providerName: (process.env.LDAP_PROVIDER_NAME || 'LDAP').trim().slice(0, 60) || 'LDAP',
    userFilter: (process.env.LDAP_USER_FILTER || '').trim() ||
      '(|(uid={username})(mail={username})(sAMAccountName={username})(userPrincipalName={username}))',
    emailAttribute: (process.env.LDAP_EMAIL_ATTRIBUTE || 'mail').trim() || 'mail',
    emailDomain: (process.env.LDAP_EMAIL_DOMAIN || '').trim().toLowerCase(),
    nameAttribute: (process.env.LDAP_NAME_ATTRIBUTE || 'displayName').trim() || 'displayName',
    groupAttribute: (process.env.LDAP_GROUP_ATTRIBUTE || 'memberOf').trim() || 'memberOf',
    groupBaseDn: (process.env.LDAP_GROUP_BASE_DN || '').trim(),
    groupFilter: (process.env.LDAP_GROUP_FILTER || '').trim() || '(member={dn})',
    adminGroups: semiList(process.env.LDAP_ADMIN_GROUPS),
    groupRoleMap,
    requiredGroups: semiList(process.env.LDAP_REQUIRED_GROUPS),
    groupRoleStrict: truthy(process.env.LDAP_GROUP_ROLE_STRICT),
    defaultRole: ['admin', 'operator', 'viewer'].includes(defaultRoleRaw) ? defaultRoleRaw : 'operator',
    allowedDomains: commaList(process.env.LDAP_ALLOWED_DOMAINS),
    jitProvisioning: truthy(process.env.LDAP_JIT_PROVISIONING),
    tenantAttribute: (process.env.LDAP_TENANT_ATTRIBUTE || 'horusTenant').trim() || 'horusTenant',
    tlsCa,
    tlsServername: (process.env.LDAP_TLS_SERVERNAME || '').trim(),
    tlsRejectUnauthorized,
    timeoutMs,
  };
}

// --- Escaping ---------------------------------------------------------------

/** RFC 4515 search-filter value escaping. */
export function escapeFilterValue(value: string): string {
  return value.replace(/[\0()*\\]/g, (c) =>
    '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

/** RFC 4514 DN value escaping (for the direct-bind template). */
export function escapeDnValue(value: string): string {
  return value
    .replace(/^([ #])/, '\\$1')
    .replace(/([,=+<>#;\\"'\0])|(\s$)/g, (m) => '\\' + m);
}

// --- BER encoding -----------------------------------------------------------

function berLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), berLength(content.length), content]);
}
const octetString = (s: string) => tlv(0x04, Buffer.from(s, 'utf8'));
const berInteger = (n: number) => {
  const bytes: number[] = [];
  let v = n;
  do { bytes.unshift(v & 0xff); v >>= 8; } while (v > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return tlv(0x02, Buffer.from(bytes));
};
const enumerated = (n: number) => {
  const body = berInteger(n);
  body[0] = 0x0a;
  return body;
};
const berBoolean = (b: boolean) => tlv(0x01, Buffer.from([b ? 0xff : 0x00]));

// Search-filter parser: (&...)(|...)(!...)(attr=value)(attr=*)(attr>=v)
// (attr<=v)(attr~=v) and substring values (a*b*c). The template has
// already had {username}/{dn} substituted with escaped values, so any
// literal * left in a value is an intentional wildcard from the operator's
// configured filter, never from user input.
function parseFilter(input: string): Buffer {
  let pos = 0;
  const fail = () => { throw new Error('Invalid LDAP search filter'); };
  function parseOne(): Buffer {
    if (input[pos] !== '(') fail();
    pos++;
    const c = input[pos];
    if (c === '&' || c === '|') {
      pos++;
      const parts: Buffer[] = [];
      while (input[pos] === '(') parts.push(parseOne());
      if (!parts.length || input[pos] !== ')') fail();
      pos++;
      return tlv(c === '&' ? 0xa0 : 0xa1, Buffer.concat(parts));
    }
    if (c === '!') {
      pos++;
      const inner = parseOne();
      if (input[pos] !== ')') fail();
      pos++;
      return tlv(0xa2, inner);
    }
    // Simple assertion: attr op value
    const start = pos;
    while (pos < input.length && !'=<>~()'.includes(input[pos])) pos++;
    const attr = input.slice(start, pos).trim();
    if (!/^[A-Za-z][A-Za-z0-9-]*$/.test(attr) && !/^\d+(\.\d+)+$/.test(attr)) fail();
    let op = '=';
    if (input.startsWith('>=', pos) || input.startsWith('<=', pos) || input.startsWith('~=', pos)) {
      op = input.slice(pos, pos + 2); pos += 2;
    } else if (input[pos] === '=') {
      pos++;
    } else fail();
    const valueStart = pos;
    while (pos < input.length && input[pos] !== ')') pos++;
    if (input[pos] !== ')') fail();
    const rawValue = input.slice(valueStart, pos);
    pos++; // consume ')'
    const unescape = (s: string) => s.replace(/\\([0-9a-fA-F]{2})/g,
      (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
    if (op === '=' && rawValue === '*') return tlv(0x87, Buffer.from(attr, 'utf8'));
    if (op === '=' && rawValue.includes('*')) {
      const segments = rawValue.split('*').map(unescape);
      const parts: Buffer[] = [octetString(attr)];
      const subs: Buffer[] = [];
      segments.forEach((seg, i) => {
        if (!seg) return;
        const tag = i === 0 ? 0x80 : i === segments.length - 1 ? 0x82 : 0x81;
        subs.push(tlv(tag, Buffer.from(seg, 'utf8')));
      });
      parts.push(tlv(0x30, Buffer.concat(subs)));
      return tlv(0xa4, Buffer.concat(parts));
    }
    const tag = op === '=' ? 0xa3 : op === '>=' ? 0xa5 : op === '<=' ? 0xa6 : 0xa8;
    return tlv(tag, Buffer.concat([octetString(attr), octetString(unescape(rawValue))]));
  }
  const out = parseOne();
  if (pos !== input.length) fail();
  return out;
}

// --- BER decoding -----------------------------------------------------------

interface BerNode { tag: number; content: Buffer; children: BerNode[] | null; total: number }

/** Parse one TLV at offset. Returns null when more bytes are needed. */
function parseTlv(buf: Buffer, offset: number, depth = 0): BerNode | null {
  // Phase 39: deeply nested BER must not stack-overflow the console.
  if (depth > 32) throw new Error('LDAP message nested too deeply');
  if (buf.length - offset < 2) return null;
  const tag = buf[offset];
  if ((tag & 0x1f) === 0x1f) throw new Error('Unsupported multi-byte LDAP tag');
  let pos = offset + 1;
  const firstLen = buf[pos++];
  let length: number;
  if (firstLen < 0x80) {
    length = firstLen;
  } else {
    const nBytes = firstLen & 0x7f;
    if (nBytes === 0) throw new Error('Indefinite LDAP length not allowed');
    if (nBytes > 4) throw new Error('LDAP message too large');
    if (buf.length - pos < nBytes) return null;
    length = 0;
    for (let i = 0; i < nBytes; i++) length = (length << 8) | buf[pos++];
  }
  if (length > 16 * 1024 * 1024) throw new Error('LDAP message too large');
  if (buf.length - pos < length) return null;
  const content = buf.subarray(pos, pos + length);
  let children: BerNode[] | null = null;
  if (tag & 0x20) { // constructed
    children = [];
    let inner = 0;
    while (inner < content.length) {
      const child = parseTlv(content, inner, depth + 1);
      if (!child) throw new Error('Truncated LDAP message');
      if (children.length >= 65536) throw new Error('LDAP message has too many elements');
      children.push(child);
      inner += child.total;
    }
    if (inner !== content.length) throw new Error('Malformed LDAP message');
  }
  return { tag, content, children, total: pos - offset + length };
}

function berIntValue(node: BerNode): number {
  let v = 0;
  for (const b of node.content) v = (v << 8) | b;
  return v;
}

// --- LDAP client ------------------------------------------------------------

export interface LdapEntry { dn: string; attrs: Map<string, string[]> }

class LdapError extends Error {
  constructor(message: string, public resultCode?: number) { super(message); }
}

class LdapConnection {
  private socket: net.Socket;
  private buffer: Buffer = Buffer.alloc(0);
  private waiters = new Map<number, { resolve: (n: BerNode) => void; reject: (e: Error) => void }>();
  private nextId = 1;
  private closed = false;

  private constructor(socket: net.Socket, private timeoutMs: number) {
    this.socket = socket;
    socket.on('data', (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      // Phase 39: one PDU is capped at 16 MB in parseTlv; the pending
      // buffer (incomplete PDU + pipelined PDUs) is capped too, so a
      // flooding directory cannot grow console memory without limit.
      if (this.buffer.length > 32 * 1024 * 1024) {
        this.failAll(new LdapError('LDAP response exceeds the size cap'));
        this.socket.destroy();
        return;
      }
      try {
        for (;;) {
          const msg = parseTlv(this.buffer, 0);
          if (!msg) break;
          this.buffer = this.buffer.subarray(msg.total);
          const id = msg.children && msg.children[0] ? berIntValue(msg.children[0]) : 0;
          const waiter = this.waiters.get(id);
          if (waiter && msg.children && msg.children[1]) {
            // Search delivers several PDUs under one message id; the
            // waiter stays registered until the caller removes it.
            waiter.resolve(msg.children[1]);
          }
        }
      } catch (e: any) {
        this.failAll(e);
        this.socket.destroy();
      }
    });
    socket.on('error', (e) => this.failAll(e));
    socket.on('close', () => {
      if (!this.closed) this.failAll(new LdapError('LDAP connection closed'));
    });
  }

  private failAll(e: Error) {
    for (const [, w] of this.waiters) w.reject(e);
    this.waiters.clear();
  }

  static connect(cfg: LdapConfig): Promise<LdapConnection> {
    const port = Number(cfg.url.port) || (cfg.secure ? 636 : 389);
    const host = cfg.url.hostname.replace(/^\[|\]$/g, '');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        socket.destroy();
        reject(new LdapError('LDAP connect timeout'));
      }, cfg.timeoutMs);
      const onError = (e: Error) => { clearTimeout(timer); reject(e); };
      const socket: net.Socket = cfg.secure
        ? tls.connect({
            host, port,
            servername: cfg.tlsServername || (net.isIP(host) ? undefined : host),
            ca: cfg.tlsCa || undefined,
            rejectUnauthorized: cfg.tlsRejectUnauthorized,
            minVersion: 'TLSv1.2',
          })
        : net.connect({ host, port });
      socket.once('error', onError);
      socket.once(cfg.secure ? 'secureConnect' : 'connect', () => {
        clearTimeout(timer);
        socket.removeListener('error', onError);
        socket.setTimeout(cfg.timeoutMs, () => socket.destroy(new LdapError('LDAP socket timeout')));
        resolve(new LdapConnection(socket, cfg.timeoutMs));
      });
    });
  }

  /** Send one request; collect response PDUs until `isFinal` accepts one. */
  private request(op: Buffer, isFinal: (opNode: BerNode) => boolean): Promise<BerNode[]> {
    const id = this.nextId++;
    const message = tlv(0x30, Buffer.concat([berInteger(id), op]));
    return new Promise((resolve, reject) => {
      const responses: BerNode[] = [];
      let responseBytes = 0;
      const timer = setTimeout(() => {
        this.waiters.delete(id);
        reject(new LdapError('LDAP operation timeout'));
      }, this.timeoutMs);
      const waiter = {
        resolve: (opNode: BerNode) => {
          // Phase 39: a directory ignoring size limits cannot stream
          // unbounded PDUs into memory; refuse past the cap.
          responseBytes += opNode.total;
          if (responses.length >= 10000 || responseBytes > 32 * 1024 * 1024) {
            clearTimeout(timer);
            this.waiters.delete(id);
            this.socket.destroy();
            reject(new LdapError('LDAP response exceeds the size/count cap'));
            return;
          }
          responses.push(opNode);
          if (isFinal(opNode)) {
            clearTimeout(timer);
            this.waiters.delete(id);
            resolve(responses);
          } else {
            // Re-arm: each PDU resolves the current promise only, so
            // register a fresh waiter for the next PDU.
            this.waiters.set(id, waiter);
          }
        },
        reject: (e: Error) => { clearTimeout(timer); reject(e); },
      };
      this.waiters.set(id, waiter);
      this.socket.write(message, (e) => { if (e) { clearTimeout(timer); this.waiters.delete(id); reject(e); } });
    });
  }

  async bind(dn: string, password: string): Promise<void> {
    if (!password) throw new LdapError('Refusing LDAP bind with empty password', 49);
    const op = tlv(0x60, Buffer.concat([
      berInteger(3), octetString(dn), tlv(0x80, Buffer.from(password, 'utf8')),
    ]));
    const [res] = await this.request(op, () => true);
    if (!res || res.tag !== 0x61) throw new LdapError('Unexpected LDAP bind response');
    const code = res.children?.[0] ? berIntValue(res.children[0]) : -1;
    if (code !== 0) throw new LdapError(`LDAP bind failed (${code})`, code);
  }

  async search(baseDn: string, filter: string, attributes: string[], sizeLimit = 10): Promise<LdapEntry[]> {
    const op = tlv(0x63, Buffer.concat([
      octetString(baseDn),
      enumerated(2), // wholeSubtree
      enumerated(0), // neverDerefAliases
      berInteger(sizeLimit),
      berInteger(Math.ceil(this.timeoutMs / 1000)),
      berBoolean(false),
      parseFilter(filter),
      tlv(0x30, Buffer.concat(attributes.map(octetString))),
    ]));
    const responses = await this.request(op, (n) => n.tag === 0x65);
    const entries: LdapEntry[] = [];
    for (const res of responses) {
      if (res.tag === 0x64) { // SearchResultEntry
        const dn = res.children?.[0]?.content.toString('utf8') || '';
        const attrs = new Map<string, string[]>();
        for (const attrNode of res.children?.[1]?.children || []) {
          const name = attrNode.children?.[0]?.content.toString('utf8').toLowerCase() || '';
          const values = (attrNode.children?.[1]?.children || [])
            .map((v) => v.content.toString('utf8'));
          if (name) attrs.set(name, values);
        }
        entries.push({ dn, attrs });
      } else if (res.tag === 0x65) { // SearchResultDone
        const code = res.children?.[0] ? berIntValue(res.children[0]) : -1;
        // 0 success; 4 sizeLimitExceeded still returns usable entries
        // (callers that need exactly-one treat >1 as failure anyway).
        if (code !== 0 && code !== 4) throw new LdapError(`LDAP search failed (${code})`, code);
      }
      // 0x73 SearchResultReference: referrals are not chased.
    }
    return entries;
  }

  close(): void {
    this.closed = true;
    try {
      const id = this.nextId++;
      this.socket.write(tlv(0x30, Buffer.concat([berInteger(id), tlv(0x42, Buffer.alloc(0))])));
    } catch { /* already gone */ }
    this.socket.end();
    setTimeout(() => this.socket.destroy(), 250).unref?.();
  }
}

// --- Authentication flow ----------------------------------------------------

interface DirectoryIdentity {
  dn: string;
  email: string;
  name: string;
  groups: string[]; // lowercased DNs and cn names
  tenant: string;
}

function groupKeys(values: string[]): string[] {
  const keys = new Set<string>();
  for (const v of values) {
    const trimmed = v.trim();
    if (!trimmed) continue;
    keys.add(trimmed.toLowerCase());
    const cn = /(?:^|,)\s*cn=([^,]+)/i.exec(trimmed);
    if (cn) keys.add(cn[1].replace(/\\(.)/g, '$1').trim().toLowerCase());
  }
  return [...keys];
}

async function collectGroups(
  cfg: LdapConfig, conn: LdapConnection, entry: LdapEntry | null, dn: string, username: string,
): Promise<string[]> {
  const values: string[] = [...(entry?.attrs.get(cfg.groupAttribute.toLowerCase()) || [])];
  if (cfg.groupBaseDn) {
    const filter = cfg.groupFilter
      .replaceAll('{dn}', escapeFilterValue(dn))
      .replaceAll('{username}', escapeFilterValue(username));
    const groupEntries = await conn.search(cfg.groupBaseDn, filter, ['cn'], 200);
    for (const g of groupEntries) {
      values.push(g.dn);
      values.push(...(g.attrs.get('cn') || []));
    }
  }
  return groupKeys(values);
}

function identityFromEntry(cfg: LdapConfig, entry: LdapEntry, username: string, groups: string[]): DirectoryIdentity {
  const first = (attr: string) => entry.attrs.get(attr.toLowerCase())?.[0]?.trim() || '';
  let email = first(cfg.emailAttribute) || first('userPrincipalName');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(username)) email = username;
    else if (cfg.emailDomain) email = `${username.split('@')[0]}@${cfg.emailDomain}`;
    else email = '';
  }
  const name = first(cfg.nameAttribute) || first('cn') || username.split('@')[0];
  return { dn: entry.dn, email: email.toLowerCase(), name: name.slice(0, 120), groups, tenant: first(cfg.tenantAttribute) };
}

/**
 * Verify username+password against the directory.
 * Returns the identity, null for bad credentials, throws LdapError for
 * directory/transport failures.
 */
async function authenticate(cfg: LdapConfig, username: string, password: string): Promise<DirectoryIdentity | null> {
  const conn = await LdapConnection.connect(cfg);
  try {
    const attrs = [cfg.emailAttribute, 'userPrincipalName', cfg.nameAttribute, 'cn', cfg.groupAttribute, cfg.tenantAttribute];
    if (cfg.bindDn) {
      // Search-then-bind with the service account.
      await conn.bind(cfg.bindDn, cfg.bindPassword);
      const filter = cfg.userFilter.replaceAll('{username}', escapeFilterValue(username));
      const entries = await conn.search(cfg.baseDn, filter, attrs, 2);
      if (entries.length !== 1) return null; // unknown or ambiguous: generic failure
      const entry = entries[0];
      const groups = await collectGroups(cfg, conn, entry, entry.dn, username);
      try {
        await conn.bind(entry.dn, password); // rebind as the user
      } catch (e: any) {
        if (e instanceof LdapError && e.resultCode === 49) return null;
        throw e;
      }
      return identityFromEntry(cfg, entry, username, groups);
    }
    // Direct bind via DN/UPN template.
    const bindName = cfg.userDnTemplate.replaceAll('{username}',
      cfg.userDnTemplate.includes('@') && !cfg.userDnTemplate.includes('=')
        ? username // UPN form: no DN escaping
        : escapeDnValue(username));
    try {
      await conn.bind(bindName, password);
    } catch (e: any) {
      if (e instanceof LdapError && e.resultCode === 49) return null;
      throw e;
    }
    // Best-effort attribute/group lookup as the bound user (AD and most
    // directories allow self-read). Failure here does not undo a good
    // bind; identity falls back to the username.
    let entry: LdapEntry | null = null;
    let groups: string[] = [];
    try {
      const filter = cfg.userFilter.replaceAll('{username}', escapeFilterValue(username));
      const entries = await conn.search(cfg.baseDn, filter, attrs, 2);
      if (entries.length === 1) entry = entries[0];
      if (entry) groups = await collectGroups(cfg, conn, entry, entry.dn, username);
    } catch { /* self-search not permitted: fall back below */ }
    if (entry) return identityFromEntry(cfg, entry, username, groups);
    const email = /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(username)
      ? username.toLowerCase()
      : cfg.emailDomain ? `${username.split('@')[0].toLowerCase()}@${cfg.emailDomain}` : '';
    return { dn: bindName, email, name: username.split('@')[0], groups, tenant: '' };
  } finally {
    conn.close();
  }
}

const ROLE_RANK: Record<string, number> = { viewer: 1, operator: 2, admin: 3 };
const roleToRoleId = (role: string) => role === 'admin' ? 'r1' : role === 'viewer' ? 'r3' : 'r2';

function mappedRole(cfg: LdapConfig, groups: string[]): string | null {
  let best: string | null = null;
  const consider = (role: string) => {
    if (!best || ROLE_RANK[role] > ROLE_RANK[best]) best = role;
  };
  for (const g of groups) {
    if (cfg.adminGroups.includes(g)) consider('admin');
    const mapped = cfg.groupRoleMap.get(g);
    if (mapped) consider(mapped);
  }
  return best;
}

// --- Routes -----------------------------------------------------------------

export function registerLdap(app: any, deps: LdapDeps): void {
  // Phase 24: per-IP+username attempts persist in app_state (store
  // p24.rate.ldap-login, SHA-256-hashed key so the raw IP/username
  // never lands in the database, AES-256-GCM value), so a restart or
  // second replica does not reset directory password guessing. The
  // in-memory map remains the mirror/fallback if the database is
  // briefly unavailable; the effective count is the max of both.
  const attempts = new Map<string, { count: number; resetAt: number }>();
  async function rateLimited(key: string): Promise<{ limited: boolean; retryAfterSeconds: number }> {
    const now = Date.now();
    if (attempts.size > 10000) {
      for (const [k, v] of attempts) if (v.resetAt < now) attempts.delete(k);
    }
    let entry = attempts.get(key);
    if (!entry || entry.resetAt < now) {
      entry = { count: 0, resetAt: now + 15 * 60 * 1000 };
      attempts.set(key, entry);
    }
    entry.count += 1;
    try {
      const persisted = await hitPersistedBucket(
        'p24.rate.ldap-login', key, 15 * 60 * 1000, entry.count, 5000);
      if (persisted.count > entry.count) entry.count = persisted.count;
      entry.resetAt = persisted.resetAt;
    } catch { /* mirror keeps counting */ }
    return {
      limited: entry.count > 20,
      retryAfterSeconds: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }

  app.get('/api/auth/ldap/status', (_req: any, res: any) => {
    const cfg = ldapConfig();
    res.json({
      configured: !!cfg,
      providerName: cfg?.providerName || null,
      secureTransport: cfg ? cfg.secure : null,
      plaintextWarning: cfg ? !cfg.secure : false,
    });
  });

  app.post('/api/auth/ldap/login', async (req: any, res: any) => {
    const cfg = ldapConfig();
    if (!cfg) {
      return res.status(501).json({
        error: 'Directory sign-in is not configured on this server (LDAP_URL / LDAP_BASE_DN / LDAP_BIND_DN+LDAP_BIND_PASSWORD or LDAP_USER_DN_TEMPLATE).',
      });
    }
    const username = String(req.body?.username || req.body?.email || '').trim();
    const password = String(req.body?.password || '');
    if (!username || !password) {
      // Empty password must never reach a bind (unauthenticated-bind trap).
      return res.status(400).json({ error: 'Username and password are required.' });
    }
    if (username.length > 256 || password.length > 1024) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }
    const ldapLimit = await rateLimited(`${req.ip}:${username.toLowerCase()}`);
    if (ldapLimit.limited) {
      deps.audit(req, 'auth.ldap.rate-limited', username);
      res.setHeader('Retry-After', String(ldapLimit.retryAfterSeconds));
      return res.status(429).json({
        error: 'Too many failed attempts. Please wait a moment and try again.',
        retryAfterSeconds: ldapLimit.retryAfterSeconds,
      });
    }

    let identity: DirectoryIdentity | null;
    try {
      identity = await authenticate(cfg, username, password);
    } catch (e: any) {
      deps.audit(req, 'auth.ldap.error', `${username}: ${e?.message || 'directory error'}`);
      return res.status(502).json({ error: 'Directory service is unavailable. Please try again later.' });
    }
    if (!identity) {
      deps.audit(req, 'auth.ldap.login-failed', username);
      return res.status(401).json({ error: 'Invalid security credentials. Please check your username and password.' });
    }
    const email = identity.email;
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      deps.audit(req, 'auth.ldap.no-email', identity.dn);
      return res.status(403).json({ error: 'Directory account has no usable email address. Ask an administrator to set one (or LDAP_EMAIL_DOMAIN).' });
    }
    const domain = email.split('@')[1];
    if (cfg.allowedDomains.length && !cfg.allowedDomains.includes(domain)) {
      deps.audit(req, 'auth.ldap.domain-refused', email);
      return res.status(403).json({ error: 'This email domain is not allowed to sign in via the directory.' });
    }
    if (deps.allowedUserEmails.length && !deps.allowedUserEmails.includes(email)) {
      deps.audit(req, 'auth.ldap.not-authorized', email);
      return res.status(403).json({ error: 'Forbidden: account is not an authorized operator' });
    }
    if (cfg.requiredGroups.length && !identity.groups.some((g) => cfg.requiredGroups.includes(g))) {
      deps.audit(req, 'auth.ldap.group-refused', email);
      return res.status(403).json({ error: 'Directory account is not in a group allowed to sign in.' });
    }

    const role = mappedRole(cfg, identity.groups);
    let row = await findAuthUserByEmail(email);
    const existingIds = row ? await findAuthUserById(row.id).then(a => a?.instanceIds ?? []) : null;
    const tenant = resolveSsoTenant({ claim: identity.tenant, existingInstanceIds: existingIds, tenantLookup: deps.tenantLookup });
    if (!tenant.ok) {
      deps.audit(req, 'auth.ldap.tenant-refused', `${email}: ${tenant.error}`);
      return res.status(403).json({ error: tenant.error });
    }
    if (!row) {
      if (!cfg.jitProvisioning) {
        deps.audit(req, 'auth.ldap.no-local-account', email);
        return res.status(403).json({ error: 'No operator account exists for this directory identity. Ask an administrator to create one first.' });
      }
      const jitRole = role || cfg.defaultRole;
      const created = await createAuthUser({
        email,
        // Random unusable local password: directory accounts sign in via
        // LDAP; an admin can set a local password later if ever needed.
        password: crypto.randomBytes(48).toString('base64url'),
        name: identity.name,
        role: jitRole,
        instanceIds: tenant.instanceIds,
      });
      deps.ensureDirectoryUser(created, roleToRoleId(jitRole));
      deps.audit(req, 'auth.ldap.jit-provisioned', `${email} role=${jitRole}`);
      row = await findAuthUserByEmail(email);
    }
    if (!row || row.disabled) {
      deps.audit(req, 'auth.ldap.disabled', email);
      return res.status(403).json({ error: 'This operator account is disabled.' });
    }
    let account = await findAuthUserById(row.id);
    if (!account) return res.status(500).json({ error: 'Operator account lookup failed.' });

    if (role && deps.normalizeRole(account.role) !== role) {
      const isDemotion = ROLE_RANK[role] < ROLE_RANK[deps.normalizeRole(account.role)];
      if (!isDemotion || cfg.groupRoleStrict) {
        account = (await updateAuthUser(account.id, { role })) || account;
        deps.audit(req, 'auth.ldap.role-mapped', `${email} role=${role}`);
      }
    }

    const mfa = await getMfaState(account.id);
    if (mfa.enabled) {
      const code = String(req.body?.totpCode || req.body?.mfaCode || '');
      if (!code) return res.status(401).json({ error: 'MFA code required', mfaRequired: true });
      if (!mfa.secret || !(await consumeTotp(account.id, mfa.secret, code))) {
        deps.audit(req, 'auth.ldap.mfa-failed', email);
        return res.status(401).json({ error: 'Invalid or already-used MFA code', mfaRequired: true });
      }
    }

    const token = await issueToken(account);
    setSessionCookie(req, res, token);
    deps.audit(req, 'auth.ldap.login', `${email} via ${cfg.providerName}${cfg.secure ? ' (ldaps)' : ' (PLAINTEXT ldap)'}`);
    return res.json({
      token,
      user: {
        email: account.email, name: account.name, uid: account.id,
        role: deps.normalizeRole(account.role),
        instanceIds: tenant.instanceIds, landingInstanceId: tenant.landingInstanceId,
        mfaEnabled: mfa.enabled,
        emailVerified: !!account.emailVerified,
        mfaEnrollmentRequired: mfaEnrollmentRequired({ role: deps.normalizeRole(account.role), mfaEnabled: mfa.enabled }),
      },
    });
  });
}

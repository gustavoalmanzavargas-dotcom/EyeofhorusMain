// Credential-gated identity directory pollers (phase 3, workstream C):
// Microsoft 365 / Entra ID (Microsoft Graph), Google Workspace (Admin SDK
// Reports API, service-account domain-wide delegation), and Active
// Directory (LDAPS simple bind + search, minimal BER client -- no new deps).
//
// Every poller is honest about configuration: missing credentials return
// { configured:false, missing:[...] } and make NO network call. With
// credentials, real directory data is fetched and normalized into the same
// identity-event shape the webhook/syslog paths use, so all detections and
// risk scoring apply uniformly. Poll failures surface the provider error;
// nothing is fabricated or cached as if fresh.
//
// Config (stored on the connector, secrets masked in API responses):
//   m365:   { tenantId, clientId, clientSecret, graphBaseUrl?, loginBaseUrl? }
//           App needs Microsoft Graph application permission
//           AuditLog.Read.All (admin-consented) for sign-in logs.
//   google: { serviceAccountEmail, privateKey (PEM), adminEmail,
//             customerId?, apiBaseUrl?, tokenUrl? }
//           Service account needs domain-wide delegation for scope
//           https://www.googleapis.com/auth/admin.reports.audit.readonly
//           impersonating a Workspace super-admin (adminEmail).
//   ad:     { url: 'ldaps://dc.example.com:636', bindDn, bindPassword,
//             baseDn, rejectUnauthorized? }
//           Read-only bind account is enough. Plain ldap:// is refused
//           unless allowPlainLdap:true (bind password would be cleartext).
import crypto from 'crypto';
import tls from 'tls';
import net from 'net';
import { safeFetch, readBodyCapped } from './security';
import { decodeGraphDirectoryAudit, decodeGoogleActivity } from './identityItdr';

export interface PollResult {
  configured: boolean; missing?: string[]; events: any[];
  summary?: Record<string, any>; error?: string;
}

const b64url = (v: string | Buffer) => Buffer.from(v as any).toString('base64url');
// Phase 45: processed-record caps. Response bodies were byte-capped
// (4 MB), but nested arrays inside that body (sign-ins, audit records,
// activity items/events/parameters) were iterated whole, so a hostile
// or broken upstream could mint far more normalized events than the
// $top/maxResults=100 the request asked for. Process at most these
// per poll; the summary counts then honestly reflect what was taken.
export const POLL_MAX_RECORDS = 500;
export const POLL_MAX_EVENTS = 1000;
const cappedList = (v: any): any[] =>
  Array.isArray(v) ? v.slice(0, POLL_MAX_RECORDS) : [];

async function fetchJson(url: string, init: RequestInit = {}): Promise<any> {
  const res = await safeFetch(url, { ...init, signal: AbortSignal.timeout(30000) });
  const text = await readBodyCapped(res, 4_000_000);
  let data: any = null;
  try { data = JSON.parse(text); } catch { /* surfaced below */ }
  if (!res.ok)
    throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}: ${String(data?.error?.message || data?.error_description || text).slice(0, 300)}`);
  return data;
}

// --- Microsoft 365 / Entra ID ------------------------------------------------
export async function pollM365(config: any, sinceIso?: string): Promise<PollResult> {
  const missing = ['tenantId', 'clientId', 'clientSecret'].filter((k) => !config?.[k]);
  if (missing.length) return { configured: false, missing, events: [] };
  const loginBase = String(config.loginBaseUrl || 'https://login.microsoftonline.com').replace(/\/$/, '');
  const graphBase = String(config.graphBaseUrl || 'https://graph.microsoft.com/v1.0').replace(/\/$/, '');
  const token = await fetchJson(`${loginBase}/${encodeURIComponent(config.tenantId)}/oauth2/v2.0/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      client_id: config.clientId, client_secret: config.clientSecret,
      scope: 'https://graph.microsoft.com/.default', grant_type: 'client_credentials',
    }).toString(),
  });
  if (!token.access_token) throw new Error('Microsoft token endpoint returned no access_token');
  const filter = sinceIso ? `&$filter=${encodeURIComponent(`createdDateTime gt ${sinceIso}`)}` : '';
  const data = await fetchJson(
    `${graphBase}/auditLogs/signIns?$top=100&$orderby=${encodeURIComponent('createdDateTime desc')}${filter}`,
    { headers: { Authorization: `Bearer ${token.access_token}` } });
  const events = cappedList(data.value).map((s: any) => ({
    user: s.userPrincipalName || s.userDisplayName || '',
    type: Number(s.status?.errorCode || 0) === 0 ? 'login' : 'login_failed',
    success: Number(s.status?.errorCode || 0) === 0,
    ip: s.ipAddress || '', country: s.location?.countryOrRegion || '',
    lat: typeof s.location?.geoCoordinates?.latitude === 'number' ? s.location.geoCoordinates.latitude : null,
    lon: typeof s.location?.geoCoordinates?.longitude === 'number' ? s.location.geoCoordinates.longitude : null,
    mfa: /multiFactorAuthentication/i.test(String(s.authenticationRequirement || ''))
      || cappedList(s.authenticationDetails).some((d: any) => d.succeeded && /mfa|authenticator|sms|phone/i.test(String(d.authenticationMethod || '')))
      ? true : null,
    deviceId: s.deviceDetail?.deviceId || '', app: s.appDisplayName || '',
    authMethod: s.clientAppUsed || s.authenticationProtocol || '',
    userAgent: s.deviceDetail?.browser || '',
    anonymizer: /anonymizedIPAddress|maliciousIPAddress/i.test(String(s.riskEventTypesV2 || s.riskDetail || '')),
    mfaMethod: cappedList(s.authenticationDetails)
      .map((d: any) => String(d.authenticationMethod || '')).filter(Boolean).join(',').toLowerCase(),
    conditionalAccessStatus: s.conditionalAccessStatus || '',
    riskLevel: s.riskLevelDuringSignIn || s.riskState || '',
    detail: `Entra sign-in ${s.appDisplayName || ''} ${s.status?.failureReason || ''}`.trim(),
    at: s.createdDateTime || new Date().toISOString(),
    externalId: s.id || '',
  })).filter((e: any) => e.user);
  // Phase 6B: directory audit log too (consent grants, role/group
  // membership, service-principal credentials). Needs AuditLog.Read.All;
  // a permission failure is reported in the summary, never hidden, and
  // sign-in ingestion still stands on its own.
  let directoryAuditEvents = 0;
  let directoryAuditError: string | undefined;
  try {
    const auditFilter = sinceIso
      ? `&$filter=${encodeURIComponent(`activityDateTime gt ${sinceIso}`)}` : '';
    const audit = await fetchJson(
      `${graphBase}/auditLogs/directoryAudits?$top=100&$orderby=${encodeURIComponent('activityDateTime desc')}${auditFilter}`,
      { headers: { Authorization: `Bearer ${token.access_token}` } });
    for (const rec of cappedList(audit.value)) {
      const decoded = decodeGraphDirectoryAudit(rec) || [];
      for (const e of cappedList(decoded)) if (e.user && events.length < POLL_MAX_EVENTS) { events.push(e); directoryAuditEvents++; }
    }
  } catch (e: any) {
    directoryAuditError = `directoryAudits not ingested: ${e.message} ` +
      '(grant Microsoft Graph AuditLog.Read.All, admin-consented)';
  }
  return { configured: true, events,
    summary: { signIns: events.length - directoryAuditEvents,
      directoryAuditEvents, ...(directoryAuditError ? { directoryAuditError } : {}) } };
}

// --- Google Workspace ---------------------------------------------------------
export async function pollGoogle(config: any, sinceIso?: string): Promise<PollResult> {
  const missing = ['serviceAccountEmail', 'privateKey', 'adminEmail'].filter((k) => !config?.[k]);
  if (missing.length) return { configured: false, missing, events: [] };
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = b64url(JSON.stringify({
    iss: config.serviceAccountEmail, sub: config.adminEmail,
    scope: 'https://www.googleapis.com/auth/admin.reports.audit.readonly',
    aud: config.tokenUrl || 'https://oauth2.googleapis.com/token',
    iat: now, exp: now + 3600,
  }));
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(`${header}.${claims}`);
  let signature: string;
  try {
    signature = signer.sign(String(config.privateKey).replace(/\\n/g, '\n')).toString('base64url');
  } catch (e: any) {
    throw new Error(`Google service-account privateKey could not sign (PEM expected): ${e.message}`);
  }
  const token = await fetchJson(config.tokenUrl || 'https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: `${header}.${claims}.${signature}`,
    }).toString(),
  });
  if (!token.access_token) throw new Error('Google token endpoint returned no access_token');
  const apiBase = String(config.apiBaseUrl || 'https://admin.googleapis.com/admin/reports/v1').replace(/\/$/, '');
  const start = sinceIso ? `&startTime=${encodeURIComponent(sinceIso)}` : '';
  const data = await fetchJson(
    `${apiBase}/activity/users/all/applications/login?maxResults=100${start}`,
    { headers: { Authorization: `Bearer ${token.access_token}` } });
  const events: any[] = [];
  for (const item of cappedList(data.items)) {
    for (const ev of cappedList(item.events)) {
      const params: Record<string, any> = {};
      for (const p of cappedList(ev.parameters)) params[String(p.name).slice(0, 200)] = p.value ?? p.boolValue ?? p.intValue;
      const name = String(ev.name || '');
      if (events.length >= POLL_MAX_EVENTS) break;
      events.push({
        user: item.actor?.email || '',
        type: /fail/i.test(name) ? 'login_failed'
          : /logout/i.test(name) ? 'logout'
          : /suspicious|hijack/i.test(name) ? 'suspicious_login' : 'login',
        success: !/fail/i.test(name),
        ip: item.ipAddress || '',
        mfa: params.is_second_factor === true ? true : null,
        authMethod: String(params.login_type || ''),
        anonymizer: params.is_suspicious === true || /suspicious|hijack/i.test(name),
        detail: `Google Workspace ${name}${params.login_type ? ` (${params.login_type})` : ''}`,
        at: item.id?.time || new Date().toISOString(),
        externalId: item.id?.uniqueQualifier ? String(item.id.uniqueQualifier) : '',
      });
    }
  }
  // Phase 6B: token (OAuth grants) + admin applications too, decoded by
  // the shared Google audit decoder. Per-application failures are
  // reported in the summary; login ingestion still stands.
  const appErrors: string[] = [];
  let auditEvents = 0;
  for (const app of ['token', 'admin']) {
    try {
      const data2 = await fetchJson(
        `${apiBase}/activity/users/all/applications/${app}?maxResults=100${start}`,
        { headers: { Authorization: `Bearer ${token.access_token}` } });
      for (const e of cappedList(decodeGoogleActivity(data2)))
        if (e.user && events.length < POLL_MAX_EVENTS) { events.push(e); auditEvents++; }
    } catch (e: any) {
      appErrors.push(`${app} application not ingested: ${e.message}`);
    }
  }
  return { configured: true, events: events.filter((e) => e.user),
    summary: { loginEvents: events.length - auditEvents, auditEvents,
      ...(appErrors.length ? { auditErrors: appErrors } : {}) } };
}

// --- Active Directory over LDAPS (minimal BER LDAP client) -------------------
// Only what polling needs: simple bind, subtree search with a present/
// equality filter, attribute values as strings. No SASL, no paging control
// (size limit caps results and truncation is reported), no writes ever.
function berLength(len: number): Buffer {
  if (len < 128) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) { bytes.unshift(n & 0xff); n >>= 8; }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function ber(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), berLength(content.length), content]);
}
const berSeq = (parts: Buffer[]) => ber(0x30, Buffer.concat(parts));
const berInt = (n: number) => {
  const bytes: number[] = [];
  let v = n;
  do { bytes.unshift(v & 0xff); v >>= 8; } while (v > 0);
  if (bytes[0] & 0x80) bytes.unshift(0);
  return ber(0x02, Buffer.from(bytes));
};
const berEnum = (n: number) => ber(0x0a, Buffer.from([n]));
const berBool = (b: boolean) => ber(0x01, Buffer.from([b ? 0xff : 0x00]));
const berStr = (s: string) => ber(0x04, Buffer.from(s, 'utf8'));

interface BerNode { tag: number; content: Buffer; children: BerNode[]; }
// Phase 39: same caps as the LDAP login client -- a misbehaving AD
// server must not OOM/stack-overflow the console with a giant declared
// length, indefinite lengths, or deeply nested BER.
const AD_MAX_MESSAGE_BYTES = 16 * 1024 * 1024;
function parseBer(buf: Buffer, offset = 0, depth = 0): { node: BerNode; next: number } {
  if (depth > 32) throw new Error('AD LDAP message nested too deeply');
  if (offset + 2 > buf.length) throw new Error('Truncated AD LDAP message');
  const tag = buf[offset++];
  let len = buf[offset++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0) throw new Error('Indefinite AD LDAP length not allowed');
    if (n > 4) throw new Error('AD LDAP message too large');
    if (offset + n > buf.length) throw new Error('Truncated AD LDAP message');
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | buf[offset++];
  }
  if (len > AD_MAX_MESSAGE_BYTES) throw new Error('AD LDAP message too large');
  if (offset + len > buf.length) throw new Error('Truncated AD LDAP message');
  const content = buf.subarray(offset, offset + len);
  const children: BerNode[] = [];
  if (tag & 0x20) { // constructed
    let p = 0;
    while (p < content.length) {
      const r = parseBer(content, p, depth + 1);
      if (r.next <= p) throw new Error('Malformed AD LDAP message');
      if (children.length >= 65536) throw new Error('AD LDAP message has too many elements');
      children.push(r.node); p = r.next;
    }
  }
  return { node: { tag, content, children }, next: offset + len };
}
/** Declared total length of the BER message at buf[0], or -1 when the
 *  header is incomplete; throws on a cap/indefinite violation so the
 *  caller can fail fast instead of buffering toward a giant length. */
function berDeclaredTotal(buf: Buffer): number {
  if (buf.length < 2) return -1;
  const first = buf[1];
  if (first < 0x80) return 2 + first;
  const n = first & 0x7f;
  if (n === 0) throw new Error('Indefinite AD LDAP length not allowed');
  if (n > 4) throw new Error('AD LDAP message too large');
  if (buf.length < 2 + n) return -1;
  let len = 0;
  for (let i = 0; i < n; i++) len = (len << 8) | buf[2 + i];
  if (len > AD_MAX_MESSAGE_BYTES) throw new Error('AD LDAP message too large');
  return 2 + n + len;
}

export async function pollAd(config: any, sinceIso?: string): Promise<PollResult> {
  const missing = ['url', 'bindDn', 'bindPassword', 'baseDn'].filter((k) => !config?.[k]);
  if (missing.length) return { configured: false, missing, events: [] };
  let url: URL;
  try { url = new URL(config.url); } catch { throw new Error('AD connector url is not a valid URL (expected ldaps://host:636)'); }
  if (url.protocol !== 'ldaps:' && !(url.protocol === 'ldap:' && config.allowPlainLdap === true))
    throw new Error('AD polling requires ldaps:// (set allowPlainLdap:true only on a trusted network; the bind password would be cleartext)');
  const host = url.hostname;
  const port = Number(url.port) || (url.protocol === 'ldaps:' ? 636 : 389);
  const socket: net.Socket = url.protocol === 'ldaps:'
    ? tls.connect({ host, port, servername: net.isIP(host) ? undefined : host, rejectUnauthorized: config.rejectUnauthorized !== false })
    : net.connect({ host, port });

  const entries: Array<Record<string, string[]>> = [];
  try {
    await new Promise<void>((resolve, reject) => {
      socket.once(url.protocol === 'ldaps:' ? 'secureConnect' : 'connect', resolve);
      socket.once('error', reject);
      setTimeout(() => reject(new Error(`AD connect to ${host}:${port} timed out`)), 15000).unref?.();
    });
    let buf = Buffer.alloc(0);
    const waiters: Array<{ resolve: (n: BerNode) => void; reject: (e: Error) => void }> = [];
    const queued: BerNode[] = [];
    let socketError: Error | null = null;
    const failSocket = (e: Error) => {
      if (socketError) return;
      socketError = e;
      socket.destroy();
      for (const w of waiters.splice(0)) w.reject(e);
    };
    socket.on('error', (e) => failSocket(e));
    socket.on('data', (chunk: Buffer) => {
      if (socketError) return;
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > AD_MAX_MESSAGE_BYTES + 1024 * 1024) {
        failSocket(new Error('AD LDAP response exceeds the size cap'));
        return;
      }
      for (;;) {
        if (buf.length < 2) break;
        let total: number;
        try { total = berDeclaredTotal(buf); }
        catch (e: any) { failSocket(e); return; }
        if (total < 0 || buf.length < total) break; // incomplete: wait
        let node: BerNode;
        try { node = parseBer(buf.subarray(0, total), 0).node; }
        catch (e: any) { failSocket(e); return; }
        buf = buf.subarray(total);
        const w = waiters.shift();
        if (w) w.resolve(node);
        else if (queued.length >= 1024) {
          failSocket(new Error('AD LDAP response exceeds the queued-message cap'));
          return;
        } else queued.push(node);
      }
    });
    const nextMessage = () => new Promise<BerNode>((resolve, reject) => {
      if (socketError) return reject(socketError);
      const q = queued.shift();
      if (q) return resolve(q);
      const waiter = {
        resolve: (n: BerNode) => { clearTimeout(timer); resolve(n); },
        reject: (e: Error) => { clearTimeout(timer); reject(e); },
      };
      const timer = setTimeout(() => {
        const i = waiters.indexOf(waiter);
        if (i >= 0) waiters.splice(i, 1);
        reject(new Error('AD LDAP response timed out'));
      }, 20000);
      waiters.push(waiter);
    });
    // BindRequest: [APPLICATION 0] version, name, [0] simple password
    socket.write(berSeq([berInt(1), ber(0x60, Buffer.concat([
      berInt(3), berStr(config.bindDn), ber(0x80, Buffer.from(config.bindPassword, 'utf8')),
    ]))]));
    const bindRes = await nextMessage();
    const bindOp = bindRes.children[1];
    const bindCode = bindOp?.children[0]?.content[0] ?? -1;
    if (bindCode !== 0)
      throw new Error(`AD LDAP bind failed (result code ${bindCode}${bindCode === 49 ? ': invalid credentials' : ''})`);
    // SearchRequest: [APPLICATION 3] base, scope=subtree, deref=never,
    // sizeLimit, timeLimit, typesOnly=false, filter, attributes.
    // Filter: (&(objectClass=user)(!(objectClass=computer)))
    const filter = ber(0xa0, Buffer.concat([
      ber(0xa3, Buffer.concat([berStr('objectClass'), berStr('user')])),
      ber(0xa2, ber(0xa3, Buffer.concat([berStr('objectClass'), berStr('computer')]))),
    ]));
    const attrs = ['sAMAccountName', 'userPrincipalName', 'whenCreated', 'lastLogonTimestamp',
      'pwdLastSet', 'userAccountControl', 'adminCount', 'lockoutTime', 'memberOf'];
    socket.write(berSeq([berInt(2), ber(0x63, Buffer.concat([
      berStr(config.baseDn), berEnum(2), berEnum(0), berInt(1000), berInt(30), berBool(false),
      filter, berSeq(attrs.map(berStr)),
    ]))]));
    for (;;) {
      const msg = await nextMessage();
      const op = msg.children[1];
      if (!op) break;
      if (op.tag === 0x65) { // SearchResultDone
        const code = op.children[0]?.content[0] ?? -1;
        if (code !== 0 && code !== 4) // 4 = size limit exceeded (partial, reported)
          throw new Error(`AD LDAP search failed (result code ${code})`);
        break;
      }
      if (op.tag === 0x64) { // SearchResultEntry
        // Phase 39: sizeLimit 1000 was requested; a server ignoring it
        // gets an honest refusal, not unbounded entry accumulation.
        if (entries.length >= 5000)
          throw new Error('AD LDAP search exceeded the 5000-entry cap (server ignored the size limit)');
        const rec: Record<string, string[]> = { dn: [op.children[0].content.toString('utf8')] };
        for (const attr of op.children[1]?.children || []) {
          const name = attr.children[0].content.toString('utf8');
          rec[name] = (attr.children[1]?.children || []).map((v) => v.content.toString('utf8'));
        }
        entries.push(rec);
      }
      // referrals (0x73) are skipped, not followed.
    }
  } finally {
    socket.destroy();
  }

  const sinceMs = sinceIso ? Date.parse(sinceIso) : 0;
  const fileTimeToMs = (v?: string) => {
    const n = Number(v || 0);
    return n > 0 ? Math.floor(n / 10000) - 11644473600000 : 0;
  };
  const events: any[] = [];
  // Phase 6B: group memberships feed the identity attack-path graph.
  // memberOf DNs are reduced to their CN; nested-group edges need group
  // objects in the search base and arrive via membership import/webhook.
  const memberships: any[] = [];
  let privileged = 0, passwordNeverExpires = 0, disabled = 0, locked = 0;
  let privilegedPasswordNeverExpires = 0, privilegedDormant = 0, stalePasswords = 0;
  for (const e of entries) {
    const user = e.sAMAccountName?.[0] || e.userPrincipalName?.[0] || '';
    if (!user) continue;
    const groups = (e.memberOf || [])
      .map((dn) => /^CN=([^,]+)/i.exec(dn)?.[1] || dn).filter(Boolean);
    if (groups.length)
      memberships.push({ principal: user, principalType: 'user', groups });
    const uac = Number(e.userAccountControl?.[0] || 0);
    const isPriv = e.adminCount?.[0] === '1'
      || (e.memberOf || []).some((g) => /domain admins|enterprise admins|schema admins|administrators/i.test(g));
    if (isPriv) privileged++;
    if (uac & 0x10000) passwordNeverExpires++;
    if (isPriv && (uac & 0x10000)) privilegedPasswordNeverExpires++;
    const lastLogonMs = fileTimeToMs(e.lastLogonTimestamp?.[0]);
    if (isPriv && lastLogonMs > 0 && Date.now() - lastLogonMs > 90 * 86400000) privilegedDormant++;
    const pwdSetMs = fileTimeToMs(e.pwdLastSet?.[0]);
    if (pwdSetMs > 0 && Date.now() - pwdSetMs > 365 * 86400000) stalePasswords++;
    if (uac & 0x2) disabled++;
    const lockMs = fileTimeToMs(e.lockoutTime?.[0]);
    if (lockMs > 0) locked++;
    const createdMs = e.whenCreated?.[0] ? Date.parse(
      e.whenCreated[0].replace(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2}).*/, '$1-$2-$3T$4:$5:$6Z')) : 0;
    // Only *changes* become events, so repeated polls do not re-alert:
    // accounts created since the last poll, and lockouts since the last poll.
    if (sinceMs && createdMs > sinceMs)
      events.push({ user, type: 'account_created', success: true,
        detail: `AD account created (${e.dn[0]})${isPriv ? ' — privileged (adminCount/group)' : ''}`,
        at: new Date(createdMs).toISOString() });
    if (sinceMs && lockMs > sinceMs)
      events.push({ user, type: 'account_lockout', success: false,
        detail: `AD account locked out (${e.dn[0]})`, at: new Date(lockMs).toISOString() });
    if (isPriv && (uac & 0x10000) && sinceMs && createdMs > sinceMs)
      events.push({ user, type: 'privilege_escalation', success: true,
        detail: `New privileged AD account with password-never-expires (${e.dn[0]})`,
        at: new Date(createdMs).toISOString() });
  }
  return {
    configured: true, events,
    summary: {
      usersScanned: entries.length, privilegedAccounts: privileged,
      passwordNeverExpires, disabledAccounts: disabled, lockedAccounts: locked,
      privilegedPasswordNeverExpires, privilegedDormant90d: privilegedDormant,
      stalePasswords365d: stalePasswords,
      memberships: memberships.slice(0, 1000),
      truncated: entries.length >= 1000,
      note: sinceIso ? 'Events are accounts created / lockouts since last poll.'
        : 'First poll establishes the baseline (no historical events emitted); summary counts are current directory facts.',
    },
  };
}

export async function pollIdentityConnector(connector: any): Promise<PollResult> {
  const since = connector.lastPollAt || undefined;
  if (connector.type === 'm365') return pollM365(connector.config || {}, since);
  if (connector.type === 'google') return pollGoogle(connector.config || {}, since);
  if (connector.type === 'ad') return pollAd(connector.config || {}, since);
  return { configured: false, missing: [`polling is not available for connector type "${connector.type}" (use webhook/syslog)`], events: [] };
}

export function pollMissingFields(connector: any): string[] {
  const cfg = connector.config || {};
  if (connector.type === 'm365') return ['tenantId', 'clientId', 'clientSecret'].filter((k) => !cfg[k]);
  if (connector.type === 'google') return ['serviceAccountEmail', 'privateKey', 'adminEmail'].filter((k) => !cfg[k]);
  if (connector.type === 'ad') return ['url', 'bindDn', 'bindPassword', 'baseDn'].filter((k) => !cfg[k]);
  return [];
}

// --- Session revocation (phase 6B) --------------------------------------------
// Real provider calls, credential-gated exactly like polling: without the
// connector credentials nothing is called and the caller records
// not_performed. M365: Graph POST /users/{id}/revokeSignInSessions (app
// needs User.RevokeSessions.All or User.ReadWrite.All, admin-consented).
// Google: Admin SDK Directory users.signOut (service account with
// domain-wide delegation for admin.directory.user.security scope).
// AD has no session-revocation API: reported honestly, never faked --
// the operator must disable the account / reset the password / purge
// Kerberos tickets on endpoints.
export interface RevokeResult {
  configured: boolean; missing?: string[]; performed: boolean;
  provider: string; detail: string;
}
export async function revokeIdentitySessions(connector: any, user: string): Promise<RevokeResult> {
  const config = connector.config || {};
  if (connector.type === 'm365') {
    const missing = ['tenantId', 'clientId', 'clientSecret'].filter((k) => !config[k]);
    if (missing.length) return { configured: false, missing, performed: false,
      provider: 'm365', detail: `needs-credentials (missing ${missing.join(', ')}); no network call made` };
    const loginBase = String(config.loginBaseUrl || 'https://login.microsoftonline.com').replace(/\/$/, '');
    const graphBase = String(config.graphBaseUrl || 'https://graph.microsoft.com/v1.0').replace(/\/$/, '');
    const token = await fetchJson(`${loginBase}/${encodeURIComponent(config.tenantId)}/oauth2/v2.0/token`, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: config.clientId, client_secret: config.clientSecret,
        scope: 'https://graph.microsoft.com/.default', grant_type: 'client_credentials',
      }).toString(),
    });
    if (!token.access_token) throw new Error('Microsoft token endpoint returned no access_token');
    const res = await safeFetch(
      `${graphBase}/users/${encodeURIComponent(user)}/revokeSignInSessions`,
      { method: 'POST', headers: { Authorization: `Bearer ${token.access_token}`,
          'Content-Type': 'application/json' }, body: '{}',
        signal: AbortSignal.timeout(30000) });
    const text = await readBodyCapped(res, 100_000).catch(() => '');
    if (!res.ok) throw new Error(`Graph revokeSignInSessions HTTP ${res.status}: ${text.slice(0, 300)}`);
    return { configured: true, performed: true, provider: 'm365',
      detail: `Graph revokeSignInSessions accepted for ${user} (HTTP ${res.status}); refresh tokens invalidated, existing access tokens expire on their own schedule` };
  }
  if (connector.type === 'google') {
    const missing = ['serviceAccountEmail', 'privateKey', 'adminEmail'].filter((k) => !config[k]);
    if (missing.length) return { configured: false, missing, performed: false,
      provider: 'google', detail: `needs-credentials (missing ${missing.join(', ')}); no network call made` };
    const now = Math.floor(Date.now() / 1000);
    const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const claims = b64url(JSON.stringify({
      iss: config.serviceAccountEmail, sub: config.adminEmail,
      scope: 'https://www.googleapis.com/auth/admin.directory.user.security',
      aud: config.tokenUrl || 'https://oauth2.googleapis.com/token',
      iat: now, exp: now + 3600,
    }));
    const signer = crypto.createSign('RSA-SHA256');
    signer.update(`${header}.${claims}`);
    let signature: string;
    try {
      signature = signer.sign(String(config.privateKey).replace(/\\n/g, '\n')).toString('base64url');
    } catch (e: any) {
      throw new Error(`Google service-account privateKey could not sign (PEM expected): ${e.message}`);
    }
    const token = await fetchJson(config.tokenUrl || 'https://oauth2.googleapis.com/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion: `${header}.${claims}.${signature}`,
      }).toString(),
    });
    if (!token.access_token) throw new Error('Google token endpoint returned no access_token');
    const directoryBase = String(config.directoryBaseUrl ||
      'https://admin.googleapis.com/admin/directory/v1').replace(/\/$/, '');
    const res = await safeFetch(
      `${directoryBase}/users/${encodeURIComponent(user)}/signOut`,
      { method: 'POST', headers: { Authorization: `Bearer ${token.access_token}` },
        signal: AbortSignal.timeout(30000) });
    const text = await readBodyCapped(res, 100_000).catch(() => '');
    if (!res.ok) throw new Error(`Google Directory signOut HTTP ${res.status}: ${text.slice(0, 300)}`);
    return { configured: true, performed: true, provider: 'google',
      detail: `Google Directory signOut accepted for ${user} (HTTP ${res.status}); web sessions and app passwords revoked per Google semantics` };
  }
  return { configured: false, performed: false, provider: String(connector.type || 'generic'),
    missing: ['a configured m365 or google connector'],
    detail: connector.type === 'ad'
      ? 'Active Directory has no session-revocation API; disable the account, reset the password, and purge Kerberos tickets on endpoints. Nothing was performed.'
      : 'Session revocation needs a configured Microsoft 365 or Google Workspace connector with directory credentials. Nothing was performed.' };
}

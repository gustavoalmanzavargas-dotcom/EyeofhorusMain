// Syslog UDP+TCP listener. The configured port is actually bound; bind
// failures are reported in status instead of silently pretending
// ingestion is listening. Phase 25: the default port 514 is
// privileged (<1024), so the unprivileged service user gets EACCES
// unless the installer grants CAP_NET_BIND_SERVICE (systemd
// AmbientCapabilities, or setcap on the bundled Node binary for
// direct/container installs). When that grant is missing the
// listener falls back to 5514 and says so in status + logs --
// ingestion keeps working on the fallback port, never silently
// dead. SYSLOG_FALLBACK_PORT overrides the fallback (0 disables).
//
// Phase 35 source allowlist: syslog has no authentication, so who may
// inject lines is bounded by source address. Default: loopback +
// private (RFC1918 / ULA / link-local) sources only -- public
// internet sources are dropped. SYSLOG_ALLOW_IPS="203.0.113.7,
// 198.51.100.0/24,2001:db8::/32" replaces the default with exactly
// those IPs/CIDRs (use it to admit a public branch sender, or to
// narrow to known senders). SYSLOG_ALLOW_ALL=1 restores the old
// accept-anyone behaviour for operators who firewall the port
// themselves. The active mode + dropped count are in status
// (GET /api/config syslogStatus). Invalid allowlist entries fail
// closed: they match nothing and are reported in status.
import dgram from 'dgram';
import net from 'net';
import { BoundedBucketMap } from '../boundedBuckets';

export interface SyslogStatus {
  /** Port actually bound (the fallback port when `fallback` is true). */
  port: number;
  /** Port the operator configured. */
  requestedPort?: number;
  /** True when the requested privileged port was refused (EACCES)
   *  and the listener is on the fallback port instead. */
  fallback?: boolean;
  udp: 'listening' | 'error' | 'stopped';
  tcp: 'listening' | 'error' | 'stopped'; error?: string; received: number; dropped?: number;
  /** Source allowlist in force: 'private' (default), the configured
   *  SYSLOG_ALLOW_IPS entries, or 'all' (SYSLOG_ALLOW_ALL=1). */
  allowlist?: string[] | 'private' | 'all';
  /** Lines/connections refused by the allowlist (subset of dropped). */
  allowlistDropped?: number;
}

let udp: dgram.Socket | null = null;
let tcp: net.Server | null = null;
let status: SyslogStatus = { port: 0, udp: 'stopped', tcp: 'stopped', received: 0, dropped: 0 };

// --- Source allowlist (phase 35) -------------------------------------------
function ipBytes(ip: string): Buffer | null {
  const v = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '')
    .replace(/^::ffff:(?=\d+\.\d+\.\d+\.\d+$)/, '');
  if (net.isIPv4(v)) return Buffer.from(v.split('.').map(Number));
  if (!net.isIPv6(v)) return null;
  const [head, tail] = v.split('::');
  const parse = (part: string) => part ? part.split(':').flatMap((g) => {
    if (g.includes('.')) return g.split('.').map(Number);
    const n = parseInt(g, 16); return [n >> 8, n & 0xff];
  }) : [];
  const h = parse(head || ''), t = tail === undefined ? [] : parse(tail);
  if (tail === undefined && h.length !== 16) return null;
  const bytes = [...h, ...Array(Math.max(0, 16 - h.length - t.length)).fill(0), ...t];
  return bytes.length === 16 ? Buffer.from(bytes) : null;
}
interface AllowRule { bytes: Buffer; prefix: number }
function parseAllowRule(entry: string): AllowRule | null {
  const [addr, prefixRaw, ...rest] = entry.split('/');
  if (rest.length) return null;
  const bytes = ipBytes(addr);
  if (!bytes) return null;
  const max = bytes.length * 8;
  const prefix = prefixRaw === undefined ? max : Number(prefixRaw);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > max) return null;
  return { bytes, prefix };
}
function ruleMatches(rule: AllowRule, bytes: Buffer): boolean {
  if (rule.bytes.length !== bytes.length) return false;
  const full = Math.floor(rule.prefix / 8), rem = rule.prefix % 8;
  for (let i = 0; i < full; i++) if (rule.bytes[i] !== bytes[i]) return false;
  if (!rem) return true;
  const mask = (0xff << (8 - rem)) & 0xff;
  return (rule.bytes[full] & mask) === (bytes[full] & mask);
}
const PRIVATE_RULES = [
  '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
  '169.254.0.0/16', '::1/128', 'fc00::/7', 'fe80::/10',
].map((r) => parseAllowRule(r)!);
export interface SyslogAllowlist {
  mode: 'private' | 'all' | 'configured';
  entries: string[]; invalid: string[]; rules: AllowRule[];
}
export function syslogAllowlist(env: NodeJS.ProcessEnv = process.env): SyslogAllowlist {
  if (/^(1|true|yes)$/i.test(env.SYSLOG_ALLOW_ALL || ''))
    return { mode: 'all', entries: [], invalid: [], rules: [] };
  const entries = (env.SYSLOG_ALLOW_IPS || '').split(',')
    .map((x) => x.trim()).filter(Boolean);
  if (!entries.length)
    return { mode: 'private', entries: [], invalid: [], rules: PRIVATE_RULES };
  const rules: AllowRule[] = [], invalid: string[] = [];
  for (const e of entries) {
    const r = parseAllowRule(e);
    if (r) rules.push(r); else invalid.push(e);
  }
  return { mode: 'configured', entries, invalid, rules };
}
export function syslogSourceAllowed(ip: string, list = syslogAllowlist()): boolean {
  if (list.mode === 'all') return true;
  const bytes = ipBytes(ip);
  if (!bytes) return false;
  return list.rules.some((r) => ruleMatches(r, bytes));
}
let activeAllowlist = syslogAllowlist();
function sourceAllowed(ip: string): boolean {
  if (syslogSourceAllowed(ip, activeAllowlist)) return true;
  status.dropped = (status.dropped || 0) + 1;
  status.allowlistDropped = (status.allowlistDropped || 0) + 1;
  return false;
}
// Abuse caps: syslog is unauthenticated by design (trusted network only),
// so bound per-source and global ingest rates and line size.
// Phase 45: the per-IP map was a plain Map whose only size check sat in
// the existing-IP branch (after the early return for new IPs), so a
// distinct-IP flood grew it without bound; and when the check did fire
// it clear()ed every bucket, resetting all per-IP quotas at once. Now
// a BoundedBucketMap: at most SYSLOG_PER_IP_MAX_KEYS sources, expired
// buckets only are evicted, a new source while full of live buckets
// fails closed, and no live quota is ever reset by eviction.
export const SYSLOG_PER_IP_MAX_KEYS = 10000;
const perIp = new BoundedBucketMap(SYSLOG_PER_IP_MAX_KEYS);
let globalWindow = { start: 0, count: 0 };
export function syslogPerIpStats() { return perIp.metrics(); }
function allowLine(ip: string): boolean {
  const now = Date.now();
  if (now - globalWindow.start > 60000) globalWindow = { start: now, count: 0 };
  if (++globalWindow.count > 20000) { status.dropped = (status.dropped || 0) + 1; return false; }
  const rec = perIp.get(ip);
  if (!rec || rec.resetAt <= now) {
    if (!perIp.trySet(ip, { count: 1, resetAt: now + 60000 }, now)) {
      status.dropped = (status.dropped || 0) + 1; return false;
    }
    return true;
  }
  if (++rec.count > 5000) { status.dropped = (status.dropped || 0) + 1; return false; }
  return true;
}

export const syslogStatus = () => ({ ...status });

export async function stopSyslog(): Promise<void> {
  const jobs: Promise<void>[] = [];
  if (udp) { const s = udp; udp = null; jobs.push(new Promise((r) => { try { s.close(() => r()); } catch { r(); } })); }
  if (tcp) { const s = tcp; tcp = null; jobs.push(new Promise((r) => { try { s.close(() => r()); } catch { r(); } })); }
  await Promise.all(jobs);
  status = { ...status, udp: 'stopped', tcp: 'stopped' };
}

async function bindSyslog(
  port: number,
  onMessage: (line: string, remoteIp: string, transport: 'udp' | 'tcp') => void,
): Promise<{ errors: string[]; codes: string[] }> {
  const errors: string[] = [];
  const codes: string[] = [];
  await Promise.all([
    new Promise<void>((resolve) => {
      const sock = dgram.createSocket('udp4');
      sock.once('error', (e: any) => {
        errors.push(`UDP: ${e.message}`); codes.push(String(e.code || ''));
        status.udp = 'error'; resolve();
      });
      sock.on('message', (msg, rinfo) => {
        if (!sourceAllowed(rinfo.address)) return;
        for (const line of msg.toString('utf8').split(/\r?\n/).filter(Boolean).slice(0, 100)) {
          if (!allowLine(rinfo.address)) continue;
          status.received += 1;
          onMessage(line.slice(0, 8192), rinfo.address, 'udp');
        }
      });
      sock.bind(port, '0.0.0.0', () => { udp = sock; status.udp = 'listening'; resolve(); });
    }),
    new Promise<void>((resolve) => {
      let tcpConns = 0;
      const server = net.createServer((conn) => {
        if (!sourceAllowed(conn.remoteAddress || '')) { conn.destroy(); return; }
        if (++tcpConns > 100) { tcpConns--; conn.destroy(); return; }
        conn.on('close', () => { tcpConns--; });
        // Phase 36: an idle/dripping TCP sender must not hold one of
        // the 100 connection slots forever (slowloris). Legit senders
        // (rsyslog/syslog-ng) reconnect transparently.
        const idleMs = Number(process.env.SYSLOG_TCP_IDLE_MS);
        conn.setTimeout(Number.isFinite(idleMs) && idleMs > 0 ? idleMs : 600000,
          () => conn.destroy());
        let buf = '';
        conn.on('data', (chunk) => {
          // Phase 36: refuse a single oversize chunk before buffering
          // it (a newline-free flood must not allocate unboundedly).
          if (chunk.length > 1048576) { conn.destroy(); return; }
          buf += chunk.toString('utf8');
          const lines = buf.split(/\r?\n/);
          buf = lines.pop() || '';
          for (const line of lines.filter(Boolean).slice(0, 1000)) {
            if (!allowLine(conn.remoteAddress || '')) continue;
            status.received += 1;
            onMessage(line.slice(0, 8192), conn.remoteAddress || '', 'tcp');
          }
          // Phase 36: a newline-free remainder past 64 KiB is not a
          // syslog line (lines are capped at 8 KiB) -- drop the
          // connection instead of silently discarding and letting a
          // flood stream forever.
          if (buf.length > 65536) { conn.destroy(); return; }
        });
        conn.on('error', () => undefined);
      });
      server.once('error', (e: any) => {
        errors.push(`TCP: ${e.message}`); codes.push(String(e.code || ''));
        status.tcp = 'error'; resolve();
      });
      server.listen(port, '0.0.0.0', () => { tcp = server; status.tcp = 'listening'; resolve(); });
    }),
  ]);
  return { errors, codes };
}

export async function startSyslog(
  port: number,
  onMessage: (line: string, remoteIp: string, transport: 'udp' | 'tcp') => void,
): Promise<SyslogStatus> {
  await stopSyslog();
  activeAllowlist = syslogAllowlist();
  if (activeAllowlist.invalid.length)
    console.warn(`[Cyverax Horus Shield] SYSLOG_ALLOW_IPS has invalid entries (ignored, fail-closed): ${activeAllowlist.invalid.join(', ')}`);
  status = {
    port, requestedPort: port, fallback: false,
    udp: 'stopped', tcp: 'stopped', received: status.received, dropped: status.dropped || 0,
    allowlist: activeAllowlist.mode === 'configured'
      ? activeAllowlist.entries : activeAllowlist.mode,
    allowlistDropped: status.allowlistDropped || 0,
  };
  if (!port || port < 1 || port > 65535) {
    status.error = `Invalid syslog port ${port}`;
    return syslogStatus();
  }
  let { errors, codes } = await bindSyslog(port, onMessage);
  const privilegedRefused = port < 1024 && codes.includes('EACCES') &&
    status.udp !== 'listening' && status.tcp !== 'listening';
  if (privilegedRefused) {
    const fallbackPort = process.env.SYSLOG_FALLBACK_PORT !== undefined
      ? Number(process.env.SYSLOG_FALLBACK_PORT) : port + 5000;
    if (fallbackPort >= 1024 && fallbackPort <= 65535 && fallbackPort !== port) {
      console.warn(
        `[Cyverax Horus Shield] Syslog port ${port} refused (EACCES: privileged port, ` +
        `service user lacks CAP_NET_BIND_SERVICE); falling back to ${fallbackPort}. ` +
        `Point senders at ${fallbackPort}, or grant the capability ` +
        `(systemd AmbientCapabilities / setcap) and restart to use ${port}.`);
      status = { ...status, port: fallbackPort, fallback: true, udp: 'stopped', tcp: 'stopped' };
      ({ errors, codes } = await bindSyslog(fallbackPort, onMessage));
      if (status.udp === 'listening' || status.tcp === 'listening') {
        status.error =
          `Requested syslog port ${port} was refused (EACCES, privileged port); ` +
          `listening on fallback port ${fallbackPort} instead. Grant ` +
          `CAP_NET_BIND_SERVICE or point senders at ${fallbackPort}.`;
        console.log(`[Cyverax Horus Shield] Syslog listener on ${fallbackPort} (fallback for ${port}, udp=${status.udp} tcp=${status.tcp})`);
        return syslogStatus();
      }
    }
  }
  if (errors.length) status.error = errors.join('; ');
  else delete status.error;
  if (status.udp === 'listening' || status.tcp === 'listening')
    console.log(`[Cyverax Horus Shield] Syslog listener on ${status.port} (udp=${status.udp} tcp=${status.tcp})`);
  else console.warn(`[Cyverax Horus Shield] Syslog listener failed on ${status.port}: ${status.error}`);
  return syslogStatus();
}

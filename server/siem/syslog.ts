// Syslog UDP+TCP listener. The configured port is actually bound; bind
// failures (e.g. privileged port 514 without permission) are reported in
// status instead of silently pretending ingestion is listening.
import dgram from 'dgram';
import net from 'net';

export interface SyslogStatus {
  port: number; udp: 'listening' | 'error' | 'stopped';
  tcp: 'listening' | 'error' | 'stopped'; error?: string; received: number; dropped?: number;
}

let udp: dgram.Socket | null = null;
let tcp: net.Server | null = null;
let status: SyslogStatus = { port: 0, udp: 'stopped', tcp: 'stopped', received: 0, dropped: 0 };
// Abuse caps: syslog is unauthenticated by design (trusted network only),
// so bound per-source and global ingest rates and line size.
const perIp = new Map<string, { windowStart: number; count: number }>();
let globalWindow = { start: 0, count: 0 };
function allowLine(ip: string): boolean {
  const now = Date.now();
  if (now - globalWindow.start > 60000) globalWindow = { start: now, count: 0 };
  if (++globalWindow.count > 20000) { status.dropped = (status.dropped || 0) + 1; return false; }
  const rec = perIp.get(ip);
  if (!rec || now - rec.windowStart > 60000) { perIp.set(ip, { windowStart: now, count: 1 }); return true; }
  if (++rec.count > 5000) { status.dropped = (status.dropped || 0) + 1; return false; }
  if (perIp.size > 10000) perIp.clear();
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

export async function startSyslog(
  port: number,
  onMessage: (line: string, remoteIp: string, transport: 'udp' | 'tcp') => void,
): Promise<SyslogStatus> {
  await stopSyslog();
  status = { port, udp: 'stopped', tcp: 'stopped', received: status.received };
  if (!port || port < 1 || port > 65535) {
    status.error = `Invalid syslog port ${port}`;
    return syslogStatus();
  }
  const errors: string[] = [];
  await Promise.all([
    new Promise<void>((resolve) => {
      const sock = dgram.createSocket('udp4');
      sock.once('error', (e: any) => { errors.push(`UDP: ${e.message}`); status.udp = 'error'; resolve(); });
      sock.on('message', (msg, rinfo) => {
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
        if (++tcpConns > 100) { tcpConns--; conn.destroy(); return; }
        conn.on('close', () => { tcpConns--; });
        let buf = '';
        conn.on('data', (chunk) => {
          buf += chunk.toString('utf8');
          const lines = buf.split(/\r?\n/);
          buf = lines.pop() || '';
          for (const line of lines.filter(Boolean).slice(0, 1000)) {
            if (!allowLine(conn.remoteAddress || '')) continue;
            status.received += 1;
            onMessage(line.slice(0, 8192), conn.remoteAddress || '', 'tcp');
          }
          if (buf.length > 65536) buf = '';
        });
        conn.on('error', () => undefined);
      });
      server.once('error', (e: any) => { errors.push(`TCP: ${e.message}`); status.tcp = 'error'; resolve(); });
      server.listen(port, '0.0.0.0', () => { tcp = server; status.tcp = 'listening'; resolve(); });
    }),
  ]);
  if (errors.length) status.error = errors.join('; ');
  else delete status.error;
  if (status.udp === 'listening' || status.tcp === 'listening')
    console.log(`[Eyeofhorus] Syslog listener on ${port} (udp=${status.udp} tcp=${status.tcp})`);
  else console.warn(`[Eyeofhorus] Syslog listener failed on ${port}: ${status.error}`);
  return syslogStatus();
}

// Built-in compliance automation engine.
//
// Flow (Gustavo, 2026-12-17): select framework(s) -> scan the whole
// host/system -> gap list -> one-click "I can do that for you" remediation
// with approval -> generate ALL compliance documentation.
//
// Evidence rules: every check runs a real collector (host files/commands,
// console state, auth DB, agent-reported inventory). PASS/FAIL only with
// evidence; otherwise NOT ASSESSED with the reason. Remediation executes a
// real change only where safely automatable inside Eyeofhorus/this host,
// then re-runs the check to verify. Everything else is labelled manual.
// AI guidance uses Gemini only when GEMINI_API_KEY is set; otherwise the
// deterministic catalog guidance is returned and labelled as such.
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { execFile } from 'child_process';
import {
  CHECKS, CHECK_BY_ID, FRAMEWORKS, FRAMEWORK_IDS, MANUAL_CONTROLS,
  type FrameworkId,
} from './complianceCatalog';
import { allDocs, gapsCsv, markdownToHtml } from './complianceDocs';
import { recInstance, inScopeAdd, scopedAdd, createInstanceAdd } from './additionsShared';
import { getDb, getDbConfig } from './db/index';
import { authTokenTtlHours } from './auth';
import { crossMapping, evidenceFreshness, evidenceTtlDays, scanRegressions,
  attestationState, currentAttestations, stalePassChecks, ATTESTATION_TTL_DAYS } from './complianceDepth';
import { buildZip } from './zip';
import { readFileCappedSync } from './security';

export interface ComplianceContext {
  getSnapshot(): any;
  updateSystemConfig(patch: Record<string, any>): void;
  revokeApiKeys(ids: string[]): number;
  getAiClient(): any | null;
  /** Called with alert-worthy PASS->FAIL regressions after a scan so the
   *  console can raise a real alert (server.ts wires alert + dispatch). */
  onRegression?: (regressions: any[], scan: any) => void;
}

type Status = 'PASS' | 'FAIL' | 'NOT_ASSESSED';
interface CheckResult { status: Status; evidence: string; detail: string }
const pass = (evidence: string, detail = ''): CheckResult => ({ status: 'PASS', evidence, detail });
const fail = (evidence: string, detail = ''): CheckResult => ({ status: 'FAIL', evidence, detail });
const na = (evidence: string, detail = ''): CheckResult => ({ status: 'NOT_ASSESSED', evidence, detail });

// --- module state (persisted through server.ts snapshot kv.compliance) ---
interface ComplianceState {
  scans: any[]; remediations: any[]; audit: any[]; attestations: any[];
  docPacks: any[]; regressions: any[];
  settings: { passwordMinLength: number; lastDocPackAt: string | null; lastBackupAt: string | null;
    perInstance?: Record<string, { lastDocPackAt: string | null; lastBackupAt: string | null }> };
}
const freshState = (): ComplianceState => ({
  scans: [], remediations: [], audit: [], attestations: [], docPacks: [], regressions: [],
  settings: { passwordMinLength: 8, lastDocPackAt: null, lastBackupAt: null, perInstance: {} },
});
let state: ComplianceState = freshState();
export function getComplianceState(): ComplianceState { return state; }
export function setComplianceState(v: any): void {
  if (!v || typeof v !== 'object') return;
  state = { ...freshState(), ...v, regressions: Array.isArray(v.regressions) ? v.regressions : [],
    settings: { ...freshState().settings, ...(v.settings || {}) } };
}
export function clearComplianceState(): void { state = freshState(); }
export function getPasswordMinLength(): number { return state.settings.passwordMinLength || 8; }

function audit(actor: string, action: string, detail: string, instanceId = 'default') {
  state.audit.push({ id: crypto.randomUUID(), instanceId, at: new Date().toISOString(), actor, action, detail });
  state.audit = capPerInstance(state.audit, 500, false);
}

/** Retention caps are PER INSTANCE: one tenant's scan/doc/attestation
 *  volume must never evict another tenant's evidence history.
 *  newestFirst lists (scans/docPacks/regressions) keep the first N per
 *  instance; chronological lists keep the last N. */
function capPerInstance(list: any[], per: number, newestFirst: boolean): any[] {
  const counts = new Map<string, number>();
  const kept: any[] = [];
  const seq = newestFirst ? list : [...list].reverse();
  for (const r of seq) {
    const inst = recInstance(r);
    const n = counts.get(inst) || 0;
    if (n >= per) continue;
    counts.set(inst, n + 1);
    kept.push(r);
  }
  return newestFirst ? kept : kept.reverse();
}

/** Doc-pack/backup timestamps are per instance; the legacy global fields
 *  remain as the 'default' instance's values for old state. */
function instanceSettings(instanceId: string) {
  state.settings.perInstance ||= {};
  if (!state.settings.perInstance[instanceId]) {
    state.settings.perInstance[instanceId] = instanceId === 'default'
      ? { lastDocPackAt: state.settings.lastDocPackAt, lastBackupAt: state.settings.lastBackupAt }
      : { lastDocPackAt: null, lastBackupAt: null };
  }
  return state.settings.perInstance[instanceId];
}

/** Canonical content hash of a scan record, computed at scan time and
 *  chained to the previous scan of the same instance. Tampering with a
 *  stored scan (status/evidence/frameworks/host) after the fact breaks
 *  verification; legacy scans without a hash verify as unhashed, never
 *  as valid. */
export function scanContentHash(scan: any): string {
  const canonical = JSON.stringify({
    id: scan.id, instanceId: recInstance(scan), startedAt: scan.startedAt,
    finishedAt: scan.finishedAt, frameworks: scan.frameworks,
    previousScanHash: scan.previousScanHash || null,
    host: scan.host,
    checks: (scan.checks || []).map((c: any) => ({
      id: c.id, status: c.status, evidence: c.evidence, detail: c.detail || '',
      collectedAt: c.collectedAt, evidenceExpiresAt: c.evidenceExpiresAt,
    })),
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}
export function verifyScan(scan: any, allScans: any[] = []) {
  if (!scan?.contentHash) return { hashed: false, valid: false, chainValid: null,
    note: 'Legacy scan recorded before content hashing; integrity cannot be verified.' };
  const valid = scanContentHash(scan) === scan.contentHash;
  let chainValid: boolean | null = null;
  if (scan.previousScanHash) {
    const prev = allScans.find((s) => recInstance(s) === recInstance(scan)
      && s.contentHash === scan.previousScanHash);
    // Previous scan may have aged out of retention; that is stated, not
    // treated as tampering.
    chainValid = prev ? verifyScan(prev, allScans).valid : null;
  }
  return { hashed: true, valid, chainValid, contentHash: scan.contentHash,
    previousScanHash: scan.previousScanHash || null,
    note: valid ? 'Stored scan matches the hash recorded when it ran.'
      : 'Stored scan does NOT match its recorded hash; evidence was altered after the scan.' };
}

// --- host evidence helpers (read-only; whitelisted commands, no shell) ---
function run(cmd: string, args: string[], timeoutMs = 4000): Promise<{ ok: boolean; out: string }> {
  return new Promise((resolve) => {
    execFile(cmd, args, { timeout: timeoutMs, maxBuffer: 512 * 1024 }, (err, stdout, stderr) => {
      resolve({ ok: !err, out: `${stdout || ''}${stderr || ''}`.trim() });
    });
  });
}
const readFile = (p: string): string | null => { try { return readFileCappedSync(p, 4 * 1024 * 1024).toString('utf8'); } catch { return null; } };
const statOf = (p: string): fs.Stats | null => { try { return fs.statSync(p); } catch { return null; } };
const daysSince = (d: Date) => (Date.now() - d.getTime()) / 86400000;
const modeStr = (m: number) => '0' + (m & 0o777).toString(8);

async function collectHost() {
  const isLinux = process.platform === 'linux';
  const [ss, ufw, firewalld, nft, iptables, timedate, lsblk, aptUp, clamWhich, aideWhich] = isLinux
    ? await Promise.all([
        run('ss', ['-tln']),
        run('ufw', ['status']),
        run('firewall-cmd', ['--state']),
        run('nft', ['list', 'ruleset']),
        run('iptables', ['-S']),
        run('timedatectl', ['show', '--property=NTPSynchronized,Timezone']),
        run('lsblk', ['-o', 'NAME,TYPE,FSTYPE,MOUNTPOINT']),
        run('apt', ['list', '--upgradable'], 8000),
        run('which', ['clamscan', 'freshclam', 'clamd']),
        run('which', ['aide', 'tripwire']),
      ])
    : Array(10).fill({ ok: false, out: '' });
  const osRelease = readFile('/etc/os-release') || '';
  const pretty = /PRETTY_NAME="?([^"\n]+)"?/.exec(osRelease)?.[1] || '';
  let sshd = readFile('/etc/ssh/sshd_config') || '';
  try {
    for (const f of fs.readdirSync('/etc/ssh/sshd_config.d')) {
      if (f.endsWith('.conf')) sshd += '\n' + (readFile(path.join('/etc/ssh/sshd_config.d', f)) || '');
    }
  } catch { /* no drop-in dir */ }
  const clamDbDir = ['/var/lib/clamav', '/usr/local/share/clamav'].find((d) => statOf(d)?.isDirectory());
  let clamSigNewest: Date | null = null;
  if (clamDbDir) {
    try {
      for (const f of fs.readdirSync(clamDbDir)) {
        if (/\.(cvd|cld)$/.test(f)) {
          const st = statOf(path.join(clamDbDir, f));
          if (st && (!clamSigNewest || st.mtime > clamSigNewest)) clamSigNewest = st.mtime;
        }
      }
    } catch { /* unreadable */ }
  }
  const backupDir = path.join(process.cwd(), 'data', 'compliance-backups');
  let newestBackup: Date | null = null;
  try {
    for (const f of fs.readdirSync(backupDir)) {
      const st = statOf(path.join(backupDir, f));
      if (st && (!newestBackup || st.mtime > newestBackup)) newestBackup = st.mtime;
    }
  } catch { /* none yet */ }
  return {
    isLinux, ss, ufw, firewalld, nft, iptables, timedate, lsblk, aptUp, clamWhich, aideWhich,
    pretty, sshd, clamDbDir, clamSigNewest, newestBackup,
    passwd: readFile('/etc/passwd'), shadow: readFile('/etc/shadow'),
    autoUpgrades: readFile('/etc/apt/apt.conf.d/20auto-upgrades'),
    rebootRequired: !!statOf('/var/run/reboot-required'),
    authLog: statOf('/var/log/auth.log') || statOf('/var/log/secure'),
    journalDir: !!statOf('/var/log/journal'),
    sysctl: {
      aslr: (readFile('/proc/sys/kernel/randomize_va_space') || '').trim(),
      ipForward: (readFile('/proc/sys/net/ipv4/ip_forward') || '').trim(),
      suidDumpable: (readFile('/proc/sys/fs/suid_dumpable') || '').trim(),
    },
    envFile: statOf(path.join(process.cwd(), '.env')),
    dataDir: statOf(path.join(process.cwd(), 'data')),
  };
}
type Host = Awaited<ReturnType<typeof collectHost>>;

async function collectAuth() {
  try {
    const db = getDb();
    const mfaCols: string[] = [];
    for (const col of ['mfa_enabled', 'mfaEnabled', 'totp_enabled', 'totp_secret', 'mfa_secret']) {
      try { if (await db.schema.hasColumn('auth_users', col)) mfaCols.push(col); } catch { /* ignore */ }
    }
    const rows = await db('auth_users').select(['role', 'disabled', 'created_at', ...mfaCols]);
    return { rows, mfaCols };
  } catch {
    return null;
  }
}

// --- the checks ------------------------------------------------------------
async function runChecks(ctx: ComplianceContext, instanceId = 'default'): Promise<{ results: Map<string, CheckResult>; host: Host; snap: any; auth: any }> {
  const raw = ctx.getSnapshot();
  // Evidence is tenant-scoped: another instance's agents/vulns/cases/
  // FIM/alerts/API keys must never inflate (or sink) this instance's
  // scan. Unstamped records belong to 'default' only, as everywhere else.
  // Console-global structure (users/roles/rules/system config + the
  // console host itself) is shared by design and labelled as such in
  // scan.evidenceScope.
  const mine = (list: any) => (Array.isArray(list) ? list : []).filter((r: any) => recInstance(r) === instanceId);
  const snap = { ...raw,
    agents: mine(raw.agents), vulnerabilities: mine(raw.vulnerabilities),
    cases: mine(raw.cases), securityAlerts: mine(raw.securityAlerts),
    fimEvents: mine(raw.fimEvents), inventories: mine(raw.inventories),
    apiKeys: mine(raw.apiKeys),
    ipLists: instanceId === 'default'
      ? { blacklist: raw.ipLists?.blacklist || [], whitelist: raw.ipLists?.whitelist || [] }
      : (raw.ipLists?.byInstance?.[instanceId] || { blacklist: [], whitelist: [] }),
  };
  const [host, auth] = await Promise.all([collectHost(), collectAuth()]);
  const r = new Map<string, CheckResult>();
  const agents: any[] = snap.agents || [];
  const now = Date.now();
  const recentAgents = agents.filter((a) => a.lastSeen && now - new Date(a.lastSeen).getTime() < 7 * 86400000);
  const cfg = snap.systemConfig || {};
  const integrations = snap.integrationsConfig || {};

  // Asset inventory / agent coverage
  if (!agents.length) {
    r.set('asset-inventory', fail('0 agents enrolled; only the console host itself is known.', 'Deploy the agent to in-scope hosts (Agents view) — unscanned hosts are not assessed.'));
    r.set('agent-coverage', na('No agents enrolled, so endpoint coverage cannot be assessed.', 'Console-host checks below still ran locally.'));
  } else {
    const withDetail = agents.filter((a) => a.name && (a.os || a.ip)).length;
    r.set('asset-inventory', withDetail === agents.length
      ? pass(`${agents.length} agent(s) inventoried with name/OS/IP.`)
      : fail(`${agents.length} agent(s) enrolled but only ${withDetail} report OS/IP.`, agents.map((a) => `${a.name || a.id}: os=${a.os || '?'}, ip=${a.ip || '?'}`).join('; ')));
    r.set('agent-coverage', recentAgents.length === agents.length
      ? pass(`All ${agents.length} agent(s) reported within 7 days.`)
      : fail(`${recentAgents.length}/${agents.length} agent(s) reported within 7 days.`, agents.filter((a) => !recentAgents.includes(a)).map((a) => `${a.name}: lastSeen=${a.lastSeen || 'never'}`).join('; ')));
  }

  r.set('asset-owner-contact', cfg.serverName && cfg.adminEmail
    ? pass(`System name "${cfg.serverName}", admin contact ${cfg.adminEmail}.`)
    : fail(`serverName=${cfg.serverName || '(unset)'}, adminEmail=${cfg.adminEmail || '(unset)'}.`, 'One-click sets serverName to the hostname; a real admin mailbox must be supplied by a human.'));

  const minLen = getPasswordMinLength();
  r.set('password-policy', minLen >= 14
    ? pass(`Enforced minimum password length is ${minLen} (argon2id hashing).`, 'Applies to new registrations/password changes; existing passwords unchanged.')
    : fail(`Enforced minimum password length is ${minLen} (< 14).`));

  if (!auth) r.set('mfa-enrollment', na('Auth database could not be queried for MFA enrollment.'));
  else if (!auth.mfaCols.length) r.set('mfa-enrollment', fail(`No MFA/TOTP enrollment data exists for ${auth.rows.length} operator account(s); password-only login.`, 'Enable MFA/TOTP or SSO-with-MFA; enrollment needs each operator.'));
  else {
    const enrolled = auth.rows.filter((u: any) => auth.mfaCols.some((c) => u[c] && u[c] !== 0 && u[c] !== '0')).length;
    r.set('mfa-enrollment', enrolled === auth.rows.length && auth.rows.length > 0
      ? pass(`${enrolled}/${auth.rows.length} operator account(s) have MFA enrolled.`)
      : fail(`${enrolled}/${auth.rows.length} operator account(s) have MFA enrolled.`));
  }

  const roles = snap.roles || []; const users = snap.users || [];
  const assigned = users.filter((u: any) => u.roleId).length;
  r.set('rbac-roles', roles.length >= 2 && users.length > 0 && assigned === users.length
    ? pass(`${roles.length} roles defined; ${assigned}/${users.length} directory users assigned a role.`, roles.map((x: any) => x.name).join(', '))
    : fail(`${roles.length} roles defined; ${assigned}/${users.length} directory users assigned a role.`));

  if (!auth) r.set('privileged-accounts', na('Auth database could not be queried.'));
  else {
    const admins = auth.rows.filter((u: any) => u.role === 'admin' && !u.disabled).length;
    const disabled = auth.rows.filter((u: any) => u.disabled).length;
    r.set('privileged-accounts', auth.rows.length > 0 && admins <= Math.max(2, Math.ceil(auth.rows.length / 3))
      ? pass(`${admins} active admin(s) of ${auth.rows.length} account(s); ${disabled} disabled.`)
      : fail(`${admins} active admin(s) of ${auth.rows.length} account(s) — privilege is not least-privilege.`));
  }

  const publicSignup = /^(1|true|yes)$/i.test(process.env.ALLOW_PUBLIC_SIGNUP || '');
  r.set('public-signup', publicSignup
    ? fail('ALLOW_PUBLIC_SIGNUP is enabled: anyone can self-register an operator account.')
    : pass(`Public sign-up disabled${process.env.ALLOWED_USER_EMAILS ? ' (allowlist configured)' : ''}; accounts are admin-provisioned.`));

  const ttl = authTokenTtlHours(); // phase 51: clamped effective TTL
  r.set('session-security', process.env.JWT_SECRET || process.env.AUTH_SECRET
    ? (ttl <= 24 ? pass(`JWT_SECRET explicitly configured; token TTL ${ttl}h.`) : fail(`JWT_SECRET set but token TTL ${ttl}h > 24h.`))
    : fail(`JWT_SECRET not set (DB-generated fallback secret in use); token TTL ${ttl}h.`));

  const apiKeys: any[] = (snap.apiKeys || [])
    .filter((k) => !/revoked|disabled/i.test(String(k.status || 'Active')));
  const staleKeys = apiKeys.filter((k) => {
    const created = k.createdAt || k.created_at || k.dateCreated || k.created;
    if (!created) return false;
    const age = daysSince(new Date(created));
    const unused = !k.lastUsed || k.lastUsed === 'Never';
    return (unused && age > 90) || age > 365;
  });
  r.set('api-key-hygiene', !apiKeys.length
    ? pass('No API keys issued.')
    : staleKeys.length
      ? fail(`${staleKeys.length}/${apiKeys.length} API key(s) stale (unused >90d or older than 365d).`, staleKeys.map((k) => k.name || k.id).join(', '))
      : pass(`${apiKeys.length} API key(s), none stale; hashes only at rest.`));

  if (!host.isLinux) {
    for (const id of ['ssh-hardening', 'host-accounts', 'firewall', 'exposed-services', 'secure-configuration', 'time-synchronization', 'automatic-updates']) {
      r.set(id, na(`Host checks for ${process.platform} are not collected by this scanner yet; assess via agent/OS tooling.`));
    }
  } else {
    const sshdVal = (key: string) => {
      const m = new RegExp(`^\\s*${key}\\s+(\\S+)`, 'im').exec(host.sshd);
      return m ? m[1].toLowerCase() : null;
    };
    if (!host.sshd) r.set('ssh-hardening', na('No /etc/ssh/sshd_config found (SSH server may not be installed).'));
    else {
      const root = sshdVal('PermitRootLogin'); const pw = sshdVal('PasswordAuthentication');
      const rootOk = root === 'no' || root === 'prohibit-password' || root === 'forced-commands-only';
      r.set('ssh-hardening', rootOk && pw === 'no'
        ? pass(`PermitRootLogin=${root}, PasswordAuthentication=${pw}.`)
        : fail(`PermitRootLogin=${root || '(default: prohibit-password)'}, PasswordAuthentication=${pw || '(default: yes)'}.`, 'Set PermitRootLogin no and PasswordAuthentication no (after deploying keys).'));
    }

    if (!host.passwd) r.set('host-accounts', na('/etc/passwd unreadable.'));
    else {
      const uid0 = host.passwd.split('\n').filter((l) => l.split(':')[2] === '0').map((l) => l.split(':')[0]);
      let emptyPw: string[] | null = null;
      if (host.shadow) emptyPw = host.shadow.split('\n').filter((l) => l.split(':')[1] === '').map((l) => l.split(':')[0]);
      if (uid0.length > 1 || (emptyPw && emptyPw.length)) {
        r.set('host-accounts', fail(`UID-0 accounts: ${uid0.join(', ')}${emptyPw?.length ? `; empty-password accounts: ${emptyPw.join(', ')}` : ''}.`));
      } else if (emptyPw === null) {
        r.set('host-accounts', na(`Only root has UID 0, but /etc/shadow is unreadable (needs root) so empty passwords cannot be ruled out.`));
      } else r.set('host-accounts', pass('Only root has UID 0; no empty-password accounts.'));
    }

    const ufwActive = /Status:\s*active/i.test(host.ufw.out);
    const nftRules = host.nft.ok && /table\s/.test(host.nft.out);
    const iptRules = host.iptables.ok && host.iptables.out.split('\n').filter((l) => l.startsWith('-A')).length > 0;
    if (ufwActive) r.set('firewall', pass(`ufw active. ${host.ufw.out.split('\n').slice(0, 3).join(' ')}`));
    else if (host.firewalld.out.trim() === 'running') r.set('firewall', pass('firewalld running.'));
    else if (nftRules || iptRules) r.set('firewall', pass(`${nftRules ? 'nftables' : 'iptables'} rules present.`));
    else if (!host.ufw.ok && !host.nft.ok && !host.iptables.ok) r.set('firewall', na('Firewall tools unavailable/unreadable as this user (ufw/nft/iptables); cannot confirm host firewall state.'));
    else r.set('firewall', fail('No active host firewall detected (ufw inactive/absent, no nftables/iptables rules visible).'));

    const ports = [...host.ss.out.matchAll(/:(\d+)\s/g)].map((m) => Number(m[1]));
    const risky = [...new Set(ports.filter((p) => [21, 23, 512, 513, 514].includes(p)))];
    r.set('exposed-services', !host.ss.ok
      ? na('Could not list listening sockets (ss unavailable).')
      : risky.length
        ? fail(`Cleartext legacy service port(s) listening: ${risky.join(', ')} (21=FTP, 23=telnet, 512-514=rsh/rlogin).`)
        : pass(`No telnet/FTP/rlogin ports listening (${new Set(ports).size} listening TCP port(s) observed).`));

    const { aslr, ipForward, suidDumpable } = host.sysctl;
    r.set('secure-configuration', aslr === '2' && suidDumpable === '0'
      ? pass(`ASLR=${aslr}, ip_forward=${ipForward || '?'}, suid_dumpable=${suidDumpable}.`, ipForward === '1' ? 'IP forwarding on (expected only for routers/container hosts).' : '')
      : fail(`ASLR=${aslr || '?'}, ip_forward=${ipForward || '?'}, suid_dumpable=${suidDumpable || '?'}.`));

    if (/NTPSynchronized=yes/.test(host.timedate.out)) r.set('time-synchronization', pass(`NTP synchronized. ${host.timedate.out.replace(/\n/g, ' ')}`));
    else if (host.timedate.ok) r.set('time-synchronization', fail(`Clock not NTP-synchronized. ${host.timedate.out.replace(/\n/g, ' ')}`));
    else r.set('time-synchronization', na('timedatectl unavailable; NTP state unknown.'));

    r.set('automatic-updates', host.autoUpgrades && /Unattended-Upgrade\s+"1"/.test(host.autoUpgrades)
      ? pass('unattended-upgrades enabled for security updates (20auto-upgrades).')
      : fail('Automatic security updates not enabled (no unattended-upgrades config found), or a managed patch process must be evidenced manually.'));
  }

  const bl = snap.ipLists?.blacklist?.length || 0; const wl = snap.ipLists?.whitelist?.length || 0;
  r.set('network-access-control', bl + wl > 0
    ? na(`${bl} blacklist / ${wl} whitelist entr(ies) maintained for this instance, but this collector cannot verify enforcement at the firewall/agent; a console list alone blocks nothing.`, 'Verify enforcement (agent block_ip / firewall feed) and evidence it; list maintenance alone is not a PASS.')
    : fail('No IP blacklist/whitelist entries maintained for this instance.'));

  const clamInstalled = host.clamWhich.ok && /clamscan/.test(host.clamWhich.out);
  const avValues = agents.map((a) => String(a.antivirus ?? a.avStatus ?? a.protectionStatus ?? '').trim().toLowerCase()).filter(Boolean);
  const avEnabled = avValues.filter((v) => /^(enabled|active|protected|healthy|running|on|true|ok)$/.test(v)).length;
  const avDisabled = avValues.filter((v) => /disabled|inactive|off|unprotected|stopped|expired/.test(v)).length;
  r.set('malware-protection', clamInstalled
    ? pass(`ClamAV present on console host (${host.clamWhich.out.split('\n')[0]}).`, agents.length ? 'Endpoint AV state assessed only where agents report it.' : 'No agents enrolled; endpoints not assessed.')
    : avDisabled > 0
      ? fail(`${avDisabled} agent(s) report anti-malware disabled/inactive (${avEnabled} report enabled).`)
      : avEnabled > 0
        ? pass(`${avEnabled} agent(s) report anti-malware enabled/healthy.`)
        : avValues.length
          ? na(`Agents report an AV field (${[...new Set(avValues)].join(', ')}) that does not state enabled/healthy; protection cannot be confirmed.`)
          : fail('No anti-malware engine detected on the console host (ClamAV not found) and no agent reports AV status.'));

  r.set('signature-freshness', !clamInstalled
    ? na('No ClamAV installation, so signature freshness cannot be assessed.')
    : !host.clamSigNewest
      ? fail('ClamAV installed but no signature database (.cvd/.cld) found — run freshclam.')
      : daysSince(host.clamSigNewest) <= 7
        ? pass(`Newest ClamAV signature DB updated ${host.clamSigNewest.toISOString()} (${Math.floor(daysSince(host.clamSigNewest))}d ago).`)
        : fail(`ClamAV signatures stale: newest DB ${host.clamSigNewest.toISOString()} (${Math.floor(daysSince(host.clamSigNewest))}d ago).`));

  if (!host.isLinux || !host.aptUp.ok) {
    r.set('os-patching', na('Package update state not collectable here (non-Linux or apt unavailable); assess via agent/OS tooling.'));
  } else {
    const upgradable = host.aptUp.out.split('\n').filter((l) => /\//.test(l) && /upgradable/i.test(l)).length;
    r.set('os-patching', upgradable === 0 && !host.rebootRequired
      ? pass('No pending apt package updates; no reboot pending.')
      : fail(`${upgradable} package update(s) pending${host.rebootRequired ? '; reboot required' : ''}.`, 'Apply in a maintenance window.'));
  }

  const vulns: any[] = snap.vulnerabilities || [];
  const openSevere = vulns.filter((v) => /critical|high/i.test(String(v.severity || '')) && !/patched|resolved|closed/i.test(String(v.status || '')));
  r.set('vulnerability-management', !vulns.length
    ? na('No vulnerability findings recorded and no scanner evidence — absence of records is not evidence of absence.')
    : openSevere.length
      ? fail(`${openSevere.length} open critical/high vulnerabilit(ies) of ${vulns.length} recorded.`)
      : pass(`${vulns.length} finding(s) recorded, none open critical/high.`));

  const lsblkOut = host.lsblk.out;
  r.set('encryption-at-rest', !host.isLinux
    ? na(`Disk encryption state for ${process.platform} not collected (check BitLocker/FileVault via agent).`)
    : /crypto_LUKS/.test(lsblkOut)
      ? pass('LUKS-encrypted volume(s) detected (lsblk).')
      : fail('No LUKS-encrypted volume detected on the console host.', lsblkOut.split('\n').slice(0, 6).join(' | ')));

  let dbInfo = 'unknown'; let dbTls = false; let dbLocal = false; let dbFileMode: number | null = null;
  try {
    const c = getDbConfig();
    dbInfo = c.description.replace(/:[^:@/]+@/, ':***@');
    dbLocal = c.client === 'better-sqlite3';
    dbTls = !!(c.connection as any)?.ssl || !!(c.connection as any)?.options?.encrypt;
    const file = (c.connection as any)?.filename;
    if (file) { const st = statOf(file); if (st) dbFileMode = st.mode & 0o777; }
  } catch { /* unknown */ }
  const dataMode = host.dataDir ? host.dataDir.mode & 0o777 : null;
  const localMode = dbFileMode ?? dataMode;
  r.set('database-security', dbLocal
    ? (localMode === null
        ? na(`Local SQLite (${dbInfo}); database file permissions could not be read.`)
        : (localMode & 0o077) === 0
          ? pass(`Local SQLite (${dbInfo}); database file mode ${modeStr(localMode)}.`, 'PostgreSQL with TLS is recommended for production/multi-user.')
          : fail(`Local SQLite (${dbInfo}); database file mode ${modeStr(localMode)} is group/world-accessible.`))
    : dbTls
      ? pass(`Server database with TLS: ${dbInfo}.`)
      : fail(`Server database without TLS configured: ${dbInfo}.`));

  const tlsEvidence = process.env.TLS_CERT_FILE || process.env.HTTPS === 'true' ||
    /^(1|true|yes)$/i.test(process.env.BEHIND_TLS_PROXY || '');
  r.set('encryption-in-transit', tlsEvidence
    ? pass('TLS termination indicated by deployment configuration (TLS_CERT_FILE/HTTPS/BEHIND_TLS_PROXY).', 'Certificate validity/expiry must be monitored at the proxy.')
    : fail(`No TLS termination evidence in deployment configuration${process.env.TRUST_PROXY ? ' (TRUST_PROXY alone only trusts proxy headers; it does not prove TLS)' : ''}; console may be served over plain HTTP.`));

  const secretsSet = [process.env.JWT_SECRET || process.env.AUTH_SECRET, process.env.AGENT_ENROLLMENT_KEY].filter(Boolean).length;
  r.set('secrets-management', secretsSet === 2
    ? pass('JWT_SECRET and AGENT_ENROLLMENT_KEY supplied via environment.')
    : fail(`${secretsSet}/2 deployment secrets configured via environment (JWT_SECRET, AGENT_ENROLLMENT_KEY).`));

  const envMode = host.envFile ? host.envFile.mode & 0o777 : null;
  const badPerms: string[] = [];
  if (envMode !== null && (envMode & 0o077)) badPerms.push(`.env mode ${modeStr(envMode)}`);
  if (dataMode !== null && (dataMode & 0o077)) badPerms.push(`data/ mode ${modeStr(dataMode)}`);
  r.set('sensitive-file-permissions', badPerms.length
    ? fail(`Sensitive path(s) group/world-accessible: ${badPerms.join(', ')}.`)
    : pass(`.env ${envMode === null ? 'absent' : 'mode ' + modeStr(envMode)}; data/ ${dataMode === null ? 'absent' : 'mode ' + modeStr(dataMode)}.`));

  const alerts: any[] = snap.securityAlerts || [];
  const myAudit = state.audit.filter((a) => recInstance(a) === instanceId);
  r.set('audit-logging', myAudit.length > 0 || host.authLog || host.journalDir
    ? pass(`Compliance audit entries (this instance): ${myAudit.length}; host auth log: ${host.authLog ? 'present' : 'absent'}; systemd journal dir: ${host.journalDir ? 'present' : 'absent'}; stored security alerts (this instance): ${alerts.length}.`)
    : fail('No audit trail or host auth/system log evidence found.'));

  const retention = Number(cfg.logRetentionDays || 0);
  r.set('log-retention', retention >= 365
    ? pass(`Configured log retention ${retention} days.`, 'Verify storage/rotation actually retains them.')
    : fail(`Configured log retention ${retention || '(unset)'} days (< 365).`));

  const rules: any[] = [...(snap.rules || []), ...(snap.detectionRules || [])];
  const enabledRules = rules.filter((x) => x.enabled !== false && x.status !== 'disabled' && x.stage !== 'disabled');
  r.set('detection-coverage', enabledRules.length
    ? pass(`${enabledRules.length} detection/rule record(s) enabled of ${rules.length}.`)
    : fail('No enabled detection rules; ingested telemetry cannot alert.'));

  const webhookReady = !!(cfg.webhookUrl); const emailReady = !!(cfg.adminEmail);
  const chatReady = !!(integrations.chat?.enabled && (integrations.chat?.slackWebhook || integrations.chat?.teamsWebhook || integrations.chat?.pagerdutyKey));
  const alertingOn = (cfg.webhookEnabled && webhookReady) || (cfg.emailNotifications && emailReady) || chatReady;
  r.set('alerting', alertingOn
    ? pass(`Operator alerting enabled (${[cfg.webhookEnabled && webhookReady && 'webhook', cfg.emailNotifications && emailReady && 'email', chatReady && 'chat'].filter(Boolean).join(', ')}).`)
    : fail(`Alerting not enabled (webhook destination ${webhookReady ? 'set' : 'unset'}, admin email ${emailReady ? 'set' : 'unset'}, chat ${chatReady ? 'configured' : 'not configured'}).`));

  const fim: any[] = snap.fimEvents || [];
  r.set('file-integrity', fim.length || (host.aideWhich.ok && host.aideWhich.out)
    ? pass(`FIM events recorded: ${fim.length}${host.aideWhich.out ? `; FIM tooling: ${host.aideWhich.out.split('\n')[0]}` : ''}.`)
    : fail('No FIM events and no AIDE/Tripwire detected.'));

  const instSettings = instanceSettings(instanceId);
  // A backup snapshot file on the console host is the default instance's
  // evidence; other instances rely on their own recorded snapshot time.
  const backupAt = instSettings.lastBackupAt ? new Date(instSettings.lastBackupAt)
    : instanceId === 'default' ? host.newestBackup : null;
  r.set('backup-freshness', backupAt && daysSince(backupAt) <= 7
    ? pass(`Newest console backup snapshot ${backupAt.toISOString()} (${Math.floor(daysSince(backupAt))}d ago).`, 'Off-host copy + restore test still required (manual control).')
    : fail(backupAt ? `Newest backup snapshot ${backupAt.toISOString()} is stale (>7d).` : 'No backup snapshot found in data/compliance-backups.'));

  const cases: any[] = snap.cases || [];
  r.set('incident-response', cases.length && instSettings.lastDocPackAt
    ? pass(`${cases.length} case(s) tracked for this instance; IR documentation generated ${instSettings.lastDocPackAt}.`)
    : fail(`Cases tracked (this instance): ${cases.length}; IR documentation ${instSettings.lastDocPackAt ? 'generated ' + instSettings.lastDocPackAt : 'not generated yet'}.`));

  r.set('policy-documentation', instSettings.lastDocPackAt
    ? pass(`Compliance documentation pack generated ${instSettings.lastDocPackAt} for this instance (drafts pending human approval).`)
    : fail('No compliance documentation pack generated yet for this instance.'));

  r.set('change-management', myAudit.length
    ? pass(`${myAudit.length} compliance action(s) in this instance's audit trail with actor/timestamp.`, 'Full change-approval workflow remains organizational.')
    : fail('No recorded change/audit evidence yet for this instance; run scans/remediations through the console to build the trail.'));

  // Phase 55 CIPA: real DNS blocklist config is the only filtering
  // evidence. No entries = no measure configured (FAIL); no snapshot
  // source at all = NOT ASSESSED. Efficacy is never claimed.
  const dnsEntries: any[] = Array.isArray(raw.dnsBlocklist)
    ? raw.dnsBlocklist.filter((e: any) => recInstance(e) === instanceId) : [];
  if (!Array.isArray(raw.dnsBlocklist)) {
    r.set('web-content-filtering', na(
      'No DNS blocklist config source in this console snapshot; filtering cannot be assessed.'));
  } else if (dnsEntries.length) {
    const cats = [...new Set(dnsEntries.map((e: any) => e.category).filter(Boolean))];
    r.set('web-content-filtering', pass(
      `${dnsEntries.length} categorized domain(s) on the DNS blocklist (${cats.join(', ') || 'uncategorized'}), enforced by agents via hosts-file sinkhole.`,
      'Category efficacy for obscene/CSAM/harmful-to-minors material is NOT assessed; this is not a CIPA certification.'));
  } else {
    r.set('web-content-filtering', fail(
      'DNS blocklist is empty: no web content filtering measure is configured.'));
  }

  r.set('data-retention-privacy', retention > 0 && cfg.adminEmail
    ? pass(`Retention configured (${retention}d) and privacy/security contact ${cfg.adminEmail}.`)
    : fail(`Retention ${retention || '(unset)'}d; privacy/security contact ${cfg.adminEmail || '(unset)'}.`));

  return { results: r, host, snap, auth };
}

function summarize(frameworks: FrameworkId[], checks: any[], instanceId = 'default') {
  const summary: Record<string, any> = {};
  for (const fw of frameworks) {
    const mapped = checks.filter((c) => c.mappings[fw]);
    const passN = mapped.filter((c) => c.status === 'PASS').length;
    const failN = mapped.filter((c) => c.status === 'FAIL').length;
    const naN = mapped.filter((c) => c.status === 'NOT_ASSESSED').length;
    const manualControls = MANUAL_CONTROLS[fw].length;
    const mine = state.attestations.filter((a) => a.framework === fw && recInstance(a) === instanceId);
    const attested = new Set(currentAttestations(mine).map((a) => a.controlId)).size;
    const attestedExpired = new Set(mine.filter((a) => attestationState(a) === 'expired')
      .map((a) => a.controlId)).size;
    const assessed = passN + failN;
    summary[fw] = {
      mappedChecks: mapped.length, pass: passN, fail: failN, notAssessed: naN,
      manualControls, attested, attestedExpired,
      readinessPercent: assessed ? Math.round((passN / assessed) * 100) : null,
      coveragePercent: Math.min(100,
        Math.round(((assessed + attested) / (mapped.length + manualControls)) * 100)),
    };
  }
  return summary;
}

export async function runComplianceScan(ctx: ComplianceContext, frameworks: FrameworkId[], actor: string, instanceId = 'default') {
  const startedAt = new Date().toISOString();
  const { results, host, snap } = await runChecks(ctx, instanceId);
  const agents: any[] = snap.agents || [];
  const recent = agents.filter((a) => a.lastSeen && Date.now() - new Date(a.lastSeen).getTime() < 7 * 86400000).length;
  const finishedAt = new Date().toISOString();
  const checks = CHECKS.map((def) => {
    const res = results.get(def.id) || na('Collector did not run for this check.');
    const ttl = evidenceTtlDays(def.severity);
    return { ...def, status: res.status, evidence: res.evidence, detail: res.detail,
      collectedAt: finishedAt, evidenceTtlDays: ttl,
      evidenceExpiresAt: new Date(Date.parse(finishedAt) + ttl * 86400000).toISOString() };
  });
  const scan: any = {
    id: crypto.randomUUID(), instanceId, startedAt, finishedAt,
    frameworks, checks,
    host: {
      hostname: os.hostname(), platform: process.platform, arch: process.arch,
      osRelease: host.pretty || `${os.type()} ${os.release()}`, uptimeSeconds: Math.floor(os.uptime()),
      agentCount: agents.length, agentsReportingRecently: recent,
      scope: agents.length
        ? 'Console host scanned locally (whole-host config checks) + agent-reported inventory for enrolled endpoints. Endpoints without a reporting agent are NOT ASSESSED.'
        : 'Console host scanned locally (whole-host config checks). No agents enrolled, so no other endpoint was assessed.',
    },
    attestations: currentAttestations(state.attestations
      .filter((a) => frameworks.includes(a.framework) && recInstance(a) === instanceId)),
    evidenceScope: {
      instanceId,
      tenantScoped: ['agents', 'vulnerabilities', 'cases', 'securityAlerts', 'fimEvents',
        'apiKeys', 'ipLists', 'attestations', 'compliance audit/settings'],
      consoleGlobal: ['console host configuration', 'operator accounts/auth DB',
        'directory users/roles', 'detection rules', 'system/integrations config'],
      note: 'Tenant records are filtered to this instance; console-host and ' +
        'console-global checks describe the shared console, not a tenant-private estate.',
    },
  };
  scan.summary = summarize(frameworks, checks, instanceId);
  scan.gaps = checks.filter((c) => c.status !== 'PASS' && frameworks.some((fw) => c.mappings[fw]));
  // Regression detection vs the previous scan of this instance: PASS->FAIL
  // is recorded, audit-logged, and alert-worthy regressions (critical/high)
  // are handed to the console alert path -- compliance going backwards
  // must page someone, not just change a dashboard number.
  const previous = state.scans.find((x) => recInstance(x) === instanceId);
  scan.previousScanHash = previous?.contentHash || null;
  scan.contentHash = scanContentHash(scan);
  const diff = scanRegressions(previous, scan);
  scan.regressions = diff.comparable ? diff.regressions : [];
  scan.improvements = diff.comparable ? diff.improvements : [];
  if (diff.comparable && (diff.regressions.length || diff.improvements.length)) {
    const record = { id: crypto.randomUUID(), instanceId, at: finishedAt, actor,
      scanId: scan.id, previousScanId: previous.id,
      regressions: diff.regressions, improvements: diff.improvements,
      frameworkDeltas: diff.frameworkDeltas };
    state.regressions.unshift(record);
    state.regressions = capPerInstance(state.regressions, 100, true);
    audit(actor, 'compliance.regression',
      `${diff.regressions.length} regression(s), ${diff.improvements.length} improvement(s) vs scan ${previous.id}: ` +
      [...diff.regressions, ...diff.improvements].map((r) => `${r.checkId} ${r.from}->${r.to}`).join(', '),
      instanceId);
    if (diff.alertWorthy.length && ctx.onRegression) {
      try { ctx.onRegression(diff.alertWorthy, scan); } catch { /* alert path must not fail the scan */ }
    }
  }
  state.scans.unshift(scan);
  state.scans = capPerInstance(state.scans, 20, true);
  audit(actor, 'compliance.scan', `Scanned ${frameworks.join(', ')} on ${scan.host.hostname}: ${checks.filter((c) => c.status === 'PASS').length} PASS, ${checks.filter((c) => c.status === 'FAIL').length} FAIL, ${checks.filter((c) => c.status === 'NOT_ASSESSED').length} NOT ASSESSED. Content hash ${scan.contentHash}.`, instanceId);
  return scan;
}

// --- one-click remediation (real changes only, then re-verify) -------------
function redactedSnapshot(ctx: ComplianceContext): any {
  const snap = JSON.parse(JSON.stringify(ctx.getSnapshot()));
  for (const a of snap.agents || []) { delete a.key; delete a.keyHash; }
  for (const k of snap.apiKeys || []) { delete k.token; delete k.tokenHash; }
  if (snap.systemConfig) snap.systemConfig.webhookUrl = snap.systemConfig.webhookUrl ? '[redacted]' : '';
  const scrub = (o: any) => {
    if (!o || typeof o !== 'object') return;
    for (const key of Object.keys(o)) {
      if (/password|secret|token|webhook|certificate|bindPassword|apiKey/i.test(key) && typeof o[key] === 'string' && o[key]) o[key] = '[redacted]';
      else scrub(o[key]);
    }
  };
  scrub(snap.integrationsConfig);
  return snap;
}

export function generateDocPack(ctx: ComplianceContext, frameworks: FrameworkId[], actor: string, instanceId = 'default') {
  const found = state.scans.find((s) => recInstance(s) === instanceId && frameworks.every((fw) => s.frameworks.includes(fw)))
    || state.scans.find((s) => recInstance(s) === instanceId);
  if (!found) throw Object.assign(new Error('Run a compliance scan first; documentation is generated from real scan state, never invented.'), { status: 409 });
  // Documentation covers exactly the requested frameworks, even when the
  // underlying scan assessed a superset.
  const scan = {
    ...found, frameworks,
    // Recomputed at generation time: attestations that expired since the
    // scan no longer count toward coverage in the generated pack.
    summary: summarize(frameworks, found.checks, instanceId),
    attestations: currentAttestations(state.attestations
      .filter((a) => frameworks.includes(a.framework) && recInstance(a) === instanceId)),
  };
  const stale = stalePassChecks(found, new Date(),
    frameworks.length === 1 ? frameworks[0] : undefined)
    .filter((c: any) => frameworks.some((fw) => c.mappings?.[fw]));
  const snap = ctx.getSnapshot();
  const org = { serverName: snap.systemConfig?.serverName || '', adminEmail: snap.systemConfig?.adminEmail || '' };
  const docs = allDocs(scan, org, state.audit.filter((a) => recInstance(a) === instanceId), state.remediations.filter((r) => recInstance(r) === instanceId));
  const packId = new Date().toISOString().replace(/[:.]/g, '-');
  const dir = path.join(process.cwd(), 'data', 'compliance-docs', packId);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (const d of docs) {
    fs.writeFileSync(path.join(dir, d.filename), d.markdown, { mode: 0o600 });
    fs.writeFileSync(path.join(dir, d.filename.replace(/\.md$/, '.html')), markdownToHtml(d.markdown, d.title), { mode: 0o600 });
  }
  fs.writeFileSync(path.join(dir, 'gap-register.csv'), gapsCsv(scan), { mode: 0o600 });
  const generatedAt = new Date().toISOString();
  instanceSettings(instanceId).lastDocPackAt = generatedAt;
  if (instanceId === 'default') state.settings.lastDocPackAt = generatedAt;
  const pack = {
    id: packId, instanceId, generatedAt, scanId: scan.id, frameworks,
    scanContentHash: found.contentHash || null,
    stalePassChecks: stale.map((c: any) => c.id),
    staleWarning: stale.length
      ? `${stale.length} PASS result(s) in the source scan rest on expired evidence (${stale.map((c: any) => c.id).join(', ')}); re-run the scan before showing this pack to an auditor.`
      : null,
    files: [...docs.flatMap((d) => [d.filename, d.filename.replace(/\.md$/, '.html')]), 'gap-register.csv'],
  };
  state.docPacks.unshift(pack);
  state.docPacks = capPerInstance(state.docPacks, 20, true);
  audit(actor, 'compliance.docs.generate', `Generated documentation pack ${packId} (${pack.files.length} files) from scan ${scan.id}.${pack.staleWarning ? ' ' + pack.staleWarning : ''}`, instanceId);
  return pack;
}

async function executeRemediation(ctx: ComplianceContext, checkId: string, actor: string, instanceId = 'default'): Promise<string> {
  const def = CHECK_BY_ID.get(checkId);
  if (!def) throw Object.assign(new Error(`Unknown check: ${checkId}`), { status: 404 });
  if (def.remediation.kind !== 'automated' || !def.remediation.action) {
    throw Object.assign(new Error(`"${def.title}" requires manual action: ${def.remediation.description} Guidance: ${def.guidance}`), { status: 422 });
  }
  const snap = ctx.getSnapshot();
  switch (def.remediation.action) {
    case 'set-system-identity': {
      if (snap.systemConfig?.serverName) return `Server name already set to "${snap.systemConfig.serverName}"; admin email still needs a human-supplied mailbox.`;
      ctx.updateSystemConfig({ serverName: os.hostname() });
      return `Set console server name to hostname "${os.hostname()}". Admin email still needs a human-supplied mailbox.`;
    }
    case 'set-password-policy': {
      const before = getPasswordMinLength();
      state.settings.passwordMinLength = 14;
      return `Enforced minimum password length raised ${before} -> 14 for new registrations/password changes. Existing passwords unchanged.`;
    }
    case 'set-log-retention': {
      const before = snap.systemConfig?.logRetentionDays;
      ctx.updateSystemConfig({ logRetentionDays: 365 });
      return `Log retention configuration set ${before ?? '(unset)'} -> 365 days. Host storage/rotation must actually retain them.`;
    }
    case 'revoke-stale-api-keys': {
      const stale = (snap.apiKeys || [])
        .filter((k: any) => recInstance(k) === instanceId
          && !/revoked|disabled/i.test(String(k.status || 'Active')))
        .filter((k: any) => {
        const created = k.createdAt || k.created_at || k.dateCreated || k.created;
        if (!created) return false;
        const age = daysSince(new Date(created));
        return ((!k.lastUsed || k.lastUsed === 'Never') && age > 90) || age > 365;
      });
      const n = ctx.revokeApiKeys(stale.map((k: any) => k.id));
      return `Revoked ${n} stale API key(s)${stale.length ? ': ' + stale.map((k: any) => k.name || k.id).join(', ') : ''}.`;
    }
    case 'fix-file-permissions': {
      const done: string[] = [];
      const envPath = path.join(process.cwd(), '.env');
      if (statOf(envPath)) { fs.chmodSync(envPath, 0o600); done.push('.env -> 0600'); }
      const dataPath = path.join(process.cwd(), 'data');
      if (statOf(dataPath)) { fs.chmodSync(dataPath, 0o700); done.push('data/ -> 0700'); }
      return done.length ? `Permissions fixed: ${done.join(', ')}.` : 'No .env or data/ path present to fix.';
    }
    case 'enable-alerting': {
      const cfg = snap.systemConfig || {};
      const patch: Record<string, any> = {};
      if (cfg.webhookUrl && !cfg.webhookEnabled) patch.webhookEnabled = true;
      if (cfg.adminEmail && !cfg.emailNotifications) patch.emailNotifications = true;
      if (!Object.keys(patch).length) {
        throw Object.assign(new Error('No alerting destination is configured (webhook URL / admin email), so there is nothing safe to enable. Configure a destination first; the console will not invent one.'), { status: 422 });
      }
      ctx.updateSystemConfig(patch);
      return `Enabled alerting: ${Object.keys(patch).join(', ')} (destination was already configured). Send a test alert to confirm delivery.`;
    }
    case 'create-backup-snapshot': {
      const dir = path.join(process.cwd(), 'data', 'compliance-backups');
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const file = path.join(dir, `eyeofhorus-state-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
      fs.writeFileSync(file, JSON.stringify({ exportedAt: new Date().toISOString(), note: 'Secret-redacted console state snapshot. Copy off-host and restore-test.', state: redactedSnapshot(ctx) }, null, 2), { mode: 0o600 });
      instanceSettings(instanceId).lastBackupAt = new Date().toISOString();
      if (instanceId === 'default') state.settings.lastBackupAt = instanceSettings(instanceId).lastBackupAt;
      return `Wrote secret-redacted backup snapshot ${path.basename(file)} to data/compliance-backups (0600). Off-host copy + restore test remain manual.`;
    }
    case 'generate-policy-pack': {
      const frameworks = (state.scans.find((s) => recInstance(s) === instanceId)?.frameworks
        || ['soc2']) as FrameworkId[];
      const pack = generateDocPack(ctx, frameworks, actor, instanceId);
      return `Generated documentation pack ${pack.id} (${pack.files.length} files: policies, evidence pack, gap & readiness reports, CSV). Drafts pending human approval.`;
    }
    default:
      throw Object.assign(new Error(`No automated remediation implemented for action ${def.remediation.action}.`), { status: 422 });
  }
}

// --- routes -----------------------------------------------------------------
export function registerComplianceRoutes(app: any, ctx: ComplianceContext) {
  const actorOf = (req: any) => req.auth?.email || req.auth?.uid || 'operator';
  const parseFrameworks = (input: any): FrameworkId[] => {
    const list = Array.isArray(input) ? input : typeof input === 'string' ? input.split(',') : [];
    const valid = list.filter((f: string) => (FRAMEWORK_IDS as string[]).includes(f)) as FrameworkId[];
    return valid.length ? [...new Set(valid)] : (['soc2', 'iso27001'] as FrameworkId[]);
  };

  app.get('/api/compliance/frameworks', (_req: any, res: any) => {
    res.json({ frameworks: FRAMEWORKS, checks: CHECKS.map(({ id, title, category, severity, mappings, remediation }) => ({ id, title, category, severity, mappings, remediation })), manualControls: MANUAL_CONTROLS });
  });

  app.get('/api/compliance/status', (req: any, res: any) => {
    const scans = scopedAdd(req, state.scans);
    const latest = scans[0] || null;
    const now = new Date();
    const myAttestations = scopedAdd(req, state.attestations);
    const inst = req.instanceId && req.instanceId !== 'all' ? req.instanceId
      : (req.allowedInstances?.[0] || req.auth?.instanceIds?.[0] || 'default');
    res.json({
      assessed: !!latest,
      latestScan: latest ? { id: latest.id, instanceId: recInstance(latest),
        finishedAt: latest.finishedAt, frameworks: latest.frameworks,
        summary: latest.summary, host: latest.host,
        contentHash: latest.contentHash || null,
        stalePass: stalePassChecks(latest, now).map((c: any) => c.id) } : null,
      // Per-framework state comes from the latest scan that actually
      // assessed that framework -- a SOC 2-only scan must not erase an
      // earlier ISO assessment, and expired PASS evidence is STALE,
      // never presented as current assurance.
      frameworks: FRAMEWORKS.map((f) => {
        const scan = scans.find((s) => s.frameworks?.includes(f.id)) || null;
        const stale = scan ? stalePassChecks(scan, now, f.id) : [];
        const summary = scan?.summary?.[f.id]
          ? { ...scan.summary[f.id], stalePass: stale.length,
              readinessReliable: stale.length === 0 } : null;
        return { ...f,
          status: !scan ? 'NOT ASSESSED' : stale.length ? 'STALE' : 'ASSESSED',
          summary, scanId: scan?.id || null,
          scanFinishedAt: scan?.finishedAt || null,
          instanceId: scan ? recInstance(scan) : null };
      }),
      settings: { passwordMinLength: state.settings.passwordMinLength,
        ...instanceSettings(inst) },
      freshness: evidenceFreshness({ latestScan: latest,
        attestations: myAttestations,
        docPacks: scopedAdd(req, state.docPacks) }),
      regressions: scopedAdd(req, state.regressions).slice(0, 20),
      aiConfigured: !!process.env.GEMINI_API_KEY,
      audit: scopedAdd(req, state.audit).slice(-50).reverse(),
      remediations: scopedAdd(req, state.remediations).slice(-50).reverse(),
      docPacks: scopedAdd(req, state.docPacks),
      // Only current, unexpired attestations are presented as coverage;
      // superseded/revoked/expired records are history below.
      attestations: currentAttestations(myAttestations, now),
      expiredAttestations: myAttestations.filter((a) => attestationState(a, now) === 'expired'),
      attestationHistory: [...myAttestations].reverse().slice(0, 100)
        .map((a) => ({ ...a, state: attestationState(a, now) })),
    });
  });

  app.post('/api/compliance/scan', async (req: any, res: any) => {
    try {
      const scan = await runComplianceScan(ctx, parseFrameworks(req.body?.frameworks), actorOf(req), createInstanceAdd(req, req.body?.instanceId));
      res.status(201).json(scan);
    } catch (e: any) {
      res.status(500).json({ error: `Compliance scan failed: ${e?.message || e}` });
    }
  });

  app.get('/api/compliance/scans', (req: any, res: any) => {
    res.json(scopedAdd(req, state.scans).map((s) => ({ id: s.id, instanceId: recInstance(s),
      startedAt: s.startedAt, finishedAt: s.finishedAt, frameworks: s.frameworks,
      summary: s.summary, host: s.host, contentHash: s.contentHash || null,
      previousScanHash: s.previousScanHash || null,
      stalePass: stalePassChecks(s).map((c: any) => c.id) })));
  });

  // Evidence history: retained scan trend (readiness per framework over
  // time), optional per-check timeline, attestation + regression history.
  // Everything here traces to a stored record; nothing is interpolated.
  app.get('/api/compliance/history', (req: any, res: any) => {
    const scans = scopedAdd(req, state.scans);
    const checkId = String(req.query?.checkId || '');
    if (checkId && !CHECK_BY_ID.has(checkId))
      return res.status(400).json({ error: `Unknown check: ${checkId}` });
    const now = new Date();
    res.json({
      instanceId: req.instanceId || 'default',
      retainedScans: scans.length,
      retentionNote: 'The 20 most recent scans per instance are retained; older evidence ages out and is not reconstructed.',
      trend: [...scans].reverse().map((s) => ({ scanId: s.id, instanceId: recInstance(s),
        finishedAt: s.finishedAt, frameworks: s.frameworks, summary: s.summary,
        contentHash: s.contentHash || null })),
      checkTimeline: checkId ? [...scans].reverse().map((s) => {
        const c = (s.checks || []).find((x: any) => x.id === checkId);
        return { scanId: s.id, finishedAt: s.finishedAt,
          status: c?.status || 'NOT_ASSESSED', evidence: c?.evidence || null,
          evidenceExpiresAt: c?.evidenceExpiresAt || null,
          stale: !!c && c.status === 'PASS' && c.evidenceExpiresAt
            && now.getTime() > Date.parse(c.evidenceExpiresAt) };
      }) : null,
      attestationHistory: [...scopedAdd(req, state.attestations)].reverse().slice(0, 100)
        .map((a) => ({ ...a, state: attestationState(a, now) })),
      regressions: scopedAdd(req, state.regressions).slice(0, 50),
      remediations: scopedAdd(req, state.remediations).slice(-50).reverse(),
    });
  });

  app.get('/api/compliance/scans/:id/verify', (req: any, res: any) => {
    const scan = state.scans.find((s) => s.id === req.params.id && inScopeAdd(req, s));
    if (!scan) return res.status(404).json({ error: 'Scan not found (only the 20 most recent scans per instance are retained).' });
    res.json({ scanId: scan.id, instanceId: recInstance(scan),
      finishedAt: scan.finishedAt, ...verifyScan(scan, state.scans) });
  });

  app.get('/api/compliance/scans/:id', (req: any, res: any) => {
    const scan = state.scans.find((s) => s.id === req.params.id && inScopeAdd(req, s));
    if (!scan) return res.status(404).json({ error: 'Scan not found (only the 20 most recent scans are retained).' });
    res.json(scan);
  });

  app.post('/api/compliance/remediate', async (req: any, res: any) => {
    const checkId = String(req.body?.checkId || '');
    if (req.body?.confirm !== true) {
      return res.status(400).json({ error: 'Remediation changes system/console configuration and requires explicit approval: send { checkId, confirm: true }.' });
    }
    try {
      const instanceId = createInstanceAdd(req, req.body?.instanceId);
      const detail = await executeRemediation(ctx, checkId, actorOf(req), instanceId);
      // Re-run collectors (tenant-scoped) and verify honestly: executing
      // a change is not the same as the check now passing.
      const { results } = await runChecks(ctx, instanceId);
      const verification = results.get(checkId) || na('Verification collector did not run.');
      const record = {
        id: crypto.randomUUID(), instanceId,
        at: new Date().toISOString(), actor: actorOf(req),
        checkId, detail, verifiedPass: verification.status === 'PASS',
        verification: { status: verification.status, evidence: verification.evidence },
      };
      state.remediations.push(record);
      state.remediations = capPerInstance(state.remediations, 500, false);
      audit(actorOf(req), 'compliance.remediate', `${checkId}: ${detail} Verification: ${verification.status} — ${verification.evidence}`, instanceId);
      res.json({ success: true, verifiedPass: record.verifiedPass, remediation: record });
    } catch (e: any) {
      res.status(e?.status || 500).json({ error: e?.message || 'Remediation failed.' });
    }
  });

  app.post('/api/compliance/guidance', async (req: any, res: any) => {
    const def = CHECK_BY_ID.get(String(req.body?.checkId || ''));
    if (!def) return res.status(404).json({ error: 'Unknown check.' });
    const scan = scopedAdd(req, state.scans)[0];
    const found = scan?.checks?.find((c: any) => c.id === def.id);
    const ai = ctx.getAiClient();
    if (!ai) {
      return res.json({
        source: 'deterministic', configured: false,
        guidance: `${def.guidance}\n\n(Remediation: ${def.remediation.kind === 'automated' ? 'one-click available with your approval — ' : 'manual — '}${def.remediation.description})`,
        note: 'GEMINI_API_KEY is not set, so this is built-in deterministic guidance, not AI-generated.',
      });
    }
    try {
      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: `You are a compliance remediation assistant. Give concise, concrete steps to close this gap. Do not claim any action was taken or that certification is achieved.\nCheck: ${def.title}\nEvidence: ${found?.evidence || 'not scanned yet'}\nStatus: ${found?.status || 'NOT ASSESSED'}\nMapped controls: ${JSON.stringify(def.mappings)}\nBuilt-in guidance: ${def.guidance}`,
      });
      if (!response.text) return res.status(502).json({ error: 'Gemini returned an empty response.', configured: true, source: 'gemini' });
      res.json({ source: 'gemini', configured: true, guidance: response.text });
    } catch {
      res.status(502).json({ error: 'Gemini API call failed; no AI guidance was generated. Built-in guidance: ' + def.guidance, configured: true, source: 'gemini' });
    }
  });

  app.post('/api/compliance/attest', (req: any, res: any) => {
    const framework = String(req.body?.framework || '') as FrameworkId;
    const controlId = String(req.body?.controlId || '');
    const note = String(req.body?.note || '').trim();
    if (!(FRAMEWORK_IDS as string[]).includes(framework)) return res.status(400).json({ error: 'Unknown framework.' });
    if (!MANUAL_CONTROLS[framework].some((m) => m.id === controlId)) return res.status(400).json({ error: 'Control is not a manual-only control for that framework.' });
    if (note.length < 10) return res.status(400).json({ error: 'Attestation requires a note (≥10 chars) describing the evidence (e.g. where the training records live).' });
    if (req.body?.confirm !== true) return res.status(400).json({ error: 'Send { confirm: true } to record a self-attestation. It is labelled self-reported/unverified in all reports.' });
    const instanceId = createInstanceAdd(req, req.body?.instanceId);
    const at = new Date();
    const att = { id: crypto.randomUUID(), framework, controlId, note,
      evidenceRef: String(req.body?.evidenceRef || '').trim().slice(0, 500) || null,
      instanceId, actor: actorOf(req), at: at.toISOString(), status: 'current',
      expiresAt: new Date(at.getTime() + ATTESTATION_TTL_DAYS() * 86400000).toISOString() };
    // Re-attesting supersedes the prior record; it never deletes it.
    // Auditors can see who attested what, when, and what replaced it.
    for (const a of state.attestations) {
      if (a.framework === framework && a.controlId === controlId
        && recInstance(a) === instanceId && attestationState(a) !== 'superseded'
        && attestationState(a) !== 'revoked') {
        a.status = 'superseded'; a.supersededAt = att.at; a.supersededBy = att.id;
      }
    }
    state.attestations.push(att);
    state.attestations = capPerInstance(state.attestations, 500, false);
    audit(actorOf(req), 'compliance.attest', `${framework} ${controlId} self-attested (unverified, expires ${att.expiresAt}): ${note}`, instanceId);
    res.status(201).json({ success: true, attestation: att, note: 'Self-attested and unverified; auditors will still request the underlying evidence. It expires and must be re-attested with current evidence.' });
  });

  app.post('/api/compliance/attest/revoke', (req: any, res: any) => {
    const framework = String(req.body?.framework || '') as FrameworkId;
    const controlId = String(req.body?.controlId || '');
    if (req.body?.confirm !== true)
      return res.status(400).json({ error: 'Send { framework, controlId, confirm: true } to revoke the current attestation.' });
    const instanceId = createInstanceAdd(req, req.body?.instanceId);
    const current = state.attestations.find((a) => a.framework === framework
      && a.controlId === controlId && recInstance(a) === instanceId
      && attestationState(a) === 'current');
    if (!current) return res.status(404).json({ error: 'No current attestation for that control in this instance.' });
    current.status = 'revoked';
    current.revokedAt = new Date().toISOString();
    current.revokedBy = actorOf(req);
    current.revokeReason = String(req.body?.reason || '').trim().slice(0, 500) || null;
    audit(actorOf(req), 'compliance.attest.revoke',
      `${framework} ${controlId} attestation revoked${current.revokeReason ? ': ' + current.revokeReason : ''}. Control returns to NOT ASSESSED.`,
      instanceId);
    res.json({ success: true, attestation: current,
      note: 'Revoked attestations remain in history and no longer count toward coverage.' });
  });

  app.post('/api/compliance/docs/generate', (req: any, res: any) => {
    try {
      const pack = generateDocPack(ctx, parseFrameworks(req.body?.frameworks), actorOf(req), createInstanceAdd(req, req.body?.instanceId));
      res.status(201).json({ success: true, pack });
    } catch (e: any) {
      res.status(e?.status || 500).json({ error: e?.message || 'Documentation generation failed.' });
    }
  });

  // Download one generated document (Markdown / HTML / CSV).
  app.get('/api/compliance/docs/:packId/:file', (req: any, res: any) => {
    const packId = path.basename(String(req.params.packId));
    const file = path.basename(String(req.params.file));
    if (!state.docPacks.some((p) => p.id === packId && p.files.includes(file) && inScopeAdd(req, p))) {
      return res.status(404).json({ error: 'Document not found. Generate a documentation pack first.' });
    }
    const full = path.join(process.cwd(), 'data', 'compliance-docs', packId, file);
    const st = statOf(full);
    if (!st) return res.status(404).json({ error: 'Document file missing on disk; regenerate the pack.' });
    if (st.size > 64 * 1024 * 1024)
      return res.status(413).json({ error: 'Document file exceeds the 64 MiB download cap; regenerate the pack.' });
    res.setHeader('Content-Disposition', `attachment; filename="${file}"`);
    res.type(file.endsWith('.html') ? 'text/html' : file.endsWith('.csv') ? 'text/csv' : 'text/markdown');
    // Streamed (phase 41): never buffer the whole document in memory.
    fs.createReadStream(full).pipe(res);
  });

  // Cross-framework mapping analytics + fix-leverage ranking.
  app.get('/api/compliance/cross-mapping', (req: any, res: any) => {
    res.json(crossMapping(scopedAdd(req, state.scans)[0] || null));
  });

  // Evidence freshness: stale PASS evidence is flagged, never silently
  // relied on; historical scans are not mutated.
  app.get('/api/compliance/freshness', (req: any, res: any) => {
    res.json(evidenceFreshness({ latestScan: scopedAdd(req, state.scans)[0] || null,
      attestations: scopedAdd(req, state.attestations),
      docPacks: scopedAdd(req, state.docPacks) }));
  });

  // Scan-to-scan regressions (latest vs previous, plus recorded history).
  app.get('/api/compliance/regressions', (req: any, res: any) => {
    const scans = scopedAdd(req, state.scans);
    res.json({ ...scanRegressions(scans[1] || null, scans[0] || null),
      history: scopedAdd(req, state.regressions).slice(0, 50) });
  });

  // Real CSV export from the latest scan (replaces the old hardcoded
  // NOT ASSESSED export). 409 until a scan exists — never fabricated rows.
  app.get('/api/compliance/export.csv', (req: any, res: any) => {
    const scanId = String(req.query?.scanId || '');
    const scan = scanId
      ? state.scans.find((s) => s.id === scanId && inScopeAdd(req, s))
      : scopedAdd(req, state.scans)[0];
    if (!scan) return res.status(scanId ? 404 : 409).json({ error: scanId
      ? 'Scan not found in this instance (only the 20 most recent scans per instance are retained).'
      : 'No compliance scan has run yet; there is no evidence to export.' });
    res.setHeader('Content-Disposition', 'attachment; filename="compliance-gap-register.csv"');
    res.type('text/csv').send(gapsCsv(scan));
  });

  // Framework depth: family/domain rollup + POA&M for one framework
  // (CMMC domains / PCI DSS requirements get their native grouping).
  // Derived only from the latest real scan + catalog mappings; a mapped-
  // control score is explicitly NOT an official SPRS score or QSA result.
  app.get('/api/compliance/frameworks/:id/depth', (req: any, res: any) => {
    const fw = String(req.params.id) as FrameworkId;
    const framework = FRAMEWORKS.find((f) => f.id === fw);
    if (!framework) return res.status(404).json({ error: 'Unknown framework.' });
    // Depth is derived from the latest scan that actually assessed this
    // framework. A framework never selected for scanning is NOT
    // ASSESSED here too -- mapping arithmetic over another framework's
    // scan would invent an assessment that never happened.
    const scan = scopedAdd(req, state.scans)
      .find((s) => s.frameworks?.includes(fw)) || null;
    const staleIds = new Set(stalePassChecks(scan, new Date(), fw).map((c: any) => c.id));
    const familyOf = (control: string): string => {
      if (fw === 'cmmc') return control.split('.')[0]; // AC, AT, AU, CA, ...
      if (fw === 'pci-dss') {
        const m = /Req\s+(\d+)/.exec(control); return m ? `Requirement ${m[1]}` : control;
      }
      return control.split(/[-. ]/)[0];
    };
    const CMMC_DOMAINS: Record<string, string> = {
      AC: 'Access Control', AT: 'Awareness & Training', AU: 'Audit & Accountability',
      CA: 'Assessment, Authorization & Monitoring', CM: 'Configuration Management',
      IA: 'Identification & Authentication', IR: 'Incident Response',
      MA: 'Maintenance', MP: 'Media Protection', PE: 'Physical Protection',
      PS: 'Personnel Security', RA: 'Risk Assessment', SC: 'System & Communications Protection',
      SI: 'System & Information Integrity',
    };
    const PCI_REQS: Record<string, string> = {
      'Requirement 1': 'Network security controls', 'Requirement 2': 'Secure configurations',
      'Requirement 3': 'Protect stored account data', 'Requirement 4': 'Encrypt transmission',
      'Requirement 5': 'Anti-malware', 'Requirement 6': 'Secure systems & software',
      'Requirement 7': 'Restrict access by need to know', 'Requirement 8': 'Identify users & authenticate',
      'Requirement 9': 'Restrict physical access', 'Requirement 10': 'Log & monitor access',
      'Requirement 11': 'Test security regularly', 'Requirement 12': 'Security policies & programs',
    };
    const families = new Map<string, any>();
    const poam: any[] = [];
    let mappedControls = 0, passingControls = 0;
    const seenControls = new Map<string, string>(); // control -> worst status
    const rank: Record<string, number> = { PASS: 0, STALE: 1, NOT_ASSESSED: 1, FAIL: 2 };
    for (const check of scan?.checks || []) {
      const effective = staleIds.has(check.id) ? 'STALE' : check.status;
      for (const control of check.mappings?.[fw] || []) {
        const prev = seenControls.get(control);
        if (!prev || rank[effective] > rank[prev]) seenControls.set(control, effective);
      }
    }
    for (const [control, status] of seenControls) {
      mappedControls += 1;
      if (status === 'PASS') passingControls += 1;
      const fam = familyOf(control);
      const row = families.get(fam) || { family: fam,
        title: (fw === 'cmmc' ? CMMC_DOMAINS[fam] : PCI_REQS[fam]) || fam,
        controls: 0, pass: 0, fail: 0, notAssessed: 0, stale: 0, controlIds: [] as string[] };
      row.controls += 1; row.controlIds.push(control);
      if (status === 'PASS') row.pass += 1;
      else if (status === 'FAIL') row.fail += 1;
      else if (status === 'STALE') { row.stale += 1; row.notAssessed += 1; }
      else row.notAssessed += 1;
      families.set(fam, row);
    }
    const sevDays: Record<string, number> = { critical: 30, high: 60, medium: 90, low: 180 };
    for (const check of scan?.checks || []) {
      if (!(check.mappings?.[fw]?.length)) continue;
      const stale = staleIds.has(check.id);
      if (check.status === 'PASS' && !stale) continue;
      poam.push({
        id: `POAM-${fw}-${check.id}`, framework: fw, controls: check.mappings[fw],
        checkId: check.id, weakness: check.title, severity: check.severity,
        status: stale ? 'PASS (stale evidence)' : check.status, evidence: check.evidence,
        remediation: check.remediation?.description || '',
        remediationKind: check.remediation?.kind || 'manual',
        milestone: stale
          ? `Evidence expired ${check.evidenceExpiresAt}; re-run the scan to re-collect before relying on this PASS`
          : check.status === 'NOT_ASSESSED'
            ? 'Collect evidence (enroll host / configure collector), then re-scan'
            : 'Remediate, then re-scan to verify PASS',
        targetDate: new Date(Date.now() + (sevDays[check.severity] || 90) * 86400000)
          .toISOString().slice(0, 10),
        owner: 'unassigned - assign an accountable owner',
      });
    }
    for (const m of MANUAL_CONTROLS[fw]) {
      const att = currentAttestations(scopedAdd(req, state.attestations))
        .find((a: any) => a.framework === fw && a.controlId === m.id);
      if (!att) poam.push({
        id: `POAM-${fw}-manual-${m.id}`, framework: fw, controls: [m.id],
        checkId: null, weakness: m.title, severity: 'medium', status: 'NOT_ASSESSED',
        evidence: 'Manual-only control; no automated evidence and no attestation recorded.',
        remediation: m.guidance, remediationKind: 'manual',
        milestone: 'Produce evidence and record a self-attestation, or have an assessor assess it',
        targetDate: new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10),
        owner: 'unassigned - assign an accountable owner',
      });
    }
    res.json({
      framework, assessed: !!scan && scan.frameworks.includes(fw),
      scanId: scan?.id || null, scanFinishedAt: scan?.finishedAt || null,
      summary: scan?.summary?.[fw] || null,
      families: [...families.values()].sort((a, b) => a.family.localeCompare(b.family, undefined, { numeric: true })),
      stalePassChecks: [...staleIds],
      mappedControlScore: mappedControls
        ? { passing: passingControls, mapped: mappedControls,
            staleControls: [...seenControls.values()].filter((s) => s === 'STALE').length,
            percent: Math.round((passingControls / mappedControls) * 1000) / 10,
            note: fw === 'cmmc'
              ? 'Mapped-control pass rate only. This is NOT an official SPRS score (which weights all 110 NIST SP 800-171 requirements) and not a CMMC certification.'
              : 'Mapped-control pass rate only; not a QSA/ASV validation result.' }
        : null,
      poam,
      assessorNote: framework.assessorNote,
      note: scan ? 'Family rollup uses the worst check status per mapped control from the latest scan assessing this framework; stale PASS evidence counts as not assessed, not passing.'
        : `No scan assessing ${framework.name} yet: run POST /api/compliance/scan with this framework selected. POA&M lists manual controls only until then.`, 
    });
  });

  // Auditor evidence bundle (ZIP): scan JSON, gap CSV, framework depth,
  // attestations, freshness, and a SHA-256 manifest. 409 until a scan
  // exists - an empty/fabricated bundle would be worse than none.
  app.get('/api/compliance/evidence.zip', (req: any, res: any) => {
    const scanId = String(req.query?.scanId || '');
    const scan = scanId
      ? state.scans.find((s) => s.id === scanId && inScopeAdd(req, s))
      : scopedAdd(req, state.scans)[0];
    if (!scan) return res.status(scanId ? 404 : 409).json({ error: scanId
      ? 'Scan not found in this instance (only the 20 most recent scans per instance are retained).'
      : 'No compliance scan has run yet; there is no evidence to bundle.' });
    const attestations = scopedAdd(req, state.attestations);
    const now = new Date();
    const stale = stalePassChecks(scan, now);
    const files: Array<{ name: string; data: string }> = [
      { name: 'README.txt', data:
        `Eyeofhorus compliance evidence bundle\nGenerated: ${new Date().toISOString()}\n` +
        `Scan: ${scan.id} finished ${scan.finishedAt} on ${scan.host?.hostname || 'unknown host'}\n` +
        `Instance: ${recInstance(scan)}  Content hash: ${scan.contentHash || '(legacy scan, unhashed)'}\n` +
        `Frameworks: ${scan.frameworks.join(', ')}\n` +
        (stale.length ? `WARNING: ${stale.length} PASS result(s) rest on EXPIRED evidence (${stale.map((c: any) => c.id).join(', ')}); re-run the scan before relying on them.\n` : '') +
        '\nContents: scan.json (full check results + evidence), gap-register.csv,\n' +
        'attestations.json (current + history, self-reported/unverified), freshness.json,\n' +
        'history.json (retained scan trend + hashes), remediations.json, audit.json,\n' +
        'regressions.json, cross-mapping.json, manifest.json (SHA-256 of every other file).\n\n' +
        'This bundle is readiness evidence, not a certification: SOC 2 / ISO 27001 /\n' +
        'PCI DSS / CMMC still require their respective auditors/assessors. FedRAMP\n' +
        'authorization requires a 3PAO + FedRAMP Board/agency ATO; FERPA/COPPA/CIPA\n' +
        'duties rest with the deploying school/operator. Nothing here is compliant,\n' +
        'certified, or authorized.\n' },
      { name: 'scan.json', data: JSON.stringify(scan, null, 2) },
      { name: 'gap-register.csv', data: gapsCsv(scan) },
      { name: 'attestations.json', data: JSON.stringify({
        note: 'Self-attested by operators; unverified until an assessor reviews the underlying evidence. Only state=current counts toward coverage; superseded/revoked/expired are history.',
        current: currentAttestations(attestations, now),
        history: attestations.map((a) => ({ ...a, state: attestationState(a, now) })) }, null, 2) },
      { name: 'history.json', data: JSON.stringify({
        note: 'Retained scans for this instance (20 most recent), oldest first, with content hashes for tamper verification.',
        scans: scopedAdd(req, state.scans)
          .filter((s) => recInstance(s) === recInstance(scan)).reverse()
          .map((s) => ({ scanId: s.id, finishedAt: s.finishedAt, frameworks: s.frameworks,
            summary: s.summary, contentHash: s.contentHash || null,
            previousScanHash: s.previousScanHash || null })) }, null, 2) },
      { name: 'remediations.json', data: JSON.stringify(
        scopedAdd(req, state.remediations).filter((r) => recInstance(r) === recInstance(scan)), null, 2) },
      { name: 'audit.json', data: JSON.stringify(
        scopedAdd(req, state.audit).filter((a) => recInstance(a) === recInstance(scan)), null, 2) },
      { name: 'regressions.json', data: JSON.stringify(
        scopedAdd(req, state.regressions).filter((r) => recInstance(r) === recInstance(scan)), null, 2) },
      { name: 'freshness.json', data: JSON.stringify(evidenceFreshness({
        latestScan: scan, attestations, docPacks: scopedAdd(req, state.docPacks) }), null, 2) },
      { name: 'cross-mapping.json', data: JSON.stringify(crossMapping(scan), null, 2) },
    ];
    const manifest = {
      generatedAt: new Date().toISOString(), scanId: scan.id,
      instanceId: recInstance(scan), scanContentHash: scan.contentHash || null,
      previousScanHash: scan.previousScanHash || null,
      stalePassChecks: stale.map((c: any) => c.id),
      files: files.map((f) => ({ name: f.name, bytes: Buffer.byteLength(f.data),
        sha256: crypto.createHash('sha256').update(f.data).digest('hex') })),
    };
    files.push({ name: 'manifest.json', data: JSON.stringify(manifest, null, 2) });
    let zip: Buffer;
    try { zip = buildZip(files); } catch (e: any) {
      // Phase 40 ZIP caps: an oversize bundle is an honest 413, not a 500.
      return res.status(413).json({ error: e?.message || 'Evidence bundle too large.' });
    }
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition',
      `attachment; filename="eyeofhorus-evidence-${scan.id}.zip"`);
    res.send(zip);
  });
}

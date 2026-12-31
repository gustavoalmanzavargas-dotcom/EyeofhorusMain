import React, { useCallback, useEffect, useState } from 'react';
import { PageHeader, Card, Modal } from '../UI';
import { t } from '../../services/i18n';
import { authFetch } from '../../services/api';
import { TermsBlock } from '../TermsBlock';

// Cyverax suites console: licensing/usage, MDM, email archiving, Tier 3
// backup, and penetration testing. Uses the existing PageHeader/Card
// components and styling; all data is live from the server APIs.

async function call(path: string, init: RequestInit = {}): Promise<any> {
  const res = await authFetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init.headers || {}) },
  });
  const text = await res.text();
  let data: any = null;
  try { data = JSON.parse(text); } catch { data = text; }
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}

const inputCls = 'w-full px-3 py-2 rounded-xl border border-slate-200 dark:border-gray-700 bg-white dark:bg-gray-900 text-sm';
const btnCls = 'px-3 py-2 rounded-xl bg-indigo-600 text-white text-sm font-semibold hover:bg-indigo-500 disabled:opacity-50';
const ghostCls = 'px-3 py-2 rounded-xl border border-slate-200 dark:border-gray-700 text-sm font-semibold';

export const SuitesView: React.FC = () => {
  const [tab, setTab] = useState<'license' | 'mdm' | 'archive' | 'backup' | 'pentest' | 'platform'>('license');
  const [license, setLicense] = useState<any>(null);
  const [cap, setCap] = useState<any>(null);
  const [mdm, setMdm] = useState<any>(null);
  const [devices, setDevices] = useState<any[]>([]);
  const [archive, setArchive] = useState<any>(null);
  const [backup, setBackup] = useState<any>(null);
  const [backups, setBackups] = useState<any[]>([]);
  const [pentest, setPentest] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [tenantName, setTenantName] = useState('');
  const [archiveQuery, setArchiveQuery] = useState('');
  const [archiveResults, setArchiveResults] = useState<any[]>([]);
  const [emlText, setEmlText] = useState('');
  const [scopeName, setScopeName] = useState('');
  const [backupCfg, setBackupCfg] = useState<any>(null);
  const [confirmAction, setConfirmAction] = useState<{ kind: 'restore' | 'delete'; backup: any } | null>(null);
  const [confirmText, setConfirmText] = useState('');
  const [scopeTargets, setScopeTargets] = useState('');
  const [billing, setBilling] = useState<any>(null);
  const [invoices, setInvoices] = useState<any[]>([]);
  const [federation, setFederation] = useState<any>(null);
  const [haStatus, setHaStatus] = useState<any>(null);
  const [auditFwd, setAuditFwd] = useState<any>(null);

  const refresh = useCallback(async () => {
    try {
      const [lic, mdmStatus, devs, arc, bkp, bkps] = await Promise.all([
        call('/api/suites/license'), call('/api/mdm/status'), call('/api/mdm/devices'),
        call('/api/archive/status'), call('/api/backup/status'), call('/api/backup/backups'),
      ]);
      setLicense(lic); setMdm(mdmStatus); setDevices(devs);
      // Signed-license device cap (Phase 14): count vs limit + honest
      // license/integrity state. Suite assignment above does not raise
      // the cap; only a signed master license does.
      try { setCap(await call('/api/master/license-status')); } catch { setCap(null); }
      setArchive(arc); setBackup(bkp); setBackups(bkps);
      setTenantName(lic.tenantName || '');
      // Platform depth (billing/federation/audit forwarding) is admin-
      // gated server-side; non-admins simply see it as unavailable.
      try {
        setBilling(await call('/api/billing/status'));
        setInvoices(await call('/api/billing/invoices'));
        setFederation(await call('/api/federation/dashboard?cached=1'));
        setHaStatus(await call('/api/platform/ha-status'));
        setAuditFwd(await call('/api/audit-log/forwarding'));
      } catch { setBilling(null); setInvoices([]); setFederation(null); setHaStatus(null); setAuditFwd(null); }
      // Pentest is Enterprise-only; a Business suite gets an honest 403.
      try {
        setPentest(await call('/api/pentest/status'));
        setFindings(await call('/api/pentest/findings'));
      } catch (e: any) {
        setPentest({ unavailable: e.message });
        setFindings([]);
      }
    } catch (e: any) {
      setError(e.message);
    }
  }, []);

  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => {
    if (backup?.config) setBackupCfg(JSON.parse(JSON.stringify(backup.config)));
  }, [backup]);

  const act = async (fn: () => Promise<any>, done: string) => {
    setError(''); setMessage('');
    try {
      const result = await fn();
      setMessage(typeof result === 'string' ? result : t(done));
      await refresh();
    } catch (e: any) {
      setError(e.message);
    }
  };

  const tabs: Array<[typeof tab, string]> = [
    ['license', 'Suite & Licensing'], ['mdm', 'MDM'], ['archive', 'Email Archive'],
    ['backup', 'Tier 3 Backup'], ['pentest', 'Penetration Testing'], ['platform', 'Billing & Platform'],
  ];

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="Cyverax Suites & Services" />
      <div className="flex flex-wrap gap-2">
        {tabs.map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)}
            className={tab === id ? btnCls : ghostCls}>{t(label)}</button>
        ))}
        <button onClick={refresh} className={ghostCls}>{t('Refresh')}</button>
      </div>
      {error && <Card className="border-red-300 text-red-700 dark:text-red-300 text-sm">{error}</Card>}
      {message && <Card className="border-emerald-300 text-emerald-700 dark:text-emerald-300 text-sm whitespace-pre-wrap">{message}</Card>}

      {tab === 'license' && license && (
        <Card className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4 text-sm">
            <div><div className="text-slate-400 text-[10px] font-mono font-bold uppercase">{t('Suite')}</div>
              <div className="font-bold">{license.suite?.name || t('No suite assigned')}</div></div>
            <div><div className="text-slate-400 text-[10px] font-mono font-bold uppercase">{t('Status')}</div>
              <div className="font-bold">{license.status}</div></div>
            <div><div className="text-slate-400 text-[10px] font-mono font-bold uppercase">{t('Billable endpoints')}</div>
              <div className="font-bold">{license.usage.endpoints.billable}
                {license.usage.endpoints.included !== null &&
                  ` / ${license.usage.endpoints.included} included`}
                {license.usage.endpoints.overage > 0 &&
                  ` (${license.usage.endpoints.overage} overage)`}</div></div>
            <div><div className="text-slate-400 text-[10px] font-mono font-bold uppercase">{t('Monthly total')}</div>
              <div className="font-bold">${license.usage.monthly.totalUsd.toLocaleString()} USD</div></div>
          </div>
          <div className="text-xs text-slate-500">
            Agents enrolled: {license.usage.endpoints.agentsEnrolled} · pre-registered (not billed):{' '}
            {license.usage.endpoints.agentsPreRegistered} · MDM devices: {license.usage.endpoints.mdmDevices}
            {license.termEnd && <> · term ends {new Date(license.termEnd).toLocaleDateString()}</>}
          </div>
          {license.suite && (
            <ul className="text-sm list-disc pl-5">
              {license.suite.featureLabels.map((f: string) => <li key={f}>{f}</li>)}
            </ul>
          )}
          <div className="flex flex-wrap gap-2 items-center">
            <input className={inputCls + ' max-w-xs'} placeholder={t('Tenant / customer name')}
              value={tenantName} onChange={(e) => setTenantName(e.target.value)} />
            <button className={btnCls} onClick={() => act(
              () => call('/api/suites/license', { method: 'PUT', body: JSON.stringify({ suiteId: 'business', tenantName }) }),
              'Business suite assigned (10 endpoints, $2,500/mo, $75/extra).')}>
              {t('Assign Business')}
            </button>
            <button className={btnCls} onClick={() => act(
              () => call('/api/suites/license', { method: 'PUT', body: JSON.stringify({ suiteId: 'enterprise', tenantName }) }),
              'Enterprise suite assigned (50 endpoints, $4,500/mo, $55/extra).')}>
              {t('Assign Enterprise')}
            </button>
            <a className={ghostCls} href="/api/suites/billing-export?format=csv">{t('Billing export (CSV)')}</a>
          </div>
          {cap && (
            <div className="text-xs text-slate-500">
              {t('Device limit (signed license)')}: <b>{cap.devices.enrolled} / {cap.devices.limit}</b>
              {' '}({cap.devices.enrolledAgents} agents + {cap.devices.mdmDevices} MDM
              {cap.devices.preRegistered > 0 && <>, {cap.devices.preRegistered} pre-registered</>})
              {' · '}{t('License')}: <b>{cap.licenseStatus}</b>
              {!cap.licensed && cap.licenseStatus !== 'trial_expired' && <> — {t('no paid per-endpoint license: new enrollment is refused (no free tier); existing devices keep working')}</>}
              {cap.devices.atLimit && <> · <b>{t('at limit: new enrollment will be refused')}</b></>}
              {cap.trial?.isTrial && cap.trial.status === 'active' && (
                <> · <b>{t('Free trial')}: {cap.trial.daysRemaining} {t('day(s) remaining')}, {t('ends')} {String(cap.trial.expiresAt || '').slice(0, 10)}</b>
                {' '}({cap.trial.deviceLimit} {t('trial endpoint(s)')}; {t('then paid per-endpoint or the service stops')})</>)}
              {cap.trial?.isTrial && cap.trial.status === 'expired' && (
                <> · <b>{t('Free trial ended')} {String(cap.trial.expiresAt || '').slice(0, 10)}: {t('service stopped, data preserved -- convert to a paid per-endpoint license to resume')}</b></>)}
              {cap.trial?.isTrial && cap.trial.status === 'converted' && (
                <> · <b>{t('Trial converted to paid')}</b></>)}
              {cap.trial?.isTrial && (cap.trial.notifications || [])
                .filter((n: any) => n.expiresAt === cap.trial.expiresAt)
                .slice(-1).map((n: any) => (
                  <span key={`${n.thresholdDays}-${n.expiresAt}`}> · <b>{
                    n.status === 'delivered' ? t('trial expiry warning sent')
                    : n.status === 'not_configured'
                      ? t('trial expiry warning not sent (email not configured)')
                    : n.status === 'failed' ? t('trial expiry warning email failed')
                    : n.status}</b></span>))}
              {' · '}{t('Bundle integrity')}: <b>{cap.integrity?.status}</b>
              {cap.integrity?.watermark && <> ({cap.integrity.watermark})</>}
            </div>
          )}
          <div className="text-xs text-slate-500">{license.billing.note}</div>
          <TermsBlock />
        </Card>
      )}

      {tab === 'mdm' && mdm && (
        <Card className="space-y-4">
          <div className="text-sm">
            {t('Mode:')} <b>{mdm.mode}</b> {t('· Devices:')} <b>{mdm.devices}</b> {t('· Policies:')} <b>{mdm.policies}</b> ·
            {t('Pending commands:')} <b>{mdm.pendingCommands}</b>
          </div>
          <div className="text-xs text-slate-500">{mdm.limits}</div>
          <div className="text-sm">
            {t('Managed apps:')} <b>{mdm.managedApps ?? 0}</b> · {t('Devices in compliance grace:')}{' '}
            <b>{mdm.devicesInGrace ?? 0}</b> · {t('Compliance actions taken:')} <b>{mdm.devicesActioned ?? 0}</b>
          </div>
          <div className="text-xs text-slate-500">
            {t('Apple/Google MDM programs:')} iOS {mdm.platformPrograms?.ios?.status} · Android {mdm.platformPrograms?.android?.status}
          </div>
          <button className={btnCls} onClick={() => act(async () => {
            const t = await call('/api/mdm/enrollment-tokens', { method: 'POST', body: '{}' });
            return `Enrollment code (shown once): ${t.enrollmentCode}\nQR payload: ${t.qrPayload}`;
          }, '')}>{t('Create enrollment code')}</button>
          <div className="space-y-2">
            {devices.length === 0 && <div className="text-sm text-slate-500">{t('No MDM devices enrolled yet.')}</div>}
            {devices.map((d) => (
              <div key={d.id} className="flex flex-wrap items-center gap-2 text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3">
                <span className="font-bold">{d.name}</span>
                <span>{d.platform} {d.osVersion}</span>
                <span className={d.compliance.compliant ? 'text-emerald-600' : 'text-red-600'}>
                  {d.compliance.compliant ? t('compliant') : `${t('violations:')} ${d.compliance.violations.join('; ')}`}
                </span>
                <span className="text-slate-500">{t('last check-in')} {d.lastCheckinAt || t('never')}</span>
                {(['lock', 'locate', 'retire'] as const).map((type) => (
                  <button key={type} className={ghostCls} onClick={() => act(
                    () => call(`/api/mdm/devices/${d.id}/commands`, { method: 'POST', body: JSON.stringify({ type }) }),
                    `${type} queued for next check-in.`)}>{type}</button>
                ))}
              </div>
            ))}
          </div>
        </Card>
      )}

      {tab === 'archive' && archive && (
        <Card className="space-y-4">
          <div className="text-sm">{t('Archived messages:')} <b>{archive.messages}</b> ·
            {t('Active legal holds:')} <b>{archive.activeLegalHolds}</b> ·
            {t('Journaling webhook:')} <b>{archive.webhookConfigured ? t('configured') : t('not configured')}</b></div>
          <div className="text-xs text-slate-500">{archive.limits}</div>
          <div className="flex gap-2">
            <input className={inputCls} placeholder={t('Full-text search (from/to/subject/body)')}
              value={archiveQuery} onChange={(e) => setArchiveQuery(e.target.value)} />
            <button className={btnCls} onClick={() => act(async () => {
              const r = await call(`/api/archive/messages?q=${encodeURIComponent(archiveQuery)}`);
              setArchiveResults(r.messages);
              return `${r.total} message(s) matched.`;
            }, '')}>{t('Search')}</button>
          </div>
          {archiveResults.map((m) => (
            <div key={m.id} className="text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3">
              <div className="font-bold">{m.subject}</div>
              <div className="text-slate-500">{m.from} → {m.to} · {m.date || m.ingestedAt}
                {m.legalHoldIds.length > 0 && ' · LEGAL HOLD'}
                {m.retentionUntil && ` · retained until ${new Date(m.retentionUntil).toLocaleDateString()}`}</div>
              <div>{m.bodyPreview}</div>
            </div>
          ))}
          <textarea className={inputCls} rows={6} placeholder={t('Paste a raw .eml message to archive it')}
            value={emlText} onChange={(e) => setEmlText(e.target.value)} />
          <button className={btnCls} disabled={!emlText.trim()} onClick={() => act(async () => {
            const r = await call('/api/archive/messages', { method: 'POST', body: JSON.stringify({ raw: emlText }) });
            setEmlText('');
            return `Archived ${r.archived}, duplicates ${r.duplicates}.`;
          }, '')}>{t('Archive message')}</button>
        </Card>
      )}

      {tab === 'backup' && backup && (
        <Card className="space-y-4">
          <div className="text-sm">
            {t('Schedule:')} <b>{backup.config.enabled ? `${t('every')} ${backup.config.intervalHours}h` : t('disabled')}</b> ·
            {t('Backups:')} <b>{backup.backupCount}</b> {t('· Last run:')} <b>{backup.lastRunAt ? new Date(backup.lastRunAt).toLocaleString() : t('never')}</b> ·
            {t('Next scheduled:')} <b>{backup.nextScheduledAt ? new Date(backup.nextScheduledAt).toLocaleString() : t('not scheduled')}</b> ·
            {t('Encryption key:')} <b>{backup.keySource}</b> ·
            {t('S3 credentials:')} <b>{backup.s3CredentialsConfigured ? t('configured') : t('not configured')}</b>
          </div>
          {backup.health && (
            <div className="text-xs text-slate-500 dark:text-gray-400">
              {t('Total size:')} <b>{(backup.health.totalSizeBytes / 1024).toFixed(1)} KB</b> ·
              {t('Failed:')} <b>{backup.health.failedCount}</b> ·
              {t('Offsite (S3) copies:')} <b>{backup.health.offsiteCount}</b> ·
              {t('Restore-tested:')} <b>{backup.health.restoreTestedCount}</b>
              {backup.health.latestRestoreTest && (
                <> · {t('Latest restore test:')} <b className={backup.health.latestRestoreTest.ok ? 'text-emerald-600' : 'text-red-600'}>
                  {backup.health.latestRestoreTest.ok ? t('passed') : t('FAILED')}</b>
                  {' '}({new Date(backup.health.latestRestoreTest.at).toLocaleString()})</>
              )}
              {backup.health.stale && (
                <span className="text-amber-600 font-bold"> · {t('STALE: latest backup is older than twice the schedule interval.')}</span>
              )}
            </div>
          )}
          {backup.offsite && (
            <div className="text-xs">
              {t('Offsite target:')}{' '}
              <b className={backup.offsite.state === 'ready' ? 'text-emerald-600' : 'text-amber-600'}>
                {backup.offsite.state === 'ready' ? t('ready')
                  : backup.offsite.state === 'missing_credentials' ? t('missing credentials')
                  : t('not configured')}
              </b>
              {backup.offsite.state === 'ready' && (
                <span className="text-slate-500"> {backup.offsite.endpoint}/{backup.offsite.bucket}/{backup.offsite.prefix}</span>
              )}
              {backup.offsite.state !== 'ready' && (
                <span className="text-amber-600"> {backup.offsite.detail}</span>
              )}
              {backup.health?.latestRemoteDrill && (
                <span> · {t('Latest remote restore drill:')}{' '}
                  <b className={backup.health.latestRemoteDrill.ok ? 'text-emerald-600' : 'text-red-600'}>
                    {backup.health.latestRemoteDrill.ok ? t('passed') : t('FAILED')}</b>
                  {' '}({new Date(backup.health.latestRemoteDrill.at).toLocaleString()})</span>
              )}
            </div>
          )}
          {backup.retention?.lastPruneError && (
            <div className="text-xs text-red-600">{backup.retention.lastPruneError}</div>
          )}
          {backup.keyWarning && <div className="text-xs text-amber-600">{backup.keyWarning}</div>}
          {backup.lastError && <div className="text-xs text-red-600">{t('Last error:')} {backup.lastError}</div>}
          <div className="flex flex-wrap gap-2">
            <button className={btnCls} onClick={() => act(
              () => call('/api/backup/run', { method: 'POST', body: '{}' }),
              'Encrypted backup completed.')}>{t('Run backup now')}</button>
            <button className={ghostCls} onClick={() => act(
              () => call('/api/backup/config', {
                method: 'PUT',
                body: JSON.stringify({ enabled: !backup.config.enabled }),
              }), 'Schedule updated.')}>
              {backup.config.enabled ? t('Disable schedule') : t('Enable daily schedule')}
            </button>
          </div>

          {backupCfg && (
            <div className="border border-slate-200 dark:border-gray-800 rounded-2xl p-4 space-y-3">
              <div className="text-sm font-bold">{t('Backup configuration')}</div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                <label>{t('Interval (hours)')}
                  <input type="number" min={1} max={720} className={inputCls} value={backupCfg.intervalHours}
                    onChange={(e) => setBackupCfg({ ...backupCfg, intervalHours: Number(e.target.value) })} />
                </label>
                <label>{t('Keep daily')}
                  <input type="number" min={1} max={365} className={inputCls} value={backupCfg.retention.keepDaily}
                    onChange={(e) => setBackupCfg({ ...backupCfg, retention: { ...backupCfg.retention, keepDaily: Number(e.target.value) } })} />
                </label>
                <label>{t('Keep weekly')}
                  <input type="number" min={0} max={104} className={inputCls} value={backupCfg.retention.keepWeekly}
                    onChange={(e) => setBackupCfg({ ...backupCfg, retention: { ...backupCfg.retention, keepWeekly: Number(e.target.value) } })} />
                </label>
                <label>{t('Keep monthly')}
                  <input type="number" min={0} max={120} className={inputCls} value={backupCfg.retention.keepMonthly}
                    onChange={(e) => setBackupCfg({ ...backupCfg, retention: { ...backupCfg.retention, keepMonthly: Number(e.target.value) } })} />
                </label>
              </div>
              <label className="block text-xs">{t('Local directory')}
                <input className={inputCls} value={backupCfg.localDir}
                  onChange={(e) => setBackupCfg({ ...backupCfg, localDir: e.target.value })} />
              </label>
              <label className="flex items-center gap-2 text-xs font-bold">
                <input type="checkbox" checked={!!backupCfg.s3.enabled}
                  onChange={(e) => setBackupCfg({ ...backupCfg, s3: { ...backupCfg.s3, enabled: e.target.checked } })} />
                {t('S3-compatible offsite target')}
                <span className="font-normal text-slate-500">
                  {t('Credentials come from BACKUP_S3_ACCESS_KEY / BACKUP_S3_SECRET_KEY on the server and are never stored here.')}
                </span>
              </label>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                <label className="md:col-span-2">{t('S3 endpoint (https)')}
                  <input className={inputCls} placeholder="https://s3.example.com" value={backupCfg.s3.endpoint}
                    onChange={(e) => setBackupCfg({ ...backupCfg, s3: { ...backupCfg.s3, endpoint: e.target.value } })} />
                </label>
                <label>{t('Bucket')}
                  <input className={inputCls} value={backupCfg.s3.bucket}
                    onChange={(e) => setBackupCfg({ ...backupCfg, s3: { ...backupCfg.s3, bucket: e.target.value } })} />
                </label>
                <label>{t('Region')}
                  <input className={inputCls} value={backupCfg.s3.region}
                    onChange={(e) => setBackupCfg({ ...backupCfg, s3: { ...backupCfg.s3, region: e.target.value } })} />
                </label>
                <label>{t('Prefix')}
                  <input className={inputCls} value={backupCfg.s3.prefix}
                    onChange={(e) => setBackupCfg({ ...backupCfg, s3: { ...backupCfg.s3, prefix: e.target.value } })} />
                </label>
              </div>
              <button className={btnCls} onClick={() => act(
                () => call('/api/backup/config', { method: 'PUT', body: JSON.stringify(backupCfg) }),
                'Backup configuration saved.')}>{t('Save backup configuration')}</button>
            </div>
          )}

          {backups.length === 0 && (
            <div className="text-sm text-slate-500">{t('No backups yet. Run one now, then restore-test it.')}</div>
          )}
          {backups.map((b) => (
            <div key={b.id} className="text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-bold">{b.fileName}</span>
                <span className={b.status === 'complete' ? 'text-emerald-600 font-bold' : 'text-red-600 font-bold'}>{b.status}</span>
                <span>{(b.sizeBytes / 1024).toFixed(1)} KB · {b.targets.join('+')}</span>
                <span className="text-slate-500">{new Date(b.createdAt).toLocaleString()} · {b.createdBy}</span>
                {b.restoreTest && <span className={b.restoreTest.ok ? 'text-emerald-600' : 'text-red-600'}>
                  {t('restore test')} {b.restoreTest.ok ? t('passed') : t('FAILED')}
                  {' '}({new Date(b.restoreTest.at).toLocaleString()})</span>}
                {b.offsite && <span className={b.offsite.status === 'verified' ? 'text-emerald-600' : b.offsite.status === 'failed' ? 'text-red-600' : 'text-slate-500'}>
                  {t('offsite')} {b.offsite.status}</span>}
              </div>
              <div className="font-mono text-[11px] text-slate-500 break-all">SHA-256 {b.sha256}</div>
              {b.error && <div className="text-xs text-red-600">{b.error}</div>}
              <div className="flex flex-wrap gap-2">
                <button className={ghostCls} onClick={() => act(async () => {
                  const r = await call(`/api/backup/backups/${b.id}/restore-test`, { method: 'POST', body: '{}' });
                  return r.detail;
                }, '')}>{t('Restore test')}</button>
                {b.targets.includes('s3') && (
                  <button className={ghostCls} onClick={() => act(async () => {
                    const r = await call(`/api/backup/backups/${b.id}/restore-test`, {
                      method: 'POST', body: JSON.stringify({ source: 'remote' }) });
                    return r.detail;
                  }, '')}>{t('Restore test (remote copy)')}</button>
                )}
                <button className={ghostCls} onClick={() => act(async () => {
                  const res = await authFetch(`/api/backup/backups/${b.id}/download`);
                  if (!res.ok) throw new Error(`HTTP ${res.status}`);
                  const blob = await res.blob();
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url; a.download = b.fileName; a.click();
                  URL.revokeObjectURL(url);
                  return t('Encrypted backup downloaded. It needs EYEOFHORUS_BACKUP_KEY to restore.');
                }, '')}>{t('Download encrypted file')}</button>
                <button className={ghostCls} onClick={() => { setConfirmText(''); setConfirmAction({ kind: 'restore', backup: b }); }}>
                  {t('Restore…')}
                </button>
                <button className={ghostCls} onClick={() => { setConfirmText(''); setConfirmAction({ kind: 'delete', backup: b }); }}>
                  {t('Delete…')}
                </button>
              </div>
            </div>
          ))}

          {confirmAction && (
            <Modal isOpen={true} onClose={() => setConfirmAction(null)}
              title={confirmAction.kind === 'restore' ? t('Restore backup') : t('Delete backup')}>
              <div className="space-y-4 text-xs">
                <p>
                  {confirmAction.kind === 'restore'
                    ? t('Restore replaces the whole database with this backup and requires a server restart. Type RESTORE to confirm.')
                    : t('Delete removes the encrypted backup file from local and S3 targets. Type DELETE to confirm.')}
                </p>
                <div className="font-mono font-bold">{confirmAction.backup.fileName}</div>
                <input className={inputCls} value={confirmText}
                  onChange={(e) => setConfirmText(e.target.value)}
                  placeholder={confirmAction.kind === 'restore' ? 'RESTORE' : 'DELETE'} />
                <div className="flex justify-end gap-2">
                  <button className={ghostCls} onClick={() => setConfirmAction(null)}>{t('Cancel')}</button>
                  <button className={btnCls}
                    disabled={confirmText !== (confirmAction.kind === 'restore' ? 'RESTORE' : 'DELETE')}
                    onClick={() => {
                      const action = confirmAction;
                      setConfirmAction(null);
                      act(async () => {
                        if (action.kind === 'restore') {
                          const r = await call(`/api/backup/backups/${action.backup.id}/restore`, {
                            method: 'POST', body: JSON.stringify({ confirm: 'RESTORE' }),
                          });
                          return r.note || t('Restore complete. Restart the server now.');
                        }
                        await call(`/api/backup/backups/${action.backup.id}`, { method: 'DELETE' });
                        return t('Backup deleted.');
                      }, '');
                    }}>
                    {confirmAction.kind === 'restore' ? t('Restore backup') : t('Delete backup')}
                  </button>
                </div>
              </div>
            </Modal>
          )}
        </Card>
      )}

      {tab === 'pentest' && pentest && (
        <Card className="space-y-4">
          {pentest.unavailable ? (
            <div className="text-sm">{pentest.unavailable}</div>
          ) : (
            <>
              <div className="text-sm">{pentest.entitlement} {t('Open findings:')} <b>{pentest.openFindings}</b> ·
                {t('Next annual test due:')} <b>{pentest.schedule.nextDueAt
                  ? new Date(pentest.schedule.nextDueAt).toLocaleDateString() : t('now (never run)')}</b></div>
              <div className="text-xs text-slate-500">{pentest.checkSafety}</div>
              <div className="flex flex-wrap gap-2">
                <input className={inputCls + ' max-w-xs'} placeholder={t('Scope name')}
                  value={scopeName} onChange={(e) => setScopeName(e.target.value)} />
                <input className={inputCls + ' max-w-md'} placeholder={t('Targets, comma-separated hostnames/IPs')}
                  value={scopeTargets} onChange={(e) => setScopeTargets(e.target.value)} />
                <button className={btnCls} disabled={!scopeName || !scopeTargets} onClick={() => act(async () => {
                  const scope = await call('/api/pentest/scopes', {
                    method: 'POST',
                    body: JSON.stringify({
                      name: scopeName,
                      targets: scopeTargets.split(',').map((t) => t.trim()).filter(Boolean),
                    }),
                  });
                  return `Scope created (${scope.id}). Record authorization via the API, then run checks.`;
                }, '')}>{t('Create scope')}</button>
                <a className={ghostCls} href="/api/pentest/report">{t('Download report (Markdown)')}</a>
              </div>
              {findings.map((f) => (
                <div key={f.id} className="text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3">
                  <span className="font-bold">[{f.severity.toUpperCase()}] {f.title}</span>
                  <div className="text-slate-500">{f.target} · {f.status} · {f.source}</div>
                  <div>{f.evidence}</div>
                  <div className="text-slate-500">{t('Remediation:')} {f.remediation}</div>
                </div>
              ))}
              {findings.length === 0 && <div className="text-sm text-slate-500">{t('No findings yet.')}</div>}
            </>
          )}
        </Card>
      )}

      {tab === 'platform' && (
        <Card className="space-y-4">
          {!billing ? (
            <div className="text-sm">{t('Billing & platform tools require an admin account.')}</div>
          ) : (
            <>
              <div className="text-sm">
                {t('Payment processing:')} <b>{billing.paymentProcessing}</b>
                {billing.stripeMode && <> ({billing.stripeMode})</>} · {t('Invoices:')} <b>{billing.invoices}</b> ·
                {t('Outstanding:')} <b>${billing.outstandingUsd.toLocaleString()} USD</b> · {t('Past due:')} <b>{billing.pastDue}</b>
              </div>
              <div className="text-xs text-slate-500">{billing.note}</div>
              <div className="flex flex-wrap gap-2">
                <button className={btnCls} onClick={() => act(
                  () => call('/api/billing/invoices', { method: 'POST', body: '{}' }),
                  'Draft invoice generated from measured usage.')}>{t('Generate invoice')}</button>
                <button className={ghostCls} onClick={() => act(
                  () => call('/api/billing/dunning/run', { method: 'POST', body: '{}' }),
                  'Dunning evaluated.')}>{t('Run dunning')}</button>
                <a className={ghostCls} href="/api/audit-log/export?format=cef">{t('Audit export (CEF)')}</a>
                <a className={ghostCls} href="/api/compliance/evidence.zip">{t('Compliance evidence (ZIP)')}</a>
              </div>
              {invoices.map((inv) => (
                <div key={inv.id} className="flex flex-wrap items-center gap-2 text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3">
                  <span className="font-bold">{inv.number}</span>
                  <span>{inv.period}</span>
                  <span className={inv.status === 'paid' ? 'text-emerald-600 font-bold' : inv.status === 'past_due' ? 'text-red-600 font-bold' : 'font-bold'}>{inv.status}</span>
                  <span>${inv.totalUsd.toLocaleString()} USD</span>
                  {inv.dueAt && <span className="text-slate-500">{t('due')} {new Date(inv.dueAt).toLocaleDateString()}</span>}
                  {inv.stripe?.hostedInvoiceUrl && (
                    <a className={ghostCls} href={inv.stripe.hostedInvoiceUrl} target="_blank" rel="noreferrer">{t('Pay (Stripe)')}</a>)}
                  <a className={ghostCls} href={`/api/billing/invoices/${inv.id}/pdf`}>{t('Invoice PDF')}</a>
                  {inv.status === 'draft' && (
                    <button className={ghostCls} onClick={() => act(
                      () => call(`/api/billing/invoices/${inv.id}/finalize`, { method: 'POST', body: '{}' }),
                      'Invoice finalized.')}>{t('Finalize')}</button>)}
                  {['open', 'past_due'].includes(inv.status) && (
                    <button className={ghostCls} onClick={() => act(
                      () => call(`/api/billing/invoices/${inv.id}/mark-paid`, { method: 'POST', body: '{}' }),
                      'Invoice marked paid.')}>{t('Mark paid')}</button>)}
                </div>
              ))}
              {invoices.length === 0 && (
                <div className="text-sm text-slate-500">{t('No invoices yet. Assign a suite, then generate one from measured usage.')}</div>)}
              {federation && (
                <div className="text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3 space-y-1">
                  <div className="font-bold">{t('Federation (master / child instances)')}</div>
                  <div>{t('Instances reporting:')} <b>{federation.totals.instancesReporting}</b> ·
                    {t('Agents:')} <b>{federation.totals.agentsActive}/{federation.totals.agentsTotal}</b> ·
                    {t('Open alerts:')} <b>{federation.totals.alertsOpen}</b>
                    {federation.totals.partial && <span className="text-amber-600 font-bold"> · {t('PARTIAL (a child is unreachable)')}</span>}</div>
                  {(federation.children || []).map((c: any) => (
                    <div key={c.id} className="text-xs">
                      {c.name}: <b>{c.health?.effectiveState || 'unknown'}</b>
                      {c.activeConflicts > 0 && <span className="text-amber-600 font-bold"> · {c.activeConflicts} {t('sync conflict(s)')}</span>}
                      {c.stale && <span className="text-slate-500"> · {t('last summary stale')}</span>}
                    </div>
                  ))}
                  <div className="text-xs text-slate-500">{federation.note}</div>
                </div>
              )}
              {haStatus?.readiness && (
                <div className="text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3 space-y-1">
                  <div className="font-bold">{t('Failover readiness')}</div>
                  <div>{t('Verdict:')} <b>{haStatus.readiness.verdict}</b>
                    {' · '}{t('Automatic failover:')} <b>{t('not built in (external manager required)')}</b></div>
                  <div className="text-xs text-slate-500">{haStatus.readiness.verdictDetail}</div>
                  {(haStatus.readiness.blockers || []).map((b: any) => (
                    <div key={b.id} className="text-xs text-red-600">{b.label}: {b.remediation}</div>
                  ))}
                </div>
              )}
              {auditFwd && (
                <div className="text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3 space-y-1">
                  <div className="font-bold">{t('Audit forwarding (CEF / syslog)')}</div>
                  <div>{auditFwd.enabled
                    ? `${auditFwd.format} -> ${auditFwd.host}:${auditFwd.port}/${auditFwd.protocol} · sent ${auditFwd.sent} · failed ${auditFwd.failed}`
                    : t('Not configured. Set a collector via the API to forward audit entries.')}</div>
                  {auditFwd.lastError && <div className="text-xs text-red-600">{auditFwd.lastError}</div>}
                </div>
              )}
            </>
          )}
        </Card>
      )}
    </div>
  );
};

export default SuitesView;

import React, { useCallback, useEffect, useState } from 'react';
import { PageHeader, Card } from '../UI';
import { t } from '../../services/i18n';
import { authFetch } from '../../services/api';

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
  const [tab, setTab] = useState<'license' | 'mdm' | 'archive' | 'backup' | 'pentest'>('license');
  const [license, setLicense] = useState<any>(null);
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
  const [scopeTargets, setScopeTargets] = useState('');

  const refresh = useCallback(async () => {
    try {
      const [lic, mdmStatus, devs, arc, bkp, bkps] = await Promise.all([
        call('/api/suites/license'), call('/api/mdm/status'), call('/api/mdm/devices'),
        call('/api/archive/status'), call('/api/backup/status'), call('/api/backup/backups'),
      ]);
      setLicense(lic); setMdm(mdmStatus); setDevices(devs);
      setArchive(arc); setBackup(bkp); setBackups(bkps);
      setTenantName(lic.tenantName || '');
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
    ['backup', 'Tier 3 Backup'], ['pentest', 'Penetration Testing'],
  ];

  return (
    <div className="p-8 space-y-6 max-w-6xl mx-auto">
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
          <div className="text-xs text-slate-500">{license.billing.note}</div>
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
            {t('Backups:')} <b>{backup.backupCount}</b> {t('· Last run:')} <b>{backup.lastRunAt || t('never')}</b> ·
            {t('Encryption key:')} <b>{backup.keySource}</b> ·
            {t('S3 credentials:')} <b>{backup.s3CredentialsConfigured ? t('configured') : t('not configured')}</b>
          </div>
          {backup.keyWarning && <div className="text-xs text-amber-600">{backup.keyWarning}</div>}
          {backup.lastError && <div className="text-xs text-red-600">Last error: {backup.lastError}</div>}
          <div className="flex gap-2">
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
          {backups.map((b) => (
            <div key={b.id} className="flex flex-wrap items-center gap-2 text-sm border border-slate-200 dark:border-gray-800 rounded-xl p-3">
              <span className="font-mono text-xs">{b.fileName}</span>
              <span>{b.status} · {(b.sizeBytes / 1024).toFixed(1)} KB · {b.targets.join('+')}</span>
              {b.restoreTest && <span className={b.restoreTest.ok ? 'text-emerald-600' : 'text-red-600'}>
                {t('restore test')} {b.restoreTest.ok ? t('passed') : t('FAILED')}</span>}
              <button className={ghostCls} onClick={() => act(async () => {
                const r = await call(`/api/backup/backups/${b.id}/restore-test`, { method: 'POST', body: '{}' });
                return r.detail;
              }, '')}>{t('Restore test')}</button>
            </div>
          ))}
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
    </div>
  );
};

export default SuitesView;

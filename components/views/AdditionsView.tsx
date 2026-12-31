import React, { useCallback, useEffect, useState } from 'react';
import { PageHeader, Card } from '../UI';
import { t } from '../../services/i18n';
import { authFetch } from '../../services/api';

// Approved additions console: ransomware canary/rollback, identity
// monitoring, vuln+patch, dark-web monitoring, phishing/training,
// shadow-IT discovery, monthly client report, insurance readiness.
// Existing PageHeader/Card styling; all data is live from the server APIs,
// including honest not-configured / NOT ASSESSED states.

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
const TABS = [
  ['canary', 'Ransomware Canary'], ['prevention', 'Behavioral Prevention'], ['identity', 'Identity'], ['vuln', 'Vuln & Patch'],
  ['darkweb', 'Dark Web'], ['phishing', 'Phishing & Training'], ['shadow', 'Shadow IT'],
  ['report', 'Monthly Report'], ['insurance', 'Insurance Readiness'],
] as const;

export const AdditionsView: React.FC = () => {
  const [tab, setTab] = useState<string>('canary');
  const [data, setData] = useState<any>({});
  const [agents, setAgents] = useState<any[]>([]);
  const [agentId, setAgentId] = useState('');
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');
  const [form, setForm] = useState<Record<string, string>>({});
  const set = (k: string) => (e: any) => setForm({ ...form, [k]: e.target.value });

  const refresh = useCallback(async () => {
    try {
      const [canaries, events, snapshots, identity, vuln, darkweb, phishing, shadow, reports, insurance, agentList, prevention, preventionEvents, preventionPosture] =
        await Promise.all([
          call('/api/additions/canaries'), call('/api/additions/canary-events'),
          call('/api/additions/snapshots'), call('/api/additions/identity/status'),
          call('/api/additions/vuln/status'), call('/api/additions/darkweb/status'),
          call('/api/additions/phishing/status'), call('/api/additions/shadow/status'),
          call('/api/additions/reports'), call('/api/additions/insurance'),
          call('/api/agents').catch(() => []),
          call('/api/prevention/status').catch(() => null),
          call('/api/prevention/events').catch(() => []),
          call('/api/prevention/posture').catch(() => []),
        ]);
      setData({ canaries, events, snapshots, identity, vuln, darkweb, phishing, shadow, reports, insurance, prevention, preventionEvents, preventionPosture });
      const list = Array.isArray(agentList) ? agentList : agentList.agents || [];
      setAgents(list);
      if (!agentId && list.length) setAgentId(list[0].id);
    } catch (e: any) { setError(e.message); }
  }, [agentId]);
  useEffect(() => { refresh(); }, [refresh]);

  const act = async (label: string, fn: () => Promise<any>) => {
    setError(''); setMessage('');
    try {
      const r = await fn();
      setMessage(`${t(label)}: ${r?.message || r?.status || t('done')}`);
      await refresh();
      return r;
    } catch (e: any) { setError(`${t(label)}: ${e.message}`); }
  };
  const post = (path: string, body: any) => call(path, { method: 'POST', body: JSON.stringify(body) });
  // Authenticated report download: a plain <a href> sends no session
  // token and the API answers 401.
  const downloadReport = async (id: string, ext: string) => {
    try {
      const res = await authFetch(`/api/additions/reports/${id}.${ext}`);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = `eyeofhorus-report-${id}.${ext}`;
      if (ext === 'html') { a.target = '_blank'; a.removeAttribute('download'); }
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
    } catch (e: any) { setError(`${t('Download report')}: ${e.message}`); }
  };
  const agentPicker = (
    <select className={inputCls} value={agentId} onChange={(e) => setAgentId(e.target.value)}>
      <option value="">{t('Select agent…')}</option>
      {agents.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.status})</option>)}
    </select>
  );
  const rows = (items: any[], render: (x: any) => string, empty: string) => (
    items?.length
      ? <ul className="text-sm space-y-1">{items.map((x, i) => <li key={x.id || i}>{render(x)}</li>)}</ul>
      : <p className="text-sm text-slate-500">{t(empty)}</p>
  );

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="Advanced Protection Additions" />
      <div className="flex flex-wrap gap-2">
        {TABS.map(([id, label]) => (
          <button key={id} onClick={() => setTab(id)}
            className={tab === id ? btnCls : ghostCls}>{t(label)}</button>
        ))}
      </div>
      {message && <div className="text-sm text-emerald-700 dark:text-emerald-300">{message}</div>}
      {error && <div className="text-sm text-red-600 dark:text-red-400">{error}</div>}

      {tab === 'canary' && (
        <Card><h3 className="font-bold mb-3">{t('Ransomware canaries & rollback')}</h3>
          <div className="space-y-3">
            {agentPicker}
            <input className={inputCls} placeholder={t('Canary dirs (comma-separated, blank = agent defaults)')} onChange={set('dirs')} />
            <div className="flex gap-2">
              <button className={btnCls} onClick={() => act('Deploy canaries', () =>
                post('/api/additions/canaries/deploy', { agentId, dirs: (form.dirs || '').split(',').map((s) => s.trim()).filter(Boolean), autoIsolate: true }))}>
                {t('Deploy canaries (auto-isolate on)')}</button>
              <button className={ghostCls} onClick={() => act('Snapshot', () =>
                post('/api/additions/snapshots', { agentId, paths: (form.dirs || '').split(',').map((s) => s.trim()).filter(Boolean) }))}>
                {t('Snapshot those paths')}</button>
            </div>
            <h4 className="font-bold text-sm">{t('Armed sets')}</h4>
            {rows(data.canaries, (c) => `${c.agentName}: ${c.status}, ${c.files?.length || 0} file(s), auto-isolate ${c.autoIsolate ? 'on' : 'off'}`, 'No canaries deployed yet.')}
            <h4 className="font-bold text-sm">{t('Trigger events')}</h4>
            {rows(data.events, (e) => `${e.receivedAt} ${e.agentName}: ${e.kind} — ${e.detail}`, 'No canary events.')}
            <h4 className="font-bold text-sm">{t('Snapshots')}</h4>
            {(data.snapshots || []).map((s: any) => (
              <div key={s.id} className="flex items-center gap-3 text-sm">
                <span>{s.agentName} {s.id} — {s.files} file(s), {s.createdAt}</span>
                <button className={ghostCls} onClick={() => act('Rollback', () =>
                  post(`/api/additions/snapshots/${s.id}/rollback`, {}))}>{t('Rollback')}</button>
              </div>
            ))}
            {!(data.snapshots || []).length && <p className="text-sm text-slate-500">{t('No snapshots yet. Rollback restores only snapshotted paths.')}</p>}
          </div>
        </Card>
      )}

      {tab === 'prevention' && (
        <Card><h3 className="font-bold mb-3">{t('Behavioral prevention (NGAV)')}</h3>
          <div className="space-y-3">
            <p className="text-sm text-slate-500">{data.prevention?.limits}</p>
            <p className="text-sm">
              {t('Policy')}: {data.prevention?.policy?.enabled ? t('enabled') : t('disabled')},
              {' '}{t('mode')} {data.prevention?.policy?.mode},
              {' '}{data.prevention?.policy?.dryRun ? t('dry-run (actions recorded, not executed)') : t('live actions')},
              {' '}{t('kill tree')} {data.prevention?.policy?.killTree ? t('on') : t('off')},
              {' '}{t('quarantine executable')} {data.prevention?.policy?.quarantineExe ? t('on') : t('off')},
              {' '}{t('minimum severity to act')} {data.prevention?.policy?.minSeverityToAct}/10.
              {' '}{data.prevention?.eventCount ?? 0} {t('event(s)')}, {data.prevention?.escalated ?? 0} {t('escalated (severity 7+)')},
              {' '}{data.prevention?.actionsExecuted ?? 0} {t('action(s) executed')}, {data.prevention?.actionsDryRun ?? 0} {t('dry-run action(s)')}.
            </p>
            <p className="text-sm text-slate-500">
              {t('Severity 1-6 is handled by the AI; severity 7+ escalates with a case. Default policy is monitor + dry-run — nothing is killed or quarantined until you enable prevent mode below.')}
            </p>
            <p className="text-sm">
              {t('NGAV rules')}: {[
                ['realtimeFile', t('real-time file monitor')],
                ['deepScan', t('deep string/YARA scan')],
                ['browserCredential', t('browser credential-store')],
                ['scriptLogging', t('script-log ingestion')],
                ['removableMedia', t('removable media')],
              ].map(([k, label]) =>
                `${label} ${data.prevention?.policy?.rules?.[k] ? t('on') : t('off')}`).join(', ')}.
              {data.prevention?.byKind && Object.keys(data.prevention.byKind).length > 0 &&
                ` ${t('Events by kind')}: ${Object.entries(data.prevention.byKind)
                  .map(([k, v]) => `${k}=${v}`).join(', ')}.`}
            </p>
            {agentPicker}
            <div className="flex flex-wrap gap-2">
              <button className={btnCls} onClick={() => act('Behavior scan', () =>
                post('/api/prevention/scan', { agentId, waitSec: 30 }))}>
                {t('Run behavior scan now')}</button>
              <button className={ghostCls} onClick={() => act('Enable monitor + dry-run', () =>
                call('/api/prevention/policy', { method: 'PUT', body: JSON.stringify({
                  policy: { enabled: true, mode: 'monitor', dryRun: true, killTree: false, quarantineExe: false } }) }))}>
                {t('Monitor + dry-run (safe default)')}</button>
              <button className={ghostCls} onClick={() => act('Enable prevent mode', () =>
                call('/api/prevention/policy', { method: 'PUT', body: JSON.stringify({
                  policy: { enabled: true, mode: 'prevent', dryRun: false, killTree: true, quarantineExe: true, minSeverityToAct: 7 } }) }))}>
                {t('Prevent: kill tree + quarantine at severity 7+')}</button>
              <button className={ghostCls} onClick={() => act('Disable prevention', () =>
                call('/api/prevention/policy', { method: 'PUT', body: JSON.stringify({
                  policy: { enabled: false } }) }))}>
                {t('Disable')}</button>
            </div>
            <div className="flex flex-wrap gap-2 items-center">
              <input className={inputCls + ' w-40'} type="number" min={2} placeholder={t('PID')}
                onChange={set('prevPid')} aria-label={t('PID')} />
              <button className={ghostCls} onClick={() => act('Dry-run kill tree', () =>
                post('/api/prevention/action', { agentId, pid: Number(form.prevPid), action: 'kill-tree', dryRun: true }))}>
                {t('Dry-run kill tree for PID')}</button>
              <button className={ghostCls} onClick={() => act('Dry-run quarantine', () =>
                post('/api/prevention/action', { agentId, pid: Number(form.prevPid), action: 'quarantine', dryRun: true }))}>
                {t('Dry-run quarantine for PID')}</button>
            </div>
            <div className="flex flex-wrap gap-2 items-center">
              <input className={inputCls + ' w-72'} type="text"
                placeholder={t('File path on agent for deep scan')}
                onChange={set('deepPath')} aria-label={t('File path on agent for deep scan')} />
              <button className={ghostCls} onClick={() => act('Deep scan file', () =>
                post('/api/prevention/deep-scan', { agentId, path: form.deepPath || '', waitSec: 60 }))}>
                {t('Deep-scan file')}</button>
              <button className={ghostCls} onClick={() => act('Script-log scan', () =>
                post('/api/prevention/script-log-scan', { agentId, waitSec: 60 }))}>
                {t('Scan script logs now')}</button>
              <button className={ghostCls} onClick={() => act('Removable-media scan', () =>
                post('/api/prevention/removable-scan', { agentId, waitSec: 60 }))}>
                {t('Scan removable media now')}</button>
              <button className={ghostCls} onClick={() => act('Real-time monitor status', () =>
                post('/api/prevention/realtime-status', { agentId, waitSec: 30 }))}>
                {t('Real-time monitor + watchdog status')}</button>
            </div>
            <h4 className="font-bold text-sm">{t('Behavioral events')}</h4>
            {rows(data.preventionEvents, (e) =>
              `${e.receivedAt} ${e.agentName} [severity ${e.severity}/10, ${e.disposition}] ${e.kind} — ${e.detail}` +
              `${e.action ? ` | action ${e.action.type} ${e.action.dryRun ? '(dry-run)' : e.action.executed ? 'EXECUTED' : 'not executed'}` : ''}` +
              `${e.deepScan ? ` | deep scan ${e.deepScan.verdict} ${e.deepScan.score}/10 (${(e.deepScan.findings || []).map((f: any) => f.id).join(', ')})` : ''}`,
              'No behavioral events yet.')}
            <h4 className="font-bold text-sm">{t('Exploit-mitigation posture (ASLR/NX/RELRO)')}</h4>
            {rows(data.preventionPosture, (p) =>
              `${p.agentName} (${p.posture?.platform}) ${p.reportedAt}: ${p.posture?.passCount} passed, ${p.posture?.failCount} failed, ${p.posture?.notAssessedCount} not assessed — ` +
              (p.posture?.checks || []).map((c: any) => `${c.title}: ${c.result}`).join('; '),
              'No posture reported yet. Run a behavior scan or SCA scan.')}
          </div>
        </Card>
      )}

      {tab === 'identity' && (
        <Card><h3 className="font-bold mb-3">{t('Identity monitoring (AD / Microsoft 365)')}</h3>
          <div className="space-y-3">
            <p className="text-sm text-slate-500">{data.identity?.limits}</p>
            {rows(data.identity?.connectors, (c) => `${c.name} (${c.type}/${c.mode}): ${c.status}, ${c.eventsReceived} event(s)`, 'No connectors. Create one to get a webhook URL + secret.')}
            <div className="flex gap-2">
              <select className={inputCls} onChange={set('idType')} defaultValue="m365">
                <option value="m365">{t('Microsoft 365')}</option><option value="ad">{t('Active Directory')}</option><option value="generic">{t('Generic')}</option>
              </select>
              <button className={btnCls} onClick={() => act('Create connector', async () => {
                const r = await post('/api/additions/identity/connectors', { type: form.idType || 'm365', mode: 'webhook' });
                setMessage(`Webhook: ${r.webhookUrl} secret (shown once): ${r.webhookSecret}`);
                return r;
              })}>{t('Create webhook connector')}</button>
            </div>
            <h4 className="font-bold text-sm">{t('Riskiest identities')}</h4>
            {rows(data.identity?.riskyUsers, (u) => `${u.user}${u.privileged ? ' (privileged)' : ''}: risk ${u.risk.score}/100 ${u.risk.level}, trend 7d ${u.risk.trend7d >= 0 ? '+' : ''}${u.risk.trend7d}, ${Object.entries(u.risk.byCategory || {}).map(([k, v]) => `${k} ${v}`).join(', ')}`, 'No tracked identities yet.')}
            <h4 className="font-bold text-sm">{t('Privileged-access requests (just-in-time)')}</h4>
            {rows(data.identity?.privilegedRequests, (r) => `${r.user} ${r.role}: ${r.status}${r.expiresAt ? ` until ${r.expiresAt}` : ''}${r.breakGlass ? ' BREAK-GLASS' : ''}`, 'No privileged-access requests yet.')}
            <h4 className="font-bold text-sm">{t('Privileged attack paths (group graph)')}</h4>
            {rows(data.identity?.attackPaths?.paths, (p) => `${p.user}: ${p.path.join(' -> ')} (${p.hops} hop(s))`, 'No privileged attack paths from ingested group memberships.')}
            <h4 className="font-bold text-sm">{t('Session revocations')}</h4>
            {rows(data.identity?.revocations, (r) => `${r.requestedAt} ${r.user} via ${r.provider}: ${r.status} — ${r.detail}`, 'No session revocations yet.')}
            <h4 className="font-bold text-sm">{t('Audit-log decoders')}</h4>
            {rows(data.identity?.decoders, (d) => d, 'No decoders reported.')}
            <h4 className="font-bold text-sm">{t('Recent identity events')}</h4>
            {rows(data.identity?.events, (e) => `${e.at} ${e.user} ${e.type} ${e.success ? 'ok' : 'FAILED'} ${e.country || e.ip || ''} ${(e.detections || []).join(', ')}`, 'No identity events received yet.')}
          </div>
        </Card>
      )}

      {tab === 'vuln' && (
        <Card><h3 className="font-bold mb-3">{t('Vulnerability scanning & patching (OSV + agent)')}</h3>
          <div className="space-y-3">
            <p className="text-sm text-slate-500">{data.vuln?.limits}</p>
            {agentPicker}
            <div className="flex gap-2">
              <button className={btnCls} onClick={() => act('OSV scan', () =>
                post('/api/additions/vuln/scan', { agentId, refreshInventory: true, waitSec: 120 }))}>
                {t('Scan packages vs OSV')}</button>
            </div>
            <h4 className="font-bold text-sm">{t('Scans')}</h4>
            {rows(data.vuln?.scans, (s) => `${s.startedAt} ${s.agentName} ${s.ecosystem}: ${s.status}, ${s.matches ?? 0} match(es)${s.error ? ` — ${s.error}` : ''}`, 'No scans yet.')}
            <h4 className="font-bold text-sm">{t('Patch jobs')}</h4>
            {rows(data.vuln?.patchJobs, (j) => `${j.createdAt} ${j.package} on ${j.agentName} (${j.cve}): ${j.status}`, 'No patch jobs yet. Patch from Vulnerability Management.')}
          </div>
        </Card>
      )}

      {tab === 'darkweb' && (
        <Card><h3 className="font-bold mb-3">{t('Dark-web credential monitoring')}</h3>
          <div className="space-y-3">
            <p className="text-sm">{data.darkweb?.configured
              ? `Configured (key ${data.darkweb.apiKeyMasked}, ${data.darkweb.baseUrl})`
              : t('Not configured — set a Have I Been Pwned API key. Nothing is checked until then.')}</p>
            <p className="text-sm text-slate-500">{data.darkweb?.limits}</p>
            <input className={inputCls} placeholder={t('HIBP API key (admin)')} type="password" onChange={set('hibpKey')} />
            <button className={btnCls} onClick={() => act('Save key', () =>
              call('/api/additions/darkweb/config', { method: 'PUT', body: JSON.stringify({ apiKey: form.hibpKey || '' }) }))}>
              {t('Save API key')}</button>
            <input className={inputCls} placeholder={t('Domain to monitor (e.g. client.com)')} onChange={set('dwDomain')} />
            <div className="flex gap-2">
              <button className={ghostCls} onClick={() => act('Add domain', () =>
                post('/api/additions/darkweb/domains', { domain: form.dwDomain }))}>{t('Add domain')}</button>
              <button className={btnCls} onClick={() => act('Check domain', () =>
                post('/api/additions/darkweb/check', { domain: form.dwDomain }))}>{t('Check now')}</button>
            </div>
            {rows(data.darkweb?.domains, (d) => `${d.domain}: last ${d.lastCheckedAt || 'never'} ${d.lastResult || ''}`, 'No monitored domains.')}
            {rows(data.darkweb?.checks, (c) => `${c.at} ${c.target}: ${c.status}${c.breaches?.length ? ` (${c.breaches.length} breach(es))` : ''}${c.error ? ` — ${c.error}` : ''}`, 'No checks run.')}
          </div>
        </Card>
      )}

      {tab === 'phishing' && (
        <Card><h3 className="font-bold mb-3">{t('Phishing simulation & training')}</h3>
          <div className="space-y-3">
            <p className="text-sm text-slate-500">{data.phishing?.limits} SMTP: {data.phishing?.smtpConfigured ? t('configured') : t('NOT configured')}.</p>
            <input className={inputCls} placeholder={t('Template name')} onChange={set('tplName')} />
            <input className={inputCls} placeholder={t('Subject')} onChange={set('tplSubject')} />
            <textarea className={inputCls} placeholder={t('Body — use {{name}} and {{link}}')} onChange={set('tplBody')} />
            <button className={btnCls} onClick={() => act('Create template', () =>
              post('/api/additions/phishing/templates', { name: form.tplName, subject: form.tplSubject, body: form.tplBody }))}>
              {t('Create template')}</button>
            <input className={inputCls} placeholder={t('Campaign targets (comma-separated emails)')} onChange={set('targets')} />
            {(data.phishing?.templates || []).map((tpl: any) => (
              <div key={tpl.id} className="flex items-center gap-3 text-sm">
                <span>{tpl.name} — {tpl.subject}</span>
                <button className={ghostCls} onClick={() => act('Create+launch campaign', async () => {
                  const c = await post('/api/additions/phishing/campaigns', {
                    templateId: tpl.id,
                    targets: (form.targets || '').split(',').map((s) => s.trim()).filter(Boolean),
                  });
                  return post(`/api/additions/phishing/campaigns/${c.id}/launch`, {});
                })}>{t('Launch to targets')}</button>
              </div>
            ))}
            <h4 className="font-bold text-sm">{t('Campaigns')}</h4>
            {rows(data.phishing?.campaigns, (c) =>
              `${c.name}: ${c.status} — sent ${c.stats.sent}/${c.stats.targets}, clicked ${c.stats.clicked} (${c.stats.clickRate ?? '—'}%), reported ${c.stats.reported}`,
              'No campaigns yet.')}
            <h4 className="font-bold text-sm">{t('Training')}</h4>
            {rows(data.phishing?.training, (m) => m.title, 'No training modules. Create via API or ask your admin.')}
            {rows(data.phishing?.completions, (c) => `${c.email} completed ${c.moduleTitle} ${c.completedAt}`, 'No completions recorded.')}
          </div>
        </Card>
      )}

      {tab === 'shadow' && (
        <Card><h3 className="font-bold mb-3">{t('Shadow-IT / asset discovery')}</h3>
          <div className="space-y-3">
            <p className="text-sm text-slate-500">{data.shadow?.limits}</p>
            <input className={inputCls} placeholder={t('Targets (IPs / CIDR /24+, comma-separated) — authorized networks only')} onChange={set('scanTargets')} />
            <button className={btnCls} onClick={() => act('Shadow scan', () =>
              post('/api/additions/shadow/scan', {
                authorized: true,
                targets: (form.scanTargets || '').split(',').map((s) => s.trim()).filter(Boolean),
              }))}>{t('Run authorized scan')}</button>
            {rows(data.shadow?.assets, (a) => `${a.ip} ports ${a.openPorts?.join(',')} — ${a.managed ? `managed (${a.agentName})` : 'UNMANAGED'}`, 'No assets discovered yet.')}
            <textarea className={inputCls} placeholder={t('Paste DNS/proxy log lines for SaaS discovery')} onChange={set('saasLogs')} />
            <button className={ghostCls} onClick={() => act('SaaS discovery', () =>
              post('/api/additions/shadow/saas-logs', { text: form.saasLogs || '' }))}>{t('Analyze logs')}</button>
            {rows(data.shadow?.saas, (s) => `${s.service} (${s.domain}) x${s.count} — ${s.sanctioned ? 'sanctioned' : 'unsanctioned'}`, 'No SaaS discovered yet.')}
          </div>
        </Card>
      )}

      {tab === 'report' && (
        <Card><h3 className="font-bold mb-3">{t('Monthly client value report')}</h3>
          <div className="space-y-3">
            <input className={inputCls} placeholder={t('Client name')} onChange={set('client')} aria-label={t('Client name')} />
            <input className={inputCls} placeholder={t('Email report to (optional, needs SMTP)')} onChange={set('reportEmail')} aria-label={t('Email report to (optional, needs SMTP)')} />
            <div className="flex flex-wrap gap-2 items-center">
              <input className={inputCls + ' w-56'} placeholder={t('Report brand / organization (optional)')} onChange={set('brandName')} aria-label={t('Report brand / organization (optional)')} />
              <select className={inputCls + ' w-auto'} value={form.brandAccent || ''} onChange={set('brandAccent')}
                aria-label={t('Report accent color')}>
                <option value="">{t('Console accent')}</option>
                <option value="indigo">Indigo</option>
                <option value="amber">Amber</option>
                <option value="emerald">Emerald</option>
                <option value="crimson">Crimson</option>
              </select>
              <label className="text-sm flex items-center gap-1">
                <input type="checkbox" checked={form.brandHidePoweredBy === 'yes'}
                  onChange={(e) => setForm({ ...form, brandHidePoweredBy: e.target.checked ? 'yes' : '' })} />
                {t('Hide powered-by')}
              </label>
            </div>
            <div className="flex flex-wrap gap-2 items-center">
              <label className="text-sm font-semibold" htmlFor="report-cadence">{t('Cadence')}</label>
              <select id="report-cadence" className={inputCls + ' w-auto'} value={form.cadence || 'monthly'}
                onChange={set('cadence')}>
                <option value="daily">{t('Daily')}</option>
                <option value="weekly">{t('Weekly')}</option>
                <option value="monthly">{t('Monthly')}</option>
              </select>
              {(form.cadence || 'monthly') === 'weekly' && (
                <select className={inputCls + ' w-auto'} value={form.dayOfWeek || '1'}
                  onChange={set('dayOfWeek')} aria-label={t('Day of week')}>
                  {['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']
                    .map((d, i) => <option key={d} value={i}>{t(d)}</option>)}
                </select>
              )}
              {(form.cadence || 'monthly') === 'monthly' && (
                <input className={inputCls + ' w-24'} type="number" min={1} max={28}
                  value={form.dayOfMonth || '1'} onChange={set('dayOfMonth')}
                  aria-label={t('Day of month')} />
              )}
            </div>
            <div className="flex gap-2">
              <button className={btnCls} onClick={() => act('Generate report', () =>
                post('/api/additions/reports/generate', { client: form.client, emailTo: form.reportEmail,
                  branding: { orgName: form.brandName || '', accent: form.brandAccent || '',
                    hidePoweredBy: form.brandHidePoweredBy === 'yes' ? true : undefined } }))}>
                {t('Generate now')}</button>
              <button className={ghostCls} onClick={() => act('Schedule report', () =>
                post('/api/additions/reports/schedules', {
                  client: form.client, emailTo: form.reportEmail,
                  cadence: form.cadence || 'monthly',
                  dayOfMonth: Number(form.dayOfMonth || 1),
                  dayOfWeek: Number(form.dayOfWeek || 1),
                  brandName: form.brandName || '', brandAccent: form.brandAccent || '',
                  brandHidePoweredBy: form.brandHidePoweredBy === 'yes',
                }))}>
                {t('Schedule report')}</button>
            </div>
            {(data.reports?.schedules || []).map((s: any) => (
              <div key={s.id} className="text-sm flex flex-wrap items-center gap-2">
                <span>{s.client || s.instanceId}: {t(s.cadence || 'monthly')}, {s.enabled ? t('enabled') : t('disabled')},
                  {' '}{t('last run')} {s.lastRunAt || s.lastRunMonth || t('never')},
                  {' '}{t('next')} {s.nextRunAt || '—'}
                  {s.brandName ? ` · ${s.brandName}` : ''}
                  {s.lastDelivery ? ` · ${t('delivery')} ${s.lastDelivery.ok ? t('delivered') : `${t('failed')}: ${s.lastDelivery.error || ''}`}` : ''}
                  {s.pendingDelivery ? ` · ${t('delivery pending, retry at')} ${s.pendingDelivery.nextRetryAt}` : ''}
                  {s.deadLetterDelivery ? ` · ${t('delivery dead-lettered after retries')}: ${s.deadLetterDelivery.lastError || ''}` : ''}
                  {s.emailTo ? ` · ${t('report email carries the PDF as an attachment')}` : ''}
                  {(s.deliveryHistory || []).length ? ` · ${(s.deliveryHistory || []).length} ${t('delivery attempt(s) recorded')}` : ''}</span>
                {(s.pendingDelivery || s.deadLetterDelivery) && (
                  <button className={ghostCls} onClick={() => act('Retry report delivery', () =>
                    post(`/api/additions/reports/schedules/${s.id}/retry-delivery`, {}))}>{s.deadLetterDelivery && !s.pendingDelivery ? t('Redrive delivery') : t('Retry delivery')}</button>
                )}
                <button className={ghostCls} onClick={() => act('Run schedule now', () =>
                  post(`/api/additions/reports/schedules/${s.id}/run`, {}))}>{t('Run now')}</button>
                <button className={ghostCls} onClick={() => act(s.enabled ? 'Disable schedule' : 'Enable schedule', () =>
                  call(`/api/additions/reports/schedules/${s.id}`, {
                    method: 'PATCH', body: JSON.stringify({ enabled: !s.enabled }),
                  }))}>{s.enabled ? t('Disable') : t('Enable')}</button>
                <button className={ghostCls} onClick={() => act('Delete schedule', () =>
                  call(`/api/additions/reports/schedules/${s.id}`, { method: 'DELETE' }))}>{t('Delete')}</button>
              </div>
            ))}
            {!(data.reports?.schedules || []).length && <p className="text-sm text-slate-500">{t('No schedules.')}</p>}
            {(data.reports?.generated || []).map((r: any) => (
              <div key={r.id} className="text-sm">
                {r.generatedAt} {r.client}: {r.detections?.total} alert(s), {r.endpoints?.total} endpoint(s),{' '}
                {['pdf', 'html', 'md', 'json', 'csv'].map((ext) => (
                  <button key={ext} className="text-indigo-600 underline mr-2"
                    onClick={() => downloadReport(r.id, ext)}>
                    {ext === 'md' ? 'Markdown' : ext.toUpperCase()}
                  </button>
                ))}
                {(r.dataCompleteness || []).filter((c: any) => c.status !== 'ok').length > 0 && (
                  <span className="text-slate-500">
                    {' '}· {t('completeness')}: {(r.dataCompleteness || [])
                      .filter((c: any) => c.status !== 'ok')
                      .map((c: any) => `${c.section} ${c.status}`).join(', ')}
                  </span>
                )}
              </div>
            ))}
            {!(data.reports?.generated || []).length && <p className="text-sm text-slate-500">{t('No reports generated yet.')}</p>}
          </div>
        </Card>
      )}

      {tab === 'insurance' && (
        <Card><h3 className="font-bold mb-3">{t('Cyber-insurance readiness')}</h3>
          <div className="space-y-3">
            <p className="text-sm">
              {data.insurance?.score === null || data.insurance?.score === undefined
                ? t('Score: not assessed yet (no evidence/attestations).')
                : `Score: ${data.insurance.score}/100 over ${data.insurance.assessedItems}/${data.insurance.totalItems} assessed items.`}
            </p>
            <p className="text-sm text-slate-500">{data.insurance?.note}</p>
            {(data.insurance?.items || []).map((i: any) => (
              <div key={i.id} className="text-sm border-b border-slate-100 dark:border-gray-800 pb-2">
                <strong>{i.label}</strong> — {i.status} ({i.points}/{i.weight})<br />
                <span className="text-slate-500">{i.insurer}. {i.evidence}</span>
                <div className="flex gap-2 mt-1">
                  <button className={ghostCls} onClick={() => act('Attest met', () =>
                    call('/api/additions/insurance/answers', { method: 'PUT', body: JSON.stringify({ answers: { [i.id]: { met: true } } }) }))}>{t('Attest met')}</button>
                  <button className={ghostCls} onClick={() => act('Attest not met', () =>
                    call('/api/additions/insurance/answers', { method: 'PUT', body: JSON.stringify({ answers: { [i.id]: { met: false } } }) }))}>{t('Attest not met')}</button>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
};
export default AdditionsView;

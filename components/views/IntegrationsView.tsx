import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { 
  Network, Server, Shield, Key, CheckCircle2, XCircle, Loader2, RefreshCw, 
  ExternalLink, Sliders, Database, AlertCircle, AlertTriangle, FileCode, Cpu, Radio, Zap, Mail, MessageSquare, Check, Sparkles, Lock
} from 'lucide-react';
import { api } from '../../services/api';
import { PageHeader, Card, KpiCard } from '../UI';
import { apiUrl } from '../../services/serverUrl';


// Cyverax Nova suite panel (phase 55): all 9 suite apps with honest
// configured / not-configured / in-tree state, master-admin config
// (base URL only -- API keys are environment-only, never entered here),
// connection tests, and the HorusSupport ticket surface. Queued /
// not-configured tickets are labelled plainly, never shown as synced.
const SUITE_SLUGS: Record<string, string> = {
  horusSupport: 'horus-support', nexusRmm: 'nexus-rmm', lightnas: 'lightnas',
  novacloud: 'novacloud', novaMdm: 'nova-mdm', nexusCrm: 'nexus-crm',
  nexusWorkspace: 'nexus-workspace', novaEngine: 'nova-engine', novaHorizon: 'nova-horizon',
};
const SUITE_ENV_KEYS: Record<string, string> = {
  horusSupport: 'HORUS_SUPPORT_API_KEY', nexusRmm: 'NEXUS_RMM_API_KEY',
  lightnas: 'LIGHTNAS_API_KEY', novacloud: 'NOVACLOUD_API_KEY',
  novaMdm: 'NOVAMDM_API_KEY', nexusCrm: 'NEXUS_CRM_API_KEY',
  nexusWorkspace: 'NEXUS_WORKSPACE_API_KEY', novaEngine: '', novaHorizon: 'NOVA_HORIZON_API_KEY',
};
const SuitePanel: React.FC = () => {
  const [suite, setSuite] = useState<any | null>(null);
  const [error, setError] = useState('');
  const [forms, setForms] = useState<Record<string, any>>({});
  const [health, setHealth] = useState<Record<string, any>>({});
  const [tickets, setTickets] = useState<any[]>([]);
  const [ticketForm, setTicketForm] = useState({ subject: '', description: '', category: 'general', priority: 'normal' });
  const [commentDrafts, setCommentDrafts] = useState<Record<string, string>>({});
  const isAdmin = (() => {
    try { return JSON.parse(localStorage.getItem('eoh_operator_user') || '{}').role === 'admin'; }
    catch { return false; }
  })();
  const load = async () => {
    try {
      const d = await api.getSuiteStatus();
      setSuite(d); setError('');
      const f: Record<string, any> = {};
      for (const c of d.connectors || []) {
        f[c.connector] = { baseUrl: c.baseUrl || '', enabled: c.enabled !== false,
          authHeader: c.authHeader || 'bearer', healthPath: c.healthPath || '/api/health' };
      }
      setForms(f);
    } catch (e: any) {
      setError(e?.message || 'Suite status endpoint unreachable (this is not the same as not configured).');
    }
    try { setTickets(await api.getSupportTickets()); } catch { /* shown via suite error */ }
  };
  useEffect(() => { load(); }, []);
  const saveConfig = async (key: string) => {
    try {
      await api.updateSuiteConfig({ [key]: forms[key] });
      await load();
    } catch (e: any) { setError(e?.message || 'Config save failed.'); }
  };
  const testConnection = async (key: string) => {
    try {
      const r = await api.suiteHealthCheck(SUITE_SLUGS[key]);
      setHealth((h) => ({ ...h, [key]: r }));
      await load();
    } catch (e: any) { setError(e?.message || 'Health check failed.'); }
  };
  const createTicket = async () => {
    try {
      await api.createSupportTicket(ticketForm);
      setTicketForm({ subject: '', description: '', category: 'general', priority: 'normal' });
      await load();
    } catch (e: any) { setError(e?.message || 'Ticket create failed.'); }
  };
  const inputCls = 'w-full bg-white/70 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-xl px-2.5 py-1.5 text-xs text-slate-800 dark:text-white';
  const btnCls = 'bg-indigo-600 hover:bg-indigo-700 text-white font-semibold px-3.5 py-1.5 rounded-full text-xs transition-colors';
  const ghostCls = 'eoh-glass-soft text-slate-700 dark:text-slate-200 font-semibold px-3.5 py-1.5 rounded-full text-xs transition-colors hover:text-[#007aff]';
  if (error && !suite) return (
    <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-300 dark:border-red-500/30 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-300">
      {t('Cyverax Nova suite status unavailable:')} {error}
    </div>
  );
  if (!suite) return <div className="text-xs text-slate-500 dark:text-gray-400">{t('Loading Cyverax Nova suite status…')}</div>;
  return (
    <div className="space-y-6">
      {error && <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-300 dark:border-red-500/30 rounded-xl text-xs font-semibold text-red-800 dark:text-red-300">{error}</div>}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {(suite.connectors || []).map((c: any) => (
          <div key={c.connector} className="eoh-glass-soft rounded-[20px] p-5 space-y-3 shadow-xs">
            <div className="flex items-center justify-between">
              <h3 className="font-bold text-slate-900 dark:text-white text-sm">{c.label}</h3>
              <span className={`px-2.5 py-0.5 rounded text-xs font-bold ${c.status === 'configured' ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-300' : c.status === 'in_tree' ? 'bg-indigo-100 text-indigo-800 dark:bg-indigo-950 dark:text-indigo-300' : 'bg-amber-100 text-amber-800 dark:bg-amber-950 dark:text-amber-300'}`}>
                {c.status === 'in_tree' ? t('In-tree') : c.status === 'configured' ? t('Configured') : t('Not configured')}
              </span>
            </div>
            <div className="text-xs text-slate-600 dark:text-gray-400 space-y-1">
              {c.connector === 'novaEngine' ? (
                <div>{c.note}</div>
              ) : (
                <>
                  <div>{t('Base URL:')} <span className="font-mono">{c.baseUrl || t('not set')}</span></div>
                  <div>{t('API key (environment only):')} {c.apiKeyConfigured ? t('set') : `${t('not set')} (${SUITE_ENV_KEYS[c.connector]})`}</div>
                  {c.missing?.length > 0 && <div>{t('Missing:')} {c.missing.join(', ')}</div>}
                  {(c.needsFromGustavo || []).map((n: string) => <div key={n}>• {n}</div>)}
                </>
              )}
              <div>{c.lastHealth
                ? `${t('Last health check:')} ${c.lastHealth.status} ${t('at')} ${c.lastHealth.checkedAt}`
                : t('No health check has run yet.')}</div>
              {health[c.connector] && (
                <div className="font-semibold">{t('Test result:')} {health[c.connector].status} — {health[c.connector].detail}</div>
              )}
            </div>
            {isAdmin && c.connector !== 'novaEngine' && (
              <div className="space-y-2">
                <input className={inputCls} placeholder="https://app.example.com"
                  value={forms[c.connector]?.baseUrl || ''}
                  onChange={(e) => setForms((f) => ({ ...f, [c.connector]: { ...f[c.connector], baseUrl: e.target.value } }))} />
                <div className="flex gap-2">
                  <input className={inputCls} placeholder="/api/health"
                    value={forms[c.connector]?.healthPath || ''}
                    onChange={(e) => setForms((f) => ({ ...f, [c.connector]: { ...f[c.connector], healthPath: e.target.value } }))} />
                  <select className={inputCls} value={forms[c.connector]?.authHeader || 'bearer'}
                    onChange={(e) => setForms((f) => ({ ...f, [c.connector]: { ...f[c.connector], authHeader: e.target.value } }))}>
                    <option value="bearer">Bearer</option>
                    <option value="x-api-key">x-api-key</option>
                  </select>
                  <label className="flex items-center gap-1 text-xs text-slate-600 dark:text-gray-400">
                    <input type="checkbox" checked={forms[c.connector]?.enabled !== false}
                      onChange={(e) => setForms((f) => ({ ...f, [c.connector]: { ...f[c.connector], enabled: e.target.checked } }))} />
                    {t('Enabled')}
                  </label>
                </div>
                <div className="text-[11px] text-slate-500 dark:text-gray-500">
                  {t('API keys are never entered or stored here — set')} {SUITE_ENV_KEYS[c.connector]} {t('in the server environment.')}
                </div>
                <div className="flex gap-2">
                  <button className={btnCls} onClick={() => saveConfig(c.connector)}>{t('Save')}</button>
                  <button className={ghostCls} onClick={() => testConnection(c.connector)}>{t('Test connection')}</button>
                </div>
              </div>
            )}
            {isAdmin && c.connector === 'novaEngine' && (
              <button className={ghostCls} onClick={() => testConnection(c.connector)}>{t('Test connection')}</button>
            )}
          </div>
        ))}
      </div>

      <div className="eoh-glass-soft rounded-[20px] p-5 space-y-4 shadow-xs">
        <div className="flex items-center justify-between">
          <h3 className="font-bold text-slate-900 dark:text-white text-sm">{t('HorusSupport tickets')}</h3>
          {isAdmin && <button className={ghostCls} onClick={async () => { try { await api.syncAllSupportTickets(); await load(); } catch (e: any) { setError(e?.message || 'Sync failed.'); } }}>{t('Sync all')}</button>}
        </div>
        <div className="text-xs text-slate-600 dark:text-gray-400">
          {suite.supportTickets
            ? `${suite.supportTickets.total} ${t('total')}, ${suite.supportTickets.queued} ${t('queued')}, ${suite.supportTickets.notConfigured} ${t('not configured (stored in Horus, not synced)')}, ${suite.supportTickets.synced} ${t('synced')}, ${suite.supportTickets.deadLetter} ${t('dead-letter')}.`
            : ''}
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
          <input className={inputCls} placeholder={t('Subject')} value={ticketForm.subject}
            onChange={(e) => setTicketForm({ ...ticketForm, subject: e.target.value })} />
          <div className="flex gap-2">
            <input className={inputCls} placeholder={t('Category')} value={ticketForm.category}
              onChange={(e) => setTicketForm({ ...ticketForm, category: e.target.value })} />
            <select className={inputCls} value={ticketForm.priority}
              onChange={(e) => setTicketForm({ ...ticketForm, priority: e.target.value })}>
              <option value="low">low</option><option value="normal">normal</option>
              <option value="high">high</option><option value="urgent">urgent</option>
            </select>
          </div>
          <textarea className={inputCls} placeholder={t('Description')} value={ticketForm.description}
            onChange={(e) => setTicketForm({ ...ticketForm, description: e.target.value })} />
          <div><button className={btnCls} onClick={createTicket}>{t('Create ticket')}</button></div>
        </div>
        <div className="space-y-2">
          {tickets.map((tk: any) => (
            <div key={tk.id} className="border border-slate-200 dark:border-gray-800 rounded-xl p-3 text-xs space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-slate-900 dark:text-white">{tk.subject}</span>
                <span className="text-slate-500 dark:text-gray-400">{tk.status} · {tk.priority} · {t('sync:')} {tk.syncStatus}{tk.remoteId ? ` · remote ${tk.remoteId}` : ''}</span>
              </div>
              <div className="text-slate-600 dark:text-gray-400">{tk.description}</div>
              {tk.lastSyncError && <div className="text-amber-700 dark:text-amber-300">{tk.lastSyncError}{tk.nextRetryAt ? ` ${t('Next retry:')} ${tk.nextRetryAt}` : ''}</div>}
              {(tk.comments || []).map((cm: any) => (
                <div key={cm.id} className="text-slate-600 dark:text-gray-400">💬 {cm.author}: {cm.body}</div>
              ))}
              <div className="flex gap-2">
                <input className={inputCls} placeholder={t('Add a comment')}
                  value={commentDrafts[tk.id] || ''}
                  onChange={(e) => setCommentDrafts((d) => ({ ...d, [tk.id]: e.target.value }))} />
                <button className={ghostCls} onClick={async () => {
                  try {
                    await api.updateSupportTicket(tk.id, { comment: commentDrafts[tk.id] || '' });
                    setCommentDrafts((d) => ({ ...d, [tk.id]: '' }));
                    await load();
                  } catch (e: any) { setError(e?.message || 'Comment failed.'); }
                }}>{t('Comment')}</button>
                <select className={inputCls} value={tk.status} onChange={async (e) => {
                  try { await api.updateSupportTicket(tk.id, { status: e.target.value }); await load(); }
                  catch (err: any) { setError(err?.message || 'Status change failed.'); }
                }}>
                  <option value="open">open</option><option value="in_progress">in_progress</option>
                  <option value="pending_customer">pending_customer</option>
                  <option value="resolved">resolved</option><option value="closed">closed</option>
                </select>
                <button className={ghostCls} onClick={async () => {
                  try { await api.syncSupportTicket(tk.id); await load(); }
                  catch (e: any) { setError(e?.message || 'Sync failed.'); }
                }}>{t('Sync now')}</button>
              </div>
            </div>
          ))}
          {tickets.length === 0 && <div className="text-xs text-slate-500 dark:text-gray-400">{t('No support tickets yet.')}</div>}
        </div>
      </div>
    </div>
  );
};


// Phase 62 Email (SMTP) panel: smart discovery (known provider /
// MX suggestion, never auto-saved), SMTP form, branded B+C template
// editor with live preview, and a real test send. Password is
// write-only: the server masks it on read and a masked/empty value
// never overwrites the stored secret.
const EMAIL_TEMPLATES = ['verify', 'reset', 'alert', 'test'] as const;
const EmailPanel: React.FC<{
  config: any; setConfig: (c: any) => void; onSave: () => void; saving: boolean;
}> = ({ config, setConfig, onSave, saving }) => {
  const [discoverInput, setDiscoverInput] = useState('');
  const [suggestion, setSuggestion] = useState<any>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');
  const [tpl, setTpl] = useState<string>('verify');
  const [testTo, setTestTo] = useState('');
  const inputCls = 'w-full bg-white/70 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-xl px-3 py-2 text-sm text-slate-900 dark:text-white focus:outline-none';
  const labelCls = 'block text-[11px] font-bold uppercase tracking-[0.07em] text-slate-500 dark:text-slate-400 mb-1.5';
  const templates = config.templates || {};
  const current = templates[tpl] || { subject: '', body: '' };
  const setField = (k: string, v: any) => setConfig({ ...config, [k]: v });
  const setTemplate = (k: string, v: string) =>
    setConfig({ ...config, templates: { ...templates, [tpl]: { ...current, [k]: v } } });
  const discover = async () => {
    setErr(''); setMsg('');
    try {
      const r = await api.discoverEmail(discoverInput.trim());
      setSuggestion(r.suggestion);
      setMsg(`${r.suggestion.provider}: ${r.suggestion.host}:${r.suggestion.port}${r.suggestion.secure ? ' (SSL)' : ' (STARTTLS)'}${r.suggestion.imapHost ? ` · IMAP ${r.suggestion.imapHost}:${r.suggestion.imapPort}` : ''}. ${r.suggestion.note || ''}`);
    } catch (e: any) { setErr(e?.message || 'Discovery failed.'); }
  };
  const applySuggestion = () => {
    if (!suggestion) return;
    setConfig({ ...config, host: suggestion.host, port: String(suggestion.port),
      secure: !!suggestion.secure, starttls: suggestion.starttls !== false });
    setMsg(t('Suggestion applied — add username/password, Save, then send a test email to confirm.'));
  };
  const sendTest = async () => {
    setErr(''); setMsg('');
    try {
      const r = await api.testEmail(testTo.trim() || config.to || '');
      setMsg(r.ok ? t('Test email delivered. Check the inbox.') : (r.error || t('Test email failed.')));
      if (!r.ok) setErr(r.error || t('Test email failed.'));
    } catch (e: any) { setErr(e?.message || 'Test email failed. Save SMTP settings first.'); }
  };
  const previewBody = String(current.body || '')
    .replace(/\{\{email\}\}/g, 'you@company.com')
    .replace(/\{\{link\}\}/g, 'https://your-console.example/?verify_token=…')
    .replace(/\{\{token\}\}/g, '…');
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KpiCard label="SMTP" value={config.host ? t('Configured') : t('Not configured')}
          sub={config.host ? `${config.host}:${config.port || 587}` : 'Verification and reset emails cannot send yet'} />
        <KpiCard label="From" value={config.from || config.username || '—'} sub="Sender address" />
        <KpiCard label="Templates" value={EMAIL_TEMPLATES.length} sub="Verify · Reset · Alert · Test" />
        <KpiCard label="Branding" value="B+C" sub="Cyverax Horus Shield logo header" />
      </div>
      {msg && <div className="rounded-2xl border border-emerald-200 bg-emerald-50 p-4 text-xs font-semibold text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/40 dark:text-emerald-200">{msg}</div>}
      {err && <div className="rounded-2xl border border-red-200 bg-red-50 p-4 text-xs font-semibold text-red-800 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200">{err}</div>}
      <Card>
        <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Smart discovery')}</h2>
        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
          {t('Enter the mailbox address. Horus suggests the SMTP/IMAP settings for known providers, or from your domain MX record. Nothing is saved until you apply and Save.')}
        </p>
        <div className="mt-3 flex flex-wrap gap-2">
          <input className={`${inputCls} max-w-sm`} value={discoverInput}
            onChange={(e) => setDiscoverInput(e.target.value)}
            placeholder="you@company.com" aria-label={t('Email address for discovery')} />
          <button type="button" onClick={discover} disabled={!discoverInput.trim()}
            className="rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white disabled:opacity-50">
            {t('Discover settings')}</button>
          {suggestion && (
            <button type="button" onClick={applySuggestion}
              className="eoh-glass-soft rounded-full px-4 py-2 text-xs font-bold text-slate-700 hover:text-[#007aff] dark:text-slate-200">
              {t('Apply suggestion')}</button>
          )}
        </div>
        {suggestion?.usernameHint && (
          <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">{t('Username:')} {suggestion.usernameHint}</p>
        )}
      </Card>
      <Card>
        <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('SMTP server')}</h2>
        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
          {t('Used for email verification, password reset, alerts and reports. Without SMTP those emails cannot send — accounts still work.')}
        </p>
        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2">
          <div><label className={labelCls}>{t('SMTP host')}</label>
            <input className={inputCls} value={config.host || ''} placeholder="smtp.company.com"
              onChange={(e) => setField('host', e.target.value)} /></div>
          <div><label className={labelCls}>{t('Port')}</label>
            <input className={inputCls} value={config.port || '587'} inputMode="numeric"
              onChange={(e) => setField('port', e.target.value)} /></div>
          <div><label className={labelCls}>{t('Username')}</label>
            <input className={inputCls} value={config.username || ''} placeholder="you@company.com"
              onChange={(e) => setField('username', e.target.value)} /></div>
          <div><label className={labelCls}>{t('Password / app password')}</label>
            <input className={inputCls} type="password" value={config.password || ''}
              placeholder="••••••••" autoComplete="new-password"
              onChange={(e) => setField('password', e.target.value)} /></div>
          <div><label className={labelCls}>{t('From address')}</label>
            <input className={inputCls} value={config.from || ''} placeholder="horus@company.com"
              onChange={(e) => setField('from', e.target.value)} /></div>
          <div><label className={labelCls}>{t('Alert recipient')}</label>
            <input className={inputCls} value={config.to || ''} placeholder="soc@company.com"
              onChange={(e) => setField('to', e.target.value)} /></div>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-5 text-xs font-semibold text-slate-600 dark:text-slate-300">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={!!config.secure}
              onChange={(e) => setField('secure', e.target.checked)} />
            {t('SSL/TLS from the start (port 465)')}</label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={config.starttls !== false}
              onChange={(e) => setField('starttls', e.target.checked)} />
            {t('STARTTLS when offered (port 587)')}</label>
        </div>
        <div className="mt-5 flex flex-wrap gap-2">
          <button type="button" onClick={onSave} disabled={saving}
            className="rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white disabled:opacity-50">
            {saving ? t('Saving…') : t('Save SMTP settings')}</button>
          <input className={`${inputCls} max-w-xs`} value={testTo}
            onChange={(e) => setTestTo(e.target.value)}
            placeholder={config.to || 'test@company.com'} aria-label={t('Test recipient')} />
          <button type="button" onClick={sendTest}
            className="eoh-glass-soft rounded-full px-4 py-2 text-xs font-bold text-slate-700 hover:text-[#007aff] dark:text-slate-200">
            {t('Send test email')}</button>
        </div>
      </Card>
      <Card>
        <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Branded email templates')}</h2>
        <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
          {t('Every email carries the B+C Cyverax Horus Shield header. Placeholders: {{link}} {{token}} {{email}}. Plain text is always sent too.')}
        </p>
        <div className="eoh-segmented mt-3 inline-flex flex-wrap gap-1" role="group" aria-label={t('Email template')}>
          {EMAIL_TEMPLATES.map((id) => (
            <button key={id} type="button" aria-pressed={tpl === id} onClick={() => setTpl(id)}
              className="px-3.5 py-1.5 text-xs font-semibold capitalize text-slate-600 dark:text-slate-300">{t(id)}</button>
          ))}
        </div>
        <div className="mt-4 grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="space-y-3">
            <div><label className={labelCls}>{t('Subject')}</label>
              <input className={inputCls} value={current.subject || ''}
                onChange={(e) => setTemplate('subject', e.target.value)} /></div>
            <div><label className={labelCls}>{t('Body')}</label>
              <textarea className={inputCls} rows={8} value={current.body || ''}
                onChange={(e) => setTemplate('body', e.target.value)} /></div>
            <button type="button" onClick={onSave} disabled={saving}
              className="rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white disabled:opacity-50">
              {t('Save template')}</button>
          </div>
          <div aria-label={t('Template preview')} className="overflow-hidden rounded-[20px] border border-[var(--eoh-hairline)] bg-white text-left shadow-sm">
            <div className="flex items-center gap-3 bg-gradient-to-r from-[#071a33] via-[#0a3a6b] to-[#007aff] px-5 py-4 text-white">
              <img src="/eyeofhorus-logo.png" alt="Cyverax Horus Shield" width={40} height={40} className="rounded-xl" />
              <div>
                <p className="text-base font-extrabold leading-tight">Cyverax Horus Shield</p>
                <p className="text-[11px] opacity-85">Cyverax Nova security console</p>
              </div>
            </div>
            <div className="space-y-2 px-5 py-4">
              <p className="text-sm font-bold text-slate-900">{current.subject || '—'}</p>
              {previewBody.split('\n').filter(Boolean).map((line, i) => (
                /^https?:\/\//.test(line.trim())
                  ? <p key={i}><span className="inline-block rounded-full bg-gradient-to-r from-[#007aff] to-[#00a6ff] px-4 py-2 text-xs font-bold text-white">Open Cyverax Horus Shield</span></p>
                  : <p key={i} className="text-[13px] leading-relaxed text-slate-700">{line}</p>
              ))}
              <p className="pt-2 text-[11px] text-slate-400">
                Sent by your Cyverax Horus Shield console. Severity 1–6 is handled by AI; severity 7+ escalates to Gustavo.
              </p>
            </div>
          </div>
        </div>
      </Card>
    </div>
  );
};

export const IntegrationsView: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'suite' | 'email' | 'ldaps' | 'saml' | 'jira' | 'chat' | 'syslog' | 'cloud'>('suite');

  // LDAPS Form State
  const [ldapsConfig, setLdapsConfig] = useState({
    serverUrl: '',
    port: '636',
    bindDn: '',
    bindPassword: '',
    baseDn: '',
    userSearchFilter: '',
    groupSearchFilter: '',
    sslMode: 'require_tls',
    syncSchedule: 'every_30m',
    enabled: false
  });

  const [testingLdaps, setTestingLdaps] = useState(false);
  const [ldapsTestResult, setLdapsTestResult] = useState<{ success: boolean; message: string; details?: any } | null>(null);

  // SAML Form State
  const [samlConfig, setSamlConfig] = useState({
    idpEntityId: '',
    ssoUrl: '',
    issuer: '',
    certificate: '',
    scimEnabled: false,
    enabled: false
  });
  const [testingSaml, setTestingSaml] = useState(false);
  const [samlTestResult, setSamlTestResult] = useState<{ success: boolean; message: string } | null>(null);

  // Jira State
  const [jiraConfig, setJiraConfig] = useState({
    siteUrl: '',
    userEmail: '',
    apiToken: '',
    projectKey: '',
    issueType: '',
    minAlertLevel: '12',
    autoTicket: false
  });
  const [testingJira, setTestingJira] = useState(false);
  const [jiraTestResult, setJiraTestResult] = useState<{ success: boolean; message: string } | null>(null);

  // Chat Webhooks State
  const [chatConfig, setChatConfig] = useState({
    slackWebhook: '',
    teamsWebhook: '',
    pagerdutyKey: '',
    minAlertLevel: '10',
    enabled: false
  });

  // Syslog State
  const [syslogConfig, setSyslogConfig] = useState({
    forwardHost: '',
    port: '514',
    protocol: 'TLS',
    format: 'RFC5424',
    enabled: false
  });

  const [cloudConfig, setCloudConfig] = useState({
    awsRoleArn: '',
    gcpSubscription: ''
  });
  const [emailConfig, setEmailConfig] = useState<any>({
    host: '', port: '587', secure: false, starttls: true,
    username: '', password: '', from: '', to: '', templates: {},
  });

  const [savedSuccess, setSavedSuccess] = useState<string | null>(null);
  const [isSaving, setIsSaving] = useState(false);

  // Fetch backend configurations on mount
  useEffect(() => {
    async function loadIntegrations() {
      try {
        const config = await api.getIntegrations();
        if (config) {
          if (config.ldaps) setLdapsConfig(prev => ({ ...prev, ...config.ldaps }));
          if (config.saml) setSamlConfig(prev => ({ ...prev, ...config.saml }));
          if (config.jira) setJiraConfig(prev => ({ ...prev, ...config.jira }));
          if (config.chat) setChatConfig(prev => ({ ...prev, ...config.chat }));
          if (config.syslog) setSyslogConfig(prev => ({ ...prev, ...config.syslog }));
          if (config.cloud) setCloudConfig(prev => ({ ...prev, ...config.cloud }));
          if (config.email) setEmailConfig((prev: any) => ({ ...prev, ...config.email }));
        }
      } catch (err) {
        console.error("Failed to load integrations config:", err);
      }
    }
    loadIntegrations();
  }, []);

  const handleTestLdaps = () => {
    setLdapsTestResult({
      success: false,
      message: ldapsConfig.serverUrl
        ? 'Server-side LDAPS connection test is not available yet. Save the configuration to store it.'
        : 'Configure integration first: enter an LDAPS server URL.'
    });
  };

  const handleTestSaml = async () => {
    // Real check against the SAML SP status endpoint: login is driven by
    // SAML_* server environment (entry point, IdP entity ID, signing
    // cert), not by the stored form below.
    setTestingSaml(true);
    try {
      const r = await fetch(apiUrl('/api/auth/saml/status'));
      const d = await r.json();
      setSamlTestResult({
        success: !!d.configured,
        message: d.configured
          ? `SAML SP login is configured on the server (${d.providerName}). SP metadata: /api/auth/saml/metadata`
          : 'SAML SP login is not configured on the server. Set SAML_ENTRY_POINT, SAML_IDP_ENTITY_ID and SAML_IDP_CERT in the server environment; the form below only stores reference values.',
      });
    } catch {
      setSamlTestResult({ success: false, message: 'Could not reach the SAML status endpoint.' });
    } finally {
      setTestingSaml(false);
    }
  };

  const handleTestJira = () => {
    setJiraTestResult({
      success: false,
      message: jiraConfig.siteUrl
        ? 'Server-side Jira connection test is not available yet. Save the configuration to store it.'
        : 'Configure integration first: enter the Jira site URL.'
    });
  };

  const handleSaveAll = async (moduleName: string) => {
    setIsSaving(true);
    try {
      await api.updateIntegrations({
        ldaps: ldapsConfig,
        saml: samlConfig,
        jira: jiraConfig,
        chat: chatConfig,
        syslog: syslogConfig,
        cloud: cloudConfig,
        email: emailConfig
      });
      setSavedSuccess(`${moduleName} integration settings saved.`);
      setTimeout(() => setSavedSuccess(null), 4000);
    } catch (err) {
      console.error("Failed to save integrations:", err);
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      
      <PageHeader title="Enterprise Integrations" />

      {savedSuccess && (
        <div className="p-4 bg-emerald-950/80 border border-emerald-500/50 rounded-xl text-emerald-200 text-xs font-semibold flex items-center justify-between shadow-lg animate-fade-in">
          <div className="flex items-center gap-2">
            <CheckCircle2 size={18} className="text-emerald-400" />
            <span>{savedSuccess}</span>
          </div>
          <button onClick={() => setSavedSuccess(null)} className="text-emerald-400 hover:text-white text-xs font-bold">{t('Dismiss')}</button>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="eoh-segmented inline-flex flex-wrap gap-1" role="group" aria-label={t('Integrations')}>
        {[
          { id: 'suite', label: 'Cyverax Nova Suite', icon: <Sparkles size={16} /> },
          { id: 'email', label: 'Email (SMTP)', icon: <Mail size={16} /> },
          { id: 'ldaps', label: 'Active Directory / LDAPS', icon: <Network size={16} /> },
          { id: 'saml', label: 'SAML 2.0 / Okta SSO', icon: <Lock size={16} /> },
          { id: 'jira', label: 'Jira & ITSM Sync', icon: <ExternalLink size={16} /> },
          { id: 'chat', label: 'Slack / Teams / PagerDuty', icon: <MessageSquare size={16} /> },
          { id: 'syslog', label: 'Syslog / CEF Forwarder', icon: <Radio size={16} /> },
          { id: 'cloud', label: 'AWS / GCP Cloud Connectors', icon: <Cpu size={16} /> },
        ].map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id as any)}
            aria-pressed={activeTab === tab.id}
            className="flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold whitespace-nowrap text-slate-600 dark:text-slate-300"
          >
            {tab.icon}
            <span>{tab.label}</span>
          </button>
        ))}
      </div>

      {activeTab === 'suite' && <SuitePanel />}
      {activeTab === 'email' && (
        <EmailPanel config={emailConfig} setConfig={setEmailConfig}
          onSave={() => handleSaveAll('Email')} saving={isSaving} />
      )}

      {/* TAB 1: LDAPS */}
      {activeTab === 'ldaps' && (
        <div className="eoh-glass-soft rounded-[20px] p-6 space-y-6 shadow-xs dark:shadow-xl">
          <div className="flex items-center justify-between border-b border-slate-200 dark:border-gray-800 pb-4">
            <div>
              <h2 className="text-lg font-bold text-slate-900 dark:text-white flex items-center gap-2">
                <Network className="text-indigo-600 dark:text-indigo-400" size={20} />
                LDAP / LDAPS Active Directory Configuration
              </h2>
              <p className="text-xs text-slate-500 dark:text-gray-400">Connect Cyverax Horus Shield to enterprise Active Directory or OpenLDAP for user authentication and role mapping over TLS/SSL.</p>
            </div>
            <label className="relative inline-flex items-center cursor-pointer">
              <input 
                type="checkbox" 
                checked={ldapsConfig.enabled} 
                onChange={(e) => setLdapsConfig(prev => ({ ...prev, enabled: e.target.checked }))}
                className="sr-only peer" 
              />
              <div className="w-11 h-6 bg-slate-200 dark:bg-gray-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-indigo-600"></div>
              <span className="ml-3 text-xs font-bold text-slate-700 dark:text-gray-300">{ldapsConfig.enabled ? 'LDAPS Active' : 'Disabled'}</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('Domain Controller Host (LDAPS URI)')}</label>
              <input
                type="text"
                value={ldapsConfig.serverUrl}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, serverUrl: e.target.value })}
                placeholder="ldaps://dc01.domain.com"
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
              <p className="text-[11px] text-slate-500 dark:text-gray-500 mt-1">{t('Must use secure')}<code className="text-indigo-600 dark:text-indigo-400">ldaps://</code> protocol for encrypted TLS transport.</p>
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('LDAPS Port')}</label>
              <input
                type="text"
                value={ldapsConfig.port}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, port: e.target.value })}
                placeholder="636"
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
              <p className="text-[11px] text-slate-500 dark:text-gray-500 mt-1">{t('Standard LDAPS port is 636 (or 3269 for Global Catalog SSL).')}</p>
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('Bind User DN')}</label>
              <input
                type="text"
                value={ldapsConfig.bindDn}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, bindDn: e.target.value })}
                placeholder="CN=SIEM-Service,OU=ServiceAccounts,DC=domain,DC=com"
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('Bind Password')}</label>
              <input
                type="password"
                value={ldapsConfig.bindPassword}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, bindPassword: e.target.value })}
                placeholder="••••••••••••••••"
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('Base Search DN')}</label>
              <input
                type="text"
                value={ldapsConfig.baseDn}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, baseDn: e.target.value })}
                placeholder="OU=Users,DC=domain,DC=com"
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('User Search Filter')}</label>
              <input
                type="text"
                value={ldapsConfig.userSearchFilter}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, userSearchFilter: e.target.value })}
                placeholder={t('(&(objectClass=user)(sAMAccountName={0}))')}
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('SSL/TLS Security Mode')}</label>
              <select
                value={ldapsConfig.sslMode}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, sslMode: e.target.value })}
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-semibold"
              >
                <option value="require_tls">{t('Require TLS 1.3/1.2 (Strict CA Verification)')}</option>
                <option value="start_tls">{t('STARTTLS on Port 389')}</option>
                <option value="allow_self_signed">{t('Allow Custom Internal Root CA')}</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-slate-500 dark:text-gray-400 mb-2">{t('Directory Sync Schedule')}</label>
              <select
                value={ldapsConfig.syncSchedule}
                onChange={(e) => setLdapsConfig({ ...ldapsConfig, syncSchedule: e.target.value })}
                className="w-full bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl px-4 py-2.5 text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 font-semibold"
              >
                <option value="every_15m">{t('Every 15 minutes')}</option>
                <option value="every_30m">{t('Every 30 minutes')}</option>
                <option value="every_1h">{t('Hourly')}</option>
                <option value="daily">{t('Daily Midnight Full Sync')}</option>
              </select>
            </div>
          </div>

          {/* Test Feedback Box */}
          {ldapsTestResult && (
            <div className={`p-4 rounded-xl border text-xs ${ldapsTestResult.success ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200' : 'bg-red-950/60 border-red-500/40 text-red-200'}`}>
              <div className="flex items-center gap-2 font-bold mb-1">
                {ldapsTestResult.success ? <CheckCircle2 size={18} className="text-emerald-400" /> : <XCircle size={18} className="text-red-400" />}
                <span>{ldapsTestResult.message}</span>
              </div>
              {ldapsTestResult.details && (
                <div className="mt-2 grid grid-cols-2 md:grid-cols-4 gap-2 text-[11px] font-mono bg-gray-950/60 p-2.5 rounded-lg border border-gray-800 text-gray-300">
                  <div>{t('Latency:')}<span className="text-emerald-400 font-bold">{ldapsTestResult.details.latency}</span></div>
                  <div>{t('Protocol:')}<span className="text-indigo-300">{ldapsTestResult.details.tlsVersion}</span></div>
                  <div>{t('Users Matched:')}<span className="text-white font-bold">{ldapsTestResult.details.usersFound}</span></div>
                  <div>{t('Groups Matched:')}<span className="text-white font-bold">{ldapsTestResult.details.groupsFound}</span></div>
                </div>
              )}
            </div>
          )}

          {/* Action Footer */}
          <div className="flex items-center justify-between pt-4 border-t border-gray-800">
            <button
              onClick={handleTestLdaps}
              disabled={testingLdaps}
              className="px-5 py-2.5 bg-gray-800 hover:bg-gray-700 text-white font-bold rounded-xl text-xs flex items-center gap-2 transition-colors border border-gray-700"
            >
              {testingLdaps ? <Loader2 size={16} className="animate-spin text-indigo-400" /> : <Zap size={16} className="text-indigo-400" />}
              <span>{t('Test LDAPS Connection')}</span>
            </button>

            <button
              onClick={() => handleSaveAll('Active Directory LDAPS')}
              className="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-bold rounded-xl text-xs shadow-lg shadow-indigo-600/30 flex items-center gap-2 transition-all"
            >
              <Check size={16} />
              <span>{t('Save LDAPS Configuration')}</span>
            </button>
          </div>
        </div>
      )}

      {/* TAB 2: SAML 2.0 / Okta */}
      {activeTab === 'saml' && (
        <div className="bg-gray-900 dark:bg-gray-900/90 border border-gray-800 dark:border-gray-800 rounded-2xl p-6 space-y-6 shadow-xl">
          <div className="flex items-center justify-between border-b border-gray-800 pb-4">
            <div>
              <h2 className="text-lg font-bold text-white flex items-center gap-2">
                <Lock className="text-indigo-400" size={20} />
                SAML 2.0 Single Sign-On (Okta / Azure AD / PingIdentity)
              </h2>
              <p className="text-xs text-gray-400">Enable Enterprise SAML 2.0 Identity Provider authentication for operator single sign-on.</p>
            </div>
            <label className="relative inline-flex items-center cursor-pointer">
              <input 
                type="checkbox" 
                checked={samlConfig.enabled} 
                onChange={(e) => setSamlConfig(prev => ({ ...prev, enabled: e.target.checked }))}
                className="sr-only peer" 
              />
              <div className="w-11 h-6 bg-gray-800 peer-focus:outline-none rounded-full peer peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-indigo-600"></div>
              <span className="ml-3 text-xs font-bold text-gray-300">{samlConfig.enabled ? 'SAML SSO Active' : 'Disabled'}</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Identity Provider Entity ID')}</label>
              <input
                type="text"
                value={samlConfig.idpEntityId}
                onChange={(e) => setSamlConfig({ ...samlConfig, idpEntityId: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Single Sign-On Service URL (ACS)')}</label>
              <input
                type="text"
                value={samlConfig.ssoUrl}
                onChange={(e) => setSamlConfig({ ...samlConfig, ssoUrl: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div className="md:col-span-2">
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('X.509 Identity Provider Public Certificate')}</label>
              <textarea
                rows={4}
                value={samlConfig.certificate}
                onChange={(e) => setSamlConfig({ ...samlConfig, certificate: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl p-3 text-xs font-mono text-indigo-300 focus:outline-none focus:border-indigo-500"
              />
            </div>
          </div>

          {samlTestResult && (
            <div className={`p-4 rounded-xl border text-xs font-semibold flex items-center gap-2 ${samlTestResult.success ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200' : 'bg-amber-950/60 border-amber-500/40 text-amber-200'}`}>
              {samlTestResult.success ? <CheckCircle2 size={18} className="text-emerald-400" /> : <AlertTriangle size={18} className="text-amber-400" />}
              <span>{samlTestResult.message}</span>
            </div>
          )}

          <div className="flex items-center justify-between pt-4 border-t border-gray-800">
            <button
              onClick={handleTestSaml}
              disabled={testingSaml}
              className="px-5 py-2.5 bg-gray-800 hover:bg-gray-700 text-white font-bold rounded-xl text-xs flex items-center gap-2 border border-gray-700"
            >
              {testingSaml ? <Loader2 size={16} className="animate-spin text-indigo-400" /> : <Zap size={16} className="text-indigo-400" />}
              <span>{t('Verify SAML Metadata')}</span>
            </button>

            <button
              onClick={() => handleSaveAll('SAML SSO')}
              className="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-bold rounded-xl text-xs shadow-lg shadow-indigo-600/30 flex items-center gap-2"
            >
              <Check size={16} />
              <span>{t('Save SAML Configuration')}</span>
            </button>
          </div>
        </div>
      )}

      {/* TAB 3: JIRA */}
      {activeTab === 'jira' && (
        <div className="bg-gray-900 dark:bg-gray-900/90 border border-gray-800 dark:border-gray-800 rounded-2xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-gray-800 pb-4">
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <ExternalLink className="text-indigo-400" size={20} />
              Jira Service Management & ITSM Sync
            </h2>
            <p className="text-xs text-gray-400">Automatically create Jira Incident tickets when Level 12+ security threats or critical vulnerabilities occur.</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Jira Cloud Site URL')}</label>
              <input
                type="text"
                value={jiraConfig.siteUrl}
                onChange={(e) => setJiraConfig({ ...jiraConfig, siteUrl: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Jira User Email')}</label>
              <input
                type="email"
                value={jiraConfig.userEmail}
                onChange={(e) => setJiraConfig({ ...jiraConfig, userEmail: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Jira API Token')}</label>
              <input
                type="password"
                value={jiraConfig.apiToken}
                onChange={(e) => setJiraConfig({ ...jiraConfig, apiToken: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Project Key & Issue Type')}</label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  value={jiraConfig.projectKey}
                  onChange={(e) => setJiraConfig({ ...jiraConfig, projectKey: e.target.value })}
                  placeholder="SEC"
                  className="bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono uppercase"
                />
                <input
                  type="text"
                  value={jiraConfig.issueType}
                  onChange={(e) => setJiraConfig({ ...jiraConfig, issueType: e.target.value })}
                  placeholder={t('Incident')}
                  className="bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
                />
              </div>
            </div>
          </div>

          {jiraTestResult && (
            <div className={`p-4 rounded-xl border text-xs font-semibold flex items-center gap-2 ${jiraTestResult.success ? 'bg-emerald-950/60 border-emerald-500/40 text-emerald-200' : 'bg-amber-950/60 border-amber-500/40 text-amber-200'}`}>
              {jiraTestResult.success ? <CheckCircle2 size={18} className="text-emerald-400" /> : <AlertTriangle size={18} className="text-amber-400" />}
              <span>{jiraTestResult.message}</span>
            </div>
          )}

          <div className="flex items-center justify-between pt-4 border-t border-gray-800">
            <button
              onClick={handleTestJira}
              disabled={testingJira}
              className="px-5 py-2.5 bg-gray-800 hover:bg-gray-700 text-white font-bold rounded-xl text-xs flex items-center gap-2 border border-gray-700"
            >
              {testingJira ? <Loader2 size={16} className="animate-spin text-indigo-400" /> : <Zap size={16} className="text-indigo-400" />}
              <span>{t('Test Jira REST API')}</span>
            </button>

            <button
              onClick={() => handleSaveAll('Jira ITSM')}
              className="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-bold rounded-xl text-xs shadow-lg shadow-indigo-600/30 flex items-center gap-2"
            >
              <Check size={16} />
              <span>{t('Save Jira Integration')}</span>
            </button>
          </div>
        </div>
      )}

      {/* TAB 4: CHAT & WEBHOOKS */}
      {activeTab === 'chat' && (
        <div className="bg-gray-900 dark:bg-gray-900/90 border border-gray-800 dark:border-gray-800 rounded-2xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-gray-800 pb-4">
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <MessageSquare className="text-indigo-400" size={20} />
              Alert Webhooks (Slack, MS Teams, PagerDuty)
            </h2>
            <p className="text-xs text-gray-400">{t('Configure webhook destinations for security event notifications.')}</p>
          </div>

          <div className="space-y-4">
            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Slack Incoming Webhook URL')}</label>
              <input
                type="text"
                value={chatConfig.slackWebhook}
                onChange={(e) => setChatConfig({ ...chatConfig, slackWebhook: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Microsoft Teams Connector Webhook')}</label>
              <input
                type="text"
                value={chatConfig.teamsWebhook}
                onChange={(e) => setChatConfig({ ...chatConfig, teamsWebhook: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('PagerDuty Integration Key')}</label>
              <input
                type="password"
                value={chatConfig.pagerdutyKey}
                onChange={(e) => setChatConfig({ ...chatConfig, pagerdutyKey: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>
          </div>

          <div className="flex items-center justify-end pt-4 border-t border-gray-800">
            <button
              onClick={() => handleSaveAll('Chat & Webhooks')}
              className="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-bold rounded-xl text-xs shadow-lg shadow-indigo-600/30 flex items-center gap-2"
            >
              <Check size={16} />
              <span>{t('Save Webhook Settings')}</span>
            </button>
          </div>
        </div>
      )}

      {/* TAB 5: SYSLOG */}
      {activeTab === 'syslog' && (
        <div className="bg-gray-900 dark:bg-gray-900/90 border border-gray-800 dark:border-gray-800 rounded-2xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-gray-800 pb-4">
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <Radio className="text-indigo-400" size={20} />
              Syslog & Log Forwarder Streamer
            </h2>
            <p className="text-xs text-gray-400">Stream parsed security logs in RFC5424 / CEF / LEEF format to external SIEM datalakes.</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Remote Syslog Collector Host')}</label>
              <input
                type="text"
                value={syslogConfig.forwardHost}
                onChange={(e) => setSyslogConfig({ ...syslogConfig, forwardHost: e.target.value })}
                className="w-full bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase text-gray-400 mb-2">{t('Syslog Port & Transport')}</label>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  value={syslogConfig.port}
                  onChange={(e) => setSyslogConfig({ ...syslogConfig, port: e.target.value })}
                  className="bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500 font-mono"
                />
                <select
                  value={syslogConfig.protocol}
                  onChange={(e) => setSyslogConfig({ ...syslogConfig, protocol: e.target.value })}
                  className="bg-gray-950 border border-gray-800 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-indigo-500"
                >
                  <option value="TLS">{t('TLS Encrypted')}</option>
                  <option value="TCP">{t('TCP')}</option>
                  <option value="UDP">{t('UDP')}</option>
                </select>
              </div>
            </div>
          </div>

          <div className="flex items-center justify-end pt-4 border-t border-gray-800">
            <button
              onClick={() => handleSaveAll('Syslog Streamer')}
              className="px-6 py-2.5 bg-indigo-600 hover:bg-indigo-500 text-white font-bold rounded-xl text-xs shadow-lg shadow-indigo-600/30 flex items-center gap-2"
            >
              <Check size={16} />
              <span>{t('Save Syslog Forwarder')}</span>
            </button>
          </div>
        </div>
      )}

      {/* TAB 6: CLOUD */}
      {activeTab === 'cloud' && (
        <div className="bg-gray-900 dark:bg-gray-900/90 border border-gray-800 dark:border-gray-800 rounded-2xl p-6 space-y-6 shadow-xl">
          <div className="border-b border-gray-800 pb-4">
            <h2 className="text-lg font-bold text-white flex items-center gap-2">
              <Cpu className="text-indigo-400" size={20} />
              Cloud Security Connectors (AWS CloudTrail / Google Cloud Audit)
            </h2>
            <p className="text-xs text-gray-400">Ingest cloud control plane audit events directly into Cyverax Horus Shield detection rules engine.</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="p-5 bg-gray-950 border border-gray-800 rounded-2xl space-y-3">
              <div className="flex items-center gap-2 font-bold text-white text-sm">
                <span className="w-3 h-3 rounded-full bg-amber-500"></span>
                <span>{t('AWS CloudTrail / GuardDuty Ingestion')}</span>
              </div>
              <p className="text-xs text-gray-400">{t('Ingest SQS / S3 CloudTrail log streams using cross-account IAM role assume.')}</p>
              <input
                type="text"
                value={cloudConfig.awsRoleArn}
                onChange={(e) => setCloudConfig(prev => ({ ...prev, awsRoleArn: e.target.value }))}
                placeholder="arn:aws:iam::<account-id>:role/<role-name>"
                className="w-full bg-gray-900 border border-gray-800 rounded-xl px-3 py-2 text-xs text-white font-mono"
              />
              <button onClick={() => handleSaveAll('AWS CloudTrail')} className="w-full py-2 bg-amber-600 hover:bg-amber-500 text-white font-bold rounded-xl text-xs">
                Save AWS Settings
              </button>
            </div>

            <div className="p-5 bg-gray-950 border border-gray-800 rounded-2xl space-y-3">
              <div className="flex items-center gap-2 font-bold text-white text-sm">
                <span className="w-3 h-3 rounded-full bg-blue-500"></span>
                <span>{t('Google Cloud Platform Audit Log Sink')}</span>
              </div>
              <p className="text-xs text-gray-400">Connect GCP Pub/Sub subscription to stream Stackdriver / Security Command Center logs.</p>
              <input
                type="text"
                value={cloudConfig.gcpSubscription}
                onChange={(e) => setCloudConfig(prev => ({ ...prev, gcpSubscription: e.target.value }))}
                placeholder="projects/<project>/subscriptions/<subscription>"
                className="w-full bg-gray-900 border border-gray-800 rounded-xl px-3 py-2 text-xs text-white font-mono"
              />
              <button onClick={() => handleSaveAll('GCP Audit Sink')} className="w-full py-2 bg-blue-600 hover:bg-blue-500 text-white font-bold rounded-xl text-xs">
                Save GCP Settings
              </button>
            </div>
          </div>
        </div>
      )}

    </div>
  );
};

export default IntegrationsView;

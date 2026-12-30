import React, { useCallback, useEffect, useState } from 'react';
import {
  Plus, RefreshCw, Trash2, Download, FileBarChart, CreditCard,
  Briefcase, CircleHelp, ShieldCheck, Sparkles, MonitorSmartphone,
  FileText, Keyboard, LifeBuoy,
} from 'lucide-react';
import { Card, PageHeader, LoadingState, EmptyState, Modal } from '../UI';
import { WorldAttackMap } from '../WorldAttackMap';
import AssetRegisterPanel from './AssetRegisterPanel';
import { api, authFetch } from '../../services/api';
import { t, useLanguage } from '../../services/i18n';
import { notify } from '../../services/toast';

// Phase 60 (v0.60.0): the mock sidebar's windows that previously had
// no top-level page — Cases, Assets, Threat Map, Reports, Billing,
// Help — as real windows on the existing real APIs. No fake rows:
// empty states say so, unconfigured billing says so, trial terms are
// the product terms (paid per-endpoint, exactly 2-month trial, no
// free tier, no 15-device lock in Horus).

const inputCls = 'w-full bg-white/70 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-xl px-3 py-2 text-sm text-slate-900 dark:text-white focus:outline-none';
const primaryCls = 'bg-indigo-600 hover:bg-indigo-700 text-white font-semibold px-4 py-2 rounded-full flex items-center gap-1.5 text-xs transition-all disabled:opacity-50';
const ghostCls = 'bg-white/60 dark:bg-white/10 hover:bg-white/90 dark:hover:bg-white/15 text-slate-800 dark:text-gray-100 font-semibold px-3.5 py-2 rounded-full flex items-center gap-1.5 text-xs border border-[var(--eoh-hairline)] transition-all disabled:opacity-50';

async function getJson(path: string): Promise<any> {
  const res = await authFetch(path);
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(body?.error || `${path} failed (${res.status})`);
  return body;
}
async function sendJson(path: string, method: string, payload: any): Promise<any> {
  const res = await authFetch(path, {
    method, headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload ?? {}),
  });
  const body = await res.json().catch(() => null);
  if (!res.ok) throw new Error(body?.error || `${path} failed (${res.status})`);
  return body;
}
async function download(path: string, filename: string): Promise<void> {
  const res = await authFetch(path);
  if (!res.ok) throw new Error((await res.json().catch(() => null))?.error || `Download failed (${res.status})`);
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

const Stat: React.FC<{ label: string; value: React.ReactNode; sub?: string }> = ({ label, value, sub }) => (
  <Card className="!p-5">
    <p className="text-[11px] font-bold uppercase tracking-[0.07em] text-slate-500 dark:text-slate-400">{t(label)}</p>
    <p className="mt-1 text-[28px] font-extrabold leading-none tracking-tight text-slate-900 dark:text-white">{value}</p>
    {sub && <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{sub}</p>}
  </Card>
);

const Shell: React.FC<{ title: string; subtitle: string; children: React.ReactNode; actions?: React.ReactNode }> =
  ({ title, subtitle, children, actions }) => (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title={title}>{actions}</PageHeader>
      <p className="-mt-3 text-sm text-slate-500 dark:text-slate-400">{t(subtitle)}</p>
      {children}
    </div>
  );

// ---------------------------------------------------------------- Cases
export const CasesView: React.FC = () => {
  useLanguage();
  const [cases, setCases] = useState<any[] | null>(null);
  const [error, setError] = useState('');
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ title: '', priority: 'MEDIUM', description: '' });
  const [filter, setFilter] = useState('all');

  const load = useCallback(async () => {
    try { setCases(await api.getCases()); setError(''); }
    catch (e: any) { setError(e?.message || t('Failed to load cases.')); setCases([]); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<any>, ok: string) => {
    try { await fn(); notify('success', ok); await load(); }
    catch (e: any) { notify('error', e?.message || t('Action failed.')); }
  };

  const rows = (cases || []).filter((c) =>
    filter === 'all' || String(c.status || '').toLowerCase().includes(filter));
  const open = (cases || []).filter((c) => !/closed|resolved/i.test(c.status || '')).length;

  return (
    <Shell title="Cases" subtitle="Analyst case management on live SOC cases."
      actions={<div className="flex gap-2">
        <button className={ghostCls} onClick={load}><RefreshCw size={14} />{t('Refresh')}</button>
        <button className={primaryCls} onClick={() => setCreating(true)}><Plus size={14} />{t('New Case')}</button>
      </div>}>
      {error && <Card className="!p-4 text-sm font-semibold text-red-600 dark:text-red-300">{error}</Card>}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Open cases" value={cases === null ? '…' : open} />
        <Stat label="Total cases" value={cases === null ? '…' : cases.length} />
        <Stat label="Critical / high" value={cases === null ? '…' :
          cases.filter((c) => /critical|high/i.test(c.priority || '') && !/closed|resolved/i.test(c.status || '')).length} />
        <Stat label="SLA breached" value={cases === null ? '…' :
          cases.filter((c) => c.slaBreached || c.sla?.breached).length} />
      </div>
      <Card>
        <div className="eoh-segmented mb-4 inline-flex gap-1" role="group" aria-label={t('Case filter')}>
          {['all', 'open', 'in_progress', 'escalated', 'resolved', 'closed'].map((f) => (
            <button key={f} type="button" aria-pressed={filter === f} onClick={() => setFilter(f)}
              className="px-3.5 py-1.5 text-xs font-semibold capitalize text-slate-600 dark:text-slate-300">
              {t(f === 'all' ? 'All' : f)}
            </button>
          ))}
        </div>
        {cases === null ? <LoadingState /> : rows.length === 0 ? (
          <EmptyState title={t('No cases here yet')}
            message={t('Cases created from SOC alerts or with New Case will appear here with their real status, owner and SLA.')} />
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-left text-sm text-slate-800 dark:text-gray-200"><thead><tr>{(['Case', 'Priority', 'Status', 'Owner', 'Created', 'Actions']).map((h: string) => <th key={h} scope="col" className="p-3">{t(h)}</th>)}</tr></thead><tbody className="divide-y divide-slate-100 dark:divide-white/5">
            {rows.map((c) => (
              <tr key={c.id}>
                <td className="p-3">
                  <p className="font-bold text-slate-900 dark:text-white">{c.title || '—'}</p>
                  <p className="font-mono text-[11px] text-slate-400">{c.id}</p>
                </td>
                <td className="p-3"><span className={`rounded-full px-2 py-0.5 text-[11px] font-bold ${
                  /critical/i.test(c.priority || '') ? 'bg-red-500/15 text-red-600 dark:text-red-300'
                  : /high/i.test(c.priority || '') ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                  : 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300'}`}>{c.priority || '—'}</span></td>
                <td className="p-3">
                  <select aria-label={t('Case status')} value={String(c.status || 'OPEN').toUpperCase()}
                    onChange={(e) => act(() => api.updateCase(c.id, { status: e.target.value }), t('Case updated.'))}
                    className="rounded-full border border-[var(--eoh-hairline)] bg-white/70 px-2.5 py-1 text-xs font-semibold dark:bg-white/10 dark:text-white">
                    {['OPEN', 'IN_PROGRESS', 'ESCALATED', 'RESOLVED', 'CLOSED'].map((s) =>
                      <option key={s} value={s}>{s}</option>)}
                  </select>
                </td>
                <td className="p-3 text-xs">{c.owner || '—'}</td>
                <td className="p-3 text-xs">{c.createdAt ? new Date(c.createdAt).toLocaleString() : '—'}</td>
                <td className="p-3">
                  <button type="button" aria-label={t('Delete case')} title={t('Delete case')}
                    onClick={() => { if (window.confirm(t('Delete this case?'))) act(() => api.deleteCase(c.id), t('Case deleted.')); }}
                    className="rounded-full p-1.5 text-slate-400 transition-colors hover:bg-red-500/10 hover:text-red-600">
                    <Trash2 size={15} />
                  </button>
                </td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </Card>
      <Modal isOpen={creating} onClose={() => setCreating(false)} title="New Case">
        <div className="space-y-3">
          <input className={inputCls} placeholder={t('Case title')} aria-label={t('Case title')}
            value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} />
          <select className={inputCls} aria-label={t('Priority')} value={form.priority}
            onChange={(e) => setForm({ ...form, priority: e.target.value })}>
            {['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
          <textarea className={inputCls} rows={3} placeholder={t('Description')} aria-label={t('Description')}
            value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
          <button className={`${primaryCls} w-full justify-center`} disabled={!form.title.trim()}
            onClick={() => act(async () => { await api.createCase(form); setCreating(false); setForm({ title: '', priority: 'MEDIUM', description: '' }); }, t('Case created.'))}>
            <Briefcase size={14} />{t('Create case')}
          </button>
        </div>
      </Modal>
    </Shell>
  );
};

// --------------------------------------------------------------- Assets
export const AssetsView: React.FC = () => {
  useLanguage();
  return (
    <Shell title="Assets" subtitle="Unified asset register — Sentinel endpoints, MDM, shadow IT and manual records, deduped live.">
      <AssetRegisterPanel />
    </Shell>
  );
};

// ----------------------------------------------------------- Threat Map
export const ThreatMapView: React.FC = () => {
  useLanguage();
  return (
    <Shell title="Threat Map" subtitle="Live attack activity from verified threat feeds only — an honest empty state when a feed is down.">
      <WorldAttackMap />
    </Shell>
  );
};

// -------------------------------------------------------------- Reports
export const ReportsView: React.FC = () => {
  useLanguage();
  const [data, setData] = useState<any | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try { setData(await getJson('/api/additions/reports')); setError(''); }
    catch (e: any) { setError(e?.message || t('Failed to load reports.')); }
  }, []);
  useEffect(() => { load(); }, [load]);

  const generate = async () => {
    setBusy(true);
    try {
      await sendJson('/api/additions/reports/generate', 'POST', {});
      notify('success', t('Report generated.')); await load();
    } catch (e: any) { notify('error', e?.message || t('Report generation failed.')); }
    finally { setBusy(false); }
  };

  const generated: any[] = data?.generated || [];
  const schedules: any[] = data?.schedules || [];
  return (
    <Shell title="Reports" subtitle="Generated security reports and delivery schedules for your clients."
      actions={<div className="flex gap-2">
        <button className={ghostCls} onClick={load}><RefreshCw size={14} />{t('Refresh')}</button>
        <button className={primaryCls} onClick={generate} disabled={busy}>
          <FileBarChart size={14} />{busy ? t('Generating…') : t('Generate report')}
        </button>
      </div>}>
      {error && <Card className="!p-4 text-sm font-semibold text-red-600 dark:text-red-300">{error}</Card>}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Generated reports" value={data === null ? '…' : generated.length} />
        <Stat label="Schedules" value={data === null ? '…' : schedules.length} />
        <Stat label="Formats" value="PDF · HTML" sub={t('plus Markdown, JSON and CSV')} />
        <Stat label="Latest" value={generated[0]?.createdAt
          ? new Date(generated[0].createdAt).toLocaleDateString() : '—'} />
      </div>
      <Card>
        <h3 className="mb-3 text-base font-bold text-slate-900 dark:text-white">{t('Generated reports')}</h3>
        {data === null ? <LoadingState /> : generated.length === 0 ? (
          <EmptyState title={t('No reports generated yet')}
            message={t('Generate a report and it will appear here for download in every format.')} />
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-left text-sm text-slate-800 dark:text-gray-200"><thead><tr>{(['Report', 'Client', 'Period', 'Generated', 'Download']).map((h: string) => <th key={h} scope="col" className="p-3">{t(h)}</th>)}</tr></thead><tbody className="divide-y divide-slate-100 dark:divide-white/5">
            {generated.map((r) => (
              <tr key={r.id}>
                <td className="p-3 font-mono text-xs">{r.id}</td>
                <td className="p-3 text-xs font-semibold">{r.client || '—'}</td>
                <td className="p-3 text-xs">{r.periodDays ? `${r.periodDays} ${t('days')}` : '—'}</td>
                <td className="p-3 text-xs">{r.createdAt ? new Date(r.createdAt).toLocaleString() : '—'}</td>
                <td className="p-3">
                  <div className="flex flex-wrap gap-1.5">
                    {['pdf', 'html', 'md', 'json', 'csv'].map((fmt) => (
                      <button key={fmt} type="button" className={ghostCls}
                        onClick={() => download(`/api/additions/reports/${r.id}.${fmt}`, `eyeofhorus-report-${r.id}.${fmt}`)
                          .catch((e) => notify('error', e.message))}>
                        <Download size={12} />{fmt.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </Card>
      <Card>
        <h3 className="mb-3 text-base font-bold text-slate-900 dark:text-white">{t('Delivery schedules')}</h3>
        {data === null ? <LoadingState /> : schedules.length === 0 ? (
          <EmptyState title={t('No report schedules')}
            message={t('Scheduled client report delivery is configured per client in Clients / SOC operations.')} />
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-left text-sm text-slate-800 dark:text-gray-200"><thead><tr>{(['Schedule', 'Cadence', 'Next run', 'Recipients']).map((h: string) => <th key={h} scope="col" className="p-3">{t(h)}</th>)}</tr></thead><tbody className="divide-y divide-slate-100 dark:divide-white/5">
            {schedules.map((s) => (
              <tr key={s.id}>
                <td className="p-3 text-xs font-semibold">{s.name || s.client || s.id}</td>
                <td className="p-3 text-xs capitalize">{s.cadence || '—'}</td>
                <td className="p-3 text-xs">{s.nextRunAt ? new Date(s.nextRunAt).toLocaleString() : '—'}</td>
                <td className="p-3 text-xs">{Array.isArray(s.recipients) ? s.recipients.join(', ') : (s.emailTo || '—')}</td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </Card>
    </Shell>
  );
};

// -------------------------------------------------------------- Billing
export const BillingView: React.FC = () => {
  useLanguage();
  const [status, setStatus] = useState<any | null>(null);
  const [invoices, setInvoices] = useState<any[] | null>(null);
  const [license, setLicense] = useState<any | null>(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    const [s, inv, lic] = await Promise.allSettled([
      getJson('/api/billing/status'),
      getJson('/api/billing/invoices'),
      getJson('/api/master/license-status'),
    ]);
    if (s.status === 'fulfilled') setStatus(s.value);
    if (inv.status === 'fulfilled') setInvoices(Array.isArray(inv.value) ? inv.value : []);
    if (lic.status === 'fulfilled') setLicense(lic.value);
    const failed = [s, inv, lic].find((r) => r.status === 'rejected') as PromiseRejectedResult | undefined;
    setError(failed ? String(failed.reason?.message || failed.reason) : '');
  }, []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn: () => Promise<any>, ok: string) => {
    try { await fn(); notify('success', ok); await load(); }
    catch (e: any) { notify('error', e?.message || t('Action failed.')); }
  };
  const devices = license?.devices || {};
  const trial = license?.trial || license?.license?.trial || null;

  return (
    <Shell title="Billing" subtitle="Paid per-endpoint licensing. Exactly a 2-month trial per client, then paid — no free tier."
      actions={<button className={ghostCls} onClick={load}><RefreshCw size={14} />{t('Refresh')}</button>}>
      {error && <Card className="!p-4 text-sm font-semibold text-red-600 dark:text-red-300">{error}</Card>}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Enrolled endpoints" value={license === null ? '…' : (devices.enrolled ?? '—')}
          sub={devices.limit != null ? `${t('License limit')} ${devices.limit}` : undefined} />
        <Stat label="License" value={<span className="text-lg capitalize">{license?.licenseStatus || license?.status || (license === null ? '…' : t('Not configured'))}</span>}
          sub={trial?.expiresAt ? `${t('Trial ends')} ${new Date(trial.expiresAt).toLocaleDateString()}` : undefined} />
        <Stat label="Outstanding" value={status === null ? '…' : `$${Number(status.outstandingUsd || 0).toFixed(2)}`}
          sub={status ? `${status.invoices ?? 0} ${t('invoices')} · ${status.pastDue ?? 0} ${t('past due')}` : undefined} />
        <Stat label="Payments" value={<span className="text-lg">{status === null ? '…' :
          status.paymentProcessing === 'stripe_configured' ? `Stripe (${status.stripeMode || ''})` : t('Not configured')}</span>} />
      </div>
      {status?.note && (
        <Card className="!p-4 text-sm text-slate-600 dark:text-slate-300">
          <CreditCard size={15} className="mr-2 inline text-[#007aff]" />{status.note}
        </Card>
      )}
      <Card>
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-base font-bold text-slate-900 dark:text-white">{t('Invoices')}</h3>
          <button className={primaryCls}
            onClick={() => act(() => sendJson('/api/billing/invoices', 'POST', {}), t('Invoice generated.'))}>
            <Plus size={14} />{t('Generate invoice')}
          </button>
        </div>
        {invoices === null ? <LoadingState /> : invoices.length === 0 ? (
          <EmptyState title={t('No invoices yet')}
            message={t('Invoices are generated from real enrolled-endpoint usage once a suite is assigned. Nothing is billed from invented counts.')} />
        ) : (
          <div className="overflow-x-auto"><table className="w-full text-left text-sm text-slate-800 dark:text-gray-200"><thead><tr>{(['Invoice', 'Period', 'Status', 'Total', 'Due', 'Actions']).map((h: string) => <th key={h} scope="col" className="p-3">{t(h)}</th>)}</tr></thead><tbody className="divide-y divide-slate-100 dark:divide-white/5">
            {invoices.map((inv) => (
              <tr key={inv.id}>
                <td className="p-3 font-mono text-xs font-bold">{inv.number || inv.id}</td>
                <td className="p-3 text-xs">{inv.period || '—'}</td>
                <td className="p-3"><span className={`rounded-full px-2 py-0.5 text-[11px] font-bold capitalize ${
                  inv.status === 'paid' ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                  : inv.status === 'past_due' ? 'bg-red-500/15 text-red-600 dark:text-red-300'
                  : 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300'}`}>{String(inv.status || '—').replace('_', ' ')}</span></td>
                <td className="p-3 text-xs font-bold">${Number(inv.totalUsd || 0).toFixed(2)}</td>
                <td className="p-3 text-xs">{inv.dueAt ? new Date(inv.dueAt).toLocaleDateString() : '—'}</td>
                <td className="p-3">
                  <div className="flex flex-wrap gap-1.5">
                    <button type="button" className={ghostCls}
                      onClick={() => download(`/api/billing/invoices/${inv.id}/pdf`, `invoice-${inv.number || inv.id}.pdf`)
                        .catch((e) => notify('error', e.message))}>
                      <Download size={12} />PDF
                    </button>
                    {inv.status !== 'paid' && inv.status !== 'void' && (
                      <button type="button" className={ghostCls}
                        onClick={() => act(() => sendJson(`/api/billing/invoices/${inv.id}/mark-paid`, 'POST', {}), t('Invoice marked paid.'))}>
                        {t('Mark paid')}
                      </button>
                    )}
                    {inv.status === 'draft' && (
                      <button type="button" className={ghostCls}
                        onClick={() => act(() => sendJson(`/api/billing/invoices/${inv.id}/finalize`, 'POST', {}), t('Invoice finalized.'))}>
                        {t('Finalize')}
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </Card>
    </Shell>
  );
};

// ----------------------------------------------------------------- Help
export const HelpView: React.FC<{ onNavigate?: (view: string) => void; version?: string }> =
  ({ onNavigate, version }) => {
    useLanguage();
    const go = (view: string) => () => onNavigate?.(view);
    const cards: { icon: React.ReactNode; title: string; body: string; view: string; cta: string }[] = [
      { icon: <MonitorSmartphone size={20} />, title: 'Endpoints / Sentinel',
        body: 'Enroll endpoints with the one-click Sentinel installer. Removal is console-only, from Endpoints / Sentinel — there is no local uninstall and no system optimizer.',
        view: 'agents', cta: 'Open Endpoints / Sentinel' },
      { icon: <Sparkles size={20} />, title: 'Oracle',
        body: 'Oracle AI answers about this Horus system only — its alerts, cases, assets and posture. It is not a ticketing system; HorusSupport owns tickets.',
        view: 'oracle', cta: 'Ask Oracle' },
      { icon: <ShieldCheck size={20} />, title: 'Compliance',
        body: 'Frameworks including FedRAMP, FERPA, COPPA and CIPA stay “Not assessed” until real evidence supports more. A label is never claimed as compliance.',
        view: 'compliance', cta: 'Open Compliance' },
      { icon: <CreditCard size={20} />, title: 'Licensing & trial',
        body: 'Paid per-endpoint. Each client gets exactly one 2-month trial, then converts to paid. There is no free tier and no 15-device lock in Horus.',
        view: 'billing', cta: 'Open Billing' },
      { icon: <FileText size={20} />, title: 'Terms & Conditions',
        body: 'The Eyeofhorus Terms & Conditions and license govern use of this console; abuse or misuse may bring legal repercussions under all available remedies.',
        view: 'myAccount', cta: 'My Account & terms' },
      { icon: <LifeBuoy size={20} />, title: 'Clients & support',
        body: 'Client workspaces, invites, reports and HorusSupport tickets live in Clients. Client admins manage only their own workspace and endpoints.',
        view: 'clientSoc', cta: 'Open Clients' },
    ];
    return (
      <Shell title="Help" subtitle="How this console works — every card opens the real window it describes.">
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {cards.map((c) => (
            <Card key={c.title} className="flex flex-col !p-5">
              <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-2xl bg-[#007aff]/10 text-[#007aff] dark:text-sky-300">
                {c.icon}
              </div>
              <h3 className="text-base font-bold text-slate-900 dark:text-white">{t(c.title)}</h3>
              <p className="mt-1 flex-1 text-sm leading-relaxed text-slate-500 dark:text-slate-400">{t(c.body)}</p>
              <button type="button" onClick={go(c.view)}
                className="mt-4 self-start text-sm font-bold text-[#007aff] hover:underline">
                {t(c.cta)} →
              </button>
            </Card>
          ))}
        </div>
        <Card className="!p-5">
          <h3 className="mb-3 flex items-center gap-2 text-base font-bold text-slate-900 dark:text-white">
            <Keyboard size={17} className="text-[#007aff]" />{t('Keyboard & appearance')}
          </h3>
          <div className="grid grid-cols-1 gap-3 text-sm text-slate-600 dark:text-slate-300 md:grid-cols-3">
            <p><kbd className="rounded-md border border-[var(--eoh-hairline)] bg-white/70 px-1.5 py-0.5 font-mono text-xs dark:bg-white/10">⌘K</kbd>{' '}
              {t('Focus global search (CVEs, rules, IPs, agents).')}</p>
            <p>{t('Appearance — Dark, Light or System — is in the top toolbar and applies to every window.')}</p>
            <p>{t('The sidebar collapse control sits next to the Eye of Horus name, top-left.')}
              {version ? ` ${t('Version')} ${version}.` : ''}</p>
          </div>
        </Card>
        <p className="flex items-center gap-2 text-xs text-slate-400">
          <CircleHelp size={14} />
          {t('Still stuck? Open a HorusSupport ticket from Clients — Oracle does not take tickets.')}
        </p>
      </Shell>
    );
  };

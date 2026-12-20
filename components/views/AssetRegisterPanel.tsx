import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Download, Upload, PlusCircle, RefreshCw, Save } from 'lucide-react';
import { Card } from '../UI';
import { Table } from '../Table';
import { t, useLanguage } from '../../services/i18n';
import { api, authFetch } from '../../services/api';

// Asset register (Phase 12): agents + MDM + shadow-IT unified live with
// manual/CSV records, identity-signal dedupe, owner/criticality/tags/
// lifecycle profiles, and stale flagging. Rendered inside the existing
// Agents / HORUS ASSETS view -- same design language, no new page.
const inputCls = 'bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-700 rounded-lg px-2 py-1 text-sm text-slate-800 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500';
const btnCls = 'bg-indigo-600 hover:bg-indigo-700 text-white font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 text-xs transition-colors disabled:opacity-50';
const ghostCls = 'bg-slate-100 dark:bg-gray-700 hover:bg-slate-200 dark:hover:bg-gray-600 text-slate-800 dark:text-gray-200 font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 text-xs border border-slate-200 dark:border-gray-600 transition-colors disabled:opacity-50';

const AssetRegisterPanel: React.FC = () => {
  useLanguage();
  const [data, setData] = useState<any | null>(null);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [query, setQuery] = useState('');
  const [source, setSource] = useState('');
  const [staleOnly, setStaleOnly] = useState(false);
  const [drafts, setDrafts] = useState<Record<string, any>>({});
  const [newAsset, setNewAsset] = useState({ name: '', ip: '', owner: '' });
  const [staleDays, setStaleDays] = useState('');
  const fileRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (query) params.set('q', query);
      if (source) params.set('source', source);
      if (staleOnly) params.set('stale', 'true');
      const d = await api.getAssetRegister(params.toString());
      setData(d); setError('');
      setStaleDays(String(d.staleAfterDays ?? 30));
    } catch (e: any) {
      setError(e?.message || t('Failed to load the asset register.'));
    }
  }, [query, source, staleOnly]);
  useEffect(() => { load(); }, [load]);

  const draftFor = (a: any) => drafts[a.id] || {
    owner: a.owner || '', criticality: a.criticality || 'unknown',
    tags: (a.tags || []).join(', '), lifecycleStatus: a.lifecycleStatus || 'unknown',
  };
  const setDraft = (a: any, patch: any) =>
    setDrafts({ ...drafts, [a.id]: { ...draftFor(a), ...patch } });

  const saveProfile = async (a: any) => {
    const d = draftFor(a);
    try {
      await api.updateAssetRegisterProfile(a.id, {
        owner: d.owner, criticality: d.criticality,
        tags: d.tags.split(',').map((x: string) => x.trim()).filter(Boolean),
        lifecycleStatus: d.lifecycleStatus,
      });
      setMessage(t('Asset profile saved.'));
      await load();
    } catch (e: any) { setError(e?.message || t('Save failed.')); }
  };

  const exportCsv = async () => {
    try {
      const res = await authFetch('/api/assets-register/export.csv');
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement('a');
      a.href = url; a.download = 'asset-register.csv';
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    } catch (e: any) { setError(e?.message || t('Export failed.')); }
  };

  const importCsv = async (file: File) => {
    try {
      const csv = await file.text();
      const r = await api.importAssetRegisterCsv(csv);
      setMessage(`${t('CSV import complete:')} ${r.created} ${t('created')}, ${r.updated} ${t('updated')}, ${r.skipped} ${t('skipped')}.`);
      await load();
    } catch (e: any) { setError(e?.message || t('Import failed.')); }
  };

  const addManual = async () => {
    try {
      await api.createAssetRegisterRecord(newAsset);
      setNewAsset({ name: '', ip: '', owner: '' });
      setMessage(t('Asset recorded.'));
      await load();
    } catch (e: any) { setError(e?.message || t('Save failed.')); }
  };

  const saveStaleDays = async () => {
    try {
      await api.setAssetRegisterStaleDays(Number(staleDays));
      setMessage(t('Stale threshold saved.'));
      await load();
    } catch (e: any) { setError(e?.message || t('Save failed.')); }
  };

  const summary = data?.summary;
  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-3 mb-2">
        <h3 className="font-bold text-slate-900 dark:text-white">{t('Asset Register')}</h3>
        <div className="flex flex-wrap gap-2">
          <button className={ghostCls} onClick={load}><RefreshCw size={14} />{t('Refresh')}</button>
          <button className={ghostCls} onClick={exportCsv}><Download size={14} />{t('Export CSV')}</button>
          <button className={ghostCls} onClick={() => fileRef.current?.click()}><Upload size={14} />{t('Import CSV')}</button>
          <input ref={fileRef} type="file" accept=".csv,text/csv" className="hidden"
            aria-label={t('Import CSV')}
            onChange={(e) => { const f = e.target.files?.[0]; if (f) importCsv(f); e.target.value = ''; }} />
        </div>
      </div>
      <p className="text-xs text-slate-500 dark:text-gray-400 mb-3">
        {t('Agents, MDM devices, and shadow-IT discoveries unified into one register, deduplicated by serial, machine ID, MAC, hostname, or IP. Set owner, criticality, tags, and lifecycle per asset; assets not seen within the stale threshold are flagged.')}
      </p>
      {summary && (
        <p className="text-xs font-semibold text-slate-700 dark:text-gray-300 mb-3">
          {summary.total} {t('assets')} · {summary.managed} {t('managed')} · {summary.unmanaged} {t('unmanaged')} · {summary.stale} {t('stale')} · {summary.deduped} {t('deduplicated')} · {summary.withoutOwner} {t('without owner')}
        </p>
      )}
      {error && <p className="text-xs font-semibold text-red-600 dark:text-red-400 mb-3">{error}</p>}
      {message && <p className="text-xs font-semibold text-emerald-600 dark:text-emerald-400 mb-3">{message}</p>}
      <div className="flex flex-wrap gap-2 items-center mb-3">
        <input className={inputCls} placeholder={t('Search assets…')} value={query}
          aria-label={t('Search assets…')} onChange={(e) => setQuery(e.target.value)} />
        <select className={inputCls} value={source} aria-label={t('Source')}
          onChange={(e) => setSource(e.target.value)}>
          <option value="">{t('All sources')}</option>
          <option value="agent">{t('Agent')}</option>
          <option value="mdm">MDM</option>
          <option value="shadow-it">{t('Shadow IT')}</option>
          <option value="manual">{t('Manual')}</option>
          <option value="csv-import">{t('CSV import')}</option>
        </select>
        <label className="text-xs font-semibold text-slate-700 dark:text-gray-300 flex items-center gap-1.5">
          <input type="checkbox" checked={staleOnly}
            onChange={(e) => setStaleOnly(e.target.checked)} />
          {t('Stale only')}
        </label>
        <span className="flex items-center gap-1.5 text-xs font-semibold text-slate-700 dark:text-gray-300">
          {t('Stale after (days)')}
          <input className={`${inputCls} w-20`} type="number" min={0} max={3650}
            value={staleDays} aria-label={t('Stale after (days)')}
            onChange={(e) => setStaleDays(e.target.value)} />
          <button className={ghostCls} onClick={saveStaleDays}>{t('Save')}</button>
        </span>
      </div>
      <Table
        headers={['Asset', 'Sources', 'Owner', 'Criticality', 'Tags', 'Lifecycle', 'Last Seen', 'Actions']}
        data={data?.assets || []}
        renderRow={(a: any) => {
          const d = draftFor(a);
          return (
            <tr key={a.id} className="border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50">
              <td className="p-3">
                <div className="font-semibold text-slate-900 dark:text-white">{a.name || a.hostname || '—'}</div>
                <div className="text-[11px] text-slate-500 dark:text-gray-400 font-mono">
                  {(a.identity?.ips || []).join(', ')}{(a.identity?.macs || []).length ? ` · ${a.identity.macs.join(', ')}` : ''}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-gray-400">
                  {a.os}{a.managed ? '' : ` · ${t('unmanaged')}`}
                  {a.deduped ? ` · ${t('deduplicated')} (${(a.dedupeSignals || []).join(', ')})` : ''}
                </div>
              </td>
              <td className="p-3 text-xs text-slate-700 dark:text-gray-300">
                {(a.sources || []).map((s: any) => s.source).join(', ')}
              </td>
              <td className="p-3">
                <input className={`${inputCls} w-32`} value={d.owner} aria-label={t('Owner')}
                  placeholder={t('Unassigned')}
                  onChange={(e) => setDraft(a, { owner: e.target.value })} />
              </td>
              <td className="p-3">
                <select className={inputCls} value={d.criticality} aria-label={t('Criticality')}
                  onChange={(e) => setDraft(a, { criticality: e.target.value })}>
                  {['critical', 'high', 'medium', 'low', 'unknown'].map((c) =>
                    <option key={c} value={c}>{t(c)}</option>)}
                </select>
              </td>
              <td className="p-3">
                <input className={`${inputCls} w-36`} value={d.tags} aria-label={t('Tags')}
                  placeholder={t('comma-separated')}
                  onChange={(e) => setDraft(a, { tags: e.target.value })} />
              </td>
              <td className="p-3">
                <select className={inputCls} value={d.lifecycleStatus} aria-label={t('Lifecycle')}
                  onChange={(e) => setDraft(a, { lifecycleStatus: e.target.value })}>
                  {['in-service', 'spare', 'maintenance', 'retired', 'decommissioned', 'unknown'].map((l) =>
                    <option key={l} value={l}>{t(l)}</option>)}
                </select>
              </td>
              <td className="p-3 text-xs text-slate-700 dark:text-gray-300">
                {a.lastSeenAt ? new Date(a.lastSeenAt).toLocaleString() : t('Never reported')}
                {a.stale?.isStale && (
                  <span className="ml-2 px-2 py-0.5 rounded bg-amber-100 dark:bg-amber-950/60 text-amber-800 dark:text-amber-300 font-bold">
                    {t('stale')}
                  </span>
                )}
              </td>
              <td className="p-3">
                <button className={btnCls} onClick={() => saveProfile(a)}>
                  <Save size={14} />{t('Save')}
                </button>
              </td>
            </tr>
          );
        }}
      />
      <div className="flex flex-wrap gap-2 items-center mt-3">
        <span className="text-xs font-bold text-slate-700 dark:text-gray-300">{t('Record an asset no source reports:')}</span>
        <input className={inputCls} placeholder={t('Asset name')} value={newAsset.name}
          aria-label={t('Asset name')}
          onChange={(e) => setNewAsset({ ...newAsset, name: e.target.value })} />
        <input className={inputCls} placeholder={t('IP Address')} value={newAsset.ip}
          aria-label={t('IP Address')}
          onChange={(e) => setNewAsset({ ...newAsset, ip: e.target.value })} />
        <input className={inputCls} placeholder={t('Owner')} value={newAsset.owner}
          aria-label={t('Owner')}
          onChange={(e) => setNewAsset({ ...newAsset, owner: e.target.value })} />
        <button className={btnCls} disabled={!newAsset.name.trim()} onClick={addManual}>
          <PlusCircle size={14} />{t('Add asset')}
        </button>
      </div>
      {data?.limits && (
        <p className="text-[11px] text-slate-400 dark:text-gray-500 mt-3">{data.limits}</p>
      )}
    </Card>
  );
};

export default AssetRegisterPanel;

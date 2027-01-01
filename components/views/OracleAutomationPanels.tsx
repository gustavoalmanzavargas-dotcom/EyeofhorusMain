import React, { useCallback, useEffect, useState } from 'react';
import { api } from '../../services/api';
import { t } from '../../services/i18n';

// Phase 67 panels. Mobile-first: approvals and tier status stack first,
// every control is a >=40px touch target, tables become cards. Desktop
// keeps the approved glass design; nothing here restyles the shell.
const btn = 'min-h-[40px] px-3.5 py-2 rounded-xl text-xs font-bold bg-indigo-600 hover:bg-indigo-500 text-white disabled:opacity-50';
const btnGhost = 'min-h-[40px] px-3.5 py-2 rounded-xl text-xs font-bold bg-slate-100 dark:bg-gray-800 text-slate-800 dark:text-gray-100 border border-slate-200 dark:border-gray-700 disabled:opacity-50';
const card = 'p-4 rounded-2xl border border-slate-200 dark:border-gray-800 bg-slate-50 dark:bg-gray-950 space-y-2';
const gib = (n: number) => `${(n / 1024 ** 3).toFixed(1)} GiB`;

export const OracleModelPanel: React.FC = () => {
  const [status, setStatus] = useState<any>(null);
  const [catalog, setCatalog] = useState<any>(null);
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState('');
  const load = useCallback(async () => {
    try {
      const [s, c] = await Promise.all([api.getOracleAiStatus(), api.getOracleModels()]);
      setStatus(s); setCatalog(c);
    } catch (e: any) { setMsg(e?.message || 'Oracle status failed'); }
  }, []);
  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (status?.download?.state !== 'downloading') return;
    const id = setInterval(load, 3000);
    return () => clearInterval(id);
  }, [status?.download?.state, load]);
  const act = async (label: string, fn: () => Promise<any>) => {
    setBusy(label); setMsg('');
    try { const r = await fn(); setMsg(r?.note || r?.reason || 'Done'); await load(); }
    catch (e: any) { setMsg(e?.message || 'Failed'); }
    finally { setBusy(''); }
  };
  if (!status) return <div className={card}><p className="text-xs">{t('Loading Oracle AI status…')}</p></div>;
  const r = status.resources || {};
  return (
    <section className="eoh-glass-soft rounded-[20px] p-5 space-y-4" aria-label="Oracle AI model">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-black uppercase tracking-wider">{t('Oracle AI model')}</h3>
        <span className="px-2.5 py-1 rounded-full text-[11px] font-bold bg-indigo-100 dark:bg-indigo-950 text-indigo-800 dark:text-indigo-200">
          {status.tierLabel}
        </span>
        <span className="text-[11px] text-slate-500 dark:text-gray-400">
          RAM {gib(r.ramTotalBytes || 0)} total / {gib(r.ramAvailableBytes || 0)} available
          {r.gpus?.length ? ` · GPU ${r.gpus.map((g: any) => `${g.name} ${gib(g.vramFreeBytes)} free`).join(', ')}` : ' · no GPU detected'}
        </span>
      </div>
      <p className="text-xs text-slate-600 dark:text-gray-300">{status.reason}</p>
      <p className="text-[11px] text-slate-500 dark:text-gray-400">{status.severityPolicy}</p>
      {status.download?.state === 'downloading' && (
        <p className="text-xs font-bold">{t('Downloading')} {status.download.modelId}: {gib(status.download.receivedBytes)} / {gib(status.download.totalBytes)}</p>
      )}
      {msg && <p className="text-xs font-bold text-indigo-600 dark:text-indigo-300">{msg}</p>}
      <div className="flex flex-wrap gap-2 items-center">
        <label className="text-xs font-bold">{t('Mode')}
          <select aria-label="Oracle AI mode" className="ml-2 min-h-[40px] rounded-xl border border-slate-300 dark:border-gray-700 bg-white dark:bg-gray-900 px-2 text-xs"
            value={status.mode}
            onChange={(e) => act('mode', () => api.setOracleAiConfig(e.target.value, status.selectedModelId))}>
            <option value="auto">Auto (GPU → RAM → Basic)</option>
            <option value="basic">Basic only</option>
            <option value="gpu">GPU only</option>
            <option value="ram">RAM only</option>
          </select>
        </label>
        <button className={btnGhost} disabled={!!busy}
          onClick={() => act('recheck', () => api.recheckOracleAi())}>{t('Re-check hardware')}</button>
        {catalog?.recommendedModelId && catalog.recommendedModelId !== status.selectedModelId && (
          <button className={btn} disabled={!!busy}
            onClick={() => act('best', () => api.setOracleAiConfig('auto', catalog.recommendedModelId))}>
            {t('Use best fit')}: {catalog.recommendedModelId}
          </button>
        )}
      </div>
      {catalog?.recommendedReason && <p className="text-[11px] text-slate-500 dark:text-gray-400">{catalog.recommendedReason}</p>}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
        {(catalog?.models || []).map((m: any) => (
          <article key={m.id} className={card}>
            <div className="flex items-start justify-between gap-2">
              <h4 className="text-xs font-black">{m.name} <span className="font-mono font-normal">{m.quant}</span></h4>
              {m.selected && <span className="text-[10px] font-bold px-2 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-200">{t('Selected')}</span>}
            </div>
            <p className="text-[11px] text-slate-500 dark:text-gray-400">
              {m.family} · {m.paramsB}B · {(m.bytes / 1e9).toFixed(2)} GB download ·
              fit: {m.fit.tier === 'basic' ? t('does not fit this hardware') : m.fit.tier.toUpperCase()}
              {m.downloaded ? ` · ${t('downloaded')}` : ''}
            </p>
            <p className="text-[11px]">{m.notes}</p>
            <p className="text-[11px] text-slate-500 dark:text-gray-400">
              {t('License')}: <a className="underline" href={m.licenseUrl} target="_blank" rel="noreferrer">{m.license}</a>
              {m.licenseClass === 'acceptance-required'
                ? (m.licenseAccepted ? ` · ${t('accepted')}` : ` · ${t('acceptance required before download')}`)
                : ` · ${t('permissive')}`}
            </p>
            <p className="text-[10px] font-mono break-all text-slate-400">SHA-256 {m.sha256}</p>
            {m.attribution && <p className="text-[10px] text-slate-500">{m.attribution}</p>}
            <div className="flex flex-wrap gap-2 pt-1">
              {!m.selected && (
                <button className={btnGhost} disabled={!!busy}
                  onClick={() => act(m.id, () => api.setOracleAiConfig(status.mode, m.id))}>{t('Select')}</button>
              )}
              {m.licenseClass === 'acceptance-required' && !m.licenseAccepted && (
                <button className={btn} disabled={!!busy}
                  onClick={() => act(m.id, () => api.acceptOracleLicense(m.id))}>
                  {t('I accept the')} {m.license}
                </button>
              )}
              {!m.downloaded && (
                <button className={btn} disabled={!!busy
                  || (m.licenseClass === 'acceptance-required' && !m.licenseAccepted)}
                  onClick={() => act(m.id, () => api.downloadOracleModel(m.id))}>
                  {t('Download')} ({(m.bytes / 1e9).toFixed(2)} GB)
                </button>
              )}
            </div>
          </article>
        ))}
      </div>
      <p className="text-[11px] text-slate-500 dark:text-gray-400">
        {t('Models download from the pinned upstream revision and are SHA-256 verified. Horus never bundles or redistributes weights; basic Oracle works with no model.')}
      </p>
    </section>
  );
};

export const AutomationPanel: React.FC = () => {
  const [automations, setAutomations] = useState<any[]>([]);
  const [approvals, setApprovals] = useState<any[]>([]);
  const [runs, setRuns] = useState<any[]>([]);
  const [ask, setAsk] = useState('');
  const [draft, setDraft] = useState<any>(null);
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState('');
  const load = useCallback(async () => {
    try {
      const [a, ap, r] = await Promise.all([
        api.getAutomations(), api.getApprovals(), api.getAutomationRuns()]);
      setAutomations(a.automations || []);
      setApprovals((ap.approvals || []).filter((x: any) => x.status === 'pending'));
      setRuns(r.runs || []);
    } catch (e: any) { setMsg(e?.message || 'Automation load failed'); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const act = async (label: string, fn: () => Promise<any>) => {
    setBusy(label); setMsg('');
    try { const r = await fn(); setMsg(r?.note || r?.run?.status || 'Done'); await load(); return r; }
    catch (e: any) { setMsg(e?.message || 'Failed'); }
    finally { setBusy(''); }
  };
  return (
    <section className="space-y-5" aria-label="Automation builder">
      {approvals.length > 0 && (
        <div className="eoh-glass-soft rounded-[20px] p-5 space-y-3 order-first">
          <h3 className="text-sm font-black uppercase tracking-wider">
            {t('Approvals waiting')} ({approvals.length})
          </h3>
          {approvals.map((a) => (
            <article key={a.id} className={card}>
              <p className="text-xs font-bold">
                {(a.severity ?? 0) >= 7 ? '⚠ ' : ''}{a.label} — {a.automationName}
                {a.severity != null ? ` · severity ${a.severity}` : ''}
              </p>
              <p className="text-xs">{a.summary}</p>
              <p className="text-[11px] text-slate-500">
                {a.payload?.host ? `${a.payload.host} · ` : ''}{a.payload?.srcip || ''}
                {' · '}{t('expires')} {new Date(a.expiresAt).toLocaleString()}
              </p>
              <div className="flex gap-2">
                <button className={btn} disabled={!!busy}
                  onClick={() => act(a.id, () => api.decideApproval(a.id, true))}>{t('Approve')}</button>
                <button className={btnGhost} disabled={!!busy}
                  onClick={() => act(a.id, () => api.decideApproval(a.id, false))}>{t('Reject')}</button>
              </div>
            </article>
          ))}
        </div>
      )}

      <div className="eoh-glass-soft rounded-[20px] p-5 space-y-3">
        <h3 className="text-sm font-black uppercase tracking-wider">{t('Create automation with AI')}</h3>
        <p className="text-xs text-slate-500 dark:text-gray-400">
          {t('Describe what you need. Oracle drafts it; you review, dry-run, and publish. Severity 7+ actions always ask you first.')}
        </p>
        <div className="flex flex-col sm:flex-row gap-2">
          <input aria-label="Automation ask" value={ask} onChange={(e) => setAsk(e.target.value)}
            placeholder={t('When a phishing alert hits, open a case, notify me, isolate if severity is high')}
            className="flex-1 min-h-[44px] rounded-xl border border-slate-300 dark:border-gray-700 bg-white dark:bg-gray-900 px-3 text-xs" />
          <button className={btn} disabled={!!busy || !ask.trim()}
            onClick={async () => { const r = await act('draft', () => api.aiDraftAutomation(ask)); if (r) setDraft(r); }}>
            {t('Draft with AI')}
          </button>
        </div>
        {draft && (
          <div className={card}>
            <p className="text-xs font-bold">{draft.def.name} <span className="font-normal">({draft.method})</span></p>
            <ol className="text-xs list-decimal ml-4 space-y-1">
              {draft.def.nodes.map((n: any) => (
                <li key={n.id}><span className="font-mono">{n.type}</span>
                  {n.approval ? ` · ${n.approval}` : ''}</li>
              ))}
            </ol>
            {(draft.explanation || []).map((x: string, i: number) =>
              <p key={i} className="text-[11px] text-slate-500">{x}</p>)}
            {(draft.validation?.gateSummary || []).map((x: string, i: number) =>
              <p key={`g${i}`} className="text-[11px] font-bold">{x}</p>)}
            <button className={btn} disabled={!!busy || !draft.validation?.ok}
              onClick={async () => {
                const r = await act('save', () => api.createAutomation(draft.def, true));
                if (r) setDraft(null);
              }}>{t('Save as draft')}</button>
          </div>
        )}
        {msg && <p className="text-xs font-bold text-indigo-600 dark:text-indigo-300">{msg}</p>}
      </div>

      <div className="eoh-glass-soft rounded-[20px] p-5 space-y-3">
        <h3 className="text-sm font-black uppercase tracking-wider">{t('Automations')}</h3>
        {automations.length === 0 && (
          <p className="text-xs text-slate-400 italic">{t('No automations yet — draft one above.')}</p>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {automations.map((a) => (
            <article key={a.id} className={card}>
              <p className="text-xs font-bold">{a.name}
                {a.aiDrafted ? ` · ${t('AI-drafted')}` : ''}</p>
              <p className="text-[11px] text-slate-500">
                {(a.publishedDef || a.draftDef)?.trigger?.type} · draft v{a.draftVersion}
                {a.publishedVersion ? ` · published v${a.publishedVersion}` : ` · ${t('unpublished')}`}
                {a.enabled ? ` · ${t('enabled')}` : ` · ${t('disabled')}`}
                {a.lastRun ? ` · ${t('last run')} ${a.lastRun.status}` : ''}
              </p>
              <p className="text-[11px] font-mono">
                {((a.publishedDef || a.draftDef)?.nodes || []).map((n: any) => n.type).join(' → ')}
              </p>
              <div className="flex flex-wrap gap-2">
                <button className={btnGhost} disabled={!!busy}
                  onClick={() => act(a.id, () => api.automationAction(a.id, 'dry-run'))}>{t('Dry-run')}</button>
                <button className={btnGhost} disabled={!!busy}
                  onClick={() => act(a.id, () => api.automationAction(a.id, 'publish'))}>{t('Publish')}</button>
                <button className={btnGhost} disabled={!!busy || !a.publishedVersion}
                  onClick={() => act(a.id, () => api.automationAction(a.id, 'enable', { enabled: !a.enabled }))}>
                  {a.enabled ? t('Disable') : t('Enable')}
                </button>
                <button className={btn} disabled={!!busy || !a.publishedVersion}
                  onClick={() => act(a.id, () => api.automationAction(a.id, 'run'))}>{t('Run now')}</button>
              </div>
            </article>
          ))}
        </div>
        {runs.length > 0 && (
          <div className="space-y-1">
            <h4 className="text-xs font-black uppercase">{t('Recent runs')}</h4>
            {runs.slice(0, 10).map((r) => (
              <p key={r.id} className="text-[11px] font-mono">
                {new Date(r.startedAt).toLocaleString()} · {r.automationName} · {r.status}
                {r.dryRun ? ' · dry-run' : ''}{r.severity != null ? ` · sev ${r.severity}` : ''}
              </p>
            ))}
          </div>
        )}
      </div>
    </section>
  );
};

export const OracleTasksPanel: React.FC = () => {
  const [tasks, setTasks] = useState<any[]>([]);
  const [goal, setGoal] = useState('');
  const [busy, setBusy] = useState(false);
  const load = useCallback(async () => {
    try { setTasks((await api.getOracleTasks()).tasks || []); } catch { /* panel optional */ }
  }, []);
  useEffect(() => { load(); }, [load]);
  return (
    <section className="eoh-glass-soft rounded-[20px] p-5 space-y-3" aria-label="Oracle agent tasks">
      <h3 className="text-sm font-black uppercase tracking-wider">{t('Oracle agent tasks')}</h3>
      <div className="flex flex-col sm:flex-row gap-2">
        <input aria-label="Oracle task goal" value={goal} onChange={(e) => setGoal(e.target.value)}
          placeholder={t('Investigate the latest critical alerts and propose containment')}
          className="flex-1 min-h-[44px] rounded-xl border border-slate-300 dark:border-gray-700 bg-white dark:bg-gray-900 px-3 text-xs" />
        <button className={btn} disabled={busy || !goal.trim()} onClick={async () => {
          setBusy(true);
          try { await api.createOracleTask(goal); setGoal(''); await load(); }
          finally { setBusy(false); }
        }}>{t('Run task')}</button>
      </div>
      {tasks.slice(0, 5).map((task) => (
        <article key={task.id} className={card}>
          <p className="text-xs font-bold">{task.goal} · {task.status} · {task.tier}</p>
          <p className="text-[11px] text-slate-500">{task.note}</p>
          <p className="text-xs whitespace-pre-line max-h-40 overflow-y-auto">{task.result}</p>
        </article>
      ))}
    </section>
  );
};

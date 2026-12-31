import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity, AlertTriangle, Database, Pause, Play, RefreshCw, Search,
  Server, ShieldAlert, Terminal,
} from 'lucide-react';
import { PageHeader, Card, KpiCard, EmptyState } from '../UI';
import { api } from '../../services/api';
import { t } from '../../services/i18n';

// Horus SIEM monitoring (phase 55, Gustavo): the SOC queue is criteria /
// incident / case work only — this is the SIEM side: live log/event
// stream, sources, search/HQL, dashboards, alerts and ingestion health.
// Every number comes from the real HSC event store, security alerts and
// ingestion counters; empty means nothing has been ingested yet.

const sevOf = (e: any): number => Number(e?.event?.severity ?? e?.risk?.severity ?? e?.level ?? 0);
const timeOf = (e: any): string => e?.timestamp || e?.event?.time || e?.time || '';
const hostOf = (e: any): string => e?.host?.name || e?.agentName || e?.agent || '—';
const actionOf = (e: any): string =>
  e?.event?.action || e?.ruleDescription || e?.rule || e?.message || e?.description || 'event';
const sourceOf = (e: any): string =>
  e?.ingestionSource || e?.event?.dataset || e?.event?.category || e?.source || 'unknown';

function Bars({ title, rows }: { title: string; rows: [string, number][] }) {
  const max = Math.max(1, ...rows.map((r) => r[1]));
  return (
    <div>
      <div className="text-[11px] font-extrabold uppercase tracking-wider text-slate-500 dark:text-gray-400 mb-2">{title}</div>
      {rows.length === 0
        ? <div className="text-xs text-slate-500 dark:text-gray-400">{t('No events yet — nothing ingested.')}</div>
        : rows.slice(0, 8).map(([label, n]) => (
          <div key={label} className="flex items-center gap-2 py-0.5 text-xs">
            <span className="w-36 truncate text-slate-600 dark:text-gray-300" title={label}>{label}</span>
            <span className="flex-1 h-2 rounded bg-slate-100 dark:bg-gray-800 overflow-hidden">
              <span className="block h-full bg-indigo-500" style={{ width: `${Math.round((n / max) * 100)}%` }} />
            </span>
            <span className="w-10 text-right font-semibold">{n}</span>
          </div>))}
    </div>
  );
}

export const HorusSiemView: React.FC = () => {
  const [events, setEvents] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [health, setHealth] = useState<any>(null);
  const [live, setLive] = useState(true);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('all');
  const [error, setError] = useState<string | null>(null);
  const [lastSuccessAt, setLastSuccessAt] = useState<number>(0);
  const [lastAttemptFailed, setLastAttemptFailed] = useState(false);
  const [, setTick] = useState(0);
  const [hql, setHql] = useState('FROM endpoint.events\n| SORT timestamp DESC\n| LIMIT 50');
  const [hqlResult, setHqlResult] = useState<any>(null);
  const [hqlBusy, setHqlBusy] = useState(false);
  const [selected, setSelected] = useState<any>(null);
  const timer = useRef<any>(null);

  // Phase 62 honest-live: never swallow a failed fetch. LIVE only
  // when the events pipe actually answered within 2 poll intervals;
  // otherwise CONNECTING / STALE / UNREACHABLE, keeping last good data.
  const load = useCallback(async () => {
    const [evts, alts, h] = await Promise.allSettled([
      api.getHscEvents({ limit: 200 }),
      api.getSecurityEvents(),
      api.getDataHealth(),
    ]);
    const failed: string[] = [];
    if (evts.status === 'fulfilled') {
      setEvents(Array.isArray(evts.value) ? evts.value : []);
      setLastSuccessAt(Date.now()); setLastAttemptFailed(false);
    } else { failed.push('events'); setLastAttemptFailed(true); }
    if (alts.status === 'fulfilled') setAlerts(Array.isArray(alts.value) ? alts.value : []);
    else failed.push('alerts');
    if (h.status === 'fulfilled') setHealth(h.value);
    else failed.push('ingestion health');
    setError(failed.length
      ? `Could not load ${failed.join(', ')} — showing last good data, not live.`
      : null);
  }, []);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!live) return undefined;
    timer.current = setInterval(load, 5000);
    return () => clearInterval(timer.current);
  }, [live, load]);
  useEffect(() => { const id = setInterval(() => setTick((n) => n + 1), 1000); return () => clearInterval(id); }, []);
  const liveState = !live ? 'PAUSED'
    : lastAttemptFailed ? 'UNREACHABLE'
    : !lastSuccessAt ? 'CONNECTING…'
    : Date.now() - lastSuccessAt <= 10000
      ? (events.length === 0 ? 'LIVE · no events yet' : 'LIVE · refreshes every 5s')
      : 'STALE';

  const filtered = useMemo(() => events.filter((e) => {
    if (severity !== 'all' && sevOf(e) < Number(severity)) return false;
    if (!search.trim()) return true;
    return JSON.stringify(e).toLowerCase().includes(search.trim().toLowerCase());
  }), [events, search, severity]);

  const countBy = (fn: (e: any) => string): [string, number][] => {
    const m = new Map<string, number>();
    for (const e of events) m.set(fn(e), (m.get(fn(e)) || 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  };
  const byCategory = useMemo(() => countBy((e) => e?.event?.category || 'uncategorized'), [events]);
  const byHost = useMemo(() => countBy(hostOf), [events]);
  const bySeverity = useMemo(() => countBy((e) => `level ${sevOf(e)}`)
    .sort((a, b) => Number(b[0].split(' ')[1]) - Number(a[0].split(' ')[1])), [events]);
  const hourly = useMemo(() => {
    const buckets = new Map<string, number>();
    for (const e of events) {
      const d = new Date(timeOf(e));
      if (Number.isNaN(d.getTime())) continue;
      const k = `${String(d.getHours()).padStart(2, '0')}:00`;
      buckets.set(k, (buckets.get(k) || 0) + 1);
    }
    return [...buckets.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [events]);

  const sources: any[] = health?.sources || [];
  const counters = health?.counters || {};
  const runHql = async () => {
    setHqlBusy(true);
    try { setHqlResult(await api.executeHqlQuery(hql)); }
    catch (e: any) { setHqlResult({ error: e?.message || 'HQL failed' }); }
    finally { setHqlBusy(false); }
  };
  const hqlRows: any[] = hqlResult?.rows || hqlResult?.results || hqlResult?.events || [];

  const stat = (label: string, value: React.ReactNode, sub?: string) => (
    <KpiCard label={label} value={value} sub={sub} />
  );

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS SIEM">
        <div className="flex items-center gap-2">
          <span className="text-xs text-slate-500 dark:text-gray-400">
            {lastSuccessAt ? `${t('Updated')} ${new Date(lastSuccessAt).toLocaleTimeString()}` : t('Not updated yet')}
          </span>
          <button type="button" onClick={() => setLive(!live)}
            className="eoh-glass-soft flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-bold text-slate-700 hover:text-[#007aff] dark:text-slate-200">
            {live ? <Pause size={14} /> : <Play size={14} />}
            {live ? t('Pause live stream') : t('Resume live stream')}
          </button>
          <button type="button" onClick={load} aria-label={t('Refresh')}
            className="eoh-glass-soft rounded-full p-2 text-slate-700 hover:text-[#007aff] dark:text-slate-200">
            <RefreshCw size={14} />
          </button>
        </div>
      </PageHeader>
      {error && (
        <div className="flex items-center gap-2 text-sm text-red-600 dark:text-red-400">
          <AlertTriangle size={16} /> {error}
        </div>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {stat(t('Events in stream'), events.length,
          health ? `${health.storedEvents ?? events.length} ${t('stored')}` : undefined)}
        {stat(t('Alerts'), alerts.length,
          alerts.length ? `${alerts.filter((a) => sevOf(a) >= 7).length} ${t('severity 7+ (Gustavo)')}` : t('none yet'))}
        {stat(t('Ingestion rate'), health?.summary ? `${health.summary.totalEventsPerSec}/s` : '—',
          health?.summary ? `${health.summary.totalGbPerDay} GB/day` : t('no ingestion yet'))}
        {stat(t('Log sources'), sources.length,
          health ? `${health.summary?.activeConnectors ?? 0} ${t('healthy')} · ${health.deadSources ?? 0} ${t('dead')}` : undefined)}
      </div>

      <div className="grid lg:grid-cols-3 gap-4">
        <Card><Bars title={t('Events by category')} rows={byCategory} /></Card>
        <Card><Bars title={t('Events by host')} rows={byHost} /></Card>
        <Card>
          <Bars title={t('Events by severity')} rows={bySeverity} />
          <div className="mt-4"><Bars title={t('Events by hour')} rows={hourly} /></div>
        </Card>
      </div>

      <Card>
        <div className="flex items-center gap-2 mb-3">
          <Activity size={16} className="text-indigo-500" />
          <span className="font-extrabold text-sm">{t('Log / event stream')}</span>
          <span className={`text-[10px] font-bold px-2 py-0.5 rounded-full ${liveState.startsWith('LIVE') ? 'bg-emerald-100 text-emerald-700 dark:bg-emerald-900/40 dark:text-emerald-300' : liveState === 'UNREACHABLE' || liveState === 'STALE' ? 'bg-red-100 text-red-700 dark:bg-red-900/40 dark:text-red-300' : 'bg-slate-100 text-slate-500 dark:bg-gray-800'}`}>
            {t(liveState)}{liveState === 'STALE' && lastSuccessAt ? ` · ${t('last successful refresh')} ${new Date(lastSuccessAt).toLocaleTimeString()}` : ''}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2 mb-3">
          <div className="flex items-center gap-2 flex-1 min-w-52 bg-white/70 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-xl px-3 py-1.5">
            <Search size={14} className="text-slate-400" />
            <input value={search} onChange={(e) => setSearch(e.target.value)}
              placeholder={t('Search the stream (host, user, action, IP…)')}
              aria-label={t('Search the stream')}
              className="bg-transparent flex-1 text-xs focus:outline-none" />
          </div>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}
            aria-label={t('Minimum severity')}
            className="text-xs rounded-xl border border-[var(--eoh-hairline)] bg-white/70 dark:bg-white/[0.07] px-2 py-2">
            <option value="all">{t('All severities')}</option>
            <option value="4">{t('Severity 4+')}</option>
            <option value="7">{t('Severity 7+ (Gustavo)')}</option>
            <option value="10">{t('Severity 10+')}</option>
          </select>
        </div>
        {filtered.length === 0 ? (
          <div className="text-sm text-slate-500 dark:text-gray-400 py-6 text-center">
            {events.length === 0
              ? t('No events ingested yet. Enroll an agent or point a log source (syslog/API) at Horus and the stream fills here — nothing is simulated.')
              : t('No events match this filter.')}
          </div>
        ) : (
          <div className="overflow-x-auto max-h-[28rem] overflow-y-auto">
            <table className="w-full text-xs">
              <thead><tr className="text-left text-slate-500 dark:text-gray-400">
                <th className="py-1 pr-3">{t('Time')}</th><th className="py-1 pr-3">{t('Severity')}</th>
                <th className="py-1 pr-3">{t('Host')}</th><th className="py-1 pr-3">{t('Source')}</th>
                <th className="py-1">{t('Event')}</th>
              </tr></thead>
              <tbody>
                {filtered.slice(0, 100).map((e, i) => (
                  <tr key={e.id || i} onClick={() => setSelected(selected === e ? null : e)}
                    className="border-t border-slate-100 dark:border-gray-800 cursor-pointer hover:bg-slate-50 dark:hover:bg-gray-800/50">
                    <td className="py-1.5 pr-3 whitespace-nowrap">{timeOf(e) ? new Date(timeOf(e)).toLocaleString() : '—'}</td>
                    <td className="py-1.5 pr-3">
                      <span className={`font-bold ${sevOf(e) >= 7 ? 'text-red-500' : sevOf(e) >= 4 ? 'text-amber-500' : 'text-slate-500'}`}>{sevOf(e)}</span>
                    </td>
                    <td className="py-1.5 pr-3">{hostOf(e)}</td>
                    <td className="py-1.5 pr-3">{sourceOf(e)}</td>
                    <td className="py-1.5">{actionOf(e)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {selected && (
          <pre className="mt-3 text-[11px] bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-800 rounded-xl p-3 overflow-x-auto max-h-64 overflow-y-auto">
            {JSON.stringify(selected, null, 2)}
          </pre>
        )}
      </Card>

      <div className="grid lg:grid-cols-2 gap-4">
        <Card>
          <div className="flex items-center gap-2 mb-3">
            <Terminal size={16} className="text-indigo-500" />
            <span className="font-extrabold text-sm">{t('Search / HQL')}</span>
          </div>
          <textarea value={hql} onChange={(e) => setHql(e.target.value)} rows={4}
            aria-label="HQL"
            className="w-full text-xs font-mono bg-white/70 dark:bg-white/[0.07] border border-[var(--eoh-hairline)] rounded-xl p-3 focus:outline-none focus:border-indigo-500" />
          <button type="button" onClick={runHql} disabled={hqlBusy}
            className="mt-2 rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white disabled:opacity-50">
            {hqlBusy ? t('Running…') : t('Run HQL')}
          </button>
          {hqlResult?.error && <div className="text-xs text-red-500 mt-2">{hqlResult.error}</div>}
          {hqlResult && !hqlResult.error && (
            <div className="text-xs mt-2 text-slate-500 dark:text-gray-400">
              {hqlRows.length} {t('row(s)')}
              <pre className="mt-1 text-[11px] bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-800 rounded-xl p-3 overflow-x-auto max-h-56 overflow-y-auto">
                {JSON.stringify(hqlRows.slice(0, 20), null, 2)}
              </pre>
            </div>
          )}
        </Card>

        <Card>
          <div className="flex items-center gap-2 mb-3">
            <ShieldAlert size={16} className="text-red-500" />
            <span className="font-extrabold text-sm">{t('Alerts')}</span>
          </div>
          {alerts.length === 0
            ? <div className="text-sm text-slate-500 dark:text-gray-400">{t('No alerts yet.')}</div>
            : alerts.slice(0, 15).map((a, i) => (
              <div key={a.id || i} className="flex items-start gap-2 py-1.5 border-t border-slate-100 dark:border-gray-800 text-xs">
                <span className={`font-bold ${sevOf(a) >= 7 ? 'text-red-500' : 'text-amber-500'}`}>{sevOf(a)}</span>
                <span className="flex-1">{actionOf(a)}</span>
                <span className="text-slate-400 whitespace-nowrap">{hostOf(a)}</span>
              </div>))}
        </Card>
      </div>

      <Card>
        <div className="flex items-center gap-2 mb-3">
          <Database size={16} className="text-indigo-500" />
          <span className="font-extrabold text-sm">{t('Sources & ingestion health')}</span>
        </div>
        <div className="text-xs text-slate-500 dark:text-gray-400 mb-3">
          {t('Pipeline counters')}: {counters.total ?? 0} {t('ingested')} · {counters.suppressed ?? 0} {t('suppressed')} · {counters.filtered ?? 0} {t('filtered')} · {counters.parserErrors ?? 0} {t('parser errors')}
          {health?.syslog ? ` · syslog ${health.syslog.listening ? t('listening') : t('not listening')}` : ''}
        </div>
        {sources.length === 0 ? (
          <div className="text-sm text-slate-500 dark:text-gray-400">
            {t('No log sources have delivered events yet. Sources appear here with real counts once agents/syslog/API ingestion starts.')}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead><tr className="text-left text-slate-500 dark:text-gray-400">
                <th className="py-1 pr-3">{t('Source')}</th><th className="py-1 pr-3">{t('Status')}</th>
                <th className="py-1 pr-3">{t('Events')}</th><th className="py-1 pr-3">{t('Rate')}</th>
                <th className="py-1 pr-3">{t('Parser errors')}</th><th className="py-1">{t('Last event')}</th>
              </tr></thead>
              <tbody>
                {sources.map((s: any) => (
                  <tr key={s.id || s.name} className="border-t border-slate-100 dark:border-gray-800">
                    <td className="py-1.5 pr-3"><Server size={12} className="inline mr-1 text-slate-400" />{s.name}</td>
                    <td className={`py-1.5 pr-3 font-bold ${s.status === 'HEALTHY' ? 'text-emerald-500' : 'text-amber-500'}`}>{s.status}</td>
                    <td className="py-1.5 pr-3">{s.totalEvents ?? '—'}</td>
                    <td className="py-1.5 pr-3">{s.eventsPerSec}/s</td>
                    <td className="py-1.5 pr-3">{s.parserErrors ?? 0}</td>
                    <td className="py-1.5">{s.lastEventTime ? new Date(s.lastEventTime).toLocaleString() : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {(health?.expectedSources || []).filter((x: any) => x.status === 'DEAD').length > 0 && (
          <div className="text-xs text-red-500 mt-3">
            {t('Dead expected sources')}: {(health.expectedSources || [])
              .filter((x: any) => x.status === 'DEAD')
              .map((x: any) => x.name || x.id).join(', ')}
          </div>
        )}
      </Card>
    </div>
  );
};

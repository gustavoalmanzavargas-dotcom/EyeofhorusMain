import React from 'react';
import {
  ResponsiveContainer, AreaChart, Area, PieChart, Pie, Cell, Tooltip,
} from 'recharts';
import {
  RefreshCw, Plus, Activity, TriangleAlert, KeyRound, MonitorSmartphone,
  ArrowRight,
} from 'lucide-react';
import { Card } from '../UI';
import { t } from '../../services/i18n';
import { WorldAttackMap } from '../WorldAttackMap';
import { DashboardData } from '../../types';

// Phase 61 (v0.61.0): dashboard rebuilt to Gustavo's approved light
// SOC mock (2026-12-30) — Apple HIG Liquid Glass, "SOC Overview"
// header, one compact KPI row, aligned Events / Severity / Threat
// Map cards (threat card compact, never dominating), Recent
// Incidents + Top Attack Vectors below. Every number is real stored
// telemetry from /api/dashboard; empty states are one compact line,
// never a giant empty panel. No fake people, MTTR or
// blocked-threat counters the server does not actually measure.
interface DashboardViewProps {
  data: DashboardData;
  onRefresh?: () => void;
  onNavigate?: (view: string) => void;
}

const SEVERITY = [
  { key: 'critical', label: 'Critical', color: '#ff3b30' },
  { key: 'high', label: 'High', color: '#ff9500' },
  { key: 'medium', label: 'Medium', color: '#ffcc00' },
  { key: 'low', label: 'Low', color: '#007aff' },
] as const;

const levelBucket = (level: number) =>
  level >= 12 ? 'critical' : level >= 9 ? 'high' : level >= 6 ? 'medium' : 'low';

const DashboardView: React.FC<DashboardViewProps> = ({ data, onRefresh, onNavigate }) => {
  const [isDarkMode, setIsDarkMode] = React.useState<boolean>(() =>
    typeof document !== 'undefined' && document.documentElement.classList.contains('dark'));
  React.useEffect(() => {
    const update = () => setIsDarkMode(document.documentElement.classList.contains('dark'));
    update();
    const observer = new MutationObserver(update);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  const stats: any = data?.stats || {};
  const alerts = data?.securityAlerts || [];
  const evolution = (data?.alertsEvolution || []).slice(-14);
  const severity: Record<string, number> = stats.severity || alerts.reduce(
    (acc: Record<string, number>, a: any) => {
      const b = levelBucket(Number(a.level) || 0);
      acc[b] = (acc[b] || 0) + 1;
      return acc;
    }, { critical: 0, high: 0, medium: 0, low: 0 });
  const severityTotal = SEVERITY.reduce((n, s) => n + (severity[s.key] || 0), 0);
  const tactics = [...(data?.mitreAttck || [])].sort((a, b) => b.value - a.value).slice(0, 5);
  const tacticTotal = tactics.reduce((n, x) => n + x.value, 0);
  const topAgents = [...(data?.topAgents || [])].sort((a, b) => b.value - a.value).slice(0, 5);
  const agentMax = Math.max(1, ...topAgents.map((a) => a.value));
  const num = (v: any) => (typeof v === 'number' && Number.isFinite(v) ? v.toLocaleString() : '—');
  const tooltipStyle = {
    backgroundColor: isDarkMode ? 'rgba(14,24,44,.92)' : 'rgba(255,255,255,.94)',
    border: '1px solid rgba(120,150,190,.35)', borderRadius: 12,
    color: isDarkMode ? '#f2f7ff' : '#0b1220', fontSize: 12,
  };

  const kpis = [
    {
      label: 'Total Alerts', value: num(stats.totalAlerts),
      note: typeof stats.last24h === 'number'
        ? `${stats.last24h.toLocaleString()} ${t('in the last 24 hours')}`
        : t('Stored on this server'),
      icon: <Activity size={17} />, chip: 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300',
      spark: evolution.length > 1 ? evolution : null,
    },
    {
      label: 'Critical Alerts', value: num(stats.level12Alerts),
      note: t('Level 12 and above'),
      icon: <TriangleAlert size={17} />, chip: 'bg-red-500/10 text-red-500',
      dots: true,
    },
    {
      label: 'Auth Failures', value: num(stats.authFailure),
      note: t('Failed logins in stored alerts'),
      icon: <KeyRound size={17} />, chip: 'bg-amber-500/10 text-amber-500',
    },
    {
      label: 'Endpoints Online',
      value: typeof stats.agentsTotal === 'number'
        ? `${stats.agentsOnline ?? 0} / ${stats.agentsTotal}` : '—',
      note: stats.agentsTotal ? t('Sentinel agents reporting') : t('Enroll an endpoint to begin'),
      icon: <MonitorSmartphone size={17} />, chip: 'bg-emerald-500/10 text-emerald-500',
    },
  ];

  const emptyLine = (msg: string) => (
    <div className="flex h-[168px] items-center justify-center px-4 text-center text-xs text-slate-400 dark:text-slate-500">
      {t(msg)}
    </div>
  );

  return (
    <div className="mx-auto w-full max-w-[1380px] space-y-4 px-5 py-6 sm:px-7 md:px-9 md:py-7">
      {/* SOC Overview header (approved mock) */}
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-[26px] font-extrabold tracking-[-0.022em] text-slate-900 dark:text-white md:text-[30px]">
              {t('SOC Overview')}
            </h1>
            {data && (
              <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-2.5 py-1 text-[11px] font-bold text-emerald-600 dark:text-emerald-300">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" /> {t('Live')}
              </span>
            )}
          </div>
          <p className="mt-0.5 text-[13px] text-slate-500 dark:text-slate-400">
            {t('Real-time security operations across your environment')}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {onRefresh && (
            <button type="button" onClick={onRefresh}
              className="eoh-glass-soft flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-bold text-slate-700 transition-colors hover:text-[#007aff] dark:text-slate-200">
              <RefreshCw size={13} /> {t('Refresh')}
            </button>
          )}
          {onNavigate && (
            <button type="button" onClick={() => onNavigate('cases')}
              className="flex items-center gap-1.5 rounded-full bg-gradient-to-r from-[#007aff] to-[#00a6ff] px-4 py-2 text-xs font-bold text-white shadow-[0_6px_20px_rgba(0,122,255,.35)] transition-transform hover:scale-[1.02]">
              <Plus size={14} /> {t('Create Incident')}
            </button>
          )}
        </div>
      </div>

      {/* Compact KPI row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {kpis.map((kpi) => (
          <Card key={kpi.label} className="!p-5">
            <div className="flex items-start justify-between gap-2">
              <p className="text-[13px] font-semibold text-slate-700 dark:text-slate-200">{t(kpi.label)}</p>
              <span className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-[10px] ${kpi.chip}`}>{kpi.icon}</span>
            </div>
            <p className="mt-1 text-[32px] font-extrabold leading-none tracking-[-0.02em] text-slate-900 dark:text-white">{kpi.value}</p>
            <p className="mt-1.5 truncate text-xs text-slate-500 dark:text-slate-400">{kpi.note}</p>
            {kpi.spark && (
              <div className="mt-2 h-[34px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={kpi.spark} margin={{ top: 2, right: 0, bottom: 0, left: 0 }}>
                    <Area type="monotone" dataKey="count" stroke="#007aff" strokeWidth={2}
                      fill="#007aff" fillOpacity={0.14} dot={false} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
            {kpi.dots && (
              <div className="mt-2.5 flex flex-wrap gap-x-3 gap-y-1">
                {SEVERITY.map((s) => (
                  <span key={s.key} className="inline-flex items-center gap-1 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                    <span className="h-2 w-2 rounded-full" style={{ background: s.color }} />
                    {t(s.label)} <span className="text-slate-800 dark:text-slate-100">{severity[s.key] || 0}</span>
                  </span>
                ))}
              </div>
            )}
          </Card>
        ))}
      </div>

      {/* Events / Severity / compact Threat Map — aligned cards */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="!p-5 xl:col-span-5">
          <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Events Ingested')}</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('Stored alerts by day')}</p>
          {evolution.length === 0
            ? emptyLine('No alerts yet — connect an endpoint to start collecting.')
            : (
              <div className="mt-3 h-[196px]">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={evolution} margin={{ top: 6, right: 6, bottom: 0, left: -18 }}>
                    <defs>
                      <linearGradient id="eohEvents" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#007aff" stopOpacity={0.35} />
                        <stop offset="100%" stopColor="#007aff" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <Tooltip contentStyle={tooltipStyle} />
                    <Area type="monotone" dataKey="count" name={t('Alerts')} stroke="#007aff"
                      strokeWidth={2.5} fill="url(#eohEvents)" dot={false} activeDot={{ r: 4 }} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
        </Card>

        <Card className="!p-5 xl:col-span-3">
          <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Alerts by Severity')}</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('All stored alerts')}</p>
          {severityTotal === 0
            ? emptyLine('No alerts yet — severity appears with real telemetry.')
            : (
              <div className="mt-2 flex items-center gap-3">
                <div className="relative h-[168px] w-[168px] shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie data={SEVERITY.map((s) => ({ name: t(s.label), value: severity[s.key] || 0 }))}
                        dataKey="value" innerRadius={52} outerRadius={76} paddingAngle={2} stroke="none">
                        {SEVERITY.map((s) => <Cell key={s.key} fill={s.color} />)}
                      </Pie>
                      <Tooltip contentStyle={tooltipStyle} />
                    </PieChart>
                  </ResponsiveContainer>
                  <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                    <span className="text-[22px] font-extrabold leading-none text-slate-900 dark:text-white">{severityTotal.toLocaleString()}</span>
                    <span className="text-[10px] font-semibold text-slate-500 dark:text-slate-400">{t('Total Alerts')}</span>
                  </div>
                </div>
                <ul className="min-w-0 flex-1 space-y-2">
                  {SEVERITY.map((s) => (
                    <li key={s.key} className="flex items-center gap-1.5 text-xs">
                      <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: s.color }} />
                      <span className="flex-1 truncate font-semibold text-slate-600 dark:text-slate-300">{t(s.label)}</span>
                      <span className="font-bold text-slate-900 dark:text-white">{severity[s.key] || 0}</span>
                      <span className="w-9 text-right text-slate-400">
                        ({Math.round(((severity[s.key] || 0) / severityTotal) * 100)}%)
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
        </Card>

        <div className="xl:col-span-4">
          <WorldAttackMap compact onViewFull={onNavigate ? () => onNavigate('threatMap') : undefined} />
        </div>
      </div>

      {/* Recent incidents + attack vectors / endpoints */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="!p-5 xl:col-span-8">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Recent Incidents')}</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">{t('Latest stored alerts, highest first')}</p>
            </div>
            {onNavigate && (
              <button type="button" onClick={() => onNavigate('socQueue')}
                className="flex shrink-0 items-center gap-1 text-xs font-bold text-[#007aff] hover:underline">
                {t('View All')} <ArrowRight size={13} />
              </button>
            )}
          </div>
          {alerts.length === 0
            ? emptyLine('No incidents yet — connect an endpoint and alerts will land here.')
            : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full min-w-[560px] text-left text-[13px]">
                  <thead>
                    <tr className="border-b border-[var(--eoh-hairline)] text-[11px] uppercase tracking-[0.06em] text-slate-400">
                      <th className="py-2 pr-3 font-bold">{t('Severity')}</th>
                      <th className="py-2 pr-3 font-bold">{t('Incident')}</th>
                      <th className="py-2 pr-3 font-bold">{t('Endpoint')}</th>
                      <th className="py-2 pr-3 font-bold">{t('Tactic')}</th>
                      <th className="py-2 font-bold">{t('Time')}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.slice(0, 6).map((alert: any) => {
                      const bucket = SEVERITY.find((s) => s.key === levelBucket(Number(alert.level) || 0))!;
                      return (
                        <tr key={alert.id} className="border-b border-[var(--eoh-hairline)] last:border-0">
                          <td className="py-2.5 pr-3">
                            <span className="inline-block rounded-full px-2.5 py-0.5 text-[11px] font-bold"
                              style={{ background: `${bucket.color}22`, color: bucket.color }}>
                              {t(bucket.label)}
                            </span>
                          </td>
                          <td className="max-w-[260px] truncate py-2.5 pr-3 font-semibold text-slate-800 dark:text-slate-100"
                            title={alert.description}>{alert.description || alert.rule || '—'}</td>
                          <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">{alert.agentName || alert.agent || '—'}</td>
                          <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">{alert.tactic || alert.technique || '—'}</td>
                          <td className="whitespace-nowrap py-2.5 text-slate-500 dark:text-slate-400">{alert.time || '—'}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
        </Card>

        <div className="space-y-4 xl:col-span-4">
          <Card className="!p-5">
            <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Top Attack Vectors')}</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">{t('MITRE ATT&CK tactics in stored alerts')}</p>
            {tactics.length === 0
              ? <p className="py-6 text-center text-xs text-slate-400 dark:text-slate-500">{t('No tactic data yet.')}</p>
              : (
                <ul className="mt-3 space-y-2.5">
                  {tactics.map((x, i) => (
                    <li key={x.name} className="flex items-center gap-2.5 text-xs">
                      <span className="w-28 shrink-0 truncate font-semibold text-slate-600 dark:text-slate-300" title={x.name}>{x.name}</span>
                      <span className="h-2 flex-1 overflow-hidden rounded-full bg-slate-200/70 dark:bg-white/10">
                        <span className="block h-full rounded-full"
                          style={{
                            width: `${tacticTotal ? Math.max(4, Math.round((x.value / tacticTotal) * 100)) : 0}%`,
                            background: ['#007aff', '#00c7be', '#5856d6', '#32ade6', '#64d2ff'][i % 5],
                          }} />
                      </span>
                      <span className="w-10 shrink-0 text-right font-bold text-slate-800 dark:text-slate-100">
                        {tacticTotal ? Math.round((x.value / tacticTotal) * 100) : 0}%
                      </span>
                    </li>
                  ))}
                </ul>
              )}
          </Card>

          <Card className="!p-5">
            <h2 className="text-[15px] font-bold text-slate-900 dark:text-white">{t('Endpoints by Volume')}</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">{t('Alerts per Sentinel endpoint')}</p>
            {topAgents.length === 0
              ? <p className="py-6 text-center text-xs text-slate-400 dark:text-slate-500">{t('No endpoint alerts yet.')}</p>
              : (
                <ul className="mt-3 space-y-2.5">
                  {topAgents.map((a) => (
                    <li key={a.name} className="flex items-center gap-2.5 text-xs">
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-[#007aff] to-[#00c7be] text-[10px] font-extrabold text-white">
                        {a.name.substring(0, 2).toUpperCase()}
                      </span>
                      <span className="min-w-0 flex-1 truncate font-semibold text-slate-600 dark:text-slate-300" title={a.name}>{a.name}</span>
                      <span className="h-2 w-24 shrink-0 overflow-hidden rounded-full bg-slate-200/70 dark:bg-white/10">
                        <span className="block h-full rounded-full bg-[#007aff]"
                          style={{ width: `${Math.max(4, Math.round((a.value / agentMax) * 100))}%` }} />
                      </span>
                      <span className="w-10 shrink-0 text-right font-bold text-slate-800 dark:text-slate-100">{a.value.toLocaleString()}</span>
                    </li>
                  ))}
                </ul>
              )}
          </Card>
        </div>
      </div>
    </div>
  );
};

export default DashboardView;

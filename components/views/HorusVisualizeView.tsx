import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import {
  Activity, Shield
} from 'lucide-react';
import { PageHeader, Card } from '../UI';
import { api } from '../../services/api';
import { DashboardData, MitreItem } from '../../types';

export const HorusVisualizeView: React.FC = () => {
  const [activeDashboard, setActiveDashboard] = useState<'soc' | 'identity' | 'network' | 'executive'>('soc');
  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [mitre, setMitre] = useState<MitreItem[]>([]);

  // Each tab reads its own real APIs; nothing is shared filler.
  const [agents, setAgents] = useState<any[]>([]);
  const [users, setUsers] = useState<any[]>([]);
  const [vulns, setVulns] = useState<any[]>([]);
  const [cases, setCases] = useState<any[]>([]);
  const [ipLists, setIpLists] = useState<{ blacklist: string[]; whitelist: string[] }>({ blacklist: [], whitelist: [] });
  const [dnsLogs, setDnsLogs] = useState<any[]>([]);
  const [threatStats, setThreatStats] = useState<any>(null);
  const [compliance, setCompliance] = useState<any | null>(null);
  const [complianceChecked, setComplianceChecked] = useState(false);

  useEffect(() => {
    api.getDashboard().then(setDashboard).catch(() => setDashboard(null));
    api.getMitre().then((data) => setMitre(Array.isArray(data) ? data : [])).catch(() => setMitre([]));
    api.getAgents().then((d) => setAgents(Array.isArray(d) ? d : [])).catch(() => setAgents([]));
    api.getUsers().then((d) => setUsers(Array.isArray(d) ? d : [])).catch(() => setUsers([]));
    api.getVulnerabilities().then((d) => setVulns(Array.isArray(d) ? d : [])).catch(() => setVulns([]));
    api.getCases().then((d) => setCases(Array.isArray(d) ? d : [])).catch(() => setCases([]));
    api.getIpLists().then((d) => setIpLists(d || { blacklist: [], whitelist: [] })).catch(() => undefined);
    api.getDnsLogs().then((d) => setDnsLogs(Array.isArray(d) ? d : [])).catch(() => setDnsLogs([]));
    api.getThreatStats().then(setThreatStats).catch(() => setThreatStats(null));
    api.probeOptional('/api/compliance/status').then((d) => {
      setCompliance(d);
      setComplianceChecked(true);
    });
  }, []);

  const countBy = (items: any[], key: (item: any) => string) =>
    Object.entries(items.reduce<Record<string, number>>((acc, item) => {
      const k = key(item) || 'Unknown';
      acc[k] = (acc[k] || 0) + 1;
      return acc;
    }, {})).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);

  const Kpi = ({ label, value, note, tone = 'text-slate-900 dark:text-white' }: any) => (
    <Card className="p-4 space-y-1">
      <div className="text-[10px] uppercase font-bold text-slate-400">{label}</div>
      <div className={`text-2xl font-black font-mono ${tone}`}>{value}</div>
      <div className="text-[11px] text-slate-400 font-bold">{note}</div>
    </Card>
  );

  const Breakdown = ({ title, rows, empty }: { title: string; rows: { name: string; count: number }[]; empty: string }) => {
    const total = rows.reduce((sum, r) => sum + r.count, 0);
    return (
      <Card className="p-6 space-y-4">
        <h3 className="text-xs font-black uppercase tracking-wider text-slate-900 dark:text-white">{title}</h3>
        {rows.length === 0 ? (
          <div className="h-40 flex items-center justify-center text-xs text-slate-400 dark:text-gray-500 italic text-center">{empty}</div>
        ) : (
          <div className="space-y-3 pt-1">
            {rows.map((row, idx) => {
              const pct = total > 0 ? Math.round((row.count / total) * 100) : 0;
              return (
                <div key={row.name} className="space-y-1">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span className="text-slate-700 dark:text-gray-300 font-bold">{row.name}</span>
                    <span className="text-slate-500">{row.count} ({pct}%)</span>
                  </div>
                  <div className="w-full bg-slate-100 dark:bg-gray-800 h-2 rounded-full overflow-hidden">
                    <div className={`${barColors[idx % barColors.length]} h-full rounded-full`} style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    );
  };

  const evolution = dashboard?.alertsEvolution || [];
  const maxEvolution = Math.max(...evolution.map((e) => e.count), 0);
  const tacticTotals: Record<string, number> = mitre.reduce<Record<string, number>>((acc, item) => {
    acc[item.tactic] = (acc[item.tactic] || 0) + (item.alerts || 0);
    return acc;
  }, {});
  const tactics: Array<{ tactic: string; count: number }> = Object.entries(tacticTotals)
    .map(([tactic, count]) => ({ tactic, count }))
    .sort((a, b) => b.count - a.count);
  const totalTacticAlerts = tactics.reduce((sum, t) => sum + t.count, 0);
  const barColors = ['bg-red-500', 'bg-amber-500', 'bg-indigo-500', 'bg-purple-500', 'bg-emerald-500'];

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS VISUALIZE & SOC DASHBOARD SUITE">
        <div className="flex items-center gap-3">
          <div className="flex items-center bg-slate-100 dark:bg-gray-900 p-1 rounded-xl border border-slate-200 dark:border-gray-800 text-xs font-bold">
            <button
              onClick={() => setActiveDashboard('soc')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeDashboard === 'soc' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              SOC Operations
            </button>
            <button
              onClick={() => setActiveDashboard('identity')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeDashboard === 'identity' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              Identity & Zero Trust
            </button>
            <button
              onClick={() => setActiveDashboard('network')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeDashboard === 'network' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              Network & C2 Traffic
            </button>
            <button
              onClick={() => setActiveDashboard('executive')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeDashboard === 'executive' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              Executive & Compliance
            </button>
          </div>
        </div>
      </PageHeader>

      {activeDashboard === 'soc' && (<>
      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">{t('Total Alerts')}</div>
          <div className="text-2xl font-black font-mono text-slate-900 dark:text-white">{dashboard ? dashboard.stats.totalAlerts.toLocaleString() : 'No data yet'}</div>
          <div className="text-[11px] text-slate-400 font-bold">{t('As returned by the server')}</div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">{t('Critical Alerts (Lvl 12+)')}</div>
          <div className="text-2xl font-black font-mono text-red-500">{dashboard ? dashboard.stats.level12Alerts.toLocaleString() : 'No data yet'}</div>
          <div className="text-[11px] text-slate-400 font-bold">{t('As returned by the server')}</div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">{t('Auth Failures')}</div>
          <div className="text-2xl font-black font-mono text-amber-600 dark:text-orange-300">{dashboard ? dashboard.stats.authFailure.toLocaleString() : 'No data yet'}</div>
          <div className="text-[11px] text-slate-400 font-bold">{t('As returned by the server')}</div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">{t('Mean Time to Detect / Respond')}</div>
          <div className="text-2xl font-black font-mono text-slate-900 dark:text-white">{t('No data yet')}</div>
          <div className="text-[11px] text-slate-400">Not measured yet — connect an agent</div>
        </Card>
      </div>

      {/* Visual Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Alerts Evolution Chart */}
        <Card className="p-6 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-gray-800">
            <h3 className="text-xs font-black uppercase tracking-wider text-slate-900 dark:text-white flex items-center gap-2">
              <Activity size={14} className="text-indigo-500" /> Alerts Evolution
            </h3>
            <span className="text-[10px] font-mono text-slate-400">{t('Server buckets')}</span>
          </div>

          {evolution.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-400 dark:text-gray-500 italic">
              No data yet — connect an agent to start collecting alerts.
            </div>
          ) : (
            <>
              <div className="h-56 flex items-end justify-between gap-2 pt-8 px-2">
                {evolution.map((bucket, i) => {
                  const pct = maxEvolution > 0 ? Math.round((bucket.count / maxEvolution) * 100) : 0;
                  return (
                    <div key={i} className="flex-1 flex flex-col items-center gap-1 group">
                      <div
                        className="w-full rounded-t-lg transition-all bg-indigo-600/80 group-hover:bg-indigo-500"
                        style={{ height: `${pct}%` }}
                      />
                      <span className="text-[9px] font-mono text-slate-400 opacity-0 group-hover:opacity-100 transition-opacity">
                        {bucket.count}
                      </span>
                    </div>
                  );
                })}
              </div>
              <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-2 border-t border-slate-100 dark:border-gray-800">
                <span>{evolution[0]?.name}</span>
                <span>{evolution[evolution.length - 1]?.name}</span>
              </div>
            </>
          )}
        </Card>

        {/* MITRE ATT&CK Tactic Distribution */}
        <Card className="p-6 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-100 dark:border-gray-800">
            <h3 className="text-xs font-black uppercase tracking-wider text-slate-900 dark:text-white flex items-center gap-2">
              <Shield size={14} className="text-amber-500" /> MITRE ATT&CK Tactic Breakdown
            </h3>
            <span className="text-[10px] font-mono text-slate-400">{t('From server alerts')}</span>
          </div>

          {tactics.length === 0 ? (
            <div className="h-56 flex items-center justify-center text-xs text-slate-400 dark:text-gray-500 italic">
              No data yet — connect an agent to start collecting alerts.
            </div>
          ) : (
            <div className="space-y-3 pt-2">
              {tactics.map((item, idx) => {
                const pct = totalTacticAlerts > 0 ? Math.round((item.count / totalTacticAlerts) * 100) : 0;
                return (
                  <div key={item.tactic} className="space-y-1">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="text-slate-700 dark:text-gray-300 font-bold">{item.tactic}</span>
                      <span className="text-slate-500">{item.count} detections ({pct}%)</span>
                    </div>
                    <div className="w-full bg-slate-100 dark:bg-gray-800 h-2 rounded-full overflow-hidden">
                      <div className={`${barColors[idx % barColors.length]} h-full rounded-full`} style={{ width: `${pct}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
      </>)}

      {activeDashboard === 'identity' && (<>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Kpi label="Directory Users" value={users.length} note="Operator directory records" />
          <Kpi label="Auth Failures" value={dashboard ? dashboard.stats.authFailure.toLocaleString() : 'No data yet'} note="From stored alerts" tone="text-amber-600 dark:text-orange-300" />
          <Kpi label="Enrolled Agents" value={agents.length} note="Endpoints known to the server" />
          <Kpi label="Agents Never Connected" value={agents.filter((a) => a.status === 'Never connected').length} note="Pre-registered, not yet enrolled" />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Breakdown title="Agents by Status" rows={countBy(agents, (a) => a.status)} empty="No agents yet — deploy an agent to populate identity posture." />
          <Breakdown title="Agents by Operating System" rows={countBy(agents, (a) => a.os)} empty="No agents yet — deploy an agent to populate identity posture." />
        </div>
        <Card className="p-4 text-xs text-slate-500 dark:text-gray-400">
          Zero-trust policy enforcement is not configured yet; this tab reports directory and agent identity data only.
        </Card>
      </>)}

      {activeDashboard === 'network' && (<>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Kpi label="Blacklisted IPs" value={ipLists.blacklist.length} note="Server record; no firewall push yet" tone="text-red-500" />
          <Kpi label="Whitelisted IPs" value={ipLists.whitelist.length} note="Server record; no exemption enforced yet" tone="text-emerald-600 dark:text-emerald-400" />
          <Kpi label="DNS Log Records" value={dnsLogs.length} note="Returned by the server" />
          <Kpi label="Threat-Feed IOCs" value={threatStats?.totalRealThreatsIndexed ?? 'No data yet'} note="abuse.ch / SANS feed indicators" />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Breakdown title="DNS Queries by Category" rows={countBy(dnsLogs, (d) => d.category)} empty="No DNS records yet — connect an agent or DNS source." />
          <Breakdown title="DNS Queries by Action" rows={countBy(dnsLogs, (d) => d.action)} empty="No DNS records yet — connect an agent or DNS source." />
        </div>
        <Card className="p-4 text-xs text-slate-500 dark:text-gray-400">
          C2 traffic inspection is not configured yet; feed IOCs are observed indicators, not traffic from your network.
        </Card>
      </>)}

      {activeDashboard === 'executive' && (<>
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <Kpi label="Total Alerts" value={dashboard ? dashboard.stats.totalAlerts.toLocaleString() : 'No data yet'} note="As returned by the server" />
          <Kpi label="Critical Alerts (Lvl 12+)" value={dashboard ? dashboard.stats.level12Alerts.toLocaleString() : 'No data yet'} note="As returned by the server" tone="text-red-500" />
          <Kpi label="Open Vulnerabilities" value={vulns.filter((v) => v.status !== 'Patched' && v.status !== 'Fixed').length} note="Records not marked patched" tone="text-amber-600 dark:text-orange-300" />
          <Kpi label="SOC Cases" value={cases.length} note="Manually tracked cases" />
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <Breakdown title="Vulnerabilities by Severity" rows={countBy(vulns, (v) => v.severity)} empty="No vulnerability records yet." />
          <Breakdown title="Cases by Status" rows={countBy(cases, (c) => c.status)} empty="No SOC cases yet." />
        </div>
        <Card className="p-4 text-xs text-slate-500 dark:text-gray-400">
          {compliance?.assessed
            ? `Compliance: last host scan ${compliance.latestScan?.finishedAt ? new Date(compliance.latestScan.finishedAt).toLocaleString() : ''} — see the Compliance view for framework detail.`
            : complianceChecked
              ? 'Compliance: no host scan has run yet, so frameworks are NOT ASSESSED and no score is shown. Run a scan in the Compliance view.'
              : 'Compliance status: checking…'}
        </Card>
      </>)}
    </div>
  );
};

import React, { useState, useEffect } from 'react';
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

  useEffect(() => {
    api.getDashboard().then(setDashboard).catch(() => setDashboard(null));
    api.getMitre().then((data) => setMitre(Array.isArray(data) ? data : [])).catch(() => setMitre([]));
  }, []);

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
    <div className="p-8 space-y-6">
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

      {/* KPI Cards */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">Total Alerts</div>
          <div className="text-2xl font-black font-mono text-slate-900 dark:text-white">{dashboard ? dashboard.stats.totalAlerts.toLocaleString() : 'No data yet'}</div>
          <div className="text-[11px] text-slate-400 font-bold">As returned by the server</div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">Critical Alerts (Lvl 12+)</div>
          <div className="text-2xl font-black font-mono text-red-500">{dashboard ? dashboard.stats.level12Alerts.toLocaleString() : 'No data yet'}</div>
          <div className="text-[11px] text-slate-400 font-bold">As returned by the server</div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">Auth Failures</div>
          <div className="text-2xl font-black font-mono text-amber-600 dark:text-orange-300">{dashboard ? dashboard.stats.authFailure.toLocaleString() : 'No data yet'}</div>
          <div className="text-[11px] text-slate-400 font-bold">As returned by the server</div>
        </Card>
        <Card className="p-4 space-y-1">
          <div className="text-[10px] uppercase font-bold text-slate-400">Mean Time to Detect / Respond</div>
          <div className="text-2xl font-black font-mono text-slate-900 dark:text-white">No data yet</div>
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
            <span className="text-[10px] font-mono text-slate-400">Server buckets</span>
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
            <span className="text-[10px] font-mono text-slate-400">From server alerts</span>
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
    </div>
  );
};

import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { 
  Network, Cpu, Shield, AlertTriangle, Play, CheckCircle, Search, Sparkles, 
  Clock, ArrowRight, UserCheck, Lock, ShieldAlert, Bot, Terminal, Send, Eye, FileText, CheckSquare, Layers,
  Plus, Trash2, RefreshCw, Filter, ShieldCheck, Download, Loader2
} from 'lucide-react';
import { PageHeader, Card, Modal, KpiCard, EmptyState, LoadingState } from '../UI';
import { Table } from '../Table';
import { api } from '../../services/api';
import { NeuralEnginePanel } from './NeuralEnginePanel';
import { OracleModelPanel, AutomationPanel, OracleTasksPanel } from './OracleAutomationPanels';

// =========================================================================
// 1. HORUS INCIDENT GRAPH (CROSS-DOMAIN CORRELATED ATTACK GRAPH)
// =========================================================================
export const HorusIncidentGraphView: React.FC = () => {
  const [graph, setGraph] = useState<any>(null);
  const [alertsById, setAlertsById] = useState<Record<string, any>>({});
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [isExecutingAction, setIsExecutingAction] = useState(false);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const fetchAlerts = async () => {
    try {
      setLoading(true);
      const [g, dash] = await Promise.all([api.getIncidentGraph(), api.getDashboard()]);
      setGraph(g);
      const list = dash.securityAlerts || [];
      const map: Record<string, any> = {};
      for (const a of list) map[a.id] = a;
      setAlertsById(map);
      const firstCluster = g?.clusters?.[0];
      setSelectedNode(firstCluster?.alertIds?.[0] || list[0]?.id || null);
    } catch (e) {
      console.error(e);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, []);

  // Correlated chain: alerts of the largest cluster in time order, each
  // with the scored link (shared entities + reasons) to the next alert.
  // With no cluster, recent alerts are shown and labeled uncorrelated.
  const alertNodes = (graph?.nodes || []).filter((n: any) => n.type === 'alert');
  const corrEdges = (graph?.edges || []).filter((e: any) => e.relation === 'correlated');
  const clusterIds: string[] = graph?.clusters?.[0]?.alertIds || [];
  const chainIds = clusterIds.length >= 2 ? clusterIds.slice(0, 50)
    : [...alertNodes].sort((a: any, b: any) => String(b.timestamp).localeCompare(String(a.timestamp)))
        .slice(0, 12).map((n: any) => n.alertId);
  const linkToNext = (alertId: string, nextId?: string) => corrEdges.find((e: any) =>
    nextId && ((e.fromAlertId === alertId && e.toAlertId === nextId) ||
               (e.fromAlertId === nextId && e.toAlertId === alertId)));
  const nodes = chainIds.map((id, idx) => {
    const a = alertsById[id] || {};
    const node = alertNodes.find((n: any) => n.alertId === id) || {};
    const link = linkToNext(id, chainIds[idx + 1]);
    return {
      id,
      title: a.rule || a.description || node.label || `Security Event #${idx + 1}`,
      type: a.tactic || node.tactic || 'No data yet',
      status: (a.level ?? node.level) >= 12 ? 'Critical Threat' : (a.level ?? node.level) >= 8 ? 'High Threat' : 'Medium Event',
      detail: `${a.description || ''} (Agent: ${a.agentName || a.agent || 'No data yet'} • Rule ID: ${a.ruleId || ''} • Technique: ${a.technique || node.technique || 'No data yet'})`,
      agentName: a.agentName || a.agent || '',
      correlated: !!node.correlated,
      linkReasons: link?.reasons || [],
      linkScore: link?.score,
    };
  });
  const alerts = Object.values(alertsById);
  const selectedAlert = (selectedNode && alertsById[selectedNode]) || alertsById[chainIds[0]];
  const selectedGraphNode = nodes.find((n) => n.id === selectedAlert?.id);

  const handleIsolateHost = async () => {
    if (!selectedAlert) return;
    setIsExecutingAction(true);
    setActionSuccess(null);
    try {
      if (!selectedAlert.agentId) { setActionSuccess('No agent is associated with this alert — connect an agent first.'); return; }
      await api.executeXdrAction(selectedAlert.agentId, 'isolate');
      setActionSuccess(`Active Response request submitted for host ${selectedAlert.agentName || selectedAlert.agent || selectedAlert.agentId}.`);
      await fetchAlerts();
    } catch (e: any) {
      setActionSuccess(e?.message || 'Active Response failed.');
    } finally {
      setIsExecutingAction(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS INCIDENT GRAPH — Cross-Domain Correlated Attack Graph">
        {alerts.length > 0 ? (
          <span className="text-xs font-mono font-bold text-red-600 dark:text-red-400 bg-red-50 dark:bg-red-950 px-3 py-1.5 rounded-xl border border-red-200 dark:border-red-800/80">
            Active Threat Events: {graph?.totalAlerts ?? alerts.length} • {t('Correlated clusters')}: {graph?.clusters?.length ?? 0}
          </span>
        ) : (
          <span className="text-xs font-mono font-bold text-emerald-600 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950 px-3 py-1.5 rounded-xl border border-emerald-200 dark:border-emerald-800/80 flex items-center">
            <CheckCircle size={14} className="mr-1.5" /> No data yet
          </span>
        )}
      </PageHeader>

      {actionSuccess && (
        <div className="p-4 bg-emerald-50 dark:bg-emerald-950/80 border border-emerald-300 dark:border-emerald-800 rounded-2xl flex items-center justify-between text-xs text-emerald-800 dark:text-emerald-200 font-bold">
          <div className="flex items-center space-x-2">
            <CheckCircle size={16} className="text-emerald-500 shrink-0" />
            <span>{actionSuccess}</span>
          </div>
          <button onClick={() => setActionSuccess(null)} className="text-emerald-500 hover:text-emerald-800 dark:hover:text-white">{t('Dismiss')}</button>
        </div>
      )}

      {loading ? (
        <div className="p-12 flex justify-center">
          <Loader2 className="animate-spin text-indigo-500" size={32} />
        </div>
      ) : nodes.length === 0 ? (
        <Card className="p-12 text-center space-y-4">
          <div className="w-16 h-16 bg-emerald-100 dark:bg-emerald-950/60 rounded-2xl mx-auto flex items-center justify-center text-emerald-600 dark:text-emerald-400 shadow-inner">
            <ShieldCheck size={36} />
          </div>
          <h3 className="text-xl font-bold text-slate-900 dark:text-white">{t('No Active Attack Killchains')}</h3>
          <p className="text-sm text-slate-500 dark:text-gray-400 max-w-md mx-auto leading-relaxed">
            {t('No alerts have been returned by the server yet. Connect an agent; when alerts share a host, user, IP, domain, hash or IOC within the correlation window they will appear here as a correlated chain with the evidence for each link.')}
          </p>
        </Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Interactive Visual Graph Flow */}
          <div className="lg:col-span-2 bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 p-6 shadow-xl space-y-6">
            <div className="flex items-center justify-between border-b border-slate-100 dark:border-gray-800 pb-4">
              <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
                <Network size={18} className="mr-2 text-indigo-500" /> {clusterIds.length >= 2 ? t('Correlated Attack Chain') : t('Recent Alerts (no correlation found)')}
              </h3>
              <span className="text-[11px] font-mono text-slate-500 dark:text-gray-400">{nodes.length} {t('alerts')} • {graph?.windowHours ?? 24}h {t('window')}</span>
            </div>

            <div className="relative p-6 bg-slate-50 dark:bg-gray-950 rounded-2xl border border-slate-200 dark:border-gray-800/80 space-y-4">
              {nodes.map((node, index) => (
                <div key={node.id} className="relative">
                  <div
                    onClick={() => setSelectedNode(node.id)}
                    className={`p-4 rounded-xl border transition-all cursor-pointer flex items-center justify-between ${
                      selectedAlert?.id === node.id
                        ? 'bg-indigo-600 text-white border-indigo-500 shadow-lg shadow-indigo-600/30 scale-[1.01]'
                        : 'bg-white dark:bg-gray-900 text-slate-900 dark:text-gray-100 border-slate-200 dark:border-gray-800 hover:border-indigo-400'
                    }`}
                  >
                    <div className="flex items-center space-x-3">
                      <span className="w-7 h-7 rounded-lg bg-amber-500 text-slate-950 font-black text-xs flex items-center justify-center shrink-0">
                        {index + 1}
                      </span>
                      <div>
                        <span className="text-[10px] font-mono uppercase tracking-wider block opacity-80">{node.type}</span>
                        <h4 className="font-bold text-sm">{node.title}</h4>
                        <span className="text-[10px] font-mono opacity-70">{node.agentName}</span>
                      </div>
                    </div>
                    <span className={`text-xs px-2.5 py-1 rounded-full font-bold shrink-0 ${
                      selectedAlert?.id === node.id ? 'bg-white/20 text-white' : 'bg-red-100 dark:bg-red-950/80 text-red-700 dark:text-red-300 border border-red-200 dark:border-red-800/50'
                    }`}>
                      {node.status}
                    </span>
                  </div>

                  {index < nodes.length - 1 && (
                    <div className="my-2 flex flex-col items-center">
                      <ArrowRight size={18} className="rotate-90 text-indigo-500 animate-pulse" />
                      {node.linkReasons.length > 0 && (
                        <span className="text-[10px] font-mono text-slate-500 dark:text-gray-400 text-center">
                          {t('Link score')} {node.linkScore}: {node.linkReasons.join(' • ')}
                        </span>
                      )}
                    </div>
                  )}
                </div>
              ))}
              {clusterIds.length > chainIds.length && (
                <p className="text-[11px] font-mono text-slate-500 dark:text-gray-400">
                  {t('Showing the first 50 alerts of this cluster')} ({clusterIds.length} {t('alerts')}).
                </p>
              )}
              {graph?.truncated && (
                <p className="text-[11px] font-mono text-slate-500 dark:text-gray-400">
                  {t('Showing correlation over the most recent')} {graph.consideredAlerts} {t('of')} {graph.totalAlerts} {t('alerts')}.
                </p>
              )}
            </div>
          </div>

          {/* Node Detail Panel & Active Remediation */}
          <div className="bg-white dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 p-6 shadow-xl space-y-4 flex flex-col justify-between">
            <div className="space-y-4">
              <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
                <Eye size={16} className="mr-2 text-indigo-500" /> Attack Vector Evidence
              </h3>

              {selectedAlert ? (
                <div className="space-y-4 text-xs">
                  <div className="p-4 bg-slate-50 dark:bg-gray-950 rounded-xl border border-slate-200 dark:border-gray-800 space-y-2">
                    <span className="font-mono text-indigo-600 dark:text-indigo-400 font-bold uppercase text-[10px]">{t('Selected Stage')}</span>
                    <h4 className="font-black text-base text-slate-900 dark:text-white">{selectedAlert.rule || selectedAlert.description}</h4>
                    <p className="text-slate-600 dark:text-gray-300 leading-relaxed font-mono pt-1">
                      {selectedAlert.description}
                    </p>
                    <p className="font-mono text-[11px] text-slate-500 dark:text-gray-400">
                      {selectedGraphNode?.correlated ? t('Part of a correlated cluster') : t('Not correlated with any other alert in the window')}
                      {selectedAlert.technique ? ` • ${selectedAlert.technique}` : ''}
                      {selectedAlert.user ? ` • ${selectedAlert.user}` : ''}
                      {selectedAlert.srcip ? ` • ${selectedAlert.srcip}` : ''}
                    </p>
                  </div>

                  <div className="p-4 bg-amber-50 dark:bg-amber-950/60 rounded-xl border border-amber-200 dark:border-amber-800 space-y-2">
                    <span className="font-bold text-amber-800 dark:text-amber-300 flex items-center text-xs">
                      <ShieldAlert size={14} className="mr-1.5" /> Remediation Recommendation
                    </span>
                    <p className="text-amber-900 dark:text-amber-200 font-mono text-[11px] leading-normal">
                      Isolate host <strong className="underline">{selectedAlert.agentName || selectedAlert.agent}</strong> and terminate suspicious execution threads.
                    </p>
                  </div>
                </div>
              ) : (
                <p className="text-xs text-slate-400 italic">{t('Click an alert to inspect it.')}</p>
              )}
            </div>

            <div className="pt-4 border-t border-slate-100 dark:border-gray-800">
              <button
                onClick={handleIsolateHost}
                disabled={isExecutingAction || !selectedAlert}
                className="w-full bg-red-600 hover:bg-red-500 text-white font-bold py-3 px-4 rounded-xl shadow-lg shadow-red-600/30 flex items-center justify-center text-xs transition-all hover:scale-[1.01] disabled:opacity-50"
              >
                {isExecutingAction ? (
                  <Loader2 size={16} className="animate-spin mr-2" />
                ) : (
                  <ShieldAlert size={16} className="mr-2" />
                )}
                <span>{t('Request Host Quarantine Action')}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

// =========================================================================
// 2. SOC — clear queues (phase 62): severity 7+ needs Gustavo,
// severity 1-6 is handled by AI, cases below. Real alerts + cases
// only; errors are shown, never swallowed to the console.
// =========================================================================
const socSeverity = (a: any): number => {
  const n = Number(a?.neuralSeverity ?? a?.severity ?? a?.level ?? 0);
  return Number.isFinite(n) ? n : 0;
};
export const HorusSocQueueView: React.FC = () => {
  const [cases, setCases] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [queue, setQueue] = useState<'gustavo' | 'ai' | 'cases' | 'all'>('gustavo');
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [title, setTitle] = useState('');
  const [priority, setPriority] = useState('CRITICAL');
  const [owner, setOwner] = useState('');
  const [description, setDescription] = useState('');

  const load = async () => {
    setLoading(true);
    const [c, a] = await Promise.allSettled([api.getCases(), api.getSecurityEvents()]);
    const failed: string[] = [];
    if (c.status === 'fulfilled') setCases(Array.isArray(c.value) ? c.value : []);
    else failed.push('cases');
    if (a.status === 'fulfilled') setAlerts(Array.isArray(a.value) ? a.value : []);
    else failed.push('alerts');
    setError(failed.length ? `Could not load ${failed.join(' and ')}. Showing last good data.` : '');
    setLoading(false);
  };
  useEffect(() => { load(); }, []);

  const openAlerts = alerts.filter((a) => !/closed|resolved/i.test(String(a.status || '')));
  const gustavoQueue = openAlerts.filter((a) => socSeverity(a) >= 7)
    .sort((x, y) => socSeverity(y) - socSeverity(x));
  const aiQueue = openAlerts.filter((a) => socSeverity(a) >= 1 && socSeverity(a) <= 6)
    .sort((x, y) => socSeverity(y) - socSeverity(x));
  const openCases = cases.filter((c) => !/closed|resolved/i.test(String(c.status || '')));
  const breached = cases.filter((c) => c.slaBreached || c.sla?.breached).length;
  const shownAlerts = queue === 'gustavo' ? gustavoQueue : queue === 'ai' ? aiQueue : queue === 'all' ? openAlerts : [];

  const act = async (fn: () => Promise<any>) => {
    try { await fn(); await load(); }
    catch (e: any) { setError(e?.message || 'Action failed.'); }
  };
  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    await act(async () => {
      await api.createCase({ title, priority, owner, description });
      setIsModalOpen(false); setTitle(''); setDescription('');
    });
  };

  const alertRows = (rows: any[], empty: string) => rows.length === 0 ? (
    <EmptyState title={t('Nothing here right now')} message={t(empty)} />
  ) : (
    <div className="overflow-x-auto"><table className="w-full text-left text-[13px]">
      <thead><tr className="border-b border-[var(--eoh-hairline)] text-[11px] uppercase tracking-[0.06em] text-slate-400">
        <th className="py-2 pr-3">{t('Severity')}</th><th className="py-2 pr-3">{t('Alert')}</th>
        <th className="py-2 pr-3">{t('Endpoint')}</th><th className="py-2 pr-3">{t('Status')}</th>
        <th className="py-2">{t('Owner')}</th></tr></thead>
      <tbody>{rows.slice(0, 50).map((a) => {
        const sev = socSeverity(a);
        return (<tr key={a.id} className="border-b border-[var(--eoh-hairline)] last:border-0">
          <td className="py-2.5 pr-3"><span className={`rounded-full px-2.5 py-0.5 text-[11px] font-bold ${sev >= 7 ? 'bg-red-500/15 text-red-600 dark:text-red-300' : 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300'}`}>
            {sev} · {sev >= 7 ? t('Gustavo') : t('AI')}</span></td>
          <td className="max-w-[320px] truncate py-2.5 pr-3 font-semibold text-slate-800 dark:text-slate-100" title={a.description || a.rule}>{a.description || a.rule || '—'}</td>
          <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">{a.agentName || a.agent || '—'}</td>
          <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">{a.status || t('New')}</td>
          <td className="py-2.5 text-slate-500 dark:text-slate-400">{a.assignee || a.acknowledgedBy || (sev >= 7 ? t('Needs Gustavo') : t('AI handling'))}</td>
        </tr>);
      })}</tbody></table></div>
  );

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS SOC — Analyst Incident Queues & Case Management">
        <div className="flex gap-2">
          <button type="button" onClick={load} className="eoh-glass-soft flex items-center gap-1.5 rounded-full px-3.5 py-2 text-xs font-bold text-slate-700 hover:text-[#007aff] dark:text-slate-200">
            <RefreshCw size={13} /> {t('Refresh')}</button>
          <button type="button" onClick={() => setIsModalOpen(true)}
            className="flex items-center gap-1.5 rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white">
            <Plus size={14} /> {t('New Case')}</button>
        </div>
      </PageHeader>
      {error && <Card className="!p-4 text-sm font-semibold text-red-600 dark:text-red-300">{error}</Card>}
      {!loading && gustavoQueue.length === 0 && (
        <p className="text-sm font-semibold text-emerald-600 dark:text-emerald-300">{t('Nothing needs Gustavo right now.')}</p>
      )}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KpiCard label="Needs Gustavo (severity 7+)" value={loading ? '…' : gustavoQueue.length}
          sub="Your decision queue" onClick={() => setQueue('gustavo')} />
        <KpiCard label="AI handling (severity 1–6)" value={loading ? '…' : aiQueue.length}
          sub="Handled by AI, audited" onClick={() => setQueue('ai')} />
        <KpiCard label="Open cases" value={loading ? '…' : openCases.length}
          sub="Analyst case work" onClick={() => setQueue('cases')} />
        <KpiCard label="SLA breached" value={loading ? '…' : breached}
          sub="Cases past their SLA" onClick={() => setQueue('cases')} />
      </div>
      <div className="eoh-segmented inline-flex flex-wrap gap-1" role="group" aria-label={t('SOC queue')}>
        {([['gustavo', 'Needs Gustavo (7+)'], ['ai', 'AI handling (1–6)'], ['cases', 'Cases'], ['all', 'All alerts']] as const).map(([id, label]) => (
          <button key={id} type="button" aria-pressed={queue === id} onClick={() => setQueue(id)}
            className="px-3.5 py-1.5 text-xs font-semibold text-slate-600 dark:text-slate-300">{t(label)}</button>
        ))}
      </div>
      <Card>
        {loading ? <LoadingState label={t('Loading SOC queues…')} />
          : queue === 'cases' ? (cases.length === 0
            ? <EmptyState title={t('No cases yet')} message={t('Create a case with New Case, or open one from a severity 7+ alert. Owner, status and SLA will show here.')} />
            : <Table<any>
                headers={['Case ID', 'Incident Title', 'Priority', 'SLA Target', 'Status', 'Assigned Analyst', 'Actions']}
                data={cases}
                renderRow={(c) => (
                  <tr key={c.id} className="border-b border-[var(--eoh-hairline)] last:border-0">
                    <td className="p-3 font-mono text-xs font-bold text-[#007aff]">{c.id}</td>
                    <td className="p-3 text-xs font-bold text-slate-900 dark:text-white max-w-xs">{c.title}</td>
                    <td className="p-3"><span className={`rounded-full px-2.5 py-1 text-[11px] font-bold ${c.priority === 'CRITICAL' ? 'bg-red-500/15 text-red-600 dark:text-red-300' : c.priority === 'HIGH' ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300' : 'bg-[#007aff]/10 text-[#007aff] dark:text-sky-300'}`}>{c.priority}</span></td>
                    <td className="p-3 text-xs font-semibold text-slate-500 dark:text-slate-400">{c.slaTimer || t('No SLA set')}</td>
                    <td className="p-3">
                      <select value={c.status} aria-label={t('Case status')}
                        onChange={(e) => act(() => api.updateCase(c.id, { status: e.target.value }))}
                        className="rounded-lg border border-[var(--eoh-hairline)] bg-white/70 px-2 py-1 text-xs font-bold dark:bg-white/[0.07]">
                        <option value="OPEN">{t('OPEN')}</option>
                        <option value="IN_PROGRESS">IN_PROGRESS</option>
                        <option value="RESOLVED">{t('RESOLVED')}</option>
                        <option value="CLOSED">{t('CLOSED')}</option>
                      </select></td>
                    <td className="p-3 text-xs font-bold text-slate-700 dark:text-gray-200">{c.owner}</td>
                    <td className="p-3">
                      <button type="button" aria-label={t('Delete case')} title={t('Delete case')}
                        onClick={() => { if (window.confirm(t('Delete this case?'))) act(() => api.deleteCase(c.id)); }}
                        className="rounded-lg p-1.5 text-red-600 hover:bg-red-500/10"><Trash2 size={14} /></button>
                    </td>
                  </tr>)} />)
          : alertRows(shownAlerts, queue === 'gustavo'
              ? 'No severity 7+ alerts are waiting. When one arrives it lands here for Gustavo.'
              : queue === 'ai'
                ? 'No severity 1–6 alerts right now. The AI handles this band and every action is audited.'
                : 'No open alerts. Connect an endpoint and real alerts will land here.')}
      </Card>
      <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Create New SOC Security Incident Case">
        <form onSubmit={handleCreateCase} className="space-y-4">
          <div>
            <label className="block text-xs font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Incident Title')}</label>
            <input type="text" required value={title} onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. LSASS Process Injection"
              className="w-full rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-3.5 py-2 text-xs dark:bg-white/[0.07]" />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Priority Severity')}</label>
              <select value={priority} onChange={(e) => setPriority(e.target.value)}
                className="w-full rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-3.5 py-2 text-xs font-bold dark:bg-white/[0.07]">
                <option value="CRITICAL">{t('CRITICAL')}</option>
                <option value="HIGH">{t('HIGH')}</option>
                <option value="MEDIUM">{t('MEDIUM')}</option>
                <option value="LOW">{t('LOW')}</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Assigned Lead Analyst')}</label>
              <input type="text" required value={owner} onChange={(e) => setOwner(e.target.value)}
                placeholder="e.g. Lead SOC Analyst"
                className="w-full rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-3.5 py-2 text-xs dark:bg-white/[0.07]" />
            </div>
          </div>
          <div>
            <label className="block text-xs font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Incident Description & Evidence')}</label>
            <textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)}
              placeholder="Provide event details, compromised IP addresses, affected hostnames, or rule triggers..."
              className="w-full rounded-xl border border-[var(--eoh-hairline)] bg-white/70 px-3.5 py-2 text-xs dark:bg-white/[0.07]" />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setIsModalOpen(false)}
              className="eoh-glass-soft rounded-full px-4 py-2 text-xs font-bold">{t('Cancel')}</button>
            <button type="submit" className="rounded-full bg-indigo-600 px-4 py-2 text-xs font-bold text-white">{t('Open Case')}</button>
          </div>
        </form>
      </Modal>
    </div>
  );
};

// =========================================================================
// 3. HORUS AUTOMATE (SOAR VISUAL PLAYBOOK BUILDER)
// =========================================================================
export const HorusAutomateView: React.FC = () => {
  const [playbooks, setPlaybooks] = useState<any[]>([]);
  const [executingId, setExecutingId] = useState<string | null>(null);
  const [lastExecutedMessage, setLastExecutedMessage] = useState<string | null>(null);

  const loadPlaybooks = async () => {
    try {
      const data = await api.getPlaybooks();
      setPlaybooks(Array.isArray(data) ? data : []);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    loadPlaybooks();
  }, []);

  const handleExecute = async (id: string) => {
    setExecutingId(id);
    setLastExecutedMessage(null);
    try {
      const res = await api.executePlaybook(id);
      setLastExecutedMessage(`SOAR Playbook '${res.playbook.name}' successfully executed! Action: ${res.playbook.action}`);
      loadPlaybooks();
    } catch (e: any) {
      console.error(e);
      setLastExecutedMessage(e?.message || 'Playbook execution failed.');
    } finally {
      setExecutingId(null);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS AUTOMATE — SOAR Visual Playbook Engine" />

      {lastExecutedMessage && (
        <div className="p-4 bg-emerald-50 dark:bg-emerald-950/80 border border-emerald-300 dark:border-emerald-800 rounded-2xl flex items-center justify-between text-xs text-emerald-800 dark:text-emerald-200 font-bold">
          <div className="flex items-center space-x-2">
            <CheckCircle size={16} className="text-emerald-500 shrink-0" />
            <span>{lastExecutedMessage}</span>
          </div>
          <button onClick={() => setLastExecutedMessage(null)} className="text-emerald-500 hover:text-emerald-800 dark:hover:text-white">{t('Dismiss')}</button>
        </div>
      )}

      <div className="p-6 eoh-glass-soft rounded-[20px] space-y-6">
        <div className="flex items-center justify-between border-b border-slate-100 dark:border-gray-800 pb-4">
          <h3 className="text-sm font-black text-slate-900 dark:text-white uppercase tracking-wider flex items-center">
            <Play size={18} className="mr-2 text-indigo-500" /> Active SOAR Orchestration Playbooks
          </h3>
          <span className="text-xs font-mono text-slate-500 dark:text-gray-400">{t('Playbooks returned by the server')}</span>
        </div>

        {playbooks.length === 0 && (
          <p className="text-xs text-slate-400 dark:text-gray-500 italic py-8 text-center">No data yet — no playbooks returned by the server.</p>
        )}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {playbooks.map((p) => (
            <div key={p.id} className="p-5 bg-slate-50 dark:bg-gray-950 rounded-2xl border border-slate-200 dark:border-gray-800 space-y-4 flex flex-col justify-between">
              <div className="space-y-2">
                <div className="flex justify-between items-center">
                  <h4 className="font-bold text-sm text-slate-900 dark:text-white">{p.name}</h4>
                  <span className="px-2.5 py-0.5 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300 font-bold text-[10px]">{p.status || 'No data yet'}</span>
                </div>
                <p className="text-xs text-slate-600 dark:text-gray-400">{t('Trigger:')}<strong className="text-indigo-600 dark:text-indigo-400">{p.trigger}</strong></p>
                <div className="text-xs text-slate-700 dark:text-gray-300 font-mono bg-white dark:bg-gray-900 p-3 rounded-xl border border-slate-200 dark:border-gray-800 leading-relaxed">
                  {p.action}
                </div>
              </div>

              <div className="pt-2 flex items-center justify-between border-t border-slate-200 dark:border-gray-800/80">
                <span className="text-[10px] font-mono text-slate-500 dark:text-gray-400">
                  Executions: <strong className="text-slate-900 dark:text-white">{p.executionsCount || 0}</strong>
                </span>
                <button
                  onClick={() => handleExecute(p.id)}
                  disabled={executingId === p.id}
                  className="bg-indigo-600 hover:bg-indigo-500 text-white font-bold px-3.5 py-1.5 rounded-xl text-xs flex items-center shadow-md shadow-indigo-600/30 transition-all hover:scale-[1.01] disabled:opacity-50"
                >
                  {executingId === p.id ? (
                    <Loader2 size={14} className="animate-spin mr-1.5" />
                  ) : (
                    <Play size={14} className="mr-1.5" />
                  )}
                  <span>{t('Run Playbook')}</span>
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>
      <AutomationPanel />
    </div>
  );
};

// =========================================================================
// 4. HORUS ORACLE (AI SECURITY ASSISTANT & ROOT CAUSE SUMMARIZER)
// =========================================================================
export const HorusOracleView: React.FC = () => {
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);
  const [chatLog, setChatLog] = useState<Array<{ sender: 'user' | 'oracle'; text: string }>>([
    { 
      sender: 'oracle', 
      text: 'I am Horus Oracle, your Cyverax AI Security Assistant. Ask me about the alerts and agents in this console.' 
    }
  ]);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim() || loading) return;

    const userText = query.trim();
    setChatLog(prev => [...prev, { sender: 'user', text: userText }]);
    setQuery('');
    setLoading(true);

    try {
      const res = await api.askOracle(userText);
      setChatLog(prev => [...prev, { sender: 'oracle', text: res.reply }]);
    } catch (err) {
      setChatLog(prev => [...prev, { sender: 'oracle', text: 'The Oracle request failed. Please try again, or configure the AI integration on the server.' }]);
    } finally {
      setLoading(false);
    }
  };

  const handleQuickQuestion = (promptText: string) => {
    setQuery(promptText);
  };

  // Structured extractive summaries (shift handover / daily briefing):
  // same chat surface and chip styling, grounded text with record-ID
  // citations appended as an Oracle message.
  const handleSummary = async (kind: 'shift-handover' | 'daily-briefing', label: string) => {
    if (loading) return;
    setChatLog(prev => [...prev, { sender: 'user', text: label }]);
    setLoading(true);
    try {
      const res = await api.getOracleSummary(kind);
      setChatLog(prev => [...prev, { sender: 'oracle', text: res.text || res.reply || '' }]);
    } catch (err) {
      setChatLog(prev => [...prev, { sender: 'oracle', text: 'The Oracle request failed. Please try again, or configure the AI integration on the server.' }]);
    } finally {
      setLoading(false);
    }
  };

  // Persisted summary history (phase 8B): same chip row/chat surface;
  // lists saved summaries (title, kind, time, delivery) from history.
  const handleHistory = async () => {
    if (loading) return;
    const label = t('Summary history');
    setChatLog(prev => [...prev, { sender: 'user', text: label }]);
    setLoading(true);
    try {
      const res = await api.getOracleHistory({ limit: '20' });
      const lines = (res.summaries || []).map((r: any) =>
        `- ${r.generatedAt} [${r.kind}] ${r.title} (${r.id})` +
        (r.delivery?.results?.length
          ? ` — ${r.delivery.results.map((d: any) =>
              `${d.channel}: ${d.statusLabel === 'dead_letter' ? t('dead letter (redrive available)')
                : d.ok ? t('delivered') : d.configured ? t('failed') : t('not configured')}`).join(', ')}`
          : ''));
      setChatLog(prev => [...prev, { sender: 'oracle',
        text: lines.length ? lines.join('\n') : t('No saved Oracle summaries yet.') }]);
    } catch (err) {
      setChatLog(prev => [...prev, { sender: 'oracle', text: 'The Oracle request failed. Please try again, or configure the AI integration on the server.' }]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="HORUS ORACLE — AI Security Assistant & Root Cause Summarizer" />

      <div className="eoh-glass-soft rounded-[20px] p-6 flex flex-col h-[560px]">
        
        {/* Quick Suggestion Chips */}
        <div className="flex items-center gap-2 pb-4 overflow-x-auto border-b border-slate-100 dark:border-gray-800 shrink-0 custom-scrollbar">
          <span className="text-[10px] font-mono font-bold uppercase text-slate-400 shrink-0">{t('Quick Queries:')}</span>
          {[
            'Summarize the latest critical alerts',
            'Which agents need attention?',
            'Explain the most common MITRE technique in recent alerts',
            'What should I investigate first?'
          ].map((prompt, idx) => (
            <button
              key={idx}
              type="button"
              onClick={() => handleQuickQuestion(prompt)}
              className="text-[11px] font-medium bg-slate-100 dark:bg-gray-800 hover:bg-indigo-50 dark:hover:bg-indigo-950 text-slate-700 dark:text-gray-300 hover:text-indigo-600 dark:hover:text-indigo-300 px-3 py-1 rounded-xl border border-slate-200 dark:border-gray-700/80 transition-colors shrink-0"
            >
              {prompt}
            </button>
          ))}
          <button
            type="button"
            onClick={handleHistory}
            className="text-[11px] font-medium bg-slate-100 dark:bg-gray-800 hover:bg-indigo-50 dark:hover:bg-indigo-950 text-slate-700 dark:text-gray-300 hover:text-indigo-600 dark:hover:text-indigo-300 px-3 py-1 rounded-xl border border-slate-200 dark:border-gray-700/80 transition-colors shrink-0"
          >
            {t('Summary history')}
          </button>
          {([
            ['shift-handover', t('Shift handover summary')],
            ['daily-briefing', t('Daily SOC briefing')],
          ] as const).map(([kind, label]) => (
            <button
              key={kind}
              type="button"
              onClick={() => handleSummary(kind, label)}
              className="text-[11px] font-medium bg-slate-100 dark:bg-gray-800 hover:bg-indigo-50 dark:hover:bg-indigo-950 text-slate-700 dark:text-gray-300 hover:text-indigo-600 dark:hover:text-indigo-300 px-3 py-1 rounded-xl border border-slate-200 dark:border-gray-700/80 transition-colors shrink-0"
            >
              {label}
            </button>
          ))}
        </div>

        {/* Chat History */}
        <div className="flex-1 overflow-y-auto space-y-4 py-4 pr-2 custom-scrollbar">
          {chatLog.map((msg, i) => (
            <div key={i} className={`flex ${msg.sender === 'user' ? 'justify-end' : 'justify-start'}`}>
              <div className={`max-w-xl p-4 rounded-2xl text-xs leading-relaxed ${
                msg.sender === 'user' 
                  ? 'bg-indigo-600 text-white rounded-br-none shadow-md' 
                  : 'bg-slate-100 dark:bg-gray-800 text-slate-900 dark:text-gray-100 rounded-bl-none border border-slate-200 dark:border-gray-700'
              }`}>
                {msg.sender === 'oracle' && (
                  <span className="font-bold text-indigo-600 dark:text-indigo-400 block mb-1 flex items-center">
                    <Bot size={15} className="mr-1.5" /> HORUS ORACLE AI
                  </span>
                )}
                <div className="whitespace-pre-line">{msg.text}</div>
              </div>
            </div>
          ))}

          {loading && (
            <div className="flex justify-start">
              <div className="bg-slate-100 dark:bg-gray-800 p-4 rounded-2xl rounded-bl-none border border-slate-200 dark:border-gray-700 text-xs flex items-center space-x-2 text-indigo-500">
                <Loader2 size={16} className="animate-spin" />
                <span>{t('Horus Oracle is working...')}</span>
              </div>
            </div>
          )}
        </div>

        {/* Input bar */}
        <form onSubmit={handleSend} className="pt-3 border-t border-slate-100 dark:border-gray-800 flex gap-2 shrink-0">
          <input 
            type="text" 
            placeholder={t('Ask Horus Oracle...')} 
            value={query} 
            onChange={e => setQuery(e.target.value)} 
            className="flex-1 bg-slate-50 dark:bg-gray-800 border border-slate-200 dark:border-gray-700 rounded-xl px-4 py-2.5 text-xs text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500 font-medium" 
          />
          <button 
            type="submit" 
            disabled={loading || !query.trim()}
            className="bg-indigo-600 hover:bg-indigo-500 text-white font-bold px-5 py-2.5 rounded-xl text-xs flex items-center shadow-md shadow-indigo-600/30 transition-all hover:scale-[1.01] disabled:opacity-50"
          >
            <Send size={14} className="mr-1.5" /> Ask Oracle
          </button>
        </form>
      </div>
      <OracleModelPanel />
      <OracleTasksPanel />
      <NeuralEnginePanel />
    </div>
  );
};

// =========================================================================
// 5. HORUS COMPLIANCE — built-in compliance automation (framework select,
//    host scan, gap list, one-click remediation, documentation generation).
//    Implemented in HorusComplianceView.tsx; re-exported here so existing
//    imports/design stay unchanged. The old hardcoded NOT ASSESSED cards
//    and CSV export are gone: all data comes from the real scan API.
// =========================================================================
export { HorusComplianceView } from './HorusComplianceView';

import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { PageHeader, Modal, Card } from '../UI';
import { Table } from '../Table';
import { getAlertLevelColor, getSeverityColor } from '../../constants';
import { Alert, Vulnerability, FimEvent, MitreItem } from '../../types';
import { api } from '../../services/api';
import { Plus, Check, ShieldAlert, FileText, Bug, Search, Filter } from 'lucide-react';

export const SecurityEventsView: React.FC<{ data: Alert[]; onRefresh?: () => void; focusAlertId?: string; focusNonce?: number }> = ({ data, onRefresh, focusAlertId, focusNonce }) => {
    const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);

    // Global-search deep link: open the exact alert that was clicked.
    useEffect(() => {
        if (!focusAlertId) return;
        const match = data.find((item) => item.id === focusAlertId);
        if (match) setSelectedAlert(match);
    }, [focusAlertId, focusNonce, data]);
    const [filterLevel, setFilterLevel] = useState<number>(0);
    const [searchQuery, setSearchQuery] = useState('');
    const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
    const [newEvent, setNewEvent] = useState({
        description: '',
        rule: 'Custom Security Incident',
        level: 10,
        technique: 'T1059',
        tactic: 'Execution',
        agentName: ''
    });

    const handleCreateEvent = async (e: React.FormEvent) => {
        e.preventDefault();
        await api.createSecurityEvent(newEvent);
        setIsCreateModalOpen(false);
        setNewEvent({ description: '', rule: 'Custom Security Incident', level: 10, technique: 'T1059', tactic: 'Execution', agentName: '' });
        if (onRefresh) onRefresh();
    };

    const handleAcknowledge = async (id: string) => {
        await api.acknowledgeSecurityEvent(id);
        setSelectedAlert(null);
        if (onRefresh) onRefresh();
    };

    const filteredData = data.filter(item => {
        const matchesLevel = item.level >= filterLevel;
        const matchesSearch = !searchQuery || 
            item.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
            item.rule?.toLowerCase().includes(searchQuery.toLowerCase()) ||
            item.agent?.toLowerCase().includes(searchQuery.toLowerCase());
        return matchesLevel && matchesSearch;
    });

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="Security Events Log">
                <button 
                    onClick={() => setIsCreateModalOpen(true)}
                    className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105"
                >
                    <Plus size={18} className="mr-2" /> Log Custom Event
                </button>
            </PageHeader>

            {/* Filter Bar */}
            <div className="flex flex-col sm:flex-row items-center justify-between gap-4 bg-white dark:bg-gray-800/80 p-4 rounded-2xl border border-slate-200 dark:border-gray-700 shadow-xs">
                <div className="flex items-center bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-700 rounded-xl px-3 py-1.5 w-full sm:w-80 text-sm">
                    <Search size={16} className="text-slate-400 dark:text-gray-400 mr-2 shrink-0" />
                    <input 
                        type="text" 
                        placeholder={t('Search event description, agent, rule...')} 
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        className="bg-transparent focus:outline-none w-full text-slate-900 dark:text-white placeholder-slate-400 dark:placeholder-gray-500 text-xs font-medium"
                    />
                </div>

                <div className="flex items-center space-x-3 w-full sm:w-auto">
                    <Filter size={16} className="text-slate-400 dark:text-gray-400" />
                    <span className="text-xs text-slate-500 dark:text-gray-400 font-bold">{t('Min Severity Level:')}</span>
                    <select 
                        value={filterLevel} 
                        onChange={(e) => setFilterLevel(Number(e.target.value))}
                        className="bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-700 rounded-xl px-3 py-1.5 text-xs text-slate-800 dark:text-white focus:outline-none focus:ring-1 focus:ring-indigo-500 font-bold"
                    >
                        <option value={0}>{t('All Levels (0+)')}</option>
                        <option value={5}>{t('Medium (5+)')}</option>
                        <option value={8}>{t('High (8+)')}</option>
                        <option value={12}>{t('Critical (12+)')}</option>
                    </select>
                </div>
            </div>

            <Table<Alert> 
                headers={['Timestamp', 'Level', 'Rule Description', 'Agent', 'MITRE ATT&CK', 'Action']} 
                data={filteredData} 
                renderRow={(item) => (
                    <tr key={item.id} className="border-b border-slate-100 dark:border-gray-800 hover:bg-slate-50 dark:hover:bg-gray-800/50 transition-colors cursor-pointer" onClick={() => setSelectedAlert(item)}>
                        <td className="p-3 text-slate-500 dark:text-gray-400 whitespace-nowrap text-xs">{item.timestamp || item.time}</td>
                        <td className="p-3">
                            <span className={`px-2.5 py-1 rounded-full text-xs font-bold ${getAlertLevelColor(item.level)}`}>
                                Lvl {item.level}
                            </span>
                        </td>
                        <td className="p-3 font-semibold text-slate-900 dark:text-gray-200">{item.rule || item.description}</td>
                        <td className="p-3 text-indigo-600 dark:text-indigo-300 font-bold text-xs">{item.agent || item.agentName}</td>
                        <td className="p-3 font-mono text-xs text-indigo-600 dark:text-indigo-300 bg-indigo-50 dark:bg-indigo-900/20 px-2 py-1 rounded-md inline-block font-bold">{item.Mitre || item.technique}</td>
                        <td className="p-3">
                            <button onClick={(e) => { e.stopPropagation(); setSelectedAlert(item); }} className="text-xs bg-slate-100 dark:bg-gray-700 hover:bg-slate-200 dark:hover:bg-gray-600 text-slate-800 dark:text-gray-200 px-3 py-1 rounded-lg font-bold">
                                Inspect
                            </button>
                        </td>
                    </tr>
                )} 
            />

            {/* Inspect Event Modal */}
            <Modal isOpen={!!selectedAlert} onClose={() => setSelectedAlert(null)} title="Security Event Details">
                {selectedAlert && (
                    <div className="space-y-4 text-xs font-sans">
                        <div className="bg-slate-50 dark:bg-gray-900 p-4 rounded-2xl border border-slate-200 dark:border-gray-800 space-y-2">
                            <div className="flex justify-between items-center border-b border-slate-200 dark:border-gray-800 pb-2">
                                <span className="font-bold text-slate-900 dark:text-white text-sm">{selectedAlert.rule || 'No data yet'}</span>
                                <span className={`px-2 py-0.5 rounded-full font-bold ${getAlertLevelColor(selectedAlert.level)}`}>
                                    Level {selectedAlert.level}
                                </span>
                            </div>
                            <p className="text-slate-700 dark:text-gray-300">{selectedAlert.description}</p>
                            <div className="grid grid-cols-2 gap-2 text-slate-500 dark:text-gray-400 text-[11px] pt-2">
                                <div>{t('Agent:')}<span className="text-indigo-600 dark:text-indigo-300 font-bold">{selectedAlert.agent || selectedAlert.agentName}</span></div>
                                <div>{t('Rule ID:')}<span className="text-indigo-600 dark:text-indigo-300 font-mono font-bold">{selectedAlert.ruleId}</span></div>
                                <div>{t('Technique:')}<span className="text-indigo-600 dark:text-indigo-300 font-mono font-bold">{selectedAlert.technique || selectedAlert.Mitre}</span></div>
                                <div>{t('Tactic:')}<span className="text-indigo-600 dark:text-indigo-300 font-bold">{selectedAlert.tactic}</span></div>
                            </div>
                        </div>

                        <div>
                            <span className="text-slate-400 dark:text-gray-400 text-[10px] uppercase font-bold block mb-1">{t('Raw Syslog Payload')}</span>
                            <pre className="bg-slate-900 text-emerald-400 p-3 rounded-xl text-[11px] font-mono overflow-x-auto border border-slate-800">
                                {JSON.stringify(selectedAlert, null, 2)}
                            </pre>
                        </div>

                        <div className="flex justify-end space-x-3 pt-2">
                            <button onClick={() => setSelectedAlert(null)} className="px-4 py-2 bg-slate-100 dark:bg-gray-700 text-slate-700 dark:text-gray-300 rounded-xl font-bold">{t('Close')}</button>
                            <button onClick={() => handleAcknowledge(selectedAlert.id)} title="Acknowledges this event (record is preserved)" className="px-5 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-xl font-bold shadow-md">
                                Acknowledge & Resolve
                            </button>
                        </div>
                    </div>
                )}
            </Modal>

            {/* Create Event Modal */}
            <Modal isOpen={isCreateModalOpen} onClose={() => setIsCreateModalOpen(false)} title="Log Security Incident">
                <form onSubmit={handleCreateEvent} className="space-y-4">
                    <div>
                        <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Event Description')}</label>
                        <input type="text" placeholder="e.g. Unauthorized file download" value={newEvent.description} onChange={e => setNewEvent({...newEvent, description: e.target.value})} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white text-sm" required />
                    </div>
                    <div>
                        <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Rule Name')}</label>
                        <input type="text" placeholder="e.g. Data Exfiltration Alert" value={newEvent.rule} onChange={e => setNewEvent({...newEvent, rule: e.target.value})} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white text-sm" required />
                    </div>
                    <div>
                        <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Level Severity (1-15)')}</label>
                        <input type="number" min="1" max="15" value={newEvent.level} onChange={e => setNewEvent({...newEvent, level: Number(e.target.value)})} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white text-sm" required />
                    </div>
                    <div className="flex justify-end pt-4">
                        <button type="submit" className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2.5 px-6 rounded-xl shadow-md">{t('Transmit Event')}</button>
                    </div>
                </form>
            </Modal>
        </div>
    );
};

export const VulnerabilitiesView: React.FC<{ data: Vulnerability[]; onRefresh?: () => void; focusId?: string }> = ({ data, onRefresh, focusId }) => {
    // Real patching: dispatch patch_package to the affected agent via the
    // command channel; the server marks Patched only after the agent
    // verifies the post-patch package version. No record-only patching.
    const [patchMsg, setPatchMsg] = useState('');
    const handlePatch = async (vuln: Vulnerability) => {
        setPatchMsg(`Patching ${vuln.package} via agent…`);
        try {
            const { authFetch } = await import('../../services/api');
            const res = await authFetch(`/api/additions/vuln/${vuln.id}/patch`, {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ waitSec: 120 }),
            });
            const data = await res.json().catch(() => ({}));
            setPatchMsg(res.ok
                ? `${vuln.package}: ${data.vulnerability?.status || data.message || 'patch dispatched'}`
                : `Patch failed: ${data.error || res.status}`);
        } catch (e: any) { setPatchMsg(`Patch failed: ${e.message}`); }
        if (onRefresh) onRefresh();
        loadQueue();
    };

    // Exposure risk prioritization queue (Phase 7B + Phase 12 EPSS):
    // server-scored from CISA KEV presence, recorded CVSS/severity, FIRST
    // EPSS exploit probability, age vs SLA clock, asset criticality, and
    // internet exposure. Unknown inputs stay unknown / not available.
    const [queueData, setQueueData] = useState<any>(null);
    const [queueError, setQueueError] = useState('');
    const [priorityFilter, setPriorityFilter] = useState('');
    const [kevOnly, setKevOnly] = useState(false);
    const [breachedOnly, setBreachedOnly] = useState(false);
    const [highEpssOnly, setHighEpssOnly] = useState(false);
    const [epssMsg, setEpssMsg] = useState('');
    const [slaMsg, setSlaMsg] = useState('');
    const loadQueue = async () => {
        try {
            const params = new URLSearchParams({ limit: '200' });
            if (priorityFilter) params.set('priority', priorityFilter);
            if (kevOnly) params.set('kev', 'true');
            if (breachedOnly) params.set('breached', 'true');
            if (highEpssOnly) params.set('minEpss', '0.1');
            setQueueData(await api.getExposureQueue(params.toString()));
            setQueueError('');
        } catch (e: any) { setQueueError(e.message || 'Failed to load exposure queue'); }
    };
    useEffect(() => { loadQueue(); }, [priorityFilter, kevOnly, breachedOnly, highEpssOnly, data.length]);

    const runSlaCheck = async () => {
        setSlaMsg(t('Checking SLA clocks…'));
        try {
            const r = await api.runExposureSlaCheck();
            setSlaMsg(`${t('SLA check complete')}: ${r.created?.length || 0} ${t('new alert(s)')}, ${r.alreadyAlerted || 0} ${t('already alerted')}.`);
        } catch (e: any) { setSlaMsg(`${t('SLA check failed')}: ${e.message}`); }
        loadQueue();
    };
    const refreshEpss = async () => {
        setEpssMsg(t('Refreshing FIRST EPSS scores…'));
        try {
            const r = await api.refreshExposureEpss();
            setEpssMsg(`${t('EPSS refresh complete')}: ${r.epss?.available || 0}/${r.epss?.requested || 0} ${t('CVE(s) with an EPSS score')}` +
                (r.epss?.fetchFailed ? `, ${r.epss.fetchFailed} ${t('not available (lookup failed)')}` : '') + '.');
        } catch (e: any) { setEpssMsg(`${t('EPSS refresh failed')}: ${e.message}`); }
        loadQueue();
    };
    const setAssetProfile = async (item: any, patch: any) => {
        if (!item.agentId) return;
        try { await api.setExposureAssetProfile(item.agentId, patch); } catch { /* surfaced on reload */ }
        loadQueue();
    };
    const priorityCls = (p: string) => p === 'P1'
        ? 'bg-red-100 dark:bg-red-950/40 text-red-800 dark:text-red-300'
        : p === 'P2' ? 'bg-amber-100 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300'
        : p === 'P3' ? 'bg-indigo-100 dark:bg-indigo-950/40 text-indigo-800 dark:text-indigo-300'
        : 'bg-slate-100 dark:bg-gray-700 text-slate-700 dark:text-gray-300';
    const summary = queueData?.summary;

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="Vulnerability Management & CVEs" />
            {patchMsg && <div className="text-sm text-slate-600 dark:text-gray-300">{patchMsg}</div>}

            <div className="space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <h2 className="text-lg font-bold text-slate-900 dark:text-white">{t('Prioritized Exposure Queue')}</h2>
                    <div className="flex gap-2">
                        <button onClick={refreshEpss} className="bg-slate-100 hover:bg-slate-200 dark:bg-gray-700 dark:hover:bg-gray-600 text-slate-800 dark:text-white text-xs font-bold px-4 py-2 rounded-xl shadow-xs transition-colors">
                            {t('Refresh EPSS')}
                        </button>
                        <button onClick={runSlaCheck} className="bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold px-4 py-2 rounded-xl shadow-xs transition-colors">
                            {t('Run SLA Check')}
                        </button>
                    </div>
                </div>
                <p className="text-xs text-slate-500 dark:text-gray-400">
                    {t('Scored from CISA KEV presence (25), recorded CVSS/severity (25), FIRST EPSS exploit probability (15), age against the remediation SLA clock (15), asset criticality (10), and internet exposure (10). Unknown inputs score zero and are shown as unknown or not available — nothing is invented, and a missing EPSS score is not zero risk.')}
                </p>
                {slaMsg && <div className="text-sm text-slate-600 dark:text-gray-300">{slaMsg}</div>}
                {epssMsg && <div className="text-sm text-slate-600 dark:text-gray-300">{epssMsg}</div>}
                {queueError && <div className="text-sm text-red-600 dark:text-red-400">{queueError}</div>}
                {summary && (
                    <div className="flex flex-wrap gap-2 text-xs font-bold">
                        <span className={`px-2.5 py-1 rounded-full ${priorityCls('P1')}`}>P1: {summary.byPriority.P1}</span>
                        <span className={`px-2.5 py-1 rounded-full ${priorityCls('P2')}`}>P2: {summary.byPriority.P2}</span>
                        <span className={`px-2.5 py-1 rounded-full ${priorityCls('P3')}`}>P3: {summary.byPriority.P3}</span>
                        <span className={`px-2.5 py-1 rounded-full ${priorityCls('P4')}`}>P4: {summary.byPriority.P4}</span>
                        <span className="px-2.5 py-1 rounded-full bg-red-100 dark:bg-red-950/40 text-red-800 dark:text-red-300">{t('Known exploited (KEV)')}: {summary.kevKnownExploited}</span>
                        <span className="px-2.5 py-1 rounded-full bg-red-100 dark:bg-red-950/40 text-red-800 dark:text-red-300">{t('SLA breached')}: {summary.slaBreached}</span>
                        <span className="px-2.5 py-1 rounded-full bg-amber-100 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300">{t('SLA at risk')}: {summary.slaAtRisk}</span>
                        <span className="px-2.5 py-1 rounded-full bg-orange-100 dark:bg-orange-950/40 text-orange-800 dark:text-orange-300" title={t('FIRST EPSS exploit probability at or above 10%')}>{t('High EPSS (≥10%)')}: {summary.epssHigh ?? 0}</span>
                        <span className="px-2.5 py-1 rounded-full bg-slate-100 dark:bg-gray-700 text-slate-700 dark:text-gray-300">{t('EPSS not available')}: {summary.epssNotAvailable ?? 0}</span>
                    </div>
                )}
                {queueData?.epss && (queueData.epss.disabled || queueData.epss.fetchFailed > 0) && (
                    <div className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 rounded-xl px-3 py-2">
                        {queueData.epss.disabled
                            ? t('FIRST EPSS lookup is disabled by operator configuration. EPSS below is not available, not zero risk.')
                            : t('FIRST EPSS lookup failed for some CVEs (offline or API unreachable). Those EPSS values are not available, not zero risk; cached scores are labelled stale.')}
                    </div>
                )}
                {queueData && !queueData.kevCatalog?.loaded && (
                    <div className="text-xs text-amber-700 dark:text-amber-300 bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800 rounded-xl px-3 py-2">
                        {t('CISA KEV catalog is not loaded yet — refresh the threat feed. KEV status below is unknown, not negative.')}
                    </div>
                )}
                <div className="flex flex-wrap items-center gap-3 text-xs font-bold text-slate-600 dark:text-gray-300">
                    <select value={priorityFilter} onChange={(e) => setPriorityFilter(e.target.value)} className="bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-700 rounded-xl px-3 py-1.5 text-slate-800 dark:text-white focus:outline-none">
                        <option value="">{t('All priorities')}</option>
                        <option value="P1">P1</option><option value="P2">P2</option>
                        <option value="P3">P3</option><option value="P4">P4</option>
                    </select>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={kevOnly} onChange={(e) => setKevOnly(e.target.checked)} />
                        {t('KEV only')}
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={breachedOnly} onChange={(e) => setBreachedOnly(e.target.checked)} />
                        {t('SLA breached only')}
                    </label>
                    <label className="flex items-center gap-1.5 cursor-pointer">
                        <input type="checkbox" checked={highEpssOnly} onChange={(e) => setHighEpssOnly(e.target.checked)} />
                        {t('High EPSS only')}
                    </label>
                </div>
                <Table<any>
                    headers={['Priority', 'Score', 'Finding', 'Asset', 'KEV', 'EPSS', 'CVSS / Severity', 'Age / SLA', 'Asset Criticality', 'Internet Exposure', 'Why This Score']}
                    data={queueData?.queue || []}
                    renderRow={(item: any) => (
                        <tr key={`${item.kind}-${item.id}`} className={`border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50 transition-colors ${focusId === item.id ? 'bg-indigo-50 dark:bg-indigo-950/40' : ''}`}>
                            <td className="p-3"><span className={`px-2.5 py-1 rounded-full text-xs font-bold ${priorityCls(item.priority)}`}>{item.priority}</span></td>
                            <td className="p-3 font-mono text-xs font-bold text-slate-800 dark:text-gray-200" title={`${t('Evidence completeness')}: ${item.completenessPct}%`}>{item.score}</td>
                            <td className="p-3 text-slate-800 dark:text-gray-300 font-medium text-xs">
                                <div className="font-bold">{item.title}</div>
                                <div className="text-slate-400 dark:text-gray-500">{item.kind} · {item.source} · {item.status}</div>
                            </td>
                            <td className="p-3 text-indigo-600 dark:text-indigo-300 font-bold text-xs">{item.agentName || item.target || t('Unknown')}</td>
                            <td className="p-3 text-xs">
                                {item.kev.status === 'known-exploited'
                                    ? <span className="px-2.5 py-0.5 rounded-full font-bold bg-red-100 dark:bg-red-950/40 text-red-800 dark:text-red-300" title={`${t('CISA due date')}: ${item.kev.dueDate || t('Unknown')}`}>{t('Known exploited')}</span>
                                    : item.kev.status === 'not-in-catalog'
                                        ? <span className="text-slate-500 dark:text-gray-400">{t('Not in catalog')}</span>
                                        : <span className="text-amber-600 dark:text-amber-400">{t('Unknown')}</span>}
                            </td>
                            <td className="p-3 text-xs" title={item.epss?.detail || ''}>
                                {item.epss?.score !== null && item.epss?.score !== undefined ? (
                                    <span className={item.epss.score >= 0.1 ? 'font-mono font-bold text-orange-700 dark:text-orange-300' : 'font-mono text-slate-700 dark:text-gray-300'}>
                                        {(item.epss.score * 100).toFixed(item.epss.score >= 0.01 ? 1 : 3)}%
                                        {item.epss.percentile !== null && item.epss.percentile !== undefined &&
                                            <span className="block text-[10px] font-normal text-slate-400 dark:text-gray-500">{t('percentile')} {(item.epss.percentile * 100).toFixed(1)}</span>}
                                        {item.epss.stale && <span className="block text-[10px] font-normal text-amber-600 dark:text-amber-400">{t('stale cache')}</span>}
                                    </span>
                                ) : <span className="text-amber-600 dark:text-amber-400">{item.cve ? t('Not available') : t('Unknown')}</span>}
                            </td>
                            <td className="p-3 text-xs text-slate-700 dark:text-gray-300">
                                {item.severity.cvssScore !== null
                                    ? <span className="font-mono font-bold">CVSS {item.severity.cvssScore}</span>
                                    : item.severity.severityWord || <span className="text-amber-600 dark:text-amber-400">{t('Unknown')}</span>}
                            </td>
                            <td className="p-3 text-xs">
                                {item.sla.status === 'unknown-age'
                                    ? <span className="text-amber-600 dark:text-amber-400">{t('Unknown age')}</span>
                                    : <span className={item.sla.status === 'breached' ? 'text-red-600 dark:text-red-400 font-bold' : item.sla.status === 'at-risk' ? 'text-amber-600 dark:text-amber-400 font-bold' : 'text-slate-600 dark:text-gray-300'}>
                                        {item.ageDays}d · {item.sla.status === 'breached' ? t('Breached') : item.sla.status === 'at-risk' ? t('At risk') : t('Within SLA')}
                                      </span>}
                            </td>
                            <td className="p-3 text-xs">
                                {item.agentId ? (
                                    <select value={item.asset.criticality} onChange={(e) => setAssetProfile(item, { criticality: e.target.value })} className="bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-700 rounded-lg px-2 py-1 text-slate-800 dark:text-white focus:outline-none">
                                        <option value="unknown">{t('Unknown')}</option>
                                        <option value="critical">{t('Critical')}</option>
                                        <option value="high">{t('High')}</option>
                                        <option value="medium">{t('Medium')}</option>
                                        <option value="low">{t('Low')}</option>
                                    </select>
                                ) : <span className="text-slate-500 dark:text-gray-400">{t('Unknown')}</span>}
                            </td>
                            <td className="p-3 text-xs">
                                {item.agentId ? (
                                    <select
                                        value={item.asset.internetExposure === 'internet-facing' ? 'true' : item.asset.internetExposure === 'not-internet-facing' ? 'false' : ''}
                                        onChange={(e) => setAssetProfile(item, { internetFacing: e.target.value === '' ? null : e.target.value === 'true' })}
                                        title={item.asset.exposureSource}
                                        className="bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-700 rounded-lg px-2 py-1 text-slate-800 dark:text-white focus:outline-none">
                                        <option value="">{item.asset.internetExposure === 'unknown' ? t('Unknown') : item.asset.internetExposure}</option>
                                        <option value="true">{t('Internet-facing')}</option>
                                        <option value="false">{t('Not internet-facing')}</option>
                                    </select>
                                ) : <span className="text-slate-500 dark:text-gray-400" title={item.asset.exposureSource}>{item.asset.internetExposure}</span>}
                            </td>
                            <td className="p-3 text-[11px] text-slate-500 dark:text-gray-400 max-w-[260px]">
                                {(item.factors || []).map((f: any) => `${f.key} +${f.points}`).join(' · ')}
                                <div>{t('Evidence completeness')}: {item.completenessPct}%</div>
                            </td>
                        </tr>
                    )}
                />
            </div>

            <Table<Vulnerability>
                headers={['CVE ID', 'Severity', 'Package', 'Affected Agents', 'Status', 'Remediation']}
                data={data}
                renderRow={(item) => (
                    <tr key={item.id} className={`border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50 transition-colors ${focusId === item.id ? 'bg-indigo-50 dark:bg-indigo-950/40' : ''}`}>
                        <td className="p-3 font-bold text-indigo-600 dark:text-indigo-400 font-mono text-xs">{item.cve}</td>
                        <td className="p-3">
                            <span className={`px-2.5 py-1 rounded-full text-xs font-bold ${getSeverityColor(item.severity)}`}>
                                {item.severity || t('Unknown')}
                            </span>
                        </td>
                        <td className="p-3 text-slate-800 dark:text-gray-300 font-medium">{item.package}</td>
                        <td className="p-3 font-mono text-center text-slate-700 dark:text-gray-300 text-xs font-bold">{item.affected_agents}</td>
                        <td className="p-3">
                            <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold ${item.status === 'Patched' || item.status === 'Fixed' ? 'bg-emerald-100 dark:bg-emerald-900/40 text-emerald-800 dark:text-emerald-300' : 'bg-red-100 dark:bg-red-950/40 text-red-800 dark:text-red-300'}`}>
                                {item.status}
                            </span>
                        </td>
                        <td className="p-3">
                            {item.status !== 'Patched' && item.status !== 'Fixed' ? (
                                <button
                                    onClick={() => handlePatch(item)}
                                    title="Patch this package on the affected endpoint via the agent (verified after)"
                                    className="bg-indigo-600 hover:bg-indigo-700 text-white text-xs font-bold px-3 py-1.5 rounded-xl shadow-xs transition-colors"
                                >
                                    Patch via Agent
                                </button>
                            ) : (
                                <span className="text-xs text-slate-400 dark:text-gray-500 italic">{t('Resolved')}</span>
                            )}
                        </td>
                    </tr>
                )}
            />
        </div>
    );
};

export const FimView: React.FC<{ data: FimEvent[]; onRefresh?: () => void }> = ({ data, onRefresh }) => {
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [newEvent, setNewEvent] = useState({ agent: '', type: 'Modified', path: '' });

    const handleCreate = async (e: React.FormEvent) => {
        e.preventDefault();
        await api.createFimEvent(newEvent);
        setIsModalOpen(false);
        if (onRefresh) onRefresh();
    };

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="File Integrity Monitoring (FIM)">
                <button onClick={() => setIsModalOpen(true)} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
                    <Plus size={18} className="mr-2" /> Log File Change
                </button>
            </PageHeader>

            <Table<FimEvent> 
                headers={['Timestamp', 'Agent', 'Event Type', 'File Path']} 
                data={data} 
                renderRow={(item) => (
                    <tr key={item.id} className="border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50 transition-colors">
                        <td className="p-3 text-slate-500 dark:text-gray-400 whitespace-nowrap text-xs">{item.timestamp}</td>
                        <td className="p-3 font-semibold text-slate-900 dark:text-white">{item.agent}</td>
                        <td className="p-3">
                            <span className={`px-2.5 py-0.5 rounded-full text-xs font-bold ${item.type === 'Deleted' ? 'bg-red-100 dark:bg-red-950/40 text-red-800 dark:text-red-400' : item.type === 'Added' ? 'bg-emerald-100 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-400' : 'bg-amber-100 dark:bg-amber-950/40 text-amber-800 dark:text-amber-400'}`}>
                                {item.type}
                            </span>
                        </td>
                        <td className="p-3 font-mono text-xs text-indigo-600 dark:text-indigo-300 break-all font-medium">{item.path}</td>
                    </tr>
                )} 
            />

            <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Add FIM File Event">
                <form onSubmit={handleCreate} className="space-y-4">
                    <div>
                        <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Agent Name')}</label>
                        <input type="text" value={newEvent.agent} onChange={e => setNewEvent({...newEvent, agent: e.target.value})} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white text-sm font-medium" required />
                    </div>
                    <div>
                        <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Event Type')}</label>
                        <select value={newEvent.type} onChange={e => setNewEvent({...newEvent, type: e.target.value})} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white text-sm font-medium">
                            <option>{t('Modified')}</option>
                            <option>{t('Added')}</option>
                            <option>{t('Deleted')}</option>
                        </select>
                    </div>
                    <div>
                        <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Path')}</label>
                        <input type="text" value={newEvent.path} onChange={e => setNewEvent({...newEvent, path: e.target.value})} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white font-mono text-xs" required />
                    </div>
                    <div className="flex justify-end pt-4">
                        <button type="submit" className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2.5 px-6 rounded-xl shadow-md">{t('Log Event')}</button>
                    </div>
                </form>
            </Modal>
        </div>
    );
};

export const MitreView: React.FC<{ data: MitreItem[] }> = ({ data }) => {
    const maxAlerts = Math.max(...data.map((item) => item.alerts || 0), 0);
    return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
        <PageHeader title="MITRE ATT&CK Framework Analysis" />
        <Table<MitreItem> 
            headers={['Tactic', 'Technique', 'Alert Volume']} 
            data={data} 
            renderRow={(item) => (
                <tr key={item.id} className="border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50 transition-colors">
                    <td className="p-3 font-semibold text-indigo-600 dark:text-indigo-300">{item.tactic}</td>
                    <td className="p-3 font-mono text-sm text-slate-700 dark:text-gray-300">{item.technique}</td>
                    <td className="p-3">
                        <div className="flex items-center">
                            <span className="w-16 text-right mr-3 font-bold text-slate-900 dark:text-white text-xs">{item.alerts}</span>
                            <div className="h-2 bg-slate-100 dark:bg-gray-700 rounded-full flex-grow max-w-[150px]">
                                <div className="h-full bg-gradient-to-r from-indigo-500 to-purple-500 rounded-full" style={{ width: `${maxAlerts > 0 ? Math.round((item.alerts / maxAlerts) * 100) : 0}%` }}></div>
                            </div>
                        </div>
                    </td>
                </tr>
            )} 
        />
    </div>
    );
};

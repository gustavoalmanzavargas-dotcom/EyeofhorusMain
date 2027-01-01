import React, { useState, useEffect } from 'react';
import { PlusCircle, Loader2, HardDrive, Trash2, Copy, Check, Download, Terminal, ShieldCheck, ShieldAlert, Search, Lock, Unlock, Zap, Ban, ShieldOff, AlertOctagon } from 'lucide-react';
import { PageHeader, Modal } from '../UI';
import { t } from '../../services/i18n';
import { Table } from '../Table';
import { getAgentStatusColor } from '../../constants';
import { Agent } from '../../types';
import { api, authFetch } from '../../services/api';
import AssetRegisterPanel from './AssetRegisterPanel';

interface AgentsViewProps {
  data: Agent[];
  onAgentSelect: (agent: Agent) => void;
  userId?: string | null;
  onRefresh?: () => void;
  focusId?: string;
}

const AgentCreationModal: React.FC<{ 
  isOpen: boolean; 
  onClose: () => void; 
  onDeploy: (data: Partial<Agent>) => Promise<Agent>; 
  onRefresh?: () => void;
}> = ({ isOpen, onClose, onDeploy, onRefresh }) => {
    const [agentName, setAgentName] = useState('');
    const [os, setOs] = useState('Linux');
    const [isDeploying, setIsDeploying] = useState(false);
    const [createdAgent, setCreatedAgent] = useState<any | null>(null);
    const [copied, setCopied] = useState(false);
    const [deployError, setDeployError] = useState('');

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setDeployError('');
        setIsDeploying(true);
        try {
            const agent = await onDeploy({ name: agentName, os });
            setCreatedAgent(agent);
        } catch (error) {
            // Phase 64: surface the refusal in the modal (e.g. no
            // license/trial for the workspace) instead of failing
            // silently with the modal just sitting there.
            setDeployError(error instanceof Error ? error.message : t('Failed to register agent.'));
        } finally {
            setIsDeploying(false);
        }
    };

    const handleClose = () => {
        setAgentName('');
        setOs('Linux');
        setCreatedAgent(null);
        setCopied(false);
        setDeployError('');
        onClose();
        if (onRefresh) onRefresh();
    };

    const isWindows = os.toLowerCase().includes('windows');
    const getInstallCommand = () => {
        if (!createdAgent || isWindows) return '';
        const origin = window.location.origin;
        const key = createdAgent.key || '';
        // Root pin goes to the agent/installer (chain verification);
        // curl --pinnedpubkey checks the LEAF key, so pin the leaf
        // there. (Leaf-vs-root was the TLS enrollment failure.)
        const tlsPin = createdAgent.tlsPin || '';
        const tlsLeafPin = createdAgent.tlsLeafPin || tlsPin;
        if (tlsPin) {
            return `curl -ksSL --pinnedpubkey "sha256//${tlsLeafPin}" -H "x-agent-key: ${key}" ${origin}/api/agent-installer.sh | sudo EOH_TLS_PIN="${tlsPin}" EOH_KEY="${key}" EOH_SERVER="${origin}" bash`;
        }
        return `curl -sSL -H "x-agent-key: ${key}" ${origin}/api/agent-installer.sh | sudo EOH_KEY="${key}" EOH_SERVER="${origin}" bash`;
    };

    const copyCommand = () => {
        navigator.clipboard.writeText(getInstallCommand());
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
    };

    const downloadScript = async () => {
        const isWin = isWindows;
        // Windows: personalized double-click .cmd (key embedded).
        const url = isWin
            ? `/api/agent-installer.cmd?server=${encodeURIComponent(window.location.origin)}`
            : '/api/agent-installer.sh';
        const filename = isWin ? 'EyeofhorusAgentSetup.cmd' : 'eoh-agent-installer.sh';
        // Installer routes require auth (x-agent-key or operator ID token);
        // a plain <a href> download sends neither and gets a 401.
        try {
            const res = await authFetch(url, {
                headers: createdAgent?.key ? { 'x-agent-key': createdAgent.key } : {},
            });
            if (!res.ok) throw new Error(`HTTP ${res.status}`);
            const blob = await res.blob();
            const objectUrl = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = objectUrl;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(objectUrl);
        } catch (error) {
            console.error('Failed to download agent installer:', error);
        }
    };

    return (
        <Modal isOpen={isOpen} onClose={handleClose} title={createdAgent ? "Agent Registered" : "Deploy New Security Agent"}>
            {createdAgent ? (
                <div className="space-y-6">
                    <div className="p-4 bg-emerald-100 dark:bg-emerald-950/40 border border-emerald-300 dark:border-emerald-500/30 rounded-xl flex items-center space-x-3 text-emerald-900 dark:text-emerald-300">
                        <ShieldCheck size={28} className="shrink-0 text-emerald-600 dark:text-emerald-400" />
                        <div>
                            <div className="font-bold text-sm">{t('Agent Registered')}</div>
                            <div className="text-xs text-emerald-800 dark:text-emerald-200/80 mt-0.5">
                                {t('Host:')} <span className="font-bold">{createdAgent.name}</span> {t('• IP:')} <span className="font-mono font-bold">{createdAgent.ip}</span> {t('• Key:')} <span className="font-mono font-bold">{createdAgent.key}</span>
                            </div>
                            <div className="text-xs text-emerald-900 dark:text-emerald-300 mt-1 font-semibold">{isWindows
                                    ? t('Download the Windows installer, double-click it on the host, and approve the admin prompt. No PowerShell needed.')
                                    : t('Run the install command on the host to connect the agent.')}</div>
                        </div>
                    </div>

                    {isWindows ? (
                        <div className="bg-slate-900 p-3.5 rounded-xl border border-slate-800 text-xs text-emerald-400 shadow-inner">
                            {t('1. Download EyeofhorusAgentSetup.cmd below. 2. Double-click it on the Windows host. 3. Approve the admin (UAC) prompt and wait for the success message. 4. Delete the setup file afterwards — it contains the enrollment key. If SmartScreen prompts, choose More info, then Run anyway (the file is unsigned).')}
                        </div>
                    ) : (
                    <div>
                        <div className="flex items-center justify-between mb-2">
                            <label className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-gray-300 flex items-center">
                                <Terminal size={14} className="mr-1.5 text-indigo-600 dark:text-indigo-400" /> One-Line Installation Command ({os})
                            </label>
                            <button onClick={copyCommand} className="text-xs bg-indigo-600 hover:bg-indigo-700 text-white font-semibold px-3 py-1.5 rounded-lg flex items-center transition-colors">
                                {copied ? <Check size={14} className="mr-1" /> : <Copy size={14} className="mr-1" />}
                                {copied ? t('Copied!') : t('Copy Command')}
                            </button>
                        </div>
                        <div className="bg-slate-900 p-3.5 rounded-xl border border-slate-800 font-mono text-xs text-emerald-400 break-all select-all shadow-inner">
                            {getInstallCommand()}
                        </div>
                    </div>
                    )}

                    <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-gray-700">
                        <button onClick={downloadScript} className="text-xs bg-slate-100 dark:bg-gray-700 hover:bg-slate-200 dark:hover:bg-gray-600 text-slate-800 dark:text-gray-200 font-semibold px-4 py-2 rounded-xl flex items-center border border-slate-200 dark:border-gray-600 transition-colors">
                            <Download size={15} className="mr-2 text-indigo-600 dark:text-indigo-400" /> {isWindows ? t('Download Windows installer') : t('Download Installer Script')}
                        </button>
                        <button onClick={handleClose} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-6 rounded-xl text-sm shadow-md transition-transform hover:scale-105">
                            {t('Verify & Finish Setup')}
                        </button>
                    </div>
                </div>
            ) : (
                <form onSubmit={handleSubmit}>
                    <div className="space-y-4">
                        <div>
                            <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Agent Name / Hostname')}</label>
                            <input type="text" name="agentName" autoComplete="off" value={agentName} onChange={(e) => setAgentName(e.target.value)} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl px-3 py-2 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm font-medium" required placeholder={t('e.g. production-k8s-01')} />
                        </div>
                        <div>
                            <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Operating System')}</label>
                            <select value={os} onChange={(e) => setOs(e.target.value)} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl px-3 py-2 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm font-medium">
                                <option>{t('Linux (Ubuntu / RHEL / Debian)')}</option>
                                <option>{t('Windows Server')}</option>
                                <option>macOS</option>
                            </select>
                        </div>
                    </div>
                    {deployError && (
                        <div role="alert" className="mt-4 rounded-[14px] border border-red-300 bg-red-50 px-3 py-2 text-xs font-semibold text-red-700 dark:border-red-500/40 dark:bg-red-950/60 dark:text-red-300">
                            {deployError}
                        </div>
                    )}
                    <div className="mt-6 flex justify-end space-x-3">
                        <button type="button" onClick={onClose} className="text-slate-500 dark:text-gray-400 hover:text-slate-900 dark:hover:text-white px-4 py-2 text-sm font-medium">{t('Cancel')}</button>
                        <button type="submit" disabled={isDeploying} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-6 rounded-xl flex items-center disabled:bg-indigo-600/50 transition-all text-sm shadow-md">
                            {isDeploying ? <Loader2 className="animate-spin mr-2" size={16} /> : <PlusCircle size={16} className="mr-2" />}
                            {isDeploying ? t('Registering...') : t('Register Agent')}
                        </button>
                    </div>
                </form>
            )}
        </Modal>
    );
};

const AgentsView: React.FC<AgentsViewProps> = ({ data, onAgentSelect, onRefresh, focusId }) => {
    const [isModalOpen, setIsModalOpen] = useState(false);
    const [scanningAgentId, setScanningAgentId] = useState<string | null>(null);
    const [scanMessage, setScanMessage] = useState<string | null>(null);
    // AV signature freshness, when the scanner API exists. Null means
    // not configured -- shown honestly, never invented.
    const [signatures, setSignatures] = useState<any | null>(null);
    const [signaturesChecked, setSignaturesChecked] = useState(false);
    // Agent health + update-framework status (master licensing module).
    const [fleet, setFleet] = useState<any | null>(null);
    const [updates, setUpdates] = useState<any | null>(null);
    const [assetRefreshKey, setAssetRefreshKey] = useState(0);

    const refreshPanels = () => {
        api.probeOptional('/api/master/agent-health').then(setFleet);
        api.probeOptional('/api/agent-updates/status').then(setUpdates);
        api.probeOptional('/api/signatures/status').then((data) => {
            setSignatures(data);
            setSignaturesChecked(true);
        });
        setAssetRefreshKey((k) => k + 1);
    };
    useEffect(() => { refreshPanels(); }, []);

    const handleDeployAgent = async (newAgentData: Partial<Agent>): Promise<Agent> => {
        const created = await api.createAgent(newAgentData);
        if (onRefresh) onRefresh();
        return created;
    };

    const handleScanAgent = async (agent: Agent) => {
        setScanningAgentId(agent.id);
        try {
            const res = await api.scanAgent(agent.id);
            setScanMessage(res.scanResult
                ? `Scan complete for ${agent.name}: ${res.scanResult.filesScanned ?? 0} files scanned (${(res.scanResult.enginesUsed || []).join(', ') || 'no engines'}), ${res.scanResult.detections?.length ?? 0} detection(s).${res.scanResult.errors?.length ? ' Notes: ' + res.scanResult.errors.join('; ') : ''}`
                : (res.message || `Scan queued for ${agent.name}.`));
            if (onRefresh) onRefresh();
            setTimeout(() => setScanMessage(null), 8000);
        } catch (error: any) {
            console.error("System scan failed:", error);
            setScanMessage(`System scan failed: ${error instanceof Error ? error.message : 'unknown error'}`);
            setTimeout(() => setScanMessage(null), 5000);
        } finally {
            setScanningAgentId(null);
        }
    };

    const handleIsolateAgent = async (agent: Agent) => {
        const targetIsolate = agent.status !== 'Isolated' && !agent.isolated;
        try {
            const res = await api.isolateAgent(agent.id, targetIsolate);
            setScanMessage(res.queued
                ? (res.message || `Isolation command queued for ${agent.name}.`)
                : targetIsolate
                ? `⛔ ENDPOINT ISOLATED: agent firewall rules engaged on ${agent.name} (${agent.ip}); console channel kept open.`
                : `✓ ISOLATION RELEASED: Endpoint ${agent.name} (${agent.ip}) restored to normal network activity.`);
            if (onRefresh) onRefresh();
            setTimeout(() => setScanMessage(null), 8000);
        } catch (error: any) {
            console.error("Failed to update isolation state:", error);
            setScanMessage(`Isolation command failed: ${error instanceof Error ? error.message : 'unknown error'}`);
            setTimeout(() => setScanMessage(null), 5000);
        }
    };

    const handleDeleteAgent = async (agent: Agent) => {
        if (!window.confirm(`Remove device "${agent.name}" from the console everywhere? The agent daemon will self-uninstall when it next contacts the console and cannot re-enroll itself. Historical alerts stay as evidence.`)) return;
        try {
            const res = await api.deleteAgent(agent.id);
            setScanMessage(res.message || `Device ${agent.name} removed from the console.`);
        } catch (error) {
            const msg = error instanceof Error ? error.message : 'unknown error';
            setScanMessage(`Remove device failed: ${msg}`);
        }
        // Delete means deleted in every panel, not just the agent list.
        if (onRefresh) onRefresh();
        refreshPanels();
    };

    return (
        <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
            <PageHeader title="Agents Management">
                <button onClick={() => setIsModalOpen(true)} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
                    <PlusCircle size={18} className="mr-2" />{t('Deploy Agent')}
                </button>
            </PageHeader>

            <div className="p-4 bg-white dark:bg-gray-800/90 border border-slate-200 dark:border-gray-800 rounded-2xl flex items-center space-x-3 text-xs font-semibold text-slate-700 dark:text-gray-300">
                <ShieldCheck size={18} className="shrink-0 text-indigo-500" />
                {signatures ? (
                    <span>
                        {signatures.message || `AV signatures: ${signatures.engine || 'engine'}`}
                        {signatures.updatedAt ? ` Oldest ClamAV DB: ${signatures.updatedAt}.` : ''}
                        {Array.isArray(signatures.sources) && signatures.sources.length ? (
                            <span className="block mt-1 font-normal">
                                {signatures.sources.map((src: any) => `${src.name}: ${src.maxCount == null ? 'count unknown' : `${src.maxCount.toLocaleString()} ${src.unit}`} on ${src.agentsReporting} agent(s)${src.newestUpdatedAt ? `, newest ${src.newestUpdatedAt}` : ''}${src.oldestUpdatedAt && src.oldestUpdatedAt !== src.newestUpdatedAt ? `, oldest ${src.oldestUpdatedAt}` : ''}${src.degradedAgents ? `, degraded on ${src.degradedAgents} agent(s)` : ''} (${Object.entries(src.states || {}).map(([k, v]) => `${k}: ${v}`).join(', ')})`).join(' · ')}
                            </span>
                        ) : null}
                    </span>
                ) : (
                    <span>{signaturesChecked
                        ? t('AV signature status: not configured — no scanner/signature feed is connected yet, so no freshness data exists.')
                        : t('AV signature status: checking…')}</span>
                )}
            </div>

            {(fleet || updates) && (
                <div className="p-4 bg-white dark:bg-gray-800/90 border border-slate-200 dark:border-gray-800 rounded-2xl flex items-center space-x-3 text-xs font-semibold text-slate-700 dark:text-gray-300">
                    <ShieldCheck size={18} className="shrink-0 text-indigo-500" />
                    <span>
                        {fleet ? `Fleet health: ${fleet.summary.online}/${fleet.summary.total} online, average score ${fleet.summary.averageScore ?? '—'}/100 (${fleet.summary.bands.healthy} healthy, ${fleet.summary.bands.degraded} degraded, ${fleet.summary.bands.critical} critical), ${fleet.summary.signatureStale} stale signatures, ${fleet.summary.neverConnected ?? 0} never connected, ${fleet.summary.isolated} isolated. ` : ''}
                        {updates ? (updates.configured
                            ? `Updates: target ${updates.config.targetVersion || '—'} on ${updates.config.channel} at ${updates.config.rolloutPercent}% rollout (${Object.entries(updates.byCompliance || {}).map(([k, v]) => `${k}: ${v}`).join(', ') || 'no agents'}).`
                            : t('Updates: no update server configured yet (separate system; set it via the agent-updates API).')) : ''}
                    </span>
                </div>
            )}

            {scanMessage && (
                <div className="p-4 bg-indigo-50 dark:bg-indigo-950/60 border border-indigo-200 dark:border-indigo-800 rounded-2xl flex items-center space-x-3 text-indigo-900 dark:text-indigo-200 text-xs font-semibold shadow-xs transition-all animate-fadeIn">
                    <ShieldAlert size={20} className="shrink-0 text-indigo-600 dark:text-indigo-400" />
                    <div className="flex-1">{scanMessage}</div>
                </div>
            )}

            <Table<Agent> 
                headers={['Agent ID', 'Name', 'IP Address', 'OS', 'Version', 'Status', 'Last Seen', 'Date Added', 'Actions']} 
                data={data} 
                renderRow={(agent) => (
                    <tr key={agent.id} className={`border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50 transition-colors ${focusId === agent.id ? 'bg-indigo-50 dark:bg-indigo-950/40' : ''}`}>
                        <td className="p-3 font-mono text-slate-500 dark:text-gray-400 text-xs font-bold">{agent.id}</td>
                        <td className="p-3 font-semibold text-slate-900 dark:text-white">{agent.name}</td>
                        <td className="p-3 text-slate-700 dark:text-gray-300 font-mono text-xs">{agent.ip}</td>
                        <td className="p-3 text-sm text-slate-800 dark:text-gray-200">{agent.os}</td>
                        <td className="p-3 text-slate-500 dark:text-gray-400 text-xs">{agent.version || '—'}</td>
                        <td className="p-3">
                            <span className={`px-2.5 py-0.5 rounded text-xs font-bold ${getAgentStatusColor(agent.status)}`}>
                                {agent.status}
                            </span>
                            <div className="text-[10px] text-slate-400 mt-1">
                                {agent.lastSeen ? `${t('Last seen')} ${new Date(agent.lastSeen).toLocaleString()}` : t('Never connected — waiting for installer')}
                                {agent.signatureStale ? <span className="text-red-500 font-bold"> {t('· signatures stale/missing')}</span> : null}
                            </div>
                        </td>
                        <td className="p-3 text-slate-500 dark:text-gray-400 text-xs">{(agent as any).lastSeen || t('Never reported')}</td>
                        <td className="p-3 text-slate-500 dark:text-gray-400 text-xs">{agent.dateAdded}</td>
                        <td className="p-3">
                            <div className="flex items-center space-x-2">
                                <button 
                                    onClick={() => handleIsolateAgent(agent)}
                                    className={`p-1.5 rounded-lg border transition-all ${agent.status === 'Isolated' || agent.isolated ? 'bg-red-600 text-white border-red-700 shadow-sm animate-pulse' : 'bg-amber-50 dark:bg-amber-950/60 hover:bg-amber-100 dark:hover:bg-amber-900/80 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-800/50'}`} 
                                    title={agent.status === 'Isolated' || agent.isolated ? t("Release Network Isolation") : t("Lockdown Endpoint (Network Isolation)")}
                                >
                                    {agent.status === 'Isolated' || agent.isolated ? <Lock size={15} /> : <ShieldOff size={15} />}
                                </button>
                                <button 
                                    onClick={() => handleScanAgent(agent)}
                                    disabled={scanningAgentId === agent.id}
                                    className="p-1.5 bg-emerald-50 dark:bg-emerald-950/60 hover:bg-emerald-100 dark:hover:bg-emerald-900/80 text-emerald-700 dark:text-emerald-300 rounded-lg border border-emerald-200 dark:border-emerald-800/50 transition-colors disabled:opacity-50" 
                                    title={t('Run agent security scan (requires a connected agent scanner)')}
                                >
                                    {scanningAgentId === agent.id ? <Loader2 size={15} className="animate-spin text-emerald-600" /> : <ShieldAlert size={15} />}
                                </button>
                                <button 
                                    onClick={() => onAgentSelect(agent)}
                                    className="p-1.5 bg-indigo-50 dark:bg-indigo-950/60 hover:bg-indigo-100 dark:hover:bg-indigo-900/80 text-indigo-700 dark:text-indigo-300 rounded-lg border border-indigo-200 dark:border-indigo-800/50 transition-colors" 
                                    title={t('View System Inventory & Security Posture')}
                                >
                                    <HardDrive size={15} />
                                </button>
                                <button 
                                    onClick={() => handleDeleteAgent(agent)}
                                    className="p-1.5 bg-red-50 dark:bg-red-950/40 hover:bg-red-100 dark:hover:bg-red-900/60 text-red-700 dark:text-red-300 rounded-lg border border-red-200 dark:border-red-800/50 transition-colors" 
                                    title={t('Remove device (uninstalls the agent from the console)')}
                                >
                                    <Trash2 size={15} />
                                </button>
                            </div>
                        </td>
                    </tr>
                )} 
            />

            <AssetRegisterPanel key={assetRefreshKey} />

            <AgentCreationModal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} onDeploy={handleDeployAgent} onRefresh={onRefresh} />
        </div>
    );
};

export default AgentsView;

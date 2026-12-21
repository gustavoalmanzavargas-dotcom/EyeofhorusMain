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

    const handleSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        setIsDeploying(true);
        try {
            const agent = await onDeploy({ name: agentName, os });
            setCreatedAgent(agent);
        } catch (error) {
            console.error("Failed to deploy agent:", error);
        } finally {
            setIsDeploying(false);
        }
    };

    const handleClose = () => {
        setAgentName('');
        setOs('Linux');
        setCreatedAgent(null);
        setCopied(false);
        onClose();
        if (onRefresh) onRefresh();
    };

    const getInstallCommand = () => {
        if (!createdAgent) return '';
        const origin = window.location.origin;
        const key = createdAgent.key || '';

        // Self-signed console (https + pin from agent creation): the
        // download verifies the console cert pin/fingerprint and the
        // agent inherits the pin for enroll/heartbeat.
        const tlsPin = createdAgent.tlsPin || '';
        const tlsFingerprint = String(createdAgent.tlsFingerprint || '').replace(/:/g, '');
        if (os.toLowerCase().includes('windows')) {
            if (tlsPin && tlsFingerprint) {
                return `$script:EohTlsFingerprint="${tlsFingerprint}"; [Net.ServicePointManager]::ServerCertificateValidationCallback={param($s,$c,$ch,$e) (([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData))) -replace '-','') -eq $script:EohTlsFingerprint}; [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri "${origin}/api/agent-installer.ps1" -Headers @{"x-agent-key"="${key}"} -OutFile "eoh-agent.ps1"; .\\eoh-agent.ps1 -Server "${origin}" -RegistrationKey "${key}" -TlsPin "${tlsPin}"`;
            }
            return `Invoke-WebRequest -Uri "${origin}/api/agent-installer.ps1" -Headers @{"x-agent-key"="${key}"} -OutFile "eoh-agent.ps1"; .\\eoh-agent.ps1 -Server "${origin}" -RegistrationKey "${key}"`;
        }
        if (tlsPin) {
            return `curl -ksSL --pinnedpubkey "sha256//${tlsPin}" -H "x-agent-key: ${key}" ${origin}/api/agent-installer.sh | sudo EOH_TLS_PIN="${tlsPin}" EOH_KEY="${key}" EOH_SERVER="${origin}" bash`;
        }
        return `curl -sSL -H "x-agent-key: ${key}" ${origin}/api/agent-installer.sh | sudo EOH_KEY="${key}" EOH_SERVER="${origin}" bash`;
    };

    const copyCommand = () => {
        navigator.clipboard.writeText(getInstallCommand());
        setCopied(true);
        setTimeout(() => setCopied(false), 2000);
    };

    const downloadScript = async () => {
        const isWin = os.toLowerCase().includes('windows');
        const url = isWin ? '/api/agent-installer.ps1' : '/api/agent-installer.sh';
        const filename = isWin ? 'eoh-agent-installer.ps1' : 'eoh-agent-installer.sh';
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
                            <div className="text-xs text-emerald-900 dark:text-emerald-300 mt-1 font-semibold">{t('Run the install command on the host to connect the agent.')}</div>
                        </div>
                    </div>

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

                    <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-gray-700">
                        <button onClick={downloadScript} className="text-xs bg-slate-100 dark:bg-gray-700 hover:bg-slate-200 dark:hover:bg-gray-600 text-slate-800 dark:text-gray-200 font-semibold px-4 py-2 rounded-xl flex items-center border border-slate-200 dark:border-gray-600 transition-colors">
                            <Download size={15} className="mr-2 text-indigo-600 dark:text-indigo-400" /> {t('Download Installer Script')}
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
                            <input type="text" value={agentName} onChange={(e) => setAgentName(e.target.value)} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl px-3 py-2 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm font-medium" required placeholder={t('e.g. production-k8s-01')} />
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

    useEffect(() => {
        let cancelled = false;
        api.probeOptional('/api/master/agent-health').then((d) => { if (!cancelled) setFleet(d); });
        api.probeOptional('/api/agent-updates/status').then((d) => { if (!cancelled) setUpdates(d); });
        api.probeOptional('/api/signatures/status').then((data) => {
            if (cancelled) return;
            setSignatures(data);
            setSignaturesChecked(true);
        });
        return () => { cancelled = true; };
    }, []);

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
        try {
            const res = await api.deleteAgent(agent.id);
            setScanMessage(res.message || `Device ${agent.name} removed from the console.`);
        } catch (error) {
            const msg = error instanceof Error ? error.message : 'unknown error';
            if (msg.includes('offline') && window.confirm(`${msg}\n\nRemove only the console record?`)) {
                await api.deleteAgent(agent.id, true);
                setScanMessage(`Console record for ${agent.name} removed. The agent daemon may still be installed on the host.`);
            } else {
                setScanMessage(`Remove device failed: ${msg}`);
            }
        }
        if (onRefresh) onRefresh();
    };

    return (
        <div className="p-8 space-y-6">
            <PageHeader title="Agents Management">
                <button onClick={() => setIsModalOpen(true)} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
                    <PlusCircle size={18} className="mr-2" />{t('Deploy Agent')}
                </button>
            </PageHeader>

            <div className="p-4 bg-white dark:bg-gray-800/90 border border-slate-200 dark:border-gray-800 rounded-2xl flex items-center space-x-3 text-xs font-semibold text-slate-700 dark:text-gray-300">
                <ShieldCheck size={18} className="shrink-0 text-indigo-500" />
                {signatures ? (
                    <span>
                        AV signatures: {signatures.engine || 'engine'} {signatures.version || ''}
                        {signatures.updatedAt ? ` — updated ${signatures.updatedAt}` : ''}
                        {signatures.stale ? ' (STALE — update signatures)' : ''}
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
                        {fleet ? `Fleet health: ${fleet.summary.online}/${fleet.summary.total} online, average score ${fleet.summary.averageScore ?? '—'}/100 (${fleet.summary.bands.healthy} healthy, ${fleet.summary.bands.degraded} degraded, ${fleet.summary.bands.critical} critical), ${fleet.summary.signatureStale} stale signatures, ${fleet.summary.isolated} isolated. ` : ''}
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
                                {agent.lastSeen ? `${t('Last seen')} ${new Date(agent.lastSeen).toLocaleString()}` : t('Never connected')}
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

            <AssetRegisterPanel />

            <AgentCreationModal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} onDeploy={handleDeployAgent} onRefresh={onRefresh} />
        </div>
    );
};

export default AgentsView;

import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { Save, Key, Plus, Trash2, Copy, Check, FileText, Download, Server, Bell, Shield, Terminal, Award, RefreshCw, Ban } from 'lucide-react';
import { PageHeader, Card, Modal } from '../UI';
import { Table } from '../Table';
import { api, authFetch } from '../../services/api';
import { ApiKey, SystemConfig } from '../../types';

export const ConfigurationView: React.FC = () => {
  const [config, setConfig] = useState<SystemConfig>({
    serverName: '',
    alertThresholdLevel: 7,
    autoAcknowledgeLowLevel: false,
    logRetentionDays: 90,
    syslogPort: 514,
    webhookUrl: '',
    webhookEnabled: false,
    emailNotifications: false,
    adminEmail: ''
  });
  const [saving, setSaving] = useState(false);
  const [successMsg, setSuccessMsg] = useState(false);

  useEffect(() => {
    api.getConfig().then(data => {
      if (data) setConfig(data);
    }).catch(console.error);
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSuccessMsg(false);
    try {
      const saved = await api.updateConfig(config);
      if (saved) setConfig(saved);
      setSuccessMsg(true);
      setTimeout(() => setSuccessMsg(false), 3000);
    } catch (e) {
      console.error(e);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="System Configuration" />

      {successMsg && (
        <div className="p-4 bg-emerald-900/40 border border-emerald-500/30 text-emerald-300 rounded-lg text-sm font-medium">
          Configuration saved and applied: syslog listener rebinds, retention prunes, and threshold/webhook are read by the pipeline on every event.
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-8">
        {/* Core Server Config */}
        <Card className="space-y-6 border border-slate-200 dark:border-gray-700">
          <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-700 pb-3">
            <Server className="text-indigo-600 dark:text-indigo-400" size={20} />
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('General Server Settings')}</h3>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Server Identifier Name')}</label>
              <input 
                type="text" 
                value={config.serverName || ''} 
                onChange={e => setConfig({...config, serverName: e.target.value})}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 text-sm font-medium"
              />
            </div>
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Syslog UDP Ingestion Port')}</label>
              <input 
                type="number" 
                value={config.syslogPort || 514} 
                onChange={e => setConfig({...config, syslogPort: Number(e.target.value)})}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 text-sm font-medium"
              />
              {(config as any).syslogStatus && (
                <p className={`mt-1.5 text-xs ${(config as any).syslogStatus.error ? 'text-amber-600 dark:text-amber-400' : 'text-slate-500 dark:text-gray-400'}`}>
                  {t('Listener')}: UDP {(config as any).syslogStatus.udp} / TCP {(config as any).syslogStatus.tcp}
                  {' '}{t('on port')} {(config as any).syslogStatus.port}
                  {(config as any).syslogStatus.fallback
                    ? ` (${t('fallback — requested port')} ${(config as any).syslogStatus.requestedPort} ${t('was refused; point senders at the fallback port or grant CAP_NET_BIND_SERVICE')})`
                    : ''}
                  {(config as any).syslogStatus.error && !(config as any).syslogStatus.fallback
                    ? ` — ${(config as any).syslogStatus.error}` : ''}
                </p>
              )}
            </div>
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Alert Display Threshold Level (1-15)')}</label>
              <input 
                type="number" 
                min="1" max="15"
                value={config.alertThresholdLevel || 7} 
                onChange={e => setConfig({...config, alertThresholdLevel: Number(e.target.value)})}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 text-sm font-medium"
              />
            </div>
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Log Data Retention (Days)')}</label>
              <input 
                type="number" 
                value={config.logRetentionDays || 90} 
                onChange={e => setConfig({...config, logRetentionDays: Number(e.target.value)})}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 text-sm font-medium"
              />
            </div>
          </div>
        </Card>

        {/* Notifications & Integrations */}
        <Card className="space-y-6 border border-slate-200 dark:border-gray-700">
          <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-700 pb-3">
            <Bell className="text-indigo-600 dark:text-indigo-400" size={20} />
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Alert Notifications & Webhooks')}</h3>
          </div>

          <div className="space-y-4">
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Alert Incident Webhook URL (Slack/Teams/Discord)')}</label>
              <input 
                type="url" 
                value={config.webhookUrl || ''} 
                onChange={e => setConfig({...config, webhookUrl: e.target.value})}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Security Incident Admin Email')}</label>
              <input 
                type="email" 
                value={config.adminEmail || ''} 
                onChange={e => setConfig({...config, adminEmail: e.target.value})}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white focus:ring-2 focus:ring-indigo-500 text-sm font-medium"
              />
            </div>
          </div>
        </Card>

        <CertificateAuthorityCard />

        <div className="flex justify-end">
          <button 
            type="submit" 
            disabled={saving}
            className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-3 px-8 rounded-full flex items-center shadow-lg transition-transform hover:scale-105"
          >
            <Save size={18} className="mr-2" />
            {saving ? 'Saving...' : 'Save Configuration'}
          </button>
        </div>
      </form>
    </div>
  );
};

// Certificate Authority (phase 33): Gustavo's own internal CA.
// Root/issuing status, issued certificates, revocation, console
// cert renewal, and root CA (public) download for installing trust
// on operator workstations. Private keys never leave the server.
const CertificateAuthorityCard: React.FC = () => {
  const [ca, setCa] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const load = () => {
    authFetch('/api/ca').then(async (res) => {
      if (!res.ok) throw new Error((await res.json().catch(() => ({})))?.error || `HTTP ${res.status}`);
      setCa(await res.json()); setError('');
    }).catch((e) => setError(e.message));
  };
  useEffect(load, []);

  const downloadRoot = async () => {
    const res = await authFetch('/api/ca/root.pem');
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = 'eyeofhorus-root-ca.pem'; a.click();
    URL.revokeObjectURL(url);
  };
  const renew = async () => {
    setBusy(true);
    try { await authFetch('/api/ca/server-cert/renew', { method: 'POST' }); load(); }
    finally { setBusy(false); }
  };
  const revoke = async (serial: string) => {
    setBusy(true);
    try {
      await authFetch(`/api/ca/certificates/${serial}/revoke`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'revoked from console' }),
      });
      load();
    } finally { setBusy(false); }
  };

  return (
    <Card className="space-y-6 border border-slate-200 dark:border-gray-700">
      <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-700 pb-3">
        <Award className="text-indigo-600 dark:text-indigo-400" size={20} />
        <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Certificate Authority (your own CA)')}</h3>
      </div>
      {error && <p className="text-sm text-amber-600 dark:text-amber-400">{error}</p>}
      {ca && (
        <>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-sm">
            <div>
              <p className="font-bold text-slate-700 dark:text-gray-300">{t('Root CA')}</p>
              <p className="font-mono text-xs break-all text-slate-600 dark:text-gray-400">
                SHA-256 {ca.root.fingerprint256}
              </p>
              <p className="text-xs text-slate-500 dark:text-gray-400">
                {t('Expires')} {new Date(ca.root.validTo).toLocaleDateString()} ·{' '}
                {ca.counts.total} {t('certificates issued')} · {ca.counts.revoked} {t('revoked')} ·{' '}
                {ca.counts.agents} {t('live agent certificates')}
              </p>
            </div>
            <div>
              <p className="font-bold text-slate-700 dark:text-gray-300">{t('Issuing CA')}</p>
              <p className="font-mono text-xs break-all text-slate-600 dark:text-gray-400">
                SHA-256 {ca.issuing.fingerprint256}
              </p>
              <p className="text-xs text-slate-500 dark:text-gray-400">
                {t('Expires')} {new Date(ca.issuing.validTo).toLocaleDateString()} ·{' '}
                {t('Code-signing cert expires')} {new Date(ca.codesign.validTo).toLocaleDateString()}
              </p>
            </div>
          </div>
          <p className="text-xs text-slate-500 dark:text-gray-400">
            {t('Internal/private CA: browsers and endpoints trust it only after the root certificate is installed (agents get it automatically). It does not satisfy Microsoft SmartScreen or Apple Gatekeeper public trust.')}
          </p>
          <div className="flex flex-wrap gap-3">
            <button type="button" onClick={downloadRoot}
              className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow">
              <Download size={16} className="mr-2" />{t('Download root CA certificate')}
            </button>
            <button type="button" onClick={renew} disabled={busy}
              className="bg-slate-200 dark:bg-gray-700 text-slate-800 dark:text-white font-bold py-2 px-5 rounded-full flex items-center">
              <RefreshCw size={16} className="mr-2" />{t('Renew console TLS certificate')}
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="text-slate-500 dark:text-gray-400 border-b border-slate-100 dark:border-gray-700">
                  <th className="p-2">{t('Type')}</th><th className="p-2">{t('Subject')}</th>
                  <th className="p-2">{t('Serial')}</th><th className="p-2">{t('Expires')}</th>
                  <th className="p-2">{t('Status')}</th><th className="p-2">{t('Actions')}</th>
                </tr>
              </thead>
              <tbody>
                {(ca.certificates || []).slice(0, 50).map((c: any) => (
                  <tr key={c.serial} className="border-b border-slate-100 dark:border-gray-700">
                    <td className="p-2 font-semibold text-slate-900 dark:text-white">{c.type}</td>
                    <td className="p-2 text-slate-600 dark:text-gray-300">{c.subject}</td>
                    <td className="p-2 font-mono text-slate-500 dark:text-gray-400">{String(c.serial).slice(0, 12)}…</td>
                    <td className="p-2 text-slate-600 dark:text-gray-300">{new Date(c.expiresAt).toLocaleDateString()}</td>
                    <td className="p-2">{c.revokedAt
                      ? <span className="text-red-500 font-bold">{t('Revoked')}</span>
                      : <span className="text-emerald-600 dark:text-emerald-400 font-bold">{t('Active')}</span>}</td>
                    <td className="p-2">
                      {!c.revokedAt && c.type !== 'root' && c.type !== 'issuing' && (
                        <button type="button" disabled={busy} onClick={() => revoke(c.serial)}
                          className="text-red-500 hover:text-red-700 p-1" title={t('Revoke certificate')}>
                          <Ban size={14} />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Card>
  );
};

export const ApiView: React.FC = () => {
  const [keys, setKeys] = useState<ApiKey[]>([]);
  const [isModalOpen, setIsModalOpen] = useState(false);
  const [keyName, setKeyName] = useState('');
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadKeys = () => {
    api.getApiKeys().then((data) => setKeys(Array.isArray(data) ? data : [])).catch(console.error);
  };

  useEffect(() => {
    loadKeys();
  }, []);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await api.createApiKey(keyName);
    setCreatedToken(res.token);
    setKeyName('');
    loadKeys();
  };

  const handleDelete = async (id: string) => {
    await api.deleteApiKey(id);
    loadKeys();
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="API Credentials & Documentation">
        <button onClick={() => { setCreatedToken(null); setIsModalOpen(true); }} className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2 px-5 rounded-full flex items-center shadow-lg transition-transform hover:scale-105">
          <Plus size={18} className="mr-2" />Generate New API Key
        </button>
      </PageHeader>

      {/* Active Keys List */}
      <Card className="space-y-4 border border-slate-200 dark:border-gray-700">
        <h3 className="text-lg font-bold text-slate-900 dark:text-white mb-2">{t('Active Ingestion API Tokens')}</h3>
        <Table 
          headers={['Key Name', 'Token Prefix', 'Created Date', 'Last Active', 'Status', 'Actions']}
          data={keys}
          renderRow={(key: ApiKey) => (
            <tr key={key.id} className="border-b border-slate-100 dark:border-gray-700 hover:bg-slate-50 dark:hover:bg-gray-700/50 transition-colors">
              <td className="p-3 font-semibold text-slate-900 dark:text-white">{key.name}</td>
              <td className="p-3 font-mono text-indigo-600 dark:text-indigo-300 text-xs">{key.prefix}</td>
              <td className="p-3 text-xs text-slate-500 dark:text-gray-400">{key.created}</td>
              <td className="p-3 text-xs text-slate-700 dark:text-gray-300">{key.lastUsed}</td>
              <td className="p-3"><span className="px-2 py-0.5 bg-emerald-100 dark:bg-emerald-900/40 text-emerald-800 dark:text-emerald-300 rounded text-xs font-bold">{key.status}</span></td>
              <td className="p-3">
                <button onClick={() => handleDelete(key.id)} className="text-red-500 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300 p-1.5 rounded hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors" title="Revoke Key">
                  <Trash2 size={16} />
                </button>
              </td>
            </tr>
          )}
        />
      </Card>

      {/* Endpoint Code Snippets */}
      <Card className="space-y-4 border border-slate-200 dark:border-gray-700 bg-white dark:bg-gray-950/60">
        <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-800 pb-3">
          <Terminal size={18} className="text-indigo-600 dark:text-indigo-400" />
          <h3 className="text-base font-bold text-slate-900 dark:text-white">{t('Transmitting Log Events via REST API')}</h3>
        </div>

        <p className="text-xs text-slate-500 dark:text-gray-400">Send custom security events directly into the Cyverax Horus Shield pipeline using standard cURL requests. Authentication is required — use an operator session token (or an ingestion API key where the server accepts one):</p>

        <div className="bg-slate-900 p-4 rounded-xl font-mono text-xs text-emerald-400 border border-slate-800 overflow-x-auto shadow-inner">
          {`curl -X POST "${window.location.origin}/api/security-events" \\
  -H "Authorization: Bearer <operator-session-token>" \\
  -H "Content-Type: application/json" \\
  -H "x-api-key: <your-ingestion-api-key>" \\
  -d '{
    "agentName": "<agent-name>",
    "ruleId": "1005",
    "rule": "<rule-name>",
    "description": "<event-description>",
    "level": 14,
    "technique": "T1190",
    "tactic": "Initial Access"
  }'`}
        </div>
      </Card>

      <Modal isOpen={isModalOpen} onClose={() => setIsModalOpen(false)} title="Generate Ingestion Key">
        {createdToken ? (
          <div className="space-y-4">
            <p className="text-xs text-amber-600 dark:text-amber-400 font-semibold">Copy your API token now. It will not be shown again!</p>
            <div className="bg-slate-50 dark:bg-gray-900 p-3 rounded-xl border border-slate-200 dark:border-gray-700 flex items-center justify-between font-mono text-xs text-indigo-600 dark:text-indigo-300">
              <span className="truncate mr-2 font-bold">{createdToken}</span>
              <button onClick={() => copyToClipboard(createdToken)} className="bg-indigo-600 hover:bg-indigo-700 text-white p-2 rounded-lg shrink-0">
                {copied ? <Check size={16} /> : <Copy size={16} />}
              </button>
            </div>
            <div className="flex justify-end pt-2">
              <button onClick={() => setIsModalOpen(false)} className="bg-slate-200 dark:bg-gray-700 text-slate-800 dark:text-white px-5 py-2 rounded-xl font-bold text-sm">{t('Done')}</button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleCreateKey} className="space-y-4">
            <div>
              <label className="block text-sm font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Key Description Name')}</label>
              <input type="text" placeholder="e.g. Docker Agent Ingestion" value={keyName} onChange={e => setKeyName(e.target.value)} className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl p-2.5 text-slate-900 dark:text-white text-sm" required />
            </div>
            <div className="flex justify-end pt-4">
              <button type="submit" className="bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2.5 px-6 rounded-xl shadow-md">{t('Generate')}</button>
            </div>
          </form>
        )}
      </Modal>
    </div>
  );
};

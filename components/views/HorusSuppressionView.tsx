import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { 
  Sliders, ShieldCheck, Filter, Plus, CheckCircle, Trash2, 
  Clock, AlertTriangle, Database, Zap, FileText, ArrowRight
} from 'lucide-react';
import { PageHeader, Card, Modal } from '../UI';
import { api } from '../../services/api';
import { SuppressionRule, SecurityException, EventFilterPolicy } from '../../types';

export const HorusSuppressionView: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'suppression' | 'exceptions' | 'filters'>('suppression');
  const [suppressions, setSuppressions] = useState<SuppressionRule[]>([]);
  const [exceptions, setExceptions] = useState<SecurityException[]>([]);
  const [filters, setFilters] = useState<EventFilterPolicy[]>([]);
  const [notification, setNotification] = useState<string | null>(null);

  // Modal states
  const [isAddModalOpen, setIsAddModalOpen] = useState(false);
  const [newSup, setNewSup] = useState({ name: '', field: 'process', value: '' });
  const defaultExpiration = () => new Date(Date.now() + 30 * 864e5).toISOString().slice(0, 16);
  const [newExc, setNewExc] = useState({ title: '', scope: 'Trusted Hash', targetValue: '', reason: '', expiration: defaultExpiration(), validFrom: '', host: '', user: '', sourceIp: '', ruleId: '' });
  const [excError, setExcError] = useState<string | null>(null);
  const [newFilter, setNewFilter] = useState({ name: '', dataSource: 'all', field: 'process.name', operator: '==', value: '', status: 'Simulating' });
  const [filterPreview, setFilterPreview] = useState<any>(null);
  const [filterError, setFilterError] = useState<string | null>(null);

  useEffect(() => {
    loadAll();
  }, []);

  const loadAll = async () => {
    try {
      const [sData, eData, fData] = await Promise.all([
        api.getSuppressionRules(),
        api.getSecurityExceptions(),
        api.getEventFilters()
      ]);
      setSuppressions(Array.isArray(sData) ? sData : []);
      setExceptions(Array.isArray(eData) ? eData : []);
      setFilters(Array.isArray(fData) ? fData : []);
    } catch (e) {
      console.error(e);
    }
  };

  const handleAddSuppression = async () => {
    if (!newSup.name || !newSup.value) return;
    try {
      await api.createSuppressionRule(newSup);
      setIsAddModalOpen(false);
      setNewSup({ name: '', field: 'process', value: '' });
      setNotification('Suppression rule saved. The ingestion pipeline applies it to matching events.');
      loadAll();
      setTimeout(() => setNotification(null), 3000);
    } catch (e) {
      console.error(e);
    }
  };

  const handleAddException = async () => {
    if (!newExc.title || !newExc.targetValue || !newExc.reason || !newExc.expiration) {
      setExcError(t('Title, target, business justification and expiration are required.'));
      return;
    }
    setExcError(null);
    try {
      const conditions: Record<string, string> = {};
      if (newExc.host.trim()) conditions.host = newExc.host.trim();
      if (newExc.user.trim()) conditions.user = newExc.user.trim();
      if (newExc.sourceIp.trim()) conditions.sourceIp = newExc.sourceIp.trim();
      if (newExc.ruleId.trim()) conditions.ruleId = newExc.ruleId.trim();
      await api.createSecurityException({
        title: newExc.title, scope: newExc.scope, targetValue: newExc.targetValue,
        reason: newExc.reason, conditions,
        validFrom: newExc.validFrom ? new Date(newExc.validFrom).toISOString() : '',
        expiration: new Date(newExc.expiration).toISOString(),
        owner: ''
      });
      setIsAddModalOpen(false);
      setNewExc({ title: '', scope: 'Trusted Hash', targetValue: '', reason: '', expiration: defaultExpiration(), validFrom: '', host: '', user: '', sourceIp: '', ruleId: '' });
      setNotification(t('Exception requested. It suppresses nothing until a different administrator approves it; approved exceptions apply to ingestion, agent and SOAR alerts until expiration.'));
      loadAll();
      setTimeout(() => setNotification(null), 5000);
    } catch (e: any) {
      setExcError(e?.message || t('Failed to request exception.'));
    }
  };

  const handleExceptionAction = async (exc: SecurityException, action: 'approve' | 'reject' | 'revoke' | 'delete') => {
    setExcError(null);
    try {
      if (action === 'approve') await api.approveSecurityException(exc.id);
      else if (action === 'reject') await api.rejectSecurityException(exc.id);
      else if (action === 'revoke') await api.revokeSecurityException(exc.id);
      else await api.deleteSecurityException(exc.id);
      setNotification(action === 'approve'
        ? t('Exception approved and now enforced for ingestion, agent and SOAR alerts until expiration.')
        : action === 'reject' ? t('Exception request rejected. It was never enforced.')
        : action === 'revoke' ? t('Exception revoked. Matching events alert again.')
        : t('Exception deleted.'));
      loadAll();
      setTimeout(() => setNotification(null), 4000);
    } catch (e: any) {
      setExcError(e?.message || t('Failed to update exception.'));
    }
  };

  const totalFiltered = filters.reduce((acc, f) => acc + (f.filteredCount || 0), 0);
  const totalFilteredBytes = filters.reduce((acc, f) => acc + (f.filteredBytes || 0), 0);

  const filterPayload = () => ({
    name: newFilter.name, dataSource: newFilter.dataSource, status: newFilter.status,
    conditions: [{ field: newFilter.field, operator: newFilter.operator, value: newFilter.value }],
  });
  const handlePreviewFilter = async () => {
    setFilterError(null);
    try { setFilterPreview(await api.previewEventFilter(filterPayload())); }
    catch (e: any) { setFilterError(e?.message || 'Preview failed.'); }
  };
  const handleAddFilter = async () => {
    setFilterError(null);
    try {
      await api.createEventFilter(filterPayload());
      setIsAddModalOpen(false);
      setFilterPreview(null);
      setNewFilter({ name: '', dataSource: 'all', field: 'process.name', operator: '==', value: '', status: 'Simulating' });
      setNotification('Event filter saved. Simulating filters count would-drop events without dropping them.');
      loadAll();
      setTimeout(() => setNotification(null), 4000);
    } catch (e: any) { setFilterError(e?.message || 'Failed to save filter.'); }
  };
  const handleFilterStatus = async (f: EventFilterPolicy, status: string) => {
    try { await api.updateEventFilter(f.id, { status }); loadAll(); }
    catch (e: any) { setFilterError(e?.message || 'Failed to update filter.'); }
  };
  const handleDeleteFilter = async (f: EventFilterPolicy) => {
    try { await api.deleteEventFilter(f.id); loadAll(); }
    catch (e: any) { setFilterError(e?.message || 'Failed to delete filter.'); }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="ALERT SUPPRESSION, SECURITY EXCEPTIONS & INGESTION FILTERING">
        <div className="flex items-center gap-3">
          <div className="flex items-center bg-slate-100 dark:bg-gray-900 p-1 rounded-xl border border-slate-200 dark:border-gray-800 text-xs font-bold">
            <button
              onClick={() => setActiveTab('suppression')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeTab === 'suppression' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              Alert Suppression & Deduplication ({suppressions.length})
            </button>
            <button
              onClick={() => setActiveTab('exceptions')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeTab === 'exceptions' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              Security Exceptions ({exceptions.length})
            </button>
            <button
              onClick={() => setActiveTab('filters')}
              className={`px-3 py-1.5 rounded-lg transition-all ${
                activeTab === 'filters' ? 'bg-indigo-600 text-white shadow-xs' : 'text-slate-600 dark:text-gray-400'
              }`}
            >
              Storage Reduction Filters ({filters.length})
            </button>
          </div>
          <button
            onClick={() => setIsAddModalOpen(true)}
            className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white rounded-xl text-xs font-bold flex items-center gap-1.5 shadow-md shadow-indigo-600/30 transition-all"
          >
            <Plus size={14} />
            <span>{t('Add Rule / Exception')}</span>
          </button>
        </div>
      </PageHeader>

      {notification && (
        <div className="p-4 bg-emerald-50 dark:bg-emerald-950/80 border border-emerald-300 dark:border-emerald-800 rounded-2xl flex items-center justify-between text-xs text-emerald-800 dark:text-emerald-200 font-bold">
          <div className="flex items-center space-x-2">
            <CheckCircle size={16} className="text-emerald-500 shrink-0" />
            <span>{notification}</span>
          </div>
          <button onClick={() => setNotification(null)} className="text-emerald-500">{t('Dismiss')}</button>
        </div>
      )}

      {activeTab === 'suppression' ? (
        <div className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {suppressions.map((s) => (
              <Card key={s.id} className="p-5 space-y-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="px-2 py-0.5 rounded bg-indigo-50 dark:bg-indigo-950 text-indigo-600 dark:text-indigo-400 font-mono text-[10px] font-bold uppercase">
                    Field: {s.field}
                  </span>
                  <span className="text-emerald-500 font-bold text-[10px] flex items-center gap-1">
                    <CheckCircle size={12} /> Active
                  </span>
                </div>

                <div>
                  <h4 className="text-xs font-bold text-slate-900 dark:text-white">{s.name}</h4>
                  <div className="font-mono text-xs text-slate-600 dark:text-gray-300 bg-slate-50 dark:bg-gray-950 p-2 rounded-lg border border-slate-200 dark:border-gray-800 mt-2 truncate">
                    match: <strong className="text-indigo-500">{s.value}</strong>
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-gray-800 text-[11px] text-slate-500 font-mono">
                  <span>{s.suppressedEventsCount.toLocaleString()} Noisy Alerts Silenced</span>
                  <span>{s.lastSuppressed}</span>
                </div>
              </Card>
            ))}
          </div>
        </div>
      ) : activeTab === 'exceptions' ? (
        <div className="space-y-4">
          {excError && (
            <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-200">{excError}</div>
          )}
          <div className="bg-white dark:bg-gray-900 border border-slate-200 dark:border-gray-800 rounded-2xl overflow-hidden shadow-xl">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-100 dark:bg-gray-950 border-b border-slate-200 dark:border-gray-800 text-[11px] uppercase tracking-wider font-mono font-bold text-slate-600 dark:text-gray-400">
                <tr>
                  <th className="py-3 px-4">{t('Exception Title')}</th>
                  <th className="py-3 px-4">{t('Scope')}</th>
                  <th className="py-3 px-4">{t('Target Fingerprint / Hash')}</th>
                  <th className="py-3 px-4">{t('Approved Owner')}</th>
                  <th className="py-3 px-4">{t('Requested / Approved By')}</th>
                  <th className="py-3 px-4">{t('Suppressed')}</th>
                  <th className="py-3 px-4">{t('Expiration')}</th>
                  <th className="py-3 px-4">{t('Status')}</th>
                  <th className="py-3 px-4 text-right">{t('Actions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-gray-800 font-medium">
                {exceptions.map((exc) => (
                  <tr key={exc.id} className="hover:bg-slate-50 dark:hover:bg-gray-800/50">
                    <td className="py-3 px-4">
                      <div className="font-bold text-slate-900 dark:text-white">{exc.title}</div>
                      <div className="text-[11px] text-slate-400">{exc.reason}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-indigo-500 font-bold">{exc.scope ? t(exc.scope) : t('Conditions')}</td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-gray-300 max-w-xs">
                      <div className="truncate">{exc.targetValue}</div>
                      {exc.conditions && Object.keys(exc.conditions).length > 0 && (
                        <div className="truncate text-slate-400">
                          {Object.entries(exc.conditions).map(([k, v]) => `${k}=${v}`).join(' · ')}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 text-slate-700 dark:text-gray-300">{exc.owner}</td>
                    <td className="py-3 px-4 text-[11px] text-slate-500">
                      <div>{exc.requestedBy || '—'}</div>
                      <div>{exc.approvedBy ? `${t('Approved by')} ${exc.approvedBy}` : exc.rejectedBy ? `${t('Rejected by')} ${exc.rejectedBy}` : exc.revokedBy ? `${t('Revoked by')} ${exc.revokedBy}` : ''}</div>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-gray-300">
                      {(exc.suppressedCount || 0).toLocaleString()}
                      {exc.lastSuppressedAt && <div className="text-slate-400">{new Date(exc.lastSuppressedAt).toLocaleString()}</div>}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-amber-500">
                      {exc.validFrom && <div>{t('from')} {new Date(exc.validFrom).toLocaleString()}</div>}
                      {exc.expiration ? new Date(exc.expiration).toLocaleString() : t('No expiration (legacy)')}
                      {(exc as any).legacyMigration && <div className="text-red-400">{t('Legacy record expired by migration policy')}</div>}
                    </td>
                    <td className="py-3 px-4">
                      <span className={`px-2.5 py-1 rounded-full font-bold text-[10px] ${
                        exc.status === 'Active' ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-600 dark:text-emerald-400'
                        : exc.status === 'Pending Approval' ? 'bg-amber-100 dark:bg-amber-950 text-amber-600 dark:text-amber-400'
                        : 'bg-slate-100 dark:bg-gray-800 text-slate-500'}`}>
                        {t(exc.status)}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <div className="flex flex-wrap gap-1.5 justify-end">
                        {exc.status === 'Pending Approval' && (<>
                          <button className="px-2.5 py-1 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-[11px] font-bold"
                            onClick={() => handleExceptionAction(exc, 'approve')}>{t('Approve')}</button>
                          <button className="px-2.5 py-1 bg-red-600 hover:bg-red-700 text-white rounded-lg text-[11px] font-bold"
                            onClick={() => handleExceptionAction(exc, 'reject')}>{t('Reject')}</button>
                        </>)}
                        {exc.status === 'Active' && (
                          <button className="px-2.5 py-1 bg-slate-200 dark:bg-gray-800 text-slate-700 dark:text-gray-200 rounded-lg text-[11px] font-bold"
                            onClick={() => handleExceptionAction(exc, 'revoke')}>{t('Revoke')}</button>
                        )}
                        <button className="p-1.5 hover:bg-red-950/40 text-red-400 rounded transition-colors"
                          title={t('Delete exception')} onClick={() => handleExceptionAction(exc, 'delete')}>
                          <Trash2 size={16} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        /* STORAGE REDUCTION FILTERS TAB */
        <div className="space-y-6">
          <div className="p-4 bg-linear-to-r from-emerald-900/40 via-teal-900/30 to-slate-900/40 border border-emerald-500/30 rounded-2xl flex items-center justify-between">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-emerald-500/20 flex items-center justify-center text-emerald-400">
                <Database size={20} />
              </div>
              <div>
                <div className="text-sm font-black text-white">{t('Ingestion Pre-Filtering')}</div>
                <div className="text-xs text-emerald-300">{t('Measured drops from Active filters. Simulating filters count would-drop events without dropping them.')}</div>
              </div>
            </div>
            <div className="text-right">
              <div className="text-2xl font-black font-mono text-emerald-400">
                {totalFiltered.toLocaleString()} {t('events')} · {(totalFilteredBytes / 1024).toFixed(1)} KB
              </div>
              <div className="text-[10px] text-slate-400 uppercase tracking-wider font-bold">{t('Measured filtered volume (not estimated)')}</div>
            </div>
          </div>
          {filterError && (
            <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-200">{filterError}</div>
          )}
          {filters.length === 0 && (
            <Card className="!p-5 text-center text-xs text-slate-400 dark:text-gray-500 italic">
              {t('No event filters yet. Add one in Simulating mode, preview what it would drop, then activate it.')}
            </Card>
          )}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {filters.map((f) => (
              <Card key={f.id} className="p-5 space-y-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-bold text-slate-500 font-mono text-[10px] uppercase">{f.dataSource}</span>
                  <span className={`px-2 py-0.5 rounded-full font-bold text-[10px] ${
                    f.status === 'Active' ? 'bg-emerald-100 dark:bg-emerald-950 text-emerald-600 dark:text-emerald-400'
                    : f.status === 'Simulating' ? 'bg-amber-100 dark:bg-amber-950 text-amber-600 dark:text-amber-400'
                    : 'bg-slate-100 dark:bg-gray-800 text-slate-500'}`}>
                    {t(f.effectiveStatus || f.status)}
                  </span>
                </div>
                <h4 className="text-xs font-bold text-slate-900 dark:text-white">{f.name}</h4>
                <div className="bg-gray-950 p-2.5 rounded-xl border border-gray-800 font-mono text-[10px] text-emerald-400 break-all">
                  {f.condition}
                </div>
                <div className="text-[11px] text-slate-500 font-mono space-y-0.5">
                  <div>{t('Filtered:')} {(f.filteredCount || 0).toLocaleString()} {t('events')} · {((f.filteredBytes || 0) / 1024).toFixed(1)} KB</div>
                  <div>{t('Simulated would-drop:')} {(f.simulatedCount || 0).toLocaleString()} · {((f.simulatedBytes || 0) / 1024).toFixed(1)} KB</div>
                  {(f.protectedBypassCount || 0) > 0 && (
                    <div>{t('Protected events kept:')} {(f.protectedBypassCount || 0).toLocaleString()}</div>
                  )}
                  {f.expiresAt && <div>{t('Expires:')} {new Date(f.expiresAt).toLocaleString()}</div>}
                  {f.measuredReductionGbDay != null && (
                    <div>{t('Measured reduction:')} {f.measuredReductionGbDay} GB/{t('day')}</div>
                  )}
                  {f.lastFilteredAt && <div>{t('Last filtered:')} {new Date(f.lastFilteredAt).toLocaleString()}</div>}
                </div>
                <div className="flex flex-wrap gap-2">
                  {f.status !== 'Active' && (
                    <button className="px-3 py-1.5 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-[11px] font-bold"
                      onClick={() => handleFilterStatus(f, 'Active')}>{t('Activate')}</button>
                  )}
                  {f.status !== 'Simulating' && (
                    <button className="px-3 py-1.5 bg-amber-600 hover:bg-amber-700 text-white rounded-lg text-[11px] font-bold"
                      onClick={() => handleFilterStatus(f, 'Simulating')}>{t('Simulate')}</button>
                  )}
                  {f.status !== 'Disabled' && (
                    <button className="px-3 py-1.5 bg-slate-200 dark:bg-gray-800 text-slate-700 dark:text-gray-200 rounded-lg text-[11px] font-bold"
                      onClick={() => handleFilterStatus(f, 'Disabled')}>{t('Disable')}</button>
                  )}
                  <button className="p-1.5 hover:bg-red-950/40 text-red-400 rounded transition-colors"
                    title={t('Delete filter')} onClick={() => handleDeleteFilter(f)}>
                    <Trash2 size={16} />
                  </button>
                </div>
              </Card>
            ))}
          </div>
        </div>
      )}

      {/* Add Modal */}
      {isAddModalOpen && (
        <Modal
          isOpen={isAddModalOpen}
          title={activeTab === 'suppression' ? 'Create Alert Suppression Rule' : activeTab === 'filters' ? 'Create Event Filter' : 'Request Security Exception'} 
          onClose={() => setIsAddModalOpen(false)}
        >
          {activeTab === 'suppression' ? (
            <div className="space-y-4 text-xs">
              <div>
                <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">Rule Name *</label>
                <input
                  type="text"
                  value={newSup.name}
                  onChange={(e) => setNewSup({ ...newSup, name: e.target.value })}
                  placeholder="e.g., Suppress Backup Agent FIM Noise"
                  className="w-full px-3.5 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Match Field')}</label>
                  <select
                    value={newSup.field}
                    onChange={(e) => setNewSup({ ...newSup, field: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-semibold"
                  >
                    <option value="process">process.name</option>
                    <option value="ip">source.ip</option>
                    <option value="user">user.name</option>
                    <option value="ruleId">rule.id</option>
                  </select>
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Match Target Value')}</label>
                  <input
                    type="text"
                    value={newSup.value}
                    onChange={(e) => setNewSup({ ...newSup, value: e.target.value })}
                    placeholder="e.g., VeeamAgent.exe"
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono"
                  />
                </div>
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-gray-800">
                <button
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-4 py-2 bg-slate-200 dark:bg-gray-800 text-slate-700 dark:text-gray-300 font-bold rounded-xl text-xs"
                >
                  Cancel
                </button>
                <button
                  onClick={handleAddSuppression}
                  className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-bold rounded-xl text-xs shadow-md"
                >
                  Save Suppression Rule
                </button>
              </div>
            </div>
          ) : activeTab === 'filters' ? (
            <div className="space-y-4 text-xs">
              {filterError && <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-xl font-semibold text-red-800 dark:text-red-200">{filterError}</div>}
              <div>
                <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Filter name')} *</label>
                <input type="text" value={newFilter.name}
                  onChange={(e) => setNewFilter({ ...newFilter, name: e.target.value })}
                  placeholder={t('e.g., Drop backup agent heartbeat noise')}
                  className="w-full px-3.5 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none" />
              </div>
              <div className="grid grid-cols-3 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Field')}</label>
                  <input type="text" value={newFilter.field}
                    onChange={(e) => setNewFilter({ ...newFilter, field: e.target.value })}
                    placeholder="process.name"
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl font-mono" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Operator')}</label>
                  <select value={newFilter.operator}
                    onChange={(e) => setNewFilter({ ...newFilter, operator: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl font-semibold">
                    {['==', '!=', 'contains', 'startsWith', 'endsWith', '>', '>=', '<', '<=', 'in', 'exists', 'notExists'].map((op) => (
                      <option key={op} value={op}>{op}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Value')}</label>
                  <input type="text" value={newFilter.value}
                    onChange={(e) => setNewFilter({ ...newFilter, value: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl font-mono" />
                </div>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Data source')}</label>
                  <input type="text" value={newFilter.dataSource}
                    onChange={(e) => setNewFilter({ ...newFilter, dataSource: e.target.value })}
                    placeholder="all"
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl font-mono" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Status')}</label>
                  <select value={newFilter.status}
                    onChange={(e) => setNewFilter({ ...newFilter, status: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl font-semibold">
                    <option value="Simulating">{t('Simulating (count only)')}</option>
                    <option value="Active">{t('Active (drop matching)')}</option>
                    <option value="Disabled">{t('Disabled')}</option>
                  </select>
                </div>
              </div>
              {filterPreview && (
                <div className="p-3 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl font-mono">
                  {t('Preview:')} {filterPreview.wouldFilter} / {filterPreview.scanned} {t('stored events would be filtered')}
                  {filterPreview.samples?.map((sm: any) => (
                    <div key={sm.id} className="truncate text-slate-500">{sm.timestamp} {sm.host || ''} {sm.message}</div>
                  ))}
                </div>
              )}
              <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-gray-800">
                <button onClick={() => setIsAddModalOpen(false)}
                  className="px-4 py-2 bg-slate-200 dark:bg-gray-800 text-slate-700 dark:text-gray-300 font-bold rounded-xl text-xs">
                  {t('Cancel')}
                </button>
                <div className="flex gap-2">
                  <button onClick={handlePreviewFilter}
                    className="px-4 py-2 bg-slate-200 dark:bg-gray-800 text-slate-700 dark:text-gray-300 font-bold rounded-xl text-xs">
                    {t('Preview against stored events')}
                  </button>
                  <button onClick={handleAddFilter}
                    className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-bold rounded-xl text-xs shadow-md">
                    {t('Save Event Filter')}
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              {excError && <div className="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-xl font-semibold text-red-800 dark:text-red-200">{excError}</div>}
              <div className="p-3 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 rounded-xl font-semibold text-amber-800 dark:text-amber-200">
                {t('Requests suppress nothing until a different administrator approves them (separation of duties). Approved exceptions are enforced for ingestion, agent and SOAR alerts until expiration, then expire automatically with an alert. Legacy records without a valid expiration are expired by migration policy, never grandfathered.')}
              </div>
              <div>
                <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Exception Title')} *</label>
                <input
                  type="text"
                  value={newExc.title}
                  onChange={(e) => setNewExc({ ...newExc, title: e.target.value })}
                  placeholder="e.g., Approved Vulnerability Scanner IP"
                  className="w-full px-3.5 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Scope')}</label>
                  <select
                    value={newExc.scope}
                    onChange={(e) => setNewExc({ ...newExc, scope: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-semibold"
                  >
                    <option value="Trusted Hash">{t('Trusted Hash (SHA256)')}</option>
                    <option value="Network Excluded">{t('Network Excluded (Subnet/IP)')}</option>
                    <option value="Path Excluded">{t('Path Excluded')}</option>
                    <option value="Endpoint">{t('Endpoint (host)')}</option>
                    <option value="Detection Rule">{t('Detection Rule')}</option>
                    <option value="Trusted App">{t('Trusted App (process)')}</option>
                    <option value="User">{t('User')}</option>
                  </select>
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Expiration')} *</label>
                  <input
                    type="datetime-local"
                    value={newExc.expiration}
                    onChange={(e) => setNewExc({ ...newExc, expiration: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono"
                  />
                </div>
              </div>
              <div>
                <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Target Fingerprint / Hash / IP')}</label>
                <input
                  type="text"
                  value={newExc.targetValue}
                  onChange={(e) => setNewExc({ ...newExc, targetValue: e.target.value })}
                  placeholder="e.g., 10.0.100.50 or SHA256 string"
                  className="w-full px-3.5 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Valid from (optional)')}</label>
                  <input type="datetime-local" value={newExc.validFrom}
                    onChange={(e) => setNewExc({ ...newExc, validFrom: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Only rule ID (optional)')}</label>
                  <input type="text" value={newExc.ruleId}
                    onChange={(e) => setNewExc({ ...newExc, ruleId: e.target.value })}
                    placeholder="e.g., 90600"
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Only host (optional)')}</label>
                  <input type="text" value={newExc.host}
                    onChange={(e) => setNewExc({ ...newExc, host: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Only user (optional)')}</label>
                  <input type="text" value={newExc.user}
                    onChange={(e) => setNewExc({ ...newExc, user: e.target.value })}
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono" />
                </div>
                <div>
                  <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Only source IP/CIDR (optional)')}</label>
                  <input type="text" value={newExc.sourceIp}
                    onChange={(e) => setNewExc({ ...newExc, sourceIp: e.target.value })}
                    placeholder="e.g., 10.0.100.0/24"
                    className="w-full px-3 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none font-mono" />
                </div>
              </div>
              <div>
                <label className="block font-bold text-slate-700 dark:text-gray-300 mb-1">{t('Business Justification')} *</label>
                <textarea
                  value={newExc.reason}
                  onChange={(e) => setNewExc({ ...newExc, reason: e.target.value })}
                  rows={2}
                  className="w-full px-3.5 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl focus:outline-none"
                />
              </div>

              <div className="flex items-center justify-between pt-2 border-t border-slate-200 dark:border-gray-800">
                <button
                  onClick={() => setIsAddModalOpen(false)}
                  className="px-4 py-2 bg-slate-200 dark:bg-gray-800 text-slate-700 dark:text-gray-300 font-bold rounded-xl text-xs"
                >
                  {t('Cancel')}
                </button>
                <button
                  onClick={handleAddException}
                  className="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-bold rounded-xl text-xs shadow-md"
                >
                  {t('Request Exception')}
                </button>
              </div>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
};

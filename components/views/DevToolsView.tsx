import React, { useState } from 'react';
import { t } from '../../services/i18n';
import { Code, Terminal, RefreshCw } from 'lucide-react';
import { PageHeader, Card } from '../UI';
import { api } from '../../services/api';

export const DevToolsView: React.FC = () => {
  const [logInput, setLogInput] = useState('');
  const [testResult, setTestResult] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [sim, setSim] = useState({ message: '', level: '12', host: '', user: '', srcip: '', technique: '' });
  const [simResult, setSimResult] = useState<any>(null);
  const [simLoading, setSimLoading] = useState(false);
  const [simError, setSimError] = useState('');

  const handleSimulate = async () => {
    setSimLoading(true); setSimError('');
    try {
      const payload: any = { message: sim.message };
      if (sim.level !== '') payload.level = Number(sim.level);
      for (const f of ['host', 'user', 'srcip', 'technique'] as const)
        if (sim[f].trim()) payload[f] = sim[f].trim();
      setSimResult(await api.simulateThreat(payload));
    } catch (e: any) {
      setSimResult(null);
      setSimError(String(e?.message || e));
    } finally { setSimLoading(false); }
  };

  const handleTestLog = async () => {
    setIsLoading(true);
    try {
      const res = await api.testLog(logInput);
      setTestResult(res);
    } catch (e) {
      console.error(e);
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="Developer & Security Testing Suite" />

      {/* Log Evaluation Sandbox */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
        <Card className="space-y-4 border border-slate-200 dark:border-gray-700">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2">
              <Terminal className="text-indigo-600 dark:text-indigo-400" size={20} />
              <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Rule & Log Evaluation Sandbox')}</h3>
            </div>
          </div>
          <p className="text-xs text-slate-500 dark:text-gray-400">
            Paste a raw log line to test the real decoder and detection-rule matching used by the ingestion pipeline.
          </p>

          <textarea 
            rows={6}
            value={logInput}
            onChange={(e) => setLogInput(e.target.value)}
            className="w-full bg-slate-900 border border-slate-800 rounded-xl p-3 text-xs font-mono text-emerald-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 shadow-inner"
            placeholder={t('Paste raw log here...')}
          />

          <button 
            onClick={handleTestLog}
            disabled={isLoading}
            className="w-full bg-indigo-600 hover:bg-indigo-700 text-white font-bold py-2.5 rounded-xl flex items-center justify-center transition-colors shadow-md"
          >
            {isLoading ? <RefreshCw className="animate-spin mr-2" size={16} /> : <Code size={16} className="mr-2" />}
            {isLoading ? 'Evaluating Log...' : 'Run Rules Evaluation'}
          </button>
        </Card>

        {/* Test Results Output */}
        <Card className="space-y-4 border border-slate-200 dark:border-gray-700 bg-white dark:bg-gray-950/60">
          <div className="flex items-center justify-between border-b border-slate-100 dark:border-gray-800 pb-3">
            <h3 className="text-sm font-bold uppercase tracking-wider text-slate-500 dark:text-gray-400">{t('Evaluation Output')}</h3>
            {testResult && (
              testResult.ruleMatched ? (
                <span className="text-xs px-2.5 py-1 rounded-full bg-emerald-100 dark:bg-emerald-900/50 text-emerald-800 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/30 font-bold">
                  Rule Matched
                </span>
              ) : (
                <span className="text-xs px-2.5 py-1 rounded-full bg-amber-100 dark:bg-amber-900/50 text-amber-800 dark:text-amber-400 border border-amber-200 dark:border-amber-500/30 font-bold">
                  No Rule Matched
                </span>
              )
            )}
          </div>

          {testResult ? (
            <div className="space-y-4 text-xs font-mono">
              <div>
                <span className="text-slate-500 dark:text-gray-400 block mb-1 font-sans font-bold">{t('DECODER MATCHED:')}</span>
                <span className="text-indigo-700 dark:text-indigo-300 font-bold bg-indigo-50 dark:bg-indigo-950/60 px-2.5 py-1 rounded-lg border border-indigo-200 dark:border-indigo-800/50">
                  {testResult.decoderMatched || 'No decoder matched (field extraction only)'}
                </span>
              </div>

              <div>
                <span className="text-slate-500 dark:text-gray-400 block mb-1 font-sans font-bold">{t('PARSED FIELDS:')}</span>
                <pre className="bg-slate-900 p-3 rounded-xl text-emerald-400 overflow-x-auto border border-slate-800">
                  {JSON.stringify(testResult.extractedFields, null, 2)}
                </pre>
              </div>

              <div>
                <span className="text-slate-500 dark:text-gray-400 block mb-1 font-sans font-bold">{t('TRIGGERED RULE:')}</span>
                {testResult.ruleMatched ? (
                <div className="bg-slate-900 p-3 rounded-xl border border-slate-800 space-y-1">
                  <div><span className="text-slate-400">{t('ID:')}</span> <span className="text-indigo-400 font-bold">{testResult.ruleMatched.id}</span></div>
                  <div><span className="text-slate-400">{t('Level:')}</span> <span className="text-red-400 font-bold">Level {testResult.ruleMatched.level}</span></div>
                  <div><span className="text-slate-400">{t('Description:')}</span> <span className="text-slate-200">{testResult.ruleMatched.description}</span></div>
                </div>
                ) : (
                <div className="bg-slate-900 p-3 rounded-xl border border-slate-800 text-slate-400">
                  No detection rule matched this log line.
                </div>
                )}
              </div>
            </div>
          ) : (
            <div className="flex flex-col items-center justify-center h-48 text-slate-400 dark:text-gray-500 text-xs italic">
              Click "Run Rules Evaluation" to view decoded output and matched rules.
            </div>
          )}
        </Card>
      </div>

      {/* Threat Simulation (dry run) */}
      <Card className="space-y-4 border border-slate-200 dark:border-gray-700">
        <div className="flex items-center space-x-2">
          <Terminal className="text-indigo-600 dark:text-indigo-400" size={20} />
          <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Threat Simulation (Dry Run)')}</h3>
        </div>
        <p className="text-xs text-slate-500 dark:text-gray-400">
          {t('Runs a hypothetical event through the real pipeline — decoders, filters, suppression, IOCs, rules, neural severity routing and SOAR triggers — and shows what would happen. Nothing is stored, no alert or case is created, and no notification is sent.')}
        </p>
        <textarea
          rows={3}
          value={sim.message}
          onChange={(e) => setSim({ ...sim, message: e.target.value })}
          className="w-full bg-slate-900 border border-slate-800 rounded-xl p-3 text-xs font-mono text-emerald-400 focus:outline-none focus:ring-2 focus:ring-indigo-500 shadow-inner"
          placeholder={t('Hypothetical event message...')}
        />
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
          {([
            ['level', t('Level (0-15)')], ['host', t('Host')], ['user', t('User')],
            ['srcip', t('Source IP')], ['technique', t('Technique (e.g. T1059)')],
          ] as const).map(([field, label]) => (
            <label key={field} className="text-xs font-bold text-slate-500 dark:text-gray-400 space-y-1">
              <span className="block">{label}</span>
              <input
                value={(sim as any)[field]}
                onChange={(e) => setSim({ ...sim, [field]: e.target.value })}
                className="w-full bg-slate-50 dark:bg-gray-700 border border-slate-200 dark:border-gray-600 rounded-xl px-3 py-2 text-slate-900 dark:text-white focus:outline-none focus:ring-2 focus:ring-indigo-500 text-sm font-medium"
              />
            </label>
          ))}
        </div>
        <button
          onClick={handleSimulate}
          disabled={simLoading || !sim.message.trim()}
          className="w-full bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white font-bold py-2.5 rounded-xl flex items-center justify-center transition-colors shadow-md"
        >
          {simLoading ? <RefreshCw className="animate-spin mr-2" size={16} /> : <Code size={16} className="mr-2" />}
          {simLoading ? t('Simulating...') : t('Run Dry-Run Simulation')}
        </button>
        {simError && <p className="text-xs text-red-500 font-bold">{simError}</p>}
        {simResult && (
          <div className="space-y-3 text-xs font-mono">
            <div className="flex flex-wrap gap-2 font-sans">
              <span className="px-2.5 py-1 rounded-full bg-indigo-100 dark:bg-indigo-900/50 text-indigo-800 dark:text-indigo-300 border border-indigo-200 dark:border-indigo-800/50 font-bold">
                {t('Verdict:')} {simResult.verdict}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-emerald-100 dark:bg-emerald-900/50 text-emerald-800 dark:text-emerald-400 border border-emerald-200 dark:border-emerald-500/30 font-bold">
                {t('Nothing stored — dry run')}
              </span>
            </div>
            {(simResult.wouldAlerts || []).map((a: any, i: number) => (
              <div key={i} className="bg-slate-900 p-3 rounded-xl border border-slate-800 space-y-1">
                <div><span className="text-slate-400">{t('Would alert:')}</span> <span className="text-slate-200">{a.rule} ({a.ruleId || '—'}) · Level {a.level}</span></div>
                {a.neural && <div><span className="text-slate-400">{t('Neural routing:')}</span> <span className="text-slate-200">{t('severity')} {a.neural.severity}/10 → {a.neural.route} ({a.neural.action})</span></div>}
                {a.dedupe?.wouldDedupe && <div className="text-amber-300">{t('Would dedupe into the existing open alert instead of creating a new one.')}</div>}
                {a.autoCase && <div className="text-slate-200">{t('Would auto-create a CRITICAL case.')}</div>}
                {(a.soarWouldFire || []).length > 0 && (
                  <div><span className="text-slate-400">{t('SOAR playbooks that would fire:')}</span> <span className="text-slate-200">{a.soarWouldFire.map((p: any) => p.name).join(', ')}</span></div>
                )}
              </div>
            ))}
            <pre className="bg-slate-900 p-3 rounded-xl text-emerald-400 overflow-x-auto border border-slate-800 max-h-96 overflow-y-auto">
              {JSON.stringify(simResult.stages, null, 2)}
            </pre>
          </div>
        )}
      </Card>
    </div>
  );
};

export default DevToolsView;

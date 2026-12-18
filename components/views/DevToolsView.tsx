import React, { useState } from 'react';
import { t } from '../../services/i18n';
import { Code, Terminal, RefreshCw } from 'lucide-react';
import { PageHeader, Card } from '../UI';
import { api } from '../../services/api';

export const DevToolsView: React.FC = () => {
  const [logInput, setLogInput] = useState('');
  const [testResult, setTestResult] = useState<any>(null);
  const [isLoading, setIsLoading] = useState(false);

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
    <div className="p-8 space-y-8">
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
    </div>
  );
};

export default DevToolsView;

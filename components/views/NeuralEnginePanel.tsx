import React, { useCallback, useEffect, useState } from 'react';
import { Card } from '../UI';
import { authFetch } from '../../services/api';
import { t } from '../../services/i18n';

// Neural engine model cards: honest metrics exactly as the server reports
// them (test-split accuracy/precision/recall/FPR, real-data-only metrics
// when they exist, synthetic bootstrap composition and phase-out, drift
// status, retained versions for rollback). No numbers are computed or
// rounded up client-side; absent metrics say why they are absent.
async function call(path: string, init: RequestInit = {}): Promise<any> {
  const res = await authFetch(path, {
    ...init,
    headers: { 'Content-Type': 'application/json', ...(init.headers || {}) },
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`);
  return data;
}
const pct = (v: any) => (typeof v === 'number' ? `${(v * 100).toFixed(1)}%` : '—');
const btnCls = 'px-3 py-1.5 rounded-xl border border-slate-200 dark:border-gray-700 text-xs font-semibold disabled:opacity-50';

function MetricsRow({ label, m }: { label: string; m: any }) {
  if (!m) return (
    <div className="text-xs text-slate-500">{label}: {t('not available yet (see model notes).')}</div>
  );
  return (
    <div className="text-xs text-slate-600 dark:text-slate-300">
      {label} (n={m.n}, threshold {m.threshold}): accuracy {pct(m.accuracy)} ·
      precision {pct(m.precision)} · recall {pct(m.recall)} · F1 {pct(m.f1)} ·
      false-positive rate {pct(m.falsePositiveRate)}
      {m.auc !== null && m.auc !== undefined ? ` · AUC ${m.auc}` : ''}
      {` · TP ${m.confusion.tp} FP ${m.confusion.fp} TN ${m.confusion.tn} FN ${m.confusion.fn}`}
    </div>
  );
}

export const NeuralEnginePanel: React.FC = () => {
  const [status, setStatus] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const refresh = useCallback(async () => {
    try { setStatus(await call('/api/neural/status')); setError(''); }
    catch (e: any) { setError(e.message); }
  }, []);
  useEffect(() => { refresh(); }, [refresh]);
  const act = async (fn: () => Promise<any>) => {
    setBusy(true);
    try { await fn(); await refresh(); setError(''); }
    catch (e: any) { setError(e.message); }
    finally { setBusy(false); }
  };
  if (error && !status) return <Card><div className="text-xs text-red-500">{t('Neural engine status unavailable')}: {error}</div></Card>;
  if (!status) return <Card><div className="text-xs text-slate-500">{t('Loading neural engine model cards…')}</div></Card>;
  const models = status.models || {};
  return (
    <Card>
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="text-sm font-bold text-slate-900 dark:text-white">
            {t('Neural Engine — model cards (honest metrics)')}
          </div>
          <div className="flex gap-2">
            <button className={btnCls} disabled={busy}
              onClick={() => act(() => call('/api/neural/datasets/harvest', { method: 'POST', body: '{}' }))}>
              {t('Harvest real labels')}
            </button>
            <button className={btnCls} disabled={busy}
              onClick={() => act(() => call('/api/neural/train', { method: 'POST', body: '{}' }))}>
              {t('Retrain')}
            </button>
            <button className={btnCls} disabled={busy}
              onClick={() => act(() => call('/api/neural/train', {
                method: 'POST', body: JSON.stringify({ bootstrap: 'off' }) }))}>
              {t('Retrain without synthetic bootstrap')}
            </button>
          </div>
        </div>
        {error && <div className="text-xs text-red-500">{error}</div>}
        <div className="text-xs text-slate-500">
          {t('Real labeled samples')}: {status.labeledSamples?.total ?? 0}
          {' '}(malware {status.labeledSamples?.malware ?? 0}, triage {status.labeledSamples?.triage ?? 0}).
          {t('Synthetic bootstrap is separated by source and phases out automatically;')}
          {t('metrics below are test-split numbers the model never trained on.')}
        </div>
        {(['malware', 'triage', 'anomaly'] as const).map((kind) => {
          const card = models[kind];
          const drift = status.drift?.[kind];
          const targets = status.versions?.[kind]?.rollbackTargets || [];
          return (
            <div key={kind} className="border border-slate-100 dark:border-gray-800 rounded-xl p-3 space-y-1.5">
              <div className="text-xs font-bold text-slate-900 dark:text-white capitalize">
                {kind} model {card ? card.version : '— not trained'}
                {card?.threshold !== undefined ? ` · decision threshold ${card.threshold}` : ''}
                {drift ? ` · drift: ${drift.status} (${drift.observations} scored)` : ''}
              </div>
              {card && <>
                <div className="text-xs text-slate-500">
                  Trained {card.trainedAt} · split train {card.training.train} /
                  validation {card.training.validation ?? 0} / test {card.training.holdout} ·
                  sources {Object.entries(card.training.bySource || {})
                    .map(([k, v]) => `${k}: ${v}`).join(', ')}
                </div>
                {card.bootstrap && (
                  <div className="text-xs text-slate-500">
                    Bootstrap: {card.bootstrap.phasedOut
                      ? 'removed (real data only)'
                      : `${card.bootstrap.included} synthetic samples (mode ${card.bootstrap.mode}); ` +
                        `phases out at ${card.bootstrap.phaseOutAtRealPerClass} real samples in the smaller class ` +
                        `(now ${Math.min(card.bootstrap.realPerClass.negative, card.bootstrap.realPerClass.positive)})`}
                  </div>
                )}
                <MetricsRow label={t('Test split')} m={card.holdoutMetrics} />
                <MetricsRow label={t('Real-data-only test')} m={card.realHoldoutMetrics} />
                <div className="text-xs text-slate-500">{card.notes}</div>
                {targets.length > 0 && (
                  <div className="flex gap-2 flex-wrap">
                    {targets.map((v: string) => (
                      <button key={v} className={btnCls} disabled={busy}
                        onClick={() => act(() => call(`/api/neural/models/${kind}/rollback`, {
                          method: 'POST', body: JSON.stringify({ version: v }) }))}>
                        Roll back {kind} to {v}
                      </button>
                    ))}
                  </div>
                )}
              </>}
            </div>
          );
        })}
      </div>
    </Card>
  );
};

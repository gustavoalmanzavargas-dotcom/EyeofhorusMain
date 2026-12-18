// Eyeofhorus neural engine: self-hosted ML for behavioral anomaly
// detection, malware classification beyond signatures, severity 1-10
// scoring and AI white-noise triage.
//
// Severity model (Gustavo, 2026-12-17): 1-6 the AI handles autonomously
// (auto-triage / dedupe / suppress-with-audit / safe auto-remediation),
// 7+ escalates to Gustavo with full context. Suppressed items are never
// deleted: they stay searchable and every AI action is audit-logged.
//
// Honesty rules: no invented accuracy. Every model carries a card with its
// training-set composition (bootstrap synthetic seed vs analyst feedback vs
// imported dataset vs real telemetry) and holdout precision/recall computed
// on data the model never trained on. The bootstrap seed corpus is
// synthetic by construction (documented distributions, see
// docs/NEURAL_ENGINE.md) and exists only so the engine works before real
// labeled data accumulates; real labeled samples are weighted 5x and
// progressively replace it. Gemini is optional enrichment only.
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import {
  rng, gaussian, clamp, trainMlp, predictMlp, explainMlp, computeMetrics,
  splitTrainValTest, selectThreshold, trainIsolationForest, anomalyScore,
  type LabeledSample, type MlpModel, type IsoForest, type Metrics,
} from './ml';
import {
  FILE_FEATURES, EVENT_FEATURES, ENTITY_FEATURES,
  extractFileFeatures, extractEventFeatures, entityVectors,
  EICAR_SHA256, EICAR_MD5, type FileFeatures,
} from './features';

export interface NeuralContext {
  getAlerts(): any[];
  getEvents(): any[];
  getCases(): any[];
  getIpLists(): { blacklist: string[]; whitelist: string[] };
  getThreatHashes(): any[];
  getAgents?: () => any[];
  getSystemConfig(): any;
  getIntegrations(): any;
  saveState(): Promise<void> | void;
  dispatchAlert(alert: any, systemConfig: any, integrations: any): Promise<any[]>;
  sendWebhook(url: string, alert: any): Promise<any>;
  getAiClient(): any | null;
}
let ctx: NeuralContext | null = null;
export function initNeural(c: NeuralContext) { ctx = c; }

export const neuralEnabled = () => !/^(0|false|no)$/i.test(process.env.NEURAL_ENABLED || 'true');
const autoRemediateEnabled = () => /^(1|true|yes)$/i.test(process.env.NEURAL_AUTO_REMEDIATE || '');
const retrainAfter = () => Math.max(1, Number(process.env.NEURAL_RETRAIN_AFTER) || 25);
/** Real labeled samples per class at which the synthetic bootstrap seed is
 *  fully phased out (it scales down linearly before that). */
export const bootstrapMinRealPerClass = () =>
  Math.max(1, Number(process.env.NEURAL_BOOTSTRAP_MIN_REAL_PER_CLASS) || 100);
export type BootstrapMode = 'auto' | 'off' | 'on';
export const escalationWebhookUrl = () =>
  process.env.NEURAL_ESCALATION_WEBHOOK_URL || ctx?.getSystemConfig()?.webhookUrl || '';

interface ModelCard {
  id: string; kind: 'malware' | 'triage' | 'anomaly';
  version: string; trainedAt: string; algorithm: string;
  featureNames: string[];
  training: { total: number; train: number; validation?: number; holdout: number; bySource: Record<string, number> };
  /** Test-set metrics (the split formerly called holdout; never trained on,
   *  threshold chosen on the separate validation split). */
  holdoutMetrics: Metrics | null;
  validationMetrics?: Metrics | null;
  realHoldoutMetrics: Metrics | null;
  threshold?: number;
  bootstrap?: { mode: BootstrapMode; perClass: number; included: number;
    realPerClass: { negative: number; positive: number };
    phaseOutAtRealPerClass: number; phasedOut: boolean };
  positiveRate?: number;
  featureBaseline?: { mean: number[]; std: number[] };
  rolledBackFrom?: string;
  notes: string;
}
interface NeuralState {
  models: { malware?: { card: ModelCard; model: MlpModel }; triage?: { card: ModelCard; model: MlpModel };
            anomaly?: { card: ModelCard; forest: IsoForest } };
  history: ModelCard[];
  /** Analyst-labeled + imported training samples (features only). */
  samples: Array<{ id: string; kind: 'malware' | 'triage'; x: number[]; y: 0 | 1;
                   source: string; at: string; ref?: string; note?: string }>;
  actions: any[];
  escalations: any[];
  feedbackSinceTrain: number;
  /** Previous model weights per kind, newest first (rollback targets). */
  snapshots: { malware: Array<{ card: ModelCard; model: MlpModel }>;
               triage: Array<{ card: ModelCard; model: MlpModel }> };
  versionSeq: Record<string, number>;
  /** Rolling window of scored inputs for drift monitoring (features+score). */
  driftWindow: { malware: Array<{ x: number[]; p: number; at: string }>;
                 triage: Array<{ x: number[]; p: number; at: string }> };
  lastDriftLogAt: Record<string, string>;
  counters: { scored: number; suppressed: number; autoTriaged: number; escalated: number; autoRemediated: number };
}
const freshState = (): NeuralState => ({
  models: {}, history: [], samples: [], actions: [], escalations: [],
  feedbackSinceTrain: 0,
  snapshots: { malware: [], triage: [] }, versionSeq: {},
  driftWindow: { malware: [], triage: [] }, lastDriftLogAt: {},
  counters: { scored: 0, suppressed: 0, autoTriaged: 0, escalated: 0, autoRemediated: 0 },
});
let state: NeuralState = freshState();
export const getNeuralState = () => state;
export function setNeuralState(v: any) {
  if (!v || typeof v !== 'object') return;
  state = { ...freshState(), ...v, counters: { ...freshState().counters, ...(v.counters || {}) },
    snapshots: { malware: v.snapshots?.malware || [], triage: v.snapshots?.triage || [] },
    driftWindow: { malware: v.driftWindow?.malware || [], triage: v.driftWindow?.triage || [] } };
}
export function clearNeuralState() { state = freshState(); }

const nowIso = () => new Date().toISOString();
const uid = (p: string) => `${p}-${crypto.randomUUID()}`;

export function logAction(action: string, detail: any) {
  const entry = { id: uid('nai'), at: nowIso(), actor: 'neural-engine', action, ...detail };
  state.actions.unshift(entry);
  if (state.actions.length > 5000) state.actions.length = 5000;
  return entry;
}

// --- Bootstrap seed corpus --------------------------------------------------
// Synthetic feature vectors sampled from documented class-conditional
// distributions (docs/NEURAL_ENGINE.md). Deliberately overlapping so the
// model must learn a boundary, not memorize a giveaway feature. This is
// seed data only; it is labelled as such on every model card.
function bootstrapMalware(nPerClass = 600, seed = 101): LabeledSample[] {
  const rand = rng(seed);
  const g = (m: number, sd: number, lo: number, hi: number) => clamp(gaussian(rand, m, sd), lo, hi);
  const out: LabeledSample[] = [];
  for (let i = 0; i < nPerClass; i++) {
    // Benign: mix of documents/scripts (low entropy, printable) and legit
    // binaries (mid entropy, PE structure, imports, few suspicious strings).
    const binary = rand() < 0.55;
    const named: Record<string, number> = {
      logSize: g(binary ? 5.6 : 4.4, 0.9, 2, 8),
      entropy: binary ? g(6.6, 0.7, 3.5, 7.95) : g(4.9, 0.9, 2.5, 7.4),
      maxChunkEntropy: binary ? g(7.0, 0.5, 4, 8) : g(5.4, 0.9, 3, 8),
      entropyStd: g(binary ? 0.9 : 0.6, 0.4, 0, 3),
      printableRatio: binary ? g(0.32, 0.12, 0.05, 0.8) : g(0.94, 0.06, 0.5, 1),
      zeroByteRatio: binary ? g(0.12, 0.08, 0, 0.6) : g(0.01, 0.02, 0, 0.3),
      highByteRatio: binary ? g(0.34, 0.1, 0.05, 0.7) : g(0.04, 0.05, 0, 0.5),
      stringCountPerKb: binary ? g(6, 4, 0, 30) : g(2.5, 2, 0, 15),
      avgStringLen: g(binary ? 14 : 30, 9, 4, 90),
      suspiciousStringRatio: g(0.07, 0.08, 0, 0.55),
      urlCount: Math.max(0, Math.round(gaussian(rand, 2.0, 2.6))),
      ipCount: Math.max(0, Math.round(gaussian(rand, 0.4, 1))),
      isPE: binary && rand() < 0.8 ? 1 : 0, isELF: binary && rand() < 0.15 ? 1 : 0,
      isScript: !binary && rand() < 0.4 ? 1 : 0,
      peSections: binary ? Math.max(1, Math.round(gaussian(rand, 5, 2))) : 0,
      peMaxSectionEntropy: binary ? g(6.6, 0.7, 3, 8) : 0,
      peExecutableSections: binary ? Math.max(1, Math.round(gaussian(rand, 1.6, 1))) : 0,
      peImportStrings: binary ? Math.max(0, Math.round(gaussian(rand, 3.4, 1.6))) : 0,
      overlayRatio: g(0.02, 0.05, 0, 0.7),
      extensionMismatch: rand() < 0.01 ? 1 : 0,
      packedIndicators: rand() < 0.22 ? (rand() < 0.3 ? 2 : 1) : 0,
      base64BlobRatio: g(0.01, 0.03, 0, 0.5),
      knownBadHash: 0,
    };
    out.push({ x: FILE_FEATURES.map((f) => named[f] ?? 0), y: 0, source: 'bootstrap-synthetic-seed' });
  }
  for (let i = 0; i < nPerClass; i++) {
    // Malware: packed/obfuscated binaries and malicious scripts — high
    // entropy, suspicious strings, URLs/IPs, overlay, few imports (packed).
    const script = rand() < 0.3;
    const named: Record<string, number> = {
      logSize: g(script ? 4.2 : 5.3, 0.9, 2, 8),
      entropy: script ? g(5.4, 0.9, 3, 7.8) : g(7.05, 0.6, 4.8, 8),
      maxChunkEntropy: script ? g(6.4, 0.9, 3.5, 8) : g(7.8, 0.3, 5.5, 8),
      entropyStd: g(0.55, 0.4, 0, 3),
      printableRatio: script ? g(0.82, 0.14, 0.3, 1) : g(0.18, 0.1, 0.02, 0.7),
      zeroByteRatio: script ? g(0.01, 0.02, 0, 0.3) : g(0.05, 0.06, 0, 0.5),
      highByteRatio: script ? g(0.08, 0.08, 0, 0.6) : g(0.46, 0.09, 0.1, 0.75),
      stringCountPerKb: script ? g(4, 3, 0, 25) : g(2.2, 2.4, 0, 20),
      avgStringLen: g(script ? 22 : 11, 8, 4, 80),
      suspiciousStringRatio: g(script ? 0.26 : 0.16, 0.15, 0, 0.9),
      urlCount: Math.max(0, Math.round(gaussian(rand, 3.4, 3.4))),
      ipCount: Math.max(0, Math.round(gaussian(rand, 1.6, 2))),
      isPE: !script && rand() < 0.85 ? 1 : 0, isELF: !script && rand() < 0.1 ? 1 : 0,
      isScript: script ? 1 : 0,
      peSections: script ? 0 : Math.max(1, Math.round(gaussian(rand, 3.6, 1.8))),
      peMaxSectionEntropy: script ? 0 : g(7.35, 0.55, 4.5, 8),
      peExecutableSections: script ? 0 : Math.max(1, Math.round(gaussian(rand, 2.2, 1.2))),
      peImportStrings: script ? 0 : Math.max(0, Math.round(gaussian(rand, 1.2, 1.4))),
      overlayRatio: g(0.14, 0.18, 0, 0.9),
      extensionMismatch: rand() < 0.14 ? 1 : 0,
      packedIndicators: Math.min(4, Math.max(0, Math.round(gaussian(rand, script ? 0.7 : 2.1, 1.1)))),
      base64BlobRatio: g(script ? 0.22 : 0.05, 0.16, 0, 0.9),
      knownBadHash: 0,
    };
    out.push({ x: FILE_FEATURES.map((f) => named[f] ?? 0), y: 1, source: 'bootstrap-synthetic-seed' });
  }
  return out;
}

function bootstrapTriage(nPerClass = 600, seed = 202): LabeledSample[] {
  const rand = rng(seed);
  const g = (m: number, sd: number, lo: number, hi: number) => clamp(gaussian(rand, m, sd), lo, hi);
  const bern = (p: number) => (rand() < p ? 1 : 0);
  const out: LabeledSample[] = [];
  for (let i = 0; i < nPerClass; i++) {
    // White noise: low level, routine/heartbeat, business hours, known
    // host/user, repeated identical events.
    const named: Record<string, number> = {
      levelNorm: g(0.28, 0.16, 0, 0.95), criticalKeyword: bern(0.02),
      malwareKeyword: bern(0.05), authFailure: bern(0.18), failureOutcome: bern(0.3),
      nightHour: bern(0.15), weekend: bern(0.2), rareHost: g(0.25, 0.2, 0, 1),
      rareUser: g(0.25, 0.2, 0, 1), repeatCountLog: g(0.7, 0.5, 0, 2.5),
      hasTechnique: bern(0.1), categoryAuth: bern(0.3), categoryNetwork: bern(0.25),
      categoryFile: bern(0.15), categoryProcess: bern(0.15), blacklistMatch: bern(0.005),
      externalIp: bern(0.2), messageLengthLog: g(2.1, 0.3, 1, 3.5),
      urgencyKeyword: bern(0.03), knownNoiseKeyword: bern(0.45),
    };
    out.push({ x: EVENT_FEATURES.map((f) => named[f] ?? 0), y: 0, source: 'bootstrap-synthetic-seed' });
  }
  for (let i = 0; i < nPerClass; i++) {
    // Escalation-worthy: high level, critical/malware indicators, rare
    // entities, off-hours, external/blacklisted sources.
    const named: Record<string, number> = {
      levelNorm: g(0.72, 0.2, 0.1, 1), criticalKeyword: bern(0.42),
      malwareKeyword: bern(0.45), authFailure: bern(0.3), failureOutcome: bern(0.55),
      nightHour: bern(0.42), weekend: bern(0.3), rareHost: g(0.62, 0.28, 0, 1),
      rareUser: g(0.62, 0.28, 0, 1), repeatCountLog: g(0.35, 0.45, 0, 2.5),
      hasTechnique: bern(0.55), categoryAuth: bern(0.25), categoryNetwork: bern(0.3),
      categoryFile: bern(0.2), categoryProcess: bern(0.25), blacklistMatch: bern(0.12),
      externalIp: bern(0.55), messageLengthLog: g(2.3, 0.35, 1, 3.5),
      urgencyKeyword: bern(0.3), knownNoiseKeyword: bern(0.02),
    };
    out.push({ x: EVENT_FEATURES.map((f) => named[f] ?? 0), y: 1, source: 'bootstrap-synthetic-seed' });
  }
  return out;
}

// --- Training ---------------------------------------------------------------
function bySource(samples: LabeledSample[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const s of samples) out[s.source] = (out[s.source] || 0) + 1;
  return out;
}

function nextVersion(kind: string): string {
  const cur = state.models[kind as 'malware' | 'triage' | 'anomaly']?.card.version;
  const curN = cur ? Number(cur.slice(1)) || 0 : 0;
  const n = Math.max(state.versionSeq[kind] || 0, curN) + 1;
  state.versionSeq[kind] = n;
  return `v${n}`;
}

/** Harvest labeled samples from this deployment's own real data paths.
 *  Only explicit ground truth becomes a label -- never a model's own guess:
 *  analyst dispositions on alerts, case dispositions, agent AV detections /
 *  quarantine entries carrying measured file features, and agent-reported
 *  known-good scanned files. Threat-feed IOC hashes without a sample are
 *  counted in datasetSummary() but cannot train a feature model, so no
 *  features are fabricated for them. Idempotent (dedup by source+ref). */
export function harvestRealSamples() {
  const bySource: Record<string, number> = {};
  let added = 0, updated = 0;
  const put = (kind: 'malware' | 'triage', x: number[], y: 0 | 1,
    source: string, ref: string, note = '') => {
    if (!x?.length || x.some((v) => !Number.isFinite(v))) return;
    const before = state.samples.length;
    const r: any = addFeedback(kind, x, y, source, ref, note, { deferRetrain: true, silent: true });
    if (state.samples.length > before) { added++; bySource[source] = (bySource[source] || 0) + 1; }
    else if (r.updated) updated++;
  };
  const labelOf = (d: any): 0 | 1 | null => {
    const t = String(d || '').toLowerCase();
    if (/true.?positive|confirmed|malicious|escalat/.test(t)) return 1;
    if (/false.?positive|benign|noise|not.?malicious/.test(t)) return 0;
    return null;
  };
  const iocHashes = knownBadHashSet();
  for (const a of ctx?.getAlerts() || []) {
    const y = labelOf(a.neuralFeedback?.disposition ?? a.disposition);
    if (y !== null) put('triage', extractEventFeatures(a, corpusContext()).vector, y,
      'analyst-disposition', a.id, String(a.neuralFeedback?.disposition ?? a.disposition));
    if (Array.isArray(a.features) && a.sha256) {
      const isIoc = iocHashes.has(String(a.sha256).toLowerCase());
      const isEicar = String(a.sha256).toLowerCase() === EICAR_SHA256;
      if (!isEicar) put('malware', a.features.map(Number), 1,
        isIoc ? 'threat-feed-ioc-detection' : 'agent-detection', String(a.sha256),
        a.signature || '');
    }
  }
  for (const c of ctx?.getCases() || []) {
    const y = labelOf(c.disposition ?? c.outcome);
    if (y !== null) put('triage',
      extractEventFeatures({ ...c, rule: c.title }, corpusContext()).vector, y,
      'case-disposition', c.id, String(c.disposition ?? c.outcome));
  }
  for (const agent of ctx?.getAgents?.() || []) {
    for (const q of agent.quarantine || []) {
      if (Array.isArray(q.features) && (q.sha256 || q.id) &&
          String(q.sha256 || '').toLowerCase() !== EICAR_SHA256)
        put('malware', q.features.map(Number), 1, 'agent-quarantine-detection',
          String(q.sha256 || q.id), q.signature || q.reason || '');
    }
    for (const g of agent.knownGoodSamples || []) {
      if (Array.isArray(g.features) && g.sha256)
        put('malware', g.features.map(Number), 0, 'agent-known-good-scan',
          String(g.sha256), g.name || '');
    }
  }
  if (added || updated) logAction('dataset.harvest', { added, updated, bySource });
  return { added, updated, bySource, totalSamples: state.samples.length };
}

function trainClassifier(kind: 'malware' | 'triage',
  opts: { bootstrap?: BootstrapMode } = {}): ModelCard {
  harvestRealSamples();
  const real: LabeledSample[] = state.samples
    .filter((s) => s.kind === kind)
    .map((s) => ({ x: s.x, y: s.y, source: s.source, weight: 5 }));
  const realPerClass = {
    negative: real.filter((s) => s.y === 0).length,
    positive: real.filter((s) => s.y === 1).length,
  };
  const minReal = Math.min(realPerClass.negative, realPerClass.positive);
  const mode: BootstrapMode = opts.bootstrap ||
    (/^(0|false|no|off)$/i.test(process.env.NEURAL_BOOTSTRAP || '') ? 'off' : 'auto');
  const phaseOutAt = bootstrapMinRealPerClass();
  // Synthetic bootstrap is clearly separated and removable: 'off' drops it
  // immediately; 'auto' scales it linearly to zero as real labeled data
  // reaches phaseOutAt samples in the smaller class.
  const perClass = mode === 'off' ? 0
    : mode === 'on' ? 600
    : Math.round(600 * Math.max(0, 1 - minReal / phaseOutAt));
  const bootstrap = perClass > 0
    ? (kind === 'malware' ? bootstrapMalware(perClass) : bootstrapTriage(perClass)) : [];
  const all = [...bootstrap, ...real];
  const version = nextVersion(kind);
  if (all.length < 10 || !all.some((s) => s.y === 1) || !all.some((s) => s.y === 0)) {
    const card: ModelCard = {
      id: uid(`model-${kind}`), kind, version, trainedAt: nowIso(),
      algorithm: 'MLP — NOT retrained: insufficient labeled data with bootstrap off/phased out',
      featureNames: [...(kind === 'malware' ? FILE_FEATURES : EVENT_FEATURES)],
      training: { total: all.length, train: 0, validation: 0, holdout: 0, bySource: bySource(all) },
      holdoutMetrics: null, validationMetrics: null, realHoldoutMetrics: null,
      bootstrap: { mode, perClass, included: bootstrap.length, realPerClass,
        phaseOutAtRealPerClass: phaseOutAt, phasedOut: perClass === 0 },
      notes: `Only ${real.length} real labeled sample(s) (${realPerClass.negative} negative / ` +
        `${realPerClass.positive} positive) and bootstrap ${mode === 'off' ? 'disabled' : 'phased out'}; ` +
        'the previous model (if any) was kept. No model was fabricated from insufficient data.',
    };
    state.history.unshift(card);
    if (state.history.length > 50) state.history.length = 50;
    logAction('model.train.skipped', { kind, version, reason: card.notes });
    return card;
  }
  // Proper three-way stratified split: train fits weights, validation picks
  // the decision threshold, test is touched once for reported metrics.
  const { train, validation, test } = splitTrainValTest(all, kind === 'malware' ? 11 : 22);
  const model = trainMlp(train, { hiddenDim: 12, epochs: 70, seed: kind === 'malware' ? 31 : 47 });
  const threshold = selectThreshold(validation.map((s) => s.y),
    validation.map((s) => predictMlp(model, s.x)));
  const validationMetrics = validation.length
    ? computeMetrics(validation.map((s) => s.y),
        validation.map((s) => predictMlp(model, s.x)), threshold) : null;
  const holdoutMetrics = test.length
    ? computeMetrics(test.map((s) => s.y), test.map((s) => predictMlp(model, s.x)), threshold)
    : null;
  const realTest = test.filter((s) => s.source !== 'bootstrap-synthetic-seed');
  const realHoldoutMetrics = realTest.length >= 20 &&
    realTest.some((s) => s.y === 1) && realTest.some((s) => s.y === 0)
    ? computeMetrics(realTest.map((s) => s.y), realTest.map((s) => predictMlp(model, s.x)), threshold)
    : null;
  const dim = train[0].x.length;
  const mean = new Array(dim).fill(0);
  for (const s of train) for (let i = 0; i < dim; i++) mean[i] += s.x[i] / train.length;
  const std = new Array(dim).fill(0);
  for (const s of train) for (let i = 0; i < dim; i++) std[i] += (s.x[i] - mean[i]) ** 2 / train.length;
  for (let i = 0; i < dim; i++) std[i] = Math.sqrt(std[i]) || 1;
  const card: ModelCard = {
    id: uid(`model-${kind}`), kind, version, trainedAt: nowIso(),
    algorithm: 'MLP (12 hidden tanh units, Adam, L2) — self-hosted, no external ML service',
    featureNames: [...(kind === 'malware' ? FILE_FEATURES : EVENT_FEATURES)],
    training: { total: all.length, train: train.length, validation: validation.length,
      holdout: test.length, bySource: bySource(all) },
    holdoutMetrics, validationMetrics, realHoldoutMetrics, threshold,
    bootstrap: { mode, perClass, included: bootstrap.length, realPerClass,
      phaseOutAtRealPerClass: phaseOutAt, phasedOut: perClass === 0 },
    positiveRate: Math.round((all.filter((s) => s.y === 1).length / all.length) * 10000) / 10000,
    featureBaseline: { mean, std },
    notes: (bootstrap.length
      ? `Includes ${bootstrap.length} synthetic bootstrap seed sample(s) (mode=${mode}, ` +
        `${perClass}/class; phases out at ${phaseOutAt} real samples in the smaller class, ` +
        `currently ${minReal}). Test metrics over the mixed test split describe seed+real ` +
        'performance, not pure field accuracy. '
      : 'Trained on real labeled data only; synthetic bootstrap fully removed. ') +
      (real.length
        ? `${real.length} real labeled sample(s) weighted 5x. ` +
          (realHoldoutMetrics
            ? 'Real-data-only test metrics reported separately (realHoldoutMetrics).'
            : 'Not enough real labeled test data yet (<20 or single-class) for separate real-data metrics.')
        : 'No real labeled samples yet: metrics describe the synthetic seed corpus only. ' +
          'Analyst dispositions, agent detections/known-good scans and imported datasets ground it.'),
  };
  const prev = state.models[kind];
  if (prev) {
    state.snapshots[kind].unshift(prev as any);
    if (state.snapshots[kind].length > 5) state.snapshots[kind].length = 5;
  }
  state.models[kind] = { card, model } as any;
  state.history.unshift(card);
  if (state.history.length > 50) state.history.length = 50;
  logAction('model.train', { kind, version, training: card.training, threshold,
    holdoutMetrics, realHoldoutMetrics });
  return card;
}

/** Roll back to a retained previous model version (weights kept, cap 5).
 *  The displaced current model becomes a snapshot, so rollback is itself
 *  reversible. Returns null when no such snapshot exists. */
export function rollbackModel(kind: 'malware' | 'triage', version?: string) {
  const snaps = state.snapshots[kind];
  const idx = version ? snaps.findIndex((s) => s.card.version === version) : 0;
  if (idx < 0 || !snaps[idx]) return null;
  const [target] = snaps.splice(idx, 1);
  const current = state.models[kind];
  if (current) snaps.unshift(current as any);
  target.card = { ...target.card, rolledBackFrom: current?.card.version,
    notes: `${target.card.notes} [Rolled back to this version ${nowIso()}` +
      `${current ? ` from ${current.card.version}` : ''}.]` };
  state.models[kind] = target as any;
  state.history.unshift(target.card);
  if (state.history.length > 50) state.history.length = 50;
  logAction('model.rollback', { kind, to: target.card.version, from: current?.card.version || null });
  return target.card;
}

export function modelVersions() {
  return {
    malware: { current: state.models.malware?.card.version || null,
      rollbackTargets: state.snapshots.malware.map((s) => s.card.version) },
    triage: { current: state.models.triage?.card.version || null,
      rollbackTargets: state.snapshots.triage.map((s) => s.card.version) },
  };
}

// --- Drift monitoring ---------------------------------------------------------
function recordDrift(kind: 'malware' | 'triage', x: number[], p: number) {
  const w = state.driftWindow[kind];
  w.push({ x, p, at: nowIso() });
  if (w.length > 1000) w.splice(0, w.length - 1000);
}

/** Feature/prediction drift of recently scored inputs vs the training
 *  baseline on the model card. Shift is in training-std units. Honest
 *  'insufficient-data' until 30 scored inputs since boot/last clear. */
export function driftReport() {
  const report: any = {};
  for (const kind of ['malware', 'triage'] as const) {
    const card = state.models[kind]?.card;
    const w = state.driftWindow[kind];
    if (!card?.featureBaseline || w.length < 30) {
      report[kind] = { status: 'insufficient-data', observations: w.length,
        needed: 30, modelVersion: card?.version || null,
        note: 'Drift needs >=30 scored inputs against a model with a training baseline.' };
      continue;
    }
    const { mean, std } = card.featureBaseline;
    const shifts = card.featureNames.map((feature, i) => {
      const m = w.reduce((a, o) => a + o.x[i], 0) / w.length;
      return { feature, shiftStd: Math.round(Math.abs(m - mean[i]) / (std[i] || 1) * 1000) / 1000 };
    }).sort((a, b) => b.shiftStd - a.shiftStd);
    const maxShift = shifts[0]?.shiftStd || 0;
    const meanP = w.reduce((a, o) => a + o.p, 0) / w.length;
    const status = maxShift >= 1 ? 'drift' : maxShift >= 0.5 ? 'watch' : 'stable';
    report[kind] = { status, observations: w.length, modelVersion: card.version,
      maxFeatureShiftStd: maxShift, topShiftedFeatures: shifts.slice(0, 5),
      meanPrediction: Math.round(meanP * 10000) / 10000,
      trainingPositiveRate: card.positiveRate ?? null,
      note: 'Shift = |recent mean - training mean| / training std per feature; ' +
        '>=1.0 drift, >=0.5 watch. Retrain on fresh labeled data when drift persists.' };
    const last = Date.parse(state.lastDriftLogAt[kind] || '') || 0;
    if (status === 'drift' && Date.now() - last > 3600_000) {
      state.lastDriftLogAt[kind] = nowIso();
      logAction('model.drift', { kind, maxShift, top: shifts.slice(0, 3) });
    }
  }
  return report;
}

/** Training-data inventory: exactly what is real, what is synthetic, and
 *  what cannot train a feature model (hash-only IOCs). */
export function datasetSummary() {
  const byKindSource: Record<string, Record<string, { total: number; positive: number; negative: number }>> = {};
  for (const s of state.samples) {
    byKindSource[s.kind] ||= {};
    const e = byKindSource[s.kind][s.source] ||= { total: 0, positive: 0, negative: 0 };
    e.total++; if (s.y === 1) e.positive++; else e.negative++;
  }
  return {
    realSamples: state.samples.length, byKindSource,
    bootstrap: { policy: 'synthetic seed, separated by source=bootstrap-synthetic-seed; ' +
        'auto phase-out to zero, or removable immediately with bootstrap=off / NEURAL_BOOTSTRAP=off',
      phaseOutAtRealPerClass: bootstrapMinRealPerClass(),
      current: { malware: state.models.malware?.card.bootstrap || null,
                 triage: state.models.triage?.card.bootstrap || null } },
    threatFeedIocHashes: (ctx?.getThreatHashes() || []).length,
    threatFeedNote: 'IOC hashes drive known-bad reputation immediately; they train the ' +
      'feature model only when an agent detection of that hash carries measured file features ' +
      '(source=threat-feed-ioc-detection). No features are fabricated for hash-only IOCs.',
    eicarNote: 'EICAR is a known-answer evaluation probe (verdict test-file), deliberately ' +
      'not a training sample: it is a text string, not malware.',
  };
}

/** Known-answer probes, reported as probes -- not accuracy. EICAR must be
 *  test-file; this server's own package.json/README are real known-good
 *  files measured live. */
export function evaluationProbes() {
  const eicar = Buffer.from(
    'X5O!P%@AP[4' + String.fromCharCode(92) + 'PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*', 'ascii');
  const probes: any[] = [{ name: 'EICAR standard anti-virus test file',
    expected: 'test-file', result: scoreFile(eicar, 'eicar.com') }];
  for (const name of ['package.json', 'README.md']) {
    try {
      const buf = fs.readFileSync(path.join(process.cwd(), name));
      probes.push({ name: `known-good server file ${name}`, expected: 'benign',
        result: scoreFile(buf, name) });
    } catch { /* file absent in this deployment layout; probe skipped, not faked */ }
  }
  return { probes: probes.map((p) => ({ name: p.name, expected: p.expected,
      verdict: p.result.verdict, pMalicious: p.result.pMalicious,
      pass: p.result.verdict === p.expected, modelVersion: p.result.modelVersion })),
    note: 'Known-answer probes only; field accuracy comes from realHoldoutMetrics on the model card.' };
}

export function trainAnomaly(): ModelCard {
  const events = ctx?.getEvents() || [];
  const alerts = ctx?.getAlerts() || [];
  const entities = entityVectors(events, alerts);
  const version = nextVersion('anomaly');
  if (entities.length < 8) {
    const card: ModelCard = {
      id: uid('model-anomaly'), kind: 'anomaly', version, trainedAt: nowIso(),
      algorithm: 'Isolation forest (100 trees) — not trained: insufficient entity telemetry',
      featureNames: [...ENTITY_FEATURES],
      training: { total: entities.length, train: 0, holdout: 0, bySource: { telemetry: entities.length } },
      holdoutMetrics: null, realHoldoutMetrics: null,
      notes: `Only ${entities.length} user/host entit${entities.length === 1 ? 'y' : 'ies'} in stored telemetry; ` +
        'need at least 8 to fit a behavioral baseline. No anomaly model was fabricated.',
    };
    state.history.unshift(card);
    logAction('model.train.skipped', { kind: 'anomaly', reason: card.notes });
    return card;
  }
  const forest = trainIsolationForest(entities.map((e) => e.vector), { trees: 100, subsample: 64 });
  const card: ModelCard = {
    id: uid('model-anomaly'), kind: 'anomaly', version, trainedAt: nowIso(),
    algorithm: 'Isolation forest (100 trees, subsample 64) over per-entity behavioral vectors',
    featureNames: [...ENTITY_FEATURES],
    training: { total: entities.length, train: entities.length, holdout: 0, bySource: { telemetry: entities.length } },
    holdoutMetrics: null, realHoldoutMetrics: null,
    notes: 'Unsupervised: no labels, so no precision/recall is claimed. Scores are relative ' +
      'isolation within this deployment\'s own entity population.',
  };
  state.models.anomaly = { card, forest };
  state.history.unshift(card);
  if (state.history.length > 50) state.history.length = 50;
  logAction('model.train', { kind: 'anomaly', version, training: card.training });
  return card;
}

export function trainAll(opts: { bootstrap?: BootstrapMode } = {}): ModelCard[] {
  const cards = [trainClassifier('malware', opts), trainClassifier('triage', opts), trainAnomaly()];
  state.feedbackSinceTrain = 0;
  return cards;
}

export function ensureModels() {
  if (!state.models.malware) trainClassifier('malware');
  if (!state.models.triage) trainClassifier('triage');
}

// --- Scoring ----------------------------------------------------------------
function corpusContext() {
  const events = ctx?.getEvents() || [];
  const hostCounts = new Map<string, number>();
  const userCounts = new Map<string, number>();
  for (const e of events) {
    const h = e.host?.name || e.agentName; if (h) hostCounts.set(h, (hostCounts.get(h) || 0) + 1);
    const u = e.user?.name; if (u) userCounts.set(u, (userCounts.get(u) || 0) + 1);
  }
  return {
    hostCounts, userCounts, corpusSize: events.length,
    blacklistIps: new Set(ctx?.getIpLists()?.blacklist || []),
  };
}

export interface TriageDecision {
  severity: number; // 1-10
  action: 'escalate' | 'auto-handle' | 'suppress';
  handledBy: 'ai' | 'gustavo-escalation';
  pEscalate: number;
  reasons: string[];
  topFeatures: Array<{ feature: string; contribution: number; value: number }>;
  modelVersion: string;
  guardrails: string[];
  threshold?: number;
}

/** Severity 1-10 + triage action for any alert/event/ticket record. */
export function scoreEvent(input: any): TriageDecision {
  ensureModels();
  const { model, card } = state.models.triage!;
  const { vector, named, signals } = extractEventFeatures(input, corpusContext());
  const p = predictMlp(model, vector);
  recordDrift('triage', vector, p);
  const level = Number(input.level) ||
    ({ critical: 14, high: 11, medium: 8, low: 4 } as any)[String(input.severity || input.priority || '').toLowerCase()] || 0;
  // Blend model probability with the source level prior, then guardrails.
  let pAdj = 0.65 * p + 0.35 * clamp(level / 15);
  const guardrails: string[] = [];
  let floor = 1, ceiling = 10;
  if (named.criticalKeyword) { floor = Math.max(floor, 7); guardrails.push('critical indicator present: severity floor 7 (never auto-suppressed)'); }
  if (named.blacklistMatch) { floor = Math.max(floor, 7); guardrails.push('blacklisted source: severity floor 7'); }
  if (level >= 12) { floor = Math.max(floor, 7); guardrails.push(`source level ${level} >= 12: severity floor 7`); }
  if (level >= 14) { floor = Math.max(floor, 9); guardrails.push(`source level ${level} >= 14: severity floor 9`); }
  if (named.knownNoiseKeyword && level <= 3 && !named.criticalKeyword && !named.malwareKeyword) {
    ceiling = 3; guardrails.push('known-noise pattern at low level: severity ceiling 3');
  }
  const count = Number(input.count) || 1;
  let repeatBoost = 0;
  if (count >= 100) repeatBoost = 2; else if (count >= 20) repeatBoost = 1;
  if (repeatBoost) guardrails.push(`repeated ${count}x: +${repeatBoost} severity`);
  let severity = Math.round(1 + 9 * clamp(pAdj));
  severity = clamp(severity + repeatBoost, floor, ceiling);
  severity = Math.max(1, Math.min(10, severity));
  const action = severity >= 7 ? 'escalate'
    : severity <= 2 && (named.knownNoiseKeyword || p < 0.2) ? 'suppress' : 'auto-handle';
  state.counters.scored++;
  return {
    severity, action,
    handledBy: action === 'escalate' ? 'gustavo-escalation' : 'ai',
    pEscalate: Math.round(p * 10000) / 10000,
    reasons: [
      `triage model ${card.version} P(escalation-worthy)=${p.toFixed(3)}`,
      `source level ${level || 'unset'}`,
      ...signals,
    ],
    topFeatures: explainMlp(model, vector, [...EVENT_FEATURES]),
    modelVersion: card.version, guardrails,
    threshold: card.threshold ?? 0.5,
  };
}

export interface FileVerdict {
  verdict: 'malicious' | 'suspicious' | 'benign' | 'test-file';
  pMalicious: number; severity: number;
  sha256: string; md5: string; size: number; fileType: string;
  features: Record<string, number>;
  topFeatures: Array<{ feature: string; contribution: number; value: number }>;
  reputation: string; modelVersion: string; reasons: string[];
}

export function knownBadHashSet(): Set<string> {
  const set = new Set<string>();
  for (const h of ctx?.getThreatHashes() || []) {
    if (h.sha256) set.add(String(h.sha256).toLowerCase());
    if (h.md5) set.add(String(h.md5).toLowerCase());
  }
  return set;
}

export function scoreFile(buf: Buffer, filename = ''): FileVerdict {
  ensureModels();
  const { model, card } = state.models.malware!;
  const feats: FileFeatures = extractFileFeatures(buf, filename, knownBadHashSet());
  let p = predictMlp(model, feats.vector);
  recordDrift('malware', feats.vector, p);
  const reasons = [`malware model ${card.version} P(malicious)=${p.toFixed(3)} from static features`];
  let verdict: FileVerdict['verdict'];
  let reputation = 'unknown hash (no reputation entry)';
  let severity: number;
  if (feats.sha256 === EICAR_SHA256 || feats.md5 === EICAR_MD5) {
    verdict = 'test-file'; reputation = 'EICAR standard anti-virus test file (not real malware)';
    p = Math.max(p, 0.99); severity = 8;
    reasons.push('hash matches the EICAR test file; classified as test-file, escalated for verification');
  } else if (feats.named.knownBadHash) {
    verdict = 'malicious'; reputation = 'hash present in threat-intel hash database';
    p = Math.max(p, 0.99); severity = 9;
    reasons.push('hash reputation: known-bad');
  } else {
    // Bands anchored on the validation-tuned threshold from the model card:
    // suspicious at/above it, malicious 0.3 above it (capped at 0.95).
    const t = card.threshold ?? 0.5;
    verdict = p >= Math.min(0.95, t + 0.3) ? 'malicious' : p >= t ? 'suspicious' : 'benign';
    severity = verdict === 'malicious' ? Math.max(7, Math.round(1 + 9 * p))
      : verdict === 'suspicious' ? 5 : Math.max(1, Math.round(1 + 4 * p));
    if (feats.named.packedIndicators >= 2) reasons.push('packed/obfuscated indicators present');
    if (feats.named.suspiciousStringRatio > 0.15) reasons.push('multiple suspicious API/string indicators');
    if (feats.named.extensionMismatch) reasons.push('extension does not match file content');
  }
  state.counters.scored++;
  return {
    verdict, pMalicious: Math.round(p * 10000) / 10000, severity,
    sha256: feats.sha256, md5: feats.md5, size: feats.size, fileType: feats.fileType,
    features: feats.named, topFeatures: explainMlp(model, feats.vector, [...FILE_FEATURES]),
    reputation, modelVersion: card.version, reasons,
  };
}

// --- Alert pipeline hook ------------------------------------------------------
/** Called by server.ts for every newly created alert. Applies the severity
 *  model: 1-6 auto-handled with audit, 7+ escalated with full context.
 *  Returns the decision so the caller can gate outbound dispatch/cases. */
export function triageAlert(alert: any, event?: any): TriageDecision & { autoRemediated?: string } {
  const decision = scoreEvent({ ...alert, count: alert.count || 1 });
  const at = nowIso();
  alert.neural = {
    severity: decision.severity, action: decision.action,
    pEscalate: decision.pEscalate, modelVersion: decision.modelVersion,
    reasons: decision.reasons, guardrails: decision.guardrails,
    topFeatures: decision.topFeatures, scoredAt: at,
  };
  let autoRemediated: string | undefined;
  if (decision.action === 'suppress') {
    alert.status = 'AI-Suppressed';
    alert.assignee = 'neural-engine';
    alert.acknowledgedBy = 'neural-engine (white-noise suppression, auditable)';
    alert.acknowledgedAt = at;
    state.counters.suppressed++;
  } else if (decision.action === 'auto-handle') {
    alert.status = 'AI-Triaged';
    alert.assignee = 'neural-engine';
    alert.acknowledgedBy = 'neural-engine (severity 1-6 autonomous handling)';
    alert.acknowledgedAt = at;
    state.counters.autoTriaged++;
    // Safe auto-remediation only when explicitly enabled: block a source IP
    // that already carries malicious signals. Never deletes/quarantines.
    if (autoRemediateEnabled() && alert.srcip && decision.severity >= 4 &&
        /malware|blacklist|critical/i.test(decision.reasons.join(' '))) {
      const lists = ctx?.getIpLists();
      if (lists && !lists.blacklist.includes(alert.srcip) && !lists.whitelist.includes(alert.srcip)) {
        lists.blacklist.push(alert.srcip);
        autoRemediated = `blocked source IP ${alert.srcip} (added to blacklist)`;
        state.counters.autoRemediated++;
      }
    }
  } else {
    alert.status = 'New';
    alert.assignee = '';
    state.counters.escalated++;
  }
  (alert.notes ||= []).push({
    timestamp: at, author: 'neural-engine',
    text: `Severity ${decision.severity}/10 — ${decision.action}. ${decision.reasons.join('; ')}` +
      (autoRemediated ? ` Auto-remediation: ${autoRemediated}.` : ''),
  });
  (alert.auditTrail ||= []).push({
    timestamp: at, actor: 'neural-engine',
    action: `ai-${decision.action}`, detail: `severity ${decision.severity}/10 model ${decision.modelVersion}`,
  });
  logAction(`alert.${decision.action}`, {
    alertId: alert.id, instanceId: alert.instanceId || 'default',
    severity: decision.severity, rule: alert.rule, host: alert.agentName || '',
    reasons: decision.reasons, guardrails: decision.guardrails,
    ...(autoRemediated ? { autoRemediated } : {}),
  });
  return { ...decision, autoRemediated };
}

/** Escalation delivery for severity 7+: every configured alerting channel
 *  plus the dedicated escalation webhook, carrying full context. Delivery
 *  results are recorded; unconfigured channels say so honestly. */
export async function escalate(alert: any, decision: TriageDecision, extraContext: any = {}) {
  const context = {
    escalatedTo: 'Gustavo (severity 7+ policy)',
    severity: decision.severity, pEscalate: decision.pEscalate,
    reasons: decision.reasons, guardrails: decision.guardrails,
    topFeatures: decision.topFeatures, modelVersion: decision.modelVersion,
    alert, ...extraContext,
  };
  const payload = { ...alert, neuralEscalation: context };
  let deliveries: any[] = [];
  if (ctx) {
    deliveries = await ctx.dispatchAlert(payload, ctx.getSystemConfig(), ctx.getIntegrations())
      .catch((e: any) => [{ channel: 'dispatch', ok: false, configured: true, error: String(e?.message || e) }]);
    const url = escalationWebhookUrl();
    const alreadyWebhook = deliveries.some((d) => d.channel === 'webhook');
    if (url && !alreadyWebhook) {
      deliveries.push(await ctx.sendWebhook(url, payload)
        .catch((e: any) => ({ channel: 'escalation-webhook', ok: false, configured: true, error: String(e?.message || e) })));
    } else if (!url) {
      deliveries.push({ channel: 'escalation-webhook', ok: false, configured: false,
        error: 'No escalation webhook configured (set NEURAL_ESCALATION_WEBHOOK_URL or system webhookUrl); escalation is recorded in-console only.' });
    }
  }
  const record = {
    id: uid('esc'), at: nowIso(), alertId: alert.id || null,
    instanceId: alert.instanceId || 'default', severity: decision.severity,
    title: alert.rule || alert.title || 'Escalation', deliveries,
    delivered: deliveries.some((d) => d.ok),
  };
  state.escalations.unshift(record);
  if (state.escalations.length > 1000) state.escalations.length = 1000;
  logAction('escalation.delivered', {
    alertId: alert.id, severity: decision.severity,
    delivered: record.delivered,
    channels: deliveries.map((d) => `${d.channel}:${d.ok ? 'ok' : d.configured ? 'failed' : 'not-configured'}`),
  });
  return record;
}

// --- Feedback loop ------------------------------------------------------------
export function addFeedback(kind: 'malware' | 'triage', x: number[], y: 0 | 1,
  source: string, ref = '', note = '',
  opts: { deferRetrain?: boolean; silent?: boolean } = {}) {
  // Same source+ref re-submitted (e.g. harvest re-run, disposition changed):
  // update the label in place instead of double-counting one ground truth.
  if (ref) {
    const existing = state.samples.find((s) => s.kind === kind && s.source === source && s.ref === ref);
    if (existing) {
      const changed = existing.y !== y;
      existing.y = y; existing.x = x; existing.note = note; existing.at = nowIso();
      if (changed && !opts.silent) logAction('feedback.updated', { kind, label: y, source, ref });
      return { sample: existing, retrained: null, updated: changed };
    }
  }
  const sample = { id: uid('sample'), kind, x, y, source, at: nowIso(), ref, note };
  state.samples.push(sample);
  if (state.samples.length > 20000) state.samples.splice(0, state.samples.length - 20000);
  state.feedbackSinceTrain++;
  if (!opts.silent) logAction('feedback.recorded', { kind, label: y, source, ref });
  let retrained: ModelCard[] | null = null;
  if (!opts.deferRetrain && state.feedbackSinceTrain >= retrainAfter()) {
    retrained = [trainClassifier(kind)];
    state.feedbackSinceTrain = 0;
    logAction('model.auto-retrain', { kind, afterFeedback: retrainAfter() });
  }
  return { sample, retrained };
}

export function feedbackForAlert(alert: any, disposition: string, note = '') {
  const y = /true|confirm|malicious|escalat/i.test(disposition) ? 1 : 0;
  const { vector } = extractEventFeatures(alert, corpusContext());
  return addFeedback('triage', vector, y as 0 | 1, 'analyst-feedback', alert.id,
    note || disposition);
}

// --- Behavioral anomaly scan ----------------------------------------------------
export function anomalyScan(threshold = 0.65) {
  const events = ctx?.getEvents() || [];
  const alerts = ctx?.getAlerts() || [];
  const entities = entityVectors(events, alerts);
  const prevEntities = state.models.anomaly?.card.training.total || 0;
  if (entities.length >= 8 && (!state.models.anomaly ||
      Math.abs(entities.length - prevEntities) >= Math.max(10, prevEntities * 0.5))) {
    // Refresh the baseline when the entity population materially changes.
    trainAnomaly();
  }
  if (!state.models.anomaly) {
    return {
      configured: false, entities: entities.length, anomalies: [] as any[],
      note: `Insufficient entity telemetry (${entities.length} user/host entities, need 8) to fit a behavioral baseline. No anomalies were fabricated.`,
      modelVersion: null as string | null,
    };
  }
  const { forest, card } = state.models.anomaly;
  const anomalies = entities
    .map((e) => ({ ...e, score: Math.round(anomalyScore(forest, e.vector) * 10000) / 10000 }))
    .filter((e) => e.score >= threshold)
    .sort((a, b) => b.score - a.score)
    .map((e) => ({
      id: uid('anomaly'), anomalyType: 'Behavioral Anomaly (isolation forest)',
      entity: e.entity, entityType: e.entityType, anomalyScore: Math.round(e.score * 100),
      score: e.score, eventCount: e.eventCount,
      baselineDescription: `${entities.length} entities in behavioral baseline (model ${card.version})`,
      observedValue: `${e.eventCount} events; failure ratio ${e.vector[1].toFixed(2)}; max level ${e.vector[3]}`,
      whyUnusual: `Isolation-forest anomaly score ${e.score.toFixed(3)} >= ${threshold} against this deployment's own entity population. Unsupervised score, not a probability of compromise.`,
      timestamp: nowIso(), confidence: Math.round(e.score * 100),
      method: 'neural-engine isolation forest', modelVersion: card.version,
    }));
  logAction('anomaly.scan', { entities: entities.length, anomalies: anomalies.length, threshold });
  return { configured: true, entities: entities.length, anomalies, modelVersion: card.version, note: '' };
}

// --- Compliance remediation suggestions -----------------------------------------
export function complianceSuggestion(input: any, checkDef?: any) {
  const title = checkDef?.title || input.title || input.checkId || 'Compliance gap';
  const guidance = checkDef?.guidance || input.guidance || '';
  const status = input.status || 'NOT ASSESSED';
  const sevWord = checkDef?.severity || input.severity || 'medium';
  const decision = scoreEvent({
    title, description: `${title}. ${input.evidence || ''} ${guidance}`,
    severity: sevWord, level: status === 'FAIL' ? 11 : status === 'NOT ASSESSED' ? 7 : 4,
    category: 'file',
  });
  const steps = guidance
    ? guidance.split(/(?<=[.;])\s+/).map((s: string) => s.trim()).filter(Boolean)
    : ['Collect evidence for this control from the host/agent scan.',
       'Assign an owner and a due date based on the priority below.',
       'Re-run the compliance scan to verify the gap is closed.'];
  const suggestion = {
    checkId: checkDef?.id || input.checkId || null, title, status,
    prioritySeverity: decision.severity,
    action: decision.action,
    handledBy: decision.handledBy,
    remediationKind: checkDef?.remediation?.kind || 'manual',
    remediationLabel: checkDef?.remediation?.label || '',
    oneClickAvailable: checkDef?.remediation?.kind === 'automated',
    steps: steps.map((step: string, i: number) => ({
      order: i + 1, step,
      automatable: checkDef?.remediation?.kind === 'automated' && i === 0,
    })),
    reasons: decision.reasons, modelVersion: decision.modelVersion,
    source: 'neural-engine (local model + compliance catalog guidance)',
    note: 'Suggestion only: nothing was changed. One-click remediation, where available, still requires operator approval in the compliance module.',
  };
  logAction('compliance.suggest', { checkId: suggestion.checkId, prioritySeverity: decision.severity });
  return suggestion;
}

export function neuralStatus() {
  ensureModels();
  const geminiConfigured = !!process.env.GEMINI_API_KEY;
  return {
    enabled: neuralEnabled(),
    engine: 'Eyeofhorus neural engine (self-hosted; MLP + isolation forest; no external ML service)',
    severityPolicy: '1-6 AI handles autonomously (auto-triage/dedupe/suppress-with-audit/safe auto-remediation); 7+ escalates to Gustavo with full context',
    autoRemediate: autoRemediateEnabled(),
    escalationWebhookConfigured: !!escalationWebhookUrl(),
    gemini: { configured: geminiConfigured, role: 'optional enrichment only, clearly labelled; engine works fully without it' },
    models: {
      malware: state.models.malware?.card || null,
      triage: state.models.triage?.card || null,
      anomaly: state.models.anomaly?.card || null,
    },
    labeledSamples: {
      total: state.samples.length,
      malware: state.samples.filter((s) => s.kind === 'malware').length,
      triage: state.samples.filter((s) => s.kind === 'triage').length,
      feedbackSinceTrain: state.feedbackSinceTrain,
      autoRetrainAfter: retrainAfter(),
    },
    counters: state.counters,
    versions: modelVersions(),
    drift: driftReport(),
    dataset: datasetSummary(),
    actionsLogged: state.actions.length,
    escalations: state.escalations.length,
  };
}

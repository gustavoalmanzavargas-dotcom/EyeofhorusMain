// Cyverax Horus Shield neural engine: self-hosted ML for behavioral anomaly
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
  fitPlatt, applyPlatt, calibrationReport, psiVsNormalBaseline,
  type LabeledSample, type MlpModel, type IsoForest, type Metrics,
  type PlattCalibrator, type CalibrationReport,
} from './ml';
import {
  FILE_FEATURES, EVENT_FEATURES, ENTITY_FEATURES,
  extractFileFeatures, extractEventFeatures, entityVectors,
  EICAR_SHA256, EICAR_MD5, type FileFeatures,
} from './features';
import { resolveDeliveryConfig } from '../deliveryConfig';
import { readFileCappedSync } from '../security';
import { sharedSeverityRouter } from '../nova/adapter';
import {
  novaCache, buildWhiteNoiseProfiles, whiteNoiseDecision,
  whiteNoiseThresholds, whiteNoiseEnabled, type WhiteNoiseProfile,
} from '../nova/engine';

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
  /** Phase 16 incremental neural persist (see server.ts): triage awaits
   *  it so the escalation record is durable before responding, without
   *  a full-state diff per alert. Optional for embedders/tests. */
  saveNeuralIncremental?: () => Promise<void>;
  scheduleNeuralSave?: () => void;
  dispatchAlert(alert: any, systemConfig: any, integrations: any): Promise<any[]>;
  sendWebhook(url: string, alert: any): Promise<any>;
  getAiClient(): any | null;
}
let ctx: NeuralContext | null = null;
export function initNeural(c: NeuralContext) { ctx = c; }

export const neuralEnabled = () => !/^(0|false|no)$/i.test(process.env.NEURAL_ENABLED || 'true');
const autoRemediateEnabled = () => /^(1|true|yes)$/i.test(process.env.NEURAL_AUTO_REMEDIATE || '');
const retrainAfter = () => Math.max(1, Number(process.env.NEURAL_RETRAIN_AFTER) || 25);

/** Strict disposition/label parser (phase 11). Returns null for anything
 *  ambiguous or unrecognized so callers refuse it instead of silently
 *  training on a guessed label. Negative phrases are checked FIRST:
 *  "not_malicious" / "false_positive" must never match the positive
 *  "malicious"/"positive" substrings they contain, and "unconfirmed"
 *  must not match "confirmed". */
export function parseDispositionLabel(input: unknown): 0 | 1 | null {
  if (input === 1 || input === '1' || input === true) return 1;
  if (input === 0 || input === '0' || input === false) return 0;
  if (typeof input !== 'string') return null;
  const t = input.trim().toLowerCase().replace(/[\s-]+/g, '_');
  if (!t) return null;
  if (/^(false_positive|fp|benign|not_malicious|non_malicious|noise|dismissed|false|negative|allow|allowed|safe|clean)$/.test(t)) return 0;
  if (/^(true_positive|tp|confirmed|malicious|escalate|escalated|true|positive|block|blocked|incident)$/.test(t)) return 1;
  return null;
}
/** Real labeled samples per class at which the synthetic bootstrap seed is
 *  fully phased out (it scales down linearly before that). */
export const bootstrapMinRealPerClass = () =>
  Math.max(1, Number(process.env.NEURAL_BOOTSTRAP_MIN_REAL_PER_CLASS) || 100);
export type BootstrapMode = 'auto' | 'off' | 'on';
export const escalationWebhookUrl = (instanceId?: string) =>
  process.env.NEURAL_ESCALATION_WEBHOOK_URL ||
  (ctx ? resolveDeliveryConfig(ctx.getSystemConfig(), ctx.getIntegrations(),
    instanceId).systemConfig?.webhookUrl : '') || '';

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
  /** Platt probability calibration fitted on validation; reliability
   *  reported on the untouched test split (and real-only subset). */
  calibration?: { calibrator: PlattCalibrator | null;
    validation: CalibrationReport | null; test: CalibrationReport | null;
    realTest: CalibrationReport | null } | null;
  /** Champion/challenger gate outcome for this training run. */
  gate?: GateDecision;
  rolledBackFrom?: string;
  notes: string;
}
export interface GateDecision {
  decision: 'promoted' | 'rejected' | 'promoted-forced' | 'promoted-no-champion';
  championVersion: string | null; challengerVersion: string;
  /** Which labeled data judged the contest (real-only when enough exists). */
  judgedOn: 'real-test' | 'mixed-test' | 'none';
  judgedSamples: number;
  criteria: { maxF1Regression: number; maxFprRegression: number;
    maxRecallRegression: number; maxBrierRegression: number };
  champion: Metrics | null; challenger: Metrics | null;
  reasons: string[];
}
interface NeuralState {
  models: { malware?: { card: ModelCard; model: MlpModel }; triage?: { card: ModelCard; model: MlpModel };
            anomaly?: { card: ModelCard; forest: IsoForest } };
  history: ModelCard[];
  /** Analyst-labeled + imported training samples (features only). */
  samples: Array<{ id: string; kind: 'malware' | 'triage'; x: number[]; y: 0 | 1;
                   source: string; at: string; ref?: string; note?: string;
                   by?: string;
                   contributors?: Array<{ by: string; label: 0 | 1; at: string }>;
                   quarantined?: boolean;
                   conflict?: { at: string; labels: Array<{ by: string; label: 0 | 1 }> } | null }>;
  actions: any[];
  escalations: any[];
  feedbackSinceTrain: number;
  /** Previous model weights per kind, newest first (rollback targets). */
  snapshots: { malware: Array<{ card: ModelCard; model: MlpModel }>;
               triage: Array<{ card: ModelCard; model: MlpModel }> };
  /** Gate-rejected challengers, retained for inspection (cap 3/kind). */
  challengers: { malware: Array<{ card: ModelCard; model: MlpModel }>;
                 triage: Array<{ card: ModelCard; model: MlpModel }> };
  driftHistory: any[];
  versionSeq: Record<string, number>;
  /** Rolling window of scored inputs for drift monitoring (features+score). */
  driftWindow: { malware: Array<{ id: string; x: number[]; p: number; at: string }>;
                 triage: Array<{ id: string; x: number[]; p: number; at: string }> };
  lastDriftLogAt: Record<string, string>;
  counters: { scored: number; suppressed: number; autoTriaged: number; escalated: number; autoRemediated: number; whiteNoiseSuppressed: number };
}
const freshState = (): NeuralState => ({
  models: {}, history: [], samples: [], actions: [], escalations: [],
  feedbackSinceTrain: 0,
  snapshots: { malware: [], triage: [] },
  challengers: { malware: [], triage: [] }, driftHistory: [], versionSeq: {},
  driftWindow: { malware: [], triage: [] }, lastDriftLogAt: {},
  counters: { scored: 0, suppressed: 0, autoTriaged: 0, escalated: 0, autoRemediated: 0, whiteNoiseSuppressed: 0 },
});
let state: NeuralState = freshState();
export const getNeuralState = () => state;

/** Persistence split (phase 8C): the whole neural state used to persist as
 *  ONE KV blob, so every triage/escalation (which appends an action +
 *  escalation record and bumps counters) re-serialized and rewrote the
 *  entire blob -- models, snapshots, samples, up to 5,000 actions and
 *  1,000 escalations (~700KB at 500 escalations, multi-MB at caps) -- on
 *  every mutating request. Now:
 *   - `cold` KV: models/history/samples/snapshots/challengers/drift
 *     history/version sequence. Changes only on train/feedback/rollback/
 *     drift-check, so the KV fingerprint skips it on the ingest path.
 *   - `runtime` KV: counters + feedback/drift-log bookkeeping (tiny).
 *   - actions/escalations/drift observations: per-record collections the
 *     state store diffs row-by-row (prepend/append fast paths), so one
 *     escalation persists one action row + one escalation row.
 *  Action/escalation/drift records are immutable once created (the
 *  append-only invariant the state store relies on); never mutate them. */
export function getNeuralPersistParts() {
  return {
    cold: {
      models: state.models, history: state.history, samples: state.samples,
      snapshots: state.snapshots, challengers: state.challengers,
      driftHistory: state.driftHistory, versionSeq: state.versionSeq,
    },
    runtime: {
      counters: state.counters, feedbackSinceTrain: state.feedbackSinceTrain,
      lastDriftLogAt: state.lastDriftLogAt,
    },
    actions: state.actions,
    escalations: state.escalations,
    driftMalware: state.driftWindow.malware,
    driftTriage: state.driftWindow.triage,
  };
}

export function setNeuralState(v: any, hot?: {
  actions?: any[]; escalations?: any[];
  driftMalware?: any[]; driftTriage?: any[]; runtime?: any;
}) {
  const cold = v && typeof v === 'object' ? v : {};
  const runtime = hot?.runtime && typeof hot.runtime === 'object' ? hot.runtime : {};
  // Legacy single-blob shape (pre-8C): actions/escalations/driftWindow/
  // counters lived inside the KV value. Collections/runtime, when present,
  // win; the legacy fields are the migration source otherwise.
  const drift = (rows: any, legacy: any) => (Array.isArray(rows) ? rows
    : Array.isArray(legacy) ? legacy : [])
    .map((r: any, i: number) => (r && r.id ? r : { ...r, id: `drift-legacy-${i}` }));
  state = { ...freshState(), ...cold,
    counters: { ...freshState().counters, ...(cold.counters || {}), ...(runtime.counters || {}) },
    feedbackSinceTrain: Number(runtime.feedbackSinceTrain ?? cold.feedbackSinceTrain) || 0,
    lastDriftLogAt: runtime.lastDriftLogAt || cold.lastDriftLogAt || {},
    snapshots: { malware: cold.snapshots?.malware || [], triage: cold.snapshots?.triage || [] },
    challengers: { malware: cold.challengers?.malware || [], triage: cold.challengers?.triage || [] },
    driftHistory: Array.isArray(cold.driftHistory) ? cold.driftHistory : [],
    actions: Array.isArray(hot?.actions) ? hot.actions
      : Array.isArray(cold.actions) ? cold.actions : [],
    escalations: Array.isArray(hot?.escalations) ? hot.escalations
      : Array.isArray(cold.escalations) ? cold.escalations : [],
    driftWindow: {
      malware: drift(hot?.driftMalware, cold.driftWindow?.malware),
      triage: drift(hot?.driftTriage, cold.driftWindow?.triage),
    } };
  // The cold object must not retain legacy hot fields, or the next
  // persist would write them back into the KV blob.
  delete (state as any).runtime;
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
    let r: any;
    try {
      r = addFeedback(kind, x, y, source, ref, note, { deferRetrain: true, silent: true });
    } catch { return; /* wrong-length measured vector: skip, never fabricate */ }
    if (state.samples.length > before) { added++; bySource[source] = (bySource[source] || 0) + 1; }
    else if (r.updated) updated++;
  };
  const labelOf = (d: any): 0 | 1 | null => parseDispositionLabel(d);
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
  opts: { bootstrap?: BootstrapMode; force?: boolean } = {}): ModelCard {
  harvestRealSamples();
  const real: LabeledSample[] = state.samples
    .filter((s) => s.kind === kind && !s.quarantined)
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
  // the decision threshold AND fits Platt probability calibration, test is
  // touched once for reported metrics/reliability. Threshold and metrics
  // below are on calibrated probabilities, matching live scoring.
  const { train, validation, test } = splitTrainValTest(all, kind === 'malware' ? 11 : 22);
  const model = trainMlp(train, { hiddenDim: 12, epochs: 70, seed: kind === 'malware' ? 31 : 47 });
  const calibrator = fitPlatt(validation.map((s) => s.y),
    validation.map((s) => predictMlp(model, s.x)), 'validation split');
  const calibrated = (m: MlpModel, cal: PlattCalibrator | null | undefined, rows: LabeledSample[]) =>
    rows.map((s) => applyPlatt(cal, predictMlp(m, s.x)));
  const threshold = selectThreshold(validation.map((s) => s.y),
    calibrated(model, calibrator, validation));
  const validationMetrics = validation.length
    ? computeMetrics(validation.map((s) => s.y),
        calibrated(model, calibrator, validation), threshold) : null;
  const holdoutMetrics = test.length
    ? computeMetrics(test.map((s) => s.y), calibrated(model, calibrator, test), threshold)
    : null;
  const realTest = test.filter((s) => s.source !== 'bootstrap-synthetic-seed');
  const realTestUsable = realTest.length >= 20 &&
    realTest.some((s) => s.y === 1) && realTest.some((s) => s.y === 0);
  const realHoldoutMetrics = realTestUsable
    ? computeMetrics(realTest.map((s) => s.y), calibrated(model, calibrator, realTest), threshold)
    : null;
  const calibration = {
    calibrator,
    validation: calibrationReport(validation.map((s) => s.y), calibrated(model, calibrator, validation)),
    test: calibrationReport(test.map((s) => s.y), calibrated(model, calibrator, test)),
    realTest: realTestUsable
      ? calibrationReport(realTest.map((s) => s.y), calibrated(model, calibrator, realTest)) : null,
  };
  // --- Champion/challenger gate -------------------------------------------
  // A retrain never silently replaces the serving model. The challenger is
  // judged against the current champion on the SAME held-out rows (real-only
  // when >=20 with both classes, else the mixed test split, labelled).
  // It must not materially regress F1 / false-positive rate / recall /
  // Brier. A rejected challenger is retained for inspection, the champion
  // keeps serving, and the decision + numbers are audit-logged. An admin
  // may force promotion (force:true), which is also logged as forced.
  const champion = state.models[kind] as { card: ModelCard; model: MlpModel } | undefined;
  const judgedRows = realTestUsable ? realTest : test;
  const criteria = {
    maxF1Regression: Number(process.env.NEURAL_GATE_MAX_F1_REGRESSION) || 0.02,
    maxFprRegression: Number(process.env.NEURAL_GATE_MAX_FPR_REGRESSION) || 0.02,
    maxRecallRegression: Number(process.env.NEURAL_GATE_MAX_RECALL_REGRESSION) || 0.05,
    maxBrierRegression: Number(process.env.NEURAL_GATE_MAX_BRIER_REGRESSION) || 0.05,
  };
  let gate: GateDecision;
  if (!champion) {
    gate = { decision: 'promoted-no-champion', championVersion: null, challengerVersion: version,
      judgedOn: 'none', judgedSamples: 0, criteria, champion: null,
      challenger: holdoutMetrics, reasons: ['No serving champion existed; first model promoted.'] };
  } else if (!judgedRows.length || !judgedRows.some((r) => r.y === 1) || !judgedRows.some((r) => r.y === 0)) {
    gate = { decision: opts.force ? 'promoted-forced' : 'rejected',
      championVersion: champion.card.version, challengerVersion: version,
      judgedOn: 'none', judgedSamples: judgedRows.length, criteria,
      champion: null, challenger: null,
      reasons: ['Held-out rows lack both classes, so no honest contest is possible; ' +
        (opts.force ? 'admin forced promotion anyway.' : 'champion kept.')] };
  } else {
    const champMetrics = computeMetrics(judgedRows.map((r) => r.y),
      calibrated(champion.model, champion.card.calibration?.calibrator, judgedRows),
      champion.card.threshold ?? 0.5);
    const chalMetrics = computeMetrics(judgedRows.map((r) => r.y),
      calibrated(model, calibrator, judgedRows), threshold);
    const reasons: string[] = [];
    if (chalMetrics.f1 < champMetrics.f1 - criteria.maxF1Regression)
      reasons.push(`F1 ${chalMetrics.f1} regresses vs champion ${champMetrics.f1} (allowed -${criteria.maxF1Regression})`);
    if (chalMetrics.falsePositiveRate > champMetrics.falsePositiveRate + criteria.maxFprRegression)
      reasons.push(`FPR ${chalMetrics.falsePositiveRate} regresses vs champion ${champMetrics.falsePositiveRate} (allowed +${criteria.maxFprRegression})`);
    if (chalMetrics.recall < champMetrics.recall - criteria.maxRecallRegression)
      reasons.push(`recall ${chalMetrics.recall} regresses vs champion ${champMetrics.recall} (allowed -${criteria.maxRecallRegression})`);
    if (chalMetrics.brier > champMetrics.brier + criteria.maxBrierRegression)
      reasons.push(`Brier ${chalMetrics.brier} regresses vs champion ${champMetrics.brier} (allowed +${criteria.maxBrierRegression})`);
    gate = { decision: reasons.length ? (opts.force ? 'promoted-forced' : 'rejected') : 'promoted',
      championVersion: champion.card.version, challengerVersion: version,
      judgedOn: realTestUsable ? 'real-test' : 'mixed-test',
      judgedSamples: judgedRows.length, criteria,
      champion: champMetrics, challenger: chalMetrics,
      reasons: reasons.length
        ? (opts.force ? [...reasons, 'Admin forced promotion despite gate regression.'] : reasons)
        : [`Challenger within gate tolerances on ${judgedRows.length} held-out ` +
           `${realTestUsable ? 'real' : 'mixed seed+real'} rows (F1 ${chalMetrics.f1} vs ${champMetrics.f1}, ` +
           `FPR ${chalMetrics.falsePositiveRate} vs ${champMetrics.falsePositiveRate}).`] };
  }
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
    holdoutMetrics, validationMetrics, realHoldoutMetrics, threshold, calibration, gate,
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
  if (gate.decision === 'rejected') {
    state.challengers[kind].unshift({ card, model } as any);
    if (state.challengers[kind].length > 3) state.challengers[kind].length = 3;
    card.notes += ` GATE REJECTED: champion ${gate.championVersion} kept serving; ` +
      `challenger retained for inspection. ${gate.reasons.join(' ')}`;
  } else {
    const prev = state.models[kind];
    if (prev) {
      state.snapshots[kind].unshift(prev as any);
      if (state.snapshots[kind].length > 5) state.snapshots[kind].length = 5;
    }
    state.models[kind] = { card, model } as any;
  }
  state.history.unshift(card);
  if (state.history.length > 50) state.history.length = 50;
  logAction(gate.decision === 'rejected' ? 'model.gate.rejected' : 'model.train',
    { kind, version, training: card.training, threshold,
      holdoutMetrics, realHoldoutMetrics, gate });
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
  w.push({ id: uid('driftobs'), x, p, at: nowIso() });
  if (w.length > 1000) w.splice(0, w.length - 1000);
}

/** Feature/prediction/concept drift of recently scored inputs vs the
 *  training baseline on the model card. Three independent signals:
 *  (1) feature mean shift in training-std units, (2) per-feature PSI vs the
 *  training Normal baseline, (3) concept drift: performance on labels that
 *  arrived AFTER the champion trained (post-training ground truth only, so
 *  it is not in-sample). Honest 'insufficient-data' until 30 scored inputs. */
export function driftReport() {
  const report: any = {};
  for (const kind of ['malware', 'triage'] as const) {
    const card = state.models[kind]?.card;
    const model = (state.models[kind] as any)?.model as MlpModel | undefined;
    const w = state.driftWindow[kind];
    // Concept drift is computable even before the feature window fills.
    let concept: any = { status: 'insufficient-data', postTrainingLabels: 0,
      note: 'Needs >=20 labels (both classes) recorded after the champion trained.' };
    if (card && model) {
      const post = state.samples.filter((x) => x.kind === kind && !x.quarantined && x.at > card.trainedAt);
      if (post.length >= 20 && post.some((x) => x.y === 1) && post.some((x) => x.y === 0)) {
        const m = computeMetrics(post.map((x) => x.y),
          post.map((x) => applyPlatt(card.calibration?.calibrator, predictMlp(model, x.x))),
          card.threshold ?? 0.5);
        const baselineF1 = card.realHoldoutMetrics?.f1 ?? card.holdoutMetrics?.f1 ?? null;
        const f1Drop = baselineF1 === null ? null : Math.round((baselineF1 - m.f1) * 10000) / 10000;
        concept = { status: f1Drop !== null && f1Drop >= 0.15 ? 'drift'
            : f1Drop !== null && f1Drop >= 0.07 ? 'watch' : 'stable',
          postTrainingLabels: post.length, metrics: m, baselineF1, f1Drop,
          note: 'Labels recorded after training only (not in-sample). F1 drop >=0.15 vs card baseline = concept drift.' };
      } else concept.postTrainingLabels = post.length;
    }
    if (!card?.featureBaseline || w.length < 30) {
      report[kind] = { status: concept.status === 'drift' ? 'drift' : 'insufficient-data',
        observations: w.length, needed: 30, modelVersion: card?.version || null,
        conceptDrift: concept,
        note: 'Feature drift needs >=30 scored inputs against a model with a training baseline.' };
      continue;
    }
    const { mean, std } = card.featureBaseline;
    const shifts = card.featureNames.map((feature, i) => {
      const vals = w.map((o) => o.x[i]);
      const m = vals.reduce((a, v) => a + v, 0) / vals.length;
      return { feature,
        shiftStd: Math.round(Math.abs(m - mean[i]) / (std[i] || 1) * 1000) / 1000,
        psi: psiVsNormalBaseline(vals, mean[i], std[i] || 1),
        recentMean: Math.round(m * 10000) / 10000,
        trainingMean: Math.round(mean[i] * 10000) / 10000 };
    }).sort((a, b) => Math.max(b.shiftStd, b.psi * 4) - Math.max(a.shiftStd, a.psi * 4));
    const maxShift = Math.max(...shifts.map((x) => x.shiftStd));
    const maxPsi = Math.max(...shifts.map((x) => x.psi));
    const meanP = w.reduce((a, o) => a + o.p, 0) / w.length;
    const aboveThreshold = w.filter((o) => o.p >= (card.threshold ?? 0.5)).length / w.length;
    const featureStatus = (maxShift >= 1 || maxPsi >= 0.25) ? 'drift'
      : (maxShift >= 0.5 || maxPsi >= 0.1) ? 'watch' : 'stable';
    const status = featureStatus === 'drift' || concept.status === 'drift' ? 'drift'
      : featureStatus === 'watch' || concept.status === 'watch' ? 'watch' : 'stable';
    report[kind] = { status, featureStatus, observations: w.length,
      windowFrom: w[0]?.at || null, windowTo: w[w.length - 1]?.at || null,
      modelVersion: card.version,
      maxFeatureShiftStd: maxShift, maxPsi,
      topShiftedFeatures: shifts.slice(0, 5),
      meanPrediction: Math.round(meanP * 10000) / 10000,
      predictionAboveThresholdRate: Math.round(aboveThreshold * 10000) / 10000,
      trainingPositiveRate: card.positiveRate ?? null,
      conceptDrift: concept,
      recommendation: status === 'drift'
        ? 'Collect fresh analyst labels and retrain; the champion/challenger gate will judge the challenger on held-out data before anything is promoted.'
        : status === 'watch' ? 'Keep labelling; re-check drift after more scored inputs.'
        : 'No action; distributions match the training baseline within tolerances.',
      note: 'Shift = |recent mean - training mean| / training std (>=1 drift, >=0.5 watch). ' +
        'PSI vs training Normal baseline (>=0.25 drift, >=0.1 watch; conventional bands). ' +
        'Drift is a distribution signal, not proof of accuracy loss; conceptDrift measures that directly.' };
    const last = Date.parse(state.lastDriftLogAt[kind] || '') || 0;
    if (status === 'drift' && Date.now() - last > 3600_000) {
      state.lastDriftLogAt[kind] = nowIso();
      logAction('model.drift', { kind, maxShift, maxPsi, top: shifts.slice(0, 3),
        conceptStatus: concept.status });
    }
  }
  return report;
}

/** Explicit drift check: snapshot the report into history and, on drift,
 *  raise one deduped (24h/kind) in-console alert + escalation so drift is
 *  acted on, not just displayed. Returns report + what was raised. */
export async function driftCheck(actor = 'operator') {
  const report = driftReport();
  const raised: any[] = [];
  for (const kind of ['malware', 'triage'] as const) {
    const r = report[kind];
    state.driftHistory.unshift({ id: uid('drift'), at: nowIso(), kind,
      status: r.status, observations: r.observations,
      maxFeatureShiftStd: r.maxFeatureShiftStd ?? null, maxPsi: r.maxPsi ?? null,
      conceptStatus: r.conceptDrift?.status || null, modelVersion: r.modelVersion });
    if (r.status !== 'drift') continue;
    const alerts = ctx?.getAlerts() || [];
    const recent = alerts.some((a) => a.rule === `Neural model drift (${kind})` &&
      Date.now() - Date.parse(a.createdAt || a.timestamp || '') < 86400000 &&
      !/closed|resolved/i.test(a.status || ''));
    if (recent) { raised.push({ kind, alertCreated: false, reason: 'drift alert already open within 24h (deduped)' }); continue; }
    const alert: any = {
      id: `alert-${crypto.randomUUID()}`, createdAt: nowIso(), timestamp: nowIso(),
      instanceId: 'default', agentName: '', user: '', srcip: '',
      rule: `Neural model drift (${kind})`, ruleId: 'neural-drift',
      description: `Distribution drift detected for the ${kind} model ${r.modelVersion}: ` +
        `max feature shift ${r.maxFeatureShiftStd ?? 'n/a'} std, max PSI ${r.maxPsi ?? 'n/a'}, ` +
        `concept drift ${r.conceptDrift?.status}. ${r.recommendation || ''}`,
      level: 12, severity: 'high', status: 'New', count: 1,
      // Governance/system notice (Phase 9B): never suppressible by a
      // security exception -- drift of the triage model must not be
      // silenced by the risk-acceptance system it reports into.
      systemNotice: true,
      notes: [], auditTrail: [{ timestamp: nowIso(), actor, action: 'created', detail: 'drift check' }],
      deliveries: [],
    };
    alerts.unshift(alert);
    const decision = scoreEvent({ ...alert, description: alert.description });
    // Drift of the triage model itself must not suppress its own alert.
    alert.neural = { severity: Math.max(7, decision.severity), action: 'escalate',
      pEscalate: decision.pEscalate, modelVersion: decision.modelVersion,
      reasons: ['model drift requires human review (severity floor 7 by policy)'],
      guardrails: decision.guardrails, scoredAt: nowIso() };
    const rec = await escalate(alert,
      { ...decision, severity: alert.neural.severity, action: 'escalate' },
      { drift: r }).catch((e: any) => ({ delivered: false, error: String(e?.message || e) }));
    raised.push({ kind, alertCreated: true, alertId: alert.id, delivered: (rec as any).delivered ?? false });
    logAction('model.drift.alert', { kind, alertId: alert.id });
  }
  if (state.driftHistory.length > 200) state.driftHistory.length = 200;
  return { report, raised, history: state.driftHistory.slice(0, 20) };
}

/** Severity calibration from real analyst outcomes: for each severity the
 *  engine assigned, how often did an analyst later confirm it was
 *  escalation-worthy? Empty buckets are reported empty. This is the loop
 *  that proves (or refutes) that severity 7+ means what it claims. */
export function severityCalibration() {
  const buckets = Array.from({ length: 10 }, (_, i) => ({
    severity: i + 1, n: 0, confirmedEscalationWorthy: 0, observedRate: null as number | null,
    handledByPolicy: i + 1 >= 7 ? 'gustavo-escalation' : 'ai',
  }));
  let labeled = 0;
  for (const a of ctx?.getAlerts() || []) {
    const sev = Number(a.neural?.severity);
    const disp = String(a.neuralFeedback?.disposition ?? a.disposition ?? '').toLowerCase();
    if (!sev || sev < 1 || sev > 10 || !disp) continue;
    const y = /true.?positive|confirmed|malicious|escalat/.test(disp) ? 1
      : /false.?positive|benign|noise|not.?malicious/.test(disp) ? 0 : null;
    if (y === null) continue;
    buckets[sev - 1].n++; buckets[sev - 1].confirmedEscalationWorthy += y; labeled++;
  }
  for (const b of buckets) if (b.n) b.observedRate = Math.round((b.confirmedEscalationWorthy / b.n) * 10000) / 10000;
  const aiSide = buckets.slice(0, 6), escSide = buckets.slice(6);
  const rate = (bs: typeof buckets) => {
    const n = bs.reduce((a, b) => a + b.n, 0);
    return n ? { n, observedRate: Math.round((bs.reduce((a, b) => a + b.confirmedEscalationWorthy, 0) / n) * 10000) / 10000 }
      : { n: 0, observedRate: null };
  };
  return {
    labeledAlerts: labeled, buckets,
    policyCheck: { severity1to6: rate(aiSide), severity7plus: rate(escSide) },
    models: {
      malware: state.models.malware?.card.calibration || null,
      triage: state.models.triage?.card.calibration || null,
    },
    note: labeled
      ? 'Observed rates are analyst-confirmed escalation-worthiness per assigned severity. ' +
        'A calibrated policy shows low rates at 1-6 and high rates at 7+; small buckets are noisy and shown with their n.'
      : 'No analyst-labeled alerts with an assigned severity yet; severity calibration cannot be measured until dispositions accumulate. Model probability calibration (Platt, validation-fitted) is in models.*.calibration.',
  };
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
  const quarantined = state.samples.filter((s) => s.quarantined);
  return {
    realSamples: state.samples.length, byKindSource,
    quarantinedSamples: quarantined.length,
    quarantinedNote: quarantined.length
      ? 'Samples with conflicting analyst labels are quarantined: excluded from training until an admin resolves them (POST /api/neural/feedback/:id/resolve).'
      : 'No conflicting-label samples are quarantined.',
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
      const buf = readFileCappedSync(path.join(process.cwd(), name), 4 * 1024 * 1024);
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

export function trainAll(opts: { bootstrap?: BootstrapMode; force?: boolean } = {}): ModelCard[] {
  const cards = [trainClassifier('malware', opts), trainClassifier('triage', opts), trainAnomaly()];
  state.feedbackSinceTrain = 0;
  return cards;
}

export function ensureModels() {
  if (!state.models.malware) trainClassifier('malware');
  if (!state.models.triage) trainClassifier('triage');
}

// --- Scoring ----------------------------------------------------------------
// Host/user frequency context over the stored event corpus. Rebuilding
// these maps scanned every stored event (up to the 50k cap) on EVERY
// score, making burst ingest quadratic. The corpus only ever prepends
// (ingest unshifts, truncating the tail at the cap) or is wholesale
// replaced (retention prune / reset / reload), so counts are maintained
// incrementally: prepended events are added, tail-truncated events are
// subtracted via the counted queue, and any shape that does not match
// that pattern (head/tail identity checks) falls back to a full rebuild.
// Counts are exact for the corpus as it stands at call time.
interface CorpusCache {
  eventsRef: any[]; head: any;
  hostCounts: Map<string, number>; userCounts: Map<string, number>;
  queue: any[]; qHead: number; // counted events, oldest first
}
let corpusCache: CorpusCache | null = null;
function corpusAdd(c: CorpusCache, e: any, delta: 1 | -1) {
  const h = e.host?.name || e.agentName;
  if (h) c.hostCounts.set(h, Math.max(0, (c.hostCounts.get(h) || 0) + delta));
  const u = e.user?.name;
  if (u) c.userCounts.set(u, Math.max(0, (c.userCounts.get(u) || 0) + delta));
}
function corpusContext() {
  const events = ctx?.getEvents() || [];
  let c = corpusCache;
  let rebuilt = false;
  if (!c || c.eventsRef !== events) {
    c = { eventsRef: events, head: null, hostCounts: new Map(),
      userCounts: new Map(), queue: [], qHead: 0 };
    rebuilt = true;
  } else if (events.length === 0) {
    if (c.queue.length - c.qHead !== 0) rebuilt = true;
  } else if (c.head === null) {
    // Was empty; everything present is new (handled by the delta path).
  } else {
    // Locate the previous head: everything before it was prepended.
    let at = -1;
    for (let i = 0; i < events.length; i++) {
      if (events[i] === c.head) { at = i; break; }
    }
    if (at < 0) rebuilt = true;
    else {
      const counted = c.queue.length - c.qHead;
      const dropped = counted + at - events.length;
      // Tail truncation drops the oldest counted events; the surviving
      // tail must be exactly the oldest remaining counted event, or the
      // corpus changed shape some other way (prune/reset) -> rebuild.
      if (dropped < 0 || (dropped > 0 &&
          events[events.length - 1] !== c.queue[c.qHead + dropped])) {
        rebuilt = true;
      } else {
        for (let d = 0; d < dropped; d++) corpusAdd(c, c.queue[c.qHead + d], -1);
        c.qHead += dropped;
        for (let i = at - 1; i >= 0; i--) {
          corpusAdd(c, events[i], 1);
          c.queue.push(events[i]);
        }
        if (c.qHead > 4096 && c.qHead * 2 > c.queue.length) {
          c.queue = c.queue.slice(c.qHead);
          c.qHead = 0;
        }
      }
    }
  }
  if (rebuilt) {
    c.hostCounts.clear(); c.userCounts.clear();
    c.queue = [...events].reverse(); c.qHead = 0;
    for (const e of events) corpusAdd(c, e, 1);
  } else if (c.head === null && events.length > 0) {
    c.hostCounts.clear(); c.userCounts.clear();
    c.queue = [...events].reverse(); c.qHead = 0;
    for (const e of events) corpusAdd(c, e, 1);
  }
  c.head = events[0] ?? null;
  corpusCache = c;
  return {
    hostCounts: c.hostCounts, userCounts: c.userCounts,
    corpusSize: events.length,
    blacklistIps: new Set(ctx?.getIpLists()?.blacklist || []),
  };
}

export interface Explanation {
  summary: string;
  factors: Array<{ feature: string; contribution: number; value: number;
    direction: 'increases-risk' | 'decreases-risk';
    vsTrainingMean: string }>;
  counterfactual: string | null;
  method: string;
}
/** Plain-language explanation: gradient x input factors with direction and
 *  distance from the training mean, plus a model-level counterfactual --
 *  the smallest single-feature change (to 0, the training mean, or 1) that
 *  would move the calibrated probability across the decision threshold.
 *  Guardrails are applied outside the model and may still floor severity;
 *  that is stated, not hidden. */
export function explainScore(kind: 'malware' | 'triage', vector: number[],
  featureNames: string[], threshold: number): Explanation {
  const entry = state.models[kind] as { card: ModelCard; model: MlpModel };
  const { model, card } = entry;
  const cal = card.calibration?.calibrator;
  const pNow = applyPlatt(cal, predictMlp(model, vector));
  const baseline = card.featureBaseline;
  const factors = explainMlp(model, vector, featureNames, 5).map((f) => {
    const i = featureNames.indexOf(f.feature);
    const z = baseline ? (f.value - baseline.mean[i]) / (baseline.std[i] || 1) : 0;
    return { ...f,
      direction: (f.contribution >= 0 ? 'increases-risk' : 'decreases-risk') as
        'increases-risk' | 'decreases-risk',
      vsTrainingMean: baseline
        ? `${z >= 0 ? '+' : ''}${z.toFixed(2)} std vs training mean ${baseline.mean[i].toFixed(3)}`
        : 'no training baseline on card' };
  });
  let counterfactual: string | null = null;
  let bestDelta = Infinity;
  for (let i = 0; i < vector.length; i++) {
    const candidates = [0, 1, baseline?.mean[i] ?? 0];
    for (const cand of candidates) {
      if (Math.abs(cand - vector[i]) < 1e-9) continue;
      const trial = [...vector]; trial[i] = cand;
      const pTrial = applyPlatt(cal, predictMlp(model, trial));
      const crosses = (pNow >= threshold) !== (pTrial >= threshold);
      const delta = Math.abs(cand - vector[i]) / (baseline?.std[i] || 1);
      if (crosses && delta < bestDelta) {
        bestDelta = delta;
        counterfactual = `If ${featureNames[i]} were ${Number(cand.toFixed(3))} instead of ` +
          `${Number(vector[i].toFixed(3))}, the calibrated model probability would move ` +
          `${pNow.toFixed(3)} -> ${pTrial.toFixed(3)}, crossing the ${threshold} decision threshold ` +
          '(model-level only; severity guardrails may still apply).';
      }
    }
  }
  const top = factors.filter((f) => Math.abs(f.contribution) > 0.001).slice(0, 3);
  return {
    summary: top.length
      ? `Calibrated P=${pNow.toFixed(3)} (threshold ${threshold}, model ${card.version}). ` +
        'Main drivers: ' + top.map((f) =>
          `${f.feature}=${Number(f.value.toFixed(3))} (${f.direction}, ${f.vsTrainingMean})`).join('; ') + '.'
      : `Calibrated P=${pNow.toFixed(3)} (threshold ${threshold}, model ${card.version}); no single feature dominates.`,
    factors, counterfactual,
    method: 'gradient x input attribution on standardized features; Platt-calibrated probability; ' +
      'counterfactual = smallest single-feature change crossing threshold',
  };
}

export interface TriageDecision {
  severity: number; // 1-10
  action: 'escalate' | 'auto-handle' | 'suppress';
  handledBy: 'ai' | 'gustavo-escalation';
  pEscalate: number;
  /** Uncalibrated model score, kept for transparency. */
  pEscalateRaw: number;
  calibration: { method: string; testEce: number | null } | null;
  explanation: Explanation;
  reasons: string[];
  topFeatures: Array<{ feature: string; contribution: number; value: number }>;
  modelVersion: string;
  guardrails: string[];
  threshold?: number;
}

/** Severity 1-10 + triage action for any alert/event/ticket record. */
export function scoreEvent(input: any, opts: { dryRun?: boolean } = {}): TriageDecision {
  ensureModels();
  const { model, card } = state.models.triage!;
  const { vector, named, signals } = extractEventFeatures(input, corpusContext());
  const pRaw = predictMlp(model, vector);
  const p = applyPlatt(card.calibration?.calibrator, pRaw);
  if (!opts.dryRun) recordDrift('triage', vector, p);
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
  // Shared Nova Engine SeverityRouter (vendor-pinned): AI 1-6, human 7+.
  // Confidence 1 preserves the exact pre-pin threshold behavior here;
  // low-confidence escalation stays with the white-noise policy.
  const action = sharedSeverityRouter.route(severity, 1).route === 'human' ? 'escalate'
    : severity <= 2 && (named.knownNoiseKeyword || p < 0.2) ? 'suppress' : 'auto-handle';
  if (!opts.dryRun) state.counters.scored++;
  return {
    severity, action,
    handledBy: action === 'escalate' ? 'gustavo-escalation' : 'ai',
    pEscalate: Math.round(p * 10000) / 10000,
    pEscalateRaw: Math.round(pRaw * 10000) / 10000,
    calibration: card.calibration ? { method: card.calibration.calibrator
        ? 'platt (validation-fitted)' : 'none (insufficient validation data)',
      testEce: card.calibration.test?.ece ?? null } : null,
    explanation: explainScore('triage', vector, [...EVENT_FEATURES], card.threshold ?? 0.5),
    reasons: [
      `triage model ${card.version} calibrated P(escalation-worthy)=${p.toFixed(3)} (raw ${pRaw.toFixed(3)})`,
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
  pMaliciousRaw: number; explanation: Explanation;
}

export function knownBadHashSet(): Set<string> {
  const set = new Set<string>();
  for (const h of ctx?.getThreatHashes() || []) {
    if (h.sha256) set.add(String(h.sha256).toLowerCase());
    if (h.md5) set.add(String(h.md5).toLowerCase());
    // IOC-store shape ({type:'sha256'|'md5', value}) -- hash IOCs from
    // feeds/imports count as known-bad reputation, same as legacy rows.
    if ((h.type === 'sha256' || h.type === 'md5') && h.value)
      set.add(String(h.value).toLowerCase());
  }
  return set;
}

export function scoreFile(buf: Buffer, filename = ''): FileVerdict {
  ensureModels();
  const { model, card } = state.models.malware!;
  const feats: FileFeatures = extractFileFeatures(buf, filename, knownBadHashSet());
  const pRaw = predictMlp(model, feats.vector);
  let p = applyPlatt(card.calibration?.calibrator, pRaw);
  recordDrift('malware', feats.vector, p);
  const reasons = [`malware model ${card.version} calibrated P(malicious)=${p.toFixed(3)} (raw ${pRaw.toFixed(3)}) from static features`];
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
    pMaliciousRaw: Math.round(pRaw * 10000) / 10000,
    explanation: explainScore('malware', feats.vector, [...FILE_FEATURES], card.threshold ?? 0.5),
  };
}

// --- Alert pipeline hook ------------------------------------------------------
/** Called by server.ts for every newly created alert. Applies the severity
 *  model: 1-6 auto-handled with audit, 7+ escalated with full context.
 *  Returns the decision so the caller can gate outbound dispatch/cases. */
// --- Learned white-noise suppression (Nova core, phase 26) ------------------
// Profiles learned only from real analyst dispositions on stored
// alerts; cached in Nova TTL/LRU (30 s) and invalidated immediately
// when analyst feedback lands. Policy + guardrails live in
// server/nova/engine.ts; severity 7+ is never suppressed.
const whiteNoiseCache = novaCache<WhiteNoiseProfile[]>({
  name: 'white-noise-profiles', maxEntries: 4, defaultTtlMs: 30000,
});
export function whiteNoiseProfiles(): WhiteNoiseProfile[] {
  return whiteNoiseCache.getOrCompute('profiles',
    () => buildWhiteNoiseProfiles(ctx?.getAlerts() || [], parseDispositionLabel),
    { tags: ['white-noise'] });
}
export function invalidateWhiteNoiseProfiles(): void {
  whiteNoiseCache.invalidateTag('white-noise');
}
export function whiteNoiseStatus() {
  const profiles = whiteNoiseProfiles();
  const eligible = profiles.filter((p) => p.eligible);
  return {
    enabled: whiteNoiseEnabled(),
    thresholds: whiteNoiseThresholds(),
    policy: 'Downgrades auto-handle to suppress (auditable, alert retained) only at neural severity 1-6, ' +
      'with enough real analyst dispositions, FP rate + Wilson lower bound above threshold, and zero true positives. ' +
      'Severity 7+ always escalates to Gustavo. Synthetic seed data never feeds profiles; AI-suppressed alerts never teach the policy.',
    learnedFrom: 'real analyst dispositions on stored alerts only (neuralFeedback.disposition / disposition)',
    profilesTotal: profiles.length,
    profilesEligible: eligible.length,
    suppressedByPolicy: state.counters.whiteNoiseSuppressed || 0,
    profiles: profiles.slice(0, 100),
  };
}

export function triageAlert(alert: any, event?: any): TriageDecision & { autoRemediated?: string } {
  const decision = scoreEvent({ ...alert, count: alert.count || 1 });
  const at = nowIso();
  // Learned white-noise policy: may only downgrade auto-handle ->
  // suppress at severity 1-6 (see nova/engine.ts guardrails).
  let whiteNoise: ReturnType<typeof whiteNoiseDecision> | null = null;
  if (decision.action === 'auto-handle' || decision.action === 'suppress') {
    whiteNoise = whiteNoiseDecision(alert, whiteNoiseProfiles(), decision.severity);
    if (whiteNoise.suppress && whiteNoise.profile) {
      if (decision.action === 'auto-handle') {
        decision.action = 'suppress';
        state.counters.whiteNoiseSuppressed = (state.counters.whiteNoiseSuppressed || 0) + 1;
      }
      // When the model already suppressed, the profile is recorded
      // as corroborating evidence (counter above only counts
      // policy-caused downgrades, honestly).
      decision.reasons = [...decision.reasons, whiteNoise.reason];
      decision.guardrails = [...decision.guardrails,
        'learned white-noise suppression (analyst-disposition profile; auditable; alert retained)'];
    }
  }
  alert.neural = {
    severity: decision.severity, action: decision.action,
    pEscalate: decision.pEscalate, modelVersion: decision.modelVersion,
    reasons: decision.reasons, guardrails: decision.guardrails,
    topFeatures: decision.topFeatures, scoredAt: at,
    ...(whiteNoise?.suppress && whiteNoise.profile ? {
      whiteNoise: {
        scope: whiteNoise.profile.scope, ruleId: whiteNoise.profile.ruleId,
        rule: whiteNoise.profile.rule, host: whiteNoise.profile.host,
        falsePositives: whiteNoise.profile.falsePositives,
        truePositives: whiteNoise.profile.truePositives,
        total: whiteNoise.profile.total, fpRate: whiteNoise.profile.fpRate,
        wilsonLower: whiteNoise.profile.wilsonLower, reason: whiteNoise.reason,
      },
    } : {}),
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

/** Phase 28: dry-run triage preview for DevTools threat simulation.
 *  Same scoring + learned white-noise decision as triageAlert, but
 *  mutates nothing: no alert annotation, no counters, no drift
 *  observation, no action log, no auto-remediation. The caller gets
 *  exactly what a real alert would be routed as (AI 1-6, Gustavo 7+)
 *  without a simulated alert entering the real queue. */
export function previewTriage(alertLike: any): TriageDecision & {
  whiteNoise: { suppress: boolean; reason: string } | null;
} {
  const decision = scoreEvent({ ...alertLike, count: alertLike.count || 1 }, { dryRun: true });
  let whiteNoise: { suppress: boolean; reason: string } | null = null;
  if (decision.action === 'auto-handle' || decision.action === 'suppress') {
    const wn = whiteNoiseDecision(alertLike, whiteNoiseProfiles(), decision.severity);
    whiteNoise = { suppress: wn.suppress, reason: wn.reason };
    if (wn.suppress && wn.profile) {
      if (decision.action === 'auto-handle') decision.action = 'suppress';
      decision.reasons = [...decision.reasons, wn.reason];
      decision.guardrails = [...decision.guardrails,
        'learned white-noise suppression (analyst-disposition profile; auditable; alert retained)'];
    }
  }
  return { ...decision, whiteNoise };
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
    const url = escalationWebhookUrl(alert.instanceId);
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
const ANALYST_SOURCES = ['analyst-feedback', 'analyst-disposition', 'case-disposition'];

export function addFeedback(kind: 'malware' | 'triage', x: number[], y: 0 | 1,
  source: string, ref = '', note = '',
  opts: { deferRetrain?: boolean; silent?: boolean; by?: string } = {}) {
  // New analyst ground truth: learned white-noise profiles rebuild
  // on next triage instead of waiting out the cache TTL.
  invalidateWhiteNoiseProfiles();
  const expected = kind === 'malware' ? FILE_FEATURES.length : EVENT_FEATURES.length;
  if (!Array.isArray(x) || x.length !== expected || x.some((v) => !Number.isFinite(v)))
    throw new Error(`feature vector for ${kind} must be ${expected} finite numbers`);
  const by = String(opts.by || '').slice(0, 200);
  const maybeRetrain = () => {
    if (opts.deferRetrain || state.feedbackSinceTrain < retrainAfter()) return null;
    const cards = [trainClassifier(kind)];
    state.feedbackSinceTrain = 0;
    logAction('model.auto-retrain', { kind, afterFeedback: retrainAfter() });
    return cards;
  };
  // Same ground truth re-submitted: update in place instead of
  // double-counting. Analyst feedback and the harvester's disposition
  // copy of the SAME alert/case are one ground truth, not two samples.
  if (ref) {
    const existing = state.samples.find((s) => s.kind === kind && s.ref === ref &&
      (s.source === source ||
        (ANALYST_SOURCES.includes(s.source) && ANALYST_SOURCES.includes(source))));
    if (existing) {
      const contributors = existing.contributors?.length
        ? existing.contributors
        : [{ by: existing.by || existing.source, label: existing.y, at: existing.at }];
      const mine = by ? contributors.find((c) => c.by === by) : undefined;
      const othersDisagree = contributors.some((c) => c.by !== by && c.label !== y);
      if (by) {
        if (mine) { mine.label = y; mine.at = nowIso(); }
        else contributors.push({ by, label: y, at: nowIso() });
        existing.contributors = contributors.slice(-20);
      }
      const changed = existing.y !== y;
      existing.x = x; existing.note = note || existing.note; existing.at = nowIso();
      if (by) existing.by = by;
      // A second analyst disagreeing does not silently flip the label:
      // the sample is quarantined (excluded from training) until an
      // admin resolves it. The original label is kept meanwhile.
      if (by && othersDisagree && !existing.quarantined) {
        existing.quarantined = true;
        existing.conflict = { at: nowIso(),
          labels: contributors.map((c) => ({ by: c.by, label: c.label })) };
        state.feedbackSinceTrain++;
        if (!opts.silent) logAction('feedback.conflict-quarantined',
          { kind, source, ref, by, sampleId: existing.id });
        return { sample: existing, retrained: maybeRetrain(), updated: true, quarantined: true };
      }
      if (!existing.quarantined) existing.y = y;
      if (changed && !existing.quarantined) state.feedbackSinceTrain++;
      if (changed && !opts.silent) logAction('feedback.updated', { kind, label: y, source, ref, by });
      return { sample: existing, retrained: changed ? maybeRetrain() : null,
        updated: changed, quarantined: !!existing.quarantined };
    }
  }
  const sample = { id: uid('sample'), kind, x, y, source, at: nowIso(), ref, note,
    by: by || undefined,
    contributors: by ? [{ by, label: y, at: nowIso() }] : undefined };
  state.samples.push(sample);
  if (state.samples.length > 20000) {
    // Evict quarantined/harvested samples before analyst ground truth.
    const rank = (s: any) => s.quarantined ? 0
      : ANALYST_SOURCES.includes(s.source) ? 2 : 1;
    const excess = state.samples.length - 20000;
    const evict = new Set([...state.samples]
      .sort((a, b) => rank(a) - rank(b) || a.at.localeCompare(b.at))
      .slice(0, excess).map((s) => s.id));
    state.samples = state.samples.filter((s) => !evict.has(s.id));
  }
  state.feedbackSinceTrain++;
  if (!opts.silent) logAction('feedback.recorded', { kind, label: y, source, ref, by });
  return { sample, retrained: maybeRetrain(), quarantined: false };
}

export function feedbackForAlert(alert: any, disposition: string, note = '', by = '') {
  const y = parseDispositionLabel(disposition);
  if (y === null) return null;
  const { vector } = extractEventFeatures(alert, corpusContext());
  return addFeedback('triage', vector, y, 'analyst-feedback', alert.id,
    note || disposition, { by });
}

/** Admin resolution of a quarantined conflicting-label sample. */
export function resolveFeedbackConflict(sampleId: string, label: 0 | 1, by: string) {
  const s = state.samples.find((x) => x.id === sampleId);
  if (!s) return null;
  s.y = label; s.quarantined = false; s.conflict = null; s.at = nowIso(); s.by = by;
  s.contributors = [{ by, label, at: nowIso() }];
  state.feedbackSinceTrain++;
  logAction('feedback.conflict-resolved', { sampleId, kind: s.kind, label, by });
  return s;
}

export function retractFeedback(sampleId: string, by: string) {
  const i = state.samples.findIndex((x) => x.id === sampleId);
  if (i < 0) return null;
  const [removed] = state.samples.splice(i, 1);
  state.feedbackSinceTrain++;
  logAction('feedback.retracted', { sampleId, kind: removed.kind, source: removed.source, by });
  return removed;
}

export function listFeedback(filter: { kind?: string; quarantined?: boolean; limit?: number } = {}) {
  let list = [...state.samples].reverse();
  if (filter.kind) list = list.filter((s) => s.kind === filter.kind);
  if (filter.quarantined !== undefined)
    list = list.filter((s) => !!s.quarantined === filter.quarantined);
  const limit = Math.min(500, Math.max(1, filter.limit || 100));
  return { total: list.length,
    samples: list.slice(0, limit).map(({ x: _x, ...rest }) => rest) };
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
    engine: 'Cyverax Horus Shield neural engine (self-hosted; MLP + isolation forest; no external ML service)',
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
    whiteNoise: (() => { const w = whiteNoiseStatus();
      return { enabled: w.enabled, thresholds: w.thresholds,
        profilesTotal: w.profilesTotal, profilesEligible: w.profilesEligible,
        suppressedByPolicy: w.suppressedByPolicy }; })(),
    versions: modelVersions(),
    gate: { criteria: 'challenger must not regress F1/FPR/recall/Brier beyond NEURAL_GATE_* tolerances vs champion on same held-out rows (real-only when >=20 both classes)',
      rejectedChallengers: { malware: state.challengers.malware.map((c) => c.card.version),
        triage: state.challengers.triage.map((c) => c.card.version) } },
    drift: driftReport(),
    driftHistory: state.driftHistory.slice(0, 20),
    dataset: datasetSummary(),
    actionsLogged: state.actions.length,
    escalations: state.escalations.length,
  };
}

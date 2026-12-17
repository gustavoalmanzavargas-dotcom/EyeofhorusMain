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
import {
  rng, gaussian, clamp, trainMlp, predictMlp, explainMlp, computeMetrics,
  splitHoldout, trainIsolationForest, anomalyScore,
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
export const escalationWebhookUrl = () =>
  process.env.NEURAL_ESCALATION_WEBHOOK_URL || ctx?.getSystemConfig()?.webhookUrl || '';

interface ModelCard {
  id: string; kind: 'malware' | 'triage' | 'anomaly';
  version: string; trainedAt: string; algorithm: string;
  featureNames: string[];
  training: { total: number; train: number; holdout: number; bySource: Record<string, number> };
  holdoutMetrics: Metrics | null;
  realHoldoutMetrics: Metrics | null;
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
  counters: { scored: number; suppressed: number; autoTriaged: number; escalated: number; autoRemediated: number };
}
const freshState = (): NeuralState => ({
  models: {}, history: [], samples: [], actions: [], escalations: [],
  feedbackSinceTrain: 0,
  counters: { scored: 0, suppressed: 0, autoTriaged: 0, escalated: 0, autoRemediated: 0 },
});
let state: NeuralState = freshState();
export const getNeuralState = () => state;
export function setNeuralState(v: any) {
  if (!v || typeof v !== 'object') return;
  state = { ...freshState(), ...v, counters: { ...freshState().counters, ...(v.counters || {}) } };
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

function trainClassifier(kind: 'malware' | 'triage'): ModelCard {
  const real: LabeledSample[] = state.samples
    .filter((s) => s.kind === kind)
    .map((s) => ({ x: s.x, y: s.y, source: s.source, weight: 5 }));
  const bootstrap = kind === 'malware' ? bootstrapMalware() : bootstrapTriage();
  const all = [...bootstrap, ...real];
  const { train, holdout } = splitHoldout(all, 0.25, kind === 'malware' ? 11 : 22);
  const model = trainMlp(train, { hiddenDim: 12, epochs: 70, seed: kind === 'malware' ? 31 : 47 });
  const holdoutMetrics = computeMetrics(holdout.map((s) => s.y),
    holdout.map((s) => predictMlp(model, s.x)));
  const realHoldout = holdout.filter((s) => s.source !== 'bootstrap-synthetic-seed');
  const realHoldoutMetrics = realHoldout.length >= 20 &&
    realHoldout.some((s) => s.y === 1) && realHoldout.some((s) => s.y === 0)
    ? computeMetrics(realHoldout.map((s) => s.y), realHoldout.map((s) => predictMlp(model, s.x)))
    : null;
  const prev = state.models[kind]?.card;
  const version = `v${(prev ? Number(prev.version.slice(1)) || 0 : 0) + 1}`;
  const card: ModelCard = {
    id: uid(`model-${kind}`), kind, version, trainedAt: nowIso(),
    algorithm: 'MLP (12 hidden tanh units, Adam, L2) — self-hosted, no external ML service',
    featureNames: [...(kind === 'malware' ? FILE_FEATURES : EVENT_FEATURES)],
    training: { total: all.length, train: train.length, holdout: holdout.length, bySource: bySource(all) },
    holdoutMetrics, realHoldoutMetrics,
    notes: real.length
      ? `Trained on bootstrap seed + ${real.length} real labeled sample(s) weighted 5x. ` +
        (realHoldoutMetrics ? 'Real-data holdout metrics reported separately.'
          : 'Not enough real labeled holdout data yet (<20 or single-class) for separate real-data metrics.')
      : 'Bootstrap model: trained only on the synthetic seed corpus (documented distributions). ' +
        'Holdout metrics describe seed-corpus performance, NOT field accuracy. ' +
        'Submit analyst feedback / import labeled datasets and retrain to ground it in real data.',
  };
  state.models[kind] = { card, model } as any;
  state.history.unshift(card);
  if (state.history.length > 50) state.history.length = 50;
  logAction('model.train', { kind, version, training: card.training, holdoutMetrics });
  return card;
}

export function trainAnomaly(): ModelCard {
  const events = ctx?.getEvents() || [];
  const alerts = ctx?.getAlerts() || [];
  const entities = entityVectors(events, alerts);
  const prev = state.models.anomaly?.card;
  const version = `v${(prev ? Number(prev.version.slice(1)) || 0 : 0) + 1}`;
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

export function trainAll(): ModelCard[] {
  const cards = [trainClassifier('malware'), trainClassifier('triage'), trainAnomaly()];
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
}

/** Severity 1-10 + triage action for any alert/event/ticket record. */
export function scoreEvent(input: any): TriageDecision {
  ensureModels();
  const { model, card } = state.models.triage!;
  const { vector, named, signals } = extractEventFeatures(input, corpusContext());
  const p = predictMlp(model, vector);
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
    verdict = p >= 0.8 ? 'malicious' : p >= 0.5 ? 'suspicious' : 'benign';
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
  source: string, ref = '', note = '', opts: { deferRetrain?: boolean } = {}) {
  const sample = { id: uid('sample'), kind, x, y, source, at: nowIso(), ref, note };
  state.samples.push(sample);
  if (state.samples.length > 20000) state.samples.splice(0, state.samples.length - 20000);
  state.feedbackSinceTrain++;
  logAction('feedback.recorded', { kind, label: y, source, ref });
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
    actionsLogged: state.actions.length,
    escalations: state.escalations.length,
  };
}

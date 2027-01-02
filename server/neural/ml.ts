// Self-hosted ML primitives for the Cyverax Horus Shield neural engine.
// No external ML dependency: a small multilayer perceptron (the "neural"
// model), an isolation forest for behavioral anomaly detection, and honest
// holdout metrics. Everything is deterministic for a given seed so a model
// card's numbers can be reproduced from its training set composition.

/** Deterministic PRNG (mulberry32). */
export function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Standard-normal sample via Box-Muller over the seeded PRNG. */
export function gaussian(rand: () => number, mean = 0, sd = 1): number {
  const u = Math.max(1e-12, rand());
  const v = rand();
  return mean + sd * Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v);
}

export const clamp = (x: number, lo = 0, hi = 1) => Math.min(hi, Math.max(lo, x));
const sigmoid = (x: number) => 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, x))));

export interface LabeledSample {
  x: number[];
  y: 0 | 1;
  /** Provenance: 'bootstrap-synthetic-seed' | 'analyst-feedback' | 'imported-dataset' | 'telemetry' */
  source: string;
  weight?: number;
}

export interface Metrics {
  n: number; positives: number; negatives: number;
  accuracy: number; precision: number; recall: number; f1: number;
  /** False-positive rate fp/(fp+tn): the alert-fatigue number. */
  falsePositiveRate: number; specificity: number;
  threshold: number;
  auc: number | null; brier: number;
  confusion: { tp: number; fp: number; tn: number; fn: number };
}

export function computeMetrics(yTrue: number[], p: number[], threshold = 0.5): Metrics {
  let tp = 0, fp = 0, tn = 0, fn = 0, brier = 0;
  for (let i = 0; i < yTrue.length; i++) {
    const pred = p[i] >= threshold ? 1 : 0;
    if (pred === 1 && yTrue[i] === 1) tp++;
    else if (pred === 1) fp++;
    else if (yTrue[i] === 1) fn++;
    else tn++;
    brier += (p[i] - yTrue[i]) ** 2;
  }
  const n = yTrue.length;
  const precision = tp + fp ? tp / (tp + fp) : 0;
  const recall = tp + fn ? tp / (tp + fn) : 0;
  // AUC by Mann-Whitney rank statistic (null when a class is absent).
  const pos = p.filter((_, i) => yTrue[i] === 1);
  const neg = p.filter((_, i) => yTrue[i] === 0);
  let auc: number | null = null;
  if (pos.length && neg.length) {
    let wins = 0;
    for (const a of pos) for (const b of neg) wins += a > b ? 1 : a === b ? 0.5 : 0;
    auc = wins / (pos.length * neg.length);
  }
  const r4 = (v: number) => Math.round(v * 10000) / 10000;
  return {
    n, positives: pos.length, negatives: neg.length,
    accuracy: r4(n ? (tp + tn) / n : 0), precision: r4(precision),
    recall: r4(recall), f1: r4(precision + recall ? (2 * precision * recall) / (precision + recall) : 0),
    falsePositiveRate: r4(fp + tn ? fp / (fp + tn) : 0),
    specificity: r4(fp + tn ? tn / (fp + tn) : 0),
    threshold,
    auc: auc === null ? null : r4(auc), brier: r4(n ? brier / n : 0),
    confusion: { tp, fp, tn, fn },
  };
}

/** Stratified train/holdout split. Holdout is never trained on. */
export function splitHoldout(samples: LabeledSample[], holdoutFrac: number, seed: number) {
  const rand = rng(seed);
  const byClass = [samples.filter((s) => s.y === 0), samples.filter((s) => s.y === 1)];
  const train: LabeledSample[] = []; const holdout: LabeledSample[] = [];
  for (const group of byClass) {
    const idx = group.map((_, i) => i);
    for (let i = idx.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]];
    }
    const cut = Math.max(1, Math.round(idx.length * holdoutFrac));
    idx.forEach((g, i) => (i < cut ? holdout : train).push(group[g]));
  }
  return { train, holdout };
}

export interface MlpModel {
  kind: 'mlp';
  inputDim: number; hiddenDim: number;
  mean: number[]; std: number[];
  w1: number[][]; b1: number[]; w2: number[]; b2: number;
}

export function trainMlp(samples: LabeledSample[], opts: {
  hiddenDim?: number; epochs?: number; lr?: number; l2?: number; seed?: number;
} = {}): MlpModel {
  const rand = rng(opts.seed ?? 42);
  const dim = samples[0].x.length;
  const hidden = opts.hiddenDim ?? 12;
  const epochs = opts.epochs ?? 70;
  const lr = opts.lr ?? 0.05;
  const l2 = opts.l2 ?? 1e-4;
  const n = samples.length;

  const mean = new Array(dim).fill(0);
  for (const s of samples) for (let i = 0; i < dim; i++) mean[i] += s.x[i] / n;
  const std = new Array(dim).fill(0);
  for (const s of samples) for (let i = 0; i < dim; i++) std[i] += (s.x[i] - mean[i]) ** 2 / n;
  for (let i = 0; i < dim; i++) std[i] = Math.sqrt(std[i]) || 1;

  // Pre-standardized flat design matrix; flat weights + Adam state keep
  // training allocation-free in the inner loop.
  const X = new Float64Array(n * dim);
  const Y = new Float64Array(n);
  const W = new Float64Array(n);
  samples.forEach((s, r) => {
    for (let i = 0; i < dim; i++) X[r * dim + i] = (s.x[i] - mean[i]) / std[i];
    Y[r] = s.y; W[r] = s.weight ?? 1;
  });
  const scale = Math.sqrt(2 / dim);
  const w1 = new Float64Array(hidden * dim);
  for (let i = 0; i < w1.length; i++) w1[i] = gaussian(rand, 0, scale);
  const b1 = new Float64Array(hidden);
  const w2 = new Float64Array(hidden);
  for (let j = 0; j < hidden; j++) w2[j] = gaussian(rand, 0, Math.sqrt(2 / hidden));
  let b2 = 0;
  const mW1 = new Float64Array(w1.length), vW1 = new Float64Array(w1.length);
  const mB1 = new Float64Array(hidden), vB1 = new Float64Array(hidden);
  const mW2 = new Float64Array(hidden), vW2 = new Float64Array(hidden);
  let mB2 = 0, vB2 = 0, step = 0;
  const h = new Float64Array(hidden), dh = new Float64Array(hidden);
  const order = Array.from({ length: n }, (_, i) => i);

  for (let epoch = 0; epoch < epochs; epoch++) {
    for (let i = n - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1)); const t = order[i]; order[i] = order[j]; order[j] = t;
    }
    for (const r of order) {
      const base = r * dim;
      let outPre = b2;
      for (let j = 0; j < hidden; j++) {
        let acc = b1[j];
        const wb = j * dim;
        for (let i = 0; i < dim; i++) acc += w1[wb + i] * X[base + i];
        h[j] = Math.tanh(acc);
        outPre += h[j] * w2[j];
      }
      const out = sigmoid(outPre);
      const dOut = (out - Y[r]) * W[r];
      step++;
      const bc1 = 1 - 0.9 ** step, bc2 = 1 - 0.999 ** step;
      for (let j = 0; j < hidden; j++) dh[j] = dOut * w2[j] * (1 - h[j] * h[j]);
      for (let j = 0; j < hidden; j++) {
        const wb = j * dim;
        for (let i = 0; i < dim; i++) {
          const k = wb + i;
          const g = dh[j] * X[base + i] + l2 * w1[k];
          mW1[k] = 0.9 * mW1[k] + 0.1 * g;
          vW1[k] = 0.999 * vW1[k] + 0.001 * g * g;
          w1[k] -= (lr * (mW1[k] / bc1)) / (Math.sqrt(vW1[k] / bc2) + 1e-8);
        }
        const gb = dh[j];
        mB1[j] = 0.9 * mB1[j] + 0.1 * gb; vB1[j] = 0.999 * vB1[j] + 0.001 * gb * gb;
        b1[j] -= (lr * (mB1[j] / bc1)) / (Math.sqrt(vB1[j] / bc2) + 1e-8);
        const g2 = dOut * h[j] + l2 * w2[j];
        mW2[j] = 0.9 * mW2[j] + 0.1 * g2; vW2[j] = 0.999 * vW2[j] + 0.001 * g2 * g2;
        w2[j] -= (lr * (mW2[j] / bc1)) / (Math.sqrt(vW2[j] / bc2) + 1e-8);
      }
      mB2 = 0.9 * mB2 + 0.1 * dOut; vB2 = 0.999 * vB2 + 0.001 * dOut * dOut;
      b2 -= (lr * (mB2 / bc1)) / (Math.sqrt(vB2 / bc2) + 1e-8);
    }
  }
  return {
    kind: 'mlp', inputDim: dim, hiddenDim: hidden, mean, std,
    w1: Array.from({ length: hidden }, (_, j) => Array.from(w1.subarray(j * dim, (j + 1) * dim))),
    b1: Array.from(b1), w2: Array.from(w2), b2,
  };
}

export function predictMlp(model: MlpModel, x: number[]): number {
  const xs = x.map((v, i) => ((v ?? 0) - model.mean[i]) / (model.std[i] || 1));
  const h = model.w1.map((row, j) =>
    Math.tanh(row.reduce((acc, w, i) => acc + w * xs[i], model.b1[j])));
  return sigmoid(h.reduce((acc, v, j) => acc + v * model.w2[j], model.b2));
}

/** Gradient x input attribution: which features pushed the score up/down. */
export function explainMlp(model: MlpModel, x: number[], featureNames: string[], topN = 5) {
  const xs = x.map((v, i) => ((v ?? 0) - model.mean[i]) / (model.std[i] || 1));
  const h = model.w1.map((row, j) =>
    Math.tanh(row.reduce((acc, w, i) => acc + w * xs[i], model.b1[j])));
  const contrib = new Array(model.inputDim).fill(0);
  for (let i = 0; i < model.inputDim; i++) {
    let grad = 0;
    for (let j = 0; j < model.hiddenDim; j++)
      grad += model.w2[j] * (1 - h[j] * h[j]) * model.w1[j][i];
    contrib[i] = grad * xs[i];
  }
  return contrib
    .map((c, i) => ({ feature: featureNames[i] || `f${i}`, contribution: Math.round(c * 1000) / 1000, value: x[i] }))
    .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
    .slice(0, topN);
}

// --- Isolation forest (behavioral anomaly detection) -----------------------
interface IsoNode { feature?: number; split?: number; left?: IsoNode; right?: IsoNode; size: number }
export interface IsoForest { kind: 'isolation-forest'; trees: IsoNode[]; subsample: number; dim: number }

function buildTree(data: number[][], depth: number, maxDepth: number, rand: () => number): IsoNode {
  if (data.length <= 1 || depth >= maxDepth) return { size: data.length };
  const dim = data[0].length;
  // Pick a feature that actually varies in this node.
  for (let attempt = 0; attempt < dim * 2; attempt++) {
    const f = Math.floor(rand() * dim);
    let lo = Infinity, hi = -Infinity;
    for (const row of data) { lo = Math.min(lo, row[f]); hi = Math.max(hi, row[f]); }
    if (hi <= lo) continue;
    const split = lo + rand() * (hi - lo);
    const left = data.filter((r) => r[f] < split);
    const right = data.filter((r) => r[f] >= split);
    if (!left.length || !right.length) continue;
    return {
      feature: f, split, size: data.length,
      left: buildTree(left, depth + 1, maxDepth, rand),
      right: buildTree(right, depth + 1, maxDepth, rand),
    };
  }
  return { size: data.length };
}

export function trainIsolationForest(data: number[][], opts: { trees?: number; subsample?: number; seed?: number } = {}): IsoForest {
  const rand = rng(opts.seed ?? 7);
  const subsample = Math.min(opts.subsample ?? 64, data.length);
  const maxDepth = Math.ceil(Math.log2(Math.max(2, subsample)));
  const trees: IsoNode[] = [];
  for (let t = 0; t < (opts.trees ?? 100); t++) {
    const idx = data.map((_, i) => i);
    for (let i = idx.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]];
    }
    trees.push(buildTree(idx.slice(0, subsample).map((i) => data[i]), 0, maxDepth, rand));
  }
  return { kind: 'isolation-forest', trees, subsample, dim: data[0]?.length || 0 };
}

const harmonic = (n: number) => { let s = 0; for (let i = 1; i < n; i++) s += 1 / i; return s; };
const avgPathC = (n: number) => (n <= 1 ? 0 : 2 * harmonic(n) - (2 * (n - 1)) / n);

function pathLength(node: IsoNode, x: number[], depth = 0): number {
  if (node.feature === undefined || !node.left || !node.right)
    return depth + avgPathC(node.size);
  return pathLength(x[node.feature] < (node.split ?? 0) ? node.left : node.right, x, depth + 1);
}

/** Anomaly score in (0,1): near 1 = isolated quickly = anomalous. */
export function anomalyScore(forest: IsoForest, x: number[]): number {
  const avg = forest.trees.reduce((acc, t) => acc + pathLength(t, x), 0) / forest.trees.length;
  const c = avgPathC(forest.subsample) || 1;
  return clamp(2 ** (-avg / c));
}

/** Stratified three-way split: train / validation / test. The validation
 *  set is used only to pick the decision threshold; the test set is touched
 *  once, for the reported metrics. Neither is trained on. */
export function splitTrainValTest(samples: LabeledSample[], seed: number,
  valFrac = 0.2, testFrac = 0.2) {
  const rand = rng(seed);
  const train: LabeledSample[] = []; const validation: LabeledSample[] = []; const test: LabeledSample[] = [];
  for (const y of [0, 1] as const) {
    const group = samples.filter((s) => s.y === y);
    const idx = group.map((_, i) => i);
    for (let i = idx.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]];
    }
    const nTest = group.length >= 5 ? Math.max(1, Math.round(group.length * testFrac)) : 0;
    const nVal = group.length - nTest >= 5 ? Math.max(1, Math.round(group.length * valFrac)) : 0;
    idx.forEach((g, i) => (i < nTest ? test : i < nTest + nVal ? validation : train).push(group[g]));
  }
  return { train, validation, test };
}

/** Pick the decision threshold on validation data only: highest F1,
 *  ties broken toward the lower false-positive rate. Falls back to 0.5
 *  when validation lacks either class. */
export function selectThreshold(yTrue: number[], p: number[]): number {
  if (!yTrue.some((y) => y === 1) || !yTrue.some((y) => y === 0)) return 0.5;
  let best = 0.5, bestF1 = -1, bestFpr = Infinity;
  for (let t = 0.05; t <= 0.951; t += 0.05) {
    const m = computeMetrics(yTrue, p, Math.round(t * 100) / 100);
    if (m.f1 > bestF1 + 1e-9 || (Math.abs(m.f1 - bestF1) <= 1e-9 && m.falsePositiveRate < bestFpr)) {
      best = m.threshold; bestF1 = m.f1; bestFpr = m.falsePositiveRate;
    }
  }
  return best;
}

// --- Probability calibration (Platt scaling) + reliability ------------------
// Raw MLP sigmoid outputs are scores, not guaranteed probabilities. Platt
// scaling fits a 1-D logistic map on validation predictions only; the test
// split then reports calibrated reliability (ECE / bins) untouched by the fit.
export interface PlattCalibrator { method: 'platt'; a: number; b: number; fittedOn: string; n: number }
const logit = (p: number) => Math.log(clamp(p, 1e-6, 1 - 1e-6) / (1 - clamp(p, 1e-6, 1 - 1e-6)));
export function applyPlatt(cal: PlattCalibrator | null | undefined, p: number): number {
  if (!cal) return p;
  return sigmoid(cal.a * logit(p) + cal.b);
}
export function fitPlatt(yTrue: number[], p: number[], fittedOn = 'validation'): PlattCalibrator | null {
  if (yTrue.length < 20 || !yTrue.some((y) => y === 1) || !yTrue.some((y) => y === 0)) return null;
  let a = 1, b = 0;
  const z = p.map(logit);
  // Newton iterations on the 2-parameter logistic loss with a weak prior
  // toward identity (a=1,b=0) so small validation sets cannot explode.
  for (let iter = 0; iter < 50; iter++) {
    let ga = 0.01 * (a - 1), gb = 0.01 * b, haa = 0.01, hab = 0, hbb = 0.01;
    for (let i = 0; i < z.length; i++) {
      const q = sigmoid(a * z[i] + b);
      const d = q - yTrue[i]; const w = Math.max(1e-9, q * (1 - q));
      ga += d * z[i]; gb += d;
      haa += w * z[i] * z[i]; hab += w * z[i]; hbb += w;
    }
    const det = haa * hbb - hab * hab;
    if (!Number.isFinite(det) || Math.abs(det) < 1e-12) break;
    const da = (hbb * ga - hab * gb) / det;
    const db = (haa * gb - hab * ga) / det;
    a -= da; b -= db;
    if (Math.abs(da) < 1e-10 && Math.abs(db) < 1e-10) break;
  }
  if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
  return { method: 'platt', a: Math.round(a * 10000) / 10000,
    b: Math.round(b * 10000) / 10000, fittedOn, n: yTrue.length };
}

export interface CalibrationReport {
  n: number; positives: number;
  /** Expected calibration error: weighted |observed - predicted| per bin. */
  ece: number; maxCalibrationError: number; brier: number;
  bins: Array<{ range: [number, number]; n: number;
    meanPredicted: number | null; observedRate: number | null }>;
  note: string;
}
export function calibrationReport(yTrue: number[], p: number[], binCount = 10): CalibrationReport | null {
  if (!yTrue.length) return null;
  const r4 = (v: number) => Math.round(v * 10000) / 10000;
  const bins = Array.from({ length: binCount }, (_, i) => ({
    range: [r4(i / binCount), r4((i + 1) / binCount)] as [number, number],
    n: 0, sumP: 0, sumY: 0,
  }));
  let brier = 0;
  for (let i = 0; i < yTrue.length; i++) {
    const idx = Math.min(binCount - 1, Math.floor(clamp(p[i]) * binCount));
    bins[idx].n++; bins[idx].sumP += p[i]; bins[idx].sumY += yTrue[i];
    brier += (p[i] - yTrue[i]) ** 2;
  }
  let ece = 0, mce = 0;
  const outBins = bins.map((b) => {
    const meanPredicted = b.n ? b.sumP / b.n : null;
    const observedRate = b.n ? b.sumY / b.n : null;
    if (b.n && meanPredicted !== null && observedRate !== null) {
      const gap = Math.abs(observedRate - meanPredicted);
      ece += (b.n / yTrue.length) * gap;
      mce = Math.max(mce, gap);
    }
    return { range: b.range, n: b.n,
      meanPredicted: meanPredicted === null ? null : r4(meanPredicted),
      observedRate: observedRate === null ? null : r4(observedRate) };
  });
  return { n: yTrue.length, positives: yTrue.filter((y) => y === 1).length,
    ece: r4(ece), maxCalibrationError: r4(mce), brier: r4(brier / yTrue.length),
    bins: outBins,
    note: 'ECE near 0 = predicted probability matches observed frequency. ' +
      'Bins with n=0 carry no evidence and are reported empty, not interpolated.' };
}

// --- Drift statistics ---------------------------------------------------------
const normalCdf = (z: number) => {
  const t = 1 / (1 + 0.2316419 * Math.abs(z));
  const poly = t * (0.319381530 + t * (-0.356563782 + t * (1.781477937 +
    t * (-1.821255978 + t * 1.330274429))));
  const upper = 1 - Math.exp(-z * z / 2) / Math.sqrt(2 * Math.PI) * poly;
  return z >= 0 ? upper : 1 - upper;
};
/** Population Stability Index of recent values vs a Normal(mean,std)
 *  training baseline, over fixed z-bins. PSI <0.1 stable, 0.1-0.25 watch,
 *  >=0.25 significant shift (conventional credit-risk bands, labelled as
 *  convention, not a proof of performance loss). */
export function psiVsNormalBaseline(values: number[], mean: number, std: number): number {
  if (!values.length || !(std > 0)) return 0;
  const edges = [-Infinity, -2, -1, -0.5, 0, 0.5, 1, 2, Infinity];
  let psi = 0;
  for (let i = 0; i < edges.length - 1; i++) {
    const lo = edges[i], hi = edges[i + 1];
    const expected = Math.max(1e-4,
      (hi === Infinity ? 1 : normalCdf(hi)) - (lo === -Infinity ? 0 : normalCdf(lo)));
    const count = values.filter((v) => {
      const z = (v - mean) / std;
      return z >= lo && z < hi;
    }).length;
    const actual = Math.max(1e-4, count / values.length);
    psi += (actual - expected) * Math.log(actual / expected);
  }
  return Math.round(psi * 10000) / 10000;
}

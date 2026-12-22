// Smart-feature primitives shared across Cyverax Nova apps.
// Deliberately small, deterministic, explainable — no model downloads, no fake
// "AI": real statistics over the host app's real data, with confidence exposed
// so hosts can route low-confidence cases to a human.

/** EWMA baseline + z-score anomaly detection per key (host, metric, tenant…). */
export class BaselineAnomaly {
  private series = new Map<string, { mean: number; variance: number; count: number }>();
  constructor(private opts: { alpha?: number; warmup?: number; zThreshold?: number } = {}) {}
  /** Observe a value; returns anomaly verdict BEFORE folding it into the baseline. */
  observe(key: string, value: number): { anomaly: boolean; zScore: number; mean: number; stdDev: number; samples: number; warmedUp: boolean } {
    const alpha = this.opts.alpha ?? 0.1, warmup = this.opts.warmup ?? 20, zT = this.opts.zThreshold ?? 3;
    let s = this.series.get(key);
    if (!s) { s = { mean: value, variance: 0, count: 0 }; this.series.set(key, s); }
    const stdDev = Math.sqrt(s.variance);
    const zScore = stdDev > 0 ? Math.abs(value - s.mean) / stdDev : 0;
    const warmedUp = s.count >= warmup;
    const result = { anomaly: warmedUp && zScore >= zT, zScore, mean: s.mean, stdDev, samples: s.count, warmedUp };
    const delta = value - s.mean;
    s.mean += alpha * delta;
    s.variance = (1 - alpha) * (s.variance + alpha * delta * delta);
    s.count++;
    return result;
  }
  reset(key?: string): void { if (key) this.series.delete(key); else this.series.clear(); }
  keys(): string[] { return [...this.series.keys()]; }
}

/** Disposition learning: learn which outcome operators pick for a signature
 *  (e.g. alert type+source -> benign/confirmed/escalated) and suggest it back
 *  with Laplace-smoothed confidence. Host decides the auto-apply threshold. */
export class DispositionLearner {
  private counts = new Map<string, Map<string, number>>();
  record(signature: string, disposition: string): void {
    let m = this.counts.get(signature); if (!m) { m = new Map(); this.counts.set(signature, m); }
    m.set(disposition, (m.get(disposition) ?? 0) + 1);
  }
  suggest(signature: string): { disposition: string; confidence: number; samples: number } | null {
    const m = this.counts.get(signature); if (!m || !m.size) return null;
    let best = "", bestCount = 0, total = 0;
    for (const [d, c] of m) { total += c; if (c > bestCount) { best = d; bestCount = c; } }
    // Laplace smoothing over observed dispositions: confidence never claims 100%.
    const confidence = (bestCount + 1) / (total + m.size);
    return { disposition: best, confidence, samples: total };
  }
  export(): Record<string, Record<string, number>> {
    return Object.fromEntries([...this.counts].map(([k, m]) => [k, Object.fromEntries(m)]));
  }
  import(data: Record<string, Record<string, number>>): void {
    this.counts = new Map(Object.entries(data).map(([k, m]) => [k, new Map(Object.entries(m))]));
  }
}

/** Severity routing — Gustavo's rule: AI handles severity 1–6, human takes 7+.
 *  Low confidence escalates to human regardless of severity. */
export interface SeverityDecision { route: "ai" | "human"; reason: string; severity: number; confidence: number; }
export class SeverityRouter {
  constructor(private opts: { aiMaxSeverity?: number; minConfidence?: number } = {}) {}
  route(severity: number, confidence = 1): SeverityDecision {
    const aiMax = this.opts.aiMaxSeverity ?? 6;
    const minConf = this.opts.minConfidence ?? 0.6;
    if (!Number.isFinite(severity)) return { route: "human", reason: "invalid severity", severity, confidence };
    if (severity > aiMax) return { route: "human", reason: `severity ${severity} > ${aiMax} (human tier)`, severity, confidence };
    if (confidence < minConf) return { route: "human", reason: `confidence ${confidence.toFixed(2)} < ${minConf}`, severity, confidence };
    return { route: "ai", reason: `severity ${severity} within AI tier 1–${aiMax}, confidence ok`, severity, confidence };
  }
}

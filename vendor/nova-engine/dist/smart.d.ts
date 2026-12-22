/** EWMA baseline + z-score anomaly detection per key (host, metric, tenant…). */
export declare class BaselineAnomaly {
    private opts;
    private series;
    constructor(opts?: {
        alpha?: number;
        warmup?: number;
        zThreshold?: number;
    });
    /** Observe a value; returns anomaly verdict BEFORE folding it into the baseline. */
    observe(key: string, value: number): {
        anomaly: boolean;
        zScore: number;
        mean: number;
        stdDev: number;
        samples: number;
        warmedUp: boolean;
    };
    reset(key?: string): void;
    keys(): string[];
}
/** Disposition learning: learn which outcome operators pick for a signature
 *  (e.g. alert type+source -> benign/confirmed/escalated) and suggest it back
 *  with Laplace-smoothed confidence. Host decides the auto-apply threshold. */
export declare class DispositionLearner {
    private counts;
    record(signature: string, disposition: string): void;
    suggest(signature: string): {
        disposition: string;
        confidence: number;
        samples: number;
    } | null;
    export(): Record<string, Record<string, number>>;
    import(data: Record<string, Record<string, number>>): void;
}
/** Severity routing — Gustavo's rule: AI handles severity 1–6, human takes 7+.
 *  Low confidence escalates to human regardless of severity. */
export interface SeverityDecision {
    route: "ai" | "human";
    reason: string;
    severity: number;
    confidence: number;
}
export declare class SeverityRouter {
    private opts;
    constructor(opts?: {
        aiMaxSeverity?: number;
        minConfidence?: number;
    });
    route(severity: number, confidence?: number): SeverityDecision;
}

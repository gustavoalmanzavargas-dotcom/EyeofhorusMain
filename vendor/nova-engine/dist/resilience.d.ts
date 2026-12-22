import { type MetricsSink } from "./metrics.js";
export interface RetryOptions {
    attempts?: number;
    baseDelayMs?: number;
    maxDelayMs?: number;
    jitter?: boolean;
    shouldRetry?: (err: unknown, attempt: number) => boolean;
    onRetry?: (err: unknown, attempt: number, delayMs: number) => void;
    sleep?: (ms: number) => Promise<void>;
}
export declare function withRetry<T>(fn: (attempt: number) => Promise<T>, opts?: RetryOptions): Promise<T>;
export type BreakerState = "closed" | "open" | "half-open";
export declare class CircuitOpenError extends Error {
    breaker: string;
    constructor(breaker: string);
}
export interface BreakerOptions {
    name: string;
    failureThreshold?: number;
    resetTimeoutMs?: number;
    metrics?: MetricsSink;
}
export declare class CircuitBreaker {
    private opts;
    state: BreakerState;
    private consecutiveFailures;
    private openedAt;
    private halfOpenInFlight;
    private readonly threshold;
    private readonly resetMs;
    private readonly metrics;
    constructor(opts: BreakerOptions);
    execute<T>(fn: () => Promise<T>): Promise<T>;
    snapshot(): {
        name: string;
        state: BreakerState;
        consecutiveFailures: number;
    };
}

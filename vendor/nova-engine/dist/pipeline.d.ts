import { type MetricsSink } from "./metrics.js";
export type BackpressurePolicy = "reject" | "wait";
export declare class QueueFullError extends Error {
    capacity: number;
    maxWaiters?: number | undefined;
    constructor(capacity: number, maxWaiters?: number | undefined);
}
export declare class PipelineClosedError extends Error {
    constructor();
}
export interface PipelineOptions<T> {
    name: string;
    concurrency?: number;
    capacity?: number;
    backpressure?: BackpressurePolicy;
    maxWaiters?: number;
    handler: (job: T) => Promise<void> | void;
    onError?: (err: unknown, job: T) => void;
    metrics?: MetricsSink;
}
export interface PipelineStats {
    submitted: number;
    completed: number;
    failed: number;
    rejected: number;
    running: number;
    queued: number;
    peakQueued: number;
    waiting: number;
    peakWaiting: number;
}
export declare class BoundedPipeline<T> {
    private opts;
    private queue;
    private head;
    private get queuedCount();
    private running;
    private closed;
    private waiters;
    private reserved;
    private drainWaiters;
    readonly stats: PipelineStats;
    private readonly concurrency;
    private readonly capacity;
    private readonly maxWaiters;
    private readonly policy;
    private readonly metrics;
    constructor(opts: PipelineOptions<T>);
    /** Submit a job. Resolves when the handler finishes; rejects on handler error,
     *  QueueFullError (reject policy, or wait policy with maxWaiters already
     *  parked), or PipelineClosedError. Total pending work is always bounded:
     *  concurrency running + capacity queued + maxWaiters waiting. */
    submit(job: T): Promise<void>;
    /** Fire-and-forget variant that never throws to the caller; errors go to onError/metrics. */
    emit(job: T): void;
    private pump;
    private wakeWaiters;
    private checkDrain;
    /** Resolve when queue empty and nothing running. */
    drain(): Promise<void>;
    /** Stop accepting new jobs; optionally wait for in-flight work. */
    close(wait?: boolean): Promise<void>;
    snapshot(): PipelineStats;
}

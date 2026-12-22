// Bounded job/event pipeline with backpressure. The core Nova Engine primitive:
// every host app routes bursty work (alerts, agent jobs, scans, webhooks) through
// a bounded queue instead of unbounded Promise.all / fire-and-forget.
import { noopMetrics, type MetricsSink } from "./metrics.js";

export type BackpressurePolicy = "reject" | "wait";
export class QueueFullError extends Error {
  constructor(public capacity: number, public maxWaiters?: number) {
    super(maxWaiters === undefined
      ? `nova pipeline queue full (capacity ${capacity})`
      : `nova pipeline queue full (capacity ${capacity}, maxWaiters ${maxWaiters})`);
    this.name = "QueueFullError";
  }
}
export class PipelineClosedError extends Error { constructor() { super("nova pipeline closed"); this.name = "PipelineClosedError"; } }

export interface PipelineOptions<T> {
  name: string;
  concurrency?: number;          // parallel workers (default 4)
  capacity?: number;             // max queued (not running) jobs (default 1024)
  backpressure?: BackpressurePolicy; // reject: throw QueueFullError; wait: submit() waits for space (default reject)
  maxWaiters?: number;           // wait policy only: max submits parked waiting for queue space
                                 // (default = capacity; 0 = never wait). Beyond it, submit()
                                 // throws QueueFullError instead of parking unboundedly.
                                 // Must be finite; invalid values fail closed to 0.
  handler: (job: T) => Promise<void> | void;
  onError?: (err: unknown, job: T) => void;
  metrics?: MetricsSink;
}
export interface PipelineStats { submitted: number; completed: number; failed: number; rejected: number; running: number; queued: number; peakQueued: number; waiting: number; peakWaiting: number; }

interface Entry<T> { job: T; resolve: () => void; reject: (e: unknown) => void; enqueuedAt: number; }

export class BoundedPipeline<T> {
  private queue: Entry<T>[] = [];
  private head = 0; // index of next entry; avoids O(n) Array.shift on large queues
  private get queuedCount(): number { return this.queue.length - this.head; }
  private running = 0; private closed = false;
  private waiters: Array<{ resolve: () => void; reserved: boolean }> = [];
  private reserved = 0; // slots promised to woken waiters not yet enqueued
  private drainWaiters: Array<() => void> = [];
  readonly stats: PipelineStats = { submitted: 0, completed: 0, failed: 0, rejected: 0, running: 0, queued: 0, peakQueued: 0, waiting: 0, peakWaiting: 0 };
  private readonly concurrency: number; private readonly capacity: number; private readonly maxWaiters: number;
  private readonly policy: BackpressurePolicy; private readonly metrics: MetricsSink;
  constructor(private opts: PipelineOptions<T>) {
    // Non-finite config must never silently unbound the pipeline (NaN
    // comparisons are all false): fall back to the finite defaults, and an
    // invalid maxWaiters fails closed to 0 (never park a waiter).
    this.concurrency = Number.isFinite(opts.concurrency) ? Math.max(1, Math.floor(opts.concurrency!)) : 4;
    this.capacity = Number.isFinite(opts.capacity) ? Math.max(1, Math.floor(opts.capacity!)) : 1024;
    this.maxWaiters = opts.maxWaiters === undefined ? this.capacity
      : Number.isFinite(opts.maxWaiters) ? Math.max(0, Math.floor(opts.maxWaiters)) : 0;
    this.policy = opts.backpressure ?? "reject";
    this.metrics = opts.metrics ?? noopMetrics;
  }
  /** Submit a job. Resolves when the handler finishes; rejects on handler error,
   *  QueueFullError (reject policy, or wait policy with maxWaiters already
   *  parked), or PipelineClosedError. Total pending work is always bounded:
   *  concurrency running + capacity queued + maxWaiters waiting. */
  async submit(job: T): Promise<void> {
    if (this.closed) throw new PipelineClosedError();
    // FIFO + reservation: a submit may only enqueue when no waiter is ahead
    // of it and queued+reserved is below capacity, so queued can NEVER
    // exceed capacity — even if new submits arrive (or re-enter from a
    // handler/metrics callback) between a waiter being woken and it running.
    if (this.waiters.length > 0 || this.queuedCount + this.reserved >= this.capacity) {
      if (this.policy === "reject" || this.waiters.length >= this.maxWaiters) {
        this.stats.rejected++; this.metrics.counter("nova_pipeline_rejected_total", 1, { pipeline: this.opts.name });
        throw new QueueFullError(this.capacity, this.maxWaiters);
      }
      const waiter = { resolve: () => {}, reserved: false };
      await new Promise<void>(res => { waiter.resolve = res; this.waiters.push(waiter);
        this.stats.waiting = this.waiters.length;
        this.stats.peakWaiting = Math.max(this.stats.peakWaiting, this.waiters.length); });
      this.stats.waiting = this.waiters.length;
      if (waiter.reserved) this.reserved--;
      if (this.closed) throw new PipelineClosedError();
    }
    this.stats.submitted++;
    return new Promise<void>((resolve, reject) => {
      this.queue.push({ job, resolve, reject, enqueuedAt: Date.now() });
      this.stats.queued = this.queuedCount;
      this.stats.peakQueued = Math.max(this.stats.peakQueued, this.queuedCount);
      this.pump();
    });
  }
  /** Fire-and-forget variant that never throws to the caller; errors go to onError/metrics. */
  emit(job: T): void { this.submit(job).catch(err => { if (!(err instanceof QueueFullError)) this.opts.onError?.(err, job); }); }
  private pump(): void {
    while (this.running < this.concurrency && this.queuedCount > 0) {
      const entry = this.queue[this.head++]!;
      if (this.head > 1024 && this.head * 2 >= this.queue.length) { this.queue = this.queue.slice(this.head); this.head = 0; }
      this.stats.queued = this.queuedCount;
      this.wakeWaiters();
      this.running++; this.stats.running = this.running;
      const started = Date.now();
      this.metrics.observe("nova_pipeline_queue_wait_ms", started - entry.enqueuedAt, { pipeline: this.opts.name });
      Promise.resolve().then(() => this.opts.handler(entry.job)).then(
        () => { this.stats.completed++; this.metrics.counter("nova_pipeline_completed_total", 1, { pipeline: this.opts.name }); entry.resolve(); },
        err => { this.stats.failed++; this.metrics.counter("nova_pipeline_failed_total", 1, { pipeline: this.opts.name }); this.opts.onError?.(err, entry.job); entry.reject(err); },
      ).finally(() => {
        this.metrics.observe("nova_pipeline_job_ms", Date.now() - started, { pipeline: this.opts.name });
        this.running--; this.stats.running = this.running;
        this.pump(); this.wakeWaiters(); this.checkDrain();
      });
    }
  }
  private wakeWaiters(): void {
    while (this.waiters.length > 0 && this.queuedCount + this.reserved < this.capacity) {
      const w = this.waiters.shift()!; w.reserved = true; this.reserved++; w.resolve();
    }
    this.stats.waiting = this.waiters.length;
  }
  private checkDrain(): void {
    if (this.running === 0 && this.queuedCount === 0) { const d = this.drainWaiters; this.drainWaiters = []; d.forEach(f => f()); }
  }
  /** Resolve when queue empty and nothing running. */
  drain(): Promise<void> {
    if (this.running === 0 && this.queuedCount === 0) return Promise.resolve();
    return new Promise(res => this.drainWaiters.push(res));
  }
  /** Stop accepting new jobs; optionally wait for in-flight work. */
  async close(wait = true): Promise<void> {
    this.closed = true;
    const w = this.waiters; this.waiters = []; this.stats.waiting = 0; w.forEach(x => x.resolve());
    if (wait) await this.drain();
  }
  snapshot(): PipelineStats { return { ...this.stats, running: this.running, queued: this.queuedCount, waiting: this.waiters.length }; }
}

// Phase 30: host work on the SHARED Nova Engine BoundedPipeline.
//
// Until now the vendored @cyverax/nova-engine BoundedPipeline was
// only exercised by its pin test; the neural triage batch ran on the
// in-tree BoundedQueue and score/batch ran as a sequential loop.
// Gustavo's direction is one unified engine for all his apps, so the
// neural batch paths now run on the shared pipeline (v0.2.2: FIFO
// slot reservations + bounded waiters; queued work can never exceed capacity).
//
// This wrapper preserves the host semantics the routes already had:
//   - submit<T>(fn) resolves with fn's result, in caller order via
//     Promise.all at the call site;
//   - queue-full rejects with SharedPipelineFullError (route -> 429
//     + Retry-After), never unbounded memory;
//   - a job that waits longer than queueTimeoutMs rejects with
//     SharedPipelineTimeoutError AND is cancelled before it starts,
//     so a timed-out triage item never escalates after the 429
//     (a job already running is never preempted; its result is
//     discarded by the caller-side timeout race only if it started
//     before the deadline -- see submit()).
// Metrics are the pipeline's own measured snapshot plus wrapper
// timeout/cancel counters; nothing is estimated.
import { BoundedPipeline, QueueFullError } from '../../vendor/nova-engine/dist/index.js';

export class SharedPipelineFullError extends Error {
  code = 'NOVA_PIPELINE_FULL';
  constructor(name: string, capacity: number) {
    super(`Nova pipeline "${name}" is full (capacity ${capacity}); retry with backoff`);
  }
}
export class SharedPipelineTimeoutError extends Error {
  code = 'NOVA_PIPELINE_TIMEOUT';
  constructor(name: string) {
    super(`Nova pipeline "${name}" wait timed out; retry with backoff`);
  }
}

interface Job {
  run: () => Promise<any> | any;
  resolve: (v: any) => void;
  reject: (e: any) => void;
  state: 'queued' | 'running' | 'done' | 'cancelled';
}

export interface SharedPipelineOptions {
  name: string;
  concurrency: number;
  capacity: number;
  queueTimeoutMs: number;
}

export class SharedPipeline {
  readonly name: string;
  private pipe: BoundedPipeline<Job>;
  private concurrency: number;
  private capacity: number;
  private queueTimeoutMs: number;
  private m = { submitted: 0, completed: 0, failed: 0, rejectedFull: 0, rejectedTimeout: 0, cancelledBeforeStart: 0 };

  constructor(opts: SharedPipelineOptions) {
    this.name = opts.name;
    this.concurrency = Math.max(1, Math.floor(opts.concurrency) || 1);
    this.capacity = Math.max(1, Math.floor(opts.capacity) || 1);
    this.queueTimeoutMs = Math.max(50, Math.floor(opts.queueTimeoutMs) || 60000);
    this.pipe = new BoundedPipeline<Job>({
      name: opts.name,
      concurrency: this.concurrency,
      capacity: this.capacity,
      backpressure: 'reject',
      handler: async (job) => {
        if (job.state === 'cancelled') return; // timed out while queued: never run
        job.state = 'running';
        try {
          const v = await job.run();
          job.state = 'done';
          this.m.completed++;
          job.resolve(v);
        } catch (e) {
          job.state = 'done';
          this.m.failed++;
          job.reject(e);
        }
      },
    });
  }

  submit<T>(fn: () => Promise<T> | T): Promise<T> {
    this.m.submitted++;
    return new Promise<T>((resolve, reject) => {
      const job: Job = {
        run: fn as any,
        state: 'queued',
        resolve,
        reject,
      };
      const timer = setTimeout(() => {
        if (job.state === 'queued') {
          // Still waiting: cancel before start so no side effect
          // (escalation, action log) happens after the 429.
          job.state = 'cancelled';
          this.m.rejectedTimeout++;
          this.m.cancelledBeforeStart++;
          reject(new SharedPipelineTimeoutError(this.name));
        }
        // Running jobs are never preempted and never timed out
        // here: the wait deadline only bounds queueing, matching
        // the previous in-tree queue semantics.
      }, this.queueTimeoutMs);
      const settle = () => clearTimeout(timer);
      job.resolve = (v: any) => { settle(); resolve(v); };
      job.reject = (e: any) => { settle(); reject(e); };
      this.pipe.submit(job).catch((e: any) => {
        settle();
        if (e instanceof QueueFullError) {
          this.m.rejectedFull++;
          reject(new SharedPipelineFullError(this.name, this.capacity));
        } else if (job.state !== 'cancelled') {
          reject(e);
        }
      });
    });
  }

  /** Atomic batch admission: either the whole batch fits the bound
   *  right now or none of it runs. Prevents a 429 after some items
   *  already escalated (which a client retry would duplicate).
   *  Admission check + submission happen in one synchronous turn,
   *  so concurrent batches cannot interleave between them. */
  submitBatch<T>(fns: Array<() => Promise<T> | T>): Promise<T[]> {
    const s = this.pipe.snapshot();
    const freeSlots = Math.max(0, this.concurrency - s.running);
    const wouldQueue = s.queued + Math.max(0, fns.length - freeSlots);
    if (wouldQueue > this.capacity) {
      this.m.rejectedFull++;
      return Promise.reject(new SharedPipelineFullError(this.name, this.capacity));
    }
    return Promise.all(fns.map((fn) => this.submit(fn)));
  }

  metrics() {
    const s = this.pipe.snapshot();
    return {
      name: this.name,
      engine: 'shared @cyverax/nova-engine BoundedPipeline',
      limits: { concurrency: this.concurrency, capacity: this.capacity, queueTimeoutMs: this.queueTimeoutMs },
      inFlight: s.running,
      queueDepth: s.queued,
      waiting: s.waiting,
      peakQueued: s.peakQueued,
      submitted: this.m.submitted,
      completed: this.m.completed,
      failed: this.m.failed,
      rejectedQueueFull: this.m.rejectedFull,
      rejectedQueueTimeout: this.m.rejectedTimeout,
      cancelledBeforeStart: this.m.cancelledBeforeStart,
      pipeline: s,
    };
  }
}

const pipelines = new Map<string, SharedPipeline>();
export function sharedPipeline(opts: SharedPipelineOptions): SharedPipeline {
  let p = pipelines.get(opts.name);
  if (!p) { p = new SharedPipeline(opts); pipelines.set(opts.name, p); }
  return p;
}
export function sharedPipelineMetrics() {
  return [...pipelines.values()].map((p) => p.metrics());
}

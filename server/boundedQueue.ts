// Phase 44: bounded serial promise queue.
//
// The scheduler guard (phase 43) and the ephemeral-store mutation
// queues (phase 20) both serialized work on an unbounded promise
// chain: every manual scheduler trigger / persisted-bucket mutation
// appended a closure (capturing its arguments) that stayed in memory
// until every earlier run finished. A caller looping a manual trigger
// -- or a login/feed-auth flood minting persisted-bucket mutations
// faster than the serialized full-list load/save drains -- grew the
// chain without bound: memory growth plus ever-growing latency for
// work that is idempotent or mirror-backed anyway.
//
// Semantics: at most maxPending tasks are running + queued. Excess
// run() calls reject immediately with QueueFullError (HTTP 429) and
// never enqueue; callers already treat a rejection honestly
// (scheduler routes surface it, ephemeral callers fail closed or
// fall back to their in-memory mirror). A failed task never wedges
// the chain: the tail promise swallows the rejection for sequencing
// while the caller still sees it.

export class QueueFullError extends Error {
  readonly status = 429;
  readonly code = 'QUEUE_FULL';
  constructor(what = 'queue') {
    super(`Too many queued ${what} operations. Please wait a moment and try again.`);
    this.name = 'QueueFullError';
  }
}

export class BoundedSerialQueue {
  readonly maxPending: number;
  private tail: Promise<unknown> = Promise.resolve();
  private active = 0; // running + queued
  private rejectedCount = 0;
  private readonly what: string;

  constructor(maxPending: number, what = 'queue') {
    this.maxPending = Math.max(1, Math.floor(maxPending) || 1);
    this.what = what;
  }

  get pending(): number { return this.active; }
  get rejected(): number { return this.rejectedCount; }
  get busy(): boolean { return this.active > 0; }

  run<T>(task: () => Promise<T>): Promise<T> {
    if (this.active >= this.maxPending) {
      this.rejectedCount += 1;
      return Promise.reject(new QueueFullError(this.what));
    }
    this.active += 1;
    const result = this.tail.then(task, task);
    this.tail = result.catch(() => undefined);
    return result.finally(() => { this.active -= 1; });
  }
}

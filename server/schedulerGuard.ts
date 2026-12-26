// Phase 43: single-flight guard for periodic jobs that also have a manual
// trigger (dunning, ticket queue, exposure SLA, client SOC escalations).
//
// Before this, a timer tick landing while a manual run (or a previous tick)
// was still in flight started a second concurrent run. Each job checks
// "already done?" before an awaited dispatch/webhook and records the stage
// afterwards, so overlapping runs could double-dispatch and clobber each
// other's store writes (last writer wins on the whole collection).
//
// Semantics:
//  - run(task): runs are serialized in call order. A manual trigger always
//    gets its own run with its own arguments once the current run finishes;
//    that run re-checks idempotency markers, so it is a no-op for work the
//    earlier run already recorded.
//  - run(task, { skipIfBusy: true }): timer ticks. If a run is executing or
//    queued, the tick is skipped (returns { skipped: true, ... }) instead of
//    piling closures onto an unbounded chain when a run outlasts its
//    interval; the next tick re-evaluates from current state.
// A failed run never wedges the chain: the tail promise swallows the
// rejection for sequencing purposes while the caller still sees it.
//
// Phase 44: manual runs are capped too. The phase-43 chain accepted
// every manual trigger, so looping a manual endpoint while a run was
// slow (webhook dispatch, ticket sync) queued closures without bound.
// At most SCHEDULER_MAX_ACTIVE runs are running + queued per job;
// excess manual triggers reject with QueueFullError (HTTP 429, see
// server/boundedQueue.ts) instead of enqueueing -- the queued runs
// ahead of them re-check the same idempotency markers, so nothing is
// lost by refusing to queue yet another identical sweep.

import { BoundedSerialQueue } from './boundedQueue';

export const SCHEDULER_MAX_ACTIVE = 8;

export interface SchedulerSkip {
  skipped: true;
  reason: 'already-running';
}

export interface SchedulerGuard {
  // Without skipIfBusy the result is always T; the union only materializes
  // for timer ticks that pass skipIfBusy. Rejects with QueueFullError
  // when SCHEDULER_MAX_ACTIVE runs are already running + queued.
  run<T>(task: () => Promise<T>, opts?: { skipIfBusy?: boolean }): Promise<T | SchedulerSkip>;
  busy(): boolean;
  queued(): number;
  rejected(): number;
}

export function createSchedulerGuard(
  maxActive = SCHEDULER_MAX_ACTIVE,
): SchedulerGuard {
  const queue = new BoundedSerialQueue(maxActive, 'scheduler');
  return {
    run<T>(task: () => Promise<T>, opts?: { skipIfBusy?: boolean }): Promise<any> {
      if (opts?.skipIfBusy && queue.busy)
        return Promise.resolve({ skipped: true, reason: 'already-running' } as SchedulerSkip);
      return queue.run(task);
    },
    busy: () => queue.busy,
    queued: () => Math.max(0, queue.pending - 1),
    rejected: () => queue.rejected,
  };
}

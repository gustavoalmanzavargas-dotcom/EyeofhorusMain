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

export interface SchedulerSkip {
  skipped: true;
  reason: 'already-running';
}

export interface SchedulerGuard {
  // Without skipIfBusy the result is always T; the union only materializes
  // for timer ticks that pass skipIfBusy.
  run<T>(task: () => Promise<T>, opts?: { skipIfBusy?: boolean }): Promise<T | SchedulerSkip>;
  busy(): boolean;
  queued(): number;
}

export function createSchedulerGuard(): SchedulerGuard {
  let tail: Promise<unknown> = Promise.resolve();
  let active = 0; // running + queued
  return {
    run<T>(task: () => Promise<T>, opts?: { skipIfBusy?: boolean }): Promise<any> {
      if (opts?.skipIfBusy && active > 0)
        return Promise.resolve({ skipped: true, reason: 'already-running' } as SchedulerSkip);
      active += 1;
      const result = tail.then(task, task);
      tail = result.catch(() => undefined);
      return result.finally(() => { active -= 1; });
    },
    busy: () => active > 0,
    queued: () => Math.max(0, active - 1),
  };
}

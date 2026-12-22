// Phase 29 pin test, updated in phase 30 (v0.30.0) to the Nova
// Engine v0.2.2 vendor pin: bounded waiters + fail-closed limiter.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { SeverityRouter, RateLimiter, BoundedPipeline, QueueFullError, NOVA_ENGINE_VERSION } from '../vendor/nova-engine/dist/index.js';
const pin = JSON.parse(readFileSync(new URL('../vendor/nova-engine/PIN.json', import.meta.url), 'utf8'));
assert.equal(pin.version, '0.2.2');
assert.equal(pin.commit, '7744e91769f89e737a8f464dd4a1e41ad4711fa9');
assert.equal(NOVA_ENGINE_VERSION, '0.2.2');
for (const [rel, hash] of Object.entries(pin.files)) {
  const data = readFileSync(new URL('../vendor/nova-engine/' + rel, import.meta.url));
  assert.equal(createHash('sha256').update(data).digest('hex'), hash, rel);
}
// RateLimiter strictly bounded under fresh-key flood + invalid cost denies.
const rl = new RateLimiter({ capacity: 5, refillPerSecond: 0, maxKeys: 100 });
for (let i = 0; i < 5000; i++) rl.allow('key-' + i);
assert.ok(rl.size <= 100, 'rate limiter buckets bounded: ' + rl.size);
assert.equal(rl.allow('victim', Number.NaN), false);
assert.equal(rl.allow('victim', -1), false);
// v0.2.2 fail-closed: map full of non-refilled buckets, new key denied;
// an existing key is never denied by the bound.
assert.equal(rl.allow('victim', 1), false);
assert.equal(rl.allow('key-0', 1), true);
// BoundedPipeline queued never exceeds capacity under submit flood.
const done = [];
const pipe = new BoundedPipeline({ name: 'phase29', concurrency: 1, capacity: 4, backpressure: 'wait', maxWaiters: 64,
  handler: async (i) => { await new Promise(r => setTimeout(r, 2)); done.push(i); } });
await Promise.all(Array.from({ length: 40 }, (_, i) => pipe.submit(i)));
assert.deepEqual(done, Array.from({ length: 40 }, (_, i) => i));
assert.ok(pipe.snapshot().peakQueued <= 4, 'peakQueued bounded: ' + pipe.snapshot().peakQueued);
assert.equal(pipe.snapshot().waiting, 0);

// v0.2.2: eviction never resets quota — full of depleted buckets,
// new keys are denied fail-closed; existing keys keep their bucket.
const rl2 = new RateLimiter({ capacity: 1, refillPerSecond: 0, maxKeys: 2 });
assert.equal(rl2.allow('a'), true); assert.equal(rl2.allow('a'), false);
assert.equal(rl2.allow('b'), true);
assert.equal(rl2.allow('c'), false, 'new key denied fail-closed when no bucket fully refilled');
assert.equal(rl2.allow('a'), false, 'victim quota not reset by fresh-key flood');
assert.ok(rl2.size <= 2);
// v0.2.2: wait backpressure bounds parked waiters (maxWaiters).
const pipe2 = new BoundedPipeline({ name: 'phase29-waiters', concurrency: 1, capacity: 1,
  backpressure: 'wait', maxWaiters: 1,
  handler: async () => { await new Promise(r => setTimeout(r, 20)); } });
const settled = await Promise.allSettled([pipe2.submit(1), pipe2.submit(2), pipe2.submit(3), pipe2.submit(4)]);
assert.ok(settled.some(s => s.status === 'rejected' && s.reason instanceof QueueFullError),
  'waiters beyond maxWaiters rejected QueueFullError');
assert.ok(pipe2.snapshot().peakWaiting <= 1, 'peakWaiting bounded: ' + pipe2.snapshot().peakWaiting);
const router = new SeverityRouter({ aiMaxSeverity: 6, minConfidence: 0.6 });
assert.equal(router.route(6, 1).route, 'ai');
assert.equal(router.route(7, 1).route, 'human');
const license = readFileSync(new URL('../LICENSE', import.meta.url), 'utf8');
assert.match(license, /NOT open-source|not open source/i);
console.log('phase29/30 nova v0.2.2 pin OK', Object.keys(pin.files).length, 'vendored files hash-verified; fail-closed limiter + bounded waiters proven');

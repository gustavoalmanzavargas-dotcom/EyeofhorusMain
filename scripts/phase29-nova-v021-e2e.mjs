// Phase 29 (v0.29.1): Nova Engine v0.2.1 vendor pin + bounded fixes.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { SeverityRouter, RateLimiter, BoundedPipeline, NOVA_ENGINE_VERSION } from '../vendor/nova-engine/dist/index.js';
const pin = JSON.parse(readFileSync(new URL('../vendor/nova-engine/PIN.json', import.meta.url), 'utf8'));
assert.equal(pin.version, '0.2.1');
assert.equal(pin.commit, '118513c78254c791bcc30b3cf8202bf8012fe17f');
assert.equal(NOVA_ENGINE_VERSION, '0.2.1');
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
assert.equal(rl.allow('victim', 1), true);
// BoundedPipeline queued never exceeds capacity under submit flood.
const done = [];
const pipe = new BoundedPipeline({ name: 'phase29', concurrency: 1, capacity: 4, backpressure: 'wait',
  handler: async (i) => { await new Promise(r => setTimeout(r, 2)); done.push(i); } });
await Promise.all(Array.from({ length: 40 }, (_, i) => pipe.submit(i)));
assert.deepEqual(done, Array.from({ length: 40 }, (_, i) => i));
assert.ok(pipe.snapshot().peakQueued <= 4, 'peakQueued bounded: ' + pipe.snapshot().peakQueued);
assert.equal(pipe.snapshot().waiting, 0);
const router = new SeverityRouter({ aiMaxSeverity: 6, minConfidence: 0.6 });
assert.equal(router.route(6, 1).route, 'ai');
assert.equal(router.route(7, 1).route, 'human');
const license = readFileSync(new URL('../LICENSE', import.meta.url), 'utf8');
assert.match(license, /NOT open-source|not open source/i);
console.log('phase29 nova v0.2.1 pin OK', Object.keys(pin.files).length, 'vendored files hash-verified; rate-limiter + pipeline bounds proven');

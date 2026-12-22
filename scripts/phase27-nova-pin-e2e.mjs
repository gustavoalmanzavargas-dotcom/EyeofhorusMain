// Phase 27: shared Nova Engine vendor pin + severity routing (real checks).
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { SeverityRouter, NOVA_ENGINE_VERSION } from '../vendor/nova-engine/dist/index.js';
const pin = JSON.parse(readFileSync(new URL('../vendor/nova-engine/PIN.json', import.meta.url), 'utf8'));
assert.equal(pin.version, '0.2.2');
assert.equal(pin.commit, '7744e91769f89e737a8f464dd4a1e41ad4711fa9');
assert.equal(NOVA_ENGINE_VERSION, '0.2.2');
for (const [rel, hash] of Object.entries(pin.files)) {
  const data = readFileSync(new URL('../vendor/nova-engine/' + rel, import.meta.url));
  assert.equal(createHash('sha256').update(data).digest('hex'), hash, rel);
}
const router = new SeverityRouter({ aiMaxSeverity: 6, minConfidence: 0.6 });
assert.equal(router.route(6, 1).route, 'ai');
assert.equal(router.route(7, 1).route, 'human');
assert.equal(router.route(10, 1).route, 'human');
assert.equal(router.route(3, 0.5).route, 'human', 'low confidence escalates');
const license = readFileSync(new URL('../LICENSE', import.meta.url), 'utf8');
assert.match(license, /NOT open-source|not open source/i);
console.log('phase27 nova pin OK', Object.keys(pin.files).length, 'vendored files hash-verified');

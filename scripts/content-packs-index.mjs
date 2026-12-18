#!/usr/bin/env node
// Regenerate content-packs/index.json after adding/editing a pack file.
// The index carries each pack's version + SHA-256 over the exact file
// bytes; the server verifies both before install/update and refuses on
// mismatch. Bump the pack's "version" when its contents change so
// installed instances see an update.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'content-packs');
const entries = [];
for (const file of fs.readdirSync(dir).sort()) {
  if (!file.endsWith('.json') || file === 'index.json') continue;
  const bytes = fs.readFileSync(path.join(dir, file));
  const pack = JSON.parse(bytes.toString('utf8'));
  entries.push({
    id: pack.id, file, version: pack.version,
    sha256: crypto.createHash('sha256').update(bytes).digest('hex'),
  });
}
const index = {
  catalogVersion: '1.0.0',
  generatedFrom: 'content-packs/*.json in this repository; sha256 is over the exact pack file bytes and is verified before install/update',
  packs: entries,
};
fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index, null, 2) + '\n');
console.log(`content-packs/index.json regenerated: ${entries.length} pack(s)`);
for (const e of entries) console.log(`  ${e.id} v${e.version} ${e.sha256.slice(0, 16)}…`);

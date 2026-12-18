#!/usr/bin/env node
// EN/ES coverage check (workstream E: a11y/i18n).
//
// Fails (exit 1) if any string the console passes through t(), any
// PageHeader title, or any Table header lacks a Spanish entry in
// services/i18n.ts -- so new UI copy cannot silently ship English-only
// in the Spanish console. Also reports views with no t() usage at all.
//
// Usage: node scripts/i18n-check.mjs
import fs from 'fs';
import path from 'path';

const root = process.cwd();
const i18n = fs.readFileSync(path.join(root, 'services/i18n.ts'), 'utf8');
const esKeys = new Set(
  [...i18n.matchAll(/^\s+'((?:[^'\\]|\\.)*)':/gm)].map((m) => m[1].replace(/\\'/g, "'")),
);

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p) : e.name.endsWith('.tsx') ? [p] : [];
  });
}
const files = [...walk(path.join(root, 'components')), path.join(root, 'App.tsx')];

const used = new Map(); // string -> first file
const add = (s, f) => { if (!used.has(s)) used.set(s, path.relative(root, f)); };
const noT = [];
for (const f of files) {
  const src = fs.readFileSync(f, 'utf8');
  let count = 0;
  for (const m of src.matchAll(/\bt\('((?:[^'\\]|\\.)*)'\)/g)) { add(m[1].replace(/\\'/g, "'"), f); count++; }
  for (const m of src.matchAll(/<PageHeader title="([^"]+)"/g)) add(m[1], f);
  for (const m of src.matchAll(/headers=\{\[([^\]]+)\]\}/g)) {
    for (const h of m[1].matchAll(/'([^']+)'/g)) add(h[1], f);
  }
  if (count === 0 && f.includes(`${path.sep}views${path.sep}`)) noT.push(path.relative(root, f));
}

const missing = [...used.entries()].filter(([s]) => !esKeys.has(s));
console.log(`ES entries: ${esKeys.size}`);
console.log(`UI strings checked (t() + titles + table headers): ${used.size}`);
console.log(`Views with no t() usage: ${noT.length ? noT.join(', ') : 'none'}`);
if (missing.length) {
  console.log(`\nMISSING Spanish entries (${missing.length}):`);
  for (const [s, f] of missing) console.log(`  ${JSON.stringify(s)}  (${f})`);
  process.exit(1);
}
console.log('i18n coverage: PASS (every checked string has a Spanish entry)');

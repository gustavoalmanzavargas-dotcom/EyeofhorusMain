// Offline neural-engine training pipeline.
// Usage: npm run train:neural -- <dataset.jsonl> [more.jsonl ...]
// Each line: {"kind":"malware"|"triage","label":0|1,"features":[...]} or
// {"kind":"malware","label":1,"contentBase64":"...","filename":"x.exe"} or
// {"kind":"triage","label":0,"event":{...alert/ticket record...}}
// Trains on bootstrap seed + the supplied labeled data (weighted 5x),
// prints model cards with holdout metrics, and writes neural-models.json
// next to the dataset for inspection. The running server trains/persists
// its own models via POST /api/neural/train; this CLI is for evaluating a
// dataset (e.g. a public corpus) before importing it.
import fs from 'fs';
import {
  initNeural, trainAll, addFeedback, neuralStatus,
} from '../server/neural/engine';
import { extractFileFeatures, extractEventFeatures } from '../server/neural/features';

initNeural({
  getAlerts: () => [], getEvents: () => [], getCases: () => [],
  getIpLists: () => ({ blacklist: [], whitelist: [] }),
  getThreatHashes: () => [], getSystemConfig: () => ({}),
  getIntegrations: () => ({}), saveState: () => {},
  dispatchAlert: async () => [], sendWebhook: async () => ({}),
  getAiClient: () => null,
});

const argv = process.argv.slice(2);
const noBootstrap = argv.includes('--no-bootstrap');
const files = argv.filter((a) => a !== '--no-bootstrap');
if (!files.length) {
  console.error('Usage: npm run train:neural -- <dataset.jsonl> [...]');
  process.exit(2);
}
let imported = 0;
for (const file of files) {
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    const s = JSON.parse(line);
    const kind = s.kind === 'malware' ? 'malware' : 'triage';
    const y = (s.label === 1 || /malicious|true|escalat/i.test(String(s.label))) ? 1 : 0;
    let x: number[] | null = null;
    if (Array.isArray(s.features)) x = s.features.map(Number);
    else if (kind === 'malware' && s.contentBase64)
      x = extractFileFeatures(Buffer.from(s.contentBase64, 'base64'), s.filename || '').vector;
    else if (s.event || s.record) x = extractEventFeatures(s.event || s.record).vector;
    if (!x) { console.error('skipping line without usable features'); continue; }
    addFeedback(kind, x, y as 0 | 1, `imported-dataset:${file}`, s.ref || '', '', { deferRetrain: true });
    imported++;
  }
}
console.log(`Imported ${imported} labeled sample(s). Training...`);
const cards = trainAll(noBootstrap ? { bootstrap: 'off' } : {});
for (const card of cards) {
  console.log(`\n${card.kind} ${card.version} — ${card.algorithm}`);
  console.log('  training composition:', JSON.stringify(card.training));
  console.log('  threshold:', card.threshold, ' bootstrap:', JSON.stringify(card.bootstrap));
  console.log('  test metrics:', JSON.stringify(card.holdoutMetrics));
  if (card.realHoldoutMetrics)
    console.log('  real-data holdout metrics:', JSON.stringify(card.realHoldoutMetrics));
  console.log('  notes:', card.notes);
}
fs.writeFileSync('neural-models.json', JSON.stringify(neuralStatus(), null, 2));
console.log('\nWrote neural-models.json (model cards + status).');

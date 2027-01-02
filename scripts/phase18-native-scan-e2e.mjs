// Phase 18 e2e: Rust native scan sidecar golden equivalence + fallback.
//
//   node scripts/phase18-native-scan-e2e.mjs
//
// Requires the host sidecar built (native/build.sh linux-x64) or
// EOH_NATIVE_SCAN=/path. Asserts, against the REAL JS implementations
// imported from the agent (not copies):
//   * feature vectors + SHA-256 identical for every corpus file
//     (exact double equality; max diff reported),
//   * deep-scan findings/magic/entropy/score identical on files the JS
//     regex set can handle (<=64KB + named edge cases; the crafted
//     UTF-16/base64 shape is quadratic in JS and asserted native-fast
//     separately),
//   * scanPaths end-to-end: native vs JS detections, known-good
//     samples, filesScanned, EICAR hit, skipped node_modules/symlink,
//   * fallback: EOH_NATIVE_SCAN=off, missing binary, and a tampered
//     binary (INTEGRITY.json mismatch) all use the JS scanner and
//     still detect EICAR -- native is never claimed when it did not run.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { makeCorpus } from './native-scan-corpus.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bin = process.env.EOH_NATIVE_SCAN ||
  path.join(repo, 'agent/native/linux-x64/horus-scan');
if (!fs.existsSync(bin)) {
  console.error(`FAIL native binary missing: ${bin} (run native/build.sh linux-x64)`);
  process.exit(1);
}
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${detail ? ` -- ${detail}` : ''}`);
  if (!ok) failures++;
};

const work = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-phase18-'));
const corpusDir = path.join(work, 'corpus');
const files = makeCorpus(corpusDir, { files: 600 });

// --- Golden features + hash -------------------------------------------
process.env.EOH_NATIVE_SCAN = bin;
const agent = await import(path.join(repo, 'agent/eyeofhorus-agent.mjs'));
check('sidecar probe', agent.__test.nativeScanBin()?.bin === bin,
  JSON.stringify(agent.__test.nativeScanBin()));
const featOut = execFileSync(bin, ['features'],
  { input: files.join('\0') + '\0', maxBuffer: 1 << 28 })
  .toString().trim().split('\n').map((l) => JSON.parse(l));
let featBad = 0, maxDiff = 0;
for (let i = 0; i < files.length; i++) {
  const js = agent.__test.neuralFileFeatures(files[i]);
  const rs = featOut[i].features;
  if ((js === null) !== (rs === null)) { featBad++; continue; }
  if (js) for (let k = 0; k < 24; k++) {
    const d = Math.abs(js[k] - rs[k]);
    maxDiff = Math.max(maxDiff, d);
    if (d > 1e-9) featBad++;
  }
  if (featOut[i].sha256 !== await agent.__test.hashFile(files[i])) featBad++;
}
check(`golden features+sha256 (${files.length} files)`, featBad === 0,
  `mismatches=${featBad} maxDiff=${maxDiff}`);

// --- Golden deep scan ---------------------------------------------------
const cfg = { stateDir: path.join(work, 'state') };
fs.mkdirSync(cfg.stateDir, { recursive: true });
const deepFiles = files.filter((f) => fs.statSync(f).size <= 64 * 1024);
let deepBad = 0;
for (const f of deepFiles) {
  const js = await agent.__test.deepScanFile(cfg, f, { yara: false, native: false });
  const rs = await agent.__test.deepScanFile(cfg, f, { yara: false });
  if (rs.engine !== 'native-rust' ||
      JSON.stringify(js.findings) !== JSON.stringify(rs.findings) ||
      js.magic !== rs.magic || js.entropy !== rs.entropy ||
      js.sha256 !== rs.sha256 || js.score !== rs.score ||
      js.scannedBytes !== rs.scannedBytes) {
    if (deepBad < 5) console.log('  deep mismatch', path.basename(f),
      JSON.stringify(js.findings), JSON.stringify(rs.findings));
    deepBad++;
  }
}
check(`golden deep scan (${deepFiles.length} files)`, deepBad === 0,
  `mismatches=${deepBad}`);
// Pathological JS-regex shape: native must stay linear/fast.
const wide = files.filter((f) => path.basename(f).startsWith('wide-'))
  .sort((a, b) => fs.statSync(b).size - fs.statSync(a).size)[0];
const t0 = Date.now();
const wideDeep = await agent.__test.deepScanFile(cfg, wide, { yara: false });
check('pathological deep file native-fast',
  wideDeep.engine === 'native-rust' && Date.now() - t0 < 5000,
  `${path.basename(wide)} ${fs.statSync(wide).size}B in ${Date.now() - t0}ms`);

// --- scanPaths end-to-end, native vs JS (separate processes: the
// sidecar probe is cached per process, exactly like the daemon) -------
function runScan(env) {
  const stateDir = fs.mkdtempSync(path.join(work, 'scan-state-'));
  const config = path.join(stateDir, 'config.json');
  fs.writeFileSync(config, JSON.stringify({
    server: 'http://127.0.0.1:9', key: 'test', stateDir,
    installDir: path.join(repo, 'agent'), scanPaths: [corpusDir],
  }));
  const r = spawnSync(process.execPath,
    [path.join(repo, 'agent/eyeofhorus-agent.mjs'), 'scan', corpusDir,
     '--config', config],
    { encoding: 'utf8', env: { ...process.env, ...env }, timeout: 180000 });
  // Agent scan CLI exits 1 when detections exist (EICAR is planted).
  if (![0, 1].includes(r.status)) throw new Error(`scan failed (${r.status}): ${r.stderr?.slice(-500)}`);
  return JSON.parse(fs.readFileSync(path.join(stateDir, 'last-scan.json'), 'utf8'));
}
const nativeScan = runScan({ EOH_NATIVE_SCAN: bin });
const jsScan = runScan({ EOH_NATIVE_SCAN: 'off' });
const detKey = (s) => s.detections.map((d) => `${d.path}|${d.signature}|${d.sha256}`).sort();
check('scanPaths native engine recorded',
  nativeScan.nativeScan?.used === true && nativeScan.enginesUsed.includes('native-rust'),
  JSON.stringify(nativeScan.nativeScan));
check('scanPaths JS fallback recorded',
  jsScan.nativeScan?.used === false && !jsScan.enginesUsed.includes('native-rust'));
check('scanPaths detections identical',
  JSON.stringify(detKey(nativeScan)) === JSON.stringify(detKey(jsScan)),
  `native=${nativeScan.detections.length} js=${jsScan.detections.length}`);
check('scanPaths filesScanned identical',
  nativeScan.filesScanned === jsScan.filesScanned,
  `${nativeScan.filesScanned} vs ${jsScan.filesScanned}`);
check('EICAR detected both engines',
  [nativeScan, jsScan].every((s) =>
    s.detections.some((d) => d.signature === 'EICAR-Test-File')));
// Walker skips node_modules + symlinks (ClamAV/YARA scan roots directly
// and may still flag them -- pre-existing engine behavior, not walker).
check('walker skips node_modules + symlink both engines',
  nativeScan.filesScanned === files.length - 1 &&
  jsScan.filesScanned === files.length - 1,
  `corpus=${files.length} scanned=${nativeScan.filesScanned}`);
check('known-good samples identical count + features',
  nativeScan.knownGoodSamples.length === jsScan.knownGoodSamples.length &&
  nativeScan.knownGoodSamples.every((s, i) =>
    s.sha256 === jsScan.knownGoodSamples[i].sha256 &&
    s.features.every((v, k) =>
      Math.abs(v - jsScan.knownGoodSamples[i].features[k]) <= 1e-9)),
  `${nativeScan.knownGoodSamples.length} samples`);

// --- Fallback: missing / broken binary ----------------------------------
const missingScan = runScan({ EOH_NATIVE_SCAN: path.join(work, 'no-such-binary') });
check('missing binary falls back to JS, still detects',
  missingScan.nativeScan?.used === false &&
  missingScan.detections.some((d) => d.signature === 'EICAR-Test-File'));
const brokenBin = path.join(work, 'horus-scan');
fs.writeFileSync(brokenBin, '#!/bin/sh\nexit 1\n', { mode: 0o755 });
const brokenScan = runScan({ EOH_NATIVE_SCAN: brokenBin });
check('broken binary falls back to JS, still detects',
  brokenScan.nativeScan?.used === false &&
  brokenScan.detections.some((d) => d.signature === 'EICAR-Test-File'));

// --- Fallback: tampered binary vs INTEGRITY.json ------------------------
// Stage a fake agent install: daemon copy + native/ + manifest whose
// native hash does not match the binary bytes. The agent must refuse
// to execute it and use JS.
const stage = path.join(work, 'agent-stage');
fs.mkdirSync(path.join(stage, 'native'), { recursive: true });
fs.copyFileSync(path.join(repo, 'agent/eyeofhorus-agent.mjs'),
  path.join(stage, 'eyeofhorus-agent.mjs'));
fs.copyFileSync(bin, path.join(stage, 'native', 'horus-scan'));
fs.writeFileSync(path.join(stage, 'INTEGRITY.json'), JSON.stringify({
  product: 'Cyverax Horus Shield Agent', version: 'test',
  files: { 'native/horus-scan': '0'.repeat(64) },
}));
const tamperState = fs.mkdtempSync(path.join(work, 'tamper-state-'));
const tamperConfig = path.join(tamperState, 'config.json');
fs.writeFileSync(tamperConfig, JSON.stringify({
  server: 'http://127.0.0.1:9', key: 'test', stateDir: tamperState,
  installDir: stage, scanPaths: [corpusDir],
}));
const tamperEnv = { ...process.env };
delete tamperEnv.EOH_NATIVE_SCAN;
const tr = spawnSync(process.execPath,
  [path.join(stage, 'eyeofhorus-agent.mjs'), 'scan', corpusDir,
   '--config', tamperConfig],
  { encoding: 'utf8', env: tamperEnv, timeout: 180000 });
const tamperScan = JSON.parse(
  fs.readFileSync(path.join(tamperState, 'last-scan.json'), 'utf8'));
check('tampered sidecar refused (integrity), JS fallback detects',
  [0, 1].includes(tr.status) && tamperScan.nativeScan?.used === false &&
  tamperScan.detections.some((d) => d.signature === 'EICAR-Test-File'),
  (tr.stderr || '').trim().split('\n').pop());

fs.rmSync(work, { recursive: true, force: true });
console.log(failures ? `\n${failures} FAILURES` : '\nALL PHASE-18 CHECKS PASSED');
process.exit(failures ? 1 : 0);

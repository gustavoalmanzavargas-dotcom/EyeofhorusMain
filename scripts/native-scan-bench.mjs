// Phase-18 benchmark: JS (agent implementations) vs Rust sidecar vs C
// kernel, on the deterministic corpus (scripts/native-scan-corpus.mjs).
//
//   node scripts/native-scan-bench.mjs [--files 3000] [--rounds 3]
//
// Workloads (the agent's real hot paths):
//   hash      walk + SHA-256 every file. JS = walkFiles + sequential
//             hashFile (what scanPaths did); Rust = horus-scan scan.
//   features  neuralFileFeatures for every file <=8MB. JS sequential;
//             Rust = one horus-scan features batch. C = native/bench
//             kernel (hash+entropy+strings+needles only -- a lower
//             bound on C cost, see c_scan.c header).
//   deep      deepScanFile string rules on files <=64KB (the JS regex
//             set is quadratic on a crafted UTF-16/base64 shape in the
//             full corpus; that case is timed separately with a cap).
// Medians of N rounds are reported. Corpus generation is not timed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { makeCorpus } from './native-scan-corpus.mjs';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? Number(args[i + 1]) : dflt;
};
const N_FILES = opt('files', 3000);
const ROUNDS = opt('rounds', 3);
const bin = process.env.EOH_NATIVE_SCAN ||
  path.join(repo, 'agent/native/linux-x64/horus-scan');
if (!fs.existsSync(bin)) {
  console.error(`native binary missing: ${bin} (build: native/build.sh linux-x64)`);
  process.exit(2);
}
process.env.EOH_NATIVE_SCAN = bin;
const agent = await import(path.join(repo, 'agent/eyeofhorus-agent.mjs'));

const dir = fs.mkdtempSync(path.join(repo, '.eoh-bench-'));
const files = makeCorpus(dir, { files: N_FILES });
const totalBytes = files.reduce((a, f) => a + fs.statSync(f).size, 0);
const featureFiles = files.filter((f) => fs.statSync(f).size <= 8 * 1024 * 1024);
const deepAll = files.filter((f) => fs.statSync(f).size <= 64 * 1024);
const deepStride = Math.max(1, Math.floor(deepAll.length / 400));
const deepFiles = deepAll.filter((_, i) => i % deepStride === 0).slice(0, 400);
console.log(`corpus: ${files.length} files, ${(totalBytes / 1048576).toFixed(1)} MiB, ` +
  `features ${featureFiles.length}, deep ${deepFiles.length}, ` +
  `cpus ${os.cpus().length}, rounds ${ROUNDS}`);

const median = (xs) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)];
async function bench(name, fn) {
  const times = [];
  for (let r = 0; r < ROUNDS; r++) {
    const t0 = performance.now();
    await fn();
    times.push(performance.now() - t0);
  }
  const med = median(times);
  console.log(`${name.padEnd(28)} ${med.toFixed(0).padStart(8)} ms  ` +
    `(rounds: ${times.map((t) => t.toFixed(0)).join(', ')})`);
  return med;
}
const cfg = { stateDir: dir };

// Warm page cache.
execFileSync(bin, ['scan', '--max-files', '1000000', '--', dir], { maxBuffer: 1 << 28 });

const jsHash = await bench('hash JS sequential', async () => {
  const { files: walked } = await agent.__test.walkFiles([dir], cfg, 1000000);
  for (const f of walked) await agent.__test.hashFile(f).catch(() => {});
});
const rsHash = await bench('hash Rust sidecar', () => {
  execFileSync(bin, ['scan', '--max-files', '1000000', '--', dir], { maxBuffer: 1 << 28 });
});
console.log(`  -> Rust ${(jsHash / rsHash).toFixed(1)}x faster`);

const jsFeat = await bench('features JS sequential', () => {
  for (const f of featureFiles) agent.__test.neuralFileFeatures(f);
});
const rsFeat = await bench('features Rust sidecar', () => {
  execFileSync(bin, ['features'],
    { input: featureFiles.join('\0') + '\0', maxBuffer: 1 << 28 });
});
console.log(`  -> Rust ${(jsFeat / rsFeat).toFixed(1)}x faster`);

// C kernel (compiled on the fly; lower-bound workload, see header).
const cBin = path.join(dir, 'c_scan');
const cc = spawnSync('gcc', ['-O3', '-march=native', '-o', cBin,
  path.join(repo, 'native/bench/c_scan.c'), '-lcrypto', '-lm', '-lpthread'],
  { encoding: 'utf8' });
if (cc.status === 0) {
  for (const t of [1, Math.min(8, os.cpus().length)]) {
    const cTime = await bench(`features C kernel (${t} thr)`, () => {
      execFileSync(cBin, [String(t), ...featureFiles], { maxBuffer: 1 << 26 });
    });
    console.log(`  -> C kernel vs full Rust: ${(rsFeat / cTime).toFixed(2)}x ` +
      `(>1 means C kernel faster despite doing less work)`);
  }
} else {
  console.log('C kernel: gcc/OpenSSL unavailable, skipped\n' + cc.stderr);
}

const jsDeep = await bench('deep JS (<=64KB files)', async () => {
  for (const f of deepFiles) await agent.__test.deepScanFile(cfg, f, { yara: false, native: false });
});
const rsDeep = await bench('deep Rust (<=64KB, batch proc)', () => {
  // One process per file is the agent's real deep-scan shape.
  for (const f of deepFiles) execFileSync(bin, ['deep', '--cap', '8388608', '--', f]);
});
console.log(`  -> Rust ${(jsDeep / rsDeep).toFixed(1)}x faster (incl. process spawn per file)`);

// Pathological JS regex case: UTF-16 file with a long base64-class run
// and a keyword before it. JS is quadratic here; Rust is linear.
const wide = files.filter((f) => path.basename(f).startsWith('wide-'))
  .sort((a, b) => fs.statSync(b).size - fs.statSync(a).size)[0];
if (wide) {
  const t0 = performance.now();
  execFileSync(bin, ['deep', '--cap', '8388608', '--', wide]);
  console.log(`pathological deep ${path.basename(wide)} ` +
    `(${(fs.statSync(wide).size / 1024).toFixed(0)} KiB): Rust ${(performance.now() - t0).toFixed(0)} ms; ` +
    'JS regex version measured separately (quadratic, >60s on this corpus shape)');
}
fs.rmSync(dir, { recursive: true, force: true });

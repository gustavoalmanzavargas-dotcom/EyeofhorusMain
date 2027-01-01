// Phase 67: Oracle local-model catalog + resource tiers.
//
// Oracle basic (deterministic extractive, server/oracle.ts) is always
// available. An operator may additionally download ONE pinned GGUF model
// from the catalog below and run it locally with a bundled llama.cpp
// llama-server sidecar (localhost only, random internal API key):
//   GPU with enough free VRAM  -> tier "gpu"  (full offload, verified)
//   else enough system RAM     -> tier "ram"  (CPU inference)
//   else                       -> tier "basic" (honest fallback, reason shown)
// Advanced status is claimed only after the sidecar loads the model and
// answers a real completion probe; GPU is claimed only when the runtime
// log shows layers actually offloaded. Models are never bundled or
// redistributed by Horus: the operator downloads them from the pinned
// upstream revision, SHA-256 verified, after seeing the license. Models
// under non-permissive terms (Llama Community License, Gemma Terms of
// Use) additionally require explicit operator acceptance, recorded with
// who/when, before download is allowed.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, execFile, type ChildProcess } from 'node:child_process';

export type OracleTier = 'basic' | 'gpu' | 'ram';
export type OracleMode = 'auto' | 'basic' | 'gpu' | 'ram';

export interface OracleModel {
  id: string; family: string; name: string; paramsB: number;
  quant: string; repo: string; revision: string; file: string;
  bytes: number; sha256: string;
  license: string; licenseUrl: string; licenseClass: 'permissive' | 'acceptance-required';
  licenseNotes: string; attribution?: string;
  contextTokens: number; // context Horus runs it with (capped, not native max)
  minFreeVramGiB: number; // gate at the Horus context size, incl. margin
  minTotalRamGiB: number; minAvailableRamGiB: number;
  recommended?: boolean; notes: string;
}

const GIB = 1024 ** 3;
// Gates: weights + KV(8K, q8 where supported) + runtime buffers + ~15%
// margin, and (RAM tier) headroom for Horus + PostgreSQL. Estimates are
// labelled as gates, never as measured usage; the load probe decides.
export const ORACLE_MODELS: OracleModel[] = [
  { id: 'qwen3-4b', family: 'Qwen', name: 'Qwen3 4B', paramsB: 4.0, quant: 'Q4_K_M',
    repo: 'Qwen/Qwen3-4B-GGUF', revision: 'bc640142c66e1fdd12af0bd68f40445458f3869b',
    file: 'Qwen3-4B-Q4_K_M.gguf', bytes: 2497280256,
    sha256: '7485fe6f11af29433bc51cab58009521f205840f5b4ae3a32fa7f92e8534fdf5',
    license: 'Apache-2.0', licenseUrl: 'https://www.apache.org/licenses/LICENSE-2.0',
    licenseClass: 'permissive',
    licenseNotes: 'Permissive. Commercial use allowed; keep license/NOTICE with any redistribution (Horus does not redistribute the weights).',
    contextTokens: 8192, minFreeVramGiB: 6, minTotalRamGiB: 12, minAvailableRamGiB: 6,
    recommended: true,
    notes: 'Default recommendation: official Qwen GGUF, strong instruction following for its size.' },
  { id: 'qwen3-8b', family: 'Qwen', name: 'Qwen3 8B', paramsB: 8.2, quant: 'Q4_K_M',
    repo: 'Qwen/Qwen3-8B-GGUF', revision: '7c41481f57cb95916b40956ab2f0b139b296d974',
    file: 'Qwen3-8B-Q4_K_M.gguf', bytes: 5027783488,
    sha256: 'd98cdcbd03e17ce47681435b5150e34c1417f50b5c0019dd560e4882c5745785',
    license: 'Apache-2.0', licenseUrl: 'https://www.apache.org/licenses/LICENSE-2.0',
    licenseClass: 'permissive',
    licenseNotes: 'Permissive. Commercial use allowed; keep license/NOTICE with any redistribution.',
    contextTokens: 8192, minFreeVramGiB: 8, minTotalRamGiB: 16, minAvailableRamGiB: 9,
    notes: 'Best quality in the catalog; needs a real GPU or a large-RAM host. Slow on CPU.' },
  { id: 'llama-3.2-3b', family: 'Llama', name: 'Llama 3.2 3B Instruct', paramsB: 3.2, quant: 'Q4_K_M',
    repo: 'bartowski/Llama-3.2-3B-Instruct-GGUF', revision: '5ab33fa94d1d04e903623ae72c95d1696f09f9e8',
    file: 'Llama-3.2-3B-Instruct-Q4_K_M.gguf', bytes: 2019377696,
    sha256: '6c1a2b41161032677be168d354123594c0e6e67d2b9227c84f296ad037c728ff',
    license: 'Llama 3.2 Community License',
    licenseUrl: 'https://huggingface.co/meta-llama/Llama-3.2-3B-Instruct/blob/main/LICENSE.txt',
    licenseClass: 'acceptance-required',
    licenseNotes: 'Commercial use allowed under the Llama 3.2 Community License and Acceptable Use Policy, EXCEPT organizations with >700M monthly active users on the release date need a separate Meta license. Redistribution must include the license, a Notice file, and "Built with Llama" display. Operator must accept before download.',
    attribution: 'Built with Llama. Llama 3.2 is licensed under the Llama 3.2 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved.',
    contextTokens: 8192, minFreeVramGiB: 5, minTotalRamGiB: 10, minAvailableRamGiB: 5,
    notes: 'Smallest catalog model; good fit for modest GPUs / RAM.' },
  { id: 'mistral-7b', family: 'Mistral', name: 'Mistral 7B Instruct v0.3', paramsB: 7.2, quant: 'Q4_K_M',
    repo: 'bartowski/Mistral-7B-Instruct-v0.3-GGUF', revision: '61fd4167fff3ab01ee1cfe0da183fa27a944db48',
    file: 'Mistral-7B-Instruct-v0.3-Q4_K_M.gguf', bytes: 4372812000,
    sha256: '1270d22c0fbb3d092fb725d4d96c457b7b687a5f5a715abe1e818da303e562b6',
    license: 'Apache-2.0', licenseUrl: 'https://www.apache.org/licenses/LICENSE-2.0',
    licenseClass: 'permissive',
    licenseNotes: 'Permissive (Mistral AI open weights). Commercial use allowed; keep license/NOTICE with any redistribution.',
    contextTokens: 8192, minFreeVramGiB: 7, minTotalRamGiB: 16, minAvailableRamGiB: 8,
    notes: 'Proven 7B instruct model with function-calling training; GGUF quant by bartowski of the official Mistral weights.' },
  { id: 'gemma-3-4b', family: 'Gemma', name: 'Gemma 3 4B IT', paramsB: 4.3, quant: 'Q4_K_M',
    repo: 'bartowski/google_gemma-3-4b-it-GGUF', revision: '71506238f970075ca85125cd749c28b1b0eee84e',
    file: 'google_gemma-3-4b-it-Q4_K_M.gguf', bytes: 2489758112,
    sha256: '4996030242583a40aa151ff93f49ed787ac8c25e4120c3ae4588b2e2a7d1ae94',
    license: 'Gemma Terms of Use', licenseUrl: 'https://ai.google.dev/gemma/terms',
    licenseClass: 'acceptance-required',
    licenseNotes: 'Commercial use allowed under the Gemma Terms of Use plus the Gemma Prohibited Use Policy (incorporated by reference). Redistribution of the model or derivatives must pass the use restrictions on, include the terms and a Notice. Google may update the terms. Operator must accept before download. Text-only in Horus (no vision projector).',
    contextTokens: 8192, minFreeVramGiB: 6, minTotalRamGiB: 12, minAvailableRamGiB: 6,
    notes: 'Google Gemma 3 instruction model, GGUF quant by bartowski of the official weights.' },
  { id: 'phi-4-mini', family: 'Phi', name: 'Phi-4 Mini Instruct', paramsB: 3.8, quant: 'Q4_K_M',
    repo: 'unsloth/Phi-4-mini-instruct-GGUF', revision: '78eb92a46fc37e6b524df991ed9aca9bc6aa7b80',
    file: 'Phi-4-mini-instruct-Q4_K_M.gguf', bytes: 2491874272,
    sha256: '88c00229914083cd112853aab84ed51b87bdf6b9ce42f532d8c85c7c63b1730a',
    license: 'MIT', licenseUrl: 'https://opensource.org/license/mit',
    licenseClass: 'permissive',
    licenseNotes: 'Permissive (Microsoft Phi-4-mini). Commercial use allowed; keep the copyright/license notice with any redistribution.',
    contextTokens: 8192, minFreeVramGiB: 6, minTotalRamGiB: 12, minAvailableRamGiB: 6,
    notes: 'Microsoft small model, strong reasoning for its size; GGUF quant by unsloth of the official weights.' },
  { id: 'smollm3-3b', family: 'SmolLM', name: 'SmolLM3 3B', paramsB: 3.1, quant: 'Q4_K_M',
    repo: 'ggml-org/SmolLM3-3B-GGUF', revision: '4965cb60b150737b68a0408c36aeefb65078f894',
    file: 'SmolLM3-Q4_K_M.gguf', bytes: 1915305312,
    sha256: '8334b850b7bd46238c16b0c550df2138f0889bf433809008cc17a8b05761863e',
    license: 'Apache-2.0', licenseUrl: 'https://www.apache.org/licenses/LICENSE-2.0',
    licenseClass: 'permissive',
    licenseNotes: 'Permissive (Hugging Face SmolLM3). Commercial use allowed; keep license/NOTICE with any redistribution.',
    contextTokens: 8192, minFreeVramGiB: 5, minTotalRamGiB: 10, minAvailableRamGiB: 5,
    notes: 'Fully open training recipe; llama.cpp project GGUF conversion. Lightest permissive option.' },
];
export const oracleModelById = (id: string) => ORACLE_MODELS.find((m) => m.id === id) || null;
export const modelDownloadUrl = (m: OracleModel) =>
  `https://huggingface.co/${m.repo}/resolve/${m.revision}/${m.file}`;

export interface OracleAiConfig {
  mode: OracleMode; modelId: string;
  acceptedLicenses: Record<string, { by: string; at: string; license: string }>;
  autoDownload: boolean;
}
export const defaultOracleAiConfig = (): OracleAiConfig => ({
  mode: (['auto', 'basic', 'gpu', 'ram'].includes(process.env.ORACLE_AI_MODE || '')
    ? process.env.ORACLE_AI_MODE : 'auto') as OracleMode,
  modelId: oracleModelById(process.env.ORACLE_AI_MODEL || '')?.id || 'qwen3-4b',
  acceptedLicenses: {},
  autoDownload: /^(1|true|yes)$/i.test(process.env.ORACLE_AI_DOWNLOAD || ''),
});

export interface GpuInfo { name: string; backend: string; vramTotalBytes: number; vramFreeBytes: number; driver?: string }
export interface ResourceInfo {
  ramTotalBytes: number; ramAvailableBytes: number; cgroupLimitBytes: number | null;
  cpuCores: number; diskFreeBytes: number | null; gpus: GpuInfo[]; checkedAt: string;
}

function readCgroupLimit(): number | null {
  for (const p of ['/sys/fs/cgroup/memory.max', '/sys/fs/cgroup/memory/memory.limit_in_bytes']) {
    try {
      const v = fs.readFileSync(p, 'utf8').trim();
      if (v && v !== 'max') { const n = Number(v); if (Number.isFinite(n) && n > 0 && n < 2 ** 62) return n; }
    } catch { /* not in a cgroup */ }
  }
  return null;
}
function memAvailable(): number {
  try {
    const m = /MemAvailable:\s+(\d+)\s+kB/.exec(fs.readFileSync('/proc/meminfo', 'utf8'));
    if (m) return Number(m[1]) * 1024;
  } catch { /* non-linux */ }
  return os.freemem();
}
const run = (cmd: string, args: string[], timeout = 4000) => new Promise<string>((resolve) => {
  execFile(cmd, args, { timeout }, (err, stdout) => resolve(err ? '' : String(stdout || '')));
});

export async function detectResources(modelDir: string): Promise<ResourceInfo> {
  const gpus: GpuInfo[] = [];
  const nv = await run('nvidia-smi',
    ['--query-gpu=name,memory.total,memory.free,driver_version', '--format=csv,noheader,nounits']);
  for (const line of nv.split('\n').map((s) => s.trim()).filter(Boolean)) {
    const [name, total, free, driver] = line.split(',').map((s) => s.trim());
    if (name && Number(total) > 0) gpus.push({ name, backend: 'nvidia',
      vramTotalBytes: Number(total) * 1024 * 1024,
      vramFreeBytes: Number(free) * 1024 * 1024, driver });
  }
  if (!gpus.length) {
    const amd = await run('rocm-smi', ['--showproductname', '--showmeminfo', 'vram', '--json']);
    try {
      const j = JSON.parse(amd || '{}');
      for (const card of Object.values<any>(j)) {
        const total = Number(card['VRAM Total Memory (B)'] || 0);
        const used = Number(card['VRAM Total Used Memory (B)'] || 0);
        if (total > 0) gpus.push({ name: String(card['Card Series'] || card['Card Model'] || 'AMD GPU'),
          backend: 'amd-rocm', vramTotalBytes: total, vramFreeBytes: Math.max(0, total - used) });
      }
    } catch { /* no ROCm */ }
  }
  let diskFreeBytes: number | null = null;
  try { const s = fs.statfsSync(modelDir); diskFreeBytes = s.bavail * s.bsize; } catch { /* unknown */ }
  const cgroup = readCgroupLimit();
  const hostTotal = os.totalmem();
  return {
    ramTotalBytes: cgroup ? Math.min(hostTotal, cgroup) : hostTotal,
    ramAvailableBytes: Math.min(memAvailable(), cgroup ?? Number.MAX_SAFE_INTEGER),
    cgroupLimitBytes: cgroup, cpuCores: os.cpus().length,
    diskFreeBytes, gpus, checkedAt: new Date().toISOString(),
  };
}

export interface TierDecision {
  tier: OracleTier; reason: string;
  gpuEligible: boolean; ramEligible: boolean;
  gpuReason: string; ramReason: string;
}
/** Pure tier gate (unit-tested by the phase67 matrix). GPU first, then
 *  RAM, else basic. A forced mode that fails its gate falls back and
 *  says so -- it never claims the forced tier. */
export function selectTier(model: OracleModel, r: ResourceInfo, mode: OracleMode): TierDecision {
  const bestGpu = [...r.gpus].sort((a, b) => b.vramFreeBytes - a.vramFreeBytes)[0];
  const gpuEligible = !!bestGpu && bestGpu.vramFreeBytes >= model.minFreeVramGiB * GIB;
  const gpuReason = !bestGpu ? 'no GPU detected (nvidia-smi/rocm-smi found none)'
    : gpuEligible ? `${bestGpu.name}: ${(bestGpu.vramFreeBytes / GIB).toFixed(1)} GiB VRAM free >= ${model.minFreeVramGiB} GiB gate`
    : `${bestGpu.name}: ${(bestGpu.vramFreeBytes / GIB).toFixed(1)} GiB VRAM free < ${model.minFreeVramGiB} GiB gate for ${model.name}`;
  const ramEligible = r.ramTotalBytes >= model.minTotalRamGiB * GIB
    && r.ramAvailableBytes >= model.minAvailableRamGiB * GIB;
  const ramReason = ramEligible
    ? `${(r.ramTotalBytes / GIB).toFixed(1)} GiB RAM total, ${(r.ramAvailableBytes / GIB).toFixed(1)} GiB available (gates ${model.minTotalRamGiB}/${model.minAvailableRamGiB} GiB)`
    : `${(r.ramTotalBytes / GIB).toFixed(1)} GiB RAM total / ${(r.ramAvailableBytes / GIB).toFixed(1)} GiB available below gates ${model.minTotalRamGiB}/${model.minAvailableRamGiB} GiB for ${model.name}${r.cgroupLimitBytes ? ' (cgroup limit applied)' : ''}`;
  const base = { gpuEligible, ramEligible, gpuReason, ramReason };
  if (mode === 'basic') return { ...base, tier: 'basic', reason: 'operator set Oracle AI mode to basic' };
  if (mode === 'gpu') return gpuEligible
    ? { ...base, tier: 'gpu', reason: `forced GPU: ${gpuReason}` }
    : { ...base, tier: 'basic', reason: `forced GPU unavailable (${gpuReason}); basic Oracle active` };
  if (mode === 'ram') return ramEligible
    ? { ...base, tier: 'ram', reason: `forced RAM: ${ramReason}` }
    : { ...base, tier: 'basic', reason: `forced RAM unavailable (${ramReason}); basic Oracle active` };
  if (gpuEligible) return { ...base, tier: 'gpu', reason: gpuReason };
  if (ramEligible) return { ...base, tier: 'ram', reason: `GPU: ${gpuReason}. RAM: ${ramReason}` };
  return { ...base, tier: 'basic', reason: `GPU: ${gpuReason}. RAM: ${ramReason}. Basic Oracle active.` };
}

// --- model files on disk ---------------------------------------------------
export const oracleModelDir = () => process.env.ORACLE_MODEL_DIR
  || path.join(process.cwd(), 'data', 'oracle-models');
export const modelFilePath = (m: OracleModel) => path.join(oracleModelDir(), m.file);

export async function sha256File(file: string): Promise<string> {
  const hash = crypto.createHash('sha256');
  await new Promise<void>((resolve, reject) => {
    const s = fs.createReadStream(file);
    s.on('data', (d) => hash.update(d)); s.on('end', resolve); s.on('error', reject);
  });
  return hash.digest('hex');
}

export interface DownloadState {
  modelId: string; state: 'idle' | 'downloading' | 'verifying' | 'done' | 'failed';
  receivedBytes: number; totalBytes: number; error?: string; startedAt?: string; finishedAt?: string;
}
let download: DownloadState | null = null;
export const downloadState = () => download;

/** Resumable, checksum-verified, atomic model download. Failure leaves
 *  any previous model and basic Oracle untouched. */
export async function downloadModel(model: OracleModel): Promise<DownloadState> {
  if (download?.state === 'downloading' || download?.state === 'verifying')
    throw new Error(`A model download is already in progress (${download.modelId})`);
  const dir = oracleModelDir();
  fs.mkdirSync(dir, { recursive: true });
  const resources = await detectResources(dir);
  if (resources.diskFreeBytes !== null
      && resources.diskFreeBytes < model.bytes + 512 * 1024 * 1024)
    throw new Error(`Not enough free disk for ${model.name}: need ${(model.bytes / GIB).toFixed(2)} GiB + headroom, have ${(resources.diskFreeBytes / GIB).toFixed(2)} GiB`);
  const dest = modelFilePath(model);
  const part = `${dest}.part`;
  download = { modelId: model.id, state: 'downloading', receivedBytes: 0,
    totalBytes: model.bytes, startedAt: new Date().toISOString() };
  try {
    let offset = 0;
    try { offset = fs.statSync(part).size; if (offset > model.bytes) { fs.rmSync(part); offset = 0; } } catch { /* fresh */ }
    const res = await fetch(modelDownloadUrl(model), {
      headers: offset ? { Range: `bytes=${offset}-` } : {},
      redirect: 'follow',
    });
    if (res.status === 200 && offset) { offset = 0; fs.rmSync(part, { force: true }); }
    if (!res.ok || !res.body) throw new Error(`Download failed: HTTP ${res.status} from pinned upstream`);
    download.receivedBytes = offset;
    const out = fs.createWriteStream(part, { flags: offset ? 'a' : 'w' });
    const reader = (res.body as any).getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      download.receivedBytes += value.length;
      if (download.receivedBytes > model.bytes + 1024 * 1024)
        throw new Error('Download exceeded pinned size; aborting');
      if (!out.write(value)) await new Promise<void>((r) => out.once('drain', () => r()));
    }
    await new Promise<void>((resolve, reject) => out.end((e: any) => e ? reject(e) : resolve()));
    const size = fs.statSync(part).size;
    if (size !== model.bytes)
      throw new Error(`Size mismatch: got ${size} bytes, pinned ${model.bytes} (partial file kept for resume)`);
    download.state = 'verifying';
    const sha = await sha256File(part);
    if (sha !== model.sha256) {
      fs.rmSync(part, { force: true });
      throw new Error(`SHA-256 mismatch for ${model.file}: got ${sha}, pinned ${model.sha256}. File deleted; basic Oracle unaffected.`);
    }
    fs.renameSync(part, dest);
    download = { ...download, state: 'done', receivedBytes: model.bytes,
      finishedAt: new Date().toISOString() };
    return download;
  } catch (e: any) {
    download = { ...(download as DownloadState), state: 'failed',
      error: String(e?.message || e), finishedAt: new Date().toISOString() };
    throw e;
  }
}

// --- llama-server sidecar ----------------------------------------------------
function llamaBinary(tier: OracleTier): string | null {
  const exe = process.platform === 'win32' ? 'llama-server.exe' : 'llama-server';
  const roots = [process.env.ORACLE_LLAMA_DIR || '',
    path.join(process.cwd(), 'runtime', 'llama'),
    path.join(process.cwd(), '..', 'runtime', 'llama'),
    path.join(process.cwd(), 'vendor', 'llama')].filter(Boolean);
  const variants = tier === 'gpu' ? ['vulkan', 'cuda', 'cpu', ''] : ['cpu', 'vulkan', ''];
  for (const root of roots) for (const v of variants) {
    const p = v ? path.join(root, v, exe) : path.join(root, exe);
    try { fs.accessSync(p, fs.constants.X_OK); return p; } catch { /* next */ }
  }
  return null;
}

interface Sidecar {
  proc: ChildProcess; port: number; apiKey: string; modelId: string;
  tier: OracleTier; offloadedLayers: number | null; totalLayers: number | null;
  backend: string; startedAt: string; logTail: string;
}
let sidecar: Sidecar | null = null;
let sidecarError: string | null = null;
let probe: { ok: boolean; at: string; latencyMs?: number; error?: string } | null = null;
let failures = 0; let circuitOpenUntil = 0;
export const oracleMetrics = { requests: 0, fallbacks: 0, lastLatencyMs: null as number | null,
  lastTokensPerSec: null as number | null, queueDepth: 0 };
let queue: Promise<unknown> = Promise.resolve();
const MAX_QUEUE = 8;

export function stopSidecar() {
  if (sidecar) { try { sidecar.proc.kill('SIGTERM'); } catch { /* gone */ } sidecar = null; }
  probe = null;
}

async function waitHealth(port: number, apiKey: string, timeoutMs: number): Promise<boolean> {
  const until = Date.now() + timeoutMs;
  while (Date.now() < until) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/health`,
        { headers: { Authorization: `Bearer ${apiKey}` }, signal: AbortSignal.timeout(2000) });
      if (r.ok) return true;
    } catch { /* loading */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  return false;
}

/** Start (or reuse) the sidecar for the decided tier and prove it with a
 *  real completion. Returns honest status; never throws to callers. */
export async function ensureSidecar(model: OracleModel, tier: OracleTier): Promise<{
  ready: boolean; error?: string; offloadedLayers?: number | null; backend?: string;
}> {
  if (tier === 'basic') return { ready: false, error: 'basic tier' };
  if (sidecar && sidecar.modelId === model.id && sidecar.tier === tier && probe?.ok)
    return { ready: true, offloadedLayers: sidecar.offloadedLayers, backend: sidecar.backend };
  if (Date.now() < circuitOpenUntil)
    return { ready: false, error: `circuit breaker open after ${failures} sidecar failures; basic Oracle active until ${new Date(circuitOpenUntil).toISOString()}` };
  const bin = llamaBinary(tier);
  if (!bin) {
    sidecarError = 'llama-server runtime not installed (bundled runtime missing); basic Oracle active';
    return { ready: false, error: sidecarError };
  }
  const file = modelFilePath(model);
  if (!fs.existsSync(file) || fs.statSync(file).size !== model.bytes) {
    sidecarError = `${model.name} is not downloaded yet; basic Oracle active`;
    return { ready: false, error: sidecarError };
  }
  stopSidecar();
  const port = 20000 + Math.floor(Math.random() * 20000);
  const apiKey = crypto.randomBytes(24).toString('base64url');
  const threads = Math.max(1, Math.min(8, os.cpus().length - 2));
  const args = ['-m', file, '--host', '127.0.0.1', '--port', String(port),
    '--api-key', apiKey, '-c', String(model.contextTokens),
    '--parallel', '1', '-t', String(threads),
    '--cache-type-k', 'q8_0', '--cache-type-v', 'q8_0',
    ...(tier === 'gpu' ? ['-ngl', '999'] : ['-ngl', '0'])];
  try {
    const proc = spawn(bin, args, { stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, LD_LIBRARY_PATH: [path.dirname(bin), process.env.LD_LIBRARY_PATH || ''].join(':') } });
    const sc: Sidecar = { proc, port, apiKey, modelId: model.id, tier,
      offloadedLayers: null, totalLayers: null,
      backend: tier === 'gpu' ? 'gpu (verifying)' : 'cpu',
      startedAt: new Date().toISOString(), logTail: '' };
    const onData = (d: Buffer) => {
      sc.logTail = (sc.logTail + d.toString()).slice(-8000);
      const m = /offloaded (\d+)\/(\d+) layers to GPU/.exec(sc.logTail);
      if (m) { sc.offloadedLayers = Number(m[1]); sc.totalLayers = Number(m[2]); }
      const b = /(CUDA|Vulkan|ROCm|Metal|SYCL)0?\s*:/.exec(sc.logTail);
      if (b && tier === 'gpu') sc.backend = b[1].toLowerCase();
    };
    proc.stdout?.on('data', onData); proc.stderr?.on('data', onData);
    proc.on('exit', () => { if (sidecar === sc) { sidecar = null; probe = null; } });
    sidecar = sc;
    if (!await waitHealth(port, apiKey, 120000))
      throw new Error(`llama-server did not become healthy: ${sc.logTail.slice(-400)}`);
    if (tier === 'gpu' && !(sc.offloadedLayers && sc.offloadedLayers > 0))
      throw new Error('GPU tier requested but runtime offloaded 0 layers; refusing to claim GPU');
    const t0 = Date.now();
    const reply = await completionRaw(sc, [{ role: 'user', content: 'Reply with the single word: ready' }], 8, 60000);
    if (!reply.text.trim()) throw new Error('completion probe returned empty text');
    probe = { ok: true, at: new Date().toISOString(), latencyMs: Date.now() - t0 };
    failures = 0; sidecarError = null;
    return { ready: true, offloadedLayers: sc.offloadedLayers, backend: sc.backend };
  } catch (e: any) {
    failures += 1;
    if (failures >= 3) circuitOpenUntil = Date.now() + 5 * 60000;
    sidecarError = String(e?.message || e);
    probe = { ok: false, at: new Date().toISOString(), error: sidecarError };
    stopSidecar();
    return { ready: false, error: sidecarError };
  }
}

async function completionRaw(sc: Sidecar, messages: any[], maxTokens: number, timeoutMs: number) {
  const t0 = Date.now();
  const r = await fetch(`http://127.0.0.1:${sc.port}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${sc.apiKey}` },
    body: JSON.stringify({ messages, max_tokens: maxTokens, temperature: 0.2,
      stream: false, chat_template_kwargs: { enable_thinking: false } }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!r.ok) throw new Error(`llama-server HTTP ${r.status}`);
  const j: any = await r.json();
  const text = String(j.choices?.[0]?.message?.content || '')
    .replace(/<think>[\s\S]*?<\/think>/g, '').trim();
  const completionTokens = Number(j.usage?.completion_tokens) || null;
  const latencyMs = Date.now() - t0;
  return { text, latencyMs, completionTokens,
    tokensPerSec: completionTokens ? Math.round(completionTokens / (latencyMs / 1000) * 10) / 10 : null };
}

/** Bounded-queue completion; throws on timeout/failure so callers fall
 *  back to basic Oracle and record the fallback. */
export async function oracleComplete(messages: any[], maxTokens = 700): Promise<{
  text: string; latencyMs: number; tokensPerSec: number | null; modelId: string; tier: OracleTier;
}> {
  if (!sidecar || !probe?.ok) throw new Error(sidecarError || 'local model not ready');
  if (oracleMetrics.queueDepth >= MAX_QUEUE) throw new Error('Oracle queue full; basic fallback');
  oracleMetrics.queueDepth += 1;
  const runJob = queue.then(async () => {
    if (!sidecar) throw new Error('local model stopped');
    const out = await completionRaw(sidecar, messages, maxTokens, 90000);
    oracleMetrics.requests += 1;
    oracleMetrics.lastLatencyMs = out.latencyMs;
    oracleMetrics.lastTokensPerSec = out.tokensPerSec;
    return { ...out, modelId: sidecar.modelId, tier: sidecar.tier };
  });
  queue = runJob.catch(() => undefined);
  try { return await runJob; }
  catch (e) { oracleMetrics.fallbacks += 1; throw e; }
  finally { oracleMetrics.queueDepth -= 1; }
}

export function redactSecrets(text: string): string {
  return text
    .replace(/(api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*\S+/gi, '$1=[redacted]')
    .replace(/Bearer\s+[A-Za-z0-9._-]{12,}/g, 'Bearer [redacted]')
    .replace(/\b(sk|ghp|github_pat|xox[bap])[-_][A-Za-z0-9_-]{10,}/g, '[redacted]');
}

export async function oracleAiStatus(config: OracleAiConfig) {
  const model = oracleModelById(config.modelId) || ORACLE_MODELS[0];
  const dir = oracleModelDir();
  fs.mkdirSync(dir, { recursive: true });
  const resources = await detectResources(dir);
  const decision = selectTier(model, resources, config.mode);
  const file = modelFilePath(model);
  const downloaded = fs.existsSync(file) && fs.statSync(file).size === model.bytes;
  const licenseAccepted = model.licenseClass === 'permissive'
    || !!config.acceptedLicenses[model.id];
  const runtimeInstalled = !!llamaBinary(decision.tier === 'basic' ? 'ram' : decision.tier);
  const ready = !!sidecar && sidecar.modelId === model.id && !!probe?.ok;
  const activeTier: OracleTier = ready && sidecar ? sidecar.tier : 'basic';
  return {
    mode: config.mode, selectedModelId: model.id,
    tier: activeTier, decidedTier: decision.tier,
    tierLabel: activeTier === 'gpu' ? `Oracle: ${model.name} · GPU`
      : activeTier === 'ram' ? `Oracle: ${model.name} · RAM`
      : download?.state === 'downloading' ? 'Oracle: model downloading… — basic active'
      : 'Oracle: Basic',
    reason: ready ? decision.reason
      : decision.tier === 'basic' ? decision.reason
      : !licenseAccepted ? `${model.license} acceptance required before download; basic Oracle active`
      : !downloaded ? `${decision.reason}. ${model.name} not downloaded yet; basic Oracle active until download + probe succeed.`
      : !runtimeInstalled ? 'llama-server runtime not installed; basic Oracle active'
      : sidecarError ? `local model failed (${sidecarError}); basic Oracle active`
      : `${decision.reason}. Local model not started yet; basic Oracle active.`,
    decision, resources, runtimeInstalled,
    model: { ...model, downloaded, licenseAccepted,
      downloadUrl: modelDownloadUrl(model),
      acceptance: config.acceptedLicenses[model.id] || null },
    download, probe, sidecarError,
    offloadedLayers: sidecar?.offloadedLayers ?? null,
    totalLayers: sidecar?.totalLayers ?? null,
    backend: sidecar?.backend ?? null,
    metrics: { ...oracleMetrics },
    severityPolicy: 'AI autonomous severity 1-6 only; severity 7+ escalates to Gustavo/human on every tier.',
  };
}

export function catalogWithFit(config: OracleAiConfig, resources: ResourceInfo) {
  return ORACLE_MODELS.map((m) => {
    const d = selectTier(m, resources, 'auto');
    const file = modelFilePath(m);
    return { ...m, downloadUrl: modelDownloadUrl(m),
      downloaded: fs.existsSync(file) && fs.statSync(file).size === m.bytes,
      licenseAccepted: m.licenseClass === 'permissive' || !!config.acceptedLicenses[m.id],
      acceptance: config.acceptedLicenses[m.id] || null,
      fit: { tier: d.tier, gpuEligible: d.gpuEligible, ramEligible: d.ramEligible,
        gpuReason: d.gpuReason, ramReason: d.ramReason },
      selected: config.modelId === m.id };
  });
}

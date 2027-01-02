// Bundle integrity + per-release watermark (Phase 14 code protection).
//
// Shipped bundles are built by scripts/protect-bundle.mjs: production JS
// is minified, source maps are stripped, every protected file carries a
// proprietary banner with a per-release watermark/fingerprint, and a
// dist/integrity.json manifest records the SHA-256 of each protected
// file. The server bundle additionally carries a trailer line with the
// manifest digest, so editing the code, the manifest, or the watermark
// without redoing all three consistently is detected at runtime.
//
// Licensing tie-in: a tampered bundle is treated as UNLICENSED by the
// enrollment gate (server/masterLicensing.ts) -- no free endpoint tier applies in Horus (phase 45),
// existing devices keep
// working, and the state is reported honestly in the usage API/UI.
//
// Honest limits: this is tamper-EVIDENCE and deterrence, not proof. The
// check runs in the same process an attacker with host control can
// patch, and a determined attacker can regenerate a consistent
// manifest/trailer. It raises the bar and makes casual license-cap
// edits (patching the constant, swapping files) visible; it is not a
// substitute for code signing (Windows/macOS signing is still pending)
// or for keeping the master signing key off client hosts. No
// destructive traps: a failed check never deletes data or disables
// already-enrolled devices.
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { readFileCappedSync } from './security';

export interface IntegrityStatus {
  status: 'verified' | 'tampered' | 'unverified';
  watermark: string | null;
  version: string | null;
  detail: string;
  checkedAt: string;
}

const TRAILER_RE = /\n\/\/eoh-integrity:([0-9a-f]{64}):([A-Za-z0-9._-]+)\s*$/;

let cached: IntegrityStatus | null = null;

function sha256Hex(buf: Buffer | string): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function candidateDirs(): string[] {
  const dirs = new Set<string>();
  // Bundled: this code lives in dist/server.cjs, manifest beside it.
  try { dirs.add(__dirname); } catch { /* ESM dev */ }
  dirs.add(path.join(process.cwd(), 'dist'));
  dirs.add(process.cwd());
  return [...dirs];
}

export function verifyBundleIntegrity(force = false): IntegrityStatus {
  if (cached && !force) return cached;
  const checkedAt = new Date().toISOString();
  let manifestPath: string | null = null;
  for (const dir of candidateDirs()) {
    const p = path.join(dir, 'integrity.json');
    if (fs.existsSync(p)) { manifestPath = p; break; }
  }
  if (!manifestPath) {
    // Source/dev run (tsx server.ts) or a bundle built before Phase 14:
    // say so plainly instead of pretending to be verified. Licensing
    // still enforces the cap; only the tamper tie-in is absent.
    cached = { status: 'unverified', watermark: null, version: null, checkedAt,
      detail: 'No bundle integrity manifest found (development/source run or pre-Phase-14 bundle); tamper check not applicable.' };
    return cached;
  }
  try {
    const manifestRaw = readFileCappedSync(manifestPath, 4 * 1024 * 1024).toString('utf8');
    const manifest = JSON.parse(manifestRaw);
    const base = path.dirname(manifestPath);
    const problems: string[] = [];
    const files: Record<string, string> = manifest.files || {};
    if (!manifest.watermark || !Object.keys(files).length)
      problems.push('manifest is missing watermark/files');
    for (const [rel, expected] of Object.entries(files)) {
      // Manifest paths are bundle-relative; refuse escapes.
      const abs = path.resolve(base, rel);
      // Entries are dist-relative; the bundled agent lives one level
      // up (../agent/...). Anything beyond the app root is an escape.
      const appRoot = path.resolve(base, '..');
      if (!abs.startsWith(appRoot + path.sep)) {
        problems.push(`${rel}: path escapes bundle`); continue;
      }
      if (!fs.existsSync(abs)) { problems.push(`${rel}: missing`); continue; }
      let content: Buffer | string;
      try { content = readFileCappedSync(abs, 64 * 1024 * 1024); }
      catch { problems.push(`${rel}: exceeds 64 MiB integrity read cap`); continue; }
      if (rel.endsWith('server.cjs')) {
        const text = content.toString('utf8');
        const m = TRAILER_RE.exec(text);
        if (!m) problems.push('server.cjs: integrity trailer missing');
        else {
          if (m[1] !== sha256Hex(manifestRaw))
            problems.push('server.cjs: manifest digest mismatch (manifest or code edited)');
          if (m[2] !== manifest.watermark)
            problems.push('server.cjs: watermark mismatch');
          content = text.slice(0, m.index) + '\n';
        }
        if (!text.includes(`Cyverax Horus Shield ${manifest.watermark}`))
          problems.push('server.cjs: proprietary watermark banner missing');
      }
      if (sha256Hex(content) !== expected) problems.push(`${rel}: hash mismatch`);
    }
    cached = problems.length
      ? { status: 'tampered', watermark: manifest.watermark || null,
          version: manifest.version || null, checkedAt,
          detail: `Bundle integrity check FAILED: ${problems.join('; ')}. Treated as unlicensed (no paid per-endpoint license; new enrollment refused, existing devices keep working) until a genuine bundle is installed.` }
      : { status: 'verified', watermark: manifest.watermark, version: manifest.version || null,
          checkedAt, detail: 'Bundle files match the per-release integrity manifest and watermark.' };
  } catch (e: any) {
    cached = { status: 'tampered', watermark: null, version: null, checkedAt,
      detail: `Bundle integrity check FAILED: ${e.message}. Treated as unlicensed (no paid per-endpoint license; new enrollment refused, existing devices keep working) until a genuine bundle is installed.` };
  }
  return cached;
}

/** Test hook: forget the cached verdict (e2e tamper scenarios). */
export function resetIntegrityCache(): void { cached = null; }

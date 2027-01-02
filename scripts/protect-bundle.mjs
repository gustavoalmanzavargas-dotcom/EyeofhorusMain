#!/usr/bin/env node
// Phase 14 code protection for shipped bundles.
//
// Usage:
//   node scripts/protect-bundle.mjs app <staged-app-dir>
//   node scripts/protect-bundle.mjs agent <staged-agent-dir>
//
// What it does to the STAGED copy only (repo source is untouched):
//   * production JS is minified (server bundle via the npm build
//     script's esbuild --minify; the agent .mjs is minified here;
//     client assets are already minified by Vite and are not
//     re-processed, so third-party legal notices survive);
//   * source maps are deleted -- none ship;
//   * every protected file gets a proprietary banner carrying a
//     per-release watermark/fingerprint (version + source commit);
//   * build-only files (agent packaging scripts) are removed from the
//     console bundle -- no source tree ships;
//   * a SHA-256 integrity manifest is written (dist/integrity.json for
//     the console, INTEGRITY.json for the agent) and the console
//     server bundle gets a trailer line with the manifest digest, so
//     server/integrity.ts can detect edited code/manifest/watermark
//     and treat a tampered bundle as unlicensed (15-device cap);
//   * the proprietary LICENSE is copied into the bundle.
//
// Honest limits: minification + watermark + integrity manifest are
// deterrence and tamper-evidence, not unbreakable protection. Anyone
// with host control can patch the checker or regenerate a consistent
// manifest. There are deliberately no destructive traps.
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { execFileSync } from 'child_process';
import { fileURLToPath } from 'url';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const [mode, stageArg] = process.argv.slice(2);
if (!['app', 'agent'].includes(mode) || !stageArg) {
  console.error('usage: protect-bundle.mjs <app|agent> <staged-dir>');
  process.exit(2);
}
const stage = path.resolve(stageArg);
const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, 'package.json'), 'utf8'));
const version = process.env.VERSION || pkg.version;

function watermark() {
  if (process.env.EOH_WATERMARK) return process.env.EOH_WATERMARK;
  let sha = '';
  try {
    sha = execFileSync('git', ['rev-parse', '--short=12', 'HEAD'],
      { cwd: repoRoot, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();
  } catch { /* tarball build without .git */ }
  return `v${version}${sha ? `-${sha}` : ''}`;
}
const WM = watermark();
const BANNER = `/*! Cyverax Horus Shield ${WM} | Copyright (c) 2026 Cyverax. All rights reserved. ` +
  'Proprietary software; see LICENSE. Unauthorized copying, modification, ' +
  'redistribution, or circumvention of license enforcement is prohibited. */';
const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

function walk(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
}

async function minifyAgentFile(file) {
  const { transformSync } = await import('esbuild');
  let src = fs.readFileSync(file, 'utf8');
  let shebang = '';
  if (src.startsWith('#!')) {
    const nl = src.indexOf('\n');
    shebang = src.slice(0, nl + 1);
    src = src.slice(nl + 1);
  }
  const out = transformSync(src, {
    loader: 'js', format: 'esm', minify: true, keepNames: true,
    legalComments: 'none', target: 'node18',
  });
  fs.writeFileSync(file, `${shebang}${BANNER}\n${out.code}`);
}

function bannerFile(file) {
  const src = fs.readFileSync(file, 'utf8');
  if (src.includes(`Cyverax Horus Shield ${WM}`)) return;
  fs.writeFileSync(file, `${BANNER}\n${src}`);
}

const files = {};
function record(baseDir, file) {
  files[path.relative(baseDir, file).split(path.sep).join('/')] =
    sha256(fs.readFileSync(file));
}

if (mode === 'app') {
  const dist = path.join(stage, 'dist');
  const serverCjs = path.join(dist, 'server.cjs');
  if (!fs.existsSync(serverCjs)) {
    console.error(`protect-bundle: ${serverCjs} missing`); process.exit(1);
  }
  // No source maps, no source tree in the bundle.
  for (const f of walk(stage)) if (f.endsWith('.map')) fs.rmSync(f);
  const packaging = path.join(stage, 'agent', 'packaging');
  if (fs.existsSync(packaging)) {
    for (const f of fs.readdirSync(packaging)) {
      if (!/^eyeofhorus-(tray\.(sh|ps1|py)|menubar\.js|agent-(status|tray)\.desktop)$/.test(f) && f !== 'icons')
        fs.rmSync(path.join(packaging, f), { recursive: true, force: true });
    }
  }
  bannerFile(serverCjs);
  for (const f of walk(path.join(dist, 'assets')))
    if (f.endsWith('.js')) bannerFile(f);
  const agentMjs = path.join(stage, 'agent', 'eyeofhorus-agent.mjs');
  if (fs.existsSync(agentMjs)) await minifyAgentFile(agentMjs);
  // Phase 18: native scan sidecars for every deploy target ship in the
  // console bundle (Deploy Agent serves the endpoint's platform) and
  // are integrity-recorded like the JS. The agent refuses to execute a
  // sidecar whose hash differs from its bundle manifest.
  // Manifest hashes are over the shipped bytes (server.cjs hash is
  // over the pre-trailer content; see server/integrity.ts).
  record(dist, serverCjs);
  for (const f of walk(path.join(dist, 'assets')))
    if (f.endsWith('.js')) record(dist, f);
  if (fs.existsSync(agentMjs)) {
    files['../agent/eyeofhorus-agent.mjs'] = sha256(fs.readFileSync(agentMjs));
  }
  for (const f of walk(path.join(stage, 'agent', 'native'))) {
    files[`../agent/${path.relative(path.join(stage, 'agent'), f).split(path.sep).join('/')}`] =
      sha256(fs.readFileSync(f));
  }
  const manifest = {
    product: 'Cyverax Horus Shield', version, watermark: WM,
    generatedAt: new Date().toISOString(),
    notice: 'Proprietary software. Integrity manifest for tamper evidence; ' +
      'a modified bundle is treated as unlicensed. See LICENSE.',
    files,
  };
  const manifestRaw = JSON.stringify(manifest, null, 2) + '\n';
  fs.writeFileSync(path.join(dist, 'integrity.json'), manifestRaw);
  // Trailer: appended directly after the hashed content (which ends
  // with a newline), binding code <-> manifest <-> watermark.
  let serverSrc = fs.readFileSync(serverCjs, 'utf8');
  if (!serverSrc.endsWith('\n')) serverSrc += '\n';
  // If we added a newline, the hash above no longer matches; recompute
  // manifest in that rare case so shipped bytes verify cleanly.
  if (sha256(serverSrc) !== files['server.cjs']) {
    fs.writeFileSync(serverCjs, serverSrc);
    files['server.cjs'] = sha256(serverSrc);
    manifest.files = files;
    const raw2 = JSON.stringify(manifest, null, 2) + '\n';
    fs.writeFileSync(path.join(dist, 'integrity.json'), raw2);
    fs.appendFileSync(serverCjs, `//eoh-integrity:${sha256(raw2)}:${WM}\n`);
  } else {
    fs.appendFileSync(serverCjs, `//eoh-integrity:${sha256(manifestRaw)}:${WM}\n`);
  }
} else {
  const agentMjs = path.join(stage, 'eyeofhorus-agent.mjs');
  if (!fs.existsSync(agentMjs)) {
    console.error(`protect-bundle: ${agentMjs} missing`); process.exit(1);
  }
  for (const f of walk(stage)) if (f.endsWith('.map')) fs.rmSync(f);
  await minifyAgentFile(agentMjs);
  record(stage, agentMjs);
  // Phase 18: record the native sidecar so the agent can verify it
  // before executing (mismatch = JS fallback, never execute tampered).
  for (const f of walk(path.join(stage, 'native'))) record(stage, f);
  const manifest = {
    product: 'Cyverax Horus Shield Agent', version, watermark: WM,
    generatedAt: new Date().toISOString(),
    notice: 'Proprietary software; see LICENSE.',
    files,
  };
  fs.writeFileSync(path.join(stage, 'INTEGRITY.json'),
    JSON.stringify(manifest, null, 2) + '\n');
}

const licenseSrc = path.join(repoRoot, 'LICENSE');
if (fs.existsSync(licenseSrc))
  fs.copyFileSync(licenseSrc, path.join(stage, 'LICENSE'));
console.log(`protect-bundle: ${mode} watermark=${WM} files=${Object.keys(files).length} stage=${stage}`);

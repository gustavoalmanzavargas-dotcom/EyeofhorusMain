#!/usr/bin/env node
// Code-signing pipeline for Cyverax Horus Shield release artifacts, using the
// code-signing certificate issued by the console's own CA (phase 33).
//
//   EYEOFHORUS_CA_DIR=<config>/ca node scripts/sign-code.mjs <file> [...]
//
// Windows Authenticode: osslsigncode (Linux/macOS) or signtool
// (Windows SDK) when available. macOS: codesign with the identity
// imported into the login keychain (see docs/CA.md).
//
// Honest limits: a self-issued CA signature proves the artifact came
// from your CA; it does NOT pass Microsoft SmartScreen or Apple
// Gatekeeper public trust. Paid OV/EV (Windows) and Apple Developer
// ID + notarization (macOS) are still required for public
// distribution. When no signing tool is available this script prints
// UNSIGNED and exits 3 -- it never pretends an artifact was signed.
import { spawnSync } from 'child_process';
import fs from 'fs';
import path from 'path';
import os from 'os';

const caDir = process.env.EYEOFHORUS_CA_DIR ||
  path.join(process.cwd(), 'data', 'ca');
const certFile = path.join(caDir, 'codesign-cert.pem');
const keyFile = path.join(caDir, 'codesign-key.pem');
const chainFile = path.join(caDir, 'issuing-ca.pem');
const rootFile = path.join(caDir, 'root-ca.pem');
const files = process.argv.slice(2).filter((a) => !a.startsWith('--'));

if (!files.length) {
  console.error('usage: EYEOFHORUS_CA_DIR=<ca-dir> node scripts/sign-code.mjs <file> [...]');
  process.exit(2);
}
for (const f of [certFile, keyFile]) {
  if (!fs.existsSync(f)) {
    console.error(`UNSIGNED: code-signing material not found at ${f}. ` +
      'Start the console once so its CA generates it, or set EYEOFHORUS_CA_DIR.');
    process.exit(3);
  }
}
// Phase 42: every spawnSync carries a timeout + maxBuffer -- a hung or
// spewing signing tool could wedge the release build or balloon memory.
const SPAWN_OPTS = { encoding: 'utf8', timeout: 120000, maxBuffer: 1024 * 1024 };
const which = (cmd) => spawnSync(
  process.platform === 'win32' ? 'where' : 'which', [cmd],
  { encoding: 'utf8', timeout: 5000, maxBuffer: 64 * 1024 }).status === 0;

let signed = 0;
for (const file of files) {
  if (!fs.existsSync(file)) { console.error(`missing: ${file}`); process.exit(2); }
  const isExe = /\.(exe|dll|msi|sys)$/i.test(file);
  if (isExe && which('osslsigncode')) {
    const out = `${file}.signed`;
    const chain = [chainFile, rootFile].filter((f) => fs.existsSync(f));
    const args = ['sign', '-certs', certFile, '-key', keyFile,
      ...chain.flatMap((c) => ['-certs', c]),
      '-h', 'sha256', '-n', 'Cyverax Horus Shield', '-in', file, '-out', out];
    const r = spawnSync('osslsigncode', args, SPAWN_OPTS);
    if (r.status !== 0) {
      fs.rmSync(out, { force: true });
      console.error(`UNSIGNED: osslsigncode failed for ${file}: ${r.stderr || r.stdout}`);
      process.exit(3);
    }
    fs.renameSync(out, file);
    console.log(`SIGNED (Authenticode, own CA): ${file}`);
    signed++;
  } else if (isExe && which('signtool')) {
    // signtool needs a PFX; export one transiently with a random
    // password passed via the environment, never printed.
    const { randomBytes } = await import('crypto');
    const password = randomBytes(24).toString('base64url');
    const pfx = path.join(os.tmpdir(), `eoh-codesign-${process.pid}.pfx`);
    // Phase 42: the transient PFX (private key material) is removed in
    // a finally -- including when openssl/signtool fails or throws.
    // (process.exit inside the try would skip finally, so failures are
    // recorded and exited on after cleanup.)
    let failure = null;
    try {
      const exp = spawnSync('openssl', ['pkcs12', '-export', '-out', pfx,
        '-inkey', keyFile, '-in', certFile,
        ...(fs.existsSync(chainFile) ? ['-certfile', chainFile] : []),
        '-passout', `pass:${password}`],
        { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
      if (exp.status !== 0) {
        failure = `UNSIGNED: openssl pkcs12 export failed: ${exp.stderr}`;
      } else {
        const r = spawnSync('signtool', ['sign', '/fd', 'SHA256', '/f', pfx,
          '/p', password, file], SPAWN_OPTS);
        if (r.status !== 0)
          failure = `UNSIGNED: signtool failed for ${file}: ${r.stderr || r.stdout}`;
      }
    } finally {
      fs.rmSync(pfx, { force: true });
    }
    if (failure) { console.error(failure); process.exit(3); }
    console.log(`SIGNED (Authenticode, own CA): ${file}`);
    signed++;
  } else if (process.platform === 'darwin' && which('codesign')) {
    const identity = process.env.EYEOFHORUS_CODESIGN_IDENTITY || 'Cyverax Horus Shield Code Signing';
    const r = spawnSync('codesign', ['--force', '--sign', identity,
      '--timestamp=none', file], SPAWN_OPTS);
    if (r.status !== 0) {
      console.error(`UNSIGNED: codesign failed for ${file} (identity "${identity}" ` +
        `must be imported into the keychain first, docs/CA.md): ${r.stderr}`);
      process.exit(3);
    }
    console.log(`SIGNED (codesign, own CA): ${file}`);
    signed++;
  } else {
    console.error(`UNSIGNED: no signing tool available for ${file} ` +
      '(install osslsigncode for Windows binaries, signtool on Windows, ' +
      'or run on macOS with codesign). Artifact left unsigned.');
    process.exit(3);
  }
}
console.log(`Signed ${signed} artifact(s) with the Cyverax Horus Shield CA code-signing certificate.`);
console.log('Note: internal trust only -- SmartScreen/Gatekeeper public trust still needs paid OV/EV + Apple Developer ID.');

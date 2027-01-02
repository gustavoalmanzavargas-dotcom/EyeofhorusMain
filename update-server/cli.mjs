#!/usr/bin/env node
// Cyverax Horus Shield update-server admin CLI (zero dependencies, Node >= 18).
//
//   cli.mjs keygen [--out-dir DIR]            Ed25519 keypair (private 0600)
//   cli.mjs publish --file agent.mjs --version 1.1.0 [--channel stable]
//           [--rollout 10] [--tenants a,b] [--exclude-tenants c]
//           [--failure-threshold 0.2] [--min-reports 5] [--notes "..."]
//           [--rollback] [--draft] [--key private.pem]
//   cli.mjs releases | status
//   cli.mjs rollout <channel@version> --percent 50 [--tenants a,b]
//   cli.mjs halt|resume|activate|rollback <channel@version> [--reason "..."]
//   cli.mjs public-key
//
// Env: UPDATE_SERVER_URL (default http://127.0.0.1:8919),
//      UPDATE_ADMIN_TOKEN, UPDATE_SIGNING_KEY_FILE (default
//      ./update-signing-private-key.pem if present).
// With --key (or the default key file) publish signs OFFLINE: the private
// key never leaves this machine and the server only verifies. Without a
// key, publish asks the server to sign (only works if it holds a key).
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { canonicalManifest, artifactPath, readFileCappedSync,
  MAX_SIGNING_KEY_BYTES, MAX_ARTIFACT_BYTES } from './server.mjs';

const args = { _: [] };
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a.startsWith('--')) {
    const eq = a.indexOf('=');
    if (eq > 0) args[a.slice(2, eq)] = a.slice(eq + 1);
    else if (process.argv[i + 1] && !process.argv[i + 1].startsWith('--')) args[a.slice(2)] = process.argv[++i];
    else args[a.slice(2)] = true;
  } else args._.push(a);
}
const base = (args.server || process.env.UPDATE_SERVER_URL || 'http://127.0.0.1:8919')
  .replace(/\/+$/, '');
const token = args.token || process.env.UPDATE_ADMIN_TOKEN || '';

// Phase 43: every CLI response body is read capped. Previously api() used
// unbounded r.json() and public-key had no timeout and no cap at all, so a
// wrong/hostile UPDATE_SERVER_URL could stream an endless body into memory
// (or hang the CLI forever on public-key).
const MAX_API_RESPONSE_BYTES = 32 * 1024 * 1024;
const MAX_PUBLIC_KEY_RESPONSE_BYTES = 64 * 1024;
async function readJsonCapped(r, maxBytes, what) {
  const declared = Number(r.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    try { await r.body?.cancel(); } catch { /* already closed */ }
    throw new Error(`${what} response too large (${declared} bytes > ${maxBytes} cap)`);
  }
  if (!r.body) return {};
  const reader = r.body.getReader();
  const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch { /* already closed */ }
      throw new Error(`${what} response too large (> ${maxBytes} byte cap)`);
    }
    chunks.push(Buffer.from(value));
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { return {}; }
}
async function api(method, p, body) {
  const r = await fetch(`${base}${p}`, { method,
    headers: { 'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(60000) });
  const j = await readJsonCapped(r, MAX_API_RESPONSE_BYTES, `${method} ${p}`);
  if (!r.ok) throw new Error(`${method} ${p} HTTP ${r.status}: ${j.error || 'failed'}`);
  return j;
}
const list = (v) => v ? String(v).split(',').map((s) => s.trim()).filter(Boolean) : undefined;

async function main() {
  const cmd = args._[0];
  if (cmd === 'keygen') {
    const dir = args['out-dir'] || '.';
    fs.mkdirSync(dir, { recursive: true });
    const priv = path.join(dir, 'update-signing-private-key.pem');
    const pub = path.join(dir, 'update-signing-public-key.pem');
    if ((fs.existsSync(priv) || fs.existsSync(pub)) && !args.force)
      throw new Error(`key files already exist in ${dir} (use --force to overwrite; ` +
        'rotating the key means re-pinning it in the console and on agents)');
    const kp = crypto.generateKeyPairSync('ed25519');
    fs.writeFileSync(priv, kp.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    fs.writeFileSync(pub, kp.publicKey.export({ type: 'spki', format: 'pem' }));
    console.log(`private key: ${priv} (0600 — keep offline, never commit)`);
    console.log(`public key:  ${pub}\n${readFileCappedSync(pub, MAX_SIGNING_KEY_BYTES).toString('utf8')}` +
      'Pin the public key: console UPDATE_SIGNING_PUBLIC_KEY_PEM + update server ' +
      'UPDATE_SIGNING_PUBLIC_KEY_PEM.');
    return;
  }
  if (cmd === 'public-key') {
    const r = await fetch(`${base}/public-key`,
      { signal: AbortSignal.timeout(15000) });
    const j = await readJsonCapped(r, MAX_PUBLIC_KEY_RESPONSE_BYTES, 'public-key');
    if (!r.ok) throw new Error(`public-key HTTP ${r.status}: ${j.error || 'failed'}`);
    if (typeof j.publicKeyPem !== 'string' || !j.publicKeyPem.trim())
      throw new Error('public-key response did not contain a publicKeyPem');
    console.log(j.publicKeyPem);
    return;
  }
  if (cmd === 'publish') {
    if (!args.file || !args.version)
      throw new Error('publish requires --file <agent.mjs> --version <x.y.z>');
    const bytes = readFileCappedSync(args.file, MAX_ARTIFACT_BYTES);
    const channel = args.channel || 'stable';
    const version = String(args.version);
    const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    // Offline signing: sign exactly the url the server will serve. If the
    // server sets UPDATE_PUBLIC_BASE_URL, pass --public-base to match.
    const publicBase = String(args['public-base'] || '').replace(/\/+$/, '');
    const url = publicBase ? `${publicBase}${artifactPath(channel, version)}`
      : artifactPath(channel, version);
    const releasedAt = new Date().toISOString();
    const keyPath = args.key || process.env.UPDATE_SIGNING_KEY_FILE ||
      (fs.existsSync('update-signing-private-key.pem') ? 'update-signing-private-key.pem' : '');
    let signature;
    if (keyPath) {
      const manifest = { version, channel, url, sha256, releasedAt,
        ...(args.rollback ? { rollback: true } : {}) };
      signature = crypto.sign(null, Buffer.from(canonicalManifest(manifest)),
        crypto.createPrivateKey(readFileCappedSync(keyPath, MAX_SIGNING_KEY_BYTES).toString('utf8'))).toString('base64');
      console.log(`signed offline with ${keyPath} (sha256=${sha256.slice(0, 16)}…)`);
    } else {
      console.log('no signing key found — asking the server to sign (it must hold a key)');
    }
    const out = await api('POST', '/admin/releases', {
      version, channel, artifactBase64: bytes.toString('base64'),
      sha256, releasedAt, url, signature, rollback: !!args.rollback,
      activate: !args.draft, notes: args.notes || '',
      rolloutPercent: args.rollout !== undefined ? Number(args.rollout) : undefined,
      tenants: list(args.tenants), excludeTenants: list(args['exclude-tenants']),
      failureThreshold: args['failure-threshold'] !== undefined
        ? Number(args['failure-threshold']) : undefined,
      minReports: args['min-reports'] !== undefined ? Number(args['min-reports']) : undefined,
    });
    console.log(JSON.stringify(out.release, null, 2));
    return;
  }
  if (cmd === 'releases' || cmd === 'status') {
    const d = await api('GET', '/admin/releases');
    for (const r of d.releases)
      console.log(`${r.channel}@${r.version}${r.isChannelCurrent ? ' [current]' : ''} ` +
        `status=${r.status} rollout=${r.rolloutPercent}% tenants=${r.tenants.join(',') || 'all'} ` +
        `reports=${r.health.reports} failures=${r.health.failures}` +
        `${r.rollback ? ' ROLLBACK' : ''}${r.haltReason ? ` halt="${r.haltReason}"` : ''}`);
    console.log(`agents seen: ${d.agents.length}; server holds signing key: ${d.serverHoldsSigningKey}`);
    if (cmd === 'status') console.log(JSON.stringify(
      { recentReports: d.recentReports.slice(-10), audit: d.audit.slice(-10) }, null, 2));
    return;
  }
  if (['rollout', 'halt', 'resume', 'activate', 'rollback'].includes(cmd)) {
    const target = args._[1];
    if (!target) throw new Error(`${cmd} requires <channel@version>`);
    const body = cmd === 'rollout'
      ? { rolloutPercent: args.percent !== undefined ? Number(args.percent) : undefined,
          tenants: list(args.tenants), excludeTenants: list(args['exclude-tenants']),
          failureThreshold: args['failure-threshold'] !== undefined
            ? Number(args['failure-threshold']) : undefined,
          minReports: args['min-reports'] !== undefined ? Number(args['min-reports']) : undefined }
      : { reason: args.reason || undefined,
          rolloutPercent: args.percent !== undefined ? Number(args.percent) : undefined,
          tenants: list(args.tenants) };
    const out = await api('POST',
      `/admin/releases/${encodeURIComponent(target)}/${cmd}`, body);
    console.log(JSON.stringify(out.release, null, 2));
    return;
  }
  console.error('usage: cli.mjs keygen|publish|releases|status|rollout|halt|resume|activate|rollback|public-key (see header)');
  process.exit(2);
}
main().catch((e) => { console.error(`update-cli: ${e.message}`); process.exit(1); });

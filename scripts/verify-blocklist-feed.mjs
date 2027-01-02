#!/usr/bin/env node
// Verify a signed Cyverax Horus Shield blocklist feed response before applying it
// to a firewall/host. Zero dependencies (Node >= 18).
//
// Usage:
//   EYEOFHORUS_FEED_TOKEN=eoh_feed_... \
//   node scripts/verify-blocklist-feed.mjs \
//     --url https://horus.example.com/api/perimeter/blocklist/feed/pfsense \
//     --public-key-file eyeofhorus-blocklist-signing-key.pem
//
// The public key comes from an authenticated operator:
//   GET /api/perimeter/blocklist/signing-key  ->  publicKeyPem
// Pin that key out-of-band; do not fetch it from the same unauthenticated
// channel as the feed, or a MITM could substitute both.
//
// Checks: HTTP 200, X-Eyeofhorus-Content-SHA256 matches the body, and
// X-Eyeofhorus-Signature is a valid Ed25519 signature over the exact
// body bytes under the pinned key. With --etag <previous-etag> it sends
// If-None-Match and reports 304 (unchanged) as success. With
// --out <file> the verified body is written there (only after the
// signature checks pass). The token is never printed.
import crypto from 'crypto';
import fs from 'fs';

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};
const url = opt('url') || process.env.EYEOFHORUS_FEED_URL;
const token = process.env.EYEOFHORUS_FEED_TOKEN || '';
const keyFile = opt('public-key-file') || process.env.EYEOFHORUS_FEED_PUBLIC_KEY_FILE;
const keyPem = opt('public-key') || process.env.EYEOFHORUS_FEED_PUBLIC_KEY ||
  (keyFile ? fs.readFileSync(keyFile, 'utf8') : '');
if (!url || !keyPem) {
  console.error('Usage: verify-blocklist-feed.mjs --url <feed-url> --public-key-file <pem> [--etag <etag>] [--out <file>]');
  console.error('Token via EYEOFHORUS_FEED_TOKEN (or embedded as ?token= in the URL, HTTPS only).');
  process.exit(2);
}

const headers = {};
if (token) headers.Authorization = `Bearer ${token}`;
if (opt('etag')) headers['If-None-Match'] = opt('etag');
const res = await fetch(url, { headers });
if (res.status === 304) {
  console.log(`UNCHANGED (304) etag=${res.headers.get('etag') || opt('etag')}`);
  process.exit(0);
}
if (!res.ok) {
  console.error(`FAIL feed returned HTTP ${res.status}`);
  process.exit(1);
}
const body = Buffer.from(await res.arrayBuffer());
const sha = crypto.createHash('sha256').update(body).digest('hex');
const claimedSha = res.headers.get('x-eyeofhorus-content-sha256') || '';
if (claimedSha && claimedSha !== sha) {
  console.error(`FAIL content SHA-256 mismatch: header=${claimedSha} body=${sha}`);
  process.exit(1);
}
const sigHeader = res.headers.get('x-eyeofhorus-signature') || '';
const m = /^ed25519=(.+)$/.exec(sigHeader);
if (!m) {
  console.error('FAIL missing/invalid X-Eyeofhorus-Signature header (expected ed25519=<base64>)');
  process.exit(1);
}
let ok = false;
try {
  ok = crypto.verify(null, body, crypto.createPublicKey(keyPem), Buffer.from(m[1], 'base64'));
} catch (e) {
  console.error(`FAIL could not verify signature: ${e.message}`);
  process.exit(1);
}
if (!ok) {
  console.error('FAIL Ed25519 signature does not verify under the pinned public key -- do not apply this feed.');
  process.exit(1);
}
if (opt('out')) fs.writeFileSync(opt('out'), body);
console.log(
  `OK signature verified keyId=${res.headers.get('x-eyeofhorus-key-id') || '?'} ` +
  `etag=${res.headers.get('etag') || '?'} included=${res.headers.get('x-blocklist-included') || '?'} ` +
  `skipped=${res.headers.get('x-blocklist-skipped') || '?'} bytes=${body.length}` +
  (opt('out') ? ` wrote=${opt('out')}` : ''));

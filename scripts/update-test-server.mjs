#!/usr/bin/env node
// LOCAL TEST update server (dev/proof only -- NOT the production update
// system, which is a separate server to be built). Serves a signed
// manifest + artifact so the agent update client can be proven end to
// end: signed update accepted, bad signature refused, rollback works.
//
// Usage:
//   UPDATE_ARTIFACT=/path/to/eyeofhorus-agent.mjs UPDATE_VERSION=1.1.0 \
//   PORT=8918 node scripts/update-test-server.mjs
// Env:
//   UPDATE_SIGNING_PRIVATE_KEY_PEM  Ed25519 private key (else ephemeral,
//                                   public key printed + at /public-key)
//   UPDATE_CHANNEL                  default "stable"
//   BAD_SIGNATURE=1                 sign with a different key (refusal proof)
import http from 'node:http';
import fs from 'node:fs';
import crypto from 'node:crypto';

const port = Number(process.env.PORT || 8918);
const artifactPath = process.env.UPDATE_ARTIFACT || 'agent/eyeofhorus-agent.mjs';
const version = process.env.UPDATE_VERSION || '1.1.0';
const channel = process.env.UPDATE_CHANNEL || 'stable';
const artifact = fs.readFileSync(artifactPath);
const sha256 = crypto.createHash('sha256').update(artifact).digest('hex');

let privateKeyPem = process.env.UPDATE_SIGNING_PRIVATE_KEY_PEM || '';
let publicKeyPem;
if (privateKeyPem) {
  publicKeyPem = crypto.createPublicKey(crypto.createPrivateKey(privateKeyPem))
    .export({ type: 'spki', format: 'pem' }).toString();
} else {
  const kp = crypto.generateKeyPairSync('ed25519');
  privateKeyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  publicKeyPem = kp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
}
const signingKey = process.env.BAD_SIGNATURE === '1'
  ? crypto.generateKeyPairSync('ed25519').privateKey
  : crypto.createPrivateKey(privateKeyPem);

function manifest(host) {
  const m = {
    version, channel,
    url: `http://${host}/artifact/eyeofhorus-agent.mjs`,
    sha256, releasedAt: process.env.UPDATE_RELEASED_AT || new Date().toISOString(),
  };
  // Canonical bytes; keep in sync with server/agentUpdates.ts + agent.
  const canonical = JSON.stringify({ version: m.version, channel: m.channel,
    url: m.url, sha256: m.sha256, releasedAt: m.releasedAt });
  m.signature = crypto.sign(null, Buffer.from(canonical), signingKey).toString('base64');
  return m;
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname === '/health') { res.end(JSON.stringify({ ok: true, testServer: true })); return; }
  if (url.pathname === '/public-key') { res.end(JSON.stringify({ publicKeyPem })); return; }
  if (url.pathname === '/manifest') {
    if ((url.searchParams.get('channel') || channel) !== channel) {
      res.writeHead(404); res.end(JSON.stringify({ error: 'no manifest for channel' })); return;
    }
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(manifest(req.headers.host || `127.0.0.1:${port}`)));
    return;
  }
  if (url.pathname === '/artifact/eyeofhorus-agent.mjs') {
    res.setHeader('Content-Type', 'text/javascript');
    res.end(artifact);
    return;
  }
  res.writeHead(404); res.end('not found');
});
server.listen(port, '127.0.0.1', () => {
  console.log(`[update-test-server] http://127.0.0.1:${port} version=${version} channel=${channel} sha256=${sha256} badSignature=${process.env.BAD_SIGNATURE === '1'}`);
  console.log(`[update-test-server] public key:\n${publicKeyPem}`);
});

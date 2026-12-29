#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Phase 7A signed blocklist feed E2E: token lifecycle, per-instance
// scoping, whitelist/non-public exclusion (incl. CIDR overlap), all
// firewall formats, ETag/conditional GET, Ed25519 signature (incl. the
// shipped verify script), scope-widening refusal, audit trail, rate
// limiting, and persistence across a server restart.
// Run: npm run build && node scripts/blocklist-feed-e2e.mjs
import { spawn, execFile } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3471, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-feed-'));
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  SYSLOG_PORT: '5571', DB_CLIENT: 'better-sqlite3',
  DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@test.local', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: 'test-jwt-secret-at-least-32-characters-long',
  BLOCKLIST_FEED_RATE_LIMIT_PER_MIN: '20',
  BLOCKLIST_FEED_IP_RATE_LIMIT_PER_MIN: '1000',
  BLOCKLIST_FEED_AUTH_FAILURE_LIMIT_PER_MIN: '10' };
let srv = null, log = '';
function boot() {
  srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  srv.stdout.on('data', (d) => { log += d; });
  srv.stderr.on('data', (d) => { log += d; });
}
async function waitUp() {
  for (let i = 0; i < 80; i++) {
    try { const r = await fetch(BASE + '/api/health'); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 400));
  }
  return false;
}
async function stop() {
  if (!srv) return;
  srv.kill('SIGTERM');
  await new Promise((r) => { srv.on('exit', r); setTimeout(r, 5000); });
  srv = null;
}
async function req(method, p, { token, feedToken, body, instance, headers = {} } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(feedToken ? { Authorization: `Bearer ${feedToken}` } : {}),
    ...(instance ? { 'x-instance-id': instance } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let json = null;
  try { json = JSON.parse(text); } catch {}
  return { status: r.status, json, text, headers: r.headers };
}

try {
  boot();
  check('server boots', await waitUp(), log.slice(-400));
  const login = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  check('admin login', login.status === 200 && !!login.json.token);
  const admin = login.json.token;

  // Second instance + per-instance IP lists. Public addresses only for
  // entries that must serve (documentation ranges are non-public).
  const inst = await req('POST', '/api/instances', { token: admin, body: { name: 'Client B' } });
  check('create instance client-b', inst.status === 201 && inst.json.id === 'client-b', inst.text);
  await req('POST', '/api/ip-lists/blacklist', { token: admin, body: { ip: '45.155.204.10' } });
  await req('POST', '/api/ip-lists/whitelist', { token: admin, body: { ip: '45.155.204.99' } });
  await req('POST', '/api/ip-lists/blacklist', { token: admin, instance: 'client-b', body: { ip: '91.198.5.10' } });
  await req('POST', '/api/ip-lists/whitelist', { token: admin, instance: 'client-b', body: { ip: '45.155.204.10' } });

  // IOCs: plain IP (serves), CIDR covering the whitelist (excluded
  // whole), private CIDR + IP (excluded), domain (not IP-enforceable),
  // broad CIDR overlapping private space (excluded), expired IP.
  const iocs = await req('POST', '/api/threat-feed/iocs', { token: admin, body: { iocs: [
    { type: 'ip', value: '193.32.162.10' },
    { type: 'cidr', value: '45.155.204.0/24' },
    { type: 'cidr', value: '10.0.0.0/8' },
    { type: 'ip', value: '192.168.1.5' },
    { type: 'domain', value: 'evil.example' },
    { type: 'cidr', value: '64.0.0.0/2' },
  ] } });
  check('manual IOC import', iocs.status === 201, iocs.text);
  await req('POST', '/api/threat-feed/iocs', { token: admin,
    body: { iocs: [{ type: 'ip', value: '193.32.162.99' }], ttlDays: 0.000001 } });
  await new Promise((r) => setTimeout(r, 300)); // let it expire

  // Signing key + token issuance.
  const key = await req('GET', '/api/perimeter/blocklist/signing-key', { token: admin });
  check('signing key is Ed25519 PEM', key.status === 200 &&
    key.json.algorithm === 'Ed25519' && /BEGIN PUBLIC KEY/.test(key.json.publicKeyPem) &&
    /^[0-9a-f]{64}$/.test(key.json.keyId), key.text);
  const created = await req('POST', '/api/perimeter/blocklist/feeds',
    { token: admin, body: { name: 'edge-fw-1', format: 'pfsense', source: 'both' } });
  check('create feed token (shown once)', created.status === 201 &&
    /^eoh_feed_/.test(created.json.token || '') && !created.json.tokenHash, created.text);
  const feedToken = created.json.token, feedId = created.json.id;
  const list = await req('GET', '/api/perimeter/blocklist/feeds', { token: admin });
  check('token list hides hash + plaintext', list.status === 200 &&
    list.json.feeds.length === 1 && !JSON.stringify(list.json).includes(feedToken) &&
    !JSON.stringify(list.json).includes('tokenHash'), list.text);

  // Operator/viewer cannot manage tokens; anonymous cannot either.
  await req('POST', '/api/users', { token: admin,
    body: { email: 'op@test.local', password: 'OperatorPass123!', role: 'operator' } });
  const opLogin = await req('POST', '/api/auth/login',
    { body: { email: 'op@test.local', password: 'OperatorPass123!' } });
  const opCreate = await req('POST', '/api/perimeter/blocklist/feeds',
    { token: opLogin.json.token, body: { name: 'nope' } });
  check('operator cannot issue feed tokens', opCreate.status === 403, opCreate.text);
  const anonList = await req('GET', '/api/perimeter/blocklist/feeds');
  check('anonymous cannot list feed tokens', anonList.status === 401, anonList.text);

  // Feed content + exclusions (header auth).
  const feed = await req('GET', '/api/perimeter/blocklist/feed/pfsense', { feedToken });
  const lines = feed.text.split('\n').filter((l) => l && !l.startsWith('#'));
  check('pfsense feed serves blacklist + IOC IP', feed.status === 200 &&
    lines.includes('45.155.204.10') && lines.includes('193.32.162.10'), feed.text);
  check('whitelist + covering CIDR excluded', !lines.includes('45.155.204.99') &&
    !lines.includes('45.155.204.0/24'), feed.text);
  check('non-public + broad-overlap + domain + expired excluded',
    !feed.text.includes('10.0.0.0/8') && !feed.text.includes('192.168.1.5') &&
    !feed.text.includes('64.0.0.0/2') && !feed.text.includes('evil.example') &&
    !feed.text.includes('193.32.162.99'), feed.text);
  check('other instance blacklist not served', !feed.text.includes('91.198.5.10'), feed.text);

  // ETag / signature headers verify over the exact body.
  const etag = feed.headers.get('etag') || '';
  const sha = crypto.createHash('sha256').update(feed.text).digest('hex');
  check('strong ETag + content SHA-256 header', etag === `"${sha}"` &&
    feed.headers.get('x-eyeofhorus-content-sha256') === sha, etag);
  const sig = /^ed25519=(.+)$/.exec(feed.headers.get('x-eyeofhorus-signature') || '');
  check('Ed25519 signature verifies', !!sig && crypto.verify(null, Buffer.from(feed.text),
    crypto.createPublicKey(key.json.publicKeyPem), Buffer.from(sig[1], 'base64')));
  check('key id header matches signing key',
    feed.headers.get('x-eyeofhorus-key-id') === key.json.keyId);
  check('tampered body fails verification', !!sig && !crypto.verify(null,
    Buffer.from(feed.text + '1.2.3.4\n'), crypto.createPublicKey(key.json.publicKeyPem),
    Buffer.from(sig[1], 'base64')));

  // Shipped verify script (subprocess, token via env).
  const keyFile = path.join(tmp, 'pub.pem');
  fs.writeFileSync(keyFile, key.json.publicKeyPem);
  const verifyOut = await new Promise((resolve) => {
    execFile('node', ['scripts/verify-blocklist-feed.mjs', '--url',
      `${BASE}/api/perimeter/blocklist/feed/plain`, '--public-key-file', keyFile],
      { env: { ...process.env, EYEOFHORUS_FEED_TOKEN: feedToken } },
      (err, stdout, stderr) => resolve({ code: err?.code ?? 0, stdout, stderr }));
  });
  check('verify-blocklist-feed.mjs accepts feed', verifyOut.code === 0 &&
    /OK signature verified/.test(verifyOut.stdout), JSON.stringify(verifyOut));

  // Conditional GET.
  const cond = await req('GET', '/api/perimeter/blocklist/feed/pfsense',
    { feedToken, headers: { 'If-None-Match': etag } });
  check('If-None-Match -> 304 empty + signature header', cond.status === 304 &&
    cond.text === '' && !!cond.headers.get('x-eyeofhorus-signature'), String(cond.status));
  const condWeak = await req('GET', '/api/perimeter/blocklist/feed/pfsense',
    { feedToken, headers: { 'If-None-Match': `W/${etag}` } });
  check('weak If-None-Match -> 304', condWeak.status === 304, String(condWeak.status));
  const condIms = await req('GET', '/api/perimeter/blocklist/feed/pfsense',
    { feedToken, headers: { 'If-Modified-Since': new Date(Date.now() + 3600e3).toUTCString() } });
  check('If-Modified-Since -> 304', condIms.status === 304, String(condIms.status));

  // Remaining formats render the same entry set.
  for (const [fmt, needle] of [['opnsense', '45.155.204.10'],
      ['iptables', 'ipset add -exist eyeofhorus_block 45.155.204.10'],
      ['nftables', 'table inet eyeofhorus'], ['plain', '193.32.162.10']]) {
    const r = await req('GET', `/api/perimeter/blocklist/feed/${fmt}`, { feedToken });
    check(`${fmt} format`, r.status === 200 && r.text.includes(needle), r.text.slice(0, 200));
  }
  const jsonFeed = await req('GET', '/api/perimeter/blocklist/feed/json', { feedToken });
  check('json format', jsonFeed.status === 200 &&
    jsonFeed.json.entries.includes('45.155.204.10') && jsonFeed.json.count === 2, jsonFeed.text);

  // Query-token (pfSense URL table) + x-feed-token auth forms.
  const q = await req('GET', `/api/perimeter/blocklist/feed/plain?token=${encodeURIComponent(feedToken)}`);
  check('query token auth (URL-table pollers)', q.status === 200 && q.text.includes('45.155.204.10'));
  const h = await req('GET', '/api/perimeter/blocklist/feed/plain',
    { headers: { 'x-feed-token': feedToken } });
  check('x-feed-token auth', h.status === 200);

  // Scope cannot be widened per-request.
  for (const [name, p] of [['source override', '/api/perimeter/blocklist/feed/plain?source=blacklist'],
      ['includeNonPublic override', '/api/perimeter/blocklist/feed/plain?includeNonPublic=true'],
      ['instance override', '/api/perimeter/blocklist/feed/plain?instanceId=client-b'],
      ['minConfidence override', '/api/perimeter/blocklist/feed/plain?minConfidence=0&source=both']]) {
    // minConfidence=0 equals the token scope, so use a differing value:
    const path2 = name.startsWith('minConfidence')
      ? '/api/perimeter/blocklist/feed/plain?minConfidence=50' : p;
    const r = await req('GET', path2, { feedToken });
    check(`scope widening refused: ${name}`, r.status === 400, `${r.status} ${r.text}`);
  }

  // Auth failures.
  check('no token -> 401', (await req('GET', '/api/perimeter/blocklist/feed/plain')).status === 401);
  check('bad token -> 401', (await req('GET', '/api/perimeter/blocklist/feed/plain',
    { feedToken: 'eoh_feed_not-a-real-token' })).status === 401);
  check('operator JWT is not a feed token', (await req('GET',
    '/api/perimeter/blocklist/feed/plain', { token: admin })).status === 401);
  check('conflicting tokens -> 401', (await req('GET',
    `/api/perimeter/blocklist/feed/plain?token=${encodeURIComponent(feedToken)}`,
    { feedToken: 'eoh_feed_other' })).status === 401);

  // Per-instance token: serves client-b list, not the default blacklist.
  const createdB = await req('POST', '/api/perimeter/blocklist/feeds',
    { token: admin, instance: 'client-b', body: { name: 'client-b-fw', format: 'plain', source: 'both' } });
  check('create client-b token', createdB.status === 201 &&
    createdB.json.instanceId === 'client-b', createdB.text);
  const feedB = await req('GET', '/api/perimeter/blocklist/feed/plain',
    { feedToken: createdB.json.token });
  check('client-b feed scoped to its instance', feedB.status === 200 &&
    feedB.text.includes('91.198.5.10') && !feedB.text.split('\n').includes('45.155.204.10') &&
    feedB.headers.get('x-blocklist-instance') === 'client-b', feedB.text);

  // ETag changes when the entry set changes.
  await req('POST', '/api/ip-lists/blacklist', { token: admin, body: { ip: '91.198.5.99' } });
  const feed2 = await req('GET', '/api/perimeter/blocklist/feed/pfsense', { feedToken });
  check('ETag changes after blacklist change', feed2.status === 200 &&
    feed2.headers.get('etag') !== etag && feed2.text.includes('91.198.5.99'), feed2.text);

  // Rotate: old token dies immediately, new one works.
  const rotated = await req('POST', `/api/perimeter/blocklist/feeds/${feedId}/rotate`, { token: admin });
  check('rotate issues new token', rotated.status === 200 &&
    /^eoh_feed_/.test(rotated.json.token || '') && rotated.json.token !== feedToken, rotated.text);
  check('old token rejected after rotate', (await req('GET',
    '/api/perimeter/blocklist/feed/plain', { feedToken })).status === 401);
  const newToken = rotated.json.token;
  check('new token works after rotate', (await req('GET',
    '/api/perimeter/blocklist/feed/plain', { feedToken: newToken })).status === 200);

  // Revoke + expiry.
  const revoked = await req('DELETE', `/api/perimeter/blocklist/feeds/${createdB.json.id}`,
    { token: admin, instance: 'client-b' });
  check('revoke client-b token', revoked.status === 200 && revoked.json.status === 'Revoked', revoked.text);
  check('revoked token -> 401', (await req('GET', '/api/perimeter/blocklist/feed/plain',
    { feedToken: createdB.json.token })).status === 401);
  const expired = await req('POST', '/api/perimeter/blocklist/feeds',
    { token: admin, body: { name: 'expired-fw', expiresAt: '2020-01-01T00:00:00.000Z' } });
  check('expired token -> 401', expired.status === 201 && (await req('GET',
    '/api/perimeter/blocklist/feed/plain', { feedToken: expired.json.token })).status === 401);

  // Audit trail: lifecycle + fetch + 304 + failures, no token values.
  await new Promise((r) => setTimeout(r, 1300)); // coalesced audit persist
  const audit = await req('GET', '/api/audit-log?limit=500', { token: admin, instance: 'all' });
  const actions = (audit.json || []).map((a) => a.action);
  check('audit has create/fetch/not-modified/auth-failed/revoke/rotate',
    ['perimeter.blocklist.feed.create', 'perimeter.blocklist.feed.fetch',
     'perimeter.blocklist.feed.not-modified', 'perimeter.blocklist.feed.auth-failed',
     'perimeter.blocklist.feed.revoke', 'perimeter.blocklist.feed.rotate']
      .every((a) => actions.includes(a)), [...new Set(actions)].join(','));
  check('audit never contains token values',
    !JSON.stringify(audit.json).includes(newToken) &&
    !JSON.stringify(audit.json).includes(feedToken));

  // Rate limiting: per-token bucket (20/min in this boot) -> 429.
  const rateTok = await req('POST', '/api/perimeter/blocklist/feeds',
    { token: admin, body: { name: 'rate-fw', format: 'plain', source: 'blacklist' } });
  let saw429 = false, retryAfter = '';
  for (let i = 0; i < 30 && !saw429; i++) {
    const r = await req('GET', '/api/perimeter/blocklist/feed/plain',
      { feedToken: rateTok.json.token });
    if (r.status === 429) { saw429 = true; retryAfter = r.headers.get('retry-after') || ''; }
  }
  check('per-token rate limit -> 429 + Retry-After', saw429 && !!retryAfter);
  // Auth-failure bucket (10/min) -> 429 instead of endless 401s.
  let sawAuth429 = false;
  for (let i = 0; i < 20 && !sawAuth429; i++) {
    const r = await req('GET', '/api/perimeter/blocklist/feed/plain',
      { feedToken: 'eoh_feed_brute-force-attempt' });
    if (r.status === 429) sawAuth429 = true;
  }
  check('auth-failure rate limit -> 429', sawAuth429);

  // Persistence: token + signing key survive a restart on the same DB.
  await new Promise((r) => setTimeout(r, 1300));
  await stop(); boot();
  check('server reboots', await waitUp(), log.slice(-400));
  const login2 = await req('POST', '/api/auth/login',
    { body: { email: 'admin@test.local', password: 'AdminPass123!' } });
  const key2 = await req('GET', '/api/perimeter/blocklist/signing-key', { token: login2.json.token });
  check('signing key persists across restart', key2.json.keyId === key.json.keyId, key2.text);
  const feedAfter = await req('GET', '/api/perimeter/blocklist/feed/plain', { feedToken: newToken });
  check('feed token persists across restart', feedAfter.status === 200 &&
    feedAfter.text.includes('45.155.204.10'), feedAfter.text);
  const listAfter = await req('GET', '/api/perimeter/blocklist/feeds', { token: login2.json.token });
  const mainAfter = (listAfter.json.feeds || []).find((f) => f.id === feedId);
  check('use count persisted', !!mainAfter && mainAfter.useCount > 0, listAfter.text);
} catch (e) {
  fail++; console.log('FAIL exception', e?.stack || e, log.slice(-600));
} finally {
  await stop();
}
console.log(`\nblocklist-feed E2E: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

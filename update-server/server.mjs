#!/usr/bin/env node
// Cyverax Horus Shield update server — the SEPARATE update-framework system
// (Gustavo, 2026-12-17): agents poll this server, not the console, for
// signed agent updates. Zero dependencies, Node >= 18.
//
// Trust model:
//   - Every manifest is Ed25519-signed over the canonical bytes
//     {version, channel, url, sha256, releasedAt} (+ rollback:true for a
//     signed rollback manifest). Keep in sync with
//     agent/eyeofhorus-agent.mjs and server/agentUpdates.ts. Older agents
//     compute the 5-field canonical form, so a rollback manifest fails
//     verification there — fail-closed, never a silent downgrade.
//   - Agents pin the public key (pushed by the console on heartbeat) and
//     verify signature + artifact SHA-256 before applying. A tampered
//     manifest or artifact is refused by the agent, never applied.
//   - Preferred publishing: sign OFFLINE with cli.mjs (private key never
//     reaches this server); the server verifies the signature against
//     UPDATE_SIGNING_PUBLIC_KEY_PEM / the key file before accepting.
//     If the server itself holds UPDATE_SIGNING_PRIVATE_KEY_PEM (or a key
//     file in the data dir) it can sign on publish instead — convenient,
//     but then server compromise = signing compromise. Honest tradeoff,
//     documented in README.md.
//   - Rollout rings (% bucket + tenant allow/exclude) are availability
//     control, not access control: agentId/instanceId are self-reported.
//     Set UPDATE_AGENT_TOKEN to require a shared token on agent
//     endpoints; the signature remains the integrity anchor either way.
//
// Env: PORT (8919), HOST (0.0.0.0), UPDATE_DATA_DIR (./data),
//   UPDATE_ADMIN_TOKEN (required for /admin API; unset = admin disabled),
//   UPDATE_AGENT_TOKEN (optional shared agent token),
//   UPDATE_SIGNING_PUBLIC_KEY_PEM, UPDATE_SIGNING_PRIVATE_KEY_PEM,
//   UPDATE_SIGNING_KEY_FILE (private key PEM path),
//   UPDATE_PUBLIC_BASE_URL (absolute artifact URLs; default relative path,
//     which the agent resolves against the update-server URL).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const VERSION_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const CHANNEL_RE = /^[a-z0-9][a-z0-9-]{0,49}$/i;
const FAILURE_STATES = new Set(['refused', 'failed', 'error', 'rollback-unavailable']);
const MAX_BODY = 48 * 1024 * 1024; // base64 artifact upload cap
// Phase 42: local-file read caps. Signing keys / state / artifacts were
// read with fs.readFileSync and no bound, so a substituted or simply
// huge file could OOM the update server at boot or on an agent fetch.
export const MAX_SIGNING_KEY_BYTES = 1024 * 1024;
export const MAX_STATE_BYTES = 16 * 1024 * 1024;
export const MAX_ARTIFACT_BYTES = 32 * 1024 * 1024; // publish cap below
/** Descriptor read of at most maxBytes+1; refuses honestly past the cap
 *  (stat size alone lies for /proc and growing files). */
export function readFileCappedSync(file, maxBytes) {
  const fd = fs.openSync(file, 'r');
  try {
    const chunks = []; let total = 0;
    for (;;) {
      const want = Math.min(64 * 1024, maxBytes + 1 - total);
      if (want <= 0) break;
      const buf = Buffer.alloc(want);
      const n = fs.readSync(fd, buf, 0, want, null);
      if (n === 0) break;
      chunks.push(buf.subarray(0, n)); total += n;
      if (total > maxBytes) break;
    }
    if (total > maxBytes)
      throw new Error(`local file ${file} exceeds the ${maxBytes}-byte read cap; refusing to load it`);
    return Buffer.concat(chunks, total);
  } finally { fs.closeSync(fd); }
}

export function canonicalManifest(m) {
  const o = { version: m.version, channel: m.channel, url: m.url,
    sha256: m.sha256, releasedAt: m.releasedAt };
  if (m.rollback) o.rollback = true;
  return JSON.stringify(o);
}
export function compareVersions(a, b) {
  const pa = String(a || '0').split('.').map((n) => parseInt(n, 10) || 0);
  const pb = String(b || '0').split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) < (pb[i] || 0) ? -1 : 1;
  }
  return 0;
}
/** Same deterministic bucket as the console (server/agentUpdates.ts). */
export function inRolloutBucket(agentId, version, percent) {
  if (percent >= 100) return true;
  if (percent <= 0) return false;
  const h = crypto.createHash('sha256').update(`${agentId}:${version}`).digest();
  return h.readUInt32BE(0) % 100 < percent;
}
export function artifactPath(channel, version) {
  return `/artifacts/${channel}/${version}/eyeofhorus-agent.mjs`;
}
const sha256hex = (buf) => crypto.createHash('sha256').update(buf).digest('hex');
const nowIso = () => new Date().toISOString();
const clean = (v, n = 200) => String(v ?? '').slice(0, n);
function timingEq(a, b) {
  const ba = Buffer.from(String(a || '')), bb = Buffer.from(String(b || ''));
  return ba.length === bb.length && ba.length > 0 && crypto.timingSafeEqual(ba, bb);
}

export function createUpdateServer(opts = {}) {
  const dataDir = opts.dataDir || process.env.UPDATE_DATA_DIR ||
    path.join(path.dirname(fileURLToPath(import.meta.url)), 'data');
  const adminToken = opts.adminToken ?? process.env.UPDATE_ADMIN_TOKEN ?? '';
  const agentToken = opts.agentToken ?? process.env.UPDATE_AGENT_TOKEN ?? '';
  const publicBase = (opts.publicBaseUrl ?? process.env.UPDATE_PUBLIC_BASE_URL ?? '')
    .replace(/\/+$/, '');
  fs.mkdirSync(path.join(dataDir, 'artifacts'), { recursive: true });

  // --- signing keys -------------------------------------------------------
  let privateKeyPem = opts.privateKeyPem ?? process.env.UPDATE_SIGNING_PRIVATE_KEY_PEM ?? '';
  const keyFile = opts.signingKeyFile ?? process.env.UPDATE_SIGNING_KEY_FILE ??
    path.join(dataDir, 'signing-private-key.pem');
  if (!privateKeyPem && fs.existsSync(keyFile)) {
    privateKeyPem = readFileCappedSync(keyFile, MAX_SIGNING_KEY_BYTES).toString('utf8');
  }
  let publicKeyPem = opts.publicKeyPem ?? process.env.UPDATE_SIGNING_PUBLIC_KEY_PEM ?? '';
  if (privateKeyPem) {
    const derived = crypto.createPublicKey(crypto.createPrivateKey(privateKeyPem))
      .export({ type: 'spki', format: 'pem' }).toString();
    if (publicKeyPem && publicKeyPem.trim() !== derived.trim())
      throw new Error('UPDATE_SIGNING_PUBLIC_KEY_PEM does not match the private key');
    publicKeyPem = derived;
  }
  if (!publicKeyPem) {
    // First boot with no keys: generate + persist so the server is usable
    // immediately (one-click). The private key then lives on this server;
    // README documents switching to offline signing.
    const kp = crypto.generateKeyPairSync('ed25519');
    privateKeyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    publicKeyPem = kp.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    fs.writeFileSync(keyFile, privateKeyPem, { mode: 0o600 });
    console.log(`[update-server] generated signing keypair -> ${keyFile} (0600). ` +
      'Pin the public key in the console (UPDATE_SIGNING_PUBLIC_KEY_PEM).');
  }
  const sign = (manifest) => {
    if (!privateKeyPem) return null;
    return crypto.sign(null, Buffer.from(canonicalManifest(manifest)),
      crypto.createPrivateKey(privateKeyPem)).toString('base64');
  };
  const verify = (manifest) => {
    try {
      return !!manifest?.signature && crypto.verify(null,
        Buffer.from(canonicalManifest(manifest)),
        crypto.createPublicKey(publicKeyPem),
        Buffer.from(manifest.signature, 'base64'));
    } catch { return false; }
  };

  // --- state (JSON file, atomic replace; small by design) -----------------
  const stateFile = path.join(dataDir, 'state.json');
  let state = { releases: [], channels: {}, reports: [], agents: {}, audit: [] };
  if (fs.existsSync(stateFile)) {
    // Phase 42: a corrupt/oversize state file must NOT silently reset
    // to empty (that dropped every release/channel/agent record and
    // the next persist() overwrote the evidence). Refuse to start and
    // preserve the file for operator recovery. Only a missing file is
    // a first boot.
    let parsed;
    try {
      parsed = JSON.parse(readFileCappedSync(stateFile, MAX_STATE_BYTES).toString('utf8'));
    } catch (e) {
      throw new Error(`update-server state file ${stateFile} is unreadable/corrupt ` +
        `(${e.message}); refusing to start with empty state. Restore it from backup ` +
        'or move it aside to start fresh -- it has NOT been modified.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) ||
        (parsed.releases !== undefined && !Array.isArray(parsed.releases)) ||
        (parsed.channels !== undefined &&
          (typeof parsed.channels !== 'object' || parsed.channels === null || Array.isArray(parsed.channels))) ||
        (parsed.reports !== undefined && !Array.isArray(parsed.reports)) ||
        (parsed.agents !== undefined &&
          (typeof parsed.agents !== 'object' || parsed.agents === null || Array.isArray(parsed.agents))) ||
        (parsed.audit !== undefined && !Array.isArray(parsed.audit)))
      throw new Error(`update-server state file ${stateFile} has an invalid shape; ` +
        'refusing to start with empty state. Restore it from backup or move it ' +
        'aside to start fresh -- it has NOT been modified.');
    state = { ...state, ...parsed };
  }
  const persist = () => {
    const tmp = `${stateFile}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, stateFile);
  };
  const audit = (action, detail) => {
    state.audit.push({ at: nowIso(), action, detail: clean(detail, 500) });
    if (state.audit.length > 1000) state.audit = state.audit.slice(-1000);
  };

  const manifestOf = (rel) => {
    const m = { version: rel.version, channel: rel.channel,
      url: publicBase ? `${publicBase}${artifactPath(rel.channel, rel.version)}`
        : artifactPath(rel.channel, rel.version),
      sha256: rel.sha256, releasedAt: rel.releasedAt };
    if (rel.rollback) m.rollback = true;
    m.signature = rel.signature;
    // Unsigned, informational only — agents ignore unknown fields and the
    // signature above is what they trust.
    m.notes = rel.notes || '';
    m.rollout = { percent: rel.rolloutPercent, tenants: rel.tenants,
      excludeTenants: rel.excludeTenants, status: rel.status };
    return m;
  };
  // A pre-signed (offline) manifest pins its own url/releasedAt; if the
  // server would serve a different url, the signature would not verify
  // for agents. Refuse such publishes instead of serving a broken manifest.
  const servedUrl = (channel, version) => publicBase
    ? `${publicBase}${artifactPath(channel, version)}` : artifactPath(channel, version);

  const healthOf = (rel) => {
    const rs = state.reports.filter((r) => r.channel === rel.channel &&
      r.toVersion === rel.version);
    const failures = rs.filter((r) => FAILURE_STATES.has(r.state)).length;
    const applied = rs.filter((r) => r.state === 'applied' || r.state === 'rolled-back').length;
    return { reports: rs.length, applied, failures,
      failureRate: rs.length ? failures / rs.length : 0 };
  };
  const publicRelease = (rel) => ({ ...rel, signature: undefined,
    signed: !!rel.signature, health: healthOf(rel),
    isChannelCurrent: state.channels[rel.channel]?.releaseId === rel.id });

  function maybeAutoHalt(rel) {
    if (rel.status !== 'active') return false;
    const h = healthOf(rel);
    if (h.reports >= rel.minReports && h.failureRate > rel.failureThreshold) {
      rel.status = 'halted';
      rel.haltReason = `auto-halt: failure rate ${(h.failureRate * 100).toFixed(0)}% ` +
        `(${h.failures}/${h.reports}) exceeded threshold ` +
        `${(rel.failureThreshold * 100).toFixed(0)}% (min ${rel.minReports} reports)`;
      rel.haltedAt = nowIso();
      audit('auto-halt', `${rel.channel}@${rel.version}: ${rel.haltReason}`);
      return true;
    }
    return false;
  }

  function eligible(rel, { agentId, instanceId }) {
    if (!rel || rel.status !== 'active') return { ok: false, reason: 'not-active' };
    if (rel.tenants.length && !rel.tenants.includes(instanceId || ''))
      return { ok: false, reason: 'tenant-not-targeted' };
    if (instanceId && rel.excludeTenants.includes(instanceId))
      return { ok: false, reason: 'tenant-excluded' };
    if (agentId && !inRolloutBucket(agentId, rel.version, rel.rolloutPercent))
      return { ok: false, reason: 'outside-rollout-ring' };
    return { ok: true };
  }

  // --- HTTP plumbing ------------------------------------------------------
  const rate = new Map(); // ip -> [timestamps], agent endpoints only
  const rateLimited = (req) => {
    const ip = req.socket.remoteAddress || '?';
    const t = Date.now();
    const arr = (rate.get(ip) || []).filter((x) => t - x < 60000);
    arr.push(t); rate.set(ip, arr);
    return arr.length > 600;
  };
  const send = (res, code, body, type = 'application/json') => {
    const buf = Buffer.isBuffer(body) ? body
      : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    res.writeHead(code, { 'Content-Type': type, 'Content-Length': buf.length,
      'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store' });
    res.end(buf);
  };
  const readJson = (req) => new Promise((resolve, reject) => {
    const chunks = []; let size = 0;
    req.on('data', (c) => { size += c.length;
      if (size > MAX_BODY) { reject(new Error('body too large')); req.destroy(); }
      else chunks.push(c); });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new Error('invalid JSON')); }
    });
    req.on('error', reject);
  });
  const isAdmin = (req) => !!adminToken &&
    timingEq((req.headers.authorization || '').replace(/^Bearer\s+/i, ''), adminToken);
  const agentOk = (req) => !agentToken ||
    timingEq(req.headers['x-update-token'] || '', agentToken);

  async function handle(req, res) {
    const url = new URL(req.url || '/', 'http://localhost');
    const p = url.pathname;
    const method = req.method || 'GET';

    if (p === '/health' && method === 'GET')
      return send(res, 200, { ok: true, service: 'eyeofhorus-update-server',
        channels: Object.fromEntries(Object.entries(state.channels).map(([c, v]) => {
          const rel = state.releases.find((r) => r.id === v.releaseId);
          return [c, rel ? { version: rel.version, status: rel.status } : null];
        })),
        adminConfigured: !!adminToken, agentTokenRequired: !!agentToken,
        serverHoldsSigningKey: !!privateKeyPem });
    if (p === '/public-key' && method === 'GET')
      return send(res, 200, { publicKeyPem, algorithm: 'Ed25519' });
    if ((p === '/' || p === '/admin') && method === 'GET')
      return send(res, 200, ADMIN_UI, 'text/html; charset=utf-8');

    // --- agent endpoints --------------------------------------------------
    if (p === '/manifest' && method === 'GET') {
      if (!agentOk(req)) return send(res, 401, { error: 'agent token required' });
      if (rateLimited(req)) return send(res, 429, { error: 'rate limited' });
      const channel = clean(url.searchParams.get('channel') || 'stable', 50);
      const agentId = clean(url.searchParams.get('agentId') || '', 200);
      const instanceId = clean(url.searchParams.get('instanceId') || '', 200);
      const currentVersion = clean(url.searchParams.get('currentVersion') || '', 50);
      const rel = state.releases.find((r) => r.id === state.channels[channel]?.releaseId);
      if (!rel) { res.writeHead(204); return res.end(); }
      const elig = eligible(rel, { agentId, instanceId });
      if (!elig.ok) { res.writeHead(204, { 'X-Update-Reason': elig.reason }); return res.end(); }
      if (currentVersion && !rel.rollback &&
          compareVersions(rel.version, currentVersion) <= 0) {
        res.writeHead(204, { 'X-Update-Reason': 'already-current' }); return res.end();
      }
      if (currentVersion && rel.rollback && rel.version === currentVersion) {
        res.writeHead(204, { 'X-Update-Reason': 'already-rolled-back' }); return res.end();
      }
      return send(res, 200, manifestOf(rel));
    }
    const artMatch = /^\/artifacts\/([^/]+)\/([^/]+)\/eyeofhorus-agent\.mjs$/.exec(p);
    if (artMatch && method === 'GET') {
      if (!agentOk(req)) return send(res, 401, { error: 'agent token required' });
      if (rateLimited(req)) return send(res, 429, { error: 'rate limited' });
      const [, channel, version] = artMatch.map(decodeURIComponent);
      const rel = state.releases.find((r) => r.channel === channel && r.version === version);
      if (!rel) return send(res, 404, { error: 'no such artifact' });
      const file = path.join(dataDir, 'artifacts', `${rel.id}.mjs`);
      if (!fs.existsSync(file)) return send(res, 404, { error: 'artifact file missing' });
      let bytes;
      try { bytes = readFileCappedSync(file, MAX_ARTIFACT_BYTES); }
      catch { return send(res, 500, { error: 'artifact integrity check failed on server; refusing to serve' }); }
      if (sha256hex(bytes) !== rel.sha256)
        return send(res, 500, { error: 'artifact integrity check failed on server; refusing to serve' });
      return send(res, 200, bytes, 'text/javascript; charset=utf-8');
    }
    if ((p === '/report' || p === '/checkin') && method === 'POST') {
      if (!agentOk(req)) return send(res, 401, { error: 'agent token required' });
      if (rateLimited(req)) return send(res, 429, { error: 'rate limited' });
      const b = await readJson(req);
      const agentId = clean(b.agentId, 200);
      if (agentId) {
        state.agents[agentId] = { agentId, instanceId: clean(b.instanceId, 200) || null,
          version: clean(b.fromVersion || b.version, 50) || null,
          channel: clean(b.channel, 50) || 'stable', lastSeen: nowIso(),
          lastState: clean(b.state, 50) || null };
        const ids = Object.keys(state.agents);
        if (ids.length > 20000) for (const id of ids.slice(0, ids.length - 20000))
          delete state.agents[id];
      }
      let halted = null;
      if (p === '/report') {
        const report = { at: nowIso(), agentId: agentId || null,
          instanceId: clean(b.instanceId, 200) || null,
          channel: clean(b.channel, 50) || 'stable',
          state: clean(b.state, 50) || 'reported',
          fromVersion: clean(b.fromVersion, 50) || null,
          toVersion: clean(b.toVersion, 50) || null,
          signatureValid: typeof b.signatureValid === 'boolean' ? b.signatureValid : null,
          detail: clean(b.detail, 500) };
        state.reports.push(report);
        if (state.reports.length > 5000) state.reports = state.reports.slice(-5000);
        const rel = state.releases.find((r) => r.channel === report.channel &&
          r.version === report.toVersion);
        if (rel && maybeAutoHalt(rel)) halted = rel.version;
      }
      persist();
      return send(res, 200, { ok: true, ...(halted ? { rolloutHalted: halted } : {}) });
    }

    // --- admin API ----------------------------------------------------------
    if (p.startsWith('/admin/')) {
      if (!adminToken)
        return send(res, 503, { error: 'admin API disabled: set UPDATE_ADMIN_TOKEN' });
      if (!isAdmin(req)) return send(res, 401, { error: 'admin token required' });

      if (p === '/admin/releases' && method === 'GET')
        return send(res, 200, { releases: state.releases.map(publicRelease),
          channels: state.channels, agents: Object.values(state.agents),
          recentReports: state.reports.slice(-50), audit: state.audit.slice(-50),
          publicKeyPem, serverHoldsSigningKey: !!privateKeyPem });

      if (p === '/admin/releases' && method === 'POST') {
        const b = await readJson(req);
        const version = clean(b.version, 50), channel = clean(b.channel || 'stable', 50);
        if (!VERSION_RE.test(version)) return send(res, 400, { error: 'version must be semver x.y.z' });
        if (!CHANNEL_RE.test(channel)) return send(res, 400, { error: 'invalid channel' });
        if (!b.artifactBase64) return send(res, 400, { error: 'artifactBase64 required' });
        const bytes = Buffer.from(String(b.artifactBase64), 'base64');
        if (!bytes.length || bytes.length > MAX_ARTIFACT_BYTES)
          return send(res, 400, { error: 'artifact empty or >32MB' });
        const sha256 = sha256hex(bytes);
        const releasedAt = clean(b.releasedAt, 40) || nowIso();
        const manifest = { version, channel, url: servedUrl(channel, version),
          sha256, releasedAt, ...(b.rollback ? { rollback: true } : {}) };
        let signature = clean(b.signature, 500);
        if (signature) {
          if (b.url && clean(b.url, 500) !== manifest.url)
            return send(res, 400, { error: `pre-signed manifest url ${b.url} != served url ` +
              `${manifest.url}; sign with the served url (cli.mjs publish does this)` });
          if (!verify({ ...manifest, signature }))
            return send(res, 400, { error: 'signature does not verify against the configured public key; publish refused' });
        } else {
          signature = sign(manifest);
          if (!signature) return send(res, 400, { error: 'no signature supplied and this server ' +
            'holds no signing key (offline-signing mode): publish with cli.mjs --key' });
        }
        const existing = state.releases.find((r) => r.channel === channel && r.version === version);
        if (existing && existing.sha256 !== sha256)
          return send(res, 409, { error: `${channel}@${version} already published with a different ` +
            'artifact hash; versions are immutable — publish a new version' });
        const rel = existing || { id: crypto.randomUUID(), createdAt: nowIso() };
        Object.assign(rel, { version, channel, sha256, size: bytes.length, releasedAt,
          signature, rollback: !!b.rollback, notes: clean(b.notes, 1000),
          status: b.activate === false ? 'draft' : 'active',
          rolloutPercent: clampPct(b.rolloutPercent ?? rel.rolloutPercent ?? 100),
          tenants: strList(b.tenants ?? rel.tenants),
          excludeTenants: strList(b.excludeTenants ?? rel.excludeTenants),
          failureThreshold: clamp01(b.failureThreshold ?? rel.failureThreshold ?? 0.2),
          minReports: Math.max(1, Number(b.minReports ?? rel.minReports ?? 5) || 5),
          haltReason: null, haltedAt: null, updatedAt: nowIso() });
        fs.writeFileSync(path.join(dataDir, 'artifacts', `${rel.id}.mjs`), bytes, { mode: 0o644 });
        if (!existing) state.releases.push(rel);
        if (rel.status === 'active') state.channels[channel] = { releaseId: rel.id, at: nowIso() };
        audit('publish', `${channel}@${version} sha256=${sha256.slice(0, 12)} ` +
          `rollout=${rel.rolloutPercent}% tenants=${rel.tenants.join(',') || 'all'}` +
          `${rel.rollback ? ' ROLLBACK' : ''} status=${rel.status}`);
        persist();
        return send(res, existing ? 200 : 201, { release: publicRelease(rel),
          manifest: manifestOf(rel) });
      }

      const relMatch = /^\/admin\/releases\/([^/]+)(?:\/(rollout|halt|resume|activate|rollback))?$/.exec(p);
      if (relMatch) {
        const rel = state.releases.find((r) => r.id === relMatch[1] ||
          `${r.channel}@${r.version}` === decodeURIComponent(relMatch[1]));
        if (!rel) return send(res, 404, { error: 'no such release' });
        const action = relMatch[2];
        if (!action && method === 'GET') return send(res, 200, { release: publicRelease(rel) });
        if (method !== 'POST' && method !== 'PATCH')
          return send(res, 405, { error: 'method not allowed' });
        const b = await readJson(req).catch(() => ({}));
        if (action === 'rollout' || (!action && method === 'PATCH')) {
          if (b.rolloutPercent !== undefined) rel.rolloutPercent = clampPct(b.rolloutPercent);
          if (b.tenants !== undefined) rel.tenants = strList(b.tenants);
          if (b.excludeTenants !== undefined) rel.excludeTenants = strList(b.excludeTenants);
          if (b.failureThreshold !== undefined) rel.failureThreshold = clamp01(b.failureThreshold);
          if (b.minReports !== undefined)
            rel.minReports = Math.max(1, Number(b.minReports) || 5);
          audit('rollout', `${rel.channel}@${rel.version} -> ${rel.rolloutPercent}% ` +
            `tenants=${rel.tenants.join(',') || 'all'} exclude=${rel.excludeTenants.join(',') || 'none'}`);
        } else if (action === 'halt') {
          rel.status = 'halted'; rel.haltedAt = nowIso();
          rel.haltReason = clean(b.reason, 300) || 'halted by admin';
          audit('halt', `${rel.channel}@${rel.version}: ${rel.haltReason}`);
        } else if (action === 'resume' || action === 'activate') {
          rel.status = 'active'; rel.haltReason = null; rel.haltedAt = null;
          state.channels[rel.channel] = { releaseId: rel.id, at: nowIso() };
          audit(action, `${rel.channel}@${rel.version} is channel current`);
        } else if (action === 'rollback') {
          // Serve this (older) release as a SIGNED rollback manifest.
          // Re-signing needs the private key; in offline mode the admin
          // must republish the old artifact with --rollback via cli.mjs.
          if (!privateKeyPem)
            return send(res, 400, { error: 'offline-signing mode: republish the rollback ' +
              'artifact signed with cli.mjs publish --rollback (server holds no key)' });
          rel.rollback = true;
          rel.signature = sign({ version: rel.version, channel: rel.channel,
            url: servedUrl(rel.channel, rel.version), sha256: rel.sha256,
            releasedAt: rel.releasedAt, rollback: true });
          rel.status = 'active'; rel.haltReason = null; rel.haltedAt = null;
          rel.rolloutPercent = clampPct(b.rolloutPercent ?? 100);
          if (b.tenants !== undefined) rel.tenants = strList(b.tenants);
          state.channels[rel.channel] = { releaseId: rel.id, at: nowIso() };
          audit('rollback', `${rel.channel} rolled back to ${rel.version} at ${rel.rolloutPercent}%`);
        } else return send(res, 404, { error: 'unknown action' });
        rel.updatedAt = nowIso();
        persist();
        return send(res, 200, { release: publicRelease(rel) });
      }
      return send(res, 404, { error: 'unknown admin route' });
    }

    return send(res, 404, { error: 'not found' });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((e) => {
      try { send(res, e.message === 'body too large' ? 413 : 400, { error: e.message }); }
      catch { /* socket gone */ }
    });
  });
  // Phase 36: same slowloris bounds as the console (env-tunable).
  server.headersTimeout = 30000;
  server.requestTimeout = 120000;
  server.keepAliveTimeout = 5000;
  server.timeout = 120000;
  server.maxHeadersCount = 100;
  server.maxConnections = 256;
  server.on('connection', (socket) => {
    const t = setTimeout(() => socket.destroy(), 30000);
    t.unref?.(); socket.__eohDeadline = t;
    socket.on('close', () => clearTimeout(t));
  });
  server.on('request', (req, res) => {
    clearTimeout(req.socket.__eohDeadline);
    const body = setTimeout(() => req.socket.destroy(), 120000);
    body.unref?.(); req.socket.__eohDeadline = body;
    req.on('end', () => clearTimeout(body));
    res.on('finish', () => {
      clearTimeout(body);
      if (!req.socket.destroyed) {
        const t = setTimeout(() => req.socket.destroy(), 30000);
        t.unref?.(); req.socket.__eohDeadline = t;
      }
    });
  });
  server.updateState = () => state;
  server.publicKeyPem = publicKeyPem;
  return server;
}
const clampPct = (v) => Math.min(100, Math.max(0, Number(v) || 0));
const clamp01 = (v) => Math.min(1, Math.max(0, Number(v) || 0));
const strList = (v) => (Array.isArray(v) ? v : String(v || '').split(','))
  .map((s) => clean(s, 200).trim()).filter(Boolean).slice(0, 500);

// Minimal admin UI (EN/ES). Token stays in memory only; all data comes
// from the real admin API — no placeholder/fake rows.
const ADMIN_UI = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyverax Horus Shield Update Server</title>
<style>body{font-family:system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px}
table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:6px 8px;text-align:left}
button{margin-right:6px}pre{background:#111;color:#eee;padding:12px;overflow:auto}</style></head>
<body><h1 id="t-title"></h1>
<p><button onclick="setLang('en')">EN</button><button onclick="setLang('es')">ES</button></p>
<p><label id="t-token"></label> <input id="token" type="password" size="40">
<button id="t-load" onclick="load()"></button></p>
<div id="out"></div>
<script>
const S={en:{title:'Cyverax Horus Shield Update Server',token:'Admin token',load:'Load releases',
 rel:'Releases',none:'No releases published yet.',chan:'Channel',ver:'Version',status:'Status',
 rollout:'Rollout %',health:'Reports / failures',halt:'Halt',resume:'Resume',setPct:'Set %',
 err:'Error',agents:'Agents seen',current:'current'},
 es:{title:'Servidor de actualizaciones Cyverax Horus Shield',token:'Token de administrador',
 load:'Cargar versiones',rel:'Versiones',none:'Aún no hay versiones publicadas.',
 chan:'Canal',ver:'Versión',status:'Estado',rollout:'Despliegue %',
 health:'Informes / fallos',halt:'Detener',resume:'Reanudar',setPct:'Fijar %',
 err:'Error',agents:'Agentes vistos',current:'actual'}};
let lang='en';
function setLang(l){lang=l;render();}
function render(){const s=S[lang];document.getElementById('t-title').textContent=s.title;
 document.getElementById('t-token').textContent=s.token;
 document.getElementById('t-load').textContent=s.load;}
async function api(path,opts){const r=await fetch(path,{...opts,headers:
 {Authorization:'Bearer '+document.getElementById('token').value,
 'Content-Type':'application/json'}});const j=await r.json();
 if(!r.ok)throw new Error(j.error||r.status);return j;}
async function act(id,action,body){try{await api('/admin/releases/'+id+'/'+action,
 {method:'POST',body:JSON.stringify(body||{})});load();}
 catch(e){alert(S[lang].err+': '+e.message);}}
async function setPct(id){const v=prompt(S[lang].rollout,'100');if(v===null)return;
 act(id,'rollout',{rolloutPercent:Number(v)});}
async function load(){const s=S[lang];const out=document.getElementById('out');
 try{const d=await api('/admin/releases');
  if(!d.releases.length){out.innerHTML='<p>'+s.none+'</p>';return;}
  out.innerHTML='<h2>'+s.rel+'</h2><table><tr><th>'+s.chan+'</th><th>'+s.ver+
  '</th><th>'+s.status+'</th><th>'+s.rollout+'</th><th>'+s.health+'</th><th></th></tr>'+
  d.releases.map(r=>'<tr><td>'+r.channel+(r.isChannelCurrent?' ('+s.current+')':'')+
  '</td><td>'+r.version+(r.rollback?' (rollback)':'')+'</td><td>'+r.status+
  (r.haltReason?'<br><small>'+r.haltReason+'</small>':'')+'</td><td>'+r.rolloutPercent+
  '%</td><td>'+r.health.reports+' / '+r.health.failures+'</td><td>'+
  '<button onclick="act(\\''+r.id+'\\',\\'halt\\')">'+s.halt+'</button>'+
  '<button onclick="act(\\''+r.id+'\\',\\'resume\\')">'+s.resume+'</button>'+
  '<button onclick="setPct(\\''+r.id+'\\')">'+s.setPct+'</button></td></tr>').join('')+
  '</table><p>'+s.agents+': '+d.agents.length+'</p><pre>'+
  JSON.stringify(d.recentReports.slice(-10),null,2).replace(/</g,'&lt;')+'</pre>';
 }catch(e){out.innerHTML='<p>'+s.err+': '+e.message+'</p>';}}
render();
</script></body></html>`;

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8919);
  const host = process.env.HOST || '0.0.0.0';
  const server = createUpdateServer();
  server.listen(port, host, () => {
    console.log(`[update-server] listening on http://${host}:${port}`);
    console.log(`[update-server] public key (pin in console):\n${server.publicKeyPem}`);
    if (!process.env.UPDATE_ADMIN_TOKEN)
      console.log('[update-server] WARNING: UPDATE_ADMIN_TOKEN unset — admin API disabled.');
  });
}

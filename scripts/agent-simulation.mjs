#!/usr/bin/env node
// Multi-agent simulation + sustained SIEM ingest harness (phase 4D).
//
// Drives a RUNNING Cyverax Horus Shield server through its real public API:
//   1. enrolls N simulated agents with the enrollment key (real per-agent
//      keys are issued by the server and used for every later call),
//   2. heartbeat rounds: all agents heartbeat concurrently (bounded),
//   3. per-agent event ingest (batch per agent, API-key ingest route),
//   4. sustained SIEM ingest for --sustained-sec seconds at bounded
//      concurrency (batch requests), reporting achieved events/sec,
//   5. console reads (agents list, dashboard, metrics if present).
// Every number is measured wall-clock time of real HTTP requests; errors
// are counted by HTTP status, never hidden. Creates real agents/events --
// point it at a throwaway instance only. For >900 requests from one IP
// raise RATE_LIMIT_API_MAX on the server (per-IP fixed window).
//
// Usage:
//   BASE_URL=http://127.0.0.1:3000 ADMIN_EMAIL=... ADMIN_PASSWORD=... \
//   AGENT_ENROLLMENT_KEY=... node scripts/agent-simulation.mjs \
//     [--agents 120] [--rounds 3] [--concurrency 30] \
//     [--events-per-agent 5] [--sustained-sec 20] [--batch 50] \
//     [--label before] [--out result.json]
const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : dflt;
};
const BASE = (process.env.BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const EMAIL = process.env.ADMIN_EMAIL || '';
const PASSWORD = process.env.ADMIN_PASSWORD || '';
const ENROLL_KEY = process.env.AGENT_ENROLLMENT_KEY || '';
const AGENTS = Math.max(1, Number(opt('agents', 120)));
const ROUNDS = Math.max(1, Number(opt('rounds', 3)));
const CONCURRENCY = Math.max(1, Number(opt('concurrency', 30)));
const EVENTS_PER_AGENT = Math.max(0, Number(opt('events-per-agent', 5)));
const SUSTAINED_SEC = Math.max(0, Number(opt('sustained-sec', 20)));
const BATCH = Math.min(500, Math.max(1, Number(opt('batch', 50))));
const LABEL = String(opt('label', 'run'));
const OUT = opt('out', '');
const RUN_ID = `${LABEL}-${Date.now().toString(36)}`;

if (!EMAIL || !PASSWORD || !ENROLL_KEY) {
  console.error('ADMIN_EMAIL, ADMIN_PASSWORD and AGENT_ENROLLMENT_KEY are required.');
  process.exit(2);
}

const pct = (sorted, p) =>
  sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))] : 0;
function summarize(name, latencies, errorsByStatus, wallMs, units) {
  const s = [...latencies].sort((a, b) => a - b);
  const errors = Object.values(errorsByStatus).reduce((n, v) => n + v, 0);
  return {
    phase: name, requests: latencies.length + errors, errors, errorsByStatus, units,
    wallMs: Math.round(wallMs),
    perSecond: wallMs > 0 ? Math.round((units / wallMs) * 1000 * 10) / 10 : 0,
    p50Ms: Math.round(pct(s, 50) * 10) / 10,
    p95Ms: Math.round(pct(s, 95) * 10) / 10,
    p99Ms: Math.round(pct(s, 99) * 10) / 10,
    maxMs: Math.round((s[s.length - 1] || 0) * 10) / 10,
  };
}

async function req(method, path, { token, apiKey, agentKey, body } = {}) {
  const t0 = performance.now();
  try {
    const res = await fetch(`${BASE}${path}`, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(apiKey ? { 'x-api-key': apiKey } : {}),
        ...(agentKey ? { 'x-agent-key': agentKey } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON */ }
    return { status: res.status, json, ms: performance.now() - t0 };
  } catch (e) {
    return { status: 0, error: String(e?.cause?.code || e?.message || e), ms: performance.now() - t0 };
  }
}

/** Run jobs fn(i) for i<total with bounded concurrency; collect latencies. */
async function pool(total, concurrency, fn) {
  const latencies = [];
  const errorsByStatus = {};
  let next = 0;
  const t0 = performance.now();
  async function worker() {
    while (next < total) {
      const i = next++;
      const r = await fn(i);
      if (r.status >= 200 && r.status < 300) latencies.push(r.ms);
      else errorsByStatus[r.status] = (errorsByStatus[r.status] || 0) + 1;
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, total)) }, worker));
  return { latencies, errorsByStatus, wallMs: performance.now() - t0 };
}

const eventBody = (agentIdx, i) => ({
  message: `sim-agent event ${i} failed password for user simuser${i % 25} from 10.1.${agentIdx % 250}.${i % 250}`,
  host: `sim-host-${RUN_ID}-${agentIdx}`,
  agentName: `sim-host-${RUN_ID}-${agentIdx}`,
  user: `simuser${i % 25}`,
  level: 3 + (i % 5),
  category: 'authentication',
  source: 'agent-simulation',
});

async function main() {
  const health = await req('GET', '/api/health');
  if (health.status !== 200) throw new Error(`health check failed: HTTP ${health.status}`);
  const login = await req('POST', '/api/auth/login', { body: { email: EMAIL, password: PASSWORD } });
  if (login.status !== 200 || !login.json?.token) throw new Error(`login failed: HTTP ${login.status}`);
  const token = login.json.token;
  const keyRes = await req('POST', '/api/api-keys', { token, body: { name: `agent-sim-${RUN_ID}`, scopes: ['ingest'] } });
  if (keyRes.status !== 201 || !keyRes.json?.token) throw new Error(`api-key create failed: HTTP ${keyRes.status}`);
  const apiKey = keyRes.json.token;

  const phases = [];
  const agents = new Array(AGENTS).fill(null);

  // 1. Enroll N agents (bounded concurrency; enrollment is serialized
  //    server-side by design for the licensing seat check).
  {
    const r = await pool(AGENTS, Math.min(CONCURRENCY, 10), async (i) => {
      const res = await req('POST', '/api/agents/enroll', {
        agentKey: ENROLL_KEY,
        body: {
          name: `sim-host-${RUN_ID}-${i}`, hostname: `sim-host-${RUN_ID}-${i}`,
          os: 'Linux (simulated)', version: 'sim-1.0',
          machineId: `sim-${RUN_ID}-${i}`,
          telemetry: { uptimeSec: 3600 + i, loadAvg: 0.5, memUsedPct: 40 },
        },
      });
      if (res.status >= 200 && res.status < 300 && res.json?.agentId && res.json?.agentKey)
        agents[i] = { id: res.json.agentId, key: res.json.agentKey };
      return res;
    });
    phases.push(summarize(`enroll x${AGENTS}`, r.latencies, r.errorsByStatus, r.wallMs, AGENTS));
  }
  const enrolled = agents.filter(Boolean);
  if (!enrolled.length) throw new Error('no agents enrolled; aborting');

  // 2. Heartbeat rounds: every agent heartbeats each round.
  for (let round = 1; round <= ROUNDS; round++) {
    const r = await pool(enrolled.length, CONCURRENCY, (i) =>
      req('POST', `/api/agents/${enrolled[i].id}/heartbeat`, {
        agentKey: enrolled[i].key,
        body: { uptimeSec: 3600 + round * 60, loadAvg: 0.4 + (i % 10) / 10, memUsedPct: 35 + (i % 30) },
      }));
    phases.push(summarize(`heartbeat round ${round} x${enrolled.length} @${CONCURRENCY}`,
      r.latencies, r.errorsByStatus, r.wallMs, enrolled.length));
  }

  // 3. Per-agent ingest: one batch per agent.
  if (EVENTS_PER_AGENT > 0) {
    const r = await pool(enrolled.length, Math.min(CONCURRENCY, 10), (i) =>
      req('POST', '/api/ingest/events', {
        apiKey,
        body: { events: Array.from({ length: EVENTS_PER_AGENT }, (_, j) => eventBody(i, j)) },
      }));
    phases.push(summarize(`agent ingest ${EVENTS_PER_AGENT} ev/agent x${enrolled.length}`,
      r.latencies, r.errorsByStatus, r.wallMs, enrolled.length * EVENTS_PER_AGENT));
  }

  // 4. Sustained SIEM ingest: batch requests until the deadline.
  if (SUSTAINED_SEC > 0) {
    const deadline = Date.now() + SUSTAINED_SEC * 1000;
    const latencies = [];
    const errorsByStatus = {};
    let batches = 0;
    let seq = 0;
    const t0 = performance.now();
    async function worker() {
      while (Date.now() < deadline) {
        const base = seq++ * BATCH;
        const r = await req('POST', '/api/ingest/events', {
          apiKey,
          body: { events: Array.from({ length: BATCH }, (_, j) => eventBody(base % AGENTS, base + j)) },
        });
        if (r.status >= 200 && r.status < 300) { latencies.push(r.ms); batches++; }
        else errorsByStatus[r.status] = (errorsByStatus[r.status] || 0) + 1;
      }
    }
    await Promise.all(Array.from({ length: Math.min(CONCURRENCY, 8) }, worker));
    const wallMs = performance.now() - t0;
    phases.push(summarize(`sustained ingest batch ${BATCH} for ${SUSTAINED_SEC}s`,
      latencies, errorsByStatus, wallMs, batches * BATCH));
  }

  // 5. Console reads at resulting volume (+ metrics endpoint if present).
  for (const [name, path] of [
    ['GET /api/agents', '/api/agents'],
    ['GET /api/dashboard', '/api/dashboard'],
    ['GET /api/metrics', '/api/metrics'],
  ]) {
    const r = await pool(20, 5, () => req('GET', path, { token }));
    phases.push(summarize(`${name} x20`, r.latencies, r.errorsByStatus, r.wallMs, 20));
  }

  const result = {
    label: LABEL, runId: RUN_ID, base: BASE, at: new Date().toISOString(),
    config: { agents: AGENTS, enrolled: enrolled.length, rounds: ROUNDS, concurrency: CONCURRENCY,
      eventsPerAgent: EVENTS_PER_AGENT, sustainedSec: SUSTAINED_SEC, batch: BATCH },
    phases,
    totalErrors: phases.reduce((n, p) => n + p.errors, 0),
  };
  console.log(`\nAgent simulation "${LABEL}" against ${BASE} (${enrolled.length}/${AGENTS} agents, concurrency ${CONCURRENCY})`);
  console.log('| Phase | Req | Errors | Units/s | p50 ms | p95 ms | p99 ms | max ms |');
  console.log('|---|---:|---:|---:|---:|---:|---:|---:|');
  for (const p of phases)
    console.log(`| ${p.phase} | ${p.requests} | ${p.errors}${p.errors ? ` ${JSON.stringify(p.errorsByStatus)}` : ''} | ${p.perSecond} | ${p.p50Ms} | ${p.p95Ms} | ${p.p99Ms} | ${p.maxMs} |`);
  if (OUT) {
    const fs = await import('fs');
    fs.writeFileSync(OUT, JSON.stringify(result, null, 2));
    console.log(`\nWrote ${OUT}`);
  }
  process.exit(result.totalErrors ? 1 : 0);
}

main().catch((e) => { console.error('agent simulation failed:', e.message); process.exit(2); });

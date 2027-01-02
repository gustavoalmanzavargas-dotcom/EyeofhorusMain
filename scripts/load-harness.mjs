#!/usr/bin/env node
// Cyverax Horus Shield load harness (workstream E: scale/load).
//
// Drives a RUNNING Cyverax Horus Shield server through its real public API and
// reports honest latency/throughput numbers (p50/p95/p99, errors) for:
//   1. single-event SIEM ingest (POST /api/security-events, API key)
//   2. batch ingest (POST /api/ingest/events, --batch events/request)
//   3. console reads at the resulting data volume (dashboard, agents,
//      security-events list, Horus Search events, HQL query, global search)
//   4. a concurrent mixed read/write phase
//
// It creates real data (events/alerts) in the target instance -- point it
// at a throwaway instance, never a customer's. It does not fake anything:
// every number is measured wall-clock time of real HTTP requests.
//
// Usage:
//   BASE_URL=http://127.0.0.1:3000 ADMIN_EMAIL=... ADMIN_PASSWORD=... \
//     node scripts/load-harness.mjs [--events 2000] [--batch 100] \
//     [--concurrency 10] [--reads 50] [--label before] [--out result.json]
//
// Exit code is non-zero if any phase has request errors, so CI/drills can
// gate on it. The JSON result (with --out) is the evidence artifact; the
// Markdown table on stdout is for pasting into docs/PRs.

const args = process.argv.slice(2);
const opt = (name, dflt) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : dflt;
};
const BASE = (process.env.BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const EMAIL = process.env.ADMIN_EMAIL || '';
const PASSWORD = process.env.ADMIN_PASSWORD || '';
const EVENTS = Math.max(1, Number(opt('events', 2000)));
const BATCH = Math.min(500, Math.max(1, Number(opt('batch', 100))));
const CONCURRENCY = Math.max(1, Number(opt('concurrency', 10)));
const READS = Math.max(1, Number(opt('reads', 50)));
const LABEL = String(opt('label', 'run'));
const OUT = opt('out', '');

if (!EMAIL || !PASSWORD) {
  console.error('ADMIN_EMAIL and ADMIN_PASSWORD are required (operator login).');
  process.exit(2);
}

const pct = (sorted, p) =>
  sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))] : 0;
function summarize(name, latencies, errors, wallMs, units) {
  const s = [...latencies].sort((a, b) => a - b);
  return {
    phase: name,
    requests: latencies.length + errors,
    errors,
    units,
    wallMs: Math.round(wallMs),
    perSecond: wallMs > 0 ? Math.round((units / wallMs) * 1000 * 10) / 10 : 0,
    p50Ms: Math.round(pct(s, 50) * 10) / 10,
    p95Ms: Math.round(pct(s, 95) * 10) / 10,
    p99Ms: Math.round(pct(s, 99) * 10) / 10,
    maxMs: Math.round((s[s.length - 1] || 0) * 10) / 10,
  };
}

async function req(method, path, { token, apiKey, body } = {}) {
  const t0 = performance.now();
  try {
    const res = await fetch(`${BASE}${path}`, {
      method,
      headers: {
        'content-type': 'application/json',
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(apiKey ? { 'x-api-key': apiKey } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON */ }
    return { status: res.status, json, ms: performance.now() - t0, bytes: text.length };
  } catch (e) {
    return { status: 0, error: String(e?.cause?.code || e?.message || e), ms: performance.now() - t0, bytes: 0 };
  }
}

/** Run `total` jobs through `fn(i)` with bounded concurrency. */
async function pool(total, concurrency, fn) {
  const latencies = [];
  let errors = 0;
  let next = 0;
  const t0 = performance.now();
  async function worker() {
    while (next < total) {
      const i = next++;
      const r = await fn(i);
      if (r.status >= 200 && r.status < 300) latencies.push(r.ms);
      else errors += 1;
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, total) }, worker));
  return { latencies, errors, wallMs: performance.now() - t0 };
}

const eventBody = (i) => ({
  message: `load-harness event ${i} failed password for user loadtest${i % 25} from 10.0.${i % 250}.${(i * 7) % 250}`,
  host: `load-host-${i % 50}`,
  agentName: `load-host-${i % 50}`,
  user: `loadtest${i % 25}`,
  level: 3 + (i % 5), // below default alert threshold for most: SIEM volume, not alert storm
  category: 'authentication',
  source: 'load-harness',
});

async function main() {
  const health = await req('GET', '/api/health');
  if (health.status !== 200) throw new Error(`health check failed: HTTP ${health.status} ${health.error || ''}`);
  const login = await req('POST', '/api/auth/login', { body: { email: EMAIL, password: PASSWORD } });
  if (login.status !== 200 || !login.json?.token) throw new Error(`login failed: HTTP ${login.status}`);
  const token = login.json.token;
  const keyRes = await req('POST', '/api/api-keys', { token, body: { name: `load-harness-${LABEL}`, scopes: ['ingest'] } });
  if (keyRes.status !== 201 || !keyRes.json?.token) throw new Error(`api-key create failed: HTTP ${keyRes.status}`);
  const apiKey = keyRes.json.token;

  const phases = [];

  // Phase 1: single-event ingest, sequential (worst case per-event cost:
  // every request waits for write-through persistence before responding).
  const singleCount = Math.min(EVENTS, 300);
  {
    const r = await pool(singleCount, 1, (i) =>
      req('POST', '/api/security-events', { apiKey, body: eventBody(i) }));
    phases.push(summarize(`ingest single x${singleCount} (sequential)`, r.latencies, r.errors, r.wallMs, singleCount));
  }

  // Phase 2: batch ingest for the remaining volume.
  const remaining = Math.max(0, EVENTS - singleCount);
  const batches = Math.ceil(remaining / BATCH);
  if (batches > 0) {
    const r = await pool(batches, Math.min(CONCURRENCY, 4), (b) =>
      req('POST', '/api/ingest/events', {
        apiKey,
        body: { events: Array.from({ length: Math.min(BATCH, remaining - b * BATCH) }, (_, j) => eventBody(singleCount + b * BATCH + j)) },
      }));
    phases.push(summarize(`ingest batch ${BATCH}/req x${batches} (${remaining} events)`, r.latencies, r.errors, r.wallMs, remaining));
  }

  // Phase 3: console reads at volume.
  const readTargets = [
    ['GET /api/dashboard', () => req('GET', '/api/dashboard', { token })],
    ['GET /api/agents', () => req('GET', '/api/agents', { token })],
    ['GET /api/security-events', () => req('GET', '/api/security-events', { token })],
    ['GET /api/horus-search/events?limit=100', () => req('GET', '/api/horus-search/events?limit=100', { token })],
    ['POST /api/horus-search/hql', () => req('POST', '/api/horus-search/hql', { token, body: { query: 'FROM *\n| WHERE level >= 5\n| SORT timestamp DESC\n| LIMIT 50' } })],
    ['GET /api/search?q=load', () => req('GET', '/api/search?q=load', { token })],
  ];
  for (const [name, fn] of readTargets) {
    const r = await pool(READS, Math.min(CONCURRENCY, 5), fn);
    phases.push(summarize(`${name} x${READS}`, r.latencies, r.errors, r.wallMs, READS));
  }

  // Phase 4: concurrent mixed ingest + dashboard reads.
  {
    const total = CONCURRENCY * 20;
    const r = await pool(total, CONCURRENCY, (i) =>
      i % 2 === 0
        ? req('POST', '/api/security-events', { apiKey, body: eventBody(EVENTS + i) })
        : req('GET', '/api/dashboard', { token }));
    phases.push(summarize(`mixed ingest+dashboard x${total} @${CONCURRENCY} concurrent`, r.latencies, r.errors, r.wallMs, total));
  }

  const result = {
    label: LABEL, base: BASE, at: new Date().toISOString(),
    config: { events: EVENTS, batch: BATCH, concurrency: CONCURRENCY, reads: READS },
    phases,
    totalErrors: phases.reduce((n, p) => n + p.errors, 0),
  };
  console.log(`\nLoad harness "${LABEL}" against ${BASE} (${EVENTS} events, batch ${BATCH}, concurrency ${CONCURRENCY})`);
  console.log('| Phase | Req | Errors | Units/s | p50 ms | p95 ms | p99 ms | max ms |');
  console.log('|---|---:|---:|---:|---:|---:|---:|---:|');
  for (const p of phases) {
    console.log(`| ${p.phase} | ${p.requests} | ${p.errors} | ${p.perSecond} | ${p.p50Ms} | ${p.p95Ms} | ${p.p99Ms} | ${p.maxMs} |`);
  }
  if (OUT) {
    const fs = await import('fs');
    fs.writeFileSync(OUT, JSON.stringify(result, null, 2));
    console.log(`\nWrote ${OUT}`);
  }
  process.exit(result.totalErrors ? 1 : 0);
}

main().catch((e) => { console.error('load harness failed:', e.message); process.exit(2); });

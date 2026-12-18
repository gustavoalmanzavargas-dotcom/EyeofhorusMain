#!/usr/bin/env node
// Phase 4D E2E: scale metrics/backpressure shape, retention+archival,
// IOC confidence/decay config, CIDR + CVE matching, retro-hunt, STIX 2.1
// export, and live keyless feed refresh. Runs against a RUNNING throwaway
// instance; manual test IOCs use documentation ranges / .example domains
// and are labelled as test data. Live refresh needs outbound HTTPS;
// set SKIP_FEED_REFRESH=1 to skip that section (reported as skipped).
//
// Usage: BASE_URL=... ADMIN_EMAIL=... ADMIN_PASSWORD=... \
//   node scripts/scale-intel-test.mjs
const BASE = (process.env.BASE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '');
const EMAIL = process.env.ADMIN_EMAIL || '';
const PASSWORD = process.env.ADMIN_PASSWORD || '';
if (!EMAIL || !PASSWORD) { console.error('ADMIN_EMAIL/ADMIN_PASSWORD required'); process.exit(2); }

let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${extra ? ` — ${extra}` : ''}`);
  cond ? pass++ : fail++;
};
async function req(method, path, { token, apiKey, body } = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(apiKey ? { 'x-api-key': apiKey } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* */ }
  return { status: res.status, json, headers: res.headers };
}

const login = await req('POST', '/api/auth/login', { body: { email: EMAIL, password: PASSWORD } });
check('login', login.status === 200 && !!login.json?.token);
const token = login.json.token;
const keyRes = await req('POST', '/api/api-keys', { token, body: { name: 'scale-intel-test', scopes: ['ingest'] } });
const apiKey = keyRes.json?.token;
check('api key', keyRes.status === 201 && !!apiKey);

// Metrics / backpressure shape
const metrics = await req('GET', '/api/metrics', { token });
check('GET /api/metrics', metrics.status === 200, `status ${metrics.status}`);
check('metrics ingest queue', !!metrics.json?.ingestQueue?.limits && metrics.json.ingestQueue.inFlight >= 0);
check('metrics persist queue', typeof metrics.json?.persistQueue?.writesCompleted === 'number');
check('metrics latency buckets', Array.isArray(metrics.json?.ingestLatency?.bucketCounts));

// Retro-hunt: historical event first, IOC second.
const stamp = Date.now().toString(36);
const retroDomain = `retro-${stamp}.example.com`;
const hist = await req('POST', '/api/ingest/events', { apiKey, body: { events: [{
  message: `dns query for ${retroDomain} from workstation`, host: 'retro-host',
  agentName: 'retro-host', level: 3, category: 'dns', source: 'scale-intel-test',
}] } });
check('historical event ingested (no IOC alert yet)', hist.status === 201 && !JSON.stringify(hist.json).includes('Threat Intel IOC Match'));
const addIoc = await req('POST', '/api/threat-feed/iocs', { token, body: {
  value: retroDomain, type: 'domain', threatType: 'Test', malwareFamily: 'scale-intel-test manual IOC',
} });
check('manual IOC added', addIoc.status === 201, JSON.stringify(addIoc.json));
const retro1 = await req('POST', '/api/threat-feed/retro-hunt', { token, body: { days: 30 } });
check('retro-hunt creates alert', retro1.status === 200 && retro1.json.alertsCreated >= 1,
  JSON.stringify({ scanned: retro1.json?.eventsScanned, matches: retro1.json?.matches, created: retro1.json?.alertsCreated }));
const retro2 = await req('POST', '/api/threat-feed/retro-hunt', { token, body: { days: 30 } });
check('retro-hunt idempotent (no duplicate alerts)', retro2.json?.alertsCreated === 0,
  `second run created ${retro2.json?.alertsCreated}`);

// CIDR + CVE matching (documentation netblock / synthetic CVE id, manual).
await req('POST', '/api/threat-feed/iocs', { token, body: {
  iocs: [
    { value: '203.0.113.0/24', type: 'cidr', threatType: 'Test', malwareFamily: 'TEST-NET-3 manual test netblock' },
    { value: 'CVE-2099-12345', type: 'cve', threatType: 'Test', malwareFamily: 'manual test CVE' },
  ],
} });
const cidrEv = await req('POST', '/api/security-events', { apiKey, body: {
  message: 'connection from 203.0.113.7', host: 'cidr-host', agentName: 'cidr-host',
  source_ip: '203.0.113.7', level: 3, source: 'scale-intel-test',
} });
check('CIDR IOC match alerts', cidrEv.status === 201 &&
  JSON.stringify(cidrEv.json).includes('203.0.113.0/24'), `status ${cidrEv.status}`);
const cveEv = await req('POST', '/api/security-events', { apiKey, body: {
  message: 'scanner found CVE-2099-12345 on host', host: 'cve-host', agentName: 'cve-host',
  level: 3, source: 'scale-intel-test',
} });
check('CVE IOC match alerts', cveEv.status === 201 &&
  JSON.stringify(cveEv.json).includes('CVE-2099-12345'), `status ${cveEv.status}`);

// Confidence + decay config + min-confidence gate.
const iocs = await req('GET', `/api/threat-feed/iocs?q=${retroDomain}`, { token });
const mine = iocs.json?.iocs?.[0];
check('IOC confidence computed', typeof mine?.confidence === 'number' && mine.confidence > 50,
  `confidence=${mine?.confidence} ageDays=${mine?.ageDays} decay=${mine?.decayFactor}`);
await req('POST', '/api/threat-feed/config', { token, body: { decayHalfLifeDays: 7, minConfidence: 100 } });
const gated = await req('POST', '/api/threat-feed/match-test', { token, body: { domain: retroDomain } });
check('minConfidence=100 gates matching', gated.json?.matched === false);
await req('POST', '/api/threat-feed/config', { token, body: { decayHalfLifeDays: 14, minConfidence: 0 } });
const ungated = await req('POST', '/api/threat-feed/match-test', { token, body: { domain: retroDomain } });
check('minConfidence reset re-enables matching', ungated.json?.matched === true);

// STIX 2.1 export from real stored IOCs.
const stix = await req('GET', '/api/threat-feed/export/stix?limit=50000&minConfidence=85', { token });
const objs = stix.json?.objects || [];
check('STIX bundle shape', stix.json?.type === 'bundle' && objs.some((o) => o.type === 'identity'));
check('STIX indicator pattern + confidence', objs.some((o) =>
  o.type === 'indicator' && o.pattern?.includes(retroDomain) && typeof o.confidence === 'number'));
check('STIX CIDR ISSUBSET pattern', objs.some((o) => o.pattern?.includes("ISSUBSET '203.0.113.0/24'")));
check('STIX vulnerability object', objs.some((o) => o.type === 'vulnerability' && o.name === 'CVE-2099-12345'));

// Retention + archival: old event pruned to NDJSON archive.
const oldTs = new Date(Date.now() - 10 * 864e5).toISOString();
await req('POST', '/api/ingest/events', { apiKey, body: { events: [{
  message: `old-event-${stamp} to be archived`, host: 'old-host', agentName: 'old-host',
  level: 3, source: 'scale-intel-test', timestamp: oldTs,
}] } });
await req('PUT', '/api/config', { token, body: { logRetentionDays: 90, retentionArchiveEnabled: true, retentionIntervalHours: 24 } });
// Config PUT forces a retention run at 90d (old event kept); now tighten.
const cfg = await req('PUT', '/api/config', { token, body: { logRetentionDays: 1 } });
check('retention archives + prunes old event',
  (cfg.json?.retentionPruned?.eventsRemoved || 0) >= 1 && (cfg.json?.retentionPruned?.archived || 0) >= 1,
  JSON.stringify(cfg.json?.retentionPruned));
const retStatus = await req('GET', '/api/data-health/retention', { token });
check('archive manifest recorded', (retStatus.json?.archive?.totalEventsArchived || 0) >= 1,
  JSON.stringify(retStatus.json?.archive));
const search = await req('GET', `/api/horus-search/events?limit=100&q=old-event-${stamp}`, { token });
check('pruned event gone from store', !JSON.stringify(search.json || '').includes(`old-event-${stamp}`));
await req('PUT', '/api/config', { token, body: { logRetentionDays: 90 } });

// Live keyless feeds.
if (process.env.SKIP_FEED_REFRESH === '1') {
  console.log('SKIP live feed refresh (SKIP_FEED_REFRESH=1)');
} else {
  const refresh = await req('POST', '/api/threat-feed/refresh', { token, body: {} });
  const feeds = refresh.json?.feeds || {};
  console.log('feeds:', JSON.stringify(feeds));
  for (const name of ['openphish', 'spamhaus-drop', 'ipsum', 'tor-exit', 'cisa-kev'])
    check(`keyless feed ${name} live`, feeds[name]?.ok === true && feeds[name]?.count > 0,
      `count=${feeds[name]?.count} error=${feeds[name]?.error || ''}`);
  const status = await req('GET', '/api/threat-feed/status', { token });
  check('IOC store populated by type', (status.json?.byType?.cidr || 0) > 0 && (status.json?.byType?.cve || 0) > 0,
    JSON.stringify(status.json?.byType));
  check('aging/confidence buckets present', !!status.json?.aging && !!status.json?.confidenceBuckets);
}

console.log(`\nscale-intel-test: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);

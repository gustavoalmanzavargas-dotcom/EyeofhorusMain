#!/usr/bin/env node
// Phase 57: harness admin has no TOTP; admin-2FA enforcement is
// covered by phase57-login-user11-e2e.mjs, so this harness opts out.
// Threat-map real-data-only E2E (Gustavo 2026-12-21): no simulated
// attacks, no invented coordinates/countries, source+timestamp+
// freshness envelope, honest empty/stale states, KEV/EPSS context
// never plotted, auto-refresh config surfaced. Boots built server on
// a throwaway DB with feed auto-refresh + EPSS disabled so nothing
// outbound is fetched. Run: npm run build && node scripts/threatmap-realdata-e2e.mjs
import { spawn } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';

const PORT = 3461, BASE = `http://127.0.0.1:${PORT}`;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eoh-map-'));
const env = { ...process.env, NODE_ENV: 'production', PORT: String(PORT),
  DB_CLIENT: 'better-sqlite3', DB_FILENAME: path.join(tmp, 'test.db'),
  ADMIN_EMAIL: 'admin@example.com', ADMIN_PASSWORD: 'AdminPass123!', REQUIRE_ADMIN_2FA: 'false',
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  THREAT_FEED_AUTO_REFRESH: 'false', EPSS_DISABLED: 'true' };
const srv = spawn('node', ['dist/server.cjs'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
let log = ''; srv.stdout.on('data', (d) => { log += d; }); srv.stderr.on('data', (d) => { log += d; });
let pass = 0, fail = 0;
const check = (name, cond, extra = '') => {
  cond ? pass++ : fail++;
  console.log(`${cond ? 'PASS' : 'FAIL'} ${name}${cond ? '' : ' ' + extra}`);
};
async function req(method, p, { token, body } = {}) {
  const r = await fetch(BASE + p, { method, headers: {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined });
  let json = null; try { json = await r.json(); } catch {}
  return { status: r.status, json };
}
try {
  for (let i = 0; i < 60; i++) {
    try { const r = await fetch(`${BASE}/api/ready`); if (r.ok) break; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  const admin = (await req('POST', '/api/auth/login',
    { body: { email: 'admin@example.com', password: 'AdminPass123!' } })).json.token;
  check('admin login', !!admin, log.slice(-300));

  // Empty state: honest, nothing simulated.
  const empty = (await req('GET', '/api/threats/realtime-attacks', { token: admin })).json;
  check('empty map: zero attacks, zero plotted, provenance present',
    empty.total === 0 && empty.plotted === 0 && empty.unplotted === 0 &&
    empty.dataProvenance?.realDataOnly === true &&
    empty.dataProvenance.sourcesPresent.length === 0 &&
    /no target/.test(empty.dataProvenance.note), JSON.stringify(empty).slice(0, 300));
  const emptyStats = (await req('GET', '/api/threats/stats', { token: admin })).json;
  check('empty stats: feedHealth + auto-refresh disabled surfaced, KEV 0',
    emptyStats.feedHealth?.autoRefresh?.enabled === false &&
    emptyStats.feedHealth.lastOkAt === null &&
    emptyStats.kev?.catalogEntries === 0 &&
    /CISA KEV/.test(emptyStats.kev.source) &&
    emptyStats.geoCoverage === null, JSON.stringify(emptyStats.feedHealth));

  // Manual IP IOC with no GeoIP: listed, never plotted, no country invented.
  await req('POST', '/api/threat-feed/iocs', { token: admin,
    body: { type: 'ip', value: '198.51.100.23', severity: 'CRITICAL', threatType: 'Botnet C2' } });
  // KEV CVE IOC (as the CISA feed would store it): counted, never plotted.
  await req('POST', '/api/threat-feed/iocs', { token: admin, body: {
    type: 'cve', value: 'CVE-2026-12345', severity: 'HIGH',
    kev: { dateAdded: '2026-12-20', dueDate: '2027-01-10',
      knownRansomwareCampaignUse: true, vendorProject: 'Example',
      product: 'Widget', vulnerabilityName: 'Example RCE',
      requiredAction: 'Patch', cwes: ['CWE-78'] } } });

  const page = (await req('GET', '/api/threats/realtime-attacks', { token: admin })).json;
  const ioc = page.attacks.find((a) => a.sourceIp === '198.51.100.23');
  check('no-geo IOC: lat/lng null, plotted=false, country empty, geoNote honest',
    ioc && ioc.sourceLat === null && ioc.sourceLng === null &&
    ioc.plotted === false && ioc.sourceCountry === '' &&
    ioc.geoAccuracy === 'none' && /not plotted/.test(ioc.geoNote),
    JSON.stringify(ioc).slice(0, 300));
  check('no invented target/trajectory fields',
    ioc.targetLat === null && ioc.targetNode === '' && ioc.status === 'FEED-ONLY');
  check('CVE IOC excluded from map rows but counted',
    !page.attacks.some((a) => a.sourceIp === 'CVE-2026-12345') &&
    page.excludedNonIp.cve === 1, JSON.stringify(page.excludedNonIp));
  check('provenance sources = actually present only',
    page.dataProvenance.sourcesPresent.length === 1 &&
    page.dataProvenance.sourcesPresent[0] === 'manual' &&
    /country-only/.test(page.dataProvenance.geoSource),
    JSON.stringify(page.dataProvenance.sourcesPresent));

  const stats = (await req('GET', '/api/threats/stats', { token: admin })).json;
  check('stats: KEV catalog + ransomware count + latest dateAdded real',
    stats.kev.catalogEntries === 1 &&
    stats.kev.knownRansomwareCampaignUse === 1 &&
    stats.kev.latestDateAdded === '2026-12-20', JSON.stringify(stats.kev));
  check('stats: EPSS disabled reported honestly, no score invented',
    stats.epss.disabled === true && stats.epss.highest === null &&
    /FIRST EPSS/.test(stats.epss.source), JSON.stringify(stats.epss));
  check('stats: geo coverage 0% real (1 live IP, no coords), country-only 0',
    stats.geoCoverage === 0 && stats.geoAssessedIocs === 0 &&
    stats.geoCountryOnlyIocs === 0, JSON.stringify({ g: stats.geoCoverage }));

  // Built bundle carries the honest map labelling, no fake categories.
  const html = await (await fetch(BASE + '/')).text();
  const asset = /assets\/[^"]+\.js/.exec(html)?.[0];
  const bundle = asset ? await (await fetch(`${BASE}/${asset}`)).text() : '';
  check('bundle: real-data overlay + stale/empty states present',
    bundle.includes('no simulated attacks') &&
    bundle.includes('STALE FEED DATA') &&
    bundle.includes('Sync verified feeds') &&
    bundle.includes('Feed health'));
  check('bundle: no Feed Target / DDoS legend invention',
    !bundle.includes('Feed Target') && !bundle.includes('24h Geo Profile'));
} finally {
  srv.kill('SIGTERM');
  await new Promise((r) => srv.on('exit', r));
}
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

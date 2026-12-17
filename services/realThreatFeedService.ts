/**
 * Real-Time Threat Feed Service
 *
 * Pulls live IOC telemetry from public feeds and normalizes only what those
 * feeds (plus the GeoIP lookup) actually report:
 * 1. abuse.ch Feodo Tracker (botnet C2 servers)
 * 2. abuse.ch URLhaus (malware payload URLs)
 * 3. SANS Internet Storm Center / DShield (top attacking sources)
 *
 * There is no bundled snapshot and no invented data: if the feeds cannot be
 * fetched, the cache stays empty and the error is reported. Fields the
 * feeds do not provide (target/sensor, confidence, blocked status) are
 * left empty/null -- an IOC being listed by a feed does not mean this
 * platform blocked anything.
 */

export interface RealAttackEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  sourceCountry: string;
  sourceCountryCode: string;
  sourceCity: string;
  sourceLat: number | null;
  sourceLng: number | null;
  sourceAsn: string;
  sourceOrg: string;
  // No target/sensor is known for feed IOCs; these stay empty/null.
  targetNode: string;
  targetCountry: string;
  targetCountryCode: string;
  targetCity: string;
  targetLat: number | null;
  targetLng: number | null;
  threatType: 'Botnet C2' | 'Ransomware' | 'Trojan' | 'DDoS' | 'Exploit' | 'Brute Force' | 'Phishing' | 'InfoStealer';
  malwareFamily: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  protocol: 'HTTPS' | 'TCP' | 'UDP' | 'DNS' | 'SSH' | 'RDP' | 'HTTP' | '';
  port: number | null;
  mitreTactic: string;
  mitreTechnique: string;
  confidence: number | null;
  status: 'OBSERVED';
  payloadUrl?: string;
  reporter?: string;
  referenceUrl?: string;
  attackReportsCount?: number;
  feedSource: string;
}

interface RawThreat {
  ip: string;
  port: number | null;
  feedSource: string;
  malwareFamily: string;
  threatType: RealAttackEvent['threatType'];
  severity: RealAttackEvent['severity'];
  timestamp: string;
  payloadUrl?: string;
  reporter?: string;
  referenceUrl?: string;
  attackReportsCount?: number;
}

class RealThreatFeedManager {
  private cachedAttacks: RealAttackEvent[] = [];
  private lastFetchTime = 0;
  private lastError: string | null = null;
  private isFetching = false;
  private readonly CACHE_TTL_MS = 2 * 60 * 1000; // 2 minutes

  constructor() {
    this.refreshFeeds().catch(err => {
      console.log('[ThreatFeed] Initial feed fetch failed:', err.message);
    });
  }

  /**
   * Pull the live feeds. On total failure the cache is left as-is (empty
   * until the first successful fetch) and the error is recorded -- no
   * snapshot or synthetic IOCs are ever substituted.
   */
  public async refreshFeeds(): Promise<{ ok: boolean; count: number; error: string | null }> {
    if (this.isFetching) {
      return { ok: this.lastFetchTime > 0, count: this.cachedAttacks.length, error: this.lastError };
    }
    this.isFetching = true;

    try {
      const [feodoRes, uhRes, dshieldRes] = await Promise.allSettled([
        fetch('https://feodotracker.abuse.ch/downloads/ipblocklist.json', {
          headers: { 'User-Agent': 'Horus-XDR-Security-Platform' },
          signal: AbortSignal.timeout(6000)
        }).then(r => (r.ok ? r.json() : null)),

        fetch('https://urlhaus.abuse.ch/downloads/json_recent/', {
          headers: { 'User-Agent': 'Horus-XDR-Security-Platform' },
          signal: AbortSignal.timeout(6000)
        }).then(r => (r.ok ? r.json() : null)),

        fetch('https://isc.sans.edu/api/topips/records/20?json', {
          headers: { 'User-Agent': 'Horus-XDR-Security-Platform' },
          signal: AbortSignal.timeout(6000)
        }).then(r => (r.ok ? r.json() : null))
      ]);

      const rawThreatMap = new Map<string, RawThreat>();

      // 1. abuse.ch Feodo Tracker C2 servers
      if (feodoRes.status === 'fulfilled' && Array.isArray(feodoRes.value)) {
        feodoRes.value.forEach((entry: any) => {
          if (!entry || !entry.ip_address) return;
          const ip = entry.ip_address.trim();
          rawThreatMap.set(ip, {
            ip,
            port: entry.port ? Number(entry.port) : null,
            feedSource: 'abuse.ch Feodo Tracker',
            malwareFamily: entry.malware ? `${entry.malware} C2 Server` : 'Botnet C2',
            threatType: 'Botnet C2',
            severity: 'CRITICAL',
            timestamp: entry.last_online || entry.first_seen || '',
            referenceUrl: `https://feodotracker.abuse.ch/browse/host/${ip}/`
          });
        });
      }

      // 2. abuse.ch URLhaus malware payload URLs
      if (uhRes.status === 'fulfilled' && typeof uhRes.value === 'object' && uhRes.value) {
        const keys = Object.keys(uhRes.value).slice(0, 30);
        keys.forEach(k => {
          const items = uhRes.value[k];
          if (Array.isArray(items) && items[0]) {
            const item = items[0];
            try {
              const u = new URL(item.url);
              const host = u.hostname;
              if (/^\d+\.\d+\.\d+\.\d+$/.test(host) && !rawThreatMap.has(host)) {
                const tags = Array.isArray(item.tags) && item.tags.length > 0
                  ? item.tags.join(' / ')
                  : item.threat === 'malware_download' ? 'Malware Payload Dropper' : 'Malicious Endpoint';
                rawThreatMap.set(host, {
                  ip: host,
                  port: u.port ? parseInt(u.port) : (u.protocol === 'https:' ? 443 : 80),
                  feedSource: 'abuse.ch URLhaus',
                  malwareFamily: tags,
                  threatType: item.threat === 'malware_download' ? 'Trojan' : 'Exploit',
                  severity: 'HIGH',
                  timestamp: item.dateadded || item.last_online || '',
                  payloadUrl: item.url,
                  reporter: item.reporter,
                  referenceUrl: item.urlhaus_link || `https://urlhaus.abuse.ch/host/${host}/`
                });
              }
            } catch (e) {}
          }
        });
      }

      // 3. SANS ISC / DShield top attacking sources. The feed reports no
      // port or per-event time, so port stays null and the timestamp is
      // the fetch time (when this source was observed in the feed).
      if (dshieldRes.status === 'fulfilled' && Array.isArray(dshieldRes.value)) {
        const fetchedAt = new Date().toISOString();
        dshieldRes.value.forEach((entry: any) => {
          if (!entry || !entry.source) return;
          const ip = entry.source.trim();
          if (!rawThreatMap.has(ip)) {
            const reports = entry.reports ? Number(entry.reports) : null;
            const targets = entry.targets ? Number(entry.targets) : null;
            rawThreatMap.set(ip, {
              ip,
              port: null,
              feedSource: 'SANS Internet Storm Center (DShield)',
              malwareFamily: reports !== null
                ? `Mass Scanner (${reports.toLocaleString()} reports${targets !== null ? ` / ${targets} targets` : ''})`
                : 'Mass Scanner',
              threatType: 'Brute Force',
              severity: reports !== null && reports > 50000 ? 'CRITICAL' : 'HIGH',
              timestamp: fetchedAt,
              attackReportsCount: reports ?? undefined,
              referenceUrl: `https://isc.sans.edu/ipinfo.html?ip=${ip}`
            });
          }
        });
      }

      const ipList = Array.from(rawThreatMap.keys()).slice(0, 35);
      if (ipList.length === 0) {
        this.lastError = 'Threat feeds returned no data (network error or empty response).';
        return { ok: false, count: this.cachedAttacks.length, error: this.lastError };
      }

      // GeoIP enrichment is best-effort: if it fails, IOCs are still
      // published with empty geo fields rather than discarded or invented.
      const geoData = await fetch('http://ip-api.com/batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(ipList),
        signal: AbortSignal.timeout(7000)
      })
        .then(r => (r.ok ? r.json() : null))
        .catch(() => null);

      const geoByIp = new Map<string, any>();
      if (Array.isArray(geoData)) {
        for (const geo of geoData) {
          if (geo && geo.status === 'success' && geo.query) geoByIp.set(geo.query, geo);
        }
      }

      const newLiveEvents: RealAttackEvent[] = ipList.map((ip) => {
        const threatMeta = rawThreatMap.get(ip)!;
        const geo = geoByIp.get(ip);
        return {
          id: `IOC-${ip.replace(/\./g, '-')}`,
          timestamp: threatMeta.timestamp,
          sourceIp: ip,
          sourceCountry: geo?.country || '',
          sourceCountryCode: geo?.countryCode || '',
          sourceCity: geo?.city || geo?.regionName || '',
          sourceLat: typeof geo?.lat === 'number' ? geo.lat : null,
          sourceLng: typeof geo?.lon === 'number' ? geo.lon : null,
          sourceAsn: geo?.as || '',
          sourceOrg: geo?.org || geo?.isp || '',
          targetNode: '',
          targetCountry: '',
          targetCountryCode: '',
          targetCity: '',
          targetLat: null,
          targetLng: null,
          threatType: threatMeta.threatType,
          malwareFamily: threatMeta.malwareFamily,
          severity: threatMeta.severity,
          protocol: threatMeta.port === 443 ? 'HTTPS' : threatMeta.port === 80 ? 'HTTP' : threatMeta.port === 22 ? 'SSH' : threatMeta.port ? 'TCP' : '',
          port: threatMeta.port,
          mitreTactic: threatMeta.threatType === 'Botnet C2' ? 'Command and Control' : threatMeta.threatType === 'Trojan' ? 'Initial Access' : 'Impact',
          mitreTechnique: threatMeta.threatType === 'Botnet C2' ? 'T1071.001' : threatMeta.threatType === 'Trojan' ? 'T1566' : 'T1498',
          confidence: null,
          status: 'OBSERVED',
          payloadUrl: threatMeta.payloadUrl,
          reporter: threatMeta.reporter,
          referenceUrl: threatMeta.referenceUrl,
          attackReportsCount: threatMeta.attackReportsCount,
          feedSource: threatMeta.feedSource
        };
      });

      this.cachedAttacks = newLiveEvents;
      this.lastFetchTime = Date.now();
      this.lastError = null;
      console.log(`[ThreatFeed] Refreshed ${newLiveEvents.length} live threat IOCs from abuse.ch & SANS ISC.`);
      return { ok: true, count: newLiveEvents.length, error: null };
    } catch (e: any) {
      this.lastError = e?.message || 'Threat feed fetch failed.';
      console.log('[ThreatFeed] Live feed fetch failed:', this.lastError);
      return { ok: false, count: this.cachedAttacks.length, error: this.lastError };
    } finally {
      this.isFetching = false;
    }
  }

  public async getLiveAttacks(limit = 40): Promise<RealAttackEvent[]> {
    if (Date.now() - this.lastFetchTime > this.CACHE_TTL_MS) {
      this.refreshFeeds().catch(() => {});
    }
    return this.cachedAttacks.slice(0, limit);
  }

  public getAttackStats() {
    const attacks = this.cachedAttacks;
    const countryCounts: Record<string, { name: string; code: string; count: number }> = {};
    const threatCounts: Record<string, number> = {};

    attacks.forEach(a => {
      if (a.sourceCountryCode) {
        if (!countryCounts[a.sourceCountryCode]) {
          countryCounts[a.sourceCountryCode] = { name: a.sourceCountry, code: a.sourceCountryCode, count: 0 };
        }
        countryCounts[a.sourceCountryCode].count += 1;
      }
      threatCounts[a.threatType] = (threatCounts[a.threatType] || 0) + 1;
    });

    const topOriginCountries = Object.values(countryCounts)
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    return {
      // Derived only from IOCs actually fetched; nothing is extrapolated.
      totalRealThreatsIndexed: attacks.length,
      currentThreatVelocityEps: '0.0',
      attacksBlocked24h: 0,
      activeSensorsOnline: 0,
      topOriginCountries,
      topTargetNodes: [] as Array<{ name: string; count: number }>,
      threatBreakdown: threatCounts,
      source: attacks.length > 0 ? 'abuse.ch/SANS ISC' : 'none',
      configured: true,
      lastFetchedAt: this.lastFetchTime ? new Date(this.lastFetchTime).toISOString() : null,
      error: this.lastError,
      verifiedSources: [
        'abuse.ch Feodo Tracker',
        'abuse.ch URLhaus',
        'SANS Internet Storm Center (DShield)'
      ]
    };
  }

  /** Most recent genuinely fetched IOC, or null when no feed data exists. */
  public generateDynamicPulse(): RealAttackEvent | null {
    return this.cachedAttacks[0] || null;
  }
}

export const realThreatFeedService = new RealThreatFeedManager();

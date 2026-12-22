// Removed 2026-12-21 (threat-map real-data rule): this module fetched
// threat feeds directly from the browser, bypassing the server-side
// persisted IOC store, provenance, freshness, and tenant scoping.
// The map now reads only the server envelope:
//   GET /api/threats/realtime-attacks  (dataProvenance + feedHealth)
//   GET /api/threats/stats             (feed health, KEV + EPSS)
//   POST /api/threats/refresh          (server-side verified feeds)
// See docs/THREAT-MAP.md. This file intentionally exports nothing.
export {};

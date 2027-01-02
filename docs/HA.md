# High availability & read replicas

Cyverax Horus Shield is a stateless console apart from its database and the `data/`
directory (backups, compliance docs). HA therefore means: a replicated
database, two or more console replicas behind a load balancer, and backups
that are restore-tested. This document is guidance + configuration; it does
not by itself make a deployment highly available.

## What works today

- `GET /api/ready` verifies the database answers (use it as the load
  balancer health check; `/api/health` is process liveness only).
- `GET /api/platform/ha-status` (admin) reports the primary DB client and
  whether `DATABASE_REPLICA_URL` is set. `?probe=1` connects to that
  PostgreSQL replica and reports `pg_is_in_recovery()` and replay lag in
  seconds. Writes always go to the primary; the replica is for reporting /
  backup reads and failover readiness.
- **Failover-readiness verdict** (phase 16C): `ha-status` also returns
  `readiness` — an evidence-based assessment (`not_ready` /
  `partially_ready` / `ready_for_manual_failover`) built only from what
  this instance can verify: primary DB client, replica configuration,
  replica probe (`inRecovery`, replay lag vs `HA_MAX_REPLAY_LAG_SECONDS`,
  default 60), shared-secret presence (names only, never values),
  last recorded backup, and federation child health. The external
  failover manager / load balancer check is always `unknown` — the
  process cannot detect Patroni/repmgr/cloud HA, so their presence is
  never assumed. `automaticFailover` is always `false`: Cyverax Horus Shield has
  no built-in automatic failover, primary election, consensus, or
  split-brain protection, and the verdict never claims otherwise. The
  best possible outcome is ready for **manual** failover. Estimated data
  loss comes from measured replay lag (null/unknown without a probe);
  RTO is always null/unknown because it depends on the external manager
  and operator response.
- Tier-3 encrypted backups with restore tests (see Suites > Tier 3 Backup).

## Recommended topology

1. **PostgreSQL primary** (never SQLite for HA — it is single-host).
   `wal_level=replica`, `max_wal_senders>=2`, a replication user, and
   `pg_hba.conf` entries for the replica.
2. **Streaming replica** via `pg_basebackup -R` (creates `standby.signal`
   and `primary_conninfo`). Set `DATABASE_REPLICA_URL=postgres://...` on
   the console so `ha-status?probe=1` can verify it. Monitor replay lag;
   alert above your RPO (e.g. 60 s).
3. **Failover manager** — external to Cyverax Horus Shield: Patroni, repmgr, or a
   cloud managed HA offering (RDS Multi-AZ, Cloud SQL HA, Azure Flexible
   Server HA). Cyverax Horus Shield does not elect primaries; point its primary
   connection string at the manager's virtual endpoint.
4. **Console replicas**: run 2+ instances behind a TLS-terminating load
   balancer. Every replica must share the same primary DB and the same
   `JWT_SECRET`, `AGENT_ENROLLMENT_KEY`, and `FEDERATION_ENCRYPTION_KEY`
   (if federation is used), or sessions/enrollment will fail per-replica.
   Syslog ingest (UDP/TCP) should be pinned to one replica or fronted by a
   dedicated collector — it is not load-balanced by the HTTP LB.
5. **Backups still required**: replication faithfully copies deletions and
   corruption. Keep scheduled encrypted backups off-host (S3) and run
   restore tests; keep point-in-time recovery (WAL archiving) on the
   primary if your RPO is tighter than the backup interval.

## Honest limits

- No built-in automatic failover, consensus, or split-brain protection —
  that belongs to the database layer (Patroni/cloud HA).
- In-memory state (rate limits, audit forwarding counters before
  flush) is per-replica; this is safe but not shared. Federation nonce
  replay cache and SAML session bindings persist in the database
  (phase 19), loaded fresh per request, so restarts/replicas keep
  replay rejection and SLO SessionIndex.
- A replica that has never been probe-verified (`ha-status?probe=1` with
  `inRecovery:true` and small lag) should be treated as unproven.
- Windows/macOS console builds remain unsigned and untested on real
  machines; HA guidance assumes the Linux self-hosted deployment.

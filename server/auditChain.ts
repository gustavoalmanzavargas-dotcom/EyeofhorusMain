import crypto from 'crypto';

// ---------------------------------------------------------------------------
// Operator audit-log hash chain (Phase 15).
//
// Every new audit entry carries a monotonically increasing `seq`, the
// previous entry's hash (`prevHash`), and its own SHA-256 `hash` over a
// canonical serialization of its fields. Editing, deleting, or reordering
// a retained chained entry breaks verification at that point.
//
// Honest limits: this is tamper-EVIDENCE, not tamper-proofing. An attacker
// with database write access can recompute a consistent chain from any
// point forward; the chain proves a retained log was not quietly edited
// unless the attacker also rewrote every later hash (and any exported /
// forwarded copies, which is where the evidence value lives -- CEF/syslog
// forwarding and exports carry seq+hash). Entries written before this
// phase have no hash: they are counted as legacy-unchained and are NOT
// claimed verified. The log is capped; evicted chained entries fold into
// a persisted anchor {seq, hash, evicted} so verification of the retained
// window still starts from a known point instead of pretending genesis.
// ---------------------------------------------------------------------------

export interface AuditChainAnchor { seq: number; hash: string; evicted: number }

export const AUDIT_GENESIS = 'GENESIS';

const FIELDS = ['seq', 'id', 'timestamp', 'actor', 'role', 'action',
  'detail', 'method', 'path', 'instanceId'] as const;

export function auditEntryHash(entry: any, prevHash: string): string {
  const canonical = FIELDS.map((f) => `${f}=${String(entry?.[f] ?? '')}`).join('\n');
  return crypto.createHash('sha256').update(`${prevHash}\n${canonical}`).digest('hex');
}

export function isChained(entry: any): boolean {
  return !!entry && Number.isInteger(entry.seq) && entry.seq > 0 &&
    typeof entry.hash === 'string' && /^[0-9a-f]{64}$/.test(entry.hash) &&
    typeof entry.prevHash === 'string' && entry.prevHash.length > 0;
}

/** Stamp seq/prevHash/hash onto a fresh entry (mutates and returns it). */
export function chainAuditEntry(entry: any, seq: number, prevHash: string): any {
  entry.seq = seq;
  entry.prevHash = prevHash;
  entry.hash = auditEntryHash(entry, prevHash);
  return entry;
}

export interface AuditVerifyResult {
  ok: boolean;
  checked: number;          // chained entries verified
  legacyUnchained: number;  // pre-chain entries, NOT verified
  anchor: AuditChainAnchor | null;
  headSeq: number | null;
  headHash: string | null;
  brokenAtSeq: number | null;
  reason: string | null;
}

/**
 * Verify a newest-first audit log against the eviction anchor.
 * Chained entries must form a contiguous seq run ending at the head,
 * each hash recomputing and each prevHash linking to its predecessor
 * (or to the anchor / genesis / a legacy head marker at the boundary).
 */
export function verifyAuditChain(entriesNewestFirst: any[],
  anchor: AuditChainAnchor | null): AuditVerifyResult {
  const entries = [...(entriesNewestFirst || [])].reverse(); // oldest first
  const legacy = entries.filter((e) => !isChained(e));
  const chained = entries.filter(isChained);
  const base: AuditVerifyResult = {
    ok: true, checked: 0, legacyUnchained: legacy.length,
    anchor: anchor || null,
    headSeq: chained.length ? chained[chained.length - 1].seq : (anchor?.seq ?? null),
    headHash: chained.length ? chained[chained.length - 1].hash : (anchor?.hash ?? null),
    brokenAtSeq: null, reason: null,
  };
  let expectedPrev: string | null = null;
  let expectedSeq: number | null = null;
  for (const e of chained) {
    if (expectedSeq !== null && e.seq !== expectedSeq) {
      return { ...base, ok: false, brokenAtSeq: e.seq,
        reason: `sequence gap: expected seq ${expectedSeq}, found ${e.seq} (entry deleted or reordered)` };
    }
    if (expectedPrev !== null && e.prevHash !== expectedPrev) {
      return { ...base, ok: false, brokenAtSeq: e.seq,
        reason: `prevHash does not link to seq ${e.seq - 1} (entry inserted, deleted, or reordered)` };
    }
    if (expectedPrev === null) {
      // Boundary: first retained chained entry must link to the anchor,
      // to genesis (seq 1), or to the legacy head it was chained over.
      const okBoundary = anchor
        ? (e.seq === anchor.seq + 1 && e.prevHash === anchor.hash)
        : (e.seq === 1 && (e.prevHash === AUDIT_GENESIS || e.prevHash.startsWith('LEGACY:')));
      if (!okBoundary) {
        return { ...base, ok: false, brokenAtSeq: e.seq,
          reason: anchor
            ? 'first retained entry does not link to the eviction anchor'
            : 'first chained entry is not seq 1 / genesis (earlier chained entries missing)' };
      }
    }
    if (auditEntryHash(e, e.prevHash) !== e.hash) {
      return { ...base, ok: false, brokenAtSeq: e.seq,
        reason: `hash mismatch at seq ${e.seq} (entry content was modified after it was written)` };
    }
    base.checked += 1;
    expectedPrev = e.hash;
    expectedSeq = e.seq + 1;
  }
  return base;
}

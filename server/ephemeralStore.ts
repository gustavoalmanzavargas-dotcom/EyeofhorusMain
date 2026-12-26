import crypto from 'crypto';
import { getStateValue, setStateValue } from './db/stateStore';
import { authSecretForDerivedKeys } from './auth';
import { BoundedSerialQueue } from './boundedQueue';

// ---------------------------------------------------------------------------
// Phase 20: restart/replica-persisted ephemeral security state.
//
// Short-lived security state that used to live only in process memory --
// SAML request/assertion replay IDs, OIDC pending flows (state/nonce/PKCE
// verifier), SSO exchange codes, and brute-force failure-lockout buckets --
// now persists in app_state, so a console restart (or a second replica)
// neither invalidates an in-flight SSO login nor resets a lockout an
// attacker had already earned.
//
// Storage shape per store key: [{ k, c, exp, createdAt }] where
//   k   = SHA-256 of the raw key (state/exchange code/IP) -- the raw
//         bearer value is never stored, so a database read alone cannot
//         replay it;
//   c   = AES-256-GCM ciphertext (iv.tag.data, base64url) of the JSON
//         value, keyed by a key derived from the auth signing secret --
//         exchange-code session tokens and PKCE verifiers are not stored
//         in plaintext;
//   exp = expiry epoch ms; expired entries are pruned on every access
//         and never returned.
// Mutations are serialized per store in-process and the list is capped
// (oldest evicted). Concurrent replicas can last-write-wins a whole list
// under simultaneous mutation; the entries are short-lived and the worst
// case is an SSO flow restarting or a lockout count under-reading by the
// concurrent writes -- never an acceptance of expired/replayed material,
// because take/consume deletes before returning and expiry is checked on
// the stored entry itself.
// ---------------------------------------------------------------------------

interface StoredEntry { k: string; c: string; exp: number; createdAt: number }

// Phase 44: the per-store mutation chain was unbounded. Every mutation
// does a full-list load + save serialized behind all earlier ones, so
// a flood minting mutations (failed logins / feed-auth failures hit
// persisted buckets; SSO starts mint flows) faster than the chain
// drains queued closures -- each retaining its encrypted value --
// without bound. At most EPHEMERAL_MAX_PENDING mutations per store
// are running + queued; excess mutations reject with QueueFullError
// and every caller already handles that honestly: putIfAbsent/take
// fail closed, persisted-bucket callers keep counting on their
// in-memory mirror, put (SSO flow start) surfaces the error instead
// of pretending the flow was stored. Idle store queues are dropped
// from the map so it cannot retain last results either.
export const EPHEMERAL_MAX_PENDING = 256;
const queues = new Map<string, BoundedSerialQueue>();
let totalRejected = 0;

export function ephemeralQueueStats(): {
  stores: number; pending: number; rejected: number;
} {
  let pending = 0;
  for (const q of queues.values()) pending += q.pending;
  return { stores: queues.size, pending, rejected: totalRejected };
}

function hashKey(rawKey: string): string {
  return crypto.createHash('sha256').update(String(rawKey)).digest('hex');
}

async function encryptionKey(): Promise<Buffer> {
  const secret = await authSecretForDerivedKeys();
  return crypto.createHash('sha256')
    .update(`eyeofhorus-ephemeral-v1:${secret}`).digest();
}

async function encryptValue(value: any): Promise<string> {
  const key = await encryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(value ?? null), 'utf8')),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return [iv, tag, data].map((b) => b.toString('base64url')).join('.');
}

async function decryptValue(c: string): Promise<any> {
  const [ivB, tagB, dataB] = String(c).split('.');
  if (!ivB || !tagB || !dataB) throw new Error('malformed ephemeral entry');
  const key = await encryptionKey();
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm', key, Buffer.from(ivB, 'base64url'));
  decipher.setAuthTag(Buffer.from(tagB, 'base64url'));
  const plain = Buffer.concat([
    decipher.update(Buffer.from(dataB, 'base64url')), decipher.final(),
  ]);
  return JSON.parse(plain.toString('utf8'));
}

function validEntry(v: any): v is StoredEntry {
  return !!v && typeof v.k === 'string' && typeof v.c === 'string' &&
    typeof v.exp === 'number' && v.exp > Date.now();
}

async function loadEntries(storeKey: string, cap: number): Promise<StoredEntry[]> {
  const stored = await getStateValue<any>(storeKey);
  const list = Array.isArray(stored) ? stored.filter(validEntry) : [];
  return list.slice(-cap);
}

function mutate<T>(
  storeKey: string, cap: number,
  fn: (list: StoredEntry[]) => Promise<{ list: StoredEntry[]; result: T }>,
): Promise<T> {
  const run = async (): Promise<T> => {
    const { list, result } = await fn(await loadEntries(storeKey, cap));
    await setStateValue(storeKey, list.slice(-cap));
    return result;
  };
  let queue = queues.get(storeKey);
  if (!queue) {
    queue = new BoundedSerialQueue(EPHEMERAL_MAX_PENDING, 'ephemeral-store');
    queues.set(storeKey, queue);
  }
  const p = queue.run(run);
  p.catch((e) => { if (e?.code === 'QUEUE_FULL') totalRejected += 1; });
  const cleanup = () => {
    if (queue.pending === 0 && queues.get(storeKey) === queue)
      queues.delete(storeKey);
  };
  p.then(cleanup, cleanup);
  return p;
}

/** Store value under rawKey for ttlMs. Throws if the database write fails. */
export async function putEphemeral(
  storeKey: string, rawKey: string, value: any, ttlMs: number, cap = 1000,
): Promise<void> {
  const k = hashKey(rawKey);
  const c = await encryptValue(value);
  const now = Date.now();
  await mutate(storeKey, cap, async (list) => ({
    list: [...list.filter((e) => e.k !== k),
      { k, c, exp: now + ttlMs, createdAt: now }],
    result: undefined,
  }));
}

/** Store only if absent (replay guard). Returns false if already present
 *  or if the database is unavailable -- fail closed, never accept. */
export async function putEphemeralIfAbsent(
  storeKey: string, rawKey: string, value: any, expiresAtMs: number,
  cap = 5000,
): Promise<boolean> {
  const k = hashKey(rawKey);
  const c = await encryptValue(value);
  try {
    return await mutate(storeKey, cap, async (list) => {
      if (list.some((e) => e.k === k)) return { list, result: false };
      return {
        list: [...list, { k, c, exp: expiresAtMs, createdAt: Date.now() }],
        result: true,
      };
    });
  } catch {
    return false;
  }
}

/** Read without consuming. Null when absent/expired/undecryptable/DB down. */
export async function getEphemeral<T = any>(
  storeKey: string, rawKey: string, cap = 1000,
): Promise<T | null> {
  try {
    const k = hashKey(rawKey);
    const entry = (await loadEntries(storeKey, cap)).find((e) => e.k === k);
    if (!entry) return null;
    return await decryptValue(entry.c) as T;
  } catch {
    return null;
  }
}

/** Single-use consume: delete first, then return. Null when
 *  absent/expired/undecryptable/DB down (fail closed for bearer codes). */
export async function takeEphemeral<T = any>(
  storeKey: string, rawKey: string, cap = 1000,
): Promise<T | null> {
  const k = hashKey(rawKey);
  try {
    const entry = await mutate(storeKey, cap, async (list) => ({
      list: list.filter((e) => e.k !== k),
      result: list.find((e) => e.k === k) || null,
    }));
    if (!entry) return null;
    return await decryptValue(entry.c) as T;
  } catch {
    return null;
  }
}

export async function removeEphemeral(
  storeKey: string, rawKey: string, cap = 1000,
): Promise<void> {
  const k = hashKey(rawKey);
  await mutate(storeKey, cap, async (list) => ({
    list: list.filter((e) => e.k !== k), result: undefined,
  })).catch(() => { /* expiry prunes it */ });
}

/** Atomic-ish read-modify-write of one entry (lockout buckets).
 *  fn receives the current value (or null) and returns the next value
 *  plus its expiry; returning null deletes the entry. */
export async function mutateEphemeral<T>(
  storeKey: string, rawKey: string, cap: number,
  fn: (current: T | null) => { value: T | null; expiresAtMs: number },
): Promise<T | null> {
  const k = hashKey(rawKey);
  return mutate(storeKey, cap, async (list) => {
    const entry = list.find((e) => e.k === k);
    let current: T | null = null;
    if (entry) {
      try { current = await decryptValue(entry.c) as T; } catch { current = null; }
    }
    const { value, expiresAtMs } = fn(current);
    const rest = list.filter((e) => e.k !== k);
    if (value === null) return { list: rest, result: null };
    const c = await encryptValue(value);
    return {
      list: [...rest, { k, c, exp: expiresAtMs, createdAt: entry?.createdAt ?? Date.now() }],
      result: value,
    };
  });
}

export interface PersistedBucket { count: number; resetAt: number }

/** Phase 21: read a persisted fixed-window bucket (null if none/expired). */
export async function getPersistedBucket(
  storeKey: string, rawKey: string, cap = 5000,
): Promise<PersistedBucket | null> {
  const b = await getEphemeral<PersistedBucket>(storeKey, rawKey, cap);
  return b && b.resetAt > Date.now() ? b : null;
}

/** Phase 21: increment a persisted fixed-window bucket and return it.
 *  Count merges by max against the caller's in-memory mirror count so
 *  concurrent replicas cannot under-count each other away. Throws on
 *  database failure; callers keep an in-memory mirror as fallback. */
export async function hitPersistedBucket(
  storeKey: string, rawKey: string, windowMs: number,
  mirrorCount = 0, cap = 5000,
): Promise<PersistedBucket> {
  const now = Date.now();
  const next = await mutateEphemeral<PersistedBucket>(
    storeKey, rawKey, cap, (current) => {
      const base = current && current.resetAt > now
        ? current : { count: 0, resetAt: now + windowMs };
      const bucket = {
        count: Math.max(base.count + 1, mirrorCount),
        resetAt: base.resetAt,
      };
      return { value: bucket, expiresAtMs: bucket.resetAt };
    });
  return next as PersistedBucket;
}

/** Phase 21: clear a persisted bucket (e.g. successful login). */
export async function clearPersistedBucket(
  storeKey: string, rawKey: string, cap = 5000,
): Promise<void> {
  await removeEphemeral(storeKey, rawKey, cap);
}

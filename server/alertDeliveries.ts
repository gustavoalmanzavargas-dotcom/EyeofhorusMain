// Persistent outbound delivery history + dead-letter queue
// (Phase 10C integrations reliability; Oracle summaries Phase 11A).
//
// Every configured alert-channel dispatch (webhook / Slack / Teams /
// PagerDuty / Jira / email), every operator test-send, and every
// configured Oracle briefing/handover dispatch is recorded
// here with its real per-attempt results. A delivery that still fails
// after its retries (or fails non-retryably, e.g. HTTP 400) becomes a
// dead letter: it stays visible to admins and can be re-driven once the
// destination is fixed, instead of vanishing into a log line.
//
// Honest-data rules: nothing is recorded for a channel that was not
// attempted, unconfigured channels are never recorded as failures or
// successes, and the destination URL/secret is NOT stored -- a redrive
// always uses the channel's *current* configuration, so fixing the URL
// and re-driving is the intended recovery flow. Only a trimmed alert
// snapshot (the fields needed to re-send) is kept.
import { KvStore, nowIso, uid } from './suitesStore';

export interface DeliveryAttempt {
  attempt: number;
  at: string;
  ok: boolean;
  status?: number;
  error?: string;
  /** Backoff slept before the next attempt, when another attempt followed. */
  retryDelayMs?: number;
}

export interface AlertDeliveryRecord {
  id: string;
  channel: string;
  kind: 'alert' | 'test' | 'oracle-summary';
  alertId: string | null;
  /** Oracle summary id (kind oracle-summary only). */
  summaryId?: string | null;
  instanceId: string;
  /** delivered | dead_letter */
  status: 'delivered' | 'dead_letter';
  configured: boolean;
  attempts: DeliveryAttempt[];
  redriveCount: number;
  lastError: string;
  lastStatus: number | null;
  /** Trimmed alert snapshot used to re-drive; never contains secrets. */
  alert: Record<string, any>;
  /** Trimmed Oracle summary snapshot used to re-drive (kind
   *  oracle-summary only); text is capped, truncation is flagged. */
  summary?: Record<string, any> | null;
  createdAt: string;
  updatedAt: string;
  deliveredAt: string | null;
}

interface AlertDeliveriesState {
  deliveries: AlertDeliveryRecord[];
}

// Retention is per kind-group so Oracle briefings can never evict the
// alert dead-letter queue (and vice versa).
const MAX_RECORDS_PER_GROUP = 200;
// Phase 45: retained attempts per record. Redrive appended every new
// attempt forever, so one dead letter re-driven in a loop grew its
// persisted record (and every list response carrying it) without
// bound. Keep the most recent attempts; redriveCount still counts all.
export const MAX_ATTEMPTS_PER_RECORD = 50;
const capAttempts = (attempts: DeliveryAttempt[]): DeliveryAttempt[] =>
  attempts.slice(-MAX_ATTEMPTS_PER_RECORD).map((a) => ({
    ...a, ...(a.error ? { error: String(a.error).slice(0, 2000) } : {}),
  }));
const recordGroup = (kind: string) => kind === 'oracle-summary' ? 'oracle' : 'alert';

const store = new KvStore<AlertDeliveriesState>('alerting.deliveries.v1', () => ({
  deliveries: [],
}));

async function loadState(): Promise<AlertDeliveriesState> {
  const state = await store.load();
  state.deliveries ||= [];
  return state;
}

/** Keep only the fields the channel senders need to re-send the alert. */
export function alertSnapshot(alert: any): Record<string, any> {
  const a = alert || {};
  return {
    id: a.id ?? null,
    level: Number(a.level) || 0,
    rule: String(a.rule || 'Alert').slice(0, 300),
    description: String(a.description || '').slice(0, 2000),
    agentName: String(a.agentName || '').slice(0, 300),
    technique: String(a.technique || '').slice(0, 100),
    timestamp: a.timestamp || null,
    instanceId: a.instanceId || 'default',
  };
}

/** Keep only the fields the summary senders need to re-send. */
export function summarySnapshot(summary: any): Record<string, any> {
  const r = summary || {};
  const text = String(r.text || '');
  return {
    id: r.id ?? null,
    kind: String(r.kind || 'summary').slice(0, 80),
    title: String(r.title || 'Cyverax Horus Shield Oracle summary').slice(0, 300),
    text: text.slice(0, 50000),
    ...(text.length > 50000 ? { textTruncated: true } : {}),
    generatedAt: r.generatedAt || null,
    lang: r.lang || 'en',
    instanceId: r.instanceId || 'default',
    empty: !!r.empty,
    facts: r.facts && typeof r.facts === 'object' &&
      JSON.stringify(r.facts).length <= 20000 ? r.facts
      : { truncated: true }, 
    citations: Array.isArray(r.citations) ? r.citations.slice(0, 200) : [],
  };
}

export async function recordDelivery(input: {
  channel: string;
  kind: 'alert' | 'test' | 'oracle-summary';
  alert?: any;
  summary?: any;
  ok: boolean;
  configured: boolean;
  status?: number;
  error?: string;
  attempts?: DeliveryAttempt[];
}): Promise<AlertDeliveryRecord | null> {
  // Unconfigured channels were never attempted: recording them would
  // invent delivery history. Callers already report configured:false.
  if (!input.configured) return null;
  const now = nowIso();
  const attempts = input.attempts?.length
    ? capAttempts(input.attempts)
    : [{
        attempt: 1, at: now, ok: input.ok,
        ...(input.status !== undefined ? { status: input.status } : {}),
        ...(input.error ? { error: input.error } : {}),
      }];
  const record: AlertDeliveryRecord = {
    id: uid('dlv'),
    channel: input.channel,
    kind: input.kind,
    alertId: input.kind === 'oracle-summary' ? null
      : input.alert?.id ? String(input.alert.id) : null,
    summaryId: input.kind === 'oracle-summary'
      ? (input.summary?.id ? String(input.summary.id) : null) : null,
    instanceId: (input.kind === 'oracle-summary' ? input.summary : input.alert)
      ?.instanceId || 'default',
    status: input.ok ? 'delivered' : 'dead_letter',
    configured: true,
    attempts,
    redriveCount: 0,
    lastError: input.ok ? '' : String(input.error || 'Delivery failed').slice(0, 2000),
    lastStatus: input.status ?? null,
    alert: input.kind === 'oracle-summary' ? {} : alertSnapshot(input.alert),
    summary: input.kind === 'oracle-summary' ? summarySnapshot(input.summary) : null,
    createdAt: now,
    updatedAt: now,
    deliveredAt: input.ok ? now : null,
  };
  await store.mutate((s) => {
    s.deliveries.unshift(record);
    const counts = new Map<string, number>();
    s.deliveries = s.deliveries.filter((d) => {
      const group = recordGroup(d.kind);
      const n = (counts.get(group) || 0) + 1;
      counts.set(group, n);
      return n <= MAX_RECORDS_PER_GROUP;
    });
  });
  return record;
}

export async function listDeliveries(filter: {
  status?: string; channel?: string; kind?: string;
  instanceId?: string; summaryId?: string; limit?: number;
} = {}): Promise<{ deliveries: AlertDeliveryRecord[]; summary: Record<string, number> }> {
  const state = await loadState();
  const scoped = state.deliveries
    .filter((d) => !filter.kind || d.kind === filter.kind)
    .filter((d) => !filter.instanceId || d.instanceId === filter.instanceId)
    .filter((d) => !filter.summaryId || d.summaryId === filter.summaryId);
  const summary = {
    total: scoped.length,
    delivered: scoped.filter((d) => d.status === 'delivered').length,
    deadLetter: scoped.filter((d) => d.status === 'dead_letter').length,
  };
  const limit = Math.min(Math.max(Number(filter.limit) || 50, 1),
    MAX_RECORDS_PER_GROUP * 2);
  const deliveries = scoped
    .filter((d) => !filter.status || d.status === filter.status)
    .filter((d) => !filter.channel || d.channel === filter.channel)
    .slice(0, limit);
  return { deliveries, summary };
}

export async function getDelivery(id: string): Promise<AlertDeliveryRecord | null> {
  const state = await loadState();
  return state.deliveries.find((d) => d.id === id) || null;
}

/** Append a redrive outcome to an existing dead letter. */
export async function applyRedriveResult(id: string, result: {
  ok: boolean; configured: boolean; status?: number; error?: string;
  attempts?: DeliveryAttempt[];
}): Promise<AlertDeliveryRecord | null> {
  let updated: AlertDeliveryRecord | null = null;
  await store.mutate((s) => {
    const record = s.deliveries.find((d) => d.id === id);
    if (!record) return;
    const now = nowIso();
    record.redriveCount += 1;
    record.updatedAt = now;
    if (!result.configured) {
      // Destination was removed/disabled since the failure: stay a dead
      // letter and say so; no attempt was actually sent.
      record.lastError = String(result.error ||
        `${record.channel} is no longer configured; redrive sent nothing.`).slice(0, 2000);
      updated = record;
      return;
    }
    const base = record.attempts[record.attempts.length - 1]?.attempt || 0;
    const extra = (result.attempts?.length ? result.attempts : [{
      attempt: 1, at: now, ok: result.ok,
      ...(result.status !== undefined ? { status: result.status } : {}),
      ...(result.error ? { error: result.error } : {}),
    }]).map((a, i) => ({ ...a, attempt: base + i + 1 }));
    record.attempts = capAttempts([...record.attempts, ...extra]);
    record.lastStatus = result.status ?? null;
    if (result.ok) {
      record.status = 'delivered';
      record.deliveredAt = now;
      record.lastError = '';
    } else {
      record.status = 'dead_letter';
      record.lastError = String(result.error || 'Delivery failed').slice(0, 2000);
    }
    updated = record;
  });
  return updated;
}

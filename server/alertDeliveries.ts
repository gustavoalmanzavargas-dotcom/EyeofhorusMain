// Persistent outbound alert-delivery history + dead-letter queue
// (Phase 10C integrations reliability).
//
// Every configured alert-channel dispatch (webhook / Slack / Teams /
// PagerDuty / Jira / email) and every operator test-send is recorded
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
  kind: 'alert' | 'test';
  alertId: string | null;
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
  createdAt: string;
  updatedAt: string;
  deliveredAt: string | null;
}

interface AlertDeliveriesState {
  deliveries: AlertDeliveryRecord[];
}

const MAX_RECORDS = 200;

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

export async function recordDelivery(input: {
  channel: string;
  kind: 'alert' | 'test';
  alert: any;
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
    ? input.attempts
    : [{
        attempt: 1, at: now, ok: input.ok,
        ...(input.status !== undefined ? { status: input.status } : {}),
        ...(input.error ? { error: input.error } : {}),
      }];
  const record: AlertDeliveryRecord = {
    id: uid('dlv'),
    channel: input.channel,
    kind: input.kind,
    alertId: input.alert?.id ? String(input.alert.id) : null,
    instanceId: input.alert?.instanceId || 'default',
    status: input.ok ? 'delivered' : 'dead_letter',
    configured: true,
    attempts,
    redriveCount: 0,
    lastError: input.ok ? '' : input.error || 'Delivery failed',
    lastStatus: input.status ?? null,
    alert: alertSnapshot(input.alert),
    createdAt: now,
    updatedAt: now,
    deliveredAt: input.ok ? now : null,
  };
  await store.mutate((s) => {
    s.deliveries.unshift(record);
    if (s.deliveries.length > MAX_RECORDS) s.deliveries.length = MAX_RECORDS;
  });
  return record;
}

export async function listDeliveries(filter: {
  status?: string; channel?: string; limit?: number;
} = {}): Promise<{ deliveries: AlertDeliveryRecord[]; summary: Record<string, number> }> {
  const state = await loadState();
  const all = state.deliveries;
  const summary = {
    total: all.length,
    delivered: all.filter((d) => d.status === 'delivered').length,
    deadLetter: all.filter((d) => d.status === 'dead_letter').length,
  };
  const limit = Math.min(Math.max(Number(filter.limit) || 50, 1), MAX_RECORDS);
  const deliveries = all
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
      record.lastError = result.error ||
        `${record.channel} is no longer configured; redrive sent nothing.`;
      updated = record;
      return;
    }
    const base = record.attempts.length;
    const extra = (result.attempts?.length ? result.attempts : [{
      attempt: 1, at: now, ok: result.ok,
      ...(result.status !== undefined ? { status: result.status } : {}),
      ...(result.error ? { error: result.error } : {}),
    }]).map((a, i) => ({ ...a, attempt: base + i + 1 }));
    record.attempts.push(...extra);
    record.lastStatus = result.status ?? null;
    if (result.ok) {
      record.status = 'delivered';
      record.deliveredAt = now;
      record.lastError = '';
    } else {
      record.status = 'dead_letter';
      record.lastError = result.error || 'Delivery failed';
    }
    updated = record;
  });
  return updated;
}

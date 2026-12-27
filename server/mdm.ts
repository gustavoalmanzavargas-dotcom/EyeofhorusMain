import crypto from 'crypto';
import type { Express, Request, Response } from 'express';
import { requireFeature } from './suites';
import {
  KvStore, actorOf, asyncRoute, cleanStr, cleanStrArray, nowIso,
  requireAdmin, sha256Hex, timingSafeEqualStr, uid, type SuitesContext,
} from './suitesStore';
import { recInstance, inScopeAdd, scopedAdd, createInstanceAdd } from './additionsShared';
import { sanitizeValue } from './security';
import { checkEnrollmentGate, effectiveLimitSync, enrolledCount } from './masterLicensing';

// ---------------------------------------------------------------------------
// MDM (mobile device management) -- server/protocol surface.
//
// What is real here: enrollment tokens/codes (QR-style payload), device
// inventory from device check-ins, a policy model (passcode, encryption,
// app allow/block lists, OS floor), server-side compliance evaluation, and
// a command queue (lock / wipe / locate / retire / message) delivered to
// the device on its next check-in, with acknowledgements recorded.
//
// Phase-3 depth: device attestation records (self-reported platform claims
// kept separate from a real server challenge/response key-possession proof;
// Apple App Attest / Play Integrity verification still needs Gustavo's
// Apple/Google program credentials and is never claimed here), device
// groups with inherited policy, command expiry/retry/cancel, inventory
// history, a conditional-access decision flag for an IdP to consume (this
// module reports the decision; it does not itself gate any IdP), bulk
// actions, and a persisted MDM audit trail.
//
// Honest platform limits: forcing lock/wipe/locate on stock iOS/Android
// requires enrollment through Apple Business Manager + an APNs MDM
// certificate (iOS) or Android Enterprise / a managed Play account
// (Android). Those programs/certificates are needs-Gustavo and are NOT
// configured here, so this module runs the "unmanaged agent" path: a
// device-side agent/check-in client that voluntarily reports inventory and
// executes commands it supports. The status endpoint says exactly that;
// nothing here pretends to be Apple/Google MDM.
// ---------------------------------------------------------------------------

type CommandType = 'lock' | 'wipe' | 'locate' | 'retire' | 'message' | 'sync_policy'
  | 'install_app' | 'remove_app' | 'update_app';
const COMMAND_TYPES: CommandType[] = ['lock', 'wipe', 'locate', 'retire', 'message',
  'sync_policy', 'install_app', 'remove_app', 'update_app'];

interface MdmPolicy {
  instanceId?: string;
  id: string; name: string;
  passcodeRequired: boolean; passcodeMinLength: number;
  encryptionRequired: boolean;
  appAllowList: string[]; appBlockList: string[];
  minOsVersion: string;
  requireAttestation?: boolean;
  blockJailbrokenRooted?: boolean;
  requireVerifiedBoot?: boolean;
  maxCheckinAgeHours?: number; // 0 = staleness not evaluated
  // Phase 4C policy depth (all evaluated against self-reported inventory;
  // enforcement on stock iOS/Android still needs Apple/Google programs).
  passcodeMaxAgeDays?: number; // 0 = not evaluated
  maxScreenLockTimeoutSeconds?: number; // 0 = not evaluated
  cameraAllowed?: boolean; // undefined = not evaluated
  bluetoothAllowed?: boolean;
  wifiSsidAllowList?: string[];
  vpnRequired?: boolean;
  maxSecurityPatchAgeDays?: number; // 0 = not evaluated
  blockUnknownSources?: boolean;
  blockUsbDebugging?: boolean;
  blockDeveloperMode?: boolean;
  blockScreenCapture?: boolean;
  backupRequired?: boolean;
  requiredApps?: string[]; // packageIds/names that must be present
  // Compliance actions after the grace window. 'wipe' additionally
  // requires allowAutoWipe:true so it can never be a default accident.
  complianceActions?: string[]; // notify|lock|wipe|retire|conditional_access_block
  complianceGraceHours?: number;
  allowAutoWipe?: boolean;
  autoWipeScope?: string; // full | managed_data
  createdAt: string; updatedAt: string;
}

interface ManagedApp {
  instanceId?: string;
  id: string; name: string; packageId: string; platform: string;
  version: string; minVersion: string;
  source: string; // store | custom | web -- record only, no store integration
  assignment: string; // required | available | blocked
  groupIds: string[]; deviceIds: string[];
  createdAt: string; updatedAt: string; createdBy: string;
  note: string;
}

interface DeviceAttestation {
  status: 'unattested' | 'self_reported' | 'verified_key_possession' | 'failed';
  method: string; // none | self_reported | key_challenge | app_attest | play_integrity | ...
  platform: string;
  keyId: string; // fingerprint of enrolled public key, '' if none
  publicKeyPem: string; // public key only; private key never leaves device
  claims: Record<string, any>; // self-reported, NOT server-verified
  claimsReportedAt: string | null;
  verifiedAt: string | null; // key-possession challenge verified at
  lastChallengeAt: string | null;
  note: string;
}

interface MdmGroup {
  instanceId?: string;
  id: string; name: string; description: string;
  policyId: string | null;
  createdAt: string; updatedAt: string; createdBy: string;
}

interface MdmAuditEntry {
  id: string; at: string; actor: string; action: string;
  instanceId: string; deviceId: string; detail: string;
}

interface MdmDevice {
  instanceId?: string;
  id: string; name: string; platform: string; model: string;
  osVersion: string; serial: string; owner: string;
  secretHash: string;
  policyId: string | null;
  groupIds?: string[];
  enrolledAt: string; lastCheckinAt: string | null;
  inventory: Record<string, any>;
  inventoryHistory?: Array<Record<string, any>>;
  attestation?: DeviceAttestation;
  attestationChallenge?: { id: string; nonceHash: string; expiresAt: string } | null;
  compliance: { compliant: boolean; violations: string[]; evaluatedAt: string | null };
  complianceState?: {
    state: 'compliant' | 'grace' | 'actioned';
    since: string | null; deadline: string | null;
    actionsTaken: Array<Record<string, any>>;
  };
  appInstalls?: Array<Record<string, any>>;
  retired: boolean;
}

interface MdmCommand {
  instanceId?: string;
  id: string; deviceId: string; type: CommandType; payload: Record<string, any>;
  status: 'pending' | 'delivered' | 'acknowledged' | 'failed' | 'cancelled' | 'expired';
  createdAt: string; createdBy: string;
  deliveredAt: string | null; ackedAt: string | null; result: string;
  expiresAt?: string; maxAttempts?: number; attempts?: number;
  ackTimeoutSeconds?: number; retryDelaySeconds?: number;
  nextRetryAt?: string | null; retryOf?: string | null; batchId?: string | null;
  cancelledAt?: string | null; cancelledBy?: string; expiredAt?: string | null;
  lastError?: string;
  history?: Array<{ at: string; event: string; detail: string }>;
  supersededBy?: string | null;
}

interface EnrollmentToken {
  instanceId?: string;
  id: string; codeHash: string; label: string;
  expiresAt: string; maxUses: number; uses: number;
  policyId: string | null; groupId?: string | null;
  createdAt: string; createdBy: string; revoked: boolean;
}

interface MdmState {
  devices: MdmDevice[]; policies: MdmPolicy[];
  commands: MdmCommand[]; tokens: EnrollmentToken[];
  groups?: MdmGroup[]; audit?: MdmAuditEntry[]; apps?: ManagedApp[];
}

const store = new KvStore<MdmState>('ws5.mdm', () => ({
  devices: [], policies: [], commands: [], tokens: [], groups: [], audit: [], apps: [],
}));

const ATTESTATION_NOTE =
  'Platform claims (verified boot, jailbreak/root, hardware-backed key) are ' +
  'self-reported by the device agent and are NOT verified against Apple App ' +
  'Attest / Google Play Integrity (those need Gustavo\'s Apple/Google program ' +
  'credentials). verified_key_possession means only that the device proved ' +
  'possession of the private key matching its enrolled public key.';

function defaultAttestation(): DeviceAttestation {
  return {
    status: 'unattested', method: 'none', platform: '', keyId: '',
    publicKeyPem: '', claims: {}, claimsReportedAt: null,
    verifiedAt: null, lastChallengeAt: null, note: ATTESTATION_NOTE,
  };
}

/** Fill phase-3 fields on state persisted by earlier versions. */
function normalize(state: MdmState): MdmState {
  state.devices ||= []; state.policies ||= []; state.commands ||= [];
  state.tokens ||= []; state.groups ||= []; state.audit ||= []; state.apps ||= [];
  for (const d of state.devices) {
    d.appInstalls ||= [];
    d.complianceState ||= { state: d.compliance?.compliant === false ? 'grace' : 'compliant',
      since: null, deadline: null, actionsTaken: [] };
  }
  for (const c of state.commands) c.history ||= [];
  for (const d of state.devices) {
    d.groupIds ||= []; d.inventoryHistory ||= [];
    d.attestation = { ...defaultAttestation(), ...(d.attestation || {}) };
    d.attestationChallenge ??= null;
  }
  for (const c of state.commands) {
    c.attempts ??= c.deliveredAt ? 1 : 0;
    c.maxAttempts ??= 3; c.ackTimeoutSeconds ??= 3600;
    c.retryDelaySeconds ??= 300; c.nextRetryAt ??= null;
    c.retryOf ??= null; c.batchId ??= null;
    c.expiresAt ??= new Date(new Date(c.createdAt).getTime() + 72 * 3600_000).toISOString();
  }
  return state;
}

async function loadState(): Promise<MdmState> { return normalize(await store.load()); }
async function mutateState<R>(fn: (s: MdmState) => R): Promise<R> {
  return store.mutate((s) => fn(normalize(s)));
}

function audit(state: MdmState, actor: string, action: string,
               instanceId: string, deviceId: string, detail: string): void {
  state.audit!.push({
    id: uid('mdmaudit'), at: nowIso(), actor, action,
    instanceId: instanceId || 'default', deviceId: deviceId || '',
    detail: String(detail || '').slice(0, 1000),
  });
  // Phase 47: per-instance audit retention; one tenant's volume must
  // not evict another tenant's MDM audit trail.
  const inst = instanceId || 'default';
  let keptAudit = 0;
  state.audit = [...state.audit!].reverse().filter((e) => {
    if (recInstance(e) !== inst) return true;
    keptAudit += 1; return keptAudit <= 1000;
  }).reverse();
}

/** Device policy wins; otherwise first group (in groupIds order) with one. */
function effectivePolicy(state: MdmState, device: MdmDevice): MdmPolicy | null {
  if (device.policyId) {
    const own = state.policies.find((p) => p.id === device.policyId);
    if (own) return own;
  }
  for (const gid of device.groupIds || []) {
    const group = state.groups!.find((g) => g.id === gid);
    if (group?.policyId) {
      const inherited = state.policies.find((p) => p.id === group.policyId);
      if (inherited) return inherited;
    }
  }
  return null;
}

function reevaluate(state: MdmState, device: MdmDevice): void {
  device.compliance = evaluateCompliance(device, effectivePolicy(state, device), state);
  applyComplianceActions(state, device);
}

/** Compliance state machine: compliant -> grace (deadline) -> actioned.
 *  Actions queue real commands through the same lifecycle as operator
 *  commands; 'notify' and 'conditional_access_block' are recorded
 *  decisions (no IdP/notification channel is claimed). Auto-wipe needs
 *  both the action listed AND allowAutoWipe:true on the policy. */
function applyComplianceActions(state: MdmState, device: MdmDevice): void {
  const policy = effectivePolicy(state, device);
  device.complianceState ||= { state: 'compliant', since: null, deadline: null, actionsTaken: [] };
  const cs = device.complianceState;
  if (device.retired || device.compliance.compliant || !policy) {
    if (cs.state !== 'compliant') {
      audit(state, 'system', 'mdm.compliance.recovered', recInstance(device), device.id,
        `Device ${device.id} is compliant again; compliance episode closed.`);
    }
    cs.state = 'compliant'; cs.since = null; cs.deadline = null;
    return;
  }
  const actions = (policy.complianceActions || []).filter((a) =>
    ['notify', 'lock', 'wipe', 'retire', 'conditional_access_block'].includes(a));
  if (cs.state === 'compliant') {
    const graceHours = Math.min(Math.max(Number(policy.complianceGraceHours) || 0, 0), 24 * 30);
    cs.state = 'grace'; cs.since = nowIso();
    cs.deadline = new Date(Date.now() + graceHours * 3600_000).toISOString();
    audit(state, 'system', 'mdm.compliance.grace', recInstance(device), device.id,
      `Device ${device.id} non-compliant (${device.compliance.violations.join('; ')}); ` +
      `grace until ${cs.deadline}, then actions: ${actions.join(', ') || '(none configured)'}.`);
  }
  if (cs.state === 'grace' && cs.deadline && Date.parse(cs.deadline) <= Date.now()) {
    cs.state = 'actioned';
    for (const action of actions) {
      if (action === 'notify' || action === 'conditional_access_block') {
        cs.actionsTaken.push({ action, at: nowIso(),
          detail: action === 'notify'
            ? 'Recorded for operator notification (no notification channel claimed).'
            : 'Conditional-access decision is block until compliant (IdP must consume it).' });
        audit(state, 'system', `mdm.compliance.action.${action}`, recInstance(device), device.id,
          `Compliance action ${action} recorded for device ${device.id}.`);
        continue;
      }
      if (action === 'wipe' && policy.allowAutoWipe !== true) {
        cs.actionsTaken.push({ action, at: nowIso(), skipped: true,
          detail: 'Auto-wipe skipped: policy does not set allowAutoWipe:true.' });
        audit(state, 'system', 'mdm.compliance.action.wipe-skipped', recInstance(device), device.id,
          'Auto-wipe skipped (allowAutoWipe not enabled on policy).');
        continue;
      }
      const body = action === 'wipe'
        ? { confirm: 'WIPE', scope: policy.autoWipeScope || 'managed_data' } : {};
      const command = makeCommand(device, action as CommandType, body, 'system:compliance');
      state.commands.push(command);
      cs.actionsTaken.push({ action, at: nowIso(), commandId: command.id,
        detail: `${action} queued for next check-in (unmanaged-agent path).` });
      audit(state, 'system', `mdm.compliance.action.${action}`, recInstance(device), device.id,
        `Compliance ${action} command ${command.id} queued after grace window.`);
    }
    cs.actionsTaken = cs.actionsTaken.slice(-50);
  }
}

/** Conditional-access decision flag for an IdP/gateway to consume. */
function conditionalAccess(state: MdmState, device: MdmDevice) {
  const policy = effectivePolicy(state, device);
  const reasons: string[] = [];
  if (device.retired) reasons.push('Device is retired.');
  if (!device.compliance?.compliant) {
    reasons.push(...(device.compliance?.violations || ['Device is not compliant.']));
  }
  const maxAge = Number(policy?.maxCheckinAgeHours) || 0;
  const stale = maxAge > 0 && (!device.lastCheckinAt ||
    Date.now() - new Date(device.lastCheckinAt).getTime() > maxAge * 3600_000);
  if (stale) reasons.push(`No check-in within the policy window of ${maxAge}h.`);
  return {
    allowed: reasons.length === 0,
    decision: reasons.length === 0 ? 'allow' : 'block',
    reasons, staleCheckin: stale,
    compliant: !!device.compliance?.compliant,
    attestationStatus: device.attestation?.status || 'unattested',
    evaluatedAt: nowIso(),
    note: 'Decision flag only: an IdP/gateway must consume this to enforce access.',
  };
}

function recordInventory(device: MdmDevice, source: string): void {
  const snapshot = JSON.parse(JSON.stringify(device.inventory || {}));
  const prev = device.inventoryHistory![device.inventoryHistory!.length - 1];
  const changedKeys = prev
    ? [...new Set([...Object.keys(prev.inventory || {}), ...Object.keys(snapshot)])]
        .filter((k) => JSON.stringify(prev.inventory?.[k]) !== JSON.stringify(snapshot[k]))
    : Object.keys(snapshot);
  device.inventoryHistory!.push({
    at: nowIso(), source, osVersion: device.osVersion,
    inventory: snapshot, changedKeys,
    compliant: device.compliance?.compliant ?? null,
    violations: device.compliance?.violations || [],
  });
  if (device.inventoryHistory!.length > 50) {
    device.inventoryHistory = device.inventoryHistory!.slice(-50);
  }
}

/** Expire stale commands; requeue delivered-but-unacked ones for retry. */
function sweepCommands(state: MdmState): { expired: number; requeued: number; failed: number } {
  let expired = 0, requeued = 0, failed = 0;
  const now = Date.now();
  for (const d of state.devices) if (!d.retired) reevaluate(state, d);
  for (const c of state.commands) {
    if (c.status !== 'pending' && c.status !== 'delivered') continue;
    if (c.expiresAt && new Date(c.expiresAt).getTime() <= now) {
      c.status = 'expired'; c.expiredAt = nowIso();
      c.history = [...(c.history || []), { at: nowIso(), event: 'expired', detail: 'Expired before acknowledgement' }];
      c.lastError = 'Command expired before acknowledgement.';
      expired++;
      audit(state, 'system', 'mdm.command.expired', recInstance(c), c.deviceId,
        `${c.type} command ${c.id} expired after ${c.attempts || 0} attempt(s).`);
      continue;
    }
    if (c.status === 'delivered' && c.deliveredAt &&
        now - new Date(c.deliveredAt).getTime() > (c.ackTimeoutSeconds || 3600) * 1000) {
      if ((c.attempts || 0) < (c.maxAttempts || 3)) {
        c.status = 'pending';
        c.nextRetryAt = new Date(now + (c.retryDelaySeconds ?? 300) * 1000).toISOString();
        c.lastError = 'No acknowledgement within the ack timeout; queued for retry.';
        requeued++;
        audit(state, 'system', 'mdm.command.retry-queued', recInstance(c), c.deviceId,
          `${c.type} command ${c.id} ack timeout; retry at ${c.nextRetryAt}.`);
      } else {
        c.status = 'failed'; c.ackedAt = nowIso();
        c.result = 'No acknowledgement after maximum delivery attempts.';
        c.lastError = c.result;
        failed++;
        audit(state, 'system', 'mdm.command.failed', recInstance(c), c.deviceId,
          `${c.type} command ${c.id} failed: ${c.result}`);
      }
    }
  }
  // Phase 47: bounded terminal-command retention per instance
  // (pending/delivered are never pruned).
  const terminal = new Set(['acknowledged', 'failed', 'cancelled', 'expired']);
  const keptTerminal = new Map<string, number>();
  state.commands = [...state.commands].reverse().filter((c) => {
    c.history = (c.history || []).slice(-50);
    if (!terminal.has(c.status)) return true;
    const inst = recInstance(c);
    const n = (keptTerminal.get(inst) || 0) + 1;
    keptTerminal.set(inst, n);
    return n <= 2000;
  }).reverse();
  return { expired, requeued, failed };
}

function applyAttestationReport(device: MdmDevice, body: any): void {
  const att = device.attestation!;
  const report = (body?.attestation && typeof body.attestation === 'object')
    ? body.attestation : null;
  const pem = cleanStr(body?.attestationPublicKeyPem || report?.publicKeyPem, 4000);
  if (pem) {
    try {
      const key = crypto.createPublicKey(pem);
      const der = key.export({ type: 'spki', format: 'der' }) as Buffer;
      att.publicKeyPem = key.export({ type: 'spki', format: 'pem' }) as string;
      att.keyId = sha256Hex(der);
    } catch {
      att.status = 'failed'; att.method = 'key_challenge';
      att.note = 'Enrolled attestation public key could not be parsed. ' + ATTESTATION_NOTE;
    }
  }
  if (report) {
    const allowedClaims = ['hardwareBacked', 'bootloaderLocked', 'verifiedBoot',
      'jailbroken', 'rooted', 'debuggerAttached', 'emulator', 'osPatchLevel',
      'securityPatchLevel', 'keyAttestationLevel'];
    const claims: Record<string, any> = {};
    for (const k of allowedClaims) {
      if (report.claims?.[k] !== undefined) claims[k] = sanitizeValue(report.claims[k], 0);
      else if (report[k] !== undefined) claims[k] = sanitizeValue(report[k], 0);
    }
    if (Object.keys(claims).length > 0) {
      att.claims = { ...att.claims, ...claims };
      att.claimsReportedAt = nowIso();
      att.platform = cleanStr(report.platform, 50) || device.platform;
      if (att.status !== 'verified_key_possession' && att.status !== 'failed') {
        att.status = 'self_reported';
        att.method = cleanStr(report.method, 50) || 'self_reported';
      }
    }
  }
  att.note = ATTESTATION_NOTE;
}

function commandOptions(body: any) {
  const clampSec = (v: any, dflt: number, min: number, max: number) =>
    Math.min(Math.max(v === undefined || v === null || v === '' || !Number.isFinite(Number(v))
      ? dflt : Number(v), min), max);
  const ttlSeconds = clampSec(body?.ttlSeconds,
    (Number(body?.ttlHours) || 72) * 3600, 1, 30 * 24 * 3600);
  return {
    expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
    maxAttempts: Math.min(Math.max(Number(body?.maxAttempts) || 3, 1), 10),
    ackTimeoutSeconds: clampSec(body?.ackTimeoutSeconds, 3600, 1, 7 * 24 * 3600),
    retryDelaySeconds: clampSec(body?.retryDelaySeconds, 300, 0, 24 * 3600),
  };
}

function makeCommand(device: MdmDevice, type: CommandType, body: any,
                     actor: string, batchId: string | null = null,
                     retryOf: string | null = null): MdmCommand {
  return {
    id: uid('mdmcmd'), instanceId: recInstance(device), deviceId: device.id, type,
    payload: type === 'message' ? { text: cleanStr(body?.text, 500) }
      : type === 'wipe' ? { scope: body?.scope === 'full' ? 'full' : 'managed_data',
          note: 'Agent executes the wipe scope it supports; forced stock iOS/Android wipe needs Apple/Google programs.' }
      : type === 'lock' ? { message: cleanStr(body?.message || body?.text, 500) }
      : ['install_app', 'remove_app', 'update_app'].includes(type)
        ? { appId: cleanStr(body?.appId, 100), name: cleanStr(body?.name, 200),
            packageId: cleanStr(body?.packageId, 200), version: cleanStr(body?.version, 50),
            source: cleanStr(body?.source, 50) || 'custom',
            note: 'Managed-app record command; store delivery needs Apple/Google program accounts.' }
        : {},
    status: 'pending', createdAt: nowIso(), createdBy: actor,
    deliveredAt: null, ackedAt: null, result: '',
    ...commandOptions(body),
    attempts: 0, nextRetryAt: null, retryOf, batchId,
    cancelledAt: null, cancelledBy: '', expiredAt: null, lastError: '',
    history: [{ at: nowIso(), event: 'created', detail: `Queued by ${actor}` }],
    supersededBy: null,
  };
}

// Sanitized device identity for the asset register (Phase 12): only the
// fields dedupe/profile need -- never secrets, attestation keys, or the
// full self-reported inventory (which can carry location/app data).
export async function listMdmDevicesForAssets(): Promise<any[]> {
  const state = await loadState();
  return state.devices.map((d) => {
    const inv = d.inventory || {};
    const pick = (...keys: string[]) => {
      for (const k of keys) if (typeof inv[k] === 'string' && inv[k]) return inv[k];
      return '';
    };
    return {
      id: d.id, instanceId: recInstance(d), name: d.name,
      platform: d.platform, model: d.model, osVersion: d.osVersion,
      serial: d.serial, owner: d.owner, enrolledAt: d.enrolledAt,
      lastCheckinAt: d.lastCheckinAt, retired: d.retired,
      compliant: d.compliance?.compliant ?? null,
      identity: {
        hostname: pick('hostname', 'hostName', 'deviceName'),
        ip: pick('ip', 'ipAddress'), ipAddress: pick('ipAddress'),
        mac: pick('mac', 'macAddress'), macAddress: pick('macAddress'),
        wifiMac: pick('wifiMac', 'wifiMacAddress'),
        ethernetMac: pick('ethernetMac', 'ethernetMacAddress'),
        serial: pick('serial', 'serialNumber'),
        machineId: pick('machineId'), deviceId: pick('deviceId'),
      },
    };
  });
}

export async function mdmDeviceCount(instanceIds?: string[] | null): Promise<number> {
  const state = await loadState();
  return state.devices.filter((d) => !d.retired &&
    (!instanceIds || instanceIds.includes(recInstance(d)))).length;
}

function publicDevice(state: MdmState, d: MdmDevice, includeHistory = false) {
  const { secretHash: _omit, attestationChallenge: _chal, inventoryHistory, ...rest } = d;
  const attestation = d.attestation
    ? { ...d.attestation, publicKeyPem: d.attestation.publicKeyPem ? '(enrolled)' : '' }
    : defaultAttestation();
  return {
    ...rest, attestation,
    groupIds: d.groupIds || [],
    groups: (d.groupIds || [])
      .map((gid) => state.groups!.find((g) => g.id === gid))
      .filter(Boolean)
      .map((g: any) => ({ id: g.id, name: g.name, policyId: g.policyId })),
    effectivePolicyId: effectivePolicy(state, d)?.id || null,
    conditionalAccess: conditionalAccess(state, d),
    inventoryHistoryCount: (inventoryHistory || []).length,
    ...(includeHistory ? { inventoryHistory: inventoryHistory || [] } : {}),
  };
}

function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

export function evaluateCompliance(device: MdmDevice, policy: MdmPolicy | null, state?: MdmState) {
  const violations: string[] = [];
  if (!policy) return { compliant: true, violations, evaluatedAt: nowIso() };
  const inv = device.inventory || {};
  if (policy.passcodeRequired && inv.passcodeSet !== true) {
    violations.push('Passcode is required by policy but the device does not report one set.');
  }
  if (policy.encryptionRequired && inv.encryptionEnabled !== true) {
    violations.push('Disk/device encryption is required by policy but is not reported enabled.');
  }
  if (policy.minOsVersion && device.osVersion &&
      compareVersions(device.osVersion, policy.minOsVersion) < 0) {
    violations.push(`OS ${device.osVersion} is below the policy floor ${policy.minOsVersion}.`);
  }
  const apps: string[] = Array.isArray(inv.apps) ? inv.apps.map(String) : [];
  for (const blocked of policy.appBlockList) {
    if (apps.some((a) => a.toLowerCase() === blocked.toLowerCase())) {
      violations.push(`Blocked app present: ${blocked}`);
    }
  }
  const att = device.attestation;
  if (policy.requireAttestation && att?.status !== 'verified_key_possession') {
    violations.push('Policy requires verified device attestation (key-possession ' +
      `challenge); device status is ${att?.status || 'unattested'}.`);
  }
  if (policy.blockJailbrokenRooted &&
      (att?.claims?.jailbroken === true || att?.claims?.rooted === true)) {
    violations.push('Device reports jailbreak/root, which policy blocks (self-reported claim).');
  }
  if (policy.requireVerifiedBoot && att?.claims?.verifiedBoot !== true) {
    violations.push('Policy requires verified boot; device does not report it (self-reported claim).');
  }
  if (policy.appAllowList.length > 0) {
    for (const app of apps) {
      if (!policy.appAllowList.some((a) => a.toLowerCase() === app.toLowerCase())) {
        violations.push(`App not on allow list: ${app}`);
      }
    }
  }
  // --- Phase 4C policy depth (self-reported inventory fields) ---
  const num = (v: any) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  if (policy.passcodeRequired && num(inv.passcodeLength) !== null &&
      inv.passcodeLength < (policy.passcodeMinLength || 6))
    violations.push(`Passcode length ${inv.passcodeLength} is below the policy minimum ${policy.passcodeMinLength}.`);
  if ((policy.passcodeMaxAgeDays || 0) > 0 && num(inv.passcodeAgeDays) !== null &&
      inv.passcodeAgeDays > policy.passcodeMaxAgeDays!)
    violations.push(`Passcode is ${inv.passcodeAgeDays} days old (policy max ${policy.passcodeMaxAgeDays}).`);
  if ((policy.maxScreenLockTimeoutSeconds || 0) > 0 &&
      num(inv.screenLockTimeoutSeconds) !== null &&
      inv.screenLockTimeoutSeconds > policy.maxScreenLockTimeoutSeconds!)
    violations.push(`Screen-lock timeout ${inv.screenLockTimeoutSeconds}s exceeds policy max ${policy.maxScreenLockTimeoutSeconds}s.`);
  if (policy.cameraAllowed === false && inv.cameraEnabled === true)
    violations.push('Camera is enabled but policy disallows it (self-reported).');
  if (policy.bluetoothAllowed === false && inv.bluetoothEnabled === true)
    violations.push('Bluetooth is enabled but policy disallows it (self-reported).');
  if ((policy.wifiSsidAllowList || []).length && inv.wifiSsid &&
      !policy.wifiSsidAllowList!.some((x) => x.toLowerCase() === String(inv.wifiSsid).toLowerCase()))
    violations.push(`Connected Wi-Fi SSID "${inv.wifiSsid}" is not on the policy allow list.`);
  if (policy.vpnRequired && inv.vpnConnected !== true)
    violations.push('Policy requires VPN; device does not report it connected.');
  if ((policy.maxSecurityPatchAgeDays || 0) > 0 &&
      num(inv.securityPatchAgeDays) !== null &&
      inv.securityPatchAgeDays > policy.maxSecurityPatchAgeDays!)
    violations.push(`Security patch is ${inv.securityPatchAgeDays} days old (policy max ${policy.maxSecurityPatchAgeDays}).`);
  if (policy.blockUnknownSources && inv.unknownSourcesAllowed === true)
    violations.push('Install from unknown sources is allowed; policy blocks it.');
  if (policy.blockUsbDebugging && inv.usbDebuggingEnabled === true)
    violations.push('USB debugging is enabled; policy blocks it.');
  if (policy.blockDeveloperMode && inv.developerModeEnabled === true)
    violations.push('Developer mode is enabled; policy blocks it.');
  if (policy.blockScreenCapture && inv.screenCaptureAllowed === true)
    violations.push('Screen capture is allowed; policy blocks it.');
  if (policy.backupRequired && inv.backupEnabled !== true)
    violations.push('Policy requires device backup; device does not report it enabled.');
  const installed = new Map<string, string>();
  for (const entry of (Array.isArray(inv.installedApps) ? inv.installedApps : [])) {
    if (entry && typeof entry === 'object')
      installed.set(String(entry.packageId || entry.name || '').toLowerCase(),
        String(entry.version || ''));
  }
  for (const a of apps) if (!installed.has(a.toLowerCase())) installed.set(a.toLowerCase(), '');
  for (const req of policy.requiredApps || []) {
    if (!installed.has(req.toLowerCase()))
      violations.push(`Required app not installed: ${req}`);
  }
  // Managed-app catalog: blocked / required / outdated for this device.
  if (state?.apps) {
    for (const app of state.apps) {
      const assigned = app.deviceIds.includes(device.id) ||
        app.groupIds.some((g) => (device.groupIds || []).includes(g));
      const present = installed.has(app.packageId.toLowerCase()) ||
        installed.has(app.name.toLowerCase());
      if (app.assignment === 'blocked' && present)
        violations.push(`Blocked managed app present: ${app.name} (${app.packageId})`);
      if (assigned && app.assignment === 'required' && !present)
        violations.push(`Required managed app not installed: ${app.name} (${app.packageId})`);
      const version = installed.get(app.packageId.toLowerCase()) ||
        installed.get(app.name.toLowerCase()) || '';
      if (present && app.minVersion && version &&
          compareVersions(version, app.minVersion) < 0)
        violations.push(`Managed app ${app.name} ${version} is below minimum ${app.minVersion}.`);
    }
  }
  return { compliant: violations.length === 0, violations, evaluatedAt: nowIso() };
}

function deviceFromAuth(state: MdmState, req: Request): MdmDevice | null {
  const deviceId = cleanStr(req.body?.deviceId || req.get('x-mdm-device-id'), 100);
  const secret = cleanStr(req.body?.deviceSecret || req.get('x-mdm-device-secret'), 200);
  if (!deviceId || !secret) return null;
  const device = state.devices.find((d) => d.id === deviceId && !d.retired);
  if (!device || !timingSafeEqualStr(sha256Hex(secret), device.secretHash)) return null;
  return device;
}


/** Phase 4C policy fields from a request body (create + update share this). */
function policyDepthFields(body: any, existing?: MdmPolicy): Partial<MdmPolicy> {
  const out: Partial<MdmPolicy> = {};
  const numField = (key: keyof MdmPolicy, max: number) => {
    if (body?.[key] !== undefined || !existing)
      (out as any)[key] = Math.min(Math.max(Number(body?.[key]) || 0, 0), max);
  };
  const boolField = (key: keyof MdmPolicy) => {
    if (body?.[key] !== undefined || !existing)
      (out as any)[key] = body?.[key] === true;
  };
  numField('passcodeMaxAgeDays', 3650);
  numField('maxScreenLockTimeoutSeconds', 86400);
  numField('maxSecurityPatchAgeDays', 3650);
  numField('complianceGraceHours', 24 * 30);
  if (body?.cameraAllowed !== undefined || !existing)
    out.cameraAllowed = body?.cameraAllowed === undefined ? undefined : body.cameraAllowed === true;
  if (body?.bluetoothAllowed !== undefined || !existing)
    out.bluetoothAllowed = body?.bluetoothAllowed === undefined ? undefined : body.bluetoothAllowed === true;
  boolField('vpnRequired'); boolField('blockUnknownSources');
  boolField('blockUsbDebugging'); boolField('blockDeveloperMode');
  boolField('blockScreenCapture'); boolField('backupRequired');
  boolField('allowAutoWipe');
  if (body?.wifiSsidAllowList !== undefined || !existing)
    out.wifiSsidAllowList = cleanStrArray(body?.wifiSsidAllowList);
  if (body?.requiredApps !== undefined || !existing)
    out.requiredApps = cleanStrArray(body?.requiredApps);
  if (body?.complianceActions !== undefined || !existing)
    out.complianceActions = cleanStrArray(body?.complianceActions)
      .filter((a) => ['notify', 'lock', 'wipe', 'retire', 'conditional_access_block'].includes(a));
  if (body?.autoWipeScope !== undefined || !existing)
    out.autoWipeScope = body?.autoWipeScope === 'full' ? 'full' : 'managed_data';
  return out;
}

let mdmSweeperStarted = false;

export function registerMdmRoutes(app: Express, ctx: SuitesContext): void {
  const gate = requireFeature('mdm');
  if (!mdmSweeperStarted) {
    mdmSweeperStarted = true;
    let sweeping = false;
    const timer = setInterval(() => {
      // Phase 47: single-flight; a slow sweep must not stack ticks.
      if (sweeping) return;
      sweeping = true;
      mutateState((s) => sweepCommands(s)).catch(() => undefined)
        .finally(() => { sweeping = false; });
    }, 60_000);
    timer.unref?.();
  }

  app.get('/api/mdm/status', gate, asyncRoute(async (req: any, res) => {
    await mutateState((s) => sweepCommands(s));
    const state = await loadState();
    const devices = scopedAdd(req, state.devices).filter((d: any) => !d.retired);
    const commands = scopedAdd(req, state.commands);
    res.json({
      mode: 'unmanaged_agent',
      devices: devices.length,
      groups: scopedAdd(req, state.groups!).length,
      policies: scopedAdd(req, state.policies).length,
      pendingCommands: commands.filter((c: any) => c.status === 'pending').length,
      deliveredCommands: commands.filter((c: any) => c.status === 'delivered').length,
      expiredCommands: commands.filter((c: any) => c.status === 'expired').length,
      failedCommands: commands.filter((c: any) => c.status === 'failed').length,
      nonCompliantDevices: devices.filter((d: any) => !d.compliance?.compliant).length,
      conditionalAccessBlocked: devices.filter(
        (d: any) => !conditionalAccess(state, d).allowed).length,
      attestedDevices: devices.filter(
        (d: any) => d.attestation?.status === 'verified_key_possession').length,
      selfReportedAttestationDevices: devices.filter(
        (d: any) => d.attestation?.status === 'self_reported').length,
      auditEntries: scopedAdd(req, state.audit!).length,
      managedApps: scopedAdd(req, state.apps!).length,
      devicesInGrace: devices.filter((d: any) => d.complianceState?.state === 'grace').length,
      devicesActioned: devices.filter((d: any) => d.complianceState?.state === 'actioned').length,
      capabilityMatrix: {
        note: 'unmanaged_agent = delivered on check-in, executed only where the device agent/platform allows. ' +
          'requires_program = forced control needs the Apple/Google enrollment program (not configured).',
        ios: { enroll: 'unmanaged_agent', lock: 'requires_program', wipe: 'requires_program',
          locate: 'requires_program', install_app: 'requires_program (managed distribution)',
          policy: 'evaluated server-side from reported inventory' },
        android: { enroll: 'unmanaged_agent', lock: 'requires_program', wipe: 'requires_program',
          locate: 'requires_program', install_app: 'requires_program (managed Google Play)',
          policy: 'evaluated server-side from reported inventory' },
        macos: { enroll: 'unmanaged_agent', lock: 'unmanaged_agent', wipe: 'unmanaged_agent (agent-supported scope)',
          locate: 'unmanaged_agent', install_app: 'unmanaged_agent record/command',
          policy: 'evaluated server-side from reported inventory' },
        windows: { enroll: 'unmanaged_agent', lock: 'unmanaged_agent', wipe: 'unmanaged_agent (agent-supported scope)',
          locate: 'unmanaged_agent', install_app: 'unmanaged_agent record/command',
          policy: 'evaluated server-side from reported inventory' },
        linux: { enroll: 'unmanaged_agent', lock: 'unmanaged_agent', wipe: 'unmanaged_agent (agent-supported scope)',
          locate: 'unmanaged_agent', install_app: 'unmanaged_agent record/command',
          policy: 'evaluated server-side from reported inventory' },
      },
      attestationNote: ATTESTATION_NOTE,
      platformPrograms: {
        ios: {
          configured: false, status: 'needs-credentials',
          requires: ['Apple Business Manager enrollment', 'APNs MDM push certificate', 'MDM vendor signing certificate'],
          missing: ['appleBusinessManagerAccount', 'apnsMdmCertificate', 'mdmVendorSigningCertificate'],
        },
        android: {
          configured: false, status: 'needs-credentials',
          requires: ['Android Enterprise / managed Google Play account', 'Device-owner or work-profile provisioning'],
          missing: ['androidEnterpriseAccount', 'managedGooglePlayAccount'],
        },
      },
      limits: 'Lock/wipe/locate are delivered to the device agent on check-in and executed only ' +
        'where the platform/agent supports them. Forced control of stock iOS/Android devices ' +
        'requires the Apple/Google enrollment programs above (not configured).',
    });
  }));

  // --- Operator: enrollment tokens ---------------------------------------
  app.post('/api/mdm/enrollment-tokens', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await loadState();
    const policyId = cleanStr(req.body?.policyId, 100) || null;
    if (policyId && !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
      res.status(400).json({ error: 'policyId does not match an existing policy.' });
      return;
    }
    const groupId = cleanStr(req.body?.groupId, 100) || null;
    if (groupId && !state.groups!.some((g) => g.id === groupId && inScopeAdd(req, g))) {
      res.status(400).json({ error: 'groupId does not match an existing group.' });
      return;
    }
    if (state.tokens.filter((x) => recInstance(x) ===
        createInstanceAdd(req, req.body?.instanceId) && !x.revoked).length >= 1000) {
      res.status(409).json({ error: 'MDM enrollment-token cap reached for this workspace (1000 active). Revoke a token first.' });
      return;
    }
    // Human-typeable code + full token; only the hash is stored.
    const code = crypto.randomBytes(6).toString('hex').toUpperCase().replace(/(.{4})(?=.)/g, '$1-');
    const ttlHours = Math.min(Math.max(Number(req.body?.ttlHours) || 72, 1), 24 * 30);
    const token: EnrollmentToken = {
      id: uid('mdmtok'), instanceId: createInstanceAdd(req, req.body?.instanceId), codeHash: sha256Hex(code.replace(/-/g, '')),
      label: cleanStr(req.body?.label, 200) || 'Device enrollment',
      expiresAt: new Date(Date.now() + ttlHours * 3600_000).toISOString(),
      maxUses: Math.min(Math.max(Number(req.body?.maxUses) || 1, 1), 1000),
      uses: 0, policyId, groupId, createdAt: nowIso(), createdBy: actorOf(req), revoked: false,
    };
    await mutateState((s) => {
      s.tokens.push(token);
      audit(s, actorOf(req), 'mdm.enrollment-token.create', recInstance(token), '',
        `Enrollment token ${token.id} (${token.label}) maxUses=${token.maxUses}` +
        (groupId ? ` group=${groupId}` : ''));
    });
    const serverUrl = cleanStr(req.body?.serverUrl, 300);
    res.status(201).json({
      id: token.id, label: token.label, expiresAt: token.expiresAt, maxUses: token.maxUses,
      enrollmentCode: code,
      // QR-style payload: render this string as a QR code for the device.
      qrPayload: `eyeofhorus://mdm/enroll?code=${encodeURIComponent(code)}` +
        (serverUrl ? `&server=${encodeURIComponent(serverUrl)}` : ''),
      note: 'The code is shown once; only its hash is stored.',
    });
  }));

  app.get('/api/mdm/enrollment-tokens', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    res.json(scopedAdd(req, state.tokens).map(({ codeHash: _omit, ...t }: any) => t));
  }));

  app.delete('/api/mdm/enrollment-tokens/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await mutateState((s) => {
      const t = s.tokens.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (t) {
        t.revoked = true;
        audit(s, actorOf(req), 'mdm.enrollment-token.revoke', recInstance(t), '',
          `Enrollment token ${t.id} revoked.`);
      }
      return !!t;
    });
    if (!found) { res.status(404).json({ error: 'Enrollment token not found.' }); return; }
    res.json({ success: true, revoked: true });
  }));

  // --- Operator: policies --------------------------------------------------
  app.get('/api/mdm/policies', gate, asyncRoute(async (req: any, res) => {
    res.json(scopedAdd(req, (await loadState()).policies));
  }));

  app.post('/api/mdm/policies', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (!cleanStr(req.body?.name, 200)) {
      res.status(400).json({ error: 'name is required.' }); return;
    }
    if ((await loadState()).policies.filter((x) => recInstance(x) ===
        createInstanceAdd(req, req.body?.instanceId)).length >= 500) {
      res.status(409).json({ error: 'MDM policy cap reached for this workspace (500). Delete a policy first.' });
      return;
    }
    const policy: MdmPolicy = {
      id: uid('mdmpol'), instanceId: createInstanceAdd(req, req.body?.instanceId), name: cleanStr(req.body.name, 200),
      passcodeRequired: req.body.passcodeRequired === true,
      passcodeMinLength: Math.min(Math.max(Number(req.body.passcodeMinLength) || 6, 4), 32),
      encryptionRequired: req.body.encryptionRequired === true,
      appAllowList: cleanStrArray(req.body.appAllowList),
      appBlockList: cleanStrArray(req.body.appBlockList),
      minOsVersion: cleanStr(req.body.minOsVersion, 50),
      requireAttestation: req.body.requireAttestation === true,
      blockJailbrokenRooted: req.body.blockJailbrokenRooted === true,
      requireVerifiedBoot: req.body.requireVerifiedBoot === true,
      maxCheckinAgeHours: Math.min(Math.max(Number(req.body.maxCheckinAgeHours) || 0, 0), 24 * 365),
      ...policyDepthFields(req.body),
      createdAt: nowIso(), updatedAt: nowIso(),
    };
    await mutateState((s) => {
      s.policies.push(policy);
      audit(s, actorOf(req), 'mdm.policy.create', recInstance(policy), '',
        `Policy ${policy.id} (${policy.name}) created.`);
    });
    res.status(201).json(policy);
  }));

  app.put('/api/mdm/policies/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const updated = await mutateState((s) => {
      const p = s.policies.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!p) return null;
      if (req.body?.name !== undefined) p.name = cleanStr(req.body.name, 200) || p.name;
      if (req.body?.passcodeRequired !== undefined) p.passcodeRequired = req.body.passcodeRequired === true;
      if (req.body?.passcodeMinLength !== undefined) {
        p.passcodeMinLength = Math.min(Math.max(Number(req.body.passcodeMinLength) || 6, 4), 32);
      }
      if (req.body?.encryptionRequired !== undefined) p.encryptionRequired = req.body.encryptionRequired === true;
      if (req.body?.appAllowList !== undefined) p.appAllowList = cleanStrArray(req.body.appAllowList);
      if (req.body?.appBlockList !== undefined) p.appBlockList = cleanStrArray(req.body.appBlockList);
      if (req.body?.minOsVersion !== undefined) p.minOsVersion = cleanStr(req.body.minOsVersion, 50);
      if (req.body?.requireAttestation !== undefined) p.requireAttestation = req.body.requireAttestation === true;
      if (req.body?.blockJailbrokenRooted !== undefined) p.blockJailbrokenRooted = req.body.blockJailbrokenRooted === true;
      if (req.body?.requireVerifiedBoot !== undefined) p.requireVerifiedBoot = req.body.requireVerifiedBoot === true;
      if (req.body?.maxCheckinAgeHours !== undefined) {
        p.maxCheckinAgeHours = Math.min(Math.max(Number(req.body.maxCheckinAgeHours) || 0, 0), 24 * 365);
      }
      Object.assign(p, policyDepthFields(req.body, p));
      p.updatedAt = nowIso();
      // Re-evaluate every device whose effective policy this is.
      for (const d of s.devices) {
        if (effectivePolicy(s, d)?.id === p.id) reevaluate(s, d);
      }
      audit(s, actorOf(req), 'mdm.policy.update', recInstance(p), '',
        `Policy ${p.id} (${p.name}) updated.`);
      return p;
    });
    if (!updated) { res.status(404).json({ error: 'Policy not found.' }); return; }
    res.json(updated);
  }));

  app.delete('/api/mdm/policies/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    await mutateState((s) => {
      const victim = s.policies.find((p) => p.id === req.params.id && inScopeAdd(req, p));
      if (!victim) return;
      s.policies = s.policies.filter((p) => p.id !== req.params.id);
      for (const d of s.devices) if (d.policyId === req.params.id) d.policyId = null;
      for (const g of s.groups!) if (g.policyId === req.params.id) g.policyId = null;
      for (const d of s.devices) reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.policy.delete', recInstance(victim), '',
        `Policy ${victim.id} (${victim.name}) deleted.`);
    });
    res.json({ success: true });
  }));

  // --- Operator: devices & commands ---------------------------------------
  app.get('/api/mdm/devices', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    let devices = scopedAdd(req, state.devices);
    const groupId = cleanStr(req.query.groupId as string, 100);
    if (groupId) devices = devices.filter((d: any) => (d.groupIds || []).includes(groupId));
    if (req.query.compliant === 'true') devices = devices.filter((d: any) => d.compliance?.compliant);
    if (req.query.compliant === 'false') devices = devices.filter((d: any) => !d.compliance?.compliant);
    res.json(devices.map((d: any) => publicDevice(state, d)));
  }));

  app.get('/api/mdm/devices/:id', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const device = state.devices.find((d) => d.id === req.params.id && inScopeAdd(req, d));
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json(publicDevice(state, device, req.query.history === 'true'));
  }));

  app.get('/api/mdm/devices/:id/history', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const device = state.devices.find((d) => d.id === req.params.id && inScopeAdd(req, d));
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    const limit = Math.min(Math.max(Number(req.query.limit) || 50, 1), 50);
    res.json({
      deviceId: device.id,
      history: (device.inventoryHistory || []).slice(-limit).reverse(),
    });
  }));

  app.get('/api/mdm/devices/:id/conditional-access', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const device = state.devices.find((d) => d.id === req.params.id && inScopeAdd(req, d));
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json({ deviceId: device.id, ...conditionalAccess(state, device) });
  }));

  app.post('/api/mdm/conditional-access/evaluate', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const ids: string[] = Array.isArray(req.body?.deviceIds)
      ? req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 500)
      : [cleanStr(req.body?.deviceId, 100)].filter(Boolean);
    if (ids.length === 0) {
      res.status(400).json({ error: 'deviceId or deviceIds is required.' }); return;
    }
    res.json({
      results: ids.map((id) => {
        const device = state.devices.find((d) => d.id === id && inScopeAdd(req, d));
        return device
          ? { deviceId: id, found: true, ...conditionalAccess(state, device) }
          : { deviceId: id, found: false, allowed: false, decision: 'block',
              reasons: ['Device not found in scope.'] };
      }),
    });
  }));

  app.put('/api/mdm/devices/:id/groups', gate, requireAdmin, asyncRoute(async (req, res) => {
    const groupIds: string[] = Array.isArray(req.body?.groupIds)
      ? [...new Set<string>(req.body.groupIds.map((x: any) => cleanStr(x, 100)).filter(Boolean))].slice(0, 100)
      : [];
    const state = await loadState();
    const missing = groupIds.filter(
      (gid) => !state.groups!.some((g) => g.id === gid && inScopeAdd(req, g)));
    if (missing.length > 0) {
      res.status(400).json({ error: `Unknown groupId(s): ${missing.join(', ')}` }); return;
    }
    const device = await mutateState((s) => {
      const d = s.devices.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!d) return null;
      d.groupIds = groupIds;
      reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.device.groups', recInstance(d), d.id,
        `Device groups set to [${groupIds.join(', ')}].`);
      return d;
    });
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json(publicDevice(await loadState(), device));
  }));

  app.put('/api/mdm/devices/:id/policy', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await loadState();
    const policyId = cleanStr(req.body?.policyId, 100) || null;
    if (policyId && !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
      res.status(400).json({ error: 'policyId does not match an existing policy.' }); return;
    }
    const device = await mutateState((s) => {
      const d = s.devices.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!d) return null;
      d.policyId = policyId;
      reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.device.policy', recInstance(d), d.id,
        `Device policy set to ${policyId || '(none; group inheritance applies)'}.`);
      return d;
    });
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json(publicDevice(await loadState(), device));
  }));

  app.delete('/api/mdm/devices/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await mutateState((s) => {
      const d = s.devices.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (d) {
        d.retired = true;
        audit(s, actorOf(req), 'mdm.device.retire', recInstance(d), d.id,
          `Device ${d.id} (${d.name}) retired by operator.`);
      }
      return !!d;
    });
    if (!found) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json({ success: true, retired: true });
  }));

  app.post('/api/mdm/devices/:id/commands', gate, requireAdmin, asyncRoute(async (req, res) => {
    const type = cleanStr(req.body?.type, 50) as CommandType;
    if (!COMMAND_TYPES.includes(type)) {
      res.status(400).json({ error: `type must be one of: ${COMMAND_TYPES.join(', ')}.` });
      return;
    }
    if (type === 'wipe' && req.body?.confirm !== 'WIPE') {
      res.status(400).json({ error: 'Wipe is destructive: resend with confirm: "WIPE".' });
      return;
    }
    if (['install_app', 'remove_app', 'update_app'].includes(type) &&
        !cleanStr(req.body?.packageId, 200) && !cleanStr(req.body?.appId, 100)) {
      res.status(400).json({ error: 'App commands require packageId or appId.' });
      return;
    }
    const state = await loadState();
    const device = state.devices.find((d) => d.id === req.params.id && !d.retired && inScopeAdd(req, d));
    if (!device) { res.status(404).json({ error: 'Device not found (or retired).' }); return; }
    const command = makeCommand(device, type, req.body, actorOf(req));
    await mutateState((s) => {
      // A newer lock/wipe supersedes a still-pending one of the same type
      // so a device never executes a stale destructive command first.
      if (type === 'lock' || type === 'wipe') {
        for (const old of s.commands) {
          if (old.deviceId === device.id && old.type === type && old.status === 'pending') {
            old.status = 'cancelled'; old.cancelledAt = nowIso();
            old.cancelledBy = 'system:superseded'; old.supersededBy = command.id;
            old.history = [...(old.history || []),
              { at: nowIso(), event: 'superseded', detail: `Superseded by ${command.id}` }];
          }
        }
      }
      s.commands.push(command);
      audit(s, actorOf(req), 'mdm.command.create', recInstance(command), device.id,
        `${type} command ${command.id} queued; expires ${command.expiresAt}, ` +
        `maxAttempts=${command.maxAttempts}.`);
    });
    res.status(201).json({
      ...command,
      delivery: 'queued_for_next_checkin',
      note: 'Unmanaged-agent path: the command is delivered when the device next checks in ' +
        'and executed only where the platform/agent supports it.',
    });
  }));

  app.get('/api/mdm/commands', gate, asyncRoute(async (req, res) => {
    await mutateState((s) => sweepCommands(s));
    const state = await loadState();
    const deviceId = cleanStr(req.query.deviceId as string, 100);
    const status = cleanStr(req.query.status as string, 50);
    res.json(scopedAdd(req, state.commands)
      .filter((c: any) => !deviceId || c.deviceId === deviceId)
      .filter((c: any) => !status || c.status === status)
      .slice(-500));
  }));

  app.post('/api/mdm/commands/:id/cancel', gate, requireAdmin, asyncRoute(async (req, res) => {
    const result = await mutateState((s) => {
      sweepCommands(s);
      const c = s.commands.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!c) return { code: 404, error: 'Command not found.' };
      if (c.status !== 'pending' && c.status !== 'delivered') {
        return { code: 409, error: `Command is ${c.status}; only pending/delivered can be cancelled.` };
      }
      c.status = 'cancelled'; c.cancelledAt = nowIso(); c.cancelledBy = actorOf(req);
      c.history = [...(c.history || []), { at: nowIso(), event: 'cancelled', detail: `By ${actorOf(req)}` }];
      audit(s, actorOf(req), 'mdm.command.cancel', recInstance(c), c.deviceId,
        `${c.type} command ${c.id} cancelled.`);
      return { code: 200, command: c };
    });
    if (result.code !== 200) { res.status(result.code).json({ error: result.error }); return; }
    res.json({ success: true, command: result.command });
  }));

  app.post('/api/mdm/commands/:id/retry', gate, requireAdmin, asyncRoute(async (req, res) => {
    const result = await mutateState((s) => {
      sweepCommands(s);
      const c = s.commands.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!c) return { code: 404, error: 'Command not found.' };
      if (!['failed', 'expired', 'cancelled'].includes(c.status)) {
        return { code: 409, error: `Command is ${c.status}; retry applies to failed/expired/cancelled.` };
      }
      const device = s.devices.find((d) => d.id === c.deviceId && !d.retired);
      if (!device) return { code: 404, error: 'Device not found (or retired).' };
      if (c.type === 'wipe' && req.body?.confirm !== 'WIPE') {
        return { code: 400, error: 'Wipe is destructive: resend with confirm: "WIPE".' };
      }
      const retry = makeCommand(device, c.type,
        { ...req.body, text: c.payload?.text }, actorOf(req), null, c.id);
      s.commands.push(retry);
      audit(s, actorOf(req), 'mdm.command.retry', recInstance(retry), device.id,
        `${c.type} command ${c.id} retried as ${retry.id}.`);
      return { code: 201, command: retry };
    });
    if (result.code !== 201) { res.status(result.code).json({ error: result.error }); return; }
    res.status(201).json({ success: true, command: result.command, delivery: 'queued_for_next_checkin' });
  }));

  // --- Operator: groups -----------------------------------------------------
  app.get('/api/mdm/groups', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    res.json(scopedAdd(req, state.groups!).map((g: any) => ({
      ...g,
      memberCount: state.devices.filter(
        (d) => !d.retired && (d.groupIds || []).includes(g.id)).length,
      memberDeviceIds: state.devices
        .filter((d) => (d.groupIds || []).includes(g.id)).map((d) => d.id),
    })));
  }));

  app.post('/api/mdm/groups', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (!cleanStr(req.body?.name, 200)) {
      res.status(400).json({ error: 'name is required.' }); return;
    }
    const state = await loadState();
    const policyId = cleanStr(req.body?.policyId, 100) || null;
    if (policyId && !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
      res.status(400).json({ error: 'policyId does not match an existing policy.' }); return;
    }
    if (state.groups!.filter((x) => recInstance(x) ===
        createInstanceAdd(req, req.body?.instanceId)).length >= 500) {
      res.status(409).json({ error: 'MDM group cap reached for this workspace (500). Delete a group first.' });
      return;
    }
    const group: MdmGroup = {
      id: uid('mdmgrp'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      name: cleanStr(req.body.name, 200),
      description: cleanStr(req.body.description, 1000),
      policyId, createdAt: nowIso(), updatedAt: nowIso(), createdBy: actorOf(req),
    };
    const memberIds: string[] = Array.isArray(req.body?.deviceIds)
      ? req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 500) : [];
    await mutateState((s) => {
      s.groups!.push(group);
      for (const d of s.devices) {
        if (memberIds.includes(d.id) && inScopeAdd(req, d) &&
            recInstance(d) === recInstance(group)) {
          d.groupIds = [...new Set([...(d.groupIds || []), group.id])];
          reevaluate(s, d);
        }
      }
      audit(s, actorOf(req), 'mdm.group.create', recInstance(group), '',
        `Group ${group.id} (${group.name}) created with ${memberIds.length} requested member(s).`);
    });
    res.status(201).json(group);
  }));

  app.put('/api/mdm/groups/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await loadState();
    if (req.body?.policyId !== undefined) {
      const policyId = cleanStr(req.body.policyId, 100) || null;
      if (policyId && !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
        res.status(400).json({ error: 'policyId does not match an existing policy.' }); return;
      }
    }
    const group = await mutateState((s) => {
      const g = s.groups!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!g) return null;
      if (req.body?.name !== undefined) g.name = cleanStr(req.body.name, 200) || g.name;
      if (req.body?.description !== undefined) g.description = cleanStr(req.body.description, 1000);
      if (req.body?.policyId !== undefined) g.policyId = cleanStr(req.body.policyId, 100) || null;
      g.updatedAt = nowIso();
      for (const d of s.devices) {
        if ((d.groupIds || []).includes(g.id)) reevaluate(s, d);
      }
      audit(s, actorOf(req), 'mdm.group.update', recInstance(g), '',
        `Group ${g.id} (${g.name}) updated; policy=${g.policyId || '(none)'}.`);
      return g;
    });
    if (!group) { res.status(404).json({ error: 'Group not found.' }); return; }
    res.json(group);
  }));

  app.delete('/api/mdm/groups/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await mutateState((s) => {
      const g = s.groups!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!g) return false;
      s.groups = s.groups!.filter((x) => x.id !== g.id);
      for (const d of s.devices) {
        if ((d.groupIds || []).includes(g.id)) {
          d.groupIds = d.groupIds!.filter((x) => x !== g.id);
          reevaluate(s, d);
        }
      }
      audit(s, actorOf(req), 'mdm.group.delete', recInstance(g), '',
        `Group ${g.id} (${g.name}) deleted; members kept.`);
      return true;
    });
    if (!found) { res.status(404).json({ error: 'Group not found.' }); return; }
    res.json({ success: true });
  }));

  app.post('/api/mdm/groups/:id/members', gate, requireAdmin, asyncRoute(async (req, res) => {
    const deviceIds: string[] = Array.isArray(req.body?.deviceIds)
      ? req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 500) : [];
    const remove = req.body?.remove === true;
    const result = await mutateState((s) => {
      const g = s.groups!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!g) return null;
      const changed: string[] = [];
      for (const d of s.devices) {
        if (!deviceIds.includes(d.id) || !inScopeAdd(req, d) ||
            recInstance(d) !== recInstance(g)) continue;
        const before = (d.groupIds || []).includes(g.id);
        d.groupIds = remove
          ? (d.groupIds || []).filter((x) => x !== g.id)
          : [...new Set([...(d.groupIds || []), g.id])];
        if (before !== !remove) { changed.push(d.id); reevaluate(s, d); }
      }
      audit(s, actorOf(req), remove ? 'mdm.group.members.remove' : 'mdm.group.members.add',
        recInstance(g), '', `Group ${g.id}: ${changed.length} device(s) changed.`);
      return { group: g, changed };
    });
    if (!result) { res.status(404).json({ error: 'Group not found.' }); return; }
    res.json({ success: true, groupId: result.group.id, changedDeviceIds: result.changed });
  }));


  // --- Operator: managed apps + compliance actions (phase 4C) -------------
  app.get('/api/mdm/apps', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    res.json(scopedAdd(req, state.apps!).map((a: any) => ({ ...a,
      assignedDevices: state.devices.filter((d) => !d.retired &&
        (a.deviceIds.includes(d.id) ||
         a.groupIds.some((g: string) => (d.groupIds || []).includes(g)))).length,
      installedDevices: state.devices.filter((d) =>
        (d.appInstalls || []).some((x: any) => x.packageId === a.packageId && x.status === 'installed')).length })));
  }));

  app.post('/api/mdm/apps', gate, requireAdmin, asyncRoute(async (req, res) => {
    const name = cleanStr(req.body?.name, 200);
    const packageId = cleanStr(req.body?.packageId, 200);
    if (!name || !packageId) {
      res.status(400).json({ error: 'name and packageId are required.' }); return;
    }
    const assignment = ['required', 'available', 'blocked'].includes(req.body?.assignment)
      ? req.body.assignment : 'available';
    if ((await loadState()).apps!.filter((x) => recInstance(x) ===
        createInstanceAdd(req, req.body?.instanceId)).length >= 1000) {
      res.status(409).json({ error: 'MDM managed-app cap reached for this workspace (1000). Delete an app first.' });
      return;
    }
    const app: ManagedApp = {
      id: uid('mdmapp'), instanceId: createInstanceAdd(req, req.body?.instanceId),
      name, packageId, platform: cleanStr(req.body?.platform, 50) || 'any',
      version: cleanStr(req.body?.version, 50),
      minVersion: cleanStr(req.body?.minVersion, 50),
      source: ['store', 'custom', 'web'].includes(req.body?.source) ? req.body.source : 'custom',
      assignment,
      groupIds: Array.isArray(req.body?.groupIds)
        ? req.body.groupIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 100) : [],
      deviceIds: Array.isArray(req.body?.deviceIds)
        ? req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 500) : [],
      createdAt: nowIso(), updatedAt: nowIso(), createdBy: actorOf(req),
      note: 'Managed-app record. Store delivery (Apple managed distribution / managed ' +
        'Google Play) needs Gustavo\'s program accounts; install commands run on the ' +
        'unmanaged-agent path and are recorded from device acknowledgements.',
    };
    await mutateState((s) => {
      s.apps!.push(app);
      for (const d of s.devices) reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.app.create', recInstance(app), '',
        `Managed app ${app.id} (${name} ${packageId}, ${assignment}) created.`);
    });
    res.status(201).json(app);
  }));

  app.put('/api/mdm/apps/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const app = await mutateState((s) => {
      const a = s.apps!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!a) return null;
      if (req.body?.name !== undefined) a.name = cleanStr(req.body.name, 200) || a.name;
      if (req.body?.version !== undefined) a.version = cleanStr(req.body.version, 50);
      if (req.body?.minVersion !== undefined) a.minVersion = cleanStr(req.body.minVersion, 50);
      if (['required', 'available', 'blocked'].includes(req.body?.assignment))
        a.assignment = req.body.assignment;
      if (Array.isArray(req.body?.groupIds))
        a.groupIds = req.body.groupIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 100);
      if (Array.isArray(req.body?.deviceIds))
        a.deviceIds = req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean).slice(0, 500);
      a.updatedAt = nowIso();
      for (const d of s.devices) reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.app.update', recInstance(a), '',
        `Managed app ${a.id} (${a.name}) updated; assignment=${a.assignment}.`);
      return a;
    });
    if (!app) { res.status(404).json({ error: 'Managed app not found.' }); return; }
    res.json(app);
  }));

  app.delete('/api/mdm/apps/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await mutateState((s) => {
      const a = s.apps!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!a) return false;
      s.apps = s.apps!.filter((x) => x.id !== a.id);
      for (const d of s.devices) reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.app.delete', recInstance(a), '',
        `Managed app ${a.id} (${a.name}) deleted; install records kept on devices.`);
      return true;
    });
    if (!found) { res.status(404).json({ error: 'Managed app not found.' }); return; }
    res.json({ success: true });
  }));

  app.post('/api/mdm/apps/:id/deploy', gate, requireAdmin, asyncRoute(async (req, res) => {
    const type = ['install_app', 'remove_app', 'update_app'].includes(req.body?.type)
      ? req.body.type : 'install_app';
    const state = await loadState();
    const app = state.apps!.find((x) => x.id === req.params.id && inScopeAdd(req, x));
    if (!app) { res.status(404).json({ error: 'Managed app not found.' }); return; }
    let deviceIds: string[] = Array.isArray(req.body?.deviceIds)
      ? req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean) : [];
    const groupId = cleanStr(req.body?.groupId, 100);
    if (groupId) deviceIds = [...new Set([...deviceIds, ...state.devices
      .filter((d) => (d.groupIds || []).includes(groupId)).map((d) => d.id)])];
    if (!deviceIds.length) deviceIds = [...new Set([...app.deviceIds, ...state.devices
      .filter((d) => app.groupIds.some((g) => (d.groupIds || []).includes(g)))
      .map((d) => d.id)])];
    deviceIds = [...new Set(deviceIds)].slice(0, 500);
    if (!deviceIds.length) {
      res.status(400).json({ error: 'No target devices: assign the app to devices/groups or pass deviceIds/groupId.' });
      return;
    }
    const batchId = uid('mdmbatch');
    const results = await mutateState((s) => deviceIds.map((deviceId) => {
      const device = s.devices.find((d) => d.id === deviceId && !d.retired &&
        inScopeAdd(req, d) && recInstance(d) === recInstance(app));
      if (!device) return { deviceId, ok: false, error: 'Device not found (or retired / other instance).' };
      const command = makeCommand(device, type,
        { ...req.body, appId: app.id, name: app.name, packageId: app.packageId,
          version: app.version, source: app.source }, actorOf(req), batchId);
      s.commands.push(command);
      return { deviceId, ok: true, commandId: command.id, status: command.status };
    }));
    await mutateState((s) => audit(s, actorOf(req), 'mdm.app.deploy', recInstance(app), '',
      `${type} ${app.name} (${app.packageId}) batch ${batchId}: ` +
      `${results.filter((r: any) => r.ok).length}/${results.length} queued.`));
    res.status(201).json({ batchId, type, appId: app.id,
      succeeded: results.filter((r: any) => r.ok).length,
      failed: results.filter((r: any) => !r.ok).length, results,
      delivery: 'queued_for_next_checkin' });
  }));

  app.get('/api/mdm/devices/:id/apps', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const device = state.devices.find((d) => d.id === req.params.id && inScopeAdd(req, d));
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json({ deviceId: device.id, appInstalls: device.appInstalls || [],
      inventoryApps: device.inventory?.installedApps || device.inventory?.apps || [],
      assignedApps: scopedAdd(req, state.apps!).filter((a: any) =>
        a.deviceIds.includes(device.id) ||
        a.groupIds.some((g: string) => (device.groupIds || []).includes(g))) });
  }));

  app.get('/api/mdm/compliance', gate, asyncRoute(async (req: any, res) => {
    await mutateState((s) => sweepCommands(s));
    const state = await loadState();
    const devices = scopedAdd(req, state.devices).filter((d: any) => !d.retired);
    res.json({
      total: devices.length,
      compliant: devices.filter((d: any) => d.compliance?.compliant).length,
      inGrace: devices.filter((d: any) => d.complianceState?.state === 'grace').length,
      actioned: devices.filter((d: any) => d.complianceState?.state === 'actioned').length,
      devices: devices.map((d: any) => ({ id: d.id, name: d.name, platform: d.platform,
        compliant: !!d.compliance?.compliant, violations: d.compliance?.violations || [],
        complianceState: d.complianceState || null,
        conditionalAccess: conditionalAccess(state, d) })),
      note: 'Compliance is evaluated server-side from self-reported inventory. ' +
        'Actions queue commands for the next check-in (unmanaged-agent path); ' +
        'forced enforcement on stock iOS/Android needs Apple/Google programs.',
    });
  }));

  app.post('/api/mdm/devices/:id/compliance/evaluate', gate, requireAdmin, asyncRoute(async (req, res) => {
    const device = await mutateState((s) => {
      const d = s.devices.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!d) return null;
      reevaluate(s, d);
      audit(s, actorOf(req), 'mdm.compliance.evaluate', recInstance(d), d.id,
        `Manual compliance evaluation: compliant=${d.compliance.compliant}, state=${d.complianceState?.state}.`);
      return d;
    });
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    const state = await loadState();
    res.json(publicDevice(state, device));
  }));

  // --- Operator: bulk actions + audit --------------------------------------
  app.post('/api/mdm/bulk', gate, requireAdmin, asyncRoute(async (req, res) => {
    const action = cleanStr(req.body?.action, 50);
    if (!['command', 'assign_policy', 'assign_group', 'retire'].includes(action)) {
      res.status(400).json({ error: 'action must be command, assign_policy, assign_group, or retire.' });
      return;
    }
    const type = cleanStr(req.body?.type, 50) as CommandType;
    if (action === 'command') {
      if (!COMMAND_TYPES.includes(type)) {
        res.status(400).json({ error: `type must be one of: ${COMMAND_TYPES.join(', ')}.` });
        return;
      }
      if (type === 'wipe' && req.body?.confirm !== 'WIPE') {
        res.status(400).json({ error: 'Wipe is destructive: resend with confirm: "WIPE".' });
        return;
      }
    }
    const state = await loadState();
    const groupId = cleanStr(req.body?.groupId, 100);
    let deviceIds: string[] = Array.isArray(req.body?.deviceIds)
      ? req.body.deviceIds.map((x: any) => cleanStr(x, 100)).filter(Boolean) : [];
    if (groupId) {
      if (!state.groups!.some((g) => g.id === groupId && inScopeAdd(req, g))) {
        res.status(400).json({ error: 'groupId does not match an existing group.' }); return;
      }
      deviceIds = [...new Set([...deviceIds, ...state.devices
        .filter((d) => (d.groupIds || []).includes(groupId)).map((d) => d.id)])];
    }
    deviceIds = [...new Set(deviceIds)].slice(0, 500);
    if (deviceIds.length === 0) {
      res.status(400).json({ error: 'deviceIds or groupId with members is required.' }); return;
    }
    const policyId = cleanStr(req.body?.policyId, 100) || null;
    if (action === 'assign_policy' && policyId &&
        !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
      res.status(400).json({ error: 'policyId does not match an existing policy.' }); return;
    }
    const targetGroupId = cleanStr(req.body?.targetGroupId, 100) || null;
    if (action === 'assign_group' &&
        (!targetGroupId || !state.groups!.some((g) => g.id === targetGroupId && inScopeAdd(req, g)))) {
      res.status(400).json({ error: 'targetGroupId must match an existing group.' }); return;
    }
    const batchId = uid('mdmbatch');
    const results = await mutateState((s) => deviceIds.map((deviceId) => {
      const device = s.devices.find(
        (d) => d.id === deviceId && !d.retired && inScopeAdd(req, d));
      if (!device) return { deviceId, ok: false, error: 'Device not found (or retired).' };
      if (action === 'command') {
        const command = makeCommand(device, type, req.body, actorOf(req), batchId);
        s.commands.push(command);
        return { deviceId, ok: true, commandId: command.id, status: command.status };
      }
      if (action === 'assign_policy') {
        device.policyId = policyId; reevaluate(s, device);
        return { deviceId, ok: true, policyId };
      }
      if (action === 'assign_group') {
        const group = s.groups!.find((g) => g.id === targetGroupId)!;
        if (recInstance(group) !== recInstance(device)) {
          return { deviceId, ok: false, error: 'Group belongs to another instance.' };
        }
        device.groupIds = req.body?.remove === true
          ? (device.groupIds || []).filter((x) => x !== targetGroupId)
          : [...new Set([...(device.groupIds || []), targetGroupId!])];
        reevaluate(s, device);
        return { deviceId, ok: true, groupIds: device.groupIds };
      }
      device.retired = true;
      return { deviceId, ok: true, retired: true };
    }).map((r) => r));
    await mutateState((s) => {
      audit(s, actorOf(req), `mdm.bulk.${action}`,
        createInstanceAdd(req, req.body?.instanceId), '',
        `Bulk ${action}${action === 'command' ? ` (${type})` : ''} batch ${batchId}: ` +
        `${results.filter((r: any) => r.ok).length}/${results.length} ok.`);
    });
    res.status(201).json({
      batchId, action,
      succeeded: results.filter((r: any) => r.ok).length,
      failed: results.filter((r: any) => !r.ok).length,
      results,
    });
  }));

  app.get('/api/mdm/audit', gate, asyncRoute(async (req: any, res) => {
    const state = await loadState();
    const limit = Math.min(Math.max(Number(req.query.limit) || 200, 1), 1000);
    const deviceId = cleanStr(req.query.deviceId as string, 100);
    res.json(scopedAdd(req, state.audit!)
      .filter((a: any) => !deviceId || a.deviceId === deviceId)
      .slice(-limit).reverse());
  }));

  // --- Device-facing (token/secret auth; exempted from operator auth) -----
  app.post('/api/mdm/device/enroll', asyncRoute(async (req, res) => {
    const code = cleanStr(req.body?.code, 100).replace(/-/g, '').toUpperCase();
    if (!code) { res.status(400).json({ error: 'Enrollment code is required.' }); return; }
    const state = await loadState();
    const token = state.tokens.find((t) =>
      !t.revoked && t.uses < t.maxUses &&
      new Date(t.expiresAt).getTime() > Date.now() &&
      timingSafeEqualStr(sha256Hex(code), t.codeHash));
    if (!token) {
      res.status(401).json({ error: 'Invalid, expired, revoked, or exhausted enrollment code.' });
      return;
    }
    const secret = crypto.randomBytes(32).toString('base64url');
    const device: MdmDevice = {
      id: uid('mdmdev'), instanceId: recInstance(token),
      name: cleanStr(req.body?.name, 200) || 'Unnamed device',
      platform: cleanStr(req.body?.platform, 50) || 'unknown',
      model: cleanStr(req.body?.model, 200),
      osVersion: cleanStr(req.body?.osVersion, 50),
      serial: cleanStr(req.body?.serial, 200),
      owner: cleanStr(req.body?.owner, 200),
      secretHash: sha256Hex(secret),
      policyId: token.policyId,
      groupIds: token.groupId ? [token.groupId] : [],
      enrolledAt: nowIso(), lastCheckinAt: nowIso(),
      inventory: (req.body?.inventory && typeof req.body.inventory === 'object') ? sanitizeValue(req.body.inventory, 0) : {},
      inventoryHistory: [],
      attestation: defaultAttestation(),
      attestationChallenge: null,
      compliance: { compliant: true, violations: [], evaluatedAt: null },
      retired: false,
    };
    applyAttestationReport(device, req.body);
    // Signed-license device limit: MDM devices count toward the same
    // per-license limit as agents. Phase 45: unlicensed = 0 (paid only).
    const gate = await checkEnrollmentGate(ctx.getAgents(), device.instanceId);
    if (!gate.allowed) {
      res.status(gate.status).json({ error: gate.error, usage: gate.usage }); return;
    }
    let capRefused = false;
    const enrolled = await mutateState((s) => {
      // Re-check inside the serialized mutation so concurrent MDM
      // enrollments cannot both take the last seat.
      const eff = effectiveLimitSync(device.instanceId);
      const mdmNow = s.devices.filter((d) => !d.retired &&
        recInstance(d) === device.instanceId).length;
      const totalNow = enrolledCount(ctx.getAgents(), device.instanceId) + mdmNow;
      if (!eff.licensed || eff.license?.overagePolicy !== 'allow_overage') {
        if (totalNow >= eff.limit) { capRefused = true; return false; }
      }
      // Re-validate inside the mutation so concurrent enrollments cannot
      // both spend the last use of a token.
      const t = s.tokens.find((x) => x.id === token.id);
      if (!t || t.revoked || t.uses >= t.maxUses || new Date(t.expiresAt).getTime() <= Date.now())
        return false;
      t.uses += 1;
      // Group may have been deleted after the token was minted.
      device.groupIds = (device.groupIds || []).filter(
        (gid) => s.groups!.some((g) => g.id === gid));
      reevaluate(s, device);
      recordInventory(device, 'enroll');
      s.devices.push(device);
      audit(s, `device:${device.id}`, 'mdm.device.enroll', recInstance(device), device.id,
        `Device ${device.id} (${device.name}, ${device.platform}) enrolled; ` +
        `attestation=${device.attestation?.status}.`);
      return true;
    });
    if (!enrolled) {
      if (capRefused) {
        const g2 = await checkEnrollmentGate(ctx.getAgents(), device.instanceId);
        res.status(403).json({ error: g2.error || 'Device limit reached; enrollment refused.', usage: g2.usage });
        return;
      }
      res.status(401).json({ error: 'Invalid, expired, revoked, or exhausted enrollment code.' });
      return;
    }
    const freshState = await loadState();
    res.status(201).json({
      deviceId: device.id, deviceSecret: secret,
      policy: effectivePolicy(freshState, device),
      groupIds: device.groupIds || [],
      compliance: device.compliance,
      attestation: { ...device.attestation, publicKeyPem: device.attestation?.publicKeyPem ? '(enrolled)' : '' },
      conditionalAccess: conditionalAccess(freshState, device),
      note: 'Store deviceSecret on the device; it is shown once and only its hash is kept server-side. ' +
        'To verify attestation, request POST /api/mdm/device/attestation/challenge and sign the nonce ' +
        'with the private key matching the enrolled public key.',
    });
  }));

  app.post('/api/mdm/device/checkin', asyncRoute(async (req, res) => {
    const state = await loadState();
    const device = deviceFromAuth(state, req);
    if (!device) { res.status(401).json({ error: 'Invalid device credentials.' }); return; }
    const pending = await mutateState((s) => {
      sweepCommands(s);
      const d = s.devices.find((x) => x.id === device.id)!;
      d.lastCheckinAt = nowIso();
      if (cleanStr(req.body?.osVersion, 50)) d.osVersion = cleanStr(req.body.osVersion, 50);
      if (req.body?.inventory && typeof req.body.inventory === 'object') {
        d.inventory = { ...d.inventory, ...sanitizeValue(req.body.inventory, 0) };
      }
      applyAttestationReport(d, req.body);
      reevaluate(s, d);
      recordInventory(d, 'checkin');
      const now = Date.now();
      const due = s.commands.filter((c) => c.deviceId === d.id && c.status === 'pending' &&
        (!c.nextRetryAt || new Date(c.nextRetryAt).getTime() <= now) &&
        (!c.expiresAt || new Date(c.expiresAt).getTime() > now));
      for (const c of due) {
        c.status = 'delivered'; c.deliveredAt = nowIso();
        c.attempts = (c.attempts || 0) + 1; c.nextRetryAt = null;
        c.history = [...(c.history || []),
          { at: nowIso(), event: 'delivered', detail: `Attempt ${c.attempts}/${c.maxAttempts}` }];
        audit(s, `device:${d.id}`, 'mdm.command.delivered', recInstance(c), d.id,
          `${c.type} command ${c.id} delivered (attempt ${c.attempts}/${c.maxAttempts}).`);
      }
      audit(s, `device:${d.id}`, 'mdm.device.checkin', recInstance(d), d.id,
        `Check-in; compliant=${d.compliance.compliant}; ${due.length} command(s) delivered.`);
      return due;
    });
    const freshState = await loadState();
    const fresh = freshState.devices.find((d) => d.id === device.id)!;
    res.json({
      deviceId: device.id, compliance: fresh.compliance,
      policy: effectivePolicy(freshState, fresh),
      groupIds: fresh.groupIds || [],
      attestation: { ...fresh.attestation, publicKeyPem: fresh.attestation?.publicKeyPem ? '(enrolled)' : '' },
      conditionalAccess: conditionalAccess(freshState, fresh),
      commands: pending.map((c) => ({
        id: c.id, type: c.type, payload: c.payload,
        attempt: c.attempts, maxAttempts: c.maxAttempts, expiresAt: c.expiresAt,
      })),
    });
  }));

  app.post('/api/mdm/device/commands/:id/ack', asyncRoute(async (req, res) => {
    const state = await loadState();
    const device = deviceFromAuth(state, req);
    if (!device) { res.status(401).json({ error: 'Invalid device credentials.' }); return; }
    const command = await mutateState((s) => {
      const c = s.commands.find((x) => x.id === req.params.id && x.deviceId === device.id);
      if (!c) return null;
      if (c.status !== 'delivered') return { conflict: c.status } as any;
      c.result = cleanStr(req.body?.result, 1000);
      if (req.body?.success === false && req.body?.retryable !== false &&
          (c.attempts || 0) < (c.maxAttempts || 3)) {
        c.status = 'pending';
        c.nextRetryAt = new Date(Date.now() + (c.retryDelaySeconds ?? 300) * 1000).toISOString();
        c.lastError = c.result || 'Device reported failure; queued for retry.';
        audit(s, `device:${device.id}`, 'mdm.command.retry-queued', recInstance(c), device.id,
          `${c.type} command ${c.id} failed on device; retry at ${c.nextRetryAt}.`);
        return c;
      }
      c.status = req.body?.success === false ? 'failed' : 'acknowledged';
      c.ackedAt = nowIso();
      c.history = [...(c.history || []),
        { at: nowIso(), event: c.status, detail: c.result || '' }];
      // Managed-app install lifecycle: the ack is the install record.
      if (['install_app', 'remove_app', 'update_app'].includes(c.type)) {
        const d = s.devices.find((x) => x.id === device.id);
        if (d) {
          d.appInstalls ||= [];
          const record = { appId: c.payload?.appId || '', name: c.payload?.name || '',
            packageId: c.payload?.packageId || '',
            version: cleanStr(req.body?.installedVersion, 50) || c.payload?.version || '',
            status: c.status === 'acknowledged'
              ? (c.type === 'remove_app' ? 'removed' : 'installed') : 'failed',
            commandId: c.id, at: nowIso(), result: c.result };
          d.appInstalls = [record, ...d.appInstalls
            .filter((x: any) => x.packageId !== record.packageId || x.status === 'removed')]
            .slice(0, 100);
          if (c.status === 'acknowledged' && c.type !== 'remove_app') {
            const inv = d.inventory || {};
            const list = Array.isArray(inv.installedApps) ? inv.installedApps : [];
            inv.installedApps = [...list.filter((x: any) =>
              String(x?.packageId || x?.name || '').toLowerCase() !== record.packageId.toLowerCase()),
              { packageId: record.packageId, name: record.name, version: record.version }];
            d.inventory = inv;
          }
          reevaluate(s, d);
        }
      }
      if ((c.type === 'wipe' || c.type === 'lock') && c.status === 'acknowledged') {
        const d = s.devices.find((x) => x.id === device.id);
        if (d) {
          d.inventory = { ...d.inventory,
            ...(c.type === 'wipe' ? { lastWipeAt: nowIso(), lastWipeScope: c.payload?.scope || 'managed_data' } : {}),
            ...(c.type === 'lock' ? { lastLockAt: nowIso() } : {}) };
          recordInventory(d, c.type);
        }
      }
      audit(s, `device:${device.id}`, `mdm.command.${c.status}`, recInstance(c), device.id,
        `${c.type} command ${c.id} ${c.status}${c.result ? `: ${c.result}` : ''}`);
      if (c.type === 'retire' && c.status === 'acknowledged') {
        const d = s.devices.find((x) => x.id === device.id);
        if (d) d.retired = true;
      }
      if (c.type === 'locate' && req.body?.location && typeof req.body.location === 'object') {
        const d = s.devices.find((x) => x.id === device.id);
        if (d) {
          d.inventory = { ...d.inventory, lastLocation: sanitizeValue(req.body.location, 0), lastLocationAt: nowIso() };
          recordInventory(d, 'locate');
        }
      }
      return c;
    });
    if (!command) { res.status(404).json({ error: 'Command not found for this device.' }); return; }
    if ((command as any).conflict) {
      res.status(409).json({ error: `Command already ${(command as any).conflict}; ack replay refused.` });
      return;
    }
    res.json({ success: true, command });
  }));

  // Attestation key-possession challenge/response. The device signs the
  // nonce (UTF-8) with the private key matching its enrolled public key;
  // Ed25519 uses no digest, EC/RSA use SHA-256. Single-use, 5-minute expiry.
  app.post('/api/mdm/device/attestation/challenge', asyncRoute(async (req, res) => {
    const state = await loadState();
    const device = deviceFromAuth(state, req);
    if (!device) { res.status(401).json({ error: 'Invalid device credentials.' }); return; }
    if (!device.attestation?.publicKeyPem) {
      res.status(400).json({
        error: 'No attestation public key enrolled for this device. Send ' +
          'attestationPublicKeyPem at enroll or check-in first.',
      });
      return;
    }
    const nonce = crypto.randomBytes(32).toString('base64url');
    const challengeId = uid('mdmchal');
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    await mutateState((s) => {
      const d = s.devices.find((x) => x.id === device.id)!;
      d.attestationChallenge = { id: challengeId, nonceHash: sha256Hex(nonce), expiresAt };
      d.attestation!.lastChallengeAt = nowIso();
      audit(s, `device:${d.id}`, 'mdm.attestation.challenge', recInstance(d), d.id,
        `Attestation challenge ${challengeId} issued.`);
    });
    res.json({
      challengeId, nonce, expiresAt,
      sign: 'Sign the nonce string (UTF-8) with the enrolled private key; ' +
        'Ed25519: no digest, EC/RSA: SHA-256. POST the base64 signature to ' +
        '/api/mdm/device/attestation/verify.',
    });
  }));

  app.post('/api/mdm/device/attestation/verify', asyncRoute(async (req, res) => {
    const state = await loadState();
    const device = deviceFromAuth(state, req);
    if (!device) { res.status(401).json({ error: 'Invalid device credentials.' }); return; }
    const challengeId = cleanStr(req.body?.challengeId, 100);
    const nonce = cleanStr(req.body?.nonce, 500);
    const signatureB64 = cleanStr(req.body?.signature, 4000);
    const result = await mutateState((s) => {
      const d = s.devices.find((x) => x.id === device.id)!;
      const chal = d.attestationChallenge;
      // Challenge is single-use whether verification passes or fails.
      d.attestationChallenge = null;
      const fail = (error: string) => {
        d.attestation!.status = 'failed';
        d.attestation!.verifiedAt = null;
        audit(s, `device:${d.id}`, 'mdm.attestation.failed', recInstance(d), d.id, error);
        reevaluate(s, d);
        return { ok: false, error };
      };
      if (!chal || chal.id !== challengeId) return fail('Unknown or already-used attestation challenge.');
      if (new Date(chal.expiresAt).getTime() <= Date.now()) return fail('Attestation challenge expired.');
      if (!timingSafeEqualStr(sha256Hex(nonce), chal.nonceHash)) {
        return fail('Attestation nonce mismatch.');
      }
      if (!d.attestation?.publicKeyPem || !signatureB64) {
        return fail('No enrolled public key or signature supplied.');
      }
      let verified = false;
      try {
        const key = crypto.createPublicKey(d.attestation.publicKeyPem);
        const algorithm = key.asymmetricKeyType === 'ed25519' ? null : 'sha256';
        verified = crypto.verify(algorithm as any, Buffer.from(nonce, 'utf8'), key,
          Buffer.from(signatureB64, 'base64'));
      } catch { verified = false; }
      if (!verified) return fail('Attestation signature verification failed.');
      d.attestation!.status = 'verified_key_possession';
      d.attestation!.method = 'key_challenge';
      d.attestation!.verifiedAt = nowIso();
      reevaluate(s, d);
      audit(s, `device:${d.id}`, 'mdm.attestation.verified', recInstance(d), d.id,
        `Key-possession attestation verified (keyId=${d.attestation!.keyId.slice(0, 16)}…).`);
      return { ok: true, error: '' };
    });
    if (!result.ok) { res.status(401).json({ error: result.error }); return; }
    const freshState = await loadState();
    const fresh = freshState.devices.find((d) => d.id === device.id)!;
    res.json({
      success: true,
      attestation: { ...fresh.attestation, publicKeyPem: '(enrolled)' },
      compliance: fresh.compliance,
      conditionalAccess: conditionalAccess(freshState, fresh),
    });
  }));
}

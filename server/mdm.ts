import crypto from 'crypto';
import type { Express, Request, Response } from 'express';
import { requireFeature } from './suites';
import {
  KvStore, actorOf, asyncRoute, cleanStr, cleanStrArray, nowIso,
  requireAdmin, sha256Hex, timingSafeEqualStr, uid, type SuitesContext,
} from './suitesStore';
import { recInstance, inScopeAdd, scopedAdd, createInstanceAdd } from './additionsShared';
import { sanitizeValue } from './security';

// ---------------------------------------------------------------------------
// MDM (mobile device management) -- server/protocol surface.
//
// What is real here: enrollment tokens/codes (QR-style payload), device
// inventory from device check-ins, a policy model (passcode, encryption,
// app allow/block lists, OS floor), server-side compliance evaluation, and
// a command queue (lock / wipe / locate / retire / message) delivered to
// the device on its next check-in, with acknowledgements recorded.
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

type CommandType = 'lock' | 'wipe' | 'locate' | 'retire' | 'message' | 'sync_policy';

interface MdmPolicy {
  instanceId?: string;
  id: string; name: string;
  passcodeRequired: boolean; passcodeMinLength: number;
  encryptionRequired: boolean;
  appAllowList: string[]; appBlockList: string[];
  minOsVersion: string;
  createdAt: string; updatedAt: string;
}

interface MdmDevice {
  instanceId?: string;
  id: string; name: string; platform: string; model: string;
  osVersion: string; serial: string; owner: string;
  secretHash: string;
  policyId: string | null;
  enrolledAt: string; lastCheckinAt: string | null;
  inventory: Record<string, any>;
  compliance: { compliant: boolean; violations: string[]; evaluatedAt: string | null };
  retired: boolean;
}

interface MdmCommand {
  instanceId?: string;
  id: string; deviceId: string; type: CommandType; payload: Record<string, any>;
  status: 'pending' | 'delivered' | 'acknowledged' | 'failed' | 'cancelled';
  createdAt: string; createdBy: string;
  deliveredAt: string | null; ackedAt: string | null; result: string;
}

interface EnrollmentToken {
  instanceId?: string;
  id: string; codeHash: string; label: string;
  expiresAt: string; maxUses: number; uses: number;
  policyId: string | null; createdAt: string; createdBy: string; revoked: boolean;
}

interface MdmState {
  devices: MdmDevice[]; policies: MdmPolicy[];
  commands: MdmCommand[]; tokens: EnrollmentToken[];
}

const store = new KvStore<MdmState>('ws5.mdm', () => ({
  devices: [], policies: [], commands: [], tokens: [],
}));

export async function mdmDeviceCount(): Promise<number> {
  const state = await store.load();
  return state.devices.filter((d) => !d.retired).length;
}

function publicDevice(d: MdmDevice) {
  const { secretHash: _omit, ...rest } = d;
  return rest;
}

function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map((n) => parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

export function evaluateCompliance(device: MdmDevice, policy: MdmPolicy | null) {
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
  if (policy.appAllowList.length > 0) {
    for (const app of apps) {
      if (!policy.appAllowList.some((a) => a.toLowerCase() === app.toLowerCase())) {
        violations.push(`App not on allow list: ${app}`);
      }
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

export function registerMdmRoutes(app: Express, _ctx: SuitesContext): void {
  const gate = requireFeature('mdm');

  app.get('/api/mdm/status', gate, asyncRoute(async (req: any, res) => {
    const state = await store.load();
    res.json({
      mode: 'unmanaged_agent',
      devices: scopedAdd(req, state.devices).filter((d: any) => !d.retired).length,
      policies: scopedAdd(req, state.policies).length,
      pendingCommands: scopedAdd(req, state.commands).filter((c: any) => c.status === 'pending').length,
      platformPrograms: {
        ios: {
          configured: false,
          requires: ['Apple Business Manager enrollment', 'APNs MDM push certificate', 'MDM vendor signing certificate'],
        },
        android: {
          configured: false,
          requires: ['Android Enterprise / managed Google Play account', 'Device-owner or work-profile provisioning'],
        },
      },
      limits: 'Lock/wipe/locate are delivered to the device agent on check-in and executed only ' +
        'where the platform/agent supports them. Forced control of stock iOS/Android devices ' +
        'requires the Apple/Google enrollment programs above (not configured).',
    });
  }));

  // --- Operator: enrollment tokens ---------------------------------------
  app.post('/api/mdm/enrollment-tokens', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
    const policyId = cleanStr(req.body?.policyId, 100) || null;
    if (policyId && !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
      res.status(400).json({ error: 'policyId does not match an existing policy.' });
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
      uses: 0, policyId, createdAt: nowIso(), createdBy: actorOf(req), revoked: false,
    };
    await store.mutate((s) => { s.tokens.push(token); });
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
    const state = await store.load();
    res.json(scopedAdd(req, state.tokens).map(({ codeHash: _omit, ...t }: any) => t));
  }));

  app.delete('/api/mdm/enrollment-tokens/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await store.mutate((s) => {
      const t = s.tokens.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (t) t.revoked = true;
      return !!t;
    });
    if (!found) { res.status(404).json({ error: 'Enrollment token not found.' }); return; }
    res.json({ success: true, revoked: true });
  }));

  // --- Operator: policies --------------------------------------------------
  app.get('/api/mdm/policies', gate, asyncRoute(async (req: any, res) => {
    res.json(scopedAdd(req, (await store.load()).policies));
  }));

  app.post('/api/mdm/policies', gate, requireAdmin, asyncRoute(async (req, res) => {
    if (!cleanStr(req.body?.name, 200)) {
      res.status(400).json({ error: 'name is required.' }); return;
    }
    const policy: MdmPolicy = {
      id: uid('mdmpol'), instanceId: createInstanceAdd(req, req.body?.instanceId), name: cleanStr(req.body.name, 200),
      passcodeRequired: req.body.passcodeRequired === true,
      passcodeMinLength: Math.min(Math.max(Number(req.body.passcodeMinLength) || 6, 4), 32),
      encryptionRequired: req.body.encryptionRequired === true,
      appAllowList: cleanStrArray(req.body.appAllowList),
      appBlockList: cleanStrArray(req.body.appBlockList),
      minOsVersion: cleanStr(req.body.minOsVersion, 50),
      createdAt: nowIso(), updatedAt: nowIso(),
    };
    await store.mutate((s) => { s.policies.push(policy); });
    res.status(201).json(policy);
  }));

  app.put('/api/mdm/policies/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const updated = await store.mutate((s) => {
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
      p.updatedAt = nowIso();
      // Re-evaluate every device on this policy against the new rules.
      for (const d of s.devices) {
        if (d.policyId === p.id) d.compliance = evaluateCompliance(d, p);
      }
      return p;
    });
    if (!updated) { res.status(404).json({ error: 'Policy not found.' }); return; }
    res.json(updated);
  }));

  app.delete('/api/mdm/policies/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    await store.mutate((s) => {
      const victim = s.policies.find((p) => p.id === req.params.id && inScopeAdd(req, p));
      if (!victim) return;
      s.policies = s.policies.filter((p) => p.id !== req.params.id);
      for (const d of s.devices) if (d.policyId === req.params.id) d.policyId = null;
    });
    res.json({ success: true });
  }));

  // --- Operator: devices & commands ---------------------------------------
  app.get('/api/mdm/devices', gate, asyncRoute(async (req: any, res) => {
    const state = await store.load();
    res.json(scopedAdd(req, state.devices).map(publicDevice));
  }));

  app.put('/api/mdm/devices/:id/policy', gate, requireAdmin, asyncRoute(async (req, res) => {
    const state = await store.load();
    const policyId = cleanStr(req.body?.policyId, 100) || null;
    if (policyId && !state.policies.some((p) => p.id === policyId && inScopeAdd(req, p))) {
      res.status(400).json({ error: 'policyId does not match an existing policy.' }); return;
    }
    const device = await store.mutate((s) => {
      const d = s.devices.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (!d) return null;
      d.policyId = policyId;
      d.compliance = evaluateCompliance(d, s.policies.find((p) => p.id === policyId) || null);
      return d;
    });
    if (!device) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json(publicDevice(device));
  }));

  app.delete('/api/mdm/devices/:id', gate, requireAdmin, asyncRoute(async (req, res) => {
    const found = await store.mutate((s) => {
      const d = s.devices.find((x) => x.id === req.params.id && inScopeAdd(req, x));
      if (d) d.retired = true;
      return !!d;
    });
    if (!found) { res.status(404).json({ error: 'Device not found.' }); return; }
    res.json({ success: true, retired: true });
  }));

  app.post('/api/mdm/devices/:id/commands', gate, requireAdmin, asyncRoute(async (req, res) => {
    const type = cleanStr(req.body?.type, 50) as CommandType;
    if (!['lock', 'wipe', 'locate', 'retire', 'message', 'sync_policy'].includes(type)) {
      res.status(400).json({ error: 'type must be lock, wipe, locate, retire, message, or sync_policy.' });
      return;
    }
    if (type === 'wipe' && req.body?.confirm !== 'WIPE') {
      res.status(400).json({ error: 'Wipe is destructive: resend with confirm: "WIPE".' });
      return;
    }
    const state = await store.load();
    const device = state.devices.find((d) => d.id === req.params.id && !d.retired && inScopeAdd(req, d));
    if (!device) { res.status(404).json({ error: 'Device not found (or retired).' }); return; }
    const command: MdmCommand = {
      id: uid('mdmcmd'), instanceId: recInstance(device), deviceId: device.id, type,
      payload: type === 'message' ? { text: cleanStr(req.body?.text, 500) } : {},
      status: 'pending', createdAt: nowIso(), createdBy: actorOf(req),
      deliveredAt: null, ackedAt: null, result: '',
    };
    await store.mutate((s) => { s.commands.push(command); });
    res.status(201).json({
      ...command,
      delivery: 'queued_for_next_checkin',
      note: 'Unmanaged-agent path: the command is delivered when the device next checks in ' +
        'and executed only where the platform/agent supports it.',
    });
  }));

  app.get('/api/mdm/commands', gate, asyncRoute(async (req, res) => {
    const state = await store.load();
    const deviceId = cleanStr(req.query.deviceId as string, 100);
    res.json(scopedAdd(req, state.commands).filter((c: any) => !deviceId || c.deviceId === deviceId).slice(-200));
  }));

  // --- Device-facing (token/secret auth; exempted from operator auth) -----
  app.post('/api/mdm/device/enroll', asyncRoute(async (req, res) => {
    const code = cleanStr(req.body?.code, 100).replace(/-/g, '').toUpperCase();
    if (!code) { res.status(400).json({ error: 'Enrollment code is required.' }); return; }
    const state = await store.load();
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
      enrolledAt: nowIso(), lastCheckinAt: nowIso(),
      inventory: (req.body?.inventory && typeof req.body.inventory === 'object') ? sanitizeValue(req.body.inventory, 0) : {},
      compliance: { compliant: true, violations: [], evaluatedAt: null },
      retired: false,
    };
    const enrolled = await store.mutate((s) => {
      // Re-validate inside the mutation so concurrent enrollments cannot
      // both spend the last use of a token.
      const t = s.tokens.find((x) => x.id === token.id);
      if (!t || t.revoked || t.uses >= t.maxUses || new Date(t.expiresAt).getTime() <= Date.now())
        return false;
      t.uses += 1;
      device.compliance = evaluateCompliance(
        device, s.policies.find((p) => p.id === device.policyId) || null);
      s.devices.push(device);
      return true;
    });
    if (!enrolled) {
      res.status(401).json({ error: 'Invalid, expired, revoked, or exhausted enrollment code.' });
      return;
    }
    res.status(201).json({
      deviceId: device.id, deviceSecret: secret,
      policy: state.policies.find((p) => p.id === device.policyId) || null,
      compliance: device.compliance,
      note: 'Store deviceSecret on the device; it is shown once and only its hash is kept server-side.',
    });
  }));

  app.post('/api/mdm/device/checkin', asyncRoute(async (req, res) => {
    const state = await store.load();
    const device = deviceFromAuth(state, req);
    if (!device) { res.status(401).json({ error: 'Invalid device credentials.' }); return; }
    const pending = await store.mutate((s) => {
      const d = s.devices.find((x) => x.id === device.id)!;
      d.lastCheckinAt = nowIso();
      if (cleanStr(req.body?.osVersion, 50)) d.osVersion = cleanStr(req.body.osVersion, 50);
      if (req.body?.inventory && typeof req.body.inventory === 'object') {
        d.inventory = { ...d.inventory, ...sanitizeValue(req.body.inventory, 0) };
      }
      d.compliance = evaluateCompliance(d, s.policies.find((p) => p.id === d.policyId) || null);
      const due = s.commands.filter((c) => c.deviceId === d.id && c.status === 'pending');
      for (const c of due) { c.status = 'delivered'; c.deliveredAt = nowIso(); }
      return due;
    });
    const fresh = (await store.load()).devices.find((d) => d.id === device.id)!;
    res.json({
      deviceId: device.id, compliance: fresh.compliance,
      policy: state.policies.find((p) => p.id === fresh.policyId) || null,
      commands: pending.map((c) => ({ id: c.id, type: c.type, payload: c.payload })),
    });
  }));

  app.post('/api/mdm/device/commands/:id/ack', asyncRoute(async (req, res) => {
    const state = await store.load();
    const device = deviceFromAuth(state, req);
    if (!device) { res.status(401).json({ error: 'Invalid device credentials.' }); return; }
    const command = await store.mutate((s) => {
      const c = s.commands.find((x) => x.id === req.params.id && x.deviceId === device.id);
      if (!c) return null;
      if (c.status !== 'delivered') return { conflict: c.status } as any;
      c.status = req.body?.success === false ? 'failed' : 'acknowledged';
      c.ackedAt = nowIso();
      c.result = cleanStr(req.body?.result, 1000);
      if (c.type === 'retire' && c.status === 'acknowledged') {
        const d = s.devices.find((x) => x.id === device.id);
        if (d) d.retired = true;
      }
      if (c.type === 'locate' && req.body?.location && typeof req.body.location === 'object') {
        const d = s.devices.find((x) => x.id === device.id);
        if (d) d.inventory = { ...d.inventory, lastLocation: sanitizeValue(req.body.location, 0), lastLocationAt: nowIso() };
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
}

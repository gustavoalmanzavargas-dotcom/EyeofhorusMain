import type { Express, NextFunction, Request, Response } from 'express';
import { csvCell } from './security';
import {
  KvStore, actorOf, asyncRoute, cleanStr, nowIso, requireAdmin, requireMasterAdmin, uid,
  type SuitesContext,
} from './suitesStore';

// ---------------------------------------------------------------------------
// Cyverax suites & licensing.
//
// Cyverax Horus Shield is the backbone of Cyverax's high-end protection-as-a-service.
// Two suites (Gustavo, 2026-12-17):
//   Business   -- 10 endpoints included, $2,500/mo, $75/mo per extra endpoint
//   Enterprise -- 50 endpoints included, $4,500/mo, $55/mo per extra endpoint
// Both include SIEM integration+monitoring, EDR, MDM, intense logging,
// email archiving, Tier 3 backup and 24/7 support; Enterprise adds 24/7
// remote support and annual penetration testing.
//
// Honest limits: there is no payment processing here (no Stripe/payment
// keys are configured). This module tracks the assigned suite, counts real
// enrolled endpoints, computes overage and the monthly total, gates
// suite-only features, and produces a billing export for invoicing.
// ---------------------------------------------------------------------------

export type SuiteId = 'business' | 'enterprise';
export type SuiteFeature =
  | 'siem' | 'edr' | 'mdm' | 'intenseLogging' | 'emailArchiving'
  | 'tier3Backup' | 'support247' | 'remoteSupport247' | 'penetrationTesting';

export interface SuiteDefinition {
  id: SuiteId;
  name: string;
  includedEndpoints: number;
  monthlyPriceUsd: number;
  overagePerEndpointUsd: number;
  features: SuiteFeature[];
  featureLabels: string[];
}

export const SUITE_CATALOG: SuiteDefinition[] = [
  {
    id: 'business',
    name: 'Cyverax Business',
    includedEndpoints: 10,
    monthlyPriceUsd: 2500,
    overagePerEndpointUsd: 75,
    features: ['siem', 'edr', 'mdm', 'intenseLogging', 'emailArchiving', 'tier3Backup', 'support247'],
    featureLabels: [
      'SIEM integration + monitoring', 'EDR endpoint protection, detection & response',
      'MDM (mobile device management)', 'Intense logging', 'Email archiving',
      'Tier 3 backup', '24/7 support',
    ],
  },
  {
    id: 'enterprise',
    name: 'Cyverax Enterprise',
    includedEndpoints: 50,
    monthlyPriceUsd: 4500,
    overagePerEndpointUsd: 55,
    features: [
      'siem', 'edr', 'mdm', 'intenseLogging', 'emailArchiving', 'tier3Backup',
      'support247', 'remoteSupport247', 'penetrationTesting',
    ],
    featureLabels: [
      'SIEM integration + monitoring', 'EDR endpoint protection, detection & response',
      'MDM (mobile device management)', 'Intense logging', 'Email archiving',
      'Tier 3 backup', '24/7 support', '24/7 remote support',
      'Annual penetration testing',
    ],
  },
];

interface LicenseState {
  instanceId: string;
  tenantName: string;
  suiteId: SuiteId | null;
  assignedAt: string | null;
  assignedBy: string | null;
  termStart: string | null;
  termEnd: string | null;
  notes: string;
  history: Array<{ at: string; by: string; action: string; detail: string }>;
}

const licenseStore = new KvStore<LicenseState>('ws5.license', () => ({
  instanceId: uid('inst'),
  tenantName: '',
  suiteId: null,
  assignedAt: null,
  assignedBy: null,
  termStart: null,
  termEnd: null,
  notes: '',
  history: [],
}));

export function suiteById(id: string | null | undefined): SuiteDefinition | null {
  return SUITE_CATALOG.find((s) => s.id === id) || null;
}

export async function getLicense(): Promise<LicenseState> {
  return licenseStore.load();
}

/**
 * Feature gate. Enforcement is real once a suite is assigned: a Business
 * instance calling an Enterprise-only feature (penetration testing) is
 * refused with 403. An instance with no suite assigned yet is explicitly
 * "unconfigured" (evaluation / not yet provisioned by Cyverax): features
 * stay reachable so the console is not bricked before provisioning, and
 * the license status says so plainly instead of pretending to be licensed.
 * An expired term blocks suite features until renewed.
 */
export function requireFeature(feature: SuiteFeature) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const license = await licenseStore.load();
    if (!license.suiteId) return next();
    if (license.termEnd && new Date(license.termEnd).getTime() < Date.now()) {
      res.status(403).json({
        error: 'Suite term has expired. Renew the Cyverax suite to re-enable this feature.',
        feature, suiteId: license.suiteId, licenseStatus: 'expired',
      });
      return;
    }
    const suite = suiteById(license.suiteId);
    if (suite && !suite.features.includes(feature)) {
      res.status(403).json({
        error: `This feature (${feature}) is not included in the ${suite.name} suite. ` +
          'Upgrade to Cyverax Enterprise to enable it.',
        feature, suiteId: license.suiteId, licenseStatus: 'active',
      });
      return;
    }
    return next();
  };
}

export interface UsageReport {
  suite: SuiteDefinition | null;
  licenseStatus: 'unconfigured' | 'active' | 'expired';
  endpoints: {
    agentsEnrolled: number;
    agentsPreRegistered: number;
    mdmDevices: number;
    billable: number;
    included: number | null;
    overage: number;
  };
  monthly: {
    baseUsd: number;
    overageUsd: number;
    totalUsd: number;
    currency: 'USD';
  };
  generatedAt: string;
}

/**
 * Instance ids a request may see usage for; null = every instance
 * (admin viewing 'all'). Non-admins are confined to assigned instances
 * so one client never sees another client's endpoint counts.
 */
export function usageScopeIds(req: any): string[] | null {
  if (req?.auth?.masterAdmin === true)
    return req.instanceId === 'all' ? null : [req.instanceId || 'default'];
  const allowed: string[] = req?.auth?.instanceIds?.length ? req.auth.instanceIds : ['default'];
  return req?.instanceId && req.instanceId !== 'all' ? [req.instanceId] : allowed;
}

export async function computeUsage(
  ctx: SuitesContext, instanceIds?: string[] | null,
): Promise<UsageReport> {
  const license = await licenseStore.load();
  const suite = suiteById(license.suiteId);
  const agents = (ctx.getAgents() || []).filter((a) =>
    !instanceIds || instanceIds.includes(String(a?.instanceId || 'default')));
  // Billable = endpoints that actually enrolled/reported. A pre-registered
  // agent that has never connected is listed separately and not billed.
  const agentsEnrolled = agents.filter((a) => a && a.status !== 'Never connected' && a.lastSeen).length;
  const agentsPreRegistered = agents.length - agentsEnrolled;
  const mdmDevices = await ctx.getMdmDeviceCount(instanceIds);
  const billable = agentsEnrolled + mdmDevices;
  const included = suite ? suite.includedEndpoints : null;
  const overage = suite ? Math.max(0, billable - suite.includedEndpoints) : 0;
  const baseUsd = suite ? suite.monthlyPriceUsd : 0;
  const overageUsd = suite ? overage * suite.overagePerEndpointUsd : 0;
  const expired = !!(license.termEnd && new Date(license.termEnd).getTime() < Date.now());
  return {
    suite,
    licenseStatus: !license.suiteId ? 'unconfigured' : expired ? 'expired' : 'active',
    endpoints: { agentsEnrolled, agentsPreRegistered, mdmDevices, billable, included, overage },
    monthly: { baseUsd, overageUsd, totalUsd: baseUsd + overageUsd, currency: 'USD' },
    generatedAt: nowIso(),
  };
}

function licenseView(license: LicenseState, usage: UsageReport, admin = true) {
  return {
    instanceId: license.instanceId,
    tenantName: license.tenantName,
    suiteId: license.suiteId,
    suite: usage.suite,
    status: usage.licenseStatus,
    assignedAt: license.assignedAt,
    // Assignment provenance/notes are operator-internal; client users
    // see their suite, term and usage only.
    assignedBy: admin ? license.assignedBy : null,
    termStart: license.termStart,
    termEnd: license.termEnd,
    notes: admin ? license.notes : '',
    history: admin ? license.history.slice(-50) : [],
    usage,
    billing: process.env.STRIPE_SECRET_KEY ? {
      paymentProcessing: 'stripe_configured',
      note: 'Stripe is configured; generate and sync invoices from Billing (see /api/billing/status).',
    } : {
      paymentProcessing: 'not_configured',
      note: 'No payment keys are configured; local invoices/PDFs/dunning work, or set STRIPE_SECRET_KEY to enable Stripe.',
    },
  };
}

export function registerSuitesRoutes(app: Express, ctx: SuitesContext): void {
  app.get('/api/suites/catalog', (_req, res) => {
    res.json({ suites: SUITE_CATALOG });
  });

  app.get('/api/suites/license', asyncRoute(async (req, res) => {
    const license = await licenseStore.load();
    res.json(licenseView(license, await computeUsage(ctx, usageScopeIds(req)),
      (req as any).auth?.masterAdmin === true));
  }));

  app.get('/api/suites/usage', asyncRoute(async (req, res) => {
    res.json(await computeUsage(ctx, usageScopeIds(req)));
  }));

  // Assign / change / clear the suite for this instance (admin only).
  app.put('/api/suites/license', requireMasterAdmin, asyncRoute(async (req, res) => {
    const suiteIdRaw = req.body?.suiteId;
    if (suiteIdRaw !== null && suiteIdRaw !== undefined && !suiteById(suiteIdRaw)) {
      res.status(400).json({ error: 'suiteId must be "business", "enterprise", or null.' });
      return;
    }
    const termMonths = Number(req.body?.termMonths);
    const license = await licenseStore.mutate((state) => {
      const previous = state.suiteId;
      if (suiteIdRaw !== undefined) state.suiteId = suiteIdRaw;
      if (req.body?.tenantName !== undefined) state.tenantName = cleanStr(req.body.tenantName, 200);
      if (req.body?.notes !== undefined) state.notes = cleanStr(req.body.notes, 1000);
      if (state.suiteId && state.suiteId !== previous) {
        state.assignedAt = nowIso();
        state.assignedBy = actorOf(req);
        state.termStart = nowIso();
        const months = Number.isFinite(termMonths) && termMonths > 0 ? Math.min(termMonths, 60) : 12;
        const end = new Date();
        end.setMonth(end.getMonth() + months);
        state.termEnd = end.toISOString();
      }
      if (req.body?.termEnd !== undefined) {
        state.termEnd = req.body.termEnd ? new Date(req.body.termEnd).toISOString() : null;
      }
      state.history.push({
        at: nowIso(), by: actorOf(req), action: 'license_updated',
        detail: `suite ${previous || 'none'} -> ${state.suiteId || 'none'}; tenant "${state.tenantName}"`,
      });
      state.history = state.history.slice(-500);
      return state;
    });
    res.json(licenseView(license, await computeUsage(ctx, usageScopeIds(req))));
  }));

  // Billing export for invoicing (JSON or CSV). No payment processing.
  app.get('/api/suites/billing-export', requireMasterAdmin, asyncRoute(async (req, res) => {
    const license = await licenseStore.load();
    const usage = await computeUsage(ctx, usageScopeIds(req));
    const period = cleanStr(req.query.period as string, 20) || nowIso().slice(0, 7);
    const lines = usage.suite ? [
      {
        description: `${usage.suite.name} suite (${usage.suite.includedEndpoints} endpoints included)`,
        quantity: 1, unitPriceUsd: usage.suite.monthlyPriceUsd, amountUsd: usage.monthly.baseUsd,
      },
      ...(usage.endpoints.overage > 0 ? [{
        description: `Extra endpoints over ${usage.suite.includedEndpoints} included`,
        quantity: usage.endpoints.overage,
        unitPriceUsd: usage.suite.overagePerEndpointUsd,
        amountUsd: usage.monthly.overageUsd,
      }] : []),
    ] : [];
    const payload = {
      tenantName: license.tenantName, instanceId: license.instanceId,
      suiteId: license.suiteId, period, currency: 'USD', lines,
      totalUsd: usage.monthly.totalUsd,
      endpoints: usage.endpoints, generatedAt: usage.generatedAt,
      paymentProcessing: process.env.STRIPE_SECRET_KEY ? 'stripe_configured' : 'not_configured',
    };
    if (String(req.query.format || '').toLowerCase() === 'csv') {
      const esc = csvCell;
      const csv = [
        'tenant,instance_id,suite,period,description,quantity,unit_price_usd,amount_usd',
        ...lines.map((l) => [license.tenantName, license.instanceId, license.suiteId, period,
          l.description, l.quantity, l.unitPriceUsd, l.amountUsd].map(esc).join(',')),
        ['', '', '', period, 'TOTAL', '', '', payload.totalUsd].map(esc).join(','),
      ].join('\n');
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="cyverax-billing-${String(period).replace(/[^A-Za-z0-9._-]/g, '')}.csv"`);
      res.send(csv);
      return;
    }
    res.json(payload);
  }));
}

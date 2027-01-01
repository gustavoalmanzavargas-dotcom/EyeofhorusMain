// Phase 68: JIT SSO tenant landing (fail closed).
// A signed tenant claim (OIDC ID-token claim / SAML assertion attribute /
// LDAP directory attribute) decides the workspace a JIT-provisioned user
// lands in. It is NEVER the default/master workspace when a claim is
// present, and in cloud/Horizon mode a claim is mandatory: missing,
// malformed, unknown, suspended, or cross-tenant claims get no session.
// Legacy single-tenant installs (no cloud gate, no claim) keep landing
// in 'default' exactly as before.
export interface TenantInfo { id: string; status?: string }
export type TenantLookup = (id: string) => TenantInfo | null | undefined;

const truthy = (v?: string) => /^(true|1|yes)$/i.test((v || '').trim());

/** Cloud/Horizon mode: tenant claim mandatory, master invisible. */
export function ssoRequireTenantClaim(): boolean {
  return truthy(process.env.SSO_REQUIRE_TENANT_CLAIM) ||
    truthy(process.env.HORUS_CLOUD_MODE) ||
    truthy(process.env.HORIZON_PROVISION_ENABLED);
}

export function normalizeTenantClaim(raw: any): string {
  const v = Array.isArray(raw) ? raw[0] : raw;
  return String(v ?? '').trim().toLowerCase();
}

export interface TenantResolution {
  ok: boolean;
  /** Workspace the session lands in (first/claimed). */
  landingInstanceId: string;
  /** instanceIds to store on a JIT-created account / report in session. */
  instanceIds: string[];
  error?: string;
}

export function resolveSsoTenant(opts: {
  claim: any;
  existingInstanceIds?: string[] | null; // null/undefined = JIT (no account yet)
  tenantLookup?: TenantLookup;
  requireClaim?: boolean;
}): TenantResolution {
  const requireClaim = opts.requireClaim ?? ssoRequireTenantClaim();
  const claim = normalizeTenantClaim(opts.claim);
  const existing = opts.existingInstanceIds == null ? null
    : (opts.existingInstanceIds.length ? opts.existingInstanceIds : ['default']);
  const fail = (error: string): TenantResolution =>
    ({ ok: false, landingInstanceId: '', instanceIds: [], error });

  if (!claim) {
    if (requireClaim)
      return fail('SSO sign-in refused: no tenant claim. Cloud sign-in must carry a signed tenant/workspace claim.');
    const ids = existing ?? ['default'];
    return { ok: true, landingInstanceId: ids[0], instanceIds: ids };
  }
  if (!/^[a-z0-9][a-z0-9._-]{0,99}$/.test(claim) || claim === 'all')
    return fail('SSO sign-in refused: malformed tenant claim.');
  if (claim === 'default' && requireClaim)
    return fail('SSO sign-in refused: tenant claim names the master workspace, which is not a client tenant.');
  const tenant = opts.tenantLookup ? opts.tenantLookup(claim) : { id: claim };
  if (!tenant)
    return fail('SSO sign-in refused: tenant claim names an unknown workspace.');
  if (tenant.status && !/^active$/i.test(tenant.status))
    return fail(`SSO sign-in refused: workspace is ${tenant.status.toLowerCase()}.`);
  if (existing && !existing.includes(claim))
    return fail('SSO sign-in refused: tenant claim does not match this account\'s workspace.');
  return {
    ok: true,
    landingInstanceId: claim,
    instanceIds: existing ?? [claim],
  };
}

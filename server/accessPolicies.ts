// Access-policy enforcement depth (phase 5).
//
// Before this module, roles/policies were labels: RBAC enforced only the
// coarse auth role (admin/operator/viewer) and a policy attached to a
// role changed nothing. Now the directory role assigned to an operator
// (users[].roleId, falling back to the built-in role for their auth
// role) resolves to a set of permission resources, and route categories
// require a specific permission:
//
//   read:events       dashboards, alerts, SIEM search, cases (read)
//   write:remediation case writes, ack, agent commands/actions, SOAR run
//   read:agents       agent list/inventory, footholds, canaries, SCA
//   write:agents      agent record edits
//   read:users        user/role/policy directory (read)
//   read:compliance   compliance status/reports (read; exports stay
//                     admin/viewer-gated as before)
//   admin:system      full administration (existing admin-only routes)
//
// Rules that keep this safe:
//   - Auth-role admins always pass (admin:system is implied): a policy
//     edit can never lock the last administrator out of the console.
//   - The viewer read-only hard rule and the admin-only route list in
//     server.ts still apply first; policies only narrow operator/viewer
//     access further, never widen it past those gates. (One widening:
//     GET /users|/roles|/policies is allowed for non-admins holding
//     read:users, where before it was admin-only for everyone.)
//   - Built-in policies p1-p7 and roles r1-r3 cannot be deleted, and
//     admin:system cannot be detached from the Administrator role.
//   - Custom policies must use a well-formed, unique resource string;
//     a custom resource only takes effect when a route category requires
//     it (the catalog above) -- unknown resources are stored labels and
//     the API says so instead of pretending they enforce something.

export interface PolicyRecord { id: string; resource: string; description: string; builtin?: boolean }
export interface RoleRecord { id: string; name: string; description: string; policyIds: string[]; builtin?: boolean }

export const POLICY_CATALOG: PolicyRecord[] = [
  { id: 'p1', resource: 'read:events', description: 'Allows reading security events', builtin: true },
  { id: 'p2', resource: 'write:remediation', description: 'Allows executing remediation actions', builtin: true },
  { id: 'p3', resource: 'read:users', description: 'Allows viewing user lists', builtin: true },
  { id: 'p4', resource: 'admin:system', description: 'Full system administration', builtin: true },
  { id: 'p5', resource: 'read:agents', description: 'Allows viewing agents and endpoint inventory', builtin: true },
  { id: 'p6', resource: 'write:agents', description: 'Allows editing agent records', builtin: true },
  { id: 'p7', resource: 'read:compliance', description: 'Allows viewing compliance status and reports', builtin: true },
];

export const ENFORCED_RESOURCES = new Set(POLICY_CATALOG.map((p) => p.resource));

const DEFAULT_ROLE_POLICIES: Record<string, string[]> = {
  r1: ['p1', 'p2', 'p3', 'p4', 'p5', 'p6', 'p7'],
  r2: ['p1', 'p2', 'p5', 'p6', 'p7'],
  r3: ['p1', 'p5', 'p7'],
};

/** Seed any missing catalog policies and attach newly-seeded ones to the
 *  built-in roles with their default grants. Existing operator edits to
 *  role policy sets are preserved (only additions for new policies). */
export function ensureAccessPolicyCatalog(roles: RoleRecord[], policies: PolicyRecord[]): boolean {
  let changed = false;
  for (const cat of POLICY_CATALOG) {
    const existing = policies.find((p) => p.id === cat.id);
    if (!existing) {
      policies.push({ ...cat });
      changed = true;
      for (const role of roles) {
        const defaults = DEFAULT_ROLE_POLICIES[role.id];
        if (defaults?.includes(cat.id) && !role.policyIds.includes(cat.id)) {
          role.policyIds.push(cat.id);
        }
      }
    } else if (!existing.builtin) {
      existing.builtin = true;
    }
  }
  for (const role of roles) {
    if (['r1', 'r2', 'r3'].includes(role.id) && !role.builtin) role.builtin = true;
    // Administrator always carries admin:system.
    if (role.id === 'r1' && !role.policyIds.includes('p4')) {
      role.policyIds.push('p4');
      changed = true;
    }
  }
  return changed;
}

export function effectivePermissions(
  authRole: string,
  directoryRoleId: string | undefined,
  roles: RoleRecord[],
  policies: PolicyRecord[],
): { roleId: string; permissions: string[] } {
  const fallback = authRole === 'admin' ? 'r1' : authRole === 'viewer' ? 'r3' : 'r2';
  const role = roles.find((r) => r.id === directoryRoleId) ||
    roles.find((r) => r.id === fallback);
  const byId = new Map(policies.map((p) => [p.id, p.resource]));
  const permissions = [...new Set((role?.policyIds || [])
    .map((id) => byId.get(id)).filter(Boolean) as string[])];
  if (authRole === 'admin' && !permissions.includes('admin:system')) {
    permissions.push('admin:system');
  }
  return { roleId: role?.id || fallback, permissions };
}

const READ_EVENTS = [
  /^\/security-events(\/|$)/, /^\/alerts(\/|$)/, /^\/dashboard$/, /^\/mitre$/,
  /^\/horus-search(\/|$)/, /^\/search$/, /^\/cases(\/|$)/, /^\/incident-graph$/,
  /^\/attack-discovery$/, /^\/ml-anomalies$/, /^\/entity-analytics$/,
  /^\/notifications(\/|$)/, /^\/timeline(\/|$)/, /^\/data-health(\/|$)/,
  /^\/threats(\/|$)/, /^\/threat-feed(\/|$)/, /^\/audit-log$/,
  /^\/exposure(\/|$)/,
];
const READ_AGENTS = [
  /^\/agents$/, /^\/agents\/[^/]+\/inventory$/, /^\/inventory(\/|$)/,
  /^\/assets-register(\/|$)/,
  /^\/huntress\/(footholds|canaries)$/, /^\/wazuh\/sca(\/|$)/,
  /^\/webroot\/threat-intel(\/|$)/,
];
const WRITE_REMEDIATION = [
  /^\/cases(\/|$)/, /^\/security-events\/[^/]+\/(ack|acknowledge|resolve)$/,
  /^\/agents\/[^/]+\/(commands|xdr-action|isolate|release|scan|quarantine)(\/|$)/,
  /^\/soar\/playbooks\/[^/]+\/execute$/, /^\/live-query\/execute$/,
  /^\/huntress\/footholds\/[^/]+\/quarantine$/,
  /^\/exposure\/(sla\/check|sla-policy|assets\/[^/]+)$/,
  /^\/assets-register(\/(import|settings|[^/]+))?$/,
];

/** Permission a route category requires, or null when the coarse RBAC
 *  gates in server.ts are the whole story for that route. */
export function requiredPermission(method: string, path: string): string | null {
  if (method === 'GET') {
    if (/^\/(users|roles|policies)(\/|$)/.test(path)) return 'read:users';
    if (/^\/compliance(\/|$)/.test(path)) return 'read:compliance';
    if (READ_AGENTS.some((r) => r.test(path))) return 'read:agents';
    if (READ_EVENTS.some((r) => r.test(path))) return 'read:events';
    return null;
  }
  if (WRITE_REMEDIATION.some((r) => r.test(path))) return 'write:remediation';
  if (method === 'PUT' && /^\/agents\/[^/]+$/.test(path)) return 'write:agents';
  return null;
}

export function validatePolicyResource(resource: string): string | null {
  if (!/^(read|write|admin):[a-z][a-z0-9_-]{1,60}$/.test(resource)) {
    return 'Resource must look like read:events, write:remediation or admin:system (lowercase).';
  }
  return null;
}

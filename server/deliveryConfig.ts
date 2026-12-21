// Per-tenant (per-instance) outbound delivery configuration (Phase 17B).
//
// Until now every alert / Oracle-summary delivery destination was
// deployment-global: one webhook, one Slack/Teams/PagerDuty/Jira/email
// config for the whole console, so a multi-client deployment could not
// send client A's alerts to client A's channels without also sending
// client B's. Tenant overrides live in
// systemConfig.deliveryByInstance[instanceId] (persisted with the rest
// of systemConfig in the database KV; no new table):
//
//   {
//     webhookUrl?, webhookEnabled?, alertThresholdLevel?,
//     emailNotifications?, adminEmail?,
//     chat?:  { enabled?, slackWebhook?, teamsWebhook?, pagerdutyKey?,
//               minAlertLevel? },
//     jira?:  { siteUrl?, userEmail?, apiToken?, projectKey?,
//               issueType?, minAlertLevel?, autoTicket? },
//     email?: { host?, port?, secure?, username?, password?, from?, to? }
//   }
//
// Resolution is presence-based, field by field: a field present in the
// tenant override wins over the global value -- including an explicit
// false or empty string, so a tenant can deliberately disable a channel
// the global config enables. Fields absent inherit the global config,
// so existing single-tenant deployments behave exactly as before and a
// tenant with no override is the global config. The 'default' instance
// may carry an override too (it is a tenant like any other); when it
// has none, global config is used, unchanged.
//
// Secrets (webhook URLs, chat webhooks, PagerDuty key, Jira token, SMTP
// password) are masked in every API response and a masked/empty value
// on update never overwrites a stored secret -- the same rule the
// global integrations config already follows. To clear a stored secret
// deliberately, DELETE the tenant override (or the field via
// { field: null } in a PUT, which removes just that field).

export interface ResolvedDeliveryConfig {
  instanceId: string;
  /** 'tenant' when an override exists for this instance, else 'global'. */
  source: 'tenant' | 'global';
  systemConfig: any;
  integrations: any;
}

const SYSTEM_FIELDS = [
  'webhookUrl', 'webhookEnabled', 'alertThresholdLevel',
  'emailNotifications', 'adminEmail',
] as const;

const SECTION_FIELDS: Record<string, string[]> = {
  chat: ['enabled', 'slackWebhook', 'teamsWebhook', 'pagerdutyKey', 'minAlertLevel'],
  jira: ['siteUrl', 'userEmail', 'apiToken', 'projectKey', 'issueType',
    'minAlertLevel', 'autoTicket'],
  email: ['host', 'port', 'secure', 'username', 'password', 'from', 'to'],
};

export const DELIVERY_SECRET_FIELDS: Record<string, string[]> = {
  '': ['webhookUrl'],
  chat: ['slackWebhook', 'teamsWebhook', 'pagerdutyKey'],
  jira: ['apiToken'],
  email: ['password'],
};

const has = (obj: any, key: string) =>
  !!obj && typeof obj === 'object' &&
  Object.prototype.hasOwnProperty.call(obj, key) && obj[key] !== undefined;

export function tenantDeliveryOverride(systemConfig: any, instanceId: string): any | null {
  const byInstance = systemConfig?.deliveryByInstance;
  if (!byInstance || typeof byInstance !== 'object') return null;
  const override = byInstance[instanceId || 'default'];
  return override && typeof override === 'object' ? override : null;
}

/** Effective delivery config for one instance: tenant fields present in
 *  the override win, everything else inherits the global config. The
 *  returned objects are fresh copies; callers may not mutate stored
 *  config through them. deliveryByInstance itself is stripped from the
 *  effective systemConfig so a resolved config can never be mistaken
 *  for (or persisted as) the global one. */
export function resolveDeliveryConfig(
  systemConfig: any, integrations: any, instanceId?: string | null,
): ResolvedDeliveryConfig {
  const inst = String(instanceId || 'default');
  const override = tenantDeliveryOverride(systemConfig, inst);
  const effectiveSystem: any = { ...(systemConfig || {}) };
  delete effectiveSystem.deliveryByInstance;
  const effectiveIntegrations: any = { ...(integrations || {}) };
  for (const section of Object.keys(SECTION_FIELDS))
    effectiveIntegrations[section] = { ...(integrations?.[section] || {}) };
  if (override) {
    for (const field of SYSTEM_FIELDS)
      if (has(override, field)) effectiveSystem[field] = override[field];
    for (const [section, fields] of Object.entries(SECTION_FIELDS)) {
      const sectionOverride = override[section];
      if (!sectionOverride || typeof sectionOverride !== 'object') continue;
      for (const field of fields)
        if (has(sectionOverride, field))
          effectiveIntegrations[section][field] = sectionOverride[field];
    }
  }
  return {
    instanceId: inst,
    source: override ? 'tenant' : 'global',
    systemConfig: effectiveSystem,
    integrations: effectiveIntegrations,
  };
}

const SECRET_MASK = '••••••••';
const isMasked = (v: any) =>
  typeof v === 'string' && (v === SECRET_MASK || /^•+$/.test(v));

function maskValue(v: any): string {
  return typeof v === 'string' && v ? SECRET_MASK : '';
}

/** Mask every secret in a tenant override (or a whole
 *  deliveryByInstance map) for API responses. */
export function maskDeliveryOverride(override: any): any {
  if (!override || typeof override !== 'object') return override ?? null;
  const copy = JSON.parse(JSON.stringify(override));
  for (const field of DELIVERY_SECRET_FIELDS[''])
    if (field in copy) copy[field] = maskValue(copy[field]);
  for (const section of ['chat', 'jira', 'email']) {
    if (!copy[section] || typeof copy[section] !== 'object') continue;
    for (const field of DELIVERY_SECRET_FIELDS[section])
      if (field in copy[section]) copy[section][field] = maskValue(copy[section][field]);
  }
  return copy;
}

export function maskDeliveryByInstance(byInstance: any): any {
  if (!byInstance || typeof byInstance !== 'object') return {};
  const out: any = {};
  for (const [instanceId, override] of Object.entries(byInstance))
    out[instanceId] = maskDeliveryOverride(override);
  return out;
}

/** Validate + sanitize a tenant override update. Returns the sanitized
 *  override to store (merged over the current one) or an error string.
 *  Only whitelisted fields survive; masked/empty secrets keep the
 *  stored value; a null field removes that field (back to inheriting
 *  the global value); unknown fields are refused so typos cannot
 *  silently do nothing. */
export function sanitizeDeliveryOverrideUpdate(
  current: any, update: any,
): { override?: any; error?: string } {
  if (!update || typeof update !== 'object' || Array.isArray(update))
    return { error: 'delivery config must be a JSON object' };
  const allowedTop = new Set<string>([...SYSTEM_FIELDS, ...Object.keys(SECTION_FIELDS)]);
  for (const key of Object.keys(update))
    if (!allowedTop.has(key))
      return { error: `unknown delivery config field "${key}" (allowed: ${[...allowedTop].join(', ')})` };

  const next: any = current && typeof current === 'object'
    ? JSON.parse(JSON.stringify(current)) : {};

  const cleanString = (v: any, max = 2000): string | null =>
    typeof v === 'string' ? v.trim().slice(0, max) : null;
  const cleanUrl = (v: any): string | null | undefined => {
    const s = cleanString(v);
    if (s === null) return null;
    if (s === '') return '';
    try {
      const u = new URL(s);
      if (u.protocol === 'https:') return s;
      if (u.protocol === 'http:' &&
        ['127.0.0.1', 'localhost', '::1'].includes(u.hostname)) return s;
      return undefined;
    } catch { return undefined; }
  };
  const cleanLevel = (v: any): number | null => {
    const n = Number(v);
    return Number.isInteger(n) && n >= 0 && n <= 15 ? n : null;
  };

  for (const field of SYSTEM_FIELDS) {
    if (!has(update, field)) continue;
    const v = update[field];
    if (v === null) { delete next[field]; continue; }
    if (field === 'webhookUrl') {
      if (isMasked(v) || v === '') {
        // Empty/masked never overwrites a stored secret; an explicit
        // empty string on a tenant with no stored URL records the
        // deliberate "no webhook for this tenant" override.
        if (!next.webhookUrl && v === '') next.webhookUrl = '';
        continue;
      }
      const url = cleanUrl(v);
      if (url === undefined)
        return { error: 'webhookUrl must be an https URL (http only for loopback)' };
      if (url === null) return { error: 'webhookUrl must be a string' };
      next.webhookUrl = url;
    } else if (field === 'webhookEnabled' || field === 'emailNotifications') {
      if (typeof v !== 'boolean') return { error: `${field} must be a boolean` };
      next[field] = v;
    } else if (field === 'alertThresholdLevel') {
      const level = cleanLevel(v);
      if (level === null) return { error: 'alertThresholdLevel must be an integer 0-15' };
      next[field] = level;
    } else if (field === 'adminEmail') {
      const email = cleanString(v, 320);
      if (email === null || (email !== '' && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)))
        return { error: 'adminEmail must be an email address or empty' };
      next[field] = email;
    }
  }

  for (const [section, fields] of Object.entries(SECTION_FIELDS)) {
    if (!has(update, section)) continue;
    const sectionUpdate = update[section];
    if (sectionUpdate === null) { delete next[section]; continue; }
    if (!sectionUpdate || typeof sectionUpdate !== 'object' || Array.isArray(sectionUpdate))
      return { error: `${section} must be an object or null` };
    for (const key of Object.keys(sectionUpdate))
      if (!fields.includes(key))
        return { error: `unknown ${section} delivery config field "${key}" (allowed: ${fields.join(', ')})` };
    next[section] = { ...(next[section] || {}) };
    for (const field of fields) {
      if (!has(sectionUpdate, field)) continue;
      const v = sectionUpdate[field];
      if (v === null) { delete next[section][field]; continue; }
      const isSecret = (DELIVERY_SECRET_FIELDS[section] || []).includes(field);
      if (isSecret && (isMasked(v) || v === '')) {
        if (!next[section][field] && v === '') next[section][field] = '';
        continue;
      }
      if (field === 'enabled' || field === 'autoTicket' || field === 'secure') {
        if (typeof v !== 'boolean') return { error: `${section}.${field} must be a boolean` };
        next[section][field] = v;
      } else if (field === 'minAlertLevel') {
        const level = cleanLevel(v);
        if (level === null) return { error: `${section}.minAlertLevel must be an integer 0-15` };
        next[section][field] = level;
      } else if (field === 'slackWebhook' || field === 'teamsWebhook' ||
          field === 'siteUrl') {
        const url = cleanUrl(v);
        if (url === undefined)
          return { error: `${section}.${field} must be an https URL (http only for loopback)` };
        if (url === null) return { error: `${section}.${field} must be a string` };
        next[section][field] = url;
      } else if (field === 'port') {
        const port = Number(v);
        if (!Number.isInteger(port) || port < 1 || port > 65535)
          return { error: 'email.port must be 1-65535' };
        next[section][field] = port;
      } else if (field === 'to' || field === 'from' || field === 'userEmail') {
        const email = cleanString(v, 320);
        if (email === null ||
            (email !== '' && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)))
          return { error: `${section}.${field} must be an email address or empty` };
        next[section][field] = email;
      } else {
        const s = cleanString(v);
        if (s === null) return { error: `${section}.${field} must be a string` };
        next[section][field] = s;
      }
    }
    if (!Object.keys(next[section]).length) delete next[section];
  }
  return { override: next };
}

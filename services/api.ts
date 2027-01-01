import { 
  DashboardData, Alert, Vulnerability, FimEvent, MitreItem, Agent, User, Role, Policy, InventoryData, IpLists,
  ScaPolicy, PersistentFoothold, RansomwareCanary, DnsQueryLog, ThreatIntelHash
} from '../types';
import { NETWORK_ERROR_MESSAGE } from './auth';
import { notify } from './toast';
import { t, getLanguage } from './i18n';
import { apiUrl } from './serverUrl';

const API_BASE = '/api';

// POST endpoints that are queries, not actions: their result renders
// inline in the view, so a success toast would be noise. Failures
// still toast (a silent 501 is how dead buttons hid before).
const QUERY_POST_PATHS = [
  '/api/oracle/chat',
  '/api/horus-search/hql',
  '/api/devtools/test-log',
  '/api/devtools/simulate-threat',
  '/api/webroot/threat-intel/lookup',
  '/api/schema/parse-log',
];
const QUERY_POST_RE = /\/api\/horus-detections\/[^/]+\/test$/;

function serverMessage(bodyText: string): string | null {
  try {
    const data = JSON.parse(bodyText);
    if (typeof data?.error === 'string' && data.error) return data.error;
    if (typeof data?.message === 'string' && data.message) return data.message;
  } catch {
    // Plain-text body: use it when it is short enough to be a message.
    if (bodyText && bodyText.length <= 300 && !bodyText.trimStart().startsWith('<')) return bodyText;
  }
  return null;
}

// Phase 57: the session travels in the HttpOnly eoh_session cookie
// (credentials: 'same-origin'); no token is stored in or read from
// localStorage. The server requires the session on all /api/* routes
// except the public health/branding/setup/SSO entry points.
//
// Every mutating action (non-GET) surfaces its honest result as a
// toast: the server's own message verbatim (including 501
// not-implemented explanations), or a plain completed/saved/deleted
// note. Pass header 'x-eoh-silent: 1' only when the caller reports
// the outcome itself (e.g. branding, notification-clear fallback).
export async function authFetch(rawInput: string, init: RequestInit = {}): Promise<Response> {
  // Phase 45: native shells prefix /api paths with the operator's
  // console origin; web/PWA input is returned unchanged.
  const input = apiUrl(rawInput);
  const headers = new Headers(init.headers);
  const silent = headers.get('x-eoh-silent') === '1';
  headers.delete('x-eoh-silent');
  const instanceId = localStorage.getItem('eoh-instance-id');
  if (instanceId) headers.set('x-instance-id', instanceId);
  const method = (init.method || 'GET').toUpperCase();
  let res: Response;
  try {
    res = await fetch(input, { ...init, headers, credentials: 'same-origin' });
  } catch {
    // Never surface the browser's raw "Failed to fetch" (phase 25).
    if (!silent && method !== 'GET') {
      notify('error', NETWORK_ERROR_MESSAGE);
    }
    throw new Error(NETWORK_ERROR_MESSAGE);
  }
  if (!silent && method !== 'GET') {
    const path = input.split('?')[0];
    const isQueryPost = QUERY_POST_PATHS.includes(path) || QUERY_POST_RE.test(path);
    // Clone so the caller's body stays readable.
    res.clone().text().then((bodyText) => {
      const message = serverMessage(bodyText);
      if (!res.ok) {
        notify('error', message || `Request failed (HTTP ${res.status}).`);
      } else if (!isQueryPost) {
        notify('success', message || t(method === 'DELETE' ? 'Deleted.' : method === 'PUT' || method === 'PATCH' ? 'Saved.' : 'Action completed.'));
      }
    }).catch(() => undefined);
  }
  return res;
}

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const errText = await res.text().catch(() => 'Network request failed');
    // Surface the server's human message, not raw JSON.
    throw new Error(serverMessage(errText) || `HTTP Error ${res.status}`);
  }
  return res.json();
}

export const api = {
  // Health
  async getHealth() {
    return handleResponse<{ status: string; time: string; server: string }>(await authFetch(`${API_BASE}/health`));
  },

  // Dashboard
  async getDashboard(): Promise<DashboardData> {
    return handleResponse<DashboardData>(await authFetch(`${API_BASE}/dashboard`));
  },

  // Security Events
  async getSecurityEvents(params?: { level?: number; agent?: string; search?: string }): Promise<Alert[]> {
    const query = new URLSearchParams();
    if (params?.level) query.append('level', String(params.level));
    if (params?.agent) query.append('agent', params.agent);
    if (params?.search) query.append('search', params.search);
    const url = `${API_BASE}/security-events${query.toString() ? `?${query.toString()}` : ''}`;
    return handleResponse<Alert[]>(await authFetch(url));
  },

  async createSecurityEvent(alertData: Partial<Alert>): Promise<Alert> {
    return handleResponse<Alert>(await authFetch(`${API_BASE}/security-events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(alertData)
    }));
  },

  async acknowledgeSecurityEvent(id: string, body: any = {}) {
    return handleResponse<any>(await authFetch(`${API_BASE}/security-events/${id}/acknowledge`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    }));
  },

  async getNotifications() {
    return handleResponse<any>(await authFetch(`${API_BASE}/notifications`));
  },

  async markNotificationsRead() {
    return handleResponse<any>(await authFetch(`${API_BASE}/notifications/read-all`, { method: 'POST' }));
  },

  async getInstances() {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/instances`));
  },

  async deleteSecurityEvent(id: string) {
    return handleResponse<{ success: boolean }>(await authFetch(`${API_BASE}/security-events/${id}`, {
      method: 'DELETE'
    }));
  },

  // Vulnerabilities
  async getVulnerabilities(): Promise<Vulnerability[]> {
    return handleResponse<Vulnerability[]>(await authFetch(`${API_BASE}/vulnerabilities`));
  },

  async createVulnerability(vuln: Partial<Vulnerability>): Promise<Vulnerability> {
    return handleResponse<Vulnerability>(await authFetch(`${API_BASE}/vulnerabilities`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(vuln)
    }));
  },

  async updateVulnerability(id: string, updates: Partial<Vulnerability>): Promise<Vulnerability> {
    return handleResponse<Vulnerability>(await authFetch(`${API_BASE}/vulnerabilities/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates)
    }));
  },

  // Exposure risk prioritization queue (KEV/CVSS/FIRST EPSS/SLA/criticality/exposure)
  async getExposureQueue(query = ''): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/exposure/queue${query ? `?${query}` : ''}`));
  },

  async refreshExposureEpss(cves?: string[]): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exposure/epss/refresh`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cves ? { cves } : {}),
    }));
  },

  async runExposureSlaCheck(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exposure/sla/check`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
    }));
  },

  async setExposureAssetProfile(agentId: string, patch: any): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/exposure/assets/${encodeURIComponent(agentId)}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      }));
  },

  // Asset register (agents + MDM + shadow-IT unified, Phase 12)
  async getAssetRegister(query = ''): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/assets-register${query ? `?${query}` : ''}`));
  },

  async updateAssetRegisterProfile(id: string, patch: any): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/assets-register/${encodeURIComponent(id)}`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(patch),
      }));
  },

  async createAssetRegisterRecord(record: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/assets-register`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(record),
    }));
  },

  async importAssetRegisterCsv(csv: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/assets-register/import`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ csv }),
    }));
  },

  async setAssetRegisterStaleDays(staleAfterDays: number): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/assets-register/settings`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ staleAfterDays }),
    }));
  },

  // FIM
  async getFimEvents(): Promise<FimEvent[]> {
    return handleResponse<FimEvent[]>(await authFetch(`${API_BASE}/fim`));
  },

  async createFimEvent(fim: Partial<FimEvent>): Promise<FimEvent> {
    return handleResponse<FimEvent>(await authFetch(`${API_BASE}/fim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(fim)
    }));
  },

  // MITRE
  async getMitre(): Promise<MitreItem[]> {
    return handleResponse<MitreItem[]>(await authFetch(`${API_BASE}/mitre`));
  },

  // Agents
  async getAgents(): Promise<Agent[]> {
    return handleResponse<Agent[]>(await authFetch(`${API_BASE}/agents`));
  },

  async createAgent(agent: Partial<Agent>): Promise<Agent> {
    const created = await handleResponse<Agent>(await authFetch(`${API_BASE}/agents`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(agent)
    }));
    return created;
  },

  async updateAgent(id: string, updates: Partial<Agent>): Promise<Agent> {
    const updated = await handleResponse<Agent>(await authFetch(`${API_BASE}/agents/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates)
    }));
    return updated;
  },

  async deleteAgent(id: string, force = false) {
    const res = await handleResponse<any>(await authFetch(`${API_BASE}/agents/${id}${force ? '?force=true' : ''}`, {
      method: 'DELETE'
    }));
    return res;
  },

  async scanAgent(id: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/agents/${id}/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    }));
  },

  async isolateAgent(id: string, isolate: boolean) {
    return handleResponse<any>(await authFetch(`${API_BASE}/agents/${id}/isolate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ isolate })
    }));
  },

  async executeXdrAction(id: string, action: string, target?: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/agents/${id}/xdr-action`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, target })
    }));
  },

  // IP Blacklist & Whitelist
  async getIpLists(): Promise<IpLists> {
    return handleResponse<IpLists>(await authFetch(`${API_BASE}/ip-lists`));
  },

  async addBlacklistIp(ip: string): Promise<IpLists> {
    return handleResponse<IpLists>(await authFetch(`${API_BASE}/ip-lists/blacklist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip })
    }));
  },

  async removeBlacklistIp(ip: string): Promise<IpLists> {
    return handleResponse<IpLists>(await authFetch(`${API_BASE}/ip-lists/blacklist/${encodeURIComponent(ip)}`, {
      method: 'DELETE'
    }));
  },

  async addWhitelistIp(ip: string): Promise<IpLists> {
    return handleResponse<IpLists>(await authFetch(`${API_BASE}/ip-lists/whitelist`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip })
    }));
  },

  // Perimeter blocklist export (export-only; the firewall applies it).
  async exportPerimeterBlocklist(format: string): Promise<void> {
    const res = await authFetch(`${API_BASE}/perimeter/blocklist/export?format=${encodeURIComponent(format)}&source=both`);
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(serverMessage(errText) || `Export failed (HTTP ${res.status}).`);
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = `eyeofhorus-blocklist-${format}.${format === 'iptables' ? 'sh' : format === 'nftables' ? 'nft' : format === 'json' ? 'json' : 'txt'}`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(objectUrl);
    notify('success', 'Perimeter blocklist exported. Load it on the firewall to enforce it.');
  },

  // Signed auto-pollable blocklist feed tokens (admin-only server-side;
  // the plaintext token is returned exactly once at create/rotate).
  async getBlocklistFeeds(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/perimeter/blocklist/feeds`));
  },
  async createBlocklistFeed(name: string, format: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/perimeter/blocklist/feeds`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, format, source: 'both' })
    }));
  },
  async rotateBlocklistFeed(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/perimeter/blocklist/feeds/${encodeURIComponent(id)}/rotate`, {
      method: 'POST'
    }));
  },
  async revokeBlocklistFeed(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/perimeter/blocklist/feeds/${encodeURIComponent(id)}`, {
      method: 'DELETE'
    }));
  },

  async removeWhitelistIp(ip: string): Promise<IpLists> {
    return handleResponse<IpLists>(await authFetch(`${API_BASE}/ip-lists/whitelist/${encodeURIComponent(ip)}`, {
      method: 'DELETE'
    }));
  },

  // Wazuh SCA & Syslog Ingestion
  async getScaPolicies(): Promise<ScaPolicy[]> {
    return handleResponse<ScaPolicy[]>(await authFetch(`${API_BASE}/wazuh/sca`));
  },

  async runScaScan(): Promise<{ success: boolean; scaPolicies: ScaPolicy[] }> {
    return handleResponse<{ success: boolean; scaPolicies: ScaPolicy[] }>(await authFetch(`${API_BASE}/wazuh/sca/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    }));
  },

  async ingestWazuhLog(data: { rawLog?: string; agentName?: string; level?: number; ruleId?: string; ruleDescription?: string }) {
    return handleResponse<{ success: boolean; alert: Alert }>(await authFetch(`${API_BASE}/wazuh/ingest`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    }));
  },

  // Huntress Persistent Footholds & Ransomware Canaries
  async getPersistentFootholds(): Promise<PersistentFoothold[]> {
    return handleResponse<PersistentFoothold[]>(await authFetch(`${API_BASE}/huntress/footholds`));
  },

  async quarantineFoothold(id: string): Promise<{ success: boolean; foothold: PersistentFoothold; alert: Alert }> {
    return handleResponse<{ success: boolean; foothold: PersistentFoothold; alert: Alert }>(await authFetch(`${API_BASE}/huntress/footholds/${id}/quarantine`, {
      method: 'POST'
    }));
  },

  async getRansomwareCanaries(): Promise<RansomwareCanary[]> {
    return handleResponse<RansomwareCanary[]>(await authFetch(`${API_BASE}/huntress/canaries`));
  },

  // Webroot Web Threat Shield, DNS & Threat Intel
  async getDnsLogs(): Promise<DnsQueryLog[]> {
    return handleResponse<DnsQueryLog[]>(await authFetch(`${API_BASE}/webroot/dns-logs`));
  },

  async blockDnsDomain(domain: string, category?: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/webroot/dns-block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, category })
    }));
  },

  async unblockDnsDomain(domain: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/webroot/dns-unblock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain })
    }));
  },

  async getDnsBlocklist(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/webroot/dns-blocklist`));
  },

  async getThreatIntelHashes(): Promise<ThreatIntelHash[]> {
    return handleResponse<ThreatIntelHash[]>(await authFetch(`${API_BASE}/webroot/threat-intel/hashes`));
  },

  async lookupThreatHash(hash: string): Promise<{ matchFound: boolean; threatData: ThreatIntelHash }> {
    return handleResponse<{ matchFound: boolean; threatData: ThreatIntelHash }>(await authFetch(`${API_BASE}/webroot/threat-intel/lookup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hash })
    }));
  },


  async getAgentInventory(agentId: string): Promise<InventoryData> {
    return handleResponse<InventoryData>(await authFetch(`${API_BASE}/agents/${agentId}/inventory`));
  },

  async addInventoryItem(agentId: string, category: 'hardware' | 'network' | 'packages' | 'processes', item: any): Promise<InventoryData> {
    return handleResponse<InventoryData>(await authFetch(`${API_BASE}/agents/${agentId}/inventory`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ category, item })
    }));
  },

  // Users & Admin
  async getUsers(): Promise<User[]> {
    return handleResponse<User[]>(await authFetch(`${API_BASE}/users`));
  },

  async createUser(user: Partial<User>): Promise<User> {
    return handleResponse<User>(await authFetch(`${API_BASE}/users`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(user)
    }));
  },

  async deleteUser(id: string) {
    return handleResponse<{ success: boolean }>(await authFetch(`${API_BASE}/users/${id}`, {
      method: 'DELETE'
    }));
  },

  async requestEmailVerification(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/email-verification/request`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({})
    }));
  },

  async getAccount(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/account`));
  },

  async updateProfile(name: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/profile`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({ name })
    }));
  },

  async changePassword(currentPassword: string, newPassword: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/change-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({ currentPassword, newPassword })
    }));
  },

  async mfaEnroll(password: string, code?: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/mfa/enroll`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({ password, code })
    }));
  },

  async mfaConfirm(code: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/mfa/confirm`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({ code })
    }));
  },

  async mfaDisable(password: string, code?: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/mfa/disable`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({ password, code })
    }));
  },

  async mfaRegenerateRecoveryCodes(password: string, code: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/auth/mfa/recovery-codes/regenerate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify({ password, code })
    }));
  },

  async getRoles(): Promise<Role[]> {
    return handleResponse<Role[]>(await authFetch(`${API_BASE}/roles`));
  },

  async createRole(role: Partial<Role>): Promise<Role> {
    return handleResponse<Role>(await authFetch(`${API_BASE}/roles`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(role)
    }));
  },

  async getPolicies(): Promise<Policy[]> {
    return handleResponse<Policy[]>(await authFetch(`${API_BASE}/policies`));
  },

  async updateRole(id: string, role: Partial<Role>): Promise<Role> {
    return handleResponse<Role>(await authFetch(`${API_BASE}/roles/${id}`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(role)
    }));
  },

  async deleteRole(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/roles/${id}`, { method: 'DELETE' }));
  },

  async deletePolicy(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/policies/${id}`, { method: 'DELETE' }));
  },

  async createPolicy(policy: Partial<Policy>): Promise<Policy> {
    return handleResponse<Policy>(await authFetch(`${API_BASE}/policies`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(policy)
    }));
  },

  // Rules
  async getRules() {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/rules`));
  },

  async createRule(rule: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule)
    }));
  },

  async updateRule(id: string, updates: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/rules/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates)
    }));
  },

  // Decoders
  async getDecoders() {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/decoders`));
  },

  async createDecoder(decoder: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/decoders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(decoder)
    }));
  },

  // CDB Lists
  async getCdbLists() {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/cdb`));
  },

  async createCdbList(list: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/cdb`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(list)
    }));
  },

  // DevTools
  async testLog(logLine: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/devtools/test-log`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ logLine })
    }));
  },

  async simulateThreat(payload: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/devtools/simulate-threat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    }));
  },

  // Configuration
  async getConfig() {
    return handleResponse<any>(await authFetch(`${API_BASE}/config`));
  },

  async updateConfig(config: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/config`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config)
    }));
  },

  // Enterprise Integrations (LDAPS, SAML, Jira, Webhooks, Syslog)
  async getIntegrations() {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations`));
  },

  // Cyverax Nova suite integrations (phase 55)
  async getSuiteStatus() {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations/cyverax-nova/status`));
  },
  async updateSuiteConfig(config: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations/cyverax-nova/config`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(config)
    }));
  },
  async suiteHealthCheck(slug: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations/${slug}/health-check`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
    }));
  },
  async getSupportTickets() {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/support/tickets`));
  },
  async createSupportTicket(ticket: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/support/tickets`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(ticket)
    }));
  },
  async updateSupportTicket(id: string, patch: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/support/tickets/${id}`, {
      method: 'PATCH', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch)
    }));
  },
  async syncSupportTicket(id: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/support/tickets/${id}/sync`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
    }));
  },
  async syncAllSupportTickets() {
    return handleResponse<any>(await authFetch(`${API_BASE}/support/sync`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}'
    }));
  },

  async discoverEmail(email: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations/email/discover`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email })
    }));
  },
  async testEmail(to: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations/email/test`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to })
    }));
  },
  async updateIntegrations(integrations: any) {
    return handleResponse<any>(await authFetch(`${API_BASE}/integrations`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(integrations)
    }));
  },

  // API Keys
  async getApiKeys() {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/api-keys`));
  },

  async createApiKey(name: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/api-keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name })
    }));
  },

  async deleteApiKey(id: string) {
    return handleResponse<{ success: boolean }>(await authFetch(`${API_BASE}/api-keys/${id}`, {
      method: 'DELETE'
    }));
  },

  // Search
  async globalSearch(q: string) {
    return handleResponse<{
      agents: Agent[];
      alerts: Alert[];
      rules: any[];
      vulnerabilities: Vulnerability[];
    }>(await authFetch(`${API_BASE}/search?q=${encodeURIComponent(q)}`));
  },

  // SOC Cases
  async getCases(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/cases`));
  },

  async createCase(c: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/cases`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(c)
    }));
  },

  async updateCase(id: string, updates: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/cases/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates)
    }));
  },

  async deleteCase(id: string): Promise<{ success: boolean }> {
    return handleResponse<{ success: boolean }>(await authFetch(`${API_BASE}/cases/${id}`, {
      method: 'DELETE'
    }));
  },

  // SOAR Playbooks
  async getPlaybooks(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/soar/playbooks`));
  },

  async executePlaybook(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/soar/playbooks/${id}/execute`, {
      method: 'POST'
    }));
  },

  // Oracle AI Assistant. Chat + structured extractive summaries
  // (case/alert/shift-handover/daily-briefing/entity-risk), EN/ES via
  // the console language; summaries cite stored record IDs.
  async askOracle(query: string): Promise<{ reply: string }> {
    return handleResponse<{ reply: string }>(await authFetch(`${API_BASE}/oracle/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, lang: getLanguage() })
    }));
  },

  async getGraphStatus(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/graph/status`));
  },
  async rebuildGraph(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/graph/rebuild`, { method: 'POST' }));
  },
  async getGraphPath(from: string, to: string): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/graph/path?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`));
  },
  async getGraphNodes(q: string): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/graph/nodes?limit=100&q=${encodeURIComponent(q)}`));
  },

  async getOracleSummary(kind: 'shift-handover' | 'daily-briefing' |
      'case' | 'alert' | 'entity', params: Record<string, string> = {}): Promise<any> {
    const q = new URLSearchParams({ lang: getLanguage(), ...params });
    const path = kind === 'case' || kind === 'alert'
      ? `${API_BASE}/oracle/summaries/${kind}/${encodeURIComponent(params.id || '')}?${q}`
      : `${API_BASE}/oracle/summaries/${kind}?${q}`;
    return handleResponse<any>(await authFetch(path));
  },

  async getOracleHistory(params: Record<string, string> = {}): Promise<any> {
    const q = new URLSearchParams(params);
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/history?${q}`));
  },

  async getOracleHistoryItem(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(
      `${API_BASE}/oracle/history/${encodeURIComponent(id)}`));
  },

  // Phase 67: Oracle model catalog/tiers, automations, approvals, tasks.
  async getOracleModels(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/models`));
  },
  async getOracleAiStatus(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/ai-status`));
  },
  async recheckOracleAi(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/ai-recheck`, { method: 'POST' }));
  },
  async setOracleAiConfig(mode: string, modelId: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/ai-config`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode, modelId }) }));
  },
  async acceptOracleLicense(modelId: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/models/${modelId}/accept-license`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ accepted: true }) }));
  },
  async downloadOracleModel(modelId: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/models/${modelId}/download`, { method: 'POST' }));
  },
  async getAutomations(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/automations`));
  },
  async getAutomationCatalog(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/automations/catalog`));
  },
  async aiDraftAutomation(ask: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/automations/ai-draft`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ask }) }));
  },
  async createAutomation(def: any, aiDrafted = false): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/automations`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ def, aiDrafted }) }));
  },
  async automationAction(id: string, action: string, body: any = {}): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/automations/${id}/${action}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body) }));
  },
  async getAutomationRuns(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/automations/runs`));
  },
  async getApprovals(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/approvals`));
  },
  async decideApproval(id: string, approved: boolean): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/approvals/${id}/decide`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ approved }) }));
  },
  async getOracleTasks(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/tasks`));
  },
  async createOracleTask(goal: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/tasks`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ goal, lang: getLanguage() }) }));
  },

  async getOracleSchedules(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/oracle/schedules`));
  },

  async getCorrelationClusters(params: Record<string, string> = {}): Promise<any> {
    const q = new URLSearchParams(params);
    return handleResponse<any>(await authFetch(`${API_BASE}/correlation/clusters?${q}`));
  },

  // =========================================================================
  // HORUS SEARCH & HQL ENGINE (54, 55, 56)
  // =========================================================================
  async executeHqlQuery(query: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/horus-search/hql`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query })
    }));
  },

  async getHscEvents(params?: { search?: string; category?: string; severity?: string; limit?: number; offset?: number }): Promise<any[]> {
    const q = new URLSearchParams();
    if (params?.search) q.append('search', params.search);
    if (params?.category) q.append('category', params.category);
    if (params?.severity) q.append('severity', params.severity);
    if (params?.limit) q.append('limit', String(params.limit));
    if (params?.offset) q.append('offset', String(params.offset));
    return handleResponse<any[]>(await authFetch(`${API_BASE}/horus-search/events?${q.toString()}`));
  },

  // Phase 66: server-side CSV of the same filtered Discover events.
  async exportHscEventsCsv(params?: { search?: string; category?: string; severity?: string }): Promise<void> {
    const q = new URLSearchParams();
    if (params?.search) q.append('search', params.search);
    if (params?.category) q.append('category', params.category);
    if (params?.severity) q.append('severity', params.severity);
    const res = await authFetch(`${API_BASE}/horus-search/events/export.csv?${q.toString()}`);
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(serverMessage(errText) || `Export failed (HTTP ${res.status}).`);
    }
    const blob = await res.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'eyeofhorus-search-events.csv';
    a.click();
    URL.revokeObjectURL(a.href);
  },

  async getSavedQueries(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/horus-search/saved-queries`));
  },

  async shareSavedQuery(id: string, visibility: string, sharedWith: string[]): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/horus-search/saved-queries/${encodeURIComponent(id)}/share`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ visibility, sharedWith })
    }));
  },

  async deleteSavedQuery(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/horus-search/saved-queries/${encodeURIComponent(id)}`, {
      method: 'DELETE'
    }));
  },

  async saveHqlQuery(queryObj: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/horus-search/saved-queries`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(queryObj)
    }));
  },

  // =========================================================================
  // HORUS TIMELINE INVESTIGATION (57)
  // =========================================================================
  async getTimeline(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/timeline`));
  },

  async updateTimelineItem(id: string, updates: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/timeline/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates)
    }));
  },

  async addTimelineItem(item: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/timeline`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(item)
    }));
  },

  // =========================================================================
  // ENTITY ANALYTICS & UEBA (58)
  // =========================================================================
  async getEntityProfiles(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/entity-analytics`));
  },

  // =========================================================================
  // HORUS DETECTION RULES & DETECTION-AS-CODE (59, 60, 84)
  // =========================================================================
  async getHorusDetectionRules(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/horus-detections`));
  },

  async updateHorusDetectionRule(id: string, updates: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/horus-detections/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updates)
    }));
  },

  async createHorusDetectionRule(rule: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/horus-detections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule)
    }));
  },

  async testDetectionRule(id: string): Promise<{ matchedEvents: number; sampleMatches: any[] }> {
    return handleResponse<{ matchedEvents: number; sampleMatches: any[] }>(await authFetch(`${API_BASE}/horus-detections/${id}/test`, {
      method: 'POST'
    }));
  },

  // =========================================================================
  // SUPPRESSION, EXCEPTIONS & FILTERING (61, 62, 63)
  // =========================================================================
  async getSuppressionRules(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/suppression-rules`));
  },

  async createSuppressionRule(rule: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/suppression-rules`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rule)
    }));
  },

  async getSecurityExceptions(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/exceptions`));
  },

  async createSecurityException(exc: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exceptions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(exc)
    }));
  },

  async updateSecurityException(id: string, exc: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exceptions/${id}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(exc)
    }));
  },

  async approveSecurityException(id: string, note = ''): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exceptions/${id}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note })
    }));
  },

  async rejectSecurityException(id: string, note = ''): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exceptions/${id}/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note })
    }));
  },

  async revokeSecurityException(id: string, note = ''): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exceptions/${id}/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note })
    }));
  },

  async deleteSecurityException(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/exceptions/${id}`, {
      method: 'DELETE'
    }));
  },

  async getEventFilters(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/event-filters`));
  },

  async createEventFilter(filter: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/event-filters`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify(filter)
    }));
  },

  async updateEventFilter(id: string, filter: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/event-filters/${id}`, {
      method: 'PUT', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify(filter)
    }));
  },

  async deleteEventFilter(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/event-filters/${id}`, {
      method: 'DELETE', headers: { 'x-eoh-silent': '1' }
    }));
  },

  async previewEventFilter(filter: any): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/event-filters/preview`, {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
      body: JSON.stringify(filter)
    }));
  },

  // =========================================================================
  // LIVE ENDPOINT QUERY (OSQUERY) (64)
  // =========================================================================
  async getLiveQueryPacks(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/live-query/packs`));
  },

  async executeLiveQuery(query: string, targetAgents: string[]): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/live-query/execute`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ query, targetAgents })
    }));
  },

  // =========================================================================
  // ATTACK DISCOVERY & ML ANALYTICS (66, 67)
  // =========================================================================
  async getAttackDiscoveryStories(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/attack-discovery`));
  },

  async getIncidentGraph(windowHours?: number): Promise<any> {
    const q = windowHours ? `?windowHours=${encodeURIComponent(windowHours)}` : '';
    return handleResponse<any>(await authFetch(`${API_BASE}/incident-graph${q}`));
  },

  async containAttackStory(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/attack-discovery/${id}/contain`, {
      method: 'POST'
    }));
  },

  async getMlAnomalies(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/ml-anomalies`));
  },

  // =========================================================================
  // LOG DATA HEALTH & LIFECYCLE (70, 71, 72, 73, 74)
  // =========================================================================
  async getDataHealth(): Promise<{ sources: any[]; summary: any }> {
    return handleResponse<{ sources: any[]; summary: any }>(await authFetch(`${API_BASE}/data-health`));
  },

  async getDataLifecycles(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/data-lifecycle`));
  },

  async parseLogWithAi(rawLog: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/schema/parse-log`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ rawLog })
    }));
  },

  // =========================================================================
  // CONTENT PACKS & MARKETPLACE (85, 86)
  // =========================================================================
  async getContentPacks(): Promise<any[]> {
    return handleResponse<any[]>(await authFetch(`${API_BASE}/content-packs`));
  },

  async toggleContentPack(id: string, installed: boolean): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/content-packs/${id}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ installed })
    }));
  },

  async updateContentPack(id: string): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/content-packs/${id}/update`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({})
    }));
  },

  // =========================================================================
  // REAL-TIME WORLD ATTACK MAP & LIVE THREAT INTELLIGENCE
  // =========================================================================
  // Envelope: { attacks, total, limit, offset, returned, truncated,
  // excludedExpired, excludedNonIp, caps, enforcementNote, ... }.
  async getRealtimeAttacks(limit: number = 40, filters: Record<string, string> = {}): Promise<any> {
    const qs = new URLSearchParams({ limit: String(limit), ...filters });
    return handleResponse<any>(await authFetch(`${API_BASE}/threats/realtime-attacks?${qs}`));
  },

  async getThreatStats(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/threats/stats`));
  },

  async getThreatPulse(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/threats/pulse`));
  },

  async refreshThreatFeeds(): Promise<any> {
    return handleResponse<any>(await authFetch(`${API_BASE}/threats/refresh`, {
      method: 'POST'
    }));
  },

  // Built-in compliance automation
  async getComplianceStatus() {
    return handleResponse<any>(await authFetch(`${API_BASE}/compliance/status`));
  },
  async runComplianceScan(frameworks: string[]) {
    return handleResponse<any>(await authFetch(`${API_BASE}/compliance/scan`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ frameworks })
    }));
  },
  async remediateCompliance(checkId: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/compliance/remediate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ checkId, confirm: true })
    }));
  },
  async getComplianceGuidance(checkId: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/compliance/guidance`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ checkId })
    }));
  },
  async attestCompliance(framework: string, controlId: string, note: string) {
    return handleResponse<any>(await authFetch(`${API_BASE}/compliance/attest`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ framework, controlId, note, confirm: true })
    }));
  },
  async generateComplianceDocs(frameworks: string[]) {
    return handleResponse<any>(await authFetch(`${API_BASE}/compliance/docs/generate`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ frameworks })
    }));
  },
  async downloadComplianceFile(url: string, filename: string) {
    const res = await authFetch(url);
    if (!res.ok) throw new Error(await res.text().catch(() => `HTTP ${res.status}`));
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl; a.download = filename; a.click();
    URL.revokeObjectURL(objectUrl);
  },

  // Wazuh XML rules export: authenticated download (a plain
  // window.open sends no session token and gets a 401).
  async exportWazuhRulesXml(): Promise<void> {
    const res = await authFetch(`${API_BASE}/wazuh/rules/export`);
    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(serverMessage(errText) || `Export failed (HTTP ${res.status}).`);
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = 'wazuh-rules.xml';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(objectUrl);
    notify('success', 'Wazuh XML rules exported.');
  },

  // Notifications clear: marks the given ids read server-side
  // (per-user read state); resolves false on failure.
  async clearNotifications(ids: string[]): Promise<boolean> {
    try {
      const res = await authFetch(`${API_BASE}/notifications/read`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-eoh-silent': '1' },
        body: JSON.stringify({ ids }),
      });
      return res.ok;
    } catch {
      return false;
    }
  },

  // Defensive probes for surfaces whose APIs land with other
  // workstreams (signature freshness, compliance evidence). Resolve
  // null when the endpoint is absent/not configured -- the UI then
  // shows an honest not-configured state instead of inventing data.
  async probeOptional(path: string): Promise<any | null> {
    try {
      const res = await authFetch(path, { headers: { 'x-eoh-silent': '1' } });
      if (!res.ok) return null;
      const data = await res.json().catch(() => null);
      if (!data || data.configured === false) return null;
      return data;
    } catch {
      return null;
    }
  },

  // Reset all runtime logs and telemetry state
  async resetData(): Promise<{ success: boolean; message: string }> {
    return handleResponse<{ success: boolean; message: string }>(await authFetch(`${API_BASE}/reset-data`, {
      method: 'POST'
    }));
  }
};

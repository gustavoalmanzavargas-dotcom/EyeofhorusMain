// Identity threat detection & response (ITDR) depth, phase 6B.
//
// Pure decoders for the audit-log shapes real IdPs actually emit, so the
// webhook/syslog/poll paths stop depending on callers pre-normalizing into
// Cyverax Horus Shield' own event shape:
//   - Microsoft 365 unified audit log (Office 365 Management Activity API
//     records: Operation/UserId/Parameters) -- inbox rules, mailbox
//     forwarding, transport rules, consent, role/group changes, logins.
//   - Microsoft Graph directoryAudits (activityDisplayName/initiatedBy/
//     targetResources/modifiedProperties) -- consent grants with scopes,
//     app-role/delegated-permission grants, role membership, SP credentials.
//   - Google Workspace Admin SDK Reports activity records (actor/events[]/
//     parameters) for login, token (OAuth), admin and gmail applications.
//   - Windows Security events, structured ({EventID, EventData}) or as a
//     syslog/KV line -- Kerberos 4768/4769/4771, NTLM logons 4624/4776,
//     explicit credentials 4648, special privileges 4672, group changes,
//     audit-log cleared 1102, audit-policy change 4719, DCSync 4662.
//
// Decoders only extract what the record says; unrecognized shapes return
// null and the caller falls back to the generic normalized-event path.
// Nothing here invents fields a source did not send. Also home to the
// identity attack-path graph (group-membership BFS to privileged groups),
// kept pure so it is unit-testable through the API E2E.

export interface DecodedIdentityEvent {
  user: string; type: string; success: boolean; ip?: string;
  country?: string; lat?: number | null; lon?: number | null;
  mfa?: boolean | null; deviceId?: string; app?: string; detail: string;
  at?: string; externalId?: string; sessionId?: string; authMethod?: string;
  userAgent?: string; asn?: string; anonymizer?: boolean; mfaMethod?: string;
  privileged?: boolean; role?: string; group?: string; scopes?: string[];
  sessionIssuedAt?: string; riskLevel?: string;
  eventId?: string; logonType?: string; authPackage?: string;
  ticketEncryption?: string; ticketLifetimeMinutes?: number | null;
  serviceName?: string; targetUser?: string; workstation?: string;
  forwardingAddress?: string; decoder: string;
  groups?: string[]; principalType?: string;
}

const s = (v: any, max = 500): string =>
  String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
const emailOf = (v: any): string => {
  const m = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.exec(String(v ?? ''));
  return m ? m[0].toLowerCase() : '';
};
const paramsMap = (params: any): Record<string, string> => {
  const out: Record<string, string> = {};
  if (Array.isArray(params)) {
    for (const p of params) {
      if (p && typeof p === 'object' && p.Name !== undefined)
        out[String(p.Name)] = s(p.Value, 1000);
      else if (p && typeof p === 'object' && p.name !== undefined)
        out[String(p.name)] = s(p.value ?? p.boolValue ?? p.intValue, 1000);
    }
  } else if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) out[k] = s(v, 1000);
  }
  return out;
};
const pick = (obj: Record<string, string>, names: string[]): string => {
  for (const n of names) {
    const key = Object.keys(obj).find((k) => k.toLowerCase() === n.toLowerCase());
    if (key && obj[key]) return obj[key];
  }
  return '';
};
export const PRIVILEGED_GROUP_RE =
  /domain admins|enterprise admins|schema admins|administrators|global administrator|privileged role administrator|exchange administrators|account operators|backup operators|server operators|dnsadmins|group policy creator owners|key admins|enterprise key admins|super ?admin|^admins?$/i;
export const isPrivilegedGroup = (name: string): boolean =>
  PRIVILEGED_GROUP_RE.test(s(name, 200));

// --- Microsoft 365 unified audit log -----------------------------------------
export function decodeM365UnifiedAudit(raw: any): DecodedIdentityEvent[] | null {
  if (!raw || typeof raw !== 'object' || !raw.Operation || !(raw.UserId || raw.UserKey))
    return null;
  const op = s(raw.Operation, 120);
  const user = s(raw.UserId || raw.UserKey, 200);
  const p = paramsMap(raw.Parameters);
  const at = s(raw.CreationTime || raw.CreationDateTime, 60) || undefined;
  const ip = s(raw.ClientIP || raw.ClientIpAddress || pick(p, ['ClientIP']), 60);
  const success = !/fail|error|denied/i.test(s(raw.ResultStatus || raw.Result || '', 60));
  const base = { user, success, ip, at, decoder: 'm365-unified-audit',
    externalId: s(raw.Id || raw.RecordId, 200) || undefined };
  const paramSummary = Object.entries(p)
    .filter(([k]) => !/password|secret|token/i.test(k))
    .slice(0, 12).map(([k, v]) => `${k}=${v.slice(0, 120)}`).join('; ');
  const detail = (extra = '') =>
    s(`M365 audit ${op}${raw.Workload ? ` (${s(raw.Workload, 40)})` : ''}` +
      `${raw.ObjectId ? ` on ${s(raw.ObjectId, 160)}` : ''}. ${extra} ${paramSummary}`, 500);

  if (/^(New|Set)-InboxRule$/i.test(op)) {
    const forward = pick(p, ['ForwardTo', 'RedirectTo', 'ForwardAsAttachmentTo']);
    const deletes = /^(true|yes)$/i.test(pick(p, ['DeleteMessage', 'MarkAsRead']));
    return [{ ...base, type: /^New/i.test(op) ? 'inbox_rule_created' : 'inbox_rule_modified',
      forwardingAddress: emailOf(forward) || s(forward, 200),
      detail: detail(`Inbox rule "${pick(p, ['Name']) || '(unnamed)'}"` +
        `${forward ? ` forwards/redirects to ${forward}` : ''}` +
        `${deletes ? ' and deletes/marks mail read' : ''}.`) }];
  }
  if (/^Set-Mailbox$/i.test(op) &&
      pick(p, ['ForwardingSmtpAddress', 'ForwardingAddress'])) {
    const forward = pick(p, ['ForwardingSmtpAddress', 'ForwardingAddress']);
    return [{ ...base, type: 'mailbox_forwarding',
      forwardingAddress: emailOf(forward) || s(forward, 200),
      detail: detail(`Mailbox forwarding set to ${forward}` +
        `${/^(true|yes)$/i.test(pick(p, ['DeliverToMailboxAndForward']))
          ? ' (deliver-and-forward)' : ''}.`) }];
  }
  if (/^(New|Set)-TransportRule$/i.test(op)) {
    const forward = pick(p, ['RedirectMessageTo', 'BlindCopyTo', 'CopyTo']);
    return [{ ...base, type: 'transport_rule_created',
      forwardingAddress: emailOf(forward) || s(forward, 200),
      detail: detail(`Transport rule "${pick(p, ['Name']) || '(unnamed)'}"` +
        `${forward ? ` redirects/copies mail to ${forward}` : ''}.`) }];
  }
  if (/consent to application/i.test(op)) {
    const scopes = s(pick(p, ['Scope', 'Scopes', 'ConsentContext.Permissions',
      'DelegatedPermissionGrant.Scope']) || paramSummary, 500)
      .split(/[\s,;]+/).filter((x) => /^[A-Za-z][\w.]*$/.test(x)).slice(0, 50);
    return [{ ...base, type: 'oauth_consent',
      app: s(pick(p, ['AppDisplayName', 'ApplicationDisplayName', 'Target']) ||
        raw.ObjectId, 160),
      scopes, detail: detail('OAuth consent granted.') }];
  }
  if (/add member to (role|group)/i.test(op)) {
    const group = s(pick(p, ['RoleDisplayName', 'GroupDisplayName', 'Target']) ||
      raw.ObjectId, 160);
    return [{ ...base, type: isPrivilegedGroup(group) ? 'group_add_admin' : 'group_add',
      group, role: group, detail: detail(`Added to ${group || 'a role/group'}.`) }];
  }
  if (/service principal credentials|add.*credential.*service principal/i.test(op))
    return [{ ...base, type: 'service_principal_credential', detail: detail() }];
  if (/disable strong authentication|mfa.*(disable|remove)|remove.*authenticator/i.test(op))
    return [{ ...base, type: 'mfa_disabled', detail: detail() }];
  if (/userloginfailed|login failed/i.test(op))
    return [{ ...base, type: 'login_failed', success: false, detail: detail() }];
  if (/userloggedin|login/i.test(op))
    return [{ ...base, type: 'login',
      authMethod: s(pick(p, ['LogonType', 'AuthenticationType']), 80),
      detail: detail() }];
  if (/add user|create user/i.test(op))
    return [{ ...base, type: 'account_created',
      targetUser: s(raw.ObjectId, 200), detail: detail() }];
  if (/reset user password|change user password|password reset/i.test(op))
    return [{ ...base, type: 'password_reset',
      targetUser: s(raw.ObjectId, 200), detail: detail() }];
  // Recognized M365 audit record, operation we do not classify further:
  // keep it as a typed audit event rather than dropping or mislabeling it.
  return [{ ...base, type: `m365_audit_${op.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
    detail: detail() }];
}

// --- Microsoft Graph directoryAudits ------------------------------------------
export function decodeGraphDirectoryAudit(raw: any): DecodedIdentityEvent[] | null {
  if (!raw || typeof raw !== 'object' || !raw.activityDisplayName ||
      !(raw.initiatedBy || raw.targetResources)) return null;
  const activity = s(raw.activityDisplayName, 160);
  const actor = s(raw.initiatedBy?.user?.userPrincipalName ||
    raw.initiatedBy?.user?.displayName ||
    raw.initiatedBy?.app?.displayName, 200);
  const targets: any[] = Array.isArray(raw.targetResources) ? raw.targetResources : [];
  const target = targets[0] || {};
  const targetUser = s(target.userPrincipalName || target.displayName, 200);
  const props: Record<string, string> = {};
  for (const t of targets)
    for (const mp of t.modifiedProperties || [])
      if (mp?.displayName) props[String(mp.displayName)] = s(mp.newValue, 1000);
  const success = !/fail|error/i.test(s(raw.result || '', 60));
  const at = s(raw.activityDateTime, 60) || undefined;
  const base = { success, at, decoder: 'm365-graph-directory-audit',
    externalId: s(raw.id, 200) || undefined,
    ip: s(raw.initiatedBy?.user?.ipAddress, 60) };
  const detail = (extra = '') => s(
    `Graph directory audit "${activity}"${raw.category ? ` (${s(raw.category, 60)})` : ''}` +
    ` by ${actor || 'unknown actor'}${targetUser ? ` on ${targetUser}` : ''}. ${extra}` +
    ` ${Object.entries(props).filter(([k]) => !/password|secret|token/i.test(k))
      .slice(0, 8).map(([k, v]) => `${k}=${v.slice(0, 120)}`).join('; ')}`, 500);

  if (/consent to application|add delegated permission grant|add app role assignment/i.test(activity)) {
    const scopeText = pick(props, ['ConsentContext.Permissions',
      'DelegatedPermissionGrant.Scope', 'AppRoleAssignment.AppRoleId', 'Scope']);
    const scopes = scopeText.split(/[\s,;"]+/)
      .filter((x) => /^[A-Za-z][\w.]*$/.test(x)).slice(0, 50);
    return [{ ...base, user: actor || targetUser, type: 'oauth_consent',
      app: targetUser, scopes,
      detail: detail(/admin/i.test(pick(props, ['ConsentContext.IsAdminConsent']))
        ? 'Admin consent.' : 'User consent.') }];
  }
  if (/add member to (role|group)/i.test(activity)) {
    const group = s(pick(props, ['Role.DisplayName', 'Group.DisplayName',
      'RoleTemplate.DisplayName']) ||
      targets.find((t) => /role|group/i.test(String(t.type || '')))?.displayName, 160);
    const member = s(targets.find((t) => /user/i.test(String(t.type || '')))
      ?.userPrincipalName || targetUser, 200);
    return [{ ...base, user: member || actor,
      type: isPrivilegedGroup(group) ? 'group_add_admin' : 'group_add',
      group, role: group, targetUser: actor,
      detail: detail(`Added to ${group || 'a role/group'} by ${actor || 'unknown'}.`) }];
  }
  if (/add service principal credentials|update application.*credential/i.test(activity))
    return [{ ...base, user: actor || targetUser,
      type: 'service_principal_credential', detail: detail() }];
  if (/disable account/i.test(activity))
    return [{ ...base, user: targetUser || actor, type: 'account_disabled',
      targetUser: actor, detail: detail() }];
  if (/add user/i.test(activity))
    return [{ ...base, user: targetUser || actor, type: 'account_created',
      targetUser: actor, detail: detail() }];
  if (/reset.*password|change.*password/i.test(activity))
    return [{ ...base, user: targetUser || actor, type: 'password_reset',
      targetUser: actor, detail: detail() }];
  if (/update user/i.test(activity) &&
      /strongauthentication|authentication.*method|mfa/i.test(JSON.stringify(props)))
    return [{ ...base, user: targetUser || actor, type: 'mfa_changed',
      targetUser: actor, detail: detail('Authentication methods changed.') }];
  return [{ ...base, user: actor || targetUser,
    type: `graph_audit_${activity.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
    detail: detail() }];
}

// --- Google Workspace Admin SDK Reports ---------------------------------------
export function decodeGoogleActivity(raw: any): DecodedIdentityEvent[] | null {
  const items = Array.isArray(raw?.items) ? raw.items
    : (raw?.actor && Array.isArray(raw?.events) ? [raw] : null);
  if (!items) return null;
  const out: DecodedIdentityEvent[] = [];
  for (const item of items) {
    const user = s(item.actor?.email, 200);
    if (!user) continue;
    for (const ev of item.events || []) {
      const name = s(ev.name, 120);
      const p = paramsMap(ev.parameters);
      const base = { user, ip: s(item.ipAddress, 60),
        at: s(item.id?.time, 60) || undefined, decoder: 'google-workspace-audit',
        externalId: item.id?.uniqueQualifier ? `${item.id.uniqueQualifier}:${name}` : undefined,
        success: !/fail|denied/i.test(name) };
      const summary = Object.entries(p)
        .filter(([k]) => !/password|secret|token/i.test(k))
        .slice(0, 10).map(([k, v]) => `${k}=${v.slice(0, 120)}`).join('; ');
      const detail = (extra = '') =>
        s(`Google Workspace audit ${name}. ${extra} ${summary}`, 500);
      if (/^authorize$/i.test(name) || /oauth.*grant|grant.*oauth/i.test(name)) {
        out.push({ ...base, type: 'oauth_consent',
          app: s(pick(p, ['app_name', 'application_name', 'client_id']), 160),
          scopes: s(pick(p, ['scope', 'scopes']), 500).split(/[\s,;]+/)
            .filter(Boolean).slice(0, 50),
          detail: detail('OAuth token granted to a third-party application.') });
      } else if (/^revoke$/i.test(name)) {
        out.push({ ...base, type: 'oauth_revoke',
          app: s(pick(p, ['app_name', 'client_id']), 160), detail: detail() });
      } else if (/forward/i.test(name)) {
        const forward = pick(p, ['forwarding_address', 'forward_to', 'destination']);
        out.push({ ...base, type: 'mailbox_forwarding',
          forwardingAddress: emailOf(forward) || s(forward, 200),
          detail: detail(`Gmail forwarding configured${forward ? ` to ${forward}` : ''}.`) });
      } else if (/2sv|two.?step|mfa/i.test(name) && /disable|off|remove/i.test(name + summary)) {
        out.push({ ...base, type: 'mfa_disabled', detail: detail() });
      } else if (/grant_admin_privilege|make_admin|admin_privilege/i.test(name)) {
        out.push({ ...base, type: 'group_add_admin', group: 'Super Admin',
          role: 'Super Admin', targetUser: s(pick(p, ['user_email', 'target_user']), 200),
          detail: detail() });
      } else if (/suspicious|hijack/i.test(name)) {
        out.push({ ...base, type: 'suspicious_login', anonymizer: true,
          detail: detail() });
      } else if (/login_failure|failed_login/i.test(name)) {
        out.push({ ...base, type: 'login_failed', success: false,
          authMethod: s(pick(p, ['login_type']), 80), detail: detail() });
      } else if (/login_success|login$/i.test(name)) {
        out.push({ ...base, type: 'login',
          mfa: /^(true|yes)$/i.test(pick(p, ['is_second_factor'])) ? true : null,
          authMethod: s(pick(p, ['login_type']), 80),
          anonymizer: /^(true|yes)$/i.test(pick(p, ['is_suspicious'])),
          detail: detail() });
      } else if (/create_user|add_user/i.test(name)) {
        out.push({ ...base, type: 'account_created',
          targetUser: s(pick(p, ['user_email']), 200), detail: detail() });
      } else if (/change_password|reset_password/i.test(name)) {
        out.push({ ...base, type: 'password_reset',
          targetUser: s(pick(p, ['user_email']), 200), detail: detail() });
      } else {
        out.push({ ...base,
          type: `google_audit_${name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
          detail: detail() });
      }
    }
  }
  return out.length ? out : null;
}

// --- Windows Security events ---------------------------------------------------
const WINDOWS_TYPE_BY_ID: Record<string, string> = {
  '4624': 'login', '4625': 'login_failed', '4634': 'logout', '4647': 'logout',
  '4648': 'explicit_credentials', '4672': 'special_privileges',
  '4720': 'account_created', '4722': 'account_enabled',
  '4724': 'password_reset', '4725': 'account_disabled',
  '4726': 'account_deleted', '4728': 'group_add', '4732': 'group_add',
  '4756': 'group_add', '4729': 'group_remove', '4733': 'group_remove',
  '4757': 'group_remove', '4738': 'account_changed',
  '4740': 'account_lockout', '4767': 'account_unlocked',
  '4768': 'kerberos_tgt', '4769': 'kerberos_ticket',
  '4771': 'kerberos_preauth_failed', '4776': 'ntlm_validation',
  '4662': 'directory_replication', '5136': 'directory_object_modified',
  '1102': 'audit_log_cleared', '4719': 'audit_policy_changed',
  '4723': 'password_change_attempt',
};
const encName = (v: string): string =>
  /0x17|23/.test(v) && /rc4|0x17|^23$/.test(v.toLowerCase()) ? 'RC4-HMAC (0x17)'
    : /0x12|^18$/.test(v.toLowerCase()) ? 'AES256 (0x12)'
    : /0x11|^17$/.test(v.toLowerCase()) ? 'AES128 (0x11)'
    : /0x1|^1$/.test(v.toLowerCase()) ? 'DES (0x1)' : v;

export function decodeWindowsEvent(raw: any): DecodedIdentityEvent[] | null {
  if (!raw || typeof raw !== 'object') return null;
  const eventId = s(raw.EventID ?? raw.eventId ?? raw.EventId, 20).replace(/\D/g, '');
  if (!eventId) return null;
  const data: Record<string, string> = {};
  const src = raw.EventData || raw.eventData || raw.Data || raw;
  if (Array.isArray(src)) {
    for (const d of src)
      if (d?.Name !== undefined) data[String(d.Name)] = s(d['#text'] ?? d.Value ?? d.value, 500);
  } else if (src && typeof src === 'object') {
    for (const [k, v] of Object.entries(src)) data[k] = s(v, 500);
  }
  const f = (names: string[]) => pick(data, names);
  const subject = f(['SubjectUserName', 'SubjectAccountName']);
  const target = f(['TargetUserName', 'TargetAccountName', 'AccountName']);
  const member = f(['MemberName', 'MemberAccountName']);
  const group = f(['GroupName', 'TargetGroupName']);
  // The account the event is *about*: member for group changes, target for
  // account ops, requester for Kerberos, subject otherwise.
  let user = target || subject;
  if (['4728', '4732', '4756', '4729', '4733', '4757'].includes(eventId))
    user = (member || target).split('\\').pop() || member || target;
  if (['4648', '4672', '4662', '1102', '4719'].includes(eventId))
    user = subject || target;
  user = s(user, 200).replace(/^-$/, '');
  if (!user) return null;
  const status = f(['Status', 'FailureReason', 'SubStatus']);
  const failed = eventId === '4625' || eventId === '4771' ||
    (status && !/^0x0+$|^0$|success/i.test(status));
  const lifetimeRaw = f(['TicketLifetimeMinutes', 'TicketLifetime', 'LifetimeMinutes']);
  const lifetime = lifetimeRaw ? Number(lifetimeRaw.replace(/[^\d.]/g, '')) : null;
  const type = WINDOWS_TYPE_BY_ID[eventId] || `windows_event_${eventId}`;
  const fields = {
    logonType: f(['LogonType']), authPackage: f(['AuthenticationPackageName', 'AuthPackage']),
    ticketEncryption: encName(f(['TicketEncryptionType', 'EncryptionType'])),
    serviceName: f(['ServiceName', 'ServiceAccountName']),
    workstation: f(['WorkstationName', 'Workstation']),
    ip: f(['IpAddress', 'SourceNetworkAddress', 'ClientAddress', 'IP Address']),
  };
  const detailBits = [
    `Windows EventID ${eventId}`,
    subject && `subject=${subject}`, target && `target=${target}`,
    member && `member=${member}`, group && `group=${group}`,
    fields.logonType && `LogonType=${fields.logonType}`,
    fields.authPackage && `AuthPackage=${fields.authPackage}`,
    fields.serviceName && `ServiceName=${fields.serviceName}`,
    f(['TicketEncryptionType']) && `TicketEncryption=${fields.ticketEncryption}`,
    lifetime ? `TicketLifetimeMinutes=${lifetime}` : '',
    f(['PreAuthType']) && `PreAuthType=${f(['PreAuthType'])}`,
    status && `Status=${status}`,
    f(['ObjectType', 'ObjectClass']) && `Object=${f(['ObjectType', 'ObjectClass'])}`,
    f(['Properties', 'PropertyGuid', 'AccessMask']) &&
      `Properties=${f(['Properties', 'PropertyGuid', 'AccessMask'])}`,
    fields.workstation && `Workstation=${fields.workstation}`,
    fields.ip && `IP=${fields.ip}`,
  ].filter(Boolean).join(' ');
  return [{
    user, type: eventId === '4728' || eventId === '4732' || eventId === '4756'
      ? (isPrivilegedGroup(group) ? 'group_add_admin' : 'group_add') : type,
    success: !failed, ip: fields.ip, group, role: group,
    targetUser: target && target !== user ? target : subject !== user ? subject : '',
    eventId, logonType: fields.logonType, authPackage: fields.authPackage,
    ticketEncryption: fields.ticketEncryption,
    ticketLifetimeMinutes: Number.isFinite(lifetime as number) ? lifetime : null,
    serviceName: fields.serviceName, workstation: fields.workstation,
    at: s(raw.TimeCreated || raw.timestamp || raw.at, 60) || undefined,
    externalId: s(raw.EventRecordID || raw.externalId, 200) || undefined,
    decoder: 'windows-security-event', detail: s(detailBits, 500),
  }];
}

/** Parse a syslog / key=value / "Label: value" Windows-event line. */
export function decodeSyslogLine(line: string): DecodedIdentityEvent[] | null {
  const text = s(line, 4000);
  if (!text) return null;
  if (text.startsWith('{')) {
    try {
      const parsed = JSON.parse(text);
      const decoded = decodeIdentityPayload(parsed);
      if (decoded) return decoded;
    } catch { /* fall through to text parsing */ }
  }
  const eventId = /EventID[=:\s]+(\d{3,5})/i.exec(text)?.[1] || '';
  const label = (names: string[]): string => {
    for (const n of names) {
      const re = new RegExp(
        `${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*[:=]\\s*([^,;|]+)`, 'i');
      const m = re.exec(text);
      if (m) return s(m[1], 200).replace(/\s+(EventID|LogonType|AuthPackage|TicketEncryptionType|ServiceName|WorkstationName|IpAddress|Status|PreAuthType|TicketLifetimeMinutes|GroupName|MemberName|SubjectUserName|TargetUserName|Account Name|Source Network Address)\b.*$/i, '');
    }
    return '';
  };
  const kv: Record<string, string> = {};
  for (const m of text.matchAll(/([A-Za-z][A-Za-z0-9_]*)=([^\s,;|]+)/g))
    kv[m[1]] = m[2];
  const account = label(['Account Name']) ||
    /(?:sAMAccountName|user|account)[=:\s]+([A-Za-z0-9._@\\-]+)/i.exec(text)?.[1] || '';
  const obj: any = {
    EventID: eventId,
    SubjectUserName: kv.SubjectUserName || label(['SubjectUserName', 'Subject Account Name']),
    TargetUserName: kv.TargetUserName || label(['TargetUserName', 'Target Account Name']) || account,
    MemberName: kv.MemberName || label(['MemberName', 'Member Name', 'Member']),
    GroupName: kv.GroupName || label(['GroupName', 'Group Name', 'Group']),
    LogonType: kv.LogonType || label(['Logon Type', 'LogonType']),
    AuthenticationPackageName: kv.AuthenticationPackageName || kv.AuthPackage ||
      label(['Authentication Package', 'AuthPackage']),
    TicketEncryptionType: kv.TicketEncryptionType || kv.EncryptionType ||
      label(['Ticket Encryption Type', 'TicketEncryptionType']),
    TicketLifetimeMinutes: kv.TicketLifetimeMinutes || label(['TicketLifetimeMinutes']),
    ServiceName: kv.ServiceName || label(['Service Name', 'ServiceName']),
    WorkstationName: kv.WorkstationName || label(['Workstation Name', 'WorkstationName']),
    IpAddress: kv.IpAddress || kv.ip || kv.src ||
      label(['Source Network Address', 'IP Address', 'IpAddress']) ||
      /(?:src|source|ip)[=:\s]+(\d{1,3}(?:\.\d{1,3}){3})/i.exec(text)?.[1] || '',
    Status: kv.Status || label(['Status', 'Failure Reason']),
    PreAuthType: kv.PreAuthType || label(['PreAuthType', 'Pre-Authentication Type']),
    Properties: kv.Properties || label(['Properties']),
    ObjectType: kv.ObjectType || label(['Object Type', 'ObjectType']),
  };
  if (eventId) {
    const decoded = decodeWindowsEvent(obj);
    if (decoded) {
      decoded[0].decoder = 'windows-syslog';
      decoded[0].detail = s(`${decoded[0].detail} | ${text}`, 500);
      return decoded;
    }
  }
  if (!account) return null;
  return [{ user: account, type: 'login', success: !/fail|denied/i.test(text),
    ip: obj.IpAddress, decoder: 'generic-syslog', detail: s(text, 500) }];
}

/** Recognize a provider audit payload; null = use generic normalization. */
export function decodeIdentityPayload(raw: any): DecodedIdentityEvent[] | null {
  if (!raw || typeof raw !== 'object') return null;
  return decodeM365UnifiedAudit(raw) || decodeGraphDirectoryAudit(raw) ||
    decodeGoogleActivity(raw) || decodeWindowsEvent(raw);
}

// --- Identity attack-path graph ------------------------------------------------
export interface MembershipRecord {
  principal: string; principalType: string; groups: string[];
  instanceId?: string; source?: string; updatedAt?: string;
}
const normName = (v: string) => s(v, 200).toLowerCase();

export function buildAttackPaths(memberships: MembershipRecord[]) {
  const edges: Array<{ from: string; to: string; fromType: string }> = [];
  const adjacency = new Map<string, Set<string>>();
  const display = new Map<string, string>();
  const types = new Map<string, string>();
  const remember = (name: string, type: string) => {
    const key = normName(name);
    if (!display.has(key)) display.set(key, s(name, 200));
    if (type === 'group' || !types.has(key)) types.set(key, type);
    return key;
  };
  for (const m of memberships) {
    if (!m?.principal) continue;
    const from = remember(m.principal, m.principalType === 'group' ? 'group' : 'user');
    for (const g of m.groups || []) {
      if (!g) continue;
      const to = remember(g, 'group');
      if (from === to) continue;
      if (!adjacency.has(from)) adjacency.set(from, new Set());
      if (!adjacency.get(from)!.has(to)) {
        adjacency.get(from)!.add(to);
        edges.push({ from: display.get(from)!, to: display.get(to)!,
          fromType: types.get(from) || 'user' });
      }
    }
  }
  const privileged = [...display.keys()].filter((k) => isPrivilegedGroup(display.get(k)!));
  const paths: Array<{ user: string; target: string; hops: number; path: string[] }> = [];
  for (const start of display.keys()) {
    if (types.get(start) !== 'user') continue;
    // BFS shortest path to any privileged group (nested groups included).
    const prev = new Map<string, string | null>([[start, null]]);
    const queue = [start];
    let found: string | null = null;
    while (queue.length && !found) {
      const cur = queue.shift()!;
      for (const next of adjacency.get(cur) || []) {
        if (prev.has(next)) continue;
        prev.set(next, cur);
        if (privileged.includes(next)) { found = next; break; }
        queue.push(next);
      }
    }
    if (!found) continue;
    const chain: string[] = [];
    for (let cur: string | null = found; cur; cur = prev.get(cur) ?? null)
      chain.unshift(display.get(cur)!);
    paths.push({ user: display.get(start)!, target: display.get(found)!,
      hops: chain.length - 1, path: chain });
  }
  paths.sort((a, b) => a.hops - b.hops || a.user.localeCompare(b.user));
  return {
    nodes: [...display.keys()].map((k) => ({ name: display.get(k)!,
      type: types.get(k) || 'user', privileged: privileged.includes(k) })),
    edges, paths,
    privilegedGroups: privileged.map((k) => display.get(k)!),
    usersWithPrivilegedPath: paths.length,
  };
}

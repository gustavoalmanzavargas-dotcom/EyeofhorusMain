// SOAR playbook library (phase 3, workstream C): installable, real-action
// playbook templates. Definitions only -- installing copies a playbook into
// the instance's soarPlaybooks collection (idempotent by libraryId) where
// the executor in server.ts runs its actions for real:
//   create_alert / create_case / acknowledge_alert / webhook / notify
//   (configured alerting channels) / pagerduty / jira (explicit
//   delivery targets, recorded in delivery history) / block_ip
//   (instance IP blacklist) /
//   agent_command (queued on the real agent command channel: isolate,
//   kill_process, quarantine_file, scan, flush_dns, ...).
// Templates that contain destructive actions carry an approval gate action
// first: execution pauses in `pending_approval` until an admin approves via
// POST /api/soar/playbooks/:id/executions/:execId/approve.
// Auto-trigger: trigger { type:'alert', minLevel, ruleContains?, technique? }
// fires when a matching alert is created (server.ts createAlertFromEvent);
// SOAR-created alerts never re-trigger playbooks (recursion guard).
//
// Action fields may reference the triggering alert with {{alert.rule}},
// {{alert.agentName}}, {{alert.srcip}}, {{alert.user}}, {{alert.level}},
// {{alert.description}}, {{alert.id}} -- substituted at execution time from
// the real alert record; unknown placeholders are left visible, not faked.

export interface LibraryPlaybook {
  libraryId: string; name: string; description: string;
  trigger: { type: 'manual' | 'alert'; minLevel?: number; ruleContains?: string; technique?: string };
  actions: Array<Record<string, any>>;
}

export const SOAR_LIBRARY_VERSION = '1.0.0';

export const LIBRARY_PLAYBOOKS: LibraryPlaybook[] = [
  {
    libraryId: 'pb-ransomware-containment', name: 'Ransomware containment',
    description: 'On a ransomware/canary alert: open a critical case, notify channels, then (after approval) isolate the host and queue a full scan.',
    trigger: { type: 'alert', minLevel: 13, ruleContains: 'ransom' },
    actions: [
      { type: 'create_case', title: '[SOAR] Ransomware containment: {{alert.agentName}}', priority: 'CRITICAL',
        description: 'Triggered by alert {{alert.id}} ({{alert.rule}}): {{alert.description}}' },
      { type: 'notify', message: 'Ransomware containment started for {{alert.agentName}} (alert {{alert.id}}). Host isolation awaits approval.' },
      { type: 'approval', message: 'Approve host isolation + scan of {{alert.agentName}}?' },
      { type: 'agent_command', command: 'isolate', params: { isolate: true } },
      { type: 'agent_command', command: 'scan', params: { full: true } },
      { type: 'create_alert', level: 12, rule: 'SOAR ransomware containment executed',
        message: 'Host {{alert.agentName}} isolation + scan queued by SOAR after approval (source alert {{alert.id}}).' },
    ],
  },
  {
    libraryId: 'pb-ioc-block-source', name: 'Threat-intel IOC: block source + case',
    description: 'On a Threat Intel IOC Match alert: blacklist the source IP for the instance, open a case, notify.',
    trigger: { type: 'alert', minLevel: 12, ruleContains: 'Threat Intel IOC' },
    actions: [
      { type: 'block_ip' },
      { type: 'create_case', title: '[SOAR] IOC match from {{alert.srcip}}', priority: 'HIGH',
        description: '{{alert.description}} Source IP added to the instance blacklist by SOAR.' },
      { type: 'notify', message: 'IOC match: {{alert.srcip}} blacklisted for this instance. {{alert.description}}' },
    ],
  },
  {
    libraryId: 'pb-brute-force-response', name: 'Brute-force response',
    description: 'On a brute-force alert: blacklist the attacking source IP and open a case to verify no success followed.',
    trigger: { type: 'alert', minLevel: 11, ruleContains: 'brute' },
    actions: [
      { type: 'block_ip' },
      { type: 'create_case', title: '[SOAR] Brute force from {{alert.srcip}} targeting {{alert.user}}', priority: 'HIGH',
        description: '{{alert.description}} Verify no successful logon followed the failures; source IP blacklisted.' },
    ],
  },
  {
    libraryId: 'pb-identity-compromise', name: 'Identity compromise triage',
    description: 'On impossible-travel / privilege-escalation identity alerts: critical case + notify with the account named. Account disable is intentionally NOT automated (no directory write credentials assumed).',
    trigger: { type: 'alert', minLevel: 12, ruleContains: 'Impossible Travel' },
    actions: [
      { type: 'create_case', title: '[SOAR] Possible identity compromise: {{alert.user}}', priority: 'CRITICAL',
        description: '{{alert.description}} Recommended: revoke sessions, reset password, verify MFA enrollment in the IdP (manual, credential-gated).' },
      { type: 'notify', message: 'Identity alert for {{alert.user}}: {{alert.rule}} — {{alert.description}}' },
    ],
  },
  {
    libraryId: 'pb-malware-quarantine', name: 'Malware: scan host + case',
    description: 'On a malware detection: queue an agent scan of the host and open a case. Quarantine of the specific file is done from the alert/agent view where the file path is known.',
    trigger: { type: 'alert', minLevel: 12, ruleContains: 'malware' },
    actions: [
      { type: 'create_case', title: '[SOAR] Malware on {{alert.agentName}}', priority: 'HIGH',
        description: '{{alert.description}}' },
      { type: 'agent_command', command: 'scan', params: { full: true } },
    ],
  },
  {
    libraryId: 'pb-critical-alert-case', name: 'Critical alert -> case + notify',
    description: 'Any level >=14 alert that is not already cased gets a critical case and a channel notification.',
    trigger: { type: 'alert', minLevel: 14 },
    actions: [
      { type: 'create_case', title: '[SOAR] Critical: {{alert.rule}}', priority: 'CRITICAL',
        description: '{{alert.description}} (host {{alert.agentName}}, user {{alert.user}}, src {{alert.srcip}})' },
      { type: 'notify', message: 'CRITICAL alert {{alert.rule}} on {{alert.agentName}}: {{alert.description}}' },
    ],
  },
  {
    libraryId: 'pb-host-isolation-manual', name: 'Isolate host (manual, approval-gated)',
    description: 'Manual: approval gate, then isolate the named agent via the command channel and record an alert. Run with {agentName} or from an alert context.',
    trigger: { type: 'manual' },
    actions: [
      { type: 'approval', message: 'Approve network isolation of {{alert.agentName}}?' },
      { type: 'agent_command', command: 'isolate', params: { isolate: true } },
      { type: 'create_alert', level: 12, rule: 'SOAR host isolation queued',
        message: 'Isolation queued for {{alert.agentName}} by SOAR after approval.' },
    ],
  },
  {
    libraryId: 'pb-release-isolation-manual', name: 'Release host isolation (manual)',
    description: 'Manual: release a previously isolated agent and record an alert.',
    trigger: { type: 'manual' },
    actions: [
      { type: 'agent_command', command: 'isolate', params: { isolate: false } },
      { type: 'create_alert', level: 8, rule: 'SOAR host isolation released',
        message: 'Isolation release queued for {{alert.agentName}} by SOAR.' },
    ],
  },
  {
    libraryId: 'pb-kill-process-manual', name: 'Kill process (manual, approval-gated)',
    description: 'Manual: approval gate, then kill_process on the agent. Supply params.pid or params.processName in the execute body context.',
    trigger: { type: 'manual' },
    actions: [
      { type: 'approval', message: 'Approve kill_process on {{alert.agentName}}?' },
      { type: 'agent_command', command: 'kill_process', params: {} },
    ],
  },
  {
    libraryId: 'pb-acknowledge-and-case', name: 'Acknowledge alert + open case (manual)',
    description: 'Manual triage shortcut: acknowledge the alert (evidence kept) and open a tracked case linked to it.',
    trigger: { type: 'manual' },
    actions: [
      { type: 'acknowledge_alert' },
      { type: 'create_case', title: '[SOAR] Follow-up: {{alert.rule}}', priority: 'HIGH',
        description: '{{alert.description}}' },
    ],
  },
];

export function soarLibraryCatalog() {
  return {
    version: SOAR_LIBRARY_VERSION, count: LIBRARY_PLAYBOOKS.length,
    playbooks: LIBRARY_PLAYBOOKS,
    note: 'Definitions only. Install copies a playbook into the instance; destructive actions are approval-gated; agent commands queue on the real command channel and report queued/offline honestly.',
  };
}

// Built-in SIEM library: decoder pack + MITRE ATT&CK detection-rule pack.
//
// These are *definitions*, not data: nothing here is an event, alert, or
// metric. Installing a pack copies its decoder/rule records into the
// instance's live collections (idempotent by `libraryId`), where the normal
// ingestion pipeline (normalize -> decoders -> CDB -> suppression -> rules
// -> correlation thresholds -> alerts) evaluates them against real ingested
// telemetry. Every rule carries a real match condition; a rule that never
// sees matching telemetry simply never fires.
//
// Decoder shape (server/siem/engine.ts applyDecoders): { name, prematch,
// pattern (regex with named groups), extract {field: regex}, category }.
// First matching decoder wins, so order matters: specific before generic.
// Named groups user/srcip/host/process/hash/domain/dstip are promoted onto
// the HSC event by setField(); other groups land in event.fields.
//
// Rule shape (ruleMatches + threshold correlation in server.ts):
// { name, level, condition {field, operator, value}, threshold?,
//   mitre {tactic, technique}, description }.

export interface LibraryDecoder {
  libraryId: string; name: string; description: string; category: string;
  prematch?: string; pattern?: string; extract?: Record<string, string>;
}
export interface LibraryRule {
  libraryId: string; name: string; description: string; level: number;
  condition: { field: string; operator: string; value: string };
  threshold?: { count: number; windowMinutes: number; field?: string };
  mitre: { tactic: string; technique: string };
}

export const DECODER_PACK_VERSION = '1.0.0';
export const RULE_PACK_VERSION = '1.0.0';

export const LIBRARY_DECODERS: LibraryDecoder[] = [
  {
    libraryId: 'dec-sshd-failed', name: 'sshd failed password', category: 'authentication',
    description: 'OpenSSH failed password / invalid user lines.',
    prematch: 'sshd',
    pattern: 'Failed password for (?:invalid user )?(?<user>\\S+) from (?<srcip>\\d{1,3}(?:\\.\\d{1,3}){3}) port (?<srcport>\\d+)',
  },
  {
    libraryId: 'dec-sshd-accepted', name: 'sshd accepted login', category: 'authentication',
    description: 'OpenSSH accepted password/publickey lines.',
    prematch: 'sshd',
    pattern: 'Accepted (?<authMethod>password|publickey) for (?<user>\\S+) from (?<srcip>\\d{1,3}(?:\\.\\d{1,3}){3}) port (?<srcport>\\d+)',
  },
  {
    libraryId: 'dec-sshd-invalid-user', name: 'sshd invalid user', category: 'authentication',
    description: 'OpenSSH invalid-user probes.',
    prematch: 'sshd',
    pattern: 'Invalid user (?<user>\\S+) from (?<srcip>\\d{1,3}(?:\\.\\d{1,3}){3})',
  },
  {
    libraryId: 'dec-sudo', name: 'sudo command', category: 'authentication',
    description: 'sudo session/command lines (user, tty, target user, command).',
    prematch: 'sudo',
    pattern: '(?<user>\\S+)\\s*:\\s*TTY=(?<tty>\\S+)\\s*;\\s*PWD=(?<pwd>\\S+)\\s*;\\s*USER=(?<targetUser>\\S+)\\s*;\\s*COMMAND=(?<command>.+)$',
  },
  {
    libraryId: 'dec-pam-session', name: 'PAM session opened', category: 'authentication',
    description: 'pam_unix session opened/closed lines.',
    pattern: 'pam_unix\\((?<service>[^)]+)\\): session (?<sessionAction>opened|closed) for user (?<user>\\S+)',
  },
  {
    libraryId: 'dec-win-security', name: 'Windows Security event', category: 'authentication',
    description: 'Windows Security channel text (EventID, account, source IP) as forwarded by syslog/CEF/WEF text exports.',
    extract: {
      eventId: 'EventID[=:\\s]+(\\d+)',
      user: 'Account Name:\\s*([A-Za-z0-9._@\\\\-]+)',
      srcip: '(?:Source Network Address|IP Address|src|source)[=:\\s]+(\\d{1,3}(?:\\.\\d{1,3}){3})',
      logonType: 'Logon Type:\\s*(\\d+)',
      workstation: 'Workstation Name:\\s*(\\S+)',
    },
  },
  {
    libraryId: 'dec-win-process', name: 'Windows process creation (4688/Sysmon 1)', category: 'process',
    description: 'Process creation with image and command line.',
    extract: {
      eventId: 'EventID[=:\\s]+(4688|1)\\b',
      process: '(?:New Process Name|Image):\\s*(\\S+)',
      commandLine: 'Command Line:\\s*(.+)$',
      user: 'Account Name:\\s*([A-Za-z0-9._@\\\\-]+)',
    },
  },
  {
    libraryId: 'dec-nginx-access', name: 'nginx/apache access log', category: 'network',
    description: 'Combined log format: client IP, user, method, URI, status, bytes, user-agent.',
    pattern: '^(?<srcip>\\d{1,3}(?:\\.\\d{1,3}){3}) \\S+ (?<user>\\S+) \\[[^\\]]+\\] "(?<method>[A-Z]+) (?<uri>\\S+) [^"]*" (?<status>\\d{3}) (?<bytes>\\d+) "[^"]*" "(?<userAgent>[^"]*)"',
  },
  {
    libraryId: 'dec-cef', name: 'CEF (ArcSight Common Event Format)', category: 'network',
    description: 'CEF:0|vendor|product|version|signature|name|severity|extensions (src/dst/spt/dpt/act).',
    prematch: 'CEF:',
    extract: {
      srcip: '\\bsrc=(\\d{1,3}(?:\\.\\d{1,3}){3})',
      dstip: '\\bdst=(\\d{1,3}(?:\\.\\d{1,3}){3})',
      srcport: '\\bspt=(\\d+)',
      dstport: '\\bdpt=(\\d+)',
      cefAction: '\\bact=(\\S+)',
      user: '\\bsuser=(\\S+)',
    },
  },
  {
    libraryId: 'dec-firewall-deny', name: 'Firewall deny/drop', category: 'network',
    description: 'Generic firewall deny/drop lines with SRC/DST/SPT/DPT (iptables/pf/ASA style).',
    pattern: '(?:DENY|DROP|denied|blocked).*?SRC=(?<srcip>\\d{1,3}(?:\\.\\d{1,3}){3}).*?DST=(?<dstip>\\d{1,3}(?:\\.\\d{1,3}){3})(?:.*?DPT=(?<dstport>\\d+))?',
  },
  {
    libraryId: 'dec-dns-query', name: 'DNS query', category: 'dns',
    description: 'DNS query lines (BIND query log / generic): client IP and queried domain.',
    pattern: '(?:client (?:@\\S+ )?(?<srcip>\\d{1,3}(?:\\.\\d{1,3}){3})#\\d+|query from (?<srcip2>\\d{1,3}(?:\\.\\d{1,3}){3})).*?query:\\s*(?<domain>[A-Za-z0-9._-]+)',
  },
  {
    libraryId: 'dec-aws-cloudtrail', name: 'AWS CloudTrail (JSON text)', category: 'cloud',
    description: 'CloudTrail JSON carried as a message: eventName, sourceIPAddress, userIdentity.',
    prematch: 'eventName',
    extract: {
      cloudEvent: '"eventName"\\s*:\\s*"([^"]+)"',
      srcip: '"sourceIPAddress"\\s*:\\s*"(\\d{1,3}(?:\\.\\d{1,3}){3})"',
      user: '"userName"\\s*:\\s*"([^"]+)"',
      awsRegion: '"awsRegion"\\s*:\\s*"([^"]+)"',
    },
  },
  {
    libraryId: 'dec-azure-signin', name: 'Microsoft Entra / M365 sign-in (JSON text)', category: 'authentication',
    description: 'Entra ID sign-in JSON carried as a message: userPrincipalName, ipAddress, resultType.',
    prematch: 'userPrincipalName',
    extract: {
      user: '"userPrincipalName"\\s*:\\s*"([^"]+)"',
      srcip: '"ipAddress"\\s*:\\s*"(\\d{1,3}(?:\\.\\d{1,3}){3})"',
      resultType: '"resultType"\\s*:\\s*"?([0-9]+)"?',
      appDisplayName: '"appDisplayName"\\s*:\\s*"([^"]+)"',
    },
  },
  {
    libraryId: 'dec-gcp-audit', name: 'GCP audit log (JSON text)', category: 'cloud',
    description: 'GCP Cloud Audit JSON carried as a message: methodName, principalEmail, callerIp.',
    prematch: 'protoPayload',
    extract: {
      cloudEvent: '"methodName"\\s*:\\s*"([^"]+)"',
      user: '"principalEmail"\\s*:\\s*"([^"]+)"',
      srcip: '"callerIp"\\s*:\\s*"(\\d{1,3}(?:\\.\\d{1,3}){3})"',
    },
  },
  {
    libraryId: 'dec-hash', name: 'File hash indicator', category: 'file',
    description: 'SHA-256/MD5 hash appearing in a message (AV/EDR detection lines).',
    pattern: '(?<hash>[a-f0-9]{64}|[a-f0-9]{32})\\b',
  },
];

const R = (libraryId: string, name: string, level: number, tactic: string, technique: string,
  field: string, operator: string, value: string, description: string,
  threshold?: LibraryRule['threshold']): LibraryRule =>
  ({ libraryId, name, level, mitre: { tactic, technique }, condition: { field, operator, value }, description, threshold });

export const LIBRARY_RULES: LibraryRule[] = [
  // Credential Access / Initial Access
  R('rule-ssh-brute-force', 'SSH brute force (5 failures / 5m per source)', 12, 'Credential Access', 'T1110.001',
    'message', 'regex', 'Failed password for', 'Repeated OpenSSH password failures from one source IP.',
    { count: 5, windowMinutes: 5, field: 'source_ip' }),
  R('rule-ssh-invalid-user-scan', 'SSH invalid-user probing (5 / 5m per source)', 10, 'Discovery', 'T1589',
    'message', 'regex', 'Invalid user .* from', 'Probing of non-existent SSH accounts from one source.',
    { count: 5, windowMinutes: 5, field: 'source_ip' }),
  R('rule-ssh-root-login', 'Direct SSH root login', 11, 'Initial Access', 'T1078.003',
    'message', 'regex', 'Accepted (password|publickey) for root from', 'Root signed in directly over SSH.'),
  R('rule-win-logon-brute-force', 'Windows logon brute force (4625 x5 / 5m per source)', 12, 'Credential Access', 'T1110.001',
    'message', 'regex', 'EventID[=:\\s]+4625\\b', 'Repeated Windows failed logons from one source.',
    { count: 5, windowMinutes: 5, field: 'source_ip' }),
  R('rule-win-password-spray', 'Possible password spray (4625 x10 / 10m)', 12, 'Credential Access', 'T1110.003',
    'message', 'regex', 'EventID[=:\\s]+4625\\b', 'High volume of failed logons consistent with password spraying.',
    { count: 10, windowMinutes: 10 }),
  R('rule-win-account-lockout', 'Account lockout (4740)', 10, 'Credential Access', 'T1110',
    'message', 'regex', 'EventID[=:\\s]+4740\\b', 'A domain account was locked out.'),
  R('rule-kerberoast', 'Possible Kerberoasting (4769 RC4)', 12, 'Credential Access', 'T1558.003',
    'message', 'regex', 'EventID[=:\\s]+4769\\b.*(0x17|RC4)', 'Kerberos service ticket requested with RC4 encryption.'),
  R('rule-dcsync', 'Possible DCSync (4662 replication)', 14, 'Credential Access', 'T1003.006',
    'message', 'regex', 'EventID[=:\\s]+4662\\b.*(1131f6aa|replicat)', 'Directory replication access consistent with DCSync.'),
  R('rule-mimikatz', 'Credential dumping tooling (mimikatz/LSASS)', 14, 'Credential Access', 'T1003.001',
    'message', 'regex', 'mimikatz|sekurlsa|lsass.*(dump|memory)|procdump.*lsass', 'Known credential-dumping tooling or LSASS access.'),
  R('rule-credential-file-access', 'Credential file access (/etc/shadow, SAM, NTDS)', 13, 'Credential Access', 'T1003',
    'message', 'regex', '/etc/shadow|ntds\\.dit|\\\\SAM\\b|security\\\\sam', 'Access to local credential stores.'),
  // Persistence / Privilege Escalation
  R('rule-win-account-created', 'Windows account created (4720)', 10, 'Persistence', 'T1136.001',
    'message', 'regex', 'EventID[=:\\s]+4720\\b', 'New local/domain account created.'),
  R('rule-win-priv-group-add', 'Member added to privileged group (4728/4732/4756)', 13, 'Privilege Escalation', 'T1098',
    'message', 'regex', 'EventID[=:\\s]+(4728|4732|4756)\\b', 'Account added to a security-enabled (possibly privileged) group.'),
  R('rule-win-service-installed', 'Windows service installed (7045/4697)', 11, 'Persistence', 'T1543.003',
    'message', 'regex', 'EventID[=:\\s]+(7045|4697)\\b', 'New Windows service installed.'),
  R('rule-scheduled-task-created', 'Scheduled task created', 10, 'Persistence', 'T1053.005',
    'message', 'regex', 'schtasks.*/create|EventID[=:\\s]+4698\\b|scheduled task.*creat', 'Scheduled task creation.'),
  R('rule-cron-persistence', 'Cron persistence modification', 10, 'Persistence', 'T1053.003',
    'message', 'regex', 'crontab|/etc/cron\\.|/var/spool/cron', 'Cron configuration touched.'),
  R('rule-ssh-authorized-keys', 'SSH authorized_keys modification', 12, 'Persistence', 'T1098.004',
    'message', 'regex', 'authorized_keys', 'SSH authorized_keys file referenced/modified.'),
  R('rule-sudo-root', 'sudo to root', 9, 'Privilege Escalation', 'T1548.003',
    'message', 'regex', 'sudo.*USER=root|sudo: [^ ]+ : TTY=', 'Privilege elevation via sudo.'),
  R('rule-uac-bypass', 'Possible UAC bypass', 12, 'Privilege Escalation', 'T1548.002',
    'message', 'regex', 'fodhelper|eventvwr.*(mscfile|registry)|sdclt|computerdefaults', 'Known UAC-bypass binaries/keys.'),
  // Defense Evasion
  R('rule-audit-log-cleared', 'Audit log cleared (1102/104)', 14, 'Defense Evasion', 'T1070.001',
    'message', 'regex', 'EventID[=:\\s]+(1102|104)\\b|audit log was cleared|wevtutil.*(cl|clear)', 'Security/event log cleared.'),
  R('rule-shadow-copy-delete', 'Shadow copy deletion (ransomware precursor)', 14, 'Impact', 'T1490',
    'message', 'regex', 'vssadmin.*delete|wmic.*shadowcopy.*delete|bcdedit.*(recoveryenabled no|bootstatuspolicy)', 'Volume shadow copies deleted / recovery disabled.'),
  R('rule-av-tamper', 'AV/EDR tampering or disablement', 13, 'Defense Evasion', 'T1562.001',
    'message', 'regex', 'Set-MpPreference.*Disable|tamper protection.*(off|disabled)|sc.*(stop|config).*(WinDefend|Sense)|disable.*(antivirus|defender)', 'Endpoint protection disabled or tampered with.'),
  R('rule-firewall-disabled', 'Host firewall disabled', 12, 'Defense Evasion', 'T1562.004',
    'message', 'regex', 'netsh.*firewall.*(disable|off)|ufw disable|iptables -F|Set-NetFirewallProfile.*-Enabled False', 'Host firewall turned off or flushed.'),
  // Execution
  R('rule-powershell-encoded', 'PowerShell encoded command', 12, 'Execution', 'T1059.001',
    'message', 'regex', 'powershell.*(-enc\\b|-encodedcommand|frombase64string|downloadstring|iex\\b|invoke-expression)', 'Obfuscated/download-cradle PowerShell.'),
  R('rule-lolbin-download', 'LOLBin download (certutil/bitsadmin/curl/wget)', 11, 'Command and Control', 'T1105',
    'message', 'regex', 'certutil.*(-urlcache|-decode)|bitsadmin.*/transfer|(curl|wget)\\s+https?://', 'File download via living-off-the-land binary.'),
  R('rule-office-macro-child', 'Office spawning shell/script host', 12, 'Execution', 'T1204.002',
    'message', 'regex', '(winword|excel|powerpnt|outlook)\\.exe.*(powershell|cmd\\.exe|wscript|cscript|mshta)', 'Office application launching a shell or script host.'),
  R('rule-mshta-rundll', 'mshta/rundll32/regsvr32 suspicious execution', 11, 'Defense Evasion', 'T1218',
    'message', 'regex', 'mshta\\s+https?://|rundll32.*javascript:|regsvr32.*(/i:https?|scrobj)', 'Signed-binary proxy execution.'),
  R('rule-reverse-shell', 'Reverse shell indicators', 14, 'Command and Control', 'T1059',
    'message', 'regex', 'bash -i >& /dev/tcp|nc(\\.exe)?\\s+.*-e\\s|/dev/tcp/\\d|mkfifo.*nc\\b|socat.*exec', 'Reverse-shell command patterns.'),
  // Lateral Movement / Discovery
  R('rule-psexec', 'PsExec / remote service execution', 12, 'Lateral Movement', 'T1021.002',
    'message', 'regex', 'psexec|PSEXESVC|admin\\$.*(\\.exe|service)', 'PsExec-style lateral movement.'),
  R('rule-wmi-remote', 'WMI remote process creation', 11, 'Lateral Movement', 'T1047',
    'message', 'regex', 'wmic.*/node:|Invoke-WmiMethod|Win32_Process.*Create', 'Remote process creation via WMI.'),
  R('rule-port-scan', 'Port scan / recon tooling', 9, 'Discovery', 'T1046',
    'message', 'regex', 'nmap|masscan|port scan|net user /domain|nltest|whoami /all|bloodhound|sharphound', 'Network/host discovery tooling.'),
  R('rule-rdp-logon', 'RDP logon (4624 type 10)', 8, 'Lateral Movement', 'T1021.001',
    'message', 'regex', 'EventID[=:\\s]+4624\\b.*Logon Type:\\s*10\\b', 'Remote Interactive (RDP) logon.'),
  // Collection / Exfiltration / Impact
  R('rule-ransomware-note', 'Ransomware indicators (note/extension)', 14, 'Impact', 'T1486',
    'message', 'regex', 'ransom|\\.locked\\b|\\.encrypted\\b|HOW_TO_DECRYPT|README.*decrypt|your files have been encrypted', 'Ransomware note/extension indicators.'),
  R('rule-dns-tunneling', 'Possible DNS tunneling (long subdomain)', 11, 'Exfiltration', 'T1048.003',
    'message', 'regex', '[a-z0-9]{40,}\\.[a-z0-9.-]+\\.(com|net|org|info|xyz|top)\\b', 'Very long DNS label consistent with tunneling/exfiltration.'),
  R('rule-large-egress', 'Large outbound transfer mention', 10, 'Exfiltration', 'T1048',
    'message', 'regex', '(upload|transfer|exfil).*(\\d{3,} ?(MB|GB)|external)', 'Large/external data transfer described in telemetry.'),
  R('rule-archive-staging', 'Archive staging (7z/rar/zip of data)', 9, 'Collection', 'T1560.001',
    'message', 'regex', '(7z|rar|zip)\\s+a\\b.*\\.(7z|rar|zip)|Compress-Archive', 'Data archived, possibly for staging/exfiltration.'),
  // Web / network
  R('rule-web-sqli', 'SQL injection attempt in web log', 11, 'Initial Access', 'T1190',
    'message', 'regex', '(union\\s+select|or\\s+1=1|%27\\s*or|information_schema|sleep\\(\\d+\\))', 'SQL-injection patterns in request telemetry.'),
  R('rule-web-traversal', 'Path traversal / LFI attempt', 11, 'Initial Access', 'T1190',
    'message', 'regex', '(\\.\\./|%2e%2e%2f|/etc/passwd|\\.\\.%5c)', 'Directory-traversal patterns.'),
  R('rule-web-scanner-ua', 'Scanner user-agent', 8, 'Reconnaissance', 'T1595.002',
    'message', 'regex', 'sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster', 'Known vulnerability-scanner fingerprints.'),
  R('rule-fw-deny-burst', 'Firewall deny burst (20 / 5m per source)', 10, 'Reconnaissance', 'T1595.001',
    'message', 'regex', '(DENY|DROP|denied).*SRC=', 'Burst of denied connections from one source.',
    { count: 20, windowMinutes: 5, field: 'source_ip' }),
  // Cloud / identity
  R('rule-aws-root-use', 'AWS root account use', 13, 'Initial Access', 'T1078.004',
    'message', 'regex', '"userIdentity"[^}]*"type"\\s*:\\s*"Root"|ConsoleLogin.*root', 'AWS root credentials used.'),
  R('rule-aws-iam-policy-change', 'AWS IAM policy / user change', 11, 'Privilege Escalation', 'T1098',
    'message', 'regex', '"eventName"\\s*:\\s*"(AttachUserPolicy|PutUserPolicy|CreateUser|CreateAccessKey|AddUserToGroup)"', 'IAM privilege-relevant change in CloudTrail.'),
  R('rule-aws-console-login-fail', 'AWS console login failures (5 / 10m)', 11, 'Credential Access', 'T1110',
    'message', 'regex', '"eventName"\\s*:\\s*"ConsoleLogin".*Failure', 'Repeated AWS console login failures.',
    { count: 5, windowMinutes: 10 }),
  R('rule-m365-consent-grant', 'M365 OAuth consent grant', 12, 'Persistence', 'T1528',
    'message', 'regex', 'Consent to application|oauth2.*consent|Add delegated permission grant', 'OAuth app consent granted (possible illicit consent).'),
  R('rule-m365-mailbox-forward', 'Mailbox forwarding rule created', 12, 'Collection', 'T1114.003',
    'message', 'regex', 'New-InboxRule.*(ForwardTo|RedirectTo)|Set-Mailbox.*ForwardingSmtpAddress', 'Mailbox auto-forwarding configured.'),
  R('rule-gcp-iam-change', 'GCP IAM policy change', 11, 'Privilege Escalation', 'T1098',
    'message', 'regex', 'SetIamPolicy|google\\.iam\\.admin', 'GCP IAM policy modified.'),
  // Malware
  R('rule-malware-detected', 'Malware detection reported', 13, 'Execution', 'T1204',
    'message', 'regex', '(malware|virus|trojan|backdoor|ransomware).*(detected|found|quarantined)|quarantined.*(malware|virus)', 'AV/EDR reported a malware detection.'),
];

export function libraryCatalog() {
  return {
    decoderPack: { version: DECODER_PACK_VERSION, count: LIBRARY_DECODERS.length, decoders: LIBRARY_DECODERS },
    rulePack: { version: RULE_PACK_VERSION, count: LIBRARY_RULES.length, rules: LIBRARY_RULES },
    mitreTechniques: [...new Set(LIBRARY_RULES.map((r) => r.mitre.technique))].sort(),
    note: 'Definitions only. Install copies records into the instance; they fire only on matching ingested telemetry.',
  };
}

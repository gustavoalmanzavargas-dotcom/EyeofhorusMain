// ---------------------------------------------------------------------------
// Built-in compliance catalog: frameworks, evidence checks, and the
// cross-framework control mapping (one real check can satisfy controls in
// many frameworks at once).
//
// Honesty rules baked into this catalog:
//  - A check is only ever PASS/FAIL when the engine collected real evidence
//    for it on this host / in this console. Anything we cannot observe is
//    NOT ASSESSED, never a guessed score.
//  - Manual-only controls (governance, training, physical security, ...)
//    are listed per framework and stay NOT ASSESSED until a human records
//    an attestation (labelled self-reported/unverified) or an auditor
//    assesses them. They count in the coverage denominator so readiness
//    percentages cannot be inflated by ignoring them.
//  - Control IDs are references for mapping/gap reporting. This is a
//    readiness tool, not a certification: no framework here is "achieved"
//    by running a scan. SOC 2 / ISO 27001 / PCI DSS / CMMC still require
//    their respective auditors/assessors.
// ---------------------------------------------------------------------------

export type FrameworkId =
  | 'soc2' | 'iso27001' | 'hipaa' | 'pci-dss' | 'nist-csf' | 'nist-800-53'
  | 'gdpr' | 'cmmc' | 'cis' | 'fedramp' | 'ferpa' | 'coppa' | 'cipa';

export interface Framework {
  id: FrameworkId;
  name: string;
  version: string;
  description: string;
  assessorNote: string;
}

export const FRAMEWORKS: Framework[] = [
  { id: 'soc2', name: 'SOC 2', version: 'Trust Services Criteria (CC series)', description: 'Security, availability, processing integrity, confidentiality and privacy criteria for service organizations.', assessorNote: 'A SOC 2 report can only be issued by a licensed CPA firm after a Type I/II audit period.' },
  { id: 'iso27001', name: 'ISO/IEC 27001', version: '2022 (Annex A)', description: 'Information security management system (ISMS) requirements and Annex A controls.', assessorNote: 'Certification requires an accredited certification body audit (Stage 1 + Stage 2).' },
  { id: 'hipaa', name: 'HIPAA', version: 'Security Rule 45 CFR Part 164', description: 'Administrative, physical and technical safeguards for electronic protected health information (ePHI).', assessorNote: 'HIPAA has no official certification; covered entities/business associates must document safeguards and risk analysis.' },
  { id: 'pci-dss', name: 'PCI DSS', version: 'v4.0', description: 'Payment card industry data security standard for cardholder data environments.', assessorNote: 'Validation is via SAQ or a QSA-led Report on Compliance, depending on merchant/service-provider level.' },
  { id: 'nist-csf', name: 'NIST CSF', version: '2.0', description: 'Cybersecurity Framework: Govern, Identify, Protect, Detect, Respond, Recover.', assessorNote: 'Voluntary framework; readiness is self-assessed against the organizational profile.' },
  { id: 'nist-800-53', name: 'NIST SP 800-53', version: 'Rev. 5', description: 'Security and privacy control catalog for federal systems (control families AC, AU, CM, IA, SC, SI, ...).', assessorNote: 'Authorization (ATO) is granted by an authorizing official, not by this tool.' },
  { id: 'gdpr', name: 'GDPR', version: 'EU 2016/679', description: 'EU/EEA data-protection regulation: lawful processing, data-subject rights, security of processing (Art. 32).', assessorNote: 'Accountability rests with the controller/processor; a DPO/legal review is required for applicability.' },
  { id: 'cmmc', name: 'CMMC', version: '2.0 (Level 2 / NIST SP 800-171)', description: 'Cybersecurity Maturity Model Certification for the defense industrial base (CUI protection).', assessorNote: 'Level 2 requires a C3PAO assessment (or self-assessment for select contracts).' },
  { id: 'cis', name: 'CIS Controls', version: 'v8', description: '18 prioritized safeguards (IG1/IG2/IG3) from the Center for Internet Security.', assessorNote: 'Self-assessed implementation groups; CIS benchmarks provide configuration baselines.' },
  // Phase 55: education/federal frameworks. NOT ASSESSED until scanned;
  // a scan only evidences mapped automated checks. Applicability is the
  // operator's determination -- Horus does not decide it, and nothing
  // here makes a deployment compliant, certified, or authorized.
  { id: 'fedramp', name: 'FedRAMP', version: 'Rev. 5 baselines (Low/Moderate/High; baseline not selected)', description: 'Federal Risk and Authorization Management Program: SP 800-53 controls with FedRAMP parameter values for cloud service offerings. Applies only if pursuing a FedRAMP authorization; applicability and baseline are the operator/agency determination.', assessorNote: 'FedRAMP authorization requires a FedRAMP-recognized 3PAO assessment plus FedRAMP Board/agency ATO, continuous monitoring and POA&M. This tool grants none of that; FedRAMP parameter values are NOT ASSESSED here.' },
  { id: 'ferpa', name: 'FERPA', version: '20 U.S.C. 1232g / 34 CFR Part 99', description: 'Family Educational Rights and Privacy Act. Applies only if a school deploys Horus over education records or student device/user data; applicability is the school/operator determination. Horus has no education-record rights/disclosure workflow.', assessorNote: 'No FERPA certification exists. The school determines legitimate educational interest / school-official status and owns consent, access/amendment rights, and disclosure records.' },
  { id: 'coppa', name: 'COPPA', version: '15 U.S.C. 6501-6506 / 16 CFR Part 312 (incl. amended rule; operator confirms current duties)', description: "Children's Online Privacy Protection Act. Applies only if directed to children under 13 or with actual knowledge of collecting their personal information (e.g. school endpoints); applicability is the operator determination. Horus has no consent, age-screening, or parental-rights workflow.", assessorNote: 'No COPPA certification is granted by this tool. Verifiable parental consent (or school-consent basis), notice, and parental review/deletion duties rest with the operator/school.' },
  { id: 'cipa', name: 'CIPA', version: '47 U.S.C. 254(h) (E-rate schools/libraries)', description: 'Children\'s Internet Protection Act technology-protection measure for E-rate schools/libraries. Applies only to E-rate recipients; applicability is the school/library determination. Horus DNS filtering is not certified to meet CIPA and category efficacy is unassessed.', assessorNote: 'CIPA compliance is certified by the E-rate applicant (internet safety policy, public notice/hearing, filtering, monitoring, education). This tool only evidences whether DNS filtering entries exist.' },
];

export const FRAMEWORK_IDS = FRAMEWORKS.map((f) => f.id);

export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type RemediationKind = 'automated' | 'manual';

export interface CheckDef {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  description: string;
  /** Deterministic guidance shown when no AI key is configured. */
  guidance: string;
  remediation: {
    kind: RemediationKind;
    /** Action id understood by the engine when kind === 'automated'. */
    action?: string;
    label: string;
    description: string;
  };
  /** Cross-framework mapping: framework id -> control references. */
  mappings: Partial<Record<FrameworkId, string[]>>;
}

const auto = (action: string, label: string, description: string) =>
  ({ kind: 'automated' as const, action, label, description });
const manual = (label: string, description: string) =>
  ({ kind: 'manual' as const, label, description });

export const CHECKS: CheckDef[] = [
  {
    id: 'asset-inventory', title: 'Asset inventory maintained', category: 'Asset Management', severity: 'high',
    description: 'Enrolled agents/hosts are inventoried with hostname, OS and IP so the in-scope estate is known.',
    guidance: 'Enroll every in-scope host with the Deploy Agent command so it appears in Agents with hostname/OS/IP, and keep the inventory reviewed. Hosts that were never enrolled cannot be assessed.',
    remediation: manual('Enroll hosts', 'Deploy the agent to each in-scope host from the Agents view; there is no safe way to invent inventory for hosts that never reported.'),
    mappings: { soc2: ['CC6.1'], iso27001: ['A.5.9'], hipaa: ['164.310(d)(1)'], 'pci-dss': ['Req 2.4', 'Req 12.5.1'], 'nist-csf': ['ID.AM-01', 'ID.AM-02'], 'nist-800-53': ['CM-8'], gdpr: ['Art. 30'], cmmc: ['CM.L2-3.4.1'], cis: ['1.1', '2.1'] },
  },
  {
    id: 'agent-coverage', title: 'Endpoint agent coverage & freshness', category: 'Asset Management', severity: 'high',
    description: 'Enrolled agents have reported recently (heartbeat/inventory), so endpoint evidence is current rather than stale.',
    guidance: 'Investigate agents that have not reported in 7+ days: confirm the host is powered on, the agent service is running, and it can reach this console. Stale agents mean stale evidence.',
    remediation: manual('Restore agent reporting', 'Fix connectivity/service on the stale endpoints; the console cannot restart a remote agent it cannot reach.'),
    mappings: { soc2: ['CC6.1', 'CC7.2'], iso27001: ['A.5.9', 'A.8.16'], hipaa: ['164.312(b)'], 'pci-dss': ['Req 11.4', 'Req 12.5.1'], 'nist-csf': ['ID.AM-01', 'DE.CM-01'], 'nist-800-53': ['CM-8', 'SI-4'], gdpr: ['Art. 32(1)(d)'], cmmc: ['CM.L2-3.4.1', 'SI.L2-3.14.6'], cis: ['1.1', '13.1'] },
  },
  {
    id: 'asset-owner-contact', title: 'System owner & security contact identified', category: 'Governance', severity: 'medium',
    description: 'This console has a system name and an admin/security contact recorded, so accountability is documented.',
    guidance: 'Set the server name and an admin/security contact email in Settings so reports, alerts and audit evidence name an accountable owner.',
    remediation: auto('set-system-identity', 'I can do that for you', 'Sets the console server name to this host\'s hostname (admin email still needs a human to supply a real mailbox).'),
    mappings: { soc2: ['CC1.3', 'CC2.2'], iso27001: ['A.5.2', 'A.5.4'], hipaa: ['164.308(a)(2)'], 'pci-dss': ['Req 12.4', 'Req 12.5'], 'nist-csf': ['GV.OC-01', 'GV.RR-02'], 'nist-800-53': ['PM-2', 'CA-2'], gdpr: ['Art. 37', 'Art. 30'], cmmc: ['CA.L2-3.12.4'], cis: ['1.1'] },
  },
  {
    id: 'password-policy', title: 'Password policy (minimum length ≥ 14)', category: 'Identity & Access', severity: 'high',
    description: 'New operator passwords must be at least 14 characters (NIST SP 800-63B length-focused guidance), hashed with argon2id.',
    guidance: 'Raise the minimum password length to 14+ for new/changed operator passwords and have operators rotate weak passwords. Existing passwords are not retroactively changed by a policy change.',
    remediation: auto('set-password-policy', 'I can do that for you', 'Sets the enforced minimum password length for registration to 14 characters and records it in the audit log. Existing passwords are unchanged.'),
    mappings: { soc2: ['CC6.1'], iso27001: ['A.5.17', 'A.8.5'], hipaa: ['164.312(d)', '164.308(a)(5)(ii)(D)'], 'pci-dss': ['Req 8.3.6'], 'nist-csf': ['PR.AA-01'], 'nist-800-53': ['IA-5'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.7'], cis: ['5.2', '6.1'] },
  },
  {
    id: 'mfa-enrollment', title: 'Multi-factor authentication', category: 'Identity & Access', severity: 'critical',
    description: 'Operator (and remote/privileged) access requires a second factor in addition to a password.',
    guidance: 'Enable MFA/TOTP or SSO with MFA for every operator account, starting with admins and any remote access path. Password-only admin access is a critical gap in every framework here.',
    remediation: manual('Enable MFA / SSO', 'MFA enrollment needs each operator to register a factor (or an IdP to be connected); it cannot be switched on for users silently.'),
    mappings: { soc2: ['CC6.1'], iso27001: ['A.8.5'], hipaa: ['164.312(d)'], 'pci-dss': ['Req 8.4', 'Req 8.5'], 'nist-csf': ['PR.AA-03'], 'nist-800-53': ['IA-2(1)', 'IA-2(2)'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.3'], cis: ['6.3', '6.4', '6.5'] },
  },
  {
    id: 'rbac-roles', title: 'Role-based access control defined', category: 'Identity & Access', severity: 'high',
    description: 'Roles/policies exist and directory users are assigned to them (least-privilege structure).',
    guidance: 'Define least-privilege roles (admin, analyst, auditor/read-only), assign every user to exactly the role they need, and review assignments quarterly.',
    remediation: manual('Define & assign roles', 'Role design is an organizational decision; review Admin > Roles/Policies and assign users deliberately.'),
    mappings: { soc2: ['CC6.1', 'CC6.3'], iso27001: ['A.5.15', 'A.8.2'], hipaa: ['164.312(a)(1)', '164.308(a)(4)'], 'pci-dss': ['Req 7.1', 'Req 7.2'], 'nist-csf': ['PR.AA-05'], 'nist-800-53': ['AC-3', 'AC-6'], gdpr: ['Art. 32(1)(b)', 'Art. 25'], cmmc: ['AC.L2-3.1.1', 'AC.L2-3.1.5'], cis: ['3.3', '5.4', '6.1'] },
  },
  {
    id: 'privileged-accounts', title: 'Privileged accounts limited & reviewed', category: 'Identity & Access', severity: 'high',
    description: 'Admin accounts are few, named (no shared admin), and disabled accounts are not left enabled.',
    guidance: 'Keep admin accounts to the minimum named individuals, remove/disable dormant accounts, and never share an admin login. Review the account list with HR leavers.',
    remediation: manual('Review privileged accounts', 'Deciding who keeps admin access needs the account owner/HR; disable dormant accounts in Admin and the auth directory.'),
    mappings: { soc2: ['CC6.1', 'CC6.3'], iso27001: ['A.8.2', 'A.5.18'], hipaa: ['164.312(a)(1)', '164.308(a)(3)'], 'pci-dss': ['Req 7.2', 'Req 8.2'], 'nist-csf': ['PR.AA-05'], 'nist-800-53': ['AC-6(5)', 'AC-2'], gdpr: ['Art. 32(1)(b)'], cmmc: ['AC.L2-3.1.5', 'AC.L2-3.1.6'], cis: ['5.3', '5.4'] },
  },
  {
    id: 'public-signup', title: 'Public self-registration disabled', category: 'Identity & Access', severity: 'high',
    description: 'Operator accounts are provisioned by an administrator/allowlist, not open public sign-up.',
    guidance: 'Self-registration is closed in code (invite-only since phase 69); provision operators via invite, the allowlist, or create-admin. Open registration on a security console is an account-takeover foothold.',
    remediation: manual('Disable public sign-up', 'Public sign-up is disabled in code (invite-only); no environment setting reopens it. Provision accounts by invite instead.'),
    mappings: { soc2: ['CC6.1', 'CC6.2'], iso27001: ['A.5.16', 'A.5.18'], hipaa: ['164.308(a)(3)', '164.312(a)(1)'], 'pci-dss': ['Req 8.1', 'Req 8.2'], 'nist-csf': ['PR.AA-01'], 'nist-800-53': ['AC-2', 'IA-4'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.1'], cis: ['5.1', '6.1'] },
  },
  {
    id: 'session-security', title: 'Session token security', category: 'Identity & Access', severity: 'medium',
    description: 'Session signing secret is explicitly configured (not DB-generated fallback) and token lifetime is bounded (≤ 24h).',
    guidance: 'Set a strong JWT_SECRET in the deployment environment and keep AUTH_TOKEN_TTL_HOURS at or below 24 (shorter for privileged use).',
    remediation: manual('Configure JWT_SECRET', 'Secrets must be supplied by the deployer; generating one silently would invalidate sessions and hide it from your secret manager.'),
    mappings: { soc2: ['CC6.1'], iso27001: ['A.8.5', 'A.8.24'], hipaa: ['164.312(a)(2)(iii)', '164.312(d)'], 'pci-dss': ['Req 8.3', 'Req 8.6'], 'nist-csf': ['PR.AA-03'], 'nist-800-53': ['IA-5', 'SC-23'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.7', 'SC.L2-3.13.8'], cis: ['6.1', '6.2'] },
  },
  {
    id: 'api-key-hygiene', title: 'API key hygiene', category: 'Identity & Access', severity: 'medium',
    description: 'API keys are inventoried, hashed at rest, and stale/unused keys are revoked.',
    guidance: 'Revoke API keys that are unused for 90+ days or older than a year, and issue per-integration keys so one leak does not compromise everything.',
    remediation: auto('revoke-stale-api-keys', 'I can do that for you', 'Revokes API keys never used and older than 90 days, or older than 365 days. This can break an integration still using such a key — approval required.'),
    mappings: { soc2: ['CC6.1', 'CC6.6'], iso27001: ['A.5.17', 'A.8.24'], hipaa: ['164.312(a)(1)'], 'pci-dss': ['Req 8.6'], 'nist-csf': ['PR.AA-01'], 'nist-800-53': ['IA-5', 'AC-2'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.7'], cis: ['5.1', '6.1'] },
  },
  {
    id: 'ssh-hardening', title: 'SSH remote access hardening', category: 'System Hardening', severity: 'high',
    description: 'sshd forbids direct root login and prefers key authentication over passwords.',
    guidance: 'In /etc/ssh/sshd_config set PermitRootLogin no (or prohibit-password) and PasswordAuthentication no once keys are deployed, then reload sshd. Verify you keep a working admin path first.',
    remediation: manual('Harden sshd_config', 'Editing SSH access on a live host can lock you out; apply with console access available and a tested key login.'),
    mappings: { soc2: ['CC6.1', 'CC6.6'], iso27001: ['A.8.9', 'A.8.20'], hipaa: ['164.312(a)(1)', '164.312(e)(1)'], 'pci-dss': ['Req 2.2', 'Req 8.4'], 'nist-csf': ['PR.AA-03', 'PR.IR-01'], 'nist-800-53': ['CM-6', 'AC-17'], gdpr: ['Art. 32(1)(b)'], cmmc: ['AC.L2-3.1.12', 'CM.L2-3.4.6'], cis: ['4.1', '6.3'] },
  },
  {
    id: 'host-accounts', title: 'Host accounts (no extra UID 0 / empty passwords)', category: 'Identity & Access', severity: 'critical',
    description: 'Only root has UID 0 and no local account has an empty password field.',
    guidance: 'Remove extra UID-0 accounts and lock or set passwords on any account with an empty password field. Audit /etc/passwd and /etc/shadow (root) immediately if this fails.',
    remediation: manual('Fix host accounts', 'Changing host accounts requires root and knowledge of which accounts are legitimate service accounts.'),
    mappings: { soc2: ['CC6.1'], iso27001: ['A.8.2', 'A.5.16'], hipaa: ['164.312(a)(1)', '164.312(d)'], 'pci-dss': ['Req 8.2', 'Req 8.3'], 'nist-csf': ['PR.AA-01'], 'nist-800-53': ['AC-2', 'IA-5'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.1', 'AC.L2-3.1.5'], cis: ['5.1', '5.3'] },
  },
  {
    id: 'firewall', title: 'Host firewall enabled', category: 'Network Security', severity: 'high',
    description: 'A host firewall (ufw/firewalld/nftables/iptables) is active with rules, not wide open.',
    guidance: 'Enable the host firewall with a default-deny inbound policy, allowing only required ports (e.g. SSH from admin networks and the console port behind TLS/reverse proxy). Test from a second session before enforcing.',
    remediation: manual('Enable host firewall', 'Enabling a firewall with wrong rules can cut off access to this host; stage rules with console access available.'),
    mappings: { soc2: ['CC6.6'], iso27001: ['A.8.20', 'A.8.21'], hipaa: ['164.312(e)(1)'], 'pci-dss': ['Req 1.2', 'Req 1.3'], 'nist-csf': ['PR.IR-01'], 'nist-800-53': ['SC-7'], gdpr: ['Art. 32(1)(b)'], cmmc: ['SC.L2-3.13.6', 'SC.L2-3.13.1'], cis: ['4.4', '13.4'] },
  },
  {
    id: 'exposed-services', title: 'No legacy cleartext services exposed', category: 'Network Security', severity: 'high',
    description: 'No telnet/FTP/rlogin-style cleartext services are listening on this host.',
    guidance: 'Disable telnet/FTP/rsh services and replace with SSH/SFTP. Review every listening port and justify it in the asset inventory.',
    remediation: manual('Disable cleartext services', 'Stopping services needs owner confirmation that nothing depends on them.'),
    mappings: { soc2: ['CC6.6'], iso27001: ['A.8.20', 'A.8.9'], hipaa: ['164.312(e)(1)'], 'pci-dss': ['Req 2.2', 'Req 4.2'], 'nist-csf': ['PR.IR-01'], 'nist-800-53': ['CM-7', 'SC-7'], gdpr: ['Art. 32(1)(a)'], cmmc: ['CM.L2-3.4.6', 'SC.L2-3.13.8'], cis: ['4.4', '4.8'] },
  },
  {
    id: 'network-access-control', title: 'Network access control lists maintained', category: 'Network Security', severity: 'medium',
    description: 'IP blacklist/whitelist policy exists in the console (enforcement depends on firewall/agent integration).',
    guidance: 'Maintain blacklist/whitelist entries for known-bad and trusted sources, and confirm they are enforced by your firewall/agent — a console list alone blocks nothing.',
    remediation: manual('Maintain IP lists & enforcement', 'Which IPs to block/allow is an operational decision; add entries in the console and enforce them at the firewall.'),
    mappings: { soc2: ['CC6.6'], iso27001: ['A.8.20', 'A.8.21'], hipaa: ['164.312(e)(1)'], 'pci-dss': ['Req 1.3'], 'nist-csf': ['PR.IR-01'], 'nist-800-53': ['SC-7', 'AC-3'], gdpr: ['Art. 32(1)(b)'], cmmc: ['SC.L2-3.13.6'], cis: ['13.4'] },
  },
  {
    id: 'malware-protection', title: 'Anti-malware protection present', category: 'Endpoint Protection', severity: 'critical',
    description: 'An AV/anti-malware engine (e.g. ClamAV) is installed on this host (agent-reported for endpoints).',
    guidance: 'Install and run an anti-malware engine on every in-scope host (ClamAV/freshclam on Linux, Defender/EDR on Windows/macOS) with scheduled + on-access scanning where supported.',
    remediation: manual('Install anti-malware', 'Package installation needs root and a maintenance decision (engine choice, exclusions); install via your OS package manager, then re-scan.'),
    mappings: { soc2: ['CC6.8'], iso27001: ['A.8.7'], hipaa: ['164.308(a)(5)(ii)(B)'], 'pci-dss': ['Req 5.2', 'Req 5.3'], 'nist-csf': ['PR.PS-01', 'DE.CM-01'], 'nist-800-53': ['SI-3'], gdpr: ['Art. 32(1)(b)'], cmmc: ['SI.L2-3.14.2', 'SI.L2-3.14.4'], cis: ['10.1'] },
  },
  {
    id: 'signature-freshness', title: 'AV signature freshness (≤ 7 days)', category: 'Endpoint Protection', severity: 'high',
    description: 'Anti-malware signatures/definitions on this host were updated within the last 7 days.',
    guidance: 'Run freshclam (or your AV updater) now and schedule automatic signature updates at least daily; alert when signatures go stale.',
    remediation: manual('Update signatures', 'Signature updates run through the AV updater (freshclam) with network access to the signature CDN; run it on the host, then re-scan.'),
    mappings: { soc2: ['CC6.8'], iso27001: ['A.8.7'], hipaa: ['164.308(a)(5)(ii)(B)'], 'pci-dss': ['Req 5.3.2'], 'nist-csf': ['PR.PS-01'], 'nist-800-53': ['SI-3'], gdpr: ['Art. 32(1)(d)'], cmmc: ['SI.L2-3.14.4'], cis: ['10.2'] },
  },
  {
    id: 'os-patching', title: 'OS patch level current', category: 'Vulnerability Management', severity: 'high',
    description: 'No large backlog of pending OS package updates and no pending reboot for kernel/security updates.',
    guidance: 'Apply pending security updates in a maintenance window and reboot if required. Track patch latency: critical within days, not months.',
    remediation: manual('Apply OS updates', 'Patching/rebooting a production host needs a maintenance window and rollback plan.'),
    mappings: { soc2: ['CC6.8', 'CC7.1'], iso27001: ['A.8.8'], hipaa: ['164.308(a)(5)(ii)(B)', '164.312(b)'], 'pci-dss': ['Req 6.3.3'], 'nist-csf': ['PR.PS-02', 'ID.RA-01'], 'nist-800-53': ['SI-2'], gdpr: ['Art. 32(1)(d)'], cmmc: ['SI.L2-3.14.1'], cis: ['7.3', '7.4'] },
  },
  {
    id: 'automatic-updates', title: 'Automatic security updates configured', category: 'Vulnerability Management', severity: 'medium',
    description: 'Unattended/automatic security updates are enabled (or an equivalent patch process is evidenced).',
    guidance: 'Enable unattended-upgrades for security updates (or document your managed patching process and cadence) so hosts do not drift.',
    remediation: manual('Enable automatic updates', 'Enabling unattended upgrades is a host policy decision (reboot behaviour, change windows); configure it on the host.'),
    mappings: { soc2: ['CC7.1'], iso27001: ['A.8.8', 'A.8.9'], hipaa: ['164.308(a)(5)(ii)(B)'], 'pci-dss': ['Req 6.3.3'], 'nist-csf': ['PR.PS-02'], 'nist-800-53': ['SI-2', 'CM-6'], gdpr: ['Art. 32(1)(d)'], cmmc: ['SI.L2-3.14.1'], cis: ['7.3'] },
  },
  {
    id: 'vulnerability-management', title: 'Vulnerability findings tracked & remediated', category: 'Vulnerability Management', severity: 'high',
    description: 'Open critical/high vulnerabilities recorded in the console are being remediated, not accumulating.',
    guidance: 'Run vulnerability scans, record findings, and remediate critical/high items within your SLA (e.g. 30 days). A scanner with no remediation process is not a control.',
    remediation: manual('Remediate vulnerabilities', 'Each finding needs its own fix/maintenance decision; work the Vulnerabilities list by severity.'),
    mappings: { soc2: ['CC7.1'], iso27001: ['A.8.8'], hipaa: ['164.308(a)(1)(ii)(A)', '164.308(a)(8)'], 'pci-dss': ['Req 6.3', 'Req 11.3'], 'nist-csf': ['ID.RA-01'], 'nist-800-53': ['RA-5', 'SI-2'], gdpr: ['Art. 32(1)(d)'], cmmc: ['RA.L2-3.11.2', 'SI.L2-3.14.1'], cis: ['7.1', '7.5'] },
  },
  {
    id: 'encryption-at-rest', title: 'Encryption at rest (disk/volume)', category: 'Data Protection', severity: 'high',
    description: 'Host storage shows disk/volume encryption (e.g. LUKS) protecting data if media is lost/stolen.',
    guidance: 'Enable full-disk/volume encryption (LUKS, BitLocker, FileVault) on hosts storing sensitive data and escrow recovery keys. Retrofitting encryption usually means a rebuild/reinstall window.',
    remediation: manual('Enable disk encryption', 'Disk encryption is typically set at install time and needs key escrow; plan it as a host rebuild/migration.'),
    mappings: { soc2: ['CC6.7'], iso27001: ['A.8.24'], hipaa: ['164.312(a)(2)(iv)', '164.312(e)(2)(ii)'], 'pci-dss': ['Req 3.5', 'Req 3.6'], 'nist-csf': ['PR.DS-01'], 'nist-800-53': ['SC-28'], gdpr: ['Art. 32(1)(a)'], cmmc: ['SC.L2-3.13.16'], cis: ['3.10', '3.11'] },
  },
  {
    id: 'database-security', title: 'Database protection', category: 'Data Protection', severity: 'high',
    description: 'Console database is a managed/server database or a permission-restricted local file, with TLS for network databases.',
    guidance: 'Run PostgreSQL (recommended) with TLS and least-privilege credentials in production; if using local SQLite, restrict the data directory/file permissions and back it up.',
    remediation: manual('Harden database deployment', 'Database choice/TLS/credentials are deployment decisions made with your hosting setup.'),
    mappings: { soc2: ['CC6.7', 'CC7.2'], iso27001: ['A.8.24', 'A.8.9'], hipaa: ['164.312(a)(1)', '164.312(e)(1)'], 'pci-dss': ['Req 3.5', 'Req 4.2'], 'nist-csf': ['PR.DS-01', 'PR.DS-02'], 'nist-800-53': ['SC-28', 'SC-8'], gdpr: ['Art. 32(1)(a)'], cmmc: ['SC.L2-3.13.8', 'SC.L2-3.13.16'], cis: ['3.10'] },
  },
  {
    id: 'encryption-in-transit', title: 'Encryption in transit (TLS)', category: 'Data Protection', severity: 'high',
    description: 'Console/API traffic is protected by TLS (reverse proxy or platform TLS) rather than plain HTTP.',
    guidance: 'Terminate TLS in front of the console (reverse proxy/load balancer with a valid certificate), redirect HTTP to HTTPS, and set TRUST_PROXY appropriately. Plain HTTP exposes session tokens.',
    remediation: manual('Put console behind TLS', 'Certificates/domains/reverse-proxy setup need your domain and DNS control.'),
    mappings: { soc2: ['CC6.7'], iso27001: ['A.8.24', 'A.8.20'], hipaa: ['164.312(e)(1)', '164.312(e)(2)(ii)'], 'pci-dss': ['Req 4.2'], 'nist-csf': ['PR.DS-02'], 'nist-800-53': ['SC-8', 'SC-13'], gdpr: ['Art. 32(1)(a)'], cmmc: ['SC.L2-3.13.8'], cis: ['3.10'] },
  },
  {
    id: 'secrets-management', title: 'Secrets supplied via environment/secret store', category: 'Data Protection', severity: 'medium',
    description: 'Deployment secrets (JWT, agent enrollment) are configured outside the codebase, not left to fallbacks.',
    guidance: 'Set JWT_SECRET and AGENT_ENROLLMENT_KEY from your secret manager/environment, rotate them on staff changes, and never commit them to git.',
    remediation: manual('Configure deployment secrets', 'Secret values must come from your secret store; the console will not invent and hide them.'),
    mappings: { soc2: ['CC6.1', 'CC6.7'], iso27001: ['A.8.24', 'A.5.17'], hipaa: ['164.312(a)(1)'], 'pci-dss': ['Req 8.6', 'Req 3.6'], 'nist-csf': ['PR.AA-01', 'PR.DS-01'], 'nist-800-53': ['IA-5', 'SC-12'], gdpr: ['Art. 32(1)(b)'], cmmc: ['IA.L2-3.5.7', 'SC.L2-3.13.16'], cis: ['3.10', '6.1'] },
  },
  {
    id: 'sensitive-file-permissions', title: 'Sensitive files permission-restricted', category: 'System Hardening', severity: 'high',
    description: '.env / data directory / database files are not world-readable.',
    guidance: 'Restrict .env to 0600 and the data directory to 0700 (owner = service account). World-readable secrets/data files fail most baselines.',
    remediation: auto('fix-file-permissions', 'I can do that for you', 'chmods .env to 0600 and the data directory to 0700 where they exist and are owned by this process.'),
    mappings: { soc2: ['CC6.1', 'CC6.7'], iso27001: ['A.8.3', 'A.8.24'], hipaa: ['164.312(a)(1)'], 'pci-dss': ['Req 7.2', 'Req 3.5'], 'nist-csf': ['PR.AA-05', 'PR.DS-01'], 'nist-800-53': ['AC-3', 'SC-28'], gdpr: ['Art. 32(1)(b)'], cmmc: ['AC.L2-3.1.1'], cis: ['3.3'] },
  },
  {
    id: 'secure-configuration', title: 'Secure OS configuration baseline', category: 'System Hardening', severity: 'medium',
    description: 'Kernel hardening flags (ASLR on, IP forwarding off unless a router, restricted core dumps) match a sane baseline.',
    guidance: 'Apply a CIS-benchmark-style baseline: kernel.randomize_va_space=2, net.ipv4.ip_forward=0 unless routing, fs.suid_dumpable=0, and document exceptions.',
    remediation: manual('Apply OS baseline', 'Sysctl changes need root and may affect workloads (e.g. containers need forwarding); apply via your configuration management.'),
    mappings: { soc2: ['CC6.8', 'CC7.1'], iso27001: ['A.8.9'], hipaa: ['164.312(a)(1)'], 'pci-dss': ['Req 2.2'], 'nist-csf': ['PR.IR-01'], 'nist-800-53': ['CM-6'], gdpr: ['Art. 32(1)(b)'], cmmc: ['CM.L2-3.4.6', 'CM.L2-3.4.7'], cis: ['4.1'] },
  },
  {
    id: 'audit-logging', title: 'Audit logging enabled & collected', category: 'Logging & Monitoring', severity: 'high',
    description: 'Operator/compliance actions are audit-logged and host auth/system logs exist for investigation.',
    guidance: 'Keep audit logging on for operator actions, ship host auth/system logs to the SIEM, protect logs from modification, and review them on a cadence.',
    remediation: manual('Ensure log collection', 'Log shipping/retention infrastructure is a deployment decision; verify auth/system logs reach this console.'),
    mappings: { soc2: ['CC7.2', 'CC7.3'], iso27001: ['A.8.15'], hipaa: ['164.312(b)', '164.308(a)(1)(ii)(D)'], 'pci-dss': ['Req 10.2', 'Req 10.3'], 'nist-csf': ['DE.CM-01', 'DE.CM-03'], 'nist-800-53': ['AU-2', 'AU-6'], gdpr: ['Art. 32(1)(d)', 'Art. 5(2)'], cmmc: ['AU.L2-3.3.1', 'AU.L2-3.3.2'], cis: ['8.1', '8.2'] },
  },
  {
    id: 'log-retention', title: 'Log retention ≥ 365 days configured', category: 'Logging & Monitoring', severity: 'medium',
    description: 'Configured log retention meets the common 12-month expectation (PCI DSS: 12 months, 3 immediately available).',
    guidance: 'Set log retention to at least 365 days and ensure storage/rotation actually keeps them; test retrieval of old logs.',
    remediation: auto('set-log-retention', 'I can do that for you', 'Sets the console log-retention configuration to 365 days. Storage capacity/rotation on the host still needs to hold them.'),
    mappings: { soc2: ['CC7.2'], iso27001: ['A.8.15', 'A.5.33'], hipaa: ['164.312(b)', '164.316(b)(2)(i)'], 'pci-dss': ['Req 10.5.1'], 'nist-csf': ['DE.CM-01'], 'nist-800-53': ['AU-11'], gdpr: ['Art. 5(1)(e)'], cmmc: ['AU.L2-3.3.1'], cis: ['8.3', '8.10'] },
  },
  {
    id: 'time-synchronization', title: 'Time synchronization (NTP)', category: 'Logging & Monitoring', severity: 'medium',
    description: 'Host clock is NTP-synchronized so logs/tokens correlate across systems.',
    guidance: 'Enable systemd-timesyncd/chrony/NTP and monitor offset; unsynchronized clocks break log correlation and token validation.',
    remediation: manual('Enable NTP sync', 'Time service configuration needs root on the host.'),
    mappings: { soc2: ['CC7.2'], iso27001: ['A.8.17'], hipaa: ['164.312(b)'], 'pci-dss': ['Req 10.6'], 'nist-csf': ['DE.CM-01'], 'nist-800-53': ['AU-8'], gdpr: ['Art. 32(1)(d)'], cmmc: ['AU.L2-3.3.7'], cis: ['8.4'] },
  },
  {
    id: 'detection-coverage', title: 'Detection rules enabled', category: 'Logging & Monitoring', severity: 'high',
    description: 'Detection rules exist and are enabled so ingested telemetry can actually alert.',
    guidance: 'Enable/create detection rules for your log sources (auth failures, privilege escalation, malware) and test them with simulated events.',
    remediation: manual('Enable detection rules', 'Rule content must match your environment; create/enable rules in the Rules/Detections views.'),
    mappings: { soc2: ['CC7.2', 'CC7.3'], iso27001: ['A.8.16'], hipaa: ['164.308(a)(1)(ii)(D)', '164.312(b)'], 'pci-dss': ['Req 10.7', 'Req 11.4'], 'nist-csf': ['DE.CM-01', 'DE.AE-02'], 'nist-800-53': ['SI-4', 'AU-6'], gdpr: ['Art. 32(1)(d)'], cmmc: ['SI.L2-3.14.6', 'AU.L2-3.3.5'], cis: ['8.5', '13.1'] },
  },
  {
    id: 'alerting', title: 'Security alerting to operators', category: 'Logging & Monitoring', severity: 'high',
    description: 'Alerts notify operators (webhook/email/chat) instead of only sitting in the console.',
    guidance: 'Configure a webhook/email/chat destination and enable notifications for high-severity alerts; test delivery end to end.',
    remediation: auto('enable-alerting', 'I can do that for you', 'Enables webhook/email notifications only where a destination is already configured. It will not invent a destination.'),
    mappings: { soc2: ['CC7.3', 'CC7.4'], iso27001: ['A.8.16', 'A.5.24'], hipaa: ['164.308(a)(6)', '164.312(b)'], 'pci-dss': ['Req 10.7', 'Req 12.10'], 'nist-csf': ['DE.AE-06', 'RS.MA-01'], 'nist-800-53': ['IR-4', 'AU-6'], gdpr: ['Art. 33'], cmmc: ['IR.L2-3.6.1'], cis: ['8.5', '13.1'] },
  },
  {
    id: 'file-integrity', title: 'File integrity monitoring', category: 'Logging & Monitoring', severity: 'medium',
    description: 'FIM events/tooling (AIDE or console FIM) watch critical files for unauthorized change.',
    guidance: 'Deploy FIM (AIDE/Tripwire/agent FIM) over system binaries, configs and web roots, and alert on changes outside change windows.',
    remediation: manual('Deploy FIM', 'FIM baselines must be created from a known-good state by the host owner.'),
    mappings: { soc2: ['CC7.2'], iso27001: ['A.8.16', 'A.8.9'], hipaa: ['164.312(c)(1)'], 'pci-dss': ['Req 11.5'], 'nist-csf': ['DE.CM-01', 'PR.DS-06'], 'nist-800-53': ['SI-7'], gdpr: ['Art. 32(1)(b)'], cmmc: ['SI.L2-3.14.6'], cis: ['3.14', '13.1'] },
  },
  {
    id: 'backup-freshness', title: 'Backups exist & are recent (≤ 7 days)', category: 'Resilience', severity: 'critical',
    description: 'A recent backup of console state/configuration exists (full host/DB backup process still required).',
    guidance: 'Back up the database and configuration on a schedule, copy backups off-host, encrypt them, and test restores. A backup that was never restore-tested is a hope, not a control.',
    remediation: auto('create-backup-snapshot', 'I can do that for you', 'Writes a timestamped, secret-redacted snapshot of console state/configuration to the data directory (0700). Off-host copy + restore test remain manual.'),
    mappings: { soc2: ['CC7.4', 'A1.2'], iso27001: ['A.8.13'], hipaa: ['164.308(a)(7)(ii)(A)', '164.312(c)'], 'pci-dss': ['Req 3.5', 'Req 12.10'], 'nist-csf': ['PR.DS-11', 'RC.RP-01'], 'nist-800-53': ['CP-6', 'CP-9'], gdpr: ['Art. 32(1)(c)'], cmmc: ['SC.L2-3.13.16'], cis: ['11.1', '11.2'] },
  },
  {
    id: 'incident-response', title: 'Incident response process in use', category: 'Resilience', severity: 'high',
    description: 'Cases/incidents are tracked in the console with an IR plan document generated/available.',
    guidance: 'Adopt the generated Incident Response Plan, name an IR lead and escalation contacts, track incidents as cases, and run a tabletop exercise.',
    remediation: auto('generate-policy-pack', 'I can do that for you', 'Generates the compliance documentation pack (including Incident Response Plan) from current scan state. Adopting/approving it is a human step.'),
    mappings: { soc2: ['CC7.3', 'CC7.4'], iso27001: ['A.5.24', 'A.5.25'], hipaa: ['164.308(a)(6)'], 'pci-dss': ['Req 12.10'], 'nist-csf': ['RS.MA-01', 'GV.OC-03'], 'nist-800-53': ['IR-4', 'IR-8'], gdpr: ['Art. 33', 'Art. 34'], cmmc: ['IR.L2-3.6.1', 'IR.L2-3.6.2'], cis: ['17.1', '17.4'] },
  },
  {
    id: 'policy-documentation', title: 'Security policies documented', category: 'Governance', severity: 'high',
    description: 'Core security policies (infosec, access control, IR, backup, change, retention) are generated and available for approval.',
    guidance: 'Generate the policy pack, have management review/approve/date each policy, publish to staff, and review at least annually.',
    remediation: auto('generate-policy-pack', 'I can do that for you', 'Generates all compliance documentation (policies, evidence pack, gap & readiness reports) from the latest scan. Approval signatures remain human.'),
    mappings: { soc2: ['CC1.1', 'CC2.2'], iso27001: ['A.5.1', 'A.5.2'], hipaa: ['164.316(a)', '164.308(a)(1)'], 'pci-dss': ['Req 12.1'], 'nist-csf': ['GV.PO-01'], 'nist-800-53': ['PM-1', 'PL-2'], gdpr: ['Art. 24', 'Art. 5(2)'], cmmc: ['CA.L2-3.12.4'], cis: ['17.1'] },
  },
  {
    id: 'change-management', title: 'Change management evidence', category: 'Governance', severity: 'medium',
    description: 'Changes/actions are recorded (compliance audit trail) so who changed what is reconstructable.',
    guidance: 'Record changes through tickets/PRs and this audit trail; require approval for production changes and review emergency changes after the fact.',
    remediation: manual('Adopt change process', 'Change approval workflow is organizational; the audit trail here records compliance actions automatically.'),
    mappings: { soc2: ['CC8.1'], iso27001: ['A.8.32'], hipaa: ['164.312(c)', '164.308(a)(8)'], 'pci-dss': ['Req 6.5'], 'nist-csf': ['PR.PS-01'], 'nist-800-53': ['CM-3'], gdpr: ['Art. 32(1)(d)'], cmmc: ['CM.L2-3.4.3'], cis: ['4.2'] },
  },
  {
    id: 'data-retention-privacy', title: 'Data retention & privacy contact', category: 'Privacy', severity: 'medium',
    description: 'Retention period is defined and a privacy/security contact is recorded for data-subject/patient requests.',
    guidance: 'Define retention per data type, record a privacy contact/DPO where required, and document how access/deletion requests are handled.',
    remediation: manual('Define retention & privacy contact', 'Retention periods and DPO appointment are legal/organizational decisions.'),
    mappings: { soc2: ['CC6.5', 'P3.1'], iso27001: ['A.5.33', 'A.5.34'], hipaa: ['164.316(b)', '164.530'], 'pci-dss': ['Req 3.2', 'Req 3.3'], 'nist-csf': ['GV.OC-03', 'PR.DS-01'], 'nist-800-53': ['SI-12', 'PM-22'], gdpr: ['Art. 5(1)(e)', 'Art. 13', 'Art. 37'], cmmc: ['MP.L2-3.8.3'], cis: ['3.4', '3.5'] },
  },
];

// Phase 55 CIPA evidence check: real DNS blocklist config only.
CHECKS.push({
  id: 'web-content-filtering', title: 'Web content filtering (DNS blocklist) configured',
  category: 'Network Security', severity: 'high',
  description: 'A technology-protection measure exists: categorized domains on the console DNS blocklist, enforced by agents via hosts-file sinkhole. Category efficacy (obscene/CSAM/harmful-to-minors coverage) is NOT assessed by this check.',
  guidance: 'Add categorized blocked domains in the DNS blocklist and confirm agents enforce them. This evidences a filtering measure exists; it does not certify CIPA category coverage.',
  remediation: manual('Configure DNS filtering categories', 'Which categories/domains to block is the school/library policy decision; add entries in the console DNS blocklist.'),
  mappings: { cipa: ['47 U.S.C. 254(h)'] },
});

// Phase 55 cross-mappings for the new frameworks. FedRAMP reuses the
// SP 800-53 mapping per check (parameter values NOT assessed). FERPA /
// COPPA map only checks that truly evidence the safeguard; everything
// else stays a manual control below. CIPA maps only real filtering.
const EXTRA_MAPPINGS: Record<string, Partial<Record<FrameworkId, string[]>>> = {
  'rbac-roles': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'privileged-accounts': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'mfa-enrollment': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'password-policy': { ferpa: ['34 CFR 99.31'] },
  'session-security': { ferpa: ['34 CFR 99.31'] },
  'public-signup': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.5'] },
  'api-key-hygiene': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'audit-logging': { ferpa: ['34 CFR 99.12', '34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'encryption-in-transit': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'encryption-at-rest': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'secrets-management': { coppa: ['16 CFR 312.8'] },
  'data-retention-privacy': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.10'] },
  'incident-response': { ferpa: ['34 CFR 99.31'], coppa: ['16 CFR 312.8'] },
  'backup-freshness': { ferpa: ['34 CFR 99.31'] },
};
for (const check of CHECKS) {
  if (check.mappings['nist-800-53'])
    check.mappings.fedramp = [...check.mappings['nist-800-53']];
  const extra = EXTRA_MAPPINGS[check.id];
  if (extra) Object.assign(check.mappings, extra);
}

export const CHECK_BY_ID = new Map(CHECKS.map((c) => [c.id, c]));

// Manual-only controls: real framework requirements this scanner cannot
// observe from a host/console. They stay NOT ASSESSED (counted in coverage)
// until attested by a human or assessed by an auditor.
export interface ManualControl { id: string; title: string; guidance: string }
export const MANUAL_CONTROLS: Record<FrameworkId, ManualControl[]> = {
  soc2: [
    { id: 'CC1.1', title: 'Integrity & ethical values / code of conduct', guidance: 'Adopt and communicate a code of conduct; evidence onboarding acknowledgments.' },
    { id: 'CC1.4', title: 'Competence, training & awareness', guidance: 'Role-based security training with completion records.' },
    { id: 'CC2.3', title: 'External communication of security commitments', guidance: 'Publish security/privacy commitments and a disclosure contact.' },
    { id: 'CC3.2', title: 'Risk assessment process', guidance: 'Documented annual risk assessment with treatment decisions.' },
    { id: 'CC6.4', title: 'Physical access restrictions', guidance: 'Badge/visitor controls for facilities housing in-scope systems.' },
    { id: 'CC9.2', title: 'Vendor / subservice organization management', guidance: 'Vendor inventory, due diligence and contract security clauses.' },
    { id: 'A1.3', title: 'Recovery testing (backup restore / DR exercise)', guidance: 'Restore-test backups and exercise the recovery plan; keep dated results.' },
  ],
  iso27001: [
    { id: 'Clause 4-6', title: 'ISMS context, scope, leadership & risk treatment', guidance: 'Define ISMS scope, risk criteria, Statement of Applicability; management review minutes.' },
    { id: 'A.5.19', title: 'Supplier security', guidance: 'Supplier register, security clauses, monitoring of critical suppliers.' },
    { id: 'A.6.3', title: 'Security awareness & training', guidance: 'Annual awareness training + phishing exercises with records.' },
    { id: 'A.6.1', title: 'Personnel screening & terms', guidance: 'Background checks where lawful, confidentiality terms in contracts.' },
    { id: 'A.7.1', title: 'Physical security perimeters', guidance: 'Facility access control, visitor logs, secure areas.' },
    { id: 'A.5.30', title: 'ICT readiness for business continuity', guidance: 'BCP/DR plans tested with dated exercise results.' },
    { id: 'Clause 9', title: 'Internal audit & management review', guidance: 'Planned internal audits and corrective-action tracking.' },
  ],
  hipaa: [
    { id: '164.308(a)(1)(ii)(A)', title: 'Risk analysis (ePHI)', guidance: 'Enterprise-wide ePHI risk analysis, updated when environment changes.' },
    { id: '164.308(a)(5)', title: 'Security awareness training (PHI)', guidance: 'Workforce HIPAA/security training with attestation records.' },
    { id: '164.308(b)', title: 'Business associate agreements', guidance: 'Signed BAAs with every vendor touching ePHI.' },
    { id: '164.310(a)', title: 'Facility access controls', guidance: 'Physical safeguards for areas housing ePHI systems.' },
    { id: '164.308(a)(7)', title: 'Contingency plan (backup/DR/emergency mode)', guidance: 'Documented contingency plan, tested.' },
    { id: '164.308(a)(6)', title: 'Security incident procedures & breach notification', guidance: 'Incident procedures aligned to Breach Notification Rule timelines.' },
    { id: '164.530', title: 'Privacy Rule safeguards & patient rights', guidance: 'Notice of privacy practices, minimum-necessary, patient access process.' },
  ],
  'pci-dss': [
    { id: 'Req 3.3', title: 'Cardholder data storage minimized / retention & disposal', guidance: 'CHD inventory, retention schedule, secure deletion; never store SAD post-authorization.' },
    { id: 'Req 9', title: 'Physical access to cardholder data', guidance: 'Facility entry controls, media handling, visitor procedures.' },
    { id: 'Req 12.6', title: 'Security awareness education', guidance: 'Annual training for personnel with CHD access.' },
    { id: 'Req 11.3', title: 'External/internal vulnerability scans (ASV)', guidance: 'Quarterly ASV scans + internal scans, rescans until passing.' },
    { id: 'Req 11.4', title: 'Penetration testing', guidance: 'Annual + after significant change pen tests of the CDE.' },
    { id: 'Req 12.8', title: 'Third-party service provider management', guidance: 'TPSP inventory, written agreements, responsibility matrix.' },
    { id: 'Req 6.2', title: 'Secure software development (if applicable)', guidance: 'SDLC security training, code review, injection/XSS defenses.' },
  ],
  'nist-csf': [
    { id: 'GV.OC', title: 'Organizational context & risk strategy', guidance: 'Mission/risk tolerance documented; profile (current/target) defined.' },
    { id: 'GV.SC', title: 'Supply-chain risk management', guidance: 'Supplier risk process and contract requirements.' },
    { id: 'PR.AT', title: 'Awareness & training', guidance: 'Role-based training program with metrics.' },
    { id: 'ID.RA', title: 'Risk assessment', guidance: 'Threat/vulnerability risk assessment cadence.' },
    { id: 'ID.IM', title: 'Improvement (lessons learned)', guidance: 'Post-incident/exercise improvement tracking.' },
    { id: 'RC.CO', title: 'Recovery communication', guidance: 'Stakeholder communication plan for recovery.' },
  ],
  'nist-800-53': [
    { id: 'RA-3', title: 'Risk assessment', guidance: 'System risk assessment supporting authorization.' },
    { id: 'AT-2', title: 'Literacy training & awareness', guidance: 'Security/privacy training program.' },
    { id: 'PE-3', title: 'Physical access control', guidance: 'Facility physical safeguards.' },
    { id: 'CP-4', title: 'Contingency plan testing', guidance: 'Tested contingency/DR plan.' },
    { id: 'SA-9', title: 'External system services', guidance: 'Provider oversight and agreements.' },
    { id: 'CA-5', title: 'Plan of action & milestones (POA&M)', guidance: 'Tracked weaknesses with milestones/owners.' },
    { id: 'PL-2', title: 'System security & privacy plans', guidance: 'SSP describing boundary, controls, inheritance.' },
  ],
  gdpr: [
    { id: 'Art. 6', title: 'Lawful basis for processing', guidance: 'Document lawful basis per processing purpose.' },
    { id: 'Art. 13/14', title: 'Transparency / privacy notices', guidance: 'Accurate privacy notices for data subjects.' },
    { id: 'Art. 15-22', title: 'Data-subject rights handling', guidance: 'Access/erasure/portability/objection process within statutory deadlines.' },
    { id: 'Art. 28', title: 'Processor contracts (DPAs)', guidance: 'Signed DPAs with sub-processors; sub-processor list maintained.' },
    { id: 'Art. 35', title: 'Data protection impact assessments', guidance: 'DPIAs for high-risk processing.' },
    { id: 'Art. 33/34', title: 'Breach notification (72h)', guidance: 'Supervisory-authority/data-subject notification procedure.' },
    { id: 'Art. 44-49', title: 'International transfer safeguards', guidance: 'SCCs/adequacy assessment for cross-border transfers.' },
  ],
  cmmc: [
    { id: 'AT.L2-3.2.1', title: 'Role-based security training (CUI)', guidance: 'Training for personnel handling CUI.' },
    { id: 'PE.L2-3.10.1', title: 'Physical access to CUI', guidance: 'Limit physical access to systems/facilities with CUI.' },
    { id: 'CA.L2-3.12.1', title: 'Periodic control assessments / SSP', guidance: 'System Security Plan + periodic assessments, POA&M.' },
    { id: 'RA.L2-3.11.1', title: 'Risk assessment', guidance: 'Periodic risk assessment of operations/assets.' },
    { id: 'IR.L2-3.6.3', title: 'Incident response testing', guidance: 'Test IR capability; report incidents per DFARS 252.204-7012.' },
    { id: 'MP.L2-3.8.1', title: 'Media protection & sanitization', guidance: 'Protect/sanitize media containing CUI.' },
  ],
  cis: [
    { id: '14', title: 'Security awareness & skills training', guidance: 'Training program with phishing simulation.' },
    { id: '15', title: 'Service provider management', guidance: 'Provider inventory and security requirements.' },
    { id: '16', title: 'Application software security', guidance: 'Secure SDLC for in-house software.' },
    { id: '17', title: 'Incident response management (process)', guidance: 'IR plan, roles, exercises (beyond tooling).' },
    { id: '18', title: 'Penetration testing', guidance: 'Periodic pen tests with remediation tracking.' },
    { id: '3.8', title: 'Data classification scheme', guidance: 'Classify data by sensitivity; handle accordingly.' },
  ],
  fedramp: [
    { id: 'SSP/boundary', title: 'Authorization boundary + System Security Plan', guidance: 'Define the authorization boundary and SSP with control implementations; baseline (Low/Moderate/High) selected with the agency sponsor.' },
    { id: 'FIPS 140-3', title: 'FIPS 140-3 validated cryptography', guidance: 'Use FIPS-validated crypto modules. GAP: Horus own-CA/internal crypto is not FIPS-validated.' },
    { id: '3PAO', title: 'FedRAMP-recognized 3PAO assessment', guidance: 'Independent assessment by a FedRAMP-recognized 3PAO; this tool is not an assessor.' },
    { id: 'ATO', title: 'Agency sponsor + authorization (ATO)', guidance: 'Agency sponsorship and FedRAMP Board/agency authorization decision.' },
    { id: 'ConMon', title: 'Continuous monitoring + monthly POA&M/scans', guidance: 'Continuous-monitoring plan, monthly POA&M and vulnerability scan submissions.' },
    { id: 'IR-reporting', title: 'Incident reporting to US-CERT/agency', guidance: 'FedRAMP incident reporting timelines and agency notification procedures.' },
    { id: 'Supply-chain/PS', title: 'Supply-chain + personnel screening', guidance: 'Supply-chain risk management and personnel screening per baseline.' },
    { id: 'CP-testing', title: 'Contingency/DR testing', guidance: 'Contingency plan testing with dated results.' },
  ],
  ferpa: [
    { id: '99.31-applicability', title: 'Applicability + school-official determination', guidance: 'School determines legitimate educational interest / school-official status and contract terms before deployment over education records.' },
    { id: '99.30-consent', title: 'Consent + directory-information handling', guidance: 'Prior written consent process and directory-information opt-out handling.' },
    { id: '99.10-rights', title: 'Parent/eligible-student access & amendment rights', guidance: 'Access, amendment and hearing process. GAP: Horus has no education-record rights workflow.' },
    { id: '99.12-disclosures', title: 'Record of disclosures + redisclosure limits', guidance: 'Maintain disclosure records (99.12) and enforce redisclosure limits contractually.' },
    { id: '99-training', title: 'Staff training (FERPA)', guidance: 'Role-based FERPA training with records.' },
    { id: '99-retention', title: 'Retention/deletion + return of records', guidance: 'Retention schedule, deletion, and return of education records at contract end.' },
    { id: '99-subprocessors', title: 'Sub-processor list', guidance: 'Current sub-processor list shared with the school.' },
    { id: '99-breach', title: 'Breach notification to the school', guidance: 'Contractual breach-notification timeline and procedure to the school.' },
  ],
  coppa: [
    { id: '312-applicability', title: 'Applicability / actual-knowledge determination', guidance: 'Determine whether the service is directed to children under 13 or has actual knowledge of collecting their personal information.' },
    { id: '312.5-consent', title: 'Verifiable parental consent', guidance: 'Verifiable parental consent (or documented school-consent basis) before collection. GAP: Horus has no consent or age-screening workflow.' },
    { id: '312.4-notice', title: 'Direct notice + privacy policy content', guidance: 'Direct notice to parents and COPPA privacy-policy disclosures.' },
    { id: '312.6-rights', title: 'Parental review/deletion/refusal process', guidance: 'Parent review, deletion, and refusal-of-further-collection process. GAP: no parental-rights workflow in Horus.' },
    { id: '312-minimization', title: 'Data minimization + purpose limitation', guidance: 'Collect only what is reasonably necessary; no conditioning participation on excess data.' },
    { id: '312.10-retention', title: 'Retention + secure deletion', guidance: 'Retain only as long as reasonably necessary, then secure deletion.' },
    { id: '312.8-providers', title: 'Service-provider contracts + confidentiality/security', guidance: 'Contracts requiring service providers to protect confidentiality, security and integrity of children\'s information.' },
  ],
  cipa: [
    { id: '254h-policy', title: 'Internet safety policy + public notice/hearing', guidance: 'Adopted internet safety policy with public notice and hearing/meeting.' },
    { id: '254h-cert', title: 'E-rate CIPA certification', guidance: 'Applicant certification on the E-rate forms; Horus cannot certify for the school/library.' },
    { id: '254h-filtering', title: 'Filtering obscene/CSAM/harmful-to-minors material', guidance: 'Technology protection measure blocking visual depictions that are obscene, child pornography, or harmful to minors. GAP: Horus filtering category efficacy is unassessed and not certified for CIPA.' },
    { id: '254h-monitoring', title: "Monitoring minors' online activities", guidance: 'Monitoring process for minors\' online activities per policy.' },
    { id: '254h-disable', title: 'Disabling filter for adult/bona-fide research use', guidance: 'Authorized disabling of the filter for adults / bona-fide research, with procedure.' },
    { id: '254h-education', title: 'Education on appropriate online behavior', guidance: 'Age-appropriate education on online behavior, cyberbullying awareness/response.' },
    { id: '254h-review', title: 'Annual policy review', guidance: 'Annual review of the internet safety policy.' },
  ],
};

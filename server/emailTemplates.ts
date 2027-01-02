// Phase 62: branded Cyverax Horus Shield email templates (B+C logo header,
// Apple-style card) + smart SMTP/IMAP discovery suggestions.
// Templates are operator-editable in Integrations > Email; the
// defaults below are what ships. {{link}} / {{token}} / {{email}}
// placeholders are substituted by the caller. The logo image is
// only referenced when a public console URL is configured (mail
// clients cannot load a LAN/self-signed URL); otherwise the
// gradient B+C wordmark header carries the brand. No third-party
// image or tracking pixel is ever embedded.

export interface EmailTemplate { subject: string; body: string }

export const DEFAULT_EMAIL_TEMPLATES: Record<string, EmailTemplate> = {
  verify: {
    subject: '[Cyverax Horus Shield] Verify your email / Verifique su correo',
    body: [
      'Verify the email address for your Cyverax Horus Shield account.',
      'Open this link within 24 hours to verify {{email}}:',
      '{{link}}',
      'The link can be used once. If you did not create this account, ignore this email.',
    ].join('\n'),
  },
  reset: {
    subject: '[Cyverax Horus Shield] Password reset / Restablecer contraseña',
    body: [
      'A password reset was requested for your Cyverax Horus Shield account.',
      'Open this link within 1 hour to choose a new password:',
      '{{link}}',
      'The link can be used once. If you did not request this, ignore this email; your password is unchanged.',
    ].join('\n'),
  },
  alert: {
    subject: '[Cyverax Horus Shield] Security alert',
    body: [
      'Cyverax Horus Shield raised a security alert.',
      '{{link}}',
      'Open the SOC queue in the console: severity 7+ needs Gustavo, severity 1–6 is handled by AI.',
    ].join('\n'),
  },
  test: {
    subject: '[Cyverax Horus Shield] SMTP test — email is working',
    body: [
      'This is a test email from your Cyverax Horus Shield console.',
      'SMTP is configured correctly. Verification, password-reset and alert emails will use this branded template.',
    ].join('\n'),
  },
};

const esc = (v: string) => v.replace(/&/g, '&amp;').replace(/</g, '&lt;')
  .replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function renderTemplate(tpl: EmailTemplate, vars: Record<string, string>): EmailTemplate {
  const fill = (s: string) => s.replace(/\{\{(\w+)\}\}/g, (_m, k) => vars[k] ?? '');
  return { subject: fill(tpl.subject), body: fill(tpl.body) };
}

export function templateFor(cfg: any, kind: string): EmailTemplate {
  const custom = cfg?.templates?.[kind];
  const base = DEFAULT_EMAIL_TEMPLATES[kind] || DEFAULT_EMAIL_TEMPLATES.test;
  return {
    subject: typeof custom?.subject === 'string' && custom.subject.trim() ? custom.subject : base.subject,
    body: typeof custom?.body === 'string' && custom.body.trim() ? custom.body : base.body,
  };
}

/** Branded HTML alternative part. `logoUrl` is the B+C logo on the
 *  operator's own public console origin, or '' for wordmark-only. */
export function brandedEmailHtml(title: string, bodyText: string, logoUrl = ''): string {
  const paras = bodyText.split(/\r?\n/).map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return '';
    if (/^https?:\/\//.test(trimmed)) {
      return `<p style="margin:18px 0"><a href="${esc(trimmed)}" style="display:inline-block;background:linear-gradient(92deg,#007aff,#00a6ff);color:#ffffff;text-decoration:none;font-weight:700;font-size:14px;padding:12px 22px;border-radius:999px">Open Cyverax Horus Shield</a></p><p style="font-size:12px;color:#64748b;word-break:break-all">${esc(trimmed)}</p>`;
    }
    return `<p style="margin:0 0 12px;font-size:15px;line-height:1.55;color:#0f172a">${esc(trimmed)}</p>`;
  }).join('');
  const logo = logoUrl
    ? `<img src="${esc(logoUrl)}" width="44" height="44" alt="Cyverax Horus Shield" style="border-radius:12px;vertical-align:middle;margin-right:12px">`
    : '';
  return `<!doctype html><html><body style="margin:0;background:#eef4fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif">
<div style="max-width:560px;margin:32px auto;padding:0 16px">
<div style="background:#ffffff;border-radius:24px;overflow:hidden;box-shadow:0 12px 40px rgba(15,40,80,.14)">
<div style="background:linear-gradient(120deg,#071a33,#0a3a6b 55%,#007aff);padding:22px 28px;color:#ffffff">
${logo}<span style="font-size:20px;font-weight:800;letter-spacing:-.02em;vertical-align:middle">Cyverax Horus Shield</span>
<div style="font-size:12px;opacity:.85;margin-top:4px">Cyverax Nova security console</div></div>
<div style="padding:28px">
<h1 style="margin:0 0 16px;font-size:20px;letter-spacing:-.02em;color:#0f172a">${esc(title)}</h1>
${paras}
<p style="margin:22px 0 0;font-size:12px;color:#94a3b8">Sent by your Cyverax Horus Shield console. Severity 1–6 is handled by AI; severity 7+ escalates to Gustavo.</p>
</div></div></div></body></html>`;
}

// --- Smart discovery -------------------------------------------------
// Known providers first (exact, published settings), then MX-based
// suggestion for custom domains. Discovery only *suggests*; the
// operator confirms with a real test send. Nothing is auto-saved.
export interface SmtpSuggestion {
  provider: string; host: string; port: number; secure: boolean;
  starttls: boolean; usernameHint: string; imapHost?: string; imapPort?: number;
  source: 'known-provider' | 'mx' | 'guess'; note: string;
}
const KNOWN: Record<string, Omit<SmtpSuggestion, 'source'>> = {
  'gmail.com': { provider: 'Google Gmail', host: 'smtp.gmail.com', port: 587, secure: false, starttls: true, usernameHint: 'your full Gmail address (app password if 2FA is on)', imapHost: 'imap.gmail.com', imapPort: 993, note: 'Use a Google app password, not your account password.' },
  'googlemail.com': { provider: 'Google Gmail', host: 'smtp.gmail.com', port: 587, secure: false, starttls: true, usernameHint: 'your full Gmail address (app password if 2FA is on)', imapHost: 'imap.gmail.com', imapPort: 993, note: 'Use a Google app password, not your account password.' },
  'outlook.com': { provider: 'Microsoft Outlook', host: 'smtp-mail.outlook.com', port: 587, secure: false, starttls: true, usernameHint: 'your full Outlook address', imapHost: 'outlook.office365.com', imapPort: 993, note: 'Microsoft may require an app password.' },
  'hotmail.com': { provider: 'Microsoft Outlook', host: 'smtp-mail.outlook.com', port: 587, secure: false, starttls: true, usernameHint: 'your full Hotmail address', imapHost: 'outlook.office365.com', imapPort: 993, note: 'Microsoft may require an app password.' },
  'live.com': { provider: 'Microsoft Outlook', host: 'smtp-mail.outlook.com', port: 587, secure: false, starttls: true, usernameHint: 'your full Live address', imapHost: 'outlook.office365.com', imapPort: 993, note: 'Microsoft may require an app password.' },
  'yahoo.com': { provider: 'Yahoo Mail', host: 'smtp.mail.yahoo.com', port: 465, secure: true, starttls: false, usernameHint: 'your full Yahoo address (app password)', imapHost: 'imap.mail.yahoo.com', imapPort: 993, note: 'Yahoo requires an app password.' },
  'icloud.com': { provider: 'Apple iCloud Mail', host: 'smtp.mail.me.com', port: 587, secure: false, starttls: true, usernameHint: 'your iCloud address (app-specific password)', imapHost: 'imap.mail.me.com', imapPort: 993, note: 'Apple requires an app-specific password.' },
  'me.com': { provider: 'Apple iCloud Mail', host: 'smtp.mail.me.com', port: 587, secure: false, starttls: true, usernameHint: 'your iCloud address (app-specific password)', imapHost: 'imap.mail.me.com', imapPort: 993, note: 'Apple requires an app-specific password.' },
  'zoho.com': { provider: 'Zoho Mail', host: 'smtp.zoho.com', port: 465, secure: true, starttls: false, usernameHint: 'your full Zoho address', imapHost: 'imap.zoho.com', imapPort: 993, note: '' },
  'proton.me': { provider: 'Proton Mail', host: 'smtp.protonmail.ch', port: 587, secure: false, starttls: true, usernameHint: 'your Proton address (SMTP token)', note: 'Proton SMTP needs a submission token from Proton settings.' },
  'protonmail.com': { provider: 'Proton Mail', host: 'smtp.protonmail.ch', port: 587, secure: false, starttls: true, usernameHint: 'your Proton address (SMTP token)', note: 'Proton SMTP needs a submission token from Proton settings.' },
};
export function knownProvider(domain: string): SmtpSuggestion | null {
  const hit = KNOWN[domain.toLowerCase()];
  return hit ? { ...hit, source: 'known-provider' } : null;
}
export function mxSuggestion(domain: string, mxHosts: string[]): SmtpSuggestion {
  const mx = (mxHosts[0] || '').toLowerCase();
  if (/google|googlemail/.test(mx)) return { ...KNOWN['gmail.com'], provider: 'Google Workspace (from MX)', source: 'mx' };
  if (/outlook|microsoft|protection\.outlook/.test(mx)) return { provider: 'Microsoft 365 (from MX)', host: 'smtp.office365.com', port: 587, secure: false, starttls: true, usernameHint: 'your full work email address', imapHost: 'outlook.office365.com', imapPort: 993, source: 'mx', note: 'Microsoft 365 SMTP AUTH must be enabled for the mailbox.' };
  if (/zoho/.test(mx)) return { ...KNOWN['zoho.com'], provider: 'Zoho Mail (from MX)', source: 'mx' };
  if (/proton/.test(mx)) return { ...KNOWN['proton.me'], provider: 'Proton Mail (from MX)', source: 'mx' };
  return {
    provider: `Custom domain (${domain})`, host: `mail.${domain}`, port: 587,
    secure: false, starttls: true, usernameHint: 'your full email address',
    imapHost: `mail.${domain}`, imapPort: 993, source: mx ? 'mx' : 'guess',
    note: mx
      ? `MX points at ${mx}. Submission is usually mail.${domain}:587 (STARTTLS) or :465 (SSL) — confirm with your host, then test-send.`
      : `No MX found. Trying the common mail.${domain}:587 pattern — confirm with your host, then test-send.`,
  };
}

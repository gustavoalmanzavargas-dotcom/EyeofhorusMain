#!/usr/bin/env node
// Integrations banner/tab UI regression (2026-12-29 screenshot):
// opaque gradient + high-contrast banner text, banner boxed inside
// the page margin (not clipped against the sidebar), tab row wraps
// instead of scrolling/clipping the AWS/GCP tab. Suite tab honest
// Not configured / env-only key wording must stay.
import fs from 'fs';
const src = fs.readFileSync('components/views/IntegrationsView.tsx', 'utf8');
let pass = 0, fail = 0;
const check = (name, cond) => { cond ? pass++ : fail++; console.log(`${cond ? 'PASS' : 'FAIL'} ${name}`); };
check('banner gradient is opaque (no translucent indigo/purple stops)',
  src.includes('from-indigo-950 via-purple-950 to-gray-900') &&
  !src.includes('from-indigo-900/40') && !src.includes('via-purple-900/30'));
check('ENTERPRISE SUITE badge high contrast', src.includes('text-indigo-100'));
check('Identity & Connectors high contrast', src.includes("font-semibold text-gray-200\">{t('Identity & Connectors')}"));
check('banner description high contrast', src.includes('text-xs text-gray-100 mt-1 max-w-2xl'));
check('banner boxed within page margin', src.includes('w-full min-w-0 box-border bg-gradient-to-r') && src.includes('space-y-6 w-full min-w-0 box-border'));
check('tab row wraps, no horizontal scroll/clip',
  src.includes('flex flex-wrap border-b') && !src.includes('overflow-x-auto space-x-2 pb-2 custom-scrollbar'));
check('all 7 tabs present incl AWS/GCP', ['Cyverax Nova Suite','Active Directory / LDAPS','SAML 2.0 / Okta SSO','Jira & ITSM Sync','Slack / Teams / PagerDuty','Syslog / CEF Forwarder','AWS / GCP Cloud Connectors'].every(l => src.includes(l)));
check('suite honest Not configured + env-only keys kept',
  src.includes("t('Not configured')") && src.includes('HORUS_SUPPORT_API_KEY') && src.includes('NEXUS_RMM_API_KEY') &&
  src.includes('API keys are never entered or stored here'));
console.log(`${pass}/${pass + fail} checks passed`);
process.exit(fail ? 1 : 0);

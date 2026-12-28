import React from 'react';
import { TERMS_SECTIONS, TERMS_TITLE, TERMS_VERSION } from '../services/terms';
import { t } from '../services/i18n';

// Expandable Terms & Conditions in the existing console styling
// (design unchanged). Used on first-run setup, sign-in, and the
// Suite & Licensing view.
export const TermsBlock: React.FC<{ defaultOpen?: boolean }> = ({ defaultOpen = false }) => (
  <details open={defaultOpen} className="text-left text-xs text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-800 rounded-xl p-3 space-y-2">
    <summary className="cursor-pointer font-bold text-slate-800 dark:text-slate-100">
      {t(TERMS_TITLE)} <span className="font-normal text-slate-400">({t('version')} {TERMS_VERSION})</span>
    </summary>
    <div className="max-h-64 overflow-y-auto space-y-3 pr-1">
      {TERMS_SECTIONS.map((s) => (
        <div key={s.heading}>
          <div className="font-bold">{t(s.heading)}</div>
          <p>{t(s.body)}</p>
        </div>
      ))}
      <p className="text-slate-400">{t('General product terms, not legal advice. See TERMS.md and LICENSE in the installation.')}</p>
    </div>
  </details>
);

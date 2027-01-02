import React from 'react';
import { useBranding } from '../services/branding';
import { t, useLanguage } from '../services/i18n';

interface HorusLogoProps {
  size?: number;
  showText?: boolean;
  className?: string;
  variant?: 'default' | 'badge' | 'minimal';
}

// Phase 60: the LOCKED B+C Cyverax Horus Shield logo Gustavo approved
// 2026-12-30 — exact extracted asset, never redrawn. Served from
// /eyeofhorus-logo.png (generated at build from
// assets/eyeofhorus-logo.png.b64 by scripts/generate-icons.mjs,
// same master as favicon/PWA/tray/Sentinel). Transparent, works on
// dark and light. A custom branding logo still overrides it.
export const HorusLogo: React.FC<HorusLogoProps> = ({
  size = 40,
  showText = false,
  className = '',
}) => {
  const branding = useBranding();
  useLanguage();
  const orgName = branding.orgName.trim();
  const src = branding.logoPreset === 'custom-upload' && branding.customLogoUrl.trim()
    ? branding.customLogoUrl.trim()
    : '/eyeofhorus-logo.png?v=0.69.0-bc';
  return (
    <div className={`inline-flex items-center gap-2.5 select-none ${className}`} id="brand-logo-container">
      <img
        src={src}
        alt={orgName || 'Cyverax Horus Shield'}
        width={size}
        height={size}
        style={{ width: size, height: size, minWidth: size, minHeight: size }}
        className="shrink-0 object-contain drop-shadow-[0_2px_10px_rgba(0,122,255,0.35)]"
        draggable={false}
      />
      {showText && (
        <div className="flex min-w-0 flex-col select-none">
          <span className="truncate text-[17px] font-bold tracking-[-0.02em] text-slate-900 dark:text-white">
            {orgName || 'Cyverax Horus Shield'}
          </span>
          {!branding.hidePoweredBy && (
            <span className="text-[9px] font-bold uppercase tracking-[0.28em] text-slate-400 dark:text-slate-500">
              {t('SOC Console')}
            </span>
          )}
        </div>
      )}
    </div>
  );
};

export default HorusLogo;

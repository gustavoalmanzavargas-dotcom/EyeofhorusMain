import React, { useState, useEffect } from 'react';
import { t } from '../../services/i18n';
import { Shield, Save, Sparkles, CheckCircle, Palette, Image as ImageIcon, Globe } from 'lucide-react';
import { PageHeader, Card } from '../UI';
import { getBranding, saveBranding, loadBranding, isBrandingServerBacked } from '../../services/branding';
import { notify } from '../../services/toast';

export const BrandingView: React.FC = () => {
  const saved = getBranding();
  const [orgName, setOrgName] = useState(saved.orgName || '');
  const [logoPreset, setLogoPreset] = useState(saved.logoPreset || 'horus-corporate');
  const [customLogoUrl, setCustomLogoUrl] = useState(saved.customLogoUrl || '');
  const [primaryColor, setPrimaryColor] = useState(saved.primaryColor || 'indigo');
  const [loginSubtitle, setLoginSubtitle] = useState(saved.loginSubtitle || '');
  const [hidePoweredBy, setHidePoweredBy] = useState(saved.hidePoweredBy || false);
  const [saving, setSaving] = useState(false);
  const [saveResult, setSaveResult] = useState<'server' | 'local' | null>(null);
  const [serverBacked, setServerBacked] = useState(isBrandingServerBacked());

  // Pick up server branding (authoritative) when it loads.
  useEffect(() => {
    loadBranding();
    const timer = setTimeout(() => {
      const b = getBranding();
      setOrgName(b.orgName);
      setLogoPreset(b.logoPreset);
      setCustomLogoUrl(b.customLogoUrl);
      setPrimaryColor(b.primaryColor);
      setLoginSubtitle(b.loginSubtitle);
      setHidePoweredBy(b.hidePoweredBy);
      setServerBacked(isBrandingServerBacked());
    }, 600);
    return () => clearTimeout(timer);
  }, []);

  const handleSaveBranding = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    const result = await saveBranding({
      orgName, logoPreset, customLogoUrl, primaryColor, loginSubtitle, hidePoweredBy
    });
    setSaving(false);
    setSaveResult(result);
    setServerBacked(result === 'server');
    notify(
      result === 'server' ? 'success' : 'info',
      result === 'server'
        ? 'Branding saved on the server and applied to the login screen and sidebar.'
        : 'Branding saved in this browser only — the server branding endpoint was unavailable.'
    );
    setTimeout(() => setSaveResult(null), 5000);
  };

  return (
    <div className="p-8 space-y-8 max-w-5xl mx-auto">
      <PageHeader title="Custom Branding & Whitelabel Settings" />

      <div className="p-5 bg-slate-50 dark:bg-gray-900 border border-slate-200 dark:border-gray-800 rounded-2xl flex items-center justify-between gap-4 shadow-xl">
        <div className="flex items-center gap-3">
          <div className="p-3 bg-amber-500/20 text-amber-400 rounded-xl shrink-0">
            <Sparkles size={24} />
          </div>
          <div>
            <h3 className="font-extrabold text-base text-slate-900 dark:text-white">{serverBacked ? 'Server Branding' : 'Branding'}</h3>
            <p className="text-xs text-slate-500 dark:text-slate-300 mt-1">
              {serverBacked
                ? 'Branding is stored on the server and applied to the login screen and sidebar for every operator.'
                : 'Saving stores branding on the server (applied to login and sidebar) when the endpoint is available; otherwise it falls back to this browser only and says so.'}
            </p>
          </div>
        </div>
      </div>

      {saveResult && (
        <div className="p-4 bg-emerald-950/60 border border-emerald-500/30 text-emerald-300 rounded-2xl text-xs font-bold flex items-center gap-2">
          <CheckCircle size={16} className="text-emerald-400" />
          <span>{saveResult === 'server'
            ? 'Branding saved on the server and applied to the login screen and sidebar.'
            : 'Branding saved in this browser only — the server branding endpoint was unavailable.'}</span>
        </div>
      )}

      <form onSubmit={handleSaveBranding} className="space-y-6">
        
        {/* Organization Identity */}
        <Card className="space-y-6 border border-slate-200 dark:border-gray-800 relative">
          <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-800 pb-3">
            <Shield className="text-amber-500" size={20} />
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Organization Identity')}</h3>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-gray-300 mb-1.5">
                Organization / Company Name
              </label>
              <input
                type="text"
                value={orgName}
                onChange={(e) => setOrgName(e.target.value)}
                placeholder={t('Your organization')}
                className="w-full bg-slate-50 dark:bg-gray-800 border border-slate-200 dark:border-gray-700 rounded-xl p-2.5 text-sm font-bold text-slate-900 dark:text-white focus:ring-2 focus:ring-amber-500"
              />
            </div>

            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-gray-300 mb-1.5">
                Login Screen Greeting Subtitle
              </label>
              <input
                type="text"
                value={loginSubtitle}
                onChange={(e) => setLoginSubtitle(e.target.value)}
                placeholder={t('Login screen subtitle')}
                className="w-full bg-slate-50 dark:bg-gray-800 border border-slate-200 dark:border-gray-700 rounded-xl p-2.5 text-sm font-medium text-slate-900 dark:text-white focus:ring-2 focus:ring-amber-500"
              />
            </div>
          </div>
        </Card>

        {/* Logo & Visual Assets */}
        <Card className="space-y-6 border border-slate-200 dark:border-gray-800 relative">
          <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-800 pb-3">
            <ImageIcon className="text-indigo-500" size={20} />
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Brand Logo & Symbols')}</h3>
          </div>

          <div className="space-y-4">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-gray-300 mb-2">
                Console Header Logo Style
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                {[
                  { id: 'horus-corporate', name: 'Horus Corporate Shield', desc: 'Authoritative obsidian & gold enterprise seal' },
                  { id: 'horus-sapphire', name: 'Horus Precision Sapphire', desc: 'High-contrast sovereign cyber defense mark' },
                  { id: 'custom-upload', name: 'Custom Enterprise SVG', desc: 'Upload or host custom organization mark' },
                ].map((preset) => (
                  <button
                    type="button"
                    key={preset.id}
                        onClick={() => setLogoPreset(preset.id)}
                    className={`p-3.5 rounded-2xl border text-left transition-all ${
                      logoPreset === preset.id
                        ? 'bg-amber-500/10 border-amber-500 text-amber-600 dark:text-amber-400 shadow-md'
                        : 'bg-slate-50 dark:bg-gray-800/60 border-slate-200 dark:border-gray-700 text-slate-700 dark:text-gray-300 hover:border-amber-500/50'
                    }`}
                  >
                    <div className="font-bold text-xs flex items-center justify-between">
                      <span>{preset.name}</span>
                      {logoPreset === preset.id && <CheckCircle size={14} className="text-amber-500" />}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-gray-400 mt-1">{preset.desc}</div>
                  </button>
                ))}
              </div>
            </div>

            {logoPreset === 'custom-upload' && (
              <div className="p-4 bg-slate-50 dark:bg-gray-900 rounded-2xl border border-slate-200 dark:border-gray-800 space-y-2">
                <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-gray-300">
                  Custom Logo URL (.svg / .png)
                </label>
                <input
                  type="url"
                  value={customLogoUrl}
                  onChange={(e) => setCustomLogoUrl(e.target.value)}
                  placeholder="https://yourcompany.com/assets/logo.svg"
                  className="w-full bg-white dark:bg-gray-800 border border-slate-300 dark:border-gray-700 rounded-xl p-2.5 text-xs font-mono text-slate-900 dark:text-white"
                />
              </div>
            )}
          </div>
        </Card>

        {/* Brand Theme Palette & Whitelabeling */}
        <Card className="space-y-6 border border-slate-200 dark:border-gray-800 relative">
          <div className="flex items-center space-x-2 border-b border-slate-100 dark:border-gray-800 pb-3">
            <Palette className="text-cyan-500" size={20} />
            <h3 className="text-lg font-bold text-slate-900 dark:text-white">{t('Primary Theme Accent & Whitelabel Mode')}</h3>
          </div>

          <div className="space-y-6">
            <div>
              <label className="block text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-gray-300 mb-2">
                Primary Brand Accent Color
              </label>
              <div className="flex flex-wrap gap-3">
                {[
                  { id: 'indigo', name: 'Cyber Indigo', colorClass: 'bg-indigo-600' },
                  { id: 'amber', name: 'Gold', colorClass: 'bg-amber-500' },
                  { id: 'emerald', name: 'SOC Emerald', colorClass: 'bg-emerald-500' },
                  { id: 'crimson', name: 'Threat Red', colorClass: 'bg-red-600' },
                ].map((col) => (
                  <button
                    type="button"
                    key={col.id}
                        onClick={() => setPrimaryColor(col.id)}
                    className={`px-4 py-2.5 rounded-xl border flex items-center gap-2 text-xs font-bold transition-all ${
                      primaryColor === col.id
                        ? 'border-indigo-500 bg-indigo-500/10 text-indigo-600 dark:text-indigo-400 shadow-md'
                        : 'border-slate-200 dark:border-gray-700 bg-slate-50 dark:bg-gray-800/60 text-slate-700 dark:text-gray-300'
                    }`}
                  >
                    <span className={`w-3.5 h-3.5 rounded-full ${col.colorClass}`} />
                    <span>{col.name}</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Whitelabel Switch */}
            <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800 flex items-center justify-between gap-4">
              <div>
                <div className="font-bold text-sm text-slate-900 dark:text-white flex items-center gap-2">
                  <Globe size={16} className="text-indigo-500" />
                  <span>{t('Whitelabel Mode (Hide Default Platform Branding)')}</span>
                </div>
                <p className="text-xs text-slate-500 dark:text-gray-400 mt-0.5">
                  Hides the Cyverax footer on the login screen and sidebar when branding is applied.
                </p>
              </div>

              <label className="relative inline-flex items-center cursor-pointer shrink-0">
                <input
                  type="checkbox"
                    checked={hidePoweredBy}
                  onChange={(e) => setHidePoweredBy(e.target.checked)}
                  className="sr-only peer"
                />
                <div className="w-11 h-6 bg-slate-300 peer-focus:outline-none dark:bg-gray-700 peer-checked:after:translate-x-full peer-checked:after:border-white after:content-[''] after:absolute after:top-[2px] after:left-[2px] after:bg-white after:border-gray-300 after:border after:rounded-full after:h-5 after:w-5 after:transition-all peer-checked:bg-amber-500 rounded-full"></div>
              </label>
            </div>
          </div>
        </Card>

        {/* Submit */}
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="bg-gradient-to-r from-amber-500 to-indigo-600 hover:from-amber-400 hover:to-indigo-500 text-slate-950 font-black py-3 px-8 rounded-full flex items-center shadow-lg transition-all hover:scale-105 disabled:opacity-50 text-sm"
          >
            <Save size={18} className="mr-2" />
            {saving ? 'Saving...' : 'Save Branding'}
          </button>
        </div>
      </form>
    </div>
  );
};

export default BrandingView;

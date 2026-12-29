import React, { useEffect, useState } from 'react';
import { Shield, Lock, Mail, User, ArrowRight, Loader2, AlertCircle, Sun, Moon, Monitor, Check, Eye, EyeOff } from 'lucide-react';
import { HorusLogo } from './HorusLogo';
import { TermsBlock } from './TermsBlock';
import { login, register, acceptInvite, fetchOidcStatus, fetchSamlStatus, fetchLdapStatus, loginLdap, exchangeSsoCode, fetchSetupStatus, setupFirstAdmin, requestPasswordReset, confirmPasswordReset, confirmEmailVerification } from '../services/auth';
import { useBranding, BRANDING_ACCENTS } from '../services/branding';
import { t, useLanguage, setLanguage, Language } from '../services/i18n';

interface LoginViewProps {
  onLoginSuccess: (user: { email: string; name: string; uid?: string; emailVerified?: boolean; mfaEnrollmentRequired?: boolean }) => void;
  themeMode?: 'dark' | 'light' | 'auto';
  onThemeChange?: (mode: 'dark' | 'light' | 'auto') => void;
}

export const LoginView: React.FC<LoginViewProps> = ({ onLoginSuccess, themeMode = 'dark', onThemeChange }) => {
  const branding = useBranding();
  const language = useLanguage();
  const accent = BRANDING_ACCENTS[branding.primaryColor] || BRANDING_ACCENTS.indigo;
  const orgName = branding.orgName.trim();
  const [isSignUp, setIsSignUp] = useState(false);
  const [inviteToken, setInviteToken] = useState(() =>
    new URLSearchParams(window.location.search).get('invite') || '');
  const [isInvite, setIsInvite] = useState(() => !!inviteToken);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [oidc, setOidc] = useState<{ configured: boolean; providerName: string | null }>({ configured: false, providerName: null });
  const [saml, setSaml] = useState<{ configured: boolean; providerName: string | null }>({ configured: false, providerName: null });
  const [ldap, setLdap] = useState<{ configured: boolean; providerName: string | null }>({ configured: false, providerName: null });
  const [ldapMode, setLdapMode] = useState(false);
  // First-run setup: null while the status check is in flight. When the
  // server reports no admin exists yet, this screen creates the first
  // administrator instead of offering sign-in.
  const [setupRequired, setSetupRequired] = useState<boolean | null>(null);
  const [setupMinLength, setSetupMinLength] = useState(12);
  const [confirmPassword, setConfirmPassword] = useState('');
  // Phase 51: Terms & Conditions acceptance at first-run setup.
  const [termsAccepted, setTermsAccepted] = useState(false);
  // MFA second step: shown when the server answers mfaRequired.
  const [mfaRequired, setMfaRequired] = useState(false);
  const [mfaCode, setMfaCode] = useState('');
  // Phase 49 forgot-password: 'request' emails a single-use link,
  // 'confirm' sets a new password from the link (?reset_token=) or a
  // pasted token. Same card/design as sign-in.
  const [resetMode, setResetMode] = useState<'none' | 'request' | 'confirm'>(() =>
    new URLSearchParams(window.location.search).get('reset_token') ? 'confirm' : 'none');
  const [resetToken, setResetToken] = useState(() =>
    new URLSearchParams(window.location.search).get('reset_token') || '');
  const [notice, setNotice] = useState<string | null>(null);
  // Phase 57: show/hide password toggle (all password fields on the card).
  const [showPassword, setShowPassword] = useState(false);
  // Phase 57 email verification: 'verify' confirms a single-use token
  // from the verification email (?verify_token= or pasted).
  const [verifyMode, setVerifyMode] = useState(() =>
    !!new URLSearchParams(window.location.search).get('verify_token'));
  const [verifyToken, setVerifyToken] = useState(() =>
    new URLSearchParams(window.location.search).get('verify_token') || '');

  useEffect(() => {
    fetchSetupStatus().then((st) => {
      setSetupRequired(st.setupRequired && !inviteToken);
      setSetupMinLength(st.passwordMinLength);
    }).catch(() => setSetupRequired(false));
    fetchOidcStatus().then(setOidc).catch(() => undefined);
    fetchSamlStatus().then(setSaml).catch(() => undefined);
    fetchLdapStatus().then(setLdap).catch(() => undefined);
    const params = new URLSearchParams(window.location.search);
    const ssoError = params.get('sso_error');
    const ssoCode = params.get('sso_code');
    if (ssoError) setError(ssoError);
    if (ssoCode) {
      setLoading(true);
      exchangeSsoCode(ssoCode)
        .then((user) => onLoginSuccess({ email: user.email, name: user.name || user.email.split('@')[0], uid: user.uid }))
        .catch((err: any) => setError(err?.message || t('SSO sign-in failed. Please try again.')))
        .finally(() => setLoading(false));
    }
    if (params.get('verify_token')) {
      params.delete('verify_token');
      const qs = params.toString();
      window.history.replaceState({}, '', window.location.pathname + (qs ? `?${qs}` : ''));
    }
    if (params.get('reset_token')) {
      // Keep the token out of the address bar/history after reading it.
      params.delete('reset_token');
      const qs = params.toString();
      window.history.replaceState({}, '', window.location.pathname + (qs ? `?${qs}` : ''));
    }
    if (ssoError || ssoCode) {
      params.delete('sso_error'); params.delete('sso_code');
      const qs = params.toString();
      window.history.replaceState({}, '', window.location.pathname + (qs ? `?${qs}` : ''));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleThemeToggle = (mode: 'dark' | 'light' | 'auto') => {
    if (onThemeChange) {
      onThemeChange(mode);
    } else {
      let isDark = true;
      if (mode === 'light') isDark = false;
      else if (mode === 'auto') isDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
      document.documentElement.classList.toggle('dark', isDark);
      localStorage.setItem('eoh_theme_mode', mode);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (verifyMode) {
      if (!verifyToken.trim()) { setError(t('Paste your verification token.')); return; }
      setLoading(true);
      try {
        await confirmEmailVerification(verifyToken.trim());
        setVerifyMode(false);
        setVerifyToken('');
        setNotice(t('Email address verified. You can sign in as usual.'));
      } catch (err: any) {
        setError(err?.message || t('Authentication failed. Please check your credentials and try again.'));
      } finally { setLoading(false); }
      return;
    }
    if (resetMode === 'request') {
      if (!email.trim()) {
        setError(t('Please enter your username or email address.'));
        return;
      }
      setLoading(true);
      try {
        await requestPasswordReset(email.trim());
        // Generic by design: never reveals whether the account exists.
        setNotice(t('If an account matches that username or email and email delivery is configured, a password reset link has been sent. It expires in 1 hour.'));
      } catch (err: any) {
        setError(err?.message || t('Authentication failed. Please check your credentials and try again.'));
      } finally { setLoading(false); }
      return;
    }
    if (resetMode === 'confirm') {
      if (!resetToken.trim()) { setError(t('Paste your reset token.')); return; }
      if (!password) { setError(t('Please enter your password.')); return; }
      if (password !== confirmPassword) { setError(t('Passwords do not match.')); return; }
      setLoading(true);
      try {
        await confirmPasswordReset(resetToken.trim(), password);
        setResetMode('none');
        setResetToken(''); setPassword(''); setConfirmPassword('');
        setNotice(t('Password updated. Sign in with your new password.'));
      } catch (err: any) {
        setError(err?.message || t('Authentication failed. Please check your credentials and try again.'));
      } finally { setLoading(false); }
      return;
    }

    const operatorEmail = email.trim();
    if (isInvite && !inviteToken.trim()) {
      setError(t('Paste your invite token.'));
      return;
    }
    if (!isInvite && !operatorEmail) {
      setError(setupRequired || isSignUp
        ? t('Please enter your email address.')
        : t('Please enter your username or email address.'));
      return;
    }
    if (mfaRequired && !mfaCode.trim()) {
      setError(t('Enter the 6-digit code from your authenticator app.'));
      return;
    }
    if (!password) {
      setError(t('Please enter your password.'));
      return;
    }
    const operatorName = displayName.trim() || operatorEmail.split('@')[0];
    if (setupRequired && password !== confirmPassword) {
      setError(t('Passwords do not match.'));
      return;
    }
    if (setupRequired && !termsAccepted) {
      setError(t('Please read and accept the Eyeofhorus Terms & Conditions and license to finish setup.'));
      return;
    }

    setLoading(true);
    try {
      // Sign-up only happens in Register mode; sign-in never creates an
      // account. Registration is gated server-side (off by default).
      const user = setupRequired
        ? await setupFirstAdmin(operatorEmail, password, displayName.trim() || undefined, termsAccepted)
        : isInvite
        ? await acceptInvite(inviteToken.trim(), password, displayName.trim() || undefined)
        : isSignUp
          ? await register(operatorEmail, password, operatorName)
          : ldapMode
            ? await loginLdap(operatorEmail, password)
            : await login(operatorEmail, password, mfaRequired ? mfaCode.trim() : undefined);
      onLoginSuccess({
        email: user.email,
        name: user.name || operatorName,
        uid: user.uid,
        emailVerified: user.emailVerified,
        mfaEnrollmentRequired: user.mfaEnrollmentRequired,
      });
    } catch (err: any) {
      if (err?.mfaRequired) {
        // Password accepted; ask for the authenticator code and let
        // the operator resubmit (the code field appears below).
        setMfaRequired(true);
        setError(mfaRequired
          ? t('Invalid or already-used MFA code')
          : t('Enter the 6-digit code from your authenticator app.'));
      } else {
        setError(err?.message || t('Authentication failed. Please check your credentials and try again.'));
      }
    } finally {
      setLoading(false);
    }
  };

  const setupChecks = [
    { ok: password.length >= setupMinLength, label: `${setupMinLength}+ ${t('characters')}` },
    {
      ok: [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length >= 3,
      label: t('Mix of uppercase, lowercase, numbers or symbols (at least three kinds)'),
    },
    {
      ok: !(email.trim().split('@')[0].length >= 3 &&
        password.toLowerCase().includes(email.trim().split('@')[0].toLowerCase())),
      label: t('Does not contain your email name'),
    },
  ];

  const passwordToggle = (
    <button
      type="button"
      onClick={() => setShowPassword(!showPassword)}
      aria-label={showPassword ? t('Hide password') : t('Show password')}
      aria-pressed={showPassword}
      title={showPassword ? t('Hide password') : t('Show password')}
      className="absolute right-3 top-2.5 text-slate-400 dark:text-slate-500 hover:text-slate-700 dark:hover:text-slate-200"
    >
      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
    </button>
  );

  return (
    <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white flex flex-col justify-center items-center p-4 pt-[max(1rem,env(safe-area-inset-top))] pb-[max(1rem,env(safe-area-inset-bottom))] relative overflow-x-hidden select-none transition-colors duration-300">
      {/* Background Cyber Grid & Glow FX */}
      <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-indigo-200/40 via-slate-50 to-slate-100 dark:from-indigo-950/40 dark:via-slate-950 dark:to-slate-950 pointer-events-none" />
      <div className="absolute -top-40 -left-40 w-96 h-96 bg-indigo-500/10 dark:bg-indigo-600/10 rounded-full blur-3xl pointer-events-none" />
      <div className="absolute -bottom-40 -right-40 w-96 h-96 bg-amber-500/10 rounded-full blur-3xl pointer-events-none" />

      {/* Top Right Theme Selector */}
      <div className="absolute top-4 right-4 sm:top-6 sm:right-6 z-20 flex flex-wrap justify-end items-center gap-2 max-w-[calc(100vw-2rem)]">
        <div className="flex items-center bg-white/80 dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 rounded-2xl p-1 shadow-lg backdrop-blur-md" title={t('Language / Idioma')}>
          {(['en', 'es'] as Language[]).map((lang) => (
            <button
              key={lang}
              type="button"
              onClick={() => setLanguage(lang)}
              className={`px-2.5 py-1.5 rounded-xl text-xs font-black uppercase transition-all ${
                language === lang
                  ? 'bg-indigo-600 text-white shadow-md'
                  : 'text-slate-600 dark:text-gray-400 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {lang}
            </button>
          ))}
        </div>
        <div className="flex items-center bg-white/80 dark:bg-slate-900/80 border border-slate-200 dark:border-slate-800 rounded-2xl p-1 shadow-lg backdrop-blur-md">
        {[
          { id: 'dark', label: 'Dark', icon: <Moon size={14} /> },
          { id: 'light', label: 'Light', icon: <Sun size={14} /> },
          { id: 'auto', label: 'System', icon: <Monitor size={14} /> }
        ].map((m) => (
          <button
            key={m.id}
            type="button"
            onClick={() => handleThemeToggle(m.id as any)}
            className={`px-3 py-1.5 rounded-xl text-xs font-bold flex items-center gap-1.5 transition-all ${
              themeMode === m.id
                ? 'bg-indigo-600 text-white shadow-md'
                : 'text-slate-600 dark:text-gray-400 hover:text-slate-900 dark:hover:text-white'
            }`}
          >
            {m.icon}
            <span className="hidden sm:inline">{t(m.label)}</span>
          </button>
        ))}
        </div>
      </div>

      {/* Main Container */}
      <div className="w-full max-w-md bg-white/90 dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 rounded-3xl shadow-2xl backdrop-blur-xl p-5 sm:p-8 mt-14 sm:mt-0 relative z-10 space-y-6">
        
        {/* Corporate Header Logo */}
        <div className="flex flex-col items-center text-center space-y-3">
          <HorusLogo size={76} />
          <div className="space-y-1">
            <h1 className="text-xl font-bold tracking-[0.14em] text-slate-900 dark:text-white uppercase font-sans">
              {orgName || 'EYE OF HORUS'}
            </h1>
            <div className="flex items-center justify-center gap-2">
              <span className="text-[10px] font-mono font-bold text-slate-500 dark:text-slate-400 tracking-[0.16em] uppercase">
                CYVERAX SECURITY
              </span>
              <span className="text-[10px] text-amber-500 font-bold">•</span>
              <span className="text-[10px] font-mono text-emerald-600 dark:text-emerald-400 font-semibold uppercase">
                {t('SECURITY CONSOLE')}
              </span>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 pt-0.5 max-w-xs mx-auto">
              {branding.loginSubtitle.trim() || t('Security operations console')}
            </p>
          </div>
        </div>

        {/* First-run setup heading (no admin exists yet) */}
        {setupRequired && (
          <div className="text-center space-y-1">
            <h2 className="text-base font-bold text-slate-900 dark:text-white">{t('Create your administrator account')}</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t('No administrator exists yet. Create the first one to finish setting up this console. This screen closes permanently once the account is created.')}
            </p>
          </div>
        )}

        {/* Tab Selector */}
        {!setupRequired && setupRequired !== null && resetMode === 'none' && !verifyMode && (
        <div className="flex bg-slate-100 dark:bg-slate-950 p-1 rounded-xl border border-slate-200 dark:border-slate-800">
          <button
            type="button"
            onClick={() => { setIsSignUp(false); setIsInvite(false); setLdapMode(false); setError(null); }}
            className={`flex-1 py-2 px-1 text-[11px] sm:text-xs font-bold rounded-lg transition-all ${!isSignUp ? 'bg-indigo-600 text-white shadow-md' : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'}`}
          >
            {t('Operator Sign In')}
          </button>
          <button
            type="button"
            onClick={() => { setIsSignUp(true); setIsInvite(false); setLdapMode(false); setError(null); }}
            className={`flex-1 py-2 px-1 text-[11px] sm:text-xs font-bold rounded-lg transition-all ${isSignUp ? 'bg-indigo-600 text-white shadow-md' : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'}`}
          >
            {t('Register Account')}
          </button>
          <button
            type="button"
            onClick={() => { setIsInvite(true); setLdapMode(false); setError(null); }}
            className={`flex-1 py-2 px-1 text-[11px] sm:text-xs font-bold rounded-lg transition-all ${isInvite ? 'bg-indigo-600 text-white shadow-md' : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'}`}
          >
            {t('Accept Invite')}
          </button>
        </div>
        )}

        {/* Error Alert */}
        {error && (
          <div role="alert" className="p-3 bg-red-50 dark:bg-red-950/60 border border-red-200 dark:border-red-500/30 rounded-xl flex items-start space-x-2 text-red-700 dark:text-red-300 text-xs">
            <AlertCircle size={16} className="shrink-0 mt-0.5 text-red-500 dark:text-red-400" />
            <span>{error}</span>
          </div>
        )}

        {notice && (
          <div role="status" className="p-3 bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-500/30 rounded-xl flex items-start space-x-2 text-emerald-700 dark:text-emerald-300 text-xs">
            <Check size={16} className="shrink-0 mt-0.5 text-emerald-500 dark:text-emerald-400" />
            <span>{notice}</span>
          </div>
        )}

        {/* Auth Form */}
        <form onSubmit={handleSubmit} className="space-y-4">
          {verifyMode && (
            <>
              <div className="text-center space-y-1">
                <h2 className="text-base font-bold text-slate-900 dark:text-white">{t('Verify your email')}</h2>
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t('Confirm the verification token from your email to prove this address belongs to you.')}
                </p>
              </div>
              <div>
                <label htmlFor="login-verify-token" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Verification Token')}</label>
                <input
                  id="login-verify-token" type="text" required
                  value={verifyToken} onChange={(e) => setVerifyToken(e.target.value)}
                  placeholder={t('Paste the token from your verification email.')}
                  className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl px-4 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500"
                />
              </div>
            </>
          )}
          {resetMode !== 'none' && (
            <div className="text-center space-y-1">
              <h2 className="text-base font-bold text-slate-900 dark:text-white">{t('Reset your password')}</h2>
              {resetMode === 'request' && (
                <p className="text-xs text-slate-500 dark:text-slate-400">
                  {t('Enter your username or email and we will email a single-use reset link if email delivery is configured.')}
                </p>
              )}
            </div>
          )}
          {resetMode === 'request' && (
            <div>
              <label htmlFor="login-email" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Username or Email')}</label>
              <div className="relative">
                <Mail size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
                <input
                  id="login-email" type="text" autoComplete="username" required
                  value={email} onChange={(e) => setEmail(e.target.value)}
                  placeholder={t('operator or operator@company.com')}
                  className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                />
              </div>
            </div>
          )}
          {resetMode === 'confirm' && (
            <>
              <div>
                <label htmlFor="login-reset-token" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Reset Token')}</label>
                <input
                  id="login-reset-token" type="text" required
                  value={resetToken} onChange={(e) => setResetToken(e.target.value)}
                  placeholder={t('Paste the token from your reset email.')}
                  className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl px-4 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500"
                />
              </div>
              <div>
                <label htmlFor="login-password" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('New Password')}</label>
                <div className="relative">
                  <Lock size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
                  <input
                    id="login-password" type={showPassword ? 'text' : 'password'} autoComplete="new-password" required
                    value={password} onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••••••" className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-11 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                  />
                {passwordToggle}
                </div>
              </div>
              <div>
                <label htmlFor="login-confirm-password" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Confirm Password')}</label>
                <div className="relative">
                  <Lock size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
                  <input
                    id="login-confirm-password" type={showPassword ? 'text' : 'password'} autoComplete="new-password" required
                    value={confirmPassword} onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="••••••••••••" className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-11 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                  />
                {passwordToggle}
                </div>
              </div>
            </>
          )}
          {resetMode === 'none' && !verifyMode && (setupRequired || isSignUp || isInvite) && (
            <div>
              <label htmlFor="login-name" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Full Name / Operator ID')}</label>
              <div className="relative">
                <User size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
                <input
                  id="login-name"
                  type="text"
                  autoComplete="name"
                  required={!setupRequired}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder={t('e.g. SOC Analyst')}
                  className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                />
              </div>
            </div>
          )}

          {resetMode === 'none' && !verifyMode && (isInvite ? (
            <div>
              <label htmlFor="login-invite-token" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Invite Token')}</label>
              <input
                id="login-invite-token"
                type="text"
                required
                value={inviteToken}
                onChange={(e) => setInviteToken(e.target.value)}
                placeholder="eoh_inv_…"
                className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl px-4 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500"
              />
            </div>
          ) : (
          <div>
            <label htmlFor="login-email" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{ldapMode ? t('Directory Username or Email') : (setupRequired || isSignUp) ? t('Email Address') : t('Username or Email')}</label>
            <div className="relative">
              <Mail size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
              <input
                id="login-email"
                type={(setupRequired || isSignUp) && !ldapMode ? 'email' : 'text'}
                autoComplete={(setupRequired || isSignUp) && !ldapMode ? 'email' : 'username'}
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder={(setupRequired || isSignUp) && !ldapMode ? t('operator@company.com') : t('operator or operator@company.com')}
                className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
              />
            </div>
          </div>

          ))}
          {resetMode === 'none' && !verifyMode && (
          <div>
            <label htmlFor="login-password" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Password')}</label>
            <div className="relative">
              <Lock size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
              <input
                id="login-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete={(setupRequired || isSignUp || isInvite) ? 'new-password' : 'current-password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-11 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
              />
            {passwordToggle}
            </div>
          </div>
          )}
          {resetMode === 'none' && !verifyMode && mfaRequired && !setupRequired && !isInvite && !isSignUp && (
            <div>
              <label htmlFor="login-mfa-code" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Authenticator Code')}</label>
              <div className="relative">
                <Shield size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
                <input
                  id="login-mfa-code"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  autoFocus
                  value={mfaCode}
                  onChange={(e) => setMfaCode(e.target.value.replace(/[^0-9]/g, '').slice(0, 8))}
                  placeholder="123456"
                  className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-4 py-2.5 text-sm tracking-[0.3em] text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                />
              </div>
            </div>
          )}

          {resetMode === 'none' && !verifyMode && setupRequired && (
            <>
              <div>
                <label htmlFor="login-confirm-password" className="block text-xs font-semibold text-slate-700 dark:text-slate-300 uppercase tracking-wider mb-1.5">{t('Confirm Password')}</label>
                <div className="relative">
                  <Lock size={16} className="absolute left-3.5 top-3 text-slate-400 dark:text-slate-500" />
                  <input
                    id="login-confirm-password"
                    type={showPassword ? 'text' : 'password'}
                    autoComplete="new-password"
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 rounded-xl pl-10 pr-11 py-2.5 text-base sm:text-sm text-slate-900 dark:text-white focus:outline-none focus:border-indigo-500 focus:ring-1 focus:ring-indigo-500 transition-colors"
                  />
                {passwordToggle}
                </div>
              </div>
              <ul className="space-y-1 text-xs">
                {setupChecks.map((c) => (
                  <li key={c.label} className={`flex items-center gap-1.5 ${c.ok ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500 dark:text-slate-400'}`}>
                    <Check size={13} className={c.ok ? '' : 'opacity-30'} />
                    <span>{c.label}</span>
                  </li>
                ))}
              </ul>
              <TermsBlock />
              <label className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300 cursor-pointer">
                <input type="checkbox" checked={termsAccepted}
                  onChange={(e) => setTermsAccepted(e.target.checked)}
                  className="mt-0.5" />
                <span>{t('I have read and accept the Eyeofhorus Terms & Conditions and proprietary license (paid per endpoint; 2-month free trial where issued).')}</span>
              </label>
            </>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full bg-indigo-600 hover:bg-indigo-500 text-white font-bold py-3 px-4 rounded-xl shadow-lg shadow-indigo-600/30 flex items-center justify-center transition-all hover:scale-[1.01] active:scale-[0.99] disabled:opacity-50 text-sm"
            style={branding.primaryColor !== 'indigo' ? { backgroundColor: accent } : undefined}
          >
            {loading ? (
              <Loader2 size={18} className="animate-spin" />
            ) : (
              <>
                <span>{verifyMode ? t('Verify email') : resetMode === 'request' ? t('Send reset link') : resetMode === 'confirm' ? t('Set new password') : setupRequired ? t('Create Administrator & Sign In') : isInvite ? t('Accept Invite & Sign In') : isSignUp ? t('Create Operator Account') : ldapMode ? `${t('Sign in with')} ${ldap.providerName || 'LDAP'}` : t('Authenticate & Access Horus Console')}</span>
                <ArrowRight size={16} className="ml-2" />
              </>
            )}
          </button>
        </form>

        {resetMode === 'none' && !verifyMode && !setupRequired && !isSignUp && !isInvite && !ldapMode && (
          <button
            type="button"
            onClick={() => { setResetMode('request'); setError(null); setNotice(null); }}
            className="w-full text-center text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline"
          >
            {t('Forgot password?')}
          </button>
        )}
        {resetMode === 'request' && (
          <button
            type="button"
            onClick={() => { setResetMode('confirm'); setError(null); setNotice(null); }}
            className="w-full text-center text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline"
          >
            {t('I have a reset token')}
          </button>
        )}
        {resetMode === 'none' && !verifyMode && !setupRequired && (
          <button
            type="button"
            onClick={() => { setVerifyMode(true); setError(null); setNotice(null); }}
            className="w-full text-center text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline"
          >
            {t('Verify email')}
          </button>
        )}
        {(resetMode !== 'none' || verifyMode) && (
          <button
            type="button"
            onClick={() => { setResetMode('none'); setVerifyMode(false); setError(null); setNotice(null); }}
            className="w-full text-center text-xs font-semibold text-slate-500 dark:text-slate-400 hover:underline"
          >
            {t('Back to sign in')}
          </button>
        )}

        {saml.configured && !isInvite && !setupRequired && resetMode === 'none' && !verifyMode && (
          <button
            type="button"
            disabled={loading}
            onClick={() => { window.location.href = '/api/auth/saml/start'; }}
            className="w-full bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 hover:border-indigo-500 text-slate-900 dark:text-white font-bold py-3 px-4 rounded-xl flex items-center justify-center transition-all disabled:opacity-50 text-sm"
          >
            <Shield size={16} className="mr-2 text-indigo-500" />
            <span>{t('Sign in with')} {saml.providerName || 'SAML SSO'}</span>
          </button>
        )}

        {oidc.configured && !isInvite && !setupRequired && resetMode === 'none' && !verifyMode && (
          <button
            type="button"
            disabled={loading}
            onClick={() => { window.location.href = '/api/auth/oidc/start'; }}
            className="w-full bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 hover:border-indigo-500 text-slate-900 dark:text-white font-bold py-3 px-4 rounded-xl flex items-center justify-center transition-all disabled:opacity-50 text-sm"
          >
            <Shield size={16} className="mr-2 text-indigo-500" />
            <span>{t('Sign in with')} {oidc.providerName || 'SSO'}</span>
          </button>
        )}

        {ldap.configured && !isInvite && !isSignUp && !setupRequired && resetMode === 'none' && !verifyMode && (
          <button
            type="button"
            disabled={loading}
            onClick={() => { setLdapMode(!ldapMode); setError(null); }}
            className="w-full bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 hover:border-indigo-500 text-slate-900 dark:text-white font-bold py-3 px-4 rounded-xl flex items-center justify-center transition-all disabled:opacity-50 text-sm"
          >
            <Shield size={16} className="mr-2 text-indigo-500" />
            <span>{ldapMode ? t('Use local account') : `${t('Sign in with')} ${ldap.providerName || 'LDAP'}`}</span>
          </button>
        )}

        {!setupRequired && resetMode === 'none' && !verifyMode && <TermsBlock />}

        {/* Footer info */}
        {!branding.hidePoweredBy && (
          <div className="pt-2 text-center text-[11px] text-slate-500 flex items-center justify-center space-x-1">
            <Shield size={12} className="text-amber-500 dark:text-amber-400" />
            <span>{t('Cyverax Eye of Horus')}</span>
          </div>
        )}
      </div>
    </div>
  );
};

export default LoginView;

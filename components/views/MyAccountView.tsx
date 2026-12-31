import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Server, CheckCircle, ShieldCheck, KeyRound, Clock, Building2 } from 'lucide-react';
import { PageHeader, Card, LoadingState, EmptyState } from '../UI';
import { t } from '../../services/i18n';
import { api } from '../../services/api';
import QRCode from 'qrcode';

interface MyAccountViewProps {
  currentUser?: { email: string; name: string; uid?: string } | null;
}

const inputCls = 'w-full px-3.5 py-2 bg-slate-50 dark:bg-gray-950 border border-slate-200 dark:border-gray-800 rounded-xl text-sm focus:outline-none focus:border-indigo-500';
const btnCls = 'px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white rounded-xl text-xs font-bold disabled:opacity-50';
const ghostCls = 'px-4 py-2 bg-slate-100 dark:bg-gray-800 hover:bg-slate-200 dark:hover:bg-gray-700 text-slate-700 dark:text-gray-200 rounded-xl text-xs font-bold disabled:opacity-50';
const labelCls = 'block text-[10px] font-mono font-bold uppercase text-slate-400 dark:text-gray-500 mb-1';

export const MyAccountView: React.FC<MyAccountViewProps> = ({ currentUser }) => {
  const [account, setAccount] = useState<any>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [displayName, setDisplayName] = useState('');
  const [pw, setPw] = useState({ current: '', next: '', confirm: '' });
  const [mfaPw, setMfaPw] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [mfaSecret, setMfaSecret] = useState<{ secret: string; otpauthUrl: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [savedCodes, setSavedCodes] = useState(false);

  const load = useCallback(async () => {
    try {
      const data = await api.getAccount();
      setAccount(data);
      setDisplayName(data?.user?.name || '');
      setLoadError(null);
    } catch (e: any) {
      setLoadError(e?.message || 'Could not load account details.');
    }
  }, []);
  useEffect(() => { load(); }, [load]);
  // Phase 63: render the QR as inline SVG modules, synchronously and
  // locally. The old async canvas/data-URL path could leave only the
  // secret text on screen when canvas or data: images were blocked;
  // inline SVG always paints. The secret never leaves the browser.
  const qrSvg = useMemo(() => {
    if (!mfaSecret?.otpauthUrl) return null;
    try {
      const qr = QRCode.create(mfaSecret.otpauthUrl, { errorCorrectionLevel: 'M' });
      const size = qr.modules.size, data = qr.modules.data, quiet = 2;
      let d = '';
      for (let y = 0; y < size; y++) for (let x = 0; x < size; x++)
        if (data[y * size + x]) d += `M${x + quiet} ${y + quiet}h1v1h-1z`;
      return { viewBox: `0 0 ${size + quiet * 2} ${size + quiet * 2}`, d };
    } catch { return null; }
  }, [mfaSecret]);

  const name = account?.user?.name || currentUser?.name ||
    (currentUser?.email ? currentUser.email.split('@')[0] : t('No data yet'));
  const email = account?.user?.email || currentUser?.email || t('No data yet');
  const user = account?.user || {};
  const fmt = (iso?: string) => iso ? new Date(iso).toLocaleString() : t('No data yet');

  const run = async (fn: () => Promise<string>) => {
    setBusy(true); setError(null); setNotice(null);
    try { setNotice(await fn()); await load(); }
    catch (e: any) { setError(e?.message || 'Request failed.'); }
    finally { setBusy(false); }
  };

  const saveName = () => run(async () => {
    await api.updateProfile(displayName.trim());
    return t('Display name saved.');
  });

  const changePassword = () => run(async () => {
    if (pw.next.length < 8) throw new Error(t('New password must be at least 8 characters long.'));
    if (pw.next !== pw.confirm) throw new Error(t('New passwords do not match.'));
    const r = await api.changePassword(pw.current, pw.next);
    // Phase 57: fresh session arrives as the HttpOnly cookie.
    void r;
    setPw({ current: '', next: '', confirm: '' });
    return t('Password changed. All other sessions were revoked.');
  });

  const enrollMfa = () => run(async () => {
    const r = await api.mfaEnroll(mfaPw, user.mfaEnabled ? mfaCode : undefined);
    setMfaSecret({ secret: r.secret, otpauthUrl: r.otpauthUrl });
    setMfaCode('');
    return t('Scan the QR code with your authenticator app, then confirm with a code.');
  });

  const confirmMfa = () => run(async () => {
    const r = await api.mfaConfirm(mfaCode);
    if (Array.isArray(r?.recoveryCodes)) { setRecoveryCodes(r.recoveryCodes); setSavedCodes(false); }
    // Phase 57: fresh session arrives as the HttpOnly cookie.
    void r;
    setMfaSecret(null); setMfaPw(''); setMfaCode('');
    if (user.mfaEnrollmentRequired) {
      // Restricted admin session lifts now; reload to refresh flags.
      setTimeout(() => window.location.reload(), 600);
    }
    return t('MFA enabled. Save your recovery codes below — they are shown once.');
  });

  const disableMfa = () => run(async () => {
    const r = await api.mfaDisable(mfaPw, mfaCode);
    // Phase 57: fresh session arrives as the HttpOnly cookie.
    void r;
    setMfaPw(''); setMfaCode('');
    return t('MFA disabled. All other sessions were revoked.');
  });

  const regenerateCodes = () => run(async () => {
    const r = await api.mfaRegenerateRecoveryCodes(mfaPw, mfaCode);
    if (Array.isArray(r?.recoveryCodes)) { setRecoveryCodes(r.recoveryCodes); setSavedCodes(false); }
    setMfaPw(''); setMfaCode('');
    return t('New recovery codes issued. Old codes no longer work — save these now.');
  });

  const resendVerification = () => run(async () => {
    const r = await api.requestEmailVerification();
    // Server message is honest about SMTP not being configured.
    return r?.message || t('Verification email sent. The link expires in 24 hours.');
  });

  if (!account && !loadError) {
    return (
      <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
        <PageHeader title="My Account" />
        <Card className="border border-slate-200 dark:border-gray-800">
          <LoadingState label={t('Loading your account…')} />
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto w-full max-w-[1500px] space-y-5 p-5 md:p-7">
      <PageHeader title="My Account" />

      {loadError && (
        <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-200">{loadError}</div>
      )}
      {notice && (
        <div className="p-4 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800 rounded-2xl text-xs font-semibold text-emerald-800 dark:text-emerald-200">{notice}</div>
      )}
      {error && (
        <div className="p-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800 rounded-2xl text-xs font-semibold text-red-800 dark:text-red-200">{error}</div>
      )}

      {user.mfaEnrollmentRequired && (
        <div role="alert" className="p-4 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 rounded-2xl text-xs font-semibold text-amber-800 dark:text-amber-200">
          {t('Administrator two-factor authentication is required. Enroll an authenticator app below to unlock the full console.')}
        </div>
      )}
      {account && !user.emailVerified && user.emailVerification?.smtpConfigured && (
        <div className="p-4 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800 rounded-2xl text-xs font-semibold text-amber-800 dark:text-amber-200 flex flex-wrap items-center gap-3">
          <span>{t('Your email address is not verified yet.')}</span>
          <button className={ghostCls} disabled={busy} onClick={resendVerification}>
            {t('Send verification email')}
          </button>
        </div>
      )}
      {account && !user.emailVerified && !user.emailVerification?.smtpConfigured && (
        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('Email not verified — configure SMTP in Integrations > Email to send a verification email. This does not block sign-in.')}
        </p>
      )}
      {account && user.emailVerified && (
        <div className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">
          {t('Email address verified.')}
        </div>
      )}

      {/* Profile Overview Card */}
      <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-6 pb-6 border-b border-slate-100 dark:border-gray-800">
          <div className="flex items-center space-x-4">
            <div className="w-16 h-16 rounded-2xl bg-gradient-to-tr from-amber-500 via-indigo-600 to-purple-600 flex items-center justify-center text-white font-black text-2xl shadow-xl">
              {name.split(' ').map((n: string) => n[0]).join('').substring(0, 2).toUpperCase()}
            </div>
            <div>
              <h2 className="text-xl font-black text-slate-900 dark:text-white">{name}</h2>
              <p className="text-sm font-mono text-slate-500 dark:text-gray-400 mt-0.5">{email}</p>
            </div>
          </div>

          <div className="flex items-center space-x-3">
            <div className="bg-slate-100 dark:bg-gray-800/80 p-3 rounded-2xl border border-slate-200 dark:border-gray-700 text-center min-w-[120px]">
              <div className="text-[10px] uppercase font-mono font-bold text-slate-400 dark:text-gray-400">{t('Role')}</div>
              <div className="text-sm font-extrabold text-slate-900 dark:text-white mt-0.5">
                {user.roleName || user.role || t('No data yet')}
              </div>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
            <div className="text-slate-400 dark:text-gray-500 font-mono font-bold uppercase text-[10px] mb-1">{t('Organization')}</div>
            <div className="font-bold text-slate-900 dark:text-white text-sm flex items-center gap-1.5">
              <Building2 size={14} className="text-indigo-500" />
              {(account?.instances || []).map((i: any) => i.name).join(', ') || t('No data yet')}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-gray-400 mt-1">
              {t('Current instance:')} {account?.currentInstance || t('No data yet')}
            </div>
          </div>
          <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
            <div className="text-slate-400 dark:text-gray-500 font-mono font-bold uppercase text-[10px] mb-1">{t('Authentication')}</div>
            <div className="font-bold text-slate-900 dark:text-white text-sm flex items-center gap-1.5">
              <CheckCircle size={14} className="text-emerald-500" /> {t('Local account')}
              {user.mfaEnabled ? ` · ${t('MFA on')}` : ` · ${t('MFA off')}`}
            </div>
            <div className="text-[11px] text-slate-500 dark:text-gray-400 mt-1">
              SSO: OIDC {account?.sso?.oidcConfigured ? t('configured') : t('not configured')} ·
              SAML {account?.sso?.samlConfigured ? t('configured') : t('not configured')}
            </div>
          </div>
          <div className="p-4 bg-slate-50 dark:bg-gray-900/60 rounded-2xl border border-slate-200 dark:border-gray-800">
            <div className="text-slate-400 dark:text-gray-500 font-mono font-bold uppercase text-[10px] mb-1">{t('Account created')}</div>
            <div className="font-bold text-slate-900 dark:text-white text-sm">{fmt(user.createdAt)}</div>
            <div className="text-[11px] text-slate-500 dark:text-gray-400 mt-1 flex items-center gap-1">
              <Clock size={12} /> {t('Session expires:')} {fmt(account?.session?.expiresAt)}
            </div>
          </div>
        </div>

        <div>
          <div className={labelCls}>{t('Access policies granted to your role')}</div>
          <div className="flex flex-wrap gap-2">
            {(user.permissions || []).map((p: string) => (
              <span key={p} className="px-2.5 py-1 bg-indigo-50 dark:bg-indigo-950 text-indigo-600 dark:text-indigo-300 rounded-lg text-[11px] font-mono font-bold">{p}</span>
            ))}
            {!(user.permissions || []).length && <span className="text-xs text-slate-500">{t('No permissions granted')}</span>}
          </div>
        </div>
      </Card>

      {/* Profile + password */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-4">
          <div className="font-black text-lg text-slate-900 dark:text-white">{t('Profile')}</div>
          <div>
            <label className={labelCls}>{t('Display name')}</label>
            <input className={inputCls} value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
          </div>
          <button className={btnCls} disabled={busy || !displayName.trim()} onClick={saveName}>{t('Save display name')}</button>
          <div className="text-[11px] text-slate-500 dark:text-gray-400">
            {t('Email and role are managed by an administrator.')}
          </div>
        </Card>

        <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-4">
          <div className="font-black text-lg text-slate-900 dark:text-white flex items-center gap-2">
            <KeyRound size={18} className="text-indigo-500" /> {t('Change password')}
          </div>
          <div>
            <label className={labelCls}>{t('Current password')}</label>
            <input type="password" className={inputCls} value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} />
          </div>
          <div>
            <label className={labelCls}>{t('New password (min 8 characters)')}</label>
            <input type="password" className={inputCls} value={pw.next} onChange={(e) => setPw({ ...pw, next: e.target.value })} />
          </div>
          <div>
            <label className={labelCls}>{t('Confirm new password')}</label>
            <input type="password" className={inputCls} value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} />
          </div>
          <button className={btnCls} disabled={busy || !pw.current || !pw.next} onClick={changePassword}>{t('Change password')}</button>
        </Card>
      </div>

      {/* MFA */}
      <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-4">
        <div className="font-black text-lg text-slate-900 dark:text-white flex items-center gap-2">
          <ShieldCheck size={18} className="text-emerald-500" /> {t('Multi-factor authentication (TOTP)')}
        </div>
        <p className="text-xs text-slate-600 dark:text-gray-300">
          {user.mfaEnabled
            ? t('MFA is enabled: password sign-in requires an authenticator code. Replacing or disabling it requires your password and a current code.')
            : t('MFA is not enabled. Enroll an authenticator app to require a code at password sign-in.')}
        </p>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className={labelCls}>{t('Current password')}</label>
            <input type="password" className={inputCls} value={mfaPw} onChange={(e) => setMfaPw(e.target.value)} />
          </div>
          <div>
            <label className={labelCls}>{t('Authenticator code')}</label>
            <input className={inputCls} inputMode="numeric" autoComplete="one-time-code" value={mfaCode} onChange={(e) => setMfaCode(e.target.value)} placeholder="123456" />
          </div>
        </div>
        <ol className="list-decimal space-y-1 pl-5 text-xs text-slate-600 dark:text-gray-300">
          <li>{t('Enter your current password below, then Enroll authenticator.')}</li>
          <li>{t('Scan the QR code with your authenticator app.')}</li>
          <li>{t('Enter the 6-digit code from the app.')}</li>
          <li>{t('Confirm and enable MFA.')}</li>
          <li>{t('Save the recovery codes shown once after confirming.')}</li>
        </ol>
        {mfaSecret && (
          <div className="flex flex-col items-center gap-4 rounded-[20px] border border-[var(--eoh-hairline)] bg-white/70 p-5 text-center dark:bg-white/[0.07]">
            <p className="text-sm font-bold text-slate-800 dark:text-slate-100">{t('Scan this QR code with your authenticator app')}</p>
            {qrSvg
              ? <svg role="img" aria-label={t('Scan this QR code with your authenticator app')}
                  viewBox={qrSvg.viewBox} width={240} height={240}
                  className="rounded-2xl bg-white p-2" shapeRendering="crispEdges">
                  <rect width="100%" height="100%" fill="#ffffff" />
                  <path d={qrSvg.d} fill="#000000" />
                </svg>
              : <p className="text-xs text-slate-500">{t('QR unavailable — use the manual key below.')}</p>}
            <p className="max-w-md text-xs text-slate-500 dark:text-slate-400">
              {t('Then enter the 6-digit code from the app above and confirm. Starting enrollment again generates a brand-new QR code and the previous one stops working.')}
            </p>
            <details className="w-full max-w-md text-left">
              <summary className="cursor-pointer text-center text-xs font-semibold text-[#007aff]">
                {t("Can't scan? Show the manual key")}
              </summary>
              <div className="mt-3 space-y-2 rounded-2xl bg-slate-100/80 p-4 text-xs dark:bg-black/30">
                <p className="text-slate-500 dark:text-slate-400">{t('Enter this manual key in the app instead:')}</p>
                <p className="break-all font-mono text-sm font-bold tracking-wider">
                  {mfaSecret.secret.replace(/(.{4})/g, '$1 ').trim()}</p>
                <button type="button" className={ghostCls}
                  onClick={() => navigator.clipboard?.writeText(mfaSecret.secret)}>
                  {t('Copy manual key')}</button>
                <p className="break-all font-mono text-[11px] text-slate-500">{mfaSecret.otpauthUrl}</p>
              </div>
            </details>
          </div>
        )}
        {recoveryCodes.length > 0 && (
          <div className="space-y-3 rounded-[20px] border border-amber-200 bg-amber-50 p-5 dark:border-amber-800 dark:bg-amber-950/40">
            <p className="text-sm font-bold text-amber-900 dark:text-amber-100">
              {t('Save these recovery codes now — shown once. Each code works once if you lose your authenticator.')}</p>
            <div className="grid grid-cols-2 gap-2 font-mono text-sm font-bold sm:grid-cols-5">
              {recoveryCodes.map((c) => <span key={c} className="rounded-lg bg-white/80 px-2 py-1 text-center dark:bg-black/30">{c}</span>)}
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <button type="button" className={ghostCls}
                onClick={() => navigator.clipboard?.writeText(recoveryCodes.join('\n'))}>
                {t('Copy codes')}</button>
              <button type="button" className={ghostCls} onClick={() => {
                const url = URL.createObjectURL(new Blob([recoveryCodes.join('\n')], { type: 'text/plain' }));
                const a = document.createElement('a');
                a.href = url; a.download = 'eyeofhorus-recovery-codes.txt'; a.click();
                URL.revokeObjectURL(url);
              }}>{t('Download .txt')}</button>
              <label className="flex items-center gap-2 text-xs font-semibold">
                <input type="checkbox" checked={savedCodes} onChange={(e) => setSavedCodes(e.target.checked)} />
                {t('I saved these codes')}</label>
              <button type="button" className={btnCls} disabled={!savedCodes}
                onClick={() => setRecoveryCodes([])}>{t('Done')}</button>
            </div>
          </div>
        )}
        {user.mfaEnabled && typeof user.recoveryCodesRemaining === 'number' && (
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {user.recoveryCodesRemaining} {t('recovery code(s) remaining.')}</p>
        )}
        <div className="flex flex-wrap gap-2">
          {!mfaSecret && (
            <button className={btnCls} disabled={busy || !mfaPw} onClick={enrollMfa}>
              {user.mfaEnabled ? t('Replace authenticator') : t('Enroll authenticator')}
            </button>
          )}
          {mfaSecret && (
            <button className={btnCls} disabled={busy || !mfaCode} onClick={confirmMfa}>{t('Confirm and enable MFA')}</button>
          )}
          {mfaSecret && !user.mfaEnabled && (
            <button className={ghostCls} disabled={busy || !mfaPw} onClick={enrollMfa}>
              {t('Generate a new QR code (old one stops working)')}</button>
          )}
          {user.mfaEnabled && !mfaSecret && (
            <button className={ghostCls} disabled={busy || !mfaPw || !mfaCode} onClick={disableMfa}>{t('Disable MFA')}</button>
          )}
          {user.mfaEnabled && !mfaSecret && (
            <button className={ghostCls} disabled={busy || !mfaPw || !mfaCode} onClick={regenerateCodes}>
              {t('Regenerate recovery codes')}</button>
          )}
        </div>
      </Card>

      {/* Membership & Subscription Details Banner */}
      <Card className="border border-slate-200 dark:border-gray-800 p-6 space-y-6 shadow-xl relative overflow-hidden">
        <div>
          <div className="font-black text-lg text-slate-900 dark:text-white">{t('Membership')}</div>
          <p className="text-xs text-slate-600 dark:text-gray-300 font-medium mt-1">
            {t('Suite licensing is per instance; see the Suites view for this instance plan and endpoint usage.')}
          </p>
        </div>

        <div className="space-y-2 p-4 bg-white/80 dark:bg-gray-950/80 rounded-2xl border border-slate-200 dark:border-gray-800 backdrop-blur-md">
          <div className="flex justify-between text-xs font-bold">
            <span className="text-slate-700 dark:text-gray-300 flex items-center gap-1.5">
              <Server size={14} className="text-indigo-500" />
              {t('Registered Agents')}
            </span>
            <span className="text-indigo-600 dark:text-indigo-400 font-mono">
              {account?.agents ? `${account.agents.total} ${t(account.agents.total === 1 ? 'agent' : 'agents')} · ${account.agents.online} ${t('online')}` : t('No data yet')}
            </span>
          </div>
          <div className="text-[11px] text-slate-500 dark:text-gray-400">
            {account?.agents?.total === 0 ? t('Connect an agent to start collecting telemetry.') : t('As returned by the server.')}
          </div>
        </div>

        <div>
          <div className={labelCls}>{t('Your recent activity')}</div>
          {(account?.recentActivity || []).length === 0 && (
            <EmptyState message={t('No recorded activity yet.')} />
          )}
          <div className="space-y-1">
            {(account?.recentActivity || []).map((a: any, i: number) => (
              <div key={i} className="flex flex-wrap gap-2 text-xs border border-slate-100 dark:border-gray-800 rounded-xl px-3 py-2">
                <span className="font-mono text-slate-500">{fmt(a.timestamp)}</span>
                <span className="font-bold text-slate-800 dark:text-gray-200">{a.action}</span>
                {a.detail && <span className="text-slate-500 truncate">{a.detail}</span>}
              </div>
            ))}
          </div>
        </div>
      </Card>
    </div>
  );
};

export default MyAccountView;

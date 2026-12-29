import React, { useEffect, useId, useRef, useState } from 'react';
import { Loader2, XCircle, ArrowLeft, CheckCircle, Info, X } from 'lucide-react';
import { TOAST_EVENT, ToastEvent } from '../services/toast';
import { t, useLanguage } from '../services/i18n';

export const LoadingSpinner: React.FC = () => {
  useLanguage();
  return (
    <div className="flex items-center justify-center h-full w-full" role="status" aria-label={t('Loading')}>
      <Loader2 className="animate-spin text-indigo-400" size={48} aria-hidden="true" />
    </div>
  );
};

// Phase 57 shared loading / empty partials: one honest presentation
// for "still loading" and "loaded, nothing here" so views stop
// hand-rolling spinners and blank panels. Same design tokens as the
// rest of the console; no layout or styling change to existing views
// that do not opt in.
export const LoadingState: React.FC<{ label?: string }> = ({ label }) => {
  useLanguage();
  return (
    <div className="flex flex-col items-center justify-center gap-3 py-10 w-full"
      role="status" aria-live="polite" aria-label={label || t('Loading')}>
      <Loader2 className="animate-spin text-indigo-400" size={28} aria-hidden="true" />
      <p className="text-xs font-semibold text-slate-500 dark:text-gray-400">
        {label || t('Loading…')}
      </p>
    </div>
  );
};

export const EmptyState: React.FC<{
  title?: string; message?: string; children?: React.ReactNode;
}> = ({ title, message, children }) => {
  useLanguage();
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-10 px-6 w-full text-center"
      role="status">
      <Info className="text-slate-400 dark:text-gray-500" size={28} aria-hidden="true" />
      <p className="text-sm font-bold text-slate-700 dark:text-gray-200">
        {title || t('Nothing here yet')}
      </p>
      {message && (
        <p className="text-xs text-slate-500 dark:text-gray-400 max-w-sm">{message}</p>
      )}
      {children}
    </div>
  );
};

export const ErrorDisplay: React.FC<{ message: string }> = ({ message }) => {
  useLanguage();
  return (
    <div role="alert" className="flex flex-col items-center justify-center h-full w-full bg-red-500/10 dark:bg-red-900/20 text-red-700 dark:text-red-300 p-8 rounded-2xl border border-red-200 dark:border-red-900/30">
      <XCircle size={48} className="mb-4 text-red-600 dark:text-red-400" />
      <h3 className="text-xl font-bold">{t('An Error Occurred')}</h3>
      <p className="text-sm mt-1">{message}</p>
    </div>
  );
};

export const PageHeader: React.FC<{ title: string; children?: React.ReactNode }> = ({ title, children }) => {
  useLanguage();
  return (
    <div className="flex items-center justify-between mb-6">
      <h1 className="text-2xl md:text-3xl font-extrabold text-slate-900 dark:text-white tracking-tight">{t(title)}</h1>
      <div>{children}</div>
    </div>
  );
};

export const Card: React.FC<{ children: React.ReactNode; className?: string }> = ({ children, className = '' }) => (
  <div className={`bg-white dark:bg-gray-800/90 text-slate-900 dark:text-gray-100 rounded-2xl shadow-sm border border-slate-200/80 dark:border-gray-800 p-6 ${className}`}>
    {children}
  </div>
);

interface ModalProps {
  isOpen: boolean;
  onClose: () => void;
  title: string;
  children: React.ReactNode;
}

export const Modal: React.FC<ModalProps> = ({ isOpen, onClose, title, children }) => {
  useLanguage();
  const titleId = useId();
  const closeRef = useRef<HTMLButtonElement>(null);
  const previouslyFocused = useRef<Element | null>(null);
  useEffect(() => {
    if (!isOpen) return;
    previouslyFocused.current = document.activeElement;
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      (previouslyFocused.current as HTMLElement | null)?.focus?.();
    };
  }, [isOpen, onClose]);
  if (!isOpen) return null;
  return (
    <div className="fixed inset-0 bg-slate-900/50 dark:bg-black/70 backdrop-blur-xs z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div role="dialog" aria-modal="true" aria-labelledby={titleId}
        className="bg-white dark:bg-gray-900 text-slate-900 dark:text-gray-100 rounded-2xl shadow-2xl border border-slate-200 dark:border-gray-800 w-full max-w-md p-6" onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-100 dark:border-gray-800">
          <h2 id={titleId} className="text-lg font-bold text-slate-900 dark:text-white">{t(title)}</h2>
          <button ref={closeRef} onClick={onClose} aria-label={t('Close')}
            className="text-slate-400 hover:text-slate-700 dark:text-gray-400 dark:hover:text-white text-2xl leading-none">&times;</button>
        </div>
        {children}
      </div>
    </div>
  );
};

export const BackButton: React.FC<{ onClick: () => void }> = ({ onClick }) => {
  useLanguage();
  return (
    <button onClick={onClick} aria-label={t('Back')} className="mr-3 p-2 rounded-xl bg-slate-100 dark:bg-gray-800 hover:bg-slate-200 dark:hover:bg-gray-700 transition-colors">
        <ArrowLeft size={18} className="text-slate-700 dark:text-gray-200" aria-hidden="true" />
    </button>
  );
};

// Honest-result toasts (see services/toast.ts). Fixed overlay; does not
// alter the console layout/design.
interface ToastItem extends ToastEvent {
  id: number;
}

export const ToastViewport: React.FC = () => {
  useLanguage();
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  useEffect(() => {
    let nextId = 1;
    const onToast = (e: Event) => {
      const detail = (e as CustomEvent<ToastEvent>).detail;
      if (!detail?.message) return;
      const id = nextId++;
      setToasts((prev) => [...prev.slice(-4), { ...detail, id }]);
      setTimeout(() => setToasts((prev) => prev.filter((toast) => toast.id !== id)), 7000);
    };
    window.addEventListener(TOAST_EVENT, onToast);
    return () => window.removeEventListener(TOAST_EVENT, onToast);
  }, []);

  if (toasts.length === 0) return null;
  return (
    <div className="fixed bottom-4 right-4 z-[100] flex flex-col gap-2 max-w-sm w-[calc(100vw-2rem)]" role="status" aria-live="polite">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={`flex items-start gap-2.5 p-3.5 rounded-2xl border shadow-2xl text-xs font-semibold ${
            toast.kind === 'error'
              ? 'bg-red-50 dark:bg-red-950/90 border-red-300 dark:border-red-500/40 text-red-800 dark:text-red-200'
              : toast.kind === 'success'
                ? 'bg-emerald-50 dark:bg-emerald-950/90 border-emerald-300 dark:border-emerald-500/40 text-emerald-800 dark:text-emerald-200'
                : 'bg-white dark:bg-gray-900 border-slate-300 dark:border-gray-700 text-slate-800 dark:text-gray-200'
          }`}
        >
          {toast.kind === 'error'
            ? <XCircle size={16} className="shrink-0 mt-0.5" />
            : toast.kind === 'success'
              ? <CheckCircle size={16} className="shrink-0 mt-0.5" />
              : <Info size={16} className="shrink-0 mt-0.5" />}
          <span className="flex-1">{t(toast.message)}</span>
          <button
            onClick={() => setToasts((prev) => prev.filter((item) => item.id !== toast.id))}
            className="shrink-0 opacity-60 hover:opacity-100"
            aria-label={t('Dismiss')}
          >
            <X size={14} />
          </button>
        </div>
      ))}
    </div>
  );
};

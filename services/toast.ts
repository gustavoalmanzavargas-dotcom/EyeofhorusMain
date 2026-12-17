// Global result toasts. Every mutating API action surfaces its honest
// result here (see authFetch in services/api.ts): the server's own
// success/error message when it sends one, never a fabricated claim.
// Views may also call notify() directly for local-only outcomes.
export type ToastKind = 'success' | 'error' | 'info';

export interface ToastEvent {
  kind: ToastKind;
  message: string;
}

export const TOAST_EVENT = 'eoh:toast';

export function notify(kind: ToastKind, message: string) {
  if (!message) return;
  window.dispatchEvent(new CustomEvent<ToastEvent>(TOAST_EVENT, { detail: { kind, message } }));
}

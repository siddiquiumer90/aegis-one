import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react';
import { severityStyle } from '../lib/utils';
import { errorMessage } from '../lib/api';

export function Card({ title, children, action }: { title?: string; children: ReactNode; action?: ReactNode }) {
  return (
    <section className="rounded-xl border border-navy-700 bg-navy-900 p-5 shadow">
      {(title || action) && (
        <div className="mb-4 flex items-center justify-between gap-3">
          {title && <h2 className="text-base font-semibold text-slate-50">{title}</h2>}
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

type BtnProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
};

export function Button({ variant = 'primary', className = '', ...props }: BtnProps) {
  const styles: Record<string, string> = {
    primary: 'bg-cyan-500 text-navy-950 hover:bg-cyan-400 font-semibold',
    secondary: 'bg-navy-700 text-slate-50 hover:bg-navy-600 border border-navy-600',
    danger: 'bg-red-600 text-white hover:bg-red-500 font-semibold',
    ghost: 'text-cyan-300 hover:bg-navy-800',
  };
  return (
    <button
      {...props}
      className={`inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm transition disabled:cursor-not-allowed disabled:opacity-50 ${styles[variant]} ${className}`}
    />
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="mb-1 block text-sm font-medium text-slate-200">{label}</span>
      {children}
    </label>
  );
}

const inputClasses =
  'w-full rounded-lg border border-navy-600 bg-navy-850 px-3 py-2 text-sm text-slate-50 placeholder:text-slate-400';

export function Input(props: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={`${inputClasses} ${props.className ?? ''}`} />;
}

export function Select(props: SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={`${inputClasses} ${props.className ?? ''}`} />;
}

export function Textarea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={`${inputClasses} ${props.className ?? ''}`} />;
}

export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  const s = severityStyle(severity);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${s.classes}`}
    >
      <span aria-hidden="true">{s.icon}</span>
      {s.label}
    </span>
  );
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  const label = (status ?? 'UNKNOWN').replace(/_/g, ' ');
  return (
    <span className="inline-flex items-center rounded-full border border-slate-500 bg-navy-800 px-2.5 py-0.5 text-xs font-medium uppercase tracking-wide text-slate-100">
      {label}
    </span>
  );
}

export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return (
    <div role="status" className="flex items-center gap-3 py-8 text-slate-300">
      <span aria-hidden="true" className="h-5 w-5 animate-spin rounded-full border-2 border-navy-600 border-t-cyan-400" />
      {label}
    </div>
  );
}

export function EmptyState({ message }: { message: string }) {
  return <p className="py-8 text-center text-sm text-slate-300">{message}</p>;
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  return (
    <div role="alert" className="rounded-lg border border-red-400 bg-red-950 p-4 text-sm text-red-100">
      <p className="font-semibold">Could not load this data.</p>
      <p className="mt-1">{errorMessage(error)}</p>
      {onRetry && (
        <Button variant="secondary" className="mt-3" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function FormError({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <div role="alert" className="rounded-lg border border-red-400 bg-red-950 p-3 text-sm text-red-100">
      {errorMessage(error)}
    </div>
  );
}

export function PageHeader({ title, subtitle, action }: { title: string; subtitle?: string; action?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-bold text-slate-50">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-300">{subtitle}</p>}
      </div>
      {action}
    </div>
  );
}

export function Modal({
  title,
  children,
  onClose,
}: {
  title: string;
  children: ReactNode;
  onClose: () => void;
}) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4" role="dialog" aria-modal="true" aria-label={title}>
      <div className="w-full max-w-lg rounded-xl border border-navy-600 bg-navy-900 p-6 shadow-xl">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold text-slate-50">{title}</h2>
          <Button variant="ghost" onClick={onClose} aria-label="Close dialog">
            ✕
          </Button>
        </div>
        {children}
      </div>
    </div>
  );
}

/** Shows a one-time API key with a copy button. The key is never stored. */
export function ApiKeyModal({ apiKey, onClose }: { apiKey: string; onClose: () => void }) {
  return (
    <Modal title="Agent API key — shown once" onClose={onClose}>
      <p className="text-sm text-slate-200">
        Copy this key now and store it securely. It will not be shown again. If you lose it,
        rotate the key from the agent page.
      </p>
      <code className="mt-4 block break-all rounded-lg border border-navy-600 bg-navy-950 p-3 text-sm text-cyan-200">
        {apiKey}
      </code>
      <div className="mt-5 flex justify-end gap-2">
        <Button
          variant="secondary"
          onClick={() => {
            void navigator.clipboard?.writeText(apiKey);
          }}
        >
          Copy key
        </Button>
        <Button onClick={onClose}>I have saved it</Button>
      </div>
    </Modal>
  );
}

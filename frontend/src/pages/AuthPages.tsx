import { useState, type FormEvent, type ReactNode } from 'react';
import { Link, Navigate, useNavigate } from 'react-router-dom';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth';
import { Button, Field, FormError, Input } from '../components/ui';

function AuthShell({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="flex min-h-screen items-center justify-center px-4 py-10">
      <div className="w-full max-w-md rounded-2xl border border-navy-700 bg-navy-900 p-8 shadow-xl">
        <div className="mb-6 text-center">
          <span aria-hidden="true" className="mx-auto flex h-12 w-12 items-center justify-center rounded-xl bg-cyan-500 text-2xl font-bold text-navy-950">
            ⛨
          </span>
          <h1 className="mt-3 text-2xl font-bold text-slate-50">AEGIS ONE</h1>
          <p className="text-sm text-slate-300">{title}</p>
        </div>
        {children}
      </div>
    </main>
  );
}

export function LoginPage() {
  const { user, login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to="/" replace />;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await login(email.trim(), password);
      navigate('/');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Sign in to your organisation">
      <form onSubmit={submit} className="space-y-4">
        <FormError error={error} />
        <Field label="Email">
          <Input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" />
        </Field>
        <Field label="Password">
          <Input type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </Field>
        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? 'Signing in…' : 'Sign in'}
        </Button>
      </form>
      <p className="mt-4 text-center text-sm text-slate-300">
        <Link className="text-cyan-300 underline" to="/forgot-password">Forgot password?</Link>
      </p>
      <p className="mt-2 text-center text-sm text-slate-300">
        New organisation?{' '}
        <Link className="text-cyan-300 underline" to="/register">Create an account</Link>
      </p>
    </AuthShell>
  );
}

export function RegisterPage() {
  const { user, register } = useAuth();
  const navigate = useNavigate();
  const [form, setForm] = useState({ organization_name: '', full_name: '', email: '', password: '' });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (user) return <Navigate to="/" replace />;

  const set = (key: keyof typeof form) => (e: { target: { value: string } }) =>
    setForm((f) => ({ ...f, [key]: e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await register({
        organization_name: form.organization_name.trim(),
        full_name: form.full_name.trim(),
        email: form.email.trim(),
        password: form.password,
      });
      navigate('/');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Create your organisation">
      <form onSubmit={submit} className="space-y-4">
        <FormError error={error} />
        <Field label="Organisation name">
          <Input required value={form.organization_name} onChange={set('organization_name')} placeholder="Acme Security" />
        </Field>
        <Field label="Your full name">
          <Input required autoComplete="name" value={form.full_name} onChange={set('full_name')} />
        </Field>
        <Field label="Email">
          <Input type="email" required autoComplete="email" value={form.email} onChange={set('email')} placeholder="you@company.com" />
        </Field>
        <Field label="Password">
          <Input type="password" required autoComplete="new-password" minLength={8} value={form.password} onChange={set('password')} />
        </Field>
        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? 'Creating…' : 'Create account'}
        </Button>
      </form>
      <p className="mt-4 text-center text-sm text-slate-300">
        Already have an account?{' '}
        <Link className="text-cyan-300 underline" to="/login">Sign in</Link>
      </p>
    </AuthShell>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState('');
  const [error, setError] = useState<unknown>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await api<{ message?: string }>('/api/v1/auth/forgot-password', {
        method: 'POST',
        body: { email: email.trim() },
        skipRefresh: true,
      });
      setMessage(res?.message ?? 'If that email is registered, reset instructions are on the way.');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthShell title="Reset your password">
      <form onSubmit={submit} className="space-y-4">
        <FormError error={error} />
        {message && (
          <div role="status" className="rounded-lg border border-cyan-400 bg-navy-800 p-3 text-sm text-cyan-100">
            {message}
          </div>
        )}
        <Field label="Email">
          <Input type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" />
        </Field>
        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? 'Sending…' : 'Send reset instructions'}
        </Button>
      </form>
      <p className="mt-4 text-center text-sm text-slate-300">
        <Link className="text-cyan-300 underline" to="/login">Back to sign in</Link>
      </p>
    </AuthShell>
  );
}

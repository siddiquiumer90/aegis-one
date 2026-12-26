import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, normalizeList } from '../lib/api';
import { useAuth } from '../lib/auth';
import type { Policy } from '../lib/types';
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  Field,
  FormError,
  Input,
  LoadingState,
  PageHeader,
} from '../components/ui';

interface PolicyForm {
  tool_name: string;
  allowed: boolean;
  high_impact: boolean;
  description: string;
}

const EMPTY: PolicyForm = { tool_name: '', allowed: true, high_impact: false, description: '' };

export default function PoliciesPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'ADMIN';
  const queryClient = useQueryClient();
  const [form, setForm] = useState<PolicyForm>(EMPTY);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);

  const policies = useQuery({
    queryKey: ['policies'],
    queryFn: async () => normalizeList<Policy>(await api('/api/v1/policies')),
  });

  const save = useMutation({
    mutationFn: () =>
      editingId
        ? api(`/api/v1/policies/${editingId}`, { method: 'PATCH', body: form })
        : api('/api/v1/policies', { method: 'POST', body: form }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['policies'] });
      setForm(EMPTY);
      setEditingId(null);
      setShowForm(false);
    },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate();
  };

  const startEdit = (p: Policy) => {
    setEditingId(p.id);
    setForm({
      tool_name: p.tool_name,
      allowed: p.allowed,
      high_impact: p.high_impact,
      description: p.description ?? '',
    });
    setShowForm(true);
  };

  return (
    <>
      <PageHeader
        title="Tool Policies"
        subtitle="Which tools agents may use, and which need human approval first."
        action={
          isAdmin ? (
            <Button
              onClick={() => {
                setEditingId(null);
                setForm(EMPTY);
                setShowForm((v) => !v);
              }}
            >
              {showForm ? 'Cancel' : '+ New policy'}
            </Button>
          ) : undefined
        }
      />
      {!isAdmin && (
        <p className="mb-4 rounded-lg border border-navy-600 bg-navy-900 p-3 text-sm text-slate-200">
          Read-only view. Only Admins can create or change policies.
        </p>
      )}

      {isAdmin && showForm && (
        <Card title={editingId ? 'Edit policy' : 'New policy'}>
          <form onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <FormError error={save.error} />
            </div>
            <Field label="Tool name">
              <Input required value={form.tool_name} onChange={(e) => setForm({ ...form, tool_name: e.target.value })} placeholder="send_email" />
            </Field>
            <Field label="Description">
              <Input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="Why this rule exists" />
            </Field>
            <label className="flex items-center gap-2 text-sm text-slate-200">
              <input
                type="checkbox"
                className="h-4 w-4 accent-cyan-400"
                checked={form.allowed}
                onChange={(e) => setForm({ ...form, allowed: e.target.checked })}
              />
              Allowed for agents
            </label>
            <label className="flex items-center gap-2 text-sm text-slate-200">
              <input
                type="checkbox"
                className="h-4 w-4 accent-cyan-400"
                checked={form.high_impact}
                onChange={(e) => setForm({ ...form, high_impact: e.target.checked })}
              />
              High impact (requires approval)
            </label>
            <div className="sm:col-span-2">
              <Button type="submit" disabled={save.isPending}>
                {save.isPending ? 'Saving…' : editingId ? 'Save policy' : 'Create policy'}
              </Button>
            </div>
          </form>
        </Card>
      )}

      <div className="mt-6">
        {policies.isLoading && <LoadingState label="Loading policies…" />}
        {policies.isError && <ErrorState error={policies.error} onRetry={() => void policies.refetch()} />}
        {policies.data && policies.data.length === 0 && (
          <Card>
            <EmptyState message="No tool policies defined yet." />
          </Card>
        )}
        {policies.data && policies.data.length > 0 && (
          <Card>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-navy-700 text-slate-300">
                    <th className="py-2 pr-4 font-medium">Tool</th>
                    <th className="py-2 pr-4 font-medium">Access</th>
                    <th className="py-2 pr-4 font-medium">Impact</th>
                    <th className="py-2 pr-4 font-medium">Description</th>
                    {isAdmin && <th className="py-2 font-medium">Actions</th>}
                  </tr>
                </thead>
                <tbody className="divide-y divide-navy-700">
                  {policies.data.map((p) => (
                    <tr key={p.id}>
                      <td className="py-3 pr-4 font-mono font-medium text-slate-100">{p.tool_name}</td>
                      <td className="py-3 pr-4">
                        {p.allowed ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-400 bg-emerald-950 px-2.5 py-0.5 text-xs font-semibold text-emerald-200">
                            <span aria-hidden="true">✓</span> Allowed
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-red-400 bg-red-950 px-2.5 py-0.5 text-xs font-semibold text-red-200">
                            <span aria-hidden="true">✕</span> Blocked
                          </span>
                        )}
                      </td>
                      <td className="py-3 pr-4">
                        {p.high_impact ? (
                          <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-400 bg-amber-950 px-2.5 py-0.5 text-xs font-semibold text-amber-200">
                            <span aria-hidden="true">◆</span> High — approval required
                          </span>
                        ) : (
                          <span className="text-slate-300">Standard</span>
                        )}
                      </td>
                      <td className="py-3 pr-4 text-slate-300">{p.description || '—'}</td>
                      {isAdmin && (
                        <td className="py-3">
                          <Button variant="ghost" onClick={() => startEdit(p)}>Edit</Button>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>
    </>
  );
}

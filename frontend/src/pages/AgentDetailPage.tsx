import { useEffect, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { api, normalizeList } from '../lib/api';
import type { Agent, Department } from '../lib/types';
import { formatDate, shortId } from '../lib/utils';
import {
  ApiKeyModal,
  Button,
  Card,
  ErrorState,
  Field,
  FormError,
  Input,
  LoadingState,
  PageHeader,
  Select,
  StatusBadge,
  Textarea,
} from '../components/ui';

const STATUSES = ['active', 'inactive'];

export default function AgentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const queryClient = useQueryClient();
  const [newKey, setNewKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [form, setForm] = useState({ name: '', description: '', status: 'active', capabilities: '' });

  const agent = useQuery({
    queryKey: ['agents', id],
    queryFn: () => api<Agent>(`/api/v1/agents/${id}`),
    enabled: Boolean(id),
  });
  const departments = useQuery({
    queryKey: ['departments'],
    queryFn: async () => normalizeList<Department>(await api('/api/v1/departments')),
  });

  useEffect(() => {
    if (agent.data) {
      setForm({
        name: agent.data.name ?? '',
        description: agent.data.description ?? '',
        status: (agent.data.status ?? 'active').toLowerCase(),
        capabilities: (agent.data.capabilities ?? []).join(', '),
      });
    }
  }, [agent.data]);

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['agents', id] });
    void queryClient.invalidateQueries({ queryKey: ['agents'] });
  };

  const save = useMutation({
    mutationFn: () =>
      api<Agent>(`/api/v1/agents/${id}`, {
        method: 'PATCH',
        body: {
          name: form.name.trim(),
          description: form.description.trim(),
          status: form.status,
          capabilities: form.capabilities.split(',').map((c) => c.trim()).filter(Boolean),
        },
      }),
    onSuccess: () => {
      invalidate();
      setNotice('Agent updated.');
    },
  });

  const rotate = useMutation({
    mutationFn: () => api<{ api_key: string }>(`/api/v1/agents/${id}/rotate-key`, { method: 'POST' }),
    onSuccess: (res) => {
      if (res.api_key) setNewKey(res.api_key);
      setNotice('API key rotated. The old key no longer works.');
    },
  });

  const revoke = useMutation({
    mutationFn: () => api(`/api/v1/agents/${id}/revoke-key`, { method: 'POST' }),
    onSuccess: () => {
      invalidate();
      setNotice('API key revoked. This agent can no longer authenticate.');
    },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    setNotice(null);
    save.mutate();
  };

  const a = agent.data;
  const deptName = departments.data?.find((d) => d.id === a?.department_id)?.name;

  return (
    <>
      <p className="mb-2 text-sm">
        <Link to="/agents" className="text-cyan-300 underline">← Back to agents</Link>
      </p>
      <PageHeader title={a ? a.name : 'Agent'} subtitle={a ? `Agent ${shortId(a.id)}` : undefined} />
      {agent.isLoading && <LoadingState label="Loading agent…" />}
      {agent.isError && <ErrorState error={agent.error} onRetry={() => void agent.refetch()} />}
      {a && (
        <div className="grid gap-6 lg:grid-cols-3">
          <Card title="Details">
            <dl className="space-y-3 text-sm">
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Status</dt><dd><StatusBadge status={a.status} /></dd></div>
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Type</dt><dd className="text-slate-100">{a.agent_type}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Department</dt><dd className="text-slate-100">{deptName ?? 'None'}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Version</dt><dd className="text-slate-100">{a.version ?? '—'}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Created</dt><dd className="text-slate-100">{formatDate(a.created_at)}</dd></div>
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Last activity</dt><dd className="text-slate-100">{formatDate(a.last_activity_at)}</dd></div>
              <div>
                <dt className="text-slate-400">Capabilities</dt>
                <dd className="mt-1 flex flex-wrap gap-1.5">
                  {(a.capabilities ?? []).length === 0 && <span className="text-slate-300">None declared</span>}
                  {(a.capabilities ?? []).map((cap) => (
                    <span key={cap} className="rounded-full border border-navy-600 bg-navy-800 px-2 py-0.5 text-xs text-cyan-200">{cap}</span>
                  ))}
                </dd>
              </div>
            </dl>
          </Card>

          <Card title="Edit agent">
            <form onSubmit={submit} className="space-y-4">
              <FormError error={save.error} />
              <Field label="Name">
                <Input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
              </Field>
              <Field label="Description">
                <Textarea rows={3} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
              </Field>
              <Field label="Status">
                <Select value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
                  {STATUSES.map((s) => (
                    <option key={s} value={s}>{s.charAt(0) + s.slice(1).toLowerCase()}</option>
                  ))}
                  {!STATUSES.includes(form.status) && <option value={form.status}>{form.status}</option>}
                </Select>
              </Field>
              <Field label="Capabilities (comma separated)">
                <Input value={form.capabilities} onChange={(e) => setForm({ ...form, capabilities: e.target.value })} />
              </Field>
              <Button type="submit" disabled={save.isPending}>
                {save.isPending ? 'Saving…' : 'Save changes'}
              </Button>
            </form>
          </Card>

          <Card title="API key">
            <p className="text-sm text-slate-300">
              Rotating issues a new key and invalidates the old one immediately. Revoking disables
              this agent&apos;s access until a new key is issued.
            </p>
            <div className="mt-4 space-y-3">
              <FormError error={rotate.error ?? revoke.error} />
              {notice && (
                <p role="status" className="rounded-lg border border-cyan-400 bg-navy-800 p-3 text-sm text-cyan-100">{notice}</p>
              )}
              <Button
                variant="secondary"
                className="w-full"
                disabled={rotate.isPending}
                onClick={() => {
                  setNotice(null);
                  rotate.mutate();
                }}
              >
                {rotate.isPending ? 'Rotating…' : 'Rotate API key'}
              </Button>
              <Button
                variant="danger"
                className="w-full"
                disabled={revoke.isPending}
                onClick={() => {
                  if (window.confirm('Revoke this agent’s API key? The agent will stop working until a new key is issued.')) {
                    setNotice(null);
                    revoke.mutate();
                  }
                }}
              >
                {revoke.isPending ? 'Revoking…' : 'Revoke API key'}
              </Button>
            </div>
          </Card>
        </div>
      )}
      {newKey && <ApiKeyModal apiKey={newKey} onClose={() => setNewKey(null)} />}
    </>
  );
}

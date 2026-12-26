import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { api, normalizeList } from '../lib/api';
import type { Agent, Department } from '../lib/types';
import { formatDate } from '../lib/utils';
import {
  ApiKeyModal,
  Button,
  Card,
  EmptyState,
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

export default function AgentsPage() {
  const queryClient = useQueryClient();
  const [showForm, setShowForm] = useState(false);
  const [newKey, setNewKey] = useState<string | null>(null);
  const [form, setForm] = useState({
    name: '',
    description: '',
    agent_type: 'assistant',
    department_id: '',
    capabilities: '',
  });

  const agents = useQuery({
    queryKey: ['agents'],
    queryFn: async () => normalizeList<Agent>(await api('/api/v1/agents')),
  });
  const departments = useQuery({
    queryKey: ['departments'],
    queryFn: async () => normalizeList<Department>(await api('/api/v1/departments')),
  });

  const create = useMutation({
    mutationFn: () =>
      api<{ agent: Agent; api_key: string }>('/api/v1/agents', {
        method: 'POST',
        body: {
          name: form.name.trim(),
          description: form.description.trim(),
          agent_type: form.agent_type.trim(),
          ...(form.department_id ? { department_id: form.department_id } : {}),
          capabilities: form.capabilities
            .split(',')
            .map((c) => c.trim())
            .filter(Boolean),
        },
      }),
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['agents'] });
      setShowForm(false);
      setForm({ name: '', description: '', agent_type: 'assistant', department_id: '', capabilities: '' });
      if (res.api_key) setNewKey(res.api_key);
    },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate();
  };

  const deptName = (id: string | null) =>
    departments.data?.find((dep) => dep.id === id)?.name ?? (id ? '—' : 'None');

  return (
    <>
      <PageHeader
        title="Agents"
        subtitle="AI agents registered with AEGIS ONE. Each agent gets its own API key."
        action={
          <Button onClick={() => setShowForm((v) => !v)}>{showForm ? 'Cancel' : '+ Register agent'}</Button>
        }
      />

      {showForm && (
        <Card title="Register a new agent">
          <form onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <FormError error={create.error} />
            </div>
            <Field label="Name">
              <Input required value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Support Copilot" />
            </Field>
            <Field label="Agent type">
              <Input required value={form.agent_type} onChange={(e) => setForm({ ...form, agent_type: e.target.value })} placeholder="assistant" />
            </Field>
            <div className="sm:col-span-2">
              <Field label="Description">
                <Textarea rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="What does this agent do?" />
              </Field>
            </div>
            <Field label="Department (optional)">
              <Select value={form.department_id} onChange={(e) => setForm({ ...form, department_id: e.target.value })}>
                <option value="">No department</option>
                {(departments.data ?? []).map((dep) => (
                  <option key={dep.id} value={dep.id}>{dep.name}</option>
                ))}
              </Select>
            </Field>
            <Field label="Capabilities (comma separated)">
              <Input value={form.capabilities} onChange={(e) => setForm({ ...form, capabilities: e.target.value })} placeholder="search, email, database_read" />
            </Field>
            <div className="sm:col-span-2">
              <Button type="submit" disabled={create.isPending}>
                {create.isPending ? 'Registering…' : 'Register agent'}
              </Button>
            </div>
          </form>
        </Card>
      )}

      <div className="mt-6">
        {agents.isLoading && <LoadingState label="Loading agents…" />}
        {agents.isError && <ErrorState error={agents.error} onRetry={() => void agents.refetch()} />}
        {agents.data && agents.data.length === 0 && (
          <Card>
            <EmptyState message="No agents registered yet. Register your first agent to start monitoring it." />
          </Card>
        )}
        {agents.data && agents.data.length > 0 && (
          <Card>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-navy-700 text-slate-300">
                    <th className="py-2 pr-4 font-medium">Name</th>
                    <th className="py-2 pr-4 font-medium">Type</th>
                    <th className="py-2 pr-4 font-medium">Status</th>
                    <th className="py-2 pr-4 font-medium">Department</th>
                    <th className="py-2 pr-4 font-medium">Capabilities</th>
                    <th className="py-2 font-medium">Last activity</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-navy-700">
                  {agents.data.map((agent) => (
                    <tr key={agent.id} className="hover:bg-navy-850">
                      <td className="py-3 pr-4">
                        <Link to={`/agents/${agent.id}`} className="font-medium text-cyan-300 underline">
                          {agent.name}
                        </Link>
                        {agent.description && <p className="mt-0.5 max-w-xs truncate text-xs text-slate-400">{agent.description}</p>}
                      </td>
                      <td className="py-3 pr-4 text-slate-200">{agent.agent_type}</td>
                      <td className="py-3 pr-4"><StatusBadge status={agent.status} /></td>
                      <td className="py-3 pr-4 text-slate-200">{deptName(agent.department_id)}</td>
                      <td className="py-3 pr-4 text-slate-200">{(agent.capabilities ?? []).join(', ') || '—'}</td>
                      <td className="py-3 text-slate-300">{formatDate(agent.last_activity_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
      </div>

      {newKey && <ApiKeyModal apiKey={newKey} onClose={() => setNewKey(null)} />}
    </>
  );
}

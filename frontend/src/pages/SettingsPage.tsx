import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, normalizeList } from '../lib/api';
import { useAuth } from '../lib/auth';
import type { Department, Role, User } from '../lib/types';
import { ROLE_LABELS } from '../lib/utils';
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
  Select,
} from '../components/ui';

const ROLES = Object.keys(ROLE_LABELS) as Role[];

export default function SettingsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'ADMIN';
  const queryClient = useQueryClient();
  const [deptName, setDeptName] = useState('');
  const [userForm, setUserForm] = useState({
    email: '',
    password: '',
    full_name: '',
    role: 'DEVELOPER' as Role,
    department_id: '',
  });

  const departments = useQuery({
    queryKey: ['departments'],
    queryFn: async () => normalizeList<Department>(await api('/api/v1/departments')),
  });
  const users = useQuery({
    queryKey: ['users'],
    queryFn: async () => normalizeList<User>(await api('/api/v1/users')),
    enabled: isAdmin,
  });

  const createDept = useMutation({
    mutationFn: () => api('/api/v1/departments', { method: 'POST', body: { name: deptName.trim() } }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['departments'] });
      setDeptName('');
    },
  });

  const createUser = useMutation({
    mutationFn: () =>
      api('/api/v1/users', {
        method: 'POST',
        body: {
          email: userForm.email.trim(),
          password: userForm.password,
          full_name: userForm.full_name.trim(),
          role: userForm.role,
          ...(userForm.department_id ? { department_id: userForm.department_id } : {}),
        },
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['users'] });
      setUserForm({ email: '', password: '', full_name: '', role: 'DEVELOPER', department_id: '' });
    },
  });

  if (!user) return null;
  const deptLabel = (id: string | null | undefined) =>
    departments.data?.find((d) => d.id === id)?.name ?? '—';

  return (
    <>
      <PageHeader title="Settings" subtitle="Your profile, organisation, departments and team." />
      <div className="grid gap-6 lg:grid-cols-2">
        <Card title="Profile">
          <dl className="space-y-3 text-sm">
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Name</dt><dd className="text-slate-100">{user.full_name}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Email</dt><dd className="text-slate-100">{user.email}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Role</dt><dd className="font-medium text-cyan-300">{ROLE_LABELS[user.role] ?? user.role}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-slate-400">Organisation ID</dt><dd className="break-all text-right text-slate-100">{user.organization_id}</dd></div>
            {user.department_id && (
              <div className="flex justify-between gap-3"><dt className="text-slate-400">Department</dt><dd className="text-slate-100">{deptLabel(user.department_id)}</dd></div>
            )}
          </dl>
        </Card>

        <Card title="Departments">
          {departments.isLoading && <LoadingState label="Loading departments…" />}
          {departments.isError && <ErrorState error={departments.error} onRetry={() => void departments.refetch()} />}
          {departments.data && departments.data.length === 0 && (
            <EmptyState message="No departments yet." />
          )}
          {departments.data && departments.data.length > 0 && (
            <ul className="divide-y divide-navy-700">
              {departments.data.map((d) => (
                <li key={d.id} className="py-2.5 text-sm text-slate-100">{d.name}</li>
              ))}
            </ul>
          )}
          {isAdmin && (
            <form
              className="mt-4 space-y-3"
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                createDept.mutate();
              }}
            >
              <FormError error={createDept.error} />
              <div className="flex gap-2">
                <Input
                  aria-label="New department name"
                  required
                  placeholder="New department name"
                  value={deptName}
                  onChange={(e) => setDeptName(e.target.value)}
                  className="flex-1"
                />
                <Button type="submit" disabled={createDept.isPending}>
                  {createDept.isPending ? 'Adding…' : 'Add'}
                </Button>
              </div>
            </form>
          )}
        </Card>
      </div>

      {isAdmin && (
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <Card title="Team members">
            {users.isLoading && <LoadingState label="Loading users…" />}
            {users.isError && <ErrorState error={users.error} onRetry={() => void users.refetch()} />}
            {users.data && users.data.length === 0 && <EmptyState message="No users found." />}
            {users.data && users.data.length > 0 && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-navy-700 text-slate-300">
                      <th className="py-2 pr-4 font-medium">Name</th>
                      <th className="py-2 pr-4 font-medium">Email</th>
                      <th className="py-2 pr-4 font-medium">Role</th>
                      <th className="py-2 font-medium">Department</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-navy-700">
                    {users.data.map((u) => (
                      <tr key={u.id}>
                        <td className="py-2.5 pr-4 text-slate-100">{u.full_name}</td>
                        <td className="py-2.5 pr-4 text-slate-300">{u.email}</td>
                        <td className="py-2.5 pr-4 text-cyan-300">{ROLE_LABELS[u.role] ?? u.role}</td>
                        <td className="py-2.5 text-slate-300">{deptLabel(u.department_id)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>

          <Card title="Add team member">
            <form
              className="space-y-4"
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                createUser.mutate();
              }}
            >
              <FormError error={createUser.error} />
              {createUser.isSuccess && (
                <p role="status" className="rounded-lg border border-emerald-400 bg-emerald-950 p-3 text-sm text-emerald-100">
                  ✓ Team member created.
                </p>
              )}
              <Field label="Full name">
                <Input required value={userForm.full_name} onChange={(e) => setUserForm({ ...userForm, full_name: e.target.value })} />
              </Field>
              <Field label="Email">
                <Input type="email" required value={userForm.email} onChange={(e) => setUserForm({ ...userForm, email: e.target.value })} />
              </Field>
              <Field label="Temporary password">
                <Input type="password" required minLength={8} autoComplete="new-password" value={userForm.password} onChange={(e) => setUserForm({ ...userForm, password: e.target.value })} />
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Role">
                  <Select value={userForm.role} onChange={(e) => setUserForm({ ...userForm, role: e.target.value as Role })}>
                    {ROLES.map((r) => (
                      <option key={r} value={r}>{ROLE_LABELS[r]}</option>
                    ))}
                  </Select>
                </Field>
                <Field label="Department (optional)">
                  <Select value={userForm.department_id} onChange={(e) => setUserForm({ ...userForm, department_id: e.target.value })}>
                    <option value="">No department</option>
                    {(departments.data ?? []).map((d) => (
                      <option key={d.id} value={d.id}>{d.name}</option>
                    ))}
                  </Select>
                </Field>
              </div>
              <Button type="submit" disabled={createUser.isPending}>
                {createUser.isPending ? 'Creating…' : 'Create user'}
              </Button>
            </form>
          </Card>
        </div>
      )}
    </>
  );
}

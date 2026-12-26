import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, normalizeList } from '../lib/api';
import { useAuth } from '../lib/auth';
import type { Approval } from '../lib/types';
import { formatDate, safeJson, shortId } from '../lib/utils';
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  FormError,
  Input,
  LoadingState,
  PageHeader,
  StatusBadge,
} from '../components/ui';

function riskLabel(score: number): { text: string; icon: string } {
  if (score >= 80) return { text: 'Very high risk', icon: '▲' };
  if (score >= 60) return { text: 'High risk', icon: '◆' };
  if (score >= 35) return { text: 'Medium risk', icon: '●' };
  return { text: 'Low risk', icon: '■' };
}

export default function ApprovalsPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const canDecide = user?.role === 'ADMIN' || user?.role === 'DEPARTMENT_MANAGER';

  const approvals = useQuery({
    queryKey: ['approvals'],
    queryFn: async () => normalizeList<Approval>(await api('/api/v1/approvals')),
  });

  const decide = useMutation({
    mutationFn: ({ id, approve }: { id: string; approve: boolean }) =>
      api(`/api/v1/approvals/${id}/decision`, {
        method: 'POST',
        body: { approve, reason: reasons[id]?.trim() || (approve ? 'Approved' : 'Rejected') },
      }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['approvals'] });
      void queryClient.invalidateQueries({ queryKey: ['analytics', 'overview'] });
    },
  });

  return (
    <>
      <PageHeader
        title="Approvals"
        subtitle="High-impact agent actions waiting for a human decision."
      />
      {!canDecide && (
        <p className="mb-4 rounded-lg border border-navy-600 bg-navy-900 p-3 text-sm text-slate-200">
          You can review approval requests. Only Admins and Department Managers can approve or reject them.
        </p>
      )}
      <FormError error={decide.error} />
      {approvals.isLoading && <LoadingState label="Loading approvals…" />}
      {approvals.isError && <ErrorState error={approvals.error} onRetry={() => void approvals.refetch()} />}
      {approvals.data && approvals.data.length === 0 && (
        <Card>
          <EmptyState message="Nothing waiting. High-impact actions will appear here for approval." />
        </Card>
      )}
      <div className="space-y-4">
        {(approvals.data ?? []).map((ap) => {
          const risk = riskLabel(Number(ap.risk_score) || 0);
          const reasonList = Array.isArray(ap.reasons) ? ap.reasons : ap.reasons ? [ap.reasons] : [];
          const pending = (ap.status ?? '').toUpperCase() === 'PENDING';
          return (
            <Card key={ap.id}>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-50">{ap.tool_name}</h2>
                <StatusBadge status={ap.status} />
                <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-400 bg-amber-950 px-2.5 py-0.5 text-xs font-semibold text-amber-200">
                  <span aria-hidden="true">{risk.icon}</span>
                  {risk.text} · {ap.risk_score}/100
                </span>
                <span className="text-xs text-slate-400">
                  {formatDate(ap.created_at)}
                  {ap.agent_id ? ` · agent ${shortId(ap.agent_id)}` : ''}
                  {ap.expires_at ? ` · expires ${formatDate(ap.expires_at)}` : ''}
                </span>
              </div>
              {reasonList.length > 0 && (
                <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-200">
                  {reasonList.map((r, i) => (
                    <li key={i}>{r}</li>
                  ))}
                </ul>
              )}
              {ap.parameters_redacted !== undefined && ap.parameters_redacted !== null && (
                <details className="mt-3">
                  <summary className="cursor-pointer text-sm text-cyan-300">Parameters (redacted)</summary>
                  <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-navy-700 bg-navy-950 p-3 text-xs text-slate-300">
                    {safeJson(ap.parameters_redacted)}
                  </pre>
                </details>
              )}
              {pending && canDecide && (
                <div className="mt-4 flex flex-col gap-2 sm:flex-row">
                  <Input
                    aria-label={`Decision reason for ${ap.tool_name}`}
                    placeholder="Reason (optional)"
                    value={reasons[ap.id] ?? ''}
                    onChange={(e) => setReasons((r) => ({ ...r, [ap.id]: e.target.value }))}
                    className="sm:flex-1"
                  />
                  <Button disabled={decide.isPending} onClick={() => decide.mutate({ id: ap.id, approve: true })}>
                    ✓ Approve
                  </Button>
                  <Button variant="danger" disabled={decide.isPending} onClick={() => decide.mutate({ id: ap.id, approve: false })}>
                    ✕ Reject
                  </Button>
                </div>
              )}
              {pending && !canDecide && (
                <p className="mt-3 text-sm text-slate-400">Waiting for an Admin or Department Manager.</p>
              )}
            </Card>
          );
        })}
      </div>
    </>
  );
}

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { api, downloadExport, normalizeList } from '../lib/api';
import type { AuditLog } from '../lib/types';
import { formatDate, safeJson, shortId } from '../lib/utils';
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  FormError,
  LoadingState,
  PageHeader,
} from '../components/ui';

export default function AuditPage() {
  const [verifyResult, setVerifyResult] = useState<{ valid: boolean; entries: number } | null>(null);

  const logs = useQuery({
    queryKey: ['audit-logs'],
    queryFn: async () => normalizeList<AuditLog>(await api('/api/v1/audit-logs')),
  });

  const verify = useMutation({
    mutationFn: () => api<{ valid: boolean; entries: number }>('/api/v1/audit-logs/verify'),
    onSuccess: (res) => setVerifyResult(res),
  });

  const exportLogs = useMutation({
    mutationFn: () => downloadExport('/api/v1/audit-logs/export', 'aegis-audit-logs.json'),
  });

  return (
    <>
      <PageHeader
        title="Audit Log"
        subtitle="Tamper-evident, hash-chained record of security-relevant actions."
        action={
          <div className="flex gap-2">
            <Button variant="secondary" disabled={exportLogs.isPending} onClick={() => exportLogs.mutate()}>
              {exportLogs.isPending ? 'Exporting…' : '⬇ Export'}
            </Button>
            <Button
              disabled={verify.isPending}
              onClick={() => {
                setVerifyResult(null);
                verify.mutate();
              }}
            >
              {verify.isPending ? 'Verifying…' : 'Verify chain'}
            </Button>
          </div>
        }
      />
      <div className="space-y-4">
        <FormError error={verify.error ?? exportLogs.error} />
        {verifyResult && (
          <div
            role="status"
            className={`rounded-lg border p-4 text-sm ${
              verifyResult.valid
                ? 'border-emerald-400 bg-emerald-950 text-emerald-100'
                : 'border-red-400 bg-red-950 text-red-100'
            }`}
          >
            {verifyResult.valid ? (
              <p><span aria-hidden="true">✓</span> <strong>Chain valid.</strong> {verifyResult.entries} entries verified — no tampering detected.</p>
            ) : (
              <p><span aria-hidden="true">✕</span> <strong>Chain invalid.</strong> Verification failed across {verifyResult.entries} entries. Investigate immediately.</p>
            )}
          </div>
        )}

        {logs.isLoading && <LoadingState label="Loading audit log…" />}
        {logs.isError && <ErrorState error={logs.error} onRetry={() => void logs.refetch()} />}
        {logs.data && logs.data.length === 0 && (
          <Card>
            <EmptyState message="No audit entries yet." />
          </Card>
        )}
        {logs.data && logs.data.length > 0 && (
          <Card>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-navy-700 text-slate-300">
                    <th className="py-2 pr-4 font-medium">Time</th>
                    <th className="py-2 pr-4 font-medium">Action</th>
                    <th className="py-2 pr-4 font-medium">Actor</th>
                    <th className="py-2 pr-4 font-medium">Hash</th>
                    <th className="py-2 font-medium">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-navy-700">
                  {logs.data.map((log) => (
                    <tr key={log.id} className="align-top">
                      <td className="whitespace-nowrap py-3 pr-4 text-slate-300">{formatDate(log.created_at)}</td>
                      <td className="py-3 pr-4 font-medium text-slate-100">{log.action}</td>
                      <td className="py-3 pr-4 text-slate-200">{log.actor}</td>
                      <td className="py-3 pr-4">
                        <code className="text-xs text-cyan-200" title={log.hash}>{shortId(log.hash)}</code>
                        <p className="text-xs text-slate-400">
                          prev <code title={log.prev_hash}>{shortId(log.prev_hash)}</code>
                        </p>
                      </td>
                      <td className="py-3">
                        {log.details !== undefined && log.details !== null ? (
                          <details>
                            <summary className="cursor-pointer text-cyan-300">View</summary>
                            <pre className="mt-2 max-h-40 max-w-md overflow-auto whitespace-pre-wrap break-words rounded-lg border border-navy-700 bg-navy-950 p-2 text-xs text-slate-300">
                              {safeJson(log.details)}
                            </pre>
                          </details>
                        ) : (
                          <span className="text-slate-400">—</span>
                        )}
                      </td>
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

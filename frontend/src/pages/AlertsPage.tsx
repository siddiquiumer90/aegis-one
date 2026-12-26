import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, normalizeList } from '../lib/api';
import { useLiveAlerts } from '../lib/useLiveAlerts';
import type { Incident, SecurityEvent } from '../lib/types';
import { formatDate, safeJson, shortId } from '../lib/utils';
import {
  Card,
  EmptyState,
  ErrorState,
  FormError,
  LoadingState,
  PageHeader,
  Select,
  SeverityBadge,
  StatusBadge,
} from '../components/ui';

const INCIDENT_STATUSES = ['open', 'investigating', 'resolved'];

export default function AlertsPage() {
  const queryClient = useQueryClient();
  const { alerts: live, status: wsStatus } = useLiveAlerts(true);

  const events = useQuery({
    queryKey: ['events'],
    queryFn: async () => normalizeList<SecurityEvent>(await api('/api/v1/events?limit=50')),
  });
  const incidents = useQuery({
    queryKey: ['incidents'],
    queryFn: async () => normalizeList<Incident>(await api('/api/v1/incidents')),
  });

  const updateIncident = useMutation({
    mutationFn: ({ id, status }: { id: string; status: string }) =>
      api(`/api/v1/incidents/${id}`, { method: 'PATCH', body: { status } }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['incidents'] });
      void queryClient.invalidateQueries({ queryKey: ['analytics', 'overview'] });
    },
  });

  return (
    <>
      <PageHeader title="Alerts" subtitle="Security events and incidents detected across your agents." />
      <div className="space-y-6">
        <Card
          title="Live alert stream"
          action={
            <span className="inline-flex items-center gap-2 text-xs font-medium text-slate-300">
              <span aria-hidden="true" className={`h-2.5 w-2.5 rounded-full ${wsStatus === 'open' ? 'bg-emerald-400' : 'bg-amber-400'}`} />
              {wsStatus === 'open' ? 'Connected' : wsStatus === 'connecting' ? 'Connecting…' : 'Reconnecting…'}
            </span>
          }
        >
          {live.length === 0 ? (
            <EmptyState message="No live alerts yet in this session." />
          ) : (
            <ul className="divide-y divide-navy-700" aria-live="polite">
              {live.map((a) => (
                <li key={a.id} className="py-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={a.severity} />
                    <span className="text-sm font-medium text-slate-100">{a.category}</span>
                    <span className="text-xs text-slate-400">{formatDate(a.created_at)}</span>
                  </div>
                  <p className="mt-1 text-sm text-slate-300">{a.explanation}</p>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card title="Incidents">
          <FormError error={updateIncident.error} />
          {incidents.isLoading && <LoadingState label="Loading incidents…" />}
          {incidents.isError && <ErrorState error={incidents.error} onRetry={() => void incidents.refetch()} />}
          {incidents.data && incidents.data.length === 0 && (
            <EmptyState message="No incidents. When a serious event is escalated it will appear here." />
          )}
          {incidents.data && incidents.data.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-navy-700 text-slate-300">
                    <th className="py-2 pr-4 font-medium">Title</th>
                    <th className="py-2 pr-4 font-medium">Severity</th>
                    <th className="py-2 pr-4 font-medium">Created</th>
                    <th className="py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-navy-700">
                  {incidents.data.map((inc) => {
                    const current = (inc.status ?? 'open').toLowerCase();
                    return (
                      <tr key={inc.id}>
                        <td className="py-3 pr-4 font-medium text-slate-100">{inc.title}</td>
                        <td className="py-3 pr-4"><SeverityBadge severity={inc.severity} /></td>
                        <td className="py-3 pr-4 text-slate-300">{formatDate(inc.created_at)}</td>
                        <td className="py-3">
                          <Select
                            aria-label={`Status for incident ${inc.title}`}
                            className="w-44"
                            value={current}
                            disabled={updateIncident.isPending}
                            onChange={(e) => updateIncident.mutate({ id: inc.id, status: e.target.value })}
                          >
                            {INCIDENT_STATUSES.map((s) => (
                              <option key={s} value={s}>{s.charAt(0) + s.slice(1).toLowerCase()}</option>
                            ))}
                            {!INCIDENT_STATUSES.includes(current) && <option value={current}>{current}</option>}
                          </Select>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        <Card title="Security events">
          {events.isLoading && <LoadingState label="Loading events…" />}
          {events.isError && <ErrorState error={events.error} onRetry={() => void events.refetch()} />}
          {events.data && events.data.length === 0 && (
            <EmptyState message="No security events recorded yet." />
          )}
          {events.data && events.data.length > 0 && (
            <ul className="divide-y divide-navy-700">
              {events.data.map((ev) => (
                <li key={ev.id} className="py-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={ev.severity} />
                    <span className="text-sm font-semibold text-slate-100">{ev.category}</span>
                    <StatusBadge status={ev.status} />
                    <span className="text-xs text-slate-400">
                      {formatDate(ev.created_at)}
                      {ev.agent_id ? ` · agent ${shortId(ev.agent_id)}` : ''}
                    </span>
                  </div>
                  <p className="mt-1.5 text-sm text-slate-200">{ev.explanation}</p>
                  {ev.recommended_action && (
                    <p className="mt-1 text-sm text-slate-300">
                      <span className="font-medium text-cyan-300">Recommended action:</span> {ev.recommended_action}
                    </p>
                  )}
                  {ev.evidence !== undefined && ev.evidence !== null && (
                    <details className="mt-2">
                      <summary className="cursor-pointer text-sm text-cyan-300">Evidence</summary>
                      <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-navy-700 bg-navy-950 p-3 text-xs text-slate-300">
                        {safeJson(ev.evidence)}
                      </pre>
                    </details>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
    </>
  );
}

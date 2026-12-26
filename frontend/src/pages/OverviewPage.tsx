import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../lib/api';
import { useLiveAlerts } from '../lib/useLiveAlerts';
import type { Overview } from '../lib/types';
import { formatDate } from '../lib/utils';
import { Card, EmptyState, ErrorState, LoadingState, PageHeader, SeverityBadge } from '../components/ui';

const BAR_COLORS = ['#22d3ee', '#38bdf8', '#818cf8', '#f59e0b', '#f87171', '#34d399'];

function toChartData(record: Record<string, number> | undefined) {
  return Object.entries(record ?? {}).map(([name, value]) => ({
    name: name.replace(/_/g, ' '),
    value: Number(value) || 0,
  }));
}

function DistributionChart({ title, data }: { title: string; data: { name: string; value: number }[] }) {
  return (
    <Card title={title}>
      {data.length === 0 ? (
        <EmptyState message="No data yet. Activity will appear here once agents start reporting." />
      ) : (
        <div className="h-64" role="img" aria-label={`${title}: ${data.map((d) => `${d.name} ${d.value}`).join(', ')}`}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data} margin={{ top: 8, right: 8, bottom: 8, left: -16 }}>
              <CartesianGrid stroke="#1b3160" strokeDasharray="3 3" />
              <XAxis dataKey="name" tick={{ fill: '#cbd5e1', fontSize: 12 }} />
              <YAxis allowDecimals={false} tick={{ fill: '#cbd5e1', fontSize: 12 }} />
              <Tooltip
                contentStyle={{ backgroundColor: '#0e1b36', border: '1px solid #27437c', color: '#f1f5f9' }}
                cursor={{ fill: 'rgba(56,189,248,0.12)' }}
              />
              <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                {data.map((entry, i) => (
                  <Cell key={entry.name} fill={BAR_COLORS[i % BAR_COLORS.length]} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </Card>
  );
}

export default function OverviewPage() {
  const overview = useQuery({
    queryKey: ['analytics', 'overview'],
    queryFn: () => api<Overview>('/api/v1/analytics/overview'),
  });
  const { alerts, status } = useLiveAlerts(true);
  const d = overview.data;

  const stats = d
    ? [
        { label: 'Total agents', value: d.total_agents, to: '/agents' },
        { label: 'Active agents', value: d.active_agents, to: '/agents' },
        { label: 'Total actions', value: d.total_actions, to: '/alerts' },
        { label: 'Allowed', value: d.allowed, to: '/alerts' },
        { label: 'Denied', value: d.denied, to: '/alerts' },
        { label: 'Pending approvals', value: d.pending_approvals, to: '/approvals' },
        { label: 'Open incidents', value: d.open_incidents, to: '/alerts' },
      ]
    : [];

  return (
    <>
      <PageHeader title="Overview" subtitle="Live posture of your AI agents, actions and risks." />
      {overview.isLoading && <LoadingState label="Loading overview…" />}
      {overview.isError && <ErrorState error={overview.error} onRetry={() => void overview.refetch()} />}
      {d && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4 xl:grid-cols-7">
            {stats.map((s) => (
              <Link
                key={s.label}
                to={s.to}
                className="rounded-xl border border-navy-700 bg-navy-900 p-4 shadow transition hover:border-cyan-500"
              >
                <p className="text-3xl font-bold text-slate-50">{s.value}</p>
                <p className="mt-1 text-sm text-slate-300">{s.label}</p>
              </Link>
            ))}
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <DistributionChart title="Risk distribution" data={toChartData(d.risk_distribution)} />
            <DistributionChart title="Alerts by severity" data={toChartData(d.alerts_by_severity)} />
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Recent events">
              {!d.recent_events || d.recent_events.length === 0 ? (
                <EmptyState message="No security events yet." />
              ) : (
                <ul className="divide-y divide-navy-700">
                  {d.recent_events.map((ev) => (
                    <li key={ev.id} className="py-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={ev.severity} />
                        <span className="text-sm font-medium text-slate-100">{ev.category}</span>
                        <span className="text-xs text-slate-400">{formatDate(ev.created_at)}</span>
                      </div>
                      <p className="mt-1 text-sm text-slate-300">{ev.explanation}</p>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <Card
              title="Live alerts"
              action={
                <span className="inline-flex items-center gap-2 text-xs font-medium text-slate-300">
                  <span
                    aria-hidden="true"
                    className={`h-2.5 w-2.5 rounded-full ${status === 'open' ? 'bg-emerald-400' : 'bg-amber-400'}`}
                  />
                  {status === 'open' ? 'Connected' : status === 'connecting' ? 'Connecting…' : 'Reconnecting…'}
                </span>
              }
            >
              {alerts.length === 0 ? (
                <EmptyState message="No live alerts yet. New alerts will stream in here in real time." />
              ) : (
                <ul className="divide-y divide-navy-700" aria-live="polite">
                  {alerts.map((a) => (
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
          </div>
        </div>
      )}
    </>
  );
}

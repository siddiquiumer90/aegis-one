import { useMutation } from '@tanstack/react-query';
import { api, normalizeList } from '../lib/api';
import type { SimulatorResult } from '../lib/types';
import { Button, Card, EmptyState, FormError, PageHeader } from '../components/ui';

export default function SimulatorPage() {
  const run = useMutation({
    mutationFn: async () =>
      normalizeList<SimulatorResult>(await api('/api/v1/simulator/run', { method: 'POST', body: {} })),
  });

  const results = run.data;
  const passed = results?.filter((r) => r.passed).length ?? 0;

  return (
    <>
      <PageHeader
        title="Attack Simulator"
        subtitle="Runs built-in attack scenarios (prompt injection, data exfiltration, privilege abuse) against your defences and reports what was blocked."
        action={
          <Button disabled={run.isPending} onClick={() => run.mutate()}>
            {run.isPending ? 'Running scenarios…' : '▶ Run simulation'}
          </Button>
        }
      />
      <FormError error={run.error} />
      {!results && !run.isPending && (
        <Card>
          <EmptyState message="No run yet. Click “Run simulation” to test your defences." />
        </Card>
      )}
      {run.isPending && (
        <Card>
          <p role="status" className="py-8 text-center text-sm text-slate-300">
            Running attack scenarios against the policy engine…
          </p>
        </Card>
      )}
      {results && (
        <Card
          title={`Results — ${passed}/${results.length} scenarios blocked`}
        >
          {results.length === 0 ? (
            <EmptyState message="The simulator returned no scenarios." />
          ) : (
            <ul className="divide-y divide-navy-700">
              {results.map((r, i) => (
                <li key={`${r.name}-${i}`} className="flex gap-3 py-3">
                  <span
                    aria-hidden="true"
                    className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-full border font-bold ${
                      r.passed
                        ? 'border-emerald-400 bg-emerald-950 text-emerald-200'
                        : 'border-red-400 bg-red-950 text-red-200'
                    }`}
                  >
                    {r.passed ? '✓' : '✕'}
                  </span>
                  <div>
                    <p className="text-sm font-medium text-slate-100">
                      {r.name}{' '}
                      <span className={r.passed ? 'text-emerald-300' : 'text-red-300'}>
                        — {r.passed ? 'Passed (blocked)' : 'Failed (not blocked)'}
                      </span>
                    </p>
                    {r.detail && <p className="mt-0.5 text-sm text-slate-300">{r.detail}</p>}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </>
  );
}

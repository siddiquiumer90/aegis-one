import { useEffect, useRef, useState } from 'react';
import { alertsWsUrl, getAccessToken } from './api';
import type { LiveAlert } from './types';

export type WsStatus = 'connecting' | 'open' | 'closed';

/**
 * Live alert feed over WS /ws/alerts?token=...
 * Simple reconnect with capped backoff. Message payloads are treated as
 * untrusted text and parsed defensively.
 */
export function useLiveAlerts(enabled: boolean) {
  const [alerts, setAlerts] = useState<LiveAlert[]>([]);
  const [status, setStatus] = useState<WsStatus>('closed');
  const attempts = useRef(0);

  useEffect(() => {
    if (!enabled) return;
    const token = getAccessToken();
    if (!token) return;
    let ws: WebSocket | null = null;
    let timer: number | undefined;
    let disposed = false;

    const connect = () => {
      if (disposed) return;
      setStatus('connecting');
      ws = new WebSocket(alertsWsUrl(token));
      ws.onopen = () => {
        attempts.current = 0;
        setStatus('open');
      };
      ws.onmessage = (event: MessageEvent) => {
        try {
          const data: unknown = JSON.parse(String(event.data));
          if (!data || typeof data !== 'object') return;
          const rec = data as Record<string, unknown>;
          const alert: LiveAlert = {
            id: typeof rec.id === 'string' ? rec.id : `ws-${Date.now()}-${Math.random()}`,
            category: typeof rec.category === 'string' ? rec.category : 'alert',
            severity: typeof rec.severity === 'string' ? rec.severity : 'INFO',
            explanation:
              typeof rec.explanation === 'string'
                ? rec.explanation
                : typeof rec.message === 'string'
                  ? rec.message
                  : 'New alert received.',
            created_at:
              typeof rec.created_at === 'string' ? rec.created_at : new Date().toISOString(),
          };
          setAlerts((prev) => [alert, ...prev].slice(0, 20));
        } catch {
          // Ignore non-JSON frames (e.g. pings).
        }
      };
      ws.onclose = () => {
        setStatus('closed');
        if (disposed) return;
        attempts.current += 1;
        const delay = Math.min(1000 * 2 ** attempts.current, 15000);
        timer = window.setTimeout(connect, delay);
      };
      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      disposed = true;
      if (timer) window.clearTimeout(timer);
      ws?.close();
    };
  }, [enabled]);

  return { alerts, status };
}

/**
 * API client for AEGIS ONE.
 *
 * Token storage (MVP trade-off, documented): the short-lived access token is
 * kept in memory and mirrored to localStorage so a page reload keeps the
 * session. The refresh token is NOT handled here — it lives in an HttpOnly
 * cookie set by the backend and is sent via `credentials: 'include'` on
 * POST /auth/refresh. XSS could read the localStorage access token; before
 * production, move the access token to memory-only with silent refresh.
 */
import type { AuthResponse } from './types';

export const API_URL: string = (
  import.meta.env.VITE_API_URL ?? 'http://localhost:8000'
).replace(/\/$/, '');

const TOKEN_KEY = 'aegis_access_token';
let accessToken: string | null =
  typeof localStorage !== 'undefined' ? localStorage.getItem(TOKEN_KEY) : null;

export function getAccessToken(): string | null {
  return accessToken;
}
export function setAccessToken(token: string | null): void {
  accessToken = token;
  if (typeof localStorage === 'undefined') return;
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
}

export class ApiError extends Error {
  code: string;
  requestId?: string;
  status: number;
  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

/** Parse the contract error shape {error:{code,message,request_id}} defensively. */
export function parseErrorBody(status: number, body: unknown): ApiError {
  if (body && typeof body === 'object' && 'error' in body) {
    const e = (body as { error?: unknown }).error;
    if (e && typeof e === 'object') {
      const rec = e as Record<string, unknown>;
      return new ApiError(
        status,
        typeof rec.code === 'string' ? rec.code : 'UNKNOWN',
        typeof rec.message === 'string' ? rec.message : `Request failed (${status})`,
        typeof rec.request_id === 'string' ? rec.request_id : undefined,
      );
    }
  }
  if (body && typeof body === 'object' && 'detail' in body) {
    const d = (body as { detail?: unknown }).detail;
    if (typeof d === 'string') return new ApiError(status, 'ERROR', d);
  }
  return new ApiError(status, 'UNKNOWN', `Request failed (${status})`);
}

/**
 * Normalise list responses: the contract allows either a bare array or
 * {items: [...]} (and {results: [...]} for the simulator). Anything else
 * becomes an empty list rather than crashing the page.
 */
export function normalizeList<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && typeof data === 'object') {
    const rec = data as Record<string, unknown>;
    if (Array.isArray(rec.items)) return rec.items as T[];
    if (Array.isArray(rec.results)) return rec.results as T[];
  }
  return [];
}

let refreshInFlight: Promise<boolean> | null = null;

/** Try the HttpOnly-cookie refresh once; concurrent callers share the attempt. */
export function tryRefresh(): Promise<boolean> {
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        const res = await fetch(`${API_URL}/api/v1/auth/refresh`, {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
        });
        if (!res.ok) return false;
        const data = (await res.json()) as Partial<AuthResponse>;
        if (data.access_token) {
          setAccessToken(data.access_token);
          return true;
        }
        return false;
      } catch {
        return false;
      } finally {
        refreshInFlight = null;
      }
    })();
  }
  return refreshInFlight;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  /** Skip the 401 -> refresh -> retry dance (used for auth endpoints). */
  skipRefresh?: boolean;
}

export async function api<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const doFetch = async (): Promise<Response> => {
    const headers: Record<string, string> = {};
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
    return fetch(`${API_URL}${path}`, {
      method: opts.method ?? 'GET',
      credentials: 'include',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  };

  let res: Response;
  try {
    res = await doFetch();
  } catch {
    throw new ApiError(0, 'NETWORK', `Cannot reach the API at ${API_URL}. Is the backend running?`);
  }

  if (res.status === 401 && !opts.skipRefresh) {
    if (await tryRefresh()) {
      try {
        res = await doFetch();
      } catch {
        throw new ApiError(0, 'NETWORK', `Cannot reach the API at ${API_URL}. Is the backend running?`);
      }
    }
  }

  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }
  if (!res.ok) throw parseErrorBody(res.status, parsed);
  return parsed as T;
}

/** Download a binary/text export (audit log) with the auth header attached. */
export async function downloadExport(path: string, filename: string): Promise<void> {
  const headers: Record<string, string> = {};
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, { credentials: 'include', headers });
  } catch {
    throw new ApiError(0, 'NETWORK', `Cannot reach the API at ${API_URL}. Is the backend running?`);
  }
  if (!res.ok) {
    let parsed: unknown = null;
    try {
      parsed = await res.json();
    } catch {
      parsed = null;
    }
    throw parseErrorBody(res.status, parsed);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** ws:// or wss:// URL for the live alert feed, derived from API_URL. */
export function alertsWsUrl(token: string): string {
  const wsBase = API_URL.replace(/^http/, 'ws');
  return `${wsBase}/ws/alerts?token=${encodeURIComponent(token)}`;
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    return err.requestId ? `${err.message} (request ${err.requestId})` : err.message;
  }
  if (err instanceof Error) return err.message;
  return 'Something went wrong.';
}

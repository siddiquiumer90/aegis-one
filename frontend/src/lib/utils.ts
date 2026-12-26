import type { Role } from './types';

export function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return d.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function shortId(id: string | null | undefined): string {
  if (!id) return '—';
  return id.length > 12 ? `${id.slice(0, 8)}…` : id;
}

/** Severity is conveyed by icon shape + text label, never colour alone. */
export interface SeverityStyle {
  label: string;
  icon: string;
  classes: string;
}

export function severityStyle(raw: string | null | undefined): SeverityStyle {
  const s = (raw ?? '').toUpperCase();
  switch (s) {
    case 'CRITICAL':
      return { label: 'Critical', icon: '▲', classes: 'bg-red-950 text-red-200 border-red-400' };
    case 'HIGH':
      return { label: 'High', icon: '◆', classes: 'bg-orange-950 text-orange-200 border-orange-400' };
    case 'MEDIUM':
      return { label: 'Medium', icon: '●', classes: 'bg-amber-950 text-amber-200 border-amber-400' };
    case 'LOW':
      return { label: 'Low', icon: '■', classes: 'bg-sky-950 text-sky-200 border-sky-400' };
    case 'INFO':
      return { label: 'Info', icon: 'ℹ', classes: 'bg-navy-800 text-cyan-200 border-cyan-400' };
    default:
      return {
        label: raw ? raw.charAt(0).toUpperCase() + raw.slice(1).toLowerCase() : 'Unknown',
        icon: '○',
        classes: 'bg-navy-800 text-slate-200 border-slate-400',
      };
  }
}

export const ROLE_LABELS: Record<Role, string> = {
  ADMIN: 'Admin',
  SECURITY_ANALYST: 'Security Analyst',
  DEPARTMENT_MANAGER: 'Department Manager',
  AUDITOR: 'Auditor',
  DEVELOPER: 'Developer',
};

/** Route visibility per role (approximate, mirrors the backend's RBAC). */
export const ROUTE_ROLES: Record<string, Role[] | 'all'> = {
  '/': 'all',
  '/agents': ['ADMIN', 'SECURITY_ANALYST', 'DEPARTMENT_MANAGER', 'DEVELOPER'],
  '/alerts': 'all',
  '/approvals': 'all',
  '/policies': ['ADMIN', 'SECURITY_ANALYST'],
  '/audit': ['ADMIN', 'SECURITY_ANALYST', 'AUDITOR'],
  '/simulator': ['ADMIN', 'DEVELOPER'],
  '/settings': 'all',
};

export function canAccess(role: Role, path: string): boolean {
  const allowed = ROUTE_ROLES[path];
  if (!allowed || allowed === 'all') return true;
  return allowed.includes(role);
}

export function safeJson(value: unknown): string {
  if (value === undefined || value === null) return '—';
  if (typeof value === 'string') return value;
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

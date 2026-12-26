import { describe, expect, it } from 'vitest';
import { alertsWsUrl, normalizeList, parseErrorBody } from './api';
import { canAccess, severityStyle } from './utils';

describe('normalizeList', () => {
  it('accepts a bare array', () => {
    expect(normalizeList([{ id: 1 }])).toEqual([{ id: 1 }]);
  });
  it('accepts {items: [...]}', () => {
    expect(normalizeList({ items: [1, 2], next_cursor: null })).toEqual([1, 2]);
  });
  it('accepts {results: [...]}', () => {
    expect(normalizeList({ results: ['a'] })).toEqual(['a']);
  });
  it('returns [] for unknown shapes instead of crashing', () => {
    expect(normalizeList(null)).toEqual([]);
    expect(normalizeList({ nope: true })).toEqual([]);
    expect(normalizeList('x')).toEqual([]);
  });
});

describe('parseErrorBody', () => {
  it('parses the contract error shape', () => {
    const err = parseErrorBody(403, {
      error: { code: 'FORBIDDEN', message: 'Nope', request_id: 'req-1' },
    });
    expect(err.code).toBe('FORBIDDEN');
    expect(err.message).toBe('Nope');
    expect(err.requestId).toBe('req-1');
    expect(err.status).toBe(403);
  });
  it('falls back gracefully', () => {
    expect(parseErrorBody(500, null).message).toContain('500');
    expect(parseErrorBody(422, { detail: 'bad input' }).message).toBe('bad input');
  });
});

describe('alertsWsUrl', () => {
  it('derives a ws URL with an encoded token', () => {
    const url = alertsWsUrl('a b+c');
    expect(url).toMatch(/^ws/);
    expect(url).toContain('/ws/alerts?token=a%20b%2Bc');
  });
});

describe('severityStyle', () => {
  it('gives every severity a text label and distinct icon (not colour alone)', () => {
    const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map(severityStyle);
    expect(levels.map((l) => l.label)).toEqual(['Critical', 'High', 'Medium', 'Low', 'Info']);
    expect(new Set(levels.map((l) => l.icon)).size).toBe(5);
  });
  it('handles unknown severities', () => {
    expect(severityStyle(undefined).label).toBe('Unknown');
    expect(severityStyle('weird').label).toBe('Weird');
  });
});

describe('canAccess (role nav gating)', () => {
  it('hides Agents from Auditors', () => {
    expect(canAccess('AUDITOR', '/agents')).toBe(false);
    expect(canAccess('DEVELOPER', '/agents')).toBe(true);
  });
  it('limits Policies to Admin/Analyst and Simulator to Admin/Developer', () => {
    expect(canAccess('SECURITY_ANALYST', '/policies')).toBe(true);
    expect(canAccess('DEVELOPER', '/policies')).toBe(false);
    expect(canAccess('DEVELOPER', '/simulator')).toBe(true);
    expect(canAccess('AUDITOR', '/simulator')).toBe(false);
  });
  it('limits Audit to Admin/Analyst/Auditor; overview/approvals/settings for all', () => {
    expect(canAccess('AUDITOR', '/audit')).toBe(true);
    expect(canAccess('DEPARTMENT_MANAGER', '/audit')).toBe(false);
    expect(canAccess('AUDITOR', '/')).toBe(true);
    expect(canAccess('AUDITOR', '/approvals')).toBe(true);
    expect(canAccess('AUDITOR', '/settings')).toBe(true);
  });
});

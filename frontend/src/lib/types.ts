export type Role =
  | 'ADMIN'
  | 'SECURITY_ANALYST'
  | 'DEPARTMENT_MANAGER'
  | 'AUDITOR'
  | 'DEVELOPER';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  organization_id: string;
  department_id?: string | null;
}

export interface AuthResponse {
  access_token: string;
  user: User;
}

export interface RecentEvent {
  id: string;
  category: string;
  severity: string;
  explanation: string;
  created_at: string;
}

export interface Overview {
  total_agents: number;
  active_agents: number;
  total_actions: number;
  allowed: number;
  denied: number;
  pending_approvals: number;
  open_incidents: number;
  alerts_by_severity: Record<string, number>;
  risk_distribution: Record<string, number>;
  recent_events: RecentEvent[];
}

export interface Agent {
  id: string;
  name: string;
  description: string;
  agent_type: string;
  status: string;
  department_id: string | null;
  capabilities: string[];
  version?: string;
  created_at: string;
  last_activity_at: string | null;
  owner_id?: string;
}

export interface Department {
  id: string;
  name: string;
}

export interface Policy {
  id: string;
  tool_name: string;
  allowed: boolean;
  high_impact: boolean;
  description: string;
}

export interface SecurityEvent {
  id: string;
  category: string;
  severity: string;
  explanation: string;
  recommended_action?: string;
  status: string;
  agent_id: string | null;
  created_at: string;
  evidence?: unknown;
}

export interface Incident {
  id: string;
  title: string;
  severity: string;
  status: string;
  created_at: string;
  event_id?: string | null;
}

export interface Approval {
  id: string;
  tool_name: string;
  status: string;
  risk_score: number;
  reasons: string[] | string;
  created_at: string;
  expires_at?: string | null;
  agent_id: string | null;
  parameters_redacted?: unknown;
}

export interface AuditLog {
  id: string;
  action: string;
  actor: string;
  created_at: string;
  hash: string;
  prev_hash: string;
  details?: unknown;
}

export interface SimulatorResult {
  name: string;
  passed: boolean;
  detail: string;
}

export interface LiveAlert {
  id: string;
  category: string;
  severity: string;
  explanation: string;
  created_at: string;
}

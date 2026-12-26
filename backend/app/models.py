import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint

from .db import Base


def now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def uid():
    return str(uuid.uuid4())


class Organization(Base):
    __tablename__ = "organizations"
    id = Column(String, primary_key=True, default=uid)
    name = Column(String, nullable=False)
    created_at = Column(DateTime, default=now)


class Department(Base):
    __tablename__ = "departments"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    name = Column(String, nullable=False)
    created_at = Column(DateTime, default=now)


class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    department_id = Column(String, ForeignKey("departments.id"), nullable=True)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    full_name = Column(String, nullable=False)
    role = Column(String, nullable=False)  # ADMIN/SECURITY_ANALYST/DEPARTMENT_MANAGER/AUDITOR/DEVELOPER
    is_active = Column(Boolean, default=True)
    reset_token_hash = Column(String, nullable=True)
    reset_expires_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=now)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"
    id = Column(String, primary_key=True, default=uid)
    user_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    token_hash = Column(String, unique=True, index=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    revoked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=now)


class Agent(Base):
    __tablename__ = "agents"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    department_id = Column(String, ForeignKey("departments.id"), nullable=True)
    owner_id = Column(String, ForeignKey("users.id"), index=True, nullable=False)
    name = Column(String, nullable=False)
    description = Column(Text, default="")
    agent_type = Column(String, default="general")
    status = Column(String, default="active")  # active/inactive
    capabilities = Column(Text, default="[]")  # JSON list of tool names
    created_at = Column(DateTime, default=now)


class AgentApiKey(Base):
    __tablename__ = "agent_api_keys"
    id = Column(String, primary_key=True, default=uid)
    agent_id = Column(String, ForeignKey("agents.id"), index=True, nullable=False)
    key_hash = Column(String, unique=True, index=True, nullable=False)
    scopes = Column(Text, default="[]")
    revoked = Column(Boolean, default=False)
    created_at = Column(DateTime, default=now)


class Policy(Base):
    __tablename__ = "security_policies"
    __table_args__ = (UniqueConstraint("organization_id", "tool_name"),)
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    tool_name = Column(String, nullable=False)
    allowed = Column(Boolean, default=False)
    high_impact = Column(Boolean, default=False)
    description = Column(Text, default="")
    created_at = Column(DateTime, default=now)


class ActionRequest(Base):
    __tablename__ = "action_requests"
    __table_args__ = (UniqueConstraint("agent_id", "idempotency_key"),)
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    agent_id = Column(String, ForeignKey("agents.id"), index=True, nullable=False)
    tool_name = Column(String, nullable=False)
    params_redacted = Column(Text, default="{}")
    params_encrypted = Column(Text, nullable=True)  # Fernet; only while approval pending
    param_hash = Column(String, nullable=False)
    idempotency_key = Column(String, nullable=False)
    decision = Column(String, nullable=False)  # allow/deny/require_approval
    status = Column(String, nullable=False)  # executed/denied/pending_approval/rejected/expired
    reasons = Column(Text, default="[]")
    risk_score = Column(Integer, default=0)
    risk_band = Column(String, default="Low")
    factors = Column(Text, default="[]")
    result = Column(Text, nullable=True)
    approval_id = Column(String, nullable=True)
    created_at = Column(DateTime, default=now, index=True)


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    agent_id = Column(String, ForeignKey("agents.id"), index=True, nullable=True)
    action_id = Column(String, nullable=True)
    category = Column(String, nullable=False)
    severity = Column(String, nullable=False)  # low/medium/high/critical
    evidence_redacted = Column(Text, default="")
    explanation = Column(Text, default="")
    recommended_action = Column(Text, default="")
    status = Column(String, default="open")
    created_at = Column(DateTime, default=now, index=True)


class Incident(Base):
    __tablename__ = "incidents"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    event_id = Column(String, ForeignKey("security_events.id"), nullable=True)
    agent_id = Column(String, ForeignKey("agents.id"), nullable=True)
    title = Column(String, nullable=False)
    severity = Column(String, nullable=False)
    status = Column(String, default="open")  # open/investigating/resolved
    created_at = Column(DateTime, default=now, index=True)
    updated_at = Column(DateTime, default=now, onupdate=now)


class Approval(Base):
    __tablename__ = "approvals"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    action_id = Column(String, ForeignKey("action_requests.id"), index=True, nullable=False)
    agent_id = Column(String, ForeignKey("agents.id"), index=True, nullable=False)
    requested_by_user_id = Column(String, ForeignKey("users.id"), nullable=False)
    param_hash = Column(String, nullable=False)
    status = Column(String, default="pending")  # pending/approved/rejected/expired
    expires_at = Column(DateTime, nullable=False)
    decided_by_user_id = Column(String, nullable=True)
    decision_reason = Column(Text, nullable=True)
    decided_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=now, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = Column(String, primary_key=True, default=uid)
    organization_id = Column(String, ForeignKey("organizations.id"), index=True, nullable=False)
    actor_type = Column(String, default="user")  # user/agent/system
    actor_id = Column(String, nullable=True)
    action = Column(String, nullable=False)
    entity_type = Column(String, default="")
    entity_id = Column(String, nullable=True)
    details = Column(Text, default="{}")
    prev_hash = Column(String, nullable=False)
    hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=now, index=True)

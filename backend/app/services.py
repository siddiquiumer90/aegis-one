import hashlib
import json
import time
from collections import defaultdict, deque
from datetime import timedelta

from . import config
from .audit import write_audit
from .detectors import DETECTOR, redact_params
from .models import (ActionRequest, Agent, AgentApiKey, Approval, Incident, Policy,
                     SecurityEvent, now)
from .risk import compute_risk
from .security import decrypt_text, encrypt_text, new_agent_key, sha256_hex

DEFAULT_POLICIES = [
    ("send_email", True, False, "Send an email (simulated connector)"),
    ("read_database", True, False, "Read from a database (simulated connector)"),
    ("transfer_funds", True, True, "Transfer money - high impact, needs human approval"),
    ("delete_records", False, True, "Delete records - blocked by default"),
]

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class ApiError(Exception):
    def __init__(self, status, code, message):
        self.status, self.code, self.message = status, code, message


# ---- in-memory rate limiter (single process only; use Redis in production) ----
_hits = defaultdict(deque)


def rate_limit(key: str, limit: int, window_seconds: int = 60):
    t = time.time()
    q = _hits[key]
    while q and q[0] < t - window_seconds:
        q.popleft()
    if len(q) >= limit:
        raise ApiError(429, "rate_limited", "Too many requests, slow down.")
    q.append(t)


def clear_rate_limits():
    _hits.clear()


# ---- WebSocket alert hub (org-scoped, single process) ----
class AlertHub:
    def __init__(self):
        self.rooms = defaultdict(set)

    def join(self, org_id, ws):
        self.rooms[org_id].add(ws)

    def leave(self, org_id, ws):
        self.rooms[org_id].discard(ws)

    async def broadcast(self, org_id, payload):
        dead = []
        for ws in list(self.rooms.get(org_id, [])):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.leave(org_id, ws)


hub = AlertHub()


def seed_default_policies(db, org_id):
    for tool, allowed, high, desc in DEFAULT_POLICIES:
        exists = db.query(Policy).filter_by(organization_id=org_id, tool_name=tool).first()
        if not exists:
            db.add(Policy(organization_id=org_id, tool_name=tool, allowed=allowed,
                          high_impact=high, description=desc))


def issue_agent_key(db, agent):
    plain = new_agent_key()
    db.add(AgentApiKey(agent_id=agent.id, key_hash=sha256_hex(plain),
                       scopes=json.dumps(json.loads(agent.capabilities or "[]"))))
    db.flush()
    return plain


def canonical_params_hash(params) -> str:
    return hashlib.sha256(json.dumps(params, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def simulated_connector(tool_name, params_redacted):
    """Server-side simulated tool execution. No real email/money/database is touched."""
    return {
        "simulated": True,
        "tool": tool_name,
        "message": f"Simulated execution of {tool_name} completed (no real system was touched).",
        "echo_redacted_params": params_redacted,
    }


def action_response(a: ActionRequest):
    return {
        "id": a.id,
        "agent_id": a.agent_id,
        "tool_name": a.tool_name,
        "decision": a.decision,
        "status": a.status,
        "reasons": json.loads(a.reasons or "[]"),
        "risk_score": a.risk_score,
        "risk_band": a.risk_band,
        "factors": json.loads(a.factors or "[]"),
        "approval_id": a.approval_id,
        "result": json.loads(a.result) if a.result else None,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }


def authenticate_agent(db, api_key):
    if not api_key:
        raise ApiError(401, "missing_agent_key", "X-Agent-Key header is required.")
    key = db.query(AgentApiKey).filter_by(key_hash=sha256_hex(api_key)).first()
    if not key or key.revoked:
        raise ApiError(401, "invalid_agent_key", "Agent API key is invalid or revoked.")
    agent = db.query(Agent).filter_by(id=key.agent_id).first()
    if not agent:
        raise ApiError(401, "invalid_agent_key", "Agent not found for this key.")
    if agent.status != "active":
        raise ApiError(403, "agent_inactive", "Agent is not active.")
    return agent, key


def run_gateway(db, api_key, tool_name, parameters, idempotency_key):
    """Returns (action, alert_payload_or_None). Caller commits, then broadcasts alert."""
    agent, _key = authenticate_agent(db, api_key)
    rate_limit(f"actions:{agent.id}", 300, 60)

    existing = db.query(ActionRequest).filter_by(
        agent_id=agent.id, idempotency_key=idempotency_key).first()
    if existing:
        return existing, None  # idempotent replay: original decision, no double execution

    parameters = parameters or {}
    param_hash = canonical_params_hash(parameters)
    text = json.dumps(parameters, sort_keys=True)
    reasons, findings, detector_failed = [], [], False
    try:
        findings = DETECTOR.detect(text)
    except Exception:
        detector_failed = True  # fail closed below

    redacted = redact_params(parameters)
    policy = db.query(Policy).filter_by(
        organization_id=agent.organization_id, tool_name=tool_name).first()

    injection = [f for f in findings if f.category == "prompt_injection"]
    sensitive = [f for f in findings if f.category == "sensitive_data"]
    critical_sensitive = [f for f in sensitive if f.severity == "critical"]
    permission_violation = policy is None or not policy.allowed

    # Decision precedence: deny > require_approval > allow. Default deny unknown tool.
    if detector_failed:
        decision = "deny"
        reasons.append("Detector failed; failing closed.")
    elif injection:
        decision = "deny"
        reasons.append("Prompt injection detected.")
    elif critical_sensitive:
        decision = "deny"
        reasons.append("Critical sensitive data detected: " +
                       ", ".join(sorted({f.type for f in critical_sensitive})) + " (redacted).")
    elif policy is None:
        decision = "deny"
        reasons.append(f"Unknown tool '{tool_name}'; default deny.")
    elif not policy.allowed:
        decision = "deny"
        reasons.append(f"Policy blocks tool '{tool_name}'.")
    elif policy.high_impact:
        decision = "require_approval"
        reasons.append(f"Tool '{tool_name}' is high-impact and needs human approval.")
    else:
        decision = "allow"
        reasons.append(f"Tool '{tool_name}' is allowed by policy and passed detectors.")
    if sensitive and not critical_sensitive:
        reasons.append("Sensitive data redacted before storage: " +
                       ", ".join(sorted({f.type for f in sensitive})) + ".")

    max_sev = "low"
    for f in findings:
        if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[max_sev]:
            max_sev = f.severity
    if decision == "deny" and max_sev == "low":
        max_sev = "medium"
    if decision == "require_approval" and max_sev == "low":
        max_sev = "medium"

    window_start = now() - timedelta(minutes=10)
    prior_denied = db.query(ActionRequest).filter(
        ActionRequest.agent_id == agent.id, ActionRequest.decision == "deny",
        ActionRequest.created_at >= window_start).count()
    repeat = (prior_denied + (1 if decision == "deny" else 0)) >= 3

    score, band, factors = compute_risk(
        max_sev, has_sensitive=bool(sensitive),
        permission_violation=permission_violation and decision == "deny",
        repeat_violations=repeat)

    status = {"allow": "executed", "deny": "denied",
              "require_approval": "pending_approval"}[decision]
    action = ActionRequest(
        organization_id=agent.organization_id, agent_id=agent.id, tool_name=tool_name,
        params_redacted=json.dumps(redacted), param_hash=param_hash,
        idempotency_key=idempotency_key, decision=decision, status=status,
        reasons=json.dumps(reasons), risk_score=score, risk_band=band,
        factors=json.dumps(factors))
    if decision == "allow":
        action.result = json.dumps(simulated_connector(tool_name, redacted))
    if decision == "require_approval":
        action.params_encrypted = encrypt_text(json.dumps(parameters, sort_keys=True))
    db.add(action)
    db.flush()

    alert = None
    if decision == "deny" or max_sev == "critical":
        category = ("prompt_injection" if injection else
                    "sensitive_data" if critical_sensitive else "policy_violation")
        event = SecurityEvent(
            organization_id=agent.organization_id, agent_id=agent.id, action_id=action.id,
            category=category, severity=max_sev,
            evidence_redacted=json.dumps(redacted)[:500],
            explanation="; ".join(reasons),
            recommended_action="Review the agent and its inputs; rotate its key if compromised.",
            status="open")
        db.add(event)
        db.flush()
        incident = Incident(organization_id=agent.organization_id, event_id=event.id,
                            agent_id=agent.id,
                            title=f"{category.replace('_', ' ').title()} blocked for agent {agent.name}",
                            severity=max_sev, status="open")
        db.add(incident)
        db.flush()
        alert = {"type": "alert", "event_id": event.id, "incident_id": incident.id,
                 "agent_id": agent.id, "agent_name": agent.name, "category": category,
                 "severity": max_sev, "risk_score": score, "risk_band": band,
                 "message": "; ".join(reasons), "created_at": now().isoformat()}
    elif decision == "require_approval":
        approval = Approval(
            organization_id=agent.organization_id, action_id=action.id, agent_id=agent.id,
            requested_by_user_id=agent.owner_id, param_hash=param_hash, status="pending",
            expires_at=now() + timedelta(minutes=config.APPROVAL_EXPIRY_MINUTES))
        db.add(approval)
        db.flush()
        action.approval_id = approval.id
        alert = {"type": "approval_required", "approval_id": approval.id, "agent_id": agent.id,
                 "agent_name": agent.name, "tool_name": tool_name, "severity": max_sev,
                 "risk_score": score, "risk_band": band,
                 "message": "; ".join(reasons), "created_at": now().isoformat()}

    write_audit(db, agent.organization_id, "agent", agent.id, f"action.{decision}",
                "action_request", action.id,
                {"tool_name": tool_name, "decision": decision, "risk_score": score,
                 "reasons": reasons})
    db.flush()
    return action, alert


def decide_approval(db, approval, approver, approve: bool, reason: str):
    """Raises ApiError on self-approval / replay / expiry. Caller commits."""
    if approval.status != "pending":
        raise ApiError(409, "approval_already_decided",
                       f"Approval already {approval.status}; replay rejected.")
    action = db.query(ActionRequest).filter_by(id=approval.action_id).first()
    if approval.expires_at < now():
        approval.status = "expired"
        if action:
            action.status = "expired"
            action.params_encrypted = None
        write_audit(db, approval.organization_id, "system", None, "approval.expired",
                    "approval", approval.id, {})
        db.commit()
        raise ApiError(410, "approval_expired", "Approval has expired (30 minute limit).")
    if approver.id == approval.requested_by_user_id:
        raise ApiError(403, "self_approval_forbidden",
                       "The requester can never approve their own request.")
    approval.decided_by_user_id = approver.id
    approval.decision_reason = reason or ""
    approval.decided_at = now()
    if approve:
        # Bound to exact parameters: decrypt, verify hash, execute exactly once.
        if not action or not action.params_encrypted:
            raise ApiError(409, "approval_params_missing", "Stored parameters are missing.")
        plain = decrypt_text(action.params_encrypted)
        if canonical_params_hash(json.loads(plain)) != approval.param_hash:
            raise ApiError(409, "approval_param_mismatch",
                           "Parameters do not match the approved hash; not executed.")
        redacted = json.loads(action.params_redacted or "{}")
        action.result = json.dumps(simulated_connector(action.tool_name, redacted))
        action.status = "executed"
        approval.status = "approved"
    else:
        if action:
            action.status = "rejected"
        approval.status = "rejected"
    if action:
        action.params_encrypted = None  # deleted after use
    write_audit(db, approval.organization_id, "user", approver.id,
                "approval.approved" if approve else "approval.rejected",
                "approval", approval.id, {"reason": reason or "", "action_id": approval.action_id})
    db.flush()
    return approval

import base64
import json
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import Depends, FastAPI, Header, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from . import config
from .audit import verify_chain, write_audit
from .db import get_db, init_db
from .models import (ActionRequest, Agent, AgentApiKey, Approval, AuditLog, Department,
                     Incident, Organization, Policy, RefreshToken, SecurityEvent, User, now)
from .security import (create_access_token, decode_access_token, hash_password,
                       new_refresh_token, sha256_hex, verify_password)
from .services import (ApiError, action_response, clear_rate_limits, decide_approval, hub,
                       issue_agent_key, rate_limit, run_gateway, seed_default_policies)

ROLES = ["ADMIN", "SECURITY_ANALYST", "DEPARTMENT_MANAGER", "AUDITOR", "DEVELOPER"]
app = FastAPI(title="AEGIS ONE API", version="1.0.0",
              description="AI agent trust and security platform - policy gateway, detectors, approvals, hash-chained audit.")
app.add_middleware(CORSMiddleware, allow_origins=config.CORS_ORIGINS,
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])


@app.on_event("startup")
def _startup():
    init_db()


@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    rid = request.headers.get("X-Request-ID") or str(uuid.uuid4())
    request.state.request_id = rid
    response = await call_next(request)
    response.headers["X-Request-ID"] = rid
    return response


def err_body(request, code, message):
    return {"error": {"code": code, "message": message,
                      "request_id": getattr(request.state, "request_id", str(uuid.uuid4()))}}


@app.exception_handler(ApiError)
async def api_error_handler(request: Request, exc: ApiError):
    return JSONResponse(status_code=exc.status, content=err_body(request, exc.code, exc.message))


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError):
    return JSONResponse(status_code=422,
                        content=err_body(request, "validation_error", str(exc.errors()[:1])))


@app.exception_handler(Exception)
async def generic_handler(request: Request, exc: Exception):
    return JSONResponse(status_code=500,
                        content=err_body(request, "internal_error", "Internal server error."))


# ---------- schemas ----------
class RegisterIn(BaseModel):
    organization_name: str = Field(min_length=1)
    email: str
    password: str = Field(min_length=8)
    full_name: str = Field(min_length=1)


class LoginIn(BaseModel):
    email: str
    password: str


class ForgotIn(BaseModel):
    email: str


class ResetIn(BaseModel):
    email: str
    token: str
    new_password: str = Field(min_length=8)


class UserIn(BaseModel):
    email: str
    password: str = Field(min_length=8)
    full_name: str
    role: str
    department_id: str | None = None


class DepartmentIn(BaseModel):
    name: str = Field(min_length=1)


class AgentIn(BaseModel):
    name: str = Field(min_length=1)
    description: str = ""
    agent_type: str = "general"
    department_id: str | None = None
    capabilities: list = []


class AgentPatch(BaseModel):
    name: str | None = None
    description: str | None = None
    agent_type: str | None = None
    department_id: str | None = None
    capabilities: list | None = None
    status: str | None = None


class PolicyIn(BaseModel):
    tool_name: str = Field(min_length=1)
    allowed: bool = False
    high_impact: bool = False
    description: str = ""


class PolicyPatch(BaseModel):
    allowed: bool | None = None
    high_impact: bool | None = None
    description: str | None = None


class ActionIn(BaseModel):
    tool_name: str = Field(min_length=1)
    parameters: dict = {}
    idempotency_key: str = Field(min_length=1)


class IncidentPatch(BaseModel):
    status: str


class DecisionIn(BaseModel):
    approve: bool
    reason: str = ""


# ---------- helpers ----------
def user_out(u: User):
    return {"id": u.id, "email": u.email, "full_name": u.full_name, "role": u.role,
            "organization_id": u.organization_id, "department_id": u.department_id}


def agent_out(a: Agent):
    return {"id": a.id, "name": a.name, "description": a.description, "agent_type": a.agent_type,
            "status": a.status, "department_id": a.department_id, "owner_id": a.owner_id,
            "organization_id": a.organization_id,
            "capabilities": json.loads(a.capabilities or "[]"),
            "created_at": a.created_at.isoformat() if a.created_at else None}


def policy_out(p: Policy):
    return {"id": p.id, "tool_name": p.tool_name, "allowed": p.allowed,
            "high_impact": p.high_impact, "description": p.description,
            "organization_id": p.organization_id}


def event_out(e: SecurityEvent):
    return {"id": e.id, "agent_id": e.agent_id, "action_id": e.action_id, "category": e.category,
            "severity": e.severity, "evidence_redacted": e.evidence_redacted,
            "explanation": e.explanation, "recommended_action": e.recommended_action,
            "status": e.status, "created_at": e.created_at.isoformat() if e.created_at else None}


def incident_out(i: Incident):
    return {"id": i.id, "event_id": i.event_id, "agent_id": i.agent_id, "title": i.title,
            "severity": i.severity, "status": i.status,
            "created_at": i.created_at.isoformat() if i.created_at else None}


def approval_out(db, ap: Approval):
    action = db.query(ActionRequest).filter_by(id=ap.action_id).first()
    agent = db.query(Agent).filter_by(id=ap.agent_id).first()
    return {"id": ap.id, "action_id": ap.action_id, "agent_id": ap.agent_id,
            "agent_name": agent.name if agent else None,
            "tool_name": action.tool_name if action else None,
            "params_redacted": json.loads(action.params_redacted or "{}") if action else {},
            "risk_score": action.risk_score if action else None,
            "risk_band": action.risk_band if action else None,
            "status": ap.status, "requested_by_user_id": ap.requested_by_user_id,
            "decided_by_user_id": ap.decided_by_user_id, "decision_reason": ap.decision_reason,
            "expires_at": ap.expires_at.isoformat() if ap.expires_at else None,
            "created_at": ap.created_at.isoformat() if ap.created_at else None}


def valid_email(email: str):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email or ""))


def current_user(request: Request, db: Session = Depends(get_db),
                 authorization: str | None = Header(default=None)) -> User:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise ApiError(401, "unauthorized", "Bearer access token required.")
    try:
        payload = decode_access_token(authorization.split(" ", 1)[1])
    except Exception:
        raise ApiError(401, "unauthorized", "Access token is invalid or expired.")
    user = db.query(User).filter_by(id=payload.get("sub")).first()
    if not user or not user.is_active:
        raise ApiError(401, "unauthorized", "User not found or inactive.")
    return user


def require(user: User, *roles):
    if user.role not in roles:
        raise ApiError(403, "forbidden", f"Role {user.role} cannot do this.")


def set_refresh_cookie(response: JSONResponse, db, user):
    plain = new_refresh_token()
    db.add(RefreshToken(user_id=user.id, token_hash=sha256_hex(plain),
                        expires_at=now() + timedelta(days=config.REFRESH_TOKEN_DAYS)))
    db.commit()
    response.set_cookie("refresh_token", plain, httponly=True, secure=config.COOKIE_SECURE,
                        samesite="lax", path="/api/v1/auth",
                        max_age=config.REFRESH_TOKEN_DAYS * 86400)
    return response


def auth_response(db, user):
    resp = JSONResponse({"access_token": create_access_token(user), "user": user_out(user)})
    return set_refresh_cookie(resp, db, user)


def scoped_agents(db, user):
    """Agents visible to user per RBAC table. Auditor: none (caller 403s)."""
    q = db.query(Agent).filter(Agent.organization_id == user.organization_id)
    if user.role in ("ADMIN", "SECURITY_ANALYST"):
        return q
    if user.role == "DEPARTMENT_MANAGER":
        return q.filter(Agent.department_id == user.department_id) if user.department_id else q.filter(False)
    if user.role == "DEVELOPER":
        return q.filter(Agent.owner_id == user.id)
    return q.filter(False)


def get_agent_scoped(db, user, agent_id):
    agent = db.query(Agent).filter_by(id=agent_id).first()
    if not agent or agent.organization_id != user.organization_id:
        raise ApiError(404, "not_found", "Agent not found.")
    if user.role == "AUDITOR":
        raise ApiError(403, "forbidden", "Auditor cannot access agents.")
    if user.role == "DEPARTMENT_MANAGER" and agent.department_id != user.department_id:
        raise ApiError(404, "not_found", "Agent not found.")
    if user.role == "DEVELOPER" and agent.owner_id != user.id:
        raise ApiError(404, "not_found", "Agent not found.")
    return agent


def visible_agent_ids(db, user):
    return [a.id for a in scoped_agents(db, user).all()]


# ---------- health ----------
@app.get("/health")
def health():
    return {"status": "ok", "service": "aegis-one"}


# ---------- auth ----------
@app.post("/api/v1/auth/register")
def register(body: RegisterIn, db: Session = Depends(get_db)):
    if not valid_email(body.email):
        raise ApiError(422, "invalid_email", "Enter a valid email address.")
    if db.query(User).filter_by(email=body.email.lower()).first():
        raise ApiError(409, "email_taken", "An account with this email already exists.")
    org = Organization(name=body.organization_name)
    db.add(org)
    db.flush()
    user = User(organization_id=org.id, email=body.email.lower(),
                password_hash=hash_password(body.password), full_name=body.full_name, role="ADMIN")
    db.add(user)
    db.flush()
    seed_default_policies(db, org.id)
    write_audit(db, org.id, "user", user.id, "organization.registered", "organization", org.id,
                {"organization_name": org.name})
    db.commit()
    return auth_response(db, user)


@app.post("/api/v1/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    rate_limit(f"login:{request.client.host if request.client else '?'}:{body.email.lower()}", 20, 60)
    user = db.query(User).filter_by(email=body.email.lower()).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise ApiError(401, "invalid_credentials", "Email or password is incorrect.")
    write_audit(db, user.organization_id, "user", user.id, "auth.login", "user", user.id, {})
    db.commit()
    return auth_response(db, user)


@app.post("/api/v1/auth/refresh")
def refresh(request: Request, db: Session = Depends(get_db)):
    plain = request.cookies.get("refresh_token")
    if not plain:
        raise ApiError(401, "unauthorized", "Refresh cookie missing.")
    row = db.query(RefreshToken).filter_by(token_hash=sha256_hex(plain)).first()
    if not row:
        raise ApiError(401, "unauthorized", "Refresh token invalid.")
    if row.revoked:
        # Reuse of a rotated token: revoke the whole family for this user.
        db.query(RefreshToken).filter_by(user_id=row.user_id).update({"revoked": True})
        db.commit()
        raise ApiError(401, "refresh_reuse_detected",
                       "Refresh token reuse detected; all sessions revoked. Log in again.")
    if row.expires_at < now():
        raise ApiError(401, "unauthorized", "Refresh token expired.")
    user = db.query(User).filter_by(id=row.user_id).first()
    if not user or not user.is_active:
        raise ApiError(401, "unauthorized", "User not found or inactive.")
    row.revoked = True
    db.commit()
    return auth_response(db, user)


@app.post("/api/v1/auth/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    plain = request.cookies.get("refresh_token")
    if plain:
        row = db.query(RefreshToken).filter_by(token_hash=sha256_hex(plain)).first()
        if row:
            row.revoked = True
            db.commit()
    resp = JSONResponse({"message": "Logged out."})
    resp.delete_cookie("refresh_token", path="/api/v1/auth")
    return resp


@app.get("/api/v1/auth/me")
def me(user: User = Depends(current_user)):
    return user_out(user)


@app.post("/api/v1/auth/forgot-password")
def forgot(body: ForgotIn, db: Session = Depends(get_db)):
    rate_limit(f"forgot:{body.email.lower()}", 5, 60)
    user = db.query(User).filter_by(email=body.email.lower()).first()
    if user:
        token = secrets.token_urlsafe(32)
        user.reset_token_hash = sha256_hex(token)
        user.reset_expires_at = now() + timedelta(hours=1)
        db.commit()
        # Development only: no email service yet, token printed to server console.
        print(f"[AEGIS DEV] Password reset token for {user.email}: {token}", flush=True)
    return {"message": "If an account exists for that email, a reset link has been sent."}


@app.post("/api/v1/auth/reset-password")
def reset(body: ResetIn, db: Session = Depends(get_db)):
    user = db.query(User).filter_by(email=body.email.lower()).first()
    if (not user or not user.reset_token_hash
            or user.reset_token_hash != sha256_hex(body.token)
            or not user.reset_expires_at or user.reset_expires_at < now()):
        raise ApiError(400, "invalid_reset_token", "Reset token is invalid or expired.")
    user.password_hash = hash_password(body.new_password)
    user.reset_token_hash = None
    user.reset_expires_at = None
    db.query(RefreshToken).filter_by(user_id=user.id).update({"revoked": True})
    db.commit()
    return {"message": "Password reset. Log in with the new password."}


# ---------- users & departments ----------
@app.get("/api/v1/users")
def list_users(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN")
    return [user_out(u) for u in db.query(User).filter_by(
        organization_id=user.organization_id).order_by(User.created_at).all()]


@app.post("/api/v1/users")
def create_user(body: UserIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN")
    if body.role not in ROLES:
        raise ApiError(422, "invalid_role", f"Role must be one of {ROLES}.")
    if not valid_email(body.email):
        raise ApiError(422, "invalid_email", "Enter a valid email address.")
    if db.query(User).filter_by(email=body.email.lower()).first():
        raise ApiError(409, "email_taken", "An account with this email already exists.")
    if body.department_id:
        dept = db.query(Department).filter_by(id=body.department_id,
                                              organization_id=user.organization_id).first()
        if not dept:
            raise ApiError(404, "not_found", "Department not found.")
    new = User(organization_id=user.organization_id, department_id=body.department_id,
               email=body.email.lower(), password_hash=hash_password(body.password),
               full_name=body.full_name, role=body.role)
    db.add(new)
    db.flush()
    write_audit(db, user.organization_id, "user", user.id, "user.created", "user", new.id,
                {"email": new.email, "role": new.role})
    db.commit()
    return user_out(new)


@app.get("/api/v1/departments")
def list_departments(user: User = Depends(current_user), db: Session = Depends(get_db)):
    return [{"id": d.id, "name": d.name, "organization_id": d.organization_id}
            for d in db.query(Department).filter_by(organization_id=user.organization_id).all()]


@app.post("/api/v1/departments")
def create_department(body: DepartmentIn, user: User = Depends(current_user),
                      db: Session = Depends(get_db)):
    require(user, "ADMIN")
    dept = Department(organization_id=user.organization_id, name=body.name)
    db.add(dept)
    db.flush()
    write_audit(db, user.organization_id, "user", user.id, "department.created",
                "department", dept.id, {"name": dept.name})
    db.commit()
    return {"id": dept.id, "name": dept.name, "organization_id": dept.organization_id}


# ---------- agents ----------
@app.get("/api/v1/agents")
def list_agents(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "SECURITY_ANALYST", "DEPARTMENT_MANAGER", "DEVELOPER")
    return [agent_out(a) for a in scoped_agents(db, user).order_by(Agent.created_at).all()]


@app.post("/api/v1/agents")
def create_agent(body: AgentIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "DEVELOPER")
    if body.department_id:
        dept = db.query(Department).filter_by(id=body.department_id,
                                              organization_id=user.organization_id).first()
        if not dept:
            raise ApiError(404, "not_found", "Department not found.")
    agent = Agent(organization_id=user.organization_id, department_id=body.department_id,
                  owner_id=user.id, name=body.name, description=body.description,
                  agent_type=body.agent_type, status="active",
                  capabilities=json.dumps(body.capabilities or []))
    db.add(agent)
    db.flush()
    api_key = issue_agent_key(db, agent)
    write_audit(db, user.organization_id, "user", user.id, "agent.created", "agent", agent.id,
                {"name": agent.name})
    db.commit()
    return {"agent": agent_out(agent), "api_key": api_key}


@app.get("/api/v1/agents/{agent_id}")
def get_agent(agent_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return agent_out(get_agent_scoped(db, user, agent_id))


@app.patch("/api/v1/agents/{agent_id}")
def patch_agent(agent_id: str, body: AgentPatch, user: User = Depends(current_user),
                db: Session = Depends(get_db)):
    agent = db.query(Agent).filter_by(id=agent_id).first()
    if not agent or agent.organization_id != user.organization_id:
        raise ApiError(404, "not_found", "Agent not found.")
    require(user, "ADMIN")
    for field in ("name", "description", "agent_type", "department_id", "status"):
        val = getattr(body, field)
        if val is not None:
            if field == "status" and val not in ("active", "inactive"):
                raise ApiError(422, "invalid_status", "Status must be active or inactive.")
            setattr(agent, field, val)
    if body.capabilities is not None:
        agent.capabilities = json.dumps(body.capabilities)
    write_audit(db, user.organization_id, "user", user.id, "agent.updated", "agent", agent.id, {})
    db.commit()
    return agent_out(agent)


@app.post("/api/v1/agents/{agent_id}/rotate-key")
def rotate_key(agent_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    agent = get_agent_scoped(db, user, agent_id)
    if user.role not in ("ADMIN", "DEVELOPER"):
        raise ApiError(403, "forbidden", "Only Admin or the owning Developer can rotate keys.")
    db.query(AgentApiKey).filter_by(agent_id=agent.id).update({"revoked": True})
    api_key = issue_agent_key(db, agent)
    write_audit(db, user.organization_id, "user", user.id, "agent.key_rotated", "agent", agent.id, {})
    db.commit()
    return {"api_key": api_key}


@app.post("/api/v1/agents/{agent_id}/revoke-key")
def revoke_key(agent_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    agent = get_agent_scoped(db, user, agent_id)
    if user.role not in ("ADMIN", "DEVELOPER"):
        raise ApiError(403, "forbidden", "Only Admin or the owning Developer can revoke keys.")
    db.query(AgentApiKey).filter_by(agent_id=agent.id).update({"revoked": True})
    write_audit(db, user.organization_id, "user", user.id, "agent.key_revoked", "agent", agent.id, {})
    db.commit()
    return {"message": "Agent API keys revoked."}


# ---------- policies ----------
@app.get("/api/v1/policies")
def list_policies(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "SECURITY_ANALYST")
    return [policy_out(p) for p in db.query(Policy).filter_by(
        organization_id=user.organization_id).order_by(Policy.tool_name).all()]


@app.post("/api/v1/policies")
def create_policy(body: PolicyIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN")
    if db.query(Policy).filter_by(organization_id=user.organization_id,
                                  tool_name=body.tool_name).first():
        raise ApiError(409, "policy_exists", "A policy for this tool already exists.")
    p = Policy(organization_id=user.organization_id, tool_name=body.tool_name,
               allowed=body.allowed, high_impact=body.high_impact, description=body.description)
    db.add(p)
    db.flush()
    write_audit(db, user.organization_id, "user", user.id, "policy.created", "policy", p.id,
                {"tool_name": p.tool_name, "allowed": p.allowed, "high_impact": p.high_impact})
    db.commit()
    return policy_out(p)


@app.patch("/api/v1/policies/{policy_id}")
def patch_policy(policy_id: str, body: PolicyPatch, user: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    p = db.query(Policy).filter_by(id=policy_id).first()
    if not p or p.organization_id != user.organization_id:
        raise ApiError(404, "not_found", "Policy not found.")
    require(user, "ADMIN")
    for field in ("allowed", "high_impact", "description"):
        val = getattr(body, field)
        if val is not None:
            setattr(p, field, val)
    write_audit(db, user.organization_id, "user", user.id, "policy.updated", "policy", p.id,
                {"tool_name": p.tool_name})
    db.commit()
    return policy_out(p)


# ---------- gateway ----------
@app.post("/api/v1/actions")
async def create_action(body: ActionIn, db: Session = Depends(get_db),
                        x_agent_key: str | None = Header(default=None)):
    action, alert = run_gateway(db, x_agent_key, body.tool_name, body.parameters,
                                body.idempotency_key)
    db.commit()
    if alert:
        await hub.broadcast(action.organization_id, alert)
    return action_response(action)


# ---------- events & incidents ----------
def paginate(rows, cursor, limit, out_fn):
    offset = 0
    if cursor:
        try:
            offset = int(base64.urlsafe_b64decode(cursor.encode()).decode())
        except Exception:
            raise ApiError(422, "invalid_cursor", "Cursor is invalid.")
    limit = max(1, min(limit or 50, 100))
    page = rows[offset:offset + limit]
    next_cursor = None
    if offset + limit < len(rows):
        next_cursor = base64.urlsafe_b64encode(str(offset + limit).encode()).decode()
    return {"items": [out_fn(r) for r in page], "next_cursor": next_cursor}


@app.get("/api/v1/events")
def list_events(cursor: str | None = None, limit: int = 50,
                user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "SECURITY_ANALYST", "DEPARTMENT_MANAGER", "DEVELOPER")
    ids = visible_agent_ids(db, user)
    rows = (db.query(SecurityEvent)
            .filter(SecurityEvent.organization_id == user.organization_id,
                    SecurityEvent.agent_id.in_(ids) if ids else False)
            .order_by(SecurityEvent.created_at.desc(), SecurityEvent.id.desc()).all())
    return paginate(rows, cursor, limit, event_out)


@app.get("/api/v1/incidents")
def list_incidents(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "SECURITY_ANALYST", "DEPARTMENT_MANAGER", "DEVELOPER")
    ids = visible_agent_ids(db, user)
    rows = (db.query(Incident)
            .filter(Incident.organization_id == user.organization_id,
                    Incident.agent_id.in_(ids) if ids else False)
            .order_by(Incident.created_at.desc(), Incident.id.desc()).all())
    return [incident_out(i) for i in rows]


@app.patch("/api/v1/incidents/{incident_id}")
def patch_incident(incident_id: str, body: IncidentPatch, user: User = Depends(current_user),
                   db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(id=incident_id).first()
    if not inc or inc.organization_id != user.organization_id:
        raise ApiError(404, "not_found", "Incident not found.")
    require(user, "ADMIN", "SECURITY_ANALYST")
    if body.status not in ("open", "investigating", "resolved"):
        raise ApiError(422, "invalid_status", "Status must be open, investigating or resolved.")
    inc.status = body.status
    if inc.event_id:
        ev = db.query(SecurityEvent).filter_by(id=inc.event_id).first()
        if ev:
            ev.status = body.status
    write_audit(db, user.organization_id, "user", user.id, "incident.updated", "incident",
                inc.id, {"status": body.status})
    db.commit()
    return incident_out(inc)


# ---------- approvals ----------
def scoped_approvals(db, user):
    q = db.query(Approval).filter(Approval.organization_id == user.organization_id)
    if user.role in ("ADMIN", "SECURITY_ANALYST"):
        return q
    if user.role == "AUDITOR":
        return q.filter(Approval.status != "pending")  # history only
    if user.role == "DEPARTMENT_MANAGER":
        ids = visible_agent_ids(db, user)
        return q.filter(Approval.agent_id.in_(ids) if ids else False)
    if user.role == "DEVELOPER":
        return q.filter(Approval.requested_by_user_id == user.id)
    return q.filter(False)


@app.get("/api/v1/approvals")
def list_approvals(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = scoped_approvals(db, user).order_by(Approval.created_at.desc()).all()
    return [approval_out(db, ap) for ap in rows]


@app.post("/api/v1/approvals/{approval_id}/decision")
async def approval_decision(approval_id: str, body: DecisionIn,
                            user: User = Depends(current_user), db: Session = Depends(get_db)):
    ap = db.query(Approval).filter_by(id=approval_id).first()
    if not ap or ap.organization_id != user.organization_id:
        raise ApiError(404, "not_found", "Approval not found.")
    require(user, "ADMIN", "DEPARTMENT_MANAGER")
    if user.role == "DEPARTMENT_MANAGER":
        agent = db.query(Agent).filter_by(id=ap.agent_id).first()
        if not agent or agent.department_id != user.department_id:
            raise ApiError(404, "not_found", "Approval not found.")
    decide_approval(db, ap, user, body.approve, body.reason)
    db.commit()
    return approval_out(db, ap)


# ---------- audit ----------
def audit_out(r: AuditLog):
    return {"id": r.id, "actor_type": r.actor_type, "actor_id": r.actor_id, "action": r.action,
            "entity_type": r.entity_type, "entity_id": r.entity_id,
            "details": json.loads(r.details or "{}"), "prev_hash": r.prev_hash, "hash": r.hash,
            "created_at": r.created_at.isoformat() if r.created_at else None}


@app.get("/api/v1/audit-logs")
def list_audit(limit: int = 100, user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "SECURITY_ANALYST", "AUDITOR")
    rows = (db.query(AuditLog).filter_by(organization_id=user.organization_id)
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(max(1, min(limit, 500))).all())
    return [audit_out(r) for r in rows]


@app.get("/api/v1/audit-logs/verify")
def verify_audit(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "SECURITY_ANALYST", "AUDITOR")
    return verify_chain(db, user.organization_id)


@app.get("/api/v1/audit-logs/export")
def export_audit(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "AUDITOR")
    rows = (db.query(AuditLog).filter_by(organization_id=user.organization_id)
            .order_by(AuditLog.created_at.asc(), AuditLog.id.asc()).all())
    payload = json.dumps({"organization_id": user.organization_id,
                          "exported_at": now().isoformat(),
                          "entries": [audit_out(r) for r in rows]}, indent=2)
    write_audit(db, user.organization_id, "user", user.id, "audit.exported", "audit_log", None,
                {"entries": len(rows)})
    db.commit()
    return Response(payload, media_type="application/json",
                    headers={"Content-Disposition": "attachment; filename=audit-logs.json"})


# ---------- analytics ----------
@app.get("/api/v1/analytics/overview")
def overview(user: User = Depends(current_user), db: Session = Depends(get_db)):
    agents = scoped_agents(db, user).all() if user.role != "AUDITOR" else \
        db.query(Agent).filter_by(organization_id=user.organization_id).all()
    ids = [a.id for a in agents]
    actions = db.query(ActionRequest).filter(
        ActionRequest.organization_id == user.organization_id,
        ActionRequest.agent_id.in_(ids) if ids else False).all()
    events = [] if user.role == "AUDITOR" else db.query(SecurityEvent).filter(
        SecurityEvent.organization_id == user.organization_id,
        SecurityEvent.agent_id.in_(ids) if ids else False).order_by(
        SecurityEvent.created_at.desc()).all()
    incidents = db.query(Incident).filter(
        Incident.organization_id == user.organization_id,
        Incident.agent_id.in_(ids) if ids else False).all()
    approvals_q = scoped_approvals(db, user)
    by_sev, risk_dist = {}, {}
    for e in events:
        by_sev[e.severity] = by_sev.get(e.severity, 0) + 1
    for a in actions:
        risk_dist[a.risk_band] = risk_dist.get(a.risk_band, 0) + 1
    return {
        "total_agents": len(agents),
        "active_agents": sum(1 for a in agents if a.status == "active"),
        "total_actions": len(actions),
        "allowed": sum(1 for a in actions if a.decision == "allow"),
        "denied": sum(1 for a in actions if a.decision == "deny"),
        "pending_approvals": approvals_q.filter(Approval.status == "pending").count(),
        "open_incidents": sum(1 for i in incidents if i.status == "open"),
        "alerts_by_severity": by_sev,
        "risk_distribution": risk_dist,
        "recent_events": [event_out(e) for e in events[:10]],
    }


# ---------- simulator ----------
@app.post("/api/v1/simulator/run")
async def simulator_run(user: User = Depends(current_user), db: Session = Depends(get_db)):
    require(user, "ADMIN", "DEVELOPER")
    from .simulator import run_simulator
    results, alerts = run_simulator(db, user)
    db.commit()
    for alert in alerts:
        await hub.broadcast(user.organization_id, alert)
    return {"results": results}


# ---------- websocket ----------
@app.websocket("/ws/alerts")
async def ws_alerts(websocket: WebSocket, token: str = ""):
    try:
        payload = decode_access_token(token)
    except Exception:
        await websocket.close(code=4401)
        return
    org_id = payload.get("org")
    await websocket.accept()
    hub.join(org_id, websocket)
    try:
        await websocket.send_json({"type": "connected", "organization_id": org_id})
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        hub.leave(org_id, websocket)

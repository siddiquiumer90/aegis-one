import os
import sys
import tempfile

# Must be set before app import.
_tmp = tempfile.mkdtemp(prefix="aegis-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["AUDIT_ANCHOR_PATH"] = f"{_tmp}/anchor.json"
os.environ["ARGON2_FAST"] = "1"
os.environ["JWT_SECRET"] = "test-secret"

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db import Base, engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.services import clear_rate_limits  # noqa: E402


@pytest.fixture()
def client():
    Base.metadata.drop_all(bind=engine)
    init_db()
    clear_rate_limits()
    if os.path.exists(os.environ["AUDIT_ANCHOR_PATH"]):
        os.remove(os.environ["AUDIT_ANCHOR_PATH"])
    with TestClient(app) as c:
        yield c


def register(client, org="Org A", email="admin@a.test", password="Password123!"):
    r = client.post("/api/v1/auth/register", json={
        "organization_name": org, "email": email, "password": password,
        "full_name": "Admin A"})
    assert r.status_code == 200, r.text
    return r.json()


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def make_user(client, admin_token, email, role, department_id=None, password="Password123!"):
    r = client.post("/api/v1/users", headers=auth(admin_token), json={
        "email": email, "password": password, "full_name": email.split("@")[0],
        "role": role, "department_id": department_id})
    assert r.status_code == 200, r.text
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return login.json()["user"], login.json()["access_token"]


def make_department(client, admin_token, name="Ops"):
    r = client.post("/api/v1/departments", headers=auth(admin_token), json={"name": name})
    assert r.status_code == 200, r.text
    return r.json()


def make_agent(client, token, name="Bot", department_id=None, capabilities=None):
    r = client.post("/api/v1/agents", headers=auth(token), json={
        "name": name, "description": "test agent", "agent_type": "general",
        "department_id": department_id,
        "capabilities": capabilities or ["send_email", "read_database", "transfer_funds"]})
    assert r.status_code == 200, r.text
    return r.json()["agent"], r.json()["api_key"]


def act(client, api_key, tool, params, key):
    return client.post("/api/v1/actions", headers={"X-Agent-Key": api_key}, json={
        "tool_name": tool, "parameters": params, "idempotency_key": key})

"""Demo seed: Demo Org, one user per role, departments, 3 agents (keys printed once)."""
import json

from .audit import write_audit
from .db import SessionLocal, init_db
from .models import Agent, Department, Organization, User
from .security import hash_password
from .services import issue_agent_key, seed_default_policies

DEMO_PASSWORD = "Demo1234!"
DEMO_USERS = [
    ("admin@demo.aegis", "Demo Admin", "ADMIN", None),
    ("analyst@demo.aegis", "Demo Analyst", "SECURITY_ANALYST", None),
    ("manager@demo.aegis", "Demo Manager", "DEPARTMENT_MANAGER", "Operations"),
    ("auditor@demo.aegis", "Demo Auditor", "AUDITOR", None),
    ("developer@demo.aegis", "Demo Developer", "DEVELOPER", "Engineering"),
]


def seed():
    init_db()
    db = SessionLocal()
    try:
        if db.query(User).filter_by(email="admin@demo.aegis").first():
            print("Demo data already exists (admin@demo.aegis). Nothing seeded.")
            print("To reseed from scratch, delete aegis.db and run seed again.")
            return
        org = Organization(name="Demo Org")
        db.add(org)
        db.flush()
        depts = {}
        for name in ("Engineering", "Operations"):
            d = Department(organization_id=org.id, name=name)
            db.add(d)
            db.flush()
            depts[name] = d
        users = {}
        for email, name, role, dept in DEMO_USERS:
            u = User(organization_id=org.id, email=email,
                     password_hash=hash_password(DEMO_PASSWORD), full_name=name, role=role,
                     department_id=depts[dept].id if dept else None)
            db.add(u)
            db.flush()
            users[role] = u
        seed_default_policies(db, org.id)
        agents = [
            ("Email Assistant", "Sends routine team emails", "assistant",
             depts["Operations"].id, ["send_email"]),
            ("Data Reader", "Reads reports from the database", "data",
             depts["Engineering"].id, ["read_database"]),
            ("Finance Bot", "Prepares vendor payments (high impact)", "finance",
             depts["Operations"].id, ["transfer_funds", "send_email"]),
        ]
        keys = []
        for name, desc, typ, dept_id, caps in agents:
            a = Agent(organization_id=org.id, department_id=dept_id,
                      owner_id=users["DEVELOPER"].id, name=name, description=desc,
                      agent_type=typ, status="active", capabilities=json.dumps(caps))
            db.add(a)
            db.flush()
            keys.append((name, issue_agent_key(db, a)))
        write_audit(db, org.id, "system", None, "demo.seeded", "organization", org.id, {})
        db.commit()
        print("Demo Org seeded.")
        print(f"Demo password for all users: {DEMO_PASSWORD}")
        for email, name, role, _ in DEMO_USERS:
            print(f"  {role:20s} {email}")
        print("Agent API keys (shown ONCE - copy them now):")
        for name, key in keys:
            print(f"  {name}: {key}")
    finally:
        db.close()

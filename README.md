# AEGIS ONE

AI agent trust and security platform. Every protected action an AI agent attempts is
checked against policy, then **allowed, denied, or held for human approval**, and
recorded in a tamper-evident, hash-chained audit log.

Agents never call protected tools directly. They call the AEGIS gateway
(`POST /api/v1/actions` with an agent API key); only the server executes an allowed
or approved action through its connector. In this MVP the connector is **simulated**
(no real email/money/database is touched) and says so in every result.

Highlights: 5-role RBAC enforced on the backend, prompt-injection detection in
English + Hindi/Hinglish, sensitive-data redaction before storage (email, Indian
phone, PAN, Aadhaar-like, Luhn-valid card, API keys), explainable risk score,
approval workflow (30-min expiry, single-use, no self-approval), live WebSocket
alerts, one-click Attack Simulator (6 real demo scenarios), Python SDK.

## Run it on Windows from D: (weak laptop friendly, SQLite, no Docker)

Do these steps one by one in **Command Prompt** or **PowerShell**. Keep the project
on `D:` so C: does not fill up.

```bat
D:
cd D:\aegis-one\backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m app.cli seed
uvicorn app.main:app --port 8000
```

Notes, line by line:

1. `D:` — switch to the D drive (change the folder path if you unzipped elsewhere).
2. `cd D:\aegis-one\backend` — go into the backend folder. All backend commands run from here.
3. `python -m venv .venv` — create a private Python environment inside the project (first time only; takes a minute).
4. `.venv\Scripts\activate` — turn it on. Your prompt now starts with `(.venv)`. Do this in every new terminal.
5. `pip install -r requirements.txt` — install pinned dependencies (first time only; needs internet, a few minutes on a slow laptop).
6. `python -m app.cli seed` — create the demo organization, users, and agents. **Copy the 3 agent API keys it prints — they are shown only once.**
7. `uvicorn app.main:app --port 8000` — start the backend. Leave this terminal open. Check http://localhost:8000/health and API docs at http://localhost:8000/docs.

Then, in a **second terminal**, start the frontend:

```bat
D:
cd D:\aegis-one\frontend
npm install
npm run dev
```

Open http://localhost:5173 and log in with a demo account below.

Run the tests (backend terminal, venv active):

```bat
cd D:\aegis-one\backend
python -m pytest tests\ -q
```

Run the 6-scenario demo script against the live backend (third terminal, backend venv active):

```bat
cd D:\aegis-one
python scripts\demo.py
```

Verify the audit chain any time:

```bat
cd D:\aegis-one\backend
python -m app.cli verify-audit
```

## Demo accounts (seeded, demo only — change before any real use)

Password for all: `Demo1234!`

| Role | Email |
|---|---|
| Admin | admin@demo.aegis |
| Security Analyst | analyst@demo.aegis |
| Department Manager | manager@demo.aegis |
| Auditor | auditor@demo.aegis |
| Developer | developer@demo.aegis |

Seed also creates departments (Engineering, Operations), default tool policies
(`send_email` allowed, `read_database` allowed, `transfer_funds` allowed but
high-impact → approval, `delete_records` blocked), and 3 agents owned by the
developer (keys printed once by the seed command).

## Using the SDK

```python
import sys
sys.path.insert(0, "agent-sdk")
from aegis_sdk import AegisClient

client = AegisClient("http://localhost:8000", api_key="aegis_...")  # key from seed/UI
result = client.act("send_email",
                    {"to": "ops-team", "subject": "Hi", "body": "Hello"},
                    idempotency_key="unique-id-for-this-attempt")
print(result["decision"], result["risk_score"], result["reasons"])
```

## Docker (optional, PostgreSQL)

```bat
docker compose up --build
docker compose exec backend python -m app.cli seed
```

Backend http://localhost:8000, frontend http://localhost:5173, PostgreSQL on 5432.
Not verified on the owner's laptop; SQLite path above is the primary one.

## Configuration

See `.env.example`. Defaults need no configuration: SQLite at `backend/aegis.db`.
Set `DATABASE_URL` for PostgreSQL, a real `JWT_SECRET` (32+ chars) and `FERNET_KEY`
for anything beyond local demo, `COOKIE_SECURE=true` behind HTTPS.

## Honest limitations

- Tool execution is **simulated**; no real email/payment/database connector yet.
- Detectors are rule-based v1. Precision/recall are measured on a small synthetic
  set only (docs/detector-evaluation.md) — paraphrased/encoded injection will miss.
- Tenant isolation is enforced in the service layer; PostgreSQL row-level security
  (second layer) is not implemented yet (docs/adr/0002).
- Rate limits and WebSocket rooms are in-memory, single-process (Redis needed to scale out).
- Schema is created with `create_all` (no Alembic migrations yet).
- Forgot-password prints the reset token to the server console (no email service yet).
- Audit log is tamper-evident, not tamper-proof; anchor file should move to external storage in production.
- Risk score is a priority score, not a probability.

Docs: `docs/brief.md` (original brief), `docs/threat-model.md`, `docs/adr/`,
`docs/detector-evaluation.md`, `PROJECT_STATE.md`.

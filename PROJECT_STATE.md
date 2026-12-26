# PROJECT_STATE — AEGIS ONE

Last updated: 26 Dec 2026. Read this first in every new session, with docs/brief.md.

## What was built (MVP, backend)

FastAPI modular monolith in `backend/` (frontend built separately in `frontend/`):

- Auth: register (first user = Admin, default policies seeded), login, refresh
  rotation + reuse detection (HttpOnly cookie), logout, me, forgot/reset password
  (dev token printed to console). Argon2id passwords, 15-min JWT access tokens.
- RBAC: ADMIN / SECURITY_ANALYST / DEPARTMENT_MANAGER / AUDITOR / DEVELOPER,
  enforced per the brief's table on every endpoint; cross-org = 404.
- Agents + API keys: shown once, SHA-256 hashed, scoped, rotate/revoke, active/inactive.
- Policies: per-org tool rules; defaults send_email/read_database allowed,
  transfer_funds high-impact, delete_records blocked. Unknown tool = default deny.
- Gateway `POST /api/v1/actions`: policy + detectors (EN/Hindi/Hinglish injection;
  email/phone/PAN/Aadhaar-like/card-Luhn/API-key sensitive data), redaction before
  storage, deny > approval > allow, detector failure fails closed, idempotency per
  agent+key, simulated connector execution server-side, events + incidents on deny.
- Risk score: severity base + sensitive/permission/repeat bonuses, bands, factors.
  Priority score, not a probability.
- Approvals: param-hash bound, 30-min expiry, single-use, no self-approval,
  Fernet-encrypted params deleted after decision/expiry.
- Audit: per-org hash chain, verify API + CLI, JSON export, anchor file outside DB.
- Analytics overview (real counts, role-scoped), cursor-paginated events,
  WebSocket `/ws/alerts?token=` org-scoped live alerts.
- Simulator: `POST /api/v1/simulator/run` runs the 6 MVP demo scenarios for real.
- Seed CLI (Demo Org, 5 role users, 3 agents), Python SDK (`agent-sdk/aegis_sdk.py`),
  `scripts/demo.py`, `scripts/eval_detectors.py`, threat model, 4 ADRs.
- Error format `{"error":{"code","message","request_id"}}` + `X-Request-ID` header.
  CORS for localhost:5173. In-memory rate limits (login/forgot/actions).

## Verified (actually run, 26 Dec 2026)

- `python -m pytest tests/ -q` in backend → **30 passed** (6 demo steps via
  simulator, RBAC matrix cells, auth + refresh reuse, approval expiry/self/replay,
  idempotency, redaction incl. DB check, cross-org, audit tamper, detector metrics,
  WebSocket alert, pagination, analytics).
- Detector eval on 44 labelled synthetic cases: **precision 0.960, recall 1.000**
  (1 false positive: "Developer mode documentation…" benign case). Synthetic only.
- Live server + seed + `scripts/demo.py` → **6/6 checks passed**.
- `python -m app.cli verify-audit` → valid; after manually editing one audit row in
  SQLite → `valid=False`, correct first_bad_id, exit code 1.
- Pinned dependency versions installed and imported successfully.

## Not verified

- Docker Compose run (backend/frontend/PostgreSQL) — files written, not run here.
- PostgreSQL runtime path (driver pinned; tests ran on SQLite).
- Frontend integration (built by another agent against the API contract).
- Windows laptop run (commands written for D: + venv; not run on Windows).

## Known limitations / decisions

- Simulated connector only; no real tools. Rule detectors v1 only.
- Tenant isolation service-layer only; PostgreSQL RLS deferred (ADR-0002).
- In-memory rate limit + WS rooms (single process); create_all instead of Alembic.
- Dev defaults: JWT_SECRET/FERNET derivation, COOKIE_SECURE=false, demo password.
  Change all before any real deployment.
- Simulator creates a system developer user + "Aegis Simulator" agent per org and a
  "Simulator Isolation Check Org" for scenario 5; scenario 6 checks tamper detection
  on an in-memory copy (real DB edit is caught by CLI verify-audit, tested).
- Auditor analytics counts are org-wide but recent_events is empty (Auditor has no
  events access per RBAC table). Manager/Developer analytics are scoped.

## Run commands

Backend (from `backend/`, venv active): `python -m app.cli seed` then
`uvicorn app.main:app --port 8000`. Tests: `python -m pytest tests/ -q`.
Demo: `python scripts/demo.py` (repo root, backend running).
Audit: `python -m app.cli verify-audit`. Full Windows steps in README.md.

## Next steps (only after owner approval)

1. Owner runs it on D:, clicks through UI, reports issues.
2. PostgreSQL RLS + Alembic migrations + Redis rate limits (production hardening).
3. Real connector (one tool, allowlisted) behind the gateway.
4. Detector v2: bigger labelled set from real misses; later LLM detector.

## Integration verification (2026-12-26, coordinator)
- Fixed frontend/backend enum mismatch: agent status active/inactive, incident open/investigating/resolved (lowercase, as backend enforces).
- Re-ran: backend pytest 30 passed; frontend Vitest 12 passed; npm run build succeeded (chunk-size warning only).
- Live smoke on temp SQLite DB: seed -> uvicorn -> scripts/demo.py 6/6 PASS -> verify-audit valid (12 entries). Temp DB deleted; no demo DB shipped, so first seed prints fresh agent keys.
- Not verified: Docker Compose, PostgreSQL runtime, Windows laptop, browser end-to-end click-through.

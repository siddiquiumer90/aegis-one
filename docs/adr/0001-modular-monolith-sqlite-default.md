# ADR-0001: Modular monolith, SQLite by default, PostgreSQL via DATABASE_URL

Status: accepted (26 Dec 2026)

The owner runs a weak Windows laptop with a nearly full C: drive; the project must
run from D: with zero extra services. So: one FastAPI modular monolith (modules:
auth, agents, policies, gateway, detectors, approvals, audit, analytics), SQLite
file by default, and `DATABASE_URL` switches to PostgreSQL (psycopg driver pinned)
with no code change. Docker Compose provides backend + frontend + PostgreSQL for
the "proper" setup.

Rejected: microservices (operational cost, no benefit at MVP scale); PostgreSQL-only
(blocks the owner's laptop demo); Redis for rate limits/pub-sub (in-memory versions
are documented as single-process limitations until multi-instance deployment).

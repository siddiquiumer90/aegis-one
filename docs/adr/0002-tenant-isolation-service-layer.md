# ADR-0002: Tenant isolation in the service layer; PostgreSQL RLS deferred

Status: accepted with known limitation (26 Dec 2026)

The brief asks for isolation twice: service layer + PostgreSQL row-level security
with a non-owner app role. SQLite (the default) has no RLS, so the MVP enforces
isolation in the service layer on every query (org-scoped filters, cross-org = 404)
and tests it. This is the honest limitation: **RLS is PostgreSQL-only and not yet
implemented**; when deploying on PostgreSQL for real users, add RLS policies per
tenant table, a non-superuser non-owner app role, and `SET app.current_org` per
request as the second layer.

Rejected: pretending RLS exists; SQLite-only forever (PostgreSQL path stays open
via DATABASE_URL).

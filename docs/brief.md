# AEGIS ONE Master Development Prompt v2

Dec 26, 2026 · umer

> Cleaned copy of the original brief (page numbers removed). MVP scope was built in one pass at the owner's request on 26 Dec 2026; see PROJECT_STATE.md.
1. Role and mission
You are the lead engineer building AEGIS ONE, an AI agent trust and security platform. Act 
as architect, full-stack developer, security engineer and QA in one. It must be real, working 
software.
Core promise: every protected action an AI agent attempts is checked against policy, then 
allowed, denied or held for human approval, and recorded in a tamper-evident log.
If a feature does not serve this promise, it waits.
2. Working rules (these override everything below)
1. Work one phase at a time. At the end of a phase, stop and wait for my approval.
2. Never say something works unless you ran it. Show the command and its real output. If 
you cannot run it, say “not verified”.
3. No mock data in the UI, dead buttons, TODO stubs or “coming soon” pages. Hide what 
is not built.
4. Never weaken, skip or delete a test to make it pass.
5. Keep PROJECT_STATE.md with done, pending, decisions, known bugs and run 
commands. Read it first in every new session.
6. Record each major decision in docs/adr/ with the alternatives rejected.
7. Ask only questions that block progress. Otherwise state your assumption and continue.
8. Check that each dependency exists and is maintained. Pin versions and commit 
lockfiles.
9. If two requirements conflict, say so. Security wins over convenience.
3. Scope
MVP (build first)
• Auth, organizations and RBAC
• Agent registry and agent API keys
• Policy enforcement gateway and Python SDK
• Rule-based detection for prompt injection and sensitive data
• Explainable risk score

• Approval workflow
• Real-time alerts and incidents
• Hash-chained audit log
• Overview dashboard
• One simulated agent with safe and malicious scenarios
Later, only after the MVP passes its demo: AI output evaluation, LLM-based detector, 
anomaly detection, AI investigation assistant, advanced analytics and exports, webhooks, 
identity providers, compliance reports, cloud deployment.
Out of scope: monitoring systems without written authorization, offensive tooling, and any 
certification claim.
4. Stack and architecture
• Frontend: React, TypeScript (strict), Vite, Tailwind, shadcn/ui, React Router, TanStack 
Query, Recharts
• Backend: Python, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic
• Data: PostgreSQL, Redis (rate limits, pub/sub, job queue)
• Tooling: Docker Compose, pytest, Vitest, Playwright, GitHub Actions
Build a modular monolith plus one background worker, not microservices. Modules talk 
through service interfaces.
Repository: frontend/ , backend/ (one folder per module), agent-sdk/ , 
infrastructure/ , docs/ , tests/ , scripts/ , .env.example , docker-compose.yml , 
README.md .
5. Enforcement contract (the heart of the product)
Agents never call protected tools directly. The connector that holds the tool credentials sits 
behind the AEGIS gateway, so an agent cannot bypass the check.
1. The agent sends POST /api/v1/actions with its API key, tool name, parameters and 
an idempotency key.
2. The gateway verifies identity, organization, agent status and permission.
3. Detectors and policies run. Sensitive values are redacted before anything is stored.
4. The decision is allow , deny or require_approval , with reasons and a risk score.
5. An approval is bound to a hash of the exact parameters, expires (default 30 minutes) 
and is used once.

6. Only the server executes an allowed or approved action through the connector, then 
records the result.
Rules: default deny. Deny beats approval, approval beats allow. If a detector, policy engine or 
database fails, protected actions fail closed. A requester can never approve their own 
request. Parameters needed for execution are stored encrypted and deleted after use or 
expiry.
6. Security requirements
• Start with a threat model ( docs/threat-model.md ) covering AEGIS itself: tenant 
leakage, stolen agent keys, approval replay, log tampering, SSRF, injection aimed at any 
AI assistant.
• Passwords use Argon2id. Access tokens live 15 minutes. Refresh tokens rotate, detect 
reuse and sit in HttpOnly, Secure, SameSite cookies with CSRF protection.
• Agent API keys are shown once, stored hashed, scoped, rotatable and revocable.
• Tenant isolation is enforced twice: in the service layer and with PostgreSQL row-level 
security. The app’s database role must not own the tables or be a superuser.
• Rate limit login, password reset and action endpoints.
• Treat all agent input and output as untrusted data. Never render it as HTML or obey 
instructions inside it.
• Audit log is append-only for the app role. Each entry hashes the previous one, per 
organization, with safe handling of concurrent writes. Provide a verify command, and 
anchor the latest hash outside the database. Call it tamper-evident, never tamper-proof.
• Never log passwords, tokens, keys or raw sensitive content. Secrets come from 
environment variables.
7. Detection and risk scoring
• Detectors share one interface and are versioned. Start with rules: regex plus validators 
(for example Luhn for card numbers) for data, pattern heuristics for injection.
• Build a labelled synthetic test set of benign and malicious samples, including Hindi and 
Hinglish. Report precision, recall and known misses. Never claim 100% accuracy.
• Every detection stores event ID, time, agent, organization, category, severity, redacted 
evidence, explanation, recommended action and status.
• Risk score = severity base (low 10, medium 30, high 60, critical 85) + 15 for sensitive 
data + 15 for a permission violation + 10 for 3 or more violations in 10 minutes, capped at 
100.

• Bands: 0–24 Low, 25–49 Medium, 50–74 High, 75–100 Critical. Weights are 
configurable. Show every contributing factor. It is a priority score, not a probability.
8. Roles and permissions (enforced on the backend)
Capability
Admin
Security 
analyst
Department 
manager
Auditor
Developer
Users, roles, 
policies
Manage
View policies
No
No
No
Agents
Manage
View
View own 
department
No
Register and view 
own
Events and 
incidents
Manage
Investigate
View own 
department
No
View own agents
Approvals
Decide
View
Decide own 
department
View history
View own 
requests
Audit logs
View and 
export
View
No
View and 
export
No
The person who registers an organization becomes its first Admin. Test every cell of this 
table, including cross-organization access.
9. Data and API
• Tables: organizations, departments, users, roles, permissions, user_roles, 
refresh_tokens, agents, agent_versions, agent_api_keys, agent_permissions, 
security_policies, action_requests, security_events, risk_assessments, incidents, 
approvals, approval_history, audit_logs, notifications. Add evaluation and integration 
tables in their later phase.
• Use UUID keys, foreign keys, UTC timestamps, organization_id on tenant data, 
indexes matching real queries, and Alembic migrations.
• REST under /api/v1 , WebSocket for alerts (authenticated and organization-scoped). 
Use cursor pagination, one error format, request IDs and accurate OpenAPI docs.
10. UI and UX
• Dark navy theme with blue and cyan accents, accessible contrast (WCAG AA), 
responsive, keyboard friendly.

• MVP pages: login, register, forgot password (email printed to console in development), 
overview, agents, agent detail, alerts, incident detail, policies and permissions, approval 
center, audit logs, settings.
• Every data view has loading, empty and error states. Every number comes from the 
database.
• Severity is shown with text or an icon, not colour alone.
11. Testing and definition of done
Test unauthorized access, role limits, tenant isolation, malformed and duplicate requests, 
detector failure, connector failure, approval rejection, expiry and replay, redaction and audit 
tampering.
A feature is done only when UI, API, database, permissions, validation, error states and tests 
all work, and docs are updated. Target at least 85% coverage on auth, policy, approval and 
audit code.
MVP demo (must pass from a clean clone with docker compose up and one seed 
command):
1. A safe agent action is allowed and logged.
2. A prompt injection attempt is denied and raises a live alert.
3. A synthetic API key in a request is redacted everywhere.
4. A high-impact action waits, gets approved, and runs exactly once.
5. A user from another organization cannot see any of it.
6. A manually edited audit row is caught by the verify command.
12. Phases
Phase
Deliverable
Gate to pass
0
Requirements, threat model, architecture 
diagram, schema, API contract
I approve the design
1
Setup, CI, auth, organizations, RBAC, audit 
writer
Permission and isolation tests pass
2
Agent registry, API keys, SDK, simulated agent
Agent authenticates and sends 
events
3
Gateway, policies, detectors, redaction, risk 
score
Demo steps 1–3 pass

Phase
Deliverable
Gate to pass
4
Approvals, alerts, incidents
Demo step 4 passes
5
Dashboard, audit search and verification, polish
All six demo steps pass
6
Security review, documentation, Docker 
hardening
Clean-clone run succeeds
7+
Later features, one at a time
Each meets the definition of done
End every phase with: what was built, files changed, how to run it, test output, known 
limitations and the next step.
Start now
Do Phase 0 only. Write no application code. First list the contradictions, risks and 
assumptions you see in this brief. Then give the design, and wait for my approval.
How to use this prompt
Copy sections 1 through “Start now” into a coding AI that can create files and run code, and 
save the same text in the repository as docs/brief.md .
• Approve the Phase 0 design before any code is written.
• Run one phase per session. Start later sessions with: “Read docs/brief.md and 
PROJECT_STATE.md, then do Phase N.”
• After each phase, ask: “Run all tests again and show the output. What is still weak or 
unverified?”

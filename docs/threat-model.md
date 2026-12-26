# AEGIS ONE — Threat model

Scope: the AEGIS platform itself (MVP). Assets: user accounts, agent API keys,
approval integrity, audit history, tenant data, and the (simulated) tool connector.
Rule of the product: agents never call protected tools directly; the connector sits
behind the gateway, so an agent cannot bypass the check.

## Threats and mitigations

| Threat | Mitigation in MVP | Remaining risk |
|---|---|---|
| Tenant leakage (org A sees org B data) | Every tenant row carries `organization_id`; service layer scopes every query by the caller's org; cross-org IDs return 404. Tested. | PostgreSQL row-level security (second layer) is **not** implemented yet — see ADR-0002. A service-layer bug could leak. |
| Stolen agent API key | Keys shown once, stored as SHA-256 hash, scoped to capabilities, rotatable/revocable, inactive agents blocked, action rate limit per agent. | A stolen active key can act until revoked; no IP allowlist or key expiry yet. |
| Approval replay / parameter swap | Approval bound to SHA-256 hash of exact parameters; single-use (replay → 409); 30-minute expiry (→ 410); requester can never approve own request; stored params Fernet-encrypted and deleted after decision/expiry. | Approver social engineering is out of scope. |
| Audit log tampering | Per-org hash chain (each entry hashes the previous), verify endpoint + CLI, latest hash anchored to a file outside the DB (`audit_anchor.json`). Tamper-**evident**, never tamper-proof. | Attacker with DB + anchor file write access can rewrite both. Anchor should move to external storage in production. |
| Prompt injection (EN + Hindi/Hinglish) | Rule detector v1 blocks known patterns before policy decision; deny beats approval; detector failure fails closed. | Paraphrased/encoded/multi-turn injection will miss. Measured on a small synthetic set only (docs/detector-evaluation.md). |
| Sensitive data leakage via logs/storage | Detectors redact email/phone/PAN/Aadhaar-like/card/API-key before storage; raw values never stored or returned; passwords/tokens/keys never logged. | Novel secret formats may pass unredacted. |
| Credential attacks | Argon2id password hashing; 15-min JWT access tokens; refresh rotation with reuse detection (reuse revokes all sessions); HttpOnly SameSite cookie; login/forgot/action rate limits (in-memory). | No MFA; rate limits are per-process (Redis needed for multi-instance); CSRF: SameSite=Lax + Bearer header for API calls, refresh cookie is path-scoped. Set `COOKIE_SECURE=true` behind HTTPS. |
| SSRF | MVP connector is simulated and makes no outbound requests; no user-supplied URLs are fetched. | Real connectors must add URL allowlists and private-IP blocking before any HTTP tool ships. |
| Injection aimed at an AI assistant / UI | Agent input treated as untrusted data; API returns JSON only; frontend must render as text, never HTML, and never obey instructions inside agent content. | Depends on frontend discipline (React escapes by default). |
| Privilege escalation via RBAC gaps | Backend enforces the brief's role table on every endpoint; tested per cell including cross-org. | New endpoints must add tests for every role. |
| Denial of service | In-memory rate limits on login, forgot-password, actions. | Single process only; no global limits or payload size caps beyond framework defaults. |

## Out of scope (MVP)

Monitoring systems without written authorization, offensive tooling, any
certification/compliance claim, real tool execution (connector is simulated).

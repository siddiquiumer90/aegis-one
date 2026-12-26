# ADR-0003: Approvals bound to parameter hash; params encrypted at rest, deleted after use

Status: accepted (26 Dec 2026)

A high-impact action stores: redacted params (for display/audit), a SHA-256 hash of
the exact original parameters, and the original parameters Fernet-encrypted
(`cryptography`, key from `FERNET_KEY` env; dev-only derivation from JWT_SECRET if
unset — set a real key in production). On approval the server decrypts, re-hashes,
and executes only if the hash matches the approval's bound hash. Approvals expire in
30 minutes, are single-use (replay → 409), the requester can never self-approve, and
the encrypted params are deleted after approval, rejection, or expiry.

Rejected: storing raw params (leaks secrets); re-asking the agent for params at
approval time (agent could swap them); approval without expiry.

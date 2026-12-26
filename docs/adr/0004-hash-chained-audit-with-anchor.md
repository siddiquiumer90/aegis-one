# ADR-0004: Hash-chained audit log with external anchor file

Status: accepted (26 Dec 2026)

Each org has an append-only audit chain: entry hash = SHA-256(prev_hash + canonical
entry). Verification (API + `python -m app.cli verify-audit`) recomputes the chain
and reports the first bad entry. The latest hash per org is also written to
`backend/audit_anchor.json` (or `AUDIT_ANCHOR_PATH`), outside the database, so
rewriting the tail of the DB alone is detectable. This is tamper-**evident**, never
tamper-proof: an attacker who can write both DB and anchor can rewrite history.
Production should anchor to external/WORM storage and make the table append-only
for the app's DB role.

Rejected: plain log table (silent edits undetectable); blockchain (cost/complexity
with no benefit here).

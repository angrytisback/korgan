# ADR 0012 — Resolve the authenticated principal in one database round trip

Status: **Proposed (not implemented; needs a live PostgreSQL to regenerate the `.sqlx` cache)**

## Context
Every authenticated request runs `authenticate_request`
(`src/adapters/inbound/http/extractors/auth.rs`):

1. verify the Ed25519 signature and claims (CPU only),
2. `GET blacklist:session:<sid>` on Redis,
3. `SELECT … FROM sessions WHERE id = $1` (`session_repo.find_by_id`),
4. `SELECT … FROM users WHERE id = $1` (`user_repo.find_by_id`),
5. step-up routes only: `passkey_repo.list_by_user_id` when MFA is off.

That is one Redis and two PostgreSQL round trips per request, serialised, plus a full `User`
row (including the password hash column set) loaded only to read `status` and `role`. At the
10k+ concurrent session target the two PostgreSQL lookups dominate pool occupancy for the cheapest
endpoints. The number of round trips is read from the code; the latency effect is **not measured**.

## Decision (proposed)
Add one read-only port, `AuthContextReader::find_active_context(sid) -> Option<(Session, UserAuthView)>`,
implemented in the Postgres adapter as a single `sessions JOIN users` query that returns only the
columns the extractor needs (no credential material). Revocation semantics stay exactly as they are:
the Redis blacklist remains the fast path, the database remains the source of truth, the check stays
fail-closed. No cache is introduced, so revocation latency does not change.

## Alternatives considered
- **Short-TTL in-process session cache.** Removes the queries but delays revocation by the TTL and
  needs invalidation across replicas. Rejected: it weakens a security property for a latency gain.
- **Keep two queries, run them with `tokio::try_join!`.** Halves wall latency but not pool occupancy.
  Cheap fallback if the join port is rejected.
- **Do nothing.** Acceptable until a load test shows the pool is the bottleneck.

## Consequences
- (+) One round trip and a narrower row for the hottest path; credential columns never loaded by the extractor.
- (−) A new port plus a hand-written query; `.sqlx` must be regenerated (`cargo sqlx prepare`), which this
  review could not do (no local PostgreSQL).
- Verification plan: `scripts/loadtest.py` before/after with `statement_timeout` unchanged, and the existing
  `real_db.rs` / e2e suites for behaviour parity (revoked, expired, banned and deleted principals).

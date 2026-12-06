# ADR 0012 — Resolve the authenticated principal in one database round trip

Status: **Accepted, implemented (credential columns are still loaded; see Follow-up)**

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
endpoints. The number of round trips is read from the code.

## Decision
`SessionRepository` gains `find_with_owner(sid) -> Option<SessionWithOwner { session, owner: Option<User> }>`.
The trait supplies a default (session only, `owner: None`), so in-memory test doubles and every
`AppState` constructor are unchanged; the extractor loads the user itself when `owner` is `None`.
The Postgres adapter overrides it with one `sessions JOIN users` query (runtime `query_as`, aliased
`s_*` / `u_*` columns, no `.sqlx` cache entry needed). The extractor also rejects an owner whose id
differs from the token subject. Revocation semantics are unchanged: Redis blacklist first, the database
stays the source of truth, every lookup failure is a fail-closed 503, and no cache is introduced.

A separate `AuthContextReader` port was considered and dropped: it would have forced a new field on
`AppState` and a stub in all fifteen test state builders for no behavioural gain.

## Alternatives considered
- **Short-TTL in-process session cache.** Removes the queries but delays revocation by the TTL and
  needs invalidation across replicas. Rejected: it weakens a security property for a latency gain.
- **`tokio::try_join!` of the two existing lookups.** Same pool occupancy (two connections at once). Rejected.
- **Dedicated narrow view (no credential columns).** Cleaner, but `User` is what handlers consume today;
  tracked as follow-up.

## Consequences
- (+) One round trip instead of two on the hottest path.
- (+) Measured with `bench_auth_lookup_round_trips` (`tests/real_db.rs`, local PostgreSQL 17 container,
  debug build, 16 tasks × 2 000 lookups, three runs): two queries 391–399 ms, joined query 171–175 ms
  (about 2.3×). Loopback numbers; a network hop widens the gap. End-to-end HTTP load was not measured.
- (−) The joined query duplicates the column lists of `sessions` and `users`; the parity test
  `find_with_owner_joins_session_and_user_in_one_lookup` guards against drift.

## Follow-up
- Load only `status`, `role` and the other fields the extractor needs (no `password_hash`) once handlers
  stop consuming a full `User` from `AuthUser`.
- The step-up path still lists passkeys per request when MFA is off (`extractors/auth.rs`).

# ADR 0009 — Unit of work and atomic audit

Status: Accepted · Issue: A-02 (full atomicity) · Complements: [ADR 0005](0005-transactional-outbox-for-audit.md)

## Context
The outbox in ADR 0005 persisted events before the request returned, but not in the **same SQL transaction** as the business state change: if the process died between commit and enqueue, a single event could be lost, or conversely an audit entry could describe a change that never occurred. Audit calls were scattered across use cases mixing PG mutations and Redis operations (32 call sites).

## Decision
- `application::unit_of_work::UnitOfWork` port: `run(work)` opens a transaction; commits if `work` returns `Ok`, rolls back on `Err` or if the future is dropped (client disconnect).
- The Postgres adapter (`PostgresUnitOfWork`) propagates the transaction as a **task-local**. Repositories acquire connections via `DbConn::acquire`: returning the ambient transaction if inside a unit of work, or a pool connection otherwise. Repository-level `begin()` calls become savepoints inside a unit of work. Nested `run` calls join the outer transaction.
- `EventBus::audited(work, audit)` and `audited_with(work, |result| audit)`: the business work and `audit_outbox` `INSERT` run in the same transaction; if the audit write fails, the work is rolled back (fail-closed). When no unit of work/outbox is present (in-memory fakes), it falls back to `work` + `record_audit`, keeping use-case constructors unchanged.
- Whenever an audit event **describes a PG mutation**, `audited` is used (registration, login + counter reset, failed-login counter/lockout, MFA, password, session, ban/unban, passkey, OAuth, token reuse...). When there is **no PG mutation** (rate limits, unknown user, blocked login, Redis-only flows, passkey read errors, forgot-password), `record_audit` remains because there is nothing to make atomic with (11 call sites).
- Redis side effects (blacklist sync, rate-limiter reset) run outside the transaction, after commit. Distributed atomicity between PG and Redis is neither present nor targeted.

## Constraints
- `work` must invoke repositories directly and **must not contain `tokio::spawn`/`shielded`**: another task will not join the ambient transaction and risks deadlocks.
- `work` must not perform long-running external I/O (Argon2, HIBP, Redis, HTTP) because the transaction holds a DB connection. Converted blocks contain only short DB calls.

## Consequences
- (+) An accepted state change and its audit record either both exist or neither does; the gap window is closed.
- (+) Verified against real PostgreSQL 17: commit, rollback on business error, rollback on audit `INSERT` error (fail-closed), rollback on caller cancellation, and **20 concurrent units of work on a single-connection pool** (proving no second connection is acquired). A mutation disabling the atomic path breaks three of these tests.
- (+) Cost: ≈ 1.4 ms for a single sequential caller (one extra `INSERT` in the same transaction), within measurement noise at 16 concurrent callers; see `docs/LOAD_TESTING.md`.
- (−) The request path awaits a DB transaction; when the DB is down there is no in-memory fallback for audit logging because the transaction itself fails (and no state change occurs either).
- (−) The ambient transaction is an implicit mechanism; adding a new `tokio::spawn` silently opts out. Constraints are therefore documented both in code and here.

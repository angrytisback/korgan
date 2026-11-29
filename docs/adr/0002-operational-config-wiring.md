# ADR 0002 — Wire pool, worker, and login settings end-to-end

Status: Accepted · Issues: A-04, A-07, A-15 (partial)

## Context
`database.min_connections`, `acquire_timeout_secs`, `idle_timeout_secs`, `redis.pool_size`, and `connect_timeout_secs` were validated at startup but never applied; pools ran with library defaults (30s acquire timeout, unbounded wait in Redis). GC interval/batch/retention, drain duration, queue capacity, and the login IP budget were hardcoded. `rate_limit.login_max_requests` and `window_secs` were not wired to the login path.

## Decision
- The Postgres pool applies all configuration keys and sets a server-side `statement_timeout` on every connection (`database.statement_timeout_secs`, default 15s, `0` = disabled).
- The Redis pool is bounded by `pool_size` and `connect_timeout_secs` (wait/create/recycle); timeouts return `503` via the existing fail-closed behavior.
- New `[workers]` section: `event_queue_capacity`, `gc_interval_secs`, `gc_batch_size`, `unverified_retention_secs`, `shutdown_drain_secs`. Defaults match the previous constants; `#[serde(default)]` preserves compatibility with existing config files.
- The login IP budget comes from `rate_limit.login_max_requests` / `window_secs` (default 10 / 60s, unchanged).

## Consequences
- (+) Every documented key actually does something; no false security assumptions remain.
- (−) Behavioral change: `statement_timeout` defaults to 15s. Queries exceeding 15s are now cancelled (GC batches are 500 rows; not benchmarked).
- For per-endpoint rate-limit keys, see [ADR 0008](0008-per-endpoint-rate-limits.md); for `run_migrations`, see [ADR 0007](0007-embedded-migrations-on-startup.md).

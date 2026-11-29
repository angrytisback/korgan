# ADR 0007 — Embedded migrations on startup

Status: Accepted · Issue: A-04

## Context
`database.run_migrations` (default `true`) was accepted in configuration but did nothing; the README instructed manual `cargo sqlx migrate run`, while architecture docs claimed "automatic on startup".

## Decision
Migrations are embedded into the binary via `sqlx::migrate!("./migrations")` (`bootstrap::MIGRATOR`) and applied by `bootstrap::run_migrations` before CLI commands or the server touch the database when `run_migrations = true`. `sqlx` holds a PostgreSQL advisory lock while running, so multiple replicas starting concurrently serialize safely. Environments that run migrations in a separate release step set `run_migrations = false`.

## Consequences
- (+) A single binary boots cleanly against an empty database; the documented "embedded migrations" claim holds true.
- (+) Verified against real PostgreSQL 17: empty DB, idempotency, 4 concurrent runners, and 9 migrations on real process startup.
- (−) The application DB user needs DDL privileges; otherwise set `run_migrations = false` and use a separate privileged step.
- (−) Modifying an already-applied migration file causes a `sqlx` checksum error and fails startup (intended behavior).

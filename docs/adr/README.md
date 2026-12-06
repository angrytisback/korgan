# Architecture Decision Records (ADRs)

| No | Title | Status |
|---|---|---|
| [0001](0001-event-delivery-and-mail-isolation.md) | Event delivery: isolate email from the audit path | Accepted |
| [0002](0002-operational-config-wiring.md) | Wire pool, worker, and login settings end-to-end | Accepted |
| [0003](0003-exempt-probe-routes-from-rate-limit.md) | Exempt probe routes from the rate limiter | Accepted |
| [0004](0004-worker-lifecycle-and-shutdown.md) | Worker lifecycle and shutdown ordering | Accepted |
| [0005](0005-transactional-outbox-for-audit.md) | Transactional outbox for audit delivery guarantees | Accepted, implemented |
| [0006](0006-extract-composition-root.md) | Extract composition root into the `bootstrap` module | Accepted, steps 1 & 2 implemented |
| [0007](0007-embedded-migrations-on-startup.md) | Embedded migrations on startup | Accepted |
| [0008](0008-per-endpoint-rate-limits.md) | Per-endpoint rate limits | Accepted |
| [0009](0009-unit-of-work-and-atomic-audit.md) | Unit of work and atomic audit | Accepted |
| [0010](0010-keep-single-crate-for-now.md) | Keep a single crate; enforce boundaries with the linter | Accepted |
| [0011](0011-audit-chain-ordering-and-timestamp-precision.md) | Audit chain ordering: microsecond timestamps and link-ordered tie groups | Accepted |
| [0012](0012-single-round-trip-auth-context.md) | Resolve the authenticated principal in one database round trip | Accepted, implemented |
| [0013](0013-central-cache-key-registry.md) | One registry for token-store keys | Accepted, implemented |

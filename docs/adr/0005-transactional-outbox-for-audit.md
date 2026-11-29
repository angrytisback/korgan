# ADR 0005 — Transactional outbox for audit delivery guarantees

Status: **Accepted and implemented** · Issue: A-02

## Context
The audit ledger is advertised as hash-chained, immutable, and "complete". However, events were pushed into a bounded in-memory queue via `try_send`: if the queue filled up or the process crashed, events were lost. [ADR 0001](0001-event-delivery-and-mail-isolation.md) made loss observable, but did not prevent it.

## Decision
- New table `audit_outbox` (migration `0009`): `seq` (identity), `payload` (serialized `AuditLog`), `enqueued_at`, `quarantined_at`.
- `ports::AuditOutbox` (`enqueue`, `drain`, `pending`), implemented on Postgres by `PostgresAuditLogRepository`.
- **Producer:** `EventBus::record_audit` (at 32 call sites replacing `dispatch(LogAudit)`) writes the event to the persistent queue via a single lock-free `INSERT`. Work is cancellation-protected with `shielded` and retried on transient failures. If the outbox itself fails, it falls back to the in-memory queue (legacy path) so a DB hiccup does not break the request.
- **Consumer:** `EventWorker` drains the outbox on `wake` notifications and every `audit_outbox_poll_ms`. In a single transaction, `drain` acquires the existing advisory lock, reads the oldest `audit_outbox_batch_size` rows, appends them to the chain (with the same monotonic timestamp rule), and deletes the rows. Every event is chained exactly once, and the lock is acquired per batch rather than per event.
- Unparseable rows (e.g., version skew) are quarantined via `quarantined_at`; they are not deleted and do not block the queue.
- Settings: `workers.audit_outbox_batch_size` (200), `workers.audit_outbox_poll_ms` (1000). Metrics: `korgan_audit_outbox_pending`, `korgan_audit_outbox_enqueue_failures_total`, `korgan_audit_outbox_quarantined_total`.

## Alternatives
- `send().await` for audit (backpressure): couples request latency to chain write throughput and does not survive crashes.
- Writing the event in the **same SQL transaction** as the business operation: initially deferred, then implemented per user decision; see [ADR 0009](0009-unit-of-work-and-atomic-audit.md).

## Consequences
- (+) An accepted audit event is never lost due to a full queue, restart, or crash (verified against real PostgreSQL 17: concurrent producer/consumer, exactly-once chaining, restart, quarantine, end-to-end with queue capacity 1).
- (+) Batching chain writes reduces lock contention; in HA deployments, any replica can drain the queue.
- (+) **Atomicity:** Events describing a PG mutation are written in the same SQL transaction as the state change via [ADR 0009](0009-unit-of-work-and-atomic-audit.md), closing the gap between commit and enqueue. Events without a PG mutation (rate limits, Redis-only flows) are persisted independently via `record_audit`.
- (−) The outbox depends on the DB: when the DB is down, the fallback is the in-memory queue (legacy best-effort behavior).
- (−) New table: when `run_migrations = false`, migrations must be applied manually with the release; otherwise enqueue fails and falls back to the in-memory path (error logged).

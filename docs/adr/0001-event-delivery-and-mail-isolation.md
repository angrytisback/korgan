# ADR 0001 — Event delivery: isolate email from the audit path

Status: Accepted · Issues: A-02 (partial), A-03

## Context
All side effects (audit log persistence, verification/reset emails) passed through a single bounded `mpsc` queue and were processed sequentially by a single `EventWorker`. When SMTP/Resend delivery slowed down (lettre default timeout ~60s), audit persistence in the same loop stalled behind it. When the queue filled up, `dispatch` (`try_send`) silently dropped events, causing silent gaps in the audit chain.

## Decision
- Audit events continue to be written sequentially on the worker task (the chain is already serialized to a single writer via `pg_advisory_xact_lock`).
- Emails are sent in separate `JoinSet` tasks with at most 8 concurrent sends, at most 256 queued, and a 15s timeout per send. On overflow, emails are dropped and counted.
- Every dropped event increments `korgan_events_dropped_total{kind,reason}` and is logged. Queue capacity is configured via `workers.event_queue_capacity` (default 1024).
- The `EventBus` API did not change; `AppEvent::kind()` was added.

## Alternatives
- Separate channels (audit/mail): changes the `EventBus::new` signature and ~35 call sites; same benefit as separate tasks.
- Unbounded `spawn` for mail: unbounded memory growth.

## Consequences
- (+) A slow mail server does not delay audit persistence (tested by `stalled_mail_provider_does_not_block_audit_persistence`).
- (+) Drops are now visible and alertable.
- (−) This ADR alone does not prevent audit loss; that part was solved by [ADR 0005](0005-transactional-outbox-for-audit.md) (audit events now flow through a persistent outbox, with the in-memory queue as a fallback only).
- (−) Email ordering is no longer guaranteed (which was never required).

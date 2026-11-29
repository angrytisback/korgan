# ADR 0004 — Worker lifecycle and shutdown ordering

Status: Accepted · Issues: A-01, A-08, A-11, A-16

## Context
- `changed()` on a closed `watch` channel immediately returns `Err`. Because `build_app` dropped the stop sender, `EventWorker` entered a busy loop that never returned `Pending`, starving the executor thread it ran on (proven by test).
- `main` exited without signaling workers if the server errored, swallowing `JoinError`s.
- DB-backed gauge synchronization ran before socket bind, delaying startup by ~10s when the DB was down.
- `SessionPurgeWorker` was unused.

## Decision
- `EventWorker`: when the stop channel closes, that branch is disabled and the worker drains the event queue until it closes. For periodic workers, a closed channel is the stop signal.
- Shutdown order: store server result → wait up to `workers.shutdown_drain_secs` for shielded tasks → signal workers and await them via `join_worker` (abnormal exit is logged and fails the exit code) → return any server error.
- Gauge synchronization runs in the background after bind (listen startup time ~0.3s even when the DB is down).
- `SessionPurgeWorker` was deleted (`RetentionGcWorker` handles the same job).
- Periodic GC steps (`run_periodic`) are cancelled on shutdown: when the DB was unreachable, each purge step waited for the acquire timeout and `SIGTERM` took ~10s; now it takes <1 ms (measured). Purges are idempotent batches, so interrupting them is safe.
- `shielded` retries up to 3 times only on transient errors (`Internal`, `ServiceUnavailable`); deterministic errors (conflict, forbidden, not found, invalid token) return immediately (A-09). The process-global drain counter is kept intentionally: a process has a single shutdown drain, and the rationale is documented in code.
- An optional dedicated listener for `/metrics` (`server.metrics_addr`) ties both listeners to a single shutdown signal.

## Consequences
- (+) Pending events are drained even on unclean exit.
- (−) No `JoinSet`/`TaskTracker`/`CancellationToken` yet; raw `tokio::spawn` + `watch` remains. Full structured concurrency remains open as a separate task.
- (−) The process-global shielded counter is shared state across tests; `TaskTracker` (`tokio-util`) was not used because it would add a dependency.

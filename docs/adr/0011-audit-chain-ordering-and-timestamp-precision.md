# ADR 0011 — Audit chain ordering: microsecond timestamps and link-ordered tie groups

Status: **Accepted**

## Context
The audit log is a hash chain verified in `ORDER BY created_at, id` order. The drain (ADR 0005) and `append_and_chain` stamped each entry with `Utc::now()` (nanoseconds) and only guaranteed it was greater than its predecessor at that precision. PostgreSQL stores microseconds, so entries chained within one microsecond ended up with equal `created_at`; the `id` tie-break (random within a millisecond) then no longer matched chain order. A load run measured 789 duplicate timestamps in 8000 entries and 115 successors sorting before their predecessor, so `audit verify` reported tampering on an untouched log (`bench_audit_paths` failed with "chain broken").

The entry hash covers `created_at` at second precision only, so changing sub-second handling alters no hash, and migrations are not touched.

## Decision
1. New entries: `next_chain_timestamp` truncates to microseconds and, if not strictly after the predecessor, uses predecessor + 1 µs (both writers share it).
2. The chain tail is found by following links among the newest-timestamp rows (`LATEST_CHAIN_ENTRY_SQL`) instead of trusting `id` order, so appends to data that already contains ties extend the true tail.
3. The verifier groups entries with identical `created_at` and verifies each group in chain order (bounded at 10 000 entries). Unlinkable or forked entries are still reported as broken links.

## Alternatives considered
- **Sequence column for ordering:** exact, but needs a migration and backfill; rejected because schema stays frozen.
- **Verify only the new rule (1):** leaves existing logs with ties reported as corrupted.
- **Order by `prev_hash` links in SQL (recursive CTE):** exact but scans the whole table per page.

## Consequences
- (+) `audit verify` no longer raises false alarms under load; existing logs verify without rewriting (the table is immutable).
- (+) Tampering inside a tie group is still detected (covered by unit tests and a real-PostgreSQL test).
- (−) A tie group is buffered in memory while verifying (capped).

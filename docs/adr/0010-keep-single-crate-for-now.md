# ADR 0010 — Keep a single crate; enforce boundaries with the linter

Status: **Accepted (revisit on the triggers below)**

## Context
Korgan is one crate (~32k lines under `src/`) that ships as a single binary. A Cargo workspace (`core` / `proto` / `storage` / `server`) would make the hexagonal boundaries compiler-enforced and could cut incremental build time.

Measured on this tree: a full `cargo check` after touching `src/lib.rs` takes ~7 s and `cargo clippy --all-targets` ~10 s on a warm cache. The dependency direction is already enforced by `scripts/check_boundaries.py` in CI (0 forbidden imports, 0 unwrap/expect/todo in production code, no unannotated indexing).

## Decision
Do not split into a workspace now. Keep the module layout (`domain` → `ports` → `application` → `adapters`, composition in `bootstrap`) and the boundary linter as the enforcement mechanism. Smaller structural splits inside the crate are fine when a file grows past its cohesion (see `config/validate.rs`).

## Alternatives considered
- **Workspace split now.** Compiler-enforced layering, but ~150 files move, `pub(crate)` items become `pub` across crate boundaries (a wider API surface), the integration tests and `fuzz/` need re-pointing, and there is no measured build-time problem to solve.
- **Split only `domain`+`ports` into a core crate.** Cheapest variant, but with a single deployable consumer it adds a crate boundary without a second implementation or consumer to justify it.

## Consequences
- (+) No churn or API-surface growth; the public contract is untouched.
- (−) Layering relies on the linter rather than the compiler; a new import path outside the linter's patterns would go unnoticed.

## Revisit when
- a second binary or an external consumer needs `domain`/`ports`,
- incremental `cargo check` exceeds ~30 s on a warm cache, or
- the boundary linter misses a real violation.

## Re-measurement (2026-12-06, 0.26.3 + round-3 changes)
- Clean `cargo build --timings` (dev, `--lib --bins`, empty target dir): **47.8 s** wall; the `korgan` crate itself is 14.1 s of the 396 s total CPU time, the rest is dependencies (`aws-lc-sys` 21.6 s, `tokio` 7.9 s, `sqlx-postgres` 7.8 s). A workspace split would not shorten the dependency portion.
- Incremental `cargo check` after touching `src/lib.rs`: **1.9 s**; `--all-targets`: **2.0 s** (warm).
- None of the revisit triggers fired (the 30 s threshold is far off; `check_boundaries.py` reports 0 violations). Decision unchanged; no code moved.


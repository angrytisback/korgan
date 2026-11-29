# ADR 0006 — Extract composition root into the `bootstrap` module

Status: **Accepted; steps 1 and 2 implemented** · Issue: A-10

## Context
`adapters/inbound/http/state.rs` (717 lines) constructed all outbound adapters, wired ~35 use cases via a 20-argument `with_ports` function, and exposed its fields as `pub`. Because the composition root lived inside an inbound adapter, CLI commands and test setups depended on the HTTP layer.

## Decision (incremental)
1. **Done:** Adapter setup (`build_pg_pool`, `build_redis_pool`, repositories, crypto, mail, OAuth, workers) moved into `src/bootstrap.rs`; `AppState::from_settings` was replaced by `bootstrap::build_state`. The inbound HTTP adapter no longer imports any outbound adapter (~25 references → 0) and `state.rs` shrank from 717 → 434 lines. `AppState`, `with_ports`, and handler signatures remained unchanged.
2. **Done:** `AppState` holds only fields required by the HTTP layer. Nine fields that existed solely to construct use cases and were never read by handlers/extractors/middleware (`oauth_account_repo`, `secret_cipher`, `totp_service`, `hibp_client`, `mail_provider`, `google_oauth`, `github_oauth`, `webauthn_service`, `event_bus`) were removed; remaining fields are `pub(crate)` except for the few accessed by binaries (GC worker, CLI) and integration tests. The `with_ports` signature remained unchanged (test setup untouched).
3. **Intentionally deferred:** Moving use-case wiring out of `with_ports` into `bootstrap`; it would change `state.xxx_use_case` accesses across handlers without yielding additional boundary isolation at this stage.

## Consequences
- (+) Clear layer boundary: single composition root (`bootstrap`), HTTP layer depends only on ports.
- (+) Natural home for boot-time tasks (migrations, pools) (`bootstrap::run_migrations`).
- (−) `AppState` is still a large struct holding ~35 use cases, but now contains only fields actually used by HTTP and is encapsulated from outside the crate.

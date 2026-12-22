# Korgan — Project Overview, Architecture Flows & Invariants

> Canonical cold-start guide for **korgan** (`v0.27.0`, `AGPL-3.0-only`, Rust `2024`, MSRV `1.94`).
> Use this alongside [docs/CODEBASE_MAP.md](CODEBASE_MAP.md) (file/symbol/route/schema atlas), [ARCHITECTURE.md](../ARCHITECTURE.md), and [docs/adr/README.md](adr/README.md) (`0001`–`0013`).

---

## 1. Project Mission, Domain Rules & Explicit Non-Goals

**Mission:** Korgan is a self-hosted, single-binary Identity & Access Management (IAM) and session engine written in Rust (`2024`). It handles credentialed registration/login, FIDO2 WebAuthn Passkeys, RFC 6238 TOTP MFA with HMAC backup codes, OAuth2 social login/linking (`Google`, `GitHub`, `Apple`), atomic refresh-token rotation, ephemeral WebSocket/WebRTC handshake tickets, GDPR/KVKK account deletion & export, RBAC administration, and SHA-256 hash-chained immutable audit logs.

### Core Domain Rules

- **Strict Hexagonal Isolation ([scripts/check_boundaries.py](../scripts/check_boundaries.py), ADR 0010):** Dependencies flow strictly inward (`adapters -> application -> ports / domain`). `src/domain/`, `src/application/`, and `src/ports/` never import `axum`, `sqlx`, `redis`, `deadpool_redis`, `http::`, `reqwest`, `lettre`, or `tower`.
- **Zero-Panic & Indexing Gate ([Cargo.toml](../Cargo.toml), [scripts/check_boundaries.py](../scripts/check_boundaries.py)):** Production code in `src/` forbids `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `dbg!()`, `unsafe` (single exception: process memory hardening in [src/security.rs](../src/security.rs)), and direct slice indexing (`ident[...]`, `)[`, `][`) without an inline `// index-ok: <reason>`.
- **UUIDv7 Everywhere ([src/domain/value_objects/ids.rs](../src/domain/value_objects/ids.rs)):** All domain IDs (`UserId`, `SessionId`, `TokenFamilyId`, `AuditLogId`, `OAuthAccountId`, `PasskeyId`, `MfaCredentialId`, `RequestId`) are `#[repr(transparent)]` non-nil UUIDv7 wrappers.
- **NIST SP 800-63B Password Handling ([src/domain/value_objects/password.rs](../src/domain/value_objects/password.rs)):** Enforces O(1) `512`-byte pre-guard, Unicode NFC normalization, `8..=128` characters, Argon2id offloading onto bounded blocking workers (`16` permits / `32` queue / `3s` timeout), HIBP k-Anonymity breach checks, depth-`5` password history, and precomputed dummy hash timing parity on unknown/conflict/locked paths.
- **Dual-Mode Client Channel Isolation ([src/adapters/inbound/http/extractors/auth.rs](../src/adapters/inbound/http/extractors/auth.rs), [src/adapters/inbound/http/handlers/auth.rs](../src/adapters/inbound/http/handlers/auth.rs)):** Web clients use strict `__Host-access_token` and `__Host-refresh_token` cookies (`Path=/; HttpOnly; Secure; SameSite=Strict`, no `Domain`), omitting JSON tokens; mobile/CLI clients use Bearer + JSON refresh tokens; unprefixed cookies and hybrid Bearer+Cookie requests are rejected; `Origin` CSRF validation protects unsafe cookie requests.
- **Fail-Closed Security & RFC 9457 Errors ([src/adapters/inbound/http/error.rs](../src/adapters/inbound/http/error.rs)):** Token blacklisting, rate limiting, WebAuthn UV checks, and HIBP (in production) fail closed (`503 SERVICE_UNAVAILABLE` / `401` / `403`). Every error response renders sanitized `application/problem+json`.

### Explicit Non-Goals & Out-of-Scope Boundaries

- **No SMS / Telephony MFA:** Authentication relies on passwords, FIDO2 Passkeys, RFC 6238 TOTP, and OAuth2 (`Google`, `GitHub`, `Apple`).
- **No Full OIDC IdP / Authorization Server:** Korgan issues local `EdDSA` (`Ed25519`) access JWTs (`at+jwt` / `application/at+jwt`) and exposes `GET /.well-known/jwks.json` for peripheral gateways rather than acting as an OAuth2/OIDC Identity Provider to third-party relying parties.
- **No Multi-Tenant Isolation:** Single logical identity directory per deployment instance.
- **AWS SES Mail Not Implemented:** [src/config/mod.rs](../src/config/mod.rs) validates `"ses"` provider settings syntax, but [src/bootstrap.rs](../src/bootstrap.rs) returns `BootstrapError::UnsupportedMailProvider` for `"ses"` (only `console`, `smtp`, and `resend` are wired).

---

## 2. System Architecture & Execution Flows

### 2.1 Hexagonal Component & Composition Root Architecture

```mermaid
flowchart TD
    Main["src/main.rs (harden_process_memory -> dotenvy -> Cli -> Settings -> telemetry)"] --> Bootstrap["src/bootstrap.rs (MIGRATOR + pools + adapters + AppState)"]
    Bootstrap --> State["AppStateInner (35 concrete use cases)"]
    HTTP["Inbound HTTP (Axum 0.8 + 12 middleware layers)"] --> Extractors["Extractors (AuthUser, StepUpUser, PendingDeletionAuthUser, AdminUser, ClientMetadata)"]
    CLI["Inbound CLI (serve, bootstrap, audit verify, user unlock)"] --> UseCases
    Extractors --> Handlers["HTTP Handlers (12 modules + OpenAPI)"]
    Handlers --> UseCases["Application Use Cases (src/application/use_cases/)"]
    UseCases --> Domain["Domain Core (src/domain/: Entities, Value Objects, Errors - zero I/O)"]
    UseCases --> Ports["Outbound Ports (src/ports/: Repos, TokenStore, RateLimiterPort, Services)"]
    Ports --> OutPG["PostgreSQL 17 (SQLx + PostgresUnitOfWork AMBIENT_TX + AuditOutbox)"]
    Ports --> OutRedis["Redis / Valkey >= 6.2 (GETDEL, MULTI/EXEC, SLIDING_WINDOW_LUA)"]
    Ports --> OutCrypto["Crypto (Argon2id, Ed25519 JWT, AES-256-GCM, TOTP, WebAuthn)"]
    Ports --> OutExt["External Adapters (HIBP k-Anonymity, SMTP/Resend/Console Mail, Google/GitHub/Apple OAuth2)"]
```

### 2.2 Authenticated HTTP Request Pipeline

```mermaid
flowchart LR
    Req["Incoming HTTP Request"] --> MW1["1-4: http_metrics -> sensitive headers -> request_id (UUIDv7) -> security_headers"]
    MW1 --> MW2["5-8: concurrency_limit -> CORS -> origin_check (CSRF) -> rate_limit (http_rl:<client>)"]
    MW2 --> MW3["9-12: CatchPanic -> problem_details -> Timeout -> BodyLimit"]
    MW3 --> Ext["AuthUser: Bearer or __Host-access_token (no hybrid; check TokenDeliveryMode)"]
    Ext --> JWT["Ed25519 verify_strict (typ at+jwt, exact iss/aud, 60s skew)"]
    JWT --> BL["Fail-closed Redis GET blacklist:session:<sid> (503 on error)"]
    BL --> JOIN["Single-JOIN session_repo.find_with_owner (ADR 0012, Active status)"]
    JOIN --> Step{"StepUpUser / AdminUser needed?"}
    Step -- "Yes" --> Gate["Verify auth_time <= 900s (+30s skew) + mfa/passkey AMR if enrolled + Admin role"]
    Step -- "No" --> Handler["Execute UseCase -> 2xx JSON / Set-Cookie or RFC 9457 ProblemDetails"]
    Gate --> Handler
```

### 2.3 Transactional `UnitOfWork`, `audit_outbox` & `EventWorker` Flow

```mermaid
flowchart LR
    UC["UseCase calls event_bus.audited(AuditLog, op)"] --> Tx["PostgresUnitOfWork::run (tokio::task_local AMBIENT_TX Arc<Mutex<Transaction>>)"]
    Tx --> Mut["Repository writes via DbConn::acquire join same Postgres transaction"]
    Mut --> Outbox["AuditOutbox::enqueue writes JSONB row into audit_outbox"]
    Outbox --> Commit["Atomic COMMIT (both domain mutation & audit outbox commit or roll back together)"]
    Commit --> Wake["Notify EventWorker (outbox_wake) + MPSC AppEvent::SendEmail"]
    Wake --> Drain["EventWorker drains outbox batch under pg_advisory_xact_lock(75_798_247)"]
    Drain --> Chain["next_chain_timestamp (1us monotonic) -> SHA-256 KORGAN_AUDIT_V1\\0 -> INSERT audit_logs"]
    Chain -- "Malformed JSON" --> Quarantine["SET quarantined_at = NOW() (never deleted)"]
    Wake --> Mail["Bounded Mail JoinSet (8 concurrent, 256 queued, 15s send timeout)"]
```

### 2.4 Startup & Ordered Graceful Shutdown

```mermaid
flowchart TD
    S1["1. security::harden_process_memory (RLIMIT_CORE=0, PR_SET_DUMPABLE=0, coredump_filter=0)"] --> S2["2. dotenvy + Cli::parse + Settings::load + Settings::validate"]
    S2 --> S3["3. telemetry::init + bootstrap::build_state + optional MIGRATOR.run"]
    S3 --> S4["4. Start BackgroundWorkers (EventWorker + RetentionGcWorker) + HTTP & metrics_addr listeners"]
    S4 --> Run["Serving Traffic + sync_telemetry_gauges"]
    Run -- "SIGTERM / SIGINT" --> D1["5. Stop accepting HTTP & metrics connections (grace = server.shutdown_grace_secs)"]
    D1 --> D2["6. cancellation::wait_for_shielded_tasks(shutdown_drain)"]
    D2 --> D3["7. workers.stop() drains MPSC mail queue & audit_outbox, joins RetentionGcWorker"]
```

---

## 3. Development & Verification Commands

These are the release gates; every command must pass before a change lands. Recorded outcomes are for `v0.27.0`:

| Purpose | Exact Command | Expected Outcome |
|---|---|---|
| Hexagonal & zero-panic gate | `python3 scripts/check_boundaries.py` | **PASS** (`0` violations) |
| Formatting check | `cargo fmt --all -- --check` | **PASS** |
| Strict Clippy lint | `SQLX_OFFLINE=true cargo clippy --locked --all-targets --all-features -- -D warnings` | **PASS** |
| Strict Rustdoc build | `SQLX_OFFLINE=true RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps` | **PASS** |
| Standalone fuzz workspace check | `SQLX_OFFLINE=true cargo check --locked --manifest-path fuzz/Cargo.toml` | **PASS** |
| Full in-memory unit & E2E suite | `env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY SQLX_OFFLINE=true cargo test --locked --all-targets` | **PASS**; tests that need a database are reported as ignored |
| Doctests | `SQLX_OFFLINE=true cargo test --locked --doc` | **PASS** (`0` tests) |
| Live PostgreSQL 17 + Valkey 8 suite | `make test-real` (`scripts/test-real.sh`) | Requires Docker daemon (`PG 17` + `Valkey 8`); runs all tests including the `#[ignore]`d ones of `real_db` and `real_redis` in throwaway containers; `challenger_phase2_empirical` also uses `KORGAN_TEST_DATABASE_URL` when set |

> **Proxy Sandbox Gotcha:** Loopback `127.0.0.1:0` tests in `http_client`, `oauth::{github,google}`, `e2e_oauth`, and `slowloris` hang or fail if `http_proxy` / `https_proxy` / `HTTP_PROXY` / `HTTPS_PROXY` are exported in the shell. Always unset them when running `cargo test` inside a proxied environment.

---

## 4. Configuration, Environment, CLI & External Boundaries

### 4.1 Configuration Precedence & Key Environment Variables

Resolution order in [src/config/mod.rs](../src/config/mod.rs) (`#[serde(deny_unknown_fields)]` on all settings structs):
`embedded config/default.toml (include_str!)` < `optional KORGAN_CONFIG_FILE` < `process env KORGAN__* & 16 ENV_ALIASES`.

The most important ones follow; [CONFIGURATION.md](CONFIGURATION.md) lists all 107 settings.

| Variable / Alias | Maps To / Purpose | Notes & Constraints |
|---|---|---|
| `DATABASE_URL` | `database.url` | PostgreSQL connection URL (PG 17; `statement_timeout_secs` wired as ms) |
| `REDIS_URL` | `redis.url` | Redis / Valkey `>= 6.2` (`GETDEL` required) |
| `MAIL_PROVIDER` | `mail.provider` | `console` (dev only), `smtp`, `resend` (`ses` fails bootstrap) |
| `HIBP_ENABLED` | `hibp.enabled` | Production requires `true` and `hibp.fail_open = false` |
| `TOKEN_DELIVERY_MODE` | `auth.token_delivery_mode` | `dual`, `header_only`, or `cookie_only` |
| `KORGAN_CONFIG_FILE` | Optional external TOML overlay | Overrides embedded [config/default.toml](../config/default.toml) |
| `KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM` | `crypto.ed25519_private_key_pem` | PKCS#8 Ed25519 private key; dev fixture rejected in `production` |
| `KORGAN__CRYPTO__AES_MASTER_KEY` | `crypto.aes_master_key` | Base64-encoded 32-byte AES-256-GCM key (`openssl rand -base64 32`); embedded test key rejected in `production` |
| `KORGAN__AUTH__WS_GATEWAY_SECRET` | `auth.ws_gateway_secret` | `>= 16` chars required in `production` for `POST /auth/ws-ticket/verify` |
| `KORGAN__SERVER__*` | `server.*` | `host`, `port`, `environment`, `metrics_addr`, `public_base_url`, `expose_docs`, `trusted_proxy_header`, `trusted_proxy_cidrs`, `cors_allowed_origins` |
| `KORGAN__OAUTH__*`, `KORGAN__WEBAUTHN_*` | OAuth2 & WebAuthn aliases | Short `KORGAN__OAUTH__*` and `KORGAN__WEBAUTHN_*` aliases in `ENV_ALIASES` |
| `SQLX_OFFLINE`, `RUST_LOG` | Build & telemetry overrides | Keep `SQLX_OFFLINE=true`; `RUST_LOG` overrides `telemetry.log_filter` |
| `KORGAN_TEST_DATABASE_URL`, `KORGAN_TEST_REDIS_URL` | Live test containers | Used by `tests/real_db.rs`, `tests/real_redis.rs`, `tests/program.rs`, `tests/challenger_phase2_empirical.rs` |

### 4.2 Startup Validation Gates ([src/config/validate.rs](../src/config/validate.rs))

- **All environments:** Argon2 `>= 19456` KiB memory, `>= 2` iterations, `>= 1` lane; `access_token_ttl_secs` `1..=3600`; `refresh_token_ttl_secs > access_token_ttl_secs` and `<= 10 yr`; `session_max_lifetime_secs` (default 90 days) between `refresh_token_ttl_secs` and 10 yr; `server.max_open_connections >= 1` (default 8192); `max_failed_login_attempts <= 32767`; WebAuthn origins must match `rp_id` or `.rp_id`; **setting `server.trusted_proxy_header` OR `rate_limit.trust_proxy_headers = true` requires non-empty `server.trusted_proxy_cidrs` in ALL environments**.
- **Production (`server.environment == "production"`):** Requires `server.metrics_addr`; requires `https://` on `public_base_url`, `cors_allowed_origins`, `auth.issuer`, `resend.api_url`, `hibp.api_url`, OAuth `redirect_uri`s, and WebAuthn origins; rejects embedded dev Ed25519/AES keys; requires `ws_gateway_secret >= 16` chars; forbids `mail.provider == "console"` and `smtp.tls == "none"`; requires `hibp.enabled && !hibp.fail_open` and `rate_limit.enabled == true`; requires TLS to non-loopback PostgreSQL (`sslmode=require` or stricter) and Redis (`rediss://`) unless `database.` / `redis.allow_insecure_transport = true`.

### 4.3 CLI Subcommands & External Boundaries

- **CLI ([src/adapters/inbound/cli/args.rs](../src/adapters/inbound/cli/args.rs)):** `serve` (run HTTP/metrics servers & workers), `bootstrap --email <EMAIL>` (password from standard input; create initial `Superadmin` if no admin exists), `audit verify` (full SHA-256 chain & monotonic timestamp verification), `user unlock --email <EMAIL>` (clear failed login lockout).
- **Network & Protocol Boundaries:**
  - HTTP server (`server.host` + `server.port`, default `0.0.0.0:8080`), dedicated optional metrics listener (`server.metrics_addr`), OpenAPI `/docs` + `/openapi.json` (`server.should_expose_docs()` — `true` in dev, `false` in prod).
  - PostgreSQL 17 (`run_migrations = true` applies embedded `./migrations` under advisory lock); Redis/Valkey `>= 6.2` (`GETDEL` + server-time Lua rate limiter).
  - Outbound HTTP (`src/adapters/outbound/http_client.rs`): `TLS >= 1.2`, no redirects, `https_only` in non-test builds, `2s` connect / `5s` total timeouts (HIBP: `hibp.timeout_secs` for both), `64 KiB` response cap (`256 KiB` for HIBP range API).

---

## 5. Critical Gotchas, Invariants & "Do Not Break" Rules

1. **Ambient `PostgresUnitOfWork` Mutex Deadlock Hazard ([src/adapters/outbound/postgres/db.rs](../src/adapters/outbound/postgres/db.rs), ADR 0009):** `AMBIENT_TX` holds `Arc<Mutex<Transaction>>`. Inside `UnitOfWork::run`, NEVER spawn tasks, NEVER run Argon2/HTTP, and NEVER call a second repository method while holding a `DbConn` guard. Note the intentional exception in `RegisterUserUseCase::execute` (`register.rs:123-134`), which writes `verify_email:<hash>` to Redis inside `audited(...)` so PG rolls back on Redis failure.
2. **Audit Hash Timestamp & Lock Ordering ([src/domain/entities/audit.rs](../src/domain/entities/audit.rs), [src/adapters/outbound/postgres/audit_repository.rs](../src/adapters/outbound/postgres/audit_repository.rs), ADR 0011):** `AuditLog::compute_hash` hashes `created_at.timestamp()` (whole seconds) with `b"KORGAN_AUDIT_V1\0"` so `next_chain_timestamp` microsecond bumps (`+1us`) under `pg_advisory_xact_lock(75_798_247)` stay verifiable. Never mutate `audit_logs` (triggers forbid `UPDATE`/`DELETE`/`TRUNCATE` in `0008`). Keep `users -> user_mfa` lock ordering intact in `user_repository.rs`.
3. **Middleware Ordering & Probe Exemptions ([src/adapters/inbound/http/router.rs](../src/adapters/inbound/http/router.rs), ADR 0003):** Keep the 12-layer middleware order intact (`http_metrics` outermost through `RequestBodyLimitLayer` innermost) and keep `/health`, `/health/live`, `/health/ready`, `/metrics` in `HEALTH_METRICS_EXEMPT_PATHS`.
4. **Secret Zeroization, AAD & Constant-Time Loops:** Keep `ZeroizeOnDrop` + `[REDACTED]` `Debug` on secret DTOs/entities, preserve `KORGAN_PENDING_TOTP_V1\0` / `KORGAN_ACTIVE_TOTP_V1\0` + `user_id` AAD, never short-circuit backup-code (`10` slots) or password-history (`5`) loops, and never omit dummy Argon2id execution on missing/locked/duplicate accounts.
5. **Immutable Applied Migrations & Dual Lockfiles:** Never edit applied files in `migrations/`; create `migrations/0012_*.sql` and regenerate `.sqlx/query-*.json`. Whenever `Cargo.toml` dependencies change, update both `Cargo.lock` and `fuzz/Cargo.lock`.
6. **Known Open Code & Config Caveats:** Review [docs/CODEBASE_MAP.md](CODEBASE_MAP.md) §10 before editing passkeys, Apple OAuth bootstrap wiring, `RetentionGcWorker::run_periodic`, `MailTemplateEngine`, `RedisTokenStore::save_ws_ticket`, `OAuthCallbackUseCase` state burn, or `Verify*Request` DTOs.

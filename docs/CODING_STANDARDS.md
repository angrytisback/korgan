# Coding Standards & Anti-Patterns

All contributions to Korgan must adhere to the architectural, cryptographic, database, and API engineering standards defined below.

---

## 1. Hexagonal Architecture (Ports & Adapters)

The codebase is divided into four concentric layers with strictly inward dependency flow (`adapters -> application -> ports / domain`):

1. **`src/domain/` (Pure Rust, Zero I/O):**
   - Contains core entities (`User`, `Session`, `AuditLog`, `Passkey`, `OAuthAccount`), Value Objects (`EmailAddress`, `RawPassword`, `PasswordHash`, `UserId`), and Domain Errors.
   - Zero dependencies on HTTP (`axum`, `http`), Database (`sqlx`), or Cache (`redis`).
   - Uses the **Newtype Pattern** with smart constructors so invalid states are unrepresentable in memory.
2. **`src/ports/` (Traits & Interfaces):**
   - Defines inbound use-case ports and outbound repository, cache, and external service traits (`UserRepository`, `SessionRepository`, `AuditLogRepository`, `TokenStore`, `RateLimiterPort`, `PasswordHasher`, `TokenSigner`, `MailProvider`, `HibpClient`).
   - All outbound traits must be `Send + Sync + 'static` to support `Arc<dyn Trait>` dependency injection.
3. **`src/application/` (Use Cases & Orchestration):**
   - Implements business workflows, coordinates transactions, dispatches background jobs, and enforces security policies.
   - Must never import infrastructure crates (`axum`, `http`, `sqlx`, `redis`).
4. **`src/adapters/` (Infrastructure & Delivery):**
   - **Inbound:** Axum routers, extractors, middleware, OpenAPI (`utoipa`) annotations.
   - **Outbound:** PostgreSQL (`sqlx`), Redis (`deadpool-redis`), cryptographic primitives, OAuth2 providers, SMTP/Resend/Console mail adapters, and the HIBP client.

Hexagonal boundary checks (`src/domain/`, `src/application/`, `src/ports/`) and zero-panic / unannotated direct indexing checks (`src/`) are enforced automatically by `python3 scripts/check_boundaries.py`.

---

## 2. Pluggable Configuration & Dual-Mode Token Delivery

- **Runtime Switching:** External adapters are selectable via environment variables or `config/default.toml` (`MAIL_PROVIDER`, `HIBP_ENABLED`, `TOKEN_DELIVERY_MODE`: `dual` | `header_only` | `cookie_only`).
- **Channel Isolation:**
  - `X-Client-Type: web` (or `cookie_only` mode) issues Access and Refresh tokens exclusively via RFC 6265bis `__Host-` `HttpOnly; Secure; SameSite=Strict; Path=/` cookies with CSRF protection.
  - `X-Client-Type: mobile` / `cli` issues tokens in the JSON payload and reads Access Tokens from `Authorization: Bearer <token>`.
  - Hybrid requests combining Cookie and JSON body / `Bearer` tokens are rejected.

---

## 3. Cryptography & Secret Hygiene

- **Memory Zeroization:** Types holding plaintext passwords, raw TOTP secrets, raw refresh tokens, or private keys must implement `zeroize::Zeroize` and `zeroize::ZeroizeOnDrop`.
- **Redacted Debug & Logging:** Wrap sensitive strings in `secrecy::SecretString` or custom types outputting `"[REDACTED]"` in `fmt::Debug` and `fmt::Display`. Never log raw tokens or credentials.
- **Constant-Time Comparisons:** Compare hashes, OTP codes, and tokens in memory using `subtle::ConstantTimeEq`.
- **Timing-Attack Mitigation:** Verify passwords against a pre-computed dummy Argon2id hash when an account does not exist so latency is indistinguishable from a valid user's failed login.
- **Encrypted MFA at Rest:** Encrypt TOTP secrets in PostgreSQL with **AES-256-GCM** using a random 96-bit nonce per record and a key loaded from configuration.
- **CPU-Bound Offloading:** Execute Argon2id hashing/verification and heavy cryptographic operations inside `tokio::task::spawn_blocking` to avoid starving async worker threads.

---

## 4. Database, Observability & OpenAPI Discipline

- **Compile-Time SQL Verification:** Use `sqlx` macros (`sqlx::query!`, `sqlx::query_as!`) and keep `.sqlx/` offline metadata synchronized for CI and container builds.
- **Explicit Transactions:** Multi-step state mutations (e.g., password reset + `password_history` insert + session revocation + audit outbox entry) must execute inside a single ACID PostgreSQL transaction.
- **Opaque Token Storage:** Generate 32 bytes of CSPRNG entropy (`OsRng`) for refresh, verification, and reset tokens; store only the **SHA-256 hash** in PostgreSQL or Redis.
- **OpenAPI Annotations:** Annotate HTTP handlers and DTOs with `#[utoipa::path(...)]` and `#[derive(ToSchema)]`, including RFC 9457 error responses.
- **Correlation IDs & Immutable Audit Trail:** Propagate `X-Request-Id` (`UUIDv7`) through `tracing` spans, response headers, and RFC 9457 `instance` fields. Record security-sensitive events in the hash-chained `audit_logs` ledger.

---

## 5. Forbidden Anti-Patterns

### Rust & Runtime
- **No `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()`** in production code (`src/`). Propagate typed errors via `?` and use safe accessors (`.first()`, `.get()`) instead of direct slice indexing; any unavoidable indexing in `src/` requires an inline `// index-ok: <reason>` comment.
- **No Blocking Calls on Async Threads:** Never run Argon2id, synchronous file I/O, or blocking crypto directly in an `async fn` without `tokio::task::spawn_blocking`.
- **No Unjustified `unsafe`:** Keep `unsafe` forbidden across domain, application, and adapter code; isolate OS-level process hardening syscalls in `src/security.rs` with explicit `// SAFETY:` comments.
- **No Infrastructure Imports in Business Logic or Ports:** `src/domain/`, `src/application/`, and `src/ports/` must never import `axum`, `http::`, `sqlx`, `redis`, `deadpool_redis`, `reqwest`, `lettre`, or `tower`.

### Authentication & Security
- **No Stateless-Only Refresh Tokens:** Refresh tokens must be opaque, stateful, and backed by `sessions` for instant revocation and reuse detection.
- **No Symmetric JWT Signing (`HS256`):** Access tokens must use asymmetric **`EdDSA` (`Ed25519`)** verifiable via `/.well-known/jwks.json`.
- **No Plaintext Secrets in Storage:** Never persist plaintext passwords, TOTP secrets, backup codes, or opaque tokens.
- **No User Enumeration:** `/password/forgot` must return a uniform `200 OK` response, and `/auth/login` must return a generic `401 Unauthorized` regardless of account existence.
- **No Unbounded Queries:** Always specify explicit columns and `LIMIT` clauses with hard pagination caps.
- **No Synchronous External I/O on Auth Critical Paths:** Enqueue outbound emails onto the async event/worker pipeline instead of blocking HTTP handlers.

### Database & API Design
- **No `UUIDv4` or `SERIAL`/`BIGSERIAL` Primary Keys:** Exclusively use time-ordered **`UUIDv7`** (RFC 9562).
- **No `TIMESTAMP WITHOUT TIME ZONE`:** Use `TIMESTAMPTZ` mapped to UTC timestamps in Rust.
- **No Uncontrolled Hard Deletes on Active Accounts:** Transition accounts through a grace period (`pending_deletion`) and anonymize PII while preserving security audit integrity.
- **No Ad-Hoc Error JSON or Internal Error Leakage:** Return RFC 9457 `application/problem+json` on all non-2xx responses; log internal `sqlx`/Redis details via `tracing::error!` with `request_id` and return a sanitized error to clients.

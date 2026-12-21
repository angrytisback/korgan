# ARCHITECTURE.md — System Architecture & Cryptographic Data Flow

Korgan is a standalone identity and access management (IAM) service. Other services check its signed access tokens without calling it, while Korgan itself can revoke every session centrally. This page is the overview; [architecture and internals](docs/ARCHITECTURE_AND_INTERNALS.md) goes into detail.

---

## 1. Deployment Topologies

Korgan supports two primary production deployment models without code changes:

### A. Single-Node Self-Hosted (Standalone / Edge)

* **Topology:** Single Korgan `distroless` container (~18 MB binary) paired with local PostgreSQL 17 and Valkey 8 (or Redis 6.2+) instances behind a TLS-terminating reverse proxy (Nginx / Caddy / Cloudflare Tunnel).
* **Characteristics:** About 19 MB of memory when idle, no runtime to install, database migrations applied automatically at start.

### B. High-Availability Distributed Cluster (Enterprise / Multi-Service)

* **Topology:** Horizontally scaled stateless Korgan API pods behind an L7 Load Balancer, connected to the primary of a PostgreSQL cluster and to one Redis endpoint. Korgan does not speak the Sentinel or Cluster protocol, so a replicated Redis needs a stable address in front of it.
* **Characteristics:**
  * Downstream microservices verify Ed25519 Access Tokens locally using public keys fetched from `GET /.well-known/jwks.json` with zero network hops to Korgan.
  * Global session revocation and rate limiting apply to all nodes, because every node asks the same Redis.

---

## 2. Domain Model & Hexagonal Layer Topology

```text
+-----------------------------------------------------------------------+
|                        INBOUND ADAPTERS                               |
|   Axum HTTP Router  |  Extractors (Auth/Admin/StepUp)  |  Clap CLI    |
+-----------------------------------+-----------------------------------+
                                    | DTOs & Value Objects
                                    v
+-----------------------------------------------------------------------+
|                       APPLICATION LAYER                               |
|   Use Cases (Auth, OAuth, Passkeys, MFA, Admin)  |  EventBus Workers  |
+-----------------------------------+-----------------------------------+
                                    | Trait Interfaces (Ports)
                                    v
+-----------------------------------------------------------------------+
|                          DOMAIN CORE                                  |
|   Entities (User, Session, AuditLog, Passkey)  |  Value Objects       |
+-----------------------------------+-----------------------------------+
                                    ^ Implemented By
                                    |
+-----------------------------------------------------------------------+
|                       OUTBOUND ADAPTERS                               |
|   SQLx Postgres  |  Deadpool Redis  |  Ed25519/Argon2  |  SMTP/HIBP   |
+-----------------------------------------------------------------------+
```

---

## 3. Technology Stack & Cryptographic Primitives

* **Language & Runtime:** Rust 2024 Edition (`rust-version = "1.94"`), asynchronous Tokio runtime, Axum HTTP framework.
* **Persistence & Caching:** PostgreSQL 17 via `sqlx` (compile-time checked queries with `SQLX_OFFLINE=true` and embedded migrations) and Valkey 8 or Redis 6.2+ via `deadpool-redis` (fail-closed architecture, `EVALSHA` script caching, native `GETDEL`/`SET NX EX`, and pipelined batch blacklisting with exponential backoff).
* **Cryptography:** `ed25519-dalek` (EdDSA RFC 9068 access tokens), `argon2` (Argon2id with bounded Tokio semaphore and 3-second overload timeout), `aes-gcm` (AES-256-GCM with 12-byte random nonces and `key_id` versioning for TOTP secrets at rest), `webauthn-rs` (FIDO2/Passkeys), `totp-rs` (RFC 6238), `zeroize` & `secrecy` (memory sanitization).
* **OS-Level Memory Hardening:** Process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`) executes before network socket binding.

---

## 4. Core Security Invariants & Lifecycle Controls

* **Dual-Mode Token Isolation:** In `web` client mode (or `cookie_only` policy), raw `access_token` and `refresh_token` are strictly omitted from JSON responses across all authentication endpoints (`login`, `mfa/verify`, `refresh`, `oauth/callback`, `passkeys/login/finish`) and delivered exclusively via RFC 6265bis `__Host-` `HttpOnly; Secure; SameSite=Strict` cookies (`SameSite=Lax` for OAuth redirects). Requests mixing Cookie and JSON body / `Authorization: Bearer` tokens are rejected (`422` / `403`). Accounts with MFA enabled never receive tokens from a first factor alone, whether that factor is a password or a federated (OAuth) login: the endpoint answers with a single-use `mfa_ticket` (which remembers the first factor, so the resulting session carries `amr` `["pwd"|"oauth", "mfa"]`) and tokens are issued only by `POST /auth/mfa/verify`.
* **Typed Access Control Extractors:** Protected endpoints enforce access via `AuthUser` (`AccountStatus::Active`), `AdminUser` (`Admin` or `Superadmin`), and `StepUpUser` (fresh `auth_time <= 900s` and MFA/Passkey `amr` claims).
* **Zero-Downtime JWKS Rotation:** `Ed25519JwtService` publishes the active signing key alongside retired verifying keys configured via `KORGAN__CRYPTO__PREVIOUS_ED25519_PUBLIC_KEYS` (`ZeroizeOnDrop`), enforcing `alg == "EdDSA"`, `typ == "at+jwt"`, exact `iss`/`aud` matching, and strict `kid` resolution.
* **Session `amr` Persistence:** Authentication Methods References (`amr`, RFC 8176) are stored in PostgreSQL (`sessions.amr`, `migrations/0010_session_amr.sql`) and atomically propagated by `rotate_atomic`, preventing both passkey/MFA downgrade and unauthorized privilege escalation on refresh.
* **Immutable Append-Only Audit Ledger:** The `audit_logs` table maintains a cryptographic hash chain (`prev_hash` -> `entry_hash` with `KORGAN_AUDIT_V1\0` domain separation). Database triggers block `UPDATE`, `DELETE`, and `TRUNCATE`, while `pg_advisory_xact_lock` serializes batched outbox insertions to guarantee strictly monotonic microsecond timestamps and prevent chain forking.
* **Concurrency & State Safety:**
  * **Granular Updates:** Isolated user mutations update only targeted columns rather than overwriting entire user records, preventing races against concurrent admin state changes (e.g., `AccountStatus::Suspended`).
  * **Passkey Optimistic Locking:** Hardware security key `sign_count` updates require the new counter to be strictly greater than the stored counter (exempting cloud passkeys with `0 -> 0`), rejecting replays or clone collisions when `rows_affected == 0`.
  * **Constant-Time Anti-Enumeration & DoS Guards:** Registration, login, and password reset follow uniform computational paths (including dummy Argon2id verification on missing accounts). `RawPassword::new` enforces an $O(1)$ pre-normalization byte-length guard (`MAX_PASSWORD_LENGTH * 4`) before Unicode NFC normalization.
* **OAuth2 & WebAuthn Hardening:** OAuth state parameters are unconditionally burned (`consume_token`) on callback execution regardless of outcome. Google and GitHub adapters enforce verified email checks; linking an `Unverified` account via OAuth clears any pre-existing password hash, resets lock counters, and revokes active sessions to defeat pre-account takeover. `KORGAN__WEBAUTHN__ALLOWED_ORIGINS` supports multiple Relying Party origins validated against `rp_id` at startup. Apple Sign-In uses ES256-signed dynamic `client_secret` JWTs, `form_post` callbacks, and Apple JWKS RS256 `id_token` verification.
* **Fail-Closed Bootstrap, Cache & Proxy Hygiene:** Unimplemented or misconfigured adapters (`MAIL_PROVIDER=ses`, missing Resend/OAuth credentials) fail closed with `BootstrapError` at startup. Redis outages fail closed (`503 Service Unavailable`) for rate limiting and token blacklist checks. Client IP extraction ignores proxy headers unless `KORGAN__SERVER__TRUSTED_PROXY_HEADER` (and optional `KORGAN__SERVER__TRUSTED_PROXY_CIDRS`) is explicitly configured, parsing the rightmost trusted `X-Forwarded-For` entry. Outbound OAuth/HIBP HTTP clients enforce strict TLS, timeouts, and allowlisted redirect URLs.
* **KVKK/GDPR Account Lifecycle:** `DELETE /api/v1/users/me` (Step-Up protected) schedules soft-deletion (`deletion_scheduled_at`), `POST /api/v1/users/me/deletion/cancel` restores during the grace period, `GET /api/v1/users/me/export` exports personal data in JSON, and `RetentionGcWorker` revokes active sessions and permanently anonymizes expired accounts.

---

## 5. Error Response Contract (RFC 9457)

All non-2xx HTTP responses return `Content-Type: application/problem+json` conforming to RFC 9457 Problem Details, with internal database or library errors sanitized and correlated via `instance` (`RequestId`). An `errors` list is added only when single fields were rejected; the [API reference](docs/API_REFERENCE.md#errors) lists all codes:

```json
{
  "type": "https://errors.korgan.dev/auth/token-reuse-detected",
  "title": "Refresh Token Reuse Detected",
  "status": 401,
  "detail": "The provided refresh token has already been rotated. For your security, the entire session family has been revoked.",
  "instance": "urn:uuid:0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f",
  "code": "AUTH_TOKEN_REUSE_DETECTED",
  "timestamp": "2026-10-20T11:20:00Z"
}
```

---

## 6. Runtime Flows

### Authenticating a request

Every protected route runs the `AuthUser` extractor (`src/adapters/inbound/http/extractors/auth.rs`). Revocation is checked on every request; there is no session cache, so a revoked session stops working immediately on every replica.

```mermaid
sequenceDiagram
    participant C as Client
    participant X as AuthUser extractor
    participant R as Redis
    participant P as PostgreSQL
    C->>X: Bearer token or __Host- cookie
    X->>X: verify Ed25519 signature, exp, iss, aud (CPU only)
    X->>R: GET blacklist:session:<sid>
    R-->>X: hit = revoked, error = 503 (fail closed)
    X->>P: one JOIN: session + owning user (ADR 0012)
    P-->>X: row, error = 503 (fail closed)
    X->>X: session valid and owned by sub, account active
    X-->>C: handler runs (or 401 / 503)
```

### Startup and graceful shutdown (ADR 0004, ADR 0007)

```mermaid
flowchart TD
    A[load config, fail fast on invalid values] --> B[build pools and composition root]
    B --> C[run embedded migrations]
    C --> D[start event worker and retention GC]
    D --> E[bind HTTP and optional metrics listeners]
    E --> F[serve until SIGINT or SIGTERM]
    F --> G[stop accepting; in-flight requests get server.shutdown_grace]
    G --> H[drain shielded tasks, bounded by workers.shutdown_drain]
    H --> I[signal workers: event worker drains its queue and the audit outbox, GC stops]
    I --> J[exit 0, or non-zero if the server or a worker failed]
```

One-shot CLI subcommands (`bootstrap`, `audit verify`, `user unlock`) share steps A to C and drain the event worker before exiting.

### Where the guarantees live

| Guarantee | Mechanism | Decision record |
|---|---|---|
| Audit entry commits with the state change | unit of work, transactional outbox, hash chain | ADR 0005, 0009, 0011 |
| Mail can never block or lose audit entries | separate bounded queue, isolated worker path | ADR 0001 |
| No work is silently cut off at shutdown | shielded tasks, ordered drain | ADR 0004 |
| Layering is enforced | `scripts/check_boundaries.py` in CI (single crate by design) | ADR 0006, 0010 |
| One database round trip to authenticate | `SessionRepository::find_with_owner` | ADR 0012 |

All decisions are indexed in [`docs/adr/README.md`](docs/adr/README.md).

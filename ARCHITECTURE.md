# ARCHITECTURE.md — System Architecture & Cryptographic Data Flow

Korgan is engineered as a standalone, high-throughput Identity and Access Management (IAM) core. It combines stateless asymmetric token verification for downstream microservices with stateful, centrally revocable session families.

---

## 1. Deployment Topologies

Korgan supports two primary production deployment models without code changes:

### A. Single-Node Self-Hosted (Standalone / Edge)
* **Topology:** Single Korgan `distroless` container (`< 15 MB` static binary) paired with local PostgreSQL 16+ and Redis 7+ instances behind a TLS-terminating reverse proxy (Nginx / Caddy / Cloudflare Tunnel).
* **Characteristics:** Sub-20MB idle RAM footprint, instant cold start, embedded SQLx database migrations executed automatically at boot.

### B. High-Availability Distributed Cluster (Enterprise / Multi-Service)
* **Topology:** Horizontally scaled stateless Korgan API pods behind an L7 Load Balancer, connected to a Primary/Replica PostgreSQL cluster and a Redis Sentinel/Cluster setup.
* **Characteristics:**
  * Downstream microservices verify Ed25519 Access Tokens locally using public keys fetched from `GET /.well-known/jwks.json` with zero network hops to Korgan.
  * Global session revocation and rate limiting synchronize instantaneously across all nodes via Redis.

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

## 3. Core Security Invariants & Lifecycle Controls

* **Dual-Mode Token Isolation:** In `web` client mode (or `cookie_only` policy), raw `access_token` and `refresh_token` are strictly omitted from JSON responses across all authentication endpoints (`login`, `mfa/verify`, `refresh`, `oauth/callback`, `passkeys/login/finish`) and delivered exclusively via RFC 6265bis `__Host-` `HttpOnly; Secure; SameSite=Strict` cookies. Accounts with MFA enabled never receive tokens from a first factor alone, whether that factor is a password or a federated (OAuth) login: the endpoint answers with a single-use `mfa_ticket` (which remembers the first factor, so the resulting session carries `amr` `["pwd"|"oauth", "mfa"]`) and tokens are issued only by `POST /auth/mfa/verify`.
* **Zero-Downtime JWKS Rotation:** `Ed25519JwtService` publishes the active signing key alongside retired verifying keys configured via `KORGAN__CRYPTO__PREVIOUS_ED25519_PUBLIC_KEYS` (`ZeroizeOnDrop`), resolving tokens by JWT `kid`.
* **Session `amr` Persistence:** Authentication Methods References (`amr`, RFC 8176) are stored in PostgreSQL (`sessions.amr`, `migrations/0010_session_amr.sql`) and atomically propagated by `rotate_atomic`, preventing both passkey/MFA downgrade and unauthorized privilege escalation on refresh.
* **Multi-Origin WebAuthn & Apple Sign-In:** `KORGAN__WEBAUTHN__ALLOWED_ORIGINS` supports multiple Relying Party origins validated against `rp_id` at startup. Apple Sign-In uses ES256-signed dynamic `client_secret` JWTs, `form_post` callbacks, and Apple JWKS RS256 `id_token` verification.
* **Fail-Closed Bootstrap & Proxy Hygiene:** Unimplemented or misconfigured adapters (`MAIL_PROVIDER=ses`, missing Resend/OAuth credentials) fail closed with `BootstrapError` at startup. Client IP extraction ignores proxy headers unless `KORGAN__SERVER__TRUSTED_PROXY_HEADER` (and optional `KORGAN__SERVER__TRUSTED_PROXY_CIDRS`) is explicitly configured.
* **KVKK/GDPR Account Lifecycle:** `DELETE /api/v1/users/me` (Step-Up protected) schedules soft-deletion (`deletion_scheduled_at`), `POST /api/v1/users/me/deletion/cancel` restores during the grace period, `GET /api/v1/users/me/export` exports personal data in JSON, and `RetentionGcWorker` revokes active sessions and permanently anonymizes expired accounts.

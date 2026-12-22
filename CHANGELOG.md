# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.27.0] - 2026-12-22

### Upgrade notes
No database migration is required, and Redis keys are unchanged. Check these points before you upgrade:

- **Production start.** Korgan refuses to start in production when PostgreSQL or Redis on another host
  is reached without TLS, or while `hibp.fail_open` is `true`, which is the default. Set
  `KORGAN__HIBP__FAIL_OPEN=false`, use `sslmode=require` or stricter and `rediss://`, or set
  `database.allow_insecure_transport` and `redis.allow_insecure_transport` for an isolated network.
- **Breached-password check.** With `hibp.fail_open = false`, a lookup that takes longer than
  `hibp.timeout_secs` (default 3 seconds) makes the request fail. Raise the value on a slow line.
- **Clients of login and registration.** A refused login is always `401`, and a valid registration with a
  free username is always `201`, without `user_id`. Do not derive the state of an account from the answer.
- **Clients of `PATCH /users/me`.** Leaving `username` out no longer deletes it; send `null` for that.
- **Scripts that call `korgan bootstrap`.** Pass the password on standard input, not as `--password`.
- **Sessions.** Logins older than 90 days (`auth.session_max_lifetime_secs`) must sign in again.
- **`auth.max_failed_login_attempts`.** Values above 32767 are refused at start.

### Added
- New RED metrics: `korgan_http_requests_total{method,route,status}` and the histogram
  `korgan_http_request_duration_seconds{method,route}` (bounded cardinality: route templates only),
  documented in `docs/INFRASTRUCTURE.md`.
- Settings `server.max_open_connections`, `auth.session_max_lifetime_secs`,
  `database.allow_insecure_transport` and `redis.allow_insecure_transport`, described under *Security*.
- A user and integration guide, a reference of every setting, an API reference, a description of the
  internals and a glossary. Tests compare the references with the program.
- Developer tooling: `make test-real` (`scripts/test-real.sh`) runs the whole suite, including the
  tests that need PostgreSQL and Redis, against throwaway local containers.

### Changed
- `auth.max_failed_login_attempts` is now validated against the persisted `smallint` counter
  (maximum 32767). Larger values were previously clamped silently.
- `Ed25519JwtService::new` now returns `Result` (the cached JWT header is built fallibly instead of
  falling back to an empty string); `from_pkcs8_pem` and `generate` are unchanged.
- **Behaviour change:** authentication lookups (session, user, step-up passkey list) that fail
  because PostgreSQL is unavailable now answer `503 Service Unavailable`, consistent with the Redis
  blacklist check, instead of `500 Internal Server Error`.
- **Upgrade note:** `hibp.fail_open = true` is now rejected at startup when `server.environment` is
  `production` (the shipped default is `true`). Set `KORGAN__HIBP__FAIL_OPEN=false` before upgrading.
- Authenticated requests resolve the session and its owning user in a single PostgreSQL round trip
  (`SessionRepository::find_with_owner`, ADR 0012). Behaviour is unchanged; the lookup measured about
  2.3× faster than the two queries on a local database.
- `RedisTokenStore::set_tokens_batch` rejects an out-of-range TTL before queueing anything, so the
  MULTI/EXEC batch is all-or-nothing (a rejected command inside EXEC used to leave its siblings written).
- Transient PostgreSQL failures (pool exhausted or closed, I/O errors, deadlock, serialization
  failure, statement timeout, server shutting down, too many connections) now surface as
  `503 Service Unavailable` instead of `500`; the five copies of `map_sqlx_error` are one module.
  The audit repository now also maps a unique violation to a conflict like the others.
- Offset-paginated and history queries order by `id` as a tie-breaker, so rows sharing a
  `created_at` (bulk imports) are never repeated or skipped across pages.
- Every token-store (Redis) key is built by one registry, `ports::cache_keys` (ADR 0013); the key
  formats are unchanged and pinned by a test, so no migration is needed.
- The container tag `latest` no longer moves to a pre-release version.
- Internal: the binary entry point and the retention GC purge are split into smaller functions
  without behaviour changes.

### Removed
- The Dependabot configuration. Dependency, GitHub Actions and base-image updates are applied by
  hand; the weekly security workflow still audits both lockfiles with `cargo-audit` and runs
  `cargo-deny`.

### Fixed
- `hibp.timeout_secs` now also covers the connection and the TLS handshake. Before, the breached
  password check gave up after 2 seconds of connecting, whatever the setting said.
- `rate_limit.enabled = false` now also switches off the login limit. Before, the login alone kept
  its limit. Production is not affected: it refuses to start with the switch off.
- The example container setups publish their ports on `127.0.0.1` only. Before, the development
  PostgreSQL, Valkey and Mailpit could be reached from the network.
- Stopping no longer sends queued e-mails one after the other without a time limit. Audit entries are
  written first, the e-mails go out in parallel for at most 15 seconds, and unsent ones are counted
  in `korgan_events_dropped_total{kind="mail",reason="shutdown"}`.
- Passkeys are now registered as discoverable credentials (`residentKey: "required"`). Sign-in is
  usernameless and sends no credential list, so a security key that followed the previous
  `discouraged` hint created a passkey that could never be used, and then blocked every operation
  that asks for a recent passkey login.
- A passkey ceremony may take 5 minutes on both sides. The browser was told 5 minutes while the
  server dropped the challenge after 2.
- `GET /auth/oauth/{provider}/url` answers `403` when the provider is not enabled. It used to return
  `200` with a placeholder address.
- The `__Host-oauth_state` cookie lives 10 minutes, as long as the state it belongs to (was 5).
- `PATCH /users/me` without a `username` field leaves the username alone. It used to delete it; send
  `"username": null` for that.
- A personal data export with exactly 50,000 sessions or audit entries is no longer marked as
  truncated.
- The audit worker keeps draining after a batch that contains malformed entries instead of waiting
  for the next poll.
- The OpenAPI document lists the answers of the middleware stack (`400`, `403`, `408`, `413`, `415`,
  `422`, `429`, `500`, `503`) on every route they apply to, labels errors as
  `application/problem+json`, declares the access-token cookie, and no longer requires a body for
  refresh and logout.
- Audit entries no longer contain e-mail addresses. The log cannot be changed, so an address stayed in
  it after its account was deleted. The entries still name the account. Entries written by earlier
  versions keep the address.
- The stricter limit of the example nginx configuration now covers the password routes. Its pattern
  named a path that does not exist.
- A request body with missing or mistyped fields is explained as such. The text used to point to an
  `errors` list that such an answer does not have.
- Cache failures while recording a TOTP enrolment code in the replay guard, and while superseding a
  previous password-reset token, are now logged instead of being discarded silently.

### Security
- A passkey login whose signature counter does not advance, for example with a copied key, is refused at
  once. The refusal used to block on its own database transaction and hold a connection.
- When a sign-in with Google, GitHub or Apple takes over an unverified account with the same address,
  activation, session revocation, linking and the audit entry are now one transaction.
- **Breaking change:** `POST /auth/login` answers every refused login with the same `401
  AUTH_INVALID_CREDENTIALS`. Locked, unverified, suspended and pending-deletion accounts used to get
  `403`; the audit log keeps the actual reason.
- **Breaking change:** `POST /auth/register` answers `201` with the same body whether or not the e-mail
  address already has an account, and no longer returns `user_id`. The owner of an existing account is
  told by e-mail (new `account_exists_email` template, at most `rate_limit.register_max_requests` per
  mailbox and `auth.email_verification_ttl_secs`). `409` now only means that the username is taken; a
  username used in such a registration stays reserved for 30 days.
- **Breaking change:** in production, PostgreSQL and Redis must be reached over TLS unless they are on
  the same host: `sslmode=require` or stricter (`verify-full` recommended) and `rediss://`. For a network
  that is already isolated or encrypted, set `database.allow_insecure_transport` or
  `redis.allow_insecure_transport`; a warning is logged at every start.
- **Breaking change:** `korgan bootstrap` reads the password from standard input; `--password` is gone
  because command lines are visible to other users of the host.
- **Behaviour change:** a session can be refreshed for at most `auth.session_max_lifetime_secs` (default
  90 days) after the login. Older sessions have to sign in again after the upgrade.
- **Behaviour change:** wrong passwords when changing the password or disabling MFA count towards the
  account lockout, and both answer `403` while the account is locked.
- Once a lockout has expired, counting failed attempts starts again at 1. Previously a single wrong
  password locked the account again.
- `server.max_open_connections` (default 8192) caps open client connections per listener.
- `rediss://` URLs work. They passed validation, but the client had been built without TLS support.
- Concurrent `korgan bootstrap` runs can no longer create two administrators.
- Failures of the process memory hardening are logged; they were reported before logging was set up.
- **Behaviour change:** rate limits count IPv6 clients per /64 network instead of per address, so
  rotating through an allocation no longer yields a fresh budget for every request. IPv4 is unchanged.
- Repeated `X-Forwarded-For` header lines are evaluated as one list; previously only the first line,
  which the client controls behind proxies that append a line, was read. `X-Real-IP` is consulted only
  when no `X-Forwarded-For` is present.
- **Behaviour change:** a trusted single-value header (`CF-Connecting-IP`, `X-Real-IP`, ...) that
  arrives more than once is ignored and the socket peer is used.
- Connections that send nothing, or only a part of the HTTP/2 preface, are closed after the header
  timeout (10 s); they were kept open without a limit.
- `SessionRepository::update` can no longer undo a logout or token rotation that commits while MFA is
  being enabled on the same session.
- `User-Agent` (512 bytes) and device names (128 bytes) are shortened and stripped of control
  characters before they reach sessions or the append-only audit log. Passkey names and ban reasons
  containing control characters are rejected with `422` instead of failing with `500`.
- The access-token cookie is found in every `Cookie` header line, so requests mixing a Bearer token
  with a split cookie header are rejected like other hybrid requests.
- **Behaviour change:** a completed password reset lifts the failed-login lockout, unless MFA is
  enabled (the counter also throttles TOTP guesses). An attacker could keep an owner locked out.
- **Behaviour change:** at most `rate_limit.forgot_password_max_requests` reset e-mails are sent to one
  mailbox per `auth.password_reset_ttl_secs`, whichever clients ask. Further requests get the usual
  response and leave the last link valid.
- `Debug` output of the OAuth URL, OAuth callback, refresh-token and WebSocket-ticket payloads is
  redacted.
- `serde_json` 1.0.157 fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650, which failed the scheduled
  dependency audit. `http` 1.6.0 and `lettre` 0.11.26 are updated alongside.
- `metrics` 0.25 and `metrics-exporter-prometheus` 0.19 are upgraded together (the exporter
  implements the `metrics` recorder trait, so bumping one alone splits the recorder). A test pins
  the bucketed request-duration histogram.
- The security workflow also audits `fuzz/Cargo.lock`, and `make audit` denies warnings as CI does.
- CI actions (`taiki-e/install-action` 2.90.13, `cargo-deny-action` 2.1.5) and the `rust:alpine`
  builder image are pinned to their current digests; `deny.toml` no longer allows the unused
  `OpenSSL` licence.

**Full changelog:** https://github.com/angrytisback/korgan/compare/v0.26.3...v0.27.0

## [0.26.3] - 2026-12-03

### Security
- Fixed breached-password screening (HIBP) never taking effect with the default configuration:
  the client requested `<api_url>/<prefix>` instead of `<api_url>/range/<prefix>` (HTTP 400, skipped
  silently under `hibp.fail_open`), and padded range responses exceeded the generic 64 KiB outbound
  limit. `hibp.api_url` stays the API base URL; a trailing `/range` is tolerated. The HIBP client now
  has its own 256 KiB response ceiling.
- Fixed false "chain broken" results from `korgan audit verify` under load. Entries chained within
  the same microsecond (batch drains) were stored with identical `created_at`, so the chronological
  order used for verification no longer followed the hash chain. Chain timestamps are now truncated to
  the stored microsecond precision and strictly increasing, the chain tail is located by following
  links, and the verifier checks entries that share a timestamp in chain order, so existing data is
  verified correctly. Tampering inside such a group is still detected. No schema or hash change
  (see ADR 0011).
- Every outbound HTTP client now sends a `User-Agent` (Resend and GitHub reject requests without one).

### Changed
- Bumped `sha2` to 0.11.3 and `pin-project-lite` to 0.2.19 (the previously locked versions were yanked).
- Split `src/config.rs` into `config/mod.rs` (types and loading) and `config/validate.rs`
  (validation rules). The public `korgan::config` API is unchanged.
- A failed release of the password-reset in-flight marker is now logged instead of discarded.

### Added
- ADR 0010: keep a single crate and enforce layering with `scripts/check_boundaries.py`.
- ADR 0011: audit chain ordering, microsecond timestamps and link-ordered tie groups.
- Real-PostgreSQL tests for username, listing, lockout, backup-code, account-deletion and
  legacy audit-chain tie queries.
- Wire-level tests for the HIBP, Resend, GitHub and Google clients and end-to-end RS256 `id_token`
  verification tests for Apple Sign-In (signed test vectors, allowlisted in `.gitleaks.toml`).

### Upgrade notes
- With the default configuration, registration, password reset and password change now actually check passwords
  against the HIBP range API: breached passwords are rejected with a validation error, and each
  check makes an outbound HTTPS call (`hibp.timeout_secs`, `hibp.fail_open` still apply). Set
  `hibp.enabled = false` only if outbound access to `api.pwnedpasswords.com` is not possible.
- No database migration is required. Existing audit logs are not rewritten; `korgan audit verify`
  now verifies logs that contain same-timestamp entries correctly.

**Full changelog:** https://github.com/angrytisback/korgan/compare/v0.26.2...v0.26.3

## [0.26.2] - 2026-11-29

### Security
- Fail-closed `resolve_client_ip` and configuration validation: `server.trusted_proxy_cidrs`
  must be non-empty whenever proxy IP headers are trusted in any environment.
- Disabled `/docs`, `/openapi.json`, and `/api-docs/openapi.json` by default in production
  (`server.expose_docs = true` to opt in).
- Removed unused `ws` and `multipart` features from `axum`.

### Changed
- Synced OpenAPI specification version with `CARGO_PKG_VERSION`.
- Extended `scripts/check_boundaries.py` to cover `src/ports/` and outbound crates.
- Translated all Architecture Decision Records (`docs/adr/`) to English and cleaned up `README.md`.
- Optimized `release.yml` container packaging to reuse native `release-binary` artifacts.

## [0.26.1] - 2026-11-29

### Security
- `POST /api/v1/auth/logout` now honors `auth.token_delivery_mode` (`cookie_only`, `dual`,
  `header_only`) via `uses_cookie_delivery` rather than requiring `X-Client-Type: web`,
  allowing `cookie_only` clients to revoke sessions and clear `__Host-*` cookies.
- `LoginUseCase` no longer resets the IP-wide `login_ip` rate-limit window on a successful
  login, preventing an attacker with one valid account from interleaving valid logins to
  bypass IP rate limiting (password spraying).
- Enabling or disabling MFA now revokes every other session (the use cases were never
  wired to the session repository in production); disabling MFA also works for
  passwordless accounts via the TOTP fallback.
- WebSocket tickets are re-validated against the live session, account status and role
  (the verifying use case was constructed without its repositories).
- Closed a READ COMMITTED race in which a concurrent refresh-token rotation could
  outlive "revoke all sessions" / token-family revocation.
- `GET /users/me/export` now requires step-up authentication.
- Client IP resolution walks `X-Forwarded-For` right-to-left past trusted proxy hops and
  canonicalises IPv4-mapped IPv6 addresses before matching trusted CIDRs.
- HIBP range queries request response padding; padding rows never count as a breach.
- Mail subjects can no longer carry CR/LF.
- `POST /auth/ws-ticket/verify` now enforces `auth.ws_gateway_secret` (`X-Gateway-Secret`
  header, constant-time compare) when configured, before the ticket is touched; the setting
  was previously validated but never applied. Tickets are also rejected when the session
  does not belong to the ticket's subject. Production start-up warns when it is unset.
- `/mfa/enable` and `/mfa/disable` share the MFA brute-force rate limit.
- Start-up warns when `hibp.fail_open` is enabled in production.
- Password hashes created with weaker Argon2 parameters than the deployment's current
  settings are upgraded transparently on the next successful login (compare-and-set, no
  password-history entry, best-effort so it can never fail a login).
- A new password-reset request now invalidates the user's previous reset token (only the
  latest e-mailed link is redeemable), and no e-mail is sent when the token could not be
  persisted (the response stays uniform to avoid account enumeration).
- **Federated login no longer bypasses MFA.** An OAuth/OIDC login onto an account with MFA
  enabled now returns an MFA challenge (`mfa_ticket`, no tokens, no cookies) from
  `GET/POST /auth/oauth/{provider}/callback` instead of a session; completing it through
  `POST /auth/mfa/verify` records `amr = ["oauth", "mfa"]` (password logins keep
  `["pwd", "mfa"]`). **Breaking for clients:** the callback response is now the same
  `LoginResponse` shape as `POST /auth/login` (tokens or `mfa_ticket`).
- Refused or failed federated logins (provider exchange failure, account resolution
  refusal such as linking onto an MFA-protected account) are written to the audit log.
- Docker builds use `cargo build --locked`; base images are pinned by digest.
- Access-token expiry arithmetic saturates instead of overflowing.
- Passkey assertions that did not perform user verification are rejected even if the
  library policy were relaxed.
- `enable_mfa` never replaces an already-verified factor: the upsert is conditional in SQL,
  closing a race between two concurrent enrolments.
- The passwordless "disable MFA with a TOTP code" path is single-use (replay guard shared
  with MFA login) and fails closed without a token store.
- **Breaking (production config):** `auth.ws_gateway_secret` (>= 16 chars) is now required
  when `server.environment = production`; startup fails without it.
- Credential-changing flows (password change/reset, MFA enable/disable, OAuth pre-account
  takeover defence, scheduled deletion, refresh-token reuse) no longer report an error
  when only the Redis blacklist write fails after the database revocation committed
  (the session table remains authoritative); the failure is logged and counted
  (`korgan_session_blacklist_write_failures_total`). Idempotent revocation endpoints
  (session revoke / revoke-all, admin ban) stay fail-closed.
- Mail template overrides can no longer escape `mail.template_dir` through symlinks, and the
  size limit is enforced on the bytes actually read.
- Apple JWKS refresh is throttled on the last *attempt*, so a failing endpoint is not hit by
  every unknown-`kid` request.
- Transient e-mail provider failures are retried twice with backoff (timeouts are not
  retried to avoid duplicate security e-mails).
- New `server.max_concurrent_requests` (default 4096): requests beyond the cap are shed
  with `503` + `Retry-After`; health/metrics probes are exempt.
- A session persisted for a login whose access token could not be signed is revoked instead
  of left active.
- The access-token "expired" classification uses a shared marker constant instead of
  searching error text.
- Ticket verification, admin ban/unban and MFA flows now also have regression tests for
  the wiring bugs fixed above.

### Changed
- Migration `0011`: drops a redundant unique index on `audit_logs.entry_hash` and adds
  CHECK constraints for `users.role`, `user_mfa.totp_secret_nonce` and
  `audit_logs.event_status`.
- Secret-bearing DTOs are zeroized on drop.
- Tests that need PostgreSQL read `KORGAN_TEST_DATABASE_URL` instead of a hard-coded URL.

## [0.26.0] - 2026-11-19

### Security
- Closed 18 findings from the internal security audit (KRG-SEC-01..18): MFA factor
  replacement now requires step-up and refuses to overwrite an existing factor,
  constant-work password reset, per-endpoint password budgets, pending TOTP secrets
  sealed with AES-256-GCM in the cache, slow-loris header read timeout, and more.

### Changed
- **Breaking:** web access tokens are carried in the `__Host-access_token` cookie;
  the `auth.cookie_domain` setting was removed.
- **Breaking:** state-changing web requests are subject to an `Origin` check.
- **Breaking:** MFA backup codes are stored as HMAC digests.

## [0.25.1] - 2026-11-09

Previous public release.

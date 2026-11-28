# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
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

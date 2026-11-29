# ADR 0008 — Per-endpoint rate limits

Status: Accepted · Issue: A-15

## Context
`rate_limit.register_max_requests`, `forgot_password_max_requests`, and `mfa_max_requests` were validated at startup but never enforced; operators thought they had configured limits while only the global budget (600/min) and login budget were active.

## Decision
`POST /auth/register`, `POST /password/forgot`, and `POST /auth/mfa/verify` each get their own buckets (`ep_rl:<bucket>:<ip>`), enforced alongside the global limit. All three limiters share a single core (`enforce`). Exceeding the limit returns `429 + Retry-After`, and backend errors return `503` (fail-closed). The defaults (5 / 5 / 10 per window) are now real. The login budget comes from `rate_limit.login_max_requests` / `window_secs`.

## Consequences
- (+) Real, configurable protection against registration, password-reset, and MFA brute-force attempts. Verified against real Redis: the 6th registration request returns `429`.
- (−) HTTP behavior change (approved): clients exceeding the budget now receive `429`. Behind a reverse proxy, if `trust_proxy_headers` and `trusted_proxy_cidrs` are not configured properly, all clients appear as a single IP and share the bucket.

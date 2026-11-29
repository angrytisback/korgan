# ADR 0003 — Exempt probe routes from the rate limiter

Status: Accepted · Issue: A-05

## Context
The rate-limit layer applied to all routes. Because the limiter is fail-closed when Redis is unreachable, `/health/live` also returned `503`, violating the rule (documented in the handler itself) that a liveness probe must not depend on external dependencies and risking orchestrator restarts of healthy pods. Probe requests also consumed the probing host's IP budget.

## Decision
`/health`, `/health/live`, `/health/ready`, and `/metrics` are exempt from the rate limiter (`EXEMPT_PATHS`). All other routes remain fail-closed. `/health/ready` already probes Redis and Postgres directly.

## Consequences
- (+) Pods stay alive during a Redis outage while readiness removes them from traffic with `503`.
- (−) No per-client limit on these routes; all of them are cheap and side-effect-free. Since `/metrics` is unauthenticated, it must be restricted at the network layer (Nginx). As additional protection, optional `server.metrics_addr` moves `/metrics` to a dedicated listener and returns `404` on the public port (A-12).

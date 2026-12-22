# Architecture and internals

How Korgan works inside, for people who change it or have to judge it. For running and using it, read the [user and integration guide](USER_AND_INTEGRATION_GUIDE.md). [`ARCHITECTURE.md`](../ARCHITECTURE.md) is the short version of this page, and [`CODEBASE_MAP.md`](CODEBASE_MAP.md) lists every file, key and table.

1. [The idea in five minutes](#1-the-idea-in-five-minutes)
2. [Context and components](#2-context-and-components)
3. [Modules](#3-modules)
4. [Flows](#4-flows)
5. [State machines](#5-state-machines)
6. [Concurrency, memory and performance](#6-concurrency-memory-and-performance)
7. [Errors](#7-errors)
8. [Observability](#8-observability)
9. [Security architecture](#9-security-architecture)
10. [Decisions and their price](#10-decisions-and-their-price)
11. [How to extend it](#11-how-to-extend-it)
12. [Tests](#12-tests)
13. [Known limits](#13-known-limits)

## 1. The idea in five minutes

Korgan is one process that answers "who is this, and are they still allowed in?" for other services. It keeps accounts, sessions and an audit trail.

Three ideas explain most of the code:

- **Two kinds of token.** An access token is a signed JWT that lives for minutes, and any service can check it without asking Korgan. A refresh token is a random string that Korgan looks up, so it can be revoked. Each refresh token works once.
- **PostgreSQL decides, Redis forgets.** Everything that must survive is in PostgreSQL. Redis holds what may expire: tickets, challenges, rate-limit counters and the list of revoked sessions. If Redis is unreachable, Korgan refuses requests instead of skipping the check.
- **No change without its audit entry.** A state change and its audit entry are written in one SQL transaction. A background worker later links the entries into a hash chain.

The code follows the hexagonal pattern: the rules do not know about HTTP or SQL. They talk to traits, called ports, and adapters implement those.

## 2. Context and components

Who talks to Korgan. Backend services check access tokens with the public keys and do not call Korgan for every request.

```mermaid
flowchart LR
    U[Browser or app] -->|HTTPS| P[Reverse proxy]
    P --> K[Korgan]
    S[Your services] -->|public keys| K
    G[Realtime gateway] -->|verify ticket| K
    U -->|access token| S
    K --> DB[(PostgreSQL)]
    K --> R[(Redis or Valkey)]
    K --> M[SMTP or Resend]
    K --> H[Have I Been Pwned]
    K --> O[Google, GitHub, Apple]
```

The parts inside the process. Arrows show which code calls which.

```mermaid
flowchart TB
    subgraph inbound[Inbound adapters]
        HTTP[Router, middleware, handlers]
        CLI[Command line]
    end
    subgraph application[Application]
        UC[Use cases]
        BUS[Event bus]
        W[Workers]
    end
    subgraph core[Domain and ports]
        D[Entities and value objects]
        T[Port traits]
    end
    subgraph outbound[Outbound adapters]
        PG[PostgreSQL]
        RD[Redis]
        CR[Crypto]
        EX[Mail, HIBP, OAuth]
    end
    HTTP --> UC
    CLI --> UC
    UC --> BUS
    BUS --> W
    UC --> D
    UC --> T
    W --> T
    PG -.implements.-> T
    RD -.implements.-> T
    CR -.implements.-> T
    EX -.implements.-> T
```

`src/bootstrap.rs` is the only place that knows all parts. It builds the adapters and hands them to the use cases.

## 3. Modules

| Module | Responsibility | Imports |
|---|---|---|
| `src/domain` | Accounts, sessions, audit entries, passkeys; validated values such as `EmailAddress` and `RawPassword` | nothing from the other modules |
| `src/ports` | Traits for storage, cache, crypto and external services; names of the Redis keys | `domain` |
| `src/application` | One type per use case, the event bus and the workers | `domain`, `ports` |
| `src/adapters/inbound` | Router, middleware, extractors, handlers, OpenAPI, error format | `application`, `domain`, `ports`, `config` |
| `src/adapters/outbound` | PostgreSQL, Redis, crypto, mail, HIBP, OAuth | `domain`, `ports`, `config`, and the unit-of-work trait of `application` |
| `src/config` | Loading and validating settings | the Apple key check of `adapters/outbound` |
| `src/bootstrap.rs` | Wiring, connection pools, migrations | everything |
| `src/lib.rs` | Connection handling and graceful shutdown | adapters |
| `src/main.rs` | Command line, order of start and stop | everything |
| `src/security.rs` | Process hardening | standard library, `libc` |

`scripts/check_boundaries.py` keeps adapters and the HTTP, SQL, Redis and mail libraries out of `domain`, `ports` and `application`, and forbids `unwrap` and `expect` outside tests. The compiler cannot check the layers, because all modules are in one crate ([ADR 0010](adr/0010-keep-single-crate-for-now.md)).

### What a use case looks like

A use case is a struct of `Arc<dyn Port>` values and an `execute` method that takes a command and returns a result or an `AppError`. It never sees an HTTP type. Handlers turn a request into a command, and tests pass in-memory doubles for the ports.

## 4. Flows

### 4.1 A request passes the middleware

The order matters: the outer layers must also see requests that the inner ones reject. `build_router` in `src/adapters/inbound/http/router.rs` lists all twelve layers.

```mermaid
flowchart TD
    A[Metrics] --> B[Request ID and security headers]
    B --> C{Too many requests at once?}
    C -->|yes| C1[503]
    C -->|no| D[CORS]
    D --> E{Origin allowed?}
    E -->|no| E1[403]
    E -->|yes| F{Rate limit left?}
    F -->|no| F1[429]
    F -->|Redis unreachable| F2[503]
    F -->|yes| G[Panic guard, error format, timeout, body limit]
    G --> H[Extractors and handler]
```

Liveness, readiness and metrics skip the concurrency and rate limits, so a busy or Redis-less instance can still report its state ([ADR 0003](adr/0003-exempt-probe-routes-from-rate-limit.md)).

### 4.2 Password login

```mermaid
sequenceDiagram
    participant C as Client
    participant L as LoginUseCase
    participant R as Redis
    participant P as PostgreSQL
    C->>L: e-mail, password
    L->>R: count attempt for this client
    L->>P: find the account
    L->>L: Argon2id check, a dummy one if there is no account
    alt refused
        L->>P: count the failure, audit entry
        L-->>C: 401, always the same text
    else second factor enabled
        L->>R: store the ticket for 5 minutes
        L-->>C: mfa_ticket
    else accepted
        L->>P: session and audit entry in one transaction
        L-->>C: access and refresh token
    end
```

The answer and the time it takes do not reveal whether the account exists, is locked or is banned. The audit log records the real reason. The code is in `src/application/use_cases/auth/login.rs`.

### 4.3 Refresh and theft detection

A refresh replaces the session row by a new one in the same family. If an already replaced token comes back, someone else has a copy.

```mermaid
sequenceDiagram
    participant C as Client
    participant U as RefreshSessionUseCase
    participant P as PostgreSQL
    participant R as Redis
    C->>U: refresh token
    U->>P: find session by token hash
    alt still current
        U->>P: replace it, only if nobody else did
        U-->>C: new tokens, new session_id
    else replaced less than 10 seconds ago
        U-->>C: 409, retry after 1 second
    else replaced earlier
        U->>P: revoke the whole family
        U->>R: block its sessions
        U-->>C: 401 AUTH_TOKEN_REUSE_DETECTED
    end
```

The ten seconds exist for clients that refresh twice at the same moment, for example from two browser tabs. The replacement is a single SQL statement (`rotate_atomic`), so two parallel requests cannot both win.

### 4.4 A protected request

`AuthUser` in `src/adapters/inbound/http/extractors/auth.rs` runs before every protected handler: it checks the signature, asks Redis whether the session is revoked, and loads the session together with its account in one query ([ADR 0012](adr/0012-single-round-trip-auth-context.md)). There is no session cache, so a revocation counts at once on every replica. [`ARCHITECTURE.md`](../ARCHITECTURE.md#6-runtime-flows) shows this as a diagram.

### 4.5 Audit entries

```mermaid
sequenceDiagram
    participant U as Use case
    participant P as PostgreSQL
    participant W as Event worker
    U->>P: BEGIN
    U->>P: change the data
    U->>P: insert into audit_outbox
    U->>P: COMMIT
    U-->>W: wake up
    W->>P: take the advisory lock
    W->>P: move a batch into audit_logs, each entry hashed with its predecessor
    W->>P: COMMIT, lock released
```

Writing to the outbox needs no lock, so requests do not wait for each other. Only the worker that extends the chain takes the lock. An entry that cannot be decoded is set aside (`quarantined_at`) and counted instead of blocking the rest ([ADR 0005](adr/0005-transactional-outbox-for-audit.md), [ADR 0009](adr/0009-unit-of-work-and-atomic-audit.md), [ADR 0011](adr/0011-audit-chain-ordering-and-timestamp-precision.md)).

### 4.6 Sign-in with an external provider

```mermaid
sequenceDiagram
    participant B as Browser
    participant K as Korgan
    participant X as Provider
    B->>K: GET /auth/oauth/google/url
    K->>K: store state and PKCE verifier for 10 minutes
    K-->>B: address, state cookie
    B->>X: user signs in
    X-->>B: redirect with code and state
    B->>K: callback
    K->>K: state equals cookie, state used once
    K->>X: exchange the code
    X-->>K: identity with a verified e-mail address
    K-->>B: tokens or mfa_ticket
```

If the e-mail address belongs to an existing account, the provider is linked to it, with two exceptions. An account with a second factor is refused, because the provider must not replace that factor. An account that never confirmed its address loses its password and sessions first, because someone else may have registered it in advance.

### 4.7 Start and stop

[`ARCHITECTURE.md`](../ARCHITECTURE.md#startup-and-graceful-shutdown-adr-0004-adr-0007) has the diagram. Stopping goes from the outside in: listeners, running requests, critical writes, workers. The event worker writes the queued audit entries first and then spends at most 15 seconds on the queued e-mails. A worker that ended abnormally makes the exit code non-zero.

## 5. State machines

### Account

```mermaid
stateDiagram-v2
    [*] --> unverified: register
    [*] --> active: first sign-in with a provider
    unverified --> active: confirm address
    unverified --> [*]: removed after 7 days
    active --> pending_deletion: DELETE /users/me
    pending_deletion --> active: cancel in time
    pending_deletion --> deactivated: 30 days passed, data anonymised
    active --> suspended: ban
    suspended --> active: unban
    deactivated --> [*]
```

A ban is possible from every state. Lifting it returns the account to `active`, or to `unverified` if the address was never confirmed. A lock after wrong passwords is not a state: it is the time in `locked_until`. Both periods are settings.

### Session

```mermaid
stateDiagram-v2
    [*] --> current: login
    current --> replaced: refresh
    current --> revoked: logout, ban, password change
    current --> expired: not refreshed in time
    replaced --> revoked: token used again
```

A refresh creates a new `current` session in the same family. The family ends `auth.session_max_lifetime_secs` after the login at the latest.

## 6. Concurrency, memory and performance

| Mechanism | Limit | Why |
|---|---|---|
| Requests in progress | `server.max_concurrent_requests` | More work than the machine can finish is refused early |
| Open connections | `server.max_open_connections` | Keeps file descriptors for the pools |
| Argon2id | `crypto.argon2_max_concurrency`, plus 32 waiting for at most 3 seconds | One hash needs 19 MiB; this bounds the total. A glibc build can hold more, see [From source](USER_AND_INTEGRATION_GUIDE.md#from-source) |
| E-mails | 8 at once, 256 waiting | A slow mail server cannot use up memory |
| Event queue | `workers.event_queue_capacity` | Bounded; losses are counted |

Rules that keep this correct:

- Argon2id runs on `spawn_blocking` threads, not on the async runtime.
- `UnitOfWork::run` binds a transaction to the current task (`AMBIENT_TX`), and repositories join it by themselves. Inside it, never start a task, call a network service or hash a password.
- A change that must not stop halfway when the client disconnects runs as a shielded task. Shutdown waits for these tasks.
- Races are decided by the database: conditional updates (`set_status_if`, `rotate_atomic`), unique indexes, and advisory locks for the audit chain and the first administrator.
- Secrets are kept in types that wipe their memory when dropped and print `[REDACTED]`.

[`LOAD_TESTING.md`](LOAD_TESTING.md) has the measurements and how to repeat them. On its test machine, one instance handled 325 to 363 logins per second in different builds, limited by Argon2id, and 18,900 to 20,400 requests per second for the public keys.

## 7. Errors

Each layer has its own error type, and each step outwards drops detail:

| Type | Layer | Contains |
|---|---|---|
| `DomainError` | domain | The rule that was broken |
| `PortError` | ports | What failed in an adapter |
| `AppError` | application | What the caller may know, and an internal cause for the log |
| `ApiError` | HTTP | Status, code and text as RFC 9457; the cause is logged, never sent |

The mapping from `AppError` to the wire is in `src/adapters/inbound/http/error.rs`; the [API reference](API_REFERENCE.md#errors) lists all codes. A failure of PostgreSQL or Redis becomes `503`, never "access allowed".

## 8. Observability

Every request has an ID. It is in the `X-Request-Id` header, in the `instance` field of errors, in the log and in the audit entry, so one value finds everything.

| Metric | Labels | Meaning |
|---|---|---|
| `korgan_http_requests_total` | method, route, status | Finished requests |
| `korgan_http_request_duration_seconds` | method, route | Histogram of their duration |
| `korgan_http_requests_shed_total` | none | Requests refused because too many were running |
| `korgan_auth_attempts_total` | method, status | Logins by kind and outcome |
| `korgan_token_reuse_events_total` | none | Replaced refresh tokens that came back; **alert on any increase** |
| `korgan_active_sessions_gauge` | none | Active sessions |
| `korgan_argon2_semaphore_waiting` | none | Password hashes waiting for a free slot; at 32 further ones are refused with `503` |
| `korgan_audit_chain_length` | none | Entries in the audit chain |
| `korgan_audit_outbox_pending` | none | Audit entries not yet chained; alert when it keeps growing |
| `korgan_audit_outbox_quarantined_total` | none | Entries that could not be decoded; **alert on any increase** |
| `korgan_audit_outbox_enqueue_failures_total` | none | Entries that could not be written to the outbox; **alert on any increase** |
| `korgan_events_dropped_total` | kind, reason | Lost e-mails or audit entries; **alert on any increase** |
| `korgan_hibp_failures_total` | policy | Failed breached-password lookups |
| `korgan_session_blacklist_write_failures_total` | none | Revocations that did not reach Redis; PostgreSQL still refuses the session |

`route` is the template of the route, so the number of time series stays bounded. The log format is `pretty` or `json`. There is no tracing export.

## 9. Security architecture

| Boundary | Control |
|---|---|
| Internet to HTTP | Limits for headers, body, time, connections and rate; strict security headers; `Origin` check for cookies |
| HTTP to use case | Extractors decide on access before a handler runs; input becomes validated types |
| Use case to storage | Parameterised, compile-time checked SQL; tokens are stored only as hashes |
| Korgan to other services | HTTPS, time limits, limited answer size |
| Operator to data | Triggers forbid changing or deleting audit entries; the hash chain reveals it if someone removes the triggers |

What protects which secret:

| Secret | Protection |
|---|---|
| Passwords | Argon2id, at least 19 MiB and two passes |
| Refresh, reset and verification tokens | 256 random bits, stored as a SHA-256 hash |
| TOTP secrets | AES-256-GCM, bound to the user |
| Backup codes | Keyed hash; the key is derived from the master key |
| Access tokens | Ed25519 signature; algorithm, type, issuer, audience and key ID are checked |

The process turns off core dumps and blocks other processes from reading its memory before it opens a socket. This is the only `unsafe` code; everywhere else the compiler rejects it:

| Place | Call | Why it is sound |
|---|---|---|
| `src/security.rs`, `disable_core_dumps` | `setrlimit(RLIMIT_CORE, 0)` | Passes a pointer to a valid local struct that the call only reads |
| `src/security.rs`, `set_dumpable` | `prctl(PR_SET_DUMPABLE, 0)` | Takes integers only |

To report a weakness, follow [`SECURITY.md`](../SECURITY.md).

## 10. Decisions and their price

| Decision | Gain | Price | Record |
|---|---|---|---|
| Check revocation on every request | Logout and ban count at once | One Redis and one PostgreSQL call per request | [0012](adr/0012-single-round-trip-auth-context.md) |
| Refuse when Redis is down | No unchecked access | Redis is as important as the database | [0003](adr/0003-exempt-probe-routes-from-rate-limit.md) |
| Audit entry in the same transaction | No change without a trace | One more insert, about 1.4 ms in the measurement | [0009](adr/0009-unit-of-work-and-atomic-audit.md) |
| Chain in the background | Requests do not queue for a lock | Entries appear in the chain up to a second later | [0005](adr/0005-transactional-outbox-for-audit.md) |
| E-mail apart from audit | A mail outage cannot lose audit entries | E-mails are not durable and can be lost in a crash | [0001](adr/0001-event-delivery-and-mail-isolation.md) |
| Migrations at start | One artefact, nothing to forget | The database user needs DDL rights, unless you turn it off | [0007](adr/0007-embedded-migrations-on-startup.md) |
| One crate | Simple build | A script checks the layers, not the compiler | [0010](adr/0010-keep-single-crate-for-now.md) |

All records are in [`docs/adr`](adr/README.md).

## 11. How to extend it

### A new endpoint

1. Add a command and a result in `src/application/dto`, and the use case in `src/application/use_cases`.
2. Build it in `src/bootstrap.rs` and add it to `AppState`.
3. Write the handler with its `#[utoipa::path]`, then register it in `router.rs` and `openapi.rs`. Choose the extractor: `AuthUser`, `AdminUser` or `StepUpUser`.
4. Test the use case with in-memory doubles and the route in `tests/http_api.rs`.
5. Add it to the [API reference](API_REFERENCE.md); `tests/docs_contract.rs` fails until you do.

**A new setting:** add it to the struct in `src/config/mod.rs` and to `config/default.toml`, check its range in `src/config/validate.rs`, then add it to [`CONFIGURATION.md`](CONFIGURATION.md) and `.env.example`.

**A new mail service:** implement `MailProvider` from `src/ports/services.rs` in `src/adapters/outbound/mail` and select it in `src/bootstrap.rs`.

**A new sign-in provider:** implement `OAuthProviderPort`. Return an identity only if the provider confirms that the address is verified.

**A change to the database:** add a new file in `migrations`; never edit one that has been released. Then run `cargo sqlx prepare -- --all-targets` and commit `.sqlx`.

**A new audit event:** add its name to `audit_events` in `src/domain/entities` and write it with `EventBus::audited`, together with the change it describes.

[`CONTRIBUTING.md`](../CONTRIBUTING.md) has the rules for code and commits.

## 12. Tests

| Kind | Where | Needs |
|---|---|---|
| Unit | next to the code | nothing |
| Use cases and HTTP with in-memory doubles | `tests/use_cases.rs`, `tests/http_api.rs`, `tests/e2e_*.rs` | nothing |
| Real PostgreSQL and Redis | `tests/real_db.rs`, `tests/real_redis.rs`, `tests/program.rs` (the compiled program) and ignored tests in others | `make test-real` starts both in containers |
| Documentation | `tests/docs_contract.rs` | nothing |
| Fuzzing | `fuzz/fuzz_targets` | nightly Rust and `cargo-fuzz` |

Doubles cannot show SQL errors, lock behaviour or transaction limits. A change to a repository needs a test against the real database.

## 13. Known limits

- E-mails wait in memory. A crash loses the ones not yet sent; users can request a new link.
- `mail.provider = "ses"` is reserved and refused.
- Only a single Redis endpoint is supported. Cluster and Sentinel protocols are not; put a stable address in front of a replicated setup.
- Administrators can list, ban and unban accounts over HTTP. Changing a role or an e-mail address has no endpoint.
- Answers of routes with their own rate limit show only the global budget in the `RateLimit-*` headers.
- `korgan audit verify` reads the whole chain, so it takes longer as the log grows.
- Korgan is not an OpenID Connect provider: there is no discovery document, authorisation endpoint or client registration.

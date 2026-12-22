<div align="center">

# Korgan

**Self-hosted accounts, sessions and access tokens in one small Rust program.**

[![CI](https://img.shields.io/github/actions/workflow/status/angrytisback/korgan/ci.yml?branch=main&label=CI%2FCD&logo=github)](https://github.com/angrytisback/korgan/actions)
[![Security](https://img.shields.io/github/actions/workflow/status/angrytisback/korgan/security.yml?branch=main&label=Security&logo=github)](https://github.com/angrytisback/korgan/actions/workflows/security.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Rust Version](https://img.shields.io/badge/rust-1.94%2B-orange?logo=rust)](https://www.rust-lang.org)

</div>

---

Korgan is an identity and access management (IAM) service that you run yourself. Your users register, log in and manage second factors through its HTTP API; your services check the tokens it issues without calling it. It needs PostgreSQL and Redis or Valkey.

It has no login pages of its own and is not an OpenID Connect provider: you build the pages, Korgan does the rest.

## Why Korgan?

- **Logout works at once.** Access tokens are signed JWTs, but Korgan also checks on every request whether the session was revoked.
- **Stolen refresh tokens are noticed.** Each one works once. If a replaced token comes back, the whole login ends.
- **No change without a trace.** A change and its audit entry are stored in the same transaction, and a hash chain reveals later edits.
- **Small.** One static program of 18 MB that uses 19 MB of memory when idle.
- **Strict in production.** It refuses to start with plain-text connections, missing secrets or disabled protections.

> Measured on `v0.26.3`, x86-64 Linux release build, with PostgreSQL 17 and Valkey 8. Memory peaks at 29 MB while migrations run, and every password hash computed at the same time adds 19 MiB. [Load tests](docs/LOAD_TESTING.md) has throughput figures.

## Features

- **Login** with password, passkey, Google, GitHub or Apple
- **Second factor** with authenticator apps and one-time backup codes
- **Sessions** that users can list and end one by one
- **Passwords** hashed with Argon2id and checked against known breaches and earlier passwords
- **Cookies for browsers, tokens for apps**, strictly separated
- **One-time tickets** for WebSocket and WebRTC connections
- **Privacy**: users can export their data and delete their account, with time to change their mind
- **Administration**: list, ban and unban accounts; unlock accounts and verify the audit log on the command line
- **Operation**: Prometheus metrics, health probes, JSON logs, graceful shutdown, several instances side by side

## Quick Start

Korgan requires an Ed25519 signing key and an AES-256 master key. Generate them:

```bash
# PEM is stored on one line with literal \n separators
export KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM="$(openssl genpkey -algorithm ed25519 | awk 'NF {printf "%s\\n", $0}')"
export KORGAN__CRYPTO__AES_MASTER_KEY="$(openssl rand -base64 32)"
```

Create a `docker-compose.yml`:

```yaml
services:
  korgan:
    image: ghcr.io/angrytisback/korgan:latest
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      DATABASE_URL: postgres://korgan:change-me@postgres:5432/korgan
      REDIS_URL: redis://valkey:6379
      KORGAN__SERVER__HOST: 0.0.0.0
      KORGAN__SERVER__PORT: 8080
      KORGAN__SERVER__ENVIRONMENT: development
      KORGAN__SERVER__PUBLIC_BASE_URL: http://localhost:8080
      KORGAN__AUTH__ISSUER: http://localhost:8080
      KORGAN__AUTH__AUDIENCE: korgan
      KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM: ${KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM}
      KORGAN__CRYPTO__AES_MASTER_KEY: ${KORGAN__CRYPTO__AES_MASTER_KEY}
      MAIL_PROVIDER: smtp
      KORGAN__MAIL__SMTP__HOST: mailpit
      KORGAN__MAIL__SMTP__PORT: 1025
    depends_on:
      postgres:
        condition: service_healthy
      valkey:
        condition: service_started

  postgres:
    image: postgres:17-alpine
    environment:
      POSTGRES_USER: korgan
      POSTGRES_PASSWORD: change-me
      POSTGRES_DB: korgan
    volumes:
      - pgdata:/var/lib/postgresql/data
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U korgan -d korgan"]
      interval: 5s
      timeout: 5s
      retries: 10

  valkey:
    image: valkey/valkey:8-alpine

  mailpit:
    image: axllent/mailpit
    ports:
      - "127.0.0.1:8025:8025"

volumes:
  pgdata:
```

```bash
docker compose up -d
```

Korgan now listens on `http://localhost:8080`. You can try the API in the browser at `http://localhost:8080/docs`, and Mailpit shows all outgoing e-mails at `http://localhost:8025`.

Next: [register a user, confirm the address and log in](docs/USER_AND_INTEGRATION_GUIDE.md#first-steps).

> **Note:** This configuration is for local evaluation. Before production use, replace `change-me`, set `KORGAN__SERVER__ENVIRONMENT=production`, and configure a real SMTP server (`console` is rejected in production). [Go to production](docs/USER_AND_INTEGRATION_GUIDE.md#go-to-production) has the full checklist.

### Verifying Release Artifacts

Prebuilt static `musl` binaries, CycloneDX SBOMs (`.cdx.json`), and `SHA256SUMS` are published on [GitHub Releases](https://github.com/angrytisback/korgan/releases):

```bash
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify korgan-v0.26.3-x86_64-unknown-linux-musl.tar.gz --repo angrytisback/korgan
```

## Documentation

### Use Korgan

- [User and integration guide](docs/USER_AND_INTEGRATION_GUIDE.md): install, first steps, production, upgrades, problems
- [Integration guide](docs/INTEGRATION_GUIDE.md): code for browsers, apps, gateways and services
- [Configuration](docs/CONFIGURATION.md): every setting with its default and limits
- [API reference](docs/API_REFERENCE.md): every operation, field and error
- [Infrastructure](docs/INFRASTRUCTURE.md), [troubleshooting](docs/TROUBLESHOOTING.md), [load tests](docs/LOAD_TESTING.md), [glossary](docs/GLOSSARY.md)

### Understand and change Korgan

- [Architecture](ARCHITECTURE.md) in short, [architecture and internals](docs/ARCHITECTURE_AND_INTERNALS.md) in full
- [Decision records](docs/adr/README.md), [project overview](docs/PROJECT_OVERVIEW.md), [codebase map](docs/CODEBASE_MAP.md)
- [Contributing](CONTRIBUTING.md), [coding standards](docs/CODING_STANDARDS.md), [vision](docs/VISION.md)
- [Changelog](CHANGELOG.md), [code of conduct](CODE_OF_CONDUCT.md)

## Standards

| Standard | Where Korgan uses it |
|---|---|
| RFC 9068, RFC 8037 | Access tokens: JWTs of type `at+jwt`, signed with Ed25519 |
| RFC 7517 | Public keys at `/.well-known/jwks.json` |
| RFC 8176 | `amr` claim: how the user logged in |
| RFC 6238 | Codes from authenticator apps |
| RFC 7636 | PKCE for sign-in with providers |
| RFC 9457 | Error format |
| RFC 9562 | Time-ordered identifiers (UUIDv7) |
| WebAuthn Level 3 | Passkeys |
| NIST SP 800-63B | Password rules: length instead of composition, breach check |

## Threats and countermeasures

| Threat | Countermeasure |
|---|---|
| Two parallel refreshes of one token | A single SQL statement decides; only one can win |
| Reuse of a replaced refresh token | The whole session family is revoked |
| Ban during a login or refresh | Sessions are inserted only while the account is active |
| Parallel password guessing | The failure counter is increased in the database, not in memory |
| Finding out who has an account | Same answer and same hashing work for every refused login, and the same answer for every registration |
| Reuse of a one-time code | Codes are marked as used in Redis for two minutes |
| Cloned security key | The signature counter must increase |
| Requests forged by other sites | `SameSite=Strict` cookies and an `Origin` check |
| Rate limits evaded with many IPv6 addresses | Clients are counted per /64 network |
| Edited audit log | Triggers refuse changes, and the hash chain reveals them. A database superuser can rebuild the whole chain: store its latest hash elsewhere if that matters to you |
| Secrets in crash files | Core dumps and debugger access are switched off |

## Development

```bash
make check
```

This runs formatting, lints, layer rules, documentation and all tests that need no database. `make test-real` adds the tests against PostgreSQL and Valkey in containers; `make help` lists all targets. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Security

Please report weaknesses privately, as described in [SECURITY.md](SECURITY.md).

## License

[GNU Affero General Public License v3.0](LICENSE). If you change Korgan and offer it over a network, you must offer your users the changed source code.

# Configuration

Every setting of Korgan, its default and its limits. `tests/docs_contract.rs` compares this page with the program, so a setting cannot be added, renamed or given another default without changing it here.

- [How settings are read](#how-settings-are-read)
- [Smallest working configuration](#smallest-working-configuration)
- [Rules that apply in production](#rules-that-apply-in-production)
- [All settings](#all-settings)
- [Short names](#short-names)
- [Rotate the signing key](#rotate-the-signing-key)
- [Fixed limits](#fixed-limits)

## How settings are read

Later sources replace earlier ones:

1. The defaults in [`config/default.toml`](../config/default.toml), built into the program.
2. The file named by `KORGAN_CONFIG_FILE`, if that variable is set. It has the same layout and may contain only the keys you change.
3. Environment variables. A `.env` file in the working directory is read into the environment first; a variable that already exists wins over the file.

The name of an environment variable is `KORGAN__`, the section, `__`, and the key, all in capitals: `auth.access_token_ttl_secs` becomes `KORGAN__AUTH__ACCESS_TOKEN_TTL_SECS`. Lists are written with commas. No setting has a command-line flag.

Korgan reads the configuration once, at start-up. It refuses to start when a key is unknown, a required value is missing or a value breaks a rule, and it reports all broken rules together:

```text
fatal: invalid configuration: server.port must be non-zero; crypto.argon2_memory_kib must be at least 19456 (19 MiB)
```

## Smallest working configuration

Four values have no default:

```bash
DATABASE_URL=postgres://korgan:PASSWORD@localhost:5432/korgan
REDIS_URL=redis://localhost:6379
# openssl genpkey -algorithm ed25519 | awk 'NF {printf "%s\\n", $0}'
KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM=-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----
# openssl rand -base64 32
KORGAN__CRYPTO__AES_MASTER_KEY=...
```

[`.env.example`](../.env.example) is a complete template.

The same settings can come from a file. Keep secrets in the environment or in a file only the service user can read:

```toml
# /etc/korgan/config.toml, used with KORGAN_CONFIG_FILE=/etc/korgan/config.toml
[server]
environment = "production"
public_base_url = "https://id.example.com"           # e-mail links start with this
cors_allowed_origins = ["https://app.example.com"]   # pages that may call the API
metrics_addr = "127.0.0.1:9100"                      # required in production
trusted_proxy_header = "X-Forwarded-For"             # the proxy in front sets it
trusted_proxy_cidrs = ["10.0.0.0/8"]                 # and only this network is believed

[auth]
issuer = "https://id.example.com"
audience = "my-product"

[mail]
provider = "smtp"
from_address = "no-reply@example.com"

[mail.smtp]
host = "smtp.example.com"
port = 587
tls = "starttls"

[hibp]
fail_open = false                                    # required in production

[webauthn]
rp_id = "example.com"                                # never change it once passkeys exist
allowed_origins = ["https://app.example.com"]
```

## Rules that apply in production

With `server.environment = "production"` Korgan starts only if all of these hold:

- `server.metrics_addr` is set, because `/metrics` has no authentication.
- `auth.ws_gateway_secret` is set.
- `mail.provider` is not `console`, and `mail.smtp.tls` is not `none`.
- `hibp.enabled` is `true` and `hibp.fail_open` is `false`. The shipped default of `fail_open` is `true`, so you must change it.
- `rate_limit.enabled` is `true`.
- Every address uses `https`: `server.public_base_url`, `server.cors_allowed_origins`, `auth.issuer`, the passkey origins, the callback URLs of enabled providers, and the HIBP and Resend addresses.
- PostgreSQL and Redis on other hosts are reached over TLS, or `allow_insecure_transport` is `true` for them. Unix sockets and loopback addresses are exempt.
- The signing key and the master key are not the ones from Korgan's test suite.

In all environments, `server.trusted_proxy_cidrs` must not be empty once a client-address header is trusted.

## All settings

"Unset" means the setting is optional and has no value. Durations are whole numbers in the unit the key name ends with. An "origin" is `scheme://host[:port]` without a path.

### Server

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `server.host` | IP address | `0.0.0.0` | `KORGAN__SERVER__HOST` | Address the public listener binds to. A host name is rejected. | `127.0.0.1` |
| `server.port` | port | `8080` | `KORGAN__SERVER__PORT` | TCP port of the public listener. | `9090` |
| `server.environment` | `development` or `production` | `development` | `KORGAN__SERVER__ENVIRONMENT` | `production` turns on the [production rules](#rules-that-apply-in-production). | `production` |
| `server.public_base_url` | origin | `http://localhost:8080` | `KORGAN__SERVER__PUBLIC_BASE_URL` | Address of your user-facing site. The links in e-mails start with it, see [e-mail links](USER_AND_INTEGRATION_GUIDE.md#e-mail-links-need-two-pages-of-yours). | `https://id.example.com` |
| `server.cors_allowed_origins` | list of origins | `http://localhost:3000` | `KORGAN__SERVER__CORS_ALLOWED_ORIGINS` | Browser origins that may call the API with credentials. They also pass the `Origin` check on state-changing requests. `*` is rejected. | `https://app.example.com,https://admin.example.com` |
| `server.request_body_limit_bytes` | bytes | `1048576` | `KORGAN__SERVER__REQUEST_BODY_LIMIT_BYTES` | Larger bodies get `413`. | `65536` |
| `server.request_timeout_secs` | seconds, 1 to 86400 | `30` | `KORGAN__SERVER__REQUEST_TIMEOUT_SECS` | Longer requests get `408`. | `15` |
| `server.max_concurrent_requests` | count, at least 1 | `4096` | `KORGAN__SERVER__MAX_CONCURRENT_REQUESTS` | Requests in progress at once; more get `503` with `Retry-After: 1`. Probes and metrics are exempt. | `2048` |
| `server.max_open_connections` | count, at least 1 | `8192` | `KORGAN__SERVER__MAX_OPEN_CONNECTIONS` | Open client connections per listener. Further clients wait in the kernel queue. Keep it below the file-descriptor limit. | `4096` |
| `server.shutdown_grace_secs` | seconds, up to 86400 | `30` | `KORGAN__SERVER__SHUTDOWN_GRACE_SECS` | Time in-flight requests get after `SIGTERM`. | `20` |
| `server.metrics_addr` | `ip:port` | unset | `KORGAN__SERVER__METRICS_ADDR` | Separate listener for `/metrics`. When set, the public listener no longer serves it. | `127.0.0.1:9100` |
| `server.trusted_proxy_header` | header name | unset | `KORGAN__SERVER__TRUSTED_PROXY_HEADER` | Header that carries the client address when a proxy is in front. Needs `trusted_proxy_cidrs`. | `X-Forwarded-For` |
| `server.trusted_proxy_cidrs` | list of CIDRs | empty | `KORGAN__SERVER__TRUSTED_PROXY_CIDRS` | Proxies whose client-address header is believed. | `10.0.0.0/8,127.0.0.1/32` |
| `server.expose_docs` | boolean | `true`, in production `false` | `KORGAN__SERVER__EXPOSE_DOCS` | Serves `/docs`, `/openapi.json` and `/api-docs/openapi.json`. | `true` |

### Logging

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `telemetry.log_format` | `pretty` or `json` | `pretty` | `KORGAN__TELEMETRY__LOG_FORMAT` | `json` writes one object per line for log shippers. | `json` |
| `telemetry.log_filter` | filter directives | `info,korgan=debug,tower_http=info,sqlx=warn` | `KORGAN__TELEMETRY__LOG_FILTER` | Log levels per module. `RUST_LOG` replaces it when set. | `info,korgan=debug` |

### PostgreSQL

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `database.url` | URL, secret | **required** | `KORGAN__DATABASE__URL` | Starts with `postgres://` or `postgresql://`. Production needs `sslmode=require` or stricter for a server on another host. | `postgres://korgan:PASSWORD@db.example.com/korgan?sslmode=verify-full` |
| `database.allow_insecure_transport` | boolean | `false` | `KORGAN__DATABASE__ALLOW_INSECURE_TRANSPORT` | Accepts an unencrypted connection to another host in production. Only for networks that are already isolated or encrypted; a warning is logged at every start. | `true` |
| `database.max_connections` | count, at least 1 | `20` | `KORGAN__DATABASE__MAX_CONNECTIONS` | Pool size per process. | `40` |
| `database.min_connections` | count, at most `max_connections` | `2` | `KORGAN__DATABASE__MIN_CONNECTIONS` | Connections kept open when idle. | `5` |
| `database.acquire_timeout_secs` | seconds, at least 1 | `5` | `KORGAN__DATABASE__ACQUIRE_TIMEOUT_SECS` | How long a request waits for a free connection before `503`. | `3` |
| `database.idle_timeout_secs` | seconds | `600` | `KORGAN__DATABASE__IDLE_TIMEOUT_SECS` | Idle connections above the minimum are closed after this time. | `300` |
| `database.run_migrations` | boolean | `true` | `KORGAN__DATABASE__RUN_MIGRATIONS` | Applies the embedded migrations at start-up. Replicas that start together take turns. | `false` |
| `database.statement_timeout_secs` | seconds, 0 disables | `15` | `KORGAN__DATABASE__STATEMENT_TIMEOUT_SECS` | Server-side limit for every statement. | `30` |

### Redis or Valkey

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `redis.url` | URL, secret | **required** | `KORGAN__REDIS__URL` | Starts with `redis://` or `rediss://` (TLS). Production needs `rediss://` for a server on another host. | `rediss://:PASSWORD@cache.example.com:6379` |
| `redis.allow_insecure_transport` | boolean | unset | `KORGAN__REDIS__ALLOW_INSECURE_TRANSPORT` | Same meaning as for PostgreSQL. | `true` |
| `redis.pool_size` | count, at least 1 | `16` | `KORGAN__REDIS__POOL_SIZE` | Pool size per process. | `32` |
| `redis.connect_timeout_secs` | seconds, at least 1 | `5` | `KORGAN__REDIS__CONNECT_TIMEOUT_SECS` | Limit for waiting for, opening and recycling a connection. | `2` |
| `redis.key_prefix` | text | `korgan` | `KORGAN__REDIS__KEY_PREFIX` | Put in front of every key, as `<prefix>:`. Instances that share a Redis but not a database need different prefixes. | `korgan-eu` |

### Cryptography

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `crypto.argon2_memory_kib` | KiB, at least 19456 | `19456` | `KORGAN__CRYPTO__ARGON2_MEMORY_KIB` | Argon2id memory per hash. | `65536` |
| `crypto.argon2_iterations` | count, at least 2 | `2` | `KORGAN__CRYPTO__ARGON2_ITERATIONS` | Argon2id passes. | `3` |
| `crypto.argon2_parallelism` | count, at least 1 | `1` | `KORGAN__CRYPTO__ARGON2_PARALLELISM` | Argon2id lanes. | `1` |
| `crypto.argon2_max_concurrency` | count, at least 1 | `16` | `KORGAN__CRYPTO__ARGON2_MAX_CONCURRENCY` | Hashes computed at once. Peak hashing memory is this value times `argon2_memory_kib`. | `8` |
| `crypto.ed25519_key_id` | text | `korgan-key-1` | `KORGAN__CRYPTO__ED25519_KEY_ID` | `kid` in token headers and in the JWKS. Change it together with the key. | `korgan-key-2` |
| `crypto.ed25519_private_key_pem` | PEM, secret | **required** | `KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM` | PKCS#8 Ed25519 key that signs access tokens. Line breaks may be written as `\n`. | `-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----` |
| `crypto.previous_ed25519_public_keys` | list | empty | `KORGAN__CRYPTO__PREVIOUS_ED25519_PUBLIC_KEYS` | Public keys that stay valid during a [key rotation](#rotate-the-signing-key): a JSON array, or `kid=key` pairs separated by commas. | `korgan-key-1=BASE64_PUBLIC_KEY` |
| `crypto.retired_key_max_ttl_secs` | seconds, 60 to 2592000 | `604800` | `KORGAN__CRYPTO__RETIRED_KEY_MAX_TTL_SECS` | Longest time a previous key is accepted after start-up. | `86400` |
| `crypto.aes_master_key` | Base64 of 32 bytes, secret | **required** | `KORGAN__CRYPTO__AES_MASTER_KEY` | Encrypts TOTP secrets and authenticates backup codes. **Losing or changing it makes every enrolled TOTP factor unusable.** | output of `openssl rand -base64 32` |

### Authentication

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `auth.issuer` | origin | `http://localhost:8080` | `KORGAN__AUTH__ISSUER` | `iss` claim. Consumers must compare it exactly. | `https://id.example.com` |
| `auth.audience` | text | `korgan` | `KORGAN__AUTH__AUDIENCE` | `aud` claim. Consumers must compare it exactly. | `my-product` |
| `auth.token_delivery_mode` | `dual`, `header_only` or `cookie_only` | `dual` | `KORGAN__AUTH__TOKEN_DELIVERY_MODE` | How tokens reach clients. `dual` decides per request from `X-Client-Type`. | `cookie_only` |
| `auth.access_token_ttl_secs` | seconds, 1 to 3600 | `900` | `KORGAN__AUTH__ACCESS_TOKEN_TTL_SECS` | Lifetime of an access token. | `300` |
| `auth.refresh_token_ttl_secs` | seconds, above `access_token_ttl_secs` | `2592000` | `KORGAN__AUTH__REFRESH_TOKEN_TTL_SECS` | How long an unused session can still be refreshed. | `604800` |
| `auth.session_max_lifetime_secs` | seconds, at least `refresh_token_ttl_secs` | `7776000` | `KORGAN__AUTH__SESSION_MAX_LIFETIME_SECS` | Refreshing stops this long after the login, however active the session is. | `2592000` |
| `auth.email_verification_ttl_secs` | seconds, at least 1 | `86400` | `KORGAN__AUTH__EMAIL_VERIFICATION_TTL_SECS` | Lifetime of the link that confirms an address. | `3600` |
| `auth.password_reset_ttl_secs` | seconds, at least 1 | `3600` | `KORGAN__AUTH__PASSWORD_RESET_TTL_SECS` | Lifetime of a password-reset link. | `1800` |
| `auth.mfa_challenge_ttl_secs` | seconds, at least 1 | `300` | `KORGAN__AUTH__MFA_CHALLENGE_TTL_SECS` | Time to answer the second factor after the first. | `120` |
| `auth.max_failed_login_attempts` | count, 1 to 32767 | `5` | `KORGAN__AUTH__MAX_FAILED_LOGIN_ATTEMPTS` | Wrong passwords before the account is locked. | `10` |
| `auth.lockout_duration_secs` | seconds, at least 1 | `900` | `KORGAN__AUTH__LOCKOUT_DURATION_SECS` | How long a lock lasts. | `600` |
| `auth.password_history_depth` | count | `5` | `KORGAN__AUTH__PASSWORD_HISTORY_DEPTH` | Previous passwords that may not be used again. | `10` |
| `auth.account_deletion_grace_days` | days, 1 to 3650 | `30` | `KORGAN__AUTH__ACCOUNT_DELETION_GRACE_DAYS` | Time a user can still cancel the deletion of the account. | `14` |
| `auth.ws_gateway_secret` | text of at least 16 characters, secret | unset | `KORGAN__AUTH__WS_GATEWAY_SECRET` | Expected in the `X-Gateway-Secret` header of ticket verification. Without it, development instances verify tickets for anyone. | output of `openssl rand -hex 32` |

### E-mail

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `mail.provider` | `console`, `smtp` or `resend` | `console` | `KORGAN__MAIL__PROVIDER` | `console` writes messages, including their tokens, to the log and is refused in production. `ses` is reserved and refused everywhere. | `smtp` |
| `mail.from_address` | address | `no-reply@korgan.local` | `KORGAN__MAIL__FROM_ADDRESS` | Sender address. | `no-reply@example.com` |
| `mail.from_name` | text | `Korgan` | `KORGAN__MAIL__FROM_NAME` | Sender name. | `Example Accounts` |
| `mail.app_name` | text | `Korgan` | `KORGAN__MAIL__APP_NAME` | Product name in e-mails and in authenticator apps. | `Example` |
| `mail.support_email` | address | unset | `KORGAN__MAIL__SUPPORT_EMAIL` | Contact shown in e-mails. | `support@example.com` |
| `mail.default_locale` | `en` or `tr` | `en` | `KORGAN__MAIL__DEFAULT_LOCALE` | Language of the e-mails. | `tr` |
| `mail.template_dir` | path | unset | `KORGAN__MAIL__TEMPLATE_DIR` | Directory with [your own templates](USER_AND_INTEGRATION_GUIDE.md#change-the-e-mail-texts). `..` is rejected. | `/etc/korgan/templates` |
| `mail.smtp.host` | host name | `localhost` | `KORGAN__MAIL__SMTP__HOST` | SMTP relay. | `smtp.example.com` |
| `mail.smtp.port` | port | `1025` | `KORGAN__MAIL__SMTP__PORT` | SMTP port. | `587` |
| `mail.smtp.tls` | `none`, `starttls` or `tls` | `none` | `KORGAN__MAIL__SMTP__TLS` | `tls` encrypts from the first byte. `none` is refused in production. | `starttls` |
| `mail.smtp.username` | text | unset | `KORGAN__MAIL__SMTP__USERNAME` | Set it together with the password, or leave both out. | `mailer` |
| `mail.smtp.password` | text, secret | unset | `KORGAN__MAIL__SMTP__PASSWORD` | SMTP password. | `PASSWORD` |
| `mail.resend.api_url` | URL | `https://api.resend.com` | `KORGAN__MAIL__RESEND__API_URL` | Resend API address. | `https://api.resend.com` |
| `mail.resend.api_key` | text, secret | unset | `KORGAN__MAIL__RESEND__API_KEY` | Required with `provider = "resend"`. | `API_KEY` |
| `mail.ses.region` | text | unset | `KORGAN__MAIL__SES__REGION` | Reserved, not used. | `eu-west-1` |
| `mail.ses.access_key_id` | text | unset | `KORGAN__MAIL__SES__ACCESS_KEY_ID` | Reserved, not used. | `KEY_ID` |
| `mail.ses.secret_access_key` | text, secret | unset | `KORGAN__MAIL__SES__SECRET_ACCESS_KEY` | Reserved, not used. | `SECRET` |

### Breached-password check

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `hibp.enabled` | boolean | `true` | `KORGAN__HIBP__ENABLED` | Compares new passwords with Have I Been Pwned. Only the first five characters of the SHA-1 hash leave the server. | `false` |
| `hibp.api_url` | URL | `https://api.pwnedpasswords.com` | `KORGAN__HIBP__API_URL` | Address of the range API, for example of a mirror. | `https://api.pwnedpasswords.com` |
| `hibp.timeout_secs` | seconds, at least 1 | `3` | `KORGAN__HIBP__TIMEOUT_SECS` | Limit for one lookup, including the connection and the TLS handshake. | `2` |
| `hibp.fail_open` | boolean | `true` | `KORGAN__HIBP__FAIL_OPEN` | Accepts a password when the service cannot be reached. Refused in production. | `false` |

### Rate limits

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `rate_limit.enabled` | boolean | `true` | `KORGAN__RATE_LIMIT__ENABLED` | Must be `true` in production. | `true` |
| `rate_limit.window_secs` | seconds, at least 1 | `60` | `KORGAN__RATE_LIMIT__WINDOW_SECS` | Length of the sliding window for all budgets. | `60` |
| `rate_limit.global_max_requests` | count, at least 1 | `600` | `KORGAN__RATE_LIMIT__GLOBAL_MAX_REQUESTS` | All requests of one client. | `300` |
| `rate_limit.login_max_requests` | count, at least 1 | `10` | `KORGAN__RATE_LIMIT__LOGIN_MAX_REQUESTS` | `POST /auth/login` per client. | `5` |
| `rate_limit.register_max_requests` | count, at least 1 | `5` | `KORGAN__RATE_LIMIT__REGISTER_MAX_REQUESTS` | `POST /auth/register` per client. Also the number of messages per mailbox within `auth.email_verification_ttl_secs`. | `3` |
| `rate_limit.forgot_password_max_requests` | count, at least 1 | `5` | `KORGAN__RATE_LIMIT__FORGOT_PASSWORD_MAX_REQUESTS` | `POST /password/forgot` per client. Also the number of messages per mailbox within `auth.password_reset_ttl_secs`. | `3` |
| `rate_limit.mfa_max_requests` | count, at least 1 | `10` | `KORGAN__RATE_LIMIT__MFA_MAX_REQUESTS` | Shared by `/auth/mfa/verify`, `/mfa/enable` and `/mfa/disable`. | `5` |
| `rate_limit.password_change_max_requests` | count, at least 1 | `10` | `KORGAN__RATE_LIMIT__PASSWORD_CHANGE_MAX_REQUESTS` | `POST /password/change` per client. | `5` |
| `rate_limit.password_reset_max_requests` | count, at least 1 | `10` | `KORGAN__RATE_LIMIT__PASSWORD_RESET_MAX_REQUESTS` | `POST /password/reset` per client. | `5` |
| `rate_limit.trust_proxy_headers` | boolean | `false` | `KORGAN__RATE_LIMIT__TRUST_PROXY_HEADERS` | Older switch that trusts `X-Forwarded-For`. Needs `server.trusted_proxy_cidrs`; prefer `server.trusted_proxy_header`. | `true` |

### Sign-in providers

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `oauth.google.enabled` | boolean | `false` | `KORGAN__OAUTH__GOOGLE__ENABLED` | Offers Google sign-in. | `true` |
| `oauth.google.client_id` | text | unset | `KORGAN__OAUTH__GOOGLE__CLIENT_ID` | Required when enabled. | `CLIENT_ID` |
| `oauth.google.client_secret` | text, secret | unset | `KORGAN__OAUTH__GOOGLE__CLIENT_SECRET` | Required when enabled. | `CLIENT_SECRET` |
| `oauth.google.redirect_uri` | URL | `http://localhost:8080/api/v1/auth/oauth/google/callback` | `KORGAN__OAUTH__GOOGLE__REDIRECT_URI` | Must equal the callback registered at Google. | `https://app.example.com/signin/google` |
| `oauth.github.enabled` | boolean | `false` | `KORGAN__OAUTH__GITHUB__ENABLED` | Offers GitHub sign-in. | `true` |
| `oauth.github.client_id` | text | unset | `KORGAN__OAUTH__GITHUB__CLIENT_ID` | Required when enabled. | `CLIENT_ID` |
| `oauth.github.client_secret` | text, secret | unset | `KORGAN__OAUTH__GITHUB__CLIENT_SECRET` | Required when enabled. | `CLIENT_SECRET` |
| `oauth.github.redirect_uri` | URL | `http://localhost:8080/api/v1/auth/oauth/github/callback` | `KORGAN__OAUTH__GITHUB__REDIRECT_URI` | Must equal the callback registered at GitHub. | `https://app.example.com/signin/github` |
| `oauth.apple.enabled` | boolean | `false` | `KORGAN__OAUTH__APPLE__ENABLED` | Offers Sign in with Apple. | `true` |
| `oauth.apple.client_id` | text | unset | `KORGAN__OAUTH__APPLE__CLIENT_ID` | Services ID. | `com.example.web` |
| `oauth.apple.team_id` | text | unset | `KORGAN__OAUTH__APPLE__TEAM_ID` | Developer Team ID. | `TEAMID1234` |
| `oauth.apple.key_id` | text | unset | `KORGAN__OAUTH__APPLE__KEY_ID` | ID of the Sign in with Apple key. | `KEYID12345` |
| `oauth.apple.private_key_pem` | PEM, secret | unset | `KORGAN__OAUTH__APPLE__PRIVATE_KEY_PEM` | P-256 key from the `.p8` file. Line breaks may be written as `\n`. | `-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----` |
| `oauth.apple.redirect_uri` | URL | `http://localhost:8080/api/v1/auth/oauth/apple/callback` | `KORGAN__OAUTH__APPLE__REDIRECT_URI` | Must equal the return URL registered at Apple. | `https://app.example.com/signin/apple` |

### Passkeys

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `webauthn.rp_id` | domain | `localhost` | `KORGAN__WEBAUTHN__RP_ID` | Domain the passkeys belong to. **Changing it makes every registered passkey unusable.** | `example.com` |
| `webauthn.rp_origin` | origin | `http://localhost:8080` | `KORGAN__WEBAUTHN__RP_ORIGIN` | Page origin of the ceremonies. Used when `allowed_origins` is empty. | `https://app.example.com` |
| `webauthn.allowed_origins` | list of origins | empty | `KORGAN__WEBAUTHN__ALLOWED_ORIGINS` | All page origins. Each host must be `rp_id` or below it. | `https://app.example.com,https://admin.example.com` |

### Background work

| Key | Type | Default | Environment variable | Description | Example |
|---|---|---|---|---|---|
| `workers.event_queue_capacity` | count, at least 1 | `1024` | `KORGAN__WORKERS__EVENT_QUEUE_CAPACITY` | In-memory queue for e-mails, and for audit events only while the outbox cannot be written. | `4096` |
| `workers.audit_outbox_batch_size` | count, at least 1 | `200` | `KORGAN__WORKERS__AUDIT_OUTBOX_BATCH_SIZE` | Audit entries chained per transaction. | `500` |
| `workers.audit_outbox_poll_ms` | milliseconds, at least 1 | `1000` | `KORGAN__WORKERS__AUDIT_OUTBOX_POLL_MS` | Longest wait before queued audit entries are picked up. | `500` |
| `workers.gc_interval_secs` | seconds, at least 1 | `3600` | `KORGAN__WORKERS__GC_INTERVAL_SECS` | Time between clean-up runs. | `1800` |
| `workers.gc_batch_size` | count, at least 1 | `500` | `KORGAN__WORKERS__GC_BATCH_SIZE` | Rows removed per clean-up step. | `1000` |
| `workers.unverified_retention_secs` | seconds | `604800` | `KORGAN__WORKERS__UNVERIFIED_RETENTION_SECS` | Accounts that never confirmed their address are removed after this time. | `259200` |
| `workers.shutdown_drain_secs` | seconds | `10` | `KORGAN__WORKERS__SHUTDOWN_DRAIN_SECS` | Time that already started critical writes get at shutdown. | `20` |

## Short names

These variables are accepted as well. The full name wins if both are set.

| Short name | Setting |
|---|---|
| `DATABASE_URL` | `database.url` |
| `REDIS_URL` | `redis.url` |
| `MAIL_PROVIDER` | `mail.provider` |
| `HIBP_ENABLED` | `hibp.enabled` |
| `TOKEN_DELIVERY_MODE` | `auth.token_delivery_mode` |
| `KORGAN__OAUTH__GOOGLE_CLIENT_ID` | `oauth.google.client_id` |
| `KORGAN__OAUTH__GOOGLE_CLIENT_SECRET` | `oauth.google.client_secret` |
| `KORGAN__OAUTH__GITHUB_CLIENT_ID` | `oauth.github.client_id` |
| `KORGAN__OAUTH__GITHUB_CLIENT_SECRET` | `oauth.github.client_secret` |
| `KORGAN__OAUTH__APPLE_CLIENT_ID` | `oauth.apple.client_id` |
| `KORGAN__OAUTH__APPLE_TEAM_ID` | `oauth.apple.team_id` |
| `KORGAN__OAUTH__APPLE_KEY_ID` | `oauth.apple.key_id` |
| `KORGAN__OAUTH__APPLE_PRIVATE_KEY_PEM` | `oauth.apple.private_key_pem` |
| `KORGAN__WEBAUTHN_RP_ID` | `webauthn.rp_id` |
| `KORGAN__WEBAUTHN_RP_ORIGIN` | `webauthn.rp_origin` |
| `KORGAN__WEBAUTHN_ALLOWED_ORIGINS` | `webauthn.allowed_origins` |

`KORGAN_CONFIG_FILE` and `RUST_LOG` have no matching setting.

## Rotate the signing key

Access tokens signed with the old key stay valid for `auth.access_token_ttl_secs`, so keep the old public key for at least that long:

1. Get the public part of the current key: `openssl pkey -in current.pem -pubout`.
2. Generate a new key.
3. Put the new key in `crypto.ed25519_private_key_pem`, a new name in `crypto.ed25519_key_id`, and the old name and public key in `crypto.previous_ed25519_public_keys`.
4. Restart all replicas. The JWKS now lists both keys.
5. Once the access-token lifetime has passed and consumers have refreshed their cached JWKS, remove the previous key.

To withdraw a leaked key, skip `previous_ed25519_public_keys`. All access tokens stop working at once; clients get new ones with their refresh tokens.

## Fixed limits

These values are part of the program and cannot be configured:

| Limit | Value | Source |
|---|---|---|
| Time to send the request headers | 10 seconds | `src/lib.rs` |
| Passkey ceremony | 5 minutes | `src/application/use_cases/passkeys/start_registration.rs` |
| Sign-in with an external provider | 10 minutes | `src/application/use_cases/oauth/generate_url.rs` |
| TOTP enrolment, from setup to first code | 15 minutes | `src/application/use_cases/mfa/setup.rs` |
| WebSocket ticket | 15 seconds, one use | `src/application/use_cases/auth/issue_ws_ticket.rs` |
| Recent login for step-up routes | 15 minutes | `src/adapters/inbound/http/extractors/auth.rs` |
| Waiting password hashes | 32, for at most 3 seconds | `src/adapters/outbound/crypto/argon2.rs` |
| Password length | 8 to 128 characters | `src/domain/value_objects/password.rs` |
| Backup codes | 10, one use each | `src/application/use_cases/token_utils.rs` |
| Records per kind in a personal data export | 50,000 | `src/application/use_cases/user/lifecycle.rs` |
| E-mails sent at once, waiting | 8, 256 | `src/application/workers/worker.rs` |
| Answer accepted from an external service | 64 KiB, HIBP 256 KiB | `src/adapters/outbound/http_client.rs` |

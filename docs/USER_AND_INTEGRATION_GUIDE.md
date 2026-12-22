# User and integration guide

How to install Korgan, connect your application to it and keep it running. No knowledge of Rust or of Korgan's code is needed.

- [What Korgan does](#what-korgan-does)
- [Requirements](#requirements)
- [Install](#install)
- [First steps](#first-steps)
- [Connect your application](#connect-your-application)
- [Go to production](#go-to-production)
- [Command line](#command-line)
- [Upgrade](#upgrade)
- [Problems and solutions](#problems-and-solutions)
- [Questions](#questions)
- [Uninstall](#uninstall)

## What Korgan does

Korgan stores user accounts and answers whether a request comes from a signed-in user. Your users register, log in, reset passwords and manage second factors through its HTTP API, and your services check the tokens it issues.

It has no user interface. You build the login, confirmation and password-reset pages. It is also not an OpenID Connect provider, so products that expect a "Log in with OIDC" endpoint cannot connect to it.

The [glossary](GLOSSARY.md) explains terms such as passkey, refresh token and step-up.

## Requirements

| Part | Supported |
|---|---|
| Operating system | Linux on x86-64 or ARM64. Other systems can run the container image |
| PostgreSQL | 17 is tested |
| Redis | Valkey 8 is tested. Redis from 6.2 on has all commands Korgan uses |
| Memory | About 20 MB idle, plus 19 MiB for every password hash computed at the same time. With the default limit of 16 hashes, plan for 350 MiB |
| Mail | An SMTP relay or a Resend account, for production |
| Browser | One that accepts `Secure` cookies from your address. Production needs HTTPS |

To build from source you also need Rust 1.94 or newer, a C and C++ compiler, CMake and the OpenSSL headers.

## Install

### With Docker Compose

This is the quickest way to try Korgan. The [Quick Start in the README](../README.md#quick-start) has the complete file, with PostgreSQL, Valkey and a mail catcher.

### Prebuilt program for Linux

Download the archive for your processor from the [releases page](https://github.com/angrytisback/korgan/releases) and check it before you run it:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

```bash
tar -xzf korgan-v0.27.0-x86_64-unknown-linux-musl.tar.gz
```

```bash
sudo install -m 0755 korgan /usr/local/bin/korgan
```

The program is static and needs no other files. For ARM64, use the archive that contains `aarch64`.

### From source

```bash
git clone https://github.com/angrytisback/korgan.git
```

```bash
cd korgan && SQLX_OFFLINE=true cargo build --locked --release
```

The program is then at `target/release/korgan`. macOS and Windows are not tested; use the container there.

A program built this way uses the memory manager of your system (glibc). It returns the memory of a burst of logins late or not at all: with 32 parallel logins, tests showed a peak of 630 to 810 MiB, and 380 to 700 MiB stayed in use. Set `GLIBC_TUNABLES=glibc.malloc.mmap_threshold=1048576` in its environment. The peak is then 330 MiB, and the use falls back to about 20 MiB. The container image and the prebuilt programs return the memory by themselves.

### As a systemd service

Create a user without a login shell, put the settings in `/etc/korgan/korgan.env` with mode `0600`, and use this unit:

```ini
[Unit]
Description=Korgan
After=network-online.target postgresql.service
Wants=network-online.target

[Service]
User=korgan
EnvironmentFile=/etc/korgan/korgan.env
ExecStart=/usr/local/bin/korgan serve
Restart=on-failure
TimeoutStopSec=60
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`TimeoutStopSec` must be longer than `server.shutdown_grace_secs`, `workers.shutdown_drain_secs` and 15 seconds for queued e-mails together.

## First steps

These commands expect the Quick Start to be running.

**1. Check that it is ready.** The answer is `{"status":"ok"}` once PostgreSQL and Redis are reachable.

```bash
curl http://localhost:8080/health/ready
```

**2. Register a user.**

```bash
curl -X POST http://localhost:8080/api/v1/auth/register -H 'Content-Type: application/json' -d '{"email":"ada@example.com","password":"seven quiet lanterns drift north"}'
```

**3. Confirm the address.** Open the mail catcher at `http://localhost:8025` and copy the text after `token=` from the message. The link itself answers `404`, because the page behind it is [yours to build](#e-mail-links-need-two-pages-of-yours).

```bash
curl -X POST http://localhost:8080/api/v1/auth/verify-email -H 'Content-Type: application/json' -d '{"token":"PASTE_IT_HERE"}'
```

**4. Log in.** Before the address is confirmed, this fails with `401`.

```bash
curl -X POST http://localhost:8080/api/v1/auth/login -H 'Content-Type: application/json' -d '{"email":"ada@example.com","password":"seven quiet lanterns drift north"}'
```

**5. Use the token.** Put the `access_token` from the answer into this call:

```bash
curl http://localhost:8080/api/v1/users/me -H 'Authorization: Bearer ACCESS_TOKEN'
```

`http://localhost:8080/docs` lets you try all operations in the browser.

## Connect your application

The [integration guide](INTEGRATION_GUIDE.md) has complete examples for browsers, native apps, realtime gateways and services that check tokens. The [API reference](API_REFERENCE.md) lists every operation. This section covers what you must know before you start.

### E-mail links need two pages of yours

Korgan sends links that start with `server.public_base_url`. It does not serve these pages, so your site must:

| Link in the e-mail | Your page does this |
|---|---|
| `/verify-email?token=...` | Sends `{"token": "..."}` to `POST /api/v1/auth/verify-email` |
| `/reset-password?token=...` | Asks for a new password and sends `{"token": "...", "new_password": "..."}` to `POST /api/v1/password/reset` |

Send the request when the user presses a button, not when the page loads: mail scanners open links, and a token works only once. Give both pages the header `Referrer-Policy: no-referrer`, so that the token does not reach other sites.

### Choose how tokens travel

| Your client | Header | Tokens are in |
|---|---|---|
| Web page | `X-Client-Type: web` | `HttpOnly` cookies that scripts cannot read |
| Mobile app, command line, server | none | the JSON answer |

A web page must be on the same site as Korgan, for example `app.example.com` and `id.example.com`, because the cookies are `SameSite=Strict`. List its origin in `server.cors_allowed_origins`.

### Refresh one at a time

A refresh token works once. Save the new one before you use it, and do not refresh from two places at the same moment: the second call gets `409` and should retry with the new token. A refresh token that comes back later than ten seconds after its replacement counts as stolen, and Korgan ends the whole login.

### Expect a second factor

Login can answer with `mfa_ticket` instead of tokens. Ask for the code from the authenticator app, or a backup code, and send both to `POST /api/v1/auth/mfa/verify`. A login with a passkey needs no code.

### Change the e-mail texts

Put files into a directory and name it in `mail.template_dir`. Files you leave out keep the built-in text:

```text
templates/en/verification_email.subject.txt
templates/en/verification_email.txt
templates/en/verification_email.html
```

The other two messages are `password_reset_email` and `account_exists_email`; the second language is `tr`. These placeholders are replaced: `{{app_name}}`, `{{action_url}}`, `{{support_email}}`, `{{expires_hours}}`. A file may have at most 256 KiB.

## Go to production

1. Set `KORGAN__SERVER__ENVIRONMENT=production`. Korgan then refuses unsafe settings; [these rules](CONFIGURATION.md#rules-that-apply-in-production) apply.
2. Generate new keys. Back up `crypto.aes_master_key` separately from the database: without it, all authenticator-app factors are lost.
3. Put a reverse proxy with TLS in front, for example with [`config/nginx/korgan.conf`](../config/nginx/korgan.conf). Set `server.trusted_proxy_header` and `server.trusted_proxy_cidrs`. Otherwise all users share the proxy's address, and one rate limit.
4. Keep the metrics listener and `/api/v1/auth/ws-ticket/verify` away from the internet.
5. Create the first administrator with [`korgan bootstrap`](#create-the-first-administrator).
6. Set up backups and alerts: [infrastructure guide](INFRASTRUCTURE.md), [metrics to watch](ARCHITECTURE_AND_INTERNALS.md#8-observability).

You can run several instances with the same settings behind a load balancer. They share all state through PostgreSQL and Redis.

## Command line

Without a subcommand, `korgan` starts the server. All commands read the same [configuration](CONFIGURATION.md), and connect to PostgreSQL and Redis.

| Command | Purpose |
|---|---|
| `korgan serve` | Runs the server |
| `korgan bootstrap --email ADDRESS` | Creates the first administrator |
| `korgan audit verify` | Checks the audit log for changes |
| `korgan user unlock --email ADDRESS` | Lifts the lock after wrong passwords |
| `korgan --version` | Prints the version |

Exit code `0` means success, `1` a failure with the reason on standard error, `2` a mistake in the arguments.

### Create the first administrator

The password is read from standard input, because other users of the machine can see command lines:

```bash
korgan bootstrap --email admin@example.com < /run/secrets/admin_password
```

It works only while there is no administrator. Afterwards it answers `Bootstrap failed: operation not permitted`.

### Check the audit log

```bash
korgan audit verify
```

```text
Audit log cryptographic chain is valid. Total verified records: 51.
```

If an entry was changed, the command names it and exits with `1`.

## Upgrade

1. Read the [changelog](../CHANGELOG.md) for changes marked as breaking.
2. Back up the database.
3. Replace the program or the image and restart. Migrations run at start; instances that start together wait for each other.

There are no migrations backwards. To return to an older version, restore the backup.

## Problems and solutions

### Korgan does not start

| Message after `fatal:` | Solution |
|---|---|
| `failed to load configuration: missing configuration field "redis.url"` | Set the named value; [four have no default](CONFIGURATION.md#smallest-working-configuration) |
| `failed to load configuration: unknown field ...` | A name is misspelled. The message lists the valid ones |
| `invalid configuration: ...` | Every broken rule is listed, separated by semicolons. Fix them all |
| `invalid configuration: mail.provider = ses is not yet implemented ...` | Use `smtp` or `resend` |
| `while executing migrations: pool timed out while waiting for an open connection` | PostgreSQL is not reachable at `database.url` |
| `Address already in use (os error 98)` | Another program uses the port; change `server.port` |

### It runs, but requests fail

| Symptom | Cause and solution |
|---|---|
| `503` on `/health/ready`, `200` on `/health/live` | PostgreSQL or Redis is unreachable. The log names the cause |
| `503` everywhere except the health routes | Redis is unreachable. Korgan refuses requests it cannot check |
| `401` at login although the password is right | The address is not confirmed, or the account is locked or banned. The answer hides which; the audit log has the reason. `korgan user unlock` lifts a lock |
| `403` with `request origin is not allowed` | Add the page's origin to `server.cors_allowed_origins`, exactly as the browser sends it |
| `403` with `recent re-authentication required` or `step-up authentication required` | The user must log in again, with the second factor if there is one |
| `403` when a provider sign-in starts | The provider is not enabled |
| `409` on refresh | Two refreshes at once; retry with the new token |
| `429` for all users at once | The proxy is not trusted, so everybody has its address. Set `server.trusted_proxy_header` |
| Login works, but the next request gets `401` | The browser dropped the cookies. They need HTTPS and a page on the same site |
| No e-mail arrives | Look for mail errors in the log. In development, `console` writes the message to the log instead of sending it |

The [troubleshooting guide](TROUBLESHOOTING.md) treats the harder cases in detail. Quote the `instance` value of the error when you search the log or ask for help.

## Questions

**Why does registering an existing address succeed?** Otherwise anyone could find out who has an account. The owner of the address gets an e-mail instead.

**Can I import existing users?** There is no import function. Passwords must be Argon2id hashes, so users from other systems have to set a new one.

**How do I make somebody an administrator?** The API can list, ban and unban accounts, but not change roles. The first administrator comes from `korgan bootstrap`.

**Can a user change the e-mail address?** Not in this version.

**What happens when a user deletes the account?** It is closed at once and can be restored for 30 days (`auth.account_deletion_grace_days`). Then the address, username, password, sessions and all login methods are removed. Audit entries stay, because the log cannot be changed: they contain the account's ID, network addresses and browser names, and entries written before this version also e-mail addresses.

**Can I run it without Redis?** No. Revocations, one-time codes and rate limits are kept there.

## Uninstall

For the Quick Start, this removes the containers **and the database with all accounts**:

```bash
docker compose down --volumes
```

For a service, stop it, then remove `/usr/local/bin/korgan`, the unit file and `/etc/korgan`. Drop the PostgreSQL database, and delete the Redis keys that start with your `redis.key_prefix`.

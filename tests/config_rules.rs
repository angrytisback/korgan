//! Checks every start-up rule at its boundary: the last accepted and the first refused value.

use std::collections::HashMap;

use korgan::config::{ConfigError, Settings};
use secrecy::ExposeSecret as _;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Env = HashMap<String, String>;

// Throwaway keys made for these tests; they are not used anywhere else.
const PEM: &str = "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIGmqS8Rrsu1ezj6/r3jUR68wWBl0WT1xiexK/QbsuPjc\\n-----END PRIVATE KEY-----";
const AES: &str = "HuMTHVAWMNzc/x36rXRpA73/uCnapkiU78sPinUPZz4=";

fn env(pairs: &[(&str, &str)]) -> Env {
    pairs
        .iter()
        .map(|(key, value)| {
            // Short form: `auth.issuer` stands for `KORGAN__AUTH__ISSUER`.
            let name = if key.contains('.') {
                format!("KORGAN__{}", key.replace('.', "__").to_uppercase())
            } else {
                (*key).to_owned()
            };
            (name, (*value).to_owned())
        })
        .collect()
}

fn development() -> Env {
    env(&[
        ("database.url", "postgres://u:p@localhost:5432/db"),
        ("redis.url", "redis://localhost:6379"),
        ("crypto.ed25519_private_key_pem", PEM),
        ("crypto.aes_master_key", AES),
    ])
}

fn production() -> Env {
    let mut all = development();
    all.extend(env(&[
        ("server.environment", "production"),
        ("server.metrics_addr", "127.0.0.1:9100"),
        ("server.public_base_url", "https://id.example.com"),
        ("server.cors_allowed_origins", "https://app.example.com"),
        ("auth.issuer", "https://id.example.com"),
        ("auth.ws_gateway_secret", "sixteen-chars-ok"),
        ("webauthn.rp_id", "example.com"),
        ("webauthn.rp_origin", "https://id.example.com"),
        ("mail.provider", "smtp"),
        ("mail.smtp.tls", "starttls"),
        ("hibp.fail_open", "false"),
    ]));
    all
}

/// Loads `base` with `changes` and returns the reported problems, none when it is accepted.
fn problems(base: Env, changes: &[(&str, &str)]) -> Result<Vec<String>, ConfigError> {
    let mut all = base;
    all.extend(env(changes));
    match Settings::load_from_env(all) {
        Ok(_) => Ok(Vec::new()),
        Err(ConfigError::Invalid(found)) => Ok(found),
        Err(other) => Err(other),
    }
}

fn accepted(base: fn() -> Env, rows: &[&[(&str, &str)]]) -> TestResult {
    for row in rows {
        let found = problems(base(), row)?;
        assert!(found.is_empty(), "{row:?} must be accepted: {found:?}");
    }
    Ok(())
}

/// Every row must be refused with exactly one problem that starts with the given text.
fn refused(base: fn() -> Env, rows: &[(&[(&str, &str)], &str)]) -> TestResult {
    for (row, expected) in rows {
        let found = problems(base(), row)?;
        assert_eq!(found.len(), 1, "{row:?}: {found:?}");
        assert!(
            found.iter().all(|p| p.starts_with(expected)),
            "{row:?}: expected `{expected}`, got {found:?}"
        );
    }
    Ok(())
}

#[test]
fn both_base_configurations_are_valid() -> TestResult {
    accepted(development, &[&[]])?;
    accepted(production, &[&[]])
}

#[test]
fn numbers_are_accepted_up_to_their_limits() -> TestResult {
    let max_permits = tokio::sync::Semaphore::MAX_PERMITS.to_string();
    let ten_years = "315360000";
    accepted(
        development,
        &[
            &[("server.request_timeout_secs", "86400")],
            &[("server.shutdown_grace_secs", "86400")],
            &[("server.max_open_connections", "1")],
            &[("server.max_open_connections", &max_permits)],
            &[
                ("database.min_connections", "7"),
                ("database.max_connections", "7"),
            ],
            &[
                ("crypto.argon2_memory_kib", "19456"),
                ("crypto.argon2_iterations", "2"),
            ],
            &[("crypto.retired_key_max_ttl_secs", "60")],
            &[("crypto.retired_key_max_ttl_secs", "2592000")],
            &[("auth.access_token_ttl_secs", "3600")],
            &[
                ("auth.access_token_ttl_secs", "3600"),
                ("auth.refresh_token_ttl_secs", "3601"),
            ],
            &[
                ("auth.refresh_token_ttl_secs", ten_years),
                ("auth.session_max_lifetime_secs", ten_years),
            ],
            &[("auth.lockout_duration_secs", ten_years)],
            &[("auth.password_reset_ttl_secs", ten_years)],
            &[("auth.max_failed_login_attempts", "32767")],
            &[("auth.account_deletion_grace_days", "3650")],
            &[("auth.ws_gateway_secret", "0123456789abcdef")],
        ],
    )
}

#[test]
fn numbers_beyond_their_limits_are_refused() -> TestResult {
    let max_permits = tokio::sync::Semaphore::MAX_PERMITS;
    refused(
        development,
        &[
            (
                &[(
                    "server.max_open_connections",
                    &(max_permits + 1).to_string(),
                )],
                "server.max_open_connections must be between 1 and",
            ),
            (
                &[("server.max_open_connections", "0")],
                "server.max_open_connections must be between 1 and",
            ),
            (
                &[("server.max_concurrent_requests", "0")],
                "server.max_concurrent_requests",
            ),
            (
                &[("server.request_body_limit_bytes", "0")],
                "server.request_body_limit_bytes",
            ),
            (
                &[("server.request_timeout_secs", "0")],
                "server.request_timeout_secs must be greater",
            ),
            (
                &[("server.request_timeout_secs", "86401")],
                "server.request_timeout_secs must not exceed 86400",
            ),
            (
                &[("server.shutdown_grace_secs", "86401")],
                "server.shutdown_grace_secs must not exceed 86400",
            ),
            (
                &[
                    ("database.min_connections", "8"),
                    ("database.max_connections", "7"),
                ],
                "database.min_connections must not exceed",
            ),
            (
                &[("database.acquire_timeout_secs", "0")],
                "database.acquire_timeout_secs",
            ),
            (
                &[("redis.connect_timeout_secs", "0")],
                "redis.connect_timeout_secs",
            ),
            (&[("redis.pool_size", "0")], "redis.pool_size"),
            (&[("redis.key_prefix", " ")], "redis.key_prefix"),
            (
                &[("workers.event_queue_capacity", "0")],
                "workers.event_queue_capacity",
            ),
            (
                &[("workers.audit_outbox_batch_size", "0")],
                "workers.audit_outbox_batch_size",
            ),
            (
                &[("workers.audit_outbox_poll_ms", "0")],
                "workers.audit_outbox_poll_ms",
            ),
            (
                &[("workers.gc_interval_secs", "0")],
                "workers.gc_interval_secs",
            ),
            (&[("workers.gc_batch_size", "0")], "workers.gc_batch_size"),
            (
                &[("crypto.argon2_memory_kib", "19455")],
                "crypto.argon2_memory_kib",
            ),
            (
                &[("crypto.argon2_iterations", "1")],
                "crypto.argon2_iterations",
            ),
            (
                &[("crypto.argon2_max_concurrency", "0")],
                "crypto.argon2_max_concurrency",
            ),
            (
                &[("crypto.retired_key_max_ttl_secs", "59")],
                "crypto.retired_key_max_ttl_secs",
            ),
            (
                &[("crypto.retired_key_max_ttl_secs", "2592001")],
                "crypto.retired_key_max_ttl_secs",
            ),
            (
                &[("auth.access_token_ttl_secs", "0")],
                "auth.access_token_ttl_secs",
            ),
            (
                &[("auth.access_token_ttl_secs", "3601")],
                "auth.access_token_ttl_secs",
            ),
            (
                &[("auth.refresh_token_ttl_secs", "900")],
                "auth.refresh_token_ttl_secs must exceed",
            ),
            (
                &[
                    ("auth.refresh_token_ttl_secs", "3600"),
                    ("auth.session_max_lifetime_secs", "3599"),
                ],
                "auth.session_max_lifetime_secs",
            ),
            (
                &[("auth.session_max_lifetime_secs", "315360001")],
                "auth.session_max_lifetime_secs",
            ),
            (
                &[("auth.lockout_duration_secs", "0")],
                "auth.lockout_duration_secs must be greater",
            ),
            (
                &[("auth.lockout_duration_secs", "315360001")],
                "auth.lockout_duration_secs must not exceed 315360000",
            ),
            (
                &[("auth.max_failed_login_attempts", "0")],
                "auth.max_failed_login_attempts must be at least",
            ),
            (
                &[("auth.max_failed_login_attempts", "32768")],
                "auth.max_failed_login_attempts must not exceed 32767",
            ),
            (
                &[("auth.account_deletion_grace_days", "0")],
                "auth.account_deletion_grace_days must be at least",
            ),
            (
                &[("auth.account_deletion_grace_days", "3651")],
                "auth.account_deletion_grace_days must not exceed 3650",
            ),
            (
                &[("auth.ws_gateway_secret", "0123456789abcde")],
                "auth.ws_gateway_secret",
            ),
            (&[("hibp.timeout_secs", "0")], "hibp.timeout_secs"),
            (&[("rate_limit.window_secs", "0")], "rate_limit.window_secs"),
            (
                &[("rate_limit.login_max_requests", "0")],
                "rate_limit.login_max_requests",
            ),
            (
                &[("rate_limit.mfa_max_requests", "0")],
                "rate_limit.mfa_max_requests",
            ),
        ],
    )?;
    let ten_years_and_one = problems(
        development(),
        &[
            ("auth.refresh_token_ttl_secs", "315360001"),
            ("auth.session_max_lifetime_secs", "315360001"),
        ],
    )?;
    assert_eq!(ten_years_and_one.len(), 2, "{ten_years_and_one:?}");
    Ok(())
}

#[test]
fn texts_and_addresses_are_checked() -> TestResult {
    let proxies = ("server.trusted_proxy_cidrs", "10.0.0.0/8");
    accepted(
        development,
        &[
            &[("server.trusted_proxy_header", "X-Real-IP"), proxies],
            &[("mail.support_email", "help@example.com")],
            &[("mail.support_email", "")],
            &[("mail.default_locale", " TR ")],
            &[("mail.template_dir", "/etc/korgan/mail")],
            &[("server.public_base_url", "http://localhost:8080/")],
            &[
                ("webauthn.rp_id", "example.com"),
                ("webauthn.rp_origin", "https://EXAMPLE.com"),
            ],
        ],
    )?;
    refused(
        development,
        &[
            (
                &[("database.url", "mysql://u:p@localhost/db")],
                "database.url must start",
            ),
            (&[("redis.url", "http://localhost")], "redis.url must start"),
            (&[("telemetry.log_filter", " ")], "telemetry.log_filter"),
            (
                &[("server.cors_allowed_origins", "*")],
                "server.cors_allowed_origins must not contain",
            ),
            (
                &[("server.trusted_proxy_header", " "), proxies],
                "server.trusted_proxy_header must be a valid",
            ),
            (
                &[("server.trusted_proxy_header", "X Real IP"), proxies],
                "server.trusted_proxy_header must be a valid",
            ),
            (
                &[("server.trusted_proxy_cidrs", "10.0.0.0/33")],
                "server.trusted_proxy_cidrs contains invalid",
            ),
            (
                &[("server.trusted_proxy_header", "X-Real-IP")],
                "server.trusted_proxy_cidrs must not be empty",
            ),
            (
                &[("server.public_base_url", "http://localhost/path")],
                "server.public_base_url must be a bare origin",
            ),
            (
                &[("server.public_base_url", "http://localhost/?q=1")],
                "server.public_base_url must be a bare origin",
            ),
            (
                &[("server.public_base_url", "http://u:p@localhost")],
                "server.public_base_url must not contain userinfo",
            ),
            (
                &[("server.public_base_url", "ftp://localhost")],
                "server.public_base_url must be an http(s) URL",
            ),
            (
                &[("auth.issuer", "nowhere")],
                "auth.issuer must be an http(s) URL",
            ),
            (&[("auth.audience", " ")], "auth.audience"),
            (&[("crypto.ed25519_key_id", " ")], "crypto.ed25519_key_id"),
            (&[("mail.from_address", "nobody")], "mail.from_address"),
            (&[("mail.app_name", " ")], "mail.app_name"),
            (&[("mail.support_email", "nobody")], "mail.support_email"),
            (&[("mail.default_locale", "de")], "mail.default_locale"),
            (
                &[("mail.template_dir", " ")],
                "mail.template_dir must not be empty",
            ),
            (
                &[("mail.template_dir", "a/../b")],
                "mail.template_dir must not contain",
            ),
            (
                &[("hibp.api_url", "ftp://example.com")],
                "hibp.api_url must be an absolute",
            ),
            (
                &[("hibp.api_url", "/relative")],
                "hibp.api_url must be an absolute",
            ),
            (
                &[("webauthn.rp_id", " ")],
                "webauthn.rp_id must not be empty",
            ),
            (
                &[("webauthn.rp_origin", "https://evil.example")],
                "webauthn.rp_origin origin",
            ),
            (
                &[("webauthn.allowed_origins", "https://evil.example")],
                "webauthn.allowed_origins origin",
            ),
            (
                &[
                    ("webauthn.rp_id", "example.com"),
                    ("webauthn.rp_origin", "https://notexample.com"),
                ],
                "webauthn.rp_origin origin",
            ),
        ],
    )
}

#[test]
fn mail_providers_need_their_settings() -> TestResult {
    accepted(
        development,
        &[
            &[
                ("mail.provider", "smtp"),
                ("mail.smtp.username", "u"),
                ("mail.smtp.password", "p"),
            ],
            &[("mail.provider", "resend"), ("mail.resend.api_key", "re_x")],
        ],
    )?;
    refused(
        development,
        &[
            (
                &[("mail.provider", "smtp"), ("mail.smtp.host", " ")],
                "mail.smtp.host and",
            ),
            (
                &[("mail.provider", "smtp"), ("mail.smtp.port", "0")],
                "mail.smtp.host and",
            ),
            (
                &[("mail.provider", "smtp"), ("mail.smtp.username", "u")],
                "mail.smtp.username and",
            ),
            (&[("mail.provider", "resend")], "mail.resend.api_key"),
            (
                &[("mail.provider", "resend"), ("mail.resend.api_key", " ")],
                "mail.resend.api_key",
            ),
            (
                &[
                    ("mail.provider", "resend"),
                    ("mail.resend.api_key", "re_x"),
                    ("mail.resend.api_url", "nowhere"),
                ],
                "mail.resend.api_url must be an absolute",
            ),
            (&[("mail.provider", "ses")], "mail.provider = ses"),
        ],
    )
}

#[test]
fn enabled_oauth_providers_need_their_settings() -> TestResult {
    // Nothing is needed while a provider is off.
    accepted(development, &[&[("oauth.google.redirect_uri", "")]])?;
    for provider in ["google", "github"] {
        let key = |name: &str| format!("oauth.{provider}.{name}");
        let (on, id, secret, uri) = (
            key("enabled"),
            key("client_id"),
            key("client_secret"),
            key("redirect_uri"),
        );
        let missing = problems(development(), &[(&on, "true")])?;
        // The address has a default for local use.
        for name in [&id, &secret] {
            let count = missing
                .iter()
                .filter(|p| p.starts_with(name.as_str()))
                .count();
            assert_eq!(count, 1, "{name}: {missing:?}");
        }
        let complete = [
            (on.as_str(), "true"),
            (id.as_str(), "id"),
            (secret.as_str(), "secret"),
            (uri.as_str(), "https://id.example.com/callback"),
        ];
        accepted(development, &[&complete])?;
        for (changed, value) in [(&id, " "), (&secret, " "), (&uri, " "), (&uri, "nowhere")] {
            let mut row = complete.to_vec();
            row.push((changed.as_str(), value));
            refused(development, &[(&row, changed)])?;
        }
        let mut blank = complete.to_vec();
        blank.push((uri.as_str(), " "));
        refused(
            development,
            &[(&blank, &format!("{uri} must not be empty"))],
        )?;
        let mut plain = complete.to_vec();
        plain.push((uri.as_str(), "http://id.example.com/callback"));
        refused(production, &[(&plain, &format!("{uri} must use https"))])?;
    }
    Ok(())
}

#[test]
fn enabled_apple_sign_in_needs_its_settings() -> TestResult {
    let missing = problems(development(), &[("oauth.apple.enabled", "true")])?;
    assert_eq!(missing.len(), 4, "{missing:?}");
    // A valid PKCS#8 key of the wrong kind (Ed25519) must be told apart from a missing one.
    let row = [
        ("oauth.apple.enabled", "true"),
        ("oauth.apple.client_id", "com.example.web"),
        ("oauth.apple.team_id", "TEAM"),
        ("oauth.apple.key_id", "KEY"),
        (
            "oauth.apple.redirect_uri",
            "https://id.example.com/callback",
        ),
        ("oauth.apple.private_key_pem", PEM),
    ];
    refused(
        development,
        &[(&row, "oauth.apple.private_key_pem must be a valid PKCS#8")],
    )?;
    let mut empty = row.to_vec();
    empty.push(("oauth.apple.private_key_pem", " "));
    refused(
        development,
        &[(&empty, "oauth.apple.private_key_pem must not be empty")],
    )?;
    let blank = problems(
        development(),
        &[
            ("oauth.apple.enabled", "true"),
            ("oauth.apple.redirect_uri", " "),
        ],
    )?;
    assert!(
        blank
            .iter()
            .any(|p| p.starts_with("oauth.apple.redirect_uri must not be empty")),
        "{blank:?}"
    );
    Ok(())
}

#[test]
fn production_refuses_unprotected_stores_only() -> TestResult {
    accepted(
        production,
        &[
            &[("database.url", "postgres://u:p@127.0.0.1/db")],
            &[("database.url", "postgres://u:p@[::1]/db")],
            &[(
                "database.url",
                "postgres://u:p@db.example.com/db?host=/run/postgresql",
            )],
            &[(
                "database.url",
                "postgres://u:p@db.example.com/db?sslmode=require",
            )],
            &[(
                "database.url",
                "postgres://u:p@db.example.com/db?sslmode=verify-full",
            )],
            &[
                ("database.url", "postgres://u:p@db.example.com/db"),
                ("database.allow_insecure_transport", "true"),
            ],
            &[("redis.url", "rediss://cache.example.com")],
            &[
                ("redis.url", "redis://cache.example.com"),
                ("redis.allow_insecure_transport", "true"),
            ],
        ],
    )?;
    refused(
        production,
        &[
            (
                &[("database.url", "postgres://u:p@db.example.com/db")],
                "database must be reached over TLS",
            ),
            (
                &[(
                    "database.url",
                    "postgres://u:p@db.example.com/db?sslmode=prefer",
                )],
                "database must be reached over TLS",
            ),
            (
                &[("redis.url", "redis://cache.example.com")],
                "redis must be reached over TLS",
            ),
        ],
    )
}

#[test]
fn production_refuses_weakened_protection() -> TestResult {
    refused(
        production,
        &[
            (&[("mail.smtp.tls", "none")], "mail.smtp.tls = none"),
            (&[("mail.provider", "console")], "mail.provider = console"),
            (&[("hibp.enabled", "false")], "hibp.enabled must be true"),
            (
                &[("hibp.fail_open", "true")],
                "hibp.fail_open must be false",
            ),
            (
                &[("hibp.api_url", "http://hibp.example.com")],
                "hibp.api_url must use https",
            ),
            (
                &[("rate_limit.enabled", "false")],
                "rate_limit.enabled must be true",
            ),
            (
                &[("auth.issuer", "http://id.example.com")],
                "auth.issuer must use https",
            ),
            (
                &[("server.cors_allowed_origins", "http://app.example.com")],
                "server.cors_allowed_origins must use https",
            ),
        ],
    )
}

#[test]
fn lists_and_retired_keys_are_read_in_every_form() -> TestResult {
    let public = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    let load = |changes: &[(&str, &str)]| {
        let mut all = development();
        all.extend(env(changes));
        Settings::load_from_env(all)
    };
    let kids = |settings: &Settings| -> Result<Vec<String>, String> {
        Ok(settings
            .crypto
            .decode_previous_ed25519_public_keys()?
            .into_iter()
            .map(|(kid, _, _)| kid)
            .collect())
    };

    let pairs = load(&[(
        "crypto.previous_ed25519_public_keys",
        &format!("old={public}, , older = {public}"),
    )])?;
    assert_eq!(kids(&pairs)?, ["old", "older"]);
    assert!(!format!("{:?}", pairs.crypto).contains(public));
    assert!(format!("{:?}", pairs.crypto).contains("older"));

    let json = load(&[(
        "crypto.previous_ed25519_public_keys",
        &format!(r#"[{{"kid":"old","public_key_pem":"{public}"}}]"#),
    )])?;
    assert_eq!(kids(&json)?, ["old"]);

    for (value, expected) in [
        ("no-pair", "expected 'kid=key'"),
        (&format!("={public}"), "kid must not be empty"),
        (&format!("a={public},a={public}"), "duplicate or active kid"),
        ("a=!!", "must be valid SPKI PEM or Base64"),
        ("a=AAAA", "exactly 32 bytes"),
    ] {
        let message = match load(&[("crypto.previous_ed25519_public_keys", value)]) {
            Ok(_) => return Err(format!("{value} was accepted").into()),
            Err(error) => error.to_string(),
        };
        assert!(message.contains(expected), "{value}: {message}");
    }

    // The same settings from a file, where lists are arrays.
    let dir = std::env::temp_dir().join(format!("korgan-config-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir)?;
    let file = dir.join("korgan.toml");
    std::fs::write(
        &file,
        format!(
            "[server]\nexpose_docs = false\ntrusted_proxy_cidrs = [\"10.0.0.0/8\", \"::1\"]\nmetrics_addr = \"127.0.0.1:9100\"\n\
             [crypto]\nprevious_ed25519_public_keys = [{{ kid = \"old\", public_key_pem = \"{public}\" }}]\n"
        ),
    )?;
    let from_file = load(&[("KORGAN_CONFIG_FILE", &file.to_string_lossy())]);
    let mut wrong_types = Vec::new();
    for wrong in [
        "[server]\ncors_allowed_origins = 5\n",
        "[crypto]\nprevious_ed25519_public_keys = 5\n",
    ] {
        std::fs::write(&file, wrong)?;
        wrong_types.push(load(&[("KORGAN_CONFIG_FILE", &file.to_string_lossy())]));
    }
    let blank_path = load(&[("KORGAN_CONFIG_FILE", " ")]);
    std::fs::remove_dir_all(&dir)?;
    let messages: Vec<String> = wrong_types
        .into_iter()
        .filter_map(|result| result.err().map(|error| error.to_string()))
        .collect();
    assert_eq!(messages.len(), 2);
    assert!(
        messages.iter().any(|m| m.contains("a list of strings or"))
            && messages.iter().any(|m| m.contains("a sequence of { kid")),
        "{messages:?}"
    );
    let from_file = from_file?;
    assert_eq!(kids(&from_file)?, ["old"]);
    assert_eq!(from_file.server.parsed_trusted_proxy_cidrs().len(), 2);
    assert_eq!(
        from_file.metrics_socket_addr(),
        Some(([127, 0, 0, 1], 9100).into())
    );
    assert!(!from_file.server.should_expose_docs());
    assert!(blank_path?.server.should_expose_docs());

    let settings = |base: Env, changes: &[(&str, &str)]| {
        let mut all = base;
        all.extend(env(changes));
        Settings::load_from_env(all)
    };
    assert!(!settings(production(), &[])?.server.should_expose_docs());
    assert!(
        settings(production(), &[("server.expose_docs", "true")])?
            .server
            .should_expose_docs()
    );
    let apple = load(&[("oauth.apple.private_key_pem", "a\\nb")])?;
    assert_eq!(
        apple
            .oauth
            .apple
            .normalized_private_key_pem()
            .map(|pem| pem.expose_secret().to_owned())
            .as_deref(),
        Some("a\nb")
    );
    Ok(())
}

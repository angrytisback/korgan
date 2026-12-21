//! Cross-field and range validation of [`Settings`] (reports every problem at once).

use super::*;

/// OWASP ASVS / project minimums for Argon2id.
const ARGON2_MIN_MEMORY_KIB: u32 = 19_456;
const ARGON2_MIN_ITERATIONS: u32 = 2;
/// Upper bound on the access token lifetime (RFC 9068 tokens are short-lived).
const MAX_ACCESS_TOKEN_TTL_SECS: u64 = 3_600;

/// Upper bound (10 years) for every other lifetime/lockout setting. Far below the point where
/// calendar arithmetic could overflow, and far beyond any sensible policy.
const MAX_LIFETIME_SECS: u64 = 10 * 365 * 24 * 3_600;

/// Upper bound (one day) for server request/shutdown timeouts.
const MAX_SERVER_TIMEOUT_SECS: u64 = 86_400;

/// Upper bound for the account-deletion grace period.
const MAX_DELETION_GRACE_DAYS: u32 = 3_650;
/// Upper bound for `auth.max_failed_login_attempts`: the persisted counter is a Postgres
/// `smallint`, so a larger threshold could never be reached and would silently clamp.
const MAX_FAILED_LOGIN_ATTEMPTS: u16 = i16::MAX.unsigned_abs();

/// Whether a server on `host` can only be reached from this machine.
fn is_local_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

/// Whether the PostgreSQL URL leads to a remote server without *requiring* TLS. `prefer`, the
/// driver's default, silently falls back to plain text. Unparseable URLs are reported elsewhere.
fn postgres_is_remote_plaintext(url: &str) -> Option<bool> {
    use sqlx::postgres::{PgConnectOptions, PgSslMode};

    let options: PgConnectOptions = url.parse().ok()?;
    let encrypted = matches!(
        options.get_ssl_mode(),
        PgSslMode::Require | PgSslMode::VerifyCa | PgSslMode::VerifyFull
    );
    let local = options.get_socket().is_some()
        || options.get_host().starts_with('/')
        || is_local_host(options.get_host());
    Some(!encrypted && !local)
}

/// Whether the Redis URL leads to a remote server without TLS.
fn redis_is_remote_plaintext(url: &str) -> Option<bool> {
    let url = url::Url::parse(url).ok()?;
    Some(url.scheme() != "rediss" && !url.host_str().is_some_and(is_local_host))
}

impl Settings {
    /// Names the stores that production reaches without TLS because
    /// `allow_insecure_transport` was set, so start-up can warn about them.
    #[must_use]
    pub fn insecure_transports(&self) -> Vec<&'static str> {
        [
            (
                "database",
                postgres_is_remote_plaintext(self.database.url.expose_secret()),
            ),
            (
                "redis",
                redis_is_remote_plaintext(self.redis.url.expose_secret()),
            ),
        ]
        .into_iter()
        .filter(|(_, plaintext)| self.is_production() && *plaintext == Some(true))
        .map(|(name, _)| name)
        .collect()
    }

    pub(super) fn validate_server(&self, problems: &mut Vec<String>) {
        let server = &self.server;
        if IpAddr::from_str(&server.host).is_err() {
            problems.push("server.host must be a valid IP address".to_owned());
        }
        if server.port == 0 {
            problems.push("server.port must be non-zero".to_owned());
        }
        if let Some(addr) = &server.metrics_addr
            && addr.parse::<SocketAddr>().is_err()
        {
            problems.push("server.metrics_addr must be a valid ip:port socket address".to_owned());
        }
        if self.is_production() && server.metrics_addr.is_none() {
            problems.push(
                "server.metrics_addr must be set in production (/metrics is unauthenticated and must not be served on the public listener)"
                    .to_owned(),
            );
        }
        if server.request_body_limit_bytes == 0 {
            problems.push("server.request_body_limit_bytes must be greater than zero".to_owned());
        }
        if server.max_concurrent_requests == 0 {
            problems.push("server.max_concurrent_requests must be greater than zero".to_owned());
        }
        if server.max_open_connections == 0
            || server.max_open_connections > tokio::sync::Semaphore::MAX_PERMITS
        {
            problems.push(format!(
                "server.max_open_connections must be between 1 and {}",
                tokio::sync::Semaphore::MAX_PERMITS
            ));
        }
        if server.request_timeout_secs == 0 {
            problems.push("server.request_timeout_secs must be greater than zero".to_owned());
        }
        for (name, value) in [
            ("server.request_timeout_secs", server.request_timeout_secs),
            ("server.shutdown_grace_secs", server.shutdown_grace_secs),
        ] {
            if value > MAX_SERVER_TIMEOUT_SECS {
                problems.push(format!("{name} must not exceed {MAX_SERVER_TIMEOUT_SECS}"));
            }
        }
        if self.telemetry.log_filter.trim().is_empty() {
            problems.push("telemetry.log_filter must not be empty".to_owned());
        }

        check_origin(
            "server.public_base_url",
            &server.public_base_url,
            self.is_production(),
            problems,
        );
        for origin in &server.cors_allowed_origins {
            if origin == "*" {
                problems.push(
                    "server.cors_allowed_origins must not contain `*` (credentials are enabled)"
                        .to_owned(),
                );
            } else {
                check_origin(
                    "server.cors_allowed_origins",
                    origin,
                    self.is_production(),
                    problems,
                );
            }
        }
        if let Some(ref header) = server.trusted_proxy_header {
            let trimmed = header.trim();
            if trimmed.is_empty() || http::HeaderName::from_bytes(trimmed.as_bytes()).is_err() {
                problems.push(
                    "server.trusted_proxy_header must be a valid HTTP header name".to_owned(),
                );
            }
        }
        for cidr in &server.trusted_proxy_cidrs {
            if cidr.parse::<IpNetwork>().is_err() {
                problems.push(format!(
                    "server.trusted_proxy_cidrs contains invalid CIDR/IP '{cidr}'"
                ));
            }
        }
        if (server.trusted_proxy_header.is_some() || self.rate_limit.trust_proxy_headers)
            && server.trusted_proxy_cidrs.is_empty()
        {
            problems.push(
                "server.trusted_proxy_cidrs must not be empty when proxy IP headers are trusted"
                    .to_owned(),
            );
        }
    }

    pub(super) fn validate_storage(&self, problems: &mut Vec<String>) {
        let db_url = self.database.url.expose_secret();
        if !(db_url.starts_with("postgres://") || db_url.starts_with("postgresql://")) {
            problems.push("database.url must start with postgres:// or postgresql://".to_owned());
        }
        for name in self.insecure_transports() {
            let (allowed, remedy) = if name == "database" {
                (
                    self.database.allow_insecure_transport,
                    "add sslmode=verify-full (or at least sslmode=require) to database.url",
                )
            } else {
                (
                    self.redis.allow_insecure_transport,
                    "use a rediss:// URL for redis.url",
                )
            };
            if !allowed {
                problems.push(format!(
                    "{name} must be reached over TLS in production: {remedy}, or set \
                     {name}.allow_insecure_transport = true if the network is already protected"
                ));
            }
        }
        if self.database.max_connections == 0 {
            problems.push("database.max_connections must be at least 1".to_owned());
        }
        if self.database.min_connections > self.database.max_connections {
            problems.push(
                "database.min_connections must not exceed database.max_connections".to_owned(),
            );
        }
        if self.database.acquire_timeout_secs == 0 {
            problems.push("database.acquire_timeout_secs must be greater than zero".to_owned());
        }

        let redis_url = self.redis.url.expose_secret();
        if !(redis_url.starts_with("redis://") || redis_url.starts_with("rediss://")) {
            problems.push("redis.url must start with redis:// or rediss://".to_owned());
        }
        if self.redis.connect_timeout_secs == 0 {
            problems.push("redis.connect_timeout_secs must be greater than zero".to_owned());
        }
        if self.workers.event_queue_capacity == 0 {
            problems.push("workers.event_queue_capacity must be at least 1".to_owned());
        }
        if self.workers.audit_outbox_batch_size == 0 {
            problems.push("workers.audit_outbox_batch_size must be at least 1".to_owned());
        }
        if self.workers.audit_outbox_poll_ms == 0 {
            problems.push("workers.audit_outbox_poll_ms must be greater than zero".to_owned());
        }
        if self.workers.gc_interval_secs == 0 {
            problems.push("workers.gc_interval_secs must be greater than zero".to_owned());
        }
        if self.workers.gc_batch_size == 0 {
            problems.push("workers.gc_batch_size must be at least 1".to_owned());
        }
        if self.redis.pool_size == 0 {
            problems.push("redis.pool_size must be at least 1".to_owned());
        }
        if self.redis.key_prefix.trim().is_empty() {
            problems.push("redis.key_prefix must not be empty".to_owned());
        }
    }

    pub(super) fn validate_crypto(&self, problems: &mut Vec<String>) {
        let crypto = &self.crypto;
        if crypto.argon2_memory_kib < ARGON2_MIN_MEMORY_KIB {
            problems.push(format!(
                "crypto.argon2_memory_kib must be at least {ARGON2_MIN_MEMORY_KIB} (19 MiB)"
            ));
        }
        if crypto.argon2_iterations < ARGON2_MIN_ITERATIONS {
            problems.push(format!(
                "crypto.argon2_iterations must be at least {ARGON2_MIN_ITERATIONS}"
            ));
        }
        if crypto.argon2_parallelism == 0 {
            problems.push("crypto.argon2_parallelism must be at least 1".to_owned());
        }
        if crypto.argon2_max_concurrency == 0 {
            problems.push("crypto.argon2_max_concurrency must be at least 1".to_owned());
        }
        if argon2::Params::new(
            crypto.argon2_memory_kib,
            crypto.argon2_iterations,
            crypto.argon2_parallelism,
            None,
        )
        .is_err()
        {
            problems
                .push("crypto.argon2_* parameters are not a valid Argon2 configuration".to_owned());
        }
        if crypto.ed25519_key_id.trim().is_empty() {
            problems.push("crypto.ed25519_key_id must not be empty".to_owned());
        }
        if SigningKey::from_pkcs8_pem(crypto.normalized_ed25519_pem().expose_secret()).is_err() {
            problems.push(
                "crypto.ed25519_private_key_pem must be a valid PKCS#8 PEM Ed25519 private key"
                    .to_owned(),
            );
        }
        if crypto.retired_key_max_ttl_secs < 60 || crypto.retired_key_max_ttl_secs > 30 * 24 * 3600
        {
            problems.push(
                "crypto.retired_key_max_ttl_secs must be between 60 and 2592000 (30 days)"
                    .to_owned(),
            );
        }
        if let Err(problem) = crypto.decode_previous_ed25519_public_keys() {
            problems.push(problem);
        }
        if let Err(problem) = crypto.decode_aes_master_key() {
            problems.push(problem);
        }
        if self.is_production() {
            if crypto
                .ed25519_private_key_pem
                .expose_secret()
                .contains(KNOWN_TEST_ED25519_KEY_BODY)
            {
                problems.push(
                    "crypto.ed25519_private_key_pem is a publicly known test key and is forbidden in production"
                        .to_owned(),
                );
            }
            if crypto.aes_master_key.expose_secret().trim() == KNOWN_TEST_AES_KEY {
                problems.push(
                    "crypto.aes_master_key is a publicly known test key and is forbidden in production"
                        .to_owned(),
                );
            }
        }
    }

    pub(super) fn validate_auth(&self, problems: &mut Vec<String>) {
        let auth = &self.auth;
        check_origin("auth.issuer", &auth.issuer, self.is_production(), problems);
        if auth.audience.trim().is_empty() {
            problems.push("auth.audience must not be empty".to_owned());
        }
        if auth.access_token_ttl_secs == 0 || auth.access_token_ttl_secs > MAX_ACCESS_TOKEN_TTL_SECS
        {
            problems.push(format!(
                "auth.access_token_ttl_secs must be between 1 and {MAX_ACCESS_TOKEN_TTL_SECS}"
            ));
        }
        if auth.refresh_token_ttl_secs <= auth.access_token_ttl_secs {
            problems.push(
                "auth.refresh_token_ttl_secs must exceed auth.access_token_ttl_secs".to_owned(),
            );
        }
        if auth.refresh_token_ttl_secs > MAX_LIFETIME_SECS {
            problems.push(format!(
                "auth.refresh_token_ttl_secs must not exceed {MAX_LIFETIME_SECS}"
            ));
        }
        if auth.session_max_lifetime_secs < auth.refresh_token_ttl_secs
            || auth.session_max_lifetime_secs > MAX_LIFETIME_SECS
        {
            problems.push(format!(
                "auth.session_max_lifetime_secs must be between auth.refresh_token_ttl_secs and \
                 {MAX_LIFETIME_SECS}"
            ));
        }
        for (name, value) in [
            (
                "auth.email_verification_ttl_secs",
                auth.email_verification_ttl_secs,
            ),
            ("auth.password_reset_ttl_secs", auth.password_reset_ttl_secs),
            ("auth.mfa_challenge_ttl_secs", auth.mfa_challenge_ttl_secs),
            ("auth.lockout_duration_secs", auth.lockout_duration_secs),
        ] {
            if value == 0 {
                problems.push(format!("{name} must be greater than zero"));
            } else if value > MAX_LIFETIME_SECS {
                problems.push(format!("{name} must not exceed {MAX_LIFETIME_SECS}"));
            }
        }
        if auth.max_failed_login_attempts == 0 {
            problems.push("auth.max_failed_login_attempts must be at least 1".to_owned());
        } else if auth.max_failed_login_attempts > MAX_FAILED_LOGIN_ATTEMPTS {
            problems.push(format!(
                "auth.max_failed_login_attempts must not exceed {MAX_FAILED_LOGIN_ATTEMPTS}"
            ));
        }
        if auth.account_deletion_grace_days == 0 {
            problems.push("auth.account_deletion_grace_days must be at least 1".to_owned());
        } else if auth.account_deletion_grace_days > MAX_DELETION_GRACE_DAYS {
            problems.push(format!(
                "auth.account_deletion_grace_days must not exceed {MAX_DELETION_GRACE_DAYS}"
            ));
        }
        match auth.ws_gateway_secret {
            Some(ref secret) if secret.expose_secret().trim().len() < 16 => {
                problems.push(
                    "auth.ws_gateway_secret must be at least 16 characters when configured"
                        .to_owned(),
                );
            }
            None if self.is_production() => problems.push(
                "auth.ws_gateway_secret is required in production: /auth/ws-ticket/verify is an \
                 internal endpoint and must authenticate the realtime gateway"
                    .to_owned(),
            ),
            _ => {}
        }
    }

    pub(super) fn validate_mail(&self, problems: &mut Vec<String>) {
        let mail = &self.mail;
        if !mail.from_address.contains('@') {
            problems.push("mail.from_address must be an e-mail address".to_owned());
        }
        if mail.app_name.trim().is_empty() {
            problems.push("mail.app_name must not be empty".to_owned());
        }
        if let Some(ref support) = mail.support_email
            && !support.trim().is_empty()
            && !support.contains('@')
        {
            problems.push("mail.support_email must be a valid e-mail address".to_owned());
        }
        let locale_lc = mail.default_locale.trim().to_ascii_lowercase();
        if !matches!(locale_lc.as_str(), "en" | "tr") {
            problems.push(format!(
                "mail.default_locale '{}' is unsupported; expected 'en' or 'tr'",
                mail.default_locale
            ));
        }
        if let Some(ref dir) = mail.template_dir {
            if dir.trim().is_empty() {
                problems.push("mail.template_dir must not be empty when set".to_owned());
            } else if std::path::Path::new(dir)
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                problems.push(
                    "mail.template_dir must not contain parent-directory ('..') traversal"
                        .to_owned(),
                );
            }
        }
        match mail.provider {
            MailProvider::Console => {
                if self.is_production() {
                    problems.push(
                        "mail.provider = console is forbidden in production (it logs tokens)"
                            .to_owned(),
                    );
                }
            }
            MailProvider::Smtp => {
                if mail.smtp.host.trim().is_empty() || mail.smtp.port == 0 {
                    problems.push("mail.smtp.host and mail.smtp.port are required".to_owned());
                }
                if mail.smtp.username.is_some() != mail.smtp.password.is_some() {
                    problems.push(
                        "mail.smtp.username and mail.smtp.password must be set together".to_owned(),
                    );
                }
                if self.is_production() && mail.smtp.tls == SmtpTls::None {
                    problems.push(
                        "mail.smtp.tls = none is forbidden in production; configure 'starttls' or 'tls'"
                            .to_owned(),
                    );
                }
            }
            MailProvider::Resend => {
                if mail
                    .resend
                    .api_key
                    .as_ref()
                    .is_none_or(|k| k.expose_secret().trim().is_empty())
                {
                    problems
                        .push("mail.resend.api_key is required when provider = resend".to_owned());
                }
                check_http_url(
                    "mail.resend.api_url",
                    &mail.resend.api_url,
                    self.is_production(),
                    problems,
                );
            }
            MailProvider::Ses => {
                problems.push(
                    "mail.provider = ses is not yet implemented; select 'smtp', 'resend', or 'console' (development only)"
                        .to_owned(),
                );
            }
        }
    }

    pub(super) fn validate_integrations(&self, problems: &mut Vec<String>) {
        if self.hibp.enabled {
            check_http_url(
                "hibp.api_url",
                &self.hibp.api_url,
                self.is_production(),
                problems,
            );
            if self.hibp.timeout_secs == 0 {
                problems.push("hibp.timeout_secs must be greater than zero".to_owned());
            }
            if self.hibp.fail_open && self.is_production() {
                problems.push(
                    "hibp.fail_open must be false in production: with it, breached-password screening \
                     is skipped whenever the HIBP API is unreachable (NIST SP 800-63B)"
                        .to_owned(),
                );
            }
        } else if self.is_production() {
            problems.push(
                "hibp.enabled must be true in production (NIST SP 800-63B breached-password screening)"
                    .to_owned(),
            );
        }

        let rl = &self.rate_limit;
        if rl.enabled {
            if rl.window_secs == 0 {
                problems.push("rate_limit.window_secs must be greater than zero".to_owned());
            }
            for (name, value) in [
                ("rate_limit.global_max_requests", rl.global_max_requests),
                ("rate_limit.login_max_requests", rl.login_max_requests),
                ("rate_limit.register_max_requests", rl.register_max_requests),
                (
                    "rate_limit.forgot_password_max_requests",
                    rl.forgot_password_max_requests,
                ),
                ("rate_limit.mfa_max_requests", rl.mfa_max_requests),
                (
                    "rate_limit.password_change_max_requests",
                    rl.password_change_max_requests,
                ),
                (
                    "rate_limit.password_reset_max_requests",
                    rl.password_reset_max_requests,
                ),
            ] {
                if value == 0 {
                    problems.push(format!("{name} must be greater than zero"));
                }
            }
        } else if self.is_production() {
            problems.push("rate_limit.enabled must be true in production".to_owned());
        }
    }

    pub(super) fn validate_oauth(&self, problems: &mut Vec<String>) {
        if self.oauth.google.enabled {
            if self
                .oauth
                .google
                .client_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                problems.push(
                    "oauth.google.client_id must not be empty when google oauth is enabled"
                        .to_owned(),
                );
            }
            if self
                .oauth
                .google
                .client_secret
                .as_ref()
                .is_none_or(|s| s.expose_secret().trim().is_empty())
            {
                problems.push(
                    "oauth.google.client_secret must not be empty when google oauth is enabled"
                        .to_owned(),
                );
            }
            match self.oauth.google.redirect_uri.as_deref() {
                Some(uri) if !uri.trim().is_empty() => {
                    check_http_url(
                        "oauth.google.redirect_uri",
                        uri,
                        self.is_production(),
                        problems,
                    );
                }
                _ => {
                    problems.push(
                        "oauth.google.redirect_uri must not be empty when google oauth is enabled"
                            .to_owned(),
                    );
                }
            }
        }
        if self.oauth.github.enabled {
            if self
                .oauth
                .github
                .client_id
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                problems.push(
                    "oauth.github.client_id must not be empty when github oauth is enabled"
                        .to_owned(),
                );
            }
            if self
                .oauth
                .github
                .client_secret
                .as_ref()
                .is_none_or(|s| s.expose_secret().trim().is_empty())
            {
                problems.push(
                    "oauth.github.client_secret must not be empty when github oauth is enabled"
                        .to_owned(),
                );
            }
            match self.oauth.github.redirect_uri.as_deref() {
                Some(uri) if !uri.trim().is_empty() => {
                    check_http_url(
                        "oauth.github.redirect_uri",
                        uri,
                        self.is_production(),
                        problems,
                    );
                }
                _ => {
                    problems.push(
                        "oauth.github.redirect_uri must not be empty when github oauth is enabled"
                            .to_owned(),
                    );
                }
            }
        }
        if self.oauth.apple.enabled {
            let apple = &self.oauth.apple;
            if apple.client_id.as_deref().unwrap_or("").trim().is_empty() {
                problems.push(
                    "oauth.apple.client_id must not be empty when apple oauth is enabled"
                        .to_owned(),
                );
            }
            if apple.team_id.as_deref().unwrap_or("").trim().is_empty() {
                problems.push(
                    "oauth.apple.team_id must not be empty when apple oauth is enabled".to_owned(),
                );
            }
            if apple.key_id.as_deref().unwrap_or("").trim().is_empty() {
                problems.push(
                    "oauth.apple.key_id must not be empty when apple oauth is enabled".to_owned(),
                );
            }
            match apple.normalized_private_key_pem() {
                Some(pem) if !pem.expose_secret().trim().is_empty() => {
                    if let Err(e) =
                        crate::adapters::outbound::oauth::apple::validate_apple_private_key_pem(
                            pem.expose_secret(),
                        )
                    {
                        problems.push(format!(
                            "oauth.apple.private_key_pem must be a valid PKCS#8 P-256 private key ({e})"
                        ));
                    }
                }
                _ => {
                    problems.push(
                        "oauth.apple.private_key_pem must not be empty when apple oauth is enabled"
                            .to_owned(),
                    );
                }
            }
            match apple.redirect_uri.as_deref() {
                Some(uri) if !uri.trim().is_empty() => {
                    check_http_url(
                        "oauth.apple.redirect_uri",
                        uri,
                        self.is_production(),
                        problems,
                    );
                }
                _ => {
                    problems.push(
                        "oauth.apple.redirect_uri must not be empty when apple oauth is enabled"
                            .to_owned(),
                    );
                }
            }
        }
    }

    pub(super) fn validate_webauthn(&self, problems: &mut Vec<String>) {
        let rp_id = self.webauthn.rp_id.trim();
        if rp_id.is_empty() {
            problems.push("webauthn.rp_id must not be empty".to_owned());
        }
        let origins = self.webauthn.effective_origins();
        if origins.is_empty() {
            problems.push(
                "webauthn.allowed_origins or webauthn.rp_origin must specify at least one origin"
                    .to_owned(),
            );
            return;
        }
        let field_name = if self.webauthn.allowed_origins.is_empty() {
            "webauthn.rp_origin"
        } else {
            "webauthn.allowed_origins"
        };
        let rp_id_lc = rp_id.to_ascii_lowercase();
        let suffix = format!(".{rp_id_lc}");
        for origin in origins {
            check_origin(field_name, origin, self.is_production(), problems);
            if !rp_id_lc.is_empty()
                && let Ok(parsed) = url::Url::parse(origin)
                && let Some(host) = parsed.host_str()
            {
                let host_lc = host.to_ascii_lowercase();
                if host_lc != rp_id_lc && !host_lc.ends_with(&suffix) {
                    problems.push(format!(
                        "{field_name} origin '{origin}' host '{host}' is not consistent with webauthn.rp_id '{rp_id}'"
                    ));
                }
            }
        }
    }
}

/// Validates that `value` is an `http(s)://host[:port]` origin without path, query, or userinfo.
fn check_origin(name: &str, value: &str, require_https: bool, problems: &mut Vec<String>) {
    let Ok(uri) = value.parse::<http::Uri>() else {
        problems.push(format!("{name} must be a valid URL"));
        return;
    };
    let scheme = uri.scheme_str();
    let Some(authority) = uri.authority() else {
        problems.push(format!("{name} must be an http(s) URL with a host"));
        return;
    };
    if !matches!(scheme, Some("http" | "https")) {
        problems.push(format!("{name} must be an http(s) URL with a host"));
        return;
    }
    if authority.as_str().contains('@') {
        problems.push(format!("{name} must not contain userinfo credentials"));
        return;
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        problems.push(format!(
            "{name} must be a bare origin (scheme://host[:port]) without path or query"
        ));
        return;
    }
    if require_https && scheme != Some("https") {
        problems.push(format!("{name} must use https in production"));
    }
}

/// Validates that `value` is an absolute `http(s)` URL (enforcing `https` when `require_https` is true).
fn check_http_url(name: &str, value: &str, require_https: bool, problems: &mut Vec<String>) {
    match value.parse::<http::Uri>() {
        Ok(uri)
            if matches!(uri.scheme_str(), Some("http" | "https")) && uri.authority().is_some() =>
        {
            if require_https && uri.scheme_str() != Some("https") {
                problems.push(format!("{name} must use https in production"));
            }
        }
        _ => problems.push(format!("{name} must be an absolute http(s) URL")),
    }
}

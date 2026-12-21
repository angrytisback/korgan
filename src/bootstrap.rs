//! Composition root: builds every outbound adapter, wires the use cases and
//! returns a ready-to-serve [`AppState`] plus its background [`EventWorker`].
//!
//! This is the only place that knows both the concrete adapters and the
//! application layer; everything else depends on ports.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use secrecy::ExposeSecret;
use thiserror::Error;

use crate::adapters::inbound::http::AppState;
use crate::adapters::outbound::crypto::{
    Aes256GcmCipher, Argon2PasswordHasher, Ed25519JwtService, Rfc6238TotpService, WebauthnRsAdapter,
};
use crate::adapters::outbound::hibp::{NoopHibpClient, ReqwestHibpClient};
use crate::adapters::outbound::mail::{ConsoleMailProvider, ResendMailProvider, SmtpMailProvider};
use crate::adapters::outbound::oauth::{
    AppleOAuthAdapter, GithubOAuthAdapter, GoogleOAuthAdapter, NoopOAuthProvider,
};
use crate::adapters::outbound::postgres::{
    PostgresAuditLogRepository, PostgresOAuthAccountRepository, PostgresPasskeyRepository,
    PostgresSessionRepository, PostgresUnitOfWork, PostgresUserRepository,
};
use crate::adapters::outbound::redis::{RedisRateLimiter, RedisTokenStore};
use crate::application::workers::{EventBus, EventWorker, MailTemplateEngine};
use crate::config::{MailProvider as ConfigMailProvider, Settings};
use crate::domain::entities::OAuthProvider;
use crate::ports::cache::{RateLimiterPort, TokenStore};
use crate::ports::repositories::{
    AuditLogRepository, OAuthAccountRepository, PasskeyRepository, SessionRepository,
    UserRepository,
};
use crate::ports::services::{
    HibpClient, MailProvider, OAuthProviderPort, PasswordHasher, SecretCipher, TokenSigner,
    TotpService, WebAuthnService,
};

/// SQL migrations embedded into the binary at compile time.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Applies all pending embedded migrations.
///
/// `sqlx` holds a PostgreSQL advisory lock while migrating, so several
/// replicas starting at the same time serialize safely: one applies the
/// migrations, the others find nothing left to do.
///
/// # Errors
///
/// Returns an error if the database is unreachable, a migration fails, or an
/// already-applied migration was modified.
pub async fn run_migrations(pool: &sqlx::PgPool) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(pool).await
}

/// Structured fail-closed startup error raised when an adapter or provider
/// cannot be safely initialized (never silently falls back to a dummy/console adapter).
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Selected mail provider is not implemented.
    #[error("unsupported mail provider '{provider}': {reason}")]
    UnsupportedMailProvider {
        /// Name of the provider.
        provider: &'static str,
        /// Why it cannot be used.
        reason: &'static str,
    },
    /// Required mail provider configuration is missing.
    #[error("incomplete mail configuration for provider '{provider}': missing {missing}")]
    MissingMailConfiguration {
        /// Name of the provider.
        provider: &'static str,
        /// The absent setting.
        missing: &'static str,
    },
    /// Required OAuth2 provider configuration is missing while enabled.
    #[error("incomplete OAuth configuration for enabled provider '{provider}': missing {missing}")]
    MissingOAuthConfiguration {
        /// Name of the provider.
        provider: &'static str,
        /// The absent setting.
        missing: &'static str,
    },
    /// Invalid retired Ed25519 verifying key configuration.
    #[error("invalid retired Ed25519 public key configuration: {0}")]
    InvalidPreviousKeys(String),
}

/// Boxed error returned while assembling the application.
pub type BootError = Box<dyn std::error::Error + Send + Sync>;

/// Creates a complete [`AppState`] and background [`EventWorker`] from validated configuration.
///
/// Database and Redis connection pools are created lazily, permitting initialization in test
/// and offline environments where live databases are not running.
///
/// # Errors
///
/// Returns an error if cryptographic key material cannot be parsed or configuration is invalid.
pub fn build_state(settings: Arc<Settings>) -> Result<(AppState, EventWorker), BootError> {
    // 1. Database & Cache Pools
    let pg_pool = build_pg_pool(&settings)?;
    let redis_pool = build_redis_pool(&settings)?;

    // 2. Repositories
    let user_repo: Arc<dyn UserRepository> = Arc::new(PostgresUserRepository::new(pg_pool.clone()));
    let session_repo: Arc<dyn SessionRepository> =
        Arc::new(PostgresSessionRepository::new(pg_pool.clone()));
    let audit_repo: Arc<dyn AuditLogRepository> =
        Arc::new(PostgresAuditLogRepository::new(pg_pool.clone()));
    let oauth_account_repo: Arc<dyn OAuthAccountRepository> =
        Arc::new(PostgresOAuthAccountRepository::new(pg_pool.clone()));
    let passkey_repo: Arc<dyn PasskeyRepository> =
        Arc::new(PostgresPasskeyRepository::new(pg_pool.clone()));

    // 3. Cache & Rate Limiting
    let token_store: Arc<dyn TokenStore> = Arc::new(RedisTokenStore::new(
        redis_pool.clone(),
        settings.redis.key_prefix.clone(),
    ));
    let rate_limiter: Arc<dyn RateLimiterPort> = Arc::new(RedisRateLimiter::new(
        redis_pool.clone(),
        settings.redis.key_prefix.clone(),
    ));

    // 4. Cryptography Services
    let password_hasher: Arc<dyn PasswordHasher> =
        Arc::new(Argon2PasswordHasher::new_with_concurrency(
            settings.crypto.argon2_memory_kib,
            settings.crypto.argon2_iterations,
            settings.crypto.argon2_parallelism,
            settings.crypto.argon2_max_concurrency,
        )?);

    let mut jwt_service = Ed25519JwtService::from_pkcs8_pem(
        settings.crypto.normalized_ed25519_pem().expose_secret(),
        Some(settings.crypto.ed25519_key_id.clone()),
    )?;
    let retired_ttl = chrono::Duration::seconds(
        i64::try_from(settings.crypto.retired_key_max_ttl_secs).unwrap_or(7 * 24 * 3600),
    );
    let max_retired_expires_at = chrono::Utc::now() + retired_ttl;
    for (kid, verifying_key, expires_at) in settings
        .crypto
        .decode_previous_ed25519_public_keys()
        .map_err(BootstrapError::InvalidPreviousKeys)?
    {
        let effective_expires_at =
            expires_at.map_or(max_retired_expires_at, |ts| ts.min(max_retired_expires_at));
        jwt_service.add_verifying_key_with_expiry(kid, verifying_key, effective_expires_at);
    }
    let token_signer: Arc<dyn TokenSigner> = Arc::new(jwt_service);

    let secret_cipher: Arc<dyn SecretCipher> = Arc::new(Aes256GcmCipher::from_base64(
        settings.crypto.aes_master_key.expose_secret(),
    )?);

    let totp_service: Arc<dyn TotpService> = Arc::new(Rfc6238TotpService::new());

    // 5. External Services (HIBP & Mail & OAuth) — strictly fail-closed, zero silent fallbacks
    let hibp_client: Arc<dyn HibpClient> = if settings.hibp.enabled {
        Arc::new(ReqwestHibpClient::with_options(
            settings.hibp.api_url.clone(),
            Duration::from_secs(settings.hibp.timeout_secs),
            settings.hibp.fail_open,
        )?)
    } else {
        Arc::new(NoopHibpClient)
    };

    let mail_provider: Arc<dyn MailProvider> = match settings.mail.provider {
        ConfigMailProvider::Console => {
            if settings.is_production() {
                return Err(Box::new(BootstrapError::UnsupportedMailProvider {
                    provider: "console",
                    reason: "console mail provider is forbidden in production",
                }));
            }
            Arc::new(ConsoleMailProvider::new(settings.mail.from_address.clone()))
        }
        ConfigMailProvider::Smtp => Arc::new(SmtpMailProvider::new(
            &settings.mail.from_address,
            &settings.mail.smtp,
        )?),
        ConfigMailProvider::Resend => {
            let api_key = settings
                .mail
                .resend
                .api_key
                .as_ref()
                .filter(|k| !k.expose_secret().trim().is_empty())
                .ok_or(BootstrapError::MissingMailConfiguration {
                    provider: "resend",
                    missing: "mail.resend.api_key",
                })?;
            Arc::new(ResendMailProvider::with_api_url(
                settings.mail.from_address.clone(),
                settings.mail.resend.api_url.clone(),
                api_key.clone(),
            )?)
        }
        ConfigMailProvider::Ses => {
            return Err(Box::new(BootstrapError::UnsupportedMailProvider {
                provider: "ses",
                reason: "Amazon SES adapter is not implemented; configure 'smtp' or 'resend'",
            }));
        }
    };

    let google_oauth: Arc<dyn OAuthProviderPort> = if settings.oauth.google.enabled {
        let client_id = settings
            .oauth
            .google
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "google",
                missing: "oauth.google.client_id",
            })?;
        let client_secret = settings
            .oauth
            .google
            .client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "google",
                missing: "oauth.google.client_secret",
            })?;
        let redirect_uri = settings
            .oauth
            .google
            .redirect_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "google",
                missing: "oauth.google.redirect_uri",
            })?;
        Arc::new(GoogleOAuthAdapter::new(
            client_id.to_owned(),
            client_secret.clone(),
            redirect_uri.to_owned(),
        )?)
    } else {
        Arc::new(NoopOAuthProvider::new(OAuthProvider::Google))
    };

    let github_oauth: Arc<dyn OAuthProviderPort> = if settings.oauth.github.enabled {
        let client_id = settings
            .oauth
            .github
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "github",
                missing: "oauth.github.client_id",
            })?;
        let client_secret = settings
            .oauth
            .github
            .client_secret
            .as_ref()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "github",
                missing: "oauth.github.client_secret",
            })?;
        let redirect_uri = settings
            .oauth
            .github
            .redirect_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "github",
                missing: "oauth.github.redirect_uri",
            })?;
        Arc::new(GithubOAuthAdapter::new(
            client_id.to_owned(),
            client_secret.clone(),
            redirect_uri.to_owned(),
        )?)
    } else {
        Arc::new(NoopOAuthProvider::new(OAuthProvider::GitHub))
    };

    let apple_oauth: Option<Arc<dyn OAuthProviderPort>> = if settings.oauth.apple.enabled {
        let client_id = settings
            .oauth
            .apple
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.client_id",
            })?;
        let team_id = settings
            .oauth
            .apple
            .team_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.team_id",
            })?;
        let key_id = settings
            .oauth
            .apple
            .key_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.key_id",
            })?;
        let private_key_pem = settings
            .oauth
            .apple
            .normalized_private_key_pem()
            .filter(|s| !s.expose_secret().trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.private_key_pem",
            })?;
        let redirect_uri = settings
            .oauth
            .apple
            .redirect_uri
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(BootstrapError::MissingOAuthConfiguration {
                provider: "apple",
                missing: "oauth.apple.redirect_uri",
            })?;
        Some(Arc::new(AppleOAuthAdapter::new(
            client_id.to_owned(),
            team_id.to_owned(),
            key_id.to_owned(),
            &private_key_pem,
            redirect_uri.to_owned(),
        )?))
    } else {
        None
    };

    let webauthn_origins = settings.webauthn.effective_origins();
    let webauthn_service: Arc<dyn WebAuthnService> = Arc::new(WebauthnRsAdapter::new_with_origins(
        &settings.webauthn.rp_id,
        &webauthn_origins,
    )?);

    // 6. Asynchronous Event Bus & Background Worker
    let audit_outbox = Arc::new(PostgresAuditLogRepository::new(pg_pool.clone()));
    let (event_bus, event_rx) = EventBus::new(settings.workers.event_queue_capacity);
    let event_bus = event_bus
        .with_audit_outbox(audit_outbox.clone())
        .with_unit_of_work(Arc::new(PostgresUnitOfWork::new(pg_pool.clone())));
    let mail_templates = MailTemplateEngine::new(
        settings.mail.app_name.clone(),
        settings.mail.support_email.clone(),
        &settings.mail.default_locale,
        settings.mail.template_dir.as_ref().map(PathBuf::from),
    );
    let event_worker = EventWorker::new(
        event_rx,
        mail_provider.clone(),
        audit_repo.clone(),
        settings.server.public_base_url.clone(),
    )
    .with_templates(mail_templates)
    .with_mail_ttls(
        settings.auth.email_verification_ttl_secs,
        settings.auth.password_reset_ttl_secs,
    )
    .with_audit_outbox(
        audit_outbox,
        event_bus.audit_outbox_wake(),
        settings.workers.audit_outbox_batch_size,
        Duration::from_millis(settings.workers.audit_outbox_poll_ms),
    );

    let state = AppState::with_all_ports(
        settings,
        user_repo,
        session_repo,
        audit_repo,
        oauth_account_repo,
        passkey_repo,
        token_store,
        rate_limiter,
        password_hasher,
        token_signer,
        secret_cipher,
        totp_service,
        hibp_client,
        mail_provider,
        google_oauth,
        github_oauth,
        apple_oauth,
        webauthn_service,
        event_bus,
        pg_pool,
        redis_pool,
    );

    Ok((state, event_worker))
}

/// Builds the lazy PostgreSQL pool from validated settings.
///
/// Honors every pool-related key: size bounds, acquire/idle timeouts and the
/// server-side `statement_timeout`.
///
/// # Errors
///
/// Returns [`BootError`] when the database URL cannot be parsed.
pub fn build_pg_pool(settings: &Settings) -> Result<sqlx::PgPool, BootError> {
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

    let db = &settings.database;
    let mut options: PgConnectOptions = db.url.expose_secret().parse()?;
    if db.statement_timeout_secs > 0 {
        let millis = db.statement_timeout_secs.saturating_mul(1_000);
        options = options.options([("statement_timeout", millis.to_string())]);
    }

    Ok(PgPoolOptions::new()
        .max_connections(db.max_connections)
        .min_connections(db.min_connections)
        .acquire_timeout(Duration::from_secs(db.acquire_timeout_secs))
        .idle_timeout(Duration::from_secs(db.idle_timeout_secs))
        .connect_lazy_with(options))
}

/// Builds the Redis pool with a bounded size and bounded waits, so a Redis
/// stall fails fast (fail-closed) instead of queueing requests indefinitely.
///
/// # Errors
///
/// Returns [`BootError`] when the Redis URL or the pool settings are invalid.
pub fn build_redis_pool(settings: &Settings) -> Result<deadpool_redis::Pool, BootError> {
    // Used by the `rediss://` connector, which panics when it has to choose between the two
    // providers in the dependency tree. An error only means one is installed already.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let redis = &settings.redis;
    let wait = Some(Duration::from_secs(redis.connect_timeout_secs));

    let mut config = deadpool_redis::Config::from_url(redis.url.expose_secret());
    let mut pool_config = deadpool_redis::PoolConfig::new(redis.pool_size);
    pool_config.timeouts = deadpool_redis::Timeouts {
        wait,
        create: wait,
        recycle: wait,
    };
    config.pool = Some(pool_config);

    Ok(config.create_pool(Some(deadpool_redis::Runtime::Tokio1))?)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn settings(extra: &[(&str, &str)]) -> Result<Settings, Box<dyn std::error::Error>> {
        let mut env = HashMap::from([
            ("DATABASE_URL".to_owned(), "postgres://u:p@localhost:5432/db".to_owned()),
            ("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned()),
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7\n-----END PRIVATE KEY-----".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=".to_owned(),
            ),
        ]);
        env.extend(
            extra
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
        );
        Ok(Settings::load_from_env(env)?)
    }

    #[tokio::test]
    async fn pg_pool_honors_configured_bounds_and_timeouts()
    -> Result<(), Box<dyn std::error::Error>> {
        let settings = settings(&[
            ("KORGAN__DATABASE__MAX_CONNECTIONS", "7"),
            ("KORGAN__DATABASE__MIN_CONNECTIONS", "1"),
            ("KORGAN__DATABASE__ACQUIRE_TIMEOUT_SECS", "3"),
            ("KORGAN__DATABASE__IDLE_TIMEOUT_SECS", "42"),
        ])?;
        let pool = build_pg_pool(&settings).map_err(|e| e.to_string())?;
        let options = pool.options();
        assert_eq!(options.get_max_connections(), 7);
        assert_eq!(options.get_min_connections(), 1);
        assert_eq!(options.get_acquire_timeout(), Duration::from_secs(3));
        assert_eq!(options.get_idle_timeout(), Some(Duration::from_secs(42)));
        Ok(())
    }

    #[tokio::test]
    async fn redis_pool_honors_configured_size_and_timeouts()
    -> Result<(), Box<dyn std::error::Error>> {
        let settings = settings(&[
            ("KORGAN__REDIS__POOL_SIZE", "5"),
            ("KORGAN__REDIS__CONNECT_TIMEOUT_SECS", "2"),
        ])?;
        let pool = build_redis_pool(&settings).map_err(|e| e.to_string())?;
        assert_eq!(pool.status().max_size, 5);
        let timeouts = pool.timeouts();
        assert_eq!(timeouts.wait, Some(Duration::from_secs(2)));
        assert_eq!(timeouts.create, Some(Duration::from_secs(2)));
        assert_eq!(timeouts.recycle, Some(Duration::from_secs(2)));
        Ok(())
    }

    /// KRG-SEC-40: `rediss://` was accepted by the configuration although the client had been
    /// built without TLS, so every command failed. It has to start a TLS handshake.
    #[tokio::test]
    async fn sec_40_rediss_urls_start_a_tls_handshake() -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("rediss://{}", listener.local_addr()?);
        let settings = settings(&[("REDIS_URL", &url)])?;
        let pool = build_redis_pool(&settings).map_err(|e| e.to_string())?;
        let client = tokio::spawn(async move { pool.get().await.map(|_| ()) });

        let accept = async {
            let (mut stream, _) = listener.accept().await?;
            stream.read_u8().await
        };
        let first = tokio::time::timeout(Duration::from_secs(5), accept).await??;
        assert_eq!(first, 0x16, "expected a TLS handshake record");
        assert!(client.await?.is_err(), "nobody answered the handshake");
        Ok(())
    }

    #[tokio::test]
    async fn disabled_apple_oauth_leaves_provider_unwired_and_fails_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let settings = settings(&[])?;
        assert!(!settings.oauth.apple.enabled);
        let (state, _worker) = build_state(Arc::new(settings)).map_err(|e| e.to_string())?;
        let res = state
            .generate_oauth_url_use_case
            .execute(OAuthProvider::Apple)
            .await;
        assert!(matches!(
            res,
            Err(crate::application::error::AppError::Forbidden)
        ));
        Ok(())
    }
}

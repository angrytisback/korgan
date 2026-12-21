//! Strongly-typed, hierarchical application configuration.
//!
//! Layers, from lowest to highest precedence:
//!
//! 1. `config/default.toml` (embedded into the binary at compile time)
//! 2. an optional file named by `KORGAN_CONFIG_FILE`
//! 3. process environment (after `.env` has been loaded by the caller):
//!    `KORGAN__<SECTION>__<KEY>` plus the aliases `DATABASE_URL`, `REDIS_URL`,
//!    `MAIL_PROVIDER`, `HIBP_ENABLED` and `TOKEN_DELIVERY_MODE`.
//!
//! All secrets are held as [`SecretString`] so that `Debug` output and
//! accidental logging never reveal them. [`Settings::validate`] runs after
//! deserialization and reports **every** problem at once.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD as BASE64_URL_SAFE_NO_PAD,
};
use chrono::{DateTime, Utc};
use config::{Config, Environment, File, FileFormat};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{SigningKey, VerifyingKey};
use ipnetwork::IpNetwork;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

mod validate;

/// Embedded base configuration.
const DEFAULT_CONFIG_TOML: &str = include_str!("../../config/default.toml");

/// Prefix of generic environment overrides (`KORGAN__SERVER__PORT`, ...).
const ENV_PREFIX: &str = "KORGAN";
/// Separator between prefix / section / key in environment variable names.
const ENV_SEPARATOR: &str = "__";
/// Environment variable naming an additional configuration file.
const CONFIG_FILE_ENV: &str = "KORGAN_CONFIG_FILE";

/// Short, well-known environment variable aliases and the canonical variable
/// each one maps to. An explicit canonical variable always wins.
const ENV_ALIASES: &[(&str, &str)] = &[
    ("DATABASE_URL", "KORGAN__DATABASE__URL"),
    ("REDIS_URL", "KORGAN__REDIS__URL"),
    ("MAIL_PROVIDER", "KORGAN__MAIL__PROVIDER"),
    ("HIBP_ENABLED", "KORGAN__HIBP__ENABLED"),
    ("TOKEN_DELIVERY_MODE", "KORGAN__AUTH__TOKEN_DELIVERY_MODE"),
    (
        "KORGAN__OAUTH__GOOGLE_CLIENT_ID",
        "KORGAN__OAUTH__GOOGLE__CLIENT_ID",
    ),
    (
        "KORGAN__OAUTH__GOOGLE_CLIENT_SECRET",
        "KORGAN__OAUTH__GOOGLE__CLIENT_SECRET",
    ),
    (
        "KORGAN__OAUTH__GITHUB_CLIENT_ID",
        "KORGAN__OAUTH__GITHUB__CLIENT_ID",
    ),
    (
        "KORGAN__OAUTH__GITHUB_CLIENT_SECRET",
        "KORGAN__OAUTH__GITHUB__CLIENT_SECRET",
    ),
    (
        "KORGAN__OAUTH__APPLE_CLIENT_ID",
        "KORGAN__OAUTH__APPLE__CLIENT_ID",
    ),
    (
        "KORGAN__OAUTH__APPLE_TEAM_ID",
        "KORGAN__OAUTH__APPLE__TEAM_ID",
    ),
    (
        "KORGAN__OAUTH__APPLE_KEY_ID",
        "KORGAN__OAUTH__APPLE__KEY_ID",
    ),
    (
        "KORGAN__OAUTH__APPLE_PRIVATE_KEY_PEM",
        "KORGAN__OAUTH__APPLE__PRIVATE_KEY_PEM",
    ),
    ("KORGAN__WEBAUTHN_RP_ID", "KORGAN__WEBAUTHN__RP_ID"),
    ("KORGAN__WEBAUTHN_RP_ORIGIN", "KORGAN__WEBAUTHN__RP_ORIGIN"),
    (
        "KORGAN__WEBAUTHN_ALLOWED_ORIGINS",
        "KORGAN__WEBAUTHN__ALLOWED_ORIGINS",
    ),
];

/// Required AES-256 key length in bytes.
const AES_256_KEY_LEN: usize = 32;

/// Errors produced while loading or validating configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The layered sources could not be read or deserialized.
    #[error("failed to load configuration: {0}")]
    Load(#[from] config::ConfigError),

    /// The configuration was well-formed but violates one or more rules.
    #[error("invalid configuration: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// Base64 body of the throwaway Ed25519 test key; never accepted in production.
const KNOWN_TEST_ED25519_KEY_BODY: &str =
    "MC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7";
/// Throwaway AES-256 master key used by tests; never accepted in production.
const KNOWN_TEST_AES_KEY: &str = "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=";

/// Deployment environment. `production` enables stricter validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEnvironment {
    /// Local development.
    Development,
    /// Production deployment.
    Production,
}

/// Log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Human-friendly multi-line console output.
    Pretty,
    /// One JSON object per line for log shippers.
    Json,
}

/// How access / refresh tokens are delivered to and read from clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenDeliveryMode {
    /// Cookies for web clients, JSON payload + `Authorization` header otherwise.
    Dual,
    /// JSON payload + `Authorization: Bearer` only.
    HeaderOnly,
    /// `HttpOnly` cookies only.
    CookieOnly,
}

/// Outbound e-mail provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailProvider {
    /// Writes e-mails to the log (development only).
    Console,
    /// Generic SMTP relay.
    Smtp,
    /// Resend HTTP API.
    Resend,
    /// Amazon SES.
    Ses,
}

/// SMTP transport security.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTls {
    /// Plaintext (local Mailpit only).
    None,
    /// Opportunistic upgrade via `STARTTLS`.
    Starttls,
    /// Implicit TLS.
    Tls,
}

/// Root configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// HTTP server settings.
    pub server: ServerSettings,
    /// Logging / tracing settings.
    pub telemetry: TelemetrySettings,
    /// PostgreSQL settings.
    pub database: DatabaseSettings,
    /// Redis / Valkey settings.
    pub redis: RedisSettings,
    /// Cryptographic parameters and key material.
    pub crypto: CryptoSettings,
    /// Authentication policy.
    pub auth: AuthSettings,
    /// Outbound mail settings.
    pub mail: MailSettings,
    /// Have I Been Pwned settings.
    pub hibp: HibpSettings,
    /// Rate limiting settings.
    pub rate_limit: RateLimitSettings,
    /// External OAuth2 identity provider settings.
    pub oauth: OAuthSettings,
    /// WebAuthn / Passkeys settings.
    pub webauthn: WebauthnSettings,
    /// Background workers and event queue tuning.
    #[serde(default)]
    pub workers: WorkerSettings,
}

/// Background workers and event queue tuning.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct WorkerSettings {
    /// Capacity of the bounded in-memory event queue (e-mail events, and audit
    /// events when the durable outbox is unavailable).
    pub event_queue_capacity: usize,
    /// Audit entries moved into the hash chain per transaction.
    pub audit_outbox_batch_size: u32,
    /// Maximum delay before queued audit entries are picked up (also covers
    /// entries enqueued by other replicas).
    pub audit_outbox_poll_ms: u64,
    /// Interval between retention GC runs.
    pub gc_interval_secs: u64,
    /// Maximum rows purged per GC step.
    pub gc_batch_size: u32,
    /// Age after which never-verified accounts are purged.
    pub unverified_retention_secs: u64,
    /// Time allowed for in-flight shielded tasks to finish during shutdown.
    pub shutdown_drain_secs: u64,
}

impl Default for WorkerSettings {
    fn default() -> Self {
        Self {
            event_queue_capacity: 1024,
            audit_outbox_batch_size: 200,
            audit_outbox_poll_ms: 1_000,
            gc_interval_secs: 3_600,
            gc_batch_size: 500,
            unverified_retention_secs: 7 * 24 * 3_600,
            shutdown_drain_secs: 10,
        }
    }
}

impl WorkerSettings {
    /// Interval between retention GC runs.
    #[must_use]
    pub const fn gc_interval(&self) -> Duration {
        Duration::from_secs(self.gc_interval_secs)
    }

    /// Age after which never-verified accounts are purged.
    #[must_use]
    pub const fn unverified_retention(&self) -> Duration {
        Duration::from_secs(self.unverified_retention_secs)
    }

    /// Time allowed for in-flight shielded tasks to finish during shutdown.
    #[must_use]
    pub const fn shutdown_drain(&self) -> Duration {
        Duration::from_secs(self.shutdown_drain_secs)
    }
}

/// Default in-flight request cap (generous: shedding is a last-resort safety net).
const fn default_max_concurrent_requests() -> usize {
    4096
}

/// Default open-connection cap. An idle keep-alive connection holds a slot without a request,
/// so it is twice the request cap.
const fn default_max_open_connections() -> usize {
    8192
}

const fn default_session_max_lifetime_secs() -> u64 {
    90 * 24 * 3600
}

/// HTTP server settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSettings {
    /// Interface to bind.
    pub host: String,
    /// TCP port to bind.
    pub port: u16,
    /// Deployment environment.
    pub environment: AppEnvironment,
    /// Externally reachable base URL (used in e-mail links).
    pub public_base_url: String,
    /// Exact CORS origins (TOML array, or a comma-separated string from the
    /// environment).
    #[serde(deserialize_with = "deserialize_string_list")]
    pub cors_allowed_origins: Vec<String>,
    /// Maximum accepted request body size.
    pub request_body_limit_bytes: usize,
    /// Per-request timeout.
    pub request_timeout_secs: u64,
    /// Maximum number of requests processed concurrently; beyond it requests are shed
    /// with `503` + `Retry-After` (health and metrics probes are exempt).
    #[serde(default = "default_max_concurrent_requests")]
    pub max_concurrent_requests: usize,
    /// Maximum number of open client connections per listener. Further clients wait in the
    /// kernel's accept queue until a connection closes.
    #[serde(default = "default_max_open_connections")]
    pub max_open_connections: usize,
    /// Time allowed for in-flight requests during graceful shutdown.
    pub shutdown_grace_secs: u64,
    /// Optional `ip:port` of a dedicated listener for `/metrics`. When set,
    /// metrics are no longer served on the public listener.
    #[serde(default)]
    pub metrics_addr: Option<String>,
    /// Optional trusted reverse-proxy header for client IP extraction
    /// (e.g. `CF-Connecting-IP`, `X-Real-IP`, `X-Forwarded-For`).
    /// When unset (and `rate_limit.trust_proxy_headers` is `false`), proxy
    /// headers are ignored and only the direct socket peer IP is used.
    #[serde(default)]
    pub trusted_proxy_header: Option<String>,
    /// Optional CIDR allow-list of reverse proxies permitted to supply the
    /// trusted proxy header (TOML array or comma-separated env string).
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub trusted_proxy_cidrs: Vec<String>,
    /// Whether `/docs`, `/openapi.json`, and `/api-docs/openapi.json` are
    /// served on the public listener. Defaults to `true` in non-production
    /// environments and `false` in production unless explicitly overridden.
    #[serde(default)]
    pub expose_docs: Option<bool>,
}

/// Logging / tracing settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySettings {
    /// Output format.
    pub log_format: LogFormat,
    /// `EnvFilter` directive used when `RUST_LOG` is unset.
    pub log_filter: String,
}

/// PostgreSQL settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSettings {
    /// Connection URL (contains credentials).
    pub url: SecretString,
    /// Maximum pool size.
    pub max_connections: u32,
    /// Minimum idle connections.
    pub min_connections: u32,
    /// Pool acquire timeout.
    pub acquire_timeout_secs: u64,
    /// Idle connection timeout.
    pub idle_timeout_secs: u64,
    /// Whether embedded migrations run at startup.
    pub run_migrations: bool,
    /// Server-side `statement_timeout` applied to every pooled connection
    /// (`0` disables it).
    #[serde(default = "default_statement_timeout_secs")]
    pub statement_timeout_secs: u64,
    /// Accepts an unencrypted connection to a non-local server in production. Only for networks
    /// that are already isolated or encrypted (private container network, `WireGuard`, sidecar).
    #[serde(default)]
    pub allow_insecure_transport: bool,
}

const fn default_statement_timeout_secs() -> u64 {
    15
}

/// Redis / Valkey settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisSettings {
    /// Connection URL (may contain credentials).
    pub url: SecretString,
    /// Connection pool size.
    pub pool_size: usize,
    /// Connect timeout.
    pub connect_timeout_secs: u64,
    /// Prefix applied to every key.
    pub key_prefix: String,
    /// Same as `database.allow_insecure_transport`, for Redis / Valkey.
    #[serde(default)]
    pub allow_insecure_transport: bool,
}

/// A retired Ed25519 public verifying key retained for zero-downtime JWKS rotation.
///
/// Key material is zeroized from memory on drop.
#[derive(Clone, PartialEq, Eq, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PreviousEd25519PublicKey {
    /// Key identifier (`kid`) matching JWT headers signed with this retired key.
    pub kid: String,
    /// SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----...`) or raw 32-byte Base64/Base64URL public key.
    pub public_key_pem: String,
    /// Optional UTC expiration timestamp after which this retired key is neither
    /// published in JWKS nor accepted for JWT verification.
    #[serde(default)]
    #[zeroize(skip)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for PreviousEd25519PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviousEd25519PublicKey")
            .field("kid", &self.kid)
            .field("public_key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Cryptographic parameters and key material.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoSettings {
    /// Argon2id memory cost in KiB.
    pub argon2_memory_kib: u32,
    /// Argon2id iteration count.
    pub argon2_iterations: u32,
    /// Argon2id degree of parallelism.
    pub argon2_parallelism: u32,
    /// Maximum concurrent Argon2id hashing/verification operations to prevent CPU starvation and OOM.
    #[serde(default = "default_argon2_max_concurrency")]
    pub argon2_max_concurrency: usize,
    /// `kid` published in the JWKS document.
    pub ed25519_key_id: String,
    /// PKCS#8 PEM encoded Ed25519 private key (`\n` escapes accepted).
    pub ed25519_private_key_pem: SecretString,
    /// Retired Ed25519 public verifying keys for zero-downtime JWKS rotation.
    #[serde(default, deserialize_with = "deserialize_previous_ed25519_keys")]
    pub previous_ed25519_public_keys: Vec<PreviousEd25519PublicKey>,
    /// Maximum retention window (in seconds) for retired JWKS verifying keys (default: 7 days, max: 30 days).
    #[serde(default = "default_retired_key_max_ttl_secs")]
    pub retired_key_max_ttl_secs: u64,
    /// Base64 encoded 32-byte AES-256-GCM master key.
    pub aes_master_key: SecretString,
}

const fn default_argon2_max_concurrency() -> usize {
    16
}

const fn default_retired_key_max_ttl_secs() -> u64 {
    7 * 24 * 3600
}

/// Decoded retired Ed25519 verifying key with its `kid` and optional expiration.
pub type DecodedRetiredEd25519Key = (String, VerifyingKey, Option<DateTime<Utc>>);

impl CryptoSettings {
    /// Returns the Ed25519 PEM with literal `\n` escape sequences expanded.
    #[must_use]
    pub fn normalized_ed25519_pem(&self) -> SecretString {
        SecretString::from(
            self.ed25519_private_key_pem
                .expose_secret()
                .replace("\\n", "\n"),
        )
    }

    /// Parses and validates all configured retired Ed25519 public keys.
    ///
    /// Accepts either SubjectPublicKeyInfo PEM (`-----BEGIN PUBLIC KEY-----`) or
    /// raw 32-byte standard/URL-safe Base64 encodings.
    ///
    /// # Errors
    ///
    /// Returns an error message when any entry has an empty/duplicate `kid`,
    /// collides with the active `ed25519_key_id`, or contains invalid key bytes.
    pub fn decode_previous_ed25519_public_keys(
        &self,
    ) -> Result<Vec<DecodedRetiredEd25519Key>, String> {
        let mut seen_kids = HashSet::with_capacity(self.previous_ed25519_public_keys.len() + 1);
        seen_kids.insert(self.ed25519_key_id.as_str());

        let mut decoded = Vec::with_capacity(self.previous_ed25519_public_keys.len());
        for (idx, entry) in self.previous_ed25519_public_keys.iter().enumerate() {
            let kid = entry.kid.trim();
            if kid.is_empty() {
                return Err(format!(
                    "crypto.previous_ed25519_public_keys[{idx}].kid must not be empty"
                ));
            }
            if !seen_kids.insert(kid) {
                return Err(format!(
                    "crypto.previous_ed25519_public_keys contains duplicate or active kid '{kid}'"
                ));
            }

            let normalized = Zeroizing::new(entry.public_key_pem.replace("\\n", "\n"));
            let trimmed = normalized.trim();
            let verifying_key = if trimmed.contains("BEGIN PUBLIC KEY") {
                VerifyingKey::from_public_key_pem(trimmed).map_err(|_| {
                    format!(
                        "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') is not a valid SPKI PEM Ed25519 public key"
                    )
                })?
            } else {
                let raw = Zeroizing::new(
                    BASE64_URL_SAFE_NO_PAD
                        .decode(trimmed)
                        .or_else(|_| BASE64_STANDARD.decode(trimmed))
                        .map_err(|_| {
                            format!(
                                "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') must be valid SPKI PEM or Base64 Ed25519 public key"
                            )
                        })?,
                );
                let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
                    format!(
                        "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') must decode to exactly 32 bytes"
                    )
                })?;
                VerifyingKey::from_bytes(&bytes).map_err(|_| {
                    format!(
                        "crypto.previous_ed25519_public_keys[{idx}] (kid '{kid}') is not a valid Ed25519 point"
                    )
                })?
            };

            decoded.push((kid.to_owned(), verifying_key, entry.expires_at));
        }
        Ok(decoded)
    }

    /// Decodes the AES-256-GCM master key; the result is zeroized on drop.
    ///
    /// # Errors
    ///
    /// Returns an error message when the value is not valid Base64 or does not
    /// decode to exactly 32 bytes.
    pub fn decode_aes_master_key(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let decoded = Zeroizing::new(
            BASE64_STANDARD
                .decode(self.aes_master_key.expose_secret().trim())
                .map_err(|_| "crypto.aes_master_key must be valid standard Base64".to_owned())?,
        );
        if decoded.len() == AES_256_KEY_LEN {
            Ok(decoded)
        } else {
            Err(format!(
                "crypto.aes_master_key must decode to exactly {AES_256_KEY_LEN} bytes"
            ))
        }
    }
}

/// Authentication policy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSettings {
    /// JWT `iss` claim.
    pub issuer: String,
    /// JWT `aud` claim.
    pub audience: String,
    /// Token delivery mode.
    pub token_delivery_mode: TokenDeliveryMode,
    /// Access token lifetime.
    pub access_token_ttl_secs: u64,
    /// Refresh token / session lifetime.
    pub refresh_token_ttl_secs: u64,
    /// Absolute session lifetime: refreshing stops working this long after the login.
    #[serde(default = "default_session_max_lifetime_secs")]
    pub session_max_lifetime_secs: u64,
    /// E-mail verification token lifetime.
    pub email_verification_ttl_secs: u64,
    /// Password reset token lifetime.
    pub password_reset_ttl_secs: u64,
    /// MFA challenge lifetime.
    pub mfa_challenge_ttl_secs: u64,
    /// Failed logins before temporary lockout.
    pub max_failed_login_attempts: u16,
    /// Lockout duration.
    pub lockout_duration_secs: u64,
    /// Number of previous password hashes retained.
    pub password_history_depth: u16,
    /// Grace period before a `pending_deletion` account is purged.
    pub account_deletion_grace_days: u32,
    /// Shared secret authenticating internal realtime gateways calling `/api/v1/auth/ws-ticket/verify`
    /// (sent as the `X-Gateway-Secret` header, compared in constant time).
    ///
    /// Required (>= 16 characters) in `production`; optional elsewhere, where an unset value
    /// leaves the endpoint unauthenticated (tickets remain single-use, 256-bit and 15 s lived).
    #[serde(default)]
    pub ws_gateway_secret: Option<SecretString>,
}

impl AuthSettings {
    /// Absolute session lifetime as a calendar duration.
    #[must_use]
    pub fn session_max_lifetime(&self) -> chrono::Duration {
        // `validate` bounds the value to ten years; the fallback is never reached.
        i64::try_from(self.session_max_lifetime_secs)
            .ok()
            .and_then(chrono::Duration::try_seconds)
            .unwrap_or(chrono::Duration::MAX)
    }
}

/// Outbound mail settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailSettings {
    /// Selected provider.
    pub provider: MailProvider,
    /// `From` address.
    pub from_address: String,
    /// `From` display name.
    pub from_name: String,
    /// Application brand name used in transactional e-mails and TOTP issuer.
    #[serde(default = "default_app_name")]
    pub app_name: String,
    /// Optional support contact e-mail displayed in transactional e-mails.
    #[serde(default)]
    pub support_email: Option<String>,
    /// Default template locale (`"en"` or `"tr"`).
    #[serde(default = "default_mail_locale")]
    pub default_locale: String,
    /// Optional filesystem directory containing custom e-mail templates.
    #[serde(default)]
    pub template_dir: Option<String>,
    /// SMTP provider settings.
    pub smtp: SmtpSettings,
    /// Resend provider settings.
    pub resend: ResendSettings,
    /// SES provider settings.
    pub ses: SesSettings,
}

fn default_app_name() -> String {
    "Korgan".to_owned()
}

fn default_mail_locale() -> String {
    "en".to_owned()
}

/// SMTP provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpSettings {
    /// Relay host.
    pub host: String,
    /// Relay port.
    pub port: u16,
    /// Transport security.
    pub tls: SmtpTls,
    /// Optional username.
    #[serde(default)]
    pub username: Option<String>,
    /// Optional password.
    #[serde(default)]
    pub password: Option<SecretString>,
}

/// Resend provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResendSettings {
    /// API base URL.
    pub api_url: String,
    /// API key.
    #[serde(default)]
    pub api_key: Option<SecretString>,
}

/// SES provider settings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SesSettings {
    /// AWS region.
    #[serde(default)]
    pub region: Option<String>,
    /// AWS access key id.
    #[serde(default)]
    pub access_key_id: Option<String>,
    /// AWS secret access key.
    #[serde(default)]
    pub secret_access_key: Option<SecretString>,
}

/// Have I Been Pwned settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HibpSettings {
    /// Whether breached-password screening is enabled.
    pub enabled: bool,
    /// Range API base URL.
    pub api_url: String,
    /// Request timeout.
    pub timeout_secs: u64,
    /// Accept passwords when HIBP is unreachable. Rejected at startup in production
    /// (screening would silently stop whenever the API is down).
    pub fail_open: bool,
}

/// Rate limiting settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitSettings {
    /// Master switch.
    pub enabled: bool,
    /// Sliding window length.
    pub window_secs: u64,
    /// Global per-client budget per window.
    pub global_max_requests: u32,
    /// Login budget per window.
    pub login_max_requests: u32,
    /// Registration budget per window.
    pub register_max_requests: u32,
    /// Forgot-password budget per window.
    pub forgot_password_max_requests: u32,
    /// MFA verification budget per window.
    pub mfa_max_requests: u32,
    /// Password-change budget per window (credential-guessing guard for session holders).
    pub password_change_max_requests: u32,
    /// Password-reset (token redemption) budget per window.
    pub password_reset_max_requests: u32,
    /// Trust `X-Forwarded-For` (only behind a trusted proxy).
    pub trust_proxy_headers: bool,
}

/// External OAuth2 identity provider settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthSettings {
    /// Google OAuth settings.
    pub google: OAuthClientSettings,
    /// GitHub OAuth settings.
    pub github: OAuthClientSettings,
    /// Apple Sign-In OAuth2 / OIDC settings.
    #[serde(default)]
    pub apple: AppleOAuthSettings,
}

/// Settings for an individual OAuth2 identity provider.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OAuthClientSettings {
    /// Whether this provider is enabled.
    #[serde(default)]
    pub enabled: bool,
    /// OAuth2 client identifier.
    #[serde(default)]
    pub client_id: Option<String>,
    /// OAuth2 client secret.
    #[serde(default)]
    pub client_secret: Option<SecretString>,
    /// Configured OAuth2 callback redirect URI.
    #[serde(default)]
    pub redirect_uri: Option<String>,
}

/// Settings for Sign in with Apple (ES256 dynamic `client_secret` + OIDC `id_token`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AppleOAuthSettings {
    /// Whether Apple Sign-In is enabled.
    pub enabled: bool,
    /// Apple Services ID (used as `client_id` and expected `aud` in `id_token`).
    pub client_id: Option<String>,
    /// 10-character Apple Developer Team ID (`iss` in client_secret JWT).
    pub team_id: Option<String>,
    /// 10-character Apple Sign-In Key ID (`kid` in client_secret JWT header).
    pub key_id: Option<String>,
    /// PKCS#8 PEM encoded P-256 private key (`.p8`; `\n` escapes accepted).
    pub private_key_pem: Option<SecretString>,
    /// Configured Apple callback redirect URI (`form_post`).
    pub redirect_uri: Option<String>,
}

impl AppleOAuthSettings {
    /// Returns the P-256 private key PEM with literal `\n` escapes expanded.
    #[must_use]
    pub fn normalized_private_key_pem(&self) -> Option<SecretString> {
        self.private_key_pem
            .as_ref()
            .map(|s| SecretString::from(s.expose_secret().replace("\\n", "\n")))
    }
}

/// WebAuthn / Passkeys Relying Party settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebauthnSettings {
    /// Relying Party identifier (e.g. "localhost" or domain name).
    pub rp_id: String,
    /// Legacy single Relying Party origin (e.g. `http://localhost:8080`).
    /// Used as a single-element list when `allowed_origins` is empty.
    pub rp_origin: String,
    /// Multi-origin allow-list (TOML array or comma-separated env string).
    /// When non-empty, supersedes `rp_origin`.
    #[serde(default, deserialize_with = "deserialize_string_list")]
    pub allowed_origins: Vec<String>,
}

impl WebauthnSettings {
    /// Returns the effective list of allowed WebAuthn origins.
    ///
    /// Uses `allowed_origins` when non-empty; otherwise falls back to `[rp_origin]`
    /// for backward compatibility.
    #[must_use]
    pub fn effective_origins(&self) -> Vec<&str> {
        if self.allowed_origins.is_empty() {
            vec![self.rp_origin.as_str()]
        } else {
            self.allowed_origins.iter().map(String::as_str).collect()
        }
    }
}

impl Settings {
    /// Loads and validates configuration from the real process environment.
    ///
    /// The caller is expected to have loaded `.env` beforehand.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a source cannot be read, a required value
    /// (such as a secret) is missing, or validation fails.
    pub fn load() -> Result<Self, ConfigError> {
        Self::load_from_env(std::env::vars().collect())
    }

    /// Loads and validates configuration from an explicit environment map.
    ///
    /// # Errors
    ///
    /// See [`Settings::load`].
    pub fn load_from_env(env: HashMap<String, String>) -> Result<Self, ConfigError> {
        let env = apply_aliases(env);

        let mut builder =
            Config::builder().add_source(File::from_str(DEFAULT_CONFIG_TOML, FileFormat::Toml));

        if let Some(path) = env.get(CONFIG_FILE_ENV).filter(|p| !p.trim().is_empty()) {
            builder = builder.add_source(File::new(path, FileFormat::Toml).required(true));
        }

        builder = builder.add_source(
            Environment::with_prefix(ENV_PREFIX)
                .prefix_separator(ENV_SEPARATOR)
                .separator(ENV_SEPARATOR)
                .source(Some(env)),
        );

        let settings: Self = builder.build()?.try_deserialize()?;
        settings.validate()?;
        Ok(settings)
    }

    /// Validates cross-field and security constraints, reporting all problems.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Invalid`] listing every violated rule.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems = Vec::new();
        self.validate_server(&mut problems);
        self.validate_storage(&mut problems);
        self.validate_crypto(&mut problems);
        self.validate_auth(&mut problems);
        self.validate_mail(&mut problems);
        self.validate_integrations(&mut problems);
        self.validate_oauth(&mut problems);
        self.validate_webauthn(&mut problems);

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(problems))
        }
    }

    /// Whether the service runs in the production environment.
    #[must_use]
    pub fn is_production(&self) -> bool {
        self.server.environment == AppEnvironment::Production
    }

    /// Parsed address of the dedicated metrics listener, if configured.
    #[must_use]
    pub fn metrics_socket_addr(&self) -> Option<SocketAddr> {
        self.server
            .metrics_addr
            .as_deref()
            .and_then(|a| a.parse().ok())
    }

    /// Socket address the HTTP server binds to.
    ///
    /// # Errors
    ///
    /// Returns an error message when `server.host` is not a valid IP address.
    pub fn socket_addr(&self) -> Result<SocketAddr, String> {
        IpAddr::from_str(&self.server.host)
            .map(|ip| SocketAddr::new(ip, self.server.port))
            .map_err(|_| "server.host must be a valid IP address".to_owned())
    }
}

impl ServerSettings {
    /// Per-request timeout as a [`Duration`].
    #[must_use]
    pub const fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    /// Limits for the listeners built from these settings.
    #[must_use]
    pub const fn connection_limits(&self) -> crate::ConnectionLimits {
        crate::ConnectionLimits {
            header_read_timeout: crate::HEADER_READ_TIMEOUT,
            max_open_connections: self.max_open_connections,
        }
    }

    /// Graceful shutdown grace period as a [`Duration`].
    #[must_use]
    pub const fn shutdown_grace(&self) -> Duration {
        Duration::from_secs(self.shutdown_grace_secs)
    }

    /// Parses configured `trusted_proxy_cidrs` into [`IpNetwork`] values.
    #[must_use]
    pub fn parsed_trusted_proxy_cidrs(&self) -> Vec<IpNetwork> {
        self.trusted_proxy_cidrs
            .iter()
            .filter_map(|s| s.parse::<IpNetwork>().ok())
            .collect()
    }

    /// Returns whether OpenAPI / Scalar documentation routes should be mounted.
    #[must_use]
    pub const fn should_expose_docs(&self) -> bool {
        match self.expose_docs {
            Some(v) => v,
            None => !matches!(self.environment, AppEnvironment::Production),
        }
    }
}

/// Deserializes `crypto.previous_ed25519_public_keys` from either:
/// - a TOML sequence of `{ kid, public_key_pem }` tables,
/// - a JSON array string `[{"kid":"...","public_key_pem":"..."}]`, or
/// - a comma-separated string of `kid=pem_or_base64` pairs.
fn deserialize_previous_ed25519_keys<'de, D>(
    deserializer: D,
) -> Result<Vec<PreviousEd25519PublicKey>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct PrevKeysVisitor;

    impl<'de> serde::de::Visitor<'de> for PrevKeysVisitor {
        type Value = Vec<PreviousEd25519PublicKey>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str(
                "a sequence of { kid, public_key_pem } objects, a JSON array string, or comma-separated kid=key pairs",
            )
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                return Ok(Vec::new());
            }
            if trimmed.starts_with('[') {
                return serde_json::from_str::<Vec<PreviousEd25519PublicKey>>(trimmed)
                    .map_err(E::custom);
            }
            let mut items = Vec::new();
            for (idx, entry) in trimmed.split(',').enumerate() {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let Some((kid, key)) = entry.split_once('=') else {
                    return Err(E::custom(format!(
                        "invalid previous_ed25519_public_keys entry at index {idx}: expected 'kid=key' or JSON array"
                    )));
                };
                items.push(PreviousEd25519PublicKey {
                    kid: kid.trim().to_owned(),
                    public_key_pem: key.trim().to_owned(),
                    expires_at: None,
                });
            }
            Ok(items)
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element::<PreviousEd25519PublicKey>()? {
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_any(PrevKeysVisitor)
}

/// Deserializes either a sequence of strings or one comma-separated string.
///
/// Environment variables are always strings, while TOML files use arrays. This
/// keeps list parsing explicit instead of relying on the `config` crate's
/// `try_parsing`, which would also coerce numeric-looking secrets.
fn deserialize_string_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ListVisitor;

    impl<'de> serde::de::Visitor<'de> for ListVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a list of strings or a comma-separated string")
        }

        fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
            Ok(value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect())
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut items = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                items.push(item);
            }
            Ok(items)
        }
    }

    deserializer.deserialize_any(ListVisitor)
}

/// Copies each alias onto its canonical variable unless that is already set.
fn apply_aliases(mut env: HashMap<String, String>) -> HashMap<String, String> {
    for (alias, canonical) in ENV_ALIASES {
        if !env.contains_key(*canonical)
            && let Some(value) = env.get(*alias).cloned()
        {
            env.insert((*canonical).to_owned(), value);
        }
    }
    env
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    // Throwaway key pair generated solely for tests; never used anywhere else.
    const TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7\\n-----END PRIVATE KEY-----";
    const TEST_AES: &str = "EoX9enVeNrsuJbH6JMOBqg7qEq9/41ceeI0Q6S4lyAA=";

    fn base_env() -> HashMap<String, String> {
        HashMap::from([
            (
                "DATABASE_URL".to_owned(),
                "postgres://u:p@localhost:5432/db".to_owned(),
            ),
            ("REDIS_URL".to_owned(), "redis://localhost:6379".to_owned()),
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                TEST_PEM.to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                TEST_AES.to_owned(),
            ),
        ])
    }

    fn production_env() -> HashMap<String, String> {
        let mut env = base_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIGmqS8Rrsu1ezj6/r3jUR68wWBl0WT1xiexK/QbsuPjc\\n-----END PRIVATE KEY-----".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                "HuMTHVAWMNzc/x36rXRpA73/uCnapkiU78sPinUPZz4=".to_owned(),
            ),
            (
                "KORGAN__SERVER__METRICS_ADDR".to_owned(),
                "127.0.0.1:9100".to_owned(),
            ),
            (
                "KORGAN__AUTH__WS_GATEWAY_SECRET".to_owned(),
                "production-gateway-secret-0123".to_owned(),
            ),
            (
                "KORGAN__SERVER__ENVIRONMENT".to_owned(),
                "production".to_owned(),
            ),
            (
                "KORGAN__SERVER__PUBLIC_BASE_URL".to_owned(),
                "https://iam.example.com".to_owned(),
            ),
            (
                "KORGAN__SERVER__CORS_ALLOWED_ORIGINS".to_owned(),
                "https://app.example.com".to_owned(),
            ),
            (
                "KORGAN__AUTH__ISSUER".to_owned(),
                "https://iam.example.com".to_owned(),
            ),
            (
                "KORGAN__WEBAUTHN__RP_ID".to_owned(),
                "iam.example.com".to_owned(),
            ),
            (
                "KORGAN__WEBAUTHN__RP_ORIGIN".to_owned(),
                "https://iam.example.com".to_owned(),
            ),
            ("MAIL_PROVIDER".to_owned(), "smtp".to_owned()),
            (
                "KORGAN__MAIL__SMTP__TLS".to_owned(),
                "starttls".to_owned(),
            ),
            ("KORGAN__HIBP__FAIL_OPEN".to_owned(), "false".to_owned()),
        ]);
        env
    }

    fn problems_of(result: Result<Settings, ConfigError>) -> Vec<String> {
        match result {
            Err(ConfigError::Invalid(p)) => p,
            _ => Vec::new(),
        }
    }

    #[test]
    fn loads_defaults_with_required_secrets() -> TestResult {
        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.server.port, 8080);
        assert_eq!(settings.auth.token_delivery_mode, TokenDeliveryMode::Dual);
        assert_eq!(settings.mail.provider, MailProvider::Console);
        assert_eq!(settings.crypto.argon2_memory_kib, 19_456);
        assert!(!settings.is_production());
        Ok(())
    }

    #[test]
    fn missing_secrets_are_rejected() {
        assert!(matches!(
            Settings::load_from_env(HashMap::new()),
            Err(ConfigError::Load(_))
        ));
    }

    #[test]
    fn spec_aliases_and_generic_overrides_apply() -> TestResult {
        let mut env = base_env();
        env.extend([
            ("TOKEN_DELIVERY_MODE".to_owned(), "cookie_only".to_owned()),
            ("HIBP_ENABLED".to_owned(), "false".to_owned()),
            ("KORGAN__SERVER__PORT".to_owned(), "9090".to_owned()),
        ]);
        let settings = Settings::load_from_env(env)?;
        assert_eq!(
            settings.auth.token_delivery_mode,
            TokenDeliveryMode::CookieOnly
        );
        assert!(!settings.hibp.enabled);
        assert_eq!(settings.server.port, 9090);
        Ok(())
    }

    #[test]
    fn canonical_variable_wins_over_alias() -> TestResult {
        let mut env = base_env();
        env.extend([
            ("TOKEN_DELIVERY_MODE".to_owned(), "cookie_only".to_owned()),
            (
                "KORGAN__AUTH__TOKEN_DELIVERY_MODE".to_owned(),
                "header_only".to_owned(),
            ),
        ]);
        let settings = Settings::load_from_env(env)?;
        assert_eq!(
            settings.auth.token_delivery_mode,
            TokenDeliveryMode::HeaderOnly
        );
        Ok(())
    }

    #[test]
    fn cors_origins_parse_as_comma_separated_list() -> TestResult {
        let mut env = base_env();
        env.insert(
            "KORGAN__SERVER__CORS_ALLOWED_ORIGINS".to_owned(),
            "http://localhost:3000,https://app.example.com".to_owned(),
        );
        let settings = Settings::load_from_env(env)?;
        assert_eq!(settings.server.cors_allowed_origins.len(), 2);
        Ok(())
    }

    #[test]
    fn numeric_looking_secrets_are_not_mangled() -> TestResult {
        let mut env = base_env();
        env.extend([
            ("MAIL_PROVIDER".to_owned(), "smtp".to_owned()),
            (
                "KORGAN__MAIL__SMTP__USERNAME".to_owned(),
                "mailer".to_owned(),
            ),
            ("KORGAN__MAIL__SMTP__PASSWORD".to_owned(), "007".to_owned()),
        ]);
        let settings = Settings::load_from_env(env)?;
        let password = settings
            .mail
            .smtp
            .password
            .as_ref()
            .map(|p| p.expose_secret().to_owned());
        assert_eq!(password.as_deref(), Some("007"));
        Ok(())
    }

    #[test]
    fn weak_argon2_parameters_are_rejected() {
        let mut env = base_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ARGON2_MEMORY_KIB".to_owned(),
                "4096".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__ARGON2_ITERATIONS".to_owned(),
                "1".to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("argon2_memory_kib")));
        assert!(problems.iter().any(|p| p.contains("argon2_iterations")));
    }

    #[test]
    fn invalid_key_material_is_rejected() {
        let mut env = base_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                "not a pem".to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                "c2hvcnQ=".to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("ed25519_private_key_pem"))
        );
        assert!(problems.iter().any(|p| p.contains("aes_master_key")));
    }

    #[test]
    fn production_rejects_console_mail_and_disabled_hibp() {
        let mut env = production_env();
        env.extend([
            ("MAIL_PROVIDER".to_owned(), "console".to_owned()),
            ("HIBP_ENABLED".to_owned(), "false".to_owned()),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("mail.provider")));
        assert!(problems.iter().any(|p| p.contains("hibp.enabled")));
    }

    #[test]
    fn production_rejects_publicly_known_test_keys() {
        let mut env = production_env();
        env.extend([
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
                TEST_PEM.to_owned(),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
                TEST_AES.to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("ed25519_private_key_pem") && p.contains("test key"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("aes_master_key") && p.contains("test key"))
        );
    }

    #[test]
    fn production_requires_dedicated_metrics_listener() {
        let mut env = production_env();
        env.remove("KORGAN__SERVER__METRICS_ADDR");
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("metrics_addr")));
    }

    #[test]
    fn production_requires_https() {
        let mut env = production_env();
        env.insert(
            "KORGAN__SERVER__PUBLIC_BASE_URL".to_owned(),
            "http://iam.example.com".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("public_base_url")));
    }

    #[test]
    fn lifetimes_that_could_overflow_calendar_arithmetic_are_rejected() {
        for (key, value) in [
            ("KORGAN__AUTH__ACCOUNT_DELETION_GRACE_DAYS", "4294967295"),
            (
                "KORGAN__AUTH__REFRESH_TOKEN_TTL_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__AUTH__LOCKOUT_DURATION_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__AUTH__PASSWORD_RESET_TTL_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__SERVER__SHUTDOWN_GRACE_SECS",
                "18446744073709551615",
            ),
            (
                "KORGAN__SERVER__REQUEST_TIMEOUT_SECS",
                "18446744073709551615",
            ),
        ] {
            let mut env = base_env();
            env.insert(key.to_owned(), value.to_owned());
            let problems = problems_of(Settings::load_from_env(env));
            assert!(
                problems.iter().any(|p| p.contains("must not exceed")),
                "{key}={value} must be rejected, got {problems:?}"
            );
        }
    }

    #[test]
    fn zero_concurrency_cap_is_rejected_and_default_is_generous() -> TestResult {
        let mut env = base_env();
        env.insert(
            "KORGAN__SERVER__MAX_CONCURRENT_REQUESTS".to_owned(),
            "0".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(env));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("max_concurrent_requests"))
        );

        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.server.max_concurrent_requests, 4096);
        Ok(())
    }

    #[test]
    fn production_rejects_hibp_fail_open() -> TestResult {
        Settings::load_from_env(production_env())?;

        let mut env = production_env();
        env.insert("KORGAN__HIBP__FAIL_OPEN".to_owned(), "true".to_owned());
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("hibp.fail_open")));

        // Development keeps the permissive default.
        Settings::load_from_env(base_env())?;
        Ok(())
    }

    #[test]
    fn failed_login_threshold_must_fit_the_persisted_counter() -> TestResult {
        let mut at_limit = base_env();
        at_limit.insert(
            "KORGAN__AUTH__MAX_FAILED_LOGIN_ATTEMPTS".to_owned(),
            "32767".to_owned(),
        );
        Settings::load_from_env(at_limit)?;

        let mut over = base_env();
        over.insert(
            "KORGAN__AUTH__MAX_FAILED_LOGIN_ATTEMPTS".to_owned(),
            "32768".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(over));
        assert!(
            problems
                .iter()
                .any(|p| p.contains("max_failed_login_attempts"))
        );
        Ok(())
    }

    #[test]
    fn production_requires_a_ws_gateway_secret() {
        let mut env = production_env();
        env.remove("KORGAN__AUTH__WS_GATEWAY_SECRET");
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("ws_gateway_secret")));

        let mut short = production_env();
        short.insert(
            "KORGAN__AUTH__WS_GATEWAY_SECRET".to_owned(),
            "short".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(short));
        assert!(problems.iter().any(|p| p.contains("at least 16")));
    }

    #[test]
    fn valid_production_configuration_is_accepted() -> TestResult {
        let settings = Settings::load_from_env(production_env())?;
        assert!(settings.is_production());
        Ok(())
    }

    /// KRG-SEC-40: `prefer`, the `PostgreSQL` driver's default, silently falls back to plain
    /// text, so production has to ask for TLS explicitly unless the server is local.
    #[test]
    fn sec_40_production_requires_tls_to_remote_stores() -> TestResult {
        let load = |extra: &[(&str, &str)]| {
            let mut env = production_env();
            for (key, value) in extra {
                env.insert((*key).to_owned(), (*value).to_owned());
            }
            Settings::load_from_env(env)
        };

        for url in [
            "postgres://u:p@db.internal:5432/db",
            "postgres://u:p@db.internal/db?sslmode=prefer",
            "postgres://u:p@localhost.evil.example/db",
            "postgres://u:p@localhost/db?host=db.internal",
            "postgres://u:p@10.0.0.5/db?sslmode=disable",
        ] {
            let problems = problems_of(load(&[("DATABASE_URL", url)]));
            assert!(
                problems.iter().any(|p| p.contains("database must be")),
                "{url}: {problems:?}"
            );
            assert!(problems.iter().all(|p| !p.contains("u:p")));
        }
        for url in [
            "postgres://u:p@db.internal/db?sslmode=require",
            "postgres://u:p@db.internal/db?sslmode=verify-full",
            "postgres://u:p@127.0.0.1/db",
            "postgres://u:p@[::1]/db",
            "postgres://u:p@%2Fvar%2Frun%2Fpostgresql/db",
        ] {
            assert!(load(&[("DATABASE_URL", url)]).is_ok(), "{url}");
        }

        let problems = problems_of(load(&[("REDIS_URL", "redis://:p@cache.internal:6379")]));
        assert!(problems.iter().any(|p| p.contains("redis must be")));
        for url in ["rediss://:p@cache.internal:6379", "redis://[::1]:6379"] {
            assert!(load(&[("REDIS_URL", url)]).is_ok(), "{url}");
        }

        // The opt-out is explicit and stays visible for the start-up warning.
        let settings = load(&[
            ("DATABASE_URL", "postgres://u:p@db.internal/db"),
            ("KORGAN__DATABASE__ALLOW_INSECURE_TRANSPORT", "true"),
        ])?;
        assert_eq!(settings.insecure_transports(), ["database"]);

        // Development is not affected.
        let mut env = base_env();
        env.insert("REDIS_URL".to_owned(), "redis://cache:6379".to_owned());
        assert!(
            Settings::load_from_env(env)?
                .insecure_transports()
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn session_lifetime_and_connection_cap_are_validated() -> TestResult {
        let defaults = Settings::load_from_env(base_env())?;
        assert_eq!(
            defaults.auth.session_max_lifetime(),
            chrono::Duration::days(90)
        );
        assert_eq!(
            defaults.server.connection_limits(),
            crate::ConnectionLimits::default()
        );

        for (key, value, field) in [
            (
                "KORGAN__AUTH__SESSION_MAX_LIFETIME_SECS",
                "60",
                "session_max_lifetime_secs",
            ),
            (
                "KORGAN__AUTH__SESSION_MAX_LIFETIME_SECS",
                "999999999999",
                "session_max_lifetime_secs",
            ),
            (
                "KORGAN__SERVER__MAX_OPEN_CONNECTIONS",
                "0",
                "max_open_connections",
            ),
        ] {
            let mut env = base_env();
            env.insert(key.to_owned(), value.to_owned());
            let problems = problems_of(Settings::load_from_env(env));
            assert!(problems.iter().any(|p| p.contains(field)), "{problems:?}");
        }
        Ok(())
    }

    #[test]
    fn wildcard_cors_is_rejected() {
        let mut env = base_env();
        env.insert(
            "KORGAN__SERVER__CORS_ALLOWED_ORIGINS".to_owned(),
            "*".to_owned(),
        );
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("cors_allowed_origins")));
    }

    #[test]
    fn smtp_requires_complete_credentials() {
        let mut env = base_env();
        env.extend([
            ("MAIL_PROVIDER".to_owned(), "smtp".to_owned()),
            (
                "KORGAN__MAIL__SMTP__USERNAME".to_owned(),
                "only-user".to_owned(),
            ),
        ]);
        let problems = problems_of(Settings::load_from_env(env));
        assert!(problems.iter().any(|p| p.contains("mail.smtp.username")));
    }

    #[test]
    fn debug_output_never_contains_secrets() -> TestResult {
        let settings = Settings::load_from_env(base_env())?;
        let rendered = format!("{settings:?}");
        assert!(!rendered.contains("u:p@localhost"));
        assert!(!rendered.contains(TEST_AES));
        assert!(!rendered.contains("MC4CAQAwBQYDK2VwBCIE"));
        Ok(())
    }

    #[test]
    fn socket_addr_is_derived_from_host_and_port() -> TestResult {
        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.socket_addr()?, "0.0.0.0:8080".parse()?);
        Ok(())
    }

    #[test]
    fn worker_defaults_match_previous_hardcoded_values() -> Result<(), ConfigError> {
        let settings = Settings::load_from_env(base_env())?;
        assert_eq!(settings.workers.event_queue_capacity, 1024);
        assert_eq!(settings.workers.gc_interval(), Duration::from_secs(3_600));
        assert_eq!(settings.workers.gc_batch_size, 500);
        assert_eq!(
            settings.workers.unverified_retention(),
            Duration::from_secs(7 * 24 * 3_600)
        );
        assert_eq!(settings.workers.shutdown_drain(), Duration::from_secs(10));
        assert_eq!(settings.database.statement_timeout_secs, 15);
        Ok(())
    }

    #[test]
    fn worker_settings_are_overridable_and_validated() -> Result<(), ConfigError> {
        let mut env = base_env();
        env.insert(
            "KORGAN__WORKERS__EVENT_QUEUE_CAPACITY".to_owned(),
            "4096".to_owned(),
        );
        let settings = Settings::load_from_env(env)?;
        assert_eq!(settings.workers.event_queue_capacity, 4096);

        let mut env = base_env();
        env.insert(
            "KORGAN__WORKERS__EVENT_QUEUE_CAPACITY".to_owned(),
            "0".to_owned(),
        );
        env.insert(
            "KORGAN__WORKERS__GC_INTERVAL_SECS".to_owned(),
            "0".to_owned(),
        );
        let Err(ConfigError::Invalid(problems)) = Settings::load_from_env(env) else {
            return Err(ConfigError::Invalid(vec![
                "expected validation failure".to_owned(),
            ]));
        };
        assert!(
            problems
                .iter()
                .any(|p| p.contains("workers.event_queue_capacity"))
        );
        assert!(
            problems
                .iter()
                .any(|p| p.contains("workers.gc_interval_secs"))
        );
        Ok(())
    }
}

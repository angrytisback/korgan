//! Authentication HTTP handlers.
//!
//! * `POST /api/v1/auth/register` - user account registration
//! * `POST /api/v1/auth/login` - credential verification and session initiation
//! * `POST /api/v1/auth/mfa/verify` - exchange MFA challenge ticket + TOTP for tokens
//! * `POST /api/v1/auth/refresh` - refresh token rotation
//! * `POST /api/v1/auth/verify-email` - e-mail verification token consumption
//! * `POST /api/v1/auth/logout` - session revocation and cookie clearing

use axum::Json;
use axum::extract::State;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use cookie::time::Duration as CookieDuration;
use http::StatusCode;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::adapters::inbound::http::error::{ApiError, ErrorKind, FieldError, ProblemDetails};
use crate::adapters::inbound::http::extractors::{AuthUser, ClientMetadata, ClientType};
use crate::adapters::inbound::http::state::AppState;
use crate::application::dto::{
    AuthTokensResult, LoginCommand, LoginOutcome, MfaChallengeResult, RefreshTokenCommand,
    RegisterCommand, RevokeSessionCommand, VerifyEmailCommand, VerifyMfaLoginCommand,
};
use crate::config::TokenDeliveryMode;

/// Registration request payload.
#[derive(Clone, Deserialize, ToSchema)]
pub struct RegisterRequest {
    /// Canonical account e-mail address.
    #[schema(example = "user@example.com")]
    pub email: String,

    /// Candidate password (minimum 8 characters).
    #[schema(example = "P@ssw0rd123!")]
    pub password: String,

    /// Optional alphanumeric username.
    #[schema(example = "johndoe")]
    pub username: Option<String>,
}

impl std::fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("username", &self.username)
            .finish()
    }
}

/// Registration response payload, identical for new and already registered addresses.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct RegisterResponse {
    /// Canonical e-mail address.
    #[schema(example = "user@example.com")]
    pub email: String,

    /// Status a newly registered account has.
    #[schema(example = "unverified")]
    pub status: String,

    /// Whether e-mail confirmation is required.
    #[schema(example = true)]
    pub verification_required: bool,
}

/// Login request payload.
#[derive(Clone, Deserialize, ToSchema)]
pub struct LoginRequest {
    /// Account e-mail address.
    #[schema(example = "user@example.com")]
    pub email: String,

    /// Plaintext candidate password.
    #[schema(example = "P@ssw0rd123!")]
    pub password: String,

    /// Optional client device description.
    #[schema(example = "Safari on macOS")]
    pub device_name: Option<String>,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("device_name", &self.device_name)
            .finish()
    }
}

/// Token bundle issued upon successful authentication.
///
/// When cookie delivery is active (Web clients in `dual` mode, or all clients in
/// `cookie_only` mode), `access_token` and `refresh_token` are omitted from the
/// JSON response body and delivered exclusively via `__Host-` `HttpOnly` cookies
/// so browser JavaScript can never read them.
#[derive(Clone, Serialize, ToSchema)]
pub struct AuthTokensResponse {
    /// RFC 9068 `EdDSA` Access Token JWT (omitted in cookie delivery mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "eyJhbGciOiJFZERTQSI...")]
    pub access_token: Option<String>,

    /// High-entropy `Base64URL` opaque refresh token (omitted in cookie delivery mode).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(example = "c1a2b3c4d5e6f...")]
    pub refresh_token: Option<String>,

    /// `OAuth2` token type, always "Bearer".
    #[schema(example = "Bearer")]
    pub token_type: &'static str,

    /// Access token validity duration in seconds.
    #[schema(example = 900)]
    pub expires_in: i64,

    /// Session identifier tied to these tokens.
    #[schema(example = "0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f")]
    pub session_id: String,
}

impl std::fmt::Debug for AuthTokensResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthTokensResponse")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("session_id", &self.session_id)
            .finish()
    }
}

impl AuthTokensResponse {
    /// Builds a JSON response payload, stripping raw tokens when `cookie_mode` is `true`.
    #[inline]
    #[must_use]
    pub fn from_result(mut res: AuthTokensResult, cookie_mode: bool) -> Self {
        Self {
            access_token: (!cookie_mode).then_some(std::mem::take(&mut res.access_token)),
            refresh_token: (!cookie_mode).then_some(std::mem::take(&mut res.refresh_token)),
            token_type: res.token_type,
            expires_in: res.expires_in,
            session_id: res.session_id.to_string(),
        }
    }
}

impl From<AuthTokensResult> for AuthTokensResponse {
    #[inline]
    fn from(res: AuthTokensResult) -> Self {
        Self::from_result(res, false)
    }
}

/// Secondary factor challenge ticket issued when MFA is enabled.
#[derive(Clone, Serialize, ToSchema)]
pub struct MfaChallengeResponse {
    /// Ephemeral ticket required to complete MFA verification.
    #[schema(example = "mfa_ticket_abc123...")]
    pub mfa_ticket: String,

    /// Lifetime of ticket in seconds.
    #[schema(example = 300)]
    pub expires_in_secs: u64,
}

impl std::fmt::Debug for MfaChallengeResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaChallengeResponse")
            .field("mfa_ticket", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

impl From<MfaChallengeResult> for MfaChallengeResponse {
    #[inline]
    fn from(mut res: MfaChallengeResult) -> Self {
        Self {
            mfa_ticket: std::mem::take(&mut res.mfa_ticket),
            expires_in_secs: res.expires_in_secs,
        }
    }
}

/// Unified login response (either tokens or MFA challenge).
#[derive(Debug, Clone, Serialize, ToSchema)]
#[serde(untagged)]
pub enum LoginResponse {
    /// Successfully authenticated; tokens issued.
    Authenticated(AuthTokensResponse),
    /// Multi-factor authentication challenged.
    MfaRequired(MfaChallengeResponse),
}

/// MFA verification request payload.
#[derive(Clone, Deserialize, ToSchema)]
pub struct VerifyMfaRequest {
    /// Ephemeral challenge ticket from initial login.
    #[schema(example = "mfa_ticket_abc123...")]
    pub mfa_ticket: String,

    /// 6-digit TOTP code or 8-character backup code.
    #[schema(example = "123456")]
    pub code: String,

    /// Optional device description.
    #[schema(example = "Safari on macOS")]
    pub device_name: Option<String>,
}

impl std::fmt::Debug for VerifyMfaRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyMfaRequest")
            .field("mfa_ticket", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("device_name", &self.device_name)
            .finish()
    }
}

/// Refresh token request payload.
#[derive(Clone, Deserialize, Default, ToSchema)]
pub struct RefreshTokenRequest {
    /// Refresh token string. Optional if delivered via HTTP-only cookie.
    #[schema(example = "c1a2b3c4d5e6f...")]
    #[serde(alias = "token")]
    pub refresh_token: Option<String>,
}

impl std::fmt::Debug for RefreshTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshTokenRequest")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Email verification request payload.
#[derive(Clone, Deserialize, ToSchema)]
pub struct VerifyEmailRequest {
    /// Opaque verification token from email.
    #[schema(example = "verify_token_123...")]
    pub token: String,
}

impl std::fmt::Debug for VerifyEmailRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyEmailRequest")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Generic message response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MessageResponse {
    /// Descriptive status message.
    #[schema(example = "Operation completed successfully.")]
    pub message: String,
}

impl MessageResponse {
    /// Creates a new message response.
    #[inline]
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// Registers a new user account.
///
/// # Errors
///
/// Returns [`ApiError`] when the username is taken, on validation failure, rate-limit
/// exceeded, or internal error. A taken e-mail address is not an error: see
/// [`RegisterUserUseCase`](crate::application::use_cases::RegisterUserUseCase).
#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    tag = "Auth",
    operation_id = "auth_register",
    request_body = RegisterRequest,
    responses(
        (status = 201, description = "Registration accepted; further steps are sent by e-mail. The answer is the same when the address already has an account", body = RegisterResponse),
        (status = 409, description = "Username already exists", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn register(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    Json(body): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), ApiError> {
    let cmd = RegisterCommand {
        email: body.email,
        password: body.password,
        username: body.username,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    let res = state.register_use_case.execute(cmd).await?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            email: res.email,
            status: res.status.to_string(),
            verification_required: res.verification_required,
        }),
    ))
}

/// Authenticates a user with primary credentials.
///
/// # Errors
///
/// Returns [`ApiError`] on refused credentials, validation failure, rate-limit exceeded, or
/// internal error.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    tag = "Auth",
    operation_id = "auth_login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Authentication successful or MFA challenged", body = LoginResponse),
        (status = 401, description = "Credentials refused. Unknown, locked, unverified and suspended accounts are not distinguished", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn login(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    jar: CookieJar,
    Json(body): Json<LoginRequest>,
) -> Result<(CookieJar, Json<LoginResponse>), ApiError> {
    let cmd = LoginCommand {
        email: body.email,
        password: body.password,
        ip_address: metadata.ip,
        user_agent: metadata.user_agent,
        device_name: body.device_name.or(metadata.device_name),
        request_id: metadata.request_id,
    };

    let outcome = state.login_use_case.execute(cmd).await?;

    match outcome {
        LoginOutcome::Authenticated(tokens) => {
            let (updated_jar, response) =
                deliver_auth_tokens(jar, tokens, metadata.client_type, &state);
            Ok((updated_jar, Json(LoginResponse::Authenticated(response))))
        }
        LoginOutcome::MfaRequired(challenge) => {
            Ok((jar, Json(LoginResponse::MfaRequired(challenge.into()))))
        }
    }
}

/// Completes authentication when Multi-Factor Authentication is challenged.
///
/// # Errors
///
/// Returns [`ApiError`] on invalid code or expired MFA ticket, validation
/// failure, rate-limit exceeded, or internal error.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/verify",
    tag = "Auth",
    operation_id = "auth_mfa_verify",
    request_body = VerifyMfaRequest,
    responses(
        (status = 200, description = "MFA verified; tokens issued", body = AuthTokensResponse),
        (status = 401, description = "Invalid code or expired MFA ticket", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn verify_mfa(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    jar: CookieJar,
    Json(body): Json<VerifyMfaRequest>,
) -> Result<(CookieJar, Json<AuthTokensResponse>), ApiError> {
    let cmd = VerifyMfaLoginCommand {
        mfa_ticket: body.mfa_ticket,
        code: body.code,
        ip_address: metadata.ip,
        user_agent: metadata.user_agent,
        device_name: body.device_name.or(metadata.device_name),
        request_id: metadata.request_id,
    };

    let tokens = state.verify_mfa_login_use_case.execute(cmd).await?;
    let (updated_jar, response) = deliver_auth_tokens(jar, tokens, metadata.client_type, &state);
    Ok((updated_jar, Json(response)))
}

/// Rotates an existing refresh token and issues a fresh token pair.
///
/// # Errors
///
/// Returns [`ApiError`] on invalid/replayed token, forbidden channel token
/// submission, validation failure, rate-limit exceeded, or internal error.
#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    tag = "Auth",
    operation_id = "auth_refresh",
    request_body = Option<RefreshTokenRequest>,
    responses(
        (status = 200, description = "Tokens rotated successfully", body = AuthTokensResponse),
        (status = 401, description = "Invalid token or replay attack detected", body = ProblemDetails),
        (status = 403, description = "Forbidden channel token submission", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn refresh(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    jar: CookieJar,
    body: Option<Json<RefreshTokenRequest>>,
) -> Result<(CookieJar, Json<AuthTokensResponse>), ApiError> {
    let token_from_body = body
        .and_then(|b| b.0.refresh_token)
        .filter(|t| !t.trim().is_empty());
    let token_from_cookie = jar
        .get("__Host-refresh_token")
        .map(|c| c.value().to_owned())
        .filter(|t| !t.trim().is_empty());

    // 1. Ambiguous Token Injection: Reject if present in both channels
    if token_from_body.is_some() && token_from_cookie.is_some() {
        return Err(
            ApiError::new(ErrorKind::ValidationFailed).with_errors(vec![FieldError {
                field: "refresh_token".to_owned(),
                reason: "ambiguous token: token provided in both cookie and JSON body".to_owned(),
            }]),
        );
    }

    // 2. Dual-Mode Strict Channel Separation
    let expect_cookie = uses_cookie_delivery(metadata.client_type, &state);
    let raw_token = if expect_cookie {
        if token_from_body.is_some() {
            return Err(
                ApiError::new(ErrorKind::ValidationFailed).with_errors(vec![FieldError {
                    field: "refresh_token".to_owned(),
                    reason: "web clients must supply refresh token in cookie only".to_owned(),
                }]),
            );
        }
        token_from_cookie.ok_or_else(|| {
            ApiError::new(ErrorKind::ValidationFailed).with_errors(vec![FieldError {
                field: "refresh_token".to_owned(),
                reason: "refresh token cookie missing".to_owned(),
            }])
        })?
    } else {
        // Mobile or CLI client
        if token_from_cookie.is_some() {
            return Err(ApiError::new(ErrorKind::Forbidden)
                .with_detail("mobile and CLI clients must not supply tokens via cookies"));
        }
        token_from_body.ok_or_else(|| {
            ApiError::new(ErrorKind::ValidationFailed).with_errors(vec![FieldError {
                field: "refresh_token".to_owned(),
                reason: "refresh token required in request body".to_owned(),
            }])
        })?
    };

    let cmd = RefreshTokenCommand {
        refresh_token: raw_token,
        ip_address: metadata.ip,
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    let tokens = state.refresh_session_use_case.execute(cmd).await?;
    let (updated_jar, response) = deliver_auth_tokens(jar, tokens, metadata.client_type, &state);
    Ok((updated_jar, Json(response)))
}

/// Verifies user's e-mail address via token link.
///
/// # Errors
///
/// Returns [`ApiError`] on invalid or expired verification token, validation
/// failure, rate-limit exceeded, or internal error.
#[utoipa::path(
    post,
    path = "/api/v1/auth/verify-email",
    tag = "Auth",
    operation_id = "auth_verify_email",
    request_body = VerifyEmailRequest,
    responses(
        (status = 200, description = "Email verified successfully", body = MessageResponse),
        (status = 401, description = "Invalid or expired verification token", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn verify_email(
    State(state): State<AppState>,
    metadata: ClientMetadata,
    Json(body): Json<VerifyEmailRequest>,
) -> Result<Json<MessageResponse>, ApiError> {
    let cmd = VerifyEmailCommand {
        token: body.token,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    state.verify_email_use_case.execute(cmd).await?;

    Ok(Json(MessageResponse::new(
        "Email address verified successfully. You may now log in.",
    )))
}

/// Logs out the user by revoking the current session and clearing cookies.
///
/// # Errors
///
/// Returns [`ApiError`] on unauthenticated/invalid session, forbidden channel
/// token submission, validation failure, rate-limit exceeded, or internal error.
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    tag = "Auth",
    operation_id = "auth_logout",
    security(("BearerAuth" = [])),
    request_body = Option<RefreshTokenRequest>,
    responses(
        (status = 204, description = "Session revoked and cookies cleared"),
        (status = 401, description = "Unauthenticated or invalid session", body = ProblemDetails),
        (status = 403, description = "Forbidden channel token submission", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    auth_user: AuthUser,
    metadata: ClientMetadata,
    jar: CookieJar,
    body: Option<Json<RefreshTokenRequest>>,
) -> Result<(CookieJar, StatusCode), ApiError> {
    let has_body_token = body
        .and_then(|b| b.0.refresh_token)
        .is_some_and(|t| !t.trim().is_empty());
    let has_cookie_token = jar
        .get("__Host-refresh_token")
        .or_else(|| jar.get("__Host-access_token"))
        .is_some_and(|c| !c.value().trim().is_empty());

    // 1. Ambiguous token injection: reject if token supplied in both cookie and JSON body
    if has_body_token && has_cookie_token {
        return Err(
            ApiError::new(ErrorKind::ValidationFailed).with_errors(vec![FieldError {
                field: "token".to_owned(),
                reason: "ambiguous token: token provided in both cookie and JSON body".to_owned(),
            }]),
        );
    }

    // 2. Strict channel separation
    let expect_cookie = uses_cookie_delivery(metadata.client_type, &state);
    if expect_cookie {
        if has_body_token {
            return Err(
                ApiError::new(ErrorKind::ValidationFailed).with_errors(vec![FieldError {
                    field: "token".to_owned(),
                    reason: "web clients must not supply tokens in JSON body".to_owned(),
                }]),
            );
        }
    } else if has_cookie_token {
        return Err(ApiError::new(ErrorKind::Forbidden)
            .with_detail("mobile and CLI clients must not supply tokens via cookies"));
    }

    let cmd = RevokeSessionCommand {
        user_id: auth_user.user_id,
        session_id: auth_user.session_id,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    state.revoke_session_use_case.execute(cmd).await?;

    let updated_jar = if expect_cookie {
        clear_auth_cookies(jar)
    } else {
        jar
    };

    Ok((updated_jar, StatusCode::NO_CONTENT))
}

/// Returns `true` when tokens must be delivered via `__Host-` `HttpOnly` cookies
/// (and stripped from the JSON body) based on client type and server delivery policy.
#[inline]
pub(crate) fn uses_cookie_delivery(client_type: ClientType, state: &AppState) -> bool {
    match state.settings.auth.token_delivery_mode {
        TokenDeliveryMode::CookieOnly => true,
        TokenDeliveryMode::HeaderOnly => false,
        TokenDeliveryMode::Dual => client_type.is_web(),
    }
}

/// Delivers authentication tokens strictly according to the active channel:
/// - Cookie channel (`web` in `dual` mode, or `cookie_only`): sets `__Host-`
///   `HttpOnly; Secure; SameSite=Strict` cookies and omits raw tokens from JSON.
/// - Header/JSON channel (`mobile`/`cli` in `dual` mode, or `header_only`):
///   returns raw tokens in the JSON body without setting auth cookies.
pub(crate) fn deliver_auth_tokens(
    jar: CookieJar,
    tokens: AuthTokensResult,
    client_type: ClientType,
    state: &AppState,
) -> (CookieJar, AuthTokensResponse) {
    let cookie_mode = uses_cookie_delivery(client_type, state);
    let updated_jar = if cookie_mode {
        attach_auth_cookies(jar, &tokens, state)
    } else {
        jar
    };
    let response = AuthTokensResponse::from_result(tokens, cookie_mode);
    (updated_jar, response)
}

/// Helper to attach `HttpOnly; Secure; SameSite=Strict` cookies for web clients.
pub(crate) fn attach_auth_cookies(
    mut jar: CookieJar,
    tokens: &AuthTokensResult,
    state: &AppState,
) -> CookieJar {
    jar = jar.add(build_host_cookie(
        "__Host-access_token",
        tokens.access_token.clone(),
        state.settings.auth.access_token_ttl_secs,
    ));
    jar = jar.add(build_host_cookie(
        "__Host-refresh_token",
        tokens.refresh_token.clone(),
        state.settings.auth.refresh_token_ttl_secs,
    ));
    jar
}

/// Helper to clear auth cookies upon logout.
fn clear_auth_cookies(mut jar: CookieJar) -> CookieJar {
    jar = jar.add(build_host_cookie("__Host-access_token", String::new(), 0));
    jar = jar.add(build_host_cookie("__Host-refresh_token", String::new(), 0));
    jar
}

/// Builds an RFC 6265bis `__Host-` cookie: `Secure`, `Path=/`, **no** `Domain`
/// attribute, `HttpOnly`, `SameSite=Strict`.
fn build_host_cookie<'a>(name: &'static str, value: String, max_age_secs: u64) -> Cookie<'a> {
    Cookie::build((name, value))
        .path("/")
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .max_age(CookieDuration::seconds(
            i64::try_from(max_age_secs).unwrap_or(i64::MAX),
        ))
        .build()
}

/// WebSocket ticket issuance response.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct WsTicketResponse {
    /// 32-byte `Base64URL` ephemeral ticket.
    #[schema(example = "dGhpcy1pcy1hLXNhbXBsZS1iYXNlNjQtdXJsLXNlY3JldA")]
    pub ticket: String,
    /// Lifetime of ticket in seconds.
    #[schema(example = 15)]
    #[serde(default = "default_ws_ticket_ttl")]
    pub expires_in: u64,
}

impl std::fmt::Debug for WsTicketResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsTicketResponse")
            .field("ticket", &"[REDACTED]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

#[inline]
const fn default_ws_ticket_ttl() -> u64 {
    15
}

/// WebSocket ticket verification request.
#[derive(Clone, Deserialize, ToSchema)]
pub struct VerifyWsTicketRequest {
    /// Opaque ticket to verify and consume.
    #[schema(example = "dGhpcy1pcy1hLXNhbXBsZS1iYXNlNjQtdXJsLXNlY3JldA")]
    pub ticket: String,
}

impl std::fmt::Debug for VerifyWsTicketRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyWsTicketRequest")
            .field("ticket", &"[REDACTED]")
            .finish()
    }
}

/// WebSocket ticket verification response payload.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VerifyWsTicketResponse {
    /// Subject user identifier (`UUIDv7` string).
    #[schema(example = "0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f")]
    pub sub: String,
    /// Associated session identifier (`UUIDv7` string).
    #[schema(example = "0192a8f0-7c1b-7000-8000-9a8b7c6d5e4f")]
    pub sid: String,
    /// Assigned authorization role.
    #[schema(example = "user")]
    pub role: String,
}

impl From<crate::ports::cache::WsTicketPayload> for VerifyWsTicketResponse {
    #[inline]
    fn from(p: crate::ports::cache::WsTicketPayload) -> Self {
        Self {
            sub: p.sub,
            sid: p.sid,
            role: p.role,
        }
    }
}

/// Issues a short-lived (15s) single-use WebSocket/WebRTC ticket for the authenticated session.
///
/// # Errors
///
/// Returns [`ApiError`] on authentication, inactive/forbidden account, or
/// internal cache failures.
#[utoipa::path(
    post,
    path = "/api/v1/auth/ws-ticket",
    tag = "Authentication",
    security(("BearerAuth" = [])),
    responses(
        (status = 200, description = "WebSocket ephemeral ticket successfully issued", body = WsTicketResponse),
        (status = 401, description = "Unauthenticated or invalid access token", body = ProblemDetails),
        (status = 403, description = "Account not active or forbidden", body = ProblemDetails),
    )
)]
pub async fn issue_ws_ticket(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> Result<Json<WsTicketResponse>, ApiError> {
    let result = state
        .issue_ws_ticket_use_case
        .execute(
            auth_user.user_id,
            auth_user.session_id,
            auth_user.role.as_str().to_string(),
        )
        .await?;

    Ok(Json(WsTicketResponse {
        ticket: result.ticket,
        expires_in: result.expires_in,
    }))
}

/// Verifies and atomically consumes a single-use WebSocket ticket (internal endpoint for realtime gateways).
///
/// # Errors
///
/// Returns [`ApiError`] if the ticket is invalid, expired, already consumed,
/// its associated session is revoked, or an internal error occurs.
#[utoipa::path(
    post,
    path = "/api/v1/auth/ws-ticket/verify",
    tag = "Authentication",
    request_body = VerifyWsTicketRequest,
    params(
        ("X-Gateway-Secret" = Option<String>, Header, description = "Shared secret `auth.ws_gateway_secret`; required when that is set (always in production)")
    ),
    responses(
        (status = 200, description = "Ticket successfully verified and consumed", body = VerifyWsTicketResponse),
        (status = 401, description = "Gateway secret missing/invalid (when configured), or ticket is invalid, expired, already consumed, or session revoked", body = ProblemDetails),
    )
)]
pub async fn verify_ws_ticket(
    State(state): State<AppState>,
    headers: http::HeaderMap,
    Json(req): Json<VerifyWsTicketRequest>,
) -> Result<Json<VerifyWsTicketResponse>, ApiError> {
    // When a gateway secret is configured the endpoint is internal: authenticate the
    // caller *before* touching the ticket so an outsider can neither read nor burn it.
    if let Some(expected) = state.settings.auth.ws_gateway_secret.as_ref() {
        use sha2::{Digest, Sha256};

        let expected_digest = Sha256::digest(expected.expose_secret().as_bytes());
        let presented_opt = headers
            .get("x-gateway-secret")
            .map(http::HeaderValue::as_bytes);
        let presented_digest = Sha256::digest(presented_opt.unwrap_or_default());
        let authorised = presented_opt.is_some()
            && bool::from(subtle::ConstantTimeEq::ct_eq(
                presented_digest.as_slice(),
                expected_digest.as_slice(),
            ));
        if !authorised {
            return Err(crate::application::error::AppError::Unauthenticated.into());
        }
    }

    let payload = state.verify_ws_ticket_use_case.execute(&req.ticket).await?;
    Ok(Json(payload.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec_krg_sec_24_auth_dtos_redact_secrets_in_debug() {
        let mfa_resp = MfaChallengeResponse {
            mfa_ticket: "secret-mfa-ticket-xyz".to_string(),
            expires_in_secs: 300,
        };
        let mfa_req = VerifyMfaRequest {
            mfa_ticket: "secret-mfa-ticket-xyz".to_string(),
            code: "654321".to_string(),
            device_name: Some("Laptop".to_string()),
        };
        let email_req = VerifyEmailRequest {
            token: "secret-email-token-xyz".to_string(),
        };
        let ws_req = VerifyWsTicketRequest {
            ticket: "secret-ws-ticket-xyz".to_string(),
        };

        assert!(!format!("{mfa_resp:?}").contains("secret-mfa-ticket-xyz"));
        assert!(!format!("{mfa_req:?}").contains("secret-mfa-ticket-xyz"));
        assert!(!format!("{mfa_req:?}").contains("654321"));
        assert!(!format!("{email_req:?}").contains("secret-email-token-xyz"));
        assert!(!format!("{ws_req:?}").contains("secret-ws-ticket-xyz"));
    }

    /// KRG-SEC-32: variants missed by KRG-SEC-24.
    #[test]
    fn sec_32_token_bearing_payloads_redact_secrets_in_debug() {
        let refresh = RefreshTokenRequest {
            refresh_token: Some("secret-refresh-xyz".to_owned()),
        };
        let ws_resp = WsTicketResponse {
            ticket: "secret-ws-ticket-xyz".to_owned(),
            expires_in: 15,
        };
        let ws_result = crate::application::use_cases::auth::issue_ws_ticket::WsTicketResult {
            ticket: "secret-ws-ticket-xyz".to_owned(),
            expires_in: 15,
        };
        for debug in [
            format!("{refresh:?}"),
            format!("{ws_resp:?}"),
            format!("{ws_result:?}"),
        ] {
            assert!(!debug.contains("secret-"), "{debug}");
        }
    }
}

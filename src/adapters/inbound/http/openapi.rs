//! `OpenAPI` 3.1 document and embedded Scalar UI.
//!
//! * `GET /openapi.json` & `GET /api-docs/openapi.json` - machine-readable specification
//! * `GET /docs` - interactive Scalar documentation

use axum::routing::get;
use axum::{Json, Router};
use utoipa::openapi::path::Operation;
use utoipa::openapi::security::{
    ApiKey, ApiKeyValue, HttpAuthScheme, HttpBuilder, SecurityRequirement, SecurityScheme,
};
use utoipa::openapi::{ContentBuilder, Ref, RefOr, Response, ResponseBuilder};
use utoipa::{Modify, OpenApi};
use utoipa_scalar::{Scalar, Servable};

use super::error::{FieldError, PROBLEM_JSON, ProblemDetails};
use super::handlers::admin::{
    self, AdminUserItemResponse, BanUserRequest, BanUserResponse, PaginatedUsersResponse,
    UnbanUserResponse,
};
use super::handlers::auth::{
    self, AuthTokensResponse, LoginRequest, LoginResponse, MessageResponse, MfaChallengeResponse,
    RefreshTokenRequest, RegisterRequest, RegisterResponse, VerifyEmailRequest, VerifyMfaRequest,
    VerifyWsTicketRequest, VerifyWsTicketResponse, WsTicketResponse,
};
use super::handlers::health::{self, HealthResponse, HealthStatus};
use super::handlers::jwks;
use super::handlers::mfa::{
    self, DisableTotpRequest, EnableTotpRequest, TotpEnabledResponse, TotpSetupResponse,
};
use super::handlers::oauth::{self, OAuthCallbackQuery, OAuthUrlResponse};
use super::handlers::passkeys::{
    self, PasskeyItemResponse, PasskeyLoginFinishRequest, PasskeyLoginStartResponse,
    PasskeyRegistrationFinishRequest, PasskeyRegistrationFinishResponse,
    PasskeyRegistrationStartResponse,
};
use super::handlers::password::{
    self, ChangePasswordRequest, ForgotPasswordRequest, ResetPasswordRequest,
};
use super::handlers::sessions::{self, ListSessionsParams, SessionResponse};
use super::handlers::users::{
    self, DeletionScheduledResponse, ExportedAuditLogResponse, ExportedOAuthAccountResponse,
    ExportedPasskeyResponse, ExportedSessionResponse, UpdateProfileRequest, UserDataExportResponse,
    UserProfileResponse,
};
use super::state::AppState;

/// Declares the two ways to send an access token.
struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "BearerAuth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .description(Some("RFC 9068 EdDSA Access Token JWT"))
                        .build(),
                ),
            );
            components.add_security_scheme(
                "CookieAuth",
                SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::with_description(
                    "__Host-access_token",
                    "Access token cookie set for `X-Client-Type: web` clients",
                ))),
            );
        }
    }
}

/// Adds what the middleware stack answers on every API route, so that no handler annotation
/// has to repeat it (or forgets to).
struct SharedContract;

impl SharedContract {
    /// Errors are `application/problem+json`; the handler annotations default to plain JSON.
    fn label_problem_details(operation: &mut Operation) {
        for (status, response) in &mut operation.responses.responses {
            if !status.starts_with('2')
                && let RefOr::T(response) = response
                && let Some(content) = response.content.shift_remove("application/json")
            {
                response.content.insert(PROBLEM_JSON.to_owned(), content);
            }
        }
    }

    /// `(status, component name, description)`
    const ALWAYS: [(&str, &str, &str); 4] = [
        (
            "408",
            "RequestTimeout",
            "The request took longer than `server.request_timeout_secs`",
        ),
        (
            "429",
            "RateLimited",
            "Rate limit exceeded; see the `Retry-After` header",
        ),
        ("500", "InternalError", "Unexpected server error"),
        (
            "503",
            "Unavailable",
            "PostgreSQL or Redis is unreachable, or the server is overloaded; nothing was granted",
        ),
    ];
    const STATE_CHANGING: [(&str, &str, &str); 1] = [(
        "403",
        "ForeignOrigin",
        "The request's `Origin` is not allowed",
    )];
    const WITH_BODY: [(&str, &str, &str); 4] = [
        (
            "400",
            "MalformedBody",
            "The request body is not well-formed",
        ),
        (
            "413",
            "BodyTooLarge",
            "The body exceeds `server.request_body_limit_bytes`",
        ),
        ("415", "UnsupportedMediaType", "Unsupported `Content-Type`"),
        ("422", "InvalidBody", "Validation failed"),
    ];

    fn components() -> impl Iterator<Item = (String, RefOr<Response>)> {
        Self::ALWAYS
            .into_iter()
            .chain(Self::STATE_CHANGING)
            .chain(Self::WITH_BODY)
            .map(|(_, name, description)| {
                let response = ResponseBuilder::new()
                    .description(description)
                    .content(
                        PROBLEM_JSON,
                        ContentBuilder::new()
                            .schema(Some(Ref::from_schema_name("ProblemDetails")))
                            .build(),
                    )
                    .build();
                (name.to_owned(), response.into())
            })
    }

    fn apply(operation: &mut Operation, changes_state: bool) {
        let state_changing = Self::STATE_CHANGING.iter().filter(|_| changes_state);
        let has_body = operation.request_body.is_some();
        let with_body = Self::WITH_BODY.iter().filter(|_| has_body);
        for (status, name, _) in Self::ALWAYS.iter().chain(state_changing).chain(with_body) {
            operation
                .responses
                .responses
                .entry((*status).to_owned())
                .or_insert_with(|| Ref::from_response_name(*name).into());
        }
        if let Some(security) = operation.security.as_mut() {
            security.push(SecurityRequirement::new("CookieAuth", [] as [&str; 0]));
        }
    }
}

impl Modify for SharedContract {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        for item in openapi.paths.paths.values_mut() {
            let operations = [
                item.get.as_mut(),
                item.post.as_mut(),
                item.patch.as_mut(),
                item.delete.as_mut(),
            ];
            for operation in operations.into_iter().flatten() {
                Self::label_problem_details(operation);
            }
        }
        if let Some(components) = openapi.components.as_mut() {
            components.responses.extend(Self::components());
        }
        let api_routes = openapi
            .paths
            .paths
            .iter_mut()
            .filter(|(path, _)| path.starts_with("/api/v1/"));
        for (_, item) in api_routes {
            for (operation, changes_state) in [
                (item.get.as_mut(), false),
                (item.post.as_mut(), true),
                (item.patch.as_mut(), true),
                (item.delete.as_mut(), true),
            ] {
                if let Some(operation) = operation {
                    Self::apply(operation, changes_state);
                }
            }
        }
    }
}

/// Aggregated `OpenAPI` 3.1 definition.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "Korgan Identity & Access Management API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Enterprise-grade Identity and Access Management & User Management API in Rust.\n\nAll non-2xx errors conform to RFC 9457 `application/problem+json`.",
        contact(name = "Eigen", email = "eigen@teapot-dev.com"),
        license(name = "AGPL-3.0")
    ),
    paths(
        health::live,
        health::ready,
        jwks::jwks,
        auth::register,
        auth::login,
        auth::verify_mfa,
        auth::refresh,
        auth::verify_email,
        auth::logout,
        auth::issue_ws_ticket,
        auth::verify_ws_ticket,
        oauth::generate_url,
        oauth::callback,
        oauth::callback_post,
        password::forgot,
        password::reset,
        password::change,
        mfa::setup,
        mfa::enable,
        mfa::disable,
        sessions::list,
        sessions::revoke,
        sessions::revoke_all,
        users::me,
        users::update,
        users::schedule_deletion,
        users::cancel_deletion,
        users::export_data,
        admin::list_users,
        admin::ban_user,
        admin::unban_user,
        passkeys::register_start,
        passkeys::register_finish,
        passkeys::login_start,
        passkeys::login_finish,
        passkeys::list,
        passkeys::delete
    ),
    components(schemas(
        ProblemDetails,
        FieldError,
        HealthResponse,
        HealthStatus,
        RegisterRequest,
        RegisterResponse,
        LoginRequest,
        LoginResponse,
        AuthTokensResponse,
        MfaChallengeResponse,
        VerifyMfaRequest,
        RefreshTokenRequest,
        VerifyEmailRequest,
        WsTicketResponse,
        VerifyWsTicketRequest,
        VerifyWsTicketResponse,
        OAuthUrlResponse,
        OAuthCallbackQuery,
        MessageResponse,
        ForgotPasswordRequest,
        ResetPasswordRequest,
        ChangePasswordRequest,
        TotpSetupResponse,
        EnableTotpRequest,
        TotpEnabledResponse,
        DisableTotpRequest,
        ListSessionsParams,
        SessionResponse,
        UserProfileResponse,
        UpdateProfileRequest,
        DeletionScheduledResponse,
        ExportedSessionResponse,
        ExportedPasskeyResponse,
        ExportedOAuthAccountResponse,
        ExportedAuditLogResponse,
        UserDataExportResponse,
        AdminUserItemResponse,
        PaginatedUsersResponse,
        BanUserRequest,
        BanUserResponse,
        UnbanUserResponse,
        PasskeyRegistrationStartResponse,
        PasskeyRegistrationFinishRequest,
        PasskeyRegistrationFinishResponse,
        PasskeyLoginStartResponse,
        PasskeyLoginFinishRequest,
        PasskeyItemResponse
    )),
    modifiers(&SecurityAddon, &SharedContract),
    tags(
        (name = "Health", description = "Liveness and readiness probes"),
        (name = "Discovery", description = "Public keys and cryptographic discovery"),
        (name = "Auth", description = "Registration, login, MFA challenge verification, refresh, and logout"),
        (name = "Password", description = "Password reset and authenticated password changes"),
        (name = "MFA", description = "TOTP multi-factor authentication setup and management"),
        (name = "Sessions", description = "Session listing and revocation"),
        (name = "Users", description = "User profile retrieval and management"),
        (name = "Admin", description = "Backoffice administration and user lifecycle controls"),
        (name = "Passkeys", description = "FIDO2 / WebAuthn passkey registration and authentication")
    )
)]
pub struct ApiDoc;

/// Routes serving the `OpenAPI` 3.1 specification and the interactive Scalar UI.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/openapi.json", get(|| async { Json(ApiDoc::openapi()) }))
        .route(
            "/api-docs/openapi.json",
            get(|| async { Json(ApiDoc::openapi()) }),
        )
        .merge(Scalar::with_url("/docs", ApiDoc::openapi()))
}

//! User profile and KVKK/GDPR lifecycle HTTP handlers.
//!
//! * `GET /api/v1/users/me` - retrieve authenticated caller's profile
//! * `PATCH /api/v1/users/me` - update profile attributes (e.g. username)
//! * `DELETE /api/v1/users/me` - schedule account deletion (Step-Up protected)
//! * `POST /api/v1/users/me/deletion/cancel` - cancel pending deletion during grace period
//! * `GET /api/v1/users/me/export` - export personal data as JSON (KVKK/GDPR)

use axum::Json;
use axum::extract::State;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use utoipa::ToSchema;

use crate::adapters::inbound::http::error::{ApiError, ProblemDetails};
use crate::adapters::inbound::http::extractors::{
    AuthUser, ClientMetadata, PendingDeletionAuthUser, StepUpUser,
};
use crate::adapters::inbound::http::state::AppState;
use crate::application::dto::{
    CancelDeletionCommand, DeletionScheduledResult, ExportUserDataCommand, GetProfileQuery,
    ScheduleDeletionCommand, UpdateProfileCommand, UserDataExportResult, UserProfileResult,
};

/// User profile response payload.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserProfileResponse {
    /// User identifier (`UUIDv7` string).
    #[schema(example = "0192a8f0-7c1b-7000-8000-1a2b3c4d5e6f")]
    pub id: String,

    /// Primary e-mail address.
    #[schema(example = "user@example.com")]
    pub email: String,

    /// Alphanumeric username, if set.
    #[schema(example = "johndoe")]
    pub username: Option<String>,

    /// Account lifecycle status.
    #[schema(example = "active")]
    pub status: String,

    /// Whether Multi-Factor Authentication is currently enabled.
    #[schema(example = false)]
    pub mfa_enabled: bool,

    /// Account creation timestamp.
    pub created_at: DateTime<Utc>,
}

impl From<UserProfileResult> for UserProfileResponse {
    #[inline]
    fn from(p: UserProfileResult) -> Self {
        Self {
            id: p.id.to_string(),
            email: p.email,
            username: p.username,
            status: p.status.to_string(),
            mfa_enabled: p.mfa_enabled,
            created_at: p.created_at,
        }
    }
}

/// Marks a field that was sent, so that an explicit `null` differs from a missing field.
fn present<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

/// Profile update request payload.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpdateProfileRequest {
    /// New username, or `null` to remove it. A request without this field changes nothing.
    #[schema(example = "newusername", value_type = Option<String>)]
    #[serde(default, deserialize_with = "present")]
    pub username: Option<Option<String>>,
}

/// Retrieves the profile for the authenticated caller.
///
/// # Errors
///
/// Returns [`ApiError`] on authentication, rate-limit exceeded, or internal
/// storage failure.
#[utoipa::path(
    get,
    path = "/api/v1/users/me",
    tag = "Users",
    operation_id = "users_get_me",
    security(("BearerAuth" = [])),
    responses(
        (status = 200, description = "Caller profile", body = UserProfileResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn me(
    State(state): State<AppState>,
    auth_user: AuthUser,
) -> Result<Json<UserProfileResponse>, ApiError> {
    let query = GetProfileQuery {
        user_id: auth_user.user_id,
    };

    let profile = state.get_profile_use_case.execute(query).await?;

    Ok(Json(profile.into()))
}

/// Updates attributes on the authenticated caller's profile.
///
/// # Errors
///
/// Returns [`ApiError`] on authentication, username conflict (409), validation
/// failure (422), rate-limit exceeded, or internal error.
#[utoipa::path(
    patch,
    path = "/api/v1/users/me",
    tag = "Users",
    operation_id = "users_update_me",
    security(("BearerAuth" = [])),
    request_body = UpdateProfileRequest,
    responses(
        (status = 200, description = "Profile updated", body = UserProfileResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 409, description = "Username already taken", body = ProblemDetails),
        (status = 422, description = "Validation failed", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    auth_user: AuthUser,
    metadata: ClientMetadata,
    Json(body): Json<UpdateProfileRequest>,
) -> Result<Json<UserProfileResponse>, ApiError> {
    let Some(username) = body.username else {
        let query = GetProfileQuery {
            user_id: auth_user.user_id,
        };
        return Ok(Json(
            state.get_profile_use_case.execute(query).await?.into(),
        ));
    };

    let cmd = UpdateProfileCommand {
        user_id: auth_user.user_id,
        username,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    let profile = state.update_profile_use_case.execute(cmd).await?;

    Ok(Json(profile.into()))
}

/// Response returned when self-deletion has been scheduled.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DeletionScheduledResponse {
    /// Account lifecycle status (`pending_deletion`).
    #[schema(example = "pending_deletion")]
    pub status: String,
    /// Timestamp when permanent anonymization/purging becomes eligible.
    pub deletion_scheduled_at: DateTime<Utc>,
    /// Configured grace period in days.
    #[schema(example = 30)]
    pub grace_days: u32,
}

impl From<DeletionScheduledResult> for DeletionScheduledResponse {
    fn from(r: DeletionScheduledResult) -> Self {
        Self {
            status: r.status.to_string(),
            deletion_scheduled_at: r.deletion_scheduled_at,
            grace_days: r.grace_days,
        }
    }
}

/// Exported session entry in KVKK/GDPR personal data export.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedSessionResponse {
    /// Session identifier.
    pub id: String,
    /// Client address the session was started or last refreshed from.
    pub ip_address: String,
    /// `User-Agent` header of the client.
    pub user_agent: Option<String>,
    /// Name the client gave to the device.
    pub device_name: Option<String>,
    /// Ways the user proved their identity, for example `pwd` or `mfa`.
    pub amr: Vec<String>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Time of the last use.
    pub last_active_at: DateTime<Utc>,
    /// Time the session ends without a refresh.
    pub expires_at: DateTime<Utc>,
    /// Time the session was ended, `null` while it is active.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Exported passkey metadata entry in KVKK/GDPR personal data export.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedPasskeyResponse {
    /// Passkey identifier.
    pub id: String,
    /// Name the user gave to the passkey.
    pub name: String,
    /// Time of the last sign-in with it.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Creation time.
    pub created_at: DateTime<Utc>,
}

/// Exported OAuth account link entry in KVKK/GDPR personal data export.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedOAuthAccountResponse {
    /// Identifier of the link.
    pub id: String,
    /// External provider: `google`, `github` or `apple`.
    pub provider: String,
    /// Account identifier at the provider.
    pub provider_user_id: String,
    /// Time the account was linked.
    pub created_at: DateTime<Utc>,
}

/// Exported audit log entry in KVKK/GDPR personal data export.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExportedAuditLogResponse {
    /// Identifier of the entry.
    pub id: String,
    /// What happened, for example `login_success`.
    pub event_type: String,
    /// Outcome: `success`, `failure` or `blocked`.
    pub event_status: String,
    /// Client address of the request.
    pub actor_ip: Option<String>,
    /// `User-Agent` header of the request.
    pub user_agent: Option<String>,
    /// Details of the event.
    pub metadata: serde_json::Value,
    /// Time of the event.
    pub created_at: DateTime<Utc>,
}

/// Machine-readable KVKK/GDPR personal data export payload.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct UserDataExportResponse {
    /// Time of the export.
    pub exported_at: DateTime<Utc>,
    /// Profile of the account.
    pub profile: UserProfileResponse,
    /// Sessions, ended ones included.
    pub sessions: Vec<ExportedSessionResponse>,
    /// Registered passkeys, without key material.
    pub passkeys: Vec<ExportedPasskeyResponse>,
    /// Linked external accounts.
    pub oauth_accounts: Vec<ExportedOAuthAccountResponse>,
    /// Security events of the account.
    pub audit_logs: Vec<ExportedAuditLogResponse>,
    /// `true` when the bundle is incomplete because a listing hit the record cap.
    pub truncated: bool,
}

impl From<UserDataExportResult> for UserDataExportResponse {
    fn from(r: UserDataExportResult) -> Self {
        Self {
            exported_at: r.exported_at,
            truncated: r.truncated,
            profile: r.profile.into(),
            sessions: r
                .sessions
                .into_iter()
                .map(|s| ExportedSessionResponse {
                    id: s.id,
                    ip_address: s.ip_address,
                    user_agent: s.user_agent,
                    device_name: s.device_name,
                    amr: s.amr,
                    created_at: s.created_at,
                    last_active_at: s.last_active_at,
                    expires_at: s.expires_at,
                    revoked_at: s.revoked_at,
                })
                .collect(),
            passkeys: r
                .passkeys
                .into_iter()
                .map(|p| ExportedPasskeyResponse {
                    id: p.id,
                    name: p.name,
                    last_used_at: p.last_used_at,
                    created_at: p.created_at,
                })
                .collect(),
            oauth_accounts: r
                .oauth_accounts
                .into_iter()
                .map(|o| ExportedOAuthAccountResponse {
                    id: o.id,
                    provider: o.provider,
                    provider_user_id: o.provider_user_id,
                    created_at: o.created_at,
                })
                .collect(),
            audit_logs: r
                .audit_logs
                .into_iter()
                .map(|a| ExportedAuditLogResponse {
                    id: a.id,
                    event_type: a.event_type,
                    event_status: a.event_status,
                    actor_ip: a.actor_ip,
                    user_agent: a.user_agent,
                    metadata: a.metadata,
                    created_at: a.created_at,
                })
                .collect(),
        }
    }
}

/// Schedules the authenticated caller's account for permanent deletion after the grace period.
///
/// Requires Step-Up authentication (recent `auth_time` and MFA/Passkey `amr` when enrolled).
///
/// # Errors
///
/// Returns [`ApiError`] on authentication/step-up failure, conflict (account not active),
/// rate-limit exceeded, or internal storage error.
#[utoipa::path(
    delete,
    path = "/api/v1/users/me",
    tag = "Users",
    operation_id = "users_schedule_deletion",
    security(("BearerAuth" = [])),
    responses(
        (status = 200, description = "Account deletion scheduled", body = DeletionScheduledResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 403, description = "Step-up authentication required", body = ProblemDetails),
        (status = 409, description = "Account cannot be scheduled for deletion", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn schedule_deletion(
    State(state): State<AppState>,
    auth_user: StepUpUser,
    metadata: ClientMetadata,
) -> Result<Json<DeletionScheduledResponse>, ApiError> {
    let cmd = ScheduleDeletionCommand {
        user_id: auth_user.user_id,
        current_session_id: auth_user.session_id,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    let result = state.schedule_deletion_use_case.execute(cmd).await?;
    Ok(Json(result.into()))
}

/// Cancels a pending account deletion during the grace period and restores `active` status.
///
/// # Errors
///
/// Returns [`ApiError`] on authentication failure, forbidden (account not pending deletion),
/// conflict (grace period expired), or internal storage error.
#[utoipa::path(
    post,
    path = "/api/v1/users/me/deletion/cancel",
    tag = "Users",
    operation_id = "users_cancel_deletion",
    security(("BearerAuth" = [])),
    responses(
        (status = 200, description = "Scheduled deletion cancelled; account active", body = UserProfileResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 403, description = "Account is not pending deletion", body = ProblemDetails),
        (status = 409, description = "Deletion grace period has already elapsed", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn cancel_deletion(
    State(state): State<AppState>,
    auth_user: PendingDeletionAuthUser,
    metadata: ClientMetadata,
) -> Result<Json<UserProfileResponse>, ApiError> {
    let cmd = CancelDeletionCommand {
        user_id: auth_user.user_id,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    let profile = state.cancel_deletion_use_case.execute(cmd).await?;
    Ok(Json(profile.into()))
}

/// Exports all personal data held for the authenticated caller in JSON format (KVKK/GDPR).
///
/// # Errors
///
/// Returns [`ApiError`] on authentication failure, rate-limit exceeded, or internal error.
#[utoipa::path(
    get,
    path = "/api/v1/users/me/export",
    tag = "Users",
    operation_id = "users_export_data",
    security(("BearerAuth" = [])),
    responses(
        (status = 200, description = "Personal data export bundle", body = UserDataExportResponse),
        (status = 401, description = "Unauthenticated", body = ProblemDetails),
        (status = 403, description = "Step-up authentication required", body = ProblemDetails),
        (status = 429, description = "Rate limit exceeded", body = ProblemDetails),
        (status = 500, description = "Unexpected server error", body = ProblemDetails)
    )
)]
pub async fn export_data(
    State(state): State<AppState>,
    auth_user: StepUpUser,
    metadata: ClientMetadata,
) -> Result<Json<UserDataExportResponse>, ApiError> {
    let cmd = ExportUserDataCommand {
        user_id: auth_user.user_id,
        ip_address: Some(metadata.ip),
        user_agent: metadata.user_agent,
        request_id: metadata.request_id,
    };

    let export = state.export_user_data_use_case.execute(cmd).await?;
    Ok(Json(export.into()))
}

pub mod admin;
pub mod auth;
pub mod mfa;
pub mod oauth;
pub mod passkeys;
pub mod password;
pub mod sessions;
pub mod user;

pub use admin::{
    AdminUserItem, BanUserCommand, BanUserResult, ListUsersQuery, PaginatedUsersResult,
    UnbanUserCommand, UnbanUserResult,
};
pub use auth::{
    AuthTokensResult, LoginCommand, LoginOutcome, MfaChallengeResult, RefreshTokenCommand,
    RegisterCommand, RegisterResult, VerifyEmailCommand, VerifyMfaLoginCommand,
};
pub use mfa::{
    DisableTotpCommand, EnableTotpCommand, RegenerateBackupCodesCommand, SetupTotpCommand,
    TotpEnabledResult, TotpSetupResult,
};
pub use oauth::{OAuthCallbackCommand, OAuthUrlResult};
pub use passkeys::{
    PasskeyItemResult, PasskeyLoginFinishCommand, PasskeyLoginStartResult,
    PasskeyRegistrationFinishCommand, PasskeyRegistrationFinishResult,
    PasskeyRegistrationStartResult,
};
pub use password::{ChangePasswordCommand, ForgotPasswordCommand, ResetPasswordCommand};
pub use sessions::{
    ListSessionsQuery, RevokeAllSessionsCommand, RevokeSessionCommand, SessionSummary,
};
pub use user::{
    CancelDeletionCommand, DeletionScheduledResult, ExportUserDataCommand, ExportedAuditLog,
    ExportedOAuthAccount, ExportedPasskey, ExportedSession, GetProfileQuery,
    ScheduleDeletionCommand, UpdateProfileCommand, UserDataExportResult, UserProfileResult,
};

/// Rejects control characters other than line breaks and tabs in stored free text.
///
/// PostgreSQL can represent NUL in neither `text` nor `jsonb`, so without this check such a
/// value surfaces as a 500 (and loses the audit entry that carries it).
fn printable_text(value: &str) -> Result<(), validator::ValidationError> {
    if value
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(validator::ValidationError::new("printable_text")
            .with_message("must not contain control characters".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::entities::UserRole;
    use crate::domain::value_objects::UserId;
    use validator::Validate;

    #[test]
    fn sec_29_ban_reason_rejects_nul_but_keeps_multiline_text() {
        let ban = |reason: &str| BanUserCommand {
            user_id: UserId::new(),
            reason: Some(reason.to_owned()),
            actor_id: UserId::new(),
            actor_role: UserRole::Admin,
        };
        assert!(ban("spam\u{0}").validate().is_err());
        assert!(ban("spam\u{1b}[2J").validate().is_err());
        assert!(ban("spam:\n\t3 raporlu ihlal").validate().is_ok());
    }
}

//! Registration use case implementation.

use std::sync::Arc;
use std::time::Duration;

use validator::Validate;

use crate::application::dto::{RegisterCommand, RegisterResult};
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{generate_opaque_token, hash_token};
use crate::application::workers::{AppEvent, EventBus};
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog, User};
use crate::domain::errors::FieldViolation;
use crate::domain::value_objects::{EmailAddress, RawPassword, Username};
use crate::ports::cache::{RateLimiterPort, TokenStore};
use crate::ports::cache_keys;
use crate::ports::repositories::UserRepository;
use crate::ports::services::{HibpClient, PasswordHasher};

/// Default lifetime for email verification tokens (24 hours).
pub const DEFAULT_EMAIL_VERIFICATION_TTL: Duration = Duration::from_hours(24);

/// Lifetime of the unusable token written for an address that is already registered.
const DECOY_TTL: Duration = Duration::from_mins(1);

/// How long a username stays reserved after a registration for a taken address. Without the
/// reservation a second request for the same username would reveal that no account was created.
const USERNAME_RESERVATION_TTL: Duration = Duration::from_hours(30 * 24);

/// Coordinates user account registration.
#[derive(Clone)]
pub struct RegisterUserUseCase {
    user_repo: Arc<dyn UserRepository>,
    password_hasher: Arc<dyn PasswordHasher>,
    token_store: Arc<dyn TokenStore>,
    hibp_client: Arc<dyn HibpClient>,
    event_bus: EventBus,
    verification_ttl: Duration,
    notice_limit: Option<(Arc<dyn RateLimiterPort>, u32)>,
}

impl std::fmt::Debug for RegisterUserUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterUserUseCase")
            .field("verification_ttl", &self.verification_ttl)
            .finish_non_exhaustive()
    }
}

impl RegisterUserUseCase {
    /// Creates a new [`RegisterUserUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        password_hasher: Arc<dyn PasswordHasher>,
        token_store: Arc<dyn TokenStore>,
        hibp_client: Arc<dyn HibpClient>,
        event_bus: EventBus,
        verification_ttl: Duration,
    ) -> Self {
        Self {
            user_repo,
            password_hasher,
            token_store,
            hibp_client,
            event_bus,
            verification_ttl,
            notice_limit: None,
        }
    }

    /// Sends at most `max_emails` "account already exists" notices to one mailbox per
    /// verification-link lifetime, whichever clients trigger them.
    #[must_use]
    pub fn with_notice_limit(
        mut self,
        rate_limiter: Arc<dyn RateLimiterPort>,
        max_emails: u32,
    ) -> Self {
        self.notice_limit = Some((rate_limiter, max_emails));
        self
    }

    /// Executes the registration workflow.
    ///
    /// A taken e-mail address gives the same result as a new one, so the caller cannot learn
    /// which addresses have an account; the owner is told by e-mail instead. Usernames are
    /// public identifiers and are reported as taken.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Validation`] on format violation or breached password,
    /// [`AppError::Conflict`] if the username already exists, or [`AppError::Internal`].
    pub async fn execute(&self, cmd: RegisterCommand) -> Result<RegisterResult, AppError> {
        cmd.validate()?;

        let email = EmailAddress::parse(&cmd.email)?;
        let raw_password = RawPassword::new(&cmd.password)?;

        let username = match &cmd.username {
            Some(u) => Some(Username::new(u)?),
            None => None,
        };

        if self.hibp_client.is_password_breached(&raw_password).await? {
            return Err(AppError::Validation(vec![FieldViolation::new(
                "password",
                "this password has appeared in a known data breach and cannot be used",
            )]));
        }

        // Checked before the e-mail address: the answer must not depend on whether the
        // address is registered.
        if let Some(ref u) = username
            && (self.user_repo.find_by_username(u).await?.is_some()
                || self
                    .token_store
                    .get_token(&cache_keys::username_reservation(u.as_str()))
                    .await?
                    .is_some())
        {
            self.password_hasher
                .compute_dummy_hash(&raw_password)
                .await?;
            return Err(AppError::Conflict);
        }

        if let Some(existing) = self.user_repo.find_by_email(&email).await? {
            self.password_hasher
                .compute_dummy_hash(&raw_password)
                .await?;
            return self
                .answer_taken_email(email, username.as_ref(), &existing, &cmd)
                .await;
        }

        let password_hash = self.password_hasher.hash_password(&raw_password).await?;
        let user = User::with_password(email, username, password_hash);

        let audit = AuditLog::new(
            Some(user.id),
            cmd.ip_address,
            cmd.user_agent.clone(),
            cmd.request_id,
            audit_events::REGISTER,
            AuditEventStatus::Success,
            serde_json::json!({ "email": user.email.as_str() }),
        );

        let (raw_token, token_hash) = generate_opaque_token();
        let token_key = cache_keys::email_verification(&token_hash);

        // The new account, its verification token, and its audit entry succeed together:
        // if storing the verification token fails, the Postgres transaction rolls back
        // so an `Unverified` user is never orphaned without a verification token.
        let created = self
            .event_bus
            .audited(
                async {
                    self.user_repo.create(&user).await?;
                    self.token_store
                        .set_token(&token_key, &user.id.to_string(), self.verification_ttl)
                        .await?;
                    Ok::<(), AppError>(())
                },
                audit,
            )
            .await;

        if let Err(error) = created {
            // A concurrent request may have taken the address since the check above.
            if matches!(error, AppError::Conflict)
                && let Some(existing) = self.user_repo.find_by_email(&user.email).await?
            {
                return self
                    .answer_taken_email(user.email, user.username.as_ref(), &existing, &cmd)
                    .await;
            }
            return Err(error);
        }

        self.event_bus.dispatch(AppEvent::SendVerificationEmail {
            to: user.email.clone(),
            token: raw_token,
        });

        Ok(RegisterResult::pending(user.email))
    }

    /// Answers a registration for an address that already has an account exactly like a
    /// successful one, does comparable work, and informs the owner by e-mail.
    ///
    /// `requested` is echoed instead of the stored address, whose spelling could differ.
    async fn answer_taken_email(
        &self,
        requested: EmailAddress,
        username: Option<&Username>,
        existing: &User,
        cmd: &RegisterCommand,
    ) -> Result<RegisterResult, AppError> {
        let (_, token_hash) = generate_opaque_token();
        // One write, like the verification token of a new account.
        let (key, ttl) = match username {
            Some(name) => (
                cache_keys::username_reservation(name.as_str()),
                USERNAME_RESERVATION_TTL,
            ),
            None => (cache_keys::email_verification_decoy(&token_hash), DECOY_TTL),
        };
        self.event_bus
            .audited(
                async {
                    self.token_store.set_token(&key, "reserved", ttl).await?;
                    Ok::<(), AppError>(())
                },
                AuditLog::new(
                    Some(existing.id),
                    cmd.ip_address,
                    cmd.user_agent.clone(),
                    cmd.request_id,
                    audit_events::REGISTER,
                    AuditEventStatus::Blocked,
                    serde_json::json!({ "reason": "email_already_registered" }),
                ),
            )
            .await?;

        if self.notice_budget_left(&existing.email).await {
            self.event_bus.dispatch(AppEvent::SendAccountExistsEmail {
                to: existing.email.clone(),
            });
        }

        Ok(RegisterResult::pending(requested))
    }

    /// Consumes one unit of the mailbox budget. A limiter failure only skips the notice: an
    /// error response here would reveal that the address is registered.
    async fn notice_budget_left(&self, email: &EmailAddress) -> bool {
        let Some((rate_limiter, max_emails)) = &self.notice_limit else {
            return true;
        };
        let key = cache_keys::registration_notice_limit(hash_token(email.as_str()));
        match rate_limiter
            .check_and_increment(&key, *max_emails, self.verification_ttl)
            .await
        {
            Ok(status) => status.allowed,
            Err(error) => {
                tracing::warn!(%error, "register: notice budget unavailable; not sending e-mail");
                false
            }
        }
    }
}

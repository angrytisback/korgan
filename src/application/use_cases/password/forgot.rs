//! Forgot password use case implementation with anti-enumeration protection.

use std::sync::Arc;
use std::time::Duration;

use validator::Validate;

use crate::application::dto::ForgotPasswordCommand;
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{generate_opaque_token, hash_token};
use crate::application::workers::{AppEvent, EventBus};
use crate::domain::entities::audit_events;
use crate::domain::entities::{AuditEventStatus, AuditLog};
use crate::domain::value_objects::EmailAddress;
use crate::ports::cache::{RateLimiterPort, TokenStore};
use crate::ports::cache_keys;
use crate::ports::repositories::UserRepository;

/// Default validity lifetime for password reset tokens (1 hour).
pub const DEFAULT_PASSWORD_RESET_TTL: Duration = Duration::from_secs(3600);

/// Coordinates password reset requests, guaranteeing anti-enumeration.
#[derive(Clone)]
pub struct ForgotPasswordUseCase {
    user_repo: Arc<dyn UserRepository>,
    token_store: Arc<dyn TokenStore>,
    event_bus: EventBus,
    reset_token_ttl: Duration,
    mailbox_limit: Option<(Arc<dyn RateLimiterPort>, u32)>,
}

impl std::fmt::Debug for ForgotPasswordUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForgotPasswordUseCase")
            .field("reset_token_ttl", &self.reset_token_ttl)
            .finish_non_exhaustive()
    }
}

impl ForgotPasswordUseCase {
    /// Creates a new [`ForgotPasswordUseCase`].
    #[must_use]
    pub fn new(
        user_repo: Arc<dyn UserRepository>,
        token_store: Arc<dyn TokenStore>,
        event_bus: EventBus,
        reset_token_ttl: Duration,
    ) -> Self {
        Self {
            user_repo,
            token_store,
            event_bus,
            reset_token_ttl,
            mailbox_limit: None,
        }
    }

    /// Sends at most `max_emails` reset links to one mailbox per link lifetime.
    ///
    /// The HTTP limiter counts per client, so without this an attacker with many addresses can
    /// flood a victim's inbox and keep replacing the link the victim is about to use.
    #[must_use]
    pub fn with_mailbox_limit(
        mut self,
        rate_limiter: Arc<dyn RateLimiterPort>,
        max_emails: u32,
    ) -> Self {
        self.mailbox_limit = Some((rate_limiter, max_emails));
        self
    }

    /// Consumes one unit of the mailbox budget. Runs for unknown addresses as well, so
    /// neither its latency nor its failure reveals whether an account exists.
    async fn mailbox_budget_left(&self, email: &EmailAddress) -> Result<bool, AppError> {
        let Some((rate_limiter, max_emails)) = &self.mailbox_limit else {
            return Ok(true);
        };
        let key = cache_keys::password_reset_account_limit(hash_token(email.as_str()));
        let status = rate_limiter
            .check_and_increment(&key, *max_emails, self.reset_token_ttl)
            .await?;
        Ok(status.allowed)
    }

    /// Requests a password reset link.
    ///
    /// ALWAYS returns `Ok(())` even if the e-mail is not registered, preventing
    /// attacker user enumeration.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Validation`] if the e-mail format is syntactically invalid, or the
    /// limiter's error when the mailbox budget cannot be checked (fail closed).
    pub async fn execute(&self, cmd: ForgotPasswordCommand) -> Result<(), AppError> {
        cmd.validate()?;

        let maybe_email = EmailAddress::parse(&cmd.email).ok();

        let within_budget = match maybe_email {
            Some(ref email) => self.mailbox_budget_left(email).await?,
            None => true,
        };

        let eligible_user = match maybe_email {
            Some(ref email) => match self.user_repo.find_by_email(email).await {
                // Over budget, the request takes the decoy path: no e-mail, and the link
                // that was sent last stays valid.
                Ok(Some(user))
                    if within_budget
                        && user.status == crate::domain::entities::AccountStatus::Active =>
                {
                    Some(user)
                }
                _ => None,
            },
            None => None,
        };

        // Constant-work path: whether or not the account exists, perform the
        // same token generation, cache write and audit enqueue so response
        // latency cannot be used to enumerate accounts. Only the real path
        // stores a resolvable key and dispatches the e-mail.
        let (raw_token, token_hash) = generate_opaque_token();
        let (key, value, pointer_key) = match &eligible_user {
            Some(user) => (
                cache_keys::password_reset(&token_hash),
                user.id.to_string(),
                cache_keys::password_reset_latest(user.id),
            ),
            None => (
                cache_keys::password_reset_decoy(&token_hash),
                String::from("decoy"),
                cache_keys::password_reset_latest_decoy(&token_hash),
            ),
        };

        // A new request supersedes the previous one: atomically claim the user's
        // outstanding pointer and burn it, so only the most recent e-mail link is
        // ever redeemable. The decoy path performs the same sequence for constant work.
        let previous = match self.token_store.get_and_delete(&pointer_key).await {
            Ok(previous) => previous,
            Err(error) => {
                tracing::warn!(%error, "forgot-password: failed to claim the previous reset pointer");
                None
            }
        };
        let stale_key = match (&eligible_user, previous) {
            (Some(_), Some(old_hash)) => cache_keys::password_reset(&old_hash),
            _ => cache_keys::password_reset_decoy(&token_hash),
        };
        if let Err(error) = self.token_store.delete_token(&stale_key).await {
            tracing::warn!(%error, "forgot-password: failed to burn the superseded reset token");
        }

        let stored = match self
            .token_store
            .set_token(&key, &value, self.reset_token_ttl)
            .await
        {
            Ok(()) => {
                self.token_store
                    .set_token(&pointer_key, &token_hash, self.reset_token_ttl)
                    .await
            }
            Err(error) => Err(error),
        };

        // The response is always `Ok` (anti-enumeration), but a link that cannot be
        // redeemed must never be e-mailed: log the failure and skip the dispatch.
        if let Err(error) = &stored {
            tracing::error!(%error, "forgot-password: failed to persist reset token; not sending e-mail");
        }

        if stored.is_ok()
            && let Some(user) = &eligible_user
        {
            self.event_bus.dispatch(AppEvent::SendPasswordResetEmail {
                to: user.email.clone(),
                token: raw_token,
            });
        }

        let (subject, status, metadata) = match &eligible_user {
            Some(user) => (
                Some(user.id),
                AuditEventStatus::Success,
                serde_json::json!({ "email": user.email.as_str() }),
            ),
            None => (
                None,
                AuditEventStatus::Blocked,
                serde_json::json!({
                    "reason": if within_budget { "no_eligible_account" } else { "mailbox_rate_limited" }
                }),
            ),
        };
        self.event_bus
            .record_audit(AuditLog::new(
                subject,
                cmd.ip_address,
                cmd.user_agent,
                cmd.request_id,
                audit_events::PASSWORD_RESET_REQUESTED,
                status,
                metadata,
            ))
            .await;

        Ok(())
    }
}

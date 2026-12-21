//! Shared throttling of credential checks made inside an authenticated session.
//!
//! Login and MFA verification count wrong credentials per account. A stolen session must not
//! offer an uncounted way to guess the same password, so changing the password and disabling
//! MFA use the same counter and honour the same lockout.

use std::time::Duration;

use chrono::{DateTime, Utc};

use crate::application::error::AppError;
use crate::application::workers::EventBus;
use crate::domain::entities::{AuditLog, User};
use crate::domain::errors::DomainError;
use crate::domain::value_objects::UserId;
use crate::ports::repositories::UserRepository;

/// When repeated wrong credentials lock an account, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockoutPolicy {
    /// Failed attempts that trigger the lockout.
    pub max_failed_attempts: u16,
    /// How long the account stays locked.
    pub duration: Duration,
}

impl Default for LockoutPolicy {
    fn default() -> Self {
        Self {
            max_failed_attempts: 5,
            duration: Duration::from_mins(15),
        }
    }
}

/// Refuses while the account is locked.
pub(crate) fn ensure_not_locked(user: &User, now: DateTime<Utc>) -> Result<(), AppError> {
    match user.locked_until {
        Some(until) if until > now => Err(DomainError::AccountLocked { until }.into()),
        _ => Ok(()),
    }
}

/// Like [`ensure_not_locked`], on the current state: parallel guesses may have locked the
/// account while this request was still verifying its own.
pub(crate) async fn ensure_still_not_locked(
    user_repo: &dyn UserRepository,
    user_id: &UserId,
    now: DateTime<Utc>,
) -> Result<(), AppError> {
    let user = user_repo
        .find_by_id(user_id)
        .await?
        .ok_or(AppError::Unauthenticated)?;
    ensure_not_locked(&user, now)
}

/// Counts one wrong credential and writes `audit` in the same transaction.
pub(crate) async fn record_failure(
    event_bus: &EventBus,
    user_repo: &dyn UserRepository,
    policy: LockoutPolicy,
    user_id: &UserId,
    now: DateTime<Utc>,
    audit: AuditLog,
) -> Result<(), AppError> {
    let duration = chrono::Duration::from_std(policy.duration)
        .map_err(|e| AppError::internal("invalid lockout duration configuration", e))?;
    let lockout_until = crate::domain::time::saturating_add(now, duration);
    event_bus
        .audited(
            async {
                user_repo
                    .record_failed_login_atomic(
                        user_id,
                        policy.max_failed_attempts,
                        lockout_until,
                        now,
                    )
                    .await?;
                Ok::<(), AppError>(())
            },
            audit,
        )
        .await
}

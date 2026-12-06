//! One mapping from `sqlx` errors to [`PortError`] for every PostgreSQL repository.
//!
//! Three outcomes matter to callers:
//! * a unique violation is a business [`PortError::Conflict`],
//! * a *transient* failure (the database or the pool is momentarily unavailable, a deadlock or
//!   serialization conflict was resolved against us, the statement timed out) is
//!   [`PortError::ServiceUnavailable`]: the request can be retried and surfaces as `503`,
//! * everything else is an opaque [`PortError::Database`] (`500`).

use crate::ports::errors::PortError;

/// SQLSTATE `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";

/// Maps an `sqlx` error raised while performing `action`.
pub(super) fn map_sqlx_error(e: sqlx::Error, action: &'static str) -> PortError {
    if let Some(db_err) = e.as_database_error() {
        let code = db_err.code();
        if code.as_deref() == Some(UNIQUE_VIOLATION) {
            return PortError::conflict(format!(
                "unique constraint violation during {action}: {}",
                db_err.message()
            ));
        }
    }
    if is_transient(&e) {
        return PortError::service_unavailable(format!("{action} failed (transient): {e}"));
    }
    PortError::database(format!("{action} failed: {e}"))
}

/// Maps a failure to obtain a connection (pool exhausted, database down).
pub(super) fn map_acquire_error(e: sqlx::Error) -> PortError {
    map_sqlx_error(e, "acquire connection")
}

/// Whether retrying the same operation later can succeed.
fn is_transient(e: &sqlx::Error) -> bool {
    match e {
        sqlx::Error::PoolTimedOut | sqlx::Error::PoolClosed | sqlx::Error::Io(_) => true,
        other => other
            .as_database_error()
            .and_then(|db| db.code())
            .is_some_and(|code| is_transient_sqlstate(&code)),
    }
}

/// SQLSTATE codes that signal a retryable condition.
fn is_transient_sqlstate(code: &str) -> bool {
    matches!(
        code,
        // transaction_rollback class: serialization_failure, deadlock_detected
        "40001" | "40P01"
        // query_canceled (statement_timeout, cancelled by an operator)
        | "57014"
        // admin_shutdown, crash_shutdown, cannot_connect_now
        | "57P01" | "57P02" | "57P03"
        // too_many_connections
        | "53300"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retryable_sqlstates_are_transient() {
        for code in ["40001", "40P01", "57014", "57P01", "57P03", "53300"] {
            assert!(is_transient_sqlstate(code), "{code}");
        }
    }

    #[test]
    fn integrity_and_syntax_errors_are_not_transient() {
        for code in ["23505", "23503", "23514", "42P01", "22001", "XX000"] {
            assert!(!is_transient_sqlstate(code), "{code}");
        }
    }

    #[test]
    fn pool_exhaustion_is_service_unavailable() {
        let mapped = map_acquire_error(sqlx::Error::PoolTimedOut);
        assert!(matches!(mapped, PortError::ServiceUnavailable { .. }));
    }

    #[test]
    fn row_not_found_stays_an_opaque_database_error() {
        let mapped = map_sqlx_error(sqlx::Error::RowNotFound, "find");
        assert!(matches!(mapped, PortError::Database(_)));
    }
}

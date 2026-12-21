//! Application layer: use cases and orchestration.
//!
//! Depends only on `domain` and `ports`. MUST NOT import `axum`, `http`, `sqlx`
//! or any Redis client.

/// Input and output types of the use cases.
pub mod dto;
pub mod error;
pub mod unit_of_work;
/// One module per area, one type per use case.
pub mod use_cases;
pub mod workers;

pub use error::{AppError, BoxError};

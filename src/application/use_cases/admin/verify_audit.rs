//! Cryptographic audit log chain integrity verification use case.

use std::sync::Arc;

use chrono::{DateTime, Utc};

use crate::application::error::AppError;
use crate::domain::entities::AuditLog;
use crate::ports::repositories::AuditLogRepository;

/// Details of a broken cryptographic audit link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenAuditLink {
    /// Zero-based position in chronological chain.
    pub record_index: usize,
    /// Unique identifier of the corrupted audit log entry.
    pub log_id: String,
    /// Reason why verification failed.
    pub reason: String,
}

/// Outcome of the cryptographic audit chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditVerificationResult {
    /// Entire chain is mathematically verified.
    Valid {
        /// Number of verified records in the chain.
        verified_count: usize,
    },
    /// A broken link or tampered entry was detected.
    Corrupted(BrokenAuditLink),
}

/// Use case that sequentially traverses `audit_logs` and verifies hashes.
#[derive(Clone)]
pub struct VerifyAuditChainUseCase {
    audit_repo: Arc<dyn AuditLogRepository>,
}

impl std::fmt::Debug for VerifyAuditChainUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyAuditChainUseCase").finish()
    }
}

/// Upper bound on entries sharing one `created_at` that are re-ordered by chain links.
/// Legitimate ties (legacy data written before timestamps were strictly increasing at
/// microsecond precision) are tiny; the cap keeps memory bounded on adversarial data.
const MAX_TIE_GROUP: usize = 10_000;

/// Orders entries that share one `created_at` by following their hash links from `prev`.
///
/// `id` order carries no meaning inside such a group, so the chain itself is the only
/// reliable order. Entries that cannot be linked are appended unchanged so the caller's
/// integrity check reports the break exactly where it is.
fn order_group_by_chain(group: Vec<AuditLog>, prev: Option<&str>) -> Vec<AuditLog> {
    if group.len() < 2 {
        return group;
    }
    let mut remaining: Vec<Option<AuditLog>> = group.into_iter().map(Some).collect();
    let mut by_prev: std::collections::HashMap<Option<String>, usize> =
        std::collections::HashMap::with_capacity(remaining.len());
    for (index, entry) in remaining.iter().enumerate() {
        if let Some(entry) = entry {
            // A fork (two entries claiming one predecessor) keeps the first; the other is
            // left over and is reported as a broken link.
            by_prev.entry(entry.prev_hash.clone()).or_insert(index);
        }
    }

    let mut ordered = Vec::with_capacity(remaining.len());
    let mut cursor = prev.map(str::to_owned);
    while let Some(index) = by_prev.remove(&cursor) {
        let Some(entry) = remaining.get_mut(index).and_then(Option::take) else {
            break;
        };
        cursor.clone_from(&entry.entry_hash);
        ordered.push(entry);
    }
    ordered.extend(remaining.into_iter().flatten());
    ordered
}

/// Running state of a verification pass.
struct ChainState {
    prev: Option<String>,
    prev_created_at: Option<DateTime<Utc>>,
    count: usize,
    /// Entries of the current `created_at` tie group, not yet verified.
    pending: Vec<AuditLog>,
}

impl ChainState {
    const fn new() -> Self {
        Self {
            prev: None,
            prev_created_at: None,
            count: 0,
            pending: Vec::new(),
        }
    }

    /// Queues `entry`; verifies the previous tie group once the timestamp moves on.
    fn push(&mut self, entry: AuditLog) -> Result<(), BrokenAuditLink> {
        let same_group = self
            .pending
            .first()
            .is_some_and(|head| head.created_at == entry.created_at);
        if !same_group || self.pending.len() >= MAX_TIE_GROUP {
            self.flush()?;
        }
        self.pending.push(entry);
        Ok(())
    }

    /// Verifies and consumes the queued tie group.
    fn flush(&mut self) -> Result<(), BrokenAuditLink> {
        let group = std::mem::take(&mut self.pending);
        for entry in order_group_by_chain(group, self.prev.as_deref()) {
            if let Some(prev_time) = self.prev_created_at
                && entry.created_at < prev_time
            {
                return Err(BrokenAuditLink {
                    record_index: self.count,
                    log_id: entry.id.to_string(),
                    reason: format!(
                        "Monotonic timestamp violation at record index {}: record timestamp {} is earlier than previous record timestamp {}",
                        self.count, entry.created_at, prev_time
                    ),
                });
            }
            if !entry.verify_integrity(self.prev.as_deref()) {
                return Err(BrokenAuditLink {
                    record_index: self.count,
                    log_id: entry.id.to_string(),
                    reason: format!(
                        "Hash mismatch or broken link at record index {}: expected prev_hash {:?}, recorded prev_hash {:?}",
                        self.count,
                        self.prev.as_deref(),
                        entry.prev_hash
                    ),
                });
            }
            self.prev_created_at = Some(entry.created_at);
            self.prev = entry.entry_hash;
            self.count += 1;
        }
        Ok(())
    }
}

impl VerifyAuditChainUseCase {
    /// Creates a new [`VerifyAuditChainUseCase`].
    #[must_use]
    pub fn new(audit_repo: Arc<dyn AuditLogRepository>) -> Self {
        Self { audit_repo }
    }

    /// Verifies the cryptographic chain across all audit entries from genesis in bounded pages.
    ///
    /// Entries sharing one `created_at` are verified in chain order rather than `id` order,
    /// so legacy data with timestamp ties is not misreported as tampered.
    ///
    /// # Errors
    ///
    /// Returns [`AppError`] if retrieving the audit log entries fails.
    pub async fn execute(&self) -> Result<AuditVerificationResult, AppError> {
        const PAGE_SIZE: u32 = 1_000;
        let mut state = ChainState::new();
        let mut offset: u64 = 0;
        loop {
            let page = self
                .audit_repo
                .list_chronological_paginated(PAGE_SIZE, offset)
                .await?;
            let page_len = page.len();
            if page_len == 0 {
                break;
            }
            let outcome = tokio::task::spawn_blocking(move || {
                let mut state = state;
                for entry in page {
                    state.push(entry)?;
                }
                Ok::<_, BrokenAuditLink>(state)
            })
            .await
            .map_err(|e| AppError::internal("audit chain verification task failed", e))?;
            match outcome {
                Ok(next) => state = next,
                Err(broken) => return Ok(AuditVerificationResult::Corrupted(broken)),
            }
            if page_len < usize::try_from(PAGE_SIZE).unwrap_or(usize::MAX) {
                break;
            }
            offset = offset.saturating_add(u64::from(PAGE_SIZE));
        }
        if let Err(broken) = state.flush() {
            return Ok(AuditVerificationResult::Corrupted(broken));
        }
        let verified_count = state.count;
        // Prometheus gauges require f64; audit chains are well below 2^53 records.
        #[allow(clippy::cast_precision_loss)]
        metrics::gauge!("korgan_audit_chain_length").set(verified_count as f64);
        Ok(AuditVerificationResult::Valid { verified_count })
    }
}

#[cfg(test)]
mod tests {
    use chrono::{Duration, TimeZone};

    use super::*;
    use crate::domain::entities::AuditEventStatus;
    use crate::domain::value_objects::RequestId;

    fn base_time() -> DateTime<Utc> {
        Utc.timestamp_opt(1_800_000_000, 0)
            .single()
            .unwrap_or_else(Utc::now)
    }

    fn chain(timestamps: &[DateTime<Utc>]) -> Vec<AuditLog> {
        let mut prev: Option<String> = None;
        let mut out = Vec::new();
        for (n, ts) in timestamps.iter().enumerate() {
            let mut entry = AuditLog::new(
                None,
                None,
                None,
                RequestId::new(),
                "test.event",
                AuditEventStatus::Success,
                serde_json::json!({ "n": n }),
            );
            entry.chain_with_timestamp(prev.as_deref(), *ts);
            prev = entry.entry_hash.clone();
            out.push(entry);
        }
        out
    }

    fn run(entries: Vec<AuditLog>) -> Result<usize, BrokenAuditLink> {
        let mut state = ChainState::new();
        for entry in entries {
            state.push(entry)?;
        }
        state.flush()?;
        Ok(state.count)
    }

    #[test]
    fn a_clean_chain_verifies() {
        let t = base_time();
        let entries = chain(&[
            t,
            t + Duration::microseconds(1),
            t + Duration::microseconds(2),
        ]);
        assert_eq!(run(entries).ok(), Some(3));
    }

    #[test]
    fn entries_sharing_a_timestamp_verify_in_chain_order_whatever_their_listing_order() {
        let t = base_time();
        // Five entries stored with the same created_at, listed in a scrambled order (as
        // `ORDER BY created_at, id` may return them), surrounded by ordinary entries.
        let mut entries = chain(&[
            t,
            t + Duration::microseconds(5),
            t + Duration::microseconds(5),
            t + Duration::microseconds(5),
            t + Duration::microseconds(5),
            t + Duration::microseconds(5),
            t + Duration::microseconds(9),
        ]);
        entries.swap(1, 5);
        entries.swap(2, 4);
        assert_eq!(run(entries).ok(), Some(7));
    }

    #[test]
    fn a_tampered_entry_inside_a_tie_group_is_still_detected() {
        let t = base_time();
        let mut entries = chain(&[t, t, t, t + Duration::microseconds(3)]);
        entries[2].metadata = serde_json::json!({ "n": "forged" });
        let broken = run(entries).err();
        assert!(
            broken.is_some(),
            "tampering inside a tie group went unnoticed"
        );
    }

    #[test]
    fn a_fork_inside_a_tie_group_is_detected() {
        let t = base_time();
        let mut entries = chain(&[t, t, t]);
        // A second entry claiming the same predecessor as entries[1].
        let mut twin = AuditLog::new(
            None,
            None,
            None,
            RequestId::new(),
            "test.event",
            AuditEventStatus::Success,
            serde_json::json!({ "n": "twin" }),
        );
        twin.chain_with_timestamp(entries[0].entry_hash.as_deref(), t);
        entries.push(twin);
        assert!(run(entries).is_err(), "a forked chain verified");
    }

    #[test]
    fn a_broken_genesis_link_is_detected() {
        let t = base_time();
        let mut entries = chain(&[t, t + Duration::microseconds(1)]);
        entries.remove(0);
        assert!(run(entries).is_err());
    }

    #[test]
    fn timestamps_moving_backwards_are_detected() {
        let t = base_time();
        let entries = chain(&[t + Duration::microseconds(10), t]);
        let broken = run(entries).err();
        assert!(
            broken.is_some_and(|b| b.reason.contains("Monotonic timestamp violation")),
            "backwards timestamp not reported"
        );
    }
}

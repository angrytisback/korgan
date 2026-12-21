//! Every key the application writes to the [`TokenStore`](super::cache::TokenStore), in one place.
//!
//! The same key is built by several use cases, the HTTP extractor and the Redis adapter (for
//! example `blacklist:session:<sid>` is written on revoke and read on every authenticated
//! request). A typo in one copy silently disables a security control, so each key has exactly one
//! constructor here and the unit tests pin the wire format: the strings are the on-disk Redis
//! contract and must not change without a migration.

use std::fmt::Display;
use std::net::{IpAddr, Ipv6Addr};

/// Prefix of the revoked-session markers (`blacklist:session:<session id>`).
pub const SESSION_BLACKLIST_PREFIX: &str = "blacklist:session:";

/// Length of a hyphenated UUID, the suffix of every session key.
const HYPHENATED_UUID_LEN: usize = 36;

/// Total length of a session blacklist key, for allocation-free construction.
pub const SESSION_BLACKLIST_KEY_LEN: usize = SESSION_BLACKLIST_PREFIX.len() + HYPHENATED_UUID_LEN;

/// Prefix of one-time WebSocket tickets.
const WS_TICKET_PREFIX: &str = "ws:ticket:";

/// Marker that `session_id` was revoked; checked on every authenticated request.
#[must_use]
pub fn session_blacklist(session_id: impl Display) -> String {
    format!("{SESSION_BLACKLIST_PREFIX}{session_id}")
}

/// One-time WebSocket ticket. Idempotent: a value that already carries the prefix is returned
/// unchanged, so callers may pass either the bare ticket or its key.
#[must_use]
pub fn ws_ticket(ticket: &str) -> String {
    if ticket.starts_with(WS_TICKET_PREFIX) {
        ticket.to_owned()
    } else {
        format!("{WS_TICKET_PREFIX}{ticket}")
    }
}

/// Single-use ticket proving the first factor while the MFA code is pending.
#[must_use]
pub fn mfa_ticket(ticket_hash: impl Display) -> String {
    format!("mfa_ticket:{ticket_hash}")
}

/// A TOTP code already redeemed by `user_id` (replay guard).
#[must_use]
pub fn totp_replay(user_id: impl Display, code: impl Display) -> String {
    format!("totp_used:{user_id}:{code}")
}

/// E-mail verification token.
#[must_use]
pub fn email_verification(token_hash: impl Display) -> String {
    format!("verify_email:{token_hash}")
}

/// Never-resolvable counterpart of [`email_verification`], written when the address is already
/// registered so both answers cost the same.
#[must_use]
pub fn email_verification_decoy(token_hash: impl Display) -> String {
    format!("verify_email_decoy:{token_hash}")
}

/// Username asked for in a registration whose e-mail address already had an account. It has to
/// look taken afterwards, exactly as if the registration had created an account.
#[must_use]
pub fn username_reservation(username: &str) -> String {
    format!("username_reserved:{}", username.to_ascii_lowercase())
}

/// Password-reset token.
#[must_use]
pub fn password_reset(token_hash: impl Display) -> String {
    format!("reset_password:{token_hash}")
}

/// Look-alike entry written for unknown accounts so both paths do the same work.
#[must_use]
pub fn password_reset_decoy(token_hash: impl Display) -> String {
    format!("reset_password_decoy:{token_hash}")
}

/// Marks a reset token as being redeemed right now (prevents concurrent double use).
#[must_use]
pub fn password_reset_inflight(token_hash: impl Display) -> String {
    format!("reset_inflight:{token_hash}")
}

/// Pointer to the user's most recent reset token; older links are burned through it.
#[must_use]
pub fn password_reset_latest(user_id: impl Display) -> String {
    format!("reset_latest:{user_id}")
}

/// Decoy counterpart of [`password_reset_latest`].
#[must_use]
pub fn password_reset_latest_decoy(token_hash: impl Display) -> String {
    format!("reset_latest_decoy:{token_hash}")
}

/// Pending WebAuthn authentication challenge.
#[must_use]
pub fn passkey_login_challenge(challenge_id: impl Display) -> String {
    format!("passkey:login:{challenge_id}")
}

/// Pending WebAuthn registration challenge, bound to the enrolling user.
#[must_use]
pub fn passkey_registration_challenge(user_id: impl Display, challenge_id: impl Display) -> String {
    format!("passkey:reg:{user_id}:{challenge_id}")
}

/// The part of a client address a rate-limit budget is attached to.
///
/// IPv4 (also IPv4-mapped IPv6) counts per address. IPv6 counts per /64: that is the smallest
/// block a customer is assigned, so a per-address budget could be escaped by using the next of
/// 2^64 addresses for every request.
fn rate_limit_client(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let network = Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64));
            format!("{network}/64")
        }
    }
}

/// Global per-client request budget.
#[must_use]
pub fn http_rate_limit(client: IpAddr) -> String {
    format!("http_rl:{}", rate_limit_client(client))
}

/// Per-client budget of one sensitive endpoint.
#[must_use]
pub fn endpoint_rate_limit(bucket: &str, client: IpAddr) -> String {
    format!("ep_rl:{bucket}:{}", rate_limit_client(client))
}

/// Per-client login budget.
#[must_use]
pub fn login_rate_limit(client: IpAddr) -> String {
    format!("login_ip:{}", rate_limit_client(client))
}

/// Per-mailbox budget of password-reset e-mails, whichever client asks for them.
#[must_use]
pub fn password_reset_account_limit(email_hash: impl Display) -> String {
    format!("reset_rl:{email_hash}")
}

/// Per-mailbox budget of "account already exists" notices, whichever client triggers them.
#[must_use]
pub fn registration_notice_limit(email_hash: impl Display) -> String {
    format!("register_rl:{email_hash}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// These literals are the Redis wire contract: changing one orphans live keys.
    #[test]
    fn key_formats_are_stable() {
        assert_eq!(session_blacklist("S"), "blacklist:session:S");
        assert_eq!(ws_ticket("T"), "ws:ticket:T");
        assert_eq!(mfa_ticket("H"), "mfa_ticket:H");
        assert_eq!(totp_replay("U", "123456"), "totp_used:U:123456");
        assert_eq!(email_verification("H"), "verify_email:H");
        assert_eq!(password_reset("H"), "reset_password:H");
        assert_eq!(password_reset_decoy("H"), "reset_password_decoy:H");
        assert_eq!(password_reset_inflight("H"), "reset_inflight:H");
        assert_eq!(password_reset_latest("U"), "reset_latest:U");
        assert_eq!(password_reset_latest_decoy("H"), "reset_latest_decoy:H");
        assert_eq!(passkey_login_challenge("C"), "passkey:login:C");
        assert_eq!(passkey_registration_challenge("U", "C"), "passkey:reg:U:C");
        assert_eq!(password_reset_account_limit("H"), "reset_rl:H");
        assert_eq!(registration_notice_limit("H"), "register_rl:H");
        assert_eq!(email_verification_decoy("H"), "verify_email_decoy:H");
        // Usernames are unique regardless of case.
        assert_eq!(username_reservation("Bob"), "username_reserved:bob");
    }

    #[test]
    fn rate_limit_keys_group_ipv6_by_64_and_ipv4_by_address() {
        let cases = [
            ("198.51.100.42", "198.51.100.42"),
            ("::ffff:198.51.100.42", "198.51.100.42"),
            ("2001:db8:1:2::1", "2001:db8:1:2::/64"),
            ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
            ("2001:db8:1:3::1", "2001:db8:1:3::/64"),
            ("::1", "::/64"),
        ];
        for (address, client) in cases {
            let Ok(ip) = address.parse::<IpAddr>() else {
                unreachable!("test address");
            };
            assert_eq!(http_rate_limit(ip), format!("http_rl:{client}"));
            assert_eq!(login_rate_limit(ip), format!("login_ip:{client}"));
            assert_eq!(
                endpoint_rate_limit("register", ip),
                format!("ep_rl:register:{client}")
            );
        }
    }

    #[test]
    fn ws_ticket_is_idempotent() {
        assert_eq!(ws_ticket("ws:ticket:T"), "ws:ticket:T");
        assert_eq!(ws_ticket(&ws_ticket("T")), "ws:ticket:T");
    }

    #[test]
    fn blacklist_key_length_matches_a_hyphenated_uuid() {
        let key = session_blacklist(uuid::Uuid::nil());
        assert_eq!(key.len(), SESSION_BLACKLIST_KEY_LEN);
    }
}

//! Boundaries and state changes of the domain types.

use std::net::{IpAddr, Ipv4Addr};

use chrono::{DateTime, Duration, Utc};
use korgan::domain::client_text::bounded;
use korgan::domain::entities::audit::{AuditEventStatus, AuditLog};
use korgan::domain::entities::mfa::UserMfa;
use korgan::domain::entities::oauth_account::OAuthProvider;
use korgan::domain::entities::passkey::Passkey;
use korgan::domain::entities::session::Session;
use korgan::domain::entities::user::{AccountStatus, User, UserRole};
use korgan::domain::errors::DomainError;
use korgan::domain::time::{saturating_add, saturating_sub};
use korgan::domain::value_objects::email::EmailAddress;
use korgan::domain::value_objects::ids::{RequestId, UserId};
use korgan::domain::value_objects::password::PasswordHash;
use korgan::domain::value_objects::username::Username;
use korgan::ports::services::AccessTokenClaims;
use uuid::Uuid;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$RdescudvJCsgt3ub+b7dWRWJTmaaJObG";

fn user() -> Result<User, DomainError> {
    Ok(User::with_password(
        EmailAddress::parse("ada@example.com")?,
        None,
        PasswordHash::new(HASH)?,
    ))
}

fn session(ttl: Duration) -> Session {
    Session::new(
        UserId::new(),
        "token-hash".to_owned(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        None,
        None,
        ttl,
    )
}

#[test]
fn a_lock_ends_at_its_exact_time() -> TestResult {
    let now = Utc::now();
    let mut user = user()?;
    user.verify_email(now);
    user.locked_until = Some(now);
    assert!(!user.is_locked(now));
    assert!(user.can_login(now).is_ok());
    let before = now - Duration::microseconds(1);
    assert!(user.is_locked(before));
    assert!(matches!(
        user.can_login(before),
        Err(DomainError::AccountLocked { until }) if until == now
    ));
    Ok(())
}

#[test]
fn account_changes_do_what_they_say() -> TestResult {
    let now = Utc::now();
    let mut user = user()?;
    user.ban(now);
    assert_eq!(user.status, AccountStatus::Suspended);
    user.unban(now);
    assert_eq!(user.status, AccountStatus::Unverified);
    user.verify_email(now);
    user.ban(now);
    user.unban(now);
    assert_eq!(user.status, AccountStatus::Active);

    user.failed_login_attempts = 3;
    user.locked_until = Some(now + Duration::hours(1));
    let new_hash = PasswordHash::new(HASH.replace("c29t", "d29t"))?;
    user.change_password(new_hash.clone(), now);
    assert_eq!(user.password_hash, Some(new_hash));
    assert_eq!((user.failed_login_attempts, user.locked_until), (0, None));
    Ok(())
}

#[test]
fn stored_names_of_states_and_roles_are_fixed() {
    // These texts are in the database and in tokens; changing one breaks existing data.
    let statuses = [
        (AccountStatus::Unverified, "unverified"),
        (AccountStatus::Active, "active"),
        (AccountStatus::Suspended, "suspended"),
        (AccountStatus::Deactivated, "deactivated"),
        (AccountStatus::PendingDeletion, "pending_deletion"),
    ];
    for (status, text) in statuses {
        assert_eq!((status.as_str(), status.to_string().as_str()), (text, text));
    }
    let roles = [
        (UserRole::User, "user", false),
        (UserRole::Admin, "admin", true),
        (UserRole::Superadmin, "superadmin", true),
    ];
    for (role, text, admin) in roles {
        assert_eq!((role.as_str(), role.to_string().as_str()), (text, text));
        assert_eq!(role.is_admin(), admin);
    }
    let providers = [
        (OAuthProvider::Google, "google"),
        (OAuthProvider::GitHub, "github"),
        (OAuthProvider::Apple, "apple"),
    ];
    for (provider, text) in providers {
        assert_eq!(
            (provider.as_str(), provider.to_string().as_str()),
            (text, text)
        );
    }
    assert_eq!(AuditEventStatus::Blocked.to_string(), "blocked");
}

#[test]
fn a_session_ends_at_its_exact_time() {
    let mut session = session(Duration::hours(1));
    let end = session.expires_at;
    let before = end - Duration::microseconds(1);
    assert!(session.is_valid(before) && !session.is_expired(before));
    assert!(!session.is_valid(end) && session.is_expired(end));

    session.limit_lifetime(Duration::hours(2));
    assert_eq!(session.expires_at, end, "a longer limit changes nothing");
    session.limit_lifetime(Duration::minutes(5));
    assert_eq!(
        session.expires_at,
        session.created_at + Duration::minutes(5)
    );
    let text = format!("{session:?}");
    assert!(text.contains("Session") && !text.contains("token-hash"));
}

#[test]
fn an_access_token_ends_at_its_exact_second() -> TestResult {
    let now = Utc::now();
    let claims = |exp: i64| -> Result<AccessTokenClaims, serde_json::Error> {
        serde_json::from_value(serde_json::json!({
            "sub": UserId::new(), "sid": Uuid::now_v7(), "role": "user", "status": "active",
            "iss": "https://id.example.com", "aud": "app", "jti": Uuid::now_v7().to_string(),
            "iat": 0, "nbf": 0, "auth_time": 0, "exp": exp,
        }))
    };
    assert!(claims(now.timestamp())?.is_expired(now));
    assert!(!claims(now.timestamp() + 1)?.is_expired(now));
    Ok(())
}

#[test]
fn dates_saturate_on_the_right_side() {
    let (min, max) = (DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC);
    let day = Duration::days(1);
    assert_eq!(saturating_add(max, day), max);
    assert_eq!(saturating_add(min, -day), min);
    assert_eq!(saturating_sub(min, day), min);
    assert_eq!(saturating_sub(max, -day), max);
}

#[test]
fn length_limits_include_their_last_value() -> TestResult {
    assert_eq!(bounded(Some("abcd".into()), 4).as_deref(), Some("abcd"));
    assert_eq!(bounded(Some("abcde".into()), 4).as_deref(), Some("abcd"));

    assert!(Username::new("abc").is_ok() && Username::new("ab").is_err());
    assert!(Username::new("a".repeat(30)).is_ok() && Username::new("a".repeat(31)).is_err());

    // 254 bytes: 64 before the sign, 189 behind it.
    let label = "d".repeat(60);
    let longest = format!(
        "{}@{label}.{label}.{label}.{}",
        "a".repeat(64),
        "e".repeat(6)
    );
    assert_eq!(longest.len(), 254);
    assert_eq!(EmailAddress::parse(&longest)?.as_ref(), longest);
    assert_eq!(
        EmailAddress::from_string(longest.clone())?.as_ref(),
        longest
    );
    for too_long in [format!("{longest}e"), "a".repeat(255)] {
        let refusals = [
            EmailAddress::parse(&too_long).err(),
            EmailAddress::from_string(too_long).err(),
        ];
        for refusal in refusals {
            let text = refusal.ok_or("accepted")?.to_string();
            assert!(text.contains("254"), "{text}");
        }
    }
    Ok(())
}

#[test]
fn values_come_out_as_they_went_in() -> TestResult {
    let email = EmailAddress::parse(" Ada@Example.com ")?;
    assert_eq!(email.to_string(), "ada@example.com");
    assert_eq!(email.into_inner(), "ada@example.com");
    for owned in ["Ada@Example.com", " Ada@Example.com\n"] {
        let email = EmailAddress::from_string(owned.to_owned())?;
        assert_eq!(email.as_ref(), "ada@example.com");
    }
    let name = Username::from_string(" Ada_1 ".to_owned())?;
    assert_eq!(
        (name.as_ref(), name.to_string().as_str()),
        ("Ada_1", "Ada_1")
    );
    assert_eq!(name.into_inner(), "Ada_1");

    let hash = PasswordHash::new(HASH)?;
    assert_eq!((hash.as_ref(), hash.to_string().as_str()), (HASH, HASH));
    assert_eq!(format!("{hash:?}"), "[REDACTED]");
    assert_eq!(String::from(hash.clone()), HASH);
    assert_eq!(hash.into_inner(), HASH);

    let uuid = Uuid::now_v7();
    let id = RequestId::from_uuid(uuid)?;
    assert_eq!(Uuid::from(id), uuid);
    assert_eq!(uuid.to_string().parse::<RequestId>()?, id);
    let mut buffer = [0; 36];
    assert_eq!(id.encode_hyphenated(&mut buffer), uuid.to_string());
    assert!(id.is_v7());
    assert!(!RequestId::from_uuid(Uuid::from_u128(1))?.is_v7());
    assert!(RequestId::from_uuid(Uuid::nil()).is_err());
    Ok(())
}

#[test]
fn domain_errors_name_the_field() {
    let refused = Username::new("a").err().map(|e| e.field_violations());
    assert_eq!(
        refused.map(|v| v
            .into_iter()
            .map(|v| v.field.to_string())
            .collect::<Vec<_>>()),
        Some(vec!["username".to_owned()])
    );
}

#[test]
fn using_a_passkey_updates_it() {
    let mut passkey = Passkey::new(UserId::new(), vec![1], serde_json::json!({"n": 1}), "Key");
    let now = Utc::now();
    passkey.record_usage(now);
    passkey.update_passkey_json(serde_json::json!({"n": 2}));
    assert_eq!(passkey.last_used_at, Some(now));
    assert_eq!(passkey.passkey_json, serde_json::json!({"n": 2}));
}

#[test]
fn the_filler_for_missing_backup_codes_is_no_code() {
    let mut mfa = UserMfa::new(UserId::new(), vec![7; 4], [9; 12], vec!["a".repeat(64)]);
    // The comparison is padded to ten entries with this value.
    assert!(!mfa.consume_backup_code(&"0".repeat(64)));
    assert_eq!(mfa.remaining_backup_codes_count(), 1);
    let text = format!("{mfa:?}");
    assert!(text.contains("UserMfa") && !text.contains("aaaa") && !text.contains("[7, 7"));
}

/// The chain must stay verifiable with an independent program, so the hash of a fixed entry is
/// built here step by step and compared, with every field different from its neighbours.
#[test]
fn the_audit_hash_covers_every_field() -> TestResult {
    use sha2::{Digest as _, Sha256};

    let user = UserId::new();
    let mut entry = AuditLog::new(
        Some(user),
        Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))),
        Some("agent/1".to_owned()),
        RequestId::new(),
        "login_success",
        AuditEventStatus::Success,
        serde_json::json!({"method": "password", "count": 12}),
    );
    entry.chain_to(Some("previous"));
    let text = format!(
        "previous|{}|{}|192.0.2.7|agent/1|{}|login_success|success|{}|{}",
        entry.id,
        user,
        entry.request_id,
        entry.created_at.timestamp(),
        entry.metadata
    );
    let mut hasher = Sha256::new();
    hasher.update(b"KORGAN_AUDIT_V1\0");
    hasher.update(text.as_bytes());
    let expected: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(entry.entry_hash.as_deref(), Some(expected.as_str()));
    Ok(())
}

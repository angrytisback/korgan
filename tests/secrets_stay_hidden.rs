//! Passwords, tokens and codes must not appear when a value is printed for a log.

use std::fmt::Debug;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use korgan::adapters::inbound::http::handlers::{auth, mfa, oauth, password};
use korgan::application::dto::{
    AuthTokensResult, ChangePasswordCommand, DisableTotpCommand, EnableTotpCommand, LoginCommand,
    MfaChallengeResult, OAuthCallbackCommand, OAuthUrlResult, RefreshTokenCommand, RegisterCommand,
    ResetPasswordCommand, TotpEnabledResult, TotpSetupResult, VerifyEmailCommand,
    VerifyMfaLoginCommand,
};
use korgan::domain::entities::oauth_account::OAuthProvider;
use korgan::domain::value_objects::{RequestId, SessionId, UserId};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SECRET: &str = "Hidden-Value-1";
const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn secret() -> String {
    SECRET.to_owned()
}

fn hidden(values: &[(&dyn Debug, &str)]) {
    for (value, still_visible) in values {
        let text = format!("{value:?} {value:#?}");
        assert!(!text.contains(SECRET), "printed: {text}");
        assert!(text.contains(still_visible), "`{still_visible}`: {text}");
    }
}

#[test]
fn commands_and_results_hide_their_secrets() {
    let request_id = RequestId::new();
    let user_id = UserId::new();
    let agent = Some("agent-seen".to_owned());
    hidden(&[
        (
            &RegisterCommand {
                email: "ada@example.com".to_owned(),
                password: secret(),
                username: None,
                ip_address: Some(IP),
                user_agent: agent.clone(),
                request_id,
            },
            "ada@example.com",
        ),
        (
            &LoginCommand {
                email: "ada@example.com".to_owned(),
                password: secret(),
                ip_address: IP,
                user_agent: agent.clone(),
                device_name: None,
                request_id,
            },
            "ada@example.com",
        ),
        (
            &RefreshTokenCommand {
                refresh_token: secret(),
                ip_address: IP,
                user_agent: agent.clone(),
                request_id,
            },
            "agent-seen",
        ),
        (
            &VerifyEmailCommand {
                token: secret(),
                ip_address: None,
                user_agent: agent.clone(),
                request_id,
            },
            "agent-seen",
        ),
        (
            &VerifyMfaLoginCommand {
                mfa_ticket: secret(),
                code: secret(),
                ip_address: IP,
                user_agent: agent.clone(),
                device_name: None,
                request_id,
            },
            "agent-seen",
        ),
        (
            &EnableTotpCommand {
                user_id,
                code: secret(),
                ip_address: None,
                user_agent: agent.clone(),
                request_id,
            },
            "agent-seen",
        ),
        (
            &DisableTotpCommand {
                user_id,
                current_password: secret(),
                ip_address: None,
                user_agent: agent.clone(),
                request_id,
            },
            "agent-seen",
        ),
        (
            &ResetPasswordCommand {
                token: secret(),
                new_password: secret(),
                ip_address: None,
                user_agent: agent.clone(),
                request_id,
            },
            "agent-seen",
        ),
        (
            &ChangePasswordCommand {
                user_id,
                current_session_id: None,
                current_password: secret(),
                new_password: secret(),
                ip_address: None,
                user_agent: agent.clone(),
                request_id,
            },
            "agent-seen",
        ),
        (
            &OAuthCallbackCommand {
                provider: OAuthProvider::Google,
                code: secret(),
                state: secret(),
                cookie_state: Some(secret()),
                ip_address: IP,
                user_agent: agent,
                device_name: None,
                request_id,
            },
            "Google",
        ),
        (
            &OAuthUrlResult {
                url: secret(),
                state: secret(),
            },
            "OAuthUrlResult",
        ),
        (
            &AuthTokensResult {
                access_token: secret(),
                refresh_token: secret(),
                token_type: "Bearer".into(),
                expires_in: 900,
                session_id: SessionId::new(),
            },
            "900",
        ),
        (
            &MfaChallengeResult {
                mfa_ticket: secret(),
                expires_in_secs: 300,
            },
            "300",
        ),
        (
            &TotpSetupResult {
                secret: secret(),
                qr_code_svg: secret(),
            },
            "TotpSetupResult",
        ),
        (
            &TotpEnabledResult {
                backup_codes: vec![secret()],
            },
            "TotpEnabledResult",
        ),
    ]);
}

#[test]
fn request_and_response_bodies_hide_their_secrets() -> TestResult {
    let all = serde_json::json!({
        "email": "ada@example.com", "password": SECRET, "current_password": SECRET,
        "new_password": SECRET, "token": SECRET, "ticket": SECRET, "mfa_ticket": SECRET,
        "code": SECRET, "state": SECRET,
    });
    let without_token = serde_json::json!({"refresh_token": SECRET});
    hidden(&[
        (
            &serde_json::from_value::<auth::RegisterRequest>(all.clone())?,
            "ada@example.com",
        ),
        (
            &serde_json::from_value::<auth::LoginRequest>(all.clone())?,
            "ada@example.com",
        ),
        (
            &serde_json::from_value::<auth::VerifyMfaRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<auth::RefreshTokenRequest>(without_token)?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<auth::VerifyEmailRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<auth::VerifyWsTicketRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<mfa::EnableTotpRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<mfa::DisableTotpRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<password::ResetPasswordRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<password::ChangePasswordRequest>(all.clone())?,
            "REDACTED",
        ),
        (
            &serde_json::from_value::<oauth::OAuthCallbackQuery>(all)?,
            "REDACTED",
        ),
        (
            &auth::WsTicketResponse {
                ticket: secret(),
                expires_in: 15,
            },
            "15",
        ),
        (
            &auth::MfaChallengeResponse {
                mfa_ticket: secret(),
                expires_in_secs: 300,
            },
            "300",
        ),
        (
            &mfa::TotpSetupResponse {
                secret: secret(),
                qr_code_svg: secret(),
            },
            "REDACTED",
        ),
        (
            &mfa::TotpEnabledResponse {
                backup_codes: vec![secret()],
            },
            "REDACTED",
        ),
        (
            &oauth::OAuthUrlResponse {
                url: secret(),
                state: secret(),
            },
            "REDACTED",
        ),
    ]);
    Ok(())
}

/// Catches types that are added later: a field with such a name in plain text needs a
/// `Debug` written by hand.
#[test]
fn no_type_prints_a_plain_text_secret_by_default() -> TestResult {
    fn sources(dir: &Path, found: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_dir() {
                sources(&path, found)?;
            } else if path.extension().is_some_and(|e| e == "rs") {
                found.push(path);
            }
        }
        Ok(())
    }
    const NAMES: [&str; 14] = [
        "password",
        "current_password",
        "new_password",
        "secret",
        "client_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "ticket",
        "mfa_ticket",
        "backup_codes",
        "code_verifier",
        "private_key_pem",
    ];
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    )?;
    let mut checked = 0;
    let mut problems = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)?;
        let (mut derived, mut inside) = (false, false);
        for line in text.lines().map(str::trim) {
            if line.starts_with("#[derive(") {
                derived = line.contains("Debug");
            } else if line.contains("struct ") && line.ends_with('{') {
                inside = derived;
                derived = false;
            } else if line == "}" {
                inside = false;
            } else if let Some((name, kind)) = line.split_once(": ") {
                let name = name.rsplit(' ').next().unwrap_or(name);
                let plain = kind.starts_with("String")
                    || kind.starts_with("Option<String")
                    || kind.starts_with("Vec<String")
                    || kind.starts_with("&");
                if NAMES.contains(&name) && plain {
                    checked += 1;
                    if inside {
                        problems.push(format!("{}: {line}", file.display()));
                    }
                }
            }
        }
    }
    assert!(checked > 20, "the search found only {checked} fields");
    assert!(problems.is_empty(), "{problems:#?}");
    Ok(())
}

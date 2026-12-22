//! How the program behaves towards the services it calls: SMTP server, Google, GitHub, Apple.
//!
//! Every server in here is a small imitation on `127.0.0.1`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::http::{StatusCode, Uri};
use axum::routing::any;
use base64::Engine as _;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use korgan::adapters::outbound::mail::SmtpMailProvider;
use korgan::adapters::outbound::oauth::{
    AppleOAuthAdapter, GithubOAuthAdapter, GoogleOAuthAdapter,
};
use korgan::bootstrap::build_state;
use korgan::config::{Settings, SmtpSettings, SmtpTls};
use korgan::domain::value_objects::EmailAddress;
use korgan::ports::services::{MailProvider, OAuthProviderPort};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use secrecy::SecretString;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const CLIENT_SECRET: &str = "client-secret-of-this-test";
const ACCESS_TOKEN: &str = "access-token-of-this-test";
// Throwaway key shared by the tests; it is not used anywhere else.
const ED25519_PEM: &str = "-----BEGIN PRIVATE KEY-----\\nMC4CAQAwBQYDK2VwBCIEIGmqS8Rrsu1ezj6/r3jUR68wWBl0WT1xiexK/QbsuPjc\\n-----END PRIVATE KEY-----";
const SMTP_PASSWORD: &str = "smtp-password-of-this-test";

/// An SMTP server that records what it receives and answers `RCPT` with `recipient_reply`.
async fn smtp_server(
    extensions: &'static str,
    recipient_reply: &'static str,
) -> std::io::Result<(u16, Arc<Mutex<Vec<String>>>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&received);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (reader, mut writer) = stream.into_split();
            let mut lines = BufReader::new(reader).lines();
            let _ = writer.write_all(b"220 test ESMTP\r\n").await;
            let mut in_message = false;
            while let Ok(Some(line)) = lines.next_line().await {
                if let Ok(mut log) = log.lock() {
                    log.push(line.clone());
                }
                let reply = match line.split([' ', ':']).next().unwrap_or_default() {
                    _ if in_message && line != "." => continue,
                    "." => {
                        in_message = false;
                        "250 stored\r\n"
                    }
                    "EHLO" => extensions,
                    "AUTH" => "235 accepted\r\n",
                    "RCPT" => recipient_reply,
                    "DATA" => {
                        in_message = true;
                        "354 go ahead\r\n"
                    }
                    "QUIT" => "221 bye\r\n",
                    _ => "250 ok\r\n",
                };
                if writer.write_all(reply.as_bytes()).await.is_err() {
                    break;
                }
            }
        }
    });
    Ok((port, received))
}

fn smtp(port: u16, tls: SmtpTls) -> SmtpSettings {
    SmtpSettings {
        host: "127.0.0.1".to_owned(),
        port,
        username: Some("mailer".to_owned()),
        password: Some(SecretString::from(SMTP_PASSWORD)),
        tls,
    }
}

fn received(log: &Mutex<Vec<String>>) -> Result<String, Box<dyn std::error::Error>> {
    Ok(log.lock().map_err(|_| "poisoned")?.join("\n"))
}

#[tokio::test]
async fn an_email_reaches_the_smtp_server_with_both_bodies() -> TestResult {
    let (port, log) = smtp_server("250-test\r\n250 AUTH PLAIN\r\n", "250 ok\r\n").await?;
    let mail = SmtpMailProvider::new("Shop <no-reply@example.com>", &smtp(port, SmtpTls::None))?;
    let to = EmailAddress::parse("ada@example.com")?;
    mail.send_email(&to, "Hello Ada", "plain words", "<p>rich words</p>")
        .await?;

    let log = received(&log)?;
    for expected in [
        "MAIL FROM:<no-reply@example.com>",
        "RCPT TO:<ada@example.com>",
        "Subject: Hello Ada",
        "plain words",
        "<p>rich words</p>",
        "multipart/alternative",
    ] {
        assert!(log.contains(expected), "`{expected}` missing in:\n{log}");
    }
    assert!(!format!("{mail:?}").contains(SMTP_PASSWORD));
    Ok(())
}

#[tokio::test]
async fn a_refused_recipient_is_an_error_without_the_message() -> TestResult {
    let (port, _log) =
        smtp_server("250-test\r\n250 AUTH PLAIN\r\n", "550 no such user\r\n").await?;
    let mail = SmtpMailProvider::new("no-reply@example.com", &smtp(port, SmtpTls::None))?;
    let to = EmailAddress::parse("ada@example.com")?;
    let error = mail
        .send_email(&to, "Reset", "https://id.example.com/reset?token=abc", "")
        .await
        .err()
        .ok_or("the refusal was ignored")?
        .to_string();
    assert!(error.contains("no such user"), "{error}");
    assert!(!error.contains("token=abc") && !error.contains(SMTP_PASSWORD));
    Ok(())
}

/// A server (or someone in between) that does not offer encryption must get neither the
/// password nor the message, in both encrypted modes.
#[tokio::test]
async fn encrypted_modes_never_fall_back_to_plain_text() -> TestResult {
    let to = EmailAddress::parse("ada@example.com")?;
    for tls in [SmtpTls::Starttls, SmtpTls::Tls] {
        let (port, log) = smtp_server("250-test\r\n250 AUTH PLAIN\r\n", "250 ok\r\n").await?;
        let mail = SmtpMailProvider::new("no-reply@example.com", &smtp(port, tls))?;
        let sent = tokio::time::timeout(
            Duration::from_secs(5),
            mail.send_email(&to, "Reset", "the secret link", ""),
        )
        .await;
        assert!(!matches!(sent, Ok(Ok(()))), "{tls:?} sent without TLS");
        let log = received(&log)?;
        assert!(
            !log.contains("AUTH") && !log.contains("MAIL") && !log.contains("secret link"),
            "{tls:?}: {log}"
        );
    }
    Ok(())
}

#[test]
fn an_unusable_sender_address_is_refused_at_start() {
    let error = SmtpMailProvider::new("not an address", &smtp(25, SmtpTls::None))
        .err()
        .map(|error| error.to_string());
    assert!(error.is_some_and(|e| e.contains("invalid sender address")));
}

/// Path, status and body of one answer.
type Answer = (&'static str, u16, String);
/// The answers of a server and the text the resulting error must contain.
type Case<'a> = (&'a [Answer], &'a str);

/// Answers each path with a fixed status and body.
async fn web_server(answers: &[Answer]) -> Result<String, Box<dyn std::error::Error>> {
    let answers: Arc<HashMap<_, _>> = Arc::new(
        answers
            .iter()
            .map(|(path, status, body)| (*path, (*status, body.clone())))
            .collect(),
    );
    let app = Router::new().fallback(any(move |uri: Uri| {
        let answers = Arc::clone(&answers);
        async move {
            match answers.get(uri.path()) {
                Some((status, body)) => (
                    StatusCode::from_u16(*status).unwrap_or(StatusCode::IM_A_TEAPOT),
                    body.clone(),
                ),
                None => (StatusCode::NOT_FOUND, String::new()),
            }
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    tokio::spawn(async move { axum::serve(listener, app).await });
    Ok(base)
}

/// Exchanges a code and returns the error, which must not contain a secret.
async fn refusal(provider: &dyn OAuthProviderPort) -> Result<String, Box<dyn std::error::Error>> {
    let error = provider
        .exchange_code("code-of-this-test", "verifier-of-this-test")
        .await
        .err()
        .ok_or("the exchange succeeded")?;
    let text = format!("{error} {error:?}");
    for secret in [
        CLIENT_SECRET,
        ACCESS_TOKEN,
        "code-of-this-test",
        "verifier-of-this-test",
    ] {
        assert!(!text.contains(secret), "secret in the error: {text}");
    }
    Ok(error.to_string())
}

fn token() -> String {
    format!(r#"{{"access_token":"{ACCESS_TOKEN}","token_type":"bearer"}}"#)
}

#[tokio::test]
async fn github_failures_become_errors_without_secrets() -> TestResult {
    let user = r#"{"id":7,"login":"ada","name":null,"email":"public@example.com"}"#.to_owned();
    let unverified = r#"[{"email":"ada@example.com","primary":true,"verified":false}]"#.to_owned();
    let cases: [Case<'_>; 8] = [
        (
            &[("/token", 500, "down".into())],
            "token exchange error (500",
        ),
        (
            &[("/token", 200, "<html>".into())],
            "failed to parse token response",
        ),
        (
            &[("/token", 200, token()), ("/user", 403, "no".into())],
            "user fetch error (403",
        ),
        (
            &[("/token", 200, token()), ("/user", 200, "{}".into())],
            "failed to parse user response",
        ),
        (
            &[("/token", 200, token()), ("/user", 200, user.clone())],
            "emails fetch error (404",
        ),
        (
            &[
                ("/token", 200, token()),
                ("/user", 200, user.clone()),
                ("/emails", 200, "{}".into()),
            ],
            "failed to parse emails response",
        ),
        (
            &[
                ("/token", 200, token()),
                ("/user", 200, user.clone()),
                ("/emails", 200, unverified),
            ],
            "no verified email",
        ),
        (
            &[
                ("/token", 200, token()),
                ("/user", 200, user),
                (
                    "/emails",
                    200,
                    r#"[{"email":"broken","primary":true,"verified":true}]"#.into(),
                ),
            ],
            "invalid email from github",
        ),
    ];
    for (answers, expected) in cases {
        let base = web_server(answers).await?;
        let github = GithubOAuthAdapter::with_endpoints(
            "client",
            SecretString::from(CLIENT_SECRET),
            "https://id.example.com/callback",
            format!("{base}/authorize"),
            format!("{base}/token"),
            format!("{base}/user"),
            format!("{base}/emails"),
        )?;
        let error = refusal(&github).await?;
        assert!(error.contains(expected), "expected `{expected}`: {error}");
        assert!(!format!("{github:?}").contains(CLIENT_SECRET));
    }
    Ok(())
}

#[tokio::test]
async fn google_failures_become_errors_without_secrets() -> TestResult {
    let cases: [Case<'_>; 5] = [
        (
            &[("/token", 400, "bad".into())],
            "token exchange error (400",
        ),
        (
            &[("/token", 200, "[]".into())],
            "failed to parse token response",
        ),
        (
            &[("/token", 200, token()), ("/user", 500, "down".into())],
            "userinfo fetch error (500",
        ),
        (
            &[("/token", 200, token()), ("/user", 200, "[]".into())],
            "failed to parse userinfo",
        ),
        (
            &[
                ("/token", 200, token()),
                (
                    "/user",
                    200,
                    r#"{"sub":"1","email":"ada@example.com","email_verified":false}"#.into(),
                ),
            ],
            "not verified",
        ),
    ];
    for (answers, expected) in cases {
        let base = web_server(answers).await?;
        let google = GoogleOAuthAdapter::with_endpoints(
            "client",
            SecretString::from(CLIENT_SECRET),
            "https://id.example.com/callback",
            format!("{base}/authorize"),
            format!("{base}/token"),
            format!("{base}/user"),
        )?;
        let error = refusal(&google).await?;
        assert!(error.contains(expected), "expected `{expected}`: {error}");
        assert!(!format!("{google:?}").contains(CLIENT_SECRET));
    }
    Ok(())
}

/// A fresh P-256 key in the form Apple hands out.
fn apple_key() -> Result<SecretString, Box<dyn std::error::Error>> {
    let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .map_err(|_| "no key")?;
    let body = BASE64_STANDARD.encode(der.as_ref());
    Ok(SecretString::from(format!(
        "-----BEGIN {0}-----
{body}
-----END {0}-----",
        "PRIVATE KEY"
    )))
}

fn apple_token(header: &str) -> String {
    let encode = |text: &str| BASE64_URL_SAFE_NO_PAD.encode(text);
    format!(
        r#"{{"id_token":"{}.{}.{}"}}"#,
        encode(header),
        encode("{}"),
        encode("signature")
    )
}

fn jwks(key: &str) -> String {
    format!(r#"{{"keys":[{key}]}}"#)
}

#[tokio::test]
async fn apple_tokens_with_a_wrong_header_or_key_are_refused() -> TestResult {
    let good = r#"{"alg":"RS256","kid":"k1"}"#;
    let cases: [(u16, String, u16, String, &str); 14] = [
        (
            500,
            "down".into(),
            200,
            String::new(),
            "token exchange error (500",
        ),
        (
            200,
            "{}".into(),
            200,
            String::new(),
            "failed to parse Apple token response",
        ),
        (
            200,
            r#"{"id_token":"only.two"}"#.into(),
            200,
            String::new(),
            "expected 3 segments",
        ),
        (
            200,
            r#"{"id_token":"*.e30.e30"}"#.into(),
            200,
            String::new(),
            "header b64",
        ),
        (200, apple_token("[]x"), 200, String::new(), "header JSON"),
        (
            200,
            apple_token(r#"{"alg":"none","kid":"k1"}"#),
            200,
            String::new(),
            "unsupported Apple id_token alg 'none'",
        ),
        (
            200,
            apple_token(r#"{"alg":"HS256","kid":"k1"}"#),
            200,
            String::new(),
            "unsupported Apple id_token alg 'HS256'",
        ),
        (
            200,
            apple_token(r#"{"alg":"RS256","kid":"k1","crit":["x"]}"#),
            200,
            String::new(),
            "critical",
        ),
        (
            200,
            apple_token(r#"{"alg":"RS256","kid":" "}"#),
            200,
            String::new(),
            "missing 'kid'",
        ),
        (
            200,
            apple_token(good),
            503,
            "down".into(),
            "error status 503",
        ),
        (
            200,
            apple_token(good),
            200,
            "[]x".into(),
            "parse Apple JWKS",
        ),
        (
            200,
            apple_token(good),
            200,
            jwks(r#"{"kty":"EC","kid":"k1","n":"AQAB","e":"AQAB"}"#),
            "must be RSA",
        ),
        (
            200,
            apple_token(good),
            200,
            jwks(r#"{"kty":"RSA","kid":"k1","use":"enc","n":"AQAB","e":"AQAB"}"#),
            "must be 'sig'",
        ),
        (
            200,
            apple_token(good),
            200,
            jwks(r#"{"kty":"RSA","kid":"k1","alg":"RS512","n":"AQAB","e":"AQAB"}"#),
            "algorithm mismatch",
        ),
    ];
    let key = apple_key()?;
    for (token_status, token_body, keys_status, keys_body, expected) in cases {
        let base = web_server(&[
            ("/token", token_status, token_body),
            ("/keys", keys_status, keys_body),
        ])
        .await?;
        let apple = AppleOAuthAdapter::with_endpoints(
            "com.example.web",
            "TEAM123456",
            "KEY1234567",
            &key,
            "https://id.example.com/callback",
            format!("{base}/authorize"),
            format!("{base}/token"),
            format!("{base}/keys"),
        )?;
        let error = refusal(&apple).await?;
        assert!(error.contains(expected), "expected `{expected}`: {error}");
    }
    Ok(())
}

/// Every provider can be switched on together; only pools that connect later are created.
#[tokio::test]
async fn all_providers_can_be_enabled_together() -> TestResult {
    let mut settings = Settings::load_from_env(HashMap::from([
        (
            "DATABASE_URL".to_owned(),
            "postgres://u:p@127.0.0.1:1/none".to_owned(),
        ),
        ("REDIS_URL".to_owned(), "redis://127.0.0.1:1".to_owned()),
        (
            "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM".to_owned(),
            ED25519_PEM.to_owned(),
        ),
        (
            "KORGAN__CRYPTO__AES_MASTER_KEY".to_owned(),
            BASE64_STANDARD.encode([7_u8; 32]),
        ),
    ]))?;
    settings.mail.provider = korgan::config::MailProvider::Smtp;
    let oauth = &mut settings.oauth;
    for provider in [&mut oauth.google, &mut oauth.github] {
        provider.enabled = true;
        provider.client_id = Some("client".to_owned());
        provider.client_secret = Some(SecretString::from(CLIENT_SECRET));
        provider.redirect_uri = Some("http://localhost:8080/callback".to_owned());
    }
    oauth.apple.enabled = true;
    oauth.apple.client_id = Some("com.example.web".to_owned());
    oauth.apple.team_id = Some("TEAM123456".to_owned());
    oauth.apple.key_id = Some("KEY1234567".to_owned());
    oauth.apple.private_key_pem = Some(apple_key()?);
    oauth.apple.redirect_uri = Some("http://localhost:8080/callback".to_owned());

    let (state, _worker) = build_state(Arc::new(settings.clone())).map_err(|e| e.to_string())?;
    let text = format!("{state:?}");
    assert!(!text.contains(CLIENT_SECRET) && !text.contains("PRIVATE KEY"));

    settings.mail.provider = korgan::config::MailProvider::Resend;
    let missing = build_state(Arc::new(settings.clone()))
        .err()
        .map(|e| e.to_string());
    assert!(missing.is_some_and(|e| e.contains("mail.resend.api_key")));
    settings.mail.resend.api_key = Some(SecretString::from("resend-key-of-this-test"));
    build_state(Arc::new(settings.clone())).map_err(|e| e.to_string())?;

    settings.oauth.github.client_secret = Some(SecretString::from(" "));
    let missing = build_state(Arc::new(settings)).err().map(|e| e.to_string());
    assert!(missing.is_some_and(|e| e.contains("oauth.github.client_secret")));
    Ok(())
}

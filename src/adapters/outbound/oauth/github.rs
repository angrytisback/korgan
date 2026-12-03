//! GitHub OAuth Apps outbound adapter.

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::adapters::outbound::http_client::{
    MAX_OUTBOUND_RESPONSE_BYTES, create_hardened_client, is_https_url, read_response_body_limited,
    sanitize_upstream_error_body,
};
use crate::domain::entities::OAuthProvider;
use crate::domain::value_objects::EmailAddress;
use crate::ports::errors::PortError;
use crate::ports::services::{OAuthProfile, OAuthProviderPort};

const GITHUB_AUTH_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const GITHUB_USER_URL: &str = "https://api.github.com/user";
const GITHUB_EMAILS_URL: &str = "https://api.github.com/user/emails";

/// Outbound adapter for GitHub OAuth.
#[derive(Clone)]
pub struct GithubOAuthAdapter {
    client: reqwest::Client,
    client_id: String,
    client_secret: SecretString,
    redirect_uri: String,
    auth_url: String,
    token_url: String,
    user_url: String,
    emails_url: String,
}

impl std::fmt::Debug for GithubOAuthAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GithubOAuthAdapter")
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct GithubTokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct GithubUser {
    id: i64,
    login: String,
    name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct GithubEmail {
    email: String,
    #[serde(default)]
    primary: bool,
    #[serde(default)]
    verified: bool,
}

impl GithubOAuthAdapter {
    /// Creates a new [`GithubOAuthAdapter`].
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the hardened HTTP client cannot be built.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
    ) -> Result<Self, PortError> {
        Self::with_endpoints(
            client_id,
            client_secret,
            redirect_uri,
            GITHUB_AUTH_URL,
            GITHUB_TOKEN_URL,
            GITHUB_USER_URL,
            GITHUB_EMAILS_URL,
        )
    }

    /// Creates an adapter with custom endpoints (useful for integration testing).
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the hardened HTTP client cannot be built; the
    /// adapter never falls back to an unhardened client.
    pub fn with_endpoints(
        client_id: impl Into<String>,
        client_secret: SecretString,
        redirect_uri: impl Into<String>,
        auth_url: impl Into<String>,
        token_url: impl Into<String>,
        user_url: impl Into<String>,
        emails_url: impl Into<String>,
    ) -> Result<Self, PortError> {
        let token_url_str = token_url.into();
        let user_url_str = user_url.into();
        let emails_url_str = emails_url.into();

        let allow_http = !is_https_url(&token_url_str)
            || !is_https_url(&user_url_str)
            || !is_https_url(&emails_url_str);
        let client = create_hardened_client("github", allow_http)?;

        Ok(Self {
            client,
            client_id: client_id.into(),
            client_secret,
            redirect_uri: redirect_uri.into(),
            auth_url: auth_url.into(),
            token_url: token_url_str,
            user_url: user_url_str,
            emails_url: emails_url_str,
        })
    }
}

#[async_trait]
impl OAuthProviderPort for GithubOAuthAdapter {
    fn provider(&self) -> OAuthProvider {
        OAuthProvider::GitHub
    }

    fn build_authorization_url(&self, state: &str, code_challenge: &str) -> String {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", "read:user user:email")
            .append_pair("state", state)
            .append_pair("code_challenge", code_challenge)
            .append_pair("code_challenge_method", "S256")
            .finish();
        format!("{}?{query}", self.auth_url)
    }

    async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<OAuthProfile, PortError> {
        let params = [
            ("code", code),
            ("client_id", &self.client_id),
            ("client_secret", self.client_secret.expose_secret()),
            ("redirect_uri", &self.redirect_uri),
            ("code_verifier", code_verifier),
        ];

        let res = self
            .client
            .post(&self.token_url)
            .header("Accept", "application/json")
            .form(&params)
            .send()
            .await
            .map_err(|e| {
                PortError::external_service(
                    "github",
                    format!("token request failed: {e}"),
                    Some(Box::new(e)),
                )
            })?;

        let status = res.status();
        let body_bytes = Zeroizing::new(
            read_response_body_limited("github", res, MAX_OUTBOUND_RESPONSE_BYTES).await?,
        );

        if !status.is_success() {
            let body_str = sanitize_upstream_error_body(&body_bytes);
            return Err(PortError::external_service(
                "github",
                format!("token exchange error ({status}): {body_str}"),
                None,
            ));
        }

        let token_data: GithubTokenResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
            PortError::external_service(
                "github",
                format!("failed to parse token response: {e}"),
                Some(Box::new(e)),
            )
        })?;
        drop(body_bytes);

        let user_res = self
            .client
            .get(&self.user_url)
            .bearer_auth(&token_data.access_token)
            .header("User-Agent", "korgan")
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| {
                PortError::external_service(
                    "github",
                    format!("user fetch failed: {e}"),
                    Some(Box::new(e)),
                )
            })?;

        let user_status = user_res.status();
        let user_bytes =
            read_response_body_limited("github", user_res, MAX_OUTBOUND_RESPONSE_BYTES).await?;

        if !user_status.is_success() {
            let body_str = sanitize_upstream_error_body(&user_bytes);
            return Err(PortError::external_service(
                "github",
                format!("user fetch error ({user_status}): {body_str}"),
                None,
            ));
        }

        let gh_user: GithubUser = serde_json::from_slice(&user_bytes).map_err(|e| {
            PortError::external_service(
                "github",
                format!("failed to parse user response: {e}"),
                Some(Box::new(e)),
            )
        })?;

        // Fetch verified email from /user/emails; never trust unverified public profile email
        let emails_res = self
            .client
            .get(&self.emails_url)
            .bearer_auth(&token_data.access_token)
            .header("User-Agent", "korgan")
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| {
                PortError::external_service(
                    "github",
                    format!("emails fetch failed: {e}"),
                    Some(Box::new(e)),
                )
            })?;
        drop(token_data);

        let emails_status = emails_res.status();
        let emails_bytes =
            read_response_body_limited("github", emails_res, MAX_OUTBOUND_RESPONSE_BYTES).await?;

        if !emails_status.is_success() {
            let body_str = sanitize_upstream_error_body(&emails_bytes);
            return Err(PortError::external_service(
                "github",
                format!("emails fetch error ({emails_status}): {body_str}"),
                None,
            ));
        }

        let emails: Vec<GithubEmail> = serde_json::from_slice(&emails_bytes).map_err(|e| {
            PortError::external_service(
                "github",
                format!("failed to parse emails response: {e}"),
                Some(Box::new(e)),
            )
        })?;

        let verified_email = emails
            .iter()
            .find(|e| e.primary && e.verified)
            .or_else(|| emails.iter().find(|e| e.verified))
            .ok_or_else(|| {
                PortError::security(
                    "github account has no verified email (no verified email found on github account)",
                )
            })?;

        let email = EmailAddress::parse(&verified_email.email).map_err(|e| {
            PortError::external_service("github", format!("invalid email from github: {e}"), None)
        })?;

        Ok(OAuthProfile {
            provider: OAuthProvider::GitHub,
            provider_user_id: gh_user.id.to_string(),
            email,
            name: gh_user.name.or(Some(gh_user.login)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_github_email_selection_prefers_primary_verified() {
        let emails = [
            GithubEmail {
                email: "unverified@example.com".to_string(),
                primary: true,
                verified: false,
            },
            GithubEmail {
                email: "verified_secondary@example.com".to_string(),
                primary: false,
                verified: true,
            },
        ];

        let selected = emails
            .iter()
            .find(|e| e.primary && e.verified)
            .or_else(|| emails.iter().find(|e| e.verified));

        assert_eq!(
            selected.map(|e| e.email.as_str()),
            Some("verified_secondary@example.com")
        );
    }

    #[test]
    fn test_github_email_selection_rejects_unverified_only() {
        let emails = [
            GithubEmail {
                email: "unverified1@example.com".to_string(),
                primary: true,
                verified: false,
            },
            GithubEmail {
                email: "unverified2@example.com".to_string(),
                primary: false,
                verified: false,
            },
        ];

        let selected = emails
            .iter()
            .find(|e| e.primary && e.verified)
            .or_else(|| emails.iter().find(|e| e.verified));

        assert!(selected.is_none());
    }

    #[tokio::test]
    async fn exchange_code_speaks_the_github_protocol() -> Result<(), Box<dyn std::error::Error>> {
        use crate::adapters::outbound::test_support::{Canned, serve_script};

        let user = r#"{"login":"octocat","id":583231,"node_id":"MDQ6VXNlcjU4MzIzMQ==","avatar_url":"https://avatars.githubusercontent.com/u/583231","type":"User","site_admin":false,"name":"The Octocat","email":null,"public_repos":8}"#;
        let emails = r#"[{"email":"octocat@users.noreply.github.com","primary":false,"verified":true,"visibility":null},{"email":"octocat@example.com","primary":true,"verified":true,"visibility":"public"}]"#;
        let (base, server) = serve_script(vec![
            Canned::ok(r#"{"access_token":"gho_abc","scope":"user:email","token_type":"bearer"}"#),
            Canned::ok(user),
            Canned::ok(emails),
        ])
        .await?;
        let adapter = GithubOAuthAdapter::with_endpoints(
            "cid",
            SecretString::from("csecret"),
            "https://app.example.com/cb",
            format!("{base}/authorize"),
            format!("{base}/login/oauth/access_token"),
            format!("{base}/user"),
            format!("{base}/user/emails"),
        )?;

        let profile = adapter.exchange_code("the-code", "the-verifier").await?;
        let requests = server.await??;

        assert_eq!(profile.provider_user_id, "583231");
        assert_eq!(profile.email.as_str(), "octocat@example.com");
        assert_eq!(profile.name.as_deref(), Some("The Octocat"));
        let [token, user, emails] = requests.as_slice() else {
            return Err("expected three requests".into());
        };
        assert!(
            token.starts_with("post /login/oauth/access_token "),
            "{token}"
        );
        assert!(token.contains("accept: application/json"), "{token}");
        assert!(token.contains("user-agent: "), "{token}");
        assert!(token.contains("code=the-code"), "{token}");
        assert!(token.contains("code_verifier=the-verifier"), "{token}");
        assert!(user.starts_with("get /user "), "{user}");
        assert!(user.contains("authorization: bearer gho_abc"), "{user}");
        assert!(user.contains("user-agent: "), "{user}");
        assert!(emails.starts_with("get /user/emails "), "{emails}");
        Ok(())
    }

    #[tokio::test]
    async fn a_200_error_body_from_the_token_endpoint_is_an_error()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::adapters::outbound::test_support::{Canned, serve_script};

        // GitHub reports a bad or expired code with HTTP 200 and an `error` field.
        let (base, server) = serve_script(vec![Canned::ok(
            r#"{"error":"bad_verification_code","error_description":"The code passed is incorrect or expired."}"#,
        )])
        .await?;
        let adapter = GithubOAuthAdapter::with_endpoints(
            "cid",
            SecretString::from("csecret"),
            "https://app.example.com/cb",
            format!("{base}/authorize"),
            format!("{base}/token"),
            format!("{base}/user"),
            format!("{base}/user/emails"),
        )?;

        let result = adapter.exchange_code("stale", "verifier").await;
        server.await??;

        assert!(
            matches!(result, Err(PortError::ExternalService { .. })),
            "{result:?}"
        );
        Ok(())
    }
}

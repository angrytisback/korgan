//! Generates external OAuth authorization URL and stores CSRF state token.

use std::sync::Arc;
use std::time::Duration;

use crate::application::dto::OAuthUrlResult;
use crate::application::error::AppError;
use crate::application::use_cases::token_utils::{generate_opaque_token, pkce_s256_challenge};
use crate::domain::entities::OAuthProvider;
use crate::ports::cache::TokenStore;
use crate::ports::services::OAuthProviderPort;

/// How long a started sign-in stays valid. The state cookie lives equally long.
pub const OAUTH_STATE_TTL: Duration = Duration::from_mins(10);

/// Generates an authorization URL with a temporary anti-CSRF state token.
#[derive(Clone)]
pub struct GenerateOAuthUrlUseCase {
    google_provider: Arc<dyn OAuthProviderPort>,
    github_provider: Arc<dyn OAuthProviderPort>,
    apple_provider: Option<Arc<dyn OAuthProviderPort>>,
    token_store: Arc<dyn TokenStore>,
    state_ttl: Duration,
}

impl std::fmt::Debug for GenerateOAuthUrlUseCase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GenerateOAuthUrlUseCase")
            .field("state_ttl", &self.state_ttl)
            .finish_non_exhaustive()
    }
}

impl GenerateOAuthUrlUseCase {
    /// Creates a new [`GenerateOAuthUrlUseCase`].
    #[must_use]
    pub fn new(
        google_provider: Arc<dyn OAuthProviderPort>,
        github_provider: Arc<dyn OAuthProviderPort>,
        token_store: Arc<dyn TokenStore>,
        state_ttl: Duration,
    ) -> Self {
        Self {
            google_provider,
            github_provider,
            apple_provider: None,
            token_store,
            state_ttl,
        }
    }

    /// Attaches the Apple Sign-In OAuth2 provider adapter.
    #[must_use]
    pub fn with_apple_provider(mut self, apple_provider: Arc<dyn OAuthProviderPort>) -> Self {
        self.apple_provider = Some(apple_provider);
        self
    }

    /// Executes the generation workflow for the given provider.
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Forbidden`] if the provider is not enabled, or another
    /// [`AppError`] if state caching fails.
    pub async fn execute(&self, provider: OAuthProvider) -> Result<OAuthUrlResult, AppError> {
        let adapter = match provider {
            OAuthProvider::Google => Some(&self.google_provider),
            OAuthProvider::GitHub => Some(&self.github_provider),
            OAuthProvider::Apple => self.apple_provider.as_ref(),
        }
        .filter(|adapter| adapter.is_enabled())
        .ok_or(AppError::Forbidden)?;

        let (raw_state, _) = generate_opaque_token();
        // RFC 7636: 256-bit random verifier, kept server-side next to the state.
        let (code_verifier, _) = generate_opaque_token();
        let code_challenge = pkce_s256_challenge(&code_verifier);

        let url = adapter.build_authorization_url(&raw_state, &code_challenge);

        let state_key = format!("oauth:state:{}:{}", provider.as_str(), raw_state);
        self.token_store
            .set_token(&state_key, &code_verifier, self.state_ttl)
            .await?;

        Ok(OAuthUrlResult {
            url,
            state: raw_state,
        })
    }
}

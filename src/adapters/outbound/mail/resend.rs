//! Resend REST API mail provider using `reqwest`.

use async_trait::async_trait;
use reqwest::Client;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::adapters::outbound::http_client::{
    MAX_OUTBOUND_RESPONSE_BYTES, create_hardened_client, is_https_url, read_response_body_limited,
    sanitize_upstream_error_body,
};
use crate::domain::value_objects::EmailAddress;
use crate::ports::errors::PortError;
use crate::ports::services::MailProvider;

const DEFAULT_RESEND_API_URL: &str = "https://api.resend.com";

#[derive(Serialize)]
struct ResendEmailRequest<'a> {
    from: &'a str,
    to: Vec<&'a str>,
    subject: &'a str,
    text: &'a str,
    html: &'a str,
}

/// Outbound email adapter for the Resend REST API.
#[derive(Clone)]
pub struct ResendMailProvider {
    client: Client,
    api_url: String,
    api_key: SecretString,
    from_address: String,
}

impl std::fmt::Debug for ResendMailProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResendMailProvider")
            .field("api_url", &self.api_url)
            .field("from_address", &self.from_address)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl ResendMailProvider {
    /// Creates a new [`ResendMailProvider`] targeting the default Resend API endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the hardened HTTP client cannot be constructed.
    pub fn new(from_address: impl Into<String>, api_key: SecretString) -> Result<Self, PortError> {
        Self::with_api_url(from_address, DEFAULT_RESEND_API_URL, api_key)
    }

    /// Creates a new [`ResendMailProvider`] with an explicit Resend API base URL.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the hardened HTTP client cannot be constructed.
    pub fn with_api_url(
        from_address: impl Into<String>,
        api_base_url: impl Into<String>,
        api_key: SecretString,
    ) -> Result<Self, PortError> {
        let base = api_base_url.into();
        let trimmed = base.trim_end_matches('/');
        let api_url = if trimmed.ends_with("/emails") {
            trimmed.to_owned()
        } else {
            format!("{trimmed}/emails")
        };
        let allow_http = !is_https_url(&api_url);
        let client = create_hardened_client("resend", allow_http)?;

        Ok(Self {
            client,
            api_url,
            api_key,
            from_address: from_address.into(),
        })
    }
}

#[async_trait]
impl MailProvider for ResendMailProvider {
    async fn send_email(
        &self,
        to: &EmailAddress,
        subject: &str,
        text_body: &str,
        html_body: &str,
    ) -> Result<(), PortError> {
        let request_body = ResendEmailRequest {
            from: &self.from_address,
            to: vec![to.as_str()],
            subject,
            text: text_body,
            html: html_body,
        };

        let mut headers = HeaderMap::new();
        let auth_val = Zeroizing::new(format!("Bearer {}", self.api_key.expose_secret()));
        let mut auth_header = HeaderValue::from_str(&auth_val)
            .map_err(|e| PortError::crypto(format!("invalid authorization header value: {e}")))?;
        drop(auth_val);
        auth_header.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_header);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let response = self
            .client
            .post(&self.api_url)
            .headers(headers)
            .json(&request_body)
            .send()
            .await
            .map_err(|e| {
                PortError::external_service(
                    "resend",
                    format!("HTTP request to Resend failed: {e}"),
                    Some(Box::new(e)),
                )
            })?;

        let status = response.status();
        if !status.is_success() {
            let body_bytes =
                read_response_body_limited("resend", response, MAX_OUTBOUND_RESPONSE_BYTES)
                    .await
                    .unwrap_or_default();
            let error_text = sanitize_upstream_error_body(&body_bytes);
            return Err(PortError::external_service(
                "resend",
                format!("Resend API returned error status {status}: {error_text}"),
                None,
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn send_email_posts_to_the_emails_endpoint_with_credentials_and_user_agent()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut buf = vec![0u8; 4096];
            let read = socket.read(&mut buf).await?;
            let body = r#"{"id":"1"}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await?;
            buf.truncate(read);
            Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf).to_lowercase())
        });

        let provider = ResendMailProvider::with_api_url(
            "no-reply@example.com",
            base,
            SecretString::new("re_test".into()),
        )?;
        provider
            .send_email(
                &EmailAddress::parse("user@example.com")?,
                "subject",
                "text",
                "<p>html</p>",
            )
            .await?;
        let request = server.await??;

        assert!(request.starts_with("post /emails http/1.1"), "{request}");
        assert!(
            request.contains("authorization: bearer re_test"),
            "{request}"
        );
        assert!(request.contains("user-agent: korgan/"), "{request}");
        Ok(())
    }

    #[test]
    fn resend_provider_redacts_api_key_in_debug() -> Result<(), Box<dyn std::error::Error>> {
        let provider =
            ResendMailProvider::new("no-reply@example.com", SecretString::new("re_12345".into()))?;
        let debug = format!("{provider:?}");
        assert!(!debug.contains("re_12345"));
        assert!(debug.contains("[REDACTED]"));
        Ok(())
    }
}

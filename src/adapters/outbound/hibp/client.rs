//! Have I Been Pwned k-Anonymity v1 client adapter.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::Client;
use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
use sha1::{Digest, Sha1};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::adapters::outbound::http_client::{
    create_hardened_client_builder, is_https_url, read_response_body_limited,
};
use crate::domain::value_objects::RawPassword;
use crate::ports::errors::PortError;
use crate::ports::services::HibpClient;

const USER_AGENT_VALUE: &str = "korgan-security-checker/0.1";
const DEFAULT_HIBP_TIMEOUT: Duration = Duration::from_secs(3);
/// Upper bound for a range response. Padded responses (`Add-Padding`) measure ~80 KiB in
/// practice, above the generic outbound limit, so HIBP gets its own bounded ceiling.
const MAX_RANGE_RESPONSE_BYTES: usize = 256 * 1024;

/// Production HIBP client communicating with the k-Anonymity range API.
#[derive(Debug, Clone)]
pub struct ReqwestHibpClient {
    client: Client,
    endpoint: String,
    fail_open: bool,
}

impl ReqwestHibpClient {
    /// Creates a new [`ReqwestHibpClient`] pointing to the given endpoint with default
    /// timeout (`3s`) and fail-closed (`fail_open = false`) behavior.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if the hardened HTTP client cannot be built; it
    /// never falls back to an unhardened client.
    pub fn new(endpoint: impl Into<String>) -> Result<Self, PortError> {
        Self::with_options(endpoint, DEFAULT_HIBP_TIMEOUT, false)
    }

    /// Creates a new [`ReqwestHibpClient`] honoring configured request timeout and `fail_open` policy.
    ///
    /// # Errors
    ///
    /// Returns [`PortError`] if `timeout` is zero or the hardened HTTP client cannot be built.
    pub fn with_options(
        endpoint: impl Into<String>,
        timeout: Duration,
        fail_open: bool,
    ) -> Result<Self, PortError> {
        if timeout.is_zero() {
            return Err(PortError::external_service(
                "hibp",
                "HIBP timeout must be greater than zero",
                None,
            ));
        }

        let ep = endpoint.into();
        let mut headers = HeaderMap::new();
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
        // Ask HIBP to pad the range response so its size does not leak how many
        // suffixes share our 5-char prefix. Padding rows carry a count of 0.
        headers.insert("add-padding", HeaderValue::from_static("true"));

        let allow_http = !is_https_url(&ep);
        // The shared builder allows 2 s for connecting. Without its own value here, a longer
        // configured timeout would not help on a line with a slow TLS handshake.
        let client = create_hardened_client_builder(allow_http)
            .connect_timeout(timeout)
            .timeout(timeout)
            .default_headers(headers)
            .build()
            .map_err(|e| {
                PortError::external_service(
                    "hibp",
                    format!("failed to initialize HTTP client: {e}"),
                    Some(Box::new(e)),
                )
            })?;

        Ok(Self {
            client,
            endpoint: ep,
            fail_open,
        })
    }

    /// Computes the uppercase SHA-1 hash of the password and splits into `(prefix, suffix)`.
    #[must_use]
    pub fn compute_prefix_and_suffix(password: &RawPassword) -> (String, String) {
        let mut hasher = Sha1::new();
        hasher.update(password.as_bytes());
        let digest = hasher.finalize();
        // Manual uppercase hex: `generic-array`/`hybrid-array` digests differ in
        // formatting support across `sha1` releases. Pre-sized so the zeroized
        // buffer never reallocates (no stray copies of the hash).
        let mut hex = Zeroizing::new(String::with_capacity(digest.len().saturating_mul(2)));
        for byte in digest.iter() {
            for nibble in [byte >> 4, byte & 0x0F] {
                if let Some(c) = char::from_digit(u32::from(nibble), 16) {
                    hex.push(c.to_ascii_uppercase());
                }
            }
        }
        hex.split_at_checked(5).map_or_else(
            || (hex.as_str().to_owned(), String::new()),
            |(prefix, suffix)| (prefix.to_owned(), suffix.to_owned()),
        )
    }

    async fn query_range(&self, password: &RawPassword) -> Result<bool, PortError> {
        let (prefix, raw_suffix) = Self::compute_prefix_and_suffix(password);
        let suffix = Zeroizing::new(raw_suffix);
        let url = range_url(&self.endpoint, &prefix);

        let response = self.client.get(&url).send().await.map_err(|e| {
            PortError::external_service(
                "hibp",
                format!("failed to query HIBP range API: {e}"),
                Some(Box::new(e)),
            )
        })?;

        let status = response.status();
        if !status.is_success() {
            return Err(PortError::external_service(
                "hibp",
                format!("HIBP range API returned unexpected status {status}"),
                None,
            ));
        }

        let body_bytes =
            read_response_body_limited("hibp", response, MAX_RANGE_RESPONSE_BYTES).await?;

        let body = std::str::from_utf8(&body_bytes).map_err(|e| {
            PortError::external_service(
                "hibp",
                format!("failed to decode HIBP response as UTF-8: {e}"),
                Some(Box::new(e)),
            )
        })?;

        Ok(range_body_contains_suffix(body, suffix.as_bytes()))
    }
}

/// Builds the k-Anonymity range URL `<base>/range/<prefix>`.
///
/// `endpoint` is the API base (`https://api.pwnedpasswords.com`); a trailing `/range` is
/// tolerated so that an endpoint already pointing at the range API is not doubled up.
fn range_url(endpoint: &str, prefix: &str) -> String {
    let base = endpoint.trim_end_matches('/');
    let base = base.strip_suffix("/range").unwrap_or(base);
    format!("{base}/range/{prefix}")
}

/// Returns `true` when `body` (an HIBP range response) lists `suffix` with a
/// non-zero count. Rows with a count of 0 are `Add-Padding` filler.
fn range_body_contains_suffix(body: &str, suffix: &[u8]) -> bool {
    body.lines().any(|line| {
        let Some((entry_suffix, count)) = line.trim().split_once(':') else {
            return false;
        };
        if count.trim().parse::<u64>().is_ok_and(|n| n == 0) {
            return false;
        }
        let entry = entry_suffix.trim().as_bytes();
        entry.len() == suffix.len() && bool::from(entry.ct_eq(suffix))
    })
}

#[async_trait]
impl HibpClient for ReqwestHibpClient {
    async fn is_password_breached(&self, password: &RawPassword) -> Result<bool, PortError> {
        match self.query_range(password).await {
            Ok(breached) => Ok(breached),
            Err(err) if self.fail_open => {
                metrics::counter!("korgan_hibp_failures_total", "policy" => "fail_open")
                    .increment(1);
                tracing::warn!(
                    error = %err,
                    "HIBP breached-password check failed; proceeding because hibp.fail_open = true"
                );
                Ok(false)
            }
            Err(err) => {
                metrics::counter!("korgan_hibp_failures_total", "policy" => "fail_closed")
                    .increment(1);
                Err(err)
            }
        }
    }
}

/// No-op HIBP client for environments where breached-password screening is disabled.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopHibpClient;

#[async_trait]
impl HibpClient for NoopHibpClient {
    async fn is_password_breached(&self, _password: &RawPassword) -> Result<bool, PortError> {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn computes_sha1_prefix_and_suffix_correctly() -> TestResult {
        // "password" SHA-1: 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let pwd = RawPassword::new("password")?;
        let (prefix, suffix) = ReqwestHibpClient::compute_prefix_and_suffix(&pwd);

        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        Ok(())
    }

    #[test]
    fn range_url_targets_the_range_endpoint_exactly_once() {
        for endpoint in [
            "https://api.pwnedpasswords.com",
            "https://api.pwnedpasswords.com/",
            "https://api.pwnedpasswords.com/range",
            "https://api.pwnedpasswords.com/range/",
        ] {
            assert_eq!(
                range_url(endpoint, "5BAA6"),
                "https://api.pwnedpasswords.com/range/5BAA6",
                "endpoint {endpoint}"
            );
        }
    }

    /// Serves exactly one HTTP response with `body` and returns the endpoint plus a handle
    /// resolving to the raw request that was received.
    async fn serve_once(
        body: String,
    ) -> Result<
        (
            String,
            tokio::task::JoinHandle<Result<String, std::io::Error>>,
        ),
        Box<dyn std::error::Error>,
    > {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("http://{}", listener.local_addr()?);
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let mut buf = vec![0u8; 2048];
            let read = socket.read(&mut buf).await?;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await?;
            buf.truncate(read);
            Ok(String::from_utf8_lossy(&buf).into_owned())
        });
        Ok((endpoint, handle))
    }

    #[tokio::test]
    async fn client_requests_the_range_path_on_the_wire() -> TestResult {
        let (endpoint, server) =
            serve_once("1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n".to_owned()).await?;
        let client = ReqwestHibpClient::with_options(endpoint, Duration::from_secs(5), false)?;
        let breached = client
            .is_password_breached(&RawPassword::new("password")?)
            .await?;
        let request = server.await??;

        assert!(breached);
        assert!(
            request.starts_with("GET /range/5BAA6 HTTP/1.1"),
            "unexpected request line: {request}"
        );
        assert_eq!(
            request.matches("user-agent:").count(),
            1,
            "exactly one user agent expected: {request}"
        );
        assert!(
            request.contains("user-agent: korgan-security-checker/"),
            "{request}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn realistic_padded_responses_above_the_generic_limit_are_accepted() -> TestResult {
        // ~100 KiB of zero-count padding rows plus the real match at the end.
        let mut body = "0123456789ABCDEF0123456789ABCDEF012:0\r\n".repeat(2_600);
        body.push_str("1E4C9B93F3F0682250B6CF8331B7EE68FD8:3\r\n");
        assert!(body.len() > 64 * 1024);
        let (endpoint, server) = serve_once(body).await?;
        let client = ReqwestHibpClient::with_options(endpoint, Duration::from_secs(5), false)?;
        let breached = client
            .is_password_breached(&RawPassword::new("password")?)
            .await?;
        server.await??;

        assert!(breached);
        Ok(())
    }

    /// A peer that accepts the connection and then stays silent keeps the TLS handshake open,
    /// so only the limit for connecting can end the lookup early.
    #[tokio::test]
    async fn the_configured_timeout_also_covers_a_slow_tls_handshake() -> TestResult {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = format!("https://{}", listener.local_addr()?);
        let password = RawPassword::new("password")?;

        // One value below and one above the 2 s that the shared client allows for connecting.
        for timeout in [Duration::from_millis(300), Duration::from_millis(2_600)] {
            let client = ReqwestHibpClient::with_options(endpoint.as_str(), timeout, false)?;
            let started = std::time::Instant::now();
            let (answer, silent_peer) =
                tokio::join!(client.is_password_breached(&password), listener.accept());
            let elapsed = started.elapsed();

            assert!(answer.is_err(), "a silent peer cannot give an answer");
            assert!(
                elapsed >= timeout,
                "gave up after {elapsed:?}, configured {timeout:?}"
            );
            drop(silent_peer?);
        }
        Ok(())
    }

    #[test]
    fn padding_rows_with_zero_count_are_never_a_match() {
        let body =
            "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\n";
        assert!(range_body_contains_suffix(
            body,
            b"0018A45C4D1DEF81644B54AB7F969B88D65"
        ));
        assert!(!range_body_contains_suffix(
            body,
            b"00D4F6E8FA6EECAD2A3AA415EEC418D38EC"
        ));
        assert!(!range_body_contains_suffix(
            body,
            b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        ));
        assert!(!range_body_contains_suffix("garbage-without-colon", b"X"));
    }

    #[tokio::test]
    async fn noop_client_always_returns_false() -> TestResult {
        let client = NoopHibpClient;
        let pwd = RawPassword::new("password123")?;
        let breached = client.is_password_breached(&pwd).await?;
        assert!(!breached);
        Ok(())
    }
}

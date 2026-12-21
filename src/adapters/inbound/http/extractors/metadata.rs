//! Client metadata extractor for IP, User-Agent, `ClientType`, and `RequestId`.

use std::future::{Future, ready};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::extract::{ConnectInfo, FromRequestParts};
use http::request::Parts;

use crate::adapters::inbound::http::state::AppState;
use crate::domain::value_objects::RequestId;

static X_FORWARDED_FOR: http::HeaderName = http::HeaderName::from_static("x-forwarded-for");
static X_REAL_IP: http::HeaderName = http::HeaderName::from_static("x-real-ip");

/// Classification of the calling client application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientType {
    /// Browser single-page application (SPA) or server-rendered web app.
    /// Expects `HttpOnly`, `Secure`, `SameSite=Strict` cookies.
    Web,

    /// Native mobile application (iOS, Android).
    /// Expects tokens in the JSON response payload.
    Mobile,

    /// Command-line tool or automated script.
    /// Expects tokens in the JSON response payload.
    #[default]
    Cli,
}

impl ClientType {
    /// Parses client type from header string without heap allocation.
    #[inline]
    #[must_use]
    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("web") {
            Self::Web
        } else if trimmed.eq_ignore_ascii_case("mobile") {
            Self::Mobile
        } else {
            Self::Cli
        }
    }

    /// Returns `true` if this client expects cookie-based delivery.
    #[inline]
    #[must_use]
    pub const fn is_web(self) -> bool {
        matches!(self, Self::Web)
    }
}

/// Extracted context describing the client connection.
#[derive(Debug, Clone)]
pub struct ClientMetadata {
    /// Client User-Agent header string.
    pub user_agent: Option<String>,

    /// User-friendly device description.
    pub device_name: Option<String>,

    /// Client IP address.
    pub ip: IpAddr,

    /// Correlation request identifier.
    pub request_id: RequestId,

    /// Client delivery preference (web cookies vs payload).
    pub client_type: ClientType,
}

impl FromRequestParts<AppState> for ClientMetadata {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let peer_ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        let ip = resolve_client_ip(&parts.headers, peer_ip, &state.settings);
        let user_agent = parts
            .headers
            .get(http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let device_name = parts
            .headers
            .get("x-device-name")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let client_type = parts
            .headers
            .get("x-client-type")
            .and_then(|v| v.to_str().ok())
            .map(ClientType::parse)
            .unwrap_or_default();

        let request_id = parts
            .extensions
            .get::<RequestId>()
            .copied()
            .unwrap_or_default();

        ready(Ok(Self {
            user_agent,
            device_name,
            ip,
            request_id,
            client_type,
        }))
    }
}

/// Resolves the effective client IP address with spoofing protection.
///
/// Proxy headers (`KORGAN__SERVER__TRUSTED_PROXY_HEADER`, or legacy
/// `X-Forwarded-For`/`X-Real-IP` when `rate_limit.trust_proxy_headers = true`)
/// are ONLY consulted when explicitly configured AND, if
/// `KORGAN__SERVER__TRUSTED_PROXY_CIDRS` is non-empty, when `peer_ip` matches
/// one of the configured trusted proxy CIDRs. Otherwise, the direct socket
/// peer IP is returned unchanged.
#[must_use]
pub fn resolve_client_ip(
    headers: &http::HeaderMap,
    peer_ip: Option<IpAddr>,
    settings: &crate::config::Settings,
) -> IpAddr {
    // IPv4-mapped IPv6 (`::ffff:a.b.c.d`) must compare equal to its IPv4 form,
    // otherwise a v4 CIDR silently never matches a dual-stack listener's peer.
    let peer_ip = peer_ip.map(|ip| ip.to_canonical());
    let cidrs = settings.server.parsed_trusted_proxy_cidrs();
    let is_trusted_hop = |ip: IpAddr| cidrs.iter().any(|net| net.contains(ip));
    // Fail-closed: an empty trusted-proxy CIDR list never trusts forwarded
    // client-IP headers in any environment, preventing header spoofing.
    let peer_trusted = if cidrs.is_empty() {
        false
    } else {
        peer_ip.is_some_and(is_trusted_hop)
    };
    let fallback = peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if peer_trusted {
        if let Some(ref header_name) = settings.server.trusted_proxy_header {
            let trimmed = header_name.trim();
            if let Ok(name) = http::HeaderName::from_bytes(trimmed.as_bytes()) {
                let parsed = if name == X_FORWARDED_FOR {
                    client_from_forwarded_headers(headers, &is_trusted_hop)
                } else {
                    client_from_single_header(headers, &name)
                };
                if let Some(ip) = parsed {
                    return ip;
                }
            }
        } else if settings.rate_limit.trust_proxy_headers {
            // `X-Real-IP` is only for proxies that send no `X-Forwarded-For` at all. When a
            // chain is present but unusable, the other header may be the client's own.
            let parsed = if headers.contains_key(&X_FORWARDED_FOR) {
                client_from_forwarded_headers(headers, &is_trusted_hop)
            } else {
                client_from_single_header(headers, &X_REAL_IP)
            };
            if let Some(ip) = parsed {
                return ip;
            }
        }
    }

    fallback
}

/// Resolves the client from every `X-Forwarded-For` line of the request.
///
/// Repeated lines form one comma-separated list in order of appearance (RFC 9110 section 5.3).
/// Some proxies append a line instead of extending the client's, so reading only the first
/// line would return whatever the client sent.
fn client_from_forwarded_headers(
    headers: &http::HeaderMap,
    is_trusted_hop: &dyn Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    let lines = headers
        .get_all(&X_FORWARDED_FOR)
        .iter()
        .map(http::HeaderValue::to_str)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    client_from_forwarded_chain(&lines.join(","), is_trusted_hop)
}

/// Reads a header that carries exactly one address (`X-Real-IP`, `CF-Connecting-IP`, ...).
///
/// A repeated header is ambiguous (one of the values is the client's own), so it is refused
/// and the caller falls back to the socket peer.
fn client_from_single_header(headers: &http::HeaderMap, name: &http::HeaderName) -> Option<IpAddr> {
    let mut values = headers.get_all(name).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let ip = value.to_str().ok()?.trim().parse::<IpAddr>().ok()?;
    Some(ip.to_canonical())
}

/// Resolves the client address from an `X-Forwarded-For` chain.
///
/// The chain is walked right-to-left (the rightmost entry was appended by the
/// proxy closest to us). Entries that belong to a trusted proxy are skipped;
/// the first untrusted entry is the client. A malformed entry ends the walk with
/// `None` so the caller falls back to the socket peer rather than letting an
/// attacker-controlled, unparsable prefix steer the choice.
fn client_from_forwarded_chain(
    value: &str,
    is_trusted_hop: &dyn Fn(IpAddr) -> bool,
) -> Option<IpAddr> {
    let mut leftmost = None;
    for part in value.rsplit(',') {
        let ip = part.trim().parse::<IpAddr>().ok()?.to_canonical();
        if !is_trusted_hop(ip) {
            return Some(ip);
        }
        leftmost = Some(ip);
    }
    leftmost
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_metadata_size_is_88_bytes() {
        assert_eq!(std::mem::size_of::<ClientMetadata>(), 88);
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    fn private_10(ip: IpAddr) -> bool {
        matches!(ip, IpAddr::V4(v4) if v4.octets().first() == Some(&10))
    }

    #[test]
    fn forwarded_chain_returns_rightmost_untrusted_hop() {
        // client, CDN edge (public, untrusted here), internal LB (10.x trusted)
        let got = client_from_forwarded_chain("203.0.113.9, 198.51.100.7, 10.0.0.2", &private_10);
        assert_eq!(got, Some(ip("198.51.100.7")));
    }

    #[test]
    fn forwarded_chain_skips_multiple_trusted_hops() {
        let got = client_from_forwarded_chain("203.0.113.9, 10.0.0.5, 10.0.0.2", &private_10);
        assert_eq!(got, Some(ip("203.0.113.9")));
    }

    #[test]
    fn forwarded_chain_ignores_spoofed_left_prefix() {
        let got = client_from_forwarded_chain("1.1.1.1, 203.0.113.9, 10.0.0.2", &private_10);
        assert_eq!(got, Some(ip("203.0.113.9")));
    }

    #[test]
    fn sec_27_repeated_single_value_header_is_refused() {
        let name = http::HeaderName::from_static("cf-connecting-ip");
        let mut headers = http::HeaderMap::new();
        assert_eq!(client_from_single_header(&headers, &name), None);
        headers.append(&name, http::HeaderValue::from_static(" 203.0.113.9 "));
        assert_eq!(
            client_from_single_header(&headers, &name),
            Some(ip("203.0.113.9"))
        );
        headers.append(&name, http::HeaderValue::from_static("1.1.1.1"));
        assert_eq!(client_from_single_header(&headers, &name), None);
    }

    #[test]
    fn forwarded_chain_malformed_entry_yields_none() {
        assert_eq!(
            client_from_forwarded_chain("203.0.113.9, not-an-ip", &private_10),
            None
        );
        assert_eq!(client_from_forwarded_chain("", &private_10), None);
    }

    #[test]
    fn forwarded_chain_canonicalises_ipv4_mapped() {
        let got = client_from_forwarded_chain("::ffff:10.0.0.2, ::ffff:203.0.113.9", &private_10);
        assert_eq!(got, Some(ip("203.0.113.9")));
        let trusted_mapped =
            client_from_forwarded_chain("203.0.113.9, ::ffff:10.0.0.2", &private_10);
        assert_eq!(trusted_mapped, Some(ip("203.0.113.9")));
    }

    #[test]
    fn forwarded_chain_all_trusted_returns_leftmost() {
        let got = client_from_forwarded_chain("10.0.0.9, 10.0.0.2", &private_10);
        assert_eq!(got, Some(ip("10.0.0.9")));
    }

    #[test]
    fn client_type_parse_is_case_insensitive_and_trims() {
        assert_eq!(ClientType::parse("web"), ClientType::Web);
        assert_eq!(ClientType::parse("  WEB "), ClientType::Web);
        assert_eq!(ClientType::parse("Mobile"), ClientType::Mobile);
        assert_eq!(ClientType::parse("cli"), ClientType::Cli);
        assert_eq!(ClientType::parse("unknown"), ClientType::Cli);
        assert!(ClientType::Web.is_web());
        assert!(!ClientType::Mobile.is_web());
        assert!(!ClientType::Cli.is_web());
    }
}

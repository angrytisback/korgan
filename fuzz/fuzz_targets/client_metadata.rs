//! Client-supplied headers must neither choose the client IP nor grow without bound.
//!
//! Model: the client sends arbitrary `X-Forwarded-For` lines and an arbitrary `X-Real-IP`; the
//! trusted proxy then adds the address it really saw, either as a new line or by extending the
//! last one. Whatever the client sent, that address must win.
#![no_main]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use http::{HeaderMap, HeaderValue};
use korgan::adapters::inbound::http::extractors::metadata::resolve_client_ip;
use korgan::config::Settings;
use korgan::domain::client_text;
use libfuzzer_sys::fuzz_target;

const PROXY: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));

fn settings() -> &'static Settings {
    static SETTINGS: OnceLock<Settings> = OnceLock::new();
    SETTINGS.get_or_init(|| {
        let env = [
            ("DATABASE_URL", "postgres://u:p@localhost/db"),
            ("REDIS_URL", "redis://localhost"),
            ("KORGAN__RATE_LIMIT__TRUST_PROXY_HEADERS", "true"),
            ("KORGAN__SERVER__TRUSTED_PROXY_CIDRS", "10.0.0.0/8"),
            (
                "KORGAN__CRYPTO__ED25519_PRIVATE_KEY_PEM",
                // The public throwaway key of the test suite; refused in production.
                concat!(
                    "-----BEGIN ",
                    "PRIVATE KEY-----\n",
                    "MC4CAQAwBQYDK2VwBCIEIFSBy32VLsvjiPTGXm9ph2VZP5r6FjDhPLO303Qtn3P7",
                    "\n-----END ",
                    "PRIVATE KEY-----"
                ),
            ),
            (
                "KORGAN__CRYPTO__AES_MASTER_KEY",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ];
        let env: HashMap<String, String> = env
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Settings::load_from_env(env).expect("fuzz settings are valid")
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };

    if let Ok(text) = std::str::from_utf8(rest) {
        let max = usize::from(mode);
        let bounded = client_text::bounded(Some(text.to_owned()), max).unwrap_or_default();
        assert!(bounded.len() <= max);
        assert!(!bounded.contains(char::is_control));
    }

    let mut lines: Vec<HeaderValue> = rest
        .split(|b| *b == b'\n')
        .filter_map(|line| HeaderValue::from_bytes(line).ok())
        .filter(|line| line.to_str().is_ok())
        .collect();
    let mut headers = HeaderMap::new();
    if let Some(first) = lines.first() {
        headers.insert("x-real-ip", first.clone());
    }
    let seen_by_proxy = match (mode % 2, lines.pop()) {
        (0, Some(last)) => {
            let mut extended = last.as_bytes().to_vec();
            extended.extend_from_slice(b", 203.0.113.9");
            HeaderValue::from_bytes(&extended).expect("extending a valid value keeps it valid")
        }
        (_, last) => {
            lines.extend(last);
            HeaderValue::from_static("203.0.113.9")
        }
    };
    for line in lines {
        headers.append("x-forwarded-for", line);
    }
    headers.append("x-forwarded-for", seen_by_proxy);

    assert_eq!(resolve_client_ip(&headers, Some(PROXY), settings()), CLIENT);
});

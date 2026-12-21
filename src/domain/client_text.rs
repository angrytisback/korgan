//! Bounds for free text supplied by clients (`User-Agent`, device labels).
//!
//! These values end up in session rows and in the append-only audit ledger, where nothing can
//! ever be deleted again. The entities apply the bound themselves, so no caller can store an
//! arbitrarily large header, and PostgreSQL never sees a NUL (which it cannot represent).

/// Longest `User-Agent` kept, in bytes.
pub const MAX_USER_AGENT_BYTES: usize = 512;

/// Longest device label kept, in bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 128;

/// Drops control characters and cuts `value` to at most `max_bytes` on a character boundary.
///
/// Descriptive metadata must never make a login fail, so it is shortened rather than rejected.
/// Returns `None` when nothing printable is left.
#[must_use]
pub fn bounded(value: Option<String>, max_bytes: usize) -> Option<String> {
    let mut text = value?;
    if text.contains(char::is_control) {
        text.retain(|c| !c.is_control());
    }
    if text.len() > max_bytes {
        text.truncate(text.floor_char_boundary(max_bytes));
        text.shrink_to_fit();
    }
    (!text.is_empty()).then_some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_values_are_untouched() {
        let ua = "Mozilla/5.0 (X11; Linux x86_64) Ağ/1.0";
        assert_eq!(bounded(Some(ua.to_owned()), 512).as_deref(), Some(ua));
        assert_eq!(bounded(None, 512), None);
    }

    #[test]
    fn control_characters_are_removed_and_empty_becomes_none() {
        let got = bounded(Some("Lap\u{0}top\r\n".to_owned()), 128);
        assert_eq!(got.as_deref(), Some("Laptop"));
        assert_eq!(bounded(Some("\u{0}\u{7f}".to_owned()), 128), None);
    }

    #[test]
    fn never_exceeds_the_bound_and_stays_a_prefix() {
        // 1, 2, 3 and 4 byte characters, so every cut position hits every boundary case.
        for sample in [
            "abcdefgh",
            "ağİçşıöü",
            "日本語テキスト",
            "🦀🔐🧪🚀",
            "a\u{0}ğ語🦀\n",
        ] {
            let input = sample.repeat(4);
            let clean: String = input.chars().filter(|c| !c.is_control()).collect();
            for max in 0..=clean.len() + 4 {
                let got = bounded(Some(input.clone()), max).unwrap_or_default();
                assert!(got.len() <= max);
                assert!(clean.starts_with(&got));
                assert!(got.len() == clean.len() || max - got.len() < 4);
            }
        }
    }
}

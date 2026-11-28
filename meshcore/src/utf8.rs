//! UTF-8 aware truncation (`helpers/UTF8Helpers.h`, W4a).
//!
//! Strings here are C strings as in upstream: a NUL byte ends the text, and the end of the slice
//! counts as a NUL, so no input can read out of bounds.

/// Whether `byte` is a UTF-8 continuation byte (`10xxxxxx`).
pub const fn is_utf8_continuation(byte: u8) -> bool {
    (byte & 0xC0) == 0x80
}

/// Length of the longest prefix of `text` that is valid UTF-8 and at most `max_bytes` long
/// (`mesh::validUtf8PrefixLength`).
///
/// Never splits a code point; stops at the first NUL, overlong encoding, surrogate,
/// out-of-range sequence or incomplete sequence. Returns 0 when not even one code point fits.
pub fn valid_utf8_prefix_len(text: &[u8], max_bytes: usize) -> usize {
    let at = |i: usize| text.get(i).copied().unwrap_or(0);
    let mut offset = 0usize;
    loop {
        let first = at(offset);
        let seq: usize = match first {
            0x00 => break,
            0x01..=0x7F => 1,
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF4 => 4,
            _ => break, // continuation byte, overlong 2-byte lead or out of range
        };
        if offset + seq > max_bytes {
            break;
        }
        // A NUL is never a continuation byte, so this also covers truncated input.
        if !(1..seq).all(|i| is_utf8_continuation(at(offset + i))) {
            break;
        }
        let second = at(offset + 1);
        let bad = match (seq, first) {
            (3, 0xE0) => second < 0xA0,
            (3, 0xED) => second > 0x9F,
            (4, 0xF0) => second < 0x90,
            (4, 0xF4) => second > 0x8F,
            _ => false,
        };
        if bad {
            break;
        }
        offset += seq;
    }
    offset
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UNIT-UTF8-001 (ZephCore catalog): complete codepoints only, invalid UTF-8 rejected.
    #[test]
    fn unit_utf8_001_boundaries() {
        let text = "A\u{e9}\u{20ac}\u{1f600}".as_bytes();
        let expected = [0, 1, 1, 3, 3, 3, 6, 6, 6, 6, 10];
        for (limit, want) in expected.iter().enumerate() {
            assert_eq!(valid_utf8_prefix_len(text, limit), *want, "limit {limit}");
        }
        let invalid: [&[u8]; 5] = [
            b"\x80",
            b"\xC0\xAF",
            b"\xED\xA0\x80",
            b"\xF4\x90\x80\x80",
            b"\xE2\x82",
        ];
        for bad in invalid {
            assert_eq!(valid_utf8_prefix_len(bad, 32), 0, "{bad:x?}");
        }
    }

    #[test]
    fn nul_and_slice_end_terminate() {
        assert_eq!(valid_utf8_prefix_len(b"ab\0cd", 32), 2);
        assert_eq!(valid_utf8_prefix_len(b"", 32), 0);
        assert_eq!(valid_utf8_prefix_len(b"abc", 0), 0);
        assert_eq!(valid_utf8_prefix_len(b"abc", usize::MAX), 3);
        // Truncated 4-byte sequence at the end of the slice.
        assert_eq!(valid_utf8_prefix_len(b"a\xF0\x9F\x98", 32), 1);
    }

    #[test]
    fn overlong_and_surrogate_edges() {
        assert_eq!(valid_utf8_prefix_len(b"\xE0\x9F\xBF", 8), 0);
        assert_eq!(valid_utf8_prefix_len(b"\xE0\xA0\x80", 8), 3);
        assert_eq!(valid_utf8_prefix_len(b"\xED\x9F\xBF", 8), 3);
        assert_eq!(valid_utf8_prefix_len(b"\xF0\x8F\xBF\xBF", 8), 0);
        assert_eq!(valid_utf8_prefix_len(b"\xF4\x8F\xBF\xBF", 8), 4);
        assert_eq!(valid_utf8_prefix_len(b"\xC1\xBF", 8), 0);
        assert_eq!(valid_utf8_prefix_len(b"\xFF", 8), 0);
    }

    #[test]
    fn agrees_with_core_str_on_valid_prefixes() {
        let s = "h\u{e9}llo \u{4e16}\u{754c} \u{1f980}!";
        for limit in 0..=s.len() {
            let n = valid_utf8_prefix_len(s.as_bytes(), limit);
            assert!(n <= limit);
            assert!(s.is_char_boundary(n));
        }
    }
}

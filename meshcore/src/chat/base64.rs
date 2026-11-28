//! Lenient base64 decoder with the behaviour of upstream's `base64.hpp`
//! (`densaugeo/base64` 1.4, used by `BaseChatMesh::addChannel` for channel PSKs).
//!
//! The decoder never fails on content. The decoded length is `n * 3 / 4`, where `n` is the number
//! of bytes before the first byte that is not in the standard alphabet. That byte can be `=`,
//! NUL or anything else, so padding is optional and anything after it is ignored. The trailing
//! bits of a final partial group are dropped. Upstream writes the output without a bound; this
//! port refuses to decode into a buffer that is too small.
//!
//! **Provenance.** `base64.hpp` is not in the upstream tree (it is a PlatformIO library
//! dependency). The behaviour is pinned by `vectors/chat.json` (32 `channel_psk` cases from the
//! real `densaugeo/base64` 1.4.0 header, vendored in `meshcore-conformance/oracle/third_party/`),
//! covering embedded whitespace, interior `=`, NUL, trailing garbage, the URL-safe alphabet and
//! 15–48-byte keys; this decoder matches all of them.

use core::fmt;

/// The decode buffer was smaller than [`decoded_len`] of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputTooSmall;

impl fmt::Display for OutputTooSmall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("base64 output buffer too small")
    }
}

impl core::error::Error for OutputTooSmall {}

/// Value of a base64 digit, or `None` for any byte outside `A-Za-z0-9+/` (`b64_lookup` = 255).
const fn digit(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - 71),
        b'0'..=b'9' => Some(c + 4),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// The number of bytes [`decode`] produces for `input` (`decode_base64_length`).
pub fn decoded_len(input: &[u8]) -> usize {
    let n = input.iter().take_while(|&&c| digit(c).is_some()).count();
    n * 3 / 4
}

/// Decodes `input` into `out` and returns the decoded length (`decode_base64`).
///
/// # Errors
///
/// [`OutputTooSmall`] if `out` cannot hold [`decoded_len`] bytes; nothing is written then.
pub fn decode(input: &[u8], out: &mut [u8]) -> Result<usize, OutputTooSmall> {
    let n = decoded_len(input);
    let dst = out.get_mut(..n).ok_or(OutputTooSmall)?;
    // Every index read below lies before the first non-digit, except the digits a final partial
    // group does not have; those read as 0 and only feed bits that are dropped.
    let d = |i: usize| input.get(i).copied().and_then(digit).unwrap_or(0);
    for (g, chunk) in dst.chunks_mut(3).enumerate() {
        let i = g * 4;
        let (a, b, c, e) = (d(i), d(i + 1), d(i + 2), d(i + 3));
        let triple = [(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | e];
        chunk.copy_from_slice(&triple[..chunk.len()]);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> std::vec::Vec<u8> {
        let mut out = [0u8; 64];
        let n = decode(s.as_bytes(), &mut out).unwrap();
        out[..n].to_vec()
    }

    #[test]
    fn standard_vectors() {
        assert_eq!(dec(""), b"");
        assert_eq!(dec("TWFu"), b"Man");
        assert_eq!(dec("TWE="), b"Ma");
        assert_eq!(dec("TQ=="), b"M");
        assert_eq!(dec("Zm9vYmFy"), b"foobar");
        assert_eq!(
            dec("izOH6cXN6mrJ5e26oRXNcg=="),
            [
                0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15,
                0xcd, 0x72
            ]
        );
    }

    #[test]
    fn padding_is_optional() {
        assert_eq!(dec("TWE"), b"Ma");
        assert_eq!(dec("TQ"), b"M");
        assert_eq!(
            dec("izOH6cXN6mrJ5e26oRXNcg"),
            dec("izOH6cXN6mrJ5e26oRXNcg==")
        );
    }

    #[test]
    fn stops_at_first_non_digit() {
        assert_eq!(dec("TWFu\nTWFu"), b"Man");
        assert_eq!(dec("TW Fu"), b"M"); // 2 digits -> 1 byte
        assert_eq!(dec("TWFu=TWFu"), b"Man");
        assert_eq!(dec("TWFu\0TWFu"), b"Man");
        assert_eq!(dec("-_-_"), b""); // URL-safe alphabet is not accepted
        assert_eq!(dec("="), b"");
    }

    #[test]
    fn partial_group_drops_trailing_bits_and_lone_digit() {
        assert_eq!(decoded_len(b"T"), 0);
        assert_eq!(decoded_len(b"TWFuT"), 3);
        assert_eq!(dec("TWFuT"), b"Man");
        // Non-zero trailing bits are dropped, not rejected: "TR" = 0x4D (the low bits are lost).
        assert_eq!(dec("TR"), b"M");
    }

    #[test]
    fn output_bound_is_checked() {
        let mut out = [0xAAu8; 2];
        assert_eq!(decode(b"TWFu", &mut out), Err(OutputTooSmall));
        assert_eq!(out, [0xAA; 2]);
        let mut out = [0u8; 3];
        assert_eq!(decode(b"TWFu", &mut out), Ok(3));
        assert_eq!(&out, b"Man");
        assert_eq!(decode(b"", &mut []), Ok(0));
    }
}

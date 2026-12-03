//! Text message types and C-string helpers (`helpers/TxtDataHelpers`, W4a).
//!
//! Strings are byte slices with C semantics: a NUL byte ends the text and the end of the slice
//! counts as a NUL. Nothing here reads or writes out of bounds.

use core::fmt::Write as _;

use heapless::String;

/// A plain text message.
pub const TXT_TYPE_PLAIN: u8 = 0;
/// A CLI command or reply.
pub const TXT_TYPE_CLI_DATA: u8 = 1;
/// Plain text, signed by the sender.
pub const TXT_TYPE_SIGNED_PLAIN: u8 = 2;
/// A CLI command (explicitly).
pub const TXT_TYPE_CLI_COMMAND: u8 = 3;

/// Reserved for future use.
pub const DATA_TYPE_RESERVED: u16 = 0x0000;
/// Developer namespace for experimenting with group datagrams.
pub const DATA_TYPE_DEV: u16 = 0xFFFF;

/// The part of `bytes` before the first NUL (the whole slice if there is none).
pub fn c_str(bytes: &[u8]) -> &[u8] {
    bytes
        .iter()
        .position(|&b| b == 0)
        .map_or(bytes, |n| &bytes[..n])
}

/// Copies `src` into `dest` as `StrHelper::strncpy`: at most `dest.len() - 1` bytes, always
/// NUL-terminated. Does nothing if `dest` is empty (upstream writes out of bounds there).
pub fn strncpy(dest: &mut [u8], src: &[u8]) {
    let Some(room) = dest.len().checked_sub(1) else {
        return;
    };
    let src = c_str(src);
    let n = src.len().min(room);
    dest[..n].copy_from_slice(&src[..n]);
    dest[n] = 0;
}

/// As [`strncpy`] but pads the rest of `dest` with NULs (`StrHelper::strzcpy`).
pub fn strzcpy(dest: &mut [u8], src: &[u8]) {
    let Some(room) = dest.len().checked_sub(1) else {
        return;
    };
    let src = c_str(src);
    let n = src.len().min(room);
    dest[..n].copy_from_slice(&src[..n]);
    dest[n..].fill(0);
}

/// Whether the text is empty or only whitespace (` `, `\t`, `\n`, `\r`).
///
/// Upstream's `isBlank` accepts only spaces; this follows ZephCore's wider definition
/// (catalog UNIT-STRING-002).
pub fn is_blank(s: &[u8]) -> bool {
    c_str(s)
        .iter()
        .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
}

/// The padding hint byte that ZephCore builds may add after a plain text's NUL.
pub const TXT_PADDING_HINT: u8 = 0x5A;

/// Whether a received text is its characters, then zero padding up to the end of the decrypted
/// block (ZephCore `StrHelper::isTextThenPadding`).
///
/// Every byte before the first NUL must be printable (`0x20` and up, but not `0xFF`) or a tab,
/// LF or CR, and every byte from that NUL to the end must be zero. With `plain_tail` (a
/// [`TXT_TYPE_PLAIN`] text) the NUL may be followed by the extended attempt number (4 to 254),
/// or by that number or zero and then [`TXT_PADDING_HINT`]; zeros after it.
///
/// A MAC forgery decrypts to random bytes, which this refuses before they can move a replay
/// mark.
pub fn is_text_then_padding(text: &[u8], plain_tail: bool) -> bool {
    let len = text.len();
    let mut i = 0;
    while i < len && text[i] != 0 {
        let c = text[i];
        if c == 0xFF || (c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r')) {
            return false;
        }
        i += 1;
    }
    if plain_tail && i + 1 < len {
        let attempt = text[i + 1] >= 4 && text[i + 1] != 0xFF;
        let hint = i + 2 < len && text[i + 2] == TXT_PADDING_HINT && (attempt || text[i + 1] == 0);
        if hint {
            i += 3; // the NUL, the attempt number or zero, the hint
        } else if attempt {
            i += 2; // the NUL and the attempt number
        }
    }
    text.get(i..).is_none_or(is_zero_padding)
}

/// Whether every byte is zero: what follows a fixed-size field in a decrypted block is the
/// cipher's padding (ZephCore `StrHelper::isZeroPadding`).
pub fn is_zero_padding(p: &[u8]) -> bool {
    p.iter().all(|&b| b == 0)
}

/// Trims a fixed-precision decimal in place: `"250.000"` becomes `"250"`, `"62.500"` `"62.5"`.
///
/// No-op on text without a `.`. The NUL terminator is moved to the new end.
pub fn strip_trailing_zeros(s: &mut [u8]) {
    let len = c_str(s).len();
    if !s[..len].contains(&b'.') {
        return;
    }
    let mut i = len;
    while i > 0 && s[i - 1] == b'0' {
        i -= 1;
    }
    if i > 0 && s[i - 1] == b'.' {
        i -= 1;
    }
    if i < s.len() {
        s[i] = 0;
    }
}

/// Parses leading hex digits (either case), stopping at the first non-hex byte or NUL
/// (`StrHelper::fromHex`). More than 8 digits wrap in 32 bits, as upstream.
pub fn from_hex(src: &[u8]) -> u32 {
    let mut n = 0u32;
    for &b in c_str(src) {
        let Some(d) = char::from(b).to_digit(16) else {
            break;
        };
        n = (n << 4) | d;
    }
    n
}

/// Capacity of the strings returned by [`ftoa`] and [`ftoa3`].
pub const FTOA_CAP: usize = 24;

/// Formats a float as `StrHelper::ftoa`: integer-and-fraction with up to 7 fractional digits and
/// no trailing zeros (`"1.5"`, `"0.0"`). Magnitudes of 2^31 or more, below 2^-23, NaN and
/// infinity print `"0"`. Uses the same integer algorithm as upstream, so results agree
/// digit for digit.
pub fn ftoa(f: f32) -> String<FTOA_CAP> {
    const PRECISION: u32 = 7;
    let mut out = String::new();
    // Capacity: sign + 10 integer digits + '.' + 7 fraction digits < FTOA_CAP, so `push` cannot fail.
    let mut push = |c: char| {
        let _ = out.push(c);
    };
    if f == 0.0 {
        "0.0".chars().for_each(&mut push);
        return out;
    }
    let bits = f.to_bits();
    let exp2 = i32::from((bits >> 23) as u8) - 127;
    let mantissa = (bits & 0xFF_FFFF) | 0x80_0000;
    let (int_part, mut frac_part): (u32, u32) = if !(-23..31).contains(&exp2) {
        push('0');
        return out;
    } else if exp2 >= 23 {
        (mantissa << (exp2 - 23), 0)
    } else if exp2 >= 0 {
        (
            mantissa >> (23 - exp2),
            (mantissa << (exp2 + 1)) & 0xFF_FFFF,
        )
    } else {
        (0, (mantissa & 0xFF_FFFF) >> (-(exp2 + 1)))
    };
    if bits >> 31 != 0 {
        push('-');
    }
    // Rendering the integer part through a small stack buffer keeps this allocation-free.
    let mut digits = [0u8; 10];
    let mut nd = 0;
    let mut v = int_part;
    loop {
        digits[nd] = b'0' + (v % 10) as u8;
        nd += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits[..nd].iter().rev().for_each(|&d| push(char::from(d)));
    push('.');
    if frac_part == 0 {
        push('0');
        return out;
    }
    let mut frac = [b'0'; PRECISION as usize];
    for slot in &mut frac {
        frac_part *= 10;
        *slot = b'0' + (frac_part >> 24) as u8;
        frac_part &= 0xFF_FFFF;
    }
    let mut n = frac.len();
    while n > 1 && frac[n - 1] == b'0' {
        n -= 1;
    }
    frac[..n].iter().for_each(|&d| push(char::from(d)));
    out
}

/// Formats a float with up to 3 decimals, rounded half away from zero, trailing zeros removed
/// (`StrHelper::ftoa3`). Keeps one upstream quirk: values in (-1, 0) lose their sign
/// (`-0.5` prints `"0.5"`) because the sign is carried by the integer part.
pub fn ftoa3(f: f32) -> String<FTOA_CAP> {
    let v = (f * 1000.0 + if f >= 0.0 { 0.5 } else { -0.5 }) as i32;
    let mut out = String::new();
    // "-2147483.648" is the longest case: 12 bytes, within FTOA_CAP.
    let _ = write!(out, "{}.{:03}", v / 1000, (v % 1000).abs());
    // The fraction always has three digits, so the integer part is never touched: the loop
    // stops at the '.'.
    while out.len() > 1 && out.ends_with('0') {
        out.pop();
    }
    if out.ends_with('.') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn text_then_padding_accepts_text_and_zeros_only() {
        assert!(is_text_then_padding(b"", false));
        assert!(is_text_then_padding(b"hello", false));
        assert!(is_text_then_padding(b"hi\tthere\r\n\0\0\0", false));
        assert!(is_text_then_padding(b"\0\0\0\0", false));
        // A control character, 0xFF, or a non-zero byte after the NUL.
        assert!(!is_text_then_padding(b"a\x01b", false));
        assert!(!is_text_then_padding(b"a\xFF", false));
        assert!(!is_text_then_padding(b"ab\0\0x\0", false));
        // UTF-8 bytes (0x80..0xFE) are text.
        assert!(is_text_then_padding("héllo\0\0".as_bytes(), false));
    }

    #[test]
    fn text_then_padding_plain_tail_allows_attempt_and_hint() {
        // The attempt number (4..=254) after the NUL, only for a plain text.
        assert!(is_text_then_padding(b"hi\0\x05\0\0", true));
        assert!(!is_text_then_padding(b"hi\0\x05\0\0", false));
        // 1..=3 and 0xFF are no attempt number.
        assert!(!is_text_then_padding(b"hi\0\x03\0", true));
        assert!(!is_text_then_padding(b"hi\0\xFF\0", true));
        // The hint after an attempt number or a zero.
        assert!(is_text_then_padding(b"hi\0\x07\x5A\0\0", true));
        assert!(is_text_then_padding(b"hi\0\0\x5A\0", true));
        assert!(!is_text_then_padding(b"hi\0\x02\x5A\0", true));
        // Anything after the hint must be zero.
        assert!(!is_text_then_padding(b"hi\0\x07\x5A\x01", true));
        // The tail at the very end of the block.
        assert!(is_text_then_padding(b"hi\0\x09", true));
        assert!(is_text_then_padding(b"hi\0\0\x5A", true));
    }

    #[test]
    fn zero_padding() {
        assert!(is_zero_padding(&[]));
        assert!(is_zero_padding(&[0; 7]));
        assert!(!is_zero_padding(&[0, 0, 1]));
    }

    /// UNIT-STRING-001 (ZephCore catalog): zero, exact and short capacities.
    #[test]
    fn unit_string_001_capacities() {
        for size in 0..=10usize {
            let mut out = std::vec![b'#'; size + 2];
            strncpy(&mut out[1..=size], b"abcd\0");
            assert_eq!((out[0], out[size + 1]), (b'#', b'#'));
            if size > 0 {
                assert_eq!(c_str(&out[1..]), &b"abcd"[..(size - 1).min(4)]);
            }
            out.fill(b'#');
            strzcpy(&mut out[1..=size], b"abcd");
            assert_eq!((out[0], out[size + 1]), (b'#', b'#'));
            if size > 0 {
                let copied = (size - 1).min(4);
                assert_eq!(&out[1..=copied], &b"abcd"[..copied]);
                assert!(out[1 + copied..=size].iter().all(|&b| b == 0));
            }
        }
    }

    /// UNIT-STRING-002 (ZephCore catalog): decimal trimming and blank classification.
    #[test]
    fn unit_string_002_trim_and_blank() {
        let cases = [
            ("250.000", "250"),
            ("62.500", "62.5"),
            ("0.0010", "0.001"),
            ("-10.000", "-10"),
            ("1000", "1000"),
            ("", ""),
            ("1.25", "1.25"),
        ];
        for (input, want) in cases {
            let mut buf = [0u8; 32];
            buf[..input.len()].copy_from_slice(input.as_bytes());
            strip_trailing_zeros(&mut buf);
            assert_eq!(c_str(&buf), want.as_bytes(), "{input}");
        }
        assert!(is_blank(b"") && is_blank(b" \t\r\n"));
        assert!(!is_blank(b" a ") && !is_blank(b"0"));
    }

    #[test]
    fn strip_without_terminator_and_exact_fit() {
        let mut buf = *b"1.500";
        strip_trailing_zeros(&mut buf);
        assert_eq!(c_str(&buf), b"1.5");
        let mut buf = *b"1.25";
        strip_trailing_zeros(&mut buf);
        assert_eq!(&buf, b"1.25");
        strip_trailing_zeros(&mut []);
    }

    #[test]
    fn copy_stops_at_source_nul() {
        let mut out = [b'x'; 6];
        strncpy(&mut out, b"ab\0cd");
        assert_eq!(&out[..3], b"ab\0");
        strzcpy(&mut out, b"ab\0cd");
        assert_eq!(&out, b"ab\0\0\0\0");
    }

    #[test]
    fn from_hex_cases() {
        assert_eq!(from_hex(b""), 0);
        assert_eq!(from_hex(b"1aF"), 0x1AF);
        assert_eq!(from_hex(b"12zz34"), 0x12);
        assert_eq!(from_hex(b"zz"), 0);
        assert_eq!(from_hex(b"FFFFFFFF"), u32::MAX);
        assert_eq!(from_hex(b"1FFFFFFFF"), u32::MAX); // wraps in 32 bits
        assert_eq!(from_hex(b"ab\0cd"), 0xAB);
    }

    #[test]
    fn ftoa_values() {
        let cases: Vec<(f32, &str)> = std::vec![
            (0.0, "0.0"),
            (1.0, "1.0"),
            (-1.0, "-1.0"),
            (1.5, "1.5"),
            (0.5, "0.5"),
            (-0.25, "-0.25"),
            (100.0, "100.0"),
            (3.14158, "3.1415801"), // f32 is 3.14158010
            (123456.0, "123456.0"),
            (2.0e9, "2000000000.0"),
            (3.0e9, "0"),
            (f32::NAN, "0"),
            (f32::INFINITY, "0"),
            (1.0e-10, "0"),
            (1.0e-45, "0"),
        ];
        for (f, want) in cases {
            assert_eq!(ftoa(f).as_str(), want, "{f}");
        }
    }

    #[test]
    fn ftoa3_values() {
        let cases: Vec<(f32, &str)> = std::vec![
            (0.0, "0"),
            (1.0, "1"),
            (1.5, "1.5"),
            (10.0, "10"),
            (100.5, "100.5"),
            (2.0004, "2"),
            (2.0006, "2.001"),
            (-2.5, "-2.5"),
            (-0.5, "0.5"), // upstream quirk
            (f32::NAN, "0"),
        ];
        for (f, want) in cases {
            assert_eq!(ftoa3(f).as_str(), want, "{f}");
        }
        assert!(ftoa3(f32::MAX).len() < FTOA_CAP);
        assert!(ftoa3(f32::MIN).len() < FTOA_CAP);
    }
}

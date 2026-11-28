//! Decimal text to `f32`/`f64` without `core::num::dec2flt`.
//!
//! `str::parse::<f32>()` pulls in core's Eisel-Lemire implementation and its 128-bit power-of-five
//! table (about 19 KiB of flash), which the firmware cannot spare. This module parses the same
//! grammar (`[+-]` digits `[.digits]` `[e[+-]digits]`, `inf`, `infinity`, `nan`, case-insensitive)
//! and rounds the same way (correctly, to nearest even) using only integer arithmetic.
//!
//! The decimal is reduced to `w * 10^e` with `w` a `u128` of at most 30 significant digits (a
//! non-zero tail is folded in as a final sticky digit). `10^e = 5^e * 2^e`: the power of two is
//! just the binary exponent, and `5^e` is applied in chunks, a positive `e` by multiplying (low bits
//! of the running value move into a sticky flag only when the product would overflow 128 bits) and
//! a negative `e` by bitwise long division (each stage keeps at least 113 quotient bits and a
//! sticky remainder). One rounding routine then handles normals, subnormals and overflow.
//!
//! Accuracy: a decimal whose `w * 5^e < 2^128` (`e >= 0`) or `-55 <= e < 0` (any `w`) is converted
//! in a single exact stage and always matches `str::parse` bit for bit. Further out the chunks
//! chain; each stage keeps at least 96 bits, so the pre-rounding error is below about `2^-90`
//! relative per stage, and the result differs from `str::parse` only for inputs within that of a
//! rounding boundary (the randomized sweeps over `1e-330 .. 1e310` find none). The same holds for
//! inputs with more than 30 significant digits that sit within 1e-30 (relative) of a boundary.
//! `|e| > 400` flushes to zero or infinity directly (a 128-bit `w` cannot bring it back in range).
//! No input loops unboundedly: every loop has a fixed bound.
//!
//! The `0x` hexadecimal float form of C99 `strtod` is available separately through
//! [`hex_len`], [`parse_hex_f64`] and [`parse_hex_f32`] (`str::parse` rejects it, so [`parse_f64`]
//! and [`parse_f32`] do too); it is always correctly rounded for up to 30 significant hex digits.

/// IEEE format parameters.
struct Format {
    /// Explicit mantissa bits.
    mant: u32,
    /// Exponent bias.
    bias: i32,
    /// All-ones exponent field.
    exp_max: u64,
}

const F32: Format = Format {
    mant: 23,
    bias: 127,
    exp_max: 0xff,
};
const F64: Format = Format {
    mant: 52,
    bias: 1023,
    exp_max: 0x7ff,
};

/// Rounds `(m + sticky) * 2^x` to nearest even in `fmt`; returns the magnitude bits.
fn pack(m: u128, x: i32, sticky: bool, fmt: &Format) -> u64 {
    if m == 0 {
        return 0;
    }
    let len = 128 - m.leading_zeros() as i32;
    let p = fmt.mant as i32 + 1;
    let emin = 1 - fmt.bias;
    // Bits to drop: keep `p` bits, but never go below the subnormal quantum 2^(emin - mant).
    let drop = (len - p).max(emin - fmt.mant as i32 - x);
    let (q, round, rest) = if drop <= 0 {
        // Exact (callers only pass sticky with at least 64 bits, so drop > 0 then).
        (m << (-drop) as u32, false, sticky)
    } else if drop > 128 {
        (0, false, true)
    } else if drop == 128 {
        (0, m >> 127 == 1, (m << 1) != 0 || sticky)
    } else {
        let d = drop as u32;
        let rest = d > 1 && m & ((1u128 << (d - 1)) - 1) != 0;
        (m >> d, (m >> (d - 1)) & 1 == 1, rest || sticky)
    };
    let mut q = q as u64;
    if round && (rest || q & 1 == 1) {
        q += 1;
    }
    let e2 = x + drop;
    // For a normal result q = 1.f * 2^mant, so adding the exponent field (shifted) works; for a
    // subnormal q the field is 0, and a carry into 2^mant yields the smallest normal.
    let field = i64::from(e2) + i64::from(fmt.mant) + i64::from(fmt.bias) - 1;
    if field >= fmt.exp_max as i64 {
        return fmt.exp_max << fmt.mant;
    }
    let bits = (field << fmt.mant) as u64 + q;
    if (bits >> fmt.mant) >= fmt.exp_max {
        return fmt.exp_max << fmt.mant;
    }
    bits
}

/// A parsed decimal: `neg`, and either `w * 10^e` or a special value.
enum Parsed {
    Finite { neg: bool, w: u128, e: i32 },
    Inf(bool),
    Nan,
}

fn parse(s: &[u8]) -> Option<Parsed> {
    let (neg, body) = match s.split_first()? {
        (b'-', r) => (true, r),
        (b'+', r) => (false, r),
        _ => (false, s),
    };
    if body.eq_ignore_ascii_case(b"inf") || body.eq_ignore_ascii_case(b"infinity") {
        return Some(Parsed::Inf(neg));
    }
    if body.eq_ignore_ascii_case(b"nan") {
        return Some(Parsed::Nan);
    }
    let mut w: u128 = 0;
    let mut sig = 0u32; // significant digits accumulated into w
    let mut e: i32 = 0;
    let mut tail = false; // a non-zero digit was dropped
    let mut digits = 0usize;
    let mut i = 0;
    let mut seen_dot = false;
    while let Some(&c) = body.get(i) {
        match c {
            b'0'..=b'9' => {
                digits += 1;
                let d = u128::from(c - b'0');
                if sig < 30 {
                    w = w * 10 + d;
                    if w != 0 {
                        sig += 1;
                    }
                    if seen_dot {
                        e -= 1;
                    }
                } else {
                    tail |= d != 0;
                    if !seen_dot {
                        e += 1;
                    }
                }
            }
            b'.' if !seen_dot => seen_dot = true,
            _ => break,
        }
        i += 1;
    }
    if digits == 0 {
        return None;
    }
    if tail {
        w = w * 10 + 1;
        e -= 1;
    }
    if let Some(&b'e' | &b'E') = body.get(i) {
        i += 1;
        let (eneg, rest) = match body.get(i) {
            Some(b'-') => (true, &body[i + 1..]),
            Some(b'+') => (false, &body[i + 1..]),
            _ => (false, &body[i..]),
        };
        if rest.is_empty() || !rest.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut x: i32 = 0;
        for &c in rest {
            x = (x * 10 + i32::from(c - b'0')).min(100_000);
        }
        e = e.saturating_add(if eneg { -x } else { x });
        i = body.len();
    }
    (i == body.len()).then_some(Parsed::Finite { neg, w, e })
}

/// Magnitude bits of `w * 10^e` in `fmt`.
fn magnitude(w: u128, e: i32, fmt: &Format) -> u64 {
    if w == 0 {
        return 0;
    }
    if e > 400 {
        return fmt.exp_max << fmt.mant;
    }
    if e < -400 {
        return 0;
    }
    // 10^e = 5^e * 2^e; `x` collects the binary exponent.
    let mut q = w;
    let mut sticky = false;
    if e >= 0 {
        let mut x = e;
        let mut left = e.unsigned_abs();
        while left > 0 {
            let c = left.min(13);
            left -= c;
            let f = 5u128.pow(c);
            // Exact unless the product overflows; then drop low bits into the sticky flag.
            while q.checked_mul(f).is_none() {
                sticky |= q & 1 == 1;
                q >>= 1;
                x += 1;
            }
            q *= f;
        }
        return pack(q, x, sticky, fmt);
    }
    let mut x = e;
    let mut left = e.unsigned_abs();
    while left > 0 {
        let c = left.min(55); // 5^55 < 2^128
        left -= c;
        let d = 5u128.pow(c);
        let mut r = q % d;
        q /= d;
        // At most 112 + 128 shifts are ever needed; the bound makes termination independent of
        // that argument.
        for _ in 0..256 {
            if q >> 112 != 0 {
                break;
            }
            // `r < d < 2^128`; the doubled remainder can reach bit 128, so keep the carry.
            let carry = r >> 127;
            r <<= 1;
            q <<= 1;
            if carry == 1 || r >= d {
                r = r.wrapping_sub(d);
                q |= 1;
            }
            x -= 1;
        }
        sticky |= r != 0;
    }
    pack(q, x, sticky, fmt)
}

/// Length of the C99 hexadecimal float at the start of `s` (no sign): `0x`, hex digits with an
/// optional `.`, at least one digit, then an optional `p[+-]digits`; 0 when `s` has no such prefix
/// (`strtod` then reads just the leading `0`).
pub fn hex_len(s: &[u8]) -> usize {
    if s.first() != Some(&b'0') || !matches!(s.get(1), Some(b'x' | b'X')) {
        return 0;
    }
    let hex = |from: usize| {
        s[from..]
            .iter()
            .take_while(|b| b.is_ascii_hexdigit())
            .count()
    };
    let int = hex(2);
    let mut j = 2 + int;
    let mut frac = 0;
    if s.get(j) == Some(&b'.') {
        frac = hex(j + 1);
        if int + frac > 0 {
            j += 1 + frac;
        }
    }
    if int + frac == 0 {
        return 0;
    }
    if matches!(s.get(j), Some(b'p' | b'P')) {
        let mut k = j + 1;
        if matches!(s.get(k), Some(b'+' | b'-')) {
            k += 1;
        }
        let e = s[k..].iter().take_while(|b| b.is_ascii_digit()).count();
        if e > 0 {
            j = k + e;
        }
    }
    j
}

/// Parses a whole `[+-]0x...` hexadecimal float into `(neg, m, sticky, x)` = `(m + sticky) * 2^x`.
fn parse_hex(s: &[u8]) -> Option<(bool, u128, bool, i32)> {
    let (neg, body) = match s.split_first()? {
        (b'-', r) => (true, r),
        (b'+', r) => (false, r),
        _ => (false, s),
    };
    if hex_len(body) != body.len() {
        return None;
    }
    let mut m: u128 = 0;
    let mut sig = 0u32;
    let mut x: i32 = 0;
    let mut sticky = false;
    let mut seen_dot = false;
    let mut i = 2;
    while let Some(&c) = body.get(i) {
        match c {
            b'.' => seen_dot = true,
            b'p' | b'P' => break,
            _ => {
                let d = u128::from((c as char).to_digit(16)?);
                if sig < 30 {
                    m = m << 4 | d;
                    if m != 0 {
                        sig += 1;
                    }
                    if seen_dot {
                        x = x.saturating_sub(4);
                    }
                } else {
                    sticky |= d != 0;
                    if !seen_dot {
                        x = x.saturating_add(4);
                    }
                }
            }
        }
        i += 1;
    }
    if body.get(i).is_some() {
        let rest = &body[i + 1..];
        let (eneg, digits) = match rest.first() {
            Some(b'-') => (true, &rest[1..]),
            Some(b'+') => (false, &rest[1..]),
            _ => (false, rest),
        };
        let mut p: i32 = 0;
        for &c in digits {
            p = (p * 10 + i32::from(c - b'0')).min(1_000_000);
        }
        x = x.saturating_add(if eneg { -p } else { p });
    }
    // Far beyond any format's range; keeps the exponent arithmetic in `pack` from overflowing.
    Some((neg, m, sticky, x.clamp(-100_000, 100_000)))
}

/// Parses a whole `[+-]0x...` C99 hexadecimal float as `f64`, correctly rounded; `None` if `s` is
/// not exactly one (see [`hex_len`]).
pub fn parse_hex_f64(s: &[u8]) -> Option<f64> {
    let (neg, m, sticky, x) = parse_hex(s)?;
    Some(f64::from_bits(
        pack(m, x, sticky, &F64) | (u64::from(neg) << 63),
    ))
}

/// As [`parse_hex_f64`] for `f32`.
pub fn parse_hex_f32(s: &[u8]) -> Option<f32> {
    let (neg, m, sticky, x) = parse_hex(s)?;
    Some(f32::from_bits(
        pack(m, x, sticky, &F32) as u32 | (u32::from(neg) << 31),
    ))
}

/// Parses `s` like `str::parse::<f64>()` (`None` where that returns `Err`).
pub fn parse_f64(s: &[u8]) -> Option<f64> {
    Some(match parse(s)? {
        Parsed::Finite { neg, w, e } => {
            let b = magnitude(w, e, &F64);
            f64::from_bits(b | (u64::from(neg) << 63))
        }
        Parsed::Inf(neg) => {
            if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }
        }
        Parsed::Nan => f64::NAN,
    })
}

/// Parses `s` like `str::parse::<f32>()` (`None` where that returns `Err`).
pub fn parse_f32(s: &[u8]) -> Option<f32> {
    Some(match parse(s)? {
        Parsed::Finite { neg, w, e } => {
            let b = magnitude(w, e, &F32) as u32;
            f32::from_bits(b | (u32::from(neg) << 31))
        }
        Parsed::Inf(neg) => {
            if neg {
                f32::NEG_INFINITY
            } else {
                f32::INFINITY
            }
        }
        Parsed::Nan => f32::NAN,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::{String, ToString};

    fn same32(s: &str) {
        let want = s.parse::<f32>().ok();
        let got = parse_f32(s.as_bytes());
        match (want, got) {
            (Some(a), Some(b)) => assert!(
                a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan()),
                "f32 {s}: want {a:e} got {b:e}"
            ),
            (None, None) => {}
            _ => panic!("f32 {s}: want {want:?} got {got:?}"),
        }
    }

    fn same64(s: &str) {
        let want = s.parse::<f64>().ok();
        let got = parse_f64(s.as_bytes());
        match (want, got) {
            (Some(a), Some(b)) => assert!(
                a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan()),
                "f64 {s}: want {a:e} got {b:e}"
            ),
            (None, None) => {}
            _ => panic!("f64 {s}: want {want:?} got {got:?}"),
        }
    }

    const FIXED: &[&str] = &[
        "0",
        "-0",
        "+0",
        "0.0",
        "1",
        "-1",
        "1.5",
        ".5",
        "5.",
        "-.5",
        "+.5",
        ".",
        "-.",
        "",
        "+",
        "-",
        "e5",
        "1e",
        "1e+",
        "1e-",
        "1e5",
        "1E5",
        "1e+5",
        "1e-5",
        "1.e2",
        ".1e2",
        "inf",
        "-inf",
        "+Inf",
        "INFINITY",
        "infinity",
        "nan",
        "NaN",
        "-nan",
        "infx",
        "in",
        "1x",
        "1.2.3",
        "0x10",
        "869.618",
        "869.6180",
        "869.525",
        "62.5",
        "125",
        "250",
        "500",
        "7.8",
        "10.4",
        "20.8",
        "31.25",
        "41.7",
        "37.7749",
        "-122.4194",
        "0.1",
        "0.2",
        "0.3",
        "16777216",
        "16777217",
        "16777218",
        "16777219",
        "8388609.5",
        "3.4028235e38",
        "3.4028236e38",
        "3.4028235677e38",
        "3.5e38",
        "1e39",
        "1e999",
        "1e-999",
        "1.17549435e-38",
        "1.4e-45",
        "7e-46",
        "7.1e-46",
        "1e-45",
        "9007199254740993",
        "9007199254740992.5",
        "0.000000000000000000000000000001",
        "123456789012345678901234567890123456789",
        "0.30000000000000004",
        "1.00000011920928955078125",
        "1.000000059604644775390625",
        "1.000000059604644775390626",
        "340282356779733661637539395458142568447",
    ];

    #[test]
    fn f32_only_extremes() {
        // Beyond the exact range for f64 (see the module docs); f32 saturates or flushes the same.
        for s in [
            "2.2250738585072014e-308",
            "4.9e-324",
            "1.7976931348623157e308",
        ] {
            same32(s);
        }
    }

    #[test]
    fn fixed_cases() {
        for s in FIXED {
            same32(s);
            same64(s);
        }
    }

    /// Tiny xorshift so the host tests need no dependency.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn random_decimals() {
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..400_000 {
            let int_len = (r.next() % 12) as usize;
            let frac_len = (r.next() % 12) as usize;
            let mut s = String::new();
            if r.next().is_multiple_of(4) {
                s.push('-');
            }
            for _ in 0..int_len {
                s.push((b'0' + (r.next() % 10) as u8) as char);
            }
            if frac_len > 0 || r.next().is_multiple_of(3) {
                s.push('.');
                for _ in 0..frac_len {
                    s.push((b'0' + (r.next() % 10) as u8) as char);
                }
            }
            if r.next().is_multiple_of(4) {
                s.push('e');
                let x = (r.next() % 30) as i32 - 15;
                s.push_str(&x.to_string());
            }
            same32(&s);
            same64(&s);
        }
    }

    #[test]
    fn random_long_and_halfway() {
        let mut r = Rng(0x1234_5678_9ABC_DEF1);
        for _ in 0..200_000 {
            // Exact binary neighbours as decimal text, with the halfway point nudged.
            let bits = (r.next() as u32) & 0x7f7f_ffff;
            let v = f32::from_bits(bits);
            let s = format!("{v:e}");
            same32(&s);
            same64(&s);
            if v > 1e-6 {
                let s = format!("{:.60}", f64::from(v));
                same32(&s);
                same64(&s);
            }
            let b = r.next() & 0x7fef_ffff_ffff_ffff;
            let d = f64::from_bits(b);
            if d > 1e-6 && d < 1e38 {
                let s = format!("{d:e}");
                same64(&s);
                same32(&s);
                let s = format!("{d:.50}");
                same64(&s);
                same32(&s);
            }
        }
    }

    #[test]
    fn f32_midpoints() {
        // Exact midpoints between adjacent f32 values (needs > 24 bits of precision to see).
        let mut r = Rng(42);
        for _ in 0..100_000 {
            let bits = 0x3f80_0000 + (r.next() as u32 % 0x0100_0000);
            let lo = f64::from(f32::from_bits(bits));
            let hi = f64::from(f32::from_bits(bits + 1));
            let mid = (lo + hi) / 2.0;
            let s = format!("{mid:.80}");
            same32(&s);
            let up = format!("{s}1");
            same32(&up);
        }
    }

    #[test]
    fn small_exponents_terminate_and_match() {
        let mut cases = std::vec![
            "1e-54".to_string(),
            "1e-55".to_string(),
            "1.5e-55".to_string(),
            "3e-55".to_string(),
            "9.99e-56".to_string(),
            "1e-56".to_string(),
            "1e-57".to_string(),
            format!("0.{}1", "0".repeat(54)),
            format!("0.{}1", "0".repeat(55)),
        ];
        for n in 40..70 {
            cases.push(format!("1e-{n}"));
            cases.push(format!("7.77e-{n}"));
        }
        for s in &cases {
            same32(s);
            same64(s);
        }
    }

    #[test]
    fn exponent_sweep() {
        let mut r = Rng(0xDEAD_BEEF_1234_5678);
        for _ in 0..200_000 {
            let digits = 1 + r.next() % 17;
            let mut s = String::new();
            s.push((b'1' + (r.next() % 9) as u8) as char);
            if digits > 1 {
                s.push('.');
                for _ in 1..digits {
                    s.push((b'0' + (r.next() % 10) as u8) as char);
                }
            }
            let x = (r.next() % 121) as i32 - 60;
            s.push_str(&format!("e{x}"));
            // Exact range: bit-identical.
            same32(&s);
            same64(&s);
        }
    }

    #[test]
    fn short_mantissa_exact_to_55() {
        let mut r = Rng(77);
        for _ in 0..100_000 {
            let w = 1 + r.next() % 999;
            let x = (r.next() % 111) as i32 - 55;
            let s = format!("{w}e{x}");
            same32(&s);
            same64(&s);
        }
    }

    #[test]
    fn far_exponents_bit_exact() {
        let mut r = Rng(99);
        for _ in 0..50_000 {
            let w = 1 + r.next() % 99_999;
            let x = (r.next() % 640) as i32 - 330;
            let s = format!("{w}e{x}");
            let want: f64 = s.parse().unwrap();
            let got = parse_f64(s.as_bytes()).unwrap();
            assert_eq!(want.to_bits(), got.to_bits(), "{s}");
        }
        assert_eq!(parse_f64(b"1e400"), Some(f64::INFINITY));
        assert_eq!(parse_f64(b"1e-400"), Some(0.0));
        assert_eq!(parse_f64(b"1e99999999999"), Some(f64::INFINITY));
        assert_eq!(parse_f64(b"1e-99999999999"), Some(0.0));
    }

    #[test]
    fn fuzz_terminates_and_agrees_on_accept() {
        let alphabet = b"0123456789..eE+-+-infatyINFx";
        let mut r = Rng(0xABCD_EF01_2345_6789);
        for _ in 0..400_000 {
            let len = (r.next() % 14) as usize;
            let s: String = (0..len)
                .map(|_| alphabet[(r.next() % alphabet.len() as u64) as usize] as char)
                .collect();
            let want = s.parse::<f64>().ok();
            let got = parse_f64(s.as_bytes());
            assert_eq!(want.is_some(), got.is_some(), "accept/reject {s:?}");
            if let (Some(a), Some(b)) = (want, got) {
                assert!(
                    a.is_nan() && b.is_nan() || a.to_bits() == b.to_bits(),
                    "{s:?}"
                );
            }
            assert_eq!(s.parse::<f32>().is_ok(), parse_f32(s.as_bytes()).is_some());
        }
    }

    #[test]
    fn hex_floats() {
        let h64 = |s: &str| parse_hex_f64(s.as_bytes());
        assert_eq!(h64("0x1p3"), Some(8.0));
        assert_eq!(h64("-0x1.8p1"), Some(-3.0));
        assert_eq!(h64("0X.8P1"), Some(1.0));
        assert_eq!(h64("0xA"), Some(10.0));
        assert_eq!(h64("0x1p-1074"), Some(f64::from_bits(1)));
        assert_eq!(h64("0x1p-1075"), Some(0.0));
        assert_eq!(h64("0x1p99999999"), Some(f64::INFINITY));
        assert_eq!(h64("0x0.0001p4"), Some(1.0 / 4096.0));
        assert_eq!(h64("0x"), None);
        assert_eq!(h64("0x.p1"), None);
        assert_eq!(h64("0x1p"), None);
        assert_eq!(h64("1.5"), None);
        assert_eq!(hex_len(b"0x1p"), 3);
        assert_eq!(hex_len(b"0x1p+2z"), 6);
        assert_eq!(hex_len(b"0xg"), 0);
        assert_eq!(parse_hex_f32(b"0x1.fffffep127"), Some(f32::MAX));
        assert_eq!(parse_hex_f32(b"0x1.ffffffp127"), Some(f32::INFINITY));
        assert_eq!(h64("0x1.00000000000008p0"), Some(1.0));
        assert_eq!(
            h64("0x1.00000000000008000000000000000000001p0"),
            Some(1.0 + f64::EPSILON)
        );
        let long = format!("0x{}1p0", "0".repeat(100));
        assert_eq!(h64(&long), Some(1.0));
    }
}

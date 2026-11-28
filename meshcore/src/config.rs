//! ConfigSerializer engine with Arduino float printing (DESIGN 3.6;
//! `src/helpers/ConfigSerializer.{h,cpp}`).
//!
//! A schema describes its fields once in [`ConfigSchema::structure`]; [`save`] runs it against a
//! writer visitor and [`load`] re-runs it once per parsed value against a reader visitor, exactly
//! as upstream does. The text format is the upstream `prefs.json` dialect: unquoted keys, no
//! spaces, strings escaped for `"` `\` `\n` `\r` only, blobs as upper-case hex.
//!
//! I/O goes through the small local [`ConfigWrite`] / [`ConfigRead`] traits so the crate needs no
//! `embedded-io` dependency.
//!
//! Like upstream, [`load`] applies values as it parses them, so a failed load may have updated
//! part of the schema; callers that need all-or-nothing load into a scratch copy.

/// Maximum object nesting depth (`CONFIG_MAX_DEPTH`), including the root object.
pub const CONFIG_MAX_DEPTH: usize = 8;
/// Maximum key length including the terminator (`CONFIG_MAX_KEYLEN`).
pub const CONFIG_MAX_KEYLEN: usize = 16;
/// Maximum token (value) length including the terminator (`CONFIG_MAX_TOKEN_LEN`).
pub const CONFIG_MAX_TOKEN_LEN: usize = 128;
/// Digits after the point used for `f32` fields.
pub const FLOAT_DIGITS: u8 = 4;
/// Digits after the point used for `f64` fields.
pub const DOUBLE_DIGITS: u8 = 6;
/// Size of the buffer [`arduino_float`] writes into.
pub const FLOAT_BUF_SIZE: usize = 40;

/// Failure reported by a [`ConfigWrite`] sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteError;

/// Byte sink for [`save`].
pub trait ConfigWrite {
    /// Writes all of `buf` or fails.
    fn write_all(&mut self, buf: &[u8]) -> Result<(), WriteError>;
}

/// Byte source for [`load`]. `None` means end of input (upstream `available() == 0`).
pub trait ConfigRead {
    /// Returns the next byte.
    fn read_byte(&mut self) -> Option<u8>;
}

impl ConfigRead for &[u8] {
    fn read_byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.split_first()?;
        *self = rest;
        Some(b)
    }
}

impl<const N: usize> ConfigWrite for heapless::Vec<u8, N> {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), WriteError> {
        self.extend_from_slice(buf).map_err(|_| WriteError)
    }
}

/// [`ConfigWrite`] into a fixed byte slice; fails when full.
#[derive(Debug)]
pub struct SliceWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceWriter<'a> {
    /// Wraps `buf`, starting empty.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

impl ConfigWrite for SliceWriter<'_> {
    fn write_all(&mut self, buf: &[u8]) -> Result<(), WriteError> {
        let end = self.len.checked_add(buf.len()).ok_or(WriteError)?;
        self.buf
            .get_mut(self.len..end)
            .ok_or(WriteError)?
            .copy_from_slice(buf);
        self.len = end;
        Ok(())
    }
}

/// Why [`save`] or [`load`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// The sink refused a write.
    Write,
    /// Malformed input: bad character, unsupported escape, over-long key or token.
    Syntax,
    /// Objects nested deeper than [`CONFIG_MAX_DEPTH`].
    TooDeep,
    /// A `}` with no open object, or input ended inside an object.
    Unbalanced,
}

/// One method per upstream `ConfigSerializer::def` overload.
pub trait ConfigVisitor {
    /// NUL-terminated text in a fixed buffer (`def(key, char*, max_len)`); `value.len()` is
    /// `max_len`, terminator included.
    fn def_str(&mut self, key: &str, value: &mut [u8]);
    /// Binary blob stored as hex (`def(key, void*, len)`).
    fn def_blob(&mut self, key: &str, value: &mut [u8]);
    /// `int32_t`.
    fn def_i32(&mut self, key: &str, value: &mut i32);
    /// `int16_t`.
    fn def_i16(&mut self, key: &str, value: &mut i16);
    /// `int8_t`.
    fn def_i8(&mut self, key: &str, value: &mut i8);
    /// `uint32_t`.
    fn def_u32(&mut self, key: &str, value: &mut u32);
    /// `uint16_t`.
    fn def_u16(&mut self, key: &str, value: &mut u16);
    /// `uint8_t`.
    fn def_u8(&mut self, key: &str, value: &mut u8);
    /// `float`, written with [`FLOAT_DIGITS`] digits.
    fn def_f32(&mut self, key: &str, value: &mut f32);
    /// `double`, written with [`DOUBLE_DIGITS`] digits.
    fn def_f64(&mut self, key: &str, value: &mut f64);
    /// `bool`.
    fn def_bool(&mut self, key: &str, value: &mut bool);
    /// Nested object (`def(key, ConfigSerializer&)`).
    fn def_object(&mut self, key: &str, sub: &mut dyn ConfigSchema);
}

/// A set of fields that can be saved and loaded.
pub trait ConfigSchema {
    /// Declares every field through `v`. Must declare the same fields in the same order on every
    /// call and must not depend on the visitor's direction.
    fn structure(&mut self, v: &mut dyn ConfigVisitor);
}

// ---------------------------------------------------------------------------------------------
// Arduino Print::print(double, digits)
// ---------------------------------------------------------------------------------------------

/// Writes the decimal digits of `n` at the end of `buf`; returns the start index.
fn u64_digits(mut n: u64, buf: &mut [u8; 20]) -> usize {
    let mut i = buf.len();
    loop {
        i -= 1;
        // `n % 10` is below 10, so the narrowing is lossless.
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return i;
        }
    }
}

struct Cursor<'a> {
    out: &'a mut [u8; FLOAT_BUF_SIZE],
    len: usize,
}

impl Cursor<'_> {
    fn put(&mut self, bytes: &[u8]) {
        // Callers bound the output below FLOAT_BUF_SIZE; the guard keeps this panic-free anyway.
        if let Some(dst) = self.out.get_mut(self.len..self.len + bytes.len()) {
            dst.copy_from_slice(bytes);
            self.len += bytes.len();
        }
    }
}

/// Formats `number` as Arduino's `Print::print(double, digits)` does, without libm or core float
/// formatting. Returns the number of bytes written to `out`.
///
/// Special values follow ZephCore's `helpers/compat/Stream.h`: `NaN` prints as `nan`, anything
/// above 4294967040 (including +inf) as `ovf`, anything below -4294967040 (including -inf) as
/// `-ovf`. ArduinoCore-API differs: it prints `inf` for either infinity and `ovf` for both signs
/// of overflow. The value
/// is rounded by adding `0.5 / 10^digits` and the digits are produced by repeated multiplication
/// by ten, so results can differ from correctly rounded decimal output in the last place.
/// `digits` is clamped to 24 so the result always fits.
pub fn arduino_float(number: f64, digits: u8, out: &mut [u8; FLOAT_BUF_SIZE]) -> usize {
    let mut c = Cursor { out, len: 0 };
    if number.is_nan() {
        c.put(b"nan");
        return c.len;
    }
    if number > 4_294_967_040.0 {
        c.put(b"ovf");
        return c.len;
    }
    if number < -4_294_967_040.0 {
        c.put(b"-ovf");
        return c.len;
    }
    let mut number = number;
    if number < 0.0 {
        c.put(b"-");
        number = -number;
    }
    let digits = digits.min(24);
    let mut rounding = 0.5_f64;
    for _ in 0..digits {
        rounding /= 10.0;
    }
    number += rounding;
    // 0 <= number <= 4294967040.5, so the truncating cast stays inside u32.
    let int_part = number as u32;
    let mut remainder = number - f64::from(int_part);
    let mut tmp = [0u8; 20];
    let start = u64_digits(u64::from(int_part), &mut tmp);
    c.put(&tmp[start..]);
    if digits > 0 {
        c.put(b".");
    }
    for _ in 0..digits {
        remainder *= 10.0;
        // `remainder` is in [0, 10) up to rounding; the cast saturates and the digit is capped.
        let to_print = (remainder as u32).min(9);
        c.put(&[b'0' + to_print as u8]);
        remainder -= f64::from(to_print);
    }
    c.len
}

// ---------------------------------------------------------------------------------------------
// atol / atoi / atof on the (lower-case, [0-9a-z.-]) tokens the reader produces
// ---------------------------------------------------------------------------------------------

/// `atol` as on the 32-bit ARM target (`long` is 32 bits): optional sign, digits, saturating at
/// `i32::MIN`/`i32::MAX`, stops at the first other character.
fn atol(tok: &[u8]) -> i32 {
    let (neg, digits) = match tok.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, tok),
    };
    let mut mag: i64 = 0;
    for &d in digits.iter().take_while(|d| d.is_ascii_digit()) {
        mag = (mag * 10 + i64::from(d - b'0')).min(1 << 32);
    }
    let v = if neg { -mag } else { mag };
    i32::try_from(v).unwrap_or(if neg { i32::MIN } else { i32::MAX })
}

/// `atof`: longest decimal or C99 hexadecimal prefix (or `inf`/`infinity`/`nan`), 0.0 when there
/// is none. Case-insensitive like C. The reader only produces `[0-9a-z.-]` tokens, so upper case
/// and `+` cannot actually arrive from a config file, but the function accepts them anyway.
fn atof(tok: &[u8]) -> f64 {
    let (neg, body) = match tok.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, tok),
    };
    let sign = |v: f64| if neg { -v } else { v };
    if body.len() >= 3 && body[..3].eq_ignore_ascii_case(b"inf") {
        return sign(f64::INFINITY);
    }
    if body.len() >= 3 && body[..3].eq_ignore_ascii_case(b"nan") {
        return sign(f64::NAN);
    }
    let hex = crate::decfloat::hex_len(body);
    if hex > 0 {
        return sign(crate::decfloat::parse_hex_f64(&body[..hex]).unwrap_or(0.0));
    }
    let int_digits = body.iter().take_while(|d| d.is_ascii_digit()).count();
    let mut end = int_digits;
    let mut mantissa_digits = int_digits;
    if body.get(end) == Some(&b'.') {
        let frac = body[end + 1..]
            .iter()
            .take_while(|d| d.is_ascii_digit())
            .count();
        mantissa_digits += frac;
        if mantissa_digits > 0 {
            end += 1 + frac;
        }
    }
    if mantissa_digits == 0 {
        return 0.0;
    }
    if matches!(body.get(end), Some(b'e' | b'E')) {
        let mut e = end + 1;
        if matches!(body.get(e), Some(b'+' | b'-')) {
            e += 1;
        }
        let exp_digits = body[e..].iter().take_while(|d| d.is_ascii_digit()).count();
        if exp_digits > 0 {
            end = e + exp_digits;
        }
    }
    // Not `str::parse`: that links core's 19 KiB dec2flt tables into the firmware.
    sign(crate::decfloat::parse_f64(&body[..end]).unwrap_or(0.0))
}

// ---------------------------------------------------------------------------------------------
// Save
// ---------------------------------------------------------------------------------------------

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

struct Saver<'a, W: ConfigWrite + ?Sized> {
    w: &'a mut W,
    first: bool,
    failed: bool,
}

impl<W: ConfigWrite + ?Sized> Saver<'_, W> {
    fn put(&mut self, bytes: &[u8]) {
        if !self.failed && self.w.write_all(bytes).is_err() {
            self.failed = true;
        }
    }

    fn key(&mut self, key: &str) {
        if self.first {
            self.first = false;
        } else {
            self.put(b",");
        }
        self.put(key.as_bytes());
        self.put(b":");
    }

    fn put_u64(&mut self, v: u64) {
        let mut buf = [0u8; 20];
        let start = u64_digits(v, &mut buf);
        self.put(&buf[start..]);
    }

    fn put_i64(&mut self, v: i64) {
        if v < 0 {
            self.put(b"-");
        }
        self.put_u64(v.unsigned_abs());
    }

    fn put_float(&mut self, v: f64, digits: u8) {
        if v == 0.0 {
            self.put(b"0");
        } else {
            let mut buf = [0u8; FLOAT_BUF_SIZE];
            let n = arduino_float(v, digits, &mut buf);
            self.put(&buf[..n]);
        }
    }
}

impl<W: ConfigWrite + ?Sized> ConfigVisitor for Saver<'_, W> {
    fn def_str(&mut self, key: &str, value: &mut [u8]) {
        self.key(key);
        self.put(b"\"");
        let text = value.split(|&b| b == 0).next().unwrap_or_default();
        for &c in text {
            match c {
                b'"' => self.put(b"\\\""),
                b'\\' => self.put(b"\\\\"),
                b'\n' => self.put(b"\\n"),
                b'\r' => self.put(b"\\r"),
                _ => self.put(&[c]),
            }
        }
        self.put(b"\"");
    }

    fn def_blob(&mut self, key: &str, value: &mut [u8]) {
        self.key(key);
        self.put(b"\"");
        for &b in value.iter() {
            self.put(&[
                HEX_UPPER[usize::from(b >> 4)],
                HEX_UPPER[usize::from(b & 0x0F)],
            ]);
        }
        self.put(b"\"");
    }

    fn def_i32(&mut self, key: &str, value: &mut i32) {
        self.key(key);
        self.put_i64(i64::from(*value));
    }

    fn def_i16(&mut self, key: &str, value: &mut i16) {
        self.key(key);
        self.put_i64(i64::from(*value));
    }

    fn def_i8(&mut self, key: &str, value: &mut i8) {
        self.key(key);
        self.put_i64(i64::from(*value));
    }

    fn def_u32(&mut self, key: &str, value: &mut u32) {
        self.key(key);
        self.put_u64(u64::from(*value));
    }

    fn def_u16(&mut self, key: &str, value: &mut u16) {
        self.key(key);
        self.put_u64(u64::from(*value));
    }

    fn def_u8(&mut self, key: &str, value: &mut u8) {
        self.key(key);
        self.put_u64(u64::from(*value));
    }

    fn def_f32(&mut self, key: &str, value: &mut f32) {
        self.key(key);
        self.put_float(f64::from(*value), FLOAT_DIGITS);
    }

    fn def_f64(&mut self, key: &str, value: &mut f64) {
        self.key(key);
        self.put_float(*value, DOUBLE_DIGITS);
    }

    fn def_bool(&mut self, key: &str, value: &mut bool) {
        self.key(key);
        self.put(if *value { b"true" } else { b"false" });
    }

    fn def_object(&mut self, key: &str, sub: &mut dyn ConfigSchema) {
        self.key(key);
        self.put(b"{");
        let outer_first = self.first;
        self.first = true;
        sub.structure(self);
        self.first = outer_first;
        self.put(b"}");
    }
}

/// Writes `schema` as `{key:value,...}` to `w`.
///
/// # Errors
///
/// [`ConfigError::Write`] if the sink refused any write (output is then incomplete). Upstream only
/// notices a failure of the final `}`.
pub fn save<W: ConfigWrite + ?Sized>(
    schema: &mut dyn ConfigSchema,
    w: &mut W,
) -> Result<(), ConfigError> {
    let mut s = Saver {
        w,
        first: true,
        failed: false,
    };
    s.put(b"{");
    schema.structure(&mut s);
    s.put(b"}");
    if s.failed {
        Err(ConfigError::Write)
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Load
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Error,
    Eof,
    Key,
    Value,
    StartObj,
    EndObj,
    Whitespace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    OpenBrace,
    Key,
    ValOrObj,
    StringVal,
    StringEscape,
    CommaOrClose,
    CommaOrKeyOrClose,
}

const fn is_whitespace(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

const fn is_value_char(c: u8) -> bool {
    c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'-' || c == b'.'
}

struct Loader<'a, R: ConfigRead + ?Sized> {
    r: &'a mut R,
    mode: Mode,
    pending: Option<u8>,
    rd_len: usize,
    tok_len: usize,
    rd_buf: [u8; CONFIG_MAX_TOKEN_LEN],
    keys: [[u8; CONFIG_MAX_KEYLEN]; CONFIG_MAX_DEPTH],
    depth: usize,
}

impl<R: ConfigRead + ?Sized> Loader<'_, R> {
    fn token(&self) -> &[u8] {
        let tok = self.rd_buf.get(..self.tok_len).unwrap_or_default();
        tok.split(|&b| b == 0).next().unwrap_or_default()
    }

    fn push_char(&mut self, c: u8) -> bool {
        if self.rd_len < CONFIG_MAX_TOKEN_LEN - 1 {
            self.rd_buf[self.rd_len] = c;
            self.rd_len += 1;
            true
        } else {
            false
        }
    }

    fn finish_token(&mut self) {
        self.tok_len = self.rd_len;
        self.rd_len = 0;
    }

    fn set_key(&mut self, sp: usize) {
        let tok_len = self.tok_len;
        if let Some(slot) = self.keys.get_mut(sp) {
            *slot = [0; CONFIG_MAX_KEYLEN];
            let n = tok_len.min(CONFIG_MAX_KEYLEN - 1);
            slot[..n].copy_from_slice(&self.rd_buf[..n]);
        }
    }

    fn key_match(&self, depth: usize, key: &str) -> bool {
        self.keys.get(depth).is_some_and(|k| {
            let stored = k.split(|&b| b == 0).next().unwrap_or_default();
            stored == key.as_bytes()
        })
    }

    /// Port of `Context::readNext`, including its `switch` fall-throughs.
    fn read_next(&mut self) -> Tok {
        let c = match self.pending.take() {
            Some(c) => c,
            None => match self.r.read_byte() {
                Some(c) => c,
                None => return Tok::Eof,
            },
        };

        match self.mode {
            Mode::OpenBrace => {
                if c == b'{' {
                    self.mode = Mode::Key;
                    return Tok::StartObj;
                }
                return if is_whitespace(c) {
                    Tok::Whitespace
                } else {
                    Tok::Error
                };
            }
            Mode::ValOrObj => return self.read_val_or_obj(c),
            Mode::StringEscape => {
                let esc = match c {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b'"' | b'\\' | b'/' => c,
                    _ => return Tok::Error,
                };
                if !self.push_char(esc) {
                    return Tok::Error;
                }
                self.mode = Mode::StringVal;
                return Tok::Whitespace;
            }
            Mode::StringVal => {
                if c == b'"' {
                    self.finish_token();
                    self.mode = Mode::CommaOrClose;
                    return Tok::Value;
                }
                if c == b'\\' {
                    self.mode = Mode::StringEscape;
                    return Tok::Whitespace;
                }
                return if self.push_char(c) {
                    Tok::Whitespace
                } else {
                    Tok::Error
                };
            }
            Mode::CommaOrClose => {
                return match c {
                    b',' => {
                        self.mode = Mode::Key;
                        Tok::Whitespace
                    }
                    b'}' => {
                        self.mode = Mode::CommaOrKeyOrClose;
                        Tok::EndObj
                    }
                    _ if is_whitespace(c) => Tok::Whitespace,
                    _ => Tok::Error,
                };
            }
            Mode::CommaOrKeyOrClose | Mode::Key => {}
        }

        // Upstream's CommaOrKeyOrClose falls through to (never-entered) CommaOrKey, then to Key.
        if self.mode == Mode::CommaOrKeyOrClose && c == b'}' {
            return Tok::EndObj;
        }
        if self.mode == Mode::CommaOrKeyOrClose && c == b',' {
            self.mode = Mode::Key;
            return Tok::Whitespace;
        }
        if self.rd_len == 0 && c == b'}' {
            self.mode = Mode::CommaOrKeyOrClose;
            return Tok::EndObj;
        }
        if self.rd_len > 0 && c == b':' {
            self.finish_token();
            self.mode = Mode::ValOrObj;
            return Tok::Key;
        }
        if self.rd_len == 0 && is_whitespace(c) {
            return Tok::Whitespace;
        }
        if self.rd_len < CONFIG_MAX_KEYLEN - 1 && is_key_char(c) {
            self.push_char(c);
            return Tok::Whitespace;
        }
        Tok::Error
    }

    fn read_val_or_obj(&mut self, c: u8) -> Tok {
        if self.rd_len == 0 && is_whitespace(c) {
            return Tok::Whitespace;
        }
        if self.rd_len == 0 && c == b'"' {
            self.mode = Mode::StringVal;
            return Tok::Whitespace;
        }
        if self.rd_len == 0 && c == b'{' {
            self.mode = Mode::Key;
            return Tok::StartObj;
        }
        if is_value_char(c) && self.rd_len < CONFIG_MAX_TOKEN_LEN - 1 {
            self.push_char(c);
            return Tok::Whitespace;
        }
        if self.rd_len > 0 && (c == b',' || c == b'}' || is_whitespace(c)) {
            self.pending = Some(c);
            self.finish_token();
            self.mode = Mode::CommaOrClose;
            return Tok::Value;
        }
        Tok::Error
    }

    fn run(&mut self, schema: &mut dyn ConfigSchema) -> Result<(), ConfigError> {
        let mut sp = 0usize;
        let mut err = None;
        let mut last;
        loop {
            last = self.read_next();
            match last {
                Tok::Eof | Tok::Error => break,
                Tok::Key => self.set_key(sp),
                Tok::Value => {
                    self.depth = 1;
                    schema.structure(self);
                }
                Tok::StartObj => {
                    if sp < CONFIG_MAX_DEPTH - 1 {
                        sp += 1;
                    } else {
                        err = Some(ConfigError::TooDeep);
                        break;
                    }
                }
                Tok::EndObj => {
                    if sp > 0 {
                        sp -= 1;
                    } else {
                        err = Some(ConfigError::Unbalanced);
                        break;
                    }
                }
                Tok::Whitespace => {}
            }
        }
        match err {
            Some(e) => Err(e),
            None if last == Tok::Error => Err(ConfigError::Syntax),
            None if sp != 0 => Err(ConfigError::Unbalanced),
            None => Ok(()),
        }
    }
}

fn hex_val(c: u8) -> u8 {
    match c {
        b'A'..=b'F' => c - b'A' + 10,
        b'a'..=b'f' => c - b'a' + 10,
        b'0'..=b'9' => c - b'0',
        _ => 0,
    }
}

impl<R: ConfigRead + ?Sized> ConfigVisitor for Loader<'_, R> {
    fn def_str(&mut self, key: &str, value: &mut [u8]) {
        if !self.key_match(self.depth, key) {
            return;
        }
        let Some(max_text) = value.len().checked_sub(1) else {
            return;
        };
        let tok = self.token();
        let n = tok.len().min(max_text);
        value[..n].copy_from_slice(&tok[..n]);
        value[n..].fill(0); // strncpy pads with NULs; the last byte stays a terminator
    }

    fn def_blob(&mut self, key: &str, value: &mut [u8]) {
        if !self.key_match(self.depth, key) {
            return;
        }
        value.fill(0);
        let tok = self.token();
        if tok.len() == value.len() * 2 {
            let (pairs, _) = tok.as_chunks::<2>();
            for (dst, &[hi, lo]) in value.iter_mut().zip(pairs) {
                *dst = (hex_val(hi) << 4) | hex_val(lo);
            }
        }
    }

    fn def_i32(&mut self, key: &str, value: &mut i32) {
        if self.key_match(self.depth, key) {
            *value = atol(self.token());
        }
    }

    fn def_i16(&mut self, key: &str, value: &mut i16) {
        if self.key_match(self.depth, key) {
            *value = atol(self.token()) as i16;
        }
    }

    fn def_i8(&mut self, key: &str, value: &mut i8) {
        if self.key_match(self.depth, key) {
            *value = atol(self.token()) as i8;
        }
    }

    fn def_u32(&mut self, key: &str, value: &mut u32) {
        if self.key_match(self.depth, key) {
            *value = atol(self.token()) as u32;
        }
    }

    fn def_u16(&mut self, key: &str, value: &mut u16) {
        if self.key_match(self.depth, key) {
            *value = atol(self.token()) as u16;
        }
    }

    fn def_u8(&mut self, key: &str, value: &mut u8) {
        if self.key_match(self.depth, key) {
            *value = atol(self.token()) as u8;
        }
    }

    fn def_f32(&mut self, key: &str, value: &mut f32) {
        if self.key_match(self.depth, key) {
            *value = atof(self.token()) as f32;
        }
    }

    fn def_f64(&mut self, key: &str, value: &mut f64) {
        if self.key_match(self.depth, key) {
            *value = atof(self.token());
        }
    }

    fn def_bool(&mut self, key: &str, value: &mut bool) {
        if self.key_match(self.depth, key) {
            let tok = self.token();
            *value = tok == b"true" || atol(tok) != 0;
        }
    }

    fn def_object(&mut self, key: &str, sub: &mut dyn ConfigSchema) {
        if self.key_match(self.depth, key) {
            self.depth += 1;
            sub.structure(self);
            self.depth -= 1;
        }
    }
}

/// Parses `prefs.json`-style text from `r` into `schema`.
///
/// Unknown keys are ignored and fields absent from the input keep their value. Empty input is
/// accepted and changes nothing. Values already parsed stay applied when an error is returned.
///
/// Integers are read with 32-bit `long` `atol` semantics as on the ARM target (saturating at
/// `i32::MIN`/`i32::MAX`, so a `u32` field cannot load values above `i32::MAX`) and then truncated
/// to the field width. A host-built C++ oracle has a 64-bit `long` and differs for out-of-range
/// values; conformance must allow-list those cases.
///
/// # Errors
///
/// [`ConfigError::Syntax`], [`ConfigError::TooDeep`] or [`ConfigError::Unbalanced`] for malformed
/// input.
pub fn load<R: ConfigRead + ?Sized>(
    schema: &mut dyn ConfigSchema,
    r: &mut R,
) -> Result<(), ConfigError> {
    let mut l = Loader {
        r,
        mode: Mode::OpenBrace,
        pending: None,
        rd_len: 0,
        tok_len: 0,
        rd_buf: [0; CONFIG_MAX_TOKEN_LEN],
        keys: [[0; CONFIG_MAX_KEYLEN]; CONFIG_MAX_DEPTH],
        depth: 1,
    };
    l.run(schema)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn fl(v: f64, digits: u8) -> String {
        let mut buf = [0u8; FLOAT_BUF_SIZE];
        let n = arduino_float(v, digits, &mut buf);
        String::from_utf8(buf[..n].to_vec()).unwrap()
    }

    #[test]
    fn float_basic_values() {
        assert_eq!(fl(62.5, 4), "62.5000");
        assert_eq!(fl(1.0, 4), "1.0000");
        assert_eq!(fl(-1.5, 4), "-1.5000");
        assert_eq!(fl(0.25, 6), "0.250000");
        assert_eq!(fl(f64::from(869.618_f32), 4), "869.6180");
        assert_eq!(fl(f64::from(915.0_f32), 4), "915.0000");
        assert_eq!(fl(f64::from(-33.8688_f32), 4), "-33.8688");
        assert_eq!(fl(123456.789, 6), "123456.789000");
        assert_eq!(fl(10_000_000_000.0 / 10.0, 4), "1000000000.0000");
    }

    #[test]
    fn float_zero_digits_has_no_point() {
        assert_eq!(fl(2.5, 0), "3");
        assert_eq!(fl(2.4, 0), "2");
        assert_eq!(fl(0.0, 0), "0");
    }

    #[test]
    fn float_rounding_boundaries() {
        assert_eq!(fl(0.00004, 4), "0.0000");
        assert_eq!(fl(0.00006, 4), "0.0001");
        assert_eq!(fl(0.9999, 4), "0.9999");
        assert_eq!(fl(0.99995, 4), "1.0000");
        assert_eq!(fl(9.99996, 4), "10.0000");
        assert_eq!(fl(0.125, 2), "0.13");
        assert_eq!(fl(-0.00001, 4), "-0.0000");
        assert_eq!(fl(0.5, 0), "1");
    }

    #[test]
    fn float_overflow_nan_inf() {
        assert_eq!(fl(f64::NAN, 4), "nan");
        assert_eq!(fl(-f64::NAN, 4), "nan");
        assert_eq!(fl(f64::INFINITY, 4), "ovf");
        assert_eq!(fl(f64::NEG_INFINITY, 4), "-ovf");
        assert_eq!(fl(1e10, 4), "ovf");
        assert_eq!(fl(-1e10, 4), "-ovf");
        assert_eq!(fl(4_294_967_041.0, 4), "ovf");
        assert_eq!(fl(-4_294_967_041.0, 4), "-ovf");
        assert_eq!(fl(f64::MAX, 4), "ovf");
        assert_eq!(fl(4_294_967_040.0, 2), "4294967040.00");
        assert_eq!(fl(-4_294_967_040.0, 2), "-4294967040.00");
    }

    #[test]
    fn float_digits_clamped_and_always_fit() {
        let s = fl(-4_294_967_040.0, 255);
        assert_eq!(s.len(), 1 + 10 + 1 + 24);
        assert!(s.starts_with("-4294967040."));
    }

    #[test]
    fn float_sweep_matches_exact_decimal_for_representable_values() {
        // k/16 is exact in binary, so 4 digits are exact for every k.
        for k in -2000i32..2000 {
            let v = f64::from(k) / 16.0;
            let mut want = String::new();
            let a = v.abs();
            if v < 0.0 {
                want.push('-');
            }
            let scaled = (a * 10_000.0) as u64;
            want.push_str(&std::format!("{}.{:04}", scaled / 10_000, scaled % 10_000));
            assert_eq!(fl(v, 4), want, "k={k}");
        }
    }

    /// Reference outputs from an independent C transcription of ArduinoCore-API
    /// `Print::printFloat` (see the W4b report for the generator).
    #[test]
    fn float_matches_c_reference() {
        let cases: &[(f64, u8, &str)] = FLOAT_REFERENCE;
        for &(v, d, want) in cases {
            assert_eq!(fl(v, d), want, "v={v:e} digits={d}");
        }
    }

    const FLOAT_REFERENCE: &[(f64, u8, &str)] = &[
        (0.00005, 4, "0.0001"),
        (0.00015, 4, "0.0002"),
        (0.00025, 4, "0.0003"),
        (1.00005, 4, "1.0001"),
        (2.675, 2, "2.67"),
        (1.005, 2, "1.00"),
        (0.1, 4, "0.1000"),
        (0.2, 4, "0.2000"),
        (0.3, 4, "0.3000"),
        (1.0 / 3.0, 6, "0.333333"),
        (2.0 / 3.0, 6, "0.666667"),
        (869.618, 4, "869.6180"),
        (868.1, 4, "868.1000"),
        (62.5, 4, "62.5000"),
        (7.8, 4, "7.8000"),
        (125.0, 4, "125.0000"),
        (250.0, 4, "250.0000"),
        (500.0, 4, "500.0000"),
        (1e-7, 6, "0.000000"),
        (5e-7, 6, "0.000001"),
        (core::f64::consts::PI, 6, "3.141593"),
        (2147483647.5, 3, "2147483647.500"),
        (4294967039.99996, 4, "4294967040.0000"),
    ];

    // ---- numeric parsing ---------------------------------------------------------------

    #[test]
    fn atol_cases() {
        assert_eq!(atol(b"0"), 0);
        assert_eq!(atol(b"123"), 123);
        assert_eq!(atol(b"-45"), -45);
        assert_eq!(atol(b"12abc"), 12);
        assert_eq!(atol(b"abc"), 0);
        assert_eq!(atol(b""), 0);
        assert_eq!(atol(b"-"), 0);
        assert_eq!(atol(b"2147483647"), i32::MAX);
        assert_eq!(atol(b"2147483648"), i32::MAX);
        assert_eq!(atol(b"4294967295"), i32::MAX);
        assert_eq!(atol(b"-2147483648"), i32::MIN);
        assert_eq!(atol(b"-2147483649"), i32::MIN);
        assert_eq!(atol(b"99999999999999999999999"), i32::MAX);
        assert_eq!(atol(b"-99999999999999999999999"), i32::MIN);
        assert_eq!(atol(b"1.9"), 1);
    }

    #[test]
    fn atof_cases() {
        assert_eq!(atof(b"1.5"), 1.5);
        assert_eq!(atof(b"-1.5"), -1.5);
        assert_eq!(atof(b".5"), 0.5);
        assert_eq!(atof(b"5."), 5.0);
        assert_eq!(atof(b"1e3"), 1000.0);
        assert_eq!(atof(b"1e-3"), 0.001);
        assert_eq!(atof(b"1e"), 1.0);
        assert_eq!(atof(b"1e-"), 1.0);
        assert_eq!(atof(b"."), 0.0);
        assert_eq!(atof(b"-."), 0.0);
        assert_eq!(atof(b""), 0.0);
        assert_eq!(atof(b"abc"), 0.0);
        assert_eq!(atof(b"ovf"), 0.0);
        assert_eq!(atof(b"12abc"), 12.0);
        assert_eq!(atof(b"1E5"), 100000.0);
        assert_eq!(atof(b"1E-2x"), 0.01);
        assert_eq!(atof(b"INF"), f64::INFINITY);
        assert_eq!(atof(b"-Infinity"), f64::NEG_INFINITY);
        assert!(atof(b"NaN").is_nan());
        assert_eq!(atof(b"0x1p3"), 8.0);
        assert_eq!(atof(b"-0x1.8p1"), -3.0);
        assert_eq!(atof(b"0xa"), 10.0);
        assert_eq!(atof(b"0x"), 0.0);
        assert_eq!(atof(b"0xg"), 0.0);
        assert_eq!(atof(b"0x1p"), 1.0);
        assert_eq!(atof(b"1e-55"), 1e-55);
        assert_eq!(atof(b"1e-56"), 1e-56);
        assert_eq!(atof(b"1.2.3"), 1.2);
        assert_eq!(atof(b"inf"), f64::INFINITY);
        assert_eq!(atof(b"-inf"), f64::NEG_INFINITY);
        assert!(atof(b"nan").is_nan());
        assert_eq!(atof(b"1e999"), f64::INFINITY);
        assert_eq!(atof(b"0x10"), 16.0);
        assert_eq!(atof(b"869.6180"), 869.618);
    }

    // ---- schemas ------------------------------------------------------------------------

    #[derive(Debug, PartialEq, Clone, Default)]
    struct Inner {
        a: u8,
        flag: bool,
    }
    impl ConfigSchema for Inner {
        fn structure(&mut self, v: &mut dyn ConfigVisitor) {
            v.def_u8("a", &mut self.a);
            v.def_bool("flag", &mut self.flag);
        }
    }

    #[derive(Debug, PartialEq, Clone)]
    struct Prefs {
        name: [u8; 32],
        key: [u8; 4],
        i32v: i32,
        i16v: i16,
        i8v: i8,
        u32v: u32,
        u16v: u16,
        u8v: u8,
        f: f32,
        d: f64,
        b: bool,
        sub: Inner,
        tail: u8,
    }
    impl Default for Prefs {
        fn default() -> Self {
            Self {
                name: [0; 32],
                key: [0; 4],
                i32v: 0,
                i16v: 0,
                i8v: 0,
                u32v: 0,
                u16v: 0,
                u8v: 0,
                f: 0.0,
                d: 0.0,
                b: false,
                sub: Inner::default(),
                tail: 0,
            }
        }
    }
    impl ConfigSchema for Prefs {
        fn structure(&mut self, v: &mut dyn ConfigVisitor) {
            v.def_str("name", &mut self.name);
            v.def_blob("key", &mut self.key);
            v.def_i32("i32v", &mut self.i32v);
            v.def_i16("i16v", &mut self.i16v);
            v.def_i8("i8v", &mut self.i8v);
            v.def_u32("u32v", &mut self.u32v);
            v.def_u16("u16v", &mut self.u16v);
            v.def_u8("u8v", &mut self.u8v);
            v.def_f32("f", &mut self.f);
            v.def_f64("d", &mut self.d);
            v.def_bool("b", &mut self.b);
            v.def_object("sub", &mut self.sub);
            v.def_u8("tail", &mut self.tail);
        }
    }

    fn set_name(p: &mut Prefs, s: &[u8]) {
        p.name = [0; 32];
        p.name[..s.len()].copy_from_slice(s);
    }

    fn saved(s: &mut dyn ConfigSchema) -> String {
        let mut v: heapless::Vec<u8, 1024> = heapless::Vec::new();
        save(s, &mut v).unwrap();
        String::from_utf8(v.to_vec()).unwrap()
    }

    fn loaded<S: ConfigSchema>(s: &mut S, text: &[u8]) -> Result<(), ConfigError> {
        let mut r = text;
        load(s, &mut r)
    }

    #[test]
    fn save_exact_bytes() {
        let mut p = Prefs::default();
        set_name(&mut p, b"Node \"1\"\\\r\nx");
        p.key = [0xDE, 0xAD, 0x00, 0x0F];
        p.i32v = -123_456;
        p.i16v = -2;
        p.i8v = -128;
        p.u32v = 4_294_967_295;
        p.u16v = 65535;
        p.u8v = 255;
        p.f = 869.618;
        p.d = -0.5;
        p.b = true;
        p.sub = Inner { a: 7, flag: true };
        p.tail = 1;
        assert_eq!(
            saved(&mut p),
            "{name:\"Node \\\"1\\\"\\\\\\r\\nx\",key:\"DEAD000F\",i32v:-123456,i16v:-2,i8v:-128,\
             u32v:4294967295,u16v:65535,u8v:255,f:869.6180,d:-0.500000,b:true,\
             sub:{a:7,flag:true},tail:1}"
        );
    }

    #[test]
    fn save_zero_floats_are_short_and_default_is_stable() {
        let mut p = Prefs::default();
        let s = saved(&mut p);
        assert_eq!(
            s,
            "{name:\"\",key:\"00000000\",i32v:0,i16v:0,i8v:0,u32v:0,u16v:0,u8v:0,f:0,d:0,b:false,\
             sub:{a:0,flag:false},tail:0}"
        );
        p.f = -0.0;
        p.d = -0.0;
        assert_eq!(saved(&mut p), s);
    }

    #[test]
    fn save_empty_schema_and_nested_first_comma_handling() {
        struct Empty;
        impl ConfigSchema for Empty {
            fn structure(&mut self, _: &mut dyn ConfigVisitor) {}
        }
        assert_eq!(saved(&mut Empty), "{}");

        struct Outer(Empty, Inner, u8);
        impl ConfigSchema for Outer {
            fn structure(&mut self, v: &mut dyn ConfigVisitor) {
                v.def_object("e", &mut self.0);
                v.def_object("i", &mut self.1);
                v.def_u8("z", &mut self.2);
            }
        }
        assert_eq!(
            saved(&mut Outer(Empty, Inner::default(), 3)),
            "{e:{},i:{a:0,flag:false},z:3}"
        );
    }

    #[test]
    fn string_truncates_at_nul_or_slice_end() {
        struct S([u8; 4]);
        impl ConfigSchema for S {
            fn structure(&mut self, v: &mut dyn ConfigVisitor) {
                v.def_str("s", &mut self.0);
            }
        }
        assert_eq!(saved(&mut S(*b"ab\0c")), "{s:\"ab\"}");
        assert_eq!(saved(&mut S(*b"abcd")), "{s:\"abcd\"}");
    }

    #[test]
    fn round_trip_all_types() {
        let mut p = Prefs::default();
        set_name(&mut p, "Zeph \"core\" \\ \n\r é".as_bytes());
        p.key = [1, 2, 0xFE, 0xFF];
        p.i32v = i32::MIN;
        p.i16v = i16::MIN;
        p.i8v = i8::MIN;
        p.u32v = i32::MAX as u32; // larger values do not reload (32-bit atol)
        p.u16v = u16::MAX;
        p.u8v = u8::MAX;
        p.f = 869.618;
        p.d = 123.456789;
        p.b = true;
        p.sub = Inner { a: 200, flag: true };
        p.tail = 9;
        let text = saved(&mut p);
        let mut q = Prefs::default();
        loaded(&mut q, text.as_bytes()).unwrap();
        assert_eq!(p, q);
        assert_eq!(saved(&mut q), text);
    }

    #[test]
    fn float_fields_survive_four_decimals() {
        for &f in &[
            869.618_f32,
            915.0,
            868.1,
            62.5,
            7.8,
            125.0,
            250.0,
            500.0,
            433.175,
            0.0,
            -12.3456,
        ] {
            let mut p = Prefs {
                f,
                ..Prefs::default()
            };
            let mut q = Prefs::default();
            loaded(&mut q, saved(&mut p).as_bytes()).unwrap();
            assert_eq!(q.f, f, "{f}");
        }
    }

    // ---- loading ------------------------------------------------------------------------

    #[test]
    fn load_upstream_style_file_with_whitespace_and_unknown_keys() {
        let mut p = Prefs {
            tail: 77,
            ..Prefs::default()
        };
        let text = b" {\n name:\"a b\" ,\r\n unknown:123, other:{x:{y:1}}, i16v: -5 ,\tb:1 , sub: { a:3 ,flag:true } }\n";
        loaded(&mut p, text).unwrap();
        assert_eq!(&p.name[..4], b"a b\0");
        assert_eq!(p.i16v, -5);
        assert!(p.b);
        assert_eq!(p.sub, Inner { a: 3, flag: true });
        assert_eq!(p.tail, 77, "absent field keeps its value");
    }

    #[test]
    fn load_empty_and_blank_input_is_ok_and_changes_nothing() {
        let mut p = Prefs {
            tail: 5,
            ..Prefs::default()
        };
        let before = p.clone();
        loaded(&mut p, b"").unwrap();
        loaded(&mut p, b"  \n\t").unwrap();
        loaded(&mut p, b"{}").unwrap();
        assert_eq!(p, before);
    }

    #[test]
    fn load_nested_key_must_match_at_its_depth() {
        let mut p = Prefs::default();
        loaded(&mut p, b"{a:9,sub:{tail:8,a:4}}").unwrap();
        assert_eq!(p.tail, 0);
        assert_eq!(p.sub.a, 4);
        loaded(&mut p, b"{tail:3,other:{tail:8}}").unwrap();
        assert_eq!(p.tail, 3);
        assert_eq!(p.sub.a, 4);
    }

    #[test]
    fn load_digits_in_keys() {
        struct K(u8);
        impl ConfigSchema for K {
            fn structure(&mut self, v: &mut dyn ConfigVisitor) {
                v.def_u8("gr_1hop", &mut self.0);
            }
        }
        let mut k = K(0);
        loaded(&mut k, b"{gr_1hop:5}").unwrap();
        assert_eq!(k.0, 5);
    }

    #[test]
    fn load_strings_escapes_and_limits() {
        let mut p = Prefs::default();
        loaded(&mut p, br#"{name:"q\"b\\s\/n\nr\r"}"#).unwrap();
        assert_eq!(&p.name[..11], b"q\"b\\s/n\nr\r\0");
        // longer than the buffer: truncated to 31 + NUL, remainder zero
        let long = std::format!("{{name:\"{}\"}}", "x".repeat(100));
        loaded(&mut p, long.as_bytes()).unwrap();
        assert_eq!(&p.name[..31], "x".repeat(31).as_bytes());
        assert_eq!(p.name[31], 0);
        // shorter value clears the old tail
        loaded(&mut p, b"{name:\"ab\"}").unwrap();
        assert_eq!(&p.name[..4], b"ab\0\0");
        assert!(p.name[2..].iter().all(|&b| b == 0));
    }

    #[test]
    fn load_string_token_limit_is_127_chars() {
        let ok = std::format!("{{name:\"{}\"}}", "y".repeat(127));
        let mut p = Prefs::default();
        loaded(&mut p, ok.as_bytes()).unwrap();
        let bad = std::format!("{{name:\"{}\"}}", "y".repeat(128));
        assert_eq!(loaded(&mut p, bad.as_bytes()), Err(ConfigError::Syntax));
        // an escape counts as one character
        let esc = std::format!("{{name:\"{}\\n\"}}", "y".repeat(127));
        assert_eq!(loaded(&mut p, esc.as_bytes()), Err(ConfigError::Syntax));
    }

    #[test]
    fn load_embedded_nul_ends_string_value() {
        let mut p = Prefs::default();
        loaded(&mut p, b"{name:\"ab\0cd\"}").unwrap();
        assert_eq!(&p.name[..3], b"ab\0");
        assert_eq!(p.name[3], 0);
    }

    #[test]
    fn load_blob_wrong_length_zeroes_and_bad_digits_are_zero() {
        let mut p = Prefs {
            key: [9; 4],
            ..Prefs::default()
        };
        loaded(&mut p, b"{key:\"AABB\"}").unwrap();
        assert_eq!(p.key, [0; 4]);
        loaded(&mut p, b"{key:\"aAzZ0102\"}").unwrap();
        assert_eq!(p.key, [0xAA, 0x00, 0x01, 0x02]);
        loaded(&mut p, b"{key:\"0102030405\"}").unwrap();
        assert_eq!(p.key, [0; 4]);
    }

    #[test]
    fn load_numbers_truncate_and_saturate_like_atol() {
        let mut p = Prefs::default();
        loaded(
            &mut p,
            b"{u8v:300,i8v:-129,u16v:70000,i16v:40000,u32v:4294967296,i32v:2147483648}",
        )
        .unwrap();
        assert_eq!(p.u8v, 300u32 as u8);
        assert_eq!(p.i8v, -129i32 as i8);
        assert_eq!(p.u16v, 70000u32 as u16);
        assert_eq!(p.i16v, 40000i32 as i16);
        assert_eq!(p.u32v, i32::MAX as u32);
        assert_eq!(p.i32v, i32::MAX);
        loaded(&mut p, b"{u32v:4294967295,i32v:-2147483649}").unwrap();
        assert_eq!(p.u32v, i32::MAX as u32);
        assert_eq!(p.i32v, i32::MIN);
        loaded(&mut p, b"{u32v:-1,u8v:abc,i32v:1.9}").unwrap();
        assert_eq!(p.u32v, u32::MAX);
        assert_eq!(p.u8v, 0);
        assert_eq!(p.i32v, 1);
    }

    #[test]
    fn load_bool_forms() {
        let mut p = Prefs::default();
        for (text, want) in [
            ("true", true),
            ("false", false),
            ("1", true),
            ("0", false),
            ("2", true),
            ("-1", true),
            ("yes", false),
            ("TRUE", false),
        ] {
            p.b = !want;
            let t = std::format!("{{b:{text}}}");
            if text == "TRUE" {
                assert_eq!(loaded(&mut p, t.as_bytes()), Err(ConfigError::Syntax));
                continue;
            }
            loaded(&mut p, t.as_bytes()).unwrap();
            assert_eq!(p.b, want, "{text}");
        }
        loaded(&mut p, b"{b:\"true\"}").unwrap();
        assert!(p.b);
    }

    #[test]
    fn load_floats_including_upstream_tz_style_values() {
        let mut p = Prefs::default();
        loaded(&mut p, b"{f:869.6180,d:1e-3}").unwrap();
        assert_eq!(p.f, 869.618);
        assert_eq!(p.d, 0.001);
        loaded(&mut p, b"{f:-5.25,d:ovf}").unwrap();
        assert_eq!(p.f, -5.25);
        assert_eq!(p.d, 0.0);
        loaded(&mut p, b"{f:inf,d:-inf}").unwrap();
        assert_eq!(p.f, f32::INFINITY);
        assert_eq!(p.d, f64::NEG_INFINITY);
        loaded(&mut p, b"{f:nan}").unwrap();
        assert!(p.f.is_nan());
        loaded(&mut p, b"{f:\"2.5\"}").unwrap();
        assert_eq!(p.f, 2.5);
    }

    #[test]
    fn load_values_are_applied_before_a_later_error() {
        let mut p = Prefs::default();
        assert_eq!(
            loaded(&mut p, b"{u8v:5,tail:6,@}"),
            Err(ConfigError::Syntax)
        );
        assert_eq!((p.u8v, p.tail), (5, 6));
    }

    #[test]
    fn load_malformed_inputs() {
        let cases: &[(&[u8], ConfigError)] = &[
            (b"x", ConfigError::Syntax),
            (b"[", ConfigError::Syntax),
            (b"{a", ConfigError::Unbalanced),
            (b"{a:1", ConfigError::Unbalanced),
            (b"{a:1}}", ConfigError::Unbalanced),
            (b"{a:1}@", ConfigError::Syntax),
            (b"{a:1,,b:2}", ConfigError::Syntax),
            (b"{:1}", ConfigError::Syntax),
            (b"{a b:1}", ConfigError::Syntax),
            (b"{a:}", ConfigError::Syntax),
            (b"{a:\"x}", ConfigError::Unbalanced),
            (b"{a:\"\\q\"}", ConfigError::Syntax),
            (b"{a:\"\\u0041\"}", ConfigError::Syntax),
            (b"{a:1 2}", ConfigError::Syntax),
            (b"{a:A}", ConfigError::Syntax),
            (b"{a:+1}", ConfigError::Syntax),
            (b"{abcdefghijklmnop:1}", ConfigError::Syntax),
            (b"{a:true false}", ConfigError::Syntax),
            (b"{\"a\":1}", ConfigError::Syntax),
        ];
        for (text, want) in cases {
            let mut p = Prefs::default();
            assert_eq!(
                loaded(&mut p, text),
                Err(*want),
                "{}",
                String::from_utf8_lossy(text)
            );
        }
    }

    #[test]
    fn load_key_length_boundary() {
        let mut p = Prefs::default();
        // 15 chars is the longest accepted key
        assert_eq!(loaded(&mut p, b"{abcdefghijklmno:1}"), Ok(()));
        assert_eq!(
            loaded(&mut p, b"{abcdefghijklmnop:1}"),
            Err(ConfigError::Syntax)
        );
    }

    #[test]
    fn load_value_token_limit() {
        let mut p = Prefs::default();
        let ok = std::format!("{{u8v:{}}}", "0".repeat(127));
        assert_eq!(loaded(&mut p, ok.as_bytes()), Ok(()));
        let bad = std::format!("{{u8v:{}}}", "0".repeat(128));
        assert_eq!(loaded(&mut p, bad.as_bytes()), Err(ConfigError::Syntax));
    }

    #[test]
    fn load_depth_limit() {
        let mut p = Prefs::default();
        let ok = b"{a:{a:{a:{a:{a:{a:{a:1}}}}}}}"; // 7 levels
        assert_eq!(loaded(&mut p, ok), Ok(()));
        let deep = b"{a:{a:{a:{a:{a:{a:{a:{a:1}}}}}}}}"; // 8 levels
        assert_eq!(loaded(&mut p, deep), Err(ConfigError::TooDeep));
    }

    #[test]
    fn schema_deeper_than_limit_does_not_panic() {
        struct Rec(u8);
        impl ConfigSchema for Rec {
            fn structure(&mut self, v: &mut dyn ConfigVisitor) {
                if self.0 < 12 {
                    let mut sub = Rec(self.0 + 1);
                    v.def_object("a", &mut sub);
                } else {
                    v.def_u8("a", &mut self.0);
                }
            }
        }
        let mut r = Rec(0);
        let mut vec: heapless::Vec<u8, 256> = heapless::Vec::new();
        save(&mut r, &mut vec).unwrap();
        let mut input = vec.as_slice();
        let mut r2 = Rec(0);
        // 13 levels of nesting exceed CONFIG_MAX_DEPTH, so the load is refused.
        assert_eq!(load(&mut r2, &mut input), Err(ConfigError::TooDeep));
        // A shallow file against the deep schema is fine: keys beyond the table never match.
        let mut r3 = Rec(0);
        let mut shallow: &[u8] = b"{a:{a:{a:1}}}";
        assert_eq!(load(&mut r3, &mut shallow), Ok(()));
    }

    #[test]
    fn load_arbitrary_bytes_never_panics() {
        let alphabet = b"{}:,\"\\ \n\r\tabz019.-_nrtu/\0\xFF";
        let mut x = 0xC0FF_EE11u32;
        for _ in 0..3000 {
            let mut text: Vec<u8> = Vec::new();
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let n = (x >> 24) as usize % 80;
            for _ in 0..n {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                text.push(alphabet[(x >> 16) as usize % alphabet.len()]);
            }
            let mut p = Prefs::default();
            let _ = loaded(&mut p, &text);
            let mut q = Prefs::default();
            let _ = loaded(&mut q, &[b"{", &text[..], b"}"].concat());
        }
    }

    #[test]
    fn save_reports_write_failure() {
        let mut p = Prefs::default();
        let full = saved(&mut p);
        for cap in [0, 1, 5, full.len() - 1] {
            let mut buf = std::vec![0u8; cap];
            let mut w = SliceWriter::new(&mut buf);
            assert_eq!(save(&mut p, &mut w), Err(ConfigError::Write), "cap {cap}");
        }
        let mut buf = std::vec![0u8; full.len()];
        let mut w = SliceWriter::new(&mut buf);
        assert_eq!(save(&mut p, &mut w), Ok(()));
        assert_eq!(w.len(), full.len());
        assert!(!w.is_empty());
        assert_eq!(w.as_bytes(), full.as_bytes());
    }

    #[test]
    fn heapless_vec_sink_overflows_cleanly() {
        let mut p = Prefs::default();
        let mut v: heapless::Vec<u8, 8> = heapless::Vec::new();
        assert_eq!(save(&mut p, &mut v), Err(ConfigError::Write));
    }
}

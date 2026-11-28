//! Advertisement app-data encoding and parsing (`helpers/AdvertDataHelpers`, W4a).
//!
//! Layout: `flags(1) [lat i32 LE, lon i32 LE] [feat1 u16 LE] [feat2 u16 LE] [name…]`, where the
//! flags byte is the advert type (low nibble) plus the `ADV_*_MASK` bits that say which optional
//! fields follow. The parser follows ZephCore's bounds checks: a flagged field that is cut short
//! makes the advert invalid instead of reading past the data.

use core::fmt;

use crate::consts::MAX_ADVERT_DATA_SIZE;
use crate::txt::c_str;
use crate::utf8::valid_utf8_prefix_len;

/// No type.
pub const ADV_TYPE_NONE: u8 = 0;
/// Chat client.
pub const ADV_TYPE_CHAT: u8 = 1;
/// Repeater.
pub const ADV_TYPE_REPEATER: u8 = 2;
/// Room server.
pub const ADV_TYPE_ROOM: u8 = 3;
/// Sensor.
pub const ADV_TYPE_SENSOR: u8 = 4;

/// Latitude and longitude present.
pub const ADV_LATLON_MASK: u8 = 0x10;
/// First extra feature word present (future use).
pub const ADV_FEAT1_MASK: u8 = 0x20;
/// Second extra feature word present (future use).
pub const ADV_FEAT2_MASK: u8 = 0x40;
/// Name present.
pub const ADV_NAME_MASK: u8 = 0x80;

/// Longest name the parser keeps (upstream's 32-byte buffer minus the NUL).
pub const ADV_MAX_NAME_LEN: usize = MAX_ADVERT_DATA_SIZE - 1;

/// Builds advert app data (`AdvertDataBuilder`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvertDataBuilder<'a> {
    adv_type: u8,
    name: Option<&'a [u8]>,
    lat_lon: Option<(i32, i32)>,
    feat1: u16,
    feat2: u16,
}

impl<'a> AdvertDataBuilder<'a> {
    /// A builder for the given `ADV_TYPE_*` with no other fields.
    pub const fn new(adv_type: u8) -> Self {
        Self {
            adv_type,
            name: None,
            lat_lon: None,
            feat1: 0,
            feat2: 0,
        }
    }

    /// Sets the node name (a C string: the first NUL ends it). It is cut at a whole UTF-8
    /// code point if it does not fit.
    #[must_use]
    pub const fn name(mut self, name: &'a [u8]) -> Self {
        self.name = Some(name);
        self
    }

    /// Sets the location in micro-degrees (degrees × 1e6).
    #[must_use]
    pub const fn lat_lon_e6(mut self, lat: i32, lon: i32) -> Self {
        self.lat_lon = Some((lat, lon));
        self
    }

    /// Sets the location in degrees, truncated toward zero to micro-degrees like upstream's
    /// `(int32_t)(lat * 1E6)`. Out-of-range values saturate and NaN becomes 0 (upstream is
    /// undefined there).
    #[must_use]
    pub fn lat_lon_degrees(self, lat: f64, lon: f64) -> Self {
        self.lat_lon_e6((lat * 1e6) as i32, (lon * 1e6) as i32)
    }

    /// Sets feature word 1; zero means absent.
    #[must_use]
    pub const fn feat1(mut self, extra: u16) -> Self {
        self.feat1 = extra;
        self
    }

    /// Sets feature word 2; zero means absent.
    #[must_use]
    pub const fn feat2(mut self, extra: u16) -> Self {
        self.feat2 = extra;
        self
    }

    /// Encodes into `out` and returns the length. The name is bounded by the space left.
    pub fn encode_to(&self, out: &mut [u8; MAX_ADVERT_DATA_SIZE]) -> usize {
        out[0] = self.adv_type;
        let mut i = 1;
        if let Some((lat, lon)) = self.lat_lon {
            out[0] |= ADV_LATLON_MASK;
            out[i..i + 4].copy_from_slice(&lat.to_le_bytes());
            out[i + 4..i + 8].copy_from_slice(&lon.to_le_bytes());
            i += 8;
        }
        if self.feat1 != 0 {
            out[0] |= ADV_FEAT1_MASK;
            out[i..i + 2].copy_from_slice(&self.feat1.to_le_bytes());
            i += 2;
        }
        if self.feat2 != 0 {
            out[0] |= ADV_FEAT2_MASK;
            out[i..i + 2].copy_from_slice(&self.feat2.to_le_bytes());
            i += 2;
        }
        if let Some(name) = self.name {
            let n = valid_utf8_prefix_len(name, MAX_ADVERT_DATA_SIZE - i);
            if n > 0 {
                out[0] |= ADV_NAME_MASK;
                out[i..i + n].copy_from_slice(&name[..n]);
                i += n;
            }
        }
        i
    }
}

/// A parsed advert app-data blob (`AdvertDataParser`), borrowing the name from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvertDataParser<'a> {
    flags: u8,
    lat: i32,
    lon: i32,
    feat1: u16,
    feat2: u16,
    name: &'a [u8],
}

impl<'a> AdvertDataParser<'a> {
    /// Parses app data; `None` if it is empty or a flagged field is cut short.
    ///
    /// The name is the rest of the data after the fields, limited to [`ADV_MAX_NAME_LEN`] bytes
    /// and to the first NUL; it is not checked for UTF-8.
    pub fn parse(app_data: &'a [u8]) -> Option<Self> {
        let (&flags, mut rest) = app_data.split_first()?;
        let mut take = |n: usize| -> Option<&'a [u8]> {
            let (head, tail) = rest.split_at_checked(n)?;
            rest = tail;
            Some(head)
        };
        let (mut lat, mut lon, mut feat1, mut feat2) = (0, 0, 0, 0);
        if flags & ADV_LATLON_MASK != 0 {
            let b = take(8)?;
            lat = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            lon = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        }
        if flags & ADV_FEAT1_MASK != 0 {
            let b = take(2)?;
            feat1 = u16::from_le_bytes([b[0], b[1]]);
        }
        if flags & ADV_FEAT2_MASK != 0 {
            let b = take(2)?;
            feat2 = u16::from_le_bytes([b[0], b[1]]);
        }
        let name = if flags & ADV_NAME_MASK != 0 {
            c_str(&rest[..rest.len().min(ADV_MAX_NAME_LEN)])
        } else {
            &[]
        };
        Some(Self {
            flags,
            lat,
            lon,
            feat1,
            feat2,
            name,
        })
    }

    /// Whether `name` is acceptable for a node name: none of `[ ] \ : , ? *`.
    pub fn is_valid_name(name: &[u8]) -> bool {
        !c_str(name)
            .iter()
            .any(|b| matches!(b, b'[' | b']' | b'\\' | b':' | b',' | b'?' | b'*'))
    }

    /// The raw flags byte.
    pub const fn flags(&self) -> u8 {
        self.flags
    }

    /// The `ADV_TYPE_*` value (low nibble of the flags).
    pub const fn adv_type(&self) -> u8 {
        self.flags & 0x0F
    }

    /// Feature word 1 (0 if absent).
    pub const fn feat1(&self) -> u16 {
        self.feat1
    }

    /// Feature word 2 (0 if absent).
    pub const fn feat2(&self) -> u16 {
        self.feat2
    }

    /// Whether a non-empty name is present.
    pub const fn has_name(&self) -> bool {
        !self.name.is_empty()
    }

    /// The name bytes (empty if none).
    pub const fn name(&self) -> &'a [u8] {
        self.name
    }

    /// The name as text, if it is valid UTF-8.
    pub fn name_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.name).ok()
    }

    /// Whether the location flag is set.
    pub const fn has_lat_lon(&self) -> bool {
        self.flags & ADV_LATLON_MASK != 0
    }

    /// Latitude in micro-degrees (0 if absent).
    pub const fn lat_e6(&self) -> i32 {
        self.lat
    }

    /// Longitude in micro-degrees (0 if absent).
    pub const fn lon_e6(&self) -> i32 {
        self.lon
    }

    /// Latitude in degrees.
    pub fn lat(&self) -> f64 {
        f64::from(self.lat) / 1_000_000.0
    }

    /// Longitude in degrees.
    pub fn lon(&self) -> f64 {
        f64::from(self.lon) / 1_000_000.0
    }
}

/// Formats a signed age as `AdvertTimeHelper::formatRelativeTimeDiff`.
///
/// Output is `"<n> secs|mins|hours|days <suffix>"` with suffix `" ago"` / `" from now"`, or empty
/// when `short_fmt`. Upstream's `"%d secs %s"` makes the long form contain two spaces
/// (`"5 secs  ago"`) and the short form end in a space; both are kept.
pub fn format_relative_time_diff<W: fmt::Write>(
    w: &mut W,
    seconds_from_now: i32,
    short_fmt: bool,
) -> fmt::Result {
    let suffix = match (seconds_from_now < 0, short_fmt) {
        (_, true) => "",
        (true, false) => " ago",
        (false, false) => " from now",
    };
    let secs = seconds_from_now.unsigned_abs();
    let (n, unit) = if secs < 60 {
        (secs, "secs")
    } else if secs / 60 < 60 {
        (secs / 60, "mins")
    } else if secs / 3600 < 24 {
        (secs / 3600, "hours")
    } else {
        (secs / 86400, "days")
    };
    write!(w, "{n} {unit} {suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    /// UNIT-ADVERT-001 (ZephCore catalog): independent advertisement vector.
    #[test]
    fn unit_advert_001_golden() {
        let golden = [
            0xB1, 0x40, 0x42, 0x0F, 0, 0x80, 0x7B, 0xE1, 0xFF, 0x34, 0x12, b'A',
        ];
        let mut out = [0u8; 32];
        let len = AdvertDataBuilder::new(ADV_TYPE_CHAT)
            .name(b"A")
            .lat_lon_degrees(1.0, -2.0)
            .feat1(0x1234)
            .encode_to(&mut out);
        assert_eq!(&out[..len], &golden);
        let p = AdvertDataParser::parse(&golden).expect("valid");
        assert_eq!(p.adv_type(), ADV_TYPE_CHAT);
        assert_eq!((p.lat_e6(), p.lon_e6()), (1_000_000, -2_000_000));
        assert_eq!((p.lat(), p.lon()), (1.0, -2.0));
        assert_eq!(p.feat1(), 0x1234);
        assert_eq!(p.name(), b"A");
        assert_eq!(p.name_str(), Some("A"));
    }

    /// UNIT-ADVERT-002 (ZephCore catalog): truncation is rejected and names stay bounded.
    #[test]
    fn unit_advert_002_truncation() {
        for flags in 0u8..8 {
            let required = 1
                + if flags & 1 != 0 { 8 } else { 0 }
                + if flags & 2 != 0 { 2 } else { 0 }
                + if flags & 4 != 0 { 2 } else { 0 };
            for len in 0..=required {
                let mut input = std::vec![0u8; len];
                if len > 0 {
                    input[0] = flags << 4;
                }
                assert_eq!(
                    AdvertDataParser::parse(&input).is_some(),
                    len == required,
                    "flags {flags} len {len}"
                );
            }
        }
        let mut big = std::vec![b'X'; 255];
        big[0] = ADV_NAME_MASK;
        let p = AdvertDataParser::parse(&big).expect("valid");
        assert_eq!(p.name().len(), 31);
    }

    /// UNIT-UTF8-001 (ZephCore catalog), advert half: the name stops on a code-point boundary and
    /// nothing is written past the encoded length.
    #[test]
    fn unit_utf8_001_name_boundary() {
        let mut name = Vec::from([b'A'; 30]);
        name.extend_from_slice("\u{e9}".as_bytes());
        let mut buf = [0xCCu8; 34];
        let out: &mut [u8; 32] = (&mut buf[1..33]).try_into().expect("32 bytes");
        let len = AdvertDataBuilder::new(ADV_TYPE_CHAT)
            .name(&name)
            .encode_to(out);
        assert_eq!(len, 31);
        assert_eq!(out[0], ADV_TYPE_CHAT | ADV_NAME_MASK);
        assert_eq!(buf[0], 0xCC);
        assert_eq!(buf[33], 0xCC);
    }

    #[test]
    fn encode_flags_and_empty_name() {
        let mut out = [0u8; 32];
        assert_eq!(
            AdvertDataBuilder::new(ADV_TYPE_REPEATER).encode_to(&mut out),
            1
        );
        assert_eq!(out[0], ADV_TYPE_REPEATER);
        let n = AdvertDataBuilder::new(ADV_TYPE_ROOM)
            .name(b"")
            .feat2(0xBEEF)
            .encode_to(&mut out);
        assert_eq!((n, out[0]), (3, ADV_TYPE_ROOM | ADV_FEAT2_MASK));
        assert_eq!(&out[1..3], &[0xEF, 0xBE]);
        // Invalid first byte in name: no name flag.
        let n = AdvertDataBuilder::new(1)
            .name(b"\x80abc")
            .encode_to(&mut out);
        assert_eq!((n, out[0]), (1, 1));
        // Name with NUL ends there.
        let n = AdvertDataBuilder::new(1)
            .name(b"ab\0cd")
            .encode_to(&mut out);
        assert_eq!(&out[1..n], b"ab");
        // Full header leaves 19 bytes of name.
        let long = [b'n'; 40];
        let n = AdvertDataBuilder::new(1)
            .lat_lon_e6(1, 2)
            .feat1(1)
            .feat2(2)
            .name(&long)
            .encode_to(&mut out);
        assert_eq!(n, MAX_ADVERT_DATA_SIZE);
    }

    #[test]
    fn degrees_saturate_not_panic() {
        let mut out = [0u8; 32];
        AdvertDataBuilder::new(1)
            .lat_lon_degrees(f64::NAN, 1e12)
            .encode_to(&mut out);
        let p = AdvertDataParser::parse(&out[..9]).expect("valid");
        assert_eq!((p.lat_e6(), p.lon_e6()), (0, i32::MAX));
        assert!(p.has_lat_lon());
    }

    #[test]
    fn parse_name_edge_cases() {
        assert!(AdvertDataParser::parse(&[]).is_none());
        // Name flag with nothing after: valid, no name.
        let p = AdvertDataParser::parse(&[ADV_NAME_MASK | 1]).expect("valid");
        assert!(!p.has_name());
        // Embedded NUL ends the name.
        let p = AdvertDataParser::parse(&[ADV_NAME_MASK, b'a', 0, b'b']).expect("valid");
        assert_eq!(p.name(), b"a");
        // Invalid UTF-8 is kept as bytes, name_str is None.
        let p = AdvertDataParser::parse(&[ADV_NAME_MASK, 0xFF]).expect("valid");
        assert_eq!(p.name_str(), None);
        // Name bytes without the name flag are ignored.
        let p = AdvertDataParser::parse(&[2, b'a']).expect("valid");
        assert!(!p.has_name());
        assert_eq!(p.adv_type(), ADV_TYPE_REPEATER);
    }

    #[test]
    fn name_validity() {
        assert!(AdvertDataParser::is_valid_name(b"Node 1 \xC3\xA9"));
        for bad in b"[]\\:,?*" {
            assert!(!AdvertDataParser::is_valid_name(&[b'a', *bad]));
        }
        assert!(AdvertDataParser::is_valid_name(b"ok\0*"));
    }

    fn rel(s: i32, short: bool) -> String {
        let mut out = String::new();
        format_relative_time_diff(&mut out, s, short).expect("string write");
        out
    }

    #[test]
    fn relative_time() {
        assert_eq!(rel(5, false), "5 secs  from now");
        assert_eq!(rel(-5, false), "5 secs  ago");
        assert_eq!(rel(-5, true), "5 secs ");
        assert_eq!(rel(59, true), "59 secs ");
        assert_eq!(rel(60, true), "1 mins ");
        assert_eq!(rel(-3599, true), "59 mins ");
        assert_eq!(rel(3600, true), "1 hours ");
        assert_eq!(rel(86399, true), "23 hours ");
        assert_eq!(rel(86400, true), "1 days ");
        assert_eq!(rel(i32::MIN, true), "24855 days ");
        assert_eq!(rel(0, true), "0 secs ");
    }
}

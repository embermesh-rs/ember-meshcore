//! Cayenne LPP: the telemetry codecs (W4a).
//!
//! Two parts, both big-endian on the wire as `[channel][type][value…]`:
//!
//! - [`CayenneLpp`], the encoder behind upstream's `CayenneLPP` library (electroniccats 1.6.1)
//!   with the subset MeshCore's sensors use. Like ZephCore's compat header, values are rounded to
//!   the nearest step where the library truncates (`3.85 V` is 385, not 384); decoders see the
//!   same wire format.
//! - [`LppData`], [`LppReader`] and [`LppWriter`], the port of `sensors/LPPDataHelpers.h`, which
//!   truncates like upstream. `LPP_RELATIVE_HUMIDITY` is 1 byte (ZephCore fix).

use core::fmt;

/// 1 byte.
pub const LPP_DIGITAL_INPUT: u8 = 0;
/// 1 byte.
pub const LPP_DIGITAL_OUTPUT: u8 = 1;
/// 2 bytes, 0.01 signed.
pub const LPP_ANALOG_INPUT: u8 = 2;
/// 2 bytes, 0.01 signed.
pub const LPP_ANALOG_OUTPUT: u8 = 3;
/// 4 bytes, unsigned.
pub const LPP_GENERIC_SENSOR: u8 = 100;
/// 2 bytes, 1 lux unsigned.
pub const LPP_LUMINOSITY: u8 = 101;
/// 1 byte, bool.
pub const LPP_PRESENCE: u8 = 102;
/// 2 bytes, 0.1 degC signed.
pub const LPP_TEMPERATURE: u8 = 103;
/// 1 byte, 0.5 % unsigned.
pub const LPP_RELATIVE_HUMIDITY: u8 = 104;
/// 2 bytes per axis, 0.001 G.
pub const LPP_ACCELEROMETER: u8 = 113;
/// 2 bytes, 0.1 hPa unsigned.
pub const LPP_BAROMETRIC_PRESSURE: u8 = 115;
/// 2 bytes, 0.01 V unsigned.
pub const LPP_VOLTAGE: u8 = 116;
/// 2 bytes, 0.001 A unsigned.
pub const LPP_CURRENT: u8 = 117;
/// 4 bytes, 1 Hz unsigned.
pub const LPP_FREQUENCY: u8 = 118;
/// 1 byte, 1-100 %.
pub const LPP_PERCENTAGE: u8 = 120;
/// 2 bytes, 1 m signed.
pub const LPP_ALTITUDE: u8 = 121;
/// 2 bytes, 1 ppm unsigned.
pub const LPP_CONCENTRATION: u8 = 125;
/// 2 bytes, 1 W unsigned.
pub const LPP_POWER: u8 = 128;
/// 4 bytes, 0.001 m unsigned.
pub const LPP_DISTANCE: u8 = 130;
/// 4 bytes, 0.001 kWh unsigned.
pub const LPP_ENERGY: u8 = 131;
/// 2 bytes, 1 deg unsigned.
pub const LPP_DIRECTION: u8 = 132;
/// 4 bytes, unsigned.
pub const LPP_UNIXTIME: u8 = 133;
/// 2 bytes per axis, 0.01 deg/s.
pub const LPP_GYROMETER: u8 = 134;
/// 1 byte per RGB component.
pub const LPP_COLOUR: u8 = 135;
/// 3 bytes lat and lon (0.0001 deg), 3 bytes altitude (0.01 m).
pub const LPP_GPS: u8 = 136;
/// 1 byte, 0 or 1.
pub const LPP_SWITCH: u8 = 142;
/// Variable; only the minimum size is known.
pub const LPP_POLYLINE: u8 = 240;

/// Error: the field does not fit in the buffer. Nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LppFull;

impl fmt::Display for LppFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LPP buffer full")
    }
}

impl core::error::Error for LppFull {}

/// Default capacity of [`CayenneLpp`]; ZephCore's `CAYENNE_LPP_MAX_SIZE`.
pub const CAYENNE_LPP_MAX_SIZE: usize = 192;

/// Cayenne LPP encoder with `N` bytes of storage.
#[derive(Clone, Debug)]
pub struct CayenneLpp<const N: usize = CAYENNE_LPP_MAX_SIZE> {
    buf: [u8; N],
    max: usize,
    len: usize,
}

impl<const N: usize> Default for CayenneLpp<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CayenneLpp<N> {
    /// An empty encoder that may use all `N` bytes (at most 255, so sizes fit upstream's `u8`).
    pub const fn new() -> Self {
        Self::with_max(255)
    }

    /// An empty encoder limited to `max` bytes, clamped to `N` and 255.
    pub const fn with_max(max: usize) -> Self {
        let cap = if N < 255 { N } else { 255 };
        Self {
            buf: [0; N],
            max: if max < cap { max } else { cap },
            len: 0,
        }
    }

    /// Discards the contents.
    pub fn reset(&mut self) {
        self.len = 0;
    }

    /// Encoded length in bytes.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing is encoded.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Appends one field of `size` bytes: the magnitude scaled and rounded, with negative values
    /// stored as two's complement within the field when `signed`. Returns the new length.
    fn add_field(
        &mut self,
        ty: u8,
        channel: u8,
        value: f32,
        size: usize,
        multiplier: u32,
        signed: bool,
    ) -> Result<usize, LppFull> {
        if self.len + size + 2 > self.max {
            return Err(LppFull);
        }
        let negative = value < 0.0;
        let magnitude = if negative { -value } else { value };
        // Float to int casts saturate; NaN is 0.
        let mut v = (magnitude * multiplier as f32 + 0.5) as u32;
        if signed && negative {
            let mask = if size >= 4 {
                u32::MAX
            } else {
                (1u32 << (size * 8)) - 1
            };
            v = mask.wrapping_sub(v & mask).wrapping_add(1);
        }
        self.buf[self.len] = channel;
        self.buf[self.len + 1] = ty;
        let dst = &mut self.buf[self.len + 2..self.len + 2 + size];
        for (i, b) in dst.iter_mut().enumerate() {
            // Big-endian; bytes beyond the 4 of `v` are zero.
            let shift = (size - 1 - i) * 8;
            *b = if shift < 32 { (v >> shift) as u8 } else { 0 };
        }
        self.len += size + 2;
        Ok(self.len)
    }

    /// Temperature in degC (0.1 steps, signed).
    pub fn add_temperature(&mut self, channel: u8, celsius: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_TEMPERATURE, channel, celsius, 2, 10, true)
    }

    /// Relative humidity in percent (0.5 steps, 1 byte).
    pub fn add_relative_humidity(&mut self, channel: u8, percent: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_RELATIVE_HUMIDITY, channel, percent, 1, 2, false)
    }

    /// Luminosity in lux (2 bytes; only the low 16 bits of larger values are kept).
    pub fn add_luminosity(&mut self, channel: u8, lux: u32) -> Result<usize, LppFull> {
        self.add_field(LPP_LUMINOSITY, channel, lux as f32, 2, 1, false)
    }

    /// Barometric pressure in hPa (0.1 steps).
    pub fn add_barometric_pressure(&mut self, channel: u8, hpa: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_BAROMETRIC_PRESSURE, channel, hpa, 2, 10, false)
    }

    /// Voltage in volts (0.01 steps; negative values are stored as two's complement).
    pub fn add_voltage(&mut self, channel: u8, volts: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_VOLTAGE, channel, volts, 2, 100, true)
    }

    /// Current in amps (0.001 steps, signed so discharge is negative).
    pub fn add_current(&mut self, channel: u8, amps: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_CURRENT, channel, amps, 2, 1000, true)
    }

    /// Power in watts (1 W steps, unsigned).
    pub fn add_power(&mut self, channel: u8, watts: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_POWER, channel, watts, 2, 1, false)
    }

    /// Altitude in metres (1 m steps, signed).
    pub fn add_altitude(&mut self, channel: u8, metres: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_ALTITUDE, channel, metres, 2, 1, true)
    }

    /// Distance in metres (0.001 steps, 4 bytes unsigned).
    pub fn add_distance(&mut self, channel: u8, metres: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_DISTANCE, channel, metres, 4, 1000, false)
    }

    /// Analog input (0.01 steps, signed).
    pub fn add_analog_input(&mut self, channel: u8, value: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_ANALOG_INPUT, channel, value, 2, 100, true)
    }

    /// Generic sensor value (4 bytes unsigned).
    pub fn add_generic_sensor(&mut self, channel: u8, value: f32) -> Result<usize, LppFull> {
        self.add_field(LPP_GENERIC_SENSOR, channel, value, 4, 1, false)
    }

    /// GPS position: latitude and longitude in 0.0001 deg, altitude in 0.01 m, 3 bytes each,
    /// rounded half away from zero.
    pub fn add_gps(
        &mut self,
        channel: u8,
        latitude: f32,
        longitude: f32,
        altitude: f32,
    ) -> Result<usize, LppFull> {
        if self.len + 9 + 2 > self.max {
            return Err(LppFull);
        }
        let scaled = |v: f32, mult: f32| {
            let x = v * mult;
            (if x < 0.0 { x - 0.5 } else { x + 0.5 }) as i32
        };
        let vals = [
            scaled(latitude, 10_000.0),
            scaled(longitude, 10_000.0),
            scaled(altitude, 100.0),
        ];
        self.buf[self.len] = channel;
        self.buf[self.len + 1] = LPP_GPS;
        let mut at = self.len + 2;
        for v in vals {
            let b = v.to_be_bytes();
            self.buf[at..at + 3].copy_from_slice(&b[1..]);
            at += 3;
        }
        self.len = at;
        Ok(self.len)
    }
}

/// Size, scale and signedness of LPP types (`LPPData`).
#[derive(Clone, Copy, Debug)]
pub struct LppData;

impl LppData {
    /// Data size in bytes for a type; unknown types are 1 (as upstream), `LPP_POLYLINE` is its
    /// 8-byte minimum.
    pub const fn data_size(ty: u8) -> usize {
        match ty {
            LPP_GPS => 9,
            LPP_POLYLINE => 8,
            LPP_GYROMETER | LPP_ACCELEROMETER => 6,
            LPP_GENERIC_SENSOR | LPP_FREQUENCY | LPP_DISTANCE | LPP_ENERGY | LPP_UNIXTIME => 4,
            LPP_COLOUR => 3,
            LPP_ANALOG_INPUT
            | LPP_ANALOG_OUTPUT
            | LPP_LUMINOSITY
            | LPP_TEMPERATURE
            | LPP_CONCENTRATION
            | LPP_BAROMETRIC_PRESSURE
            | LPP_ALTITUDE
            | LPP_VOLTAGE
            | LPP_CURRENT
            | LPP_DIRECTION
            | LPP_POWER => 2,
            _ => 1,
        }
    }

    /// Fixed-point multiplier for a type.
    ///
    /// Upstream quirk, kept: relative humidity is 10 here but 2 in [`LppReader`] and in the
    /// type's definition, so [`LppWriter::write_data`] and the readers disagree for it.
    pub const fn multiplier(ty: u8) -> u32 {
        match ty {
            LPP_CURRENT | LPP_DISTANCE | LPP_ENERGY => 1000,
            LPP_VOLTAGE | LPP_ANALOG_INPUT | LPP_ANALOG_OUTPUT => 100,
            LPP_TEMPERATURE | LPP_BAROMETRIC_PRESSURE | LPP_RELATIVE_HUMIDITY => 10,
            _ => 1,
        }
    }

    /// Whether the type's field is signed.
    pub const fn is_signed(ty: u8) -> bool {
        matches!(
            ty,
            LPP_ALTITUDE
                | LPP_TEMPERATURE
                | LPP_GYROMETER
                | LPP_ANALOG_INPUT
                | LPP_ANALOG_OUTPUT
                | LPP_GPS
                | LPP_ACCELEROMETER
        )
    }

    /// Decodes `size` big-endian bytes (1 to 4) scaled by `multiplier`. `None` if `buf` is
    /// shorter than `size`, `size` is not 1 to 4, or `multiplier` is 0.
    pub fn get_float(buf: &[u8], size: usize, multiplier: u32, signed: bool) -> Option<f32> {
        if !(1..=4).contains(&size) || multiplier == 0 {
            return None;
        }
        let bytes = buf.get(..size)?;
        let mut value = bytes.iter().fold(0u32, |v, &b| (v << 8) | u32::from(b));
        let mut negative = false;
        if signed {
            let bit = 1u32 << (size * 8 - 1);
            if value & bit != 0 {
                value = (bit << 1).wrapping_sub(value);
                negative = true;
            }
        }
        let f = value as f32 / multiplier as f32;
        Some(if negative { -f } else { f })
    }

    /// Encodes `value` (truncated toward zero after scaling) as `size` big-endian bytes into
    /// `dest`; returns `size`. `None` if `dest` is shorter than `size`.
    pub fn put_float(
        dest: &mut [u8],
        value: f32,
        size: usize,
        multiplier: u32,
        signed: bool,
    ) -> Option<usize> {
        let dest = dest.get_mut(..size)?;
        let negative = value < 0.0;
        let magnitude = if negative { -value } else { value };
        let mut v = (magnitude * multiplier as f32) as u32;
        if signed && negative {
            let mask = if size >= 4 {
                u32::MAX
            } else {
                (1u32 << (size * 8)) - 1
            };
            v = mask.wrapping_sub(v & mask).wrapping_add(1);
        }
        for (i, b) in dest.iter_mut().enumerate() {
            let shift = (size - 1 - i) * 8;
            *b = if shift < 32 { (v >> shift) as u8 } else { 0 };
        }
        Some(size)
    }
}

/// Reads LPP records sequentially (`LPPReader`). Reads past the end return `None` and leave the
/// position unchanged.
#[derive(Clone, Copy, Debug)]
pub struct LppReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> LppReader<'a> {
    /// A reader over `buf`.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Rewinds to the start.
    pub fn reset(&mut self) {
        self.pos = 0;
    }

    /// Reads a `(channel, type)` header. `None` at the end of data: channel 0, or fewer than 3
    /// bytes left (upstream needs `pos + 2 < len`, so a bare header with no data is the end).
    pub fn read_header(&mut self) -> Option<(u8, u8)> {
        if self.pos + 2 >= self.buf.len() {
            return None;
        }
        let (channel, ty) = (self.buf[self.pos], self.buf[self.pos + 1]);
        self.pos += 2;
        (channel != 0).then_some((channel, ty))
    }

    fn read(&mut self, size: usize, mult: u32, signed: bool) -> Option<f32> {
        let v = LppData::get_float(self.buf.get(self.pos..)?, size, mult, signed)?;
        self.pos += size;
        Some(v)
    }

    /// Reads a GPS record: `(lat, lon, altitude)`.
    pub fn read_gps(&mut self) -> Option<(f32, f32, f32)> {
        let rest = self.buf.get(self.pos..)?;
        let lat = LppData::get_float(rest, 3, 10_000, true)?;
        let lon = LppData::get_float(rest.get(3..)?, 3, 10_000, true)?;
        let alt = LppData::get_float(rest.get(6..)?, 3, 100, true)?;
        self.pos += 9;
        Some((lat, lon, alt))
    }

    /// Reads a voltage in volts.
    pub fn read_voltage(&mut self) -> Option<f32> {
        self.read(2, 100, false)
    }

    /// Reads a current in amps (signed).
    pub fn read_current(&mut self) -> Option<f32> {
        self.read(2, 1000, true)
    }

    /// Reads a power in watts.
    pub fn read_power(&mut self) -> Option<f32> {
        self.read(2, 1, false)
    }

    /// Reads a temperature in degC.
    pub fn read_temperature(&mut self) -> Option<f32> {
        self.read(2, 10, true)
    }

    /// Reads a pressure in hPa.
    pub fn read_pressure(&mut self) -> Option<f32> {
        self.read(2, 10, false)
    }

    /// Reads a relative humidity in percent (1 byte).
    pub fn read_relative_humidity(&mut self) -> Option<f32> {
        self.read(1, 2, false)
    }

    /// Reads an altitude in metres.
    pub fn read_altitude(&mut self) -> Option<f32> {
        self.read(2, 1, true)
    }

    /// Skips the data of a record of type `ty`; stops at the end of the buffer.
    pub fn skip_data(&mut self, ty: u8) {
        self.pos = (self.pos + LppData::data_size(ty)).min(self.buf.len());
    }
}

/// Writes LPP records into a caller buffer (`LPPWriter`). A record that does not fit is refused
/// whole.
#[derive(Debug)]
pub struct LppWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> LppWriter<'a> {
    /// A writer over `buf` (at most 255 bytes are used, as upstream's `uint8_t` length).
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    fn room(&self, n: usize) -> Result<(), LppFull> {
        if self.len + n <= self.buf.len().min(255) {
            Ok(())
        } else {
            Err(LppFull)
        }
    }

    /// Writes a value of any type, sized, scaled and signed per [`LppData`].
    pub fn write_data(&mut self, channel: u8, ty: u8, value: f32) -> Result<(), LppFull> {
        let size = LppData::data_size(ty);
        self.room(2 + size)?;
        self.buf[self.len] = channel;
        self.buf[self.len + 1] = ty;
        LppData::put_float(
            &mut self.buf[self.len + 2..],
            value,
            size,
            LppData::multiplier(ty),
            LppData::is_signed(ty),
        )
        .ok_or(LppFull)?;
        self.len += 2 + size;
        Ok(())
    }

    /// Writes a voltage record (0.01 V, truncated, 16 bits).
    pub fn write_voltage(&mut self, channel: u8, volts: f32) -> Result<(), LppFull> {
        self.room(4)?;
        let v = (volts * 100.0) as u16;
        self.buf[self.len] = channel;
        self.buf[self.len + 1] = LPP_VOLTAGE;
        self.buf[self.len + 2..self.len + 4].copy_from_slice(&v.to_be_bytes());
        self.len += 4;
        Ok(())
    }

    /// Writes a GPS record (values truncated to 0.0001 deg and 0.01 m, 3 bytes each).
    pub fn write_gps(&mut self, channel: u8, lat: f32, lon: f32, alt: f32) -> Result<(), LppFull> {
        self.room(11)?;
        self.buf[self.len] = channel;
        self.buf[self.len + 1] = LPP_GPS;
        let mut at = self.len + 2;
        for v in [
            (lat * 10_000.0) as i32,
            (lon * 10_000.0) as i32,
            (alt * 100.0) as i32,
        ] {
            self.buf[at..at + 3].copy_from_slice(&v.to_be_bytes()[1..]);
            at += 3;
        }
        self.len = at;
        Ok(())
    }

    /// Bytes written so far.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing was written.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UNIT-LPP-001 (ZephCore catalog): values round to the nearest step.
    #[test]
    fn unit_lpp_001_rounding() {
        let mut l = CayenneLpp::<64>::new();
        assert_eq!(l.add_voltage(1, 3850.0 / 1000.0), Ok(4));
        assert_eq!(l.as_bytes(), [1, 116, 0x01, 0x81]);
        l.reset();
        l.add_temperature(2, 21.96).expect("fits");
        assert_eq!(l.as_bytes(), [2, 103, 0x00, 0xDC]);
        l.reset();
        l.add_relative_humidity(2, 45.3).expect("fits");
        assert_eq!(l.as_bytes(), [2, 104, 91]);
    }

    /// UNIT-LPP-002 (ZephCore catalog): negatives are two's complement, rounded on magnitude.
    #[test]
    fn unit_lpp_002_signed() {
        let mut l = CayenneLpp::<64>::new();
        l.add_temperature(1, -2.56).expect("fits");
        assert_eq!(l.as_bytes(), [1, 103, 0xFF, 0xE6]);
        l.reset();
        l.add_current(3, -0.0125).expect("fits");
        assert_eq!(l.as_bytes(), [3, 117, 0xFF, 0xF3]);
        l.reset();
        l.add_altitude(2, -3.4).expect("fits");
        assert_eq!(l.as_bytes(), [2, 121, 0xFF, 0xFD]);
    }

    /// UNIT-LPP-003 (ZephCore catalog): GPS 0.0001 deg and 0.01 m, 3 bytes each, rounded.
    #[test]
    fn unit_lpp_003_gps() {
        let mut l = CayenneLpp::<64>::new();
        assert_eq!(l.add_gps(1, 47.49791, -19.04023, 123.456), Ok(11));
        assert_eq!(
            l.as_bytes(),
            [1, 136, 0x07, 0x3F, 0x63, 0xFD, 0x18, 0x3E, 0x00, 0x30, 0x3A]
        );
    }

    /// UNIT-LPP-004 (ZephCore catalog): a field that does not fit is refused whole.
    #[test]
    fn unit_lpp_004_overflow() {
        let mut l = CayenneLpp::<64>::with_max(7);
        assert_eq!(l.add_voltage(1, 4.0), Ok(4));
        assert_eq!(l.add_voltage(1, 4.0), Err(LppFull));
        assert_eq!(l.len(), 4);
        assert_eq!(l.add_relative_humidity(1, 50.0), Ok(7));
        assert_eq!(l.add_gps(1, 0.0, 0.0, 0.0), Err(LppFull));
    }

    #[test]
    fn capacity_is_clamped_to_storage() {
        let mut l = CayenneLpp::<4>::with_max(200);
        assert_eq!(l.add_voltage(1, 1.0), Ok(4));
        assert_eq!(l.add_relative_humidity(1, 1.0), Err(LppFull));
        let mut l = CayenneLpp::<0>::new();
        assert_eq!(l.add_relative_humidity(1, 1.0), Err(LppFull));
        assert!(l.is_empty());
    }

    #[test]
    fn four_byte_and_edge_values() {
        let mut l = CayenneLpp::<64>::new();
        l.add_distance(1, 1.234).expect("fits");
        assert_eq!(l.as_bytes(), [1, 130, 0, 0, 0x04, 0xD2]);
        l.reset();
        l.add_generic_sensor(1, f32::NAN).expect("fits");
        assert_eq!(l.as_bytes(), [1, 100, 0, 0, 0, 0]);
        l.reset();
        l.add_power(1, 1.0e9).expect("fits"); // saturates in u32, low 16 bits kept
        assert_eq!(l.len(), 4);
        l.reset();
        l.add_temperature(1, 0.0).expect("fits");
        l.add_analog_input(2, -1.0).expect("fits");
        assert_eq!(l.as_bytes(), [1, 103, 0, 0, 2, 2, 0xFF, 0x9C]);
        l.reset();
        l.add_luminosity(1, 100).expect("fits");
        l.add_barometric_pressure(1, 1013.2).expect("fits");
        assert_eq!(l.as_bytes(), [1, 101, 0, 100, 1, 115, 0x27, 0x94]);
    }

    #[test]
    fn data_tables() {
        assert_eq!(LppData::data_size(LPP_GPS), 9);
        assert_eq!(LppData::data_size(LPP_RELATIVE_HUMIDITY), 1);
        assert_eq!(LppData::data_size(LPP_TEMPERATURE), 2);
        assert_eq!(LppData::data_size(LPP_DISTANCE), 4);
        assert_eq!(LppData::data_size(LPP_COLOUR), 3);
        assert_eq!(LppData::data_size(200), 1);
        assert_eq!(LppData::multiplier(LPP_CURRENT), 1000);
        assert_eq!(LppData::multiplier(LPP_RELATIVE_HUMIDITY), 10);
        assert!(LppData::is_signed(LPP_TEMPERATURE) && !LppData::is_signed(LPP_VOLTAGE));
    }

    #[test]
    fn float_codec_bounds() {
        assert_eq!(LppData::get_float(&[0xFF, 0xE6], 2, 10, true), Some(-2.6));
        assert_eq!(LppData::get_float(&[0x01, 0x81], 2, 100, false), Some(3.85));
        assert_eq!(LppData::get_float(&[1], 2, 1, false), None);
        assert_eq!(LppData::get_float(&[1], 0, 1, false), None);
        assert_eq!(LppData::get_float(&[1; 8], 5, 1, false), None);
        assert_eq!(LppData::get_float(&[1], 1, 0, false), None);
        let mut b = [0u8; 2];
        assert_eq!(LppData::put_float(&mut b, -2.6, 2, 10, true), Some(2));
        assert_eq!(b, [0xFF, 0xE6]); // -26 in two's complement
        assert_eq!(LppData::put_float(&mut b, 1.0, 3, 1, false), None);
    }

    #[test]
    fn writer_reader_round_trip() {
        let mut buf = [0u8; 40];
        let mut w = LppWriter::new(&mut buf);
        w.write_voltage(1, 3.5).expect("fits");
        w.write_data(2, LPP_TEMPERATURE, -12.5).expect("fits");
        w.write_data(3, LPP_RELATIVE_HUMIDITY, 4.0).expect("fits");
        w.write_gps(4, 47.5, -19.25, 123.5).expect("fits");
        w.write_data(5, LPP_POWER, 7.0).expect("fits");
        let n = w.len();
        assert_eq!(n, 4 + 4 + 3 + 11 + 4);
        let data = w.as_bytes().to_vec_for_test();
        let mut r = LppReader::new(&data);
        assert_eq!(r.read_header(), Some((1, LPP_VOLTAGE)));
        assert_eq!(r.read_voltage(), Some(3.5));
        assert_eq!(r.read_header(), Some((2, LPP_TEMPERATURE)));
        assert_eq!(r.read_temperature(), Some(-12.5));
        assert_eq!(r.read_header(), Some((3, LPP_RELATIVE_HUMIDITY)));
        assert_eq!(r.read_relative_humidity(), Some(20.0)); // multiplier quirk
        assert_eq!(r.read_header(), Some((4, LPP_GPS)));
        let (lat, lon, alt) = r.read_gps().expect("gps");
        assert_eq!((lat, lon, alt), (47.5, -19.25, 123.5));
        assert_eq!(r.read_header(), Some((5, LPP_POWER)));
        assert_eq!(r.read_power(), Some(7.0));
        assert_eq!(r.read_header(), None);
    }

    trait ToVecForTest {
        fn to_vec_for_test(&self) -> std::vec::Vec<u8>;
    }
    impl ToVecForTest for [u8] {
        fn to_vec_for_test(&self) -> std::vec::Vec<u8> {
            self.to_vec()
        }
    }

    #[test]
    fn writer_refuses_overflow_whole() {
        let mut buf = [0u8; 10];
        let mut w = LppWriter::new(&mut buf);
        w.write_gps(1, 1.0, 2.0, 3.0).expect_err("11 > 10");
        assert!(w.is_empty());
        w.write_voltage(1, 1.0).expect("fits");
        w.write_data(2, LPP_TEMPERATURE, 1.0).expect("fits");
        w.write_data(3, LPP_TEMPERATURE, 1.0).expect_err("full");
        w.write_voltage(3, 1.0).expect_err("full");
        assert_eq!(w.len(), 8);
        let mut big = [0u8; 400];
        let mut w = LppWriter::new(&mut big);
        for _ in 0..63 {
            w.write_voltage(1, 1.0).expect("fits");
        }
        w.write_voltage(1, 1.0).expect_err("255-byte cap");
    }

    #[test]
    fn reader_never_reads_out_of_bounds() {
        let mut r = LppReader::new(&[]);
        assert_eq!(r.read_header(), None);
        assert_eq!(r.read_voltage(), None);
        assert_eq!(r.read_gps(), None);
        r.skip_data(LPP_GPS);
        // Bare header with no data is the end of data.
        let mut r = LppReader::new(&[1, LPP_VOLTAGE]);
        assert_eq!(r.read_header(), None);
        // Header then short data.
        let mut r = LppReader::new(&[1, LPP_VOLTAGE, 0x01]);
        assert_eq!(r.read_header(), Some((1, LPP_VOLTAGE)));
        assert_eq!(r.read_voltage(), None);
        assert_eq!(r.read_relative_humidity(), Some(0.5));
        // Channel 0 ends the data.
        let mut r = LppReader::new(&[0, 1, 2, 3]);
        assert_eq!(r.read_header(), None);
        // Truncated GPS.
        let mut r = LppReader::new(&[0; 8]);
        assert_eq!(r.read_gps(), None);
        r.reset();
        r.skip_data(LPP_POLYLINE);
        r.skip_data(LPP_POLYLINE);
        assert_eq!(r.read_altitude(), None);
        assert_eq!(r.read_current(), None);
        assert_eq!(r.read_pressure(), None);
    }
}

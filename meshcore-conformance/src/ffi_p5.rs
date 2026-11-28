//! Sensor and room additions to the oracle C ABI (`oracle/include/mcx.h`) and safe wrappers.

use serde_json::Value;
use std::ffi::{CString, c_char, c_void};

/// `mcx_sensor_config`.
#[repr(C)]
pub struct SensorConfig {
    /// prv(64) || pub(32).
    pub self_prv_pub: [u8; 96],
    /// RNG bytes.
    pub rng: *const u8,
    /// RNG length.
    pub rng_len: usize,
    /// Airtime model.
    pub airtime_base_ms: u32,
    /// Airtime model.
    pub airtime_per_byte_ms: u32,
    /// RTC = base + ms / 1000.
    pub rtc_base: u32,
    /// Start of the scripted clock.
    pub t_start: u32,
    /// Battery.
    pub battery_mv: u16,
    /// MCU temperature (NaN = none).
    pub mcu_temp_c: f32,
}

/// `mcx_room_config`.
#[repr(C)]
pub struct RoomConfig {
    /// prv(64) || pub(32).
    pub self_prv_pub: [u8; 96],
    /// RNG bytes.
    pub rng: *const u8,
    /// RNG length.
    pub rng_len: usize,
    /// Airtime model.
    pub airtime_base_ms: u32,
    /// Airtime model.
    pub airtime_per_byte_ms: u32,
    /// RTC = base + ms / 1000.
    pub rtc_base: u32,
    /// Start of the scripted clock.
    pub t_start: u32,
}

/// Battery in mV.
pub const SENSOR_BATTERY_MV: i32 = 1;
/// MCU temperature, tenths of a degree.
pub const SENSOR_MCU_TEMP_DECI: i32 = 2;
/// GPIO word.
pub const SENSOR_GPIO: i32 = 3;
/// Channel busy.
pub const SENSOR_BUSY: i32 = 4;

unsafe extern "C" {
    fn mcx_zc_room_new(c: *const RoomConfig) -> *mut c_void;
    fn mcx_zc_room_free(h: *mut c_void);
    fn mcx_zc_room_tick(h: *mut c_void, now: u32);
    fn mcx_zc_room_rx(h: *mut c_void, b: *const u8, n: usize, snr: f32, rssi: f32, score: f32);
    fn mcx_zc_room_cli(h: *mut c_void, cmd: *const c_char);
    fn mcx_zc_room_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    fn mcx_zc_room_file(h: *mut c_void, path: *const c_char, out: *mut u8, cap: usize) -> usize;
    fn mcx_up_sensor_new(c: *const SensorConfig) -> *mut c_void;
    fn mcx_up_sensor_free(h: *mut c_void);
    fn mcx_up_sensor_tick(h: *mut c_void, now: u32);
    fn mcx_up_sensor_rx(h: *mut c_void, b: *const u8, n: usize, snr: f32, rssi: f32, score: f32);
    fn mcx_up_sensor_set(h: *mut c_void, what: i32, v: i32);
    fn mcx_up_sensor_cli(h: *mut c_void, cmd: *const c_char);
    fn mcx_up_sensor_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    fn mcx_up_sensor_file(h: *mut c_void, path: *const c_char, out: *mut u8, cap: usize) -> usize;
}

/// The live upstream sensor (one at a time).
pub struct Sensor {
    h: *mut c_void,
    _rng: Vec<u8>,
}

impl Sensor {
    /// Boots `examples/simple_sensor` (`MyMesh::begin`) over the scripted target.
    pub fn new(mut cfg: SensorConfig, rng: Vec<u8>) -> Sensor {
        cfg.rng = rng.as_ptr();
        cfg.rng_len = rng.len();
        // SAFETY: `cfg` and its RNG bytes are valid for the call; the oracle copies the RNG bytes.
        let h = unsafe { mcx_up_sensor_new(&cfg) };
        assert!(!h.is_null(), "a sensor oracle is already live");
        Sensor { h, _rng: rng }
    }
    /// Sets the clock to `now` ms, completes a finished TX and runs `loop()` once.
    pub fn tick(&mut self, now: u32) {
        // SAFETY: live handle.
        unsafe { mcx_up_sensor_tick(self.h, now) }
    }
    /// Queues a received frame.
    pub fn rx(&mut self, frame: &[u8], snr: f32, rssi: f32, score: f32) {
        // SAFETY: the oracle copies the frame.
        unsafe { mcx_up_sensor_rx(self.h, frame.as_ptr(), frame.len(), snr, rssi, score) }
    }
    /// Board control (`SENSOR_*`).
    pub fn set(&mut self, what: i32, v: i32) {
        // SAFETY: live handle.
        unsafe { mcx_up_sensor_set(self.h, what, v) }
    }
    /// A local CLI line (`handleCommand(NULL, 0, ..)`); the reply is a `cli` event.
    pub fn cli(&mut self, cmd: &str) {
        let c = CString::new(cmd).expect("no NUL");
        // SAFETY: NUL-terminated string.
        unsafe { mcx_up_sensor_cli(self.h, c.as_ptr()) }
    }
    /// Drains the event log.
    pub fn events(&mut self) -> Vec<Value> {
        let mut cap = 1 << 16;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `buf` is `cap` bytes.
            let n = unsafe { mcx_up_sensor_events(self.h, buf.as_mut_ptr().cast(), cap) };
            if n <= cap {
                buf.truncate(n);
                let s = String::from_utf8(buf).expect("ASCII");
                return s
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}")))
                    .collect();
            }
            cap = n;
        }
    }
    /// A file of the in-memory filesystem.
    pub fn file(&mut self, path: &str) -> Option<Vec<u8>> {
        let p = CString::new(path).expect("no NUL");
        let mut cap = 1 << 16;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `buf` is `cap` bytes.
            let n = unsafe { mcx_up_sensor_file(self.h, p.as_ptr(), buf.as_mut_ptr(), cap) };
            if n == usize::MAX {
                return None;
            }
            if n <= cap {
                buf.truncate(n);
                return Some(buf);
            }
            cap = n;
        }
    }
}

impl Drop for Sensor {
    fn drop(&mut self) {
        // SAFETY: live handle, dropped once.
        unsafe { mcx_up_sensor_free(self.h) }
    }
}

/// The live ZephCore room server (one at a time).
pub struct Room {
    h: *mut c_void,
    _rng: Vec<u8>,
}

impl Room {
    /// Boots `RoomServerMesh` over the scripted target.
    pub fn new(mut cfg: RoomConfig, rng: Vec<u8>) -> Room {
        cfg.rng = rng.as_ptr();
        cfg.rng_len = rng.len();
        // SAFETY: `cfg` and its RNG bytes are valid for the call; the oracle copies the RNG bytes.
        let h = unsafe { mcx_zc_room_new(&cfg) };
        assert!(!h.is_null(), "a room oracle is already live");
        Room { h, _rng: rng }
    }
    /// Sets the clock to `now` ms and runs `loop()` + `maintenanceLoop()` once.
    pub fn tick(&mut self, now: u32) {
        // SAFETY: live handle.
        unsafe { mcx_zc_room_tick(self.h, now) }
    }
    /// Queues a received frame.
    pub fn rx(&mut self, frame: &[u8], snr: f32, rssi: f32, score: f32) {
        // SAFETY: the oracle copies the frame.
        unsafe { mcx_zc_room_rx(self.h, frame.as_ptr(), frame.len(), snr, rssi, score) }
    }
    /// A local CLI line (`handleCommand(0, ..)`); the reply is a `cli` event.
    pub fn cli(&mut self, cmd: &str) {
        let c = CString::new(cmd).expect("no NUL");
        // SAFETY: NUL-terminated string.
        unsafe { mcx_zc_room_cli(self.h, c.as_ptr()) }
    }
    /// Drains the event log.
    pub fn events(&mut self) -> Vec<Value> {
        let mut cap = 1 << 16;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `buf` is `cap` bytes.
            let n = unsafe { mcx_zc_room_events(self.h, buf.as_mut_ptr().cast(), cap) };
            if n <= cap {
                buf.truncate(n);
                let s = String::from_utf8(buf).expect("ASCII");
                return s
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}")))
                    .collect();
            }
            cap = n;
        }
    }
    /// A file of the in-memory filesystem.
    pub fn file(&mut self, path: &str) -> Option<Vec<u8>> {
        let p = CString::new(path).expect("no NUL");
        let mut cap = 1 << 16;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `buf` is `cap` bytes.
            let n = unsafe { mcx_zc_room_file(self.h, p.as_ptr(), buf.as_mut_ptr(), cap) };
            if n == usize::MAX {
                return None;
            }
            if n <= cap {
                buf.truncate(n);
                return Some(buf);
            }
            cap = n;
        }
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        // SAFETY: live handle, dropped once.
        unsafe { mcx_zc_room_free(self.h) }
    }
}

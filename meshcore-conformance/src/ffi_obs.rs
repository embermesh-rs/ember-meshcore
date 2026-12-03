//! Observer additions to the oracle C ABI (`oracle/include/mcx.h`, section "observer") and safe wrappers.
//! ZephCore only.

use std::ffi::{CString, c_char, c_int, c_long, c_void};

/// `mcx_obs_packet`.
#[repr(C)]
pub struct CPacketJson {
    /// origin (node name).
    pub origin: *const c_char,
    /// origin_id (pubkey hex).
    pub origin_id: *const c_char,
    /// Unix seconds.
    pub epoch: u32,
    /// "len".
    pub raw_len: c_int,
    /// packet_type.
    pub packet_type: u32,
    /// "D" or "F".
    pub route: *const c_char,
    /// payload_len.
    pub payload_len: u32,
    /// raw hex string.
    pub raw_hex: *const c_char,
    /// SNR.
    pub snr: c_int,
    /// RSSI.
    pub rssi: c_int,
    /// score x 1000.
    pub score_x1000: c_int,
    /// hash hex string.
    pub hash_hex: *const c_char,
}

/// `mcx_obs_status`.
#[repr(C)]
pub struct CStatusJson {
    /// status.
    pub status: *const c_char,
    /// Unix seconds.
    pub epoch: u32,
    /// origin.
    pub origin: *const c_char,
    /// origin_id.
    pub origin_id: *const c_char,
    /// radio.
    pub radio: *const c_char,
    /// model.
    pub model: *const c_char,
    /// firmware_version.
    pub firmware_version: *const c_char,
    /// stats.battery_mv.
    pub battery_mv: u32,
    /// stats.uptime_secs.
    pub uptime_secs: u32,
    /// stats.debug_flags.
    pub debug_flags: u32,
    /// stats.queue_len.
    pub queue_len: u32,
    /// stats.noise_floor.
    pub noise_floor: c_int,
    /// stats.tx_air_secs.
    pub tx_air_secs: u32,
    /// stats.rx_air_secs.
    pub rx_air_secs: u32,
    /// stats.recv_errors.
    pub recv_errors: u32,
    /// stats.packets_recv (ZephCore 1.18.3).
    pub packets_recv: u32,
    /// stats.packets_sent (ZephCore 1.18.3).
    pub packets_sent: u32,
    /// repeat.
    pub repeat: c_int,
}

/// `mcx_obs_config`.
#[repr(C)]
pub struct CObsConfig {
    /// prv(64) || pub(32).
    pub self_prv_pub: [u8; 96],
    /// RTC = rtc_base + now_ms / 1000.
    pub rtc_base: u32,
    /// Scripted clock at begin().
    pub t_start: u32,
    /// Radio noise floor.
    pub noise_floor: i32,
    /// Radio receive errors.
    pub recv_errors: u32,
    /// WiFi up.
    pub wifi_up: c_int,
    /// MQTT up.
    pub mqtt_up: c_int,
    /// A creds file exists.
    pub creds_present: c_int,
    /// The creds file.
    pub creds: [u8; 404],
    /// A prefs record exists.
    pub prefs_present: c_int,
    /// Prefs node name.
    pub prefs_name: [u8; 32],
    /// Prefs freq.
    pub prefs_freq: f32,
    /// Prefs bw.
    pub prefs_bw: f32,
    /// Prefs sf.
    pub prefs_sf: u8,
    /// Prefs cr.
    pub prefs_cr: u8,
    /// Prefs tx power.
    pub prefs_tx_power_dbm: i8,
    /// Prefs meshtimesync.
    pub prefs_meshtimesync: u8,
}

unsafe extern "C" {
    fn mcx_zc_obs_packet_json(p: *const CPacketJson, out: *mut c_char, cap: usize) -> c_int;
    fn mcx_zc_obs_status_json(s: *const CStatusJson, out: *mut c_char, cap: usize) -> c_int;
    fn mcx_zc_obs_creds_layout(out: *mut u32);
    fn mcx_zc_obs_creds_default(out: *mut u8);
    #[allow(clippy::too_many_arguments)]
    fn mcx_zc_obs_creds_build(
        ssid: *const c_char,
        psk: *const c_char,
        host: *const c_char,
        port: u16,
        tls: u8,
        user: *const c_char,
        password: *const c_char,
        iata: *const c_char,
        lat_e6: i32,
        lon_e6: i32,
        out: *mut u8,
    );
    fn mcx_zc_obs_creds_load(present: c_int, file: *const u8, n: usize, out: *mut u8) -> c_int;
    fn mcx_zc_obs_creds_save(creds: *const u8, file: *mut u8, cap: usize) -> c_long;
    fn mcx_zc_obs_new(c: *const CObsConfig) -> *mut c_void;
    fn mcx_zc_obs_free(h: *mut c_void);
    fn mcx_zc_obs_set(h: *mut c_void, what: c_int, v: i64);
    fn mcx_zc_obs_cli(h: *mut c_void, line: *const c_char, reply: *mut c_char, cap: usize)
    -> c_int;
    fn mcx_zc_obs_console(
        h: *mut c_void,
        inp: *const u8,
        n: usize,
        out: *mut u8,
        cap: usize,
    ) -> usize;
    fn mcx_zc_obs_banner(h: *mut c_void, out: *mut u8, cap: usize) -> usize;
    fn mcx_zc_obs_rx(h: *mut c_void, b: *const u8, n: usize, snr: f32, rssi: f32, score: f32);
    fn mcx_zc_obs_publish_status(h: *mut c_void, status: *const c_char);
    fn mcx_zc_obs_publish_self_advert(h: *mut c_void);
    fn mcx_zc_obs_time_sync_tick(h: *mut c_void);
    fn mcx_zc_obs_published(h: *mut c_void, out: *mut u8, cap: usize) -> usize;
    fn mcx_zc_obs_get(h: *mut c_void, what: c_int, out: *mut u8, cap: usize) -> usize;
}

fn cs(b: &[u8]) -> CString {
    CString::new(b).expect("no NUL in a C string argument")
}

fn take(buf: &[u8], ret: c_int, cap: usize) -> (i32, Vec<u8>) {
    let n = usize::try_from(ret).unwrap_or(0).min(cap.saturating_sub(1));
    (ret, buf[..n].to_vec())
}

/// Fields of `struct MeshcorePacketJson` (strings as bytes without NUL).
pub struct PacketJsonIn<'a> {
    /// origin.
    pub origin: &'a [u8],
    /// origin_id.
    pub origin_id: &'a [u8],
    /// epoch.
    pub epoch: u32,
    /// len.
    pub raw_len: i32,
    /// packet_type.
    pub packet_type: u32,
    /// route.
    pub route: &'a [u8],
    /// payload_len.
    pub payload_len: u32,
    /// raw hex text.
    pub raw_hex: &'a [u8],
    /// SNR.
    pub snr: i32,
    /// RSSI.
    pub rssi: i32,
    /// score x 1000.
    pub score_x1000: i32,
    /// hash hex text.
    pub hash_hex: &'a [u8],
}

/// `meshcore_build_packet_json` into a `cap`-byte buffer: `(return value, bytes written before the NUL)`.
pub fn packet_json(p: &PacketJsonIn<'_>, cap: usize) -> (i32, Vec<u8>) {
    let (o, oi, r, rh, h) = (
        cs(p.origin),
        cs(p.origin_id),
        cs(p.route),
        cs(p.raw_hex),
        cs(p.hash_hex),
    );
    let c = CPacketJson {
        origin: o.as_ptr(),
        origin_id: oi.as_ptr(),
        epoch: p.epoch,
        raw_len: p.raw_len,
        packet_type: p.packet_type,
        route: r.as_ptr(),
        payload_len: p.payload_len,
        raw_hex: rh.as_ptr(),
        snr: p.snr,
        rssi: p.rssi,
        score_x1000: p.score_x1000,
        hash_hex: h.as_ptr(),
    };
    let mut buf = vec![0u8; cap.max(1)];
    // SAFETY: valid NUL-terminated strings and a `cap`-byte buffer.
    let ret = unsafe { mcx_zc_obs_packet_json(&c, buf.as_mut_ptr().cast(), cap) };
    take(&buf, ret, cap)
}

/// Fields of `struct MeshcoreStatusJson`.
pub struct StatusJsonIn<'a> {
    /// status.
    pub status: &'a [u8],
    /// epoch.
    pub epoch: u32,
    /// origin.
    pub origin: &'a [u8],
    /// origin_id.
    pub origin_id: &'a [u8],
    /// radio.
    pub radio: &'a [u8],
    /// model.
    pub model: &'a [u8],
    /// firmware_version.
    pub firmware_version: &'a [u8],
    /// battery_mv.
    pub battery_mv: u32,
    /// uptime_secs.
    pub uptime_secs: u32,
    /// debug_flags.
    pub debug_flags: u32,
    /// queue_len.
    pub queue_len: u32,
    /// noise_floor.
    pub noise_floor: i32,
    /// tx_air_secs.
    pub tx_air_secs: u32,
    /// rx_air_secs.
    pub rx_air_secs: u32,
    /// recv_errors.
    pub recv_errors: u32,
    /// packets_recv (ZephCore 1.18.3).
    pub packets_recv: u32,
    /// packets_sent (ZephCore 1.18.3).
    pub packets_sent: u32,
    /// repeat.
    pub repeat: bool,
}

/// `meshcore_build_status_json` into a `cap`-byte buffer.
pub fn status_json(s: &StatusJsonIn<'_>, cap: usize) -> (i32, Vec<u8>) {
    let (st, o, oi, ra, mo, fw) = (
        cs(s.status),
        cs(s.origin),
        cs(s.origin_id),
        cs(s.radio),
        cs(s.model),
        cs(s.firmware_version),
    );
    let c = CStatusJson {
        status: st.as_ptr(),
        epoch: s.epoch,
        origin: o.as_ptr(),
        origin_id: oi.as_ptr(),
        radio: ra.as_ptr(),
        model: mo.as_ptr(),
        firmware_version: fw.as_ptr(),
        battery_mv: s.battery_mv,
        uptime_secs: s.uptime_secs,
        debug_flags: s.debug_flags,
        queue_len: s.queue_len,
        noise_floor: s.noise_floor,
        tx_air_secs: s.tx_air_secs,
        rx_air_secs: s.rx_air_secs,
        recv_errors: s.recv_errors,
        packets_recv: s.packets_recv,
        packets_sent: s.packets_sent,
        repeat: c_int::from(s.repeat),
    };
    let mut buf = vec![0u8; cap.max(1)];
    // SAFETY: valid NUL-terminated strings and a `cap`-byte buffer.
    let ret = unsafe { mcx_zc_obs_status_json(&c, buf.as_mut_ptr().cast(), cap) };
    take(&buf, ret, cap)
}

/// sizeof, alignof, offsetof of the 11 fields of `struct ObserverCreds`.
pub fn creds_layout() -> [u32; 13] {
    let mut o = [0u32; 13];
    // SAFETY: 13 words.
    unsafe { mcx_zc_obs_creds_layout(o.as_mut_ptr()) };
    o
}

/// memset 0 + `observer_creds_init`.
pub fn creds_default() -> [u8; 404] {
    let mut o = [0u8; 404];
    // SAFETY: 404 bytes.
    unsafe { mcx_zc_obs_creds_default(o.as_mut_ptr()) };
    o
}

/// Populated struct image (zero-filled, strncpy per string field).
#[allow(clippy::too_many_arguments)]
pub fn creds_build(
    ssid: &[u8],
    psk: &[u8],
    host: &[u8],
    port: u16,
    tls: u8,
    user: &[u8],
    password: &[u8],
    iata: &[u8],
    lat_e6: i32,
    lon_e6: i32,
) -> [u8; 404] {
    let mut o = [0u8; 404];
    let (a, b, c, d, e, f) = (
        cs(ssid),
        cs(psk),
        cs(host),
        cs(user),
        cs(password),
        cs(iata),
    );
    // SAFETY: valid strings, 404-byte output.
    unsafe {
        mcx_zc_obs_creds_build(
            a.as_ptr(),
            b.as_ptr(),
            c.as_ptr(),
            port,
            tls,
            d.as_ptr(),
            e.as_ptr(),
            f.as_ptr(),
            lat_e6,
            lon_e6,
            o.as_mut_ptr(),
        )
    };
    o
}

/// `observer_creds_load` over an in-memory file: `(returned bool, struct image left)`.
pub fn creds_load(file: Option<&[u8]>) -> (bool, [u8; 404]) {
    let mut o = [0u8; 404];
    let f = file.unwrap_or(&[]);
    // SAFETY: `f` and the 404-byte output are valid.
    let ok = unsafe {
        mcx_zc_obs_creds_load(
            c_int::from(file.is_some()),
            f.as_ptr(),
            f.len(),
            o.as_mut_ptr(),
        )
    };
    (ok != 0, o)
}

/// `observer_creds_save`: the bytes of the file it leaves (None if it failed or left extra files).
pub fn creds_save(creds: &[u8; 404]) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    // SAFETY: 404-byte input, 4096-byte output.
    let n = unsafe { mcx_zc_obs_creds_save(creds.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    usize::try_from(n).ok().map(|n| buf[..n].to_vec())
}

/// `MCX_OBS_*` setters.
pub const NOW: i32 = 1;
/// WiFi state.
pub const WIFI: i32 = 2;
/// MQTT state.
pub const MQTT: i32 = 3;
/// Radio noise floor.
pub const NOISE: i32 = 4;
/// Radio receive errors.
pub const RECV_ERRORS: i32 = 5;
/// `MCX_OBS_GET_*`.
pub const GET_CREDS: i32 = 1;
/// packets topic.
pub const GET_PACKETS_TOPIC: i32 = 2;
/// status topic.
pub const GET_STATUS_TOPIC: i32 = 3;
/// pubkey hex.
pub const GET_PUBKEY_HEX: i32 = 4;
/// node name.
pub const GET_NODE_NAME: i32 = 5;
/// prefs text.
pub const GET_PREFS: i32 = 6;
/// counters.
pub const GET_COUNTERS: i32 = 7;
/// default name (transcribed).
pub const GET_DEFAULT_NAME: i32 = 8;

/// One message passed to `mqtt_publisher_commit`.
pub struct Published {
    /// 0 status, 1 packets.
    pub topic: u8,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// The live observer (one at a time).
pub struct Observer {
    h: *mut c_void,
}

impl Observer {
    /// Boots `ObserverMesh::begin` over the scripted target.
    pub fn new(cfg: &CObsConfig) -> Observer {
        // SAFETY: `cfg` is valid for the call.
        let h = unsafe { mcx_zc_obs_new(cfg) };
        assert!(!h.is_null(), "an observer oracle is already live");
        Observer { h }
    }
    /// Scripted state change (`NOW`, `WIFI`, ...).
    pub fn set(&mut self, what: i32, v: i64) {
        // SAFETY: live handle.
        unsafe { mcx_zc_obs_set(self.h, what, v) }
    }
    /// `ObserverMesh::handleCLI`: `(reply, banner wanted)`.
    pub fn cli(&mut self, line: &[u8]) -> (Vec<u8>, bool) {
        let l = cs(line);
        let mut buf = [0u8; 256];
        // SAFETY: NUL-terminated line, 256-byte reply buffer.
        let b = unsafe { mcx_zc_obs_cli(self.h, l.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        (buf[..n].to_vec(), b != 0)
    }
    /// Bytes through `process_cli_rx`; returns the UART output.
    pub fn console(&mut self, input: &[u8]) -> Vec<u8> {
        let mut cap = 1 << 14;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: valid input and `cap`-byte output.
            let n = unsafe {
                mcx_zc_obs_console(self.h, input.as_ptr(), input.len(), buf.as_mut_ptr(), cap)
            };
            if n <= cap {
                buf.truncate(n);
                return buf;
            }
            cap = n;
        }
    }
    /// `print_banner()` output.
    pub fn banner(&mut self) -> Vec<u8> {
        let mut cap = 1 << 14;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `cap`-byte output.
            let n = unsafe { mcx_zc_obs_banner(self.h, buf.as_mut_ptr(), cap) };
            if n <= cap {
                buf.truncate(n);
                return buf;
            }
            cap = n;
        }
    }
    /// Queues a received frame and runs `loop()`.
    pub fn rx(&mut self, frame: &[u8], snr: f32, rssi: f32, score: f32) {
        // SAFETY: the oracle copies the frame.
        unsafe { mcx_zc_obs_rx(self.h, frame.as_ptr(), frame.len(), snr, rssi, score) }
    }
    /// `publishStatus(status)`.
    pub fn publish_status(&mut self, status: &[u8]) {
        let s = cs(status);
        // SAFETY: valid string.
        unsafe { mcx_zc_obs_publish_status(self.h, s.as_ptr()) }
    }
    /// `publishSelfAdvert()`.
    pub fn publish_self_advert(&mut self) {
        // SAFETY: live handle.
        unsafe { mcx_zc_obs_publish_self_advert(self.h) }
    }
    /// `timeSyncTick()`.
    pub fn time_sync_tick(&mut self) {
        // SAFETY: live handle.
        unsafe { mcx_zc_obs_time_sync_tick(self.h) }
    }
    /// Drains the messages committed to the publisher.
    pub fn published(&mut self) -> Vec<Published> {
        let mut cap = 1 << 16;
        let raw = loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `cap`-byte output.
            let n = unsafe { mcx_zc_obs_published(self.h, buf.as_mut_ptr(), cap) };
            if n <= cap {
                buf.truncate(n);
                break buf;
            }
            cap = n;
        };
        let mut out = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            let len = usize::from(raw[i + 1]) | usize::from(raw[i + 2]) << 8;
            out.push(Published {
                topic: raw[i],
                payload: raw[i + 3..i + 3 + len].to_vec(),
            });
            i += 3 + len;
        }
        out
    }
    /// A state getter (`GET_*`).
    pub fn get(&mut self, what: i32) -> Vec<u8> {
        let mut cap = 1024;
        loop {
            let mut buf = vec![0u8; cap];
            // SAFETY: `cap`-byte output.
            let n = unsafe { mcx_zc_obs_get(self.h, what, buf.as_mut_ptr(), cap) };
            if n <= cap {
                buf.truncate(n);
                return buf;
            }
            cap = n;
        }
    }
    /// The eight counters of `GET_COUNTERS`.
    pub fn counters(&mut self) -> [u32; 8] {
        let b = self.get(GET_COUNTERS);
        let mut c = [0u32; 8];
        for (i, w) in c.iter_mut().enumerate() {
            *w = u32::from_le_bytes(b[4 * i..4 * i + 4].try_into().unwrap());
        }
        c
    }
}

impl Drop for Observer {
    fn drop(&mut self) {
        // SAFETY: live handle, dropped once.
        unsafe { mcx_zc_obs_free(self.h) }
    }
}

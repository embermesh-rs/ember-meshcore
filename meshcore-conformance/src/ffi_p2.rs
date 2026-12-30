//! Additions to the oracle C ABI (`oracle/include/mcx.h`, "Additions") and safe wrappers.
//!
//! Every wrapper takes an [`Oracle`] and dispatches to the `mcx_up_*` or `mcx_zc_*` symbol.

use crate::ffi::{CPacket, Oracle};
use serde_json::Value;
use std::ffi::{CString, c_char, c_void};
use std::os::raw::c_int;

/// `mcx_cfg_field`.
#[repr(C)]
pub struct CfgField {
    /// NUL-terminated key.
    pub key: *const c_char,
    /// `MCX_CFG_*`.
    pub ty: u8,
    /// String max length incl. NUL, or blob length.
    pub size: u16,
    /// Offset into the value image.
    pub offset: u16,
    /// Sub-object index for `MCX_CFG_OBJ`.
    pub sub: i16,
}
/// `mcx_cfg_object`.
#[repr(C)]
pub struct CfgObject {
    /// Fields.
    pub fields: *const CfgField,
    /// Field count.
    pub n: c_int,
}

/// `mcx_kiss_config`.
#[repr(C)]
pub struct KissConfig {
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
    /// Register callbacks.
    pub callbacks: c_int,
    /// Battery.
    pub battery_mv: u16,
    /// MCU temperature (NaN = none).
    pub mcu_temp_c: f32,
    /// availableForWrite().
    pub write_cap: c_int,
}

/// `mcx_acl_client`.
#[repr(C)]
#[derive(Clone)]
pub struct AclClient {
    /// Public key.
    pub pubk: [u8; 32],
    /// Permissions.
    pub permissions: u8,
    /// out_path_len (0xFE: partial-key apply, no path).
    pub out_path_len: u8,
    /// out_path.
    pub out_path: [u8; 64],
    /// sync_since.
    pub sync_since: u32,
}

/// `mcx_advert_parsed`.
#[repr(C)]
pub struct AdvertParsed {
    /// isValid.
    pub valid: c_int,
    /// getType.
    pub ty: u8,
    /// type | latlon bit.
    pub flags: u8,
    /// Int lat.
    pub lat: i32,
    /// Int lon.
    pub lon: i32,
    /// feat1.
    pub feat1: u16,
    /// feat2.
    pub feat2: u16,
    /// name.
    pub name: [u8; 33],
}

/// `mcx_lpp_item`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LppItem {
    /// Kind.
    pub kind: u8,
    /// Channel.
    pub channel: u8,
    /// Value a.
    pub a: f32,
    /// Value b.
    pub b: f32,
    /// Value c.
    pub c: f32,
    /// Unsigned value / selector.
    pub u: u32,
}

/// `mcx_mesh_policy`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MeshPolicy {
    /// allowPacketForward.
    pub forward: u8,
    /// getExtraAckTransmitCount.
    pub extra_acks: u8,
    /// onPeerPathRecv return.
    pub path_accept: u8,
    /// zc adaptive delays.
    pub zc_adaptive_delays: u8,
    /// zc duty percent.
    pub zc_duty_pct: u8,
    /// upstream airtime budget factor.
    pub up_airtime_budget_factor: f32,
    /// duty window.
    pub duty_window_ms: u32,
    /// zc `getLbtCeilingMs()` (0 = never).
    pub zc_lbt_ceiling_ms: u32,
}
/// `mcx_mesh_config`.
#[repr(C)]
pub struct MeshConfig {
    /// prv || pub.
    pub self_prv_pub: [u8; 96],
    /// Policy.
    pub policy: MeshPolicy,
    /// RNG bytes.
    pub rng: *const u8,
    /// RNG length.
    pub rng_len: usize,
    /// RTC base.
    pub rtc_base: u32,
    /// Start time.
    pub t_start: u32,
    /// Airtime model.
    pub airtime_base_ms: u32,
    /// Airtime model.
    pub airtime_per_byte_ms: u32,
}
/// `mcx_mesh_send`.
#[repr(C)]
pub struct MeshSend {
    /// MCX_SEND_*.
    pub kind: u8,
    /// MCX_ROUTE_*.
    pub route: u8,
    /// sendFlood path hash size.
    pub path_hash_size: u8,
    /// sendDirect path_len.
    pub path_len: u8,
    /// createPathReturn path_len.
    pub rpath_len: u8,
    /// Transport codes.
    pub codes: [u16; 2],
    /// Kind args.
    pub a0: u32,
    /// Kind args.
    pub a1: u32,
    /// Kind args.
    pub a2: u32,
    /// Delay.
    pub delay_ms: u32,
    /// Direct path.
    pub path: *const u8,
    /// Returned path.
    pub rpath: *const u8,
    /// Data.
    pub data: *const u8,
    /// Data length.
    pub data_len: u16,
}
/// `mcx_mesh_stats`.
#[repr(C)]
#[derive(Default, Debug)]
pub struct MeshStats {
    /// Counters.
    pub sent_flood: u32,
    /// Counters.
    pub sent_direct: u32,
    /// Counters.
    pub recv_flood: u32,
    /// Counters.
    pub recv_direct: u32,
    /// Airtime.
    pub total_air_ms: u32,
    /// Airtime.
    pub rx_air_ms: u32,
    /// Budget.
    pub tx_budget_ms: u32,
    /// Pool.
    pub free_packets: u32,
    /// Queue.
    pub queued_outbound: u32,
    /// RNG bytes used.
    pub rng_consumed: u32,
    /// RNG ran out.
    pub rng_exhausted: u32,
    /// Dups.
    pub flood_dups: u32,
    /// Dups.
    pub direct_dups: u32,
    /// Unread RX frames.
    pub rx_pending: u32,
    /// Error flags.
    pub err_flags: u16,
}

/// Radio control selectors (`MCX_RADIO_*`).
pub const RADIO_BUSY: i32 = 1;
/// Refuse the next n sends.
pub const RADIO_REFUSE: i32 = 2;
/// Fail the next n transmits.
pub const RADIO_FAIL_NEXT: i32 = 3;
/// KISS availableForWrite.
pub const RADIO_WRITE_CAP: i32 = 4;
/// zc mesh: `getLbtSlotMs()` = value.
pub const RADIO_LBT_SLOT: i32 = 5;
/// zc mesh: a reception ended; `getLastRxEndMillis()` = value.
pub const RADIO_RX_END: i32 = 6;
/// When the reception that `RADIO_RX_END` ended began (ZephCore only; unset = unknown).
pub const RADIO_RX_START: i32 = 7;

macro_rules! ext {
    ($($name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)?;)*) => {
        unsafe extern "C" { $(fn $name($($arg: $ty),*) $(-> $ret)?;)* }
    };
}

ext! {
    mcx_up_cfg_save(o: *const CfgObject, n: c_int, img: *mut u8, cap: usize, out: *mut u8, oc: usize, ol: *mut usize) -> c_int;
    mcx_zc_cfg_save(o: *const CfgObject, n: c_int, img: *mut u8, cap: usize, out: *mut u8, oc: usize, ol: *mut usize) -> c_int;
    mcx_up_cfg_load(o: *const CfgObject, n: c_int, img: *mut u8, t: *const u8, tl: usize) -> c_int;
    mcx_zc_cfg_load(o: *const CfgObject, n: c_int, img: *mut u8, t: *const u8, tl: usize) -> c_int;
    mcx_up_print_double(v: f64, d: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_print_double(v: f64, d: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_print_int(v: i64, u: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_print_int(v: i64, u: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_frame_new() -> *mut c_void;
    mcx_zc_frame_new() -> *mut c_void;
    mcx_up_frame_free(h: *mut c_void);
    mcx_zc_frame_free(h: *mut c_void);
    mcx_up_frame_feed(h: *mut c_void, b: *const u8, n: usize, now: u32);
    mcx_zc_frame_feed(h: *mut c_void, b: *const u8, n: usize, now: u32);
    mcx_up_frame_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_frame_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    mcx_up_frame_encode(s: *const u8, n: usize, out: *mut u8, cap: usize, w: *mut usize) -> usize;
    mcx_zc_frame_encode(s: *const u8, n: usize, out: *mut u8, cap: usize, w: *mut usize) -> usize;
    mcx_up_kiss_new(c: *const KissConfig) -> *mut c_void;
    mcx_zc_kiss_new(c: *const KissConfig) -> *mut c_void;
    mcx_up_kiss_free(h: *mut c_void);
    mcx_zc_kiss_free(h: *mut c_void);
    mcx_up_kiss_tick(h: *mut c_void, now: u32);
    mcx_zc_kiss_tick(h: *mut c_void, now: u32);
    mcx_up_kiss_input(h: *mut c_void, b: *const u8, n: usize);
    mcx_zc_kiss_input(h: *mut c_void, b: *const u8, n: usize);
    mcx_up_kiss_rx(h: *mut c_void, snr: i8, rssi: i8, b: *const u8, n: usize);
    mcx_zc_kiss_rx(h: *mut c_void, snr: i8, rssi: i8, b: *const u8, n: usize);
    mcx_up_kiss_radio(h: *mut c_void, w: c_int, v: c_int);
    mcx_zc_kiss_radio(h: *mut c_void, w: c_int, v: c_int);
    mcx_up_kiss_loop(h: *mut c_void);
    mcx_zc_kiss_loop(h: *mut c_void);
    mcx_up_kiss_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_kiss_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    mcx_up_transport_code(k: *const u8, p: *const CPacket) -> u16;
    mcx_zc_transport_code(k: *const u8, p: *const CPacket) -> u16;
    mcx_up_region_keys(name: *const c_char, out: *mut u8) -> c_int;
    mcx_zc_region_keys(name: *const c_char, out: *mut u8) -> c_int;
    mcx_up_regions(spec: *const c_char, p: *const CPacket, mask: u8, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_regions(spec: *const c_char, p: *const CPacket, mask: u8, out: *mut c_char, cap: usize) -> usize;
    mcx_up_acl(s: *const u8, c: *const AclClient, n: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_acl(s: *const u8, c: *const AclClient, n: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_acl_load(s: *const u8, f: *const u8, n: usize, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_acl_load(s: *const u8, f: *const u8, n: usize, out: *mut c_char, cap: usize) -> usize;
    mcx_up_acl_put(p: *const u8, perms: *const u8, act: *const u32, n: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_acl_put(p: *const u8, perms: *const u8, act: *const u32, n: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_advert_encode(t: u8, name: *const c_char, hl: c_int, lat: f64, lon: f64, f1: u16, f2: u16, out: *mut u8) -> c_int;
    mcx_zc_advert_encode(t: u8, name: *const c_char, hl: c_int, lat: f64, lon: f64, f1: u16, f2: u16, out: *mut u8) -> c_int;
    mcx_up_advert_parse(d: *const u8, n: u8, o: *mut AdvertParsed) -> c_int;
    mcx_zc_advert_parse(d: *const u8, n: u8, o: *mut AdvertParsed) -> c_int;
    mcx_up_advert_valid_name(n: *const c_char) -> c_int;
    mcx_up_utf8_prefix(s: *const c_char, max: usize) -> usize;
    mcx_zc_utf8_prefix(s: *const c_char, max: usize) -> usize;
    mcx_up_str_copy(s: *const c_char, sz: usize, pad: c_int, out: *mut u8);
    mcx_zc_str_copy(s: *const c_char, sz: usize, pad: c_int, out: *mut u8);
    mcx_up_str_ftoa(f: f32, three: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_str_from_hex(s: *const c_char) -> u32;
    mcx_up_relative_time(s: i32, short: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_lpp_write(max: u8, it: *const LppItem, n: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_lpp_write(max: u8, it: *const LppItem, n: c_int, out: *mut c_char, cap: usize) -> usize;
    mcx_up_lpp_read(d: *const u8, n: u8, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_lpp_read(d: *const u8, n: u8, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_lpp_encode(max: u8, it: *const LppItem, n: c_int, rets: *mut u8, out: *mut u8) -> c_int;
    mcx_zc_sha256(m: *const u8, n: c_int, out: *mut u8, k: usize);
    mcx_zc_sha256_2(a: *const u8, al: c_int, b: *const u8, bl: c_int, out: *mut u8, k: usize);
    mcx_zc_encrypt(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_zc_decrypt(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_zc_encrypt_then_mac(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_zc_mac_then_decrypt(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_zc_hmac_sha256(k: *const u8, kl: usize, d: *const u8, n: c_int, out: *mut u8, ol: usize);
    mcx_psa_live_keys() -> c_int;
    mcx_up_mesh_new(c: *const MeshConfig) -> *mut c_void;
    mcx_zc_mesh_new(c: *const MeshConfig) -> *mut c_void;
    mcx_up_mesh_free(h: *mut c_void);
    mcx_zc_mesh_free(h: *mut c_void);
    mcx_up_mesh_add_peer(h: *mut c_void, p: *const u8);
    mcx_zc_mesh_add_peer(h: *mut c_void, p: *const u8);
    mcx_up_mesh_add_channel(h: *mut c_void, hash: u8, s: *const u8);
    mcx_zc_mesh_add_channel(h: *mut c_void, hash: u8, s: *const u8);
    mcx_up_mesh_tick(h: *mut c_void, now: u32);
    mcx_zc_mesh_tick(h: *mut c_void, now: u32);
    mcx_up_mesh_rx(h: *mut c_void, f: *const u8, n: c_int, snr: f32, rssi: f32, score: f32);
    mcx_zc_mesh_rx(h: *mut c_void, f: *const u8, n: c_int, snr: f32, rssi: f32, score: f32);
    mcx_up_mesh_radio(h: *mut c_void, w: c_int, v: c_int);
    mcx_zc_mesh_radio(h: *mut c_void, w: c_int, v: c_int);
    mcx_up_mesh_loop(h: *mut c_void);
    mcx_zc_mesh_loop(h: *mut c_void);
    mcx_up_mesh_send(h: *mut c_void, s: *const MeshSend) -> c_int;
    mcx_zc_mesh_send(h: *mut c_void, s: *const MeshSend) -> c_int;
    mcx_up_mesh_stats(h: *mut c_void, s: *mut MeshStats);
    mcx_zc_mesh_stats(h: *mut c_void, s: *mut MeshStats);
    mcx_up_mesh_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
    mcx_zc_mesh_events(h: *mut c_void, out: *mut c_char, cap: usize) -> usize;
}

macro_rules! pick {
    ($o:expr, $up:ident, $zc:ident ( $($a:expr),* )) => {
        unsafe { match $o { Oracle::Upstream => $up($($a),*), Oracle::Zephcore => $zc($($a),*) } }
    };
}

/// Calls a `(out, cap) -> len` text producer, growing the buffer until it fits.
fn text(mut f: impl FnMut(*mut c_char, usize) -> usize) -> String {
    let mut cap = 1 << 16;
    loop {
        let mut buf = vec![0u8; cap];
        let n = f(buf.as_mut_ptr().cast(), cap);
        if n <= cap {
            buf.truncate(n);
            return String::from_utf8(buf).expect("oracle text is ASCII");
        }
        cap = n;
    }
}

fn json(s: String) -> Value {
    serde_json::from_str(&s).unwrap_or_else(|e| panic!("oracle JSON {s}: {e}"))
}

fn lines(s: String) -> Vec<Value> {
    s.lines().map(|l| json(l.to_string())).collect()
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("no NUL")
}

/// One schema field: `(key, MCX_CFG_* type, size, offset, sub-object)`.
pub type FieldSpec = (String, u8, u16, u16, i16);

/// Owned ConfigSerializer schema for the C call.
pub struct Schema {
    _keys: Vec<CString>,
    fields: Vec<Vec<CfgField>>,
    objs: Vec<CfgObject>,
}

impl Schema {
    /// `objects[i]` = list of `(key, type, size, offset, sub)`.
    pub fn new(objects: &[Vec<FieldSpec>]) -> Schema {
        let mut keys = Vec::new();
        let mut fields = Vec::new();
        for o in objects {
            let mut fs = Vec::new();
            for (k, t, sz, off, sub) in o {
                let c = cstr(k);
                fs.push(CfgField {
                    key: c.as_ptr(),
                    ty: *t,
                    size: *sz,
                    offset: *off,
                    sub: *sub,
                });
                keys.push(c);
            }
            fields.push(fs);
        }
        let objs = fields
            .iter()
            .map(|f| CfgObject {
                fields: f.as_ptr(),
                n: f.len() as c_int,
            })
            .collect();
        Schema {
            _keys: keys,
            fields,
            objs,
        }
    }
    fn n(&self) -> c_int {
        let _ = &self.fields;
        self.objs.len() as c_int
    }
}

impl Oracle {
    /// saveSerial: (success, text the sink accepted).
    pub fn cfg_save(self, s: &Schema, image: &mut [u8], sink_cap: usize) -> (bool, Vec<u8>) {
        let mut out = vec![0u8; 65536];
        let mut ol = 0usize;
        let r = pick!(
            self,
            mcx_up_cfg_save,
            mcx_zc_cfg_save(
                s.objs.as_ptr(),
                s.n(),
                image.as_mut_ptr(),
                sink_cap,
                out.as_mut_ptr(),
                out.len(),
                &mut ol
            )
        );
        out.truncate(ol);
        (r != 0, out)
    }
    /// loadSerial: success; `image` updated.
    pub fn cfg_load(self, s: &Schema, image: &mut [u8], textb: &[u8]) -> bool {
        pick!(
            self,
            mcx_up_cfg_load,
            mcx_zc_cfg_load(
                s.objs.as_ptr(),
                s.n(),
                image.as_mut_ptr(),
                textb.as_ptr(),
                textb.len()
            )
        ) != 0
    }
    /// Print::print(double, digits).
    pub fn print_double(self, v: f64, digits: i32) -> String {
        text(|o, c| {
            pick!(
                self,
                mcx_up_print_double,
                mcx_zc_print_double(v, digits, o, c)
            )
        })
    }
    /// Print::print(int32/uint32, DEC).
    pub fn print_int(self, v: i64, unsigned: bool) -> String {
        text(|o, c| {
            pick!(
                self,
                mcx_up_print_int,
                mcx_zc_print_int(v, unsigned as c_int, o, c)
            )
        })
    }
    /// Feeds chunks `(t, bytes)` to a fresh serial deframer; returns the event lines.
    pub fn frame_decode(self, chunks: &[(u32, Vec<u8>)]) -> Vec<Value> {
        let h = pick!(self, mcx_up_frame_new, mcx_zc_frame_new());
        assert!(!h.is_null());
        for (t, b) in chunks {
            pick!(
                self,
                mcx_up_frame_feed,
                mcx_zc_frame_feed(h, b.as_ptr(), b.len(), *t)
            );
        }
        let ev = text(|o, c| pick!(self, mcx_up_frame_events, mcx_zc_frame_events(h, o, c)));
        pick!(self, mcx_up_frame_free, mcx_zc_frame_free(h));
        lines(ev)
    }
    /// writeFrame: (return value, serial bytes).
    pub fn frame_encode(self, src: &[u8]) -> (usize, Vec<u8>) {
        let mut out = vec![0u8; src.len() + 16];
        let mut w = 0usize;
        let r = pick!(
            self,
            mcx_up_frame_encode,
            mcx_zc_frame_encode(src.as_ptr(), src.len(), out.as_mut_ptr(), out.len(), &mut w)
        );
        out.truncate(w);
        (r, out)
    }
    /// TransportKey::calcTransportCode.
    pub fn transport_code(self, key: &[u8; 16], p: &CPacket) -> u16 {
        pick!(
            self,
            mcx_up_transport_code,
            mcx_zc_transport_code(key.as_ptr(), p)
        )
    }
    /// RegionMap::getTransportKeysFor after putRegion(name).
    pub fn region_keys(self, name: &str) -> (i32, Vec<u8>) {
        let mut out = [0u8; 64];
        let c = cstr(name);
        let n = pick!(
            self,
            mcx_up_region_keys,
            mcx_zc_region_keys(c.as_ptr(), out.as_mut_ptr())
        );
        (n, out[..(n.max(0) as usize * 16)].to_vec())
    }
    /// RegionMap scenario (JSON object).
    pub fn regions(self, spec: &str, p: &CPacket, mask: u8) -> Value {
        let c = cstr(spec);
        json(text(|o, cap| {
            pick!(
                self,
                mcx_up_regions,
                mcx_zc_regions(c.as_ptr(), p, mask, o, cap)
            )
        }))
    }
    /// ClientACL apply/save/load (JSON object).
    pub fn acl(self, self_id: &[u8; 96], cl: &[AclClient]) -> Value {
        json(text(|o, cap| {
            pick!(
                self,
                mcx_up_acl,
                mcx_zc_acl(self_id.as_ptr(), cl.as_ptr(), cl.len() as c_int, o, cap)
            )
        }))
    }
    /// ClientACL::load over raw bytes (JSON array).
    pub fn acl_load(self, self_id: &[u8; 96], file: &[u8]) -> Value {
        json(text(|o, cap| {
            pick!(
                self,
                mcx_up_acl_load,
                mcx_zc_acl_load(self_id.as_ptr(), file.as_ptr(), file.len(), o, cap)
            )
        }))
    }
    /// ClientACL::putClient sequence (JSON object).
    pub fn acl_put(self, pubs: &[[u8; 32]], perms: &[u8], act: &[u32]) -> Value {
        let flat: Vec<u8> = pubs.concat();
        json(text(|o, cap| {
            pick!(
                self,
                mcx_up_acl_put,
                mcx_zc_acl_put(
                    flat.as_ptr(),
                    perms.as_ptr(),
                    act.as_ptr(),
                    pubs.len() as c_int,
                    o,
                    cap
                )
            )
        }))
    }
    /// AdvertDataBuilder::encodeTo.
    #[allow(clippy::too_many_arguments)]
    pub fn advert_encode(
        self,
        ty: u8,
        name: Option<&[u8]>,
        loc: Option<(f64, f64)>,
        f1: u16,
        f2: u16,
    ) -> Vec<u8> {
        let mut out = [0u8; 64];
        let c = name.map(|n| CString::new(n).unwrap());
        let np = c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
        let (hl, lat, lon) = loc.map_or((0, 0.0, 0.0), |(a, b)| (1, a, b));
        let n = pick!(
            self,
            mcx_up_advert_encode,
            mcx_zc_advert_encode(ty, np, hl, lat, lon, f1, f2, out.as_mut_ptr())
        );
        out[..n as usize].to_vec()
    }
    /// AdvertDataParser; None = read past the end.
    pub fn advert_parse(self, d: &[u8]) -> Option<AdvertParsed> {
        let mut o = AdvertParsed {
            valid: 0,
            ty: 0,
            flags: 0,
            lat: 0,
            lon: 0,
            feat1: 0,
            feat2: 0,
            name: [0; 33],
        };
        let r = pick!(
            self,
            mcx_up_advert_parse,
            mcx_zc_advert_parse(d.as_ptr(), d.len() as u8, &mut o)
        );
        (r == 1).then_some(o)
    }
    /// validUtf8PrefixLength.
    pub fn utf8_prefix(self, s: &[u8], max: usize) -> usize {
        let c = CString::new(s).unwrap();
        pick!(
            self,
            mcx_up_utf8_prefix,
            mcx_zc_utf8_prefix(c.as_ptr(), max)
        )
    }
    /// StrHelper::strncpy / strzcpy.
    pub fn str_copy(self, s: &[u8], sz: usize, pad: bool) -> Vec<u8> {
        let c = CString::new(s).unwrap();
        let mut out = vec![0u8; sz];
        pick!(
            self,
            mcx_up_str_copy,
            mcx_zc_str_copy(c.as_ptr(), sz, pad as c_int, out.as_mut_ptr())
        );
        out
    }
    /// LPPWriter.
    pub fn lpp_write(self, max: u8, items: &[LppItem]) -> Value {
        json(text(|o, cap| {
            pick!(
                self,
                mcx_up_lpp_write,
                mcx_zc_lpp_write(max, items.as_ptr(), items.len() as c_int, o, cap)
            )
        }))
    }
    /// LPPReader.
    pub fn lpp_read(self, d: &[u8]) -> Value {
        json(text(|o, cap| {
            pick!(
                self,
                mcx_up_lpp_read,
                mcx_zc_lpp_read(d.as_ptr(), d.len() as u8, o, cap)
            )
        }))
    }
}

/// Upstream AdvertDataParser::isValidName.
pub fn up_advert_valid_name(s: &[u8]) -> bool {
    let c = CString::new(s).unwrap();
    unsafe { mcx_up_advert_valid_name(c.as_ptr()) != 0 }
}
/// Upstream StrHelper::ftoa / ftoa3.
pub fn up_ftoa(f: f32, three: bool) -> String {
    text(|o, c| unsafe { mcx_up_str_ftoa(f, three as c_int, o, c) })
}
/// Upstream StrHelper::fromHex.
pub fn up_from_hex(s: &str) -> u32 {
    let c = cstr(s);
    unsafe { mcx_up_str_from_hex(c.as_ptr()) }
}
/// Upstream AdvertTimeHelper::formatRelativeTimeDiff.
pub fn up_relative_time(secs: i32, short: bool) -> String {
    text(|o, c| unsafe { mcx_up_relative_time(secs, short as c_int, o, c) })
}
/// ZephCore CayenneLPP add* sequence: (per-call returns, buffer).
pub fn zc_lpp_encode(max: u8, items: &[LppItem]) -> (Vec<u8>, Vec<u8>) {
    let mut rets = vec![0u8; items.len()];
    let mut out = [0u8; 192];
    let n = unsafe {
        mcx_zc_lpp_encode(
            max,
            items.as_ptr(),
            items.len() as c_int,
            rets.as_mut_ptr(),
            out.as_mut_ptr(),
        )
    };
    (rets, out[..n as usize].to_vec())
}

/// ZephCore Utils::sha256 (1 or 2 fragments).
pub fn zc_sha256(a: &[u8], b: Option<&[u8]>, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    unsafe {
        match b {
            None => mcx_zc_sha256(a.as_ptr(), a.len() as c_int, out.as_mut_ptr(), n),
            Some(b) => mcx_zc_sha256_2(
                a.as_ptr(),
                a.len() as c_int,
                b.as_ptr(),
                b.len() as c_int,
                out.as_mut_ptr(),
                n,
            ),
        }
    }
    out
}
/// ZephCore compat SHA256 HMAC.
pub fn zc_hmac(key: &[u8], data: &[u8], n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    unsafe {
        mcx_zc_hmac_sha256(
            key.as_ptr(),
            key.len(),
            data.as_ptr(),
            data.len() as c_int,
            out.as_mut_ptr(),
            n,
        )
    };
    out
}
/// Which ZephCore Utils cipher call.
#[derive(Clone, Copy)]
pub enum ZcCipher {
    /// Utils::encrypt.
    Encrypt,
    /// Utils::decrypt.
    Decrypt,
    /// Utils::encryptThenMAC.
    EncryptThenMac,
    /// Utils::MACThenDecrypt.
    MacThenDecrypt,
}
/// ZephCore cipher call; returns the bytes the call reports.
pub fn zc_cipher(op: ZcCipher, secret: &[u8; 32], src: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; src.len() + 48];
    let n = unsafe {
        let f = match op {
            ZcCipher::Encrypt => mcx_zc_encrypt,
            ZcCipher::Decrypt => mcx_zc_decrypt,
            ZcCipher::EncryptThenMac => mcx_zc_encrypt_then_mac,
            ZcCipher::MacThenDecrypt => mcx_zc_mac_then_decrypt,
        };
        f(
            secret.as_ptr(),
            d.as_mut_ptr(),
            src.as_ptr(),
            src.len() as c_int,
        )
    };
    d.truncate(n.max(0) as usize);
    d
}
/// Keys still imported in the PSA model.
pub fn psa_live_keys() -> i32 {
    unsafe { mcx_psa_live_keys() }
}

/// Live KISS modem oracle.
pub struct Kiss {
    o: Oracle,
    h: *mut c_void,
    _rng: Vec<u8>,
}
impl Kiss {
    /// New modem (one live per oracle).
    pub fn new(o: Oracle, mut cfg: KissConfig, rng: Vec<u8>) -> Kiss {
        cfg.rng = rng.as_ptr();
        cfg.rng_len = rng.len();
        let h = pick!(o, mcx_up_kiss_new, mcx_zc_kiss_new(&cfg));
        assert!(!h.is_null(), "a KISS oracle is already live");
        Kiss { o, h, _rng: rng }
    }
    /// Set the clock.
    pub fn tick(&mut self, now: u32) {
        pick!(self.o, mcx_up_kiss_tick, mcx_zc_kiss_tick(self.h, now));
    }
    /// Host bytes.
    pub fn input(&mut self, b: &[u8]) {
        pick!(
            self.o,
            mcx_up_kiss_input,
            mcx_zc_kiss_input(self.h, b.as_ptr(), b.len())
        );
    }
    /// Radio packet.
    pub fn rx(&mut self, snr: i8, rssi: i8, b: &[u8]) {
        pick!(
            self.o,
            mcx_up_kiss_rx,
            mcx_zc_kiss_rx(self.h, snr, rssi, b.as_ptr(), b.len())
        );
    }
    /// Radio control.
    pub fn radio(&mut self, what: i32, v: i32) {
        pick!(
            self.o,
            mcx_up_kiss_radio,
            mcx_zc_kiss_radio(self.h, what, v)
        );
    }
    /// loop().
    pub fn run_loop(&mut self) {
        pick!(self.o, mcx_up_kiss_loop, mcx_zc_kiss_loop(self.h));
    }
    /// Drain events.
    pub fn events(&mut self) -> Vec<Value> {
        let h = self.h;
        let o = self.o;
        lines(text(|b, c| {
            pick!(o, mcx_up_kiss_events, mcx_zc_kiss_events(h, b, c))
        }))
    }
}
impl Drop for Kiss {
    fn drop(&mut self) {
        pick!(self.o, mcx_up_kiss_free, mcx_zc_kiss_free(self.h));
    }
}

/// Live scripted mesh node.
pub struct MeshNode {
    o: Oracle,
    h: *mut c_void,
    _rng: Vec<u8>,
}
impl MeshNode {
    /// New node; `begin()` has run.
    pub fn new(o: Oracle, mut cfg: MeshConfig, rng: Vec<u8>) -> MeshNode {
        cfg.rng = rng.as_ptr();
        cfg.rng_len = rng.len();
        let h = pick!(o, mcx_up_mesh_new, mcx_zc_mesh_new(&cfg));
        assert!(!h.is_null(), "a ZephCore mesh oracle is already live");
        MeshNode { o, h, _rng: rng }
    }
    /// Known peer.
    pub fn add_peer(&mut self, p: &[u8; 32]) {
        pick!(
            self.o,
            mcx_up_mesh_add_peer,
            mcx_zc_mesh_add_peer(self.h, p.as_ptr())
        );
    }
    /// Known channel.
    pub fn add_channel(&mut self, hash: u8, s: &[u8; 32]) {
        pick!(
            self.o,
            mcx_up_mesh_add_channel,
            mcx_zc_mesh_add_channel(self.h, hash, s.as_ptr())
        );
    }
    /// Clock + radio completion.
    pub fn tick(&mut self, now: u32) {
        pick!(self.o, mcx_up_mesh_tick, mcx_zc_mesh_tick(self.h, now));
    }
    /// Queue an RX frame.
    pub fn rx(&mut self, f: &[u8], snr: f32, rssi: f32, score: f32) {
        pick!(
            self.o,
            mcx_up_mesh_rx,
            mcx_zc_mesh_rx(self.h, f.as_ptr(), f.len() as c_int, snr, rssi, score)
        );
    }
    /// Radio control.
    pub fn radio(&mut self, what: i32, v: i32) {
        pick!(
            self.o,
            mcx_up_mesh_radio,
            mcx_zc_mesh_radio(self.h, what, v)
        );
    }
    /// loop() (+ zc maintenance).
    pub fn run_loop(&mut self) {
        pick!(self.o, mcx_up_mesh_loop, mcx_zc_mesh_loop(self.h));
    }
    /// Role-initiated send.
    pub fn send(&mut self, s: &MeshSend) -> bool {
        pick!(self.o, mcx_up_mesh_send, mcx_zc_mesh_send(self.h, s)) != 0
    }
    /// Stats.
    pub fn stats(&mut self) -> MeshStats {
        let mut s = MeshStats::default();
        pick!(self.o, mcx_up_mesh_stats, mcx_zc_mesh_stats(self.h, &mut s));
        s
    }
    /// Drain events.
    pub fn events(&mut self) -> Vec<Value> {
        let h = self.h;
        let o = self.o;
        lines(text(|b, c| {
            pick!(o, mcx_up_mesh_events, mcx_zc_mesh_events(h, b, c))
        }))
    }
}
impl Drop for MeshNode {
    fn drop(&mut self) {
        pick!(self.o, mcx_up_mesh_free, mcx_zc_mesh_free(self.h));
    }
}

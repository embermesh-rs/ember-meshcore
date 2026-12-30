//! Observer suites (ZephCore only): the packet and status JSON builders of `helpers/MeshcoreJson.h`, the
//! credentials struct of `adapters/mqtt/uplink_creds.h` with `app/observer_creds.cpp`, and `app/ObserverMesh.cpp`
//! (begin, `handleCLI`, `enqueuePacket`, `publishStatus`, `publishSelfAdvert`) with the console and banner
//! functions of `app/main_observer.cpp`, through `oracle/src/observer_harness.cpp` (library `mcx_zc_obs`).
//!
//! Files (under `vectors/observer/`): `packet_json.json`, `status_json.json`, `creds.json`, `rx.json`,
//! `advert.json`, `cli.json`, `console.json`. Every expected value is the oracle's. Inputs that are bytes are
//! lower-case hex; text inputs are JSON strings (valid UTF-8, control bytes escaped by JSON).

use super::{Meta, Rng, Sources, emit, hex};
use crate::ffi::Oracle;
use crate::ffi_obs::{
    self as o, CObsConfig, Observer, PacketJsonIn, StatusJsonIn, creds_build, creds_default,
    creds_layout, creds_load, creds_save, packet_json, status_json,
};
use serde_json::{Value, json};

/// Provenance (shared by every observer file).
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/helpers/MeshcoreJson.h",
        "zephcore/adapters/mqtt/uplink_creds.h",
        "zephcore/adapters/mqtt/ZephyrMQTTPublisher.h",
        "zephcore/app/ObserverMesh.cpp",
        "zephcore/app/ObserverMesh.h",
        "zephcore/app/observer_creds.cpp",
        "zephcore/app/observer_creds.h",
        "zephcore/app/main_observer.cpp",
        "zephcore/helpers/MeshTimeSync.cpp",
        "zephcore/helpers/MeshTimeSync.h",
        "zephcore/helpers/NodePrefs.h",
    ],
    up_project: Some("(not used: the observer is compared with ZephCore only)"),
    zc_project: Some(
        "ZephCore helpers/MeshcoreJson.h, adapters/mqtt/uplink_creds.h, app/observer_creds.cpp, app/ObserverMesh.cpp, helpers/MeshTimeSync.cpp (real) + console/banner functions extracted from app/main_observer.cpp, over oracle/oshim (LoRaRadio stand-in, in-memory Zephyr fs), cshim, zshim; stubbed WiFi station, MQTT publisher (records commits), in-memory RepeaterDataStore; board name XIAO ESP32S3, version 1.18.2-zephcore (2026 Nov 24); host libc gmtime_r with 64-bit time_t",
    ),
};

const BOARD: &str = "XIAO ESP32S3";
const VERSION: &str = "1.18.2-zephcore";
const BUILD_DATE: &str = "2026 Nov 24";

/// Upper-case hex, as `Utils::toHex`.
fn uhex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

/// A text value; the oracle's byte strings in these suites are valid UTF-8 by construction.
fn txt(b: &[u8]) -> String {
    String::from_utf8(b.to_vec()).unwrap_or_else(|_| panic!("not UTF-8: {b:02x?}"))
}

fn ident(seed: u8) -> ([u8; 32], [u8; 96]) {
    let (pubk, prv) = Oracle::Zephcore.keypair(&[seed; 32]);
    let mut v = [0u8; 96];
    v[..64].copy_from_slice(&prv);
    v[64..].copy_from_slice(&pubk);
    (pubk, v)
}

fn push(
    out: &mut Vec<Value>,
    n: &mut usize,
    group: &str,
    kind: &str,
    input: Value,
    expect: Value,
    note: Option<&str>,
) {
    emit(
        out,
        &format!("{group}/{n}"),
        kind,
        input,
        None,
        Some(expect),
        note,
    );
    *n += 1;
}

// ------------------------------------------------------------------------------------------------
// packet_json.json

/// Description of `packet_json.json`.
pub const PACKET_JSON_DESC: &str = "ZephCore meshcore_build_packet_json (helpers/MeshcoreJson.h): epochs, names, signs, raw lengths, route, hash, output capacity";

struct Pj {
    origin: String,
    origin_id: String,
    epoch: u32,
    raw_len: Option<i32>,
    ptype: u32,
    route: &'static str,
    payload_len: u32,
    raw: Vec<u8>,
    snr: i32,
    rssi: i32,
    score: i32,
    hash: Option<[u8; 8]>,
    cap: Option<usize>,
}

impl Pj {
    fn new() -> Pj {
        Pj {
            origin: "Observer-0A1B2C3D".into(),
            origin_id: "0A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9".into(),
            epoch: 1_800_000_000,
            raw_len: None,
            ptype: 4,
            route: "F",
            payload_len: 100,
            raw: (0u8..40).collect(),
            snr: 6,
            rssi: -97,
            score: 512,
            hash: Some([0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xF0, 0x0D]),
            cap: None,
        }
    }
    fn add(&self, out: &mut Vec<Value>, n: &mut usize, note: Option<&str>) {
        let raw_hex = uhex(&self.raw);
        let hash_hex = self
            .hash
            .map_or("0000000000000000".to_string(), |h| uhex(&h));
        let raw_len = self.raw_len.unwrap_or(self.raw.len() as i32);
        let cap_in = self.cap.unwrap_or(1024);
        let (ret, bytes) = packet_json(
            &PacketJsonIn {
                origin: self.origin.as_bytes(),
                origin_id: self.origin_id.as_bytes(),
                epoch: self.epoch,
                raw_len,
                packet_type: self.ptype,
                route: self.route.as_bytes(),
                payload_len: self.payload_len,
                raw_hex: raw_hex.as_bytes(),
                snr: self.snr,
                rssi: self.rssi,
                score_x1000: self.score,
                hash_hex: hash_hex.as_bytes(),
            },
            cap_in,
        );
        push(
            out,
            n,
            "observer/packet_json",
            "packet_json",
            json!({
                "origin": self.origin, "origin_id": self.origin_id, "epoch": self.epoch,
                "raw_len": raw_len, "packet_type": self.ptype, "route": self.route,
                "payload_len": self.payload_len, "raw": hex(&self.raw), "snr": self.snr,
                "rssi": self.rssi, "score_x1000": self.score,
                "hash": self.hash.map(|h| hex(&h)), "cap": cap_in,
            }),
            json!({"ret": ret, "json": txt(&bytes), "json_hex": hex(&bytes)}),
            note,
        );
    }
}

/// Generates `packet_json.json` cases.
pub fn packet_json_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    // Epochs: UTC conversion incl. leap years, century rules, and the 2038 / 2106 edges.
    for e in [
        0u32,
        1,
        59,
        86_399,
        86_400,
        68_169_599,
        68_169_600, // 1972-02-29
        946_684_799,
        946_684_800, // 2000-01-01
        951_782_399,
        951_782_400, // 2000-02-29 (divisible by 400)
        1_000_000_000,
        1_078_012_800, // 2004-02-29
        1_582_934_400, // 2020-02-29
        1_709_164_800, // 2024-02-29
        1_709_251_199,
        1_709_251_200, // 2024-03-01
        1_735_689_599,
        1_735_689_600, // 2025-01-01
        1_767_225_599,
        1_767_225_600, // 2026-01-01
        1_800_000_000,
        2_147_483_646,
        2_147_483_647, // 2038-01-19 03:14:07
        2_147_483_648,
        2_147_483_649,
        2_209_075_200, // 2040-01-02
        4_107_369_600, // 2100-02-27
        4_107_456_000, // 2100-02-28
        4_107_542_400, // 2100-03-01 (2100 is not a leap year)
        4_294_967_294,
        4_294_967_295, // u32 max, 2106-02-07 06:28:15
    ] {
        let mut p = Pj::new();
        p.epoch = e;
        p.add(&mut out, &mut n, None);
    }
    // Names and other strings (ZephCore escapes the name only: quote, backslash and control bytes).
    let long31 = "0123456789abcdefghijklmnopqrstu";
    for name in [
        "Observer-0A1B2C3D",
        "",
        "Alpha",
        "a\"b",
        "\"",
        "a\\b",
        "\\",
        "\\\"",
        "tab\there",
        "line\nfeed",
        "cr\rx",
        "\u{1}\u{1f}",
        "\u{7f}",
        "bell\u{7}",
        "caf\u{e9} \u{20ac} \u{1f600}",
        "x\",\"type\":\"EVIL",
        "}{",
        "100%",
        "%s%d",
        long31,
    ] {
        let mut p = Pj::new();
        p.origin = name.to_string();
        p.add(&mut out, &mut n, None);
    }
    // The same bytes in the other string fields.
    {
        let mut p = Pj::new();
        p.origin_id = "ab\"cd\\ef".into();
        p.add(&mut out, &mut n, Some("origin_id is copied verbatim"));
    }
    // SNR / RSSI / score signs and extremes (inputs are the already-converted ints of enqueuePacket).
    for (snr, rssi, score) in [
        (0, 0, 0),
        (6, -97, 512),
        (-6, -97, -512),
        (-1, -1, -1),
        (1, 1, 1),
        (-32, -140, 0),
        (31, 30, 1000),
        (127, 127, 999),
        (-128, -128, -999),
        (i32::MAX, i32::MAX, i32::MAX),
        (i32::MIN, i32::MIN, i32::MIN),
    ] {
        let mut p = Pj::new();
        p.snr = snr;
        p.rssi = rssi;
        p.score = score;
        p.add(&mut out, &mut n, None);
    }
    // Raw lengths: 0 and 255 bytes, plus small ones; "len" is the separate raw_len argument.
    for len in [0usize, 1, 2, 3, 63, 64, 128, 184, 254, 255] {
        let mut p = Pj::new();
        let mut rng = Rng(0x0B5E_0000 + len as u64);
        p.raw = rng.bytes(len);
        p.payload_len = len.saturating_sub(2) as u32;
        p.add(&mut out, &mut n, None);
    }
    {
        let mut p = Pj::new();
        p.raw = Rng(77).bytes(255);
        p.origin = long31.into();
        p.add(
            &mut out,
            &mut n,
            Some("longest JSON the node builds: 255 raw bytes and a 31-byte name"),
        );
    }
    {
        let mut p = Pj::new();
        p.raw = vec![0xAB; 10];
        p.raw_len = Some(255);
        p.add(
            &mut out,
            &mut n,
            Some("len is the raw_len argument, not derived from raw_hex"),
        );
        let mut p = Pj::new();
        p.raw_len = Some(-1);
        p.add(&mut out, &mut n, Some("negative len prints with %d"));
    }
    // Route and packet type / payload length.
    for route in ["D", "F"] {
        for (ptype, plen) in [
            (0u32, 0u32),
            (1, 5),
            (4, 184),
            (15, 1),
            (16, 2),
            (u32::MAX, u32::MAX),
        ] {
            let mut p = Pj::new();
            p.route = route;
            p.ptype = ptype;
            p.payload_len = plen;
            p.add(&mut out, &mut n, None);
        }
    }
    // Hash present / absent (None -> the 16 zeros of publishSelfAdvert).
    for h in [
        Some([0u8; 8]),
        Some([0xFF; 8]),
        Some([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]),
        None,
    ] {
        let mut p = Pj::new();
        p.hash = h;
        p.add(&mut out, &mut n, None);
    }
    // Output capacity: snprintf truncation and its return value (the full length).
    let full = {
        let p = Pj::new();
        let raw_hex = uhex(&p.raw);
        let (ret, _) = packet_json(
            &PacketJsonIn {
                origin: p.origin.as_bytes(),
                origin_id: p.origin_id.as_bytes(),
                epoch: p.epoch,
                raw_len: p.raw.len() as i32,
                packet_type: p.ptype,
                route: b"F",
                payload_len: p.payload_len,
                raw_hex: raw_hex.as_bytes(),
                snr: p.snr,
                rssi: p.rssi,
                score_x1000: p.score,
                hash_hex: b"DEADBEEFCAFEF00D",
            },
            4096,
        );
        ret as usize
    };
    for cap in [0usize, 1, 2, 64, full - 1, full, full + 1] {
        let mut p = Pj::new();
        p.cap = Some(cap);
        p.add(&mut out, &mut n, Some("cap = size passed to snprintf"));
    }
    // The escaped name goes into a 64-byte buffer: 63 bytes at most, never half an escape. Appended so the
    // ids above stay as they are.
    for name in [
        "\"".repeat(31),
        "\u{1}".repeat(11),
        format!("{}abcd", "\u{1}".repeat(10)),
    ] {
        let mut p = Pj::new();
        p.origin = name;
        p.add(
            &mut out,
            &mut n,
            Some("the escaped name is cut at 63 bytes"),
        );
    }
    out
}

// ------------------------------------------------------------------------------------------------
// status_json.json

/// Description of `status_json.json`.
pub const STATUS_JSON_DESC: &str = "ZephCore meshcore_build_status_json and ObserverMesh::publishStatus (radio text, uptime, noise floor, receive errors, connection gate)";

struct Sj {
    status: &'static str,
    epoch: u32,
    origin: String,
    origin_id: String,
    radio: String,
    model: String,
    fw: String,
    battery_mv: u32,
    uptime: u32,
    debug_flags: u32,
    queue_len: u32,
    noise: i32,
    tx_air: u32,
    rx_air: u32,
    errs: u32,
    pkts_recv: u32,
    pkts_sent: u32,
    repeat: bool,
    cap: usize,
}

impl Sj {
    fn new() -> Sj {
        Sj {
            status: "online",
            epoch: 1_800_000_000,
            origin: "Observer-0A1B2C3D".into(),
            origin_id: "0A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9".into(),
            radio: "869.618,62.5,7,5".into(),
            model: BOARD.into(),
            fw: VERSION.into(),
            battery_mv: 0,
            uptime: 3723,
            debug_flags: 0,
            queue_len: 0,
            noise: -112,
            tx_air: 0,
            rx_air: 0,
            errs: 0,
            pkts_recv: 0,
            pkts_sent: 0,
            repeat: false,
            cap: 1024,
        }
    }
    fn add(&self, out: &mut Vec<Value>, n: &mut usize, note: Option<&str>) {
        let (ret, bytes) = status_json(
            &StatusJsonIn {
                status: self.status.as_bytes(),
                epoch: self.epoch,
                origin: self.origin.as_bytes(),
                origin_id: self.origin_id.as_bytes(),
                radio: self.radio.as_bytes(),
                model: self.model.as_bytes(),
                firmware_version: self.fw.as_bytes(),
                battery_mv: self.battery_mv,
                uptime_secs: self.uptime,
                debug_flags: self.debug_flags,
                queue_len: self.queue_len,
                noise_floor: self.noise,
                tx_air_secs: self.tx_air,
                rx_air_secs: self.rx_air,
                recv_errors: self.errs,
                packets_recv: self.pkts_recv,
                packets_sent: self.pkts_sent,
                repeat: self.repeat,
            },
            self.cap,
        );
        push(
            out,
            n,
            "observer/status_json",
            "status_json",
            json!({
                "status": self.status, "epoch": self.epoch, "origin": self.origin,
                "origin_id": self.origin_id, "radio": self.radio, "model": self.model,
                "firmware_version": self.fw, "battery_mv": self.battery_mv,
                "uptime_secs": self.uptime, "debug_flags": self.debug_flags,
                "queue_len": self.queue_len, "noise_floor": self.noise,
                "tx_air_secs": self.tx_air, "rx_air_secs": self.rx_air,
                "recv_errors": self.errs, "packets_recv": self.pkts_recv,
                "packets_sent": self.pkts_sent, "repeat": self.repeat, "cap": self.cap,
            }),
            json!({"ret": ret, "json": txt(&bytes), "json_hex": hex(&bytes)}),
            note,
        );
    }
}

fn base_config(seed: u8) -> (CObsConfig, [u8; 32]) {
    let (pubk, prv_pub) = ident(seed);
    (
        CObsConfig {
            self_prv_pub: prv_pub,
            rtc_base: 1_800_000_000,
            t_start: 5_000,
            noise_floor: -112,
            recv_errors: 0,
            wifi_up: 0,
            mqtt_up: 1,
            creds_present: 0,
            creds: [0; 404],
            prefs_present: 0,
            prefs_name: [0; 32],
            prefs_freq: 0.0,
            prefs_bw: 0.0,
            prefs_sf: 0,
            prefs_cr: 0,
            prefs_tx_power_dbm: 0,
            prefs_meshtimesync: 0,
        },
        pubk,
    )
}

fn name32(s: &str) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[..s.len()].copy_from_slice(s.as_bytes());
    a
}

/// Generates `status_json.json` cases.
pub fn status_json_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    Sj::new().add(&mut out, &mut n, None);
    for st in ["online", "offline", ""] {
        let mut s = Sj::new();
        s.status = st;
        s.add(&mut out, &mut n, None);
    }
    for e in [0u32, 951_782_400, 1_709_251_200, 2_147_483_648, u32::MAX] {
        let mut s = Sj::new();
        s.epoch = e;
        s.add(&mut out, &mut n, None);
    }
    for name in ["", "a\"b", "back\\slash", "tab\tx", "caf\u{e9}"] {
        let mut s = Sj::new();
        s.origin = name.into();
        s.model = name.into();
        s.add(&mut out, &mut n, None);
    }
    for radio in [
        "869.618,62.5,7,5",
        "915.000,250.0,12,8",
        "433.175,7.8,6,5",
        "0.000,0.0,0,0",
        "1000.000,500.0,12,8",
    ] {
        let mut s = Sj::new();
        s.radio = radio.into();
        s.add(&mut out, &mut n, None);
    }
    for (u, nf, e) in [
        (0u32, 0i32, 0u32),
        (59, -1, 1),
        (86_400, 5, 4_294_967_295),
        (4_294_967_295, i32::MIN, 0),
        (1, i32::MAX, 7),
        (3600, -140, 1000),
    ] {
        let mut s = Sj::new();
        s.uptime = u;
        s.noise = nf;
        s.errs = e;
        s.add(&mut out, &mut n, None);
    }
    for r in [false, true] {
        let mut s = Sj::new();
        s.repeat = r;
        s.battery_mv = 4012;
        s.debug_flags = 3;
        s.queue_len = 2;
        s.tx_air = 61;
        s.rx_air = 254;
        s.pkts_recv = 310;
        s.pkts_sent = 42;
        s.add(
            &mut out,
            &mut n,
            Some(
                "non-zero stats (the observer sends zeros for most; the repeater uplink reuses the builder)",
            ),
        );
    }
    let full = {
        let s = Sj::new();
        let mut t = Sj::new();
        t.cap = 4096;
        let (ret, _) = status_json(
            &StatusJsonIn {
                status: s.status.as_bytes(),
                epoch: s.epoch,
                origin: s.origin.as_bytes(),
                origin_id: s.origin_id.as_bytes(),
                radio: s.radio.as_bytes(),
                model: s.model.as_bytes(),
                firmware_version: s.fw.as_bytes(),
                battery_mv: 0,
                uptime_secs: s.uptime,
                debug_flags: 0,
                queue_len: 0,
                noise_floor: s.noise,
                tx_air_secs: 0,
                rx_air_secs: 0,
                recv_errors: 0,
                packets_recv: 0,
                packets_sent: 0,
                repeat: false,
            },
            4096,
        );
        ret as usize
    };
    for cap in [0usize, 1, 50, full - 1, full, full + 1] {
        let mut s = Sj::new();
        s.cap = cap;
        s.add(&mut out, &mut n, Some("cap = size passed to snprintf"));
    }

    // ObserverMesh::publishStatus end to end: radio text from the live prefs, uptime from the clock,
    // noise floor and receive errors from the radio, the epoch from the RTC, the mqtt connection gate.
    let mut m = 0usize;
    struct Case {
        name: &'static str,
        freq: f32,
        bw: f32,
        sf: u8,
        cr: u8,
        t_start: u32,
        now: u32,
        rtc_base: u32,
        noise: i32,
        errs: u32,
        mqtt: bool,
        status: &'static str,
    }
    let cases = [
        Case {
            name: "Alpha",
            freq: 869.618,
            bw: 62.5,
            sf: 7,
            cr: 5,
            t_start: 5_000,
            now: 3_728_000,
            rtc_base: 1_800_000_000,
            noise: -112,
            errs: 0,
            mqtt: true,
            status: "online",
        },
        Case {
            name: "Alpha",
            freq: 869.618,
            bw: 62.5,
            sf: 7,
            cr: 5,
            t_start: 5_000,
            now: 3_728_000,
            rtc_base: 1_800_000_000,
            noise: -112,
            errs: 0,
            mqtt: false,
            status: "online",
        },
        Case {
            name: "Beta",
            freq: 915.0,
            bw: 250.0,
            sf: 12,
            cr: 8,
            t_start: 0,
            now: 999,
            rtc_base: 951_782_400,
            noise: -90,
            errs: 12,
            mqtt: true,
            status: "online",
        },
        Case {
            name: "Gamma",
            freq: 433.175,
            bw: 31.25,
            sf: 9,
            cr: 6,
            t_start: 1_000,
            now: 1_000,
            rtc_base: 2_147_483_640,
            noise: 0,
            errs: 4_294_967_295,
            mqtt: true,
            status: "online",
        },
        Case {
            name: "Delta",
            freq: 868.1,
            bw: 41.7,
            sf: 10,
            cr: 7,
            t_start: 10_000,
            now: 86_410_000,
            rtc_base: 0,
            noise: -140,
            errs: 1,
            mqtt: true,
            status: "offline",
        },
        Case {
            name: "q\"uote",
            freq: 869.6184,
            bw: 7.8,
            sf: 7,
            cr: 5,
            t_start: 4_294_967_000,
            now: 4_294_967_000,
            rtc_base: 1_700_000_000,
            noise: 3,
            errs: 0,
            mqtt: true,
            status: "online",
        },
        Case {
            name: "Eps",
            freq: 1000.0,
            bw: 500.0,
            sf: 7,
            cr: 5,
            t_start: 5_000,
            now: 5_999,
            rtc_base: 1_800_000_000,
            noise: -112,
            errs: 0,
            mqtt: true,
            status: "online",
        },
    ];
    for c in cases {
        let (mut cfg, pubk) = base_config(21);
        cfg.t_start = c.t_start;
        cfg.rtc_base = c.rtc_base;
        cfg.noise_floor = c.noise;
        cfg.recv_errors = c.errs;
        cfg.mqtt_up = i32::from(c.mqtt);
        cfg.prefs_present = 1;
        cfg.prefs_name = name32(c.name);
        cfg.prefs_freq = c.freq;
        cfg.prefs_bw = c.bw;
        cfg.prefs_sf = c.sf;
        cfg.prefs_cr = c.cr;
        let mut obs = Observer::new(&cfg);
        obs.set(o::NOW, i64::from(c.now));
        obs.publish_status(c.status.as_bytes());
        let pubd = obs.published();
        let topics = (
            txt(&obs.get(o::GET_PACKETS_TOPIC)),
            txt(&obs.get(o::GET_STATUS_TOPIC)),
        );
        drop(obs);
        push(
            &mut out,
            &mut m,
            "observer/status_publish",
            "status_publish",
            json!({
                "pubkey": hex(&pubk), "name": c.name, "freq": c.freq, "bw": c.bw, "sf": c.sf, "cr": c.cr,
                "t_start_ms": c.t_start, "now_ms": c.now, "rtc_base": c.rtc_base,
                "noise_floor": c.noise, "recv_errors": c.errs, "mqtt_connected": c.mqtt,
                "status": c.status, "board": BOARD, "version": VERSION,
            }),
            json!({
                "published": pubd.iter().map(|p| json!({"topic": p.topic, "json": txt(&p.payload)})).collect::<Vec<_>>(),
                "status_topic": topics.1,
                "packets_topic": topics.0,
            }),
            Some(
                "topic 0 = status, 1 = packets (enum mqtt_pub_topic); no message when the MQTT session is down",
            ),
        );
    }
    out
}

// ------------------------------------------------------------------------------------------------
// creds.json

/// Description of `creds.json`.
pub const CREDS_DESC: &str = "ZephCore struct ObserverCreds (adapters/mqtt/uplink_creds.h): sizeof/offsetof, byte images, observer_creds_load and observer_creds_save (app/observer_creds.cpp)";

/// Generates `creds.json` cases.
pub fn creds_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    let l = creds_layout();
    push(
        &mut out,
        &mut n,
        "observer/creds",
        "creds_layout",
        json!({}),
        json!({
            "sizeof": l[0], "alignof": l[1],
            "offsets": {"wifi_ssid": l[2], "wifi_psk": l[3], "mqtt_host": l[4], "mqtt_port": l[5],
                        "mqtt_tls": l[6], "mqtt_user": l[7], "mqtt_password": l[8], "mqtt_iata": l[9],
                        "reserved": l[10], "lat_e6": l[11], "lon_e6": l[12]},
        }),
        Some("field sizes: ssid 64, psk 64, host 128, user 64, password 64, iata 8, reserved 1"),
    );
    push(
        &mut out,
        &mut n,
        "observer/creds",
        "creds_default",
        json!({}),
        json!({"image": hex(&creds_default())}),
        Some("memset 0 then observer_creds_init: port 8883, tls 1"),
    );
    let long = |c: char, n: usize| c.to_string().repeat(n);
    type Pop = (
        &'static str,
        String,
        String,
        String,
        u16,
        u8,
        String,
        String,
        String,
        i32,
        i32,
    );
    let pops: Vec<Pop> = vec![
        (
            "typical",
            "HomeNet".into(),
            "correct horse".into(),
            "mqtt.example.org".into(),
            8883,
            1,
            "obs".into(),
            "s3cret".into(),
            "BUD".into(),
            47_497_900,
            19_040_200,
        ),
        (
            "empty strings",
            "".into(),
            "".into(),
            "".into(),
            0,
            0,
            "".into(),
            "".into(),
            "".into(),
            0,
            0,
        ),
        (
            "negative position",
            "n".into(),
            "p".into(),
            "h".into(),
            1883,
            0,
            "u".into(),
            "w".into(),
            "SEA".into(),
            -33_868_820,
            -122_332_100,
        ),
        (
            "extremes",
            "n".into(),
            "p".into(),
            "h".into(),
            65535,
            255,
            "u".into(),
            "w".into(),
            "ABCDEFG".into(),
            i32::MAX,
            i32::MIN,
        ),
        (
            "fields longer than the buffer",
            long('s', 100),
            long('p', 100),
            long('h', 300),
            1,
            2,
            long('u', 70),
            long('w', 70),
            long('I', 12),
            1,
            -1,
        ),
        (
            "fields exactly at the strncpy limit",
            long('s', 63),
            long('p', 63),
            long('h', 127),
            8883,
            1,
            long('u', 63),
            long('w', 63),
            long('i', 7),
            0,
            0,
        ),
    ];
    for (note, ssid, psk, host, port, tls, user, pw, iata, lat, lon) in pops {
        let img = creds_build(
            ssid.as_bytes(),
            psk.as_bytes(),
            host.as_bytes(),
            port,
            tls,
            user.as_bytes(),
            pw.as_bytes(),
            iata.as_bytes(),
            lat,
            lon,
        );
        push(
            &mut out,
            &mut n,
            "observer/creds",
            "creds_image",
            json!({"wifi_ssid": ssid, "wifi_psk": psk, "mqtt_host": host, "mqtt_port": port, "mqtt_tls": tls,
                   "mqtt_user": user, "mqtt_password": pw, "mqtt_iata": iata, "lat_e6": lat, "lon_e6": lon}),
            json!({"image": hex(&img)}),
            Some(&format!(
                "{note}: zero-filled struct, strncpy(dst, src, sizeof - 1) per string field"
            )),
        );
    }
    // Load: the file is the struct image, read whole or not at all.
    let good = creds_build(
        b"HomeNet", b"pw", b"broker", 1883, 0, b"u", b"w", b"VIE", 48_208_200, 16_373_800,
    );
    let mut longer = good.to_vec();
    longer.extend_from_slice(&[0xEE; 9]);
    let mut with_reserved = good;
    with_reserved[395] = 0x5A;
    let loads: Vec<(&str, Option<Vec<u8>>)> = vec![
        ("no file", None),
        ("empty file", Some(vec![])),
        ("exact image", Some(good.to_vec())),
        (
            "exact image, reserved byte set",
            Some(with_reserved.to_vec()),
        ),
        ("one byte short", Some(good[..403].to_vec())),
        (
            "one byte long (first 404 bytes are used)",
            Some(good.iter().copied().chain([0xEE]).collect()),
        ),
        ("nine bytes long", Some(longer)),
        ("half a struct", Some(good[..202].to_vec())),
        ("all zero image", Some(vec![0; 404])),
        ("all 0xFF image (no NUL anywhere)", Some(vec![0xFF; 404])),
    ];
    for (note, file) in loads {
        let (ok, img) = creds_load(file.as_deref());
        push(
            &mut out,
            &mut n,
            "observer/creds",
            "creds_load",
            json!({"file": file.as_ref().map(|f| hex(f))}),
            json!({"ok": ok, "image": hex(&img)}),
            Some(note),
        );
    }
    for (note, img) in [
        ("populated", good),
        ("default", creds_default()),
        ("reserved byte set", with_reserved),
    ] {
        let f = creds_save(&img);
        push(
            &mut out,
            &mut n,
            "observer/creds",
            "creds_save",
            json!({"image": hex(&img)}),
            json!({"file": f.as_ref().map(|f| hex(f))}),
            Some(&format!(
                "{note}: bytes of /lfs/repeater/obs_creds after save (atomic .tmp + rename)"
            )),
        );
    }
    out
}

// ------------------------------------------------------------------------------------------------
// rx.json

/// Description of `rx.json`.
pub const RX_DESC: &str = "ZephCore ObserverMesh receive path: frames through Dispatcher::checkRecv to the published packet JSON (hash, route, SNR/RSSI/score conversion, rejects, no dedup)";

fn frame(
    header: u8,
    codes: Option<[u16; 2]>,
    path_len: u8,
    path: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut v = vec![header];
    if let Some(c) = codes {
        v.extend_from_slice(&c[0].to_le_bytes());
        v.extend_from_slice(&c[1].to_le_bytes());
    }
    v.push(path_len);
    v.extend_from_slice(path);
    v.extend_from_slice(payload);
    v
}

/// Generates `rx.json` cases.
pub fn rx_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    let mut rng = Rng(0x0B5E_4D00);
    // (note, frames [(bytes, snr, rssi, score)])
    type F = (Vec<u8>, f32, f32, f32);
    let f = |b: Vec<u8>, snr: f32, rssi: f32, score: f32| -> F { (b, snr, rssi, score) };
    let mut sets: Vec<(&str, Vec<F>)> = vec![
        (
            "flood advert",
            vec![f(
                frame(0x11, None, 0, &[], &rng.bytes(100)),
                6.25,
                -97.0,
                0.512,
            )],
        ),
        (
            "direct txt, 3 hops",
            vec![f(
                frame(0x0A, None, 3, &[1, 2, 3], &rng.bytes(40)),
                -3.5,
                -101.0,
                0.25,
            )],
        ),
        (
            "transport flood",
            vec![f(
                frame(0x10, Some([0x1234, 0xBEEF]), 0, &[], &rng.bytes(20)),
                2.0,
                -80.0,
                1.0,
            )],
        ),
        (
            "transport direct",
            vec![f(
                frame(0x13, Some([0, 0]), 2, &[9, 8], &rng.bytes(20)),
                0.0,
                0.0,
                0.0,
            )],
        ),
        (
            "2-byte hash path (mode 1)",
            vec![f(
                frame(0x15, None, 0x42, &rng.bytes(4), &rng.bytes(30)),
                1.0,
                -50.0,
                0.9,
            )],
        ),
        ("zero payload", vec![f(vec![0x01, 0x00], 5.0, -90.0, 0.5)]),
        (
            "longest accepted frame (transport codes, 32 two-byte hops = 64 path bytes, 184-byte payload: 254 bytes)",
            vec![f(
                frame(0x14, Some([1, 2]), 0x60, &rng.bytes(64), &rng.bytes(184)),
                -10.0,
                -120.0,
                0.05,
            )],
        ),
        (
            "longest flood frame, 63 hops",
            vec![f(
                frame(0x01, None, 63, &rng.bytes(63), &rng.bytes(184)),
                8.0,
                -60.0,
                0.99,
            )],
        ),
        (
            "payload 185: refused, nothing published",
            vec![f(
                frame(0x01, None, 0, &[], &rng.bytes(185)),
                8.0,
                -60.0,
                0.99,
            )],
        ),
        (
            "255-byte frame: refused (payload > 184)",
            vec![f(
                frame(0x01, None, 0, &[], &rng.bytes(253)),
                8.0,
                -60.0,
                0.99,
            )],
        ),
        ("one byte: refused", vec![f(vec![0x01], 8.0, -60.0, 0.99)]),
        (
            "path mode 3: refused",
            vec![f(
                frame(0x01, None, 0xC1, &[1], &rng.bytes(8)),
                8.0,
                -60.0,
                0.99,
            )],
        ),
        (
            "payload version 2: refused",
            vec![f(
                frame(0x81, None, 0, &[], &rng.bytes(8)),
                8.0,
                -60.0,
                0.99,
            )],
        ),
        (
            "path longer than the frame: refused",
            vec![f(frame(0x01, None, 10, &[1, 2], &[]), 8.0, -60.0, 0.99)],
        ),
        (
            "transport frame too short: refused",
            vec![f(vec![0x00, 1, 2, 3, 4], 8.0, -60.0, 0.99)],
        ),
        ("same frame twice: published twice (no dedup)", {
            let b = frame(0x11, None, 1, &[7], &rng.bytes(60));
            vec![f(b.clone(), 4.0, -70.0, 0.4), f(b, -4.0, -99.0, 0.1)]
        }),
        (
            "refused frame between accepted ones",
            vec![
                f(frame(0x05, None, 0, &[], &rng.bytes(10)), 1.0, -1.0, 0.1),
                f(vec![0x01], 1.0, -1.0, 0.1),
                f(frame(0x06, None, 0, &[], &rng.bytes(10)), 1.0, -1.0, 0.1),
            ],
        ),
    ];
    // Every payload type, both routes.
    for ty in 0u8..16 {
        for route in [1u8, 2] {
            sets.push((
                "payload type x route",
                vec![f(
                    frame(route | (ty << 2), None, 0, &[], &rng.bytes(12)),
                    3.0,
                    -77.0,
                    0.3,
                )],
            ));
        }
    }
    // SNR is quantised to quarter dB through an int8, then truncated toward zero; RSSI and score truncate.
    for (snr, rssi, score) in [
        (6.25f32, -97.5f32, 0.4567f32),
        (-7.25, -97.4, 0.4567),
        (-7.3, -140.9, 0.001),
        (7.9, 0.5, 0.9999),
        (-0.1, -0.5, -0.5),
        (0.24, 29.99, 0.0001),
        (31.75, 30.0, 1.0),
        (-32.0, -128.0, 1.5),
        (-0.25, -1.0, 0.999),
        (3.0, -60.0, 0.3),
        (3.0, -60.0, 0.7),
        (3.0, -60.0, 0.123_456_79),
    ] {
        sets.push((
            "snr/rssi/score conversion",
            vec![f(
                frame(0x11, None, 0, &[], &rng.bytes(16)),
                snr,
                rssi,
                score,
            )],
        ));
    }
    type Ident = (&'static str, Option<(&'static str, String)>, u8);
    // Name and IATA variants for the first few sets.
    let idents: [Ident; 3] = [
        ("Observer-AABBCCDD", None, 5),
        ("Alpha", Some(("BUD", String::new())), 6),
        ("q\"uote\\", Some(("VIE", String::new())), 7),
    ];
    for (i, (note, frames)) in sets.iter().enumerate() {
        let (name, iata, seed) = if i < 3 {
            idents[i].clone()
        } else {
            idents[0].clone()
        };
        let (mut cfg, pubk) = base_config(seed);
        cfg.prefs_present = 1;
        cfg.prefs_name = name32(name);
        cfg.prefs_freq = 869.618;
        cfg.prefs_bw = 62.5;
        cfg.prefs_sf = 7;
        cfg.prefs_cr = 5;
        let mut iata_s = String::new();
        if let Some((code, _)) = iata {
            let img = creds_build(b"", b"", b"", 8883, 1, b"", b"", code.as_bytes(), 0, 0);
            cfg.creds_present = 1;
            cfg.creds = img;
            iata_s = code.to_string();
        }
        let mut obs = Observer::new(&cfg);
        let mut results = Vec::new();
        for (k, (b, snr, rssi, score)) in frames.iter().enumerate() {
            obs.set(o::NOW, 6_000 + 1_000 * k as i64);
            obs.rx(b, *snr, *rssi, *score);
            let p = obs.published();
            results.push(json!(
                p.iter()
                    .map(|m| json!({"topic": m.topic, "json": txt(&m.payload)}))
                    .collect::<Vec<_>>()
            ));
        }
        let (pt, st) = (
            txt(&obs.get(o::GET_PACKETS_TOPIC)),
            txt(&obs.get(o::GET_STATUS_TOPIC)),
        );
        drop(obs);
        push(
            &mut out,
            &mut n,
            "observer/rx",
            "rx",
            json!({
                "pubkey": hex(&pubk), "name": name, "iata": iata_s, "rtc_base": 1_800_000_000u32,
                "t_start_ms": 5_000, "first_rx_ms": 6_000,
                "frames": frames.iter().map(|(b, snr, rssi, score)| json!({"frame": hex(b), "snr": snr, "rssi": rssi, "score": score})).collect::<Vec<_>>(),
            }),
            json!({"published": results, "packets_topic": pt, "status_topic": st}),
            Some(note),
        );
    }
    out
}

// ------------------------------------------------------------------------------------------------
// advert.json

/// Description of `advert.json`.
pub const ADVERT_DESC: &str = "ZephCore ObserverMesh::publishSelfAdvert: skip rules, the signed zero-hop advert frame and its packet JSON";

/// Generates `advert.json` cases.
pub fn advert_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    struct A {
        seed: u8,
        name: String,
        lat: i32,
        lon: i32,
        rtc: u32,
        now_ms: u32,
    }
    let long31 = "0123456789abcdefghijklmnopqrstu".to_string();
    let cases = vec![
        A {
            seed: 11,
            name: "Hilltop".into(),
            lat: 47_497_900,
            lon: 19_040_200,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 11,
            name: "Hilltop".into(),
            lat: 47_497_900,
            lon: 19_040_200,
            rtc: 1_800_000_000,
            now_ms: 3_605_000,
        },
        A {
            seed: 12,
            name: "South".into(),
            lat: -33_868_820,
            lon: 151_209_300,
            rtc: 1_700_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 12,
            name: "West".into(),
            lat: 40_712_800,
            lon: -74_006_000,
            rtc: 0,
            now_ms: 5_000,
        },
        A {
            seed: 13,
            name: "Lat only".into(),
            lat: 1,
            lon: 0,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 13,
            name: "Lon only".into(),
            lat: 0,
            lon: -1,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 13,
            name: "".into(),
            lat: 5,
            lon: 6,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 14,
            name: long31.clone(),
            lat: i32::MAX,
            lon: i32::MIN,
            rtc: u32::MAX - 10,
            now_ms: 5_000,
        },
        A {
            seed: 14,
            name: "caf\u{e9} \u{1f600}".into(),
            lat: 90_000_000,
            lon: 180_000_000,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 15,
            name: "Observer".into(),
            lat: 1_000_000,
            lon: 2_000_000,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 15,
            name: "Observer-".into(),
            lat: 1_000_000,
            lon: 2_000_000,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 15,
            name: "Observer-AABBCCDD".into(),
            lat: 1_000_000,
            lon: 2_000_000,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 15,
            name: "observer-AABBCCDD".into(),
            lat: 1_000_000,
            lon: 2_000_000,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 15,
            name: "Hill".into(),
            lat: 0,
            lon: 0,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
        A {
            seed: 15,
            name: "Observer-AABBCCDD".into(),
            lat: 0,
            lon: 0,
            rtc: 1_800_000_000,
            now_ms: 5_000,
        },
    ];
    for a in cases {
        let (mut cfg, pubk) = base_config(a.seed);
        cfg.rtc_base = a.rtc;
        cfg.prefs_present = 1;
        cfg.prefs_name = name32_long(&a.name);
        cfg.prefs_freq = 869.618;
        cfg.prefs_bw = 62.5;
        cfg.prefs_sf = 7;
        cfg.prefs_cr = 5;
        let img = creds_build(b"", b"", b"", 8883, 1, b"", b"", b"BUD", a.lat, a.lon);
        cfg.creds_present = 1;
        cfg.creds = img;
        let mut obs = Observer::new(&cfg);
        obs.set(o::NOW, i64::from(a.now_ms));
        obs.publish_self_advert();
        let p = obs.published();
        let name_after = txt(&obs.get(o::GET_NODE_NAME));
        drop(obs);
        let mut ex = json!({
            "node_name": name_after,
            "published": p.iter().map(|m| json!({"topic": m.topic, "json": txt(&m.payload)})).collect::<Vec<_>>(),
        });
        if let Some(m) = p.first() {
            let s = txt(&m.payload);
            let raw_hex = s
                .split("\"raw\":\"")
                .nth(1)
                .and_then(|r| r.split('"').next())
                .expect("raw field");
            let raw: Vec<u8> = (0..raw_hex.len() / 2)
                .map(|i| u8::from_str_radix(&raw_hex[2 * i..2 * i + 2], 16).unwrap())
                .collect();
            // Independent check: the other oracle's (orlp) verify accepts the signature over
            // pubkey || timestamp || appdata.
            let mut msg = raw[2..34].to_vec();
            msg.extend_from_slice(&raw[34..38]);
            msg.extend_from_slice(&raw[102..]);
            let sig: [u8; 64] = raw[38..102].try_into().unwrap();
            assert!(
                Oracle::Upstream.verify(&pubk, &msg, &sig),
                "self-advert signature"
            );
            ex["raw"] = json!(hex(&raw));
            ex["signed_message"] = json!(hex(&msg));
        }
        push(
            &mut out,
            &mut n,
            "observer/advert",
            "self_advert",
            json!({
                "self_prv_pub": hex(&cfg.self_prv_pub), "pubkey": hex(&pubk), "name": a.name,
                "lat_e6": a.lat, "lon_e6": a.lon, "rtc_base": a.rtc, "now_ms": a.now_ms, "t_start_ms": 5_000,
            }),
            ex,
            Some(
                "raw = header 0x12 (DIRECT | ADVERT<<2), path_len 0, pubkey, timestamp LE, signature, flags 0x91, lat LE, lon LE, name, NUL",
            ),
        );
    }
    out
}

fn name32_long(s: &str) -> [u8; 32] {
    let mut a = [0u8; 32];
    let b = s.as_bytes();
    let n = b.len().min(31);
    a[..n].copy_from_slice(&b[..n]);
    a
}

// ------------------------------------------------------------------------------------------------
// cli.json

/// Description of `cli.json`.
pub const CLI_DESC: &str = "ZephCore ObserverMesh::handleCLI sessions: every get and set, range errors, formatting, effects (saves, reconnects, reconfigures), creds image after each save";

enum Step {
    Cli(String),
    Now(i64),
    Wifi(bool),
    Mqtt(bool),
    Status,
    Advert,
    Tick,
    Rx(Vec<u8>),
}

fn cli_session(
    out: &mut Vec<Value>,
    n: &mut usize,
    note: &str,
    seed: u8,
    cfg_edit: impl Fn(&mut CObsConfig),
    steps: Vec<Step>,
) {
    let (mut cfg, pubk) = base_config(seed);
    cfg_edit(&mut cfg);
    let mut obs = Observer::new(&cfg);
    let mut results = Vec::new();
    let mut ins = Vec::new();
    let mut last_creds_saves = 0u32;
    let mut last_topic = txt(&obs.get(o::GET_PACKETS_TOPIC));
    let init_state = json!({
        "pubkey_hex": txt(&obs.get(o::GET_PUBKEY_HEX)),
        "default_name": txt(&obs.get(o::GET_DEFAULT_NAME)),
        "name": txt(&obs.get(o::GET_NODE_NAME)),
        "prefs": txt(&obs.get(o::GET_PREFS)),
        "packets_topic": last_topic,
        "status_topic": txt(&obs.get(o::GET_STATUS_TOPIC)),
        "creds": hex(&obs.get(o::GET_CREDS)),
    });
    for s in steps {
        let mut r = serde_json::Map::new();
        match &s {
            Step::Cli(l) => {
                ins.push(json!({"cli": l}));
                let (reply, banner) = obs.cli(l.as_bytes());
                r.insert("reply".into(), json!(txt(&reply)));
                r.insert("banner".into(), json!(banner));
            }
            Step::Now(t) => {
                ins.push(json!({"now_ms": t}));
                obs.set(o::NOW, *t);
            }
            Step::Wifi(b) => {
                ins.push(json!({"wifi": b}));
                obs.set(o::WIFI, i64::from(*b));
            }
            Step::Mqtt(b) => {
                ins.push(json!({"mqtt": b}));
                obs.set(o::MQTT, i64::from(*b));
            }
            Step::Status => {
                ins.push(json!({"publish_status": "online"}));
                obs.publish_status(b"online");
            }
            Step::Advert => {
                ins.push(json!({"publish_self_advert": true}));
                obs.publish_self_advert();
            }
            Step::Tick => {
                ins.push(json!({"time_sync_tick": true}));
                obs.time_sync_tick();
            }
            Step::Rx(b) => {
                ins.push(json!({"rx": hex(b), "snr": 5.0, "rssi": -90.0, "score": 0.5}));
                obs.rx(b, 5.0, -90.0, 0.5);
            }
        }
        let c = obs.counters();
        r.insert(
            "counters".into(),
            json!({"prefs_saves": c[0], "creds_saves": c[1], "wifi_reconnects": c[2], "mqtt_reconnects": c[3], "radio_reconfigures": c[4]}),
        );
        r.insert("prefs".into(), json!(txt(&obs.get(o::GET_PREFS))));
        r.insert("name".into(), json!(txt(&obs.get(o::GET_NODE_NAME))));
        let t = txt(&obs.get(o::GET_PACKETS_TOPIC));
        if t != last_topic {
            r.insert("packets_topic".into(), json!(t));
            r.insert(
                "status_topic".into(),
                json!(txt(&obs.get(o::GET_STATUS_TOPIC))),
            );
            last_topic = t;
        }
        if c[1] != last_creds_saves {
            r.insert("creds".into(), json!(hex(&obs.get(o::GET_CREDS))));
            last_creds_saves = c[1];
        }
        let p = obs.published();
        if !p.is_empty() {
            r.insert(
                "published".into(),
                json!(
                    p.iter()
                        .map(|m| json!({"topic": m.topic, "json": txt(&m.payload)}))
                        .collect::<Vec<_>>()
                ),
            );
        }
        results.push(Value::Object(r));
    }
    drop(obs);
    push(
        out,
        n,
        "observer/cli",
        "cli_session",
        json!({
            "self_prv_pub": hex(&cfg.self_prv_pub), "pubkey": hex(&pubk), "rtc_base": cfg.rtc_base,
            "t_start_ms": cfg.t_start, "noise_floor": cfg.noise_floor, "recv_errors": cfg.recv_errors,
            "wifi_connected": cfg.wifi_up != 0, "mqtt_connected": cfg.mqtt_up != 0,
            "creds": (cfg.creds_present != 0).then(|| hex(&cfg.creds)),
            "prefs": (cfg.prefs_present != 0).then(|| json!({
                "name": txt(&cfg.prefs_name[..cfg.prefs_name.iter().position(|&c| c == 0).unwrap_or(32)]),
                "freq": cfg.prefs_freq, "bw": cfg.prefs_bw, "sf": cfg.prefs_sf, "cr": cfg.prefs_cr,
                "tx_power_dbm": cfg.prefs_tx_power_dbm, "meshtimesync": cfg.prefs_meshtimesync,
            })),
            "board": BOARD, "version": VERSION, "build_date": BUILD_DATE,
            "steps": ins,
        }),
        json!({"initial": init_state, "results": results}),
        Some(note),
    );
}

fn cl(lines: &[&str]) -> Vec<Step> {
    lines.iter().map(|l| Step::Cli((*l).to_string())).collect()
}

/// Generates `cli.json` cases.
pub fn cli_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    let none = |_: &mut CObsConfig| {};
    // 1. Every get on a fresh node (no prefs file, no creds file: ZephCore defaults).
    cli_session(
        &mut out,
        &mut n,
        "every get key on a fresh node; help, empty and unknown lines",
        1,
        none,
        cl(&[
            "help",
            "",
            "get role",
            "get name",
            "get public.key",
            "get board",
            "get version",
            "get radio",
            "get wifi.ssid",
            "get wifi.status",
            "get mqtt.status",
            "get mqtt.host",
            "get mqtt.user",
            "get mqtt.iata",
            "get mqtt.port",
            "get mqtt.tls",
            "get lat",
            "get lon",
            "get meshtimesync",
            "get wifi.psk",
            "get mqtt.password",
            "get mqtt.ca",
            "get",
            "get ",
            "get  name",
            "get Name",
            "get name ",
            "get foo",
            "GET name",
            "set",
            "set ",
            "set name",
            "set foo bar",
            "set wifi.ssidx a",
            "status",
            "reboot",
            "erase",
            "version",
            "Help",
            "help ",
            "set  name x",
        ]),
    );
    // 2. The connection getters follow the stubs.
    cli_session(
        &mut out,
        &mut n,
        "wifi.status and mqtt.status follow the connection state",
        1,
        |c| {
            c.wifi_up = 1;
            c.mqtt_up = 0;
        },
        vec![
            Step::Cli("get wifi.status".into()),
            Step::Cli("get mqtt.status".into()),
            Step::Wifi(false),
            Step::Mqtt(true),
            Step::Cli("get wifi.status".into()),
            Step::Cli("get mqtt.status".into()),
        ],
    );
    // 3. Configured creds and prefs.
    let creds = creds_build(
        b"HomeNet",
        b"hunter2",
        b"mqtt.example.org",
        1883,
        0,
        b"obsuser",
        b"obspass",
        b"BUD",
        47_497_900,
        -19_040_200,
    );
    cli_session(
        &mut out,
        &mut n,
        "gets over configured creds and prefs (psk and password are never echoed)",
        2,
        |c| {
            c.creds_present = 1;
            c.creds = creds;
            c.prefs_present = 1;
            c.prefs_name = name32("Hilltop");
            c.prefs_freq = 915.0;
            c.prefs_bw = 250.0;
            c.prefs_sf = 9;
            c.prefs_cr = 6;
            c.prefs_tx_power_dbm = 14;
            c.prefs_meshtimesync = 1;
        },
        cl(&[
            "get name",
            "get radio",
            "get wifi.ssid",
            "get wifi.psk",
            "get mqtt.host",
            "get mqtt.user",
            "get mqtt.password",
            "get mqtt.iata",
            "get mqtt.port",
            "get mqtt.tls",
            "get lat",
            "get lon",
            "get meshtimesync",
        ]),
    );
    // 4. set name.
    cli_session(
        &mut out,
        &mut n,
        "set name: truncation to 31 bytes, spaces, empty, quotes",
        3,
        none,
        cl(&[
            "set name Alpha",
            "get name",
            "set name 0123456789012345678901234567890123456789",
            "get name",
            "set name   padded  ",
            "get name",
            "set name ",
            "get name",
            "set name a\"b\\c",
            "get name",
            "set name Observer",
            "set name Observer-12345678",
            "set name a b c d",
            "set name\tx",
            "set namex y",
        ]),
    );
    // 5. set freq.
    cli_session(
        &mut out,
        &mut n,
        "set freq: MHz or Hz, range 300-1000, %.3f formatting, atof semantics",
        3,
        none,
        cl(&[
            "set freq 869.618",
            "set freq 915",
            "set freq 915000000",
            "set freq 868100000",
            "set freq 1000000",
            "set freq 1000001",
            "set freq 1000000.5",
            "set freq 300",
            "set freq 299.999",
            "set freq 1000",
            "set freq 1000.001",
            "set freq 0",
            "set freq -869",
            "set freq abc",
            "set freq 1e3",
            "set freq 4.33e2",
            "set freq 0x1p9",
            "set freq nan",
            "set freq inf",
            "set freq 869.6184",
            "set freq 869.6186",
            "set freq 433.175",
            "set freq   915.5",
            "set freq 915.5MHz",
            "set freq 915,5",
            "set freq",
            "set freq ",
            "get radio",
            "set freq 2147483648",
            "set freq 99999999999999999999",
            "set freq 3.5e9",
        ]),
    );
    // 6. set sf / cr.
    cli_session(
        &mut out,
        &mut n,
        "set sf and cr: atoi semantics and ranges",
        3,
        none,
        cl(&[
            "set sf 7",
            "set sf 12",
            "set sf 6",
            "set sf 13",
            "set sf 0",
            "set sf -7",
            "set sf abc",
            "set sf 7.9",
            "set sf  8",
            "set sf +9",
            "set sf 12abc",
            "set sf 10 ",
            "set sf ",
            "set sf",
            "get radio",
            "set cr 5",
            "set cr 8",
            "set cr 4",
            "set cr 9",
            "set cr x",
            "set cr 6.5",
            "set cr 07",
            "set cr 0x7",
            "set cr ",
            "get radio",
        ]),
    );
    // 7. set bw.
    cli_session(
        &mut out,
        &mut n,
        "set bw: index 0-5 or kHz 7-500, atoi-then-atof quirks, %.2f formatting",
        3,
        none,
        cl(&[
            "set bw 0",
            "set bw 1",
            "set bw 2",
            "set bw 3",
            "set bw 4",
            "set bw 5",
            "set bw 6",
            "set bw 7",
            "set bw 7.8",
            "set bw 10.4",
            "set bw 20.8",
            "set bw 31.25",
            "set bw 41.7",
            "set bw 62.5",
            "set bw 125",
            "set bw 250",
            "set bw 500",
            "set bw 500.1",
            "set bw 501",
            "set bw 6.99",
            "set bw 6.5",
            "set bw -1",
            "set bw -62.5",
            "set bw 2.9",
            "set bw 0.5",
            "set bw 3abc",
            "set bw abc",
            "set bw 1e2",
            "set bw nan",
            "set bw ",
            "set bw",
            "set bw 7.004",
            "set bw 7.005",
            "get radio",
        ]),
    );
    // 8. set meshtimesync.
    cli_session(
        &mut out,
        &mut n,
        "set meshtimesync and the get status text",
        4,
        none,
        vec![
            Step::Cli("get meshtimesync".into()),
            Step::Cli("set meshtimesync on".into()),
            Step::Cli("get meshtimesync".into()),
            Step::Now(65_000),
            Step::Cli("get meshtimesync".into()),
            Step::Tick,
            Step::Cli("get meshtimesync".into()),
            Step::Cli("set meshtimesync off".into()),
            Step::Cli("get meshtimesync".into()),
            Step::Cli("set meshtimesync ON".into()),
            Step::Cli("set meshtimesync 1".into()),
            Step::Cli("set meshtimesync ".into()),
            Step::Cli("set meshtimesync".into()),
            Step::Cli("set meshtimesync on ".into()),
            Step::Cli("get meshtimesync".into()),
        ],
    );
    // 9. WiFi and MQTT string settings.
    let long = |c: char, n: usize| c.to_string().repeat(n);
    let (l70, l200, l10) = (long('a', 70), long('h', 200), "ABCDEFGHIJ".to_string());
    let lines: Vec<String> = vec![
        "set wifi.ssid HomeNet".into(),
        "get wifi.ssid".into(),
        "set wifi.ssid My Net 5G".into(),
        "get wifi.ssid".into(),
        format!("set wifi.ssid {l70}"),
        "get wifi.ssid".into(),
        "set wifi.ssid ".into(),
        "get wifi.ssid".into(),
        "set wifi.psk correct horse".into(),
        "get wifi.psk".into(),
        format!("set wifi.psk {l70}"),
        "set wifi.psk ".into(),
        "set mqtt.host broker.example.org".into(),
        "get mqtt.host".into(),
        format!("set mqtt.host {l200}"),
        "get mqtt.host".into(),
        "set mqtt.host ".into(),
        "get mqtt.host".into(),
        "set mqtt.user alice".into(),
        "get mqtt.user".into(),
        format!("set mqtt.user {l70}"),
        "set mqtt.user ".into(),
        "get mqtt.user".into(),
        "set mqtt.password pa ss".into(),
        "get mqtt.password".into(),
        format!("set mqtt.password {l70}"),
        "set mqtt.password ".into(),
        "set mqtt.iata BUD".into(),
        "get mqtt.iata".into(),
        format!("set mqtt.iata {l10}"),
        "get mqtt.iata".into(),
        "set mqtt.iata ".into(),
        "get mqtt.iata".into(),
        "set mqtt.iata vie".into(),
        "set mqtt.iata A B".into(),
        "set wifi.ssid".into(),
        "set wifi.psk".into(),
        "set mqtt.host".into(),
        "set mqtt.iata".into(),
    ];
    cli_session(
        &mut out,
        &mut n,
        "wifi.ssid/psk, mqtt.host/user/password/iata: truncation to size-1, clearing, topic rebuild, reconnect counts",
        5,
        none,
        lines.into_iter().map(Step::Cli).collect(),
    );
    // 10. port and tls.
    cli_session(
        &mut out,
        &mut n,
        "mqtt.port and mqtt.tls: ranges and atoi semantics",
        5,
        none,
        cl(&[
            "set mqtt.port 1883",
            "get mqtt.port",
            "set mqtt.port 1",
            "set mqtt.port 65535",
            "set mqtt.port 0",
            "set mqtt.port 65536",
            "set mqtt.port -1",
            "set mqtt.port abc",
            "set mqtt.port 8883x",
            "set mqtt.port 70000",
            "set mqtt.port 1e3",
            "set mqtt.port  22",
            "set mqtt.port 22.9",
            "set mqtt.port ",
            "set mqtt.port",
            "get mqtt.port",
            "set mqtt.tls 0",
            "get mqtt.tls",
            "set mqtt.tls 1",
            "get mqtt.tls",
            "set mqtt.tls 2",
            "get mqtt.tls",
            "set mqtt.tls 255",
            "set mqtt.tls -1",
            "set mqtt.tls abc",
            "get mqtt.tls",
            "set mqtt.tls",
            "set mqtt.tls ",
            "set mqtt.ca begin",
            "set mqtt.ca clear",
            "get mqtt.ca",
        ]),
    );
    // 11. lat / lon.
    cli_session(
        &mut out,
        &mut n,
        "set lat/lon: ranges, %.6f formatting, truncation of double*1e6 toward zero, zero shown as (not set)",
        6,
        none,
        cl(&[
            "set lat 47.4979",
            "get lat",
            "set lon 19.0402",
            "get lon",
            "set lat 19.0402",
            "get lat",
            "set lon 47.4979",
            "get lon",
            "set lat -90",
            "set lat 90",
            "set lat 90.000001",
            "set lat -90.000001",
            "set lat 91",
            "set lat abc",
            "get lat",
            "set lat 0.1",
            "get lat",
            "set lat 0.7",
            "get lat",
            "set lat 0.29",
            "get lat",
            "set lat 33.33",
            "get lat",
            "set lat -33.33",
            "get lat",
            "set lat 1e-7",
            "get lat",
            "set lat -1e-7",
            "get lat",
            "set lat 0.000001",
            "get lat",
            "set lat 0.0000019",
            "get lat",
            "set lat 47.4979999",
            "get lat",
            "set lat 0",
            "get lat",
            "set lat -0.0",
            "get lat",
            "set lon -180",
            "set lon 180",
            "set lon 180.000001",
            "set lon -180.1",
            "set lon 181",
            "set lon 179.999999",
            "get lon",
            "set lon 120.001",
            "get lon",
            "set lon 0",
            "get lon",
            "set lat inf",
            "set lon -inf",
            "set lat 12.3456789",
            "get lat",
            "set lon -12.3456785",
            "get lon",
            "set lat",
            "set lat ",
            "set lon ",
        ]),
    );
    // 12. long lines (reply truncation at 255 bytes).
    let k300 = "k".repeat(300);
    cli_session(
        &mut out,
        &mut n,
        "reply truncation: the 256-byte reply buffer",
        6,
        none,
        vec![
            Step::Cli(format!("get {k300}")),
            Step::Cli(format!("set {k300} v")),
            Step::Cli(format!("bogus {k300}")),
            Step::Cli(format!("get {}", "k".repeat(240))),
            Step::Cli(format!("get {}", "k".repeat(241))),
            Step::Cli(format!("get {}", "k".repeat(242))),
            Step::Cli(format!("set name {k300}")),
            Step::Cli(format!("set wifi.ssid {k300}")),
        ],
    );
    // 13. publishStatus and the self-advert in a session.
    cli_session(
        &mut out,
        &mut n,
        "publishStatus gate, uptime, radio text after set, self-advert after set name/lat/lon",
        7,
        |c| {
            c.mqtt_up = 0;
            c.noise_floor = -101;
            c.recv_errors = 9;
        },
        vec![
            Step::Status,
            Step::Mqtt(true),
            Step::Now(65_000),
            Step::Status,
            Step::Cli("set freq 915.125".into()),
            Step::Cli("set bw 3".into()),
            Step::Cli("set sf 9".into()),
            Step::Cli("set cr 7".into()),
            Step::Status,
            Step::Advert,
            Step::Cli("set lat 47.4979".into()),
            Step::Advert,
            Step::Cli("set lon 19.0402".into()),
            Step::Advert,
            Step::Cli("set name Hilltop \"North\"".into()),
            Step::Advert,
            Step::Cli("set mqtt.iata BUD".into()),
            Step::Status,
            Step::Now(100_000),
            Step::Status,
        ],
    );
    // 14. Time-sync harvest: signed adverts heard (verified, fed to MeshTimeSync), consensus text, the tick
    // that steps the RTC. Six senders (quorum 6), each heard twice an hour apart with a clock 20 minutes ahead.
    {
        let rtc = 1_800_000_000u32;
        let senders: Vec<([u8; 32], [u8; 64])> = (0..6u8)
            .map(|i| Oracle::Zephcore.keypair(&[0x40 + i; 32]))
            .collect();
        let advert = |i: usize, ts: u32, tamper: bool| -> Vec<u8> {
            let (pubk, prv) = &senders[i];
            let mut app = vec![0x81u8];
            app.extend_from_slice(format!("S{i}").as_bytes());
            let mut msg = pubk.to_vec();
            msg.extend_from_slice(&ts.to_le_bytes());
            msg.extend_from_slice(&app);
            let sig = Oracle::Zephcore.sign(prv, pubk, &msg);
            let mut payload = pubk.to_vec();
            payload.extend_from_slice(&ts.to_le_bytes());
            payload.extend_from_slice(&sig);
            if tamper {
                app[1] ^= 0x20;
            }
            payload.extend_from_slice(&app);
            frame(0x11, None, 0, &[], &payload)
        };
        let mut steps = vec![Step::Cli("set meshtimesync on".into()), Step::Now(10_000)];
        for i in 0..6 {
            steps.push(Step::Rx(advert(i, rtc + 1200 + 5 + i as u32, false)));
        }
        steps.push(Step::Rx(advert(0, rtc + 1200 + 6, true)));
        steps.push(Step::Cli("get meshtimesync".into()));
        steps.push(Step::Now(3_700_000));
        for i in 0..6 {
            steps.push(Step::Rx(advert(i, rtc + 3700 + 1200 + i as u32, false)));
        }
        steps.push(Step::Cli("get meshtimesync".into()));
        steps.push(Step::Status);
        steps.push(Step::Tick); // the first call only arms the pacing timer
        steps.push(Step::Status);
        steps.push(Step::Now(4_700_000));
        steps.push(Step::Tick);
        steps.push(Step::Cli("get meshtimesync".into()));
        steps.push(Step::Status);
        cli_session(
            &mut out,
            &mut n,
            "time-sync: signed adverts are harvested (a bad signature is not), the first tick arms the pacer, the second steps the RTC",
            9,
            |c| {
                c.mqtt_up = 1;
            },
            steps,
        );
    }
    out
}

// ------------------------------------------------------------------------------------------------
// console.json

/// Description of `console.json`.
pub const CONSOLE_DESC: &str = "ZephCore main_observer.cpp console: print_banner bytes, process_cli_rx echo/dispatch/reply framing, reboot and erase";

/// Generates `console.json` cases.
pub fn console_cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut n = 0;
    // Banner under several states.
    type B = (&'static str, bool, bool, Option<&'static str>, u8);
    let banners: [B; 6] = [
        ("fresh node: nothing configured", false, false, None, 1),
        ("wifi up, mqtt down", true, false, Some("full"), 2),
        ("both up", true, true, Some("full"), 3),
        ("both down, configured", false, false, Some("full"), 4),
        ("long values", true, true, Some("long"), 5),
        ("named node", false, true, Some("named"), 6),
    ];
    for (note, wifi, mqtt, creds_kind, seed) in banners {
        let (mut cfg, pubk) = base_config(seed);
        cfg.wifi_up = i32::from(wifi);
        cfg.mqtt_up = i32::from(mqtt);
        if let Some(k) = creds_kind {
            let img = match k {
                "long" => creds_build(
                    &[b's'; 63],
                    b"p",
                    &[b'h'; 127],
                    8883,
                    1,
                    b"u",
                    b"w",
                    b"ABCDEFG",
                    0,
                    0,
                ),
                _ => creds_build(
                    b"HomeNet",
                    b"p",
                    b"broker.example.org",
                    8883,
                    1,
                    b"u",
                    b"w",
                    b"BUD",
                    0,
                    0,
                ),
            };
            cfg.creds_present = 1;
            cfg.creds = img;
        }
        cfg.prefs_present = 1;
        cfg.prefs_name = name32(if creds_kind == Some("named") {
            "Hilltop"
        } else {
            "Observer-AABBCCDD"
        });
        cfg.prefs_freq = 869.618;
        cfg.prefs_bw = 62.5;
        cfg.prefs_sf = 7;
        cfg.prefs_cr = 5;
        cfg.prefs_tx_power_dbm = if seed == 5 { -9 } else { 0 };
        let mut obs = Observer::new(&cfg);
        let b = obs.banner();
        drop(obs);
        push(
            &mut out,
            &mut n,
            "observer/console",
            "banner",
            json!({
                "self_prv_pub": hex(&cfg.self_prv_pub), "pubkey": hex(&pubk), "wifi_connected": wifi, "mqtt_connected": mqtt,
                "creds": (cfg.creds_present != 0).then(|| hex(&cfg.creds)),
                "name": txt(&cfg.prefs_name[..cfg.prefs_name.iter().position(|&c| c == 0).unwrap_or(32)]),
                "freq": cfg.prefs_freq, "bw": cfg.prefs_bw, "sf": cfg.prefs_sf, "cr": cfg.prefs_cr,
                "tx_power_dbm": cfg.prefs_tx_power_dbm,
            }),
            json!({"bytes": hex(&b), "text": txt(&b)}),
            Some(note),
        );
    }
    // Console transcripts. Each is one session: chunks of bytes fed to process_cli_rx in order.
    let long300 = "x".repeat(300);
    let sessions: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("get name", vec![b"get name\r".to_vec()]),
        ("LF terminator", vec![b"get role\n".to_vec()]),
        (
            "CRLF: the LF is an empty line",
            vec![b"get role\r\n".to_vec()],
        ),
        ("empty line", vec![b"\r".to_vec()]),
        (
            "two empty lines then a command",
            vec![b"\r\rget role\r".to_vec()],
        ),
        ("help prints the banner", vec![b"help\r".to_vec()]),
        (
            "two commands in one chunk",
            vec![b"get role\rget name\r".to_vec()],
        ),
        (
            "command split over chunks",
            vec![b"get na".to_vec(), b"me\r".to_vec()],
        ),
        ("unknown command", vec![b"frobnicate\r".to_vec()]),
        ("reboot", vec![b"reboot\r".to_vec()]),
        ("erase", vec![b"erase\r".to_vec()]),
        (
            "reboot with trailing space is not reboot",
            vec![b"reboot \r".to_vec()],
        ),
        ("Reboot is not reboot", vec![b"Reboot\r".to_vec()]),
        (
            "backspace 0x7F edits the line",
            vec![b"get nam\x7fme\r".to_vec()],
        ),
        (
            "backspace 0x08 edits the line",
            vec![b"get namx\x08e\r".to_vec()],
        ),
        (
            "backspace on an empty line is silent",
            vec![b"\x7f\x08get role\r".to_vec()],
        ),
        (
            "backspace everything then enter",
            vec![b"abc\x7f\x7f\x7f\r".to_vec()],
        ),
        (
            "set wifi.psk is echoed in clear, reply is ***",
            vec![b"set wifi.psk hunter2\r".to_vec()],
        ),
        (
            "set name with a UTF-8 name",
            vec![
                "set name caf\u{e9}\r".as_bytes().to_vec(),
                b"get name\r".to_vec(),
            ],
        ),
        (
            "control bytes are echoed and kept",
            vec![b"set name a\x01b\r".to_vec(), b"get name\r".to_vec()],
        ),
        (
            "tab and escape",
            vec![b"get\tname\r".to_vec(), b"\x1b[A\r".to_vec()],
        ),
        (
            "line of 300 bytes: the buffer keeps 255, the rest is dropped (not echoed)",
            vec![format!("{long300}\r").into_bytes()],
        ),
        (
            "line of exactly 255 bytes",
            vec![format!("{}\r", "y".repeat(255)).into_bytes()],
        ),
        (
            "line of 254 bytes",
            vec![format!("{}\r", "y".repeat(254)).into_bytes()],
        ),
        (
            "get with a 250-byte key",
            vec![format!("get {}\r", "k".repeat(250)).into_bytes()],
        ),
        ("NUL byte in the line", vec![b"get role\0x\r".to_vec()]),
        (
            "set mqtt.iata then get",
            vec![b"set mqtt.iata SEA\r".to_vec(), b"get mqtt.iata\r".to_vec()],
        ),
        ("set freq range error", vec![b"set freq 5\r".to_vec()]),
        (
            "typed text left pending at the end of the input",
            vec![b"get na".to_vec()],
        ),
        (
            "reboot then more input",
            vec![b"reboot\rget role\r".to_vec()],
        ),
    ];
    for (note, chunks) in sessions {
        let (mut cfg, pubk) = base_config(8);
        cfg.wifi_up = 1;
        cfg.mqtt_up = 0;
        cfg.prefs_present = 1;
        cfg.prefs_name = name32("Observer-AABBCCDD");
        cfg.prefs_freq = 869.618;
        cfg.prefs_bw = 62.5;
        cfg.prefs_sf = 7;
        cfg.prefs_cr = 5;
        let mut obs = Observer::new(&cfg);
        let mut outs = Vec::new();
        for c in &chunks {
            outs.push(json!(hex(&obs.console(c))));
        }
        let ctr = obs.counters();
        drop(obs);
        push(
            &mut out,
            &mut n,
            "observer/console",
            "console",
            json!({
                "self_prv_pub": hex(&cfg.self_prv_pub), "pubkey": hex(&pubk), "wifi_connected": true, "mqtt_connected": false,
                "name": "Observer-AABBCCDD", "freq": 869.618, "bw": 62.5, "sf": 7, "cr": 5,
                "chunks": chunks.iter().map(|c| json!(hex(c))).collect::<Vec<_>>(),
            }),
            json!({
                "output": outs,
                "counters": {"prefs_saves": ctr[0], "creds_saves": ctr[1], "wifi_reconnects": ctr[2], "mqtt_reconnects": ctr[3],
                              "radio_reconfigures": ctr[4], "reboot_scheduled": ctr[5], "fs_format": ctr[6]},
            }),
            Some(note),
        );
    }
    out
}

/// The observer suites: `(file name under vectors/, contents)`.
pub fn suites(meta: &Meta) -> Vec<(&'static str, String)> {
    vec![
        (
            "observer/packet_json.json",
            meta.render_with(
                "observer_packet_json",
                PACKET_JSON_DESC,
                &packet_json_cases(),
                &SOURCES,
            ),
        ),
        (
            "observer/status_json.json",
            meta.render_with(
                "observer_status_json",
                STATUS_JSON_DESC,
                &status_json_cases(),
                &SOURCES,
            ),
        ),
        (
            "observer/creds.json",
            meta.render_with("observer_creds", CREDS_DESC, &creds_cases(), &SOURCES),
        ),
        (
            "observer/rx.json",
            meta.render_with("observer_rx", RX_DESC, &rx_cases(), &SOURCES),
        ),
        (
            "observer/advert.json",
            meta.render_with("observer_advert", ADVERT_DESC, &advert_cases(), &SOURCES),
        ),
        (
            "observer/cli.json",
            meta.render_with("observer_cli", CLI_DESC, &cli_cases(), &SOURCES),
        ),
        (
            "observer/console.json",
            meta.render_with("observer_console", CONSOLE_DESC, &console_cases(), &SOURCES),
        ),
    ]
}

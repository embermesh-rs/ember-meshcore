//! ZephCore companion suite: `app/CompanionMesh.cpp` (+ `VContact.cpp`, `helpers/BaseChatMesh.cpp`,
//! `MeshTimeSync.cpp`, the companion build of `CommonCLI.cpp`) through
//! `oracle/src/companion_harness.cpp`: request/response transcripts of the MeshCore app protocol.
//!
//! A case is one session: a companion booted from a fixed store (identity, optional contacts3
//! records and adv_blobs), then scripted steps at fixed milliseconds: app frames, radio frames
//! (built by ZephCore peer nodes through `mcx_zc_peer_packet`), connects and disconnects. For every
//! step the oracle records the frames written to the app, the frames started on the radio and the
//! harness effects, from that step's millisecond up to the next step's.
//!
//! Where a later input depends on an earlier output (the ACK for a sent message, the response to a
//! request tag), the generator runs the session prefix first, reads the value from the oracle's
//! frames and builds the next input from it. Every value in the file still comes from the C++.

use super::{Rng, Sources, emit, hex};
use crate::ffi::Oracle;
use crate::ffi_p3::{
    CompConfig, CompStep, CompStepKind, PeerKind, PeerReq, zc_companion_session, zc_peer_packet,
};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "ZephCore companion (MeshCore app protocol): per scripted session, the frames written to the app and started on the radio after each app frame, radio frame, connect or disconnect";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/app/CompanionMesh.cpp",
        "zephcore/app/CompanionMesh.h",
        "zephcore/app/CompanionProtocol.h",
        "zephcore/app/VContact.cpp",
        "zephcore/helpers/BaseChatMesh.cpp",
        "zephcore/helpers/BaseChatMesh.h",
        "zephcore/helpers/MeshTimeSync.cpp",
        "zephcore/helpers/CommonCLI.cpp",
        "zephcore/helpers/NodePrefs.h",
        "zephcore/helpers/OffgridPolicy.h",
        "zephcore/src/main_companion.cpp",
        "zephcore/src/Mesh.cpp",
        "zephcore/src/Dispatcher.cpp",
        "zephcore/src/StaticPoolPacketManager.cpp",
        "zephcore/adapters/datastore/ZephyrDataStore.cpp",
    ],
    up_project: None,
    zc_project: Some(
        "ZephCore app/CompanionMesh.cpp + VContact.cpp + helpers/BaseChatMesh.cpp + MeshTimeSync.cpp + CommonCLI.cpp (companion) over oracle/ccshim + oracle/cshim; in-memory ZephyrDataStore; board XIAO nRF52840 (no GNSS, no env sensors, battery 3987 mV, MCU 23.5 C); version 1.18.2-zephcore, build date 2026 Nov 24, build epoch 1795478400",
    ),
};

/// RTC at `T_START` (UNIX seconds; after the build epoch, so the clock counts as valid).
pub const RTC_BASE: u32 = 1_800_000_000;
/// First scripted millisecond (boot).
pub const T_START: u32 = 1000;
/// Milliseconds between steps.
pub const GAP: u32 = 400;
/// Milliseconds run after the last step.
pub const TAIL: u32 = 1500;
/// Airtime model `20 + 1 * len` ms.
pub const AIR_BASE: u32 = 20;
/// Airtime per byte.
pub const AIR_PER_BYTE: u32 = 1;

// ---- companion protocol opcodes (app/CompanionProtocol.h) --------------------------------------
const CMD_APP_START: u8 = 0x01;
const CMD_SEND_TXT_MSG: u8 = 0x02;
const CMD_SEND_CHANNEL_TXT_MSG: u8 = 0x03;
const CMD_GET_CONTACTS: u8 = 0x04;
const CMD_GET_DEVICE_TIME: u8 = 0x05;
const CMD_SET_DEVICE_TIME: u8 = 0x06;
const CMD_SEND_SELF_ADVERT: u8 = 0x07;
const CMD_SET_ADVERT_NAME: u8 = 0x08;
const CMD_ADD_UPDATE_CONTACT: u8 = 0x09;
const CMD_SYNC_NEXT_MESSAGE: u8 = 0x0A;
const CMD_SET_RADIO_PARAMS: u8 = 0x0B;
const CMD_SET_RADIO_TX_POWER: u8 = 0x0C;
const CMD_RESET_PATH: u8 = 0x0D;
const CMD_SET_ADVERT_LATLON: u8 = 0x0E;
const CMD_REMOVE_CONTACT: u8 = 0x0F;
const CMD_SHARE_CONTACT: u8 = 0x10;
const CMD_EXPORT_CONTACT: u8 = 0x11;
const CMD_IMPORT_CONTACT: u8 = 0x12;
const CMD_GET_BATT_AND_STORAGE: u8 = 0x14;
const CMD_SET_TUNING_PARAMS: u8 = 0x15;
const CMD_DEVICE_QUERY: u8 = 0x16;
const CMD_EXPORT_PRIVATE_KEY: u8 = 0x17;
const CMD_IMPORT_PRIVATE_KEY: u8 = 0x18;
const CMD_SEND_RAW_DATA: u8 = 0x19;
const CMD_SEND_LOGIN: u8 = 0x1A;
const CMD_SEND_STATUS_REQ: u8 = 0x1B;
const CMD_HAS_CONNECTION: u8 = 0x1C;
const CMD_LOGOUT: u8 = 0x1D;
const CMD_GET_CONTACT_BY_KEY: u8 = 0x1E;
const CMD_GET_CHANNEL: u8 = 0x1F;
const CMD_SET_CHANNEL: u8 = 0x20;
const CMD_SIGN_START: u8 = 0x21;
const CMD_SIGN_DATA: u8 = 0x22;
const CMD_SIGN_FINISH: u8 = 0x23;
const CMD_SEND_TRACE_PATH: u8 = 0x24;
const CMD_SET_DEVICE_PIN: u8 = 0x25;
const CMD_SET_OTHER_PARAMS: u8 = 0x26;
const CMD_SEND_TELEMETRY_REQ: u8 = 0x27;
const CMD_GET_CUSTOM_VARS: u8 = 0x28;
const CMD_SET_CUSTOM_VAR: u8 = 0x29;
const CMD_GET_ADVERT_PATH: u8 = 0x2A;
const CMD_GET_TUNING_PARAMS: u8 = 0x2B;
const CMD_SEND_BINARY_REQ: u8 = 0x32;
const CMD_SEND_PATH_DISCOVERY_REQ: u8 = 0x34;
const CMD_SEND_CONTROL_DATA: u8 = 0x37;
const CMD_SEND_ANON_REQ: u8 = 0x39;
const CMD_SEND_CHANNEL_DATA: u8 = 0x3E;
const CMD_SEND_RAW_PACKET: u8 = 0x41;
const CMD_SET_FLOOD_SCOPE_KEY: u8 = 0x36;
const CMD_GET_STATS: u8 = 0x38;
const CMD_SET_AUTOADD_CONFIG: u8 = 0x3A;
const CMD_GET_AUTOADD_CONFIG: u8 = 0x3B;
const CMD_GET_ALLOWED_REPEAT_FREQ: u8 = 0x3C;
const CMD_SET_PATH_HASH_MODE: u8 = 0x3D;
const CMD_SET_DEFAULT_FLOOD_SCOPE: u8 = 0x3F;
const CMD_GET_DEFAULT_FLOOD_SCOPE: u8 = 0x40;
const CMD_RUN_CLI_COMMAND: u8 = 0x42;

/// Every opcode ZephCore dispatches, plus unknown ones (`ERR_UNSUPPORTED`).
const ALL_OPCODES: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x31, 0x32, 0x33,
    0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43,
    0x7F, 0x80, 0xFF,
];

// Payload types and text types.
const PAYLOAD_TYPE_RESPONSE: u8 = 0x01;
const PAYLOAD_TYPE_TXT_MSG: u8 = 0x02;
const PAYLOAD_TYPE_GRP_TXT: u8 = 0x05;
const TXT_TYPE_PLAIN: u8 = 0;
const TXT_TYPE_CLI_DATA: u8 = 1;
const TXT_TYPE_SIGNED_PLAIN: u8 = 2;
const TXT_TYPE_CLI_COMMAND: u8 = 3;

/// The Public channel PSK.
const PUBLIC_PSK: [u8; 16] = [
    0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
];

fn keypair(seed: u8) -> [u8; 96] {
    let (pubk, prv) = Oracle::Zephcore.keypair(&[seed; 32]);
    let mut b = [0u8; 96];
    b[..64].copy_from_slice(&prv);
    b[64..].copy_from_slice(&pubk);
    b
}

/// The companion's identity.
pub fn identity() -> [u8; 96] {
    keypair(0x61)
}

fn pub_of(id: &[u8; 96]) -> [u8; 32] {
    id[64..].try_into().unwrap()
}

/// A peer of the fixture.
struct Peer {
    id: [u8; 96],
    name: &'static str,
    kind: u8,
}

impl Peer {
    fn pk(&self) -> [u8; 32] {
        pub_of(&self.id)
    }
}

/// Alice (chat), Rpt1 (repeater), Carol (chat, only in the boot store), Dave (chat, never a contact).
fn peers() -> [Peer; 4] {
    [
        Peer {
            id: keypair(0x71),
            name: "Alice",
            kind: 1,
        },
        Peer {
            id: keypair(0x72),
            name: "Rpt1",
            kind: 2,
        },
        Peer {
            id: keypair(0x73),
            name: "Carol",
            kind: 1,
        },
        Peer {
            id: keypair(0x74),
            name: "Dave",
            kind: 1,
        },
    ]
}

fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

fn name32(s: &str) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..s.len()].copy_from_slice(s.as_bytes());
    b
}

fn cmd(op: u8, rest: &[u8]) -> Vec<u8> {
    let mut v = vec![op];
    v.extend_from_slice(rest);
    v
}

/// `CMD_ADD_UPDATE_CONTACT`: pub, type, flags, out_path_len, path[64], name[32], last_advert, then
/// optional lat, lon (`with_gps`) and lastmod.
#[allow(clippy::too_many_arguments)]
fn add_contact(
    pk: &[u8; 32],
    kind: u8,
    flags: u8,
    out_path_len: u8,
    path: &[u8],
    name: &str,
    last_advert: u32,
    gps: Option<(i32, i32)>,
    lastmod: Option<u32>,
) -> Vec<u8> {
    let mut v = vec![CMD_ADD_UPDATE_CONTACT];
    v.extend_from_slice(pk);
    v.extend_from_slice(&[kind, flags, out_path_len]);
    let mut p = [0u8; 64];
    p[..path.len()].copy_from_slice(path);
    v.extend_from_slice(&p);
    v.extend_from_slice(&name32(name));
    v.extend_from_slice(&le32(last_advert));
    if let Some((lat, lon)) = gps {
        v.extend_from_slice(&lat.to_le_bytes());
        v.extend_from_slice(&lon.to_le_bytes());
        if let Some(m) = lastmod {
            v.extend_from_slice(&le32(m));
        }
    }
    v
}

/// `CMD_SEND_TXT_MSG`.
fn send_txt(txt_type: u8, attempt: u8, ts: u32, pk: &[u8; 32], text: &[u8]) -> Vec<u8> {
    let mut v = vec![CMD_SEND_TXT_MSG, txt_type, attempt];
    v.extend_from_slice(&le32(ts));
    v.extend_from_slice(&pk[..6]);
    v.extend_from_slice(text);
    v
}

/// A contacts3 record (152 bytes, ZephyrDataStore.cpp `contact_to_record`).
fn contact_record(
    p: &Peer,
    flags: u8,
    out_path_len: u8,
    last_advert: u32,
    lastmod: u32,
) -> [u8; 152] {
    let mut r = Vec::with_capacity(152);
    r.extend_from_slice(&p.pk());
    r.extend_from_slice(&name32(p.name));
    r.extend_from_slice(&[p.kind, flags, 0]);
    r.extend_from_slice(&le32(0)); // sync_since
    r.push(out_path_len);
    r.extend_from_slice(&le32(last_advert));
    r.extend_from_slice(&[0u8; 64]);
    r.extend_from_slice(&le32(lastmod));
    r.extend_from_slice(&0i32.to_le_bytes());
    r.extend_from_slice(&0i32.to_le_bytes());
    r.try_into().unwrap()
}

/// Advert app data: flags (type | name) then the name.
fn advert_app_data(p: &Peer) -> Vec<u8> {
    let mut v = vec![p.kind | 0x80];
    v.extend_from_slice(p.name.as_bytes());
    v
}

fn base_req(kind: PeerKind, p: &Peer, dest: &[u8; 32]) -> PeerReq {
    PeerReq {
        kind,
        peer_prv_pub: p.id,
        dest_pub: *dest,
        channel_secret: [0; 16],
        ty: 0,
        data: Vec::new(),
        path: Vec::new(),
        path_len: 0,
        ack: 0,
        rtc: RTC_BASE - 100,
        flood_hops: None,
    }
}

/// The peer's signed advert, flooded with `hops` hops taken.
fn peer_advert(p: &Peer, ts: u32, hops: u8) -> Vec<u8> {
    let mut r = base_req(PeerKind::Advert, p, &[0; 32]);
    r.data = advert_app_data(p);
    r.rtc = ts;
    r.flood_hops = Some(hops);
    zc_peer_packet(&r)
}

/// A datagram from `p` to `dest` (encrypted with their shared secret).
fn peer_datagram(
    p: &Peer,
    dest: &[u8; 32],
    ty: u8,
    plain: &[u8],
    flood_hops: Option<u8>,
) -> Vec<u8> {
    let mut r = base_req(PeerKind::Datagram, p, dest);
    r.ty = ty;
    r.data = plain.to_vec();
    r.flood_hops = flood_hops;
    zc_peer_packet(&r)
}

/// A TXT_MSG datagram: ts, (txt_type << 2) | attempt, text.
fn peer_txt(
    p: &Peer,
    dest: &[u8; 32],
    ts: u32,
    txt_type: u8,
    text: &str,
    flood: Option<u8>,
) -> Vec<u8> {
    let mut pl = le32(ts).to_vec();
    pl.push(txt_type << 2);
    pl.extend_from_slice(text.as_bytes());
    peer_datagram(p, dest, PAYLOAD_TYPE_TXT_MSG, &pl, flood)
}

/// A GRP_TXT on a 16-byte-secret channel: ts, flags 0, "<name>: <text>".
fn peer_channel_txt(p: &Peer, secret: &[u8; 16], ts: u32, text: &str, hops: u8) -> Vec<u8> {
    let mut r = base_req(PeerKind::Group, p, &[0; 32]);
    let mut pl = le32(ts).to_vec();
    pl.push(TXT_TYPE_PLAIN << 2);
    pl.extend_from_slice(format!("{}: {}", p.name, text).as_bytes());
    r.ty = PAYLOAD_TYPE_GRP_TXT;
    r.data = pl;
    r.channel_secret = *secret;
    r.flood_hops = Some(hops);
    zc_peer_packet(&r)
}

/// A direct (zero-hop) ACK for `crc`.
fn peer_ack(p: &Peer, crc: u32) -> Vec<u8> {
    let mut r = base_req(PeerKind::Ack, p, &[0; 32]);
    r.ack = crc;
    zc_peer_packet(&r)
}

/// A scripted session under construction.
struct Session {
    label: &'static str,
    note: &'static str,
    cfg: CompConfig,
    steps: Vec<CompStep>,
    t: u32,
    /// Milliseconds before the next step.
    gap: u32,
}

impl Session {
    fn new(label: &'static str, note: &'static str) -> Self {
        let mut g = Rng(0xC0FF_EE00 ^ label.len() as u64);
        Self {
            label,
            note,
            cfg: CompConfig {
                self_prv_pub: identity(),
                rtc_base: RTC_BASE,
                t_start: T_START,
                t_end: T_START,
                airtime_base_ms: AIR_BASE,
                airtime_per_byte_ms: AIR_PER_BYTE,
                rng: g.bytes(512),
                connected: true,
                vcontact: false,
                boot_contacts: Vec::new(),
                boot_blobs: Vec::new(),
            },
            steps: Vec::new(),
            t: T_START,
            gap: GAP,
        }
    }

    fn push(&mut self, kind: CompStepKind, data: Vec<u8>, snr: f32, rssi: f32) -> usize {
        self.t += self.gap;
        self.steps.push(CompStep {
            t: self.t,
            kind,
            data,
            snr,
            rssi,
        });
        self.steps.len() - 1
    }

    fn app(&mut self, frame: Vec<u8>) -> usize {
        self.push(CompStepKind::App, frame, 0.0, 0.0)
    }

    /// An app frame in the same millisecond as the previous step.
    fn app_same_ms(&mut self, frame: Vec<u8>) -> usize {
        self.steps.push(CompStep {
            t: self.t,
            kind: CompStepKind::App,
            data: frame,
            snr: 0.0,
            rssi: 0.0,
        });
        self.steps.len() - 1
    }

    fn rx(&mut self, frame: Vec<u8>) -> usize {
        // SNR 7.25 dB, RSSI -91 dBm (exact in f32).
        self.push(CompStepKind::Rx, frame, 7.25, -91.0)
    }

    fn connect(&mut self) -> usize {
        self.push(CompStepKind::Connect, Vec::new(), 0.0, 0.0)
    }

    fn disconnect(&mut self) -> usize {
        self.push(CompStepKind::Disconnect, Vec::new(), 0.0, 0.0)
    }

    fn wait(&mut self, ms: u32) {
        self.t += ms;
    }

    /// Runs the oracle on the steps so far: `[boot, step 0, step 1, ...]`.
    fn run(&mut self) -> Vec<Value> {
        self.cfg.t_end = self.t + TAIL;
        zc_companion_session(&self.cfg, &self.steps)
    }

    /// The app frames of step `i` (oracle output index `i + 1`).
    fn frames(out: &[Value], i: usize) -> Vec<Vec<u8>> {
        out[i + 1]["app"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| super::unhex(v.as_str().unwrap()))
            .collect()
    }

    /// The first app frame of step `i` starting with `code`.
    fn frame(&mut self, i: usize, code: u8) -> Vec<u8> {
        let out = self.run();
        Self::frames(&out, i)
            .into_iter()
            .find(|f| f.first() == Some(&code))
            .unwrap_or_else(|| panic!("{}: step {i} wrote no 0x{code:02x} frame", self.label))
    }

    fn case(mut self, out: &mut Vec<Value>) {
        let res = self.run();
        let steps: Vec<Value> = self
            .steps
            .iter()
            .map(|s| {
                let ev = match s.kind {
                    CompStepKind::App => "app",
                    CompStepKind::Rx => "rx",
                    CompStepKind::Connect => "connect",
                    CompStepKind::Disconnect => "disconnect",
                };
                let mut m = json!({"t": s.t, "ev": ev});
                if matches!(s.kind, CompStepKind::App | CompStepKind::Rx) {
                    m["frame"] = json!(hex(&s.data));
                }
                if s.kind == CompStepKind::Rx {
                    m["snr"] = json!(s.snr);
                    m["rssi"] = json!(s.rssi);
                }
                m
            })
            .collect();
        let c = &self.cfg;
        emit(
            out,
            &format!("companion/session/{}", self.label),
            "companion_session",
            json!({
                "self_prv": hex(&c.self_prv_pub[..64]), "self_pub": hex(&c.self_prv_pub[64..]),
                "rtc_base": c.rtc_base, "t_start": c.t_start, "t_end": c.t_end,
                "airtime_base_ms": c.airtime_base_ms, "airtime_per_byte_ms": c.airtime_per_byte_ms,
                "rng": hex(&c.rng), "connected": c.connected, "vcontact": c.vcontact,
                "boot_contacts": c.boot_contacts.iter().map(|r| hex(r)).collect::<Vec<_>>(),
                "boot_blobs": c.boot_blobs.iter().map(|b| hex(b)).collect::<Vec<_>>(),
                "steps": steps,
            }),
            None,
            Some(json!({"boot": res[0], "results": &res[1..]})),
            Some(self.note),
        );
    }
}

fn s_info() -> Session {
    let mut s = Session::new(
        "info",
        "device/self info, time, battery, tuning, other params, radio, custom vars, stats, PIN, autoadd, scope",
    );
    s.app(vec![CMD_DEVICE_QUERY]);
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(cmd(CMD_APP_START, &[3, 0, 0, 0, 0, 0]));
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_GET_DEVICE_TIME]);
    s.app(cmd(CMD_SET_DEVICE_TIME, &le32(RTC_BASE - 50)));
    s.app(cmd(CMD_SET_DEVICE_TIME, &le32(RTC_BASE + 3600)[..3]));
    s.app(cmd(CMD_SET_DEVICE_TIME, &le32(RTC_BASE + 3600)));
    s.app(vec![CMD_GET_DEVICE_TIME]);
    s.app(vec![CMD_GET_BATT_AND_STORAGE]);
    s.app(vec![CMD_GET_TUNING_PARAMS]);
    s.app(cmd(CMD_SET_TUNING_PARAMS, &le32(1234)));
    let mut t = le32(2500).to_vec();
    t.extend_from_slice(&le32(1500));
    s.app(cmd(CMD_SET_TUNING_PARAMS, &t));
    s.app(vec![CMD_GET_TUNING_PARAMS]);
    // f32 round trip: 251/1000 * 1000 = 250.99998 -> 250; 1009 -> 1008.
    let mut t = le32(251).to_vec();
    t.extend_from_slice(&le32(1009));
    s.app(cmd(CMD_SET_TUNING_PARAMS, &t));
    s.app(vec![CMD_GET_TUNING_PARAMS]);
    s.app(vec![CMD_SET_OTHER_PARAMS]);
    s.app(cmd(CMD_SET_OTHER_PARAMS, &[1]));
    s.app(cmd(CMD_SET_OTHER_PARAMS, &[0, 0x25]));
    s.app(cmd(CMD_SET_OTHER_PARAMS, &[0, 0x25, 1]));
    s.app(cmd(CMD_SET_OTHER_PARAMS, &[1, 0x3f, 2, 2]));
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    // Radio: short, out of range, repeat off-grid refused, valid (several f32 conversions).
    s.app(cmd(CMD_SET_RADIO_PARAMS, &[0; 9]));
    for (f, bw, sf, cr, rep) in [
        (869_525u32, 250_000u32, 11u8, 5u8, None),
        (915_000, 125_000, 9, 7, None),
        (433_175, 62_500, 12, 8, None),
        (869_618, 250_000, 10, 5, Some(1u8)),
        (100_000, 250_000, 11, 5, None),
        (869_525, 250_000, 4, 5, None),
        (869_525, 250_000, 11, 9, None),
        (869_525, 1_000, 11, 5, None),
        (906_875, 250_000, 11, 5, Some(1)),
        (869_525, 250_000, 11, 5, Some(0)),
    ] {
        let mut v = le32(f).to_vec();
        v.extend_from_slice(&le32(bw));
        v.extend_from_slice(&[sf, cr]);
        if let Some(r) = rep {
            v.push(r);
        }
        s.app(cmd(CMD_SET_RADIO_PARAMS, &v));
        s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
        s.app(vec![CMD_DEVICE_QUERY, 3]);
    }
    s.app(vec![CMD_SET_RADIO_TX_POWER]);
    for p in [-10i8, -9, 0, 22, 23, 14] {
        s.app(cmd(CMD_SET_RADIO_TX_POWER, &[p as u8]));
    }
    s.app(vec![CMD_SET_ADVERT_NAME]);
    s.app(cmd(CMD_SET_ADVERT_NAME, b"Node \xc3\xa9 1"));
    s.app(cmd(
        CMD_SET_ADVERT_NAME,
        b"A very long node name that is over thirty-two bytes",
    ));
    s.app(cmd(CMD_SET_ADVERT_LATLON, &[0; 7]));
    let ll = |lat: i32, lon: i32| {
        let mut v = lat.to_le_bytes().to_vec();
        v.extend_from_slice(&lon.to_le_bytes());
        v
    };
    s.app(cmd(CMD_SET_ADVERT_LATLON, &ll(90_000_001, 0)));
    s.app(cmd(CMD_SET_ADVERT_LATLON, &ll(0, -180_000_001)));
    s.app(cmd(CMD_SET_ADVERT_LATLON, &ll(-33_868_820, 151_209_290)));
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(cmd(CMD_SET_ADVERT_LATLON, &ll(52_520_008, 13_404_954)));
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_GET_CUSTOM_VARS]);
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"gp"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"gps1"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"gps:1"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"gps_interval:0"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"gps_interval:86401"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"gps_interval:7"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"meshtimesync:1"));
    s.app(cmd(CMD_SET_CUSTOM_VAR, b"other:1"));
    s.app(vec![CMD_GET_CUSTOM_VARS]);
    s.app(vec![CMD_GET_STATS]);
    for t in [0u8, 1, 2, 3] {
        s.app(cmd(CMD_GET_STATS, &[t]));
    }
    s.app(cmd(CMD_SET_DEVICE_PIN, &[1, 2, 3]));
    for pin in [99_999u32, 1_000_000, 0, 100_000, 999_999, 424_242] {
        s.app(cmd(CMD_SET_DEVICE_PIN, &le32(pin)));
    }
    s.app(vec![CMD_DEVICE_QUERY, 9]);
    s.app(vec![CMD_GET_AUTOADD_CONFIG]);
    s.app(vec![CMD_SET_AUTOADD_CONFIG]);
    s.app(cmd(CMD_SET_AUTOADD_CONFIG, &[0x1f]));
    s.app(cmd(CMD_SET_AUTOADD_CONFIG, &[0x03, 200]));
    s.app(vec![CMD_GET_AUTOADD_CONFIG]);
    s.app(vec![CMD_GET_ALLOWED_REPEAT_FREQ]);
    s.app(vec![CMD_SET_PATH_HASH_MODE, 0]);
    s.app(vec![CMD_SET_PATH_HASH_MODE, 1, 1]);
    s.app(vec![CMD_SET_PATH_HASH_MODE, 0, 3]);
    s.app(vec![CMD_SET_PATH_HASH_MODE, 0, 2]);
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(vec![CMD_GET_DEFAULT_FLOOD_SCOPE]);
    let mut sc = name32("#region")[..31].to_vec();
    sc.extend_from_slice(&[0x5a; 16]);
    s.app(cmd(CMD_SET_DEFAULT_FLOOD_SCOPE, &sc));
    s.app(vec![CMD_GET_DEFAULT_FLOOD_SCOPE]);
    let mut bad = vec![0u8; 31];
    bad.extend_from_slice(&[1; 16]);
    s.app(cmd(CMD_SET_DEFAULT_FLOOD_SCOPE, &bad));
    s.app(vec![CMD_SET_DEFAULT_FLOOD_SCOPE]);
    s.app(vec![CMD_GET_DEFAULT_FLOOD_SCOPE]);
    s.app(vec![CMD_SET_FLOOD_SCOPE_KEY]);
    s.app(vec![CMD_SET_FLOOD_SCOPE_KEY, 0]);
    s.app(vec![CMD_SET_FLOOD_SCOPE_KEY, 1]);
    s.app(vec![CMD_SET_FLOOD_SCOPE_KEY, 1, 0]);
    s.app(vec![CMD_SET_FLOOD_SCOPE_KEY, 2]);
    let mut k = vec![CMD_SET_FLOOD_SCOPE_KEY, 0];
    k.extend_from_slice(&[0x33; 16]);
    s.app(k);
    s.app(vec![CMD_SEND_SELF_ADVERT]);
    s.app(vec![CMD_SEND_SELF_ADVERT, 1]);
    s
}

fn s_short() -> Session {
    let mut s = Session::new(
        "short",
        "every opcode at length 1, then at length 2 (byte 0x00), unknown opcodes",
    );
    for &op in ALL_OPCODES {
        // CMD_REBOOT / CMD_FACTORY_RESET at these lengths are refused; nothing reboots.
        s.app(vec![op]);
    }
    for &op in ALL_OPCODES {
        s.app(vec![op, 0]);
    }
    s
}

fn s_contacts() -> Session {
    let mut s = Session::new(
        "contacts",
        "add/update, GET_CONTACTS with and without since, by key, reset path, remove, share, export, import",
    );
    let [a, r, _c, d] = peers();
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_GET_CONTACTS]);
    // ADD_UPDATE_CONTACT: one byte short, minimal, with gps, with gps and lastmod.
    let short = add_contact(&a.pk(), 1, 0, 0xFF, &[], "Alice", 0, None, None);
    s.app(short[..short.len() - 1].to_vec());
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0xFF,
        &[],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &r.pk(),
        2,
        0x01,
        2,
        &[0x11, 0x22],
        "Rpt1",
        RTC_BASE - 400,
        Some((52_520_008, 13_404_954)),
        None,
    ));
    s.app(add_contact(
        &d.pk(),
        1,
        0x02,
        0x41,
        &[0xAA, 0xBB, 0xCC, 0xDD],
        "Dave with a name of exactly 31b",
        RTC_BASE - 300,
        Some((-1, 1)),
        Some(RTC_BASE - 7200),
    ));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_GET_CONTACTS, &le32(RTC_BASE - 3600)));
    s.app(cmd(CMD_GET_CONTACTS, &le32(RTC_BASE + 10)));
    s.app(cmd(CMD_GET_CONTACTS, &le32(RTC_BASE)[..3]));
    // A second GET_CONTACTS while a dump runs.
    s.app(vec![CMD_GET_CONTACTS]);
    s.app_same_ms(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &r.pk()[..31]));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &r.pk()));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &[0x99; 32]));
    s.app(cmd(CMD_RESET_PATH, &r.pk()[..31]));
    s.app(cmd(CMD_RESET_PATH, &r.pk()));
    s.app(cmd(CMD_RESET_PATH, &[0x99; 32]));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &r.pk()));
    // Update an existing contact (new name, path, flags).
    s.app(add_contact(
        &a.pk(),
        1,
        0x10,
        1,
        &[0x42],
        "Alice2",
        RTC_BASE - 100,
        Some((1, 2)),
        Some(RTC_BASE - 1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    s.app(cmd(CMD_SHARE_CONTACT, &a.pk()[..10]));
    s.app(cmd(CMD_SHARE_CONTACT, &a.pk()));
    s.app(cmd(CMD_SHARE_CONTACT, &[0x99; 32]));
    s.app(vec![CMD_EXPORT_CONTACT]);
    s.app(cmd(CMD_EXPORT_CONTACT, &a.pk()));
    s.app(cmd(CMD_EXPORT_CONTACT, &[0x99; 32]));
    s.app(cmd(CMD_REMOVE_CONTACT, &d.pk()[..5]));
    s.app(cmd(CMD_REMOVE_CONTACT, &d.pk()));
    s.app(cmd(CMD_REMOVE_CONTACT, &d.pk()));
    s.app(vec![CMD_GET_CONTACTS]);
    // Import: too short, a bad signature, then Dave's real advert (a contact again).
    let adv = peer_advert(&d, RTC_BASE - 20, 0);
    s.app(cmd(CMD_IMPORT_CONTACT, &adv[..98]));
    let mut bad = adv.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    bad[40] ^= 0x80;
    s.app(cmd(CMD_IMPORT_CONTACT, &bad));
    s.app(cmd(CMD_IMPORT_CONTACT, &adv));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_EXPORT_CONTACT, &d.pk()));
    s.app(cmd(CMD_SHARE_CONTACT, &d.pk()));
    s.app(cmd(CMD_GET_ADVERT_PATH, &[0]));
    let mut gp = vec![0u8];
    gp.extend_from_slice(&d.pk()[..7]);
    s.app(cmd(CMD_GET_ADVERT_PATH, &gp));
    // A new advert heard over the radio (2 hops), an existing contact re-advertising.
    let e = Peer {
        id: keypair(0x75),
        name: "Eve",
        kind: 1,
    };
    s.rx(peer_advert(&e, RTC_BASE - 10, 2));
    s.rx(peer_advert(&a, RTC_BASE - 5, 1));
    let mut gp = vec![0u8];
    gp.extend_from_slice(&e.pk()[..7]);
    s.app(cmd(CMD_GET_ADVERT_PATH, &gp));
    s.app(cmd(CMD_EXPORT_CONTACT, &e.pk()));
    s.app(vec![CMD_GET_CONTACTS]);
    s
}

fn s_messages() -> Session {
    let mut s = Session::new(
        "messages",
        "inbound DM / channel / CLI data: MSG_WAITING, SYNC_NEXT_MESSAGE order, v2 and v3 layouts, NO_MORE_MESSAGES, watchdog re-prompt",
    );
    let [a, r, ..] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 2]);
    s.app(cmd(CMD_APP_START, b"\x02\x00\x00\x00\x00\x00\x00mccli"));
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0xFF,
        &[],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &r.pk(),
        2,
        0,
        0,
        &[],
        "Rpt1",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // v2: a flood DM (3 hops), a direct DM, a channel message (Public), CLI data.
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 30,
        TXT_TYPE_PLAIN,
        "hello from alice",
        Some(3),
    ));
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 29,
        TXT_TYPE_PLAIN,
        "direct one",
        None,
    ));
    s.rx(peer_channel_txt(
        &a,
        &PUBLIC_PSK,
        RTC_BASE - 28,
        "public hi",
        2,
    ));
    s.rx(peer_txt(
        &r,
        &me,
        RTC_BASE - 27,
        TXT_TYPE_CLI_DATA,
        "OK - clock set",
        None,
    ));
    for _ in 0..5 {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
    // v3.
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 20,
        TXT_TYPE_PLAIN,
        "v3 flood",
        Some(1),
    ));
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 19,
        TXT_TYPE_PLAIN,
        "v3 direct",
        None,
    ));
    s.rx(peer_channel_txt(
        &a,
        &PUBLIC_PSK,
        RTC_BASE - 18,
        "v3 channel",
        0,
    ));
    // Max-length DM (160 characters).
    let long: String = (0..160).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 17,
        TXT_TYPE_PLAIN,
        &long,
        None,
    ));
    // A duplicate of the last one (same packet): dropped by the mesh.
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 17,
        TXT_TYPE_PLAIN,
        &long,
        None,
    ));
    // A message from a stranger: no contact, nothing queued.
    let st = Peer {
        id: keypair(0x76),
        name: "Stranger",
        kind: 1,
    };
    s.rx(peer_txt(
        &st,
        &me,
        RTC_BASE - 16,
        TXT_TYPE_PLAIN,
        "who am i",
        None,
    ));
    for _ in 0..6 {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
    // Queued while the app is quiet: the watchdog re-prompts (housekeeping every 5 s).
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 10,
        TXT_TYPE_PLAIN,
        "are you there",
        None,
    ));
    s.wait(11_000);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // Disconnected: no pushes; the message waits; reconnect and sync.
    s.disconnect();
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 5,
        TXT_TYPE_PLAIN,
        "while you were away",
        None,
    ));
    s.connect();
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // Remote CLI from a contact without flag 0x10: queued as a CLI_COMMAND message.
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE + 1,
        TXT_TYPE_CLI_COMMAND,
        "get name",
        None,
    ));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // A signed message: ts, flags, 4-byte sender prefix, text.
    let mut sp = le32(RTC_BASE + 2).to_vec();
    sp.push(TXT_TYPE_SIGNED_PLAIN << 2);
    sp.extend_from_slice(&a.pk()[..4]);
    sp.extend_from_slice(b"signed hello");
    s.rx(peer_datagram(&a, &me, PAYLOAD_TYPE_TXT_MSG, &sp, None));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // Remote CLI from a contact with flag 0x10 (Rpt1 re-added with it): an upstream companion
    // command runs and the reply goes back over the air; a ZephCore-only one does not; the same
    // timestamp again (replay); timestamp 0 (dropped, as in the repeater).
    s.app(add_contact(
        &r.pk(),
        2,
        0x10,
        0,
        &[],
        "Rpt1",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.rx(peer_txt(
        &r,
        &me,
        RTC_BASE + 3,
        TXT_TYPE_CLI_COMMAND,
        "get name",
        None,
    ));
    s.rx(peer_txt(
        &r,
        &me,
        RTC_BASE + 4,
        TXT_TYPE_CLI_COMMAND,
        "get prv.key",
        None,
    ));
    s.rx(peer_txt(
        &r,
        &me,
        RTC_BASE + 5,
        TXT_TYPE_CLI_COMMAND,
        "ab|ver",
        None,
    ));
    s.rx(peer_txt(
        &r,
        &me,
        RTC_BASE + 5,
        TXT_TYPE_CLI_COMMAND,
        "ver",
        None,
    ));
    s.rx(peer_txt(&r, &me, 0, TXT_TYPE_CLI_COMMAND, "get name", None));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s
}

fn s_send() -> Session {
    let mut s = Session::new(
        "send",
        "SEND_TXT_MSG (flood/direct, tag, est timeout, SEND_CONFIRMED), channel send, trace, login (new and legacy), status, binary and telemetry requests",
    );
    let [a, r, _c, d] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0xFF,
        &[],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &r.pk(),
        2,
        0,
        2,
        &[0x11, 0x22],
        "Rpt1",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &d.pk(),
        1,
        0,
        0,
        &[],
        "Dave",
        RTC_BASE - 500,
        None,
        None,
    ));
    // SEND_TXT_MSG: short, unknown contact, unsupported type.
    s.app(send_txt(0, 0, RTC_BASE, &a.pk(), b"")[..13].to_vec());
    s.app(send_txt(0, 0, RTC_BASE, &[0x99; 32], b"x"));
    s.app(send_txt(TXT_TYPE_SIGNED_PLAIN, 0, RTC_BASE, &a.pk(), b"x"));
    s.app(send_txt(4, 0, RTC_BASE, &a.pk(), b"x"));
    // Flood (path unknown) and direct (2 hops), then zero-hop direct with an ACK back.
    s.app(send_txt(0, 0, RTC_BASE + 1, &a.pk(), b"hi alice"));
    s.app(send_txt(0, 1, RTC_BASE + 2, &r.pk(), b"hi rpt"));
    let i = s.app(send_txt(
        0,
        0,
        RTC_BASE + 3,
        &d.pk(),
        b"hi dave, please ack",
    ));
    let sent = s.frame(i, 0x06);
    let ack = u32::from_le_bytes(sent[2..6].try_into().unwrap());
    s.rx(peer_ack(&d, ack));
    // A wrong ACK: nothing.
    s.rx(peer_ack(&d, ack ^ 1));
    // Longest frame (163 text bytes, cut at 160), attempt 3, CLI command (node clock as timestamp).
    let long = vec![b'x'; 163];
    s.app(send_txt(0, 3, RTC_BASE + 4, &d.pk(), &long));
    s.app(send_txt(TXT_TYPE_CLI_COMMAND, 0, 7, &r.pk(), b"get name"));
    s.app(send_txt(TXT_TYPE_CLI_DATA, 0, 7, &r.pk(), b"data"));
    // Channel send.
    s.app(cmd(CMD_SEND_CHANNEL_TXT_MSG, &[0, 0, 1, 2, 3]));
    let mut ch = vec![1u8, 0];
    ch.extend_from_slice(&le32(RTC_BASE));
    ch.extend_from_slice(b"x");
    s.app(cmd(CMD_SEND_CHANNEL_TXT_MSG, &ch));
    let mut ch = vec![0u8, 7];
    ch.extend_from_slice(&le32(RTC_BASE));
    ch.extend_from_slice(b"x");
    s.app(cmd(CMD_SEND_CHANNEL_TXT_MSG, &ch));
    let mut ch = vec![0u8, 0];
    ch.extend_from_slice(&le32(RTC_BASE + 5));
    ch.extend_from_slice(b"hello public");
    s.app(cmd(CMD_SEND_CHANNEL_TXT_MSG, &ch));
    // Trace: empty (OK), legacy zero hop, 2 hops, 2 hops of 2-byte hashes, bad multiple.
    s.app(vec![CMD_SEND_TRACE_PATH, 1, 2]);
    let mut tr = le32(0x0102_0304).to_vec();
    tr.extend_from_slice(&le32(0x0A0B_0C0D));
    s.app(cmd(CMD_SEND_TRACE_PATH, &tr));
    let mut t2 = tr.clone();
    t2.extend_from_slice(&[0, 0x11, 0x22]);
    s.app(cmd(CMD_SEND_TRACE_PATH, &t2));
    let mut t3 = tr.clone();
    t3.extend_from_slice(&[1, 0x11, 0x12, 0x21, 0x22]);
    s.app(cmd(CMD_SEND_TRACE_PATH, &t3));
    let mut t4 = tr.clone();
    t4.extend_from_slice(&[1, 0x11, 0x12, 0x21]);
    s.app(cmd(CMD_SEND_TRACE_PATH, &t4));
    // Login to the repeater (direct): new-form success, then legacy "OK", then a failure.
    s.app(cmd(CMD_SEND_LOGIN, &r.pk()[..31]));
    s.app(cmd(CMD_SEND_LOGIN, &[0x99; 32]));
    s.app(cmd(CMD_SEND_LOGIN, &[&r.pk()[..], b"secret"].concat()));
    let mut resp = le32(RTC_BASE + 77).to_vec();
    resp.extend_from_slice(&[0, 4, 1, 0x03, 0, 0, 0, 0, 9]);
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &resp, None));
    s.app(cmd(CMD_HAS_CONNECTION, &r.pk()));
    s.app(cmd(CMD_HAS_CONNECTION, &a.pk()));
    s.app(cmd(CMD_HAS_CONNECTION, &r.pk()[..4]));
    s.app(cmd(CMD_LOGOUT, &r.pk()));
    s.app(cmd(CMD_HAS_CONNECTION, &r.pk()));
    s.app(cmd(CMD_SEND_LOGIN, &[&r.pk()[..], b"pw"].concat()));
    let mut legacy = le32(RTC_BASE + 78).to_vec();
    legacy.extend_from_slice(b"OK");
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &legacy, None));
    s.app(cmd(CMD_SEND_LOGIN, &[&r.pk()[..], b"bad"].concat()));
    let mut fail = le32(RTC_BASE + 79).to_vec();
    fail.extend_from_slice(&[1, 0, 0]);
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &fail, None));
    // Status request and response.
    s.app(cmd(CMD_SEND_STATUS_REQ, &[0x99; 32]));
    s.app(cmd(CMD_SEND_STATUS_REQ, &r.pk()));
    let mut st = le32(0xCAFE).to_vec();
    st.extend_from_slice(&[7; 20]);
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &st, None));
    // Binary request: the response carries the request's tag.
    s.app(cmd(CMD_SEND_BINARY_REQ, &r.pk()));
    let i = s.app(cmd(
        CMD_SEND_BINARY_REQ,
        &[&r.pk()[..], &[0x05, 0x01, 0x02]].concat(),
    ));
    let sent = s.frame(i, 0x06);
    let tag = u32::from_le_bytes(sent[2..6].try_into().unwrap());
    let mut br = le32(tag).to_vec();
    br.extend_from_slice(b"\x01binary-reply");
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &br, None));
    // An unmatched response: forwarded as BINARY_RESPONSE with its own tag.
    let mut un = le32(0x1234_5678).to_vec();
    un.extend_from_slice(b"\x02unsolicited");
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &un, None));
    // Telemetry: self (length 4), a contact, its response.
    s.app(vec![CMD_SEND_TELEMETRY_REQ, 0, 0]);
    s.app(vec![CMD_SEND_TELEMETRY_REQ, 0, 0, 0]);
    let i = s.app(cmd(
        CMD_SEND_TELEMETRY_REQ,
        &[&[0, 0, 0][..], &r.pk()[..]].concat(),
    ));
    let sent = s.frame(i, 0x06);
    let tag = u32::from_le_bytes(sent[2..6].try_into().unwrap());
    let mut tl = le32(tag).to_vec();
    tl.extend_from_slice(&[1, 0x74, 0x01, 0x8f]);
    s.rx(peer_datagram(&r, &me, PAYLOAD_TYPE_RESPONSE, &tl, None));
    // Anonymous request to a non-contact (a transient contact), then to a contact.
    s.app(cmd(CMD_SEND_ANON_REQ, &d.pk()));
    let st = Peer {
        id: keypair(0x77),
        name: "Anon",
        kind: 2,
    };
    s.app(cmd(
        CMD_SEND_ANON_REQ,
        &[&st.pk()[..], b"\x07hello"].concat(),
    ));
    s.app(cmd(CMD_SEND_ANON_REQ, &[&r.pk()[..], b"\x07"].concat()));
    s.app(vec![CMD_GET_CONTACTS]);
    // Path discovery: reserved byte must be 0.
    s.app(cmd(
        CMD_SEND_PATH_DISCOVERY_REQ,
        &[&[1u8][..], &r.pk()[..]].concat(),
    ));
    s.app(cmd(
        CMD_SEND_PATH_DISCOVERY_REQ,
        &[&[0u8][..], &[0x99; 32][..]].concat(),
    ));
    s.app(cmd(
        CMD_SEND_PATH_DISCOVERY_REQ,
        &[&[0u8][..], &r.pk()[..]].concat(),
    ));
    // Raw data: short, flood (unsupported), path past the frame, direct 1 hop, zero hop.
    s.app(vec![CMD_SEND_RAW_DATA, 0, 1, 2, 3]);
    s.app(vec![CMD_SEND_RAW_DATA, 0xFF, 1, 2, 3, 4]);
    s.app(vec![CMD_SEND_RAW_DATA, 0x05, 1, 2, 3, 4]);
    s.app(vec![CMD_SEND_RAW_DATA, 0x01, 0x11, 1, 2, 3, 4]);
    s.app(vec![CMD_SEND_RAW_DATA, 0x00, 9, 8, 7, 6, 5]);
    // Control data: flag bit 7 required.
    s.app(vec![CMD_SEND_CONTROL_DATA, 0x10, 1]);
    s.app(vec![CMD_SEND_CONTROL_DATA, 0x80, 1, 2, 3]);
    // Raw packet: short, unparseable, a valid zero-hop advert.
    s.app(vec![CMD_SEND_RAW_PACKET, 0, 1]);
    s.app(vec![CMD_SEND_RAW_PACKET, 0, 0xFF, 0xFF]);
    let adv = peer_advert(&a, RTC_BASE - 1, 0);
    s.app(cmd(CMD_SEND_RAW_PACKET, &[&[1u8][..], &adv[..]].concat()));
    // Channel data: short, bad path, reserved type, unknown channel, too long, valid.
    s.app(vec![CMD_SEND_CHANNEL_DATA, 0, 0xFF, 1]);
    s.app(vec![CMD_SEND_CHANNEL_DATA, 0, 0x05, 1, 0, 1]);
    s.app(vec![CMD_SEND_CHANNEL_DATA, 0, 0xFF, 0, 0, 1]);
    s.app(vec![CMD_SEND_CHANNEL_DATA, 9, 0xFF, 1, 0, 1]);
    s.app(cmd(
        CMD_SEND_CHANNEL_DATA,
        &[&[0u8, 0xFF, 1, 0][..], &[0x55; 166][..]].concat(),
    ));
    s.app(cmd(
        CMD_SEND_CHANNEL_DATA,
        &[&[0u8, 0xFF, 1, 0][..], &[0x55; 165][..]].concat(),
    ));
    s.app(vec![
        CMD_SEND_CHANNEL_DATA,
        0,
        0x01,
        0x42,
        0xFF,
        0xFF,
        1,
        2,
        3,
    ]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s
}

fn s_channels() -> Session {
    let mut s = Session::new(
        "channels",
        "GET_CHANNEL / SET_CHANNEL lengths, indexes, 32-byte secrets",
    );
    s.app(vec![CMD_GET_CHANNEL]);
    for idx in [0u8, 1, 39, 40, 255] {
        s.app(vec![CMD_GET_CHANNEL, idx]);
    }
    let set = |idx: u8, name: &str, secret: &[u8]| {
        let mut v = vec![CMD_SET_CHANNEL, idx];
        v.extend_from_slice(&name32(name));
        v.extend_from_slice(secret);
        v
    };
    s.app(vec![CMD_SET_CHANNEL]);
    s.app(vec![CMD_SET_CHANNEL, 40]);
    s.app(set(1, "#test", &[0x5c; 15]));
    s.app(set(1, "#test", &[0x5c; 16]));
    s.app(set(2, "thirtytwo-byte-secret", &[0x6d; 32]));
    s.app(set(3, "seventeen", &[0x7e; 17]));
    s.app(set(40, "bad", &[1; 16]));
    s.app(set(5, "gap", &[0x22; 16]));
    let mut long_name = vec![CMD_SET_CHANNEL, 4];
    long_name.extend_from_slice(&[b'N'; 32]);
    long_name.extend_from_slice(&[0x44; 16]);
    s.app(long_name);
    for idx in [0u8, 1, 2, 3, 4, 5, 6] {
        s.app(vec![CMD_GET_CHANNEL, idx]);
    }
    // Two GET_CHANNELs in one millisecond (pipelined by the app).
    s.app(vec![CMD_GET_CHANNEL, 0]);
    s.app_same_ms(vec![CMD_GET_CHANNEL, 1]);
    // Send on the new channel.
    let mut ch = vec![0u8, 1];
    ch.extend_from_slice(&le32(RTC_BASE + 5));
    ch.extend_from_slice(b"on test");
    s.app(cmd(CMD_SEND_CHANNEL_TXT_MSG, &ch));
    s
}

fn s_sign() -> Session {
    let mut s = Session::new("sign", "SIGN_START/DATA/FINISH, private key export");
    s.app(cmd(CMD_SIGN_DATA, b"early"));
    s.app(vec![CMD_SIGN_FINISH]);
    s.app(vec![CMD_SIGN_START]);
    s.app(vec![CMD_SIGN_FINISH]);
    s.app(vec![CMD_SIGN_DATA]);
    s.app(cmd(CMD_SIGN_DATA, b"hello "));
    s.app(cmd(CMD_SIGN_DATA, &[0xA5; 170]));
    s.app(vec![CMD_SIGN_FINISH]);
    s.app(vec![CMD_SIGN_FINISH]);
    // Overflow: 8 KiB plus one byte.
    s.app(vec![CMD_SIGN_START]);
    for _ in 0..47 {
        s.app(cmd(CMD_SIGN_DATA, &[0x3c; 175]));
    }
    s.app(cmd(CMD_SIGN_DATA, &[0x3c; 17]));
    s.app(cmd(CMD_SIGN_DATA, &[0x3c; 1]));
    s.app(vec![CMD_SIGN_FINISH]);
    // APP_START drops a sign session.
    s.app(vec![CMD_SIGN_START]);
    s.app(cmd(CMD_SIGN_DATA, b"abc"));
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_SIGN_FINISH]);
    s.app(vec![CMD_EXPORT_PRIVATE_KEY]);
    // Import: short, an all-zero key (invalid), a valid key (fixture 0x62), then SELF_INFO.
    s.app(cmd(CMD_IMPORT_PRIVATE_KEY, &[0; 63]));
    s.app(cmd(CMD_IMPORT_PRIVATE_KEY, &[0; 64]));
    s.app(cmd(CMD_IMPORT_PRIVATE_KEY, &keypair(0x62)[..64]));
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_EXPORT_PRIVATE_KEY]);
    s
}

fn s_cli() -> Session {
    let mut s = Session::new(
        "cli",
        "RUN_CLI_COMMAND: reply frame, `xx|` tag reflection, unknown commands",
    );
    s.app(vec![CMD_RUN_CLI_COMMAND]);
    for c in [
        "ver",
        "xx|ver",
        "  ab|ver",
        "ab|",
        "ab|x",
        "ab|xy",
        "nonsense",
        "zz|nonsense",
        "get name",
        "set name Cli Node",
        "get name",
        "get freq",
        "get radio",
        "get tx",
        "board",
        "clock",
        "get public.key",
        "get role",
        "get af",
        "set af 2",
        "get af",
        "get path.hash.mode",
        "get multi.acks",
        "set multi.acks 1",
        "",
        " ",
    ] {
        s.app(cmd(CMD_RUN_CLI_COMMAND, c.as_bytes()));
    }
    // SELF_INFO's `(uint32_t)(prefs.freq * 1000)` in f32: 868.1 -> 868100 (868099 in f64),
    // 433.175 -> 433175 (433174 in f64).
    for c in ["set freq 868.1", "set radio 433.175,125,9,5"] {
        s.app(cmd(CMD_RUN_CLI_COMMAND, c.as_bytes()));
        s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    }
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s
}

fn s_boot_store() -> Session {
    let mut s = Session::new(
        "boot_store",
        "contacts loaded from contacts3 at boot (with their adv_blobs): export/share before and after the contact is heard again",
    );
    let [_a, _r, c, _d] = peers();
    let adv = peer_advert(&c, RTC_BASE - 86_400, 0);
    s.cfg.boot_contacts = vec![contact_record(
        &c,
        0,
        0xFF,
        RTC_BASE - 86_400,
        RTC_BASE - 86_000,
    )];
    // The blob is the whole advert packet, flood header, as BaseChatMesh::onAdvertRecv stores it.
    s.cfg.boot_blobs = vec![adv.clone()];
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_EXPORT_CONTACT, &c.pk()));
    s.app(cmd(CMD_SHARE_CONTACT, &c.pk()));
    s.rx(peer_advert(&c, RTC_BASE - 2, 1));
    s.app(cmd(CMD_EXPORT_CONTACT, &c.pk()));
    s.app(cmd(CMD_SHARE_CONTACT, &c.pk()));
    s
}

fn s_vcontact() -> Session {
    let mut s = Session::new(
        "vcontact_default",
        "ZephCore defaults (v-contact on, clock valid): the v-contact in GET_CONTACTS (not ported)",
    );
    s.cfg.vcontact = true;
    s.app(cmd(CMD_APP_START, b"\x03\x00\x00\x00\x00\x00\x00mccli"));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s
}

// ---- the v-contact (app/VContact.cpp) --------------------------------------------------------------
const APP_START_FRAME: &[u8] = b"\x03\x00\x00\x00\x00\x00\x00mccli";
const PACKET_CONTACT: u8 = 0x03;
const PACKET_CONTACT_END: u8 = 0x04;

/// A session with the v-contact enabled (ZephCore's default), clock valid.
fn vc_session(label: &'static str, note: &'static str) -> Session {
    let mut s = Session::new(label, note);
    s.cfg.vcontact = true;
    s
}

/// The v-contact's public key as the oracle derives it (`deriveVContactKey`, read from the 0x03 frame of
/// the contact dump: nothing here recomputes it). The identity is fixed, so it is the same in every session.
fn vkey() -> [u8; 32] {
    let mut s = vc_session("vckey", "");
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    let i = s.app(vec![CMD_GET_CONTACTS]);
    let out = s.run();
    let f = Session::frames(&out, i)
        .into_iter()
        .rev()
        .find(|f| f.first() == Some(&PACKET_CONTACT))
        .expect("the dump ends with the v-contact");
    f[1..33].try_into().unwrap()
}

fn vc_txt(txt_type: u8, attempt: u8, ts: u32, text: &str) -> Vec<u8> {
    send_txt(txt_type, attempt, ts, &vkey(), text.as_bytes())
}

/// Drains the offline queue: `n` SYNC_NEXT_MESSAGE (the last answers NO_MORE_MSGS when `n` is generous).
fn drain(s: &mut Session, n: usize) {
    for _ in 0..n {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
}

fn s_vcontact_chat() -> Session {
    let mut s = vc_session(
        "vcontact_chat",
        "v-contact CLI chat over SEND_TXT_MSG: ack = sha256(ts|attempt&3|text, self pub)[0..4] over the ORIGINAL text, PACKET_SENT then (300 ms later, harness timer) SEND_CONFIRMED, first character lower-cased, replies queued as plain messages; the same timestamp re-acked without re-running (also with another attempt or text); timestamp 0 never deduplicated; types 1 and 3 accepted, 2 and 4 ERR_UNSUPPORTED; a non-v key prefix (ERR_NOT_FOUND) or a frame under 14 bytes (ERR_ILLEGAL_ARG) falls through to the ordinary handler; a send 100 ms after another flushes the pending confirm first. Steps are 400 ms apart unless noted, never exactly 300 ms (the order of a due timer against a step in the same millisecond is not specified)",
    );
    let a = &peers()[0];
    let ts = RTC_BASE + 10;
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // Autocapitalised command: ack over "Get name", the CLI sees "get name".
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts, "Get name"));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // Resend: same timestamp. Same text and attempt; another attempt; another text.
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts, "Get name"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 1, ts, "Get name"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 2, ts, "ver"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 7, ts, "ver")); // attempt & 3 = 3, still a duplicate
    drain(&mut s, 2);
    // Timestamp 0: never recorded, runs every time.
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, 0, "get role"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, 0, "get role"));
    // CLI_DATA (1) and CLI_COMMAND (3) with the `xx|` tag (reflected); SIGNED_PLAIN (2) and 4 are refused.
    s.app(vc_txt(TXT_TYPE_CLI_DATA, 0, ts + 1, "ver"));
    s.app(vc_txt(TXT_TYPE_CLI_COMMAND, 1, ts + 2, "xx|ver"));
    s.app(vc_txt(TXT_TYPE_SIGNED_PLAIN, 0, ts + 3, "ver"));
    s.app(vc_txt(4, 0, ts + 4, "ver"));
    // No reply (empty), unknown command, only the first letter folded, a one-byte command.
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 5, "nonsense"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 6, "GET NAME"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 7, "x"));
    // The frame is too short for a text (13 bytes), or the key prefix does not match: normal path.
    let short = vc_txt(TXT_TYPE_PLAIN, 0, ts + 8, "");
    s.app(short);
    s.app(send_txt(TXT_TYPE_PLAIN, 0, ts + 9, &a.pk(), b"hello"));
    let mut off_by_one = vc_txt(TXT_TYPE_PLAIN, 0, ts + 10, "ver");
    off_by_one[12] ^= 1; // last byte of the 6-byte key prefix
    s.app(off_by_one);
    drain(&mut s, 12);
    // Two sends 100 ms apart: the second flushes the first's pending confirm (one slot), then its own
    // fires 300 ms after it.
    s.gap = 100;
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 20, "ver"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 21, "get role"));
    s.gap = 400;
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 22, "get role"));
    drain(&mut s, 5);
    // APP_START drops a confirm still pending (5 ms after its PACKET_SENT).
    s.gap = 5;
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 23, "ver"));
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.gap = 400;
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s
}

fn s_vcontact_dedup() -> Session {
    let mut s = vc_session(
        "vcontact_dedup",
        "the 16-slot timestamp ring: 17 distinct timestamps (the 17th overwrites the 1st), then resends of the 1st, 2nd and 3rd (each runs again, because each resend is recorded over the next-oldest slot, so the eviction cascades) and of the 17th (a duplicate); steps 50 ms apart so each confirm is flushed by the next send, the last fires 300 ms after its PACKET_SENT",
    );
    let ts = RTC_BASE + 100;
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.gap = 50;
    for i in 0..17 {
        s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + i, "get role"));
    }
    for i in [0, 1, 2, 16] {
        s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + i, "get role"));
    }
    s.gap = 400;
    drain(&mut s, 25);
    s
}

fn s_vcontact_lookup() -> Session {
    let mut s = vc_session(
        "vcontact_lookup",
        "GET_CONTACT_BY_KEY (full key; a wrong key falls through to ERR_NOT_FOUND, 31 bytes to ERR_ILLEGAL_ARG), GET_ADVERT_PATH ([cmd][reserved][7-byte prefix]: direct, lastmod; wrong prefix falls through to ERR_NOT_FOUND, an 8-byte frame to ERR_ILLEGAL_ARG), RESET_PATH (OK)",
    );
    let vk = vkey();
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk[..31]));
    let mut bad = vk;
    bad[31] ^= 0x80;
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &bad));
    let mut p = vec![0u8];
    p.extend_from_slice(&vk[..7]);
    s.app(cmd(CMD_GET_ADVERT_PATH, &p));
    s.app(cmd(CMD_GET_ADVERT_PATH, &p[..7])); // 8 bytes: one short of the 7-byte prefix
    p[7] ^= 1;
    s.app(cmd(CMD_GET_ADVERT_PATH, &p));
    let mut p2 = vec![0x55u8];
    p2.extend_from_slice(&vk[..7]); // the reserved byte is not checked
    p2.extend_from_slice(&[1, 2, 3]); // trailing bytes ignored
    s.app(cmd(CMD_GET_ADVERT_PATH, &p2));
    s.app(cmd(CMD_RESET_PATH, &vk));
    s.app(cmd(CMD_RESET_PATH, &bad));
    let mut long = vk.to_vec();
    long.extend_from_slice(&[9; 5]);
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &long)); // trailing bytes ignored
    s.app(cmd(CMD_RESET_PATH, &vk[..31]));
    // After the next APP_START the contact is re-stamped (a second later).
    s.wait(2000);
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(cmd(CMD_GET_ADVERT_PATH, &{
        let mut q = vec![0u8];
        q.extend_from_slice(&vk[..7]);
        q
    }));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s
}

fn s_vcontact_flags() -> Session {
    let mut s = vc_session(
        "vcontact_flags",
        "ADD_UPDATE_CONTACT on the v-contact: only the flags byte (offset 34 of the frame; saved to prefs, which the harness counts but does not expose) is kept, the answer is OK; shown by GET_CONTACT_BY_KEY and the contact dump (flags survive APP_START); frames of 33 and 34 bytes change nothing; the type byte is ignored",
    );
    let vk = vkey();
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(add_contact(
        &vk,
        1,
        0x01,
        0,
        &[],
        "vfavourite",
        0,
        None,
        None,
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    // Short frames: 33 bytes (key only) and 34 (type, no flags): flags untouched.
    let full = add_contact(&vk, 1, 0x00, 0, &[], "x", 0, None, None);
    s.app(full[..33].to_vec());
    s.app(full[..34].to_vec());
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    // 35 bytes: type and flags only. Type 2 (repeater) and flags 0xFF: type is not stored.
    let mut f = add_contact(
        &vk,
        2,
        0xFF,
        7,
        &[1, 2],
        "other name",
        5,
        Some((1, 2)),
        Some(9),
    );
    s.app(f[..35].to_vec());
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    f[34] = 0x0A;
    s.app(f);
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    // A real contact is still added normally by the same opcode (key not the v-contact's).
    let a = &peers()[0];
    s.app(add_contact(
        &a.pk(),
        1,
        0x01,
        0xFF,
        &[],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // Back to 0.
    s.app(add_contact(&vk, 1, 0x00, 0, &[], "x", 0, None, None));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s
}

fn s_vcontact_remove() -> Session {
    let mut s = vc_session(
        "vcontact_remove",
        "REMOVE_CONTACT hides the v-contact for the session: OK, then it is absent from GET_CONTACTS (count, tail) while GET_CONTACT_BY_KEY and chat still answer; a chat reply is queued WITHOUT MSG_WAITING while hidden; flags are kept; APP_START brings it back (dump, then the queued reply is waiting for sync)",
    );
    let vk = vkey();
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(add_contact(&vk, 1, 0x01, 0, &[], "x", 0, None, None));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(cmd(CMD_REMOVE_CONTACT, &vk));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s.app(cmd(CMD_REMOVE_CONTACT, &vk)); // again: still OK
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, RTC_BASE + 30, "get role"));
    s.app(cmd(CMD_REMOVE_CONTACT, &vk[..31])); // short: falls through, ERR_ILLEGAL_ARG
    s.wait(2000);
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s
}

fn s_vcontact_telemetry() -> Session {
    let mut s = vc_session(
        "vcontact_telemetry",
        "SEND_TELEMETRY_REQ ([cmd][3 reserved][32-byte key]) to the v-contact: PACKET_SENT (direct, 3000 ms) with a tag from the RNG (the first four bytes of `rng`, little endian; a consumer with another RNG masks it) then PUSH_TELEMETRY_RESPONSE under the v-key (6-byte prefix) carrying the node's own telemetry; a wrong key or a short frame falls through; no packet is ever started on the radio",
    );
    let vk = vkey();
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    let mut f = vec![0u8; 3];
    f.extend_from_slice(&vk);
    s.app(cmd(CMD_SEND_TELEMETRY_REQ, &f));
    let mut f2 = vec![1u8, 2, 3];
    f2.extend_from_slice(&vk);
    s.app(cmd(CMD_SEND_TELEMETRY_REQ, &f2)); // reserved bytes are not checked; a second tag
    let mut bad = f.clone();
    bad[10] ^= 1;
    s.app(cmd(CMD_SEND_TELEMETRY_REQ, &bad));
    s.app(cmd(CMD_SEND_TELEMETRY_REQ, &f[..f.len() - 1]));
    s
}

fn s_vcontact_off() -> Session {
    let mut s = vc_session(
        "vcontact_off",
        "`set v.contact off` (handle_vcontact_cli, text extracted from src/main_companion.cpp): PUSH_CONTACT_DELETED with the v-key and flags cleared; the reply is still queued; afterwards the v-contact is not intercepted (chat and lookups fall through), is absent from the dump; `set v.contact on` pushes NEW_ADVERT (flags 0, lastmod = now); `get v.contact`; bad argument; `0` / `1`; `off` twice pushes once. Run from the v-contact chat and from RUN_CLI_COMMAND",
    );
    let vk = vkey();
    let ts = RTC_BASE + 50;
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(add_contact(&vk, 1, 0x01, 0, &[], "x", 0, None, None));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts, "get v.contact"));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 1, "set v.contact off"));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 2, "get role"));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"get v.contact"));
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"set v.contact off")); // already off: no push
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"set v.contact maybe"));
    s.wait(1500);
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"set v.contact 1"));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"set v.contact on")); // already on: no push
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, ts + 3, "get v.contact"));
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"set v.contact  0")); // extra space skipped
    s.app(cmd(CMD_RUN_CLI_COMMAND, b"get v.contact"));
    drain(&mut s, 8);
    s
}

fn s_vcontact_dump() -> Session {
    let mut s = vc_session(
        "vcontact_dump",
        "contact dump with the v-contact as the virtual tail entry: CONTACT_START count = table + 1, the table, the v-contact (flags from prefs, path 0, name \"v\" + node name), CONTACT_END with the greatest lastmod; APP_START re-stamps lastmod (3 s later); `since` equal to lastmod excludes it, one less includes it (the count stays unfiltered)",
    );
    let [a, _r, c, _d] = peers();
    s.cfg.boot_contacts.push(contact_record(
        &a,
        0x01,
        0xFF,
        RTC_BASE - 500,
        RTC_BASE - 400,
    ));
    s.cfg
        .boot_contacts
        .push(contact_record(&c, 0, 2, RTC_BASE - 300, RTC_BASE - 200));
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    s.wait(3000);
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    let i = s.app(vec![CMD_GET_CONTACTS]);
    let out = s.run();
    let end = Session::frames(&out, i)
        .into_iter()
        .find(|f| f.first() == Some(&PACKET_CONTACT_END))
        .expect("CONTACT_END");
    let last = u32::from_le_bytes(end[1..5].try_into().unwrap());
    s.app(cmd(CMD_GET_CONTACTS, &le32(last)));
    s.app(cmd(CMD_GET_CONTACTS, &le32(last - 1)));
    s.app(cmd(CMD_GET_CONTACTS, &le32(RTC_BASE - 300)));
    // A rename pushes an advert for the v-contact (name "v" + node name, lastmod bumped).
    s.wait(1000);
    s.app(cmd(CMD_SET_ADVERT_NAME, b"Renamed"));
    s.app(vec![CMD_GET_CONTACTS]);
    s
}

fn s_vcontact_clock() -> Session {
    let mut s = vc_session(
        "vcontact_clock",
        "clock never synced (RTC 2001, before the build epoch): the v-contact is not activated (absent from the dump, lastmod 0 in GET_CONTACT_BY_KEY, GET_ADVERT_PATH answers the current time) but chat works; SET_DEVICE_TIME to a valid time activates it with a NEW_ADVERT push, and then it is in the dump",
    );
    s.cfg.rtc_base = 1_000_000_000;
    let vk = vkey();
    s.app(cmd(CMD_APP_START, APP_START_FRAME));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    let mut p = vec![0u8];
    p.extend_from_slice(&vk[..7]);
    s.app(cmd(CMD_GET_ADVERT_PATH, &p));
    s.app(vc_txt(TXT_TYPE_PLAIN, 0, 1_000_000_010, "get role"));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(cmd(CMD_SET_DEVICE_TIME, &le32(RTC_BASE + 5)));
    s.app(vec![CMD_GET_CONTACTS]);
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &vk));
    s
}

/// A peer packet of `kind` (raw / control), zero hop.
fn peer_plain(kind: PeerKind, p: &Peer, data: &[u8]) -> Vec<u8> {
    let mut r = base_req(kind, p, &[0; 32]);
    r.data = data.to_vec();
    zc_peer_packet(&r)
}

/// A PATH return from `p` to `dest`: the path to `p`, with `extra` of type `ty`.
fn peer_path(
    p: &Peer,
    dest: &[u8; 32],
    path: &[u8],
    ty: u8,
    extra: &[u8],
    flood: Option<u8>,
) -> Vec<u8> {
    let mut r = base_req(PeerKind::Path, p, dest);
    r.path = path.to_vec();
    r.path_len = path.len() as u8;
    r.ty = ty;
    r.data = extra.to_vec();
    r.flood_hops = flood;
    zc_peer_packet(&r)
}

/// As [`peer_path`], with the path's encoded length given (hash size in the top two bits).
fn peer_path_encoded(
    p: &Peer,
    dest: &[u8; 32],
    path: &[u8],
    path_len: u8,
    ty: u8,
    extra: &[u8],
    flood: Option<u8>,
) -> Vec<u8> {
    let mut r = base_req(PeerKind::Path, p, dest);
    r.path = path.to_vec();
    r.path_len = path_len;
    r.ty = ty;
    r.data = extra.to_vec();
    r.flood_hops = flood;
    zc_peer_packet(&r)
}

fn s_inbound() -> Session {
    let mut s = Session::new(
        "inbound",
        "PATH return with ACK (SEND_CONFIRMED, PATH_UPDATED), reciprocal path, raw and control data pushes, flood login (response in a PATH return), disconnect mid-sync",
    );
    let [a, r, _c, d] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0xFF,
        &[],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &r.pk(),
        2,
        0,
        0xFF,
        &[],
        "Rpt1",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &d.pk(),
        1,
        0,
        0xFF,
        &[],
        "Dave",
        RTC_BASE - 500,
        None,
        None,
    ));
    // Flood DM to Alice; her PATH return carries the ACK and a 2-hop path.
    let i = s.app(send_txt(0, 0, RTC_BASE + 1, &a.pk(), b"route me"));
    let sent = s.frame(i, 0x06);
    let ack = sent[2..6].to_vec();
    s.rx(peer_path(&a, &me, &[0x31, 0x32], 3, &ack, Some(2)));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // Direct now (path known): est timeout over 2 hops.
    s.app(send_txt(0, 0, RTC_BASE + 2, &a.pk(), b"direct now"));
    // Raw and control data (zero hop).
    s.rx(peer_plain(
        PeerKind::Raw,
        &a,
        b"\x01\x02\x03\x04raw payload",
    ));
    s.rx(peer_plain(PeerKind::Control, &a, b"\x90\x05control"));
    // Flood login to Rpt1: the response arrives inside a PATH return.
    s.app(cmd(CMD_SEND_LOGIN, &[&r.pk()[..], b"pw"].concat()));
    let mut resp = le32(RTC_BASE + 90).to_vec();
    resp.extend_from_slice(&[0, 0, 0, 0x01, 0, 0, 0, 0, 7]);
    s.rx(peer_path(&r, &me, &[0x41], 1, &resp, Some(1)));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &r.pk()));
    // Messages queued, a sync started, the link drops before the next SYNC: the peeked message
    // is sent again after reconnecting.
    s.rx(peer_txt(&d, &me, RTC_BASE + 3, TXT_TYPE_PLAIN, "one", None));
    s.rx(peer_txt(&d, &me, RTC_BASE + 4, TXT_TYPE_PLAIN, "two", None));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.disconnect();
    s.connect();
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // A full dump (the harness link never refuses a frame, so a dump cannot be cut mid-way).
    s.app(vec![CMD_GET_CONTACTS]);
    s
}

fn s_autoadd() -> Session {
    let mut s = Session::new(
        "autoadd",
        "adverts under auto-add and manual add (per-type bits, max hops), NEW_ADVERT vs ADVERT pushes, location in adverts",
    );
    let mk = |seed: u8, name: &'static str, kind: u8| Peer {
        id: keypair(seed),
        name,
        kind,
    };
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    // Auto-add (default): a chat node is added (NEW_ADVERT), then re-advertises (ADVERT).
    s.rx(peer_advert(&mk(0x81, "Auto1", 1), RTC_BASE - 50, 0));
    s.rx(peer_advert(&mk(0x81, "Auto1", 1), RTC_BASE - 40, 1));
    // Manual add: chat bit only.
    s.app(cmd(CMD_SET_OTHER_PARAMS, &[1]));
    s.app(cmd(CMD_SET_AUTOADD_CONFIG, &[0x02, 2]));
    s.rx(peer_advert(&mk(0x82, "Chat2", 1), RTC_BASE - 30, 1));
    s.rx(peer_advert(&mk(0x83, "Rep3", 2), RTC_BASE - 29, 1));
    s.rx(peer_advert(&mk(0x84, "Room4", 3), RTC_BASE - 28, 0));
    s.rx(peer_advert(&mk(0x85, "Sens5", 4), RTC_BASE - 27, 0));
    s.rx(peer_advert(&mk(0x86, "FarChat", 1), RTC_BASE - 26, 3));
    s.app(cmd(CMD_SET_AUTOADD_CONFIG, &[0x1c, 0]));
    s.rx(peer_advert(&mk(0x87, "Rep7", 2), RTC_BASE - 25, 5));
    s.rx(peer_advert(&mk(0x88, "Chat8", 1), RTC_BASE - 24, 0));
    s.app(vec![CMD_GET_CONTACTS]);
    // An advert with a location (flags 0x91: chat, latlon, name).
    let p = mk(0x89, "Geo9", 1);
    let mut r = base_req(PeerKind::Advert, &p, &[0; 32]);
    let mut ad = vec![0x91u8];
    ad.extend_from_slice(&52_520_008i32.to_le_bytes());
    ad.extend_from_slice(&13_404_954i32.to_le_bytes());
    ad.extend_from_slice(b"Geo9");
    r.data = ad;
    r.rtc = RTC_BASE - 20;
    r.flood_hops = Some(0);
    s.app(cmd(CMD_SET_OTHER_PARAMS, &[0]));
    s.rx(zc_peer_packet(&r));
    s.app(vec![CMD_GET_CONTACTS]);
    s
}

fn s_advert_type_none() -> Session {
    let mut s = Session::new(
        "advert_type_none",
        "ZephCore 1.19.1: a signed advert whose type nibble is 0 (ADV_TYPE_NONE) is ignored after the name check: no contact, no push, no replay state; a known contact is left unchanged",
    );
    let mk = |seed: u8, name: &'static str, kind: u8| Peer {
        id: keypair(seed),
        name,
        kind,
    };
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    // Type NONE, new key: repeats must not create a contact or a NEW_ADVERT push.
    s.rx(peer_advert(&mk(0x91, "NoneA", 0), RTC_BASE - 50, 0));
    s.rx(peer_advert(&mk(0x91, "NoneA", 0), RTC_BASE - 49, 1));
    s.app(vec![CMD_GET_CONTACTS]);
    // The same key as a chat node (a newer timestamp) is added: no replay state was kept.
    s.rx(peer_advert(&mk(0x91, "NoneA", 1), RTC_BASE - 48, 0));
    s.app(vec![CMD_GET_CONTACTS]);
    // The known chat contact adverts as type NONE with a newer timestamp and a new name: ignored (no ADVERT push, type and name kept).
    s.rx(peer_advert(&mk(0x91, "NoneB", 0), RTC_BASE - 47, 0));
    s.app(vec![CMD_GET_CONTACTS]);
    // A chat advert at the NONE advert's own timestamp is accepted: the last accepted one is RTC_BASE - 48,
    // so a NONE advert that moved the replay state to RTC_BASE - 47 would make this a replay and drop it.
    s.rx(peer_advert(&mk(0x91, "NoneA", 1), RTC_BASE - 47, 0));
    s.app(vec![CMD_GET_CONTACTS]);
    // A later chat re-advert is accepted too, and the name is still NoneA.
    s.rx(peer_advert(&mk(0x91, "NoneA", 1), RTC_BASE - 46, 0));
    s.app(vec![CMD_GET_CONTACTS]);
    s
}

fn s_queue_full() -> Session {
    let mut s = Session::new(
        "queue_full",
        "260 channel messages and 256 direct ones, all short: the offline queue is a ring of 256 x 173 bytes, so none is dropped; sync order across the two kinds",
    );
    let [a, ..] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0,
        &[],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.gap = 60;
    // Two DMs, then 260 channel messages: more than 256 entries, far less than the ring's bytes.
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 900,
        TXT_TYPE_PLAIN,
        "dm first",
        None,
    ));
    s.rx(peer_txt(
        &a,
        &me,
        RTC_BASE - 899,
        TXT_TYPE_PLAIN,
        "dm second",
        None,
    ));
    for k in 0..260u32 {
        s.rx(peer_channel_txt(
            &a,
            &PUBLIC_PSK,
            RTC_BASE - 800 + k,
            &format!("ch {k}"),
            0,
        ));
    }
    s.gap = GAP;
    for _ in 0..4 {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
    // 256 DMs on top: still no eviction, and the synced head stays the head.
    s.gap = 60;
    for k in 0..256u32 {
        s.rx(peer_txt(
            &a,
            &me,
            RTC_BASE - 500 + k,
            TXT_TYPE_PLAIN,
            &format!("dm {k}"),
            None,
        ));
    }
    s.gap = GAP;
    for _ in 0..3 {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
    s
}

/// Messages whose frame has the full 172 bytes: the queue holds exactly 256 of them.
fn s_queue_full_frames() -> Session {
    let mut s = Session::new(
        "queue_full_frames",
        "offline queue filled with full-length frames (256 fit): the oldest direct message is dropped when no channel message is queued, a channel message goes first when one is, and a message already given to the app can be the one evicted",
    );
    let [a, ..] = peers();
    let me = pub_of(&identity());
    // 16 bytes of header in front of a direct text, 11 and "Alice: " in front of a channel text.
    let long = |tag: String, len: usize| format!("{tag:x<len$}");
    let dm = |k: u32| {
        peer_txt(
            &a,
            &me,
            RTC_BASE - 900 + k,
            TXT_TYPE_PLAIN,
            &long(format!("dm {k} "), 156),
            None,
        )
    };
    let ch = |k: u32| {
        peer_channel_txt(
            &a,
            &PUBLIC_PSK,
            RTC_BASE - 900 + k,
            &long(format!("ch {k} "), 154),
            0,
        )
    };
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0,
        &[],
        "Alice",
        RTC_BASE - 1000,
        None,
        None,
    ));
    s.gap = 60;
    for k in 0..259 {
        s.rx(dm(k));
    }
    s.gap = GAP;
    // The head is given to the app, and then evicted by the next message.
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    s.rx(dm(259));
    s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    // Two channel messages evict direct ones; the direct messages after them evict the channel ones.
    s.rx(ch(260));
    s.rx(ch(261));
    for k in 262..265 {
        s.rx(dm(k));
    }
    for _ in 0..3 {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
    s
}

fn s_table_full() -> Session {
    let mut s = Session::new(
        "table_full",
        "250 contacts (ZephCore MAX_CONTACTS): ERR_TABLE_FULL, a full dump, CONTACTS_FULL and overwrite of the oldest on adverts",
    );
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.gap = 20;
    let mut g = Rng(0x7AB1E);
    for k in 0..251u32 {
        let mut pk = g.arr::<32>();
        pk[0] = 0x20 + (k % 64) as u8;
        s.app(add_contact(
            &pk,
            1,
            0,
            0xFF,
            &[],
            &format!("c{k}"),
            RTC_BASE - 1000,
            None,
            Some(RTC_BASE - 100_000 + k),
        ));
    }
    s.gap = GAP;
    s.app(cmd(CMD_GET_CONTACTS, &le32(RTC_BASE - 99_800)));
    // Auto-add on a full table: CONTACTS_FULL, then with overwrite-oldest a CONTACT_DELETED.
    let p = Peer {
        id: keypair(0x91),
        name: "Late",
        kind: 1,
    };
    s.rx(peer_advert(&p, RTC_BASE - 10, 0));
    s.app(cmd(CMD_SET_AUTOADD_CONFIG, &[0x01, 0]));
    s.rx(peer_advert(&p, RTC_BASE - 5, 0));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &p.pk()));
    s
}

fn s_reboot() -> Session {
    let mut s = Session::new(
        "reboot",
        "CMD_REBOOT and CMD_FACTORY_RESET with and without their magic words (the reboot is recorded in effects, not run)",
    );
    s.app(cmd(0x13, b"reboo"));
    s.app(cmd(0x13, b"Reboot"));
    s.app(cmd(0x33, b"rese"));
    s.app(cmd(0x33, b"reset"));
    s.app(cmd(0x13, b"reboot now"));
    s
}

/// A TXT_MSG datagram sent direct (zero hop) with attempt number `attempt` (0..=3, in the flags).
fn peer_txt_attempt(
    p: &Peer,
    dest: &[u8; 32],
    ts: u32,
    txt_type: u8,
    attempt: u8,
    text: &str,
) -> Vec<u8> {
    peer_txt_routed(p, dest, ts, txt_type, attempt, text, None)
}

/// As [`peer_txt_attempt`], flooded with `flood` hops taken when given.
fn peer_txt_routed(
    p: &Peer,
    dest: &[u8; 32],
    ts: u32,
    txt_type: u8,
    attempt: u8,
    text: &str,
    flood: Option<u8>,
) -> Vec<u8> {
    let mut pl = le32(ts).to_vec();
    pl.push((txt_type << 2) | (attempt & 3));
    pl.extend_from_slice(text.as_bytes());
    peer_datagram(p, dest, PAYLOAD_TYPE_TXT_MSG, &pl, flood)
}

/// The expected ACK of the `SENT` frame app step `i` wrote (run through the oracle).
fn sent_ack(s: &mut Session, i: usize) -> [u8; 4] {
    let sent = s.frame(i, 0x06);
    sent[2..6].try_into().unwrap()
}

/// Path type ACK, for `peer_path`.
const PAYLOAD_TYPE_ACK: u8 = 0x03;

/// Milliseconds that outlast the wait ZephCore gives a direct text over a short route.
const PAST_DIRECT_WAIT: u32 = 20_000;

fn s_route_hold() -> Session {
    let mut s = Session::new(
        "route_hold",
        "ZephCore 1.19.0 route hold: a direct text ACKed over the stored route keeps that route when a path return brings another (its ACK still confirmed); one unanswered direct text keeps it, two in a row let it go; RESET_PATH lets it go",
    );
    let [a, ..] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        1,
        &[0x31],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    // Direct text over [31], ACKed: the route is held.
    let i = s.app(send_txt(0, 0, RTC_BASE + 1, &a.pk(), b"one"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_ack(&a, u32::from_le_bytes(ack)));
    // A flooded path return with another route ([55 56]) carrying the next text's ACK: the ACK is
    // confirmed, the route stays [31] (no PATH_UPDATED), the reciprocal path is still sent.
    let i = s.app(send_txt(0, 0, RTC_BASE + 2, &a.pk(), b"two"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_path(
        &a,
        &me,
        &[0x55, 0x56],
        PAYLOAD_TYPE_ACK,
        &ack,
        Some(2),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // A path return naming the held route itself goes through as before.
    s.rx(peer_path(
        &a,
        &me,
        &[0x31],
        PAYLOAD_TYPE_ACK,
        &[0xE1, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // One direct text that gets no ACK: still held.
    s.app(send_txt(0, 0, RTC_BASE + 3, &a.pk(), b"lost one"));
    s.wait(PAST_DIRECT_WAIT);
    s.rx(peer_path(
        &a,
        &me,
        &[0x57],
        PAYLOAD_TYPE_ACK,
        &[0xE2, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // A second one in a row: the hold ends, the next path return replaces the route.
    s.app(send_txt(0, 0, RTC_BASE + 4, &a.pk(), b"lost two"));
    s.wait(PAST_DIRECT_WAIT);
    s.rx(peer_path(
        &a,
        &me,
        &[0x58],
        PAYLOAD_TYPE_ACK,
        &[0xE3, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // A miss, then a delivery, then a miss: never two in a row, so still held.
    s.app(send_txt(0, 0, RTC_BASE + 5, &a.pk(), b"miss"));
    s.wait(PAST_DIRECT_WAIT);
    let i = s.app(send_txt(0, 0, RTC_BASE + 6, &a.pk(), b"hit"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_ack(&a, u32::from_le_bytes(ack)));
    s.app(send_txt(0, 0, RTC_BASE + 7, &a.pk(), b"miss again"));
    s.wait(PAST_DIRECT_WAIT);
    s.rx(peer_path(
        &a,
        &me,
        &[0x59],
        PAYLOAD_TYPE_ACK,
        &[0xE4, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // A late ACK of a text whose wait ran out is still confirmed (and proves the route).
    let i = s.app(send_txt(0, 0, RTC_BASE + 8, &a.pk(), b"slow"));
    let ack = sent_ack(&mut s, i);
    s.wait(PAST_DIRECT_WAIT);
    s.rx(peer_ack(&a, u32::from_le_bytes(ack)));
    // RESET_PATH lets it go: the held route comes back by a path return, then another replaces it.
    s.app(cmd(CMD_RESET_PATH, &a.pk()));
    s.rx(peer_path(
        &a,
        &me,
        &[0x58],
        PAYLOAD_TYPE_ACK,
        &[0xE5, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.rx(peer_path(
        &a,
        &me,
        &[0x5A, 0x5B, 0x5C],
        PAYLOAD_TYPE_ACK,
        &[0xE6, 0xEE, 0xEE, 0xEE],
        Some(3),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // A flooded text (path unknown) proves no route: its ACK does not hold one.
    s.app(cmd(CMD_RESET_PATH, &a.pk()));
    let i = s.app(send_txt(0, 0, RTC_BASE + 9, &a.pk(), b"flood"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_path(&a, &me, &[0x61], PAYLOAD_TYPE_ACK, &ack, Some(1)));
    s.rx(peer_path(
        &a,
        &me,
        &[0x62],
        PAYLOAD_TYPE_ACK,
        &[0xE7, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    s
}

fn s_route_hold_hash_size() -> Session {
    let mut s = Session::new(
        "route_hold_hash_size",
        "ZephCore 1.19.0 route hold with multi-byte path hashes: the route fingerprint covers the encoded length byte, so one 2-byte hop [31 32] (length 0x41) and two 1-byte hops [31][32] (length 0x02) are different routes",
    );
    let [a, ..] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    // Alice is one hop away through a repeater with the 2-byte hash 31 32.
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        0x41,
        &[0x31, 0x32],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // A direct text over it, ACKed: the route is held.
    let i = s.app(send_txt(0, 0, RTC_BASE + 1, &a.pk(), b"two-byte hop"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_ack(&a, u32::from_le_bytes(ack)));
    // The same bytes as two 1-byte hops: another route, so the held one stays.
    s.rx(peer_path_encoded(
        &a,
        &me,
        &[0x31, 0x32],
        0x02,
        PAYLOAD_TYPE_ACK,
        &[0xD1, 0xEE, 0xEE, 0xEE],
        Some(2),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // The same bytes at length 0x41: the held route itself, which goes through.
    s.rx(peer_path_encoded(
        &a,
        &me,
        &[0x31, 0x32],
        0x41,
        PAYLOAD_TYPE_ACK,
        &[0xD2, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // Reset, then the two 1-byte hops are stored and proven; the 2-byte hop is now the other
    // route and is kept out.
    s.app(cmd(CMD_RESET_PATH, &a.pk()));
    s.rx(peer_path_encoded(
        &a,
        &me,
        &[0x31, 0x32],
        0x02,
        PAYLOAD_TYPE_ACK,
        &[0xD3, 0xEE, 0xEE, 0xEE],
        Some(2),
    ));
    let i = s.app(send_txt(0, 0, RTC_BASE + 2, &a.pk(), b"two one-byte hops"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_ack(&a, u32::from_le_bytes(ack)));
    s.rx(peer_path_encoded(
        &a,
        &me,
        &[0x31, 0x32],
        0x41,
        PAYLOAD_TYPE_ACK,
        &[0xD4, 0xEE, 0xEE, 0xEE],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    s
}

fn s_route_hold_lru() -> Session {
    let mut s = Session::new(
        "route_hold_lru",
        "ZephCore 1.19.0 route hold covers eight contacts: a ninth delivery replaces the route proven longest ago",
    );
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    let names = ["H0", "H1", "H2", "H3", "H4", "H5", "H6", "H7", "H8"];
    let ps: Vec<Peer> = names
        .iter()
        .enumerate()
        .map(|(k, n)| Peer {
            id: keypair(0xA0 + k as u8),
            name: n,
            kind: 1,
        })
        .collect();
    for (k, p) in ps.iter().enumerate() {
        s.app(add_contact(
            &p.pk(),
            1,
            0,
            1,
            &[0x20 + k as u8],
            p.name,
            RTC_BASE - 500,
            None,
            None,
        ));
    }
    // Each in turn proves its route; the ninth replaces the first.
    for (k, p) in ps.iter().enumerate() {
        let i = s.app(send_txt(0, 0, RTC_BASE + 1 + k as u32, &p.pk(), b"prove"));
        let ack = sent_ack(&mut s, i);
        s.rx(peer_ack(p, u32::from_le_bytes(ack)));
    }
    // A path return with another route to each: the first is replaced, the other eight stay.
    for (k, p) in ps.iter().enumerate() {
        s.rx(peer_path(
            p,
            &me,
            &[0x70 + k as u8],
            PAYLOAD_TYPE_ACK,
            &[0xEE; 4],
            Some(1),
        ));
    }
    s.app(vec![CMD_GET_CONTACTS]);
    s
}

fn s_repeat_ack() -> Session {
    let mut s = Session::new(
        "repeat_ack",
        "ZephCore 1.19.0 flood ACK for a repeated DM: a new direct text is ACKed direct; its first repeat (same timestamp, next attempt) gets a flooded ACK and lets a held route go; later repeats are ACKed direct again; a flooded repeat gets a path return; signed texts likewise",
    );
    let [a, _r, _c, d] = peers();
    let me = pub_of(&identity());
    s.app(vec![CMD_DEVICE_QUERY, 3]);
    s.app(add_contact(
        &a.pk(),
        1,
        0,
        1,
        &[0x31],
        "Alice",
        RTC_BASE - 500,
        None,
        None,
    ));
    s.app(add_contact(
        &d.pk(),
        1,
        0,
        0,
        &[],
        "Dave",
        RTC_BASE - 500,
        None,
        None,
    ));
    // Alice's route is proven.
    let i = s.app(send_txt(0, 0, RTC_BASE + 1, &a.pk(), b"hello"));
    let ack = sent_ack(&mut s, i);
    s.rx(peer_ack(&a, u32::from_le_bytes(ack)));
    // A text from Alice, ACKed over [31].
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 50,
        TXT_TYPE_PLAIN,
        0,
        "did you get it",
    ));
    // Her app never saw the ACK and sends it again: this ACK floods, and the route is let go.
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 50,
        TXT_TYPE_PLAIN,
        1,
        "did you get it",
    ));
    // Later repeats of the same text: ACKed direct again, once per text.
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 50,
        TXT_TYPE_PLAIN,
        2,
        "did you get it",
    ));
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 50,
        TXT_TYPE_PLAIN,
        3,
        "did you get it",
    ));
    // The route was let go: a path return with another one replaces it.
    s.rx(peer_path(
        &a,
        &me,
        &[0x44],
        PAYLOAD_TYPE_ACK,
        &[0xEE; 4],
        Some(1),
    ));
    s.app(cmd(CMD_GET_CONTACT_BY_KEY, &a.pk()));
    // Another text: ACKed direct over the new route.
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 40,
        TXT_TYPE_PLAIN,
        0,
        "new text",
    ));
    // A repeat that arrives by flood is answered with a path return, as any flood.
    s.rx(peer_txt_routed(
        &a,
        &me,
        RTC_BASE - 40,
        TXT_TYPE_PLAIN,
        1,
        "new text",
        Some(2),
    ));
    // Dave (zero-hop route, never proven): the first repeat still floods its ACK.
    s.rx(peer_txt_attempt(
        &d,
        &me,
        RTC_BASE - 30,
        TXT_TYPE_PLAIN,
        0,
        "hi",
    ));
    s.rx(peer_txt_attempt(
        &d,
        &me,
        RTC_BASE - 30,
        TXT_TYPE_PLAIN,
        1,
        "hi",
    ));
    // The same timestamp from another sender is another text.
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 30,
        TXT_TYPE_PLAIN,
        0,
        "hi",
    ));
    // A signed text and its repeat.
    let mut sig = le32(RTC_BASE - 20).to_vec();
    sig.push(TXT_TYPE_SIGNED_PLAIN << 2);
    sig.extend_from_slice(&a.pk()[..4]);
    sig.extend_from_slice(b"signed");
    s.rx(peer_datagram(&a, &me, PAYLOAD_TYPE_TXT_MSG, &sig, None));
    let mut sig1 = sig.clone();
    sig1.extend_from_slice(&[0, 0]); // more padding: another packet, the same text
    s.rx(peer_datagram(&a, &me, PAYLOAD_TYPE_TXT_MSG, &sig1, None));
    // Eight newer texts push the first out of the ring: its next copy counts as new.
    for k in 0..8u32 {
        s.rx(peer_txt_attempt(
            &d,
            &me,
            RTC_BASE - 10 + k,
            TXT_TYPE_PLAIN,
            0,
            "fill",
        ));
    }
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 50,
        TXT_TYPE_PLAIN,
        0,
        "did you get it?",
    ));
    s.rx(peer_txt_attempt(
        &a,
        &me,
        RTC_BASE - 50,
        TXT_TYPE_PLAIN,
        1,
        "did you get it?",
    ));
    // (The last two carry other text under the same timestamp, so they are not duplicates of
    // the first copies.)
    for _ in 0..12 {
        s.app(vec![CMD_SYNC_NEXT_MESSAGE]);
    }
    s
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    for s in [
        s_info(),
        s_short(),
        s_contacts(),
        s_messages(),
        s_send(),
        s_channels(),
        s_sign(),
        s_cli(),
        s_boot_store(),
        s_vcontact(),
        s_inbound(),
        s_autoadd(),
        s_advert_type_none(),
        s_queue_full(),
        s_table_full(),
        s_reboot(),
        s_vcontact_chat(),
        s_vcontact_dedup(),
        s_vcontact_lookup(),
        s_vcontact_flags(),
        s_vcontact_remove(),
        s_vcontact_telemetry(),
        s_vcontact_off(),
        s_vcontact_dump(),
        s_vcontact_clock(),
        s_route_hold(),
        s_route_hold_lru(),
        s_repeat_ack(),
        s_route_hold_hash_size(),
        s_queue_full_frames(),
    ] {
        s.case(&mut out);
    }
    out
}

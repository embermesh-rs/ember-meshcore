//! Room suite: transcripts of ZephCore's real `RoomServerMesh` (app/RoomServerMesh.cpp, helpers/CommonCLI.cpp
//! room build) over a scripted target (`oracle/src/room_harness.cpp`). Same model as `sensor.rs`: one scripted node,
//! timed inputs (received frames, local CLI lines), every radio TX and CLI reply recorded; inputs that depend on
//! outputs (the ACK for a pushed post) are computed from the live run. Timestamps the clients send are the node's
//! RTC (`RTC_BASE + t / 1000`) plus an offset, as real clients do.

use super::{Rng, Sources, emit, hex};
use crate::ffi::{Oracle, up_encrypt_then_mac, up_sha256_2};
use crate::ffi_p5::{Room, RoomConfig};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Room-server transcripts from ZephCore RoomServerMesh (login guest/admin/replay/limiter, posts and ACKs, push engine, requests, KEEP_ALIVE, remote CLI, local CLI, ACL file bytes)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/app/RoomServerMesh.cpp",
        "zephcore/app/RoomServerMesh.h",
        "zephcore/helpers/CommonCLI.cpp",
        "zephcore/helpers/MeshTimeSync.cpp",
    ],
    up_project: Some("(not used: the room server is compared with ZephCore only)"),
    zc_project: Some(
        "ZephCore app/RoomServerMesh.cpp + helpers/CommonCLI.cpp (room build) over oracle/rshim (LoRaRadio, lora.h, devicetree.h) and the companion oracle's GPS/LED/sensor stand-ins; in-memory RepeaterDataStore",
    ),
};

const RTC_BASE: u32 = 1_790_000_000;
const HOT_MS: u32 = 12_000;

const FLOOD: u8 = 1;
const DIRECT: u8 = 2;
const REQ: u8 = 0;
const RESPONSE: u8 = 1;
const TXT: u8 = 2;
const ACK: u8 = 3;
const ANON: u8 = 7;
const PATH: u8 = 8;

/// The RTC at scripted time `t` ms.
fn rtc(t: u32) -> u32 {
    RTC_BASE + t / 1000
}

struct Client {
    prv: [u8; 64],
    pubk: [u8; 32],
}

impl Client {
    fn new(seed: u8) -> Client {
        let (pubk, prv) = Oracle::Upstream.keypair(&[seed; 32]);
        Client { prv, pubk }
    }
    fn secret(&self, rep: &[u8; 32]) -> [u8; 32] {
        Oracle::Upstream.ecdh(&self.prv, rep)
    }
    fn frame(route: u8, ty: u8, path: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut v = vec![route | (ty << 2), path.len() as u8];
        v.extend_from_slice(path);
        v.extend_from_slice(payload);
        v
    }
    fn login(&self, rep: &[u8; 32], ts: u32, pw: &[u8], route: u8, path: &[u8]) -> Vec<u8> {
        self.login_since(rep, ts, 0, pw, route, path)
    }
    /// Room login: `[timestamp(4)][sync_since(4)][password]`.
    fn login_since(
        &self,
        rep: &[u8; 32],
        ts: u32,
        since: u32,
        pw: &[u8],
        route: u8,
        path: &[u8],
    ) -> Vec<u8> {
        let mut data = ts.to_le_bytes().to_vec();
        data.extend_from_slice(&since.to_le_bytes());
        data.extend_from_slice(pw);
        data.push(0);
        let mut p = vec![rep[0]];
        p.extend_from_slice(&self.pubk);
        p.extend(up_encrypt_then_mac(&self.secret(rep), &data));
        Self::frame(route, ANON, path, &p)
    }
    fn datagram(&self, rep: &[u8; 32], ty: u8, plain: &[u8], route: u8, path: &[u8]) -> Vec<u8> {
        let mut p = vec![rep[0], self.pubk[0]];
        p.extend(up_encrypt_then_mac(&self.secret(rep), plain));
        Self::frame(route, ty, path, &p)
    }
    fn req(&self, rep: &[u8; 32], ts: u32, body: &[u8], route: u8, path: &[u8]) -> Vec<u8> {
        let mut plain = ts.to_le_bytes().to_vec();
        plain.extend_from_slice(body);
        self.datagram(rep, REQ, &plain, route, path)
    }
    #[allow(dead_code)]
    fn txt(&self, rep: &[u8; 32], ts: u32, flags: u8, text: &str) -> Vec<u8> {
        let mut plain = ts.to_le_bytes().to_vec();
        plain.push(flags << 2);
        plain.extend_from_slice(text.as_bytes());
        self.datagram(rep, TXT, &plain, DIRECT, &[])
    }
    /// Decrypts a datagram (`dest | src | MAC | cipher`) the node sent to this client.
    fn open(&self, rep: &[u8; 32], frame: &[u8]) -> Option<(u8, Vec<u8>)> {
        let ty = (frame[0] >> 2) & 15;
        if !matches!(ty, RESPONSE | TXT | PATH) {
            return None;
        }
        let h = 1 + if matches!(frame[0] & 3, 0 | 3) { 4 } else { 0 };
        let at = h + 1 + usize::from(frame[h] & 63) * (usize::from(frame[h] >> 6) + 1);
        let p = frame.get(at..)?;
        if p.len() < 4 || p[0] != self.pubk[0] || p[1] != rep[0] {
            return None;
        }
        let plain = crate::ffi::up_mac_then_decrypt(&self.secret(rep), &p[2..]);
        (!plain.is_empty()).then_some((ty, plain))
    }
}

struct Lab {
    s: Room,
    pubk: [u8; 32],
    t: u32,
    hot: Vec<(u32, u32)>,
    inputs: Vec<Value>,
    out: Vec<Value>,
    cfg: Value,
    booted: bool,
    grid: u32,
}

impl Lab {
    fn new(label: &str) -> Lab {
        let (pubk, prv) = Oracle::Upstream.keypair(&[0x6b; 32]);
        let mut id = [0u8; 96];
        id[..64].copy_from_slice(&prv);
        id[64..].copy_from_slice(&pubk);
        let rng = Rng(0x524f_4f4d_0000_0001 ^ label.len() as u64).bytes(8192);
        let cfg = RoomConfig {
            self_prv_pub: id,
            rng: std::ptr::null(),
            rng_len: 0,
            airtime_base_ms: 40,
            airtime_per_byte_ms: 1,
            rtc_base: RTC_BASE,
            t_start: 0,
        };
        let s = Room::new(cfg, rng.clone());
        let cfg = json!({"self_prv": hex(&prv), "self_pub": hex(&pubk), "rng": hex(&rng),
            "airtime_base_ms": 40, "airtime_per_byte_ms": 1, "rtc_base": RTC_BASE});
        Lab {
            s,
            pubk,
            t: 0,
            hot: vec![(0, 3000)],
            inputs: vec![],
            out: vec![],
            cfg,
            booted: false,
            grid: 1000,
        }
    }

    fn due(&self, t: u32) -> bool {
        t.is_multiple_of(self.grid) || self.hot.iter().any(|&(a, b)| t >= a && t <= b)
    }

    fn run_to(&mut self, t_end: u32) {
        let mut t = self.t;
        if !self.booted {
            self.booted = true;
            self.s.tick(0);
            self.out.extend(self.s.events());
        }
        while t < t_end {
            t += 1;
            if self.due(t) {
                self.apply_inputs_at(t, false);
                self.s.tick(t);
                self.apply_inputs_at(t, true);
                self.out.extend(self.s.events());
            }
        }
        self.t = t_end;
    }

    fn apply_inputs_at(&mut self, t: u32, cli: bool) {
        let evs: Vec<Value> = self
            .inputs
            .iter()
            .filter(|e| e["t"] == t && e["applied"] != true && (e["ev"] == "cli") == cli)
            .cloned()
            .collect();
        for e in evs {
            match e["ev"].as_str().unwrap() {
                "rx" => {
                    let f = super::unhex(e["frame"].as_str().unwrap());
                    self.s.rx(&f, 5.0, -70.0, 1.0);
                }
                "cli" => self.s.cli(e["cmd"].as_str().unwrap()),
                other => panic!("{other}"),
            }
            for x in &mut self.inputs {
                if *x == e {
                    x["applied"] = json!(true);
                }
            }
        }
    }

    fn input(&mut self, t: u32, ev: Value, hot_ms: u32) {
        assert!(
            t > self.t || (t == self.t && self.t == 0),
            "inputs go forward in time"
        );
        self.hot.push((t, t + hot_ms));
        if t > 0 {
            self.run_to(t - 1);
        }
        let mut e = ev;
        e["t"] = json!(t);
        self.inputs.push(e);
        self.t = t.saturating_sub(1);
        self.run_to(t);
    }
    fn rx(&mut self, t: u32, frame: &[u8]) {
        self.input(t, json!({"ev": "rx", "frame": hex(frame)}), HOT_MS);
    }
    fn rx_long(&mut self, t: u32, frame: &[u8], hot_ms: u32) {
        self.input(t, json!({"ev": "rx", "frame": hex(frame)}), hot_ms);
    }
    fn cli(&mut self, t: u32, cmd: &str) {
        self.input(t, json!({"ev": "cli", "cmd": cmd}), 1500);
    }

    /// Frames the node sent to `c`, decrypted: `(t, type, plain)`.
    fn to_client(&self, c: &Client) -> Vec<(u64, u8, Vec<u8>)> {
        self.out
            .iter()
            .filter(|e| e["ev"] == "tx")
            .filter_map(|e| {
                let f = super::unhex(e["bytes"].as_str().unwrap());
                c.open(&self.pubk, &f)
                    .map(|(ty, p)| (e["t"].as_u64().unwrap(), ty, p))
            })
            .collect()
    }

    /// The ACK frame for the latest signed-text push (flags 2) the node sent `c`.
    fn ack_for_last_push(&self, c: &Client) -> Vec<u8> {
        let (_, _, plain) = self
            .to_client(c)
            .into_iter()
            .rfind(|(_, ty, p)| *ty == TXT && p.len() > 9 && p[4] >> 2 == 2)
            .expect("a post was pushed");
        let end = plain.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let crc = up_sha256_2(&plain[..end], &c.pubk, 4);
        Client::frame(FLOOD, ACK, &[], &crc)
    }

    fn finish(mut self, t_end: u32) -> (Value, Value) {
        self.run_to(t_end);
        let files: Vec<Value> = ["/acl", "/regions2"]
            .iter()
            .filter_map(|p| self.s.file(p).map(|b| json!({"path": p, "bytes": hex(&b)})))
            .collect();
        let mut inputs = self.inputs.clone();
        for e in &mut inputs {
            e.as_object_mut().unwrap().remove("applied");
        }
        let mut hot = self.hot.clone();
        hot.sort_unstable();
        let mut input = self.cfg.clone();
        input["events"] = Value::Array(inputs);
        input["hot"] = json!(hot);
        input["t_end"] = json!(t_end);
        input["grid"] = json!(self.grid);
        (input, json!({"out": self.out, "files": files}))
    }
}

fn case(out: &mut Vec<Value>, id: &str, note: &str, (input, expect): (Value, Value)) {
    emit(
        out,
        id,
        "room_session",
        input,
        None,
        Some(expect),
        Some(note),
    );
}

fn le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// A text message to the room: `[ts(4)][flags << 2 | attempt][text]`.
fn txt(c: &Client, rep: &[u8; 32], ts: u32, flags: u8, text: &str) -> Vec<u8> {
    let mut plain = ts.to_le_bytes().to_vec();
    plain.push(flags << 2);
    plain.extend_from_slice(text.as_bytes());
    c.datagram(rep, TXT, &plain, DIRECT, &[])
}

/// A PATH packet from `c`: tells the room the path to it (`path` of one-byte hashes), optionally carrying
/// an ACK as the extra.
fn path_to_room(c: &Client, rep: &[u8; 32], path: &[u8], ack: Option<[u8; 4]>) -> Vec<u8> {
    let mut plain = vec![path.len() as u8];
    plain.extend_from_slice(path);
    match ack {
        Some(a) => {
            plain.push(ACK);
            plain.extend_from_slice(&a);
        }
        None => {
            plain.push(0xFF);
            plain.extend_from_slice(&[1, 2, 3, 4]);
        }
    }
    c.datagram(rep, PATH, &plain, FLOOD, &[0x55])
}

fn lab_clients() -> (Client, Client, Client) {
    (Client::new(0x41), Client::new(0x47), Client::new(0x58))
}

/// R1: login (admin, guest password, wrong password, replay, blank, read-only, limiter, flood).
fn r1(out: &mut Vec<Value>) {
    let mut l = Lab::new("r1");
    let (a, g, x) = lab_clients();
    let rep = l.pubk;
    l.cli(1_000, "set guest.password hello");
    l.cli(1_500, "get guest.password");
    l.rx(5_000, &a.login(&rep, rtc(5_000), b"password", DIRECT, &[]));
    l.rx(6_000, &a.login(&rep, rtc(5_000), b"password", DIRECT, &[]));
    l.rx(7_000, &g.login(&rep, rtc(7_000), b"nope", DIRECT, &[]));
    l.rx(8_000, &g.login(&rep, rtc(8_000), b"hello", DIRECT, &[]));
    l.rx(9_000, &g.login(&rep, rtc(9_000), b"", DIRECT, &[]));
    l.rx(10_000, &x.login(&rep, rtc(10_000), b"", DIRECT, &[]));
    l.cli(11_000, "set allow.read.only on");
    l.rx(
        12_000,
        &x.login(&rep, rtc(12_000), b"whatever", DIRECT, &[]),
    );
    l.cli(13_000, "set allow.read.only off");
    for k in 0..5u32 {
        l.rx(
            14_000 + k * 1_000,
            &Client::new(0x60 + k as u8).login(&rep, rtc(14_000 + k * 1000), b"bad", DIRECT, &[]),
        );
    }
    l.rx(
        20_000,
        &a.login(&rep, rtc(20_000), b"password", FLOOD, &[0x11, 0x22]),
    );
    l.rx(
        22_000,
        &g.login_since(&rep, rtc(22_000), rtc(1_000), b"hello", FLOOD, &[0x33]),
    );
    l.rx(
        24_000,
        &x.login(&rep, rtc(24_000), b"password", DIRECT, &[]),
    );
    case(
        out,
        "room/r1-login",
        "R1: admin login, replay, wrong password, guest password (read-write), blank for known/unknown, allow.read.only guest, five wrong passwords (limiter), flood logins with a path, admin login by a third client",
        l.finish(40_000),
    );
}

/// R2: posts, ACKs and the push engine (ordering, ACK, timeouts, stop and resume).
fn r2(out: &mut Vec<Value>) {
    let mut l = Lab::new("r2");
    let (a, g, _x) = lab_clients();
    let rep = l.pubk;
    l.cli(1_000, "set guest.password hello");
    l.rx(5_000, &a.login(&rep, rtc(5_000), b"password", DIRECT, &[]));
    l.rx(6_000, &g.login(&rep, rtc(6_000), b"hello", DIRECT, &[]));
    l.rx(10_000, &txt(&g, &rep, rtc(10_000), 0, "hello room"));
    l.run_to(14_000);
    let ack = l.ack_for_last_push(&a);
    l.rx(15_000, &ack);
    l.rx(18_000, &txt(&a, &rep, rtc(18_000), 0, "first reply"));
    l.rx(19_000, &txt(&a, &rep, rtc(19_000), 0, "second reply"));
    l.run_to(23_000);
    let ack = l.ack_for_last_push(&g);
    l.rx(24_000, &ack);
    l.rx_long(30_000, &txt(&a, &rep, rtc(30_000), 0, "unacked"), 70_000);
    // G never ACKs: three timed-out pushes (12 s each), then pushes to G stop.
    l.rx(100_000, &txt(&a, &rep, rtc(100_000), 0, "after the stop"));
    // G speaks: activity resumes the pushes.
    l.rx_long(
        120_000,
        &txt(&g, &rep, rtc(120_000), 0, "I am back"),
        30_000,
    );
    l.rx_long(160_000, &txt(&a, &rep, rtc(160_000), 0, "last"), 20_000);
    // A read-only guest cannot post.
    let ro = Client::new(0x70);
    l.cli(170_000, "set allow.read.only on");
    l.rx(171_000, &ro.login(&rep, rtc(171_000), b"x", DIRECT, &[]));
    l.rx(173_000, &txt(&ro, &rep, rtc(173_000), 0, "guest post"));
    case(
        out,
        "room/r2-posts-push",
        "R2: posts from a guest and an admin, ACKs of pushes, unacknowledged pushes (3 timeouts stop the pushes), activity resumes them, a read-only guest's post is refused",
        l.finish(200_000),
    );
}

/// R3: requests and KEEP_ALIVE.
fn r3(out: &mut Vec<Value>) {
    let mut l = Lab::new("r3");
    let (a, g, _x) = lab_clients();
    let rep = l.pubk;
    l.cli(1_000, "set guest.password hello");
    l.rx(5_000, &a.login(&rep, rtc(5_000), b"password", DIRECT, &[]));
    l.rx(6_000, &g.login(&rep, rtc(6_000), b"hello", DIRECT, &[]));
    let mut t = 10_000;
    for body in [
        vec![0x01u8],
        vec![0x03, 0, 0, 0, 0],
        vec![0x05, 0, 0],
        vec![0x07],
        vec![0x77],
        vec![0x01],
    ] {
        l.rx(t, &a.req(&rep, rtc(t), &body, DIRECT, &[]));
        t += 2_000;
    }
    // A guest asks for the access list and for status.
    l.rx(t, &g.req(&rep, rtc(t), &[0x05, 0, 0], DIRECT, &[]));
    l.rx(
        t + 2_000,
        &g.req(&rep, rtc(t + 2_000), &[0x01], DIRECT, &[]),
    );
    t += 4_000;
    // A request by flood is answered with a path return.
    l.rx(t, &a.req(&rep, rtc(t), &[0x03, 0, 0, 0, 0], FLOOD, &[0x44]));
    t += 2_000;
    // KEEP_ALIVE before the room knows a path: no answer. Then the path, then keep-alives.
    l.rx(t, &a.req(&rep, rtc(t), &[0x02], DIRECT, &[]));
    t += 2_000;
    l.rx(t, &path_to_room(&a, &rep, &[0x55], None));
    t += 2_000;
    l.rx(t, &a.req(&rep, rtc(t), &[0x02], DIRECT, &[]));
    t += 2_000;
    let mut ka = vec![0x02u8];
    ka.extend(le(rtc(1_000)));
    l.rx(t, &a.req(&rep, rtc(t), &ka, DIRECT, &[]));
    t += 2_000;
    // A post by the guest, then a keep-alive from A: the ACK carries the unsynced count.
    l.rx(t, &txt(&g, &rep, rtc(t), 0, "waiting"));
    t += 1_000;
    l.rx(t, &a.req(&rep, rtc(t), &[0x02], DIRECT, &[]));
    t += 4_000;
    // A request older than the last one is refused.
    l.rx(t, &a.req(&rep, rtc(t - 20_000), &[0x01], DIRECT, &[]));
    case(
        out,
        "room/r3-requests",
        "R3: GET_STATUS / TELEMETRY / ACCESS_LIST / OWNER_INFO / unknown, a guest's requests, a flood request, KEEP_ALIVE without and with a path, with forceSince, with unsynced posts, a stale request",
        l.finish(t + 10_000),
    );
}

/// R4: remote CLI.
fn r4(out: &mut Vec<Value>) {
    let mut l = Lab::new("r4");
    let (a, g, _x) = lab_clients();
    let rep = l.pubk;
    l.cli(1_000, "set guest.password hello");
    l.rx(5_000, &a.login(&rep, rtc(5_000), b"password", DIRECT, &[]));
    l.rx(6_000, &g.login(&rep, rtc(6_000), b"hello", DIRECT, &[]));
    let mut t = 10_000;
    for (k, cmd) in [
        "ver",
        "get role",
        "get name",
        "room.post posted by cli",
        "set name Lounge",
        "get name",
        "bogus",
    ]
    .iter()
    .enumerate()
    {
        l.rx(t, &txt(&a, &rep, rtc(t) + k as u32, 1, cmd));
        t += 3_000;
    }
    // A retry of the last command (same timestamp): no second reply. A guest's CLI: none.
    l.rx(t, &txt(&a, &rep, rtc(t - 3_000) + 6, 1, "bogus"));
    t += 3_000;
    l.rx(t, &txt(&g, &rep, rtc(t), 1, "ver"));
    t += 3_000;
    // CLI_COMMAND flag (3) as CLI_DATA.
    l.rx(t, &txt(&a, &rep, rtc(t), 3, "get role"));
    case(
        out,
        "room/r4-remote-cli",
        "R4: remote CLI by the admin (replies, retry, room.post), a guest's CLI is ignored, the CLI_COMMAND flag",
        l.finish(t + 8_000),
    );
}

/// Local CLI replies (the room CLI goldens).
fn r5(out: &mut Vec<Value>) {
    let mut l = Lab::new("r5");
    let a = Client::new(0x41);
    let rep = l.pubk;
    l.rx(2_000, &a.login(&rep, rtc(2_000), b"password", DIRECT, &[]));
    let pub_a = hex(&a.pubk);
    let cmds = [
        "ver".to_string(),
        "get role".into(),
        "get name".into(),
        "set name Pine".into(),
        "get name".into(),
        "get radio".into(),
        "get tx".into(),
        "get freq".into(),
        "clock".into(),
        "get repeat".into(),
        "set repeat on".into(),
        "get neighbors".into(),
        "neighbors".into(),
        "get guest.password".into(),
        "set guest.password pw1".into(),
        "get guest.password".into(),
        "get allow.read.only".into(),
        "set allow.read.only on".into(),
        "get allow.read.only".into(),
        "get acl".into(),
        "room.post from local".into(),
        "room.post".into(),
        format!("setperm {pub_a} 1"),
        format!("setperm {pub_a} 3"),
        "setperm zz 3".into(),
        "get advert.interval".into(),
        "get lat".into(),
        "set lat 12.5".into(),
        "get lat".into(),
        "stats-core".into(),
        "stats-packets".into(),
        "region".into(),
        "region put alpha".into(),
        "region".into(),
        "region default alpha".into(),
        "get af".into(),
        "get path.hash.mode".into(),
        "password".into(),
        "password  ".into(),
        "password hunter2".into(),
        "bogus".into(),
    ];
    for (i, c) in cmds.iter().enumerate() {
        l.cli(10_000 + 1_000 * i as u32, c);
    }
    case(
        out,
        "room/r5-cli-local",
        "Room CLI goldens: local console lines through RoomServerMesh::handleCommand (replies recorded)",
        l.finish(10_000 + 1_000 * cmds.len() as u32 + 3_000),
    );
}

/// R6: the places the Rust role is stricter than ZephCore (clock floor, replay checks, empty admin password).
fn r6(out: &mut Vec<Value>) {
    let mut l = Lab::new("r6");
    let (a, g, _x) = lab_clients();
    let rep = l.pubk;
    l.cli(1_000, "set guest.password hello");
    l.rx(5_000, &a.login(&rep, rtc(5_000), b"password", DIRECT, &[]));
    l.rx(6_000, &g.login(&rep, rtc(6_000), b"hello", DIRECT, &[]));
    // Equal timestamps: a REQ, a KEEP_ALIVE (needs a path first), a post.
    l.rx(10_000, &a.req(&rep, rtc(10_000), &[0x01], DIRECT, &[]));
    // (a different body: a byte-identical frame is dropped as a duplicate before the role sees it)
    l.rx(
        12_000,
        &a.req(&rep, rtc(10_000), &[0x03, 0, 0, 0, 0], DIRECT, &[]),
    );
    l.rx(14_000, &path_to_room(&a, &rep, &[0x55], None));
    l.rx(16_000, &a.req(&rep, rtc(16_000), &[0x02], DIRECT, &[]));
    let mut ka2 = vec![0x02u8];
    ka2.extend(le(1));
    l.rx(18_000, &a.req(&rep, rtc(16_000), &ka2, DIRECT, &[]));
    l.rx(20_000, &txt(&g, &rep, rtc(20_000), 0, "same stamp"));
    l.rx(22_000, &txt(&g, &rep, rtc(20_000), 0, "same stamp"));
    // The clock floor: an admin login and an admin request with a timestamp an hour and more behind the RTC.
    let old = Client::new(0x59);
    l.rx(
        30_000,
        &old.login(&rep, rtc(30_000) - 7_200, b"password", DIRECT, &[]),
    );
    l.rx(
        32_000,
        &old.req(&rep, rtc(30_000) - 7_100, &[0x01], DIRECT, &[]),
    );
    case(
        out,
        "room/r6-strict-timestamps",
        "R6: equal timestamps on REQ / KEEP_ALIVE (ZephCore accepts, Rust refuses), a post retry, and a login and request two hours behind the RTC (ZephCore accepts)",
        l.finish(45_000),
    );
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    r1(&mut out);
    r2(&mut out);
    r3(&mut out);
    r4(&mut out);
    r5(&mut out);
    r6(&mut out);
    out
}

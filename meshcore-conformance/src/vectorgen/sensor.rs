//! Sensor suite: transcripts of the upstream `examples/simple_sensor` (the real `SensorMesh` and
//! the example's `MyMesh`, nRF52 build, scripted target; `oracle/src/sensor_harness.cpp`). Each case is
//! one scripted node: boot, then timed inputs (received frames, board changes, local CLI lines), with
//! every radio TX and CLI reply the oracle produced. Inputs that depend on outputs (an ACK for an alert)
//! are computed from the live oracle run and recorded as inputs.
//!
//! Tick schedule (shared with the replays): every `grid` ms (1000; 10000 for the 24 h run), plus every ms inside each `hot` range,
//! plus (when `read_hot`) the first 40 s of every minute (the 60 s sensor read and the alert it starts).
//! Per tick: queued inputs are applied, then `loop()` runs once. Local CLI lines run after the tick of their millisecond.

use super::{Rng, Sources, emit, hex};
use crate::ffi::{Oracle, up_encrypt_then_mac, up_sha256_2};
use crate::ffi_p5::{Sensor, SensorConfig};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Sensor transcripts from upstream examples/simple_sensor (SensorMesh + MyMesh over a scripted nRF52 target): login, telemetry, AVG_MIN_MAX, subscriptions, alerts with ACKs, CLI replies";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "examples/simple_sensor/SensorMesh.cpp",
        "examples/simple_sensor/SensorMesh.h",
        "examples/simple_sensor/TimeSeriesData.cpp",
        "examples/simple_sensor/TimeSeriesData.h",
        "examples/simple_sensor/main.cpp",
        "src/helpers/CommonCLI.cpp",
        "src/helpers/CommonGpsPrefs.cpp",
        "src/helpers/GPSLocHelper.h",
        "src/helpers/ClientACL.cpp",
    ],
    zephcore: &[],
    up_project: Some(
        "MeshCore examples/simple_sensor (SensorMesh.cpp, TimeSeriesData.cpp, MyMesh from main.cpp) + src/ over oracle/sshim (target.h, RTClib, Adafruit_LittleFS, a TRANSCRIBED CayenneLPP: the electroniccats library is not on the machine)",
    ),
    zc_project: Some("(not used: the sensor is compared with upstream only)"),
};

const RTC_BASE: u32 = 1_790_000_000;
const HOT_MS: u32 = 10_000;

const FLOOD: u8 = 1;
const DIRECT: u8 = 2;
const REQ: u8 = 0;
const RESPONSE: u8 = 1;
const TXT: u8 = 2;
const ACK: u8 = 3;
const ANON: u8 = 7;
const PATH: u8 = 8;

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
        let mut data = ts.to_le_bytes().to_vec();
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
        let at = 2 + usize::from(frame[1] & 63) * (usize::from(frame[1] >> 6) + 1);
        let p = frame.get(at..)?;
        if p.len() < 4 || p[0] != self.pubk[0] || p[1] != rep[0] {
            return None;
        }
        let plain = crate::ffi::up_mac_then_decrypt(&self.secret(rep), &p[2..]);
        (!plain.is_empty()).then_some((ty, plain))
    }
}

struct Lab {
    s: Sensor,
    pubk: [u8; 32],
    t: u32,
    hot: Vec<(u32, u32)>,
    inputs: Vec<Value>,
    out: Vec<Value>,
    cfg: Value,
    booted: bool,
    read_hot: bool,
    grid: u32,
}

impl Lab {
    fn new(label: &str, battery_mv: u16) -> Lab {
        let (pubk, prv) = Oracle::Upstream.keypair(&[0x5a; 32]);
        let mut id = [0u8; 96];
        id[..64].copy_from_slice(&prv);
        id[64..].copy_from_slice(&pubk);
        let rng = Rng(0x5345_4e53_0000_0001 ^ label.len() as u64).bytes(4096);
        let cfg = SensorConfig {
            self_prv_pub: id,
            rng: std::ptr::null(),
            rng_len: 0,
            airtime_base_ms: 40,
            airtime_per_byte_ms: 1,
            rtc_base: RTC_BASE,
            t_start: 0,
            battery_mv,
            mcu_temp_c: 23.5,
        };
        let s = Sensor::new(cfg, rng.clone());
        let cfg = json!({"self_prv": hex(&prv), "self_pub": hex(&pubk), "rng": hex(&rng),
            "airtime_base_ms": 40, "airtime_per_byte_ms": 1, "rtc_base": RTC_BASE,
            "battery_mv": battery_mv, "mcu_temp_c": 23.5});
        Lab {
            s,
            pubk,
            t: 0,
            hot: vec![(0, HOT_MS)],
            inputs: vec![],
            out: vec![],
            cfg,
            booted: false,
            read_hot: false,
            grid: 1000,
        }
    }

    fn due(&self, t: u32) -> bool {
        t.is_multiple_of(self.grid)
            || (self.read_hot && t % 60_000 < 40_000)
            || self.hot.iter().any(|&(a, b)| t >= a && t <= b)
    }

    /// Runs the ticks up to and including `t_end` (ms).
    fn run_to(&mut self, t_end: u32) {
        let (mut t, mut i) = (self.t, 0);
        // Tick 0 is the boot tick.
        if !self.booted {
            self.booted = true;
            self.s.tick(0);
            self.out.extend(self.s.events());
        }
        while t < t_end {
            t += 1;
            i += 1;
            if self.due(t) {
                self.apply_inputs_at(t, false);
                self.s.tick(t);
                self.apply_inputs_at(t, true);
                self.out.extend(self.s.events());
            }
        }
        let _ = i;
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
            self.apply(&e);
        }
    }

    fn apply(&mut self, e: &Value) {
        match e["ev"].as_str().unwrap() {
            "rx" => {
                let f = super::unhex(e["frame"].as_str().unwrap());
                self.s.rx(&f, 5.0, -70.0, 1.0);
            }
            "battery" => self.s.set(
                crate::ffi_p5::SENSOR_BATTERY_MV,
                e["mv"].as_i64().unwrap() as i32,
            ),
            "cli" => self.s.cli(e["cmd"].as_str().unwrap()),
            other => panic!("{other}"),
        }
        for x in &mut self.inputs {
            if x == e {
                x["applied"] = json!(true);
            }
        }
    }

    /// Schedules an input at `t` (a tick), runs up to it and applies it.
    fn input(&mut self, t: u32, ev: Value) {
        self.input_hot(t, ev, HOT_MS);
    }

    fn input_hot(&mut self, t: u32, ev: Value, hot_ms: u32) {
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
        // The tick at `t` applies it.
        self.run_to(t);
    }

    fn rx(&mut self, t: u32, frame: &[u8]) {
        self.input(t, json!({"ev": "rx", "frame": hex(frame)}));
    }
    /// A battery change with no output of its own: one tick at `t`, no dense window.
    fn rx_short(&mut self, t: u32, frame: &[u8]) {
        self.input_hot(t, json!({"ev": "rx", "frame": hex(frame)}), 3_000);
    }
    fn battery_quiet(&mut self, t: u32, mv: u16) {
        self.input_hot(t, json!({"ev": "battery", "mv": mv}), 0);
    }
    fn battery(&mut self, t: u32, mv: u16) {
        self.input(t, json!({"ev": "battery", "mv": mv}));
    }
    fn cli(&mut self, t: u32, cmd: &str) {
        self.input(t, json!({"ev": "cli", "cmd": cmd}));
    }

    /// The frames the node sent to `c` so far, decrypted: `(t, type, plain)`.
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

    /// The ACK frame for the latest alert text the node sent `c`.
    fn ack_for_last_alert(&self, c: &Client) -> Vec<u8> {
        let (_, _, plain) = self
            .to_client(c)
            .into_iter()
            .rfind(|(_, ty, p)| *ty == TXT && p.len() > 5 && p[4] >> 2 == 0)
            .expect("an alert was sent");
        // The ACK hash covers timestamp, flags and the text only (not the cipher padding).
        let end = plain.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        let crc = up_sha256_2(&plain[..end], &self.pubk, 4);
        Client::frame(FLOOD, ACK, &[], &crc)
    }

    fn finish(mut self, t_end: u32) -> (Value, Value) {
        self.run_to(t_end);
        let files: Vec<Value> = [
            "/s_contacts",
            "/node_prefs",
            "/regions2",
            "/identity/_main.id",
        ]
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
        input["read_hot"] = json!(self.read_hot);
        input["grid"] = json!(self.grid);
        (input, json!({"out": self.out, "files": files}))
    }
}

fn case(out: &mut Vec<Value>, id: &str, note: &str, (input, expect): (Value, Value)) {
    emit(
        out,
        id,
        "sensor_session",
        input,
        Some(expect),
        None,
        Some(note),
    );
}

fn le(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// S1: login and telemetry.
fn s1(out: &mut Vec<Value>) {
    let mut l = Lab::new("s1", 3987);
    let (a, b, g) = (Client::new(0x41), Client::new(0x42), Client::new(0x47));
    let rep = l.pubk;
    let pw = b"password";
    l.rx(20_000, &a.login(&rep, 1000, pw, DIRECT, &[]));
    l.rx(21_000, &a.login(&rep, 1000, pw, DIRECT, &[]));
    l.rx(22_000, &a.login(&rep, 1001, b"bad", DIRECT, &[]));
    l.rx(23_000, &g.login(&rep, 1002, b"", DIRECT, &[]));
    l.rx(24_000, &a.login(&rep, 1002, b"", DIRECT, &[]));
    l.rx(25_000, &a.req(&rep, 2000, &[0x03, 0, 0, 0, 0], DIRECT, &[]));
    l.rx(26_000, &a.req(&rep, 2000, &[0x03, 0, 0, 0, 0], DIRECT, &[]));
    l.rx(
        27_000,
        &a.req(&rep, 2001, &[0x03, 0xff, 0, 0, 0], DIRECT, &[]),
    );
    l.rx(28_000, &a.login(&rep, 1010, pw, FLOOD, &[0x11, 0x22]));
    l.rx(30_000, &a.req(&rep, 2100, &[0x05, 0, 0], DIRECT, &[]));
    l.rx(31_000, &b.login(&rep, 3000, pw, FLOOD, &[0x33]));
    l.rx(33_000, &a.req(&rep, 2101, &[0x05, 0, 0], DIRECT, &[]));
    l.rx(34_000, &a.req(&rep, 2102, &[0x77, 0, 0, 0, 0], DIRECT, &[]));
    l.rx(35_000, &a.req(&rep, 2103, &[0x01, 0, 0, 0, 0], DIRECT, &[]));
    l.battery(40_000, 3650);
    l.rx(41_000, &a.req(&rep, 2104, &[0x03, 0, 0, 0, 0], DIRECT, &[]));
    l.rx(
        42_000,
        &a.req(&rep, 2105, &[0x03, 0, 0, 0, 0], FLOOD, &[0x44]),
    );
    l.rx(43_000, &b.req(&rep, 4000, &[0x03, 0, 0, 0, 0], DIRECT, &[]));
    case(
        out,
        "sensor/s1-login-telemetry",
        "S1: admin login (ok, replay, wrong password, blank for unknown/known), telemetry (mask 0 and 0xff, replayed, direct and flood), ACL request, unknown request, status request, a second admin",
        l.finish(60_000),
    );
}

/// S2: 24 h of readings, then AVG_MIN_MAX windows.
fn s2(out: &mut Vec<Value>) {
    let mut l = Lab::new("s2", 4100);
    l.grid = 10_000;
    let a = Client::new(0x41);
    let rep = l.pubk;
    l.rx_short(20_000, &a.login(&rep, 1000, b"password", DIRECT, &[]));
    // The battery sags 4100 -> 3700 mV over the day, in 96 steps of 15 minutes (never below the alert limits).
    for k in 1..=96u32 {
        let mv = 4100 - (k * 400 / 96) as u16 + if k % 7 == 0 { 3 } else { 0 };
        l.battery_quiet(k * 900_000, mv);
    }
    let end = 96 * 900_000 + 1_000;
    let mut ts = 2000;
    for (start, stop) in [
        (3600u32, 0u32),
        (7200, 3600),
        (86_400, 0),
        (90_000, 0),
        (300, 0),
        (0, 0),
        (600, 1200),
        (86_400, 43_200),
        (1_000_000, 0),
    ] {
        let body = [&[0x04u8][..], &le(start), &le(stop), &[0, 0]].concat();
        l.rx_short(
            end + 5_000 * (ts - 1999),
            &a.req(&rep, ts, &body, DIRECT, &[]),
        );
        ts += 1;
    }
    let body = [&[0x04u8][..], &le(3600), &le(0), &[1, 0]].concat();
    l.rx_short(
        end + 5_000 * (ts - 1999),
        &a.req(&rep, ts, &body, DIRECT, &[]),
    );
    case(
        out,
        "sensor/s2-avg-min-max",
        "S2: a 24 h run (battery series every 5 min, 288 slots), then AVG_MIN_MAX over several windows and a request with reserved bytes",
        l.finish(end + 5_000 * 12),
    );
}

/// S3: subscribe, delta push, expiry.
fn s3(out: &mut Vec<Value>) {
    let mut l = Lab::new("s3", 4000);
    l.read_hot = true;
    let a = Client::new(0x41);
    let rep = l.pubk;
    l.cli(5_000, "region put sensors");
    l.cli(5_500, "region default sensors");
    l.rx(20_000, &a.login(&rep, 1000, b"password", DIRECT, &[]));
    // SUBSCRIBE: tag, timeout 150 s, reserved, one min-delta record: channel 1, voltage, 0.20 V.
    let mut sub = vec![0x08u8];
    sub.extend(le(0xCAFE_0001));
    sub.extend(150u16.to_le_bytes());
    sub.extend([0, 4, 1, 116, 0, 20]);
    l.rx(21_000, &a.req(&rep, 2000, &sub, FLOOD, &[0x44]));
    l.battery(40_000, 4000);
    l.battery(100_000, 3700);
    l.battery(160_000, 3980);
    l.battery(200_000, 3500);
    l.rx(
        300_000,
        &a.req(&rep, 2001, &[0x09, 0, 0, 0, 0], DIRECT, &[]),
    );
    // Too-short subscription and an oversized delta length.
    let mut bad = vec![0x08u8];
    bad.extend(le(1));
    bad.extend(150u16.to_le_bytes());
    bad.extend([0, 2, 1, 116]);
    l.rx(310_000, &a.req(&rep, 2002, &bad, FLOOD, &[0x44]));
    case(
        out,
        "sensor/s3-subscribe",
        "S3: default region, SUBSCRIBE by flood, delta pushes at the 60 s reads, expiry, UNSUBSCRIBE, a malformed SUBSCRIBE",
        l.finish(340_000),
    );
}

/// S4: alerts with ACKs and retries.
fn s4(out: &mut Vec<Value>) {
    let mut l = Lab::new("s4", 4000);
    l.read_hot = true;
    let (a, b) = (Client::new(0x41), Client::new(0x42));
    let rep = l.pubk;
    l.rx(20_000, &a.login(&rep, 1000, b"password", DIRECT, &[]));
    l.rx(21_000, &b.login(&rep, 3000, b"password", DIRECT, &[]));
    let pub_b: String = hex(&b.pubk);
    l.cli(22_000, &format!("setperm {pub_b} 65"));
    // 3.5 V: the LOW alert (one attempt per contact). A has 0xC3 (both alert bits), B 0x41 (LO only).
    l.battery(100_000, 3500);
    // Run to the alert for A, then ACK it: the alert moves on to B at once.
    l.run_to(122_000);
    let ack = l.ack_for_last_alert(&a);
    l.rx(123_000, &ack);
    l.run_to(150_000);
    // 3.3 V: the HIGH alert, up to 4 attempts to A (only A has the HI bit); B never gets one. No ACK.
    l.battery(200_000, 3300);
    l.run_to(260_000);
    // 3.3 V again, an ACK for the third attempt.
    l.battery(300_000, 4000);
    l.battery(360_000, 3300);
    l.run_to(363_000);
    let ack = l.ack_for_last_alert(&a);
    l.rx(364_000, &ack);
    l.rx(402_000, &a.login(&rep, 1100, b"password", DIRECT, &[]));
    l.battery(420_000, 4000);
    case(
        out,
        "sensor/s4-alerts",
        "S4: LOW alert at 3.5 V (A acks, then B), CRITICAL at 3.3 V (4 attempts, 8 s apart), restore and re-trigger with an ACK on the first attempt",
        l.finish(480_000),
    );
}

/// S5: a board with no battery reading: Rust omits voltage, alerts and series; the oracle reads 0 V.
fn s5(out: &mut Vec<Value>) {
    let mut l = Lab::new("s5", 4000);
    l.read_hot = true;
    let a = Client::new(0x41);
    let rep = l.pubk;
    l.rx(20_000, &a.login(&rep, 1000, b"password", DIRECT, &[]));
    l.battery(40_000, 0);
    l.rx(45_000, &a.req(&rep, 2000, &[0x03, 0, 0, 0, 0], DIRECT, &[]));
    case(
        out,
        "sensor/s5-no-battery",
        "S5: the battery reads 0 mV from 40 s (the Rust replay has no battery reading at all); the oracle raises both alerts",
        l.finish(130_000),
    );
}

/// S6: never forwards.
fn s6(out: &mut Vec<Value>) {
    let mut l = Lab::new("s6", 3987);
    let a = Client::new(0x41);
    let rep = l.pubk;
    // A flood advert from a third node, heard with forwarding on: `set repeat on` clears disable_fwd upstream.
    let (p, prv) = Oracle::Upstream.keypair(&[0x77; 32]);
    let mut app = vec![0x81u8];
    app.extend(b"Other");
    let mut body = RTC_BASE.to_le_bytes().to_vec();
    body.extend_from_slice(&app);
    let mut msg = p.to_vec();
    msg.extend_from_slice(&body);
    let sig = Oracle::Upstream.sign(&prv, &p, &msg);
    let mut payload = p.to_vec();
    payload.extend_from_slice(&RTC_BASE.to_le_bytes());
    payload.extend_from_slice(&sig);
    payload.extend_from_slice(&app);
    let advert = Client::frame(FLOOD, 4, &[0x99], &payload);
    l.rx(20_000, &advert);
    l.cli(30_000, "set repeat on");
    l.cli(30_500, "get repeat");
    let mut advert2 = payload.clone();
    advert2[32..36].copy_from_slice(&(RTC_BASE + 100).to_le_bytes());
    let msg2 = [&p[..], &advert2[32..36], &app[..]].concat();
    let sig2 = Oracle::Upstream.sign(&prv, &p, &msg2);
    advert2[36..100].copy_from_slice(&sig2);
    l.rx(40_000, &Client::frame(FLOOD, 4, &[0x98], &advert2));
    let _ = a;
    let _ = rep;
    case(
        out,
        "sensor/s6-no-forward",
        "S6: a flood advert heard before and after `set repeat on`: upstream forwards the second, the Rust sensor never forwards",
        l.finish(70_000),
    );
}

/// CLI replies (local console).
fn cli(out: &mut Vec<Value>) {
    let mut l = Lab::new("cli", 3987);
    let cmds = [
        "ver",
        "get path.hash.mode",
        "get name",
        "set name Pine",
        "get name",
        "get radio",
        "get tx",
        "get role",
        "get freq",
        "clock",
        "get advert.interval",
        "set advert.interval 5",
        "get advert.interval",
        "get repeat",
        "get acl",
        "neighbors",
        "io",
        "io 5",
        "io s 2",
        "io",
        "magic",
        "get guest.password",
        "get password",
        "set password hunter2",
        "get lat",
        "set lat 12.5",
        "get lat",
        "stats-radio",
        "stats-packets",
        "stats-core",
        "setperm zz 3",
        "setperm 00 3",
        "bogus",
        "region",
        "region put alpha",
        "region",
        "region default alpha",
        "region save",
        "get af",
        "set af 2",
    ];
    for (i, c) in cmds.iter().enumerate() {
        l.cli(20_000 + 1_000 * i as u32, c);
    }
    case(
        out,
        "sensor/cli-local",
        "CLI: local console lines through SensorMesh::handleCommand (replies recorded)",
        l.finish(20_000 + 1_000 * cmds.len() as u32 + 5_000),
    );
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    s1(&mut out);
    s2(&mut out);
    s3(&mut out);
    s4(&mut out);
    s5(&mut out);
    s6(&mut out);
    cli(&mut out);
    out
}

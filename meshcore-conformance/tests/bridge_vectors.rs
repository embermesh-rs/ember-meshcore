//! Conformance: replays `vectors/bridge.json` (upstream `helpers/bridges/*.cpp`, C++ oracle output;
//! authoritative, never edited) into `meshcore::bridge`. Pure Rust: needs no C++ toolchain.
//!
//! * `fletcher`, `serial_tx`, `espnow_tx`: the codec's output equals the oracle's bytes.
//! * `serial_rx`, `espnow_rx`: the codec's deframing or decoding, then `Packet::read_from`, then a
//!   seen table (`BridgeBase::handleReceivedPacket`: a packet already seen is dropped), gives the
//!   oracle's `allocs` (frames with a good checksum) and `delivered` (packets queued, with their
//!   due time `now + delay`, wrapping).

use meshcore::bridge::{
    ESPNOW_MAX_FRAME, MAX_SERIAL_FRAME, SerialDeframer, decode_espnow, encode_espnow,
    encode_serial, fletcher16,
};
use meshcore::consts::{MAX_HASH_SIZE, MAX_TRANS_UNIT};
use meshcore::packet::Packet;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

fn load() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/bridge.json");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// What the bridge does with a decoded payload: parse it, drop it if seen, queue it.
struct Sink {
    allocs: u64,
    seen: HashSet<[u8; MAX_HASH_SIZE]>,
    delivered: Vec<(u32, String)>,
    at: u32,
}

impl Sink {
    fn new(now: u32, delay: u64) -> Self {
        Self {
            allocs: 0,
            seen: HashSet::new(),
            delivered: Vec::new(),
            at: now.wrapping_add(delay as u32),
        }
    }
    fn payload(&mut self, raw: &[u8]) {
        self.allocs += 1;
        let mut p = Packet::new();
        if p.read_from(raw).is_err() {
            return;
        }
        if !self.seen.insert(p.packet_hash()) {
            return;
        }
        let mut buf = [0u8; MAX_TRANS_UNIT];
        let n = p.write_to(&mut buf);
        self.delivered.push((self.at, hex(&buf[..n])));
    }
    fn check(&self, id: &str, expect: &Value) {
        assert_eq!(
            self.allocs,
            expect["allocs"].as_u64().unwrap(),
            "{id}: allocs"
        );
        let want: Vec<(u32, String)> = expect["delivered"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| {
                (
                    d["at"].as_u64().unwrap() as u32,
                    d["raw"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(self.delivered, want, "{id}: delivered");
    }
}

#[test]
fn bridge_vectors_replay() {
    let doc = load();
    assert_eq!(doc["format"], 1);
    assert_eq!(doc["suite"], "bridge");
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len() as u64, doc["case_count"].as_u64().unwrap());
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut ids = HashSet::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate id {id}");
        assert_eq!(c["oracle"], "upstream", "{id}");
        let (i, e) = (&c["input"], &c["expect"]);
        let kind = c["kind"].as_str().unwrap();
        *counts.entry(kind.to_string()).or_default() += 1;
        match kind {
            "fletcher" => {
                let sum = fletcher16(&unhex(&i["data"]));
                assert_eq!(hex(&sum.to_be_bytes()), e["sum"].as_str().unwrap(), "{id}");
            }
            "serial_tx" => {
                let raw = unhex(&i["raw"]);
                let mut p = Packet::new();
                p.read_from(&raw)
                    .unwrap_or_else(|err| panic!("{id}: {err}"));
                let mut out = [0u8; MAX_SERIAL_FRAME];
                let n = encode_serial(&raw, &mut out).expect(id);
                assert_eq!(hex(&out[..n]), e["frame"].as_str().unwrap(), "{id}");
            }
            "espnow_tx" => {
                assert_eq!(e["dest"], "ffffffffffff", "{id}");
                let raw = unhex(&i["raw"]);
                let mut out = [0u8; ESPNOW_MAX_FRAME];
                let n = encode_espnow(&raw, &unhex(&i["secret"]), &mut out).expect(id);
                assert_eq!(hex(&out[..n]), e["frame"].as_str().unwrap(), "{id}");
            }
            "serial_rx" => {
                let mut sink = Sink::new(
                    i["now"].as_u64().unwrap() as u32,
                    i["delay"].as_u64().unwrap(),
                );
                let mut d = SerialDeframer::new();
                for b in unhex(&i["stream"]) {
                    if let Some(p) = d.push(b) {
                        sink.payload(p);
                    }
                }
                sink.check(id, e);
            }
            "espnow_rx" => {
                let mut sink = Sink::new(
                    i["now"].as_u64().unwrap() as u32,
                    i["delay"].as_u64().unwrap(),
                );
                let mut scratch = [0u8; ESPNOW_MAX_FRAME];
                if let Some(p) =
                    decode_espnow(&unhex(&i["frame"]), &unhex(&i["secret"]), &mut scratch)
                {
                    sink.payload(p);
                }
                sink.check(id, e);
            }
            other => panic!("{id}: unknown kind {other}"),
        }
    }
    // the sweeps the suite promises
    assert!(counts["serial_tx"] >= 252, "serial TX lengths 3..=254");
    assert!(
        counts["serial_rx"] >= 256,
        "serial RX payload lengths 1..=256"
    );
    assert!(counts["espnow_tx"] >= 100 && counts["espnow_rx"] >= 100);
    assert!(counts["fletcher"] >= 50);
    eprintln!("bridge vectors replayed: {counts:?}");
}

#[test]
fn bridge_vectors_cover_every_serial_length() {
    let doc = load();
    let cases = doc["cases"].as_array().unwrap();
    for len in 1..=256usize {
        let id = format!("bridge/serial_rx/len-{len:03}");
        let c = cases
            .iter()
            .find(|c| c["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{id}"));
        assert_eq!(
            c["input"]["stream"].as_str().unwrap().len(),
            2 * (len + 6),
            "{id}"
        );
    }
    for len in 3..=254usize {
        let id = format!("bridge/serial_tx/{len:03}");
        let c = cases
            .iter()
            .find(|c| c["id"] == id.as_str())
            .unwrap_or_else(|| panic!("{id}"));
        assert_eq!(c["input"]["raw"].as_str().unwrap().len(), 2 * len, "{id}");
    }
}

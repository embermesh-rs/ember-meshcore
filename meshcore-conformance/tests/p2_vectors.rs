//! P2 conformance: runs the Rust `meshcore` crate against every case of the P2 golden vectors
//! `vectors/{config,framing,helpers,crypto_zc}.json` (C++ oracle output; authoritative, never
//! edited). `scenario.json` is replayed by `tests/p2_scenario.rs`.
//!
//! Each comparison is `(case id, field)`. Outcomes per case:
//! * **pass**: every field equal.
//! * **allow-listed**: the mismatching fields are all in [`ALLOW`], whose entries cite an accepted
//!   decision (`DECISIONS.md`) and are re-proved from the vector data in
//!   `allow_list_rationales_hold`. Stale entries fail `allow_list_has_no_stale_entries`.
//! * **side**: an `@upstream`/`@zephcore` pair where the Rust matches exactly one side. The side
//!   followed is printed and checked against [`SIDES`] (what the decision log / design says);
//!   a pair whose side is not listed in [`SIDES`] fails, so every such choice is recorded.
//! * **n/a**: an upstream `oob_read` case (no value exists); Rust must only not panic.
//! * **FAIL**: anything else (including a paired case matching neither side).
//!
//! `kiss_session` is checked at the codec level only: every modem output frame decodes and
//! re-encodes to the same bytes. The modem itself (`embermesh::roles::kiss`) is replayed against
//! these sessions by `em-conformance` in the firmware repository. Not exercised (no Rust API,
//! reported as `skipped` with the reason): `channel_hash`/`ack_hash`
//! (BaseChatMesh constructions: `chat.rs` is out of scope), raw AES `decrypt` (not public).
//!
//! Run: `cargo test -p meshcore-conformance --test p2_vectors -- --nocapture`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Mutex;

use meshcore::acl::ClientAcl;
use meshcore::advert::{AdvertDataBuilder, AdvertDataParser, format_relative_time_diff};
use meshcore::chat::channel::ChannelDetails;
use meshcore::config::{
    ConfigRead, ConfigSchema, ConfigVisitor, ConfigWrite, FLOAT_BUF_SIZE, WriteError, arduino_float,
};
use meshcore::crypto::{encrypt_then_mac, hmac_sha256_into, mac_then_decrypt, sha256_into};
use meshcore::frame::{FrameDecoder, MAX_ENCODED_FRAME_SIZE, encode_frame};
use meshcore::identity::{Identity, LocalIdentity};
use meshcore::kiss::{KissDecoder, encode as kiss_encode};
use meshcore::lpp::{CayenneLpp, LppReader, LppWriter};
use meshcore::lpp::{
    LPP_ALTITUDE, LPP_BAROMETRIC_PRESSURE, LPP_CURRENT, LPP_GPS, LPP_POWER, LPP_RELATIVE_HUMIDITY,
    LPP_TEMPERATURE, LPP_VOLTAGE,
};
use meshcore::packet::Packet;
use meshcore::region::RegionMap;
use meshcore::transport_key::{TransportKey, TransportKeyStore};
use meshcore::txt::{from_hex, ftoa, ftoa3, strncpy, strzcpy};
use meshcore::utf8::valid_utf8_prefix_len;
use serde_json::{Map, Value, json};

// ---------------------------------------------------------------------------------------------
// Allow-list and side table
// ---------------------------------------------------------------------------------------------

struct Allow {
    name: &'static str,
    reason: &'static str,
    /// `(case id, field)`; field `"*"` covers every field of the case.
    entries: &'static [(&'static str, &'static str)],
}

const CFG_ATOL32: &str = "CFG_ATOL_32BIT";
const HOST_UB: &str = "HOST_UB_ARM_TARGET";

/// Named, deliberate divergences (decision log / brief only).
const ALLOW: &[Allow] = &[
    Allow {
        name: CFG_ATOL32,
        reason: "DECISIONS.md 17: config integer loads use 32-bit `long` atol saturation as on \
                 the ARM target; the oracle runs atol with a 64-bit host `long` (vectors/README.md \
                 'int-* cases ... must allow-list these').",
        entries: &[
            ("config/load/22-number-127", "values.u32"),
            ("config/load/29-int-overflow-i32", "values.i32"),
            ("config/load/29-int-overflow-i32", "values.u32"),
            ("config/load/32-int-huge", "values.i32"),
            ("config/load/32-int-huge", "values.u32"),
        ],
    },
    Allow {
        name: HOST_UB,
        reason: "C++ UB; port matches ARM target behaviour (DECISIONS 40): ftoa3's `(int)(f*1000+0.5)` \
             overflows (x86 host: INT_MIN, ARM VCVT: saturate); LPPData::putFloat's \
             `1 << (size*8)` for a 9-byte generic field (x86 masks the shift count, ARM gives 0).",
        entries: &[
            ("helpers/ftoa/10", "ftoa3"),
            ("helpers/ftoa/11", "ftoa3"),
            ("helpers/lpp_write/2", "bytes"),
        ],
    },
];

/// Which oracle the Rust is meant to follow for each upstream/ZephCore pair (group id prefix),
/// and where that is decided. A pair matching the other side, or a pair not listed, fails.
const SIDES: &[(&str, &str, &str)] = &[
    (
        "config/print_double/",
        "zephcore",
        "brief + DECISIONS.md 17: arduino_float follows ZephCore helpers/compat/Stream.h (ovf/-ovf, no inf)",
    ),
    (
        "config/save/08-float-specials",
        "zephcore",
        "DECISIONS.md 17 (as print_double)",
    ),
    (
        "framing/encode/0-len0",
        "upstream",
        "DECISIONS.md 41(a): meshcore::frame follows upstream (writeFrame(len=0) writes 3e0000); em-app USB link follows ZephCore",
    ),
    (
        "framing/decode/06-declared-177",
        "upstream",
        "DECISIONS.md 41(a): meshcore::frame truncates frames > 176 B (upstream)",
    ),
    (
        "framing/decode/07-declared-300",
        "upstream",
        "DECISIONS.md 41(a) (as 06)",
    ),
    (
        "framing/decode/08-declared-65535-partial",
        "upstream",
        "DECISIONS.md 41(a) (as 06)",
    ),
    (
        "framing/decode/09-noise-before",
        "upstream",
        "DECISIONS.md 41(a): text-CLI mode belongs to the em-app USB link, not meshcore::frame",
    ),
    (
        "framing/decode/12-text-before",
        "upstream",
        "DECISIONS.md 41(a): no text-CLI mode in meshcore::frame",
    ),
    (
        "framing/decode/13-text-line",
        "upstream",
        "DECISIONS.md 41(a): no text-CLI mode in meshcore::frame",
    ),
    (
        "framing/decode/17-backspace-text",
        "upstream",
        "DECISIONS.md 41(a): no text-CLI mode in meshcore::frame",
    ),
    (
        "framing/decode/15-timeout-2001",
        "upstream",
        "DECISIONS.md 37: FrameDecoder is clock-free; em-app resets it on ZephCore's 2000 ms timeout",
    ),
    (
        "helpers/acl/4-update-perms",
        "zephcore",
        "acl.rs: ZephCore out_path_len handling; DECISIONS.md 15/16 (ZephCore room-server half)",
    ),
    (
        "helpers/acl_load/2-bad-path-len",
        "zephcore",
        "acl.rs from_record: ZephCore maps a reserved out_path_len to 0xFF; covered by DECISIONS.md 15 (W4a bounds fixes)",
    ),
    (
        "helpers/advert_parse/",
        "zephcore",
        "DECISIONS.md 15: advert parser rejects truncated optional fields (ZephCore)",
    ),
    (
        "helpers/lpp_write/0",
        "zephcore",
        "DECISIONS.md 41(c): 1-byte RELATIVE_HUMIDITY (ZephCore, Cayenne LPP spec)",
    ),
    (
        "crypto_zc/cipher/0-len0",
        "upstream",
        "DECISIONS.md 41(b): encrypt_then_mac of empty plaintext returns upstream's 2-byte MAC",
    ),
];

const OOB: &str = "oob_read";

// ---------------------------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------------------------

static ALLOW_HITS: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());

#[derive(Default)]
struct Case {
    /// `(field, expected, actual)` mismatches.
    mism: Vec<(String, String, String)>,
    /// Fields not compared, with the reason.
    skipped: Vec<String>,
}

impl Case {
    fn check(&mut self, field: &str, expected: &Value, actual: Value) {
        if *expected != actual {
            self.mism
                .push((field.to_string(), expected.to_string(), actual.to_string()));
        }
    }
    fn skip(&mut self, why: &str) {
        self.skipped.push(why.to_string());
    }
}

fn allowed(id: &str, field: &str) -> Option<&'static str> {
    ALLOW.iter().find_map(|a| {
        a.entries
            .iter()
            .any(|(i, f)| *i == id && (*f == field || *f == "*"))
            .then_some(a.name)
    })
}

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(name);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hx(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap_or_else(|| panic!("not hex: {v}")))
}

fn f32_of(v: &Value) -> f32 {
    f32::from_bits(u32::from_str_radix(v.as_str().unwrap(), 16).unwrap())
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not u64: {v}"))
}

fn short(s: &str) -> String {
    if s.len() > 360 {
        format!("{}... ({} chars)", &s[..360], s.len())
    } else {
        s.to_string()
    }
}

type Runner = fn(&str, &mut Case, &Value) -> bool;

#[derive(Default)]
struct Report {
    suite: String,
    cases: usize,
    pass: usize,
    allowed: BTreeMap<&'static str, Vec<String>>,
    sides: Vec<(String, String, String)>,
    na: Vec<String>,
    skipped: BTreeMap<String, usize>,
    failures: Vec<String>,
}

/// Runs one case; `None` = kind not exercised; `Err` = panic message.
fn exec(run: Runner, c: &Value) -> Result<Option<Case>, String> {
    let kind = c["kind"].as_str().unwrap();
    catch_unwind(AssertUnwindSafe(|| {
        let mut case = Case::default();
        run(kind, &mut case, c).then_some(case)
    }))
    .map_err(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    })
}

fn fail_text(id: &str, c: &Value, mism: &[(String, String, String)]) -> String {
    let mut s = format!("FAIL {id}\n    input: {}", short(&c["input"].to_string()));
    for (f, e, a) in mism {
        s += &format!(
            "\n    field `{f}`\n      expected: {}\n      actual:   {}",
            short(e),
            short(a)
        );
    }
    s
}

fn run_suite(suite: &str, run: Runner) -> Report {
    let doc = load(&format!("{suite}.json"));
    let cases = doc["cases"].as_array().unwrap();
    let mut rep = Report {
        suite: suite.to_string(),
        cases: cases.len(),
        ..Default::default()
    };
    // Pair results: group -> (oracle -> matched fully).
    let mut groups: BTreeMap<String, Vec<(String, String, bool, String)>> = BTreeMap::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let oracle = c["oracle"].as_str().unwrap();
        let res = match exec(run, c) {
            Err(msg) => {
                rep.failures.push(format!("FAIL {id}: PANIC {msg}"));
                continue;
            }
            Ok(None) => {
                rep.failures
                    .push(format!("FAIL {id}: kind `{}` not exercised", c["kind"]));
                continue;
            }
            Ok(Some(r)) => r,
        };
        for s in &res.skipped {
            *rep.skipped.entry(s.clone()).or_default() += 1;
        }
        // Only compared fields can be oob_read (crypto_zc's raw `decrypt` is not compared).
        let is_oob = c["expect"].as_object().is_some_and(|m| {
            m.get("result") == Some(&json!(OOB)) || m.get("records") == Some(&json!(OOB))
        });
        // Allow-list filter.
        let mut rest = Vec::new();
        let mut hit_names = Vec::new();
        for m in res.mism {
            match allowed(id, &m.0) {
                Some(name) => {
                    ALLOW_HITS
                        .lock()
                        .unwrap()
                        .push((id.to_string(), m.0.clone()));
                    if !hit_names.contains(&name) {
                        hit_names.push(name);
                    }
                }
                None => rest.push(m),
            }
        }
        if let Some(g) = c.get("group").and_then(Value::as_str) {
            let detail = fail_text(id, c, &rest);
            let matched = rest.is_empty() && !is_oob;
            groups.entry(g.to_string()).or_default().push((
                oracle.to_string(),
                id.to_string(),
                matched,
                if is_oob { OOB.to_string() } else { detail },
            ));
            continue;
        }
        if is_oob {
            rep.na.push(id.to_string());
        } else if !rest.is_empty() {
            rep.failures.push(fail_text(id, c, &rest));
        } else if !hit_names.is_empty() {
            for n in hit_names {
                rep.allowed.entry(n).or_default().push(id.to_string());
            }
        } else {
            rep.pass += 1;
        }
    }
    for (g, members) in groups {
        let followed: Vec<&str> = members
            .iter()
            .filter(|m| m.2)
            .map(|m| m.0.as_str())
            .collect();
        let oob_sides: Vec<&str> = members
            .iter()
            .filter(|m| m.3 == OOB)
            .map(|m| m.0.as_str())
            .collect();
        let want = SIDES.iter().find(|(p, _, _)| g.starts_with(p));
        match followed.as_slice() {
            [side] => {
                let note = match want {
                    Some((_, w, why)) if w == side => format!("as documented: {why}"),
                    Some((_, w, why)) => {
                        rep.failures.push(format!(
                            "FAIL {g}: Rust follows {side}, documented side is {w} ({why})"
                        ));
                        String::new()
                    }
                    None => {
                        rep.failures.push(format!(
                            "FAIL {g}: Rust follows {side}; no documented side (add to SIDES \
                             only with a decision)"
                        ));
                        String::new()
                    }
                };
                let other = members.iter().find(|m| !m.2).map_or("", |m| m.0.as_str());
                let oob = if oob_sides.is_empty() {
                    String::new()
                } else {
                    format!(" ({} side is oob_read: no value)", oob_sides.join(","))
                };
                rep.sides.push((
                    g.clone(),
                    side.to_string(),
                    format!("differs from {other}{oob}; {note}"),
                ));
                rep.pass += 1; // the followed member
                // the other member counts under `sides`
            }
            [] => {
                for m in &members {
                    if m.3 != OOB {
                        rep.failures.push(m.3.clone());
                    } else {
                        rep.na.push(m.1.clone());
                    }
                }
            }
            _ => {
                // Matches both: only possible when the pair differs in a field not compared.
                rep.pass += members.len();
                rep.sides.push((
                    g.clone(),
                    "both".into(),
                    "pair differs only in fields without a Rust API".into(),
                ));
            }
        }
    }
    rep
}

fn finish(rep: Report) {
    let n_allowed: HashSet<&String> = rep.allowed.values().flatten().collect();
    println!(
        "== {}: cases {}, pass {}, allow-listed {}, side-pairs {}, n/a(oob) {}, FAILED {}",
        rep.suite,
        rep.cases,
        rep.pass,
        n_allowed.len(),
        rep.sides.len(),
        rep.na.len(),
        rep.failures.len()
    );
    for (name, ids) in &rep.allowed {
        let reason = ALLOW
            .iter()
            .find(|a| a.name == *name)
            .map_or("", |a| a.reason);
        println!(
            "   allow-listed [{name}]: {} cases {:?}. {reason}",
            ids.len(),
            ids
        );
    }
    for (g, side, why) in &rep.sides {
        println!("   side {g}: follows {side}; {why}");
    }
    for (s, n) in &rep.skipped {
        println!("   skipped x{n}: {s}");
    }
    if !rep.na.is_empty() {
        println!(
            "   n/a (upstream oob_read, Rust did not panic): {:?}",
            rep.na
        );
    }
    for f in &rep.failures {
        println!("{f}");
    }
    assert!(
        rep.failures.is_empty(),
        "{}: {} failures",
        rep.suite,
        rep.failures.len()
    );
}

// ---------------------------------------------------------------------------------------------
// config.json
// ---------------------------------------------------------------------------------------------

enum Field {
    Str(Vec<u8>),
    Blob(Vec<u8>),
    I32(i32),
    I16(i16),
    I8(i8),
    U32(u32),
    U16(u16),
    U8(u8),
    F32(f32),
    F64(f64),
    Bool(bool),
    Obj(Obj),
}

struct Obj {
    fields: Vec<(String, Field)>,
}

impl ConfigSchema for Obj {
    fn structure(&mut self, v: &mut dyn ConfigVisitor) {
        for (k, f) in self.fields.iter_mut() {
            let k = k.as_str();
            match f {
                Field::Str(b) => v.def_str(k, b),
                Field::Blob(b) => v.def_blob(k, b),
                Field::I32(x) => v.def_i32(k, x),
                Field::I16(x) => v.def_i16(k, x),
                Field::I8(x) => v.def_i8(k, x),
                Field::U32(x) => v.def_u32(k, x),
                Field::U16(x) => v.def_u16(k, x),
                Field::U8(x) => v.def_u8(k, x),
                Field::F32(x) => v.def_f32(k, x),
                Field::F64(x) => v.def_f64(k, x),
                Field::Bool(x) => v.def_bool(k, x),
                Field::Obj(o) => v.def_object(k, o),
            }
        }
    }
}

fn build_obj(schema: &[Value], idx: usize, values: &Value) -> Obj {
    let mut fields = Vec::new();
    for f in schema[idx].as_array().unwrap() {
        let key = f["key"].as_str().unwrap().to_string();
        let v = &values[&key];
        let field = match f["type"].as_str().unwrap() {
            "str" => {
                let mut b = vec![0u8; u(&f["size"]) as usize];
                let s = hx(&v["s"]);
                b[..s.len()].copy_from_slice(&s);
                Field::Str(b)
            }
            "blob" => Field::Blob(hx(v)),
            "int32" => Field::I32(v.as_i64().unwrap() as i32),
            "int16" => Field::I16(v.as_i64().unwrap() as i16),
            "int8" => Field::I8(v.as_i64().unwrap() as i8),
            "uint32" => Field::U32(u(v) as u32),
            "uint16" => Field::U16(u(v) as u16),
            "uint8" => Field::U8(u(v) as u8),
            "float" => Field::F32(f32_of(&v["f32"])),
            "double" => Field::F64(f64::from_bits(
                u64::from_str_radix(v["f64"].as_str().unwrap(), 16).unwrap(),
            )),
            "bool" => Field::Bool(v.as_bool().unwrap()),
            "obj" => Field::Obj(build_obj(schema, u(&f["object"]) as usize, v)),
            t => panic!("type {t}"),
        };
        fields.push((key, field));
    }
    Obj { fields }
}

fn dump_obj(o: &Obj) -> Value {
    let mut m = Map::new();
    for (k, f) in &o.fields {
        let v = match f {
            Field::Str(b) => json!({"s": hex(b.split(|&c| c == 0).next().unwrap())}),
            Field::Blob(b) => json!(hex(b)),
            Field::I32(x) => json!(x),
            Field::I16(x) => json!(x),
            Field::I8(x) => json!(x),
            Field::U32(x) => json!(x),
            Field::U16(x) => json!(x),
            Field::U8(x) => json!(x),
            Field::F32(x) => json!({"f32": format!("{:08x}", x.to_bits())}),
            Field::F64(x) => json!({"f64": format!("{:016x}", x.to_bits())}),
            Field::Bool(x) => json!(x),
            Field::Obj(o) => dump_obj(o),
        };
        m.insert(k.clone(), v);
    }
    Value::Object(m)
}

/// Output stream that accepts at most `cap` bytes (byte-wise, like Arduino `Print::write`).
struct Sink {
    buf: Vec<u8>,
    cap: Option<usize>,
}

impl ConfigWrite for Sink {
    fn write_all(&mut self, b: &[u8]) -> Result<(), WriteError> {
        let room = self
            .cap
            .map_or(usize::MAX, |c| c.saturating_sub(self.buf.len()));
        let n = b.len().min(room);
        self.buf.extend_from_slice(&b[..n]);
        if n < b.len() { Err(WriteError) } else { Ok(()) }
    }
}

struct Src<'a>(&'a [u8]);

impl ConfigRead for Src<'_> {
    fn read_byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
}

fn run_config(kind: &str, c: &mut Case, v: &Value) -> bool {
    let i = &v["input"];
    let e = &v["expect"];
    match kind {
        "print_double" => {
            let x = f64::from_bits(u64::from_str_radix(i["f64"].as_str().unwrap(), 16).unwrap());
            let mut buf = [0u8; FLOAT_BUF_SIZE];
            let n = arduino_float(x, u(&i["digits"]) as u8, &mut buf);
            c.check("text", &e["text"], json!(hex(&buf[..n])));
        }
        "print_int" => {
            let val = i["value"].as_i64().unwrap();
            let mut o = Obj {
                fields: vec![(
                    "k".into(),
                    if i["unsigned"].as_bool().unwrap() {
                        Field::U32(val as u32)
                    } else {
                        Field::I32(val as i32)
                    },
                )],
            };
            let mut s = Sink {
                buf: vec![],
                cap: None,
            };
            meshcore::config::save(&mut o, &mut s).unwrap();
            let t = &s.buf[3..s.buf.len() - 1]; // strip "{k:" and "}"
            c.check("text", &e["text"], json!(hex(t)));
        }
        "cfg_save" => {
            let schema = i["schema"].as_array().unwrap();
            let mut o = build_obj(schema, 0, &i["values"]);
            let mut s = Sink {
                buf: vec![],
                cap: i["sink_cap"].as_u64().map(|c| c as usize),
            };
            let ok = meshcore::config::save(&mut o, &mut s).is_ok();
            c.check("success", &e["success"], json!(ok));
            c.check("text", &e["text"], json!(hex(&s.buf)));
        }
        "cfg_load" => {
            let schema = i["schema"].as_array().unwrap();
            let mut o = build_obj(schema, 0, &i["initial"]);
            let text = hx(&i["text"]);
            let ok = meshcore::config::load(&mut o, &mut Src(&text)).is_ok();
            c.check("success", &e["success"], json!(ok));
            let got = dump_obj(&o);
            for (k, ev) in e["values"].as_object().unwrap() {
                c.check(&format!("values.{k}"), ev, got[k].clone());
            }
        }
        _ => return false,
    }
    true
}

#[test]
fn config_vectors() {
    finish(run_suite("config", run_config));
}

// ---------------------------------------------------------------------------------------------
// framing.json
// ---------------------------------------------------------------------------------------------

fn run_framing(kind: &str, c: &mut Case, v: &Value) -> bool {
    let i = &v["input"];
    let e = &v["expect"];
    match kind {
        "frame_encode" => {
            let p = hx(&i["payload"]);
            let mut out = [0u8; MAX_ENCODED_FRAME_SIZE];
            // writeFrame returns the payload length written (0 = refused).
            let (ret, wire) = match encode_frame(&p, &mut out) {
                Some(n) => (n - 3, hex(&out[..n])),
                None => (0, String::new()),
            };
            c.check("returned", &e["returned"], json!(ret));
            c.check("wire", &e["wire"], json!(wire));
        }
        "frame_decode" => {
            let mut d = FrameDecoder::new();
            let mut evs = vec![];
            for ch in i["chunks"].as_array().unwrap() {
                for b in hx(&ch["bytes"]) {
                    if let Some(f) = d.push(b) {
                        evs.push(json!({"bytes": hex(f), "ev": "frame", "t": ch["t"]}));
                    }
                }
            }
            c.check("events", &e["events"], Value::Array(evs));
        }
        "kiss_session" => {
            // Codec only (the modem replay lives in the firmware repository's `em-conformance`):
            // every modem output frame decodes and re-encodes to the same bytes; every host
            // input decodes without panicking.
            for ev in i["events"].as_array().unwrap() {
                if ev["ev"] == "in" {
                    let mut d = KissDecoder::new();
                    for b in hx(&ev["bytes"]) {
                        let _ = d.push(b);
                    }
                }
            }
            for (k, ev) in e["out"].as_array().unwrap().iter().enumerate() {
                if ev["ev"] != "serial" {
                    continue;
                }
                let bytes = hx(&ev["bytes"]);
                let mut d = KissDecoder::new();
                let mut re = Vec::new();
                for &b in &bytes {
                    if let Some(f) = d.push(b) {
                        let mut out = [0u8; meshcore::kiss::KISS_MAX_ENCODED_FRAME_SIZE];
                        let n = kiss_encode(f.type_byte, f.data, &mut out);
                        re.extend_from_slice(&out[..n]);
                    }
                }
                c.check(
                    &format!("out[{k}].serial(codec round trip)"),
                    &ev["bytes"],
                    json!(hex(&re)),
                );
            }
        }
        _ => return false,
    }
    true
}

#[test]
fn framing_vectors() {
    finish(run_suite("framing", run_framing));
}

// ---------------------------------------------------------------------------------------------
// helpers.json
// ---------------------------------------------------------------------------------------------

fn self_identity(i: &Value) -> LocalIdentity {
    let mut b = hx(&i["self_prv"]);
    b.extend(hx(&i["self_pub"]));
    LocalIdentity::import(&b).expect("self identity")
}

fn acl_json(acl: &ClientAcl) -> Value {
    Value::Array(
        acl.iter()
            .map(|ci| {
                json!({"pub": hex(&ci.id.pub_key), "permissions": ci.permissions,
                       "out_path_len": ci.out_path_len, "out_path": hex(&ci.out_path),
                       "sync_since": ci.extra.room.sync_since,
                       "shared_secret": hex(&ci.shared_secret)})
            })
            .collect(),
    )
}

fn acl_file(acl: &ClientAcl) -> Vec<u8> {
    let mut buf = vec![0u8; 136 * 64];
    let n = acl.save(&mut buf, |_| true).expect("acl save");
    buf.truncate(n);
    buf
}

fn run_helpers(kind: &str, c: &mut Case, v: &Value) -> bool {
    let i = &v["input"];
    let e = &v["expect"];
    match kind {
        "transport_code" => {
            let k = TransportKey {
                key: hx(&i["key"]).try_into().unwrap(),
            };
            let code = k.calc_transport_code(u(&i["payload_type"]) as u8, &hx(&i["payload"]));
            c.check("code", &e["code"], json!(code));
        }
        "region_keys" => {
            let name = i["name"].as_str().unwrap().as_bytes().to_vec();
            let mut store = TransportKeyStore::<16>::new();
            let mut map = RegionMap::<32>::new();
            let (count, keys) = match map.put_region(&name, 0, 0) {
                None => (-1i64, String::new()),
                Some(r) => {
                    let r = *r;
                    let mut keys = [TransportKey::default(); 4];
                    let n = RegionMap::<32>::transport_keys_for(&mut store, &r, &mut keys);
                    let ks: Vec<u8> = keys[..n].iter().flat_map(|k| k.key).collect();
                    (n as i64, hex(&ks))
                }
            };
            c.check("count", &e["count"], json!(count));
            c.check("keys", &e["keys"], json!(keys));
        }
        "regions" => {
            let mut store = TransportKeyStore::<16>::new();
            let mut map = RegionMap::<32>::new();
            let mut put = vec![];
            for line in i["spec"].as_str().unwrap().split('\n') {
                if line.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = line.split('\t').collect();
                let parent = map.find_by_name(parts[1].as_bytes()).map_or(0, |r| r.id);
                let flags: u8 = parts[2].parse().unwrap();
                match map.put_region(parts[0].as_bytes(), parent, 0) {
                    Some(r) => {
                        r.flags = flags;
                        put.push(json!(r.id));
                    }
                    None => put.push(json!(-1)),
                }
            }
            c.check("put", &e["put"], Value::Array(put));
            let mut p = Packet::new();
            p.header = (u(&i["packet_type"]) as u8) << 2;
            let pl = hx(&i["payload"]);
            p.payload[..pl.len()].copy_from_slice(&pl);
            p.payload_len = pl.len() as u8;
            p.transport_codes = [
                u(&i["transport_codes"][0]) as u16,
                u(&i["transport_codes"][1]) as u16,
            ];
            let mask = u(&i["mask"]) as u8;
            let m = map
                .find_match(&mut store, &p, mask)
                .map(|r| String::from_utf8_lossy(r.name_bytes()).into_owned());
            c.check("match", &e["match"], json!(m));
            let mut names = [0u8; 256];
            let n = map.export_names_to(&mut names, mask, false);
            c.check(
                "names",
                &e["names"],
                json!(String::from_utf8_lossy(&names[..n])),
            );
            let n = map.export_names_to(&mut names, mask, true);
            c.check(
                "names_inverted",
                &e["names_inverted"],
                json!(String::from_utf8_lossy(&names[..n])),
            );
            let mut file = vec![0u8; map.saved_len()];
            let saved = map.save(&mut file).is_ok();
            c.check("saved", &e["saved"], json!(u8::from(saved)));
            c.check("file", &e["file"], json!(hex(&file)));
            let mut map2 = RegionMap::<32>::new();
            let ok = map2.load(&file).is_ok();
            c.check("reload_ok", &e["reload_ok"], json!(u8::from(ok)));
            c.check("reload_count", &e["reload_count"], json!(map2.count()));
            let next = map2
                .put_region(b"mcxprobe", 0, 0)
                .map_or(-1, |r| i64::from(r.id));
            c.check("reload_next_id", &e["reload_next_id"], json!(next));
        }
        "acl" => {
            let me = self_identity(i);
            let mut acl = ClientAcl::<32>::new();
            let mut apply = vec![];
            for op in i["ops"].as_array().unwrap() {
                let pubk = hx(&op["pub"]);
                let key_len = u(&op["key_len"]) as usize;
                let ok = acl.apply_permissions(&me, &pubk[..key_len], u(&op["permissions"]) as u8);
                apply.push(json!(ok));
                if ok
                    && key_len == 32
                    && let Some(ci) = acl.get_client_mut(&pubk)
                {
                    ci.out_path_len = u(&op["out_path_len"]) as u8;
                    ci.out_path.copy_from_slice(&hx(&op["out_path"]));
                    ci.extra.room.sync_since = u(&op["sync_since"]) as u32;
                }
            }
            c.check("apply", &e["apply"], Value::Array(apply));
            c.check("clients", &e["clients"], acl_json(&acl));
            let file = acl_file(&acl);
            c.check("file", &e["file"], json!(hex(&file)));
            let mut acl2 = ClientAcl::<32>::new();
            acl2.load(&file, &me);
            c.check("reloaded", &e["reloaded"], acl_json(&acl2));
        }
        "acl_load" => {
            let me = self_identity(i);
            let mut acl = ClientAcl::<32>::new();
            acl.load(&hx(&i["file"]), &me);
            c.check("clients", &e["clients"], acl_json(&acl));
        }
        "acl_put" => {
            let mut acl = ClientAcl::<32>::new();
            let mut slots = vec![];
            let pubs = i["pubs"].as_array().unwrap();
            for (k, p) in pubs.iter().enumerate() {
                let id = Identity::new(hx(p).try_into().unwrap());
                let ci = acl
                    .put_client(&id, u(&i["permissions"][k]) as u8)
                    .expect("put");
                ci.last_activity = u(&i["last_activity"][k]) as u32;
                let slot = acl.iter().position(|x| x.id == id).unwrap();
                slots.push(json!(slot));
            }
            c.check("slots", &e["slots"], Value::Array(slots));
            c.check("clients", &e["clients"], acl_json(&acl));
        }
        "advert_encode" => {
            let name = i["name"].as_str().map(unhex);
            let mut b = AdvertDataBuilder::new(u(&i["type"]) as u8)
                .feat1(u(&i["feat1"]) as u16)
                .feat2(u(&i["feat2"]) as u16);
            if let Some(n) = &name {
                b = b.name(n);
            }
            if !i["lat"].is_null() {
                let f = |k: &str| {
                    f64::from_bits(u64::from_str_radix(i[k].as_str().unwrap(), 16).unwrap())
                };
                b = b.lat_lon_degrees(f("lat"), f("lon"));
            }
            let mut out = [0u8; 32];
            let n = b.encode_to(&mut out);
            c.check("app_data", &e["app_data"], json!(hex(&out[..n])));
        }
        "advert_parse" => {
            let d = hx(&i["app_data"]);
            let p = AdvertDataParser::parse(&d);
            if e["result"] == OOB {
                // Upstream read past the input; there is no value. Rust must not panic.
                return true;
            }
            c.check("result", &e["result"], json!("ok"));
            c.check("valid", &e["valid"], json!(p.is_some()));
            match p {
                Some(p) => {
                    c.check("type", &e["type"], json!(p.adv_type()));
                    c.check("lat", &e["lat"], json!(p.lat_e6()));
                    c.check("lon", &e["lon"], json!(p.lon_e6()));
                    c.check("feat1", &e["feat1"], json!(p.feat1()));
                    c.check("feat2", &e["feat2"], json!(p.feat2()));
                    c.check("name", &e["name"], json!(hex(p.name())));
                }
                None => c.skip("advert_parse: an invalid advert exposes no fields in Rust (parse -> None); only `valid` compared"),
            }
        }
        "advert_valid_name" => {
            let ok = AdvertDataParser::is_valid_name(&hx(&i["name"]));
            c.check("valid", &e["valid"], json!(ok));
        }
        "utf8_prefix" => {
            let n = valid_utf8_prefix_len(&hx(&i["s"]), u(&i["max"]) as usize);
            c.check("len", &e["len"], json!(n));
        }
        "strncpy" | "strzcpy" => {
            let mut buf = vec![0xAAu8; u(&i["buf_sz"]) as usize];
            let src = hx(&i["src"]);
            if kind == "strncpy" {
                strncpy(&mut buf, &src);
            } else {
                strzcpy(&mut buf, &src);
            }
            c.check("buf", &e["buf"], json!(hex(&buf)));
        }
        "ftoa" => {
            let f = f32_of(&i["f32"]);
            c.check("ftoa", &e["ftoa"], json!(hex(ftoa(f).as_bytes())));
            c.check("ftoa3", &e["ftoa3"], json!(hex(ftoa3(f).as_bytes())));
        }
        "str_from_hex" => {
            c.check("value", &e["value"], json!(from_hex(&hx(&i["src"]))));
        }
        "relative_time" => {
            let secs = i["seconds"].as_i64().unwrap() as i32;
            let mut l = String::new();
            format_relative_time_diff(&mut l, secs, false).unwrap();
            let mut s = String::new();
            format_relative_time_diff(&mut s, secs, true).unwrap();
            c.check("long", &e["long"], json!(hex(l.as_bytes())));
            c.check("short", &e["short"], json!(hex(s.as_bytes())));
        }
        "lpp_write" => {
            let mut buf = vec![0u8; u(&i["max_len"]) as usize];
            let mut w = LppWriter::new(&mut buf);
            let mut oks = vec![];
            for it in i["items"].as_array().unwrap() {
                let ch = u(&it["channel"]) as u8;
                let ty = u(&it["kind"]) as u8;
                let (a, b, cc) = (f32_of(&it["a"]), f32_of(&it["b"]), f32_of(&it["c"]));
                let r = if u(&it["u"]) == 1 && ty == LPP_VOLTAGE {
                    w.write_voltage(ch, a)
                } else if u(&it["u"]) == 1 && ty == LPP_GPS {
                    w.write_gps(ch, a, b, cc)
                } else {
                    w.write_data(ch, ty, a)
                };
                oks.push(json!(r.is_ok()));
            }
            c.check("ok", &e["ok"], Value::Array(oks));
            c.check("bytes", &e["bytes"], json!(hex(w.as_bytes())));
        }
        "lpp_read" => {
            let d = hx(&i["data"]);
            let mut r = LppReader::new(&d);
            let mut recs = vec![];
            let mut guard = 0;
            while guard < 64 {
                guard += 1;
                let Some((ch, ty)) = r.read_header() else {
                    break;
                };
                let mut o = json!({"channel": ch, "type": ty});
                let res = match ty {
                    LPP_GPS => r.read_gps().map(|(a, b, c)| (a, Some((b, c)))),
                    LPP_VOLTAGE => r.read_voltage().map(|a| (a, None)),
                    LPP_CURRENT => r.read_current().map(|a| (a, None)),
                    LPP_POWER => r.read_power().map(|a| (a, None)),
                    LPP_TEMPERATURE => r.read_temperature().map(|a| (a, None)),
                    LPP_BAROMETRIC_PRESSURE => r.read_pressure().map(|a| (a, None)),
                    LPP_RELATIVE_HUMIDITY => r.read_relative_humidity().map(|a| (a, None)),
                    LPP_ALTITUDE => r.read_altitude().map(|a| (a, None)),
                    _ => {
                        r.skip_data(ty);
                        recs.push(o);
                        continue;
                    }
                };
                let (ok, a, bc) = match res {
                    Some((a, bc)) => (1, a, bc),
                    None => (
                        0,
                        0.0,
                        if ty == LPP_GPS {
                            Some((0.0, 0.0))
                        } else {
                            None
                        },
                    ),
                };
                o["ok"] = json!(ok);
                o["a_bits"] = json!(a.to_bits());
                if let Some((b, cc)) = bc {
                    o["b_bits"] = json!(b.to_bits());
                    o["c_bits"] = json!(cc.to_bits());
                }
                recs.push(o);
            }
            if e["records"] == OOB {
                return true; // upstream read past the input: no value; Rust did not panic
            }
            c.check("records", &e["records"], Value::Array(recs));
        }
        "cayenne_lpp" => {
            let max = (u(&i["max_size"]) as usize).min(192);
            let mut l = CayenneLpp::<192>::with_max(max);
            let mut rets = vec![];
            for it in i["items"].as_array().unwrap() {
                let ch = u(&it["channel"]) as u8;
                let (a, b, cc) = (f32_of(&it["a"]), f32_of(&it["b"]), f32_of(&it["c"]));
                let r = match u(&it["kind"]) {
                    1 => l.add_temperature(ch, a),
                    2 => l.add_relative_humidity(ch, a),
                    3 => l.add_luminosity(ch, u(&it["u"]) as u32),
                    4 => l.add_barometric_pressure(ch, a),
                    5 => l.add_voltage(ch, a),
                    6 => l.add_current(ch, a),
                    7 => l.add_power(ch, a),
                    8 => l.add_altitude(ch, a),
                    9 => l.add_distance(ch, a),
                    10 => l.add_analog_input(ch, a),
                    11 => l.add_generic_sensor(ch, a),
                    12 => l.add_gps(ch, a, b, cc),
                    k => panic!("cayenne kind {k}"),
                };
                rets.push(json!(r.unwrap_or(0)));
            }
            c.check("returns", &e["returns"], Value::Array(rets));
            c.check("buffer", &e["buffer"], json!(hex(l.as_bytes())));
        }
        "channel_hash" => {
            // addChannel: hash over the PSK as given (16 or 32 bytes); setChannel: over 16 bytes
            // when the upper half of the stored secret is zero, else 32.
            let secret: [u8; 32] = hx(&i["secret"]).try_into().unwrap();
            let psk_len = u(&i["psk_len"]) as usize;
            let add = ChannelDetails::from_psk(b"x", &secret[..psk_len])
                .map(|d| hex(&d.channel.hash))
                .unwrap_or_default();
            c.check("add_channel_hash", &e["add_channel_hash"], json!(add));
            let set = ChannelDetails::hash_for_secret(&secret);
            c.check(
                "set_channel_hash",
                &e["set_channel_hash"],
                json!(hex(&[set])),
            );
        }
        "ack_hash" => {
            c.skip("ack_hash: no public meshcore API computes it from an arbitrary sender key; checked end to end through ChatMesh in tests/p3_chat.rs");
        }
        _ => return false,
    }
    true
}

#[test]
fn helpers_vectors() {
    finish(run_suite("helpers", run_helpers));
}

// ---------------------------------------------------------------------------------------------
// crypto_zc.json
// ---------------------------------------------------------------------------------------------

fn run_crypto_zc(kind: &str, c: &mut Case, v: &Value) -> bool {
    let i = &v["input"];
    let e = &v["expect"];
    match kind {
        "sha256" => {
            let m = hx(&i["msg"]);
            let f2 = hx(&i["frag2"]);
            let mut h = [0u8; 32];
            sha256_into(&mut h, &[&m]);
            c.check("sha256", &e["sha256"], json!(hex(&h)));
            sha256_into(&mut h, &[&m, &f2]);
            c.check("sha256_2", &e["sha256_2"], json!(hex(&h)));
            let mut t = [0u8; 8];
            sha256_into(&mut t, &[&m]);
            c.check("trunc8", &e["trunc8"], json!(hex(&t)));
        }
        "hmac_sha256" => {
            let mut h = [0u8; 32];
            hmac_sha256_into(&mut h, &hx(&i["key"]), &[&hx(&i["data"])]);
            c.check("hmac", &e["hmac"], json!(hex(&h)));
        }
        "cipher" => {
            let secret: [u8; 32] = hx(&i["secret"]).try_into().unwrap();
            let pt = hx(&i["plaintext"]);
            let mut wire = [0u8; 300];
            let n = encrypt_then_mac(&secret, &mut wire, &pt);
            c.check(
                "encrypt_then_mac",
                &e["encrypt_then_mac"],
                json!(hex(&wire[..n])),
            );
            // encrypt = the ciphertext part of encryptThenMAC (no public raw-AES API).
            let ct = if n >= 2 { &wire[2..n] } else { &[][..] };
            c.check("encrypt", &e["encrypt"], json!(hex(ct)));
            let mut dec = [0u8; 300];
            let d = mac_then_decrypt(&secret, &mut dec, &wire[..n]).unwrap_or(0);
            c.check(
                "mac_then_decrypt",
                &e["mac_then_decrypt"],
                json!(hex(&dec[..d])),
            );
            c.check(
                "decrypt_of_encrypt",
                &e["decrypt_of_encrypt"],
                json!(hex(&dec[..d])),
            );
        }
        "mac_then_decrypt" => {
            let secret: [u8; 32] = hx(&i["secret"]).try_into().unwrap();
            let mut dec = [0u8; 300];
            let d = mac_then_decrypt(&secret, &mut dec, &hx(&i["wire"])).unwrap_or(0);
            c.check(
                "mac_then_decrypt",
                &e["mac_then_decrypt"],
                json!(hex(&dec[..d])),
            );
            c.skip("mac_then_decrypt: raw `decrypt` field not compared (meshcore exposes no raw AES decrypt)");
        }
        _ => return false,
    }
    true
}

#[test]
fn crypto_zc_vectors() {
    finish(run_suite("crypto_zc", run_crypto_zc));
}

// ---------------------------------------------------------------------------------------------
// Allow-list hygiene
// ---------------------------------------------------------------------------------------------

#[test]
fn allow_list_has_no_stale_entries() {
    for (s, f) in [
        ("config", run_config as Runner),
        ("framing", run_framing),
        ("helpers", run_helpers),
        ("crypto_zc", run_crypto_zc),
    ] {
        let _ = run_suite(s, f);
    }
    let hits: HashSet<(String, String)> = ALLOW_HITS.lock().unwrap().iter().cloned().collect();
    let mut stale = Vec::new();
    for a in ALLOW {
        for (id, field) in a.entries {
            let hit = hits
                .iter()
                .any(|(i, f)| i == id && (f == field || *field == "*"));
            if !hit {
                stale.push(format!("[{}] {id} `{field}`", a.name));
            }
        }
    }
    assert!(
        stale.is_empty(),
        "stale allow-list entries:\n{}",
        stale.join("\n")
    );
}

/// The vector data must support each allow-list reason.
#[test]
fn allow_list_rationales_hold() {
    let doc = load("config.json");
    let cases: HashMap<&str, &Value> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c))
        .collect();
    let a = ALLOW.iter().find(|a| a.name == CFG_ATOL32).unwrap();
    for (id, field) in a.entries {
        let c = cases[id];
        let key = field.strip_prefix("values.").unwrap();
        // The loaded text sets this key to an integer outside the signed 32-bit range, where a
        // 32-bit and a 64-bit `long` atol give different results.
        let text = String::from_utf8(hx(&c["input"]["text"])).unwrap();
        let tok = text
            .split([',', '{', '}'])
            .find_map(|kv| kv.strip_prefix(&format!("{key}:")))
            .unwrap_or_else(|| panic!("{id}: {key} not in text"));
        let outside_i32 = match tok.parse::<i128>() {
            Ok(n) => n > i128::from(i32::MAX) || n < i128::from(i32::MIN),
            Err(_) => tok
                .trim_start_matches('-')
                .bytes()
                .all(|b| b.is_ascii_digit()),
        };
        assert!(outside_i32, "{id}: {key}={tok} fits a 32-bit long");
        assert!(
            c["note"].as_str().is_none_or(|n| !n.is_empty()),
            "{id}: note"
        );
    }

    // HOST_UB: re-prove that each case exercises the UB path DECISIONS 40 names.
    let hdoc = load("helpers.json");
    let hcases: HashMap<&str, &Value> = hdoc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap(), c))
        .collect();
    let a = ALLOW.iter().find(|a| a.name == HOST_UB).unwrap();
    for (id, field) in a.entries {
        let c = hcases[id];
        match *field {
            "ftoa3" => {
                // |f| * 1000 + 0.5 does not fit an int32: |f| > 2^31 / 1000.
                let f = f32_of(&c["input"]["f32"]);
                assert!(
                    f64::from(f).abs() * 1000.0 + 0.5 > f64::from(i32::MAX),
                    "{id}: {f} fits int32 after *1000"
                );
                assert_eq!(c["kind"], "ftoa", "{id}");
            }
            "bytes" => {
                // A generic writeData of a 9-byte type (GPS) with a negative value: the signed
                // mask `(1 << 72) - 1` is the UB shift.
                assert_eq!(c["kind"], "lpp_write", "{id}");
                let hit = c["input"]["items"].as_array().unwrap().iter().any(|it| {
                    u(&it["u"]) == 0
                        && u(&it["kind"]) == u64::from(LPP_GPS)
                        && f32_of(&it["a"]) < 0.0
                });
                assert!(hit, "{id}: no 9-byte generic negative write");
            }
            f => panic!("{id}: unexpected field {f}"),
        }
    }
}

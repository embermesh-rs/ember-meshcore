//! Structural checks on the committed golden vectors. Pure Rust: needs no C++ toolchain and no oracle.
//! (Whether the values are right is the job of the consumers in `meshcore` and of `gen-vectors --check`.)

use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors")
        .join(name);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Any string made only of hex digits must be lower-case with an even length (bytes are hex strings).
fn check_hex(v: &Value) {
    match v {
        Value::String(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit()) => {
            assert!(
                s.len() % 2 == 0 && !s.chars().any(|c| c.is_ascii_uppercase()),
                "bad hex string {s}"
            );
        }
        Value::Object(m) => m.values().for_each(check_hex),
        Value::Array(a) => a.iter().for_each(check_hex),
        _ => {}
    }
}

const P1_SUITES: [&str; 4] = ["packet", "identity", "crypto", "airtime"];
const P2_SUITES: [&str; 5] = ["config", "framing", "helpers", "crypto_zc", "scenario"];
const P3_SUITES: [&str; 4] = ["prefs", "cli", "chat", "companion"];
const P11_SUITES: [&str; 1] = ["bridge"];
const LBT_SUITES: [&str; 1] = ["lbt"];

#[test]
fn vector_files_are_well_formed() {
    for suite in P1_SUITES
        .into_iter()
        .chain(P2_SUITES)
        .chain(P3_SUITES)
        .chain(P11_SUITES)
        .chain(LBT_SUITES)
    {
        let doc = load(&format!("{suite}.json"));
        assert_eq!(doc["format"], 1, "{suite}: format");
        assert_eq!(doc["suite"], suite);
        for o in ["upstream", "zephcore", "rweather_crypto"] {
            assert!(doc["oracles"][o].is_object(), "{suite}: oracles.{o}");
        }
        let cases = doc["cases"].as_array().expect("cases");
        assert_eq!(
            cases.len() as u64,
            doc["case_count"].as_u64().unwrap(),
            "{suite}: case_count"
        );
        assert!(!cases.is_empty());
        let mut ids = HashSet::new();
        for c in cases {
            let id = c["id"].as_str().expect("id");
            assert!(ids.insert(id.to_string()), "{suite}: duplicate id {id}");
            assert!(c["kind"].is_string(), "{id}: kind");
            let oracle = c["oracle"].as_str().expect("oracle");
            assert!(
                ["upstream", "zephcore", "both"].contains(&oracle),
                "{id}: oracle {oracle}"
            );
            assert!(
                c["input"].is_object() && c["expect"].is_object(),
                "{id}: input/expect"
            );
            if oracle != "both" && c.get("group").is_some() {
                assert!(
                    id.ends_with(&format!("@{oracle}")),
                    "{id}: group case must end in @oracle"
                );
            }
            check_hex(&c["input"]);
            check_hex(&c["expect"]);
        }
    }
}

#[test]
fn diverging_cases_come_in_pairs() {
    for suite in ["packet", "identity"].into_iter().chain(P2_SUITES) {
        let doc = load(&format!("{suite}.json"));
        let mut groups: std::collections::HashMap<String, Vec<String>> = Default::default();
        for c in doc["cases"].as_array().unwrap() {
            if let Some(g) = c.get("group") {
                groups
                    .entry(g.as_str().unwrap().to_string())
                    .or_default()
                    .push(c["oracle"].as_str().unwrap().to_string());
            }
        }
        for (g, mut o) in groups {
            o.sort();
            assert_eq!(o, ["upstream", "zephcore"], "{suite}: group {g}");
        }
    }
}

#[test]
fn rfc8032_independent_vectors_present() {
    // RFC 8032 section 7.1 test 1 public key and signature (independent of the oracle).
    let doc = load("identity.json");
    let want_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let want_sig = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                    5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    let cases = doc["cases"].as_array().unwrap();
    assert!(
        cases
            .iter()
            .any(|c| c["kind"] == "keypair" && c["expect"]["pub"] == want_pub)
    );
    assert!(
        cases
            .iter()
            .any(|c| c["kind"] == "sign" && c["expect"]["sig"] == want_sig)
    );
}

#[test]
fn scenario_traces_are_replayable() {
    // Every scenario carries the full trace the README's replay model needs, and its expected log is
    // time-ordered inside [t_start, t_end].
    let doc = load("scenario.json");
    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let i = &c["input"];
        for k in [
            "node", "policy", "radio", "peers", "channels", "rng", "rtc_base", "t_start", "t_end",
            "events",
        ] {
            assert!(!i[k].is_null(), "{id}: input.{k}");
        }
        let (t0, t1) = (i["t_start"].as_u64().unwrap(), i["t_end"].as_u64().unwrap());
        let mut last = t0;
        for e in c["expect"]["out"].as_array().unwrap() {
            let t = e["t"].as_u64().unwrap();
            assert!(t >= last && t <= t1, "{id}: event time {t}");
            last = t;
        }
        assert_eq!(
            c["expect"]["final"]["rng_exhausted"], false,
            "{id}: rng ran out"
        );
    }
}

#[test]
fn lbt_vectors_hold_their_invariants() {
    // Properties of the slot model that hold for every case, whatever the oracle printed: a sanity net
    // for the committed file (the values themselves are checked by `gen-vectors --check` and crosscheck.py,
    // and replayed against the Rust dispatcher by `em-conformance`).
    let doc = load("lbt.json");
    let (mut slots, mut delays, mut statuses) = (0, 0, 0);
    let mut seen_nan = false;
    let mut seen_truncated = false;
    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        assert_eq!(c["oracle"], "zephcore", "{id}");
        let (i, e) = (&c["input"], &c["expect"]);
        match c["kind"].as_str().unwrap() {
            "lbt_slots" => {
                slots += 1;
                let est = f32::from_bits(i["est_bits"].as_u64().unwrap() as u32);
                seen_nan |= est.is_nan();
                let n = e["slots"].as_u64().unwrap();
                assert!((10..=64).contains(&n), "{id}: {n} slots");
                if est.is_nan() || est <= 0.0 {
                    assert_eq!(n, 10, "{id}: not a positive number");
                }
                if est >= 64.0 {
                    assert_eq!(n, 64, "{id}: at or over the cap");
                }
            }
            "lbt_delay" => {
                delays += 1;
                let (w, s, ms) = (
                    i["window_ms"].as_u64().unwrap(),
                    i["slot_ms"].as_u64().unwrap(),
                    e["ms"].as_u64().unwrap(),
                );
                let s = if s == 0 { 10 } else { s };
                let n = (w / s).max(2);
                // The product wraps in 32 bits only for slot widths this large.
                if s * n < (1 << 32) {
                    assert!(ms % s == 0 && (s..=s * n).contains(&ms), "{id}: {ms} ms");
                }
            }
            "lbt_status" => {
                statuses += 1;
                let cap = i["cap"].as_i64().unwrap();
                let ret = e["ret"].as_i64().unwrap();
                let text = e["text"].as_str().unwrap();
                assert!(text.len() % 2 == 0);
                let len = (text.len() / 2) as i64;
                if cap <= 0 {
                    assert_eq!((ret, len), (0, 0), "{id}: no buffer");
                } else {
                    assert!(ret >= 0 && ret < cap, "{id}: ret {ret} for cap {cap}");
                    seen_truncated |= len < ret || ret == cap - 1;
                    assert!(len <= ret, "{id}: text longer than the return value");
                    let want: String = "streak:".bytes().map(|b| format!("{b:02x}")).collect();
                    let n = text.len().min(want.len());
                    assert_eq!(text[..n], want[..n], "{id}");
                }
            }
            k => panic!("{id}: unexpected kind {k}"),
        }
    }
    assert_eq!(
        slots + delays + statuses,
        doc["case_count"].as_u64().unwrap()
    );
    assert!(slots > 300 && delays > 1000 && statuses > 200);
    assert!(
        seen_nan && seen_truncated,
        "grid lost its NaN or truncation cases"
    );
}

#[test]
fn lbt_scenarios_are_zephcore_only_and_leave_older_traces_alone() {
    // The scenarios that script the reception end and slot width exist for ZephCore alone, and the new
    // trace fields appear only in them: every earlier trace keeps its exact shape.
    let doc = load("scenario.json");
    let mut lbt = 0;
    for c in doc["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let i = &c["input"];
        let has_new = i["radio"].get("lbt_slot_ms").is_some()
            || i["policy"].get("zc_lbt_ceiling_ms").is_some()
            || i["events"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["ev"] == "rx_end");
        if has_new {
            lbt += 1;
            assert_eq!(c["oracle"], "zephcore", "{id}");
            assert!(i["radio"]["lbt_slot_ms"].as_u64().unwrap() > 0, "{id}");
        }
    }
    assert_eq!(lbt, 14);
}

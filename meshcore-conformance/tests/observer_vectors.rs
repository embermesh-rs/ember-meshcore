//! Structural checks on the committed observer vectors (`vectors/observer/*.json`). Pure Rust: needs no C++
//! toolchain and no oracle. (Whether the values are right is the job of `gen-vectors --check`, of
//! `tools/crosscheck.py` and of the replay in the firmware repo.)
//!
//! The lower-case-hex rule of `vectors.rs` does not apply here: text values such as the node public key, a
//! `get public.key` reply or a topic are upper-case hex or contain it, because that is what ZephCore's
//! `Utils::toHex` prints. Byte fields (`*_hex` aside) are lower-case hex strings.

use serde_json::Value;
use std::collections::HashSet;
use std::path::PathBuf;

fn load(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vectors/observer")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

const FILES: [(&str, &[&str]); 7] = [
    ("packet_json", &["packet_json"]),
    ("status_json", &["status_json", "status_publish"]),
    (
        "creds",
        &[
            "creds_layout",
            "creds_default",
            "creds_image",
            "creds_load",
            "creds_save",
        ],
    ),
    ("rx", &["rx"]),
    ("advert", &["self_advert"]),
    ("cli", &["cli_session"]),
    ("console", &["banner", "console"]),
];

#[test]
fn observer_files_are_well_formed() {
    for (name, kinds) in FILES {
        let doc = load(name);
        assert_eq!(doc["format"], 1, "{name}: format");
        assert_eq!(doc["suite"], format!("observer_{name}"));
        for o in ["upstream", "zephcore", "rweather_crypto"] {
            assert!(doc["oracles"][o].is_object(), "{name}: oracles.{o}");
        }
        let cases = doc["cases"].as_array().expect("cases");
        assert_eq!(
            cases.len() as u64,
            doc["case_count"].as_u64().unwrap(),
            "{name}"
        );
        assert!(!cases.is_empty());
        let mut ids = HashSet::new();
        for c in cases {
            let id = c["id"].as_str().expect("id");
            assert!(ids.insert(id.to_string()), "{name}: duplicate id {id}");
            assert!(
                kinds.contains(&c["kind"].as_str().unwrap()),
                "{id}: kind {}",
                c["kind"]
            );
            assert_eq!(
                c["oracle"], "zephcore",
                "{id}: the observer is ZephCore only"
            );
            assert!(
                c["input"].is_object() && c["expect"].is_object(),
                "{id}: input/expect"
            );
        }
    }
}

#[test]
fn creds_layout_is_the_documented_one() {
    let doc = load("creds");
    let l = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "creds_layout")
        .expect("layout case");
    let e = &l["expect"];
    assert_eq!(e["sizeof"], 404);
    assert_eq!(e["alignof"], 4);
    let want = [
        ("wifi_ssid", 0),
        ("wifi_psk", 64),
        ("mqtt_host", 128),
        ("mqtt_port", 256),
        ("mqtt_tls", 258),
        ("mqtt_user", 259),
        ("mqtt_password", 323),
        ("mqtt_iata", 387),
        ("reserved", 395),
        ("lat_e6", 396),
        ("lon_e6", 400),
    ];
    for (k, v) in want {
        assert_eq!(e["offsets"][k], v, "offset of {k}");
    }
}

#[test]
fn packet_json_escapes_the_origin() {
    // ZephCore 1.19.2 escapes the node name in the JSON (older releases copied it verbatim, which gave
    // invalid JSON for a name with a quote).
    let doc = load("packet_json");
    let c = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["input"]["origin"] == "a\"b")
        .expect("quote case");
    let j = c["expect"]["json"].as_str().unwrap();
    assert!(j.contains(r#""origin":"a\"b","#), "{j}");
    let v: Value = serde_json::from_str(j).expect("valid JSON");
    assert_eq!(v["origin"], "a\"b");
}

#[test]
fn banner_has_the_title_and_the_frame() {
    let doc = load("console");
    let b = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "banner")
        .expect("banner case");
    let t = b["expect"]["text"].as_str().unwrap();
    assert!(t.starts_with("\r\n=== ZephCore Observer ===\r\n"));
    assert!(t.ends_with("=========================\r\n"));
}

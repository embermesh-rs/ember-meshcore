//! Structural replay of `vectors/crypto_v2_flux.json` (FluxCore crypto v2, AES-SIV). Pure Rust: needs no C++
//! toolchain and no oracle, and does not implement AES-SIV (the Rust implementation replays these cases in
//! `meshcore`'s unit tests under its `crypto-v2` feature). It checks the file's shape and every relation between fields that holds
//! without cryptography: the pad rule, the length classes, the context layouts, that each `open` of a
//! sealed envelope names a `seal` case, and the RFC known answers (typed here from RFC 4493 and RFC 5297).

use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

fn load() -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vectors/crypto_v2_flux.json");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(
        s.len().is_multiple_of(2) && !s.chars().any(|c| c.is_ascii_uppercase()),
        "bad hex {s}"
    );
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn hexf(v: &Value, k: &str) -> Vec<u8> {
    unhex(
        v[k].as_str()
            .unwrap_or_else(|| panic!("missing {k} in {v}")),
    )
}

fn check_hex(v: &Value) {
    match v {
        Value::String(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit()) => {
            assert!(
                s.len() % 2 == 0 && !s.chars().any(|c| c.is_ascii_uppercase()),
                "bad hex {s}"
            );
        }
        Value::Object(m) => m.values().for_each(check_hex),
        Value::Array(a) => a.iter().for_each(check_hex),
        _ => {}
    }
}

const MAX_PAYLOAD: usize = 184;
const CTX_MAX: usize = 40;

#[test]
fn header_and_case_shape() {
    let doc = load();
    assert_eq!(doc["format"], 1);
    assert_eq!(doc["suite"], "crypto_v2_flux");
    let fx = &doc["oracles"]["fluxcore"];
    assert_eq!(fx["git_head"], "a5546886b64a2c949abfb13c30a0a1af58c51467");
    assert!(fx["sources_sha256"].as_str().is_some_and(|s| s.len() == 64));
    assert_eq!(doc["oracles"]["rweather_crypto"]["version"], "0.4.0");
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len() as u64, doc["case_count"].as_u64().unwrap());
    let mut ids = HashSet::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate id {id}");
        assert!(id.starts_with("crypto_v2_flux/"), "{id}");
        assert_eq!(c["oracle"], "fluxcore", "{id}");
        let kind = c["kind"].as_str().unwrap();
        assert!(
            ["consts", "kdf", "cmac", "siv_raw", "seal", "open"].contains(&kind),
            "{id}: kind {kind}"
        );
        assert!(id.starts_with(&format!("crypto_v2_flux/{kind}/")), "{id}");
        assert!(c["input"].is_object() && c["expect"].is_object(), "{id}");
        check_hex(&c["input"]);
        check_hex(&c["expect"]);
    }
}

#[test]
fn constants_and_kdf_shape() {
    let doc = load();
    for c in doc["cases"].as_array().unwrap() {
        match c["kind"].as_str().unwrap() {
            "consts" => {
                let e = &c["expect"];
                assert_eq!(e["key_size"], 32);
                assert_eq!(e["tag_size"], 16);
                assert_eq!(e["max_ad"], 4);
                assert_eq!(e["overhead_max"], 17);
                assert_eq!(e["ctx_max"], 40);
                assert_eq!(e["max_packet_payload"], 184);
                assert_eq!(e["hw_aes"], false);
            }
            "kdf" => {
                let s = hexf(&c["input"], "secret");
                assert_eq!(s.len(), 32);
                let key = hexf(&c["expect"], "key");
                assert_eq!(key.len(), 32);
                assert_eq!(&key[..16], &hexf(&c["expect"], "k1")[..]);
                assert_eq!(&key[16..], &hexf(&c["expect"], "k2")[..]);
                assert_eq!(hexf(&c["expect"], "policy_id").len(), 8);
                // a 16-byte PSK channel: the secret is the PSK zero padded to 32 bytes
                if c["input"].get("psk16").is_some() {
                    let p = hexf(&c["input"], "psk16");
                    assert_eq!(p.len(), 16);
                    assert_eq!(&s[..16], &p[..]);
                    assert!(s[16..].iter().all(|&b| b == 0));
                }
            }
            _ => {}
        }
    }
    let n_kdf = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "kdf")
        .count();
    assert!(n_kdf >= 6);
    let keys: HashSet<_> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "kdf")
        .map(|c| c["expect"]["key"].as_str().unwrap())
        .collect();
    assert_eq!(keys.len(), n_kdf, "distinct secrets give distinct keys");
}

#[test]
fn rfc_known_answers_are_present() {
    // Literals typed from RFC 4493 section 4 and RFC 5297 appendix A, independent of the oracle.
    let doc = load();
    let cases = doc["cases"].as_array().unwrap();
    let find = |id: &str| {
        cases
            .iter()
            .find(|c| c["id"] == id)
            .unwrap_or_else(|| panic!("missing {id}"))
    };
    for (id, mac) in [
        (
            "crypto_v2_flux/cmac/00-rfc4493-len0",
            "bb1d6929e95937287fa37d129b756746",
        ),
        (
            "crypto_v2_flux/cmac/01-rfc4493-len16",
            "070a16b46b4d4144f79bdd9dd04a287c",
        ),
        (
            "crypto_v2_flux/cmac/02-rfc4493-len40",
            "dfa66747de9ae63030ca32611497c827",
        ),
        (
            "crypto_v2_flux/cmac/03-rfc4493-len64",
            "51f0bebf7e3b9d92fc49741779363cfe",
        ),
    ] {
        let c = find(id);
        assert_eq!(c["input"]["key"], "2b7e151628aed2a6abf7158809cf4f3c");
        assert_eq!(c["expect"]["mac"], mac, "{id}");
    }
    assert_eq!(
        find("crypto_v2_flux/siv_raw/00-rfc5297-a1")["expect"]["sealed"],
        "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c"
    );
    assert_eq!(
        find("crypto_v2_flux/siv_raw/01-rfc5297-a2")["expect"]["sealed"],
        "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d"
    );
}

/// Context layouts of FluxCore's `Mesh.cpp`: payload type then hashes (or the sender key).
fn check_ctx(layout: &str, ctx: &[u8]) {
    let (ty, len): (&[u8], usize) = match layout {
        "txt" => (&[0x02], 3),
        "req" => (&[0x00], 3),
        "response" => (&[0x01], 3),
        "path" => (&[0x08], 3),
        "anon_req" => (&[0x07], 34),
        "grp_txt" => (&[0x05], 2),
        "grp_data" => (&[0x06], 2),
        other => panic!("unknown layout {other}"),
    };
    assert_eq!(ctx.len(), len, "{layout} ctx length");
    assert_eq!(&ctx[..1], ty, "{layout} payload type");
}

#[test]
fn seal_cases_follow_the_length_rules() {
    let doc = load();
    let mut seen: HashSet<(String, usize)> = HashSet::new();
    for c in doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == "seal")
    {
        let id = c["id"].as_str().unwrap();
        let i = &c["input"];
        let pt = hexf(i, "plaintext");
        let ctx = hexf(i, "ctx");
        let e = &c["expect"];
        if let Some(l) = i.get("layout") {
            check_ctx(l.as_str().unwrap(), &ctx);
            seen.insert((l.as_str().unwrap().to_string(), pt.len()));
        }
        assert_eq!(hexf(i, "secret").len(), 32, "{id}");
        let ok = e["ok"].as_bool().unwrap();
        // refused: an empty plaintext, or a context over CTX_MAX
        assert_eq!(
            ok,
            !pt.is_empty() && ctx.len() <= CTX_MAX,
            "{id}: seal refusal rule"
        );
        if !ok {
            continue;
        }
        let env = hexf(e, "envelope");
        let pad = pt.len() % 16 == 2;
        assert_eq!(
            env.len(),
            pt.len() + 16 + usize::from(pad),
            "{id}: envelope length / pad rule"
        );
        assert_eq!(e["envelope_len"].as_u64().unwrap() as usize, env.len());
        assert_ne!(
            env.len() % 16,
            2,
            "{id}: v2 envelopes avoid the legacy length class"
        );
        if pad {
            assert_eq!(*env.last().unwrap(), 0, "{id}: pad byte is 0x00");
        }
        assert_eq!(
            e["opens"].as_bool().unwrap(),
            env.len() <= MAX_PAYLOAD,
            "{id}"
        );
        if let Some(p) = e.get("padded") {
            assert_eq!(p.as_bool().unwrap(), pad, "{id}");
            assert_eq!(&env[..16], &hexf(e, "tag")[..], "{id}: tag first");
            assert_eq!(
                &env[16..16 + pt.len()],
                &hexf(e, "ciphertext")[..],
                "{id}: ciphertext"
            );
            assert_eq!(hexf(e, "key").len(), 32);
        }
        // identical plaintext under SIV is never revealed by the ciphertext length
        assert_eq!(env.len() - 16 - usize::from(pad), pt.len());
    }
    // every layout at every required length
    for l in [
        "txt", "req", "response", "path", "anon_req", "grp_txt", "grp_data",
    ] {
        for n in [0usize, 1, 5, 15, 16, 17, 31, 32, 165, 2, 18, 34, 162] {
            assert!(
                seen.contains(&(l.to_string(), n)),
                "missing seal {l} len {n}"
            );
        }
    }
}

#[test]
fn open_cases_follow_the_length_rules() {
    let doc = load();
    let cases = doc["cases"].as_array().unwrap();
    // envelope -> (secret, ctx, plaintext) of every seal case
    type Sealed = (Vec<u8>, Vec<u8>, Vec<u8>);
    let mut sealed: HashMap<Vec<u8>, Sealed> = HashMap::new();
    for c in cases
        .iter()
        .filter(|c| c["kind"] == "seal" && c["expect"]["ok"] == true)
    {
        sealed.insert(
            hexf(&c["expect"], "envelope"),
            (
                hexf(&c["input"], "secret"),
                hexf(&c["input"], "ctx"),
                hexf(&c["input"], "plaintext"),
            ),
        );
    }
    let (mut ok_n, mut bad_n, mut valid_checked) = (0, 0, 0);
    for c in cases.iter().filter(|c| c["kind"] == "open") {
        let id = c["id"].as_str().unwrap();
        let env = hexf(&c["input"], "envelope");
        let ctx = hexf(&c["input"], "ctx");
        let secret = hexf(&c["input"], "secret");
        assert_eq!(secret.len(), 32);
        let ok = c["expect"]["ok"].as_bool().unwrap();
        if ok {
            ok_n += 1;
            let pt = hexf(&c["expect"], "plaintext");
            assert_eq!(
                c["expect"]["plaintext_len"].as_u64().unwrap() as usize,
                pt.len()
            );
            // accepted only inside the length rules
            assert!(env.len() > 16, "{id}");
            assert!(env.len() <= MAX_PAYLOAD, "{id}");
            assert_ne!(env.len() % 16, 2, "{id}: legacy class accepted");
            assert!(ctx.len() <= CTX_MAX, "{id}");
            assert!(!pt.is_empty(), "{id}");
            // plaintext length: the whole tail, or (pad strip) all but a final 0x00 when len % 16 == 3
            let full = env.len() - 16;
            if pt.len() != full {
                assert_eq!(pt.len(), full - 1, "{id}");
                assert_eq!(env.len() % 16, 3, "{id}: pad strip only at len % 16 == 3");
                assert_eq!(*env.last().unwrap(), 0, "{id}: pad strip only of 0x00");
            }
            // accepted envelopes that came from a seal case open to its plaintext
            if let Some((s, x, p)) = sealed.get(&env)
                && *s == secret
                && *x == ctx
            {
                assert_eq!(*p, pt, "{id}");
                valid_checked += 1;
            }
        } else {
            bad_n += 1;
            assert!(c["expect"].get("plaintext").is_none(), "{id}");
        }
        // anything refused by a length rule must say so
        let by_length = env.len() <= 16
            || env.len() % 16 == 2
            || env.len() > MAX_PAYLOAD
            || ctx.len() > CTX_MAX;
        if by_length {
            assert!(!ok, "{id}: length rule says refuse");
        }
        // mutation labels state what they do to the sealed envelope
        let label = id.rsplit('/').next().unwrap();
        if label.contains("-flip-")
            || label.contains("-wrong-")
            || label.contains("-pad-0")
            || label.contains("-pad-ff")
        {
            assert!(!ok, "{id}: a tampered case must be refused");
        }
    }
    assert!(ok_n >= 20 && bad_n >= 100, "ok {ok_n} refused {bad_n}");
    assert!(
        valid_checked >= 15,
        "valid open cases matched to seal cases: {valid_checked}"
    );
}

#[test]
fn every_mutation_kind_is_present() {
    let doc = load();
    let ids: Vec<&str> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["id"].as_str())
        .collect();
    for needle in [
        "-valid",
        "-flip-tag-byte0-bit0",
        "-flip-tag-byte15-bit7",
        "-flip-ct-byte0-bit0",
        "-flip-ct-last-bit7",
        "-pad-removed",
        "-pad-01",
        "-pad-ff",
        "-append-00",
        "-wrong-key",
        "-wrong-ctx-type",
        "-wrong-ctx-hash1",
        "-wrong-ctx-swapped",
        "legacy-class-len18-valid-tag",
        "legacy-class-len18-with-pad",
        "empty-plaintext-valid-tag-len16",
        "over-limit-len185-valid-tag",
        "at-limit-len184-valid-tag",
        "ctxlen41-valid-tag",
    ] {
        assert!(
            ids.iter().any(|i| i.contains(needle)),
            "no open case with {needle}"
        );
    }
    // valid-tag envelopes at lengths 2 mod 16 (plaintext 2, 18, 34, 50, 66, 98, 162)
    for n in [18usize, 34, 50, 66, 82, 114, 178] {
        assert!(
            ids.iter()
                .any(|i| i.contains(&format!("legacy-class-len{n}-valid-tag"))),
            "len {n}"
        );
    }
}

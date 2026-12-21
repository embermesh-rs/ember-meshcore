//! Golden-vector generators. Every expected value comes from the C++ oracle through [`crate::ffi`].
//!
//! Output is deterministic: fixed seeds ([`Rng`]), sorted JSON keys, one case per line.

use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

pub mod airtime;
pub mod bridge;
pub mod chat;
pub mod cli;
pub mod companion;
pub mod config;
pub mod crypto;
pub mod crypto_v2_flux;
pub mod crypto_zc;
pub mod framing;
pub mod helpers;
pub mod identity;
pub mod kiss;
pub mod lbt;
pub mod observer;
pub mod packet;
pub mod prefs;
pub mod room;
pub mod scenario;
pub mod sensor;

use crate::ffi::Oracle;

/// Version of the vector file format (see `vectors/README.md`).
pub const FORMAT: u32 = 1;

/// Lower-case hex.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Hex decode (panics on malformed input; only used on literals in this crate).
pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// Fixed-size hex decode.
pub fn unhex_arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().expect("hex length")
}

/// SplitMix64: tiny deterministic generator for filler bytes (not cryptographic, never used for keys
/// outside test vectors).
pub struct Rng(pub u64);

impl Rng {
    /// Next 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// `n` filler bytes.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = Vec::with_capacity(n + 8);
        while v.len() < n {
            v.extend_from_slice(&self.next_u64().to_le_bytes());
        }
        v.truncate(n);
        v
    }
    /// Fixed-size filler.
    pub fn arr<const N: usize>(&mut self) -> [u8; N] {
        self.bytes(N).try_into().unwrap()
    }
    /// Value in `0..n`.
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

/// Appends one case, or two when the oracles disagree.
///
/// * only one oracle supplied: `oracle` is that oracle;
/// * both supplied and equal: a single case with `oracle: "both"`;
/// * both supplied and different: two cases with the same `group` (the id), one per oracle.
pub fn emit(
    out: &mut Vec<Value>,
    id: &str,
    kind: &str,
    input: Value,
    up: Option<Value>,
    zc: Option<Value>,
    note: Option<&str>,
) {
    let mut push = |oracle: &str, expect: Value, group: bool, id: String| {
        let mut m = Map::new();
        m.insert("id".into(), json!(id));
        m.insert("kind".into(), json!(kind));
        m.insert("oracle".into(), json!(oracle));
        if group {
            m.insert(
                "group".into(),
                json!(id.rsplit_once('@').map_or(id.as_str(), |x| x.0)),
            );
        }
        m.insert("input".into(), input.clone());
        m.insert("expect".into(), expect);
        if let Some(n) = note {
            m.insert("note".into(), json!(n));
        }
        out.push(Value::Object(m));
    };
    match (up, zc) {
        (Some(u), Some(z)) if u == z => push("both", u, false, id.to_string()),
        (Some(u), Some(z)) => {
            push("upstream", u, true, format!("{id}@upstream"));
            push("zephcore", z, true, format!("{id}@zephcore"));
        }
        (Some(u), None) => push("upstream", u, false, id.to_string()),
        (None, Some(z)) => push("zephcore", z, false, id.to_string()),
        (None, None) => panic!("no oracle"),
    }
}

/// Runs a closure on both oracles.
pub fn both(f: impl Fn(Oracle) -> Value) -> (Option<Value>, Option<Value>) {
    (Some(f(Oracle::Upstream)), Some(f(Oracle::Zephcore)))
}

/// Provenance recorded in every vector file.
pub struct Meta {
    /// Upstream MeshCore tree.
    pub upstream_dir: PathBuf,
    /// ZephCore tree.
    pub zephcore_dir: PathBuf,
    /// FluxCore tree (`$FLUXCORE_UPSTREAM`).
    pub fluxcore_dir: PathBuf,
}

fn git_head(dir: &Path) -> String {
    std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map_or_else(
            || "unknown".to_string(),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_string(),
        )
}

/// `bytes` with every CRLF replaced by LF (a lone CR is kept).
fn normalize_eol(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            continue;
        }
        out.push(b);
    }
    out
}

fn digest_files(root: &Path, rels: &[&str]) -> String {
    let mut buf = Vec::new();
    for r in rels {
        let raw = std::fs::read(root.join(r))
            .unwrap_or_else(|e| panic!("{}: {e}", root.join(r).display()));
        // Line endings must not change the digest: a Windows checkout (core.autocrlf=true) has
        // CRLF where a Linux one has LF, for the same commit. Fold CRLF to LF before hashing.
        let bytes = normalize_eol(&raw);
        buf.extend_from_slice(format!("{r}\0{}\0", bytes.len()).as_bytes());
        buf.extend_from_slice(&bytes);
    }
    hex(&crate::ffi::up_sha256(&buf, 32))
}

impl Meta {
    fn json(&self, suite: &str, description: &str, extra: &Sources) -> Map<String, Value> {
        let rw = Path::new(env!("CARGO_MANIFEST_DIR")).join("oracle/third_party/rweather-crypto");
        let mut up_src = vec![
            "src/Identity.cpp",
            "src/Identity.h",
            "src/Packet.cpp",
            "src/Packet.h",
            "src/Utils.cpp",
            "src/Utils.h",
            "src/MeshCore.h",
            "lib/ed25519/ed_25519.h",
            "lib/ed25519/fe.c",
            "lib/ed25519/ge.c",
            "lib/ed25519/key_exchange.c",
            "lib/ed25519/keypair.c",
            "lib/ed25519/sc.c",
            "lib/ed25519/sha512.c",
            "lib/ed25519/sign.c",
            "lib/ed25519/verify.c",
        ];
        let mut zc_src = vec![
            "zephcore/src/Identity.cpp",
            "zephcore/src/Packet.cpp",
            "zephcore/include/mesh/Identity.h",
            "zephcore/include/mesh/Packet.h",
            "zephcore/include/mesh/Utils.h",
            "zephcore/lib/monocypher/monocypher.c",
            "zephcore/lib/monocypher/monocypher-ed25519.c",
            "zephcore/adapters/radio/LoRaRadio.cpp",
            "zephcore/adapters/radio/radio_common.h",
        ];
        up_src.extend_from_slice(extra.upstream);
        zc_src.extend_from_slice(extra.zephcore);
        let mut m = Map::new();
        m.insert("format".into(), json!(FORMAT));
        m.insert("suite".into(), json!(suite));
        m.insert("description".into(), json!(description));
        m.insert(
            "oracles".into(),
            json!({
                "upstream": {
                    "project": extra.up_project.unwrap_or("MeshCore (Arduino) src/ + lib/ed25519 (orlp) + rweather Crypto 0.4.0"),
                    "git_head": git_head(&self.upstream_dir),
                    "sources_sha256": digest_files(&self.upstream_dir, &up_src),
                },
                "zephcore": {
                    "project": extra.zc_project.unwrap_or("ZephCore src/Packet.cpp, src/Identity.cpp (Monocypher), LoRaRadio::getEstAirtimeFor"),
                    "git_head": git_head(&self.zephcore_dir),
                    "sources_sha256": digest_files(&self.zephcore_dir, &zc_src),
                },
                "rweather_crypto": {
                    "version": "0.4.0",
                    "git_commit": "61e84b220fc8dfe83c2e04716d0fa88cfaddadf6",
                    "ed25519_sha256": hex(&crate::ffi::up_sha256(
                        &normalize_eol(&std::fs::read(rw.join("Crypto/Ed25519.cpp")).expect("vendored Ed25519.cpp")), 32)),
                },
            }),
        );
        m
    }

    /// Serialises a suite: header object (sorted keys) then one case per line.
    pub fn render(&self, suite: &str, description: &str, cases: &[Value]) -> String {
        self.render_with(suite, description, cases, &Sources::default())
    }

    /// As [`Meta::render`], with suite-specific source files added to `sources_sha256` (after the
    /// common list, so the suites that add none keep their digests).
    pub fn render_with(
        &self,
        suite: &str,
        description: &str,
        cases: &[Value],
        extra: &Sources,
    ) -> String {
        let mut head =
            serde_json::to_string(&Value::Object(self.json(suite, description, extra))).unwrap();
        head.pop(); // closing brace
        let mut s = head;
        s.push_str(&format!(",\"case_count\":{},\"cases\":[\n", cases.len()));
        for (i, c) in cases.iter().enumerate() {
            s.push_str(&serde_json::to_string(c).unwrap());
            s.push_str(if i + 1 == cases.len() { "\n" } else { ",\n" });
        }
        s.push_str("]}\n");
        s
    }
}

/// Extra provenance for a suite: source files (relative to the upstream / ZephCore roots) folded
/// into `sources_sha256`, and an optional replacement for the `project` text.
#[derive(Default)]
pub struct Sources {
    /// Upstream files.
    pub upstream: &'static [&'static str],
    /// ZephCore files.
    pub zephcore: &'static [&'static str],
    /// Upstream project description.
    pub up_project: Option<&'static str>,
    /// ZephCore project description.
    pub zc_project: Option<&'static str>,
}

/// All suites: `(file name, contents)`.
pub fn generate_all(meta: &Meta) -> Vec<(&'static str, String)> {
    let mut v = vec![
        (
            "packet.json",
            meta.render("packet", packet::DESCRIPTION, &packet::cases()),
        ),
        (
            "identity.json",
            meta.render("identity", identity::DESCRIPTION, &identity::cases()),
        ),
        (
            "crypto.json",
            meta.render("crypto", crypto::DESCRIPTION, &crypto::cases()),
        ),
        (
            "airtime.json",
            meta.render("airtime", airtime::DESCRIPTION, &airtime::cases()),
        ),
        (
            "config.json",
            meta.render_with(
                "config",
                config::DESCRIPTION,
                &config::cases(),
                &config::SOURCES,
            ),
        ),
        (
            "framing.json",
            meta.render_with(
                "framing",
                framing::DESCRIPTION,
                &framing::cases(),
                &framing::SOURCES,
            ),
        ),
        (
            "helpers.json",
            meta.render_with(
                "helpers",
                helpers::DESCRIPTION,
                &helpers::cases(),
                &helpers::SOURCES,
            ),
        ),
        (
            "crypto_zc.json",
            meta.render_with(
                "crypto_zc",
                crypto_zc::DESCRIPTION,
                &crypto_zc::cases(),
                &crypto_zc::SOURCES,
            ),
        ),
        (
            "scenario.json",
            meta.render_with(
                "scenario",
                scenario::DESCRIPTION,
                &scenario::cases(),
                &scenario::SOURCES,
            ),
        ),
        (
            "prefs.json",
            meta.render_with(
                "prefs",
                prefs::DESCRIPTION,
                &prefs::cases(),
                &prefs::SOURCES,
            ),
        ),
        (
            "cli.json",
            meta.render_with("cli", cli::DESCRIPTION, &cli::cases(), &cli::SOURCES),
        ),
        (
            "lbt.json",
            meta.render_with("lbt", lbt::DESCRIPTION, &lbt::cases(), &lbt::SOURCES),
        ),
        (
            "chat.json",
            meta.render_with("chat", chat::DESCRIPTION, &chat::cases(), &chat::SOURCES),
        ),
        (
            "kiss.json",
            meta.render_with("kiss", kiss::DESCRIPTION, &kiss::cases(), &kiss::SOURCES),
        ),
        (
            "room.json",
            meta.render_with("room", room::DESCRIPTION, &room::cases(), &room::SOURCES),
        ),
        (
            "sensor.json",
            meta.render_with(
                "sensor",
                sensor::DESCRIPTION,
                &sensor::cases(),
                &sensor::SOURCES,
            ),
        ),
        (
            "bridge.json",
            meta.render_with(
                "bridge",
                bridge::DESCRIPTION,
                &bridge::cases(),
                &bridge::SOURCES,
            ),
        ),
        (
            "companion.json",
            meta.render_with(
                "companion",
                companion::DESCRIPTION,
                &companion::cases(),
                &companion::SOURCES,
            ),
        ),
    ];
    v.push(("crypto_v2_flux.json", crypto_v2_flux::render(meta)));
    v.extend(observer::suites(meta));
    v
}

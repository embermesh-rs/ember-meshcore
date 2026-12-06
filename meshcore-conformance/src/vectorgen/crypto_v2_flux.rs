//! FluxCore crypto v2 suite: the unmodified `src/AesSiv.cpp` and `src/CryptoV2.cpp` of FluxCore
//! (beala/MeshCore) over the real rweather Crypto, called through `oracle/src/flux_harness.cpp`.
//!
//! One oracle only (`fluxcore`). Every expected value is computed by the compiled C++. The RFC 4493 and
//! RFC 5297 known answers are also asserted at generation time against the literals of the RFCs (typed
//! here from the RFC text, and cross-checked with an independent AES-SIV implementation), so a
//! mis-compiled oracle cannot write a vector file.
//!
//! What is transcribed, not compiled: the **context strings** (`ctx`). FluxCore builds them in `Mesh.cpp`
//! (`createDatagram`, `createPathReturn`, `createAnonDatagram`, `createGroupDatagram`), which is not part
//! of this oracle; `ctx()` below copies those layouts. The AD label `"MeshCore AEAD v2"` is compiled in
//! `CryptoV2.cpp`; the raw `AesSiv` calls in this file repeat it to show how the oracle composes the ADs.

use super::{Meta, Rng, hex, normalize_eol};
use crate::ffi_flux::{
    fx_cmac, fx_consts, fx_derive_key, fx_hw_aes, fx_is_legacy_len, fx_open, fx_policy_id, fx_seal,
    fx_siv_open, fx_siv_seal,
};
use serde_json::{Map, Value, json};
use std::path::Path;

/// Suite description.
pub const DESCRIPTION: &str = "FluxCore crypto v2 (HKDF-SHA256 key, AES-128-SIV per RFC 5297, 16-byte tag first, one unauthenticated 0x00 pad byte when the envelope would be 2 mod 16): CryptoV2::deriveKey / seal / open and AesSiv over rweather AES128 and SHA256, compiled unmodified";

/// FluxCore files (relative to its root) whose bytes are folded into `sources_sha256`.
pub const SOURCES: &[&str] = &[
    "src/AesSiv.cpp",
    "src/AesSiv.h",
    "src/CryptoV2.cpp",
    "src/CryptoV2.h",
    "src/MeshCore.h",
];

/// rweather files (relative to `oracle/third_party/rweather-crypto/Crypto`) that AesSiv.cpp and
/// CryptoV2.cpp compile against.
pub const RWEATHER_SOURCES: &[&str] = &[
    "AES.h",
    "AES128.cpp",
    "AESCommon.cpp",
    "BlockCipher.cpp",
    "BlockCipher.h",
    "Crypto.cpp",
    "Crypto.h",
    "Hash.cpp",
    "Hash.h",
    "SHA256.cpp",
    "SHA256.h",
];

/// The AD label compiled into `CryptoV2.cpp` (`AD_PROTOCOL`).
const AD_LABEL: &[u8] = b"MeshCore AEAD v2";

const PT_REQ: u8 = 0x00;
const PT_RESPONSE: u8 = 0x01;
const PT_TXT_MSG: u8 = 0x02;
const PT_GRP_TXT: u8 = 0x05;
const PT_GRP_DATA: u8 = 0x06;
const PT_ANON_REQ: u8 = 0x07;
const PT_PATH: u8 = 0x08;

/// Context layouts, as built in `Mesh.cpp`.
#[derive(Clone, Copy)]
enum Layout {
    /// TXT_MSG, REQ, RESPONSE, PATH: `type || dest_hash || src_hash` (3 bytes).
    Direct(u8),
    /// ANON_REQ: `type || dest_hash || sender_pub[32]` (34 bytes).
    Anon,
    /// GRP_TXT, GRP_DATA: `type || channel_hash` (2 bytes).
    Group(u8),
}

impl Layout {
    fn name(self) -> &'static str {
        match self {
            Layout::Direct(PT_TXT_MSG) => "txt",
            Layout::Direct(PT_REQ) => "req",
            Layout::Direct(PT_RESPONSE) => "response",
            Layout::Direct(PT_PATH) => "path",
            Layout::Direct(_) => "direct",
            Layout::Anon => "anon_req",
            Layout::Group(PT_GRP_TXT) => "grp_txt",
            Layout::Group(_) => "grp_data",
        }
    }
    fn ctx(self, a: u8, b: u8, pubkey: &[u8; 32]) -> Vec<u8> {
        match self {
            Layout::Direct(t) => vec![t, a, b],
            Layout::Anon => {
                let mut v = vec![PT_ANON_REQ, a];
                v.extend_from_slice(pubkey);
                v
            }
            Layout::Group(t) => vec![t, a],
        }
    }
}

const LAYOUTS: [Layout; 7] = [
    Layout::Direct(PT_TXT_MSG),
    Layout::Direct(PT_REQ),
    Layout::Direct(PT_RESPONSE),
    Layout::Direct(PT_PATH),
    Layout::Anon,
    Layout::Group(PT_GRP_TXT),
    Layout::Group(PT_GRP_DATA),
];

/// Plaintext lengths sealed under every layout. `L % 16 == 2` (2, 18, 34, 162) is the pad rule; 3, 19
/// and 35 are the lengths the receiver's pad-strip retry looks at; 165 / 166 are the largest direct /
/// group texts that fit a packet; 168 is the largest `open` accepts (envelope 184); 169 seals to 185,
/// which `open` refuses.
const SEAL_LENS: [usize; 20] = [
    0, 1, 2, 3, 5, 15, 16, 17, 18, 19, 31, 32, 34, 35, 162, 165, 166, 167, 168, 169,
];

fn secret_from(rng: &mut Rng, psk16: bool) -> [u8; 32] {
    let mut s = [0u8; 32];
    let n = if psk16 { 16 } else { 32 };
    s[..n].copy_from_slice(&rng.bytes(n));
    s
}

fn case(id: &str, kind: &str, input: Value, expect: Value, note: Option<&str>) -> Value {
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    m.insert("kind".into(), json!(kind));
    m.insert("oracle".into(), json!("fluxcore"));
    m.insert("input".into(), input);
    m.insert("expect".into(), expect);
    if let Some(n) = note {
        m.insert("note".into(), json!(n));
    }
    Value::Object(m)
}

fn h32(s: &str) -> Vec<u8> {
    super::unhex(s)
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut rng = Rng(0x4658_5632_5349_5601);

    // ---- constants ----
    let c = fx_consts();
    assert_eq!(
        (
            c.key_size,
            c.tag_size,
            c.max_ad,
            c.overhead_max,
            c.ctx_max,
            c.max_payload
        ),
        (32, 16, 4, 17, 40, 184)
    );
    assert!(!fx_hw_aes(), "host build must use software AES");
    out.push(case(
        "crypto_v2_flux/consts/00-classes",
        "consts",
        json!({}),
        json!({"key_size": c.key_size, "tag_size": c.tag_size, "max_ad": c.max_ad,
               "overhead_max": c.overhead_max, "ctx_max": c.ctx_max,
               "max_packet_payload": c.max_payload, "hw_aes": false}),
        Some("AesSiv::KEY_SIZE, TAG_SIZE, MAX_AD, CryptoV2::OVERHEAD_MAX, CTX_MAX, MAX_PACKET_PAYLOAD"),
    ));
    for n in 0..64 {
        assert_eq!(fx_is_legacy_len(n), n % 16 == 2);
    }

    // ---- RFC 4493 AES-CMAC (independent literals) ----
    let ck: [u8; 16] = h32("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
    let cm = h32(
        "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51\
         30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
    );
    for (i, (len, want)) in [
        (0usize, "bb1d6929e95937287fa37d129b756746"),
        (16, "070a16b46b4d4144f79bdd9dd04a287c"),
        (40, "dfa66747de9ae63030ca32611497c827"),
        (64, "51f0bebf7e3b9d92fc49741779363cfe"),
    ]
    .into_iter()
    .enumerate()
    {
        let mac = fx_cmac(&ck, &cm[..len]);
        assert_eq!(hex(&mac), want, "RFC 4493 example {i}");
        out.push(case(
            &format!("crypto_v2_flux/cmac/{i:02}-rfc4493-len{len}"),
            "cmac",
            json!({"key": hex(&ck), "msg": hex(&cm[..len])}),
            json!({"mac": hex(&mac)}),
            Some("independent source: RFC 4493 section 4 (asserted against the RFC literal at generation time)"),
        ));
    }

    // ---- RFC 5297 A.1 and A.2 (independent literals) ----
    let a1_key: [u8; 32] = h32("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        .try_into()
        .unwrap();
    let a1_ad = h32("101112131415161718191a1b1c1d1e1f2021222324252627");
    let a1_pt = h32("112233445566778899aabbccddee");
    let a2_key: [u8; 32] = h32("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")
        .try_into()
        .unwrap();
    let a2_ad1 =
        h32("00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100");
    let a2_ad2 = h32("102030405060708090a0");
    let a2_nonce = h32("09f911029d74e35bd84156c5635688c0");
    let a2_pt = h32(
        "7468697320697320736f6d6520706c61696e7465787420746f20656e6372797074207573696e67205349562d414553",
    );
    for (id, key, ads, pt, want) in [
        (
            "crypto_v2_flux/siv_raw/00-rfc5297-a1",
            a1_key,
            vec![a1_ad.clone()],
            a1_pt.clone(),
            "85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c",
        ),
        (
            "crypto_v2_flux/siv_raw/01-rfc5297-a2",
            a2_key,
            vec![a2_ad1.clone(), a2_ad2.clone(), a2_nonce.clone()],
            a2_pt.clone(),
            "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d",
        ),
    ] {
        let adr: Vec<&[u8]> = ads.iter().map(Vec::as_slice).collect();
        let sealed = fx_siv_seal(&key, &adr, &pt).expect("siv seal");
        assert_eq!(hex(&sealed), want, "{id}");
        assert_eq!(fx_siv_open(&key, &adr, &sealed).as_deref(), Some(&pt[..]));
        out.push(case(
            id,
            "siv_raw",
            json!({"key": hex(&key), "ad": ads.iter().map(|a| hex(a)).collect::<Vec<_>>(), "plaintext": hex(&pt)}),
            json!({"v": hex(&sealed[..16]), "ciphertext": hex(&sealed[16..]), "sealed": hex(&sealed)}),
            Some("independent source: RFC 5297 appendix A (asserted against the RFC literal at generation time)"),
        ));
    }

    // ---- KDF ----
    type KdfInput<'a> = ([u8; 32], Option<Vec<u8>>, &'a str);
    let mut kdf_secrets: Vec<KdfInput> = Vec::new();
    let mut seq = [0u8; 32];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    kdf_secrets.push((seq, None, "seq00-1f"));
    kdf_secrets.push(([0u8; 32], None, "zero32"));
    kdf_secrets.push(([0xff; 32], None, "ff32"));
    for label in ["rand32-a", "rand32-b"] {
        kdf_secrets.push((secret_from(&mut rng, false), None, label));
    }
    for label in ["psk16-a", "psk16-b"] {
        let s = secret_from(&mut rng, true);
        kdf_secrets.push((s, Some(s[..16].to_vec()), label));
    }
    let mut one_bit = seq;
    one_bit[31] ^= 1;
    kdf_secrets.push((one_bit, None, "seq-flip-last-bit"));
    for (i, (s, psk, label)) in kdf_secrets.iter().enumerate() {
        let key = fx_derive_key(s);
        let pid = fx_policy_id(s);
        let input = match psk {
            Some(p) => json!({"secret": hex(s), "psk16": hex(p)}),
            None => json!({"secret": hex(s)}),
        };
        out.push(case(
            &format!("crypto_v2_flux/kdf/{i:02}-{label}"),
            "kdf",
            input,
            json!({"key": hex(&key), "k1": hex(&key[..16]), "k2": hex(&key[16..]), "policy_id": hex(&pid)}),
            Some(if psk.is_some() {
                "16-byte PSK channel: secret is the PSK zero-padded to 32 bytes (the KDF always reads 32 bytes)"
            } else {
                "secret is 32 bytes"
            }),
        ));
    }

    // ---- seal: every layout x length ----
    let dm_secret = secret_from(&mut rng, false);
    let anon_secret = secret_from(&mut rng, false);
    let chan_secret = secret_from(&mut rng, true); // 16-byte PSK channel, zero padded
    let anon_pub: [u8; 32] = rng.arr();
    // Hash bytes: fixed and distinct so a wrong ordering shows.
    let (h_dest, h_src, h_chan) = (0xa7u8, 0x3cu8, 0x5eu8);
    let secret_for = |l: Layout| match l {
        Layout::Anon => anon_secret,
        Layout::Group(_) => chan_secret,
        Layout::Direct(_) => dm_secret,
    };
    let ctx_of = |l: Layout| match l {
        Layout::Group(_) => l.ctx(h_chan, 0, &anon_pub),
        _ => l.ctx(h_dest, h_src, &anon_pub),
    };
    let ad_label = AD_LABEL;
    let mut bases: Vec<(Layout, usize, Vec<u8>, Vec<u8>)> = Vec::new(); // (layout, len, plaintext, envelope)
    let mut n = 0;
    for l in LAYOUTS {
        for &len in &SEAL_LENS {
            let secret = secret_for(l);
            let ctx = ctx_of(l);
            let mut pt = rng.bytes(len);
            // plaintexts of length 3 mod 16 end in 0x00 in the "-z" variant below; here random
            if len == 0 {
                pt.clear();
            }
            let env = fx_seal(&secret, &pt, &ctx);
            let id = format!("crypto_v2_flux/seal/{n:03}-{}-len{len}", l.name());
            n += 1;
            let input = json!({"layout": l.name(), "secret": hex(&secret), "ctx": hex(&ctx), "plaintext": hex(&pt)});
            match env {
                None => {
                    assert_eq!(len, 0, "only the empty plaintext is refused");
                    out.push(case(
                        &id,
                        "seal",
                        input,
                        json!({"ok": false}),
                        Some("CryptoV2::seal refuses src_len <= 0: an empty plaintext cannot be sealed"),
                    ));
                }
                Some(env) => {
                    let padded = env.len() == len + 17;
                    assert_eq!(padded, len % 16 == 2, "pad rule at {len}");
                    assert_eq!(env.len(), len + 16 + usize::from(padded));
                    assert!(env.len() % 16 != 2);
                    if padded {
                        assert_eq!(*env.last().unwrap(), 0);
                    }
                    // The same bytes through raw AES-SIV with ADs [label, ctx] (proves the AD list).
                    let key = fx_derive_key(&secret);
                    let raw = fx_siv_seal(&key, &[ad_label, &ctx], &pt).unwrap();
                    assert_eq!(&env[..len + 16], &raw[..], "{id}: AD list is [label, ctx]");
                    // Round trip (the envelope of 169 is 185 bytes, over the packet limit, so open refuses).
                    let back = fx_open(&secret, &env, &ctx);
                    if env.len() > 184 {
                        assert!(back.is_none(), "{id}: open must refuse > 184 bytes");
                    } else {
                        assert_eq!(back.as_deref(), Some(&pt[..]), "{id}: round trip");
                    }
                    out.push(case(
                        &id,
                        "seal",
                        input,
                        json!({"ok": true, "key": hex(&key), "tag": hex(&env[..16]),
                               "ciphertext": hex(&raw[16..]), "padded": padded,
                               "envelope": hex(&env), "envelope_len": env.len(),
                               "opens": env.len() <= 184}),
                        None,
                    ));
                    bases.push((l, len, pt, env));
                }
            }
        }
    }
    // plaintexts ending in 0x00 at lengths 3, 19, 35 (3 mod 16): the unpadded envelope ends in a
    // ciphertext byte, and the receiver's pad-strip retry only runs if the full-length open fails.
    // Also lengths 2, 18 with a trailing 0x00 plaintext byte.
    for len in [2usize, 3, 18, 19, 35] {
        let l = Layout::Direct(PT_TXT_MSG);
        let secret = dm_secret;
        let ctx = ctx_of(l);
        let mut pt = rng.bytes(len);
        *pt.last_mut().unwrap() = 0;
        let env = fx_seal(&secret, &pt, &ctx).unwrap();
        assert_eq!(fx_open(&secret, &env, &ctx).as_deref(), Some(&pt[..]));
        out.push(case(
            &format!("crypto_v2_flux/seal/{n:03}-txt-len{len}-trailing-zero"),
            "seal",
            json!({"layout": "txt", "secret": hex(&secret), "ctx": hex(&ctx), "plaintext": hex(&pt)}),
            json!({"ok": true, "key": hex(&fx_derive_key(&secret)), "tag": hex(&env[..16]),
                   "ciphertext": hex(&env[16..16 + len]), "padded": env.len() == len + 17,
                   "envelope": hex(&env), "envelope_len": env.len(), "opens": true}),
            Some("plaintext ends in 0x00: a trailing zero of the plaintext is never stripped"),
        ));
        n += 1;
        bases.push((l, len, pt, env));
    }
    // ctx length limits and ctx binding at the seal side.
    {
        let secret = dm_secret;
        let pt = rng.bytes(17);
        for clen in [0usize, 1, 2, 3, 34, 40, 41, 64] {
            let ctx = rng.bytes(clen);
            let env = fx_seal(&secret, &pt, &ctx);
            let input = json!({"secret": hex(&secret), "ctx": hex(&ctx), "plaintext": hex(&pt)});
            let id = format!("crypto_v2_flux/seal/{n:03}-ctxlen{clen}");
            n += 1;
            match env {
                Some(e) => {
                    assert!(clen <= 40);
                    assert_eq!(fx_open(&secret, &e, &ctx).as_deref(), Some(&pt[..]));
                    out.push(case(
                        &id,
                        "seal",
                        input,
                        json!({"ok": true, "envelope": hex(&e), "envelope_len": e.len(), "opens": true}),
                        Some("ctx length limit CTX_MAX = 40"),
                    ));
                }
                None => {
                    assert!(clen > 40);
                    out.push(case(
                        &id,
                        "seal",
                        input,
                        json!({"ok": false}),
                        Some("ctx longer than CTX_MAX = 40 refused"),
                    ));
                }
            }
        }
    }

    // ---- open ----
    let mut m = 0;
    let mut open_case = |out: &mut Vec<Value>,
                         label: String,
                         secret: &[u8; 32],
                         ctx: &[u8],
                         env: &[u8],
                         note: Option<&str>| {
        let r = fx_open(secret, env, ctx);
        let id = format!("crypto_v2_flux/open/{m:03}-{label}");
        m += 1;
        let expect = match &r {
            Some(p) => json!({"ok": true, "plaintext": hex(p), "plaintext_len": p.len()}),
            None => json!({"ok": false}),
        };
        out.push(case(
            &id,
            "open",
            json!({"secret": hex(secret), "ctx": hex(ctx), "envelope": hex(env)}),
            expect,
            note,
        ));
        r
    };

    // Mutation set over a chosen subset of the seal bases.
    let want: &[(Layout, &[usize])] = &[
        (
            Layout::Direct(PT_TXT_MSG),
            &[
                1, 2, 3, 5, 15, 16, 17, 18, 19, 31, 32, 34, 35, 162, 165, 168, 169,
            ],
        ),
        (Layout::Anon, &[17, 18]),
        (Layout::Group(PT_GRP_TXT), &[17, 18, 166]),
        (Layout::Direct(PT_PATH), &[17, 18]),
    ];
    for (l, lens) in want {
        for &len in *lens {
            let Some((_, _, pt, env)) = bases
                .iter()
                .find(|(bl, bn, _, _)| bl.name() == l.name() && *bn == len)
            else {
                continue;
            };
            let secret = secret_for(*l);
            let ctx = ctx_of(*l);
            let tag = format!("{}-len{len}", l.name());
            let padded = env.len() == len + 17;
            let valid = open_case(&mut out, format!("{tag}-valid"), &secret, &ctx, env, None);
            if env.len() <= 184 {
                assert_eq!(valid.as_deref(), Some(&pt[..]));
            } else {
                assert!(valid.is_none());
            }
            // Only envelopes of at most 184 bytes get the mutation set (the rest fail on size alone).
            if env.len() > 184 {
                continue;
            }
            let mut flips: Vec<(String, usize, u8)> = vec![
                ("tag-byte0-bit0".into(), 0, 0x01),
                ("tag-byte15-bit7".into(), 15, 0x80),
                ("ct-byte0-bit0".into(), 16, 0x01),
            ];
            let last_ct = len + 15;
            if len > 1 {
                flips.push(("ct-last-bit7".into(), last_ct, 0x80));
            }
            for (name, idx, mask) in flips {
                let mut e = env.clone();
                e[idx] ^= mask;
                let r = open_case(
                    &mut out,
                    format!("{tag}-flip-{name}"),
                    &secret,
                    &ctx,
                    &e,
                    None,
                );
                assert!(r.is_none(), "{tag} {name} must fail");
            }
            // truncated / pad removed
            let mut t = env.clone();
            t.pop();
            let r = open_case(
                &mut out,
                format!(
                    "{tag}-{}",
                    if padded {
                        "pad-removed"
                    } else {
                        "drop-last-byte"
                    }
                ),
                &secret,
                &ctx,
                &t,
                None,
            );
            assert!(r.is_none());
            if padded {
                for v in [0x01u8, 0xff] {
                    let mut e = env.clone();
                    *e.last_mut().unwrap() = v;
                    let r = open_case(
                        &mut out,
                        format!("{tag}-pad-{v:02x}"),
                        &secret,
                        &ctx,
                        &e,
                        None,
                    );
                    assert!(r.is_none(), "pad changed to {v:02x} must fail");
                }
            }
            // extra 0x00 appended (and 0x01)
            for v in [0x00u8, 0x01] {
                let mut e = env.clone();
                e.push(v);
                let r = open_case(
                    &mut out,
                    format!("{tag}-append-{v:02x}"),
                    &secret,
                    &ctx,
                    &e,
                    None,
                );
                assert!(r.is_none(), "{tag}: an appended byte must fail");
            }
            // wrong key
            let mut wk = secret;
            wk[0] ^= 1;
            let r = open_case(&mut out, format!("{tag}-wrong-key"), &wk, &ctx, env, None);
            assert!(r.is_none());
            // wrong ctx: payload type, a hash byte, a dropped byte, an extra byte
            let mut c1 = ctx.clone();
            c1[0] ^= 1;
            assert!(
                open_case(
                    &mut out,
                    format!("{tag}-wrong-ctx-type"),
                    &secret,
                    &c1,
                    env,
                    None
                )
                .is_none()
            );
            let mut c2 = ctx.clone();
            c2[1] ^= 1;
            assert!(
                open_case(
                    &mut out,
                    format!("{tag}-wrong-ctx-hash1"),
                    &secret,
                    &c2,
                    env,
                    None
                )
                .is_none()
            );
            if ctx.len() == 3 {
                // swapped dest and src hash
                let c3 = vec![ctx[0], ctx[2], ctx[1]];
                assert!(
                    open_case(
                        &mut out,
                        format!("{tag}-wrong-ctx-swapped"),
                        &secret,
                        &c3,
                        env,
                        None
                    )
                    .is_none()
                );
            }
            let c4 = ctx[..ctx.len() - 1].to_vec();
            assert!(
                open_case(
                    &mut out,
                    format!("{tag}-wrong-ctx-short"),
                    &secret,
                    &c4,
                    env,
                    None
                )
                .is_none()
            );
            let mut c5 = ctx.clone();
            c5.push(0);
            assert!(
                open_case(
                    &mut out,
                    format!("{tag}-wrong-ctx-long"),
                    &secret,
                    &c5,
                    env,
                    None
                )
                .is_none()
            );
        }
    }

    // Lengths 2 mod 16: a CORRECT tag over a legacy-class length is still refused, and the sealed form
    // (with the pad byte) is accepted.
    for len in [2usize, 18, 34, 50, 66, 98, 162] {
        let l = Layout::Direct(PT_TXT_MSG);
        let secret = dm_secret;
        let ctx = ctx_of(l);
        let pt = rng.bytes(len);
        let key = fx_derive_key(&secret);
        let raw = fx_siv_seal(&key, &[AD_LABEL, &ctx], &pt).unwrap();
        assert_eq!(raw.len() % 16, 2);
        let r = open_case(
            &mut out,
            format!("legacy-class-len{}-valid-tag", raw.len()),
            &secret,
            &ctx,
            &raw,
            Some(
                "envelope V||C with a valid tag whose length is 2 mod 16 (no pad): refused as the legacy length class",
            ),
        );
        assert!(r.is_none());
        let mut padded = raw.clone();
        padded.push(0);
        let r = open_case(
            &mut out,
            format!("legacy-class-len{}-with-pad", raw.len()),
            &secret,
            &ctx,
            &padded,
            Some("the same envelope with the single 0x00 pad byte appended: accepted"),
        );
        assert_eq!(r.as_deref(), Some(&pt[..]));
    }
    // Arbitrary bytes at every length 2 mod 16 up to the packet limit, and the short lengths.
    {
        let secret = dm_secret;
        let ctx = ctx_of(Layout::Direct(PT_TXT_MSG));
        for len in [
            0usize, 1, 2, 15, 16, 17, 18, 34, 50, 66, 82, 98, 114, 130, 146, 162, 178,
        ] {
            let env = rng.bytes(len);
            let r = open_case(
                &mut out,
                format!("random-len{len}"),
                &secret,
                &ctx,
                &env,
                None,
            );
            assert!(r.is_none());
        }
        // A valid tag over the empty plaintext: V alone, 16 bytes, refused (src_len <= 16).
        let key = fx_derive_key(&secret);
        let raw = fx_siv_seal(&key, &[AD_LABEL, &ctx], &[]).unwrap();
        assert_eq!(raw.len(), 16);
        let r = open_case(
            &mut out,
            "empty-plaintext-valid-tag-len16".to_string(),
            &secret,
            &ctx,
            &raw,
            Some(
                "raw AES-SIV of the empty plaintext (tag only): CryptoV2::open refuses src_len <= 16",
            ),
        );
        assert!(r.is_none());
        // envelope length above MAX_PACKET_PAYLOAD with a valid tag (also in the seal list as len 169)
        let pt = rng.bytes(169);
        let raw = fx_siv_seal(&key, &[AD_LABEL, &ctx], &pt).unwrap();
        let r = open_case(
            &mut out,
            "over-limit-len185-valid-tag".to_string(),
            &secret,
            &ctx,
            &raw,
            Some("valid tag, 185 bytes > MAX_PACKET_PAYLOAD (184): refused"),
        );
        assert!(r.is_none());
        let pt = rng.bytes(168);
        let raw = fx_siv_seal(&key, &[AD_LABEL, &ctx], &pt).unwrap();
        let r = open_case(
            &mut out,
            "at-limit-len184-valid-tag".to_string(),
            &secret,
            &ctx,
            &raw,
            Some("valid tag, 184 bytes = MAX_PACKET_PAYLOAD: accepted"),
        );
        assert_eq!(r.as_deref(), Some(&pt[..]));
        // ctx longer than CTX_MAX refused by open (41 bytes), and exactly 40 accepted.
        for clen in [40usize, 41] {
            let c = rng.bytes(clen);
            let pt = rng.bytes(20);
            let raw = fx_siv_seal(&key, &[AD_LABEL, &c], &pt).unwrap();
            let r = open_case(
                &mut out,
                format!("ctxlen{clen}-valid-tag"),
                &secret,
                &c,
                &raw,
                Some("envelope sealed with raw AES-SIV over [label, ctx] of this length"),
            );
            assert_eq!(r.is_some(), clen <= 40);
        }
    }
    out
}

/// Renders the suite file: a header with the FluxCore and rweather provenance, then one case per line.
pub fn render(meta: &Meta) -> String {
    let rw =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("oracle/third_party/rweather-crypto/Crypto");
    let mut rw_buf = Vec::new();
    for r in RWEATHER_SOURCES {
        let bytes =
            normalize_eol(&std::fs::read(rw.join(r)).unwrap_or_else(|e| panic!("{r}: {e}")));
        rw_buf.extend_from_slice(format!("{r}\0{}\0", bytes.len()).as_bytes());
        rw_buf.extend_from_slice(&bytes);
    }
    let cases = cases();
    let mut m = Map::new();
    m.insert("format".into(), json!(super::FORMAT));
    m.insert("suite".into(), json!("crypto_v2_flux"));
    m.insert("description".into(), json!(DESCRIPTION));
    m.insert(
        "oracles".into(),
        json!({
            "fluxcore": {
                "project": "FluxCore (beala/MeshCore) src/AesSiv.cpp + src/CryptoV2.cpp, compiled unmodified over rweather Crypto 0.4.0",
                "git_head": super::git_head(&meta.fluxcore_dir),
                "sources_sha256": super::digest_files(&meta.fluxcore_dir, SOURCES),
            },
            "rweather_crypto": {
                "version": "0.4.0",
                "git_commit": "61e84b220fc8dfe83c2e04716d0fa88cfaddadf6",
                "sources_sha256": hex(&crate::ffi::up_sha256(&rw_buf, 32)),
            },
        }),
    );
    let mut head = serde_json::to_string(&Value::Object(m)).unwrap();
    head.pop();
    let mut s = head;
    s.push_str(&format!(",\"case_count\":{},\"cases\":[\n", cases.len()));
    for (i, c) in cases.iter().enumerate() {
        s.push_str(&serde_json::to_string(c).unwrap());
        s.push_str(if i + 1 == cases.len() { "\n" } else { ",\n" });
    }
    s.push_str("]}\n");
    s
}

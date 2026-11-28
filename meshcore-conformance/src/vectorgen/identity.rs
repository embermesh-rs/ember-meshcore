//! Identity suite: key derivation, signing, verification verdicts, ECDH, key validation, storage layouts,
//! advert signature message.
//!
//! Upstream = orlp ed25519 (keygen, sign, ECDH) + rweather `Ed25519::verify`; ZephCore = Monocypher.
//! The RFC 8032 section 7.1 values (tests 1 and 2) are the only independently sourced expectations:
//! they are asserted here and flagged in the case notes.

use super::{Rng, both, emit, hex, unhex, unhex_arr};
use crate::ffi::{
    Oracle, up_point_decodes, up_stream_read, up_stream_write, zc_storage_read, zc_storage_recover,
    zc_storage_write,
};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Ed25519 identity: seed->keys, sign, verify verdicts, ECDH, validatePrivateKey, storage layouts, advert signature";

/// Group order L, little endian.
const L: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

// RFC 8032 section 7.1, tests 1 and 2.
const RFC: [(&str, &str, &str, &str); 2] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
];

/// `validatePrivateKey`'s hard-coded self-test client key (upstream Identity.cpp).
const TEST_CLIENT_PRV: &str = "7065e18fd9fabb70c1ed90dca19907de698c88b709ea146eafd93d9b830c7b60\
                               c4681193c79bbc39945ba8064104bb618f8fd7a84a0af6f57033d6e8ddcd6471";

/// Small-order and non-canonical point encodings: (label, 32-byte hex).
const SPECIAL: [(&str, &str); 14] = [
    (
        "identity",
        "0100000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "identity-xsign",
        "0100000000000000000000000000000000000000000000000000000000000080",
    ),
    (
        "order2",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
    (
        "order2-xsign",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ),
    (
        "order4-y0",
        "0000000000000000000000000000000000000000000000000000000000000000",
    ),
    (
        "order4-y0-xsign",
        "0000000000000000000000000000000000000000000000000000000000000080",
    ),
    (
        "order8-a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    ),
    (
        "order8-a-xsign",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ),
    (
        "order8-b",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    ),
    (
        "order8-b-xsign",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ),
    (
        "noncanon-y-p-is-0",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
    (
        "noncanon-y-p1-is-1",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ),
    (
        "noncanon-y-p-xsign",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ),
    (
        "noncanon-y-p1-xsign",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ),
];

fn add_small(s: &[u8; 32], k: u32) -> Option<[u8; 32]> {
    // s + k*L as 256-bit little-endian integers; None on overflow
    let l: [u8; 32] = unhex_arr(L);
    let mut r = *s;
    for _ in 0..k {
        let mut carry = 0u16;
        for i in 0..32 {
            let v = u16::from(r[i]) + u16::from(l[i]) + carry;
            r[i] = v as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(r)
}

fn arr32(b: &[u8]) -> [u8; 32] {
    b.try_into().unwrap()
}

fn concat_prv(a: &[u8; 32], prefix: &[u8; 32]) -> [u8; 64] {
    let mut p = [0u8; 64];
    p[..32].copy_from_slice(a);
    p[32..].copy_from_slice(prefix);
    p
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut rng = Rng(0x4944_454E_5449_5459);
    let l: [u8; 32] = unhex_arr(L);

    // ---- seeds ----
    let mut seeds: Vec<([u8; 32], &str)> = RFC
        .iter()
        .map(|r| (unhex_arr::<32>(r.0), "rfc8032"))
        .collect();
    seeds.push(([0u8; 32], "zero"));
    seeds.push(([0xFFu8; 32], "ff"));
    for _ in 0..8 {
        seeds.push((rng.arr(), "rng"));
    }

    // keypair
    for (i, (seed, src)) in seeds.iter().enumerate() {
        let (u, z) = both(|o| {
            let (p, s) = o.keypair(seed);
            json!({"pub": hex(&p), "prv": hex(&s)})
        });
        let note = if *src == "rfc8032" {
            let (p, _) = Oracle::Upstream.keypair(seed);
            assert_eq!(hex(&p), RFC[i].1, "RFC 8032 public key mismatch (upstream)");
            let (p, _) = Oracle::Zephcore.keypair(seed);
            assert_eq!(hex(&p), RFC[i].1, "RFC 8032 public key mismatch (zephcore)");
            Some("independent source: pub is RFC 8032 section 7.1 test vector")
        } else {
            None
        };
        emit(
            &mut out,
            &format!("identity/keypair/{i:02}-{src}"),
            "keypair",
            json!({"seed": hex(seed)}),
            u,
            z,
            note,
        );
    }

    // ---- sign ----
    let msgs: Vec<Vec<u8>> = vec![vec![], vec![0x72], rng.bytes(36), rng.bytes(100)];
    let mut n = 0;
    let mut sign_case =
        |out: &mut Vec<Value>, prv: &[u8; 64], msg: &[u8], label: &str, note: Option<&str>| {
            let (u, z) = both(|o| {
                let pubk = o.derive_pub(prv);
                let sig = o.sign(prv, &pubk, msg);
                json!({
                    "pub": hex(&pubk), "sig": hex(&sig),
                    "sig_verifies_upstream": Oracle::Upstream.verify(&pubk, msg, &sig),
                    "sig_verifies_zephcore": Oracle::Zephcore.verify(&pubk, msg, &sig),
                })
            });
            emit(
                out,
                &format!("identity/sign/{n:03}-{label}"),
                "sign",
                json!({"prv": hex(prv), "msg": hex(msg)}),
                u,
                z,
                note,
            );
            n += 1;
        };
    for (i, (seed, src)) in seeds.iter().enumerate().take(6) {
        let (_, prv) = Oracle::Upstream.keypair(seed);
        for (mi, m) in msgs.iter().enumerate() {
            let note = if *src == "rfc8032" && mi == if i == 0 { 0 } else { 1 } {
                let (p, _) = Oracle::Upstream.keypair(seed);
                for o in [Oracle::Upstream, Oracle::Zephcore] {
                    assert_eq!(
                        hex(&o.sign(&prv, &p, m)),
                        RFC[i].3.replace(' ', ""),
                        "RFC 8032 signature mismatch ({o:?})"
                    );
                }
                Some("independent source: sig is RFC 8032 section 7.1 test vector")
            } else {
                None
            };
            sign_case(&mut out, &prv, m, &format!("seed{i}-m{mi}"), note);
        }
    }
    // Imported 64-byte private keys that are not what seed expansion produces.
    let prefix: [u8; 32] = rng.arr();
    let mut unclamped: [u8; 32] = rng.arr();
    unclamped[0] |= 1;
    unclamped[31] |= 0x80;
    let mut l5 = l;
    l5[0] = l5[0].wrapping_add(5);
    let mut max255 = [0xFFu8; 32];
    max255[31] = 0x7F;
    let mut one = [0u8; 32];
    one[0] = 1;
    let mut eight = [0u8; 32];
    eight[0] = 8;
    let mut clamped_low = [0u8; 32];
    clamped_low[31] = 0x40;
    let imported: Vec<(&str, [u8; 32])> = vec![
        ("unclamped-random", unclamped),
        ("scalar-L", l),
        ("scalar-L-plus-5", l5),
        ("scalar-2^255-1", max255),
        ("scalar-ff", [0xFF; 32]),
        ("scalar-0", [0; 32]),
        ("scalar-1", one),
        ("scalar-8", eight),
        ("scalar-2^254", clamped_low),
    ];
    for (label, a) in &imported {
        let prv = concat_prv(a, &prefix);
        for (mi, m) in msgs.iter().enumerate().skip(1).take(2) {
            sign_case(&mut out, &prv, m, &format!("imported-{label}-m{mi}"), None);
        }
    }

    // ---- verify verdicts ----
    let mut v = 0;
    let mut verify_case = |out: &mut Vec<Value>,
                           pubk: &[u8; 32],
                           msg: &[u8],
                           sig: &[u8; 64],
                           label: &str,
                           note: Option<&str>| {
        let (u, z) = both(|o| json!({"valid": o.verify(pubk, msg, sig)}));
        emit(
            out,
            &format!("identity/verify/{v:03}-{label}"),
            "verify",
            json!({"pub": hex(pubk), "msg": hex(msg), "sig": hex(sig)}),
            u,
            z,
            note,
        );
        v += 1;
    };
    for (i, r) in RFC.iter().enumerate() {
        verify_case(
            &mut out,
            &unhex_arr(r.1),
            &unhex(r.2),
            &unhex_arr(&r.3.replace(' ', "")),
            &format!("rfc8032-test{}", i + 1),
            Some("independent source: RFC 8032 section 7.1"),
        );
    }
    let (kp_pub, kp_prv) = Oracle::Upstream.keypair(&seeds[4].0);
    let msg = rng.bytes(40);
    let good = Oracle::Upstream.sign(&kp_prv, &kp_pub, &msg);
    verify_case(&mut out, &kp_pub, &msg, &good, "valid-seed-key", None);
    for (label, byte) in [
        ("flip-R0", 0usize),
        ("flip-R31", 31),
        ("flip-S0", 32),
        ("flip-S31", 63),
    ] {
        let mut s = good;
        s[byte] ^= 1;
        verify_case(&mut out, &kp_pub, &msg, &s, label, None);
    }
    let mut m2 = msg.clone();
    m2[0] ^= 1;
    verify_case(&mut out, &kp_pub, &m2, &good, "flip-msg", None);
    let (other_pub, _) = Oracle::Upstream.keypair(&seeds[5].0);
    verify_case(&mut out, &other_pub, &msg, &good, "wrong-key", None);
    verify_case(
        &mut out,
        &kp_pub,
        &[],
        &good,
        "empty-msg-for-nonempty-sig",
        None,
    );
    // non-canonical S = S + k*L (same point, S >= L)
    let s_part: [u8; 32] = arr32(&good[32..]);
    for k in [1u32, 2, 3, 4, 7, 8, 15] {
        {
            if let Some(s2) = add_small(&s_part, k) {
                let mut sig = good;
                sig[32..].copy_from_slice(&s2);
                verify_case(
                    &mut out,
                    &kp_pub,
                    &msg,
                    &sig,
                    &format!("noncanonical-S-plus-{k}L"),
                    Some("S+kL: same group element, S>=L; RFC 8032 requires rejection"),
                );
            } // None: overflowed 2^256 for this S; not generated
        }
    }
    // S = L + 0 exactly and S with high bits set
    let mut sig = good;
    sig[32..].copy_from_slice(&l);
    verify_case(&mut out, &kp_pub, &msg, &sig, "S-equals-L", None);
    let mut sig = good;
    sig[63] |= 0xE0;
    verify_case(&mut out, &kp_pub, &msg, &sig, "S-high-bits-set", None);
    // RFC test 1 with non-canonical S
    {
        let pubk: [u8; 32] = unhex_arr(RFC[0].1);
        let sig: [u8; 64] = unhex_arr(&RFC[0].3.replace(' ', ""));
        if let Some(s2) = add_small(&arr32(&sig[32..]), 1) {
            let mut sg = sig;
            sg[32..].copy_from_slice(&s2);
            verify_case(
                &mut out,
                &pubk,
                &[],
                &sg,
                "rfc8032-test1-S-plus-L",
                Some("RFC 8032 test 1 with S replaced by S+L"),
            );
        }
    }
    // small-order / non-canonical A and R with S = 0
    let ident: [u8; 32] = unhex_arr(SPECIAL[0].1);
    let order2: [u8; 32] = unhex_arr(SPECIAL[2].1);
    let fmsg = b"forge".to_vec();
    for (ai, (alabel, a)) in SPECIAL.iter().enumerate() {
        let a: [u8; 32] = unhex_arr(a);
        let mut rs: Vec<(String, [u8; 32])> = vec![
            ("Ridentity".into(), ident),
            ("Rorder2".into(), order2),
            ("RequalsA".into(), a),
        ];
        if ai == 0 || ai == 11 {
            rs.push(("Rnoncanon-identity".into(), unhex_arr(SPECIAL[11].1)));
            rs.push(("Ridentity-xsign".into(), unhex_arr(SPECIAL[1].1)));
        }
        for (rlabel, r) in rs {
            let mut sig = [0u8; 64];
            sig[..32].copy_from_slice(&r);
            verify_case(
                &mut out,
                &a,
                &fmsg,
                &sig,
                &format!("A-{alabel}-{rlabel}-S0"),
                Some("small-order or non-canonical A/R with S=0"),
            );
        }
    }
    // real A with small-order R, S = 0
    for (ri, (rl, r)) in SPECIAL
        .iter()
        .enumerate()
        .filter(|(i, _)| [0usize, 2, 6, 11].contains(i))
    {
        let _ = ri;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&unhex_arr::<32>(r));
        verify_case(
            &mut out,
            &kp_pub,
            &fmsg,
            &sig,
            &format!("realA-R-{rl}-S0"),
            None,
        );
    }
    // off-curve encodings (orlp decoder fails) as A and as R
    let mut off = Vec::new();
    for y in 2u8..=255 {
        let mut e = [0u8; 32];
        e[0] = y;
        if !up_point_decodes(&e) {
            off.push(e);
            if off.len() == 3 {
                break;
            }
        }
    }
    for (i, e) in off.iter().enumerate() {
        verify_case(
            &mut out,
            e,
            &msg,
            &good,
            &format!("offcurve-A{i}"),
            Some("A is not a curve point per orlp ge_frombytes_negate_vartime"),
        );
        let mut sig = good;
        sig[..32].copy_from_slice(e);
        verify_case(
            &mut out,
            &kp_pub,
            &msg,
            &sig,
            &format!("offcurve-R{i}"),
            None,
        );
    }

    // ---- ECDH ----
    let mut ecdh_prvs: Vec<(&str, [u8; 64])> = vec![
        ("seed-a", Oracle::Upstream.keypair(&seeds[4].0).1),
        ("seed-b", Oracle::Upstream.keypair(&seeds[5].0).1),
        ("unclamped", concat_prv(&unclamped, &prefix)),
        ("scalar-L", concat_prv(&l, &prefix)),
    ];
    ecdh_prvs.truncate(4);
    let mut peers: Vec<(String, [u8; 32])> = Vec::new();
    for (i, (seed, _)) in seeds.iter().enumerate().take(9).skip(6) {
        peers.push((format!("valid{i}"), Oracle::Upstream.keypair(seed).0));
    }
    peers.push(("rfc1".into(), unhex_arr(RFC[0].1)));
    for (l2, e) in SPECIAL {
        peers.push((format!("special-{l2}"), unhex_arr(e)));
    }
    for (i, e) in off.iter().enumerate() {
        peers.push((format!("offcurve{i}"), *e));
    }
    peers.push(("all-ff".into(), [0xFF; 32]));
    let mut y2 = [0u8; 32];
    y2[0] = 2;
    peers.push(("y2".into(), y2));
    let mut k = 0;
    for (pl, prv) in &ecdh_prvs {
        for (peer_l, peer) in &peers {
            let (u, z) = both(|o| {
                let s = o.ecdh(prv, peer);
                json!({"secret": hex(&s), "secret_is_zero": s == [0u8; 32]})
            });
            let note = if peer_l.starts_with("special")
                || peer_l.starts_with("offcurve")
                || peer_l == "all-ff"
                || peer_l == "y2"
            {
                Some("peer is not an honest key; upstream returns orlp's raw output (no rejection)")
            } else {
                None
            };
            emit(
                &mut out,
                &format!("identity/ecdh/{k:03}-{pl}-{peer_l}"),
                "ecdh",
                json!({"prv": hex(prv), "peer": hex(peer), "peer_decodes_orlp": up_point_decodes(peer)}),
                u,
                z,
                note,
            );
            k += 1;
        }
    }
    // symmetry check cases: ecdh(a, B) == ecdh(b, A)
    for (i, (pa, pb)) in [(4usize, 5usize), (6, 7)].iter().enumerate() {
        let (a_pub, a_prv) = Oracle::Upstream.keypair(&seeds[*pa].0);
        let (b_pub, b_prv) = Oracle::Upstream.keypair(&seeds[*pb].0);
        let (u, z) = both(|o| {
            let (s1, s2) = (o.ecdh(&a_prv, &b_pub), o.ecdh(&b_prv, &a_pub));
            json!({"secret": hex(&s1), "symmetric": s1 == s2})
        });
        emit(
            &mut out,
            &format!("identity/ecdh_symmetric/{i}"),
            "ecdh_symmetric",
            json!({"prv_a": hex(&a_prv), "pub_b": hex(&b_pub), "prv_b": hex(&b_prv), "pub_a": hex(&a_pub)}),
            u,
            z,
            None,
        );
    }

    // ---- validatePrivateKey ----
    let mut prvs: Vec<(String, [u8; 64])> = vec![(
        "test-client-key".into(),
        unhex_arr(&TEST_CLIENT_PRV.replace(' ', "")),
    )];
    for (i, (seed, _)) in seeds.iter().enumerate().take(5) {
        prvs.push((format!("seed{i}"), Oracle::Upstream.keypair(seed).1));
    }
    prvs.push(("all-zero".into(), [0; 64]));
    prvs.push(("all-ff".into(), [0xFF; 64]));
    for i in 0..4 {
        prvs.push((format!("random{i}"), rng.arr()));
    }
    for (label, a) in &imported {
        prvs.push((format!("imported-{label}"), concat_prv(a, &prefix)));
    }
    // seeds whose derived public key begins 0x00 or 0xFF (disallowed)
    for want in [0x00u8, 0xFF] {
        let mut srng = Rng(0x5345_4544_0000_0000 + u64::from(want));
        loop {
            let seed: [u8; 32] = srng.arr();
            let (p, prv) = Oracle::Upstream.keypair(&seed);
            if p[0] == want {
                prvs.push((format!("pub-starts-{want:02x}"), prv));
                break;
            }
        }
    }
    for (i, (label, prv)) in prvs.iter().enumerate() {
        let (u, z) = both(|o| json!({"valid": o.validate_prv(prv)}));
        let derived = (
            Oracle::Upstream.derive_pub(prv),
            Oracle::Zephcore.derive_pub(prv),
        );
        emit(
            &mut out,
            &format!("identity/validate_prv/{i:02}-{label}"),
            "validate_prv",
            json!({"prv": hex(prv), "derived_pub_upstream": hex(&derived.0), "derived_pub_zephcore": hex(&derived.1)}),
            u,
            z,
            None,
        );
    }

    // ---- storage / import / export layouts ----
    let (pa, sa) = Oracle::Upstream.keypair(&seeds[4].0);
    let (pb, _) = Oracle::Upstream.keypair(&seeds[5].0);
    let unclamped_prv = concat_prv(&unclamped, &prefix);
    for (i, max_len) in [0usize, 1, 63, 64, 65, 95, 96, 97, 200]
        .into_iter()
        .enumerate()
    {
        let (u, z) = both(|o| json!({"bytes": hex(&o.export(&sa, &pa, max_len))}));
        emit(
            &mut out,
            &format!("identity/export/{i}-max{max_len}"),
            "export",
            json!({"prv": hex(&sa), "pub": hex(&pa), "max_len": max_len}),
            u,
            z,
            Some(
                "LocalIdentity::writeTo(buf,max_len): prv||pub when max_len>=96, prv only when 64..95, nothing below 64",
            ),
        );
    }
    let mut full = sa.to_vec();
    full.extend_from_slice(&pa);
    let mut mismatched = sa.to_vec();
    mismatched.extend_from_slice(&pb);
    let mut import_inputs: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), vec![]),
        ("len32".into(), full[..32].to_vec()),
        ("len63".into(), full[..63].to_vec()),
        ("prv-only-64".into(), sa.to_vec()),
        ("len65".into(), full[..65].to_vec()),
        ("len95".into(), full[..95].to_vec()),
        ("prv-pub-96".into(), full.clone()),
        ("prv-pub-96-mismatched-pub".into(), mismatched),
        ("len97".into(), [full.clone(), vec![0]].concat()),
        ("prv-only-unclamped".into(), unclamped_prv.to_vec()),
    ];
    import_inputs.push((
        "pub-prv-96-swapped".into(),
        [pa.to_vec(), sa.to_vec()].concat(),
    ));
    for (j, (label, src)) in import_inputs.iter().enumerate() {
        let (u, z) = both(|o| {
            let (applied, prv, pubk) = o.import(src);
            if applied {
                json!({"applied": true, "prv": hex(&prv), "pub": hex(&pubk)})
            } else {
                json!({"applied": false})
            }
        });
        emit(
            &mut out,
            &format!("identity/import/{j:02}-{label}"),
            "import",
            json!({"src": hex(src)}),
            u,
            z,
            Some(
                "LocalIdentity::readFrom(src,len): accepts exactly 64 (pub derived) or 96 (prv||pub, pub trusted); otherwise no-op",
            ),
        );
    }
    // upstream Stream layout: pub || prv
    let wrote = up_stream_write(&sa, &pa);
    emit(
        &mut out,
        "identity/stream_write/0",
        "stream_write",
        json!({"prv": hex(&sa), "pub": hex(&pa)}),
        Some(json!({"bytes": hex(&wrote)})),
        None,
        Some("LocalIdentity::writeTo(Stream&): pub(32) || prv(64)"),
    );
    for (i, len) in [0usize, 31, 32, 95, 96, 97].into_iter().enumerate() {
        let src: Vec<u8> = [pa.to_vec(), sa.to_vec(), vec![0xEE]].concat()[..len].to_vec();
        let (ok, prv, pubk) = up_stream_read(&src);
        emit(
            &mut out,
            &format!("identity/stream_read/{i}-len{len}"),
            "stream_read",
            json!({"src": hex(&src)}),
            Some(json!({"ok": ok, "prv": hex(&prv), "pub": hex(&pubk)})),
            None,
            Some(
                "starting state prv=pub=zero; a short read can leave pub overwritten while ok=false",
            ),
        );
    }
    // ZephCore storage layout
    for (i, max_len) in [0usize, 95, 96, 128].into_iter().enumerate() {
        emit(
            &mut out,
            &format!("identity/zc_storage_write/{i}-max{max_len}"),
            "zc_storage_write",
            json!({"prv": hex(&sa), "pub": hex(&pa), "max_len": max_len}),
            None,
            Some(json!({"bytes": hex(&zc_storage_write(&sa, &pa, max_len))})),
            Some("writeToStorage: pub(32) || prv(64)"),
        );
    }
    let canonical: Vec<u8> = [pa.to_vec(), sa.to_vec()].concat();
    let legacy: Vec<u8> = [sa.to_vec(), pa.to_vec()].concat();
    let junk: Vec<u8> = rng.bytes(96);
    let storage_inputs: Vec<(&str, Vec<u8>)> = vec![
        ("canonical-pub-prv", canonical.clone()),
        ("legacy-prv-pub", legacy),
        ("prv-only", sa.to_vec()),
        ("prv-only-unclamped", unclamped_prv.to_vec()),
        ("pub-mismatch", [pb.to_vec(), sa.to_vec()].concat()),
        ("junk96", junk),
        ("len95", canonical[..95].to_vec()),
        ("len97", [canonical.clone(), vec![1]].concat()),
        ("empty", vec![]),
    ];
    for (i, (label, src)) in storage_inputs.iter().enumerate() {
        let (ok, prv, pubk) = zc_storage_read(src);
        emit(
            &mut out,
            &format!("identity/zc_storage_read/{i}-{label}"),
            "zc_storage_read",
            json!({"src": hex(src)}),
            None,
            Some(if ok {
                json!({"ok": true, "prv": hex(&prv), "pub": hex(&pubk)})
            } else {
                json!({"ok": false})
            }),
            Some(
                "readFromStorage: 64 = prv only; 96 = pub||prv if pub matches derived, else prv||pub if that matches, else refuse",
            ),
        );
        let (ok, prv, pubk) = zc_storage_recover(src);
        emit(
            &mut out,
            &format!("identity/zc_storage_recover/{i}-{label}"),
            "zc_storage_recover",
            json!({"src": hex(src)}),
            None,
            Some(if ok {
                json!({"ok": true, "prv": hex(&prv), "pub": hex(&pubk)})
            } else {
                json!({"ok": false})
            }),
            Some("recoverFromStorage: adopt exactly one half that passes validatePrivateKey"),
        );
    }

    // ---- advert signature message ----
    // message = pub(32) || timestamp(LE u32) || app_data ; payload = pub || ts || sig || app_data.
    // Message construction is transcribed from upstream Mesh.cpp createAdvert (lines ~415-430); the real
    // Mesh class is built in a later phase. Sign/verify run through the real LocalIdentity/Identity.
    for (i, alen) in [0usize, 1, 5, 31, 32].into_iter().enumerate() {
        let ts: u32 = 1_700_000_000 + i as u32;
        let app = rng.bytes(alen);
        let message = [pa.to_vec(), ts.to_le_bytes().to_vec(), app.clone()].concat();
        let (u, z) = both(|o| {
            let sig = o.sign(&sa, &pa, &message);
            let payload = [
                pa.to_vec(),
                ts.to_le_bytes().to_vec(),
                sig.to_vec(),
                app.clone(),
            ]
            .concat();
            json!({"message": hex(&message), "sig": hex(&sig), "payload": hex(&payload), "verifies": o.verify(&pa, &message, &sig)})
        });
        emit(
            &mut out,
            &format!("identity/advert/{i}-app{alen}"),
            "advert",
            json!({"prv": hex(&sa), "pub": hex(&pa), "timestamp": ts, "app_data": hex(&app)}),
            u,
            z,
            Some(
                "message construction transcribed from Mesh.cpp createAdvert; sign/verify are the real calls",
            ),
        );
    }
    // receive side: app_data is truncated to MAX_ADVERT_DATA_SIZE (32) before verification (Mesh.cpp ~268-279)
    for (i, (alen, signed_len)) in [(33usize, 32usize), (40, 32), (40, 40)]
        .into_iter()
        .enumerate()
    {
        let ts = 1_700_001_000u32;
        let app = rng.bytes(alen);
        let signed = [
            pa.to_vec(),
            ts.to_le_bytes().to_vec(),
            app[..signed_len].to_vec(),
        ]
        .concat();
        let (u, z) = both(|o| {
            let sig = o.sign(&sa, &pa, &signed);
            let payload = [
                pa.to_vec(),
                ts.to_le_bytes().to_vec(),
                sig.to_vec(),
                app.clone(),
            ]
            .concat();
            let used = alen.min(32);
            let message = [pa.to_vec(), ts.to_le_bytes().to_vec(), app[..used].to_vec()].concat();
            json!({"payload": hex(&payload), "app_data_len_verified": used, "valid": o.verify(&pa, &message, &sig)})
        });
        emit(
            &mut out,
            &format!("identity/advert_recv/{i}-app{alen}-signed{signed_len}"),
            "advert_recv",
            json!({"prv": hex(&sa), "pub": hex(&pa), "timestamp": ts, "app_data": hex(&app), "signed_app_len": signed_len}),
            u,
            z,
            Some(
                "receive path verifies over min(app_data_len,32) bytes of app_data (transcribed from Mesh.cpp onRecvPacket)",
            ),
        );
    }
    out
}

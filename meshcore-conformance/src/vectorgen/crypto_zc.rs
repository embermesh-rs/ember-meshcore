//! ZephCore crypto suite: the real ZephCore `src/Utils.cpp` (and `helpers/compat/SHA256.cpp` HMAC) over a
//! host model of PSA Crypto, run side by side with upstream `Utils.cpp` on the same inputs.

use super::{Rng, Sources, emit, hex};
use crate::ffi::{
    up_decrypt, up_encrypt, up_encrypt_then_mac, up_hmac, up_mac_then_decrypt, up_sha256,
    up_sha256_2,
};
use crate::ffi_p2::{ZcCipher, psa_live_keys, zc_cipher, zc_hmac, zc_sha256};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Utils sha256 / encrypt / decrypt / encryptThenMAC / MACThenDecrypt and the SHA256 HMAC wrapper: upstream (rweather) vs ZephCore Utils.cpp over a host PSA model (rweather-backed)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/src/Utils.cpp",
        "zephcore/helpers/compat/SHA256.cpp",
        "zephcore/helpers/compat/SHA256.h",
    ],
    up_project: None,
    zc_project: Some(
        "ZephCore src/Utils.cpp + helpers/compat/SHA256.cpp over oracle/zshim/psa (host PSA model backed by rweather SHA256/AES128)",
    ),
};

fn check_keys() {
    assert_eq!(psa_live_keys(), 0, "ZephCore code leaked a PSA key");
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut rng = Rng(0x5a43_4352_5950_0001);
    for (i, len) in [0usize, 1, 3, 55, 56, 64, 184].into_iter().enumerate() {
        let m = rng.bytes(len);
        let b = rng.bytes(32);
        let z1 = zc_sha256(&m, None, 32);
        let z2 = zc_sha256(&m, Some(&b), 32);
        let z8 = zc_sha256(&m, None, 8);
        check_keys();
        emit(
            &mut out,
            &format!("crypto_zc/sha256/{i}-len{len}"),
            "sha256",
            json!({"msg": hex(&m), "frag2": hex(&b)}),
            Some(
                json!({"sha256": hex(&up_sha256(&m, 32)), "sha256_2": hex(&up_sha256_2(&m, &b, 32)), "trunc8": hex(&up_sha256(&m, 8))}),
            ),
            Some(json!({"sha256": hex(&z1), "sha256_2": hex(&z2), "trunc8": hex(&z8)})),
            None,
        );
    }
    for (i, (klen, len)) in [
        (32usize, 0usize),
        (32, 17),
        (16, 5),
        (16, 185),
        (1, 3),
        (64, 10),
    ]
    .into_iter()
    .enumerate()
    {
        let key = rng.bytes(klen);
        let data = rng.bytes(len);
        let z = zc_hmac(&key, &data, 32);
        check_keys();
        let u = (klen == 32).then(|| {
            let k: [u8; 32] = key.clone().try_into().unwrap();
            json!({"hmac": hex(&up_hmac(&k, &data, 32))})
        });
        emit(
            &mut out,
            &format!("crypto_zc/hmac/{i}-key{klen}-len{len}"),
            "hmac_sha256",
            json!({"key": hex(&key), "data": hex(&data)}),
            u,
            Some(json!({"hmac": hex(&z)})),
            Some(
                "ZephCore helpers/compat/SHA256 resetHMAC/update/finalizeHMAC (used by TransportKey with a 16-byte key); upstream compared only for 32-byte keys",
            ),
        );
    }
    for (i, len) in [0usize, 1, 15, 16, 17, 32, 33, 183, 184]
        .into_iter()
        .enumerate()
    {
        let s: [u8; 32] = rng.arr();
        let pt = rng.bytes(len);
        let f = |enc: Vec<u8>, etm: Vec<u8>, mtd: Vec<u8>, dec: Vec<u8>| json!({"encrypt": hex(&enc), "decrypt_of_encrypt": hex(&dec), "encrypt_then_mac": hex(&etm), "mac_then_decrypt": hex(&mtd)});
        let ue = up_encrypt(&s, &pt);
        let uetm = up_encrypt_then_mac(&s, &pt);
        let u = f(
            ue.clone(),
            uetm.clone(),
            up_mac_then_decrypt(&s, &uetm),
            up_decrypt(&s, &ue),
        );
        let ze = zc_cipher(ZcCipher::Encrypt, &s, &pt);
        let zetm = zc_cipher(ZcCipher::EncryptThenMac, &s, &pt);
        let z = f(
            ze.clone(),
            zetm.clone(),
            zc_cipher(ZcCipher::MacThenDecrypt, &s, &zetm),
            zc_cipher(ZcCipher::Decrypt, &s, &ze),
        );
        check_keys();
        emit(
            &mut out,
            &format!("crypto_zc/cipher/{i}-len{len}"),
            "cipher",
            json!({"secret": hex(&s), "plaintext": hex(&pt)}),
            Some(u),
            Some(z),
            Some(
                "byte strings are what each call reports (its return value = length). Empty plaintext: upstream encryptThenMAC returns the 2-byte MAC of nothing, ZephCore returns 0",
            ),
        );
    }
    // MACThenDecrypt / decrypt rejection paths, same inputs to both
    let s: [u8; 32] = rng.arr();
    let good = up_encrypt_then_mac(&s, &rng.bytes(40));
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("valid", good.clone()),
        ("empty", vec![]),
        ("len2", good[..2].to_vec()),
        ("len3", good[..3].to_vec()),
        ("len18", good[..18].to_vec()),
        ("trailing", [good.clone(), vec![0]].concat()),
    ];
    let mut bad = good.clone();
    bad[1] ^= 1;
    cases.push(("bad-mac", bad));
    let mut bad = good.clone();
    bad[5] ^= 1;
    cases.push(("bad-ct", bad));
    for (i, (label, w)) in cases.into_iter().enumerate() {
        let z = zc_cipher(ZcCipher::MacThenDecrypt, &s, &w);
        let zd = zc_cipher(ZcCipher::Decrypt, &s, &w);
        check_keys();
        emit(
            &mut out,
            &format!("crypto_zc/mtd/{i}-{label}"),
            "mac_then_decrypt",
            json!({"secret": hex(&s), "wire": hex(&w)}),
            Some(
                json!({"mac_then_decrypt": hex(&up_mac_then_decrypt(&s, &w)),
                // upstream decrypt() processes whole blocks: on a length that is not a multiple of 16 it
                // reads past the end of src (undefined; no value recorded)
                "decrypt": if w.len() % 16 == 0 { json!(hex(&up_decrypt(&s, &w))) } else { json!("oob_read") }}),
            ),
            Some(json!({"mac_then_decrypt": hex(&z), "decrypt": hex(&zd)})),
            Some(
                "decrypt on a length that is not a multiple of 16: ZephCore refuses (empty), upstream reads past the input (\"oob_read\", nothing recorded)",
            ),
        );
    }
    out
}

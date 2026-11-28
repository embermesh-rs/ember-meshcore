//! Crypto suite (upstream only): SHA-256, HMAC-SHA256 truncation, AES-128-ECB, encryptThenMAC / MACThenDecrypt.
//!
//! ZephCore's `Utils.cpp` is built on Zephyr PSA Crypto and is not host-compilable, so there is no ZephCore
//! variant of this suite.

use super::{Rng, emit, hex, unhex};
use crate::ffi::{
    up_decrypt, up_encrypt, up_encrypt_then_mac, up_hmac, up_mac_then_decrypt, up_sha256,
    up_sha256_2,
};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Utils: sha256, HMAC-SHA256 truncation, AES-128-ECB, encryptThenMAC/MACThenDecrypt (upstream, real rweather Crypto)";

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut rng = Rng(0x4352_5950_544F_0001);
    let up = |v: Value| Some(v);

    // sha256 (lengths cross the 55/56/63/64/119/120 block-padding boundaries)
    for (i, len) in [
        0usize, 1, 3, 32, 55, 56, 63, 64, 65, 119, 120, 183, 184, 255,
    ]
    .into_iter()
    .enumerate()
    {
        let msg = if len == 3 {
            b"abc".to_vec()
        } else {
            rng.bytes(len)
        };
        let note = match len {
            0 => Some("independent source: FIPS 180-4 / NIST empty-message digest e3b0c442..."),
            3 => Some("independent source: FIPS 180-4 'abc' digest ba7816bf..."),
            _ => None,
        };
        let full = up_sha256(&msg, 32);
        if len == 0 {
            assert_eq!(
                hex(&full),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
        }
        if len == 3 {
            assert_eq!(
                hex(&full),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
        }
        emit(
            &mut out,
            &format!("crypto/sha256/{i:02}-len{len}"),
            "sha256",
            json!({"msg": hex(&msg)}),
            up(json!({"sha256": hex(&full), "trunc8": hex(&full[..8]), "trunc4": hex(&full[..4])})),
            None,
            note,
        );
    }
    // two-fragment sha256 (ACK = sha256(data || pub)[..4])
    for (i, (a, b)) in [(0usize, 32usize), (5, 32), (36, 32), (1, 1)]
        .into_iter()
        .enumerate()
    {
        let (fa, fb) = (rng.bytes(a), rng.bytes(b));
        let h = up_sha256_2(&fa, &fb, 32);
        emit(
            &mut out,
            &format!("crypto/sha256_2frag/{i}"),
            "sha256_2frag",
            json!({"a": hex(&fa), "b": hex(&fb)}),
            up(json!({"sha256": hex(&h), "trunc4": hex(&h[..4])})),
            None,
            Some("Utils::sha256(frag1, frag2)"),
        );
    }
    // hmac-sha256, 32-byte key as used for the packet MAC
    for (i, len) in [0usize, 1, 16, 32, 64, 65, 192].into_iter().enumerate() {
        let key: [u8; 32] = rng.arr();
        let data = rng.bytes(len);
        let full = up_hmac(&key, &data, 32);
        emit(
            &mut out,
            &format!("crypto/hmac/{i}-len{len}"),
            "hmac_sha256",
            json!({"key": hex(&key), "data": hex(&data)}),
            up(json!({"hmac": hex(&full), "mac2": hex(&full[..2])})),
            None,
            Some("key = all 32 secret bytes; mac2 is the 2-byte truncation used on the wire"),
        );
    }
    // AES-128 known answer (FIPS-197 appendix C.1): key 00..0f, pt 00112233..ff -> 69c4e0d8...
    {
        let mut secret = [0u8; 32];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = if i < 16 { i as u8 } else { 0xA0 + i as u8 };
        }
        let pt = unhex("00112233445566778899aabbccddeeff");
        let ct = up_encrypt(&secret, &pt);
        assert_eq!(
            hex(&ct),
            "69c4e0d86a7b0430d8cdb78070b4c55a",
            "FIPS-197 C.1 mismatch"
        );
        emit(
            &mut out,
            "crypto/aes128_ecb/fips197-c1",
            "aes128_ecb",
            json!({"secret": hex(&secret), "plaintext": hex(&pt)}),
            up(json!({"ciphertext": hex(&ct), "decrypted": hex(&up_decrypt(&secret, &ct))})),
            None,
            Some(
                "independent source: FIPS-197 appendix C.1 (key = secret[0..16]; secret[16..32] is ignored by AES)",
            ),
        );
    }
    // encryptThenMAC / MACThenDecrypt, accept path
    for (i, len) in [0usize, 1, 15, 16, 17, 31, 32, 33, 183, 184]
        .into_iter()
        .enumerate()
    {
        let secret: [u8; 32] = rng.arr();
        let pt = rng.bytes(len);
        let wire = up_encrypt_then_mac(&secret, &pt);
        let dec = up_mac_then_decrypt(&secret, &wire);
        emit(
            &mut out,
            &format!("crypto/etm/{i:02}-len{len}"),
            "encrypt_then_mac",
            json!({"secret": hex(&secret), "plaintext": hex(&pt)}),
            up(
                json!({"wire": hex(&wire), "wire_len": wire.len(), "decrypted_len": dec.len(), "decrypted": hex(&dec)}),
            ),
            None,
            Some(
                "decrypted is the zero-padded plaintext; decrypted_len is the padded length (0 when rejected, e.g. empty plaintext -> MAC-only 2 bytes)",
            ),
        );
    }
    // reject paths
    let secret: [u8; 32] = rng.arr();
    let pt = rng.bytes(40);
    let good = up_encrypt_then_mac(&secret, &pt);
    let mut r = 0;
    let mut reject = |out: &mut Vec<Value>, wire: &[u8], label: &str, note: &str| {
        let dec = up_mac_then_decrypt(&secret, wire);
        emit(
            out,
            &format!("crypto/mtd/{r:02}-{label}"),
            "mac_then_decrypt",
            json!({"secret": hex(&secret), "wire": hex(wire)}),
            up(json!({"decrypted_len": dec.len(), "decrypted": hex(&dec)})),
            None,
            Some(note),
        );
        r += 1;
    };
    reject(
        &mut out,
        &good,
        "valid",
        "control: valid message, 40 bytes plaintext pads to 48",
    );
    reject(&mut out, &[], "len0", "src_len <= 2 is refused (0)");
    reject(&mut out, &good[..1], "len1", "src_len <= 2 is refused (0)");
    reject(&mut out, &good[..2], "len2", "src_len <= 2 is refused (0)");
    for l in [3usize, 17, 18, 19, 33, 49] {
        reject(
            &mut out,
            &good[..l.min(good.len())],
            &format!("trunc{l}"),
            "ciphertext length not a multiple of 16 is refused (0)",
        );
    }
    reject(
        &mut out,
        &[good.clone(), vec![0u8]].concat(),
        "trailing-byte",
        "extra byte breaks block alignment",
    );
    let mut bad = good.clone();
    bad[0] ^= 1;
    reject(&mut out, &bad, "bad-mac-byte0", "MAC mismatch (0)");
    let mut bad = good.clone();
    bad[1] ^= 0x80;
    reject(&mut out, &bad, "bad-mac-byte1", "MAC mismatch (0)");
    let mut bad = good.clone();
    bad[2] ^= 1;
    reject(
        &mut out,
        &bad,
        "bad-ciphertext",
        "MAC no longer matches (0)",
    );
    // aligned garbage with a correct MAC over it: still decrypts (ECB has no integrity beyond the 2-byte MAC)
    let ct = rng.bytes(32);
    let mac = &up_hmac(&secret, &ct, 2);
    reject(
        &mut out,
        &[mac.clone(), ct].concat(),
        "valid-mac-random-ciphertext",
        "any 16-aligned ciphertext with a matching MAC is decrypted",
    );
    out
}

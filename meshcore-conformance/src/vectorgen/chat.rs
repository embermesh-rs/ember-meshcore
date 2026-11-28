//! Upstream chat suite: channel-PSK base64 decoding as `BaseChatMesh::addChannel` does it, with the real
//! densaugeo/base64 1.4.0 `decode_base64` (vendored in `oracle/third_party/densaugeo-base64`).
//!
//! The acceptance rule (decoded length 16 or 32) and the hash (`Utils::sha256(hash, 1, secret, len)`)
//! are transcribed from `BaseChatMesh::addChannel`; the decoder and SHA-256 are real.

use super::{Sources, emit, hex};
use crate::ffi::up_sha256;
use crate::ffi_p3::up_base64_decode_psk;
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Upstream channel PSK base64 decoding (densaugeo/base64 1.4.0 decode_base64(psk, strlen(psk), secret) as in BaseChatMesh::addChannel) and the addChannel acceptance and hash";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &["src/helpers/BaseChatMesh.cpp"],
    zephcore: &[],
    up_project: Some(
        "MeshCore BaseChatMesh::addChannel (acceptance and hash TRANSCRIBED) + densaugeo/base64 1.4.0 base64.hpp (vendored, commit ac168f5f, no BASE64_URL) + Utils::sha256",
    ),
    zc_project: None,
};

/// Standard base64 with padding (test inputs only).
fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn cases_list() -> Vec<(&'static str, Vec<u8>)> {
    let public = "izOH6cXN6mrJ5e26oRXNcg==";
    let k32: Vec<u8> = (0u8..32)
        .map(|i| i.wrapping_mul(37).wrapping_add(11))
        .collect();
    let k33: Vec<u8> = (0u8..33)
        .map(|i| i.wrapping_mul(29).wrapping_add(3))
        .collect();
    let k48: Vec<u8> = (0u8..48)
        .map(|i| i.wrapping_mul(13).wrapping_add(7))
        .collect();
    let k24: Vec<u8> = (0u8..24).collect();
    // A 16-byte key whose standard encoding uses '+' and '/'.
    let kurl: Vec<u8> = [0xfbu8, 0xef, 0xff]
        .repeat(5)
        .into_iter()
        .chain([0xfe])
        .collect();
    let std_url = b64(&kurl);
    let url = std_url.replace('+', "-").replace('/', "_");
    let s = |x: &str| x.as_bytes().to_vec();
    vec![
        ("16-padded", s(public)),
        ("16-unpadded", s("izOH6cXN6mrJ5e26oRXNcg")),
        ("16-one-pad", s("izOH6cXN6mrJ5e26oRXNcg=")),
        ("16-three-pad", s("izOH6cXN6mrJ5e26oRXNcg===")),
        ("32-padded", s(&b64(&k32))),
        ("32-unpadded", s(b64(&k32).trim_end_matches('='))),
        ("24-bytes", s(&b64(&k24))),
        ("33-bytes", s(&b64(&k33))),
        ("48-bytes", s(&b64(&k48))),
        ("15-bytes", s("izOH6cXN6mrJ5e26oRXN")),
        ("17-bytes", s("izOH6cXN6mrJ5e26oRXNcgA")),
        ("space-inside", s("izOH6cXN 6mrJ5e26oRXNcg==")),
        ("space-leading", s(" izOH6cXN6mrJ5e26oRXNcg==")),
        ("newline-trailing", s("izOH6cXN6mrJ5e26oRXNcg==\n")),
        ("crlf-trailing-unpadded", s("izOH6cXN6mrJ5e26oRXNcg\r\n")),
        ("tab-inside", s("izOH6cXN6mrJ\t5e26oRXNcg==")),
        ("interior-equals", s("izOH=6cXN6mrJ5e26oRXNcg==")),
        ("interior-equals-at-16", {
            let mut v = s("izOH6cXN6mrJ5e26oRXNcg");
            v.push(b'=');
            v.extend_from_slice(b"AAAA");
            v
        }),
        ("nul-inside", {
            let mut v = s("izOH6cXN");
            v.push(0);
            v.extend_from_slice(b"6mrJ5e26oRXNcg==");
            v
        }),
        (
            "trailing-garbage-after-pad",
            s("izOH6cXN6mrJ5e26oRXNcg==garbage"),
        ),
        ("trailing-garbage-unpadded", s("izOH6cXN6mrJ5e26oRXNcg!!")),
        ("non-ascii-inside", {
            let mut v = s("izOH6cXN6mrJ");
            v.extend_from_slice(&[0xc3, 0xa9]);
            v.extend_from_slice(b"5e26oRXNcg==");
            v
        }),
        ("url-safe-std-form", s(&std_url)),
        ("url-safe-alphabet", s(&url)),
        ("url-safe-unpadded", s(url.trim_end_matches('='))),
        ("empty", vec![]),
        ("only-pad", s("=")),
        ("one-char", s("A")),
        ("two-chars", s("AB")),
        ("three-chars", s("ABC")),
        ("four-chars", s("ABCD")),
        (
            "lowercase-hex-not-b64",
            s("0123456789abcdef0123456789abcdef"),
        ),
    ]
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    for (label, psk) in cases_list() {
        let d = up_base64_decode_psk(&psk);
        let accepted = d.len() == 16 || d.len() == 32;
        let hash = if accepted {
            hex(&up_sha256(&d, 1))
        } else {
            String::new()
        };
        emit(
            &mut out,
            &format!("chat/channel_psk/{label}"),
            "channel_psk",
            json!({"psk": hex(&psk)}),
            Some(
                json!({"decoded_len": d.len(), "decoded": hex(&d), "accepted": accepted, "hash": hash}),
            ),
            None,
            Some(
                "psk is the C string given to addChannel (an embedded NUL ends it); decoded = decode_base64(psk, strlen(psk), ...) in full (upstream writes past its 32-byte secret when longer); accepted = decoded_len is 16 or 32; hash = SHA-256(decoded)[0] when accepted",
            ),
        );
    }
    out
}

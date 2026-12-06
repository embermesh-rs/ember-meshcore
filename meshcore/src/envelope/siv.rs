//! FluxCore's crypto v2 envelope: AES-128-SIV (RFC 5297, `AEAD_AES_SIV_CMAC_256`).
//!
//! The byte rules follow FluxCore's `CryptoV2.cpp` and are pinned by `vectors/crypto_v2_flux.json`:
//!
//! - Key: HKDF-SHA256 with a salt of 32 zero bytes, the 32-byte secret as IKM (a 16-byte channel
//!   PSK is already zero-padded to 32), info `"MeshCore AES-SIV v2 key"` and one 32-byte output
//!   block. The first half keys S2V (CMAC), the second half keys CTR.
//! - Associated data, in S2V order: the label `"MeshCore AEAD v2"`, then the context (the
//!   caller's `ad` slices concatenated, at most [`CTX_MAX`] bytes). There is no nonce: equal
//!   inputs give equal envelopes.
//! - Envelope: `V(16) ‖ C(L)`, tag first, the ciphertext as long as the plaintext. When the
//!   envelope would be 2 mod 16 long (the V1 length class) one `0x00` byte is appended after it;
//!   that byte is outside the tag and is not authenticated.
//! - Open refuses `len <= 16`, `len % 16 == 2` and `len > 184`. It tries the full length first
//!   and, only if that fails, the length is 3 mod 16 and the last byte is `0x00`, retries
//!   without that byte.
//!
//! The AES-SIV itself (CMAC, S2V, CTR with bits 31 and 63 of the IV cleared, the constant-time
//! tag compare) is the RustCrypto `aes-siv` crate.

use aes_siv::siv::Aes128Siv;
use aes_siv::{KeyInit, Tag};
use zeroize::Zeroizing;

use super::{OpenError, SealError};
use crate::consts::{CIPHER_BLOCK_SIZE, CIPHER_MAC_SIZE, MAX_PACKET_PAYLOAD};

/// The SIV tag, at the front of the envelope.
pub(super) const TAG_SIZE: usize = 16;
/// The longest context (the concatenated associated data after the label).
pub(super) const CTX_MAX: usize = 40;
/// The most an envelope adds to its plaintext: the tag and the pad byte.
pub(super) const OVERHEAD_MAX: usize = TAG_SIZE + 1;
/// The longest envelope `open` accepts.
const MAX_ENVELOPE: usize = MAX_PACKET_PAYLOAD;
/// The longest plaintext an accepted envelope holds.
const MAX_PLAIN: usize = MAX_ENVELOPE - TAG_SIZE;

/// The first S2V string, binding every envelope to this scheme.
const AD_LABEL: &[u8] = b"MeshCore AEAD v2";
/// The HKDF info string (no NUL).
const KDF_INFO: &[u8] = b"MeshCore AES-SIV v2 key";

/// Whether an envelope of `len` bytes (tag and ciphertext, before any pad) falls in the V1
/// length class and so needs the pad byte.
const fn in_v1_class(len: usize) -> bool {
    len % CIPHER_BLOCK_SIZE == CIPHER_MAC_SIZE
}

/// The bytes [`seal`] writes for `plain_len` bytes of plaintext; saturates at `usize::MAX`.
pub(super) const fn sealed_len(plain_len: usize) -> usize {
    let n = plain_len.saturating_add(TAG_SIZE);
    if in_v1_class(n) {
        n.saturating_add(1)
    } else {
        n
    }
}

/// Whether a blob of `len` bytes can be a v2 envelope.
pub(super) const fn is_envelope_len(len: usize) -> bool {
    len > TAG_SIZE && !in_v1_class(len) && len <= MAX_ENVELOPE
}

/// HMAC-SHA256 of the concatenated `parts` under `key`, finalised straight into `out`, so no
/// unwiped copy of the output is left in a temporary. The MAC state wipes itself on drop.
fn hmac_into(out: &mut [u8; 32], key: &[u8], parts: &[&[u8]]) {
    use hmac::digest::{FixedOutput as _, KeyInit as _};
    use hmac::{Hmac, Mac as _};
    use sha2::Sha256;
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("HMAC accepts a key of any length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize_into(out.into());
}

/// Writes the 32-byte AES-SIV key for `secret` into `key`: HKDF-SHA256 (RFC 5869) with L = 32,
/// so one expand block. The pseudorandom key lives in a wiped buffer.
fn derive_key_into(secret: &[u8; 32], key: &mut [u8; 32]) {
    let mut prk = Zeroizing::new([0u8; 32]);
    hmac_into(&mut prk, &[0u8; 32], &[secret]);
    hmac_into(key, &prk[..], &[KDF_INFO, &[0x01]]);
}

/// Runs `f` with the AES-SIV instance for `secret`. The derived key and the instance are built
/// in place and wiped when this returns; neither is moved out of a helper.
fn with_siv<R>(secret: &[u8; 32], f: impl FnOnce(&mut Aes128Siv) -> R) -> R {
    let mut key = Zeroizing::new([0u8; 32]);
    derive_key_into(secret, &mut key);
    // `Aes128Siv` wipes its keys when dropped.
    let mut siv = Aes128Siv::new((&*key).into());
    f(&mut siv)
}

/// Concatenates `ad` into `buf`; `None` if it is longer than [`CTX_MAX`].
fn context<'b>(ad: &[&[u8]], buf: &'b mut [u8; CTX_MAX]) -> Option<&'b [u8]> {
    let mut n = 0usize;
    for part in ad {
        let end = n.checked_add(part.len()).filter(|&e| e <= CTX_MAX)?;
        buf[n..end].copy_from_slice(part);
        n = end;
    }
    Some(&buf[..n])
}

/// Encrypts `buf` in place under the S2V strings `headers` and returns the tag.
fn siv_encrypt(siv: &mut Aes128Siv, headers: &[&[u8]], buf: &mut [u8]) -> Tag {
    siv.encrypt_inout_detached(headers, buf.into())
        .expect("aes-siv refuses only more than 126 headers; callers pass at most 4")
}

/// Seals `src` under `secret` with context `ad` into `dest`: `V ‖ C`, plus the pad byte when
/// needed. Returns the length written. Nothing is written on an error.
pub(super) fn seal(
    secret: &[u8; 32],
    ad: &[&[u8]],
    dest: &mut [u8],
    src: &[u8],
) -> Result<usize, SealError> {
    if src.is_empty() {
        return Err(SealError::EmptyPlaintext);
    }
    let mut ctx_buf = [0u8; CTX_MAX];
    let ctx = context(ad, &mut ctx_buf).ok_or(SealError::AdTooLong)?;
    let total = sealed_len(src.len());
    let out = dest.get_mut(..total).ok_or(SealError::DestTooShort)?;
    let (tag_out, rest) = out.split_at_mut(TAG_SIZE);
    let (body, pad) = rest.split_at_mut(src.len());
    body.copy_from_slice(src);
    let tag = with_siv(secret, |siv| siv_encrypt(siv, &[AD_LABEL, ctx], body));
    tag_out.copy_from_slice(&tag);
    // Keeps the envelope out of the V1 length class; `pad` is empty when no pad is needed.
    pad.fill(0);
    Ok(total)
}

/// Opens one candidate length: `env` is `V ‖ C`. Decrypts into `scratch` and returns the
/// plaintext length, or `None` if the tag does not verify.
fn open_exact(
    siv: &mut Aes128Siv,
    headers: &[&[u8]],
    env: &[u8],
    scratch: &mut [u8; MAX_PLAIN],
) -> Option<usize> {
    let (tag, ct) = env.split_at_checked(TAG_SIZE)?;
    let tag = Tag::try_from(tag).ok()?;
    let buf = scratch.get_mut(..ct.len())?;
    buf.copy_from_slice(ct);
    // The tag is compared in constant time inside; on failure the buffer is re-encrypted.
    siv.decrypt_inout_detached(headers, buf.into(), &tag).ok()?;
    Some(ct.len())
}

/// Verifies and decrypts the v2 envelope `src` with context `ad` into `dest`. Returns the exact
/// plaintext length. Nothing is written to `dest` on an error.
pub(super) fn open(
    secret: &[u8; 32],
    ad: &[&[u8]],
    dest: &mut [u8],
    src: &[u8],
) -> Result<usize, OpenError> {
    if !is_envelope_len(src.len()) {
        return Err(OpenError::BadLength);
    }
    let mut ctx_buf = [0u8; CTX_MAX];
    let ctx = context(ad, &mut ctx_buf).ok_or(OpenError::AdTooLong)?;
    // The plaintext is `src.len() - TAG_SIZE` bytes, or one fewer if a pad byte is stripped.
    // Require room for the larger before any crypto, so `DestTooShort` is never raised after a
    // verification (and never tells a forger anything about the tag). `src.len() > TAG_SIZE`
    // here, so the subtraction cannot wrap.
    if dest.len() < src.len() - TAG_SIZE {
        return Err(OpenError::DestTooShort);
    }
    let headers = [AD_LABEL, ctx];
    let mut scratch = Zeroizing::new([0u8; MAX_PLAIN]);
    let len = with_siv(secret, |siv| {
        match open_exact(siv, &headers, src, &mut scratch) {
            Some(n) => Ok(n),
            // Perhaps a padded envelope: the pad is one final 0x00 that took a 2 mod 16 envelope
            // to 3 mod 16. Only then is the shorter length tried.
            None => match src.split_last() {
                Some((0, unpadded)) if src.len() % CIPHER_BLOCK_SIZE == CIPHER_MAC_SIZE + 1 => {
                    open_exact(siv, &headers, unpadded, &mut scratch)
                        .ok_or(OpenError::AuthFailed(super::Envelope::V2Siv))
                }
                _ => Err(OpenError::AuthFailed(super::Envelope::V2Siv)),
            },
        }
    })?;
    // Cannot fail: `len <= src.len() - TAG_SIZE <= dest.len()`.
    let out = dest.get_mut(..len).ok_or(OpenError::DestTooShort)?;
    out.copy_from_slice(&scratch[..len]);
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::string::String;
    use std::vec::Vec;

    /// The FluxCore oracle's output (C++ compiled unmodified); never edited by hand.
    const VECTORS: &str = include_str!("../../../vectors/crypto_v2_flux.json");

    fn derived(secret: &[u8; 32]) -> [u8; 32] {
        let mut key = [0u8; 32];
        derive_key_into(secret, &mut key);
        key
    }

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex {s}");
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| std::format!("{x:02x}")).collect()
    }

    fn field(v: &Value, k: &str) -> Vec<u8> {
        unhex(
            v[k].as_str()
                .unwrap_or_else(|| panic!("missing {k} in {v}")),
        )
    }

    fn secret32(v: &Value) -> [u8; 32] {
        field(v, "secret").try_into().expect("secret is 32 bytes")
    }

    fn cases(kind: &str) -> Vec<Value> {
        let doc: Value = serde_json::from_str(VECTORS).expect("vector file parses");
        let all = doc["cases"].as_array().expect("cases").clone();
        let v: Vec<Value> = all.into_iter().filter(|c| c["kind"] == kind).collect();
        assert!(!v.is_empty(), "no {kind} cases");
        v
    }

    #[test]
    fn consts_match_the_oracle() {
        let c = &cases("consts")[0]["expect"];
        assert_eq!(c["tag_size"], TAG_SIZE);
        assert_eq!(c["ctx_max"], CTX_MAX);
        assert_eq!(c["overhead_max"], OVERHEAD_MAX);
        assert_eq!(c["max_packet_payload"], MAX_ENVELOPE);
        assert_eq!(c["key_size"], 32);
    }

    #[test]
    fn kdf_vectors() {
        for c in cases("kdf") {
            let id = c["id"].as_str().unwrap();
            let key = derived(&secret32(&c["input"]));
            let e = &c["expect"];
            assert_eq!(hex(&key[..]), e["key"].as_str().unwrap(), "{id}");
            assert_eq!(hex(&key[..16]), e["k1"].as_str().unwrap(), "{id}");
            assert_eq!(hex(&key[16..]), e["k2"].as_str().unwrap(), "{id}");
            if let Some(psk) = c["input"]["psk16"].as_str() {
                // A 16-byte PSK is zero-padded to 32 before the KDF.
                let s = secret32(&c["input"]);
                assert_eq!(hex(&s[..16]), psk, "{id}");
                assert_eq!(s[16..], [0u8; 16], "{id}");
            }
        }
    }

    #[test]
    fn cmac_vectors_rfc4493() {
        use cmac::{Cmac, Mac};
        for c in cases("cmac") {
            let id = c["id"].as_str().unwrap();
            let key: [u8; 16] = field(&c["input"], "key").try_into().unwrap();
            let mut m = <Cmac<aes::Aes128> as cmac::KeyInit>::new((&key).into());
            m.update(&field(&c["input"], "msg"));
            let got = m.finalize().into_bytes();
            assert_eq!(hex(&got), c["expect"]["mac"].as_str().unwrap(), "{id}");
        }
    }

    #[test]
    fn siv_raw_vectors_rfc5297() {
        for c in cases("siv_raw") {
            let id = c["id"].as_str().unwrap();
            let key: [u8; 32] = field(&c["input"], "key").try_into().unwrap();
            let ad: Vec<Vec<u8>> = c["input"]["ad"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| unhex(a.as_str().unwrap()))
                .collect();
            let headers: Vec<&[u8]> = ad.iter().map(Vec::as_slice).collect();
            let pt = field(&c["input"], "plaintext");
            let mut buf = pt.clone();
            let tag = siv_encrypt(&mut Aes128Siv::new((&key).into()), &headers, &mut buf);
            let e = &c["expect"];
            assert_eq!(hex(&tag), e["v"].as_str().unwrap(), "{id}");
            assert_eq!(hex(&buf), e["ciphertext"].as_str().unwrap(), "{id}");
            let mut sealed = tag.to_vec();
            sealed.extend_from_slice(&buf);
            assert_eq!(hex(&sealed), e["sealed"].as_str().unwrap(), "{id}");
        }
    }

    #[test]
    fn seal_vectors() {
        let mut n_ok = 0;
        for c in cases("seal") {
            let id = c["id"].as_str().unwrap();
            let i = &c["input"];
            let e = &c["expect"];
            let ctx = field(i, "ctx");
            let pt = field(i, "plaintext");
            let mut dest = [0xEEu8; 512];
            let got = seal(&secret32(i), &[&ctx], &mut dest, &pt);
            if e["ok"] == false {
                assert!(got.is_err(), "{id}: sealed {got:?}");
                assert!(dest.iter().all(|&b| b == 0xEE), "{id}: wrote on failure");
                continue;
            }
            n_ok += 1;
            let n = got.unwrap_or_else(|err| panic!("{id}: {err:?}"));
            assert_eq!(n, e["envelope_len"].as_u64().unwrap() as usize, "{id}");
            assert_eq!(n, sealed_len(pt.len()), "{id}");
            assert_eq!(hex(&dest[..n]), e["envelope"].as_str().unwrap(), "{id}");
            assert!(dest[n..].iter().all(|&b| b == 0xEE), "{id}: wrote past end");
            // The layout cases also give the parts; the context-length cases only the envelope.
            let ct_end = TAG_SIZE + pt.len();
            if let Some(tag) = e["tag"].as_str() {
                assert_eq!(hex(&dest[..TAG_SIZE]), tag, "{id}");
                let ct = e["ciphertext"].as_str().unwrap();
                assert_eq!(hex(&dest[TAG_SIZE..ct_end]), ct, "{id}");
                assert_eq!(e["padded"] == true, n == ct_end + 1, "{id}");
                let key = e["key"].as_str().unwrap();
                assert_eq!(hex(&derived(&secret32(i))[..]), key, "{id}");
            }
            // `opens` says whether FluxCore's open takes the envelope back.
            let mut back = [0u8; 256];
            let opened = open(&secret32(i), &[&ctx], &mut back, &dest[..n]);
            if e["opens"] == true {
                assert_eq!(opened, Ok(pt.len()), "{id}");
                assert_eq!(&back[..pt.len()], &pt[..], "{id}");
            } else {
                assert!(opened.is_err(), "{id}");
            }
        }
        assert!(n_ok > 100, "only {n_ok} sealed cases");
    }

    #[test]
    fn open_vectors() {
        let (mut accepted, mut refused) = (0, 0);
        for c in cases("open") {
            let id = c["id"].as_str().unwrap();
            let i = &c["input"];
            let e = &c["expect"];
            let ctx = field(i, "ctx");
            let env = field(i, "envelope");
            let mut dest = [0xEEu8; 256];
            let got = open(&secret32(i), &[&ctx], &mut dest, &env);
            if e["ok"] == true {
                accepted += 1;
                let pt = field(e, "plaintext");
                assert_eq!(
                    pt.len() as u64,
                    e["plaintext_len"].as_u64().unwrap(),
                    "{id}"
                );
                assert_eq!(got, Ok(pt.len()), "{id}");
                assert_eq!(&dest[..pt.len()], &pt[..], "{id}");
                assert!(dest[pt.len()..].iter().all(|&b| b == 0xEE), "{id}");
            } else {
                refused += 1;
                assert!(got.is_err(), "{id}: opened {got:?}");
                assert!(dest.iter().all(|&b| b == 0xEE), "{id}: wrote on failure");
            }
        }
        assert_eq!(accepted, 32);
        assert_eq!(refused, 335);
    }

    /// The same cases through the public envelope API, with the context split as `mesh` splits
    /// it (type, then each header field): the split carries no meaning.
    #[test]
    fn envelope_api_replays_seal_and_open() {
        use crate::envelope::{self, Envelope, KeyCtx, KeyRole, classify};
        for c in cases("seal") {
            let i = &c["input"];
            let e = &c["expect"];
            if e["ok"] == false || e["opens"] == false {
                continue;
            }
            let id = c["id"].as_str().unwrap();
            let secret = secret32(i);
            let ctx = field(i, "ctx");
            let (a, b) = ctx.split_at(ctx.len().min(1));
            let (b, d) = b.split_at(b.len().min(1));
            let ad: [&[u8]; 3] = [a, b, d];
            let pt = field(i, "plaintext");
            let mut key = KeyCtx::new(&secret, KeyRole::Peer);
            let mut out = [0u8; MAX_PACKET_PAYLOAD];
            let n = envelope::seal(Envelope::V2Siv, &mut key, &ad, &mut out, &pt)
                .unwrap_or_else(|err| panic!("{id}: {err:?}"));
            assert_eq!(hex(&out[..n]), e["envelope"].as_str().unwrap(), "{id}");
            assert_eq!(classify(n), Some(Envelope::V2Siv), "{id}");
            assert_eq!(envelope::sealed_len(Envelope::V2Siv, pt.len()), n, "{id}");
            let mut back = [0u8; MAX_PACKET_PAYLOAD];
            let o = envelope::open(&key, &ad, &mut back, &out[..n]).unwrap();
            assert_eq!((o.len, o.env), (pt.len(), Envelope::V2Siv), "{id}");
            assert_eq!(&back[..o.len], &pt[..], "{id}");
        }
    }

    #[test]
    fn sealed_len_and_lengths() {
        assert_eq!(sealed_len(1), 17);
        assert_eq!(sealed_len(2), 19); // 18 is the V1 class: padded
        assert_eq!(sealed_len(16), 32);
        assert_eq!(sealed_len(18), 35);
        assert_eq!(sealed_len(usize::MAX), usize::MAX);
        assert_eq!(sealed_len(usize::MAX - 16), usize::MAX);
        for len in 0..=MAX_PACKET_PAYLOAD + 32 {
            let want = len > 16 && len % 16 != 2 && len <= 184;
            assert_eq!(is_envelope_len(len), want, "len {len}");
        }
        for n in 0..=MAX_PLAIN {
            assert!(!in_v1_class(sealed_len(n)), "plain {n}");
        }
    }

    #[test]
    fn context_limit_and_concatenation() {
        let mut buf = [0u8; CTX_MAX];
        assert_eq!(context(&[], &mut buf), Some(&[][..]));
        assert_eq!(context(&[&[1], &[2, 3]], &mut buf), Some(&[1u8, 2, 3][..]));
        assert_eq!(context(&[&[7; 40]], &mut buf).map(<[u8]>::len), Some(40));
        assert_eq!(context(&[&[7; 39], &[1, 2]], &mut buf), None);
        assert_eq!(context(&[&[7; 41]], &mut buf), None);

        let mut dest = [0xEEu8; 64];
        assert_eq!(
            seal(&[1; 32], &[&[0; 41]], &mut dest, b"x"),
            Err(SealError::AdTooLong)
        );
        assert_eq!(
            seal(&[1; 32], &[&[0; 30], &[0; 11]], &mut dest, b"x"),
            Err(SealError::AdTooLong)
        );
        assert_eq!(dest, [0xEE; 64]);
        let n = seal(&[1; 32], &[&[0; 40]], &mut dest, b"x").unwrap();
        let env = dest;
        let mut out = [0xEEu8; 64];
        assert_eq!(
            open(&[1; 32], &[&[0; 20], &[0; 21]], &mut out, &env[..n]),
            Err(OpenError::AdTooLong)
        );
        assert_eq!(out, [0xEE; 64]);
        assert_eq!(open(&[1; 32], &[&[0; 40]], &mut out, &env[..n]), Ok(1));
    }

    #[test]
    fn seal_and_open_errors_write_nothing() {
        let s = [9u8; 32];
        let mut dest = [0xEEu8; 64];
        assert_eq!(
            seal(&s, &[], &mut dest, &[]),
            Err(SealError::EmptyPlaintext)
        );
        // 2 bytes of plaintext need 19 (tag, 2, pad).
        assert_eq!(
            seal(&s, &[], &mut dest[..18], &[1, 2]),
            Err(SealError::DestTooShort)
        );
        assert_eq!(dest, [0xEE; 64]);
        assert_eq!(seal(&s, &[], &mut dest[..19], &[1, 2]), Ok(19));
        assert_eq!(dest[18], 0);

        let env = dest;
        let mut out = [0xEEu8; 8];
        assert_eq!(
            open(&s, &[], &mut out[..1], &env[..19]),
            Err(OpenError::DestTooShort)
        );
        assert_eq!(out, [0xEE; 8]);
        for len in [0, 1, 15, 16, 18, 34, 185, 200] {
            let blob = [0u8; 200];
            assert_eq!(
                open(&s, &[], &mut out, &blob[..len]),
                Err(OpenError::BadLength),
                "len {len}"
            );
        }
        assert_eq!(out, [0xEE; 8]);
        let mut bad = env;
        bad[3] ^= 0x10;
        assert_eq!(
            open(&s, &[], &mut out, &bad[..19]),
            Err(OpenError::AuthFailed(super::super::Envelope::V2Siv))
        );
        assert_eq!(
            open(&[8; 32], &[], &mut out, &env[..19]),
            Err(OpenError::AuthFailed(super::super::Envelope::V2Siv))
        );
        assert_eq!(out, [0xEE; 8]);
        assert_eq!(open(&s, &[], &mut out, &env[..19]), Ok(2));
        assert_eq!(&out[..3], &[1, 2, 0xEE]);
    }

    /// A destination too small for the largest possible plaintext is refused up front, even for
    /// a valid envelope and for a forged one (the answer does not depend on the tag).
    #[test]
    fn dest_size_is_checked_before_verification() {
        let s = [5u8; 32];
        let mut env = [0u8; 64];
        let n = seal(&s, &[], &mut env, b"abc").unwrap();
        let mut forged = env;
        forged[0] ^= 1;
        let mut out = [0u8; 8];
        assert_eq!(
            open(&s, &[], &mut out[..2], &forged[..n]),
            Err(OpenError::DestTooShort)
        );
        assert_eq!(
            open(&s, &[], &mut out[..2], &env[..n]),
            Err(OpenError::DestTooShort)
        );
        assert_eq!(open(&s, &[], &mut out[..3], &env[..n]), Ok(3));
        assert_eq!(
            open(&s, &[], &mut out[..3], &forged[..n]),
            Err(OpenError::AuthFailed(super::super::Envelope::V2Siv))
        );
    }

    /// Every one-bit flip of a padded and an unpadded envelope is refused, as is any edit of the
    /// pad byte other than removing it... which then is the V1 length class and refused too.
    #[test]
    fn every_bit_flip_is_refused() {
        let s = [3u8; 32];
        for plain in [&b"ab"[..], &b"hello world, v2!!"[..]] {
            let mut env = [0u8; 64];
            let n = seal(&s, &[&[2, 0x11, 0x22]], &mut env, plain).unwrap();
            for byte in 0..n {
                for bit in 0..8 {
                    let mut e = env;
                    e[byte] ^= 1 << bit;
                    let mut out = [0u8; 64];
                    assert!(
                        open(&s, &[&[2, 0x11, 0x22]], &mut out, &e[..n]).is_err(),
                        "byte {byte} bit {bit}"
                    );
                }
            }
            let mut out = [0u8; 64];
            assert_eq!(
                open(&s, &[&[2, 0x11, 0x22]], &mut out, &env[..n]),
                Ok(plain.len())
            );
            assert!(open(&s, &[&[2, 0x11, 0x23]], &mut out, &env[..n]).is_err());
            assert!(open(&s, &[&[2, 0x11]], &mut out, &env[..n]).is_err());
        }
    }
}

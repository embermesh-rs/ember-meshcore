//! Hashing, MAC and the peer cipher.
//!
//! Byte rules follow upstream `Utils.cpp:53-175`: AES-128-ECB with `secret[0..16]`, last block
//! zero-padded, then HMAC-SHA256 keyed with all 32 secret bytes over the ciphertext, truncated to
//! [`CIPHER_MAC_SIZE`] bytes and prepended.

use aes::Aes128;
use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
use hmac::digest::KeyInit as HmacKeyInit;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::consts::{CIPHER_BLOCK_SIZE, CIPHER_KEY_SIZE, CIPHER_MAC_SIZE};

type HmacSha256 = Hmac<Sha256>;

/// Writes SHA-256 of the concatenation of `parts` into `out`, truncated to `out.len()`.
///
/// At most 32 bytes are written; bytes of `out` past 32 are left untouched.
pub fn sha256_into(out: &mut [u8], parts: &[&[u8]]) {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    copy_truncated(out, &h.finalize());
}

/// Writes HMAC-SHA256(`key`, concatenation of `parts`) into `out`, truncated to `out.len()`.
///
/// At most 32 bytes are written; bytes of `out` past 32 are left untouched.
pub fn hmac_sha256_into(out: &mut [u8], key: &[u8], parts: &[&[u8]]) {
    let mut mac = hmac_new(key);
    for part in parts {
        mac.update(part);
    }
    copy_truncated(out, &mac.finalize().into_bytes());
}

/// Encrypts `src` and prepends the truncated MAC (`Utils::encryptThenMAC`, `Utils.cpp:127-145`).
///
/// Writes `MAC(2) ‖ AES-128-ECB(secret[0..16], src zero-padded to a multiple of 16)` to `dest`
/// and returns its length, `2 + ceil16(src.len())`. Empty `src` yields just the 2-byte MAC of an
/// empty ciphertext, as upstream. Returns 0 and writes nothing if `dest` is too short.
pub fn encrypt_then_mac(secret: &[u8; 32], dest: &mut [u8], src: &[u8]) -> usize {
    let enc_len = src.len().div_ceil(CIPHER_BLOCK_SIZE) * CIPHER_BLOCK_SIZE;
    let total = CIPHER_MAC_SIZE + enc_len;
    let Some(dest) = dest.get_mut(..total) else {
        return 0;
    };
    let (mac_out, ct) = dest.split_at_mut(CIPHER_MAC_SIZE);

    let cipher = aes_new(secret);
    let (blocks, rest) = src.as_chunks::<CIPHER_BLOCK_SIZE>();
    let mut out_blocks = ct.as_chunks_mut::<CIPHER_BLOCK_SIZE>().0.iter_mut();
    // `blocks` drives the zip so the padded block is not consumed when it runs out.
    for (block, out) in blocks.iter().zip(out_blocks.by_ref()) {
        *out = *block;
        cipher.encrypt_block(out.into());
    }
    // A short final block is zero-padded (`Utils.cpp:113-119`).
    if let Some(out) = out_blocks.next() {
        out.fill(0);
        out[..rest.len()].copy_from_slice(rest);
        cipher.encrypt_block(out.into());
    }

    hmac_sha256_into(mac_out, secret, &[ct]);
    total
}

/// Verifies the MAC and decrypts (`Utils::MACThenDecrypt`, `Utils.cpp:147-175`).
///
/// `src` is `MAC(2) ‖ ciphertext`. Returns `None` if `src.len() <= 2`, if the ciphertext is not
/// a multiple of 16 bytes, if `dest` is shorter than the ciphertext, or if the MAC does not match
/// (compared in constant time). Otherwise writes the plaintext, including any zero padding, to
/// `dest` and returns the padded length `src.len() - 2`.
pub fn mac_then_decrypt(secret: &[u8; 32], dest: &mut [u8], src: &[u8]) -> Option<usize> {
    if src.len() <= CIPHER_MAC_SIZE {
        return None;
    }
    let (mac_in, ct) = src.split_at(CIPHER_MAC_SIZE);
    if ct.len() % CIPHER_BLOCK_SIZE != 0 {
        return None;
    }
    let dest = dest.get_mut(..ct.len())?;

    let mut mac = [0u8; CIPHER_MAC_SIZE];
    hmac_sha256_into(&mut mac, secret, &[ct]);
    if !bool::from(mac.ct_eq(mac_in)) {
        return None;
    }

    let cipher = aes_new(secret);
    let out_blocks = dest.as_chunks_mut::<CIPHER_BLOCK_SIZE>().0;
    for (out, block) in out_blocks
        .iter_mut()
        .zip(ct.as_chunks::<CIPHER_BLOCK_SIZE>().0)
    {
        *out = *block;
        cipher.decrypt_block(out.into());
    }
    Some(ct.len())
}

/// AES-128 block decryptor with its key schedule expanded once.
///
/// The key is `secret[..16]`, as in [`mac_then_decrypt`]. Use this when many blocks are tried
/// under the same key, so the key schedule is not rebuilt for each one. The key schedule is
/// zeroized when the value is dropped (the `aes` crate's `Drop` impl, enabled by this crate's
/// `zeroize` feature). The type does not implement `Clone` or `Copy`, so the key is not copied.
pub struct BlockDecryptor(Aes128);

impl BlockDecryptor {
    /// Expands the AES key `secret[..16]`.
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(aes_new(secret))
    }

    /// Decrypts one 16-byte block in place (AES-128 ECB, a single block, no padding handling).
    pub fn decrypt(&self, block: &mut [u8; CIPHER_BLOCK_SIZE]) {
        self.0.decrypt_block(block.into());
    }
}

impl core::fmt::Debug for BlockDecryptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The key schedule is secret, so it is not printed.
        f.debug_struct("BlockDecryptor").finish_non_exhaustive()
    }
}

/// Returns `true` if `mac` is the 2-byte MAC of `ct` under `secret`.
///
/// The MAC is HMAC-SHA256 keyed with all 32 bytes of `secret` over `ct`, truncated to
/// [`CIPHER_MAC_SIZE`] bytes, as written by [`encrypt_then_mac`]. The comparison is constant
/// time. `ct` is not checked for length or block alignment.
pub fn mac_matches(secret: &[u8; 32], mac: &[u8; CIPHER_MAC_SIZE], ct: &[u8]) -> bool {
    let mut computed = [0u8; CIPHER_MAC_SIZE];
    hmac_sha256_into(&mut computed, secret, &[ct]);
    bool::from(computed.ct_eq(mac))
}

fn hmac_new(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length")
}

fn aes_new(secret: &[u8; 32]) -> Aes128 {
    let key: &[u8; CIPHER_KEY_SIZE] = secret[..CIPHER_KEY_SIZE]
        .try_into()
        .expect("secret is 32 bytes, so its 16-byte prefix exists");
    Aes128::new(key.into())
}

fn copy_truncated(out: &mut [u8], digest: &[u8]) {
    let n = out.len().min(digest.len());
    out[..n].copy_from_slice(&digest[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        assert_eq!(s.len(), 2 * N);
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn sha256_known_answer_and_multipart() {
        // FIPS 180-2 "abc".
        let want: [u8; 32] =
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let mut out = [0u8; 32];
        sha256_into(&mut out, &[b"abc"]);
        assert_eq!(out, want);
        let mut split = [0u8; 32];
        sha256_into(&mut split, &[b"a", b"", b"bc"]);
        assert_eq!(split, want);
    }

    #[test]
    fn sha256_truncates_and_ignores_excess() {
        let mut short = [0u8; 8];
        sha256_into(&mut short, &[b"abc"]);
        assert_eq!(short, hex::<8>("ba7816bf8f01cfea"));
        let mut long = [0xAAu8; 40];
        sha256_into(&mut long, &[b"abc"]);
        assert_eq!(long[31], 0xad);
        assert_eq!(long[32..], [0xAA; 8]);
        let mut empty: [u8; 0] = [];
        sha256_into(&mut empty, &[b"abc"]);
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let want: [u8; 32] =
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let mut out = [0u8; 32];
        hmac_sha256_into(&mut out, b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(out, want);
        let mut two = [0u8; 2];
        hmac_sha256_into(&mut two, b"Jefe", &[b"what do ya want for nothing?"]);
        assert_eq!(two, [0x5b, 0xdc]);
    }

    #[test]
    fn hmac_long_key_rfc4231_case6() {
        let key = [0xAAu8; 131];
        let want: [u8; 32] =
            hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        let mut out = [0u8; 32];
        hmac_sha256_into(
            &mut out,
            &key,
            &[b"Test Using Larger Than Block-Size Key - Hash Key First"],
        );
        assert_eq!(out, want);
    }

    /// FIPS-197 C.1 AES-128 block, placed in secret[0..16]; MAC independently recomputed.
    #[test]
    fn encrypt_uses_aes128_ecb_with_secret_prefix() {
        let mut secret = [0x55u8; 32];
        secret[..16].copy_from_slice(&hex::<16>("000102030405060708090a0b0c0d0e0f"));
        let pt: [u8; 16] = hex("00112233445566778899aabbccddeeff");
        let ct: [u8; 16] = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
        let mut two_blocks = [0u8; 32];
        two_blocks[..16].copy_from_slice(&pt);
        two_blocks[16..].copy_from_slice(&pt);
        let mut out = [0u8; 2 + 32];
        let n = encrypt_then_mac(&secret, &mut out, &two_blocks);
        assert_eq!(n, 34);
        // ECB: identical plaintext blocks give identical ciphertext blocks.
        assert_eq!(out[2..18], ct);
        assert_eq!(out[18..34], ct);
        let mut mac = [0u8; 2];
        hmac_sha256_into(&mut mac, &secret, &[&out[2..34]]);
        assert_eq!(out[..2], mac);
    }

    #[test]
    fn encrypt_zero_pads_last_block() {
        let secret = [7u8; 32];
        let mut a = [0u8; 2 + 16];
        let mut b = [0u8; 2 + 16];
        assert_eq!(encrypt_then_mac(&secret, &mut a, b"hi"), 18);
        let mut padded = [0u8; 16];
        padded[..2].copy_from_slice(b"hi");
        assert_eq!(encrypt_then_mac(&secret, &mut b, &padded), 18);
        assert_eq!(a, b);
    }

    #[test]
    fn encrypt_lengths_and_short_dest() {
        let secret = [1u8; 32];
        let mut buf = [0u8; 2 + 48];
        assert_eq!(encrypt_then_mac(&secret, &mut buf, &[]), 2);
        assert_eq!(encrypt_then_mac(&secret, &mut buf, &[0; 15]), 18);
        assert_eq!(encrypt_then_mac(&secret, &mut buf, &[0; 16]), 18);
        assert_eq!(encrypt_then_mac(&secret, &mut buf, &[0; 17]), 34);
        assert_eq!(encrypt_then_mac(&secret, &mut buf, &[0; 48]), 50);
        let mut small = [0xEEu8; 17];
        assert_eq!(encrypt_then_mac(&secret, &mut small, &[0; 15]), 0);
        assert_eq!(small, [0xEE; 17]);
    }

    #[test]
    fn round_trip_returns_padded_length() {
        let secret = [0x42u8; 32];
        let msg = b"hello, mesh! this spans two blocks";
        let mut ct = [0u8; 2 + 48];
        let n = encrypt_then_mac(&secret, &mut ct, msg);
        assert_eq!(n, 2 + 48);
        let mut pt = [0xFFu8; 48];
        assert_eq!(mac_then_decrypt(&secret, &mut pt, &ct[..n]), Some(48));
        assert_eq!(&pt[..msg.len()], msg);
        assert!(pt[msg.len()..].iter().all(|&b| b == 0));
    }

    #[test]
    fn decrypt_rejects_bad_lengths() {
        let secret = [3u8; 32];
        let mut dest = [0u8; 64];
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &[]), None);
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &[0; 1]), None);
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &[0; 2]), None);
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &[0; 3]), None);
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &[0; 17]), None);
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &[0; 19]), None);
    }

    #[test]
    fn decrypt_rejects_bad_mac_and_tampering() {
        let secret = [9u8; 32];
        let mut ct = [0u8; 18];
        encrypt_then_mac(&secret, &mut ct, b"x");
        let mut dest = [0u8; 16];
        for i in 0..ct.len() {
            let mut bad = ct;
            bad[i] ^= 0x01;
            assert_eq!(mac_then_decrypt(&secret, &mut dest, &bad), None, "byte {i}");
        }
        let mut other = secret;
        other[31] ^= 1; // MAC key is all 32 bytes, not just the AES half.
        assert_eq!(mac_then_decrypt(&other, &mut dest, &ct), None);
    }

    #[test]
    fn decrypt_rejects_short_dest() {
        let secret = [5u8; 32];
        let mut ct = [0u8; 34];
        encrypt_then_mac(&secret, &mut ct, &[1; 20]);
        let mut dest = [0u8; 31];
        assert_eq!(mac_then_decrypt(&secret, &mut dest, &ct), None);
    }

    /// FIPS-197 C.1: key 000102..0f, plaintext 001122..ff, ciphertext 69c4e0d8...5a.
    #[test]
    fn block_decryptor_matches_fips197_vector() {
        let mut secret = [0xA5u8; 32];
        secret[..16].copy_from_slice(&hex::<16>("000102030405060708090a0b0c0d0e0f"));
        let dec = BlockDecryptor::new(&secret);
        let mut block: [u8; 16] = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
        dec.decrypt(&mut block);
        assert_eq!(block, hex::<16>("00112233445566778899aabbccddeeff"));
    }

    /// Only `secret[..16]` is the AES key; bytes 16..32 are the MAC key and must not change
    /// the block cipher.
    #[test]
    fn block_decryptor_ignores_mac_half_of_secret() {
        let mut a = [0u8; 32];
        a[..16].copy_from_slice(&[0x11; 16]);
        let mut b = a;
        b[16..].fill(0xEE);
        let mut x = [0x42u8; 16];
        let mut y = x;
        BlockDecryptor::new(&a).decrypt(&mut x);
        BlockDecryptor::new(&b).decrypt(&mut y);
        assert_eq!(x, y);
    }

    #[test]
    fn block_decryptor_inverts_encrypt_then_mac_ecb() {
        let secret = [0x3Cu8; 32];
        let pt: [u8; 16] = hex("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let mut out = [0u8; 2 + 16];
        assert_eq!(encrypt_then_mac(&secret, &mut out, &pt), 18);
        let (_, ct) = out.split_at(CIPHER_MAC_SIZE);
        let dec = BlockDecryptor::new(&secret);
        // Each ECB block on its own, including repeated blocks.
        let mut block: [u8; 16] = ct.try_into().expect("one 16-byte block");
        dec.decrypt(&mut block);
        assert_eq!(block, pt);

        let mut two_pt = [0u8; 32];
        two_pt[..16].copy_from_slice(&pt);
        two_pt[16..].copy_from_slice(&pt);
        let mut two = [0u8; 2 + 32];
        assert_eq!(encrypt_then_mac(&secret, &mut two, &two_pt), 34);
        for block in two[2..].as_chunks::<16>().0 {
            let mut b = *block;
            dec.decrypt(&mut b);
            assert_eq!(b, pt);
        }
    }

    #[test]
    fn block_decryptor_debug_hides_key() {
        let dec = BlockDecryptor::new(&[0x77; 32]);
        let s = alloc_free_debug(&dec);
        assert!(s.contains("BlockDecryptor"));
        assert!(!s.contains("77"));
    }

    /// Formats `Debug` into a fixed buffer, since the crate is `no_std` with no alloc.
    fn alloc_free_debug(v: &impl core::fmt::Debug) -> heapless::String<128> {
        let mut s = heapless::String::<128>::new();
        core::fmt::Write::write_fmt(&mut s, format_args!("{v:?}")).expect("fits in 128 bytes");
        s
    }

    #[test]
    fn mac_matches_accepts_encrypt_then_mac_output() {
        let secret = [0x9Au8; 32];
        let msg = b"hello, mesh! this spans two blocks";
        let mut out = [0u8; 2 + 48];
        let n = encrypt_then_mac(&secret, &mut out, msg);
        let mac: [u8; 2] = out[..2].try_into().expect("2-byte MAC");
        assert!(mac_matches(&secret, &mac, &out[2..n]));
        // Empty ciphertext: MAC of nothing, as upstream writes it.
        let mut empty = [0u8; 2];
        assert_eq!(encrypt_then_mac(&secret, &mut empty, &[]), 2);
        let empty_mac: [u8; 2] = empty;
        assert!(mac_matches(&secret, &empty_mac, &[]));
    }

    #[test]
    fn mac_matches_rejects_one_byte_change() {
        let secret = [0x9Au8; 32];
        let mut out = [0u8; 2 + 32];
        let n = encrypt_then_mac(&secret, &mut out, &[0x5A; 20]);
        let mac: [u8; 2] = out[..2].try_into().expect("2-byte MAC");
        let ct = &out[2..n];
        for i in 0..ct.len() {
            let mut bad = [0u8; 32];
            bad[..ct.len()].copy_from_slice(ct);
            bad[i] ^= 0x01;
            assert!(!mac_matches(&secret, &mac, &bad[..ct.len()]), "ct byte {i}");
        }
        for i in 0..2 {
            let mut bad = mac;
            bad[i] ^= 0x80;
            assert!(!mac_matches(&secret, &bad, ct), "mac byte {i}");
        }
        let mut other = secret;
        other[31] ^= 1; // The MAC key is all 32 bytes.
        assert!(!mac_matches(&other, &mac, ct));
    }
}

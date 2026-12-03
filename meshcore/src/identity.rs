//! Ed25519 identities, X25519 shared secrets and group channels.
//!
//! Private keys use upstream's 64-byte *expanded* layout: `prv[0..32]` is the scalar `a`
//! (clamped when generated here, arbitrary when imported) and `prv[32..64]` is the nonce prefix.
//! Signing, public-key derivation and key exchange reproduce orlp/ed25519 (`lib/ed25519/`) byte
//! for byte, with one intentional divergence: key exchange returns `None` for a peer key that is
//! not on the curve or that yields the all-zero secret (see [`LocalIdentity::shared_secret`]).
//!
//! # Verification strictness
//!
//! [`Identity::verify`] uses `ed25519-dalek`'s `verify_strict` (cofactorless). Upstream uses
//! rweather `Ed25519::verify` (CC310 hardware on some nRF52 builds); ZephCore uses Monocypher.
//! They differ on adversarial inputs, never on signatures produced by an honest signer:
//!
//! | Input                         | this crate (`verify_strict`) | rweather    | Monocypher   |
//! |-------------------------------|------------------------------|-------------|--------------|
//! | `S >= L`                      | reject                       | accept (\*) | reject       |
//! | `S` with bit 255 set          | reject                       | accept, bit ignored | reject |
//! | `A`/`R` off-curve             | reject                       | reject      | reject       |
//! | `A` non-canonical `y >= p`    | accept if not small-order    | accept      | accept       |
//! | `A` with `x = 0`, sign bit 1  | reject (small order)         | reject      | accept       |
//! | `R` non-canonical encoding    | reject (byte compare)        | accept      | accept       |
//! | small-order `A` or `R`        | reject                       | accept      | accept       |
//! | mixed-order `A`/`R` (torsion) | accept iff cofactorless equation holds | same | accept iff cofactored equation holds |
//! | equation                      | `[S]B - [k]A == R`, compared as encodings | `[S]B == R + [k]A` as points | `[8]([S]B - [k]A - R) == 0` |
//!
//! (\*) rweather multiplies by the low 255 bits of `S` with no range check, so `S + L` and
//! `S + 2^255` verify wherever `S` does. Monocypher's cofactored check also accepts signatures
//! whose `A` or `R` carry a torsion component that the cofactorless checks reject.

use core::fmt;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::consts::{PRV_KEY_SIZE, PUB_KEY_SIZE, SEED_SIZE, SIGNATURE_SIZE};
use crate::rng::CryptoRng;

/// A peer's Ed25519 public key: a party whose signatures can be verified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Identity {
    /// Compressed Edwards point, as sent on the air.
    pub pub_key: [u8; PUB_KEY_SIZE],
}

impl Identity {
    /// Wraps a public key. No validation: upstream stores whatever it receives.
    pub const fn new(pub_key: [u8; PUB_KEY_SIZE]) -> Self {
        Self { pub_key }
    }

    /// Verifies an Ed25519 signature over `msg` (`Identity.cpp:22-40`).
    ///
    /// Uses `ed25519-dalek` `verify_strict`: returns `false` for a public key that does not decode
    /// to a curve point, small-order `A` or `R`, `S >= L` and non-canonical `R`. See the module
    /// docs for how strictness compares with upstream.
    pub fn verify(&self, sig: &[u8; SIGNATURE_SIZE], msg: &[u8]) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.pub_key) else {
            return false;
        };
        key.verify_strict(msg, &Signature::from_bytes(sig)).is_ok()
    }

    /// Whether the key decodes to a point of order 1, 2, 4 or 8 (the all-zero key among them),
    /// in any encoding (ZephCore `Identity::isSmallOrder`). Such a key cannot sign under
    /// [`verify`](Self::verify) and gives an all-zero ECDH secret, so ZephCore refuses it as a
    /// peer at the command level. A key that is not a curve point is not small-order.
    pub fn is_small_order(&self) -> bool {
        CompressedEdwardsY(self.pub_key)
            .decompress()
            .is_some_and(|p| p.is_small_order())
    }

    /// Returns whether `hash` equals the first `hash.len()` bytes of the public key.
    ///
    /// An empty `hash` matches (as upstream's zero-length `memcmp`); one longer than the key
    /// never matches.
    pub fn is_hash_match(&self, hash: &[u8]) -> bool {
        self.pub_key.get(..hash.len()) == Some(hash)
    }

    /// Copies the first `dest.len()` bytes of the public key (its hash) into `dest`.
    ///
    /// Returns the number of bytes copied: `dest.len()`, capped at 32.
    pub fn copy_hash_to(&self, dest: &mut [u8]) -> usize {
        let n = dest.len().min(PUB_KEY_SIZE);
        dest[..n].copy_from_slice(&self.pub_key[..n]);
        n
    }
}

/// A 32-byte ECDH shared secret: `secret[0..16]` is the AES key, all 32 bytes key the HMAC.
///
/// Zeroized on drop.
#[derive(Clone)]
pub struct SharedSecret([u8; 32]);

impl SharedSecret {
    /// Wraps secret bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the secret bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Zeroize for SharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// Why a stored or imported key blob was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdError {
    /// The blob is not one of the accepted lengths (64 or 96 bytes).
    BadLength,
    /// A 96-byte blob whose public key does not match the one derived from its private key
    /// (in either layout, for [`LocalIdentity::from_storage`]).
    KeyMismatch,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadLength => "identity blob has an unsupported length",
            Self::KeyMismatch => "identity blob public key does not match its private key",
        })
    }
}

impl core::error::Error for IdError {}

/// An identity whose private key lives on this device.
///
/// The private key is zeroized on drop.
pub struct LocalIdentity {
    id: Identity,
    prv: PrvKey,
}

/// The expanded private key. Like `Zeroizing<[u8; 64]>` but const-constructible, so a
/// [`LocalIdentity::BLANK`] can sit in `.bss`; the bytes are overwritten when it drops.
struct PrvKey([u8; PRV_KEY_SIZE]);

impl PrvKey {
    const BLANK: Self = Self([0; PRV_KEY_SIZE]);
}

impl Drop for PrvKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::ops::Deref for PrvKey {
    type Target = [u8; PRV_KEY_SIZE];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIdentity")
            .field("id", &self.id)
            .field("prv", &"<redacted>")
            .finish()
    }
}

/// Fixed test client keypair from `Identity.cpp:76-92`.
const TEST_CLIENT_PRV: [u8; PRV_KEY_SIZE] = [
    0x70, 0x65, 0xe1, 0x8f, 0xd9, 0xfa, 0xbb, 0x70, 0xc1, 0xed, 0x90, 0xdc, 0xa1, 0x99, 0x07, 0xde,
    0x69, 0x8c, 0x88, 0xb7, 0x09, 0xea, 0x14, 0x6e, 0xaf, 0xd9, 0x3d, 0x9b, 0x83, 0x0c, 0x7b, 0x60,
    0xc4, 0x68, 0x11, 0x93, 0xc7, 0x9b, 0xbc, 0x39, 0x94, 0x5b, 0xa8, 0x06, 0x41, 0x04, 0xbb, 0x61,
    0x8f, 0x8f, 0xd7, 0xa8, 0x4a, 0x0a, 0xf6, 0xf5, 0x70, 0x33, 0xd6, 0xe8, 0xdd, 0xcd, 0x64, 0x71,
];
const TEST_CLIENT_PUB: [u8; PUB_KEY_SIZE] = [
    0x1e, 0xc7, 0x71, 0x75, 0xb0, 0x91, 0x8e, 0xd2, 0x06, 0xf9, 0xae, 0x04, 0xec, 0x13, 0x6d, 0x6d,
    0x5d, 0x43, 0x15, 0xbb, 0x26, 0x30, 0x54, 0x27, 0xf6, 0x45, 0xb4, 0x92, 0xe9, 0x35, 0x0c, 0x10,
];

impl LocalIdentity {
    /// The all-zero placeholder of a blank role: not a usable key pair
    /// (signing and key exchange under it are meaningless), replaced by `Mesh::start`. All
    /// bytes are zero, so a role holding it can live in `.bss`.
    pub const BLANK: Self = Self {
        id: Identity::new([0; PUB_KEY_SIZE]),
        prv: PrvKey::BLANK,
    };

    /// The public half. Always the key derived from the private key, so a signature can never
    /// be produced under a mismatched public key (which would leak the scalar).
    pub const fn identity(&self) -> &Identity {
        &self.id
    }

    /// Creates a new identity from a 32-byte seed drawn from `rng` (`Identity.cpp:61-65`).
    ///
    /// The seed is wiped after expansion.
    pub fn generate(rng: &mut dyn CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_SIZE]);
        rng.fill_bytes(&mut seed[..]);
        Self::from_seed(&seed)
    }

    /// Expands `seed` as orlp `ed25519_create_keypair` (`keypair.c:6-17`): SHA-512, clamp the
    /// low half, keep both halves as the private key; public key = `prv[0..32]·B`.
    pub fn from_seed(seed: &[u8; SEED_SIZE]) -> Self {
        let mut prv = Zeroizing::new([0u8; PRV_KEY_SIZE]);
        Sha512::new_with_prefix(seed).finalize_into((&mut *prv).into());
        prv[0] &= 248;
        prv[31] &= 63;
        prv[31] |= 64;
        Self::from_prv(prv)
    }

    /// Signs `msg` from the expanded key, as orlp `ed25519_sign` (`sign.c`).
    ///
    /// `r = SHA-512(prv[32..64] ‖ msg) mod L`, `R = r·B`,
    /// `S = (SHA-512(R ‖ pub ‖ msg) mod L) · a + r mod L` with `a = prv[0..32]` taken as a full
    /// 256-bit integer, never re-clamped. `pub` is the stored public key, as upstream; every
    /// constructor guarantees it is the one derived from `a`.
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_SIZE] {
        let mut wide = Zeroizing::new([0u8; 64]);

        let mut h = Sha512::new();
        h.update(&self.prv[32..]);
        h.update(msg);
        h.finalize_into((&mut *wide).into());
        let r = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&wide));

        let mut sig = [0u8; SIGNATURE_SIZE];
        sig[..32].copy_from_slice(EdwardsPoint::mul_base(&r).compress().as_bytes());

        let mut h = Sha512::new();
        h.update(&sig[..32]);
        h.update(self.id.pub_key);
        h.update(msg);
        h.finalize_into((&mut *wide).into());
        let k = Scalar::from_bytes_mod_order_wide(&wide);

        let a = Zeroizing::new(Scalar::from_bytes_mod_order(*self.scalar()));
        let s = Zeroizing::new(k * *a + *r);
        sig[32..].copy_from_slice(s.as_bytes());
        sig
    }

    /// Computes the raw X25519 shared secret with `other_pub` (`key_exchange.c`).
    ///
    /// The peer's Edwards `y` is mapped to Montgomery `u = (1 + y) / (1 - y)` and multiplied by
    /// the clamped `prv[0..32]`; the 32-byte `u` result is returned unhashed. As in orlp, bit 255
    /// of `other_pub` is ignored and `y >= p` is accepted and reduced.
    ///
    /// Returns `None`, where orlp returns a value, in two cases (intentional divergences):
    /// - `other_pub` is not the `y` coordinate of a curve point. orlp computes `u` for any `y`
    ///   (with `1 / 0 = 0`) and runs the ladder on a point of the quadratic twist; no holder of
    ///   an Ed25519 private key can reproduce that value, so no interoperable traffic is lost.
    /// - The result is all-zero (checked in constant time). This happens for small-order
    ///   on-curve keys such as `y = 1`, `y = 0` or `y = -1`, never for off-curve ones, and orlp
    ///   would hand back a key every attacker knows.
    ///
    /// On `None` the caller must drop the message. Never fall back to a zero or default key.
    pub fn shared_secret(&self, other_pub: &[u8; PUB_KEY_SIZE]) -> Option<SharedSecret> {
        let secret = x25519_from_edwards(self.scalar(), other_pub)?;
        if bool::from(secret.ct_eq(&[0u8; 32])) {
            return None;
        }
        Some(SharedSecret(*secret))
    }

    /// Checks that `prv` is usable for login and key exchange, as `Identity.cpp:67-109`.
    ///
    /// Derives the public key, rejects it if its first byte is `0x00` or `0xFF`, then requires
    /// ECDH against a fixed test keypair to agree in both directions and be non-zero.
    pub fn validate_private_key(prv: &[u8; PRV_KEY_SIZE]) -> bool {
        let scalar = scalar_of(prv);
        let pub_key = derive_pub(scalar);
        if pub_key[0] == 0x00 || pub_key[0] == 0xFF {
            return false;
        }
        let (Some(ss1), Some(ss2)) = (
            x25519_from_edwards(scalar, &TEST_CLIENT_PUB),
            x25519_from_edwards(scalar_of(&TEST_CLIENT_PRV), &pub_key),
        ) else {
            return false;
        };
        bool::from(ss1.ct_eq(&*ss2)) && !bool::from(ss1.ct_eq(&[0u8; 32]))
    }

    /// Serializes for the identity file: `pub ‖ prv` (`Identity.cpp:117-121`).
    ///
    /// The result holds the private key and is wiped when dropped.
    pub fn to_storage(&self) -> Zeroizing<[u8; PUB_KEY_SIZE + PRV_KEY_SIZE]> {
        let mut out = Zeroizing::new([0u8; PUB_KEY_SIZE + PRV_KEY_SIZE]);
        out[..PUB_KEY_SIZE].copy_from_slice(&self.id.pub_key);
        out[PUB_KEY_SIZE..].copy_from_slice(&self.prv[..]);
        out
    }

    /// Loads an identity file, as ZephCore `LocalIdentity::readFromStorage`.
    ///
    /// Accepts 96 bytes `pub ‖ prv` (canonical) or `prv ‖ pub` (legacy ZephCore companion),
    /// whichever has a public key equal to the one derived from its private key, canonical
    /// tried first; or 64 bytes `prv`, deriving the public key.
    ///
    /// # Errors
    ///
    /// [`IdError::BadLength`] for any other length, [`IdError::KeyMismatch`] if a 96-byte blob
    /// is consistent in neither layout.
    pub fn from_storage(src: &[u8]) -> Result<Self, IdError> {
        match src.len() {
            PRV_KEY_SIZE => Ok(Self::from_prv(prv_from_slice(src))),
            96 => {
                let (pub_key, prv) = src.split_at(PUB_KEY_SIZE);
                let id = Self::from_prv(prv_from_slice(prv));
                if id.id.pub_key[..] == *pub_key {
                    return Ok(id);
                }
                let (prv, pub_key) = src.split_at(PRV_KEY_SIZE);
                let id = Self::from_prv(prv_from_slice(prv));
                if id.id.pub_key[..] == *pub_key {
                    return Ok(id);
                }
                Err(IdError::KeyMismatch)
            }
            _ => Err(IdError::BadLength),
        }
    }

    /// Serializes for companion export: `prv ‖ pub` (`Identity.cpp:128-138`).
    ///
    /// The result holds the private key and is wiped when dropped.
    pub fn export(&self) -> Zeroizing<[u8; PRV_KEY_SIZE + PUB_KEY_SIZE]> {
        let mut out = Zeroizing::new([0u8; PRV_KEY_SIZE + PUB_KEY_SIZE]);
        out[..PRV_KEY_SIZE].copy_from_slice(&self.prv[..]);
        out[PRV_KEY_SIZE..].copy_from_slice(&self.id.pub_key);
        out
    }

    /// Imports a companion key blob, as `LocalIdentity::readFrom(src, len)`
    /// (`Identity.cpp:140-149`).
    ///
    /// 96 bytes are `prv ‖ pub`; 64 bytes are `prv`, and the public key is derived. The scalar
    /// is used as given: it is not clamped or reduced, so an imported unclamped key signs exactly
    /// as it does upstream. Unlike upstream, a 96-byte blob whose `pub` is not the one derived
    /// from `prv` is refused: signing under a mismatched public key would leak the scalar.
    ///
    /// This does not judge the key itself. The companion import handler must still call
    /// [`LocalIdentity::validate_private_key`] and refuse the key if it fails, as upstream
    /// `companion_radio/MyMesh.cpp:1539` does.
    ///
    /// # Errors
    ///
    /// [`IdError::BadLength`] for any length other than 64 or 96 (upstream silently ignores such
    /// input); [`IdError::KeyMismatch`] for a 96-byte blob whose `pub` does not match `prv`.
    pub fn import(src: &[u8]) -> Result<Self, IdError> {
        match src.len() {
            PRV_KEY_SIZE => Ok(Self::from_prv(prv_from_slice(src))),
            96 => {
                let (prv, pub_key) = src.split_at(PRV_KEY_SIZE);
                let id = Self::from_prv(prv_from_slice(prv));
                if id.id.pub_key[..] == *pub_key {
                    Ok(id)
                } else {
                    Err(IdError::KeyMismatch)
                }
            }
            _ => Err(IdError::BadLength),
        }
    }

    fn from_prv(prv: Zeroizing<[u8; PRV_KEY_SIZE]>) -> Self {
        let id = Identity::new(derive_pub(scalar_of(&prv)));
        // The copy into the `PrvKey` is wiped on its drop; `prv` (the `Zeroizing`) wipes itself.
        Self {
            id,
            prv: PrvKey(*prv),
        }
    }

    fn scalar(&self) -> &[u8; 32] {
        scalar_of(&self.prv)
    }
}

/// A group channel: 1-byte hash and 32-byte secret (16-byte PSKs zero-padded).
///
/// Deriving these from a PSK is done elsewhere (`BaseChatMesh.cpp:911-946`). Zeroized on drop.
#[derive(Clone, Default)]
pub struct GroupChannel {
    /// First byte of SHA-256 of the PSK, used to address channel packets.
    pub hash: [u8; 1],
    /// Channel secret; used as a [`SharedSecret`] for the peer cipher.
    pub secret: [u8; 32],
}

impl GroupChannel {
    /// All zero (the `const` form of [`Default`]).
    pub const BLANK: Self = Self {
        hash: [0],
        secret: [0; 32],
    };
}

impl fmt::Debug for GroupChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupChannel")
            .field("hash", &self.hash)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Zeroize for GroupChannel {
    fn zeroize(&mut self) {
        self.hash.zeroize();
        self.secret.zeroize();
    }
}

impl Drop for GroupChannel {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for GroupChannel {}

fn scalar_of(prv: &[u8; PRV_KEY_SIZE]) -> &[u8; 32] {
    prv.first_chunk().expect("64-byte key has a 32-byte prefix")
}

fn prv_from_slice(src: &[u8]) -> Zeroizing<[u8; PRV_KEY_SIZE]> {
    let mut prv = Zeroizing::new([0u8; PRV_KEY_SIZE]);
    prv.copy_from_slice(src);
    prv
}

/// Public key from a raw scalar, exactly as orlp `ed25519_derive_pub` / `ge_scalarmult_base`
/// (`ge.c:386-436`).
///
/// orlp recodes the scalar into 64 signed radix-16 digits and assumes the top digit is at most
/// 8; when `scalar[31] >= 0x80` the top digit can be 9..=16, its table lookup matches nothing,
/// and it contributes zero. For every scalar below 2^255 (all clamped keys) this is `a·B`; above
/// it, the top digit's `digit·2^252` term is dropped. Branch-free in the secret.
fn derive_pub(scalar: &[u8; 32]) -> [u8; PUB_KEY_SIZE] {
    let mut carry: i8 = 0;
    for (i, byte) in scalar.iter().enumerate() {
        let lo = (byte & 15) as i8 + carry;
        carry = (lo + 8) >> 4;
        if i < 31 {
            let hi = (byte >> 4) as i8 + carry;
            carry = (hi + 8) >> 4;
        }
    }
    let top = (scalar[31] >> 4) as i8 + carry;
    // All ones when top > 8, else zero.
    let dropped_mask = ((8 - top) >> 7) as u8;
    let mut dropped = (top as u8) & dropped_mask;

    let mut two_252 = [0u8; 32];
    two_252[31] = 0x10;
    let a = Zeroizing::new(Scalar::from_bytes_mod_order(*scalar));
    let correction = Zeroizing::new(Scalar::from(dropped) * Scalar::from_bytes_mod_order(two_252));
    let k = Zeroizing::new(*a - *correction);
    carry.zeroize();
    dropped.zeroize();
    EdwardsPoint::mul_base(&k).compress().to_bytes()
}

/// orlp `ed25519_key_exchange` restricted to on-curve peer keys. The all-zero result is
/// returned here (`validate_private_key` needs it); [`LocalIdentity::shared_secret`] refuses it.
fn x25519_from_edwards(
    scalar: &[u8; 32],
    peer: &[u8; PUB_KEY_SIZE],
) -> Option<Zeroizing<[u8; 32]>> {
    let point = CompressedEdwardsY(*peer).decompress()?;
    let mut u = point.to_montgomery().mul_clamped(*scalar);
    let out = Zeroizing::new(u.to_bytes());
    u.zeroize();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Rng;

    /// `BLANK` is all zero and a real identity replaces it, wiping the old bytes on drop.
    #[test]
    fn blank_identity_is_zero_and_replaceable() {
        let blank = &LocalIdentity::BLANK;
        assert_eq!(blank.identity().pub_key, [0; PUB_KEY_SIZE]);
        assert!(blank.to_storage().iter().all(|&b| b == 0));
        let mut slot = LocalIdentity::BLANK;
        let real = LocalIdentity::import(&[7u8; PRV_KEY_SIZE]).unwrap();
        let want = real.identity().pub_key;
        let old = core::mem::replace(&mut slot, real);
        assert_eq!(old.identity().pub_key, [0; PUB_KEY_SIZE]);
        assert_eq!(slot.identity().pub_key, want);
        assert!(slot.export().iter().take(PRV_KEY_SIZE).any(|&b| b != 0));
    }

    /// The private key has drop glue (the wipe); `forbid(unsafe_code)` rules out observing the
    /// freed bytes, so this guards against someone making `PrvKey` plain data again.
    #[test]
    fn private_key_has_drop_glue() {
        assert!(core::mem::needs_drop::<PrvKey>());
        assert!(core::mem::needs_drop::<LocalIdentity>());
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        assert_eq!(s.len(), 2 * N, "hex length");
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn seq_key(start: u8) -> [u8; 64] {
        core::array::from_fn(|i| start.wrapping_add(i as u8))
    }

    /// Scalar ≥ L, unclamped (bit 0 set, bit 254 clear): bytes 0x01..=0x40.
    fn unclamped_key() -> [u8; 64] {
        seq_key(1)
    }

    /// Scalar 2^256 - 1 (bit 255 set), prefix 0x40..=0x5f.
    fn high_bit_key() -> [u8; 64] {
        let mut k = [0xFFu8; 64];
        for (i, b) in k[32..].iter_mut().enumerate() {
            *b = 0x40 + i as u8;
        }
        k
    }

    struct FixedRng([u8; 32]);
    impl Rng for FixedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.0[..dest.len()]);
        }
    }
    impl CryptoRng for FixedRng {}

    // RFC 8032 §7.1 tests 1-3.
    const RFC8032: [(&str, &str, &str, &str); 3] = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ];

    fn rfc_msg(s: &str) -> ([u8; 2], usize) {
        let mut m = [0u8; 2];
        let n = s.len() / 2;
        for i in 0..n {
            m[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        (m, n)
    }

    #[test]
    fn rfc8032_keygen_sign_verify() {
        for (seed, pub_hex, msg, sig_hex) in RFC8032 {
            let id = LocalIdentity::from_seed(&hex(seed));
            assert_eq!(id.identity().pub_key, hex::<32>(pub_hex));
            let (m, n) = rfc_msg(msg);
            let sig = id.sign(&m[..n]);
            assert_eq!(sig, hex::<64>(sig_hex));
            assert!(id.identity().verify(&sig, &m[..n]));
        }
    }

    #[test]
    fn from_seed_stores_clamped_expanded_key() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let prv = id.export();
        assert_eq!(prv[0] & 7, 0);
        assert_eq!(prv[31] & 0xC0, 0x40);
        let mut full = [0u8; 64];
        Sha512::new_with_prefix(hex::<32>(RFC8032[0].0)).finalize_into((&mut full).into());
        assert_eq!(prv[1..31], full[1..31]);
        assert_eq!(prv[32..64], full[32..64]);
        assert_eq!(prv[64..], id.identity().pub_key);
    }

    #[test]
    fn generate_uses_rng_seed() {
        let seed = hex(RFC8032[1].0);
        let id = LocalIdentity::generate(&mut FixedRng(seed));
        assert_eq!(id.identity().pub_key, hex::<32>(RFC8032[1].1));
    }

    // Expected values for the two imported-key tests below were derived independently of this
    // crate: a Python big-integer trace of orlp keypair.c/sign.c/ge_scalarmult_base (signed
    // radix-16 recoding with select() yielding the identity for digits > 8, S = (k·a + r) mod L
    // with the full 256-bit a), cross-checked byte for byte against upstream's lib/ed25519 C
    // compiled with gcc on the host.

    #[test]
    fn sign_unclamped_scalar_above_l_matches_orlp() {
        let prv = unclamped_key();
        let id = LocalIdentity::import(&prv).unwrap();
        assert_eq!(
            id.identity().pub_key,
            hex::<32>("ce92350b547b6cf028df0618bf9aba55f949930059308d83ebd727e13472ed99")
        );
        let sig = id.sign(b"abc");
        assert_eq!(
            sig,
            hex::<64>(
                "81ae713842d5df44b5a78cf09b3960a3cb71a5064f4aab68f06f0e083eb7e3f4\
                 78e659f38eb94eb6b6c960de2a3e6c639a94144a08b41ea4c4b16a0fea5d7703"
            )
        );
        assert!(id.identity().verify(&sig, b"abc"));
    }

    #[test]
    fn high_bit_scalar_reproduces_orlp_derive_quirk() {
        let id = LocalIdentity::import(&high_bit_key()).unwrap();
        // orlp drops the top radix-16 digit: (2^256 - 1)·B becomes -B.
        assert_eq!(
            id.identity().pub_key,
            hex::<32>("58666666666666666666666666666666666666666666666666666666666666e6")
        );
        let sig = id.sign(b"abc");
        assert_eq!(
            sig,
            hex::<64>(
                "b44cd3637b6eb2eb35c26704bbc6e142859c1b3d8b61ac8ea1b2d244edb1f12b\
                 585431c1839105a2686b38b25d8003d1f1eae774932dfdcd2cd752d84cf9780a"
            )
        );
        // S uses the full scalar but pub does not, so orlp's own signature fails to verify.
        assert!(!id.identity().verify(&sig, b"abc"));
    }

    #[test]
    fn derive_pub_matches_plain_mul_below_2_255() {
        for top in [0x00u8, 0x0f, 0x40, 0x7f] {
            let mut a = [0xA5u8; 32];
            a[31] = top;
            let plain = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(a));
            assert_eq!(derive_pub(&a), plain.compress().to_bytes(), "top {top:#x}");
        }
        // Top nibble 8 with no carry: digit 8 is in the table, so no term is dropped.
        let mut a = [0u8; 32];
        a[31] = 0x80;
        let plain = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(a));
        assert_eq!(derive_pub(&a), plain.compress().to_bytes());
    }

    #[test]
    fn verify_rejects_tampering() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[2].0));
        let sig = id.sign(b"hello");
        assert!(id.identity().verify(&sig, b"hello"));
        assert!(!id.identity().verify(&sig, b"hellp"));
        assert!(!id.identity().verify(&sig, b""));
        for i in [0, 31, 32, 63] {
            let mut bad = sig;
            bad[i] ^= 1;
            assert!(!id.identity().verify(&bad, b"hello"), "byte {i}");
        }
        assert!(!id.identity().verify(&[0; 64], b"hello"));
        let other = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        assert!(!other.identity().verify(&sig, b"hello"));
    }

    #[test]
    fn verify_rejects_off_curve_key() {
        let id = Identity::new({
            let mut k = [0u8; 32];
            k[0] = 2; // y = 2 is not on the curve
            k
        });
        assert!(!id.verify(&[0; 64], b""));
    }

    /// Pins dalek's behaviour where rweather differs (module docs): S + L is rejected.
    #[test]
    fn verify_rejects_non_canonical_s() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let mut sig = hex::<64>(RFC8032[0].3);
        let l: [u8; 32] = hex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
        let mut carry = 0u16;
        for (s, l) in sig[32..].iter_mut().zip(l) {
            let v = *s as u16 + l as u16 + carry;
            *s = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert!(!id.identity().verify(&sig, b""));
    }

    /// `verify_strict` refuses small-order keys: with the identity as public key, R = identity
    /// and S = 0 would satisfy the equation for any message (rweather and Monocypher accept it).
    /// The x = 0 / sign-bit-1 encoding of the identity, and a non-canonical R (y = p + 1), are
    /// refused too.
    #[test]
    fn verify_small_order_key_edge_cases() {
        let mut identity_pt = [0u8; 32];
        identity_pt[0] = 1;
        let id = Identity::new(identity_pt);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&identity_pt);
        assert!(!id.verify(&sig, b"anything"));
        let mut neg_zero = identity_pt;
        neg_zero[31] = 0x80;
        assert!(!Identity::new(neg_zero).verify(&sig, b"anything"));
        let non_canonical_one: [u8; 32] =
            hex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        sig[..32].copy_from_slice(&non_canonical_one);
        assert!(!id.verify(&sig, b"anything"));
    }

    #[test]
    fn small_order_keys_are_recognised() {
        let mut one = [0u8; 32];
        one[0] = 1; // the identity point
        let non_canonical_one: [u8; 32] =
            hex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let mut minus_one = [0xFFu8; 32];
        minus_one[0] = 0xEC;
        minus_one[31] = 0x7F; // y = p - 1: order 2
        for k in [[0u8; 32], one, non_canonical_one, minus_one] {
            assert!(Identity::new(k).is_small_order(), "{k:02x?}");
        }
        // An honest key, and a key that is not a curve point, are not small-order.
        let honest = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        assert!(!honest.identity().is_small_order());
        let mut off = [0u8; 32];
        off[0] = 2;
        assert!(!Identity::new(off).is_small_order());
    }

    /// A small-order R under an honest key is refused before the equation is checked.
    #[test]
    fn verify_rejects_small_order_r() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let mut sig = id.sign(b"m");
        sig[..32].copy_from_slice(&[0u8; 32]); // y = 0: order-4 point
        assert!(!id.identity().verify(&sig, b"m"));
    }

    #[test]
    fn ecdh_matches_orlp_and_is_symmetric() {
        let a = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let t = LocalIdentity::import(&TEST_CLIENT_PRV).unwrap();
        assert_eq!(t.identity().pub_key, TEST_CLIENT_PUB);
        // Independent Python trace of key_exchange.c, cross-checked against compiled orlp.
        let want: [u8; 32] =
            hex("1a4d08b9a688e192954373317d51a57e766db957373eee6764742b828fb7a77b");
        assert_eq!(
            a.shared_secret(&t.identity().pub_key).unwrap().as_bytes(),
            &want
        );
        assert_eq!(
            t.shared_secret(&a.identity().pub_key).unwrap().as_bytes(),
            &want
        );
    }

    #[test]
    fn ecdh_unclamped_key_is_asymmetric_as_orlp() {
        let a = LocalIdentity::import(&unclamped_key()).unwrap();
        let t = LocalIdentity::import(&TEST_CLIENT_PRV).unwrap();
        // Same trace/oracle as above. Clamping only one side makes the two directions differ.
        assert_eq!(
            a.shared_secret(&TEST_CLIENT_PUB).unwrap().as_bytes(),
            &hex::<32>("412e505353d1d3de42519bf55656453d86ffd603b1c7acc9a2474c15bdbe1649")
        );
        assert_eq!(
            t.shared_secret(&a.identity().pub_key).unwrap().as_bytes(),
            &hex::<32>("991ef29d7138c490cbbc71bd33a73721dd3aef70e227af89de67a28b5f1e571c")
        );
    }

    #[test]
    fn ecdh_rejects_off_curve() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let mut y2 = [0u8; 32];
        y2[0] = 2;
        assert!(id.shared_secret(&y2).is_none());
        y2[31] = 0x80; // sign bit does not rescue it
        assert!(id.shared_secret(&y2).is_none());
    }

    /// orlp returns all-zero for these small-order keys; we refuse it.
    #[test]
    fn ecdh_rejects_all_zero_from_small_order_keys() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let mut y1 = [0u8; 32];
        y1[0] = 1;
        let y0 = [0u8; 32];
        // y = -1 (order 2), y = p (non-canonical y = 0), y = p + 1 (non-canonical y = 1).
        let minus_one: [u8; 32] =
            hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let p: [u8; 32] = hex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        let p1: [u8; 32] = hex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
        for key in [y1, y0, minus_one, p, p1] {
            assert!(id.shared_secret(&key).is_none(), "{key:02x?}");
        }
        // The raw helper still sees the zero result, which validate_private_key relies on.
        assert_eq!(*x25519_from_edwards(id.scalar(), &y1).unwrap(), [0; 32]);
    }

    #[test]
    fn ecdh_ignores_sign_bit() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let t_neg = {
            let mut k = TEST_CLIENT_PUB;
            k[31] ^= 0x80;
            k
        };
        assert_eq!(
            id.shared_secret(&t_neg).unwrap().as_bytes(),
            id.shared_secret(&TEST_CLIENT_PUB).unwrap().as_bytes()
        );
    }

    #[test]
    fn validate_private_key_cases() {
        assert!(LocalIdentity::validate_private_key(&TEST_CLIENT_PRV));
        let good = LocalIdentity::from_seed(&hex(RFC8032[0].0));
        let prv: [u8; 64] = good.export()[..64].try_into().unwrap();
        assert!(good.shared_secret(&TEST_CLIENT_PUB).is_some());
        assert!(LocalIdentity::validate_private_key(&prv));
        // Unclamped: ECDH directions disagree.
        assert!(!LocalIdentity::validate_private_key(&unclamped_key()));
        assert!(!LocalIdentity::validate_private_key(&high_bit_key()));
        // Scalar 0: pub is the identity, so the test client's direction is all-zero.
        assert!(!LocalIdentity::validate_private_key(&[0; 64]));
    }

    /// Seeds found with the Python trace whose derived pub starts with 0x00 / 0xFF.
    #[test]
    fn validate_private_key_rejects_00_ff_prefix() {
        for (seed, pub_hex) in [
            (
                "6301000000000000000000000000000000000000000000000000000000000000",
                "00b8031e4142de18b1d396ecd12a06ebe4fcd9ecbcc7d22486e7a3c8fdb60f28",
            ),
            (
                "b101000000000000000000000000000000000000000000000000000000000000",
                "ff23045a813a4ce0cca386ca26162db70b3af6a47c35687eb824272e4293a232",
            ),
        ] {
            let id = LocalIdentity::from_seed(&hex(seed));
            assert_eq!(id.identity().pub_key, hex::<32>(pub_hex));
            let prv: [u8; 64] = id.export()[..64].try_into().unwrap();
            assert!(!LocalIdentity::validate_private_key(&prv));
        }
    }

    #[test]
    fn storage_round_trip_and_layouts() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[1].0));
        let st = id.to_storage();
        assert_eq!(st[..32], id.identity().pub_key);
        let back = LocalIdentity::from_storage(&st[..]).unwrap();
        assert_eq!(back.identity(), id.identity());
        assert_eq!(*back.export(), *id.export());

        let legacy = id.export();
        let back = LocalIdentity::from_storage(&legacy[..]).unwrap();
        assert_eq!(*back.export(), *id.export());

        let back = LocalIdentity::from_storage(&legacy[..64]).unwrap();
        assert_eq!(*back.export(), *id.export());
    }

    #[test]
    fn storage_rejects_mismatch_and_bad_length() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[1].0));
        let mut st = id.to_storage();
        st[0] ^= 1;
        assert_eq!(
            LocalIdentity::from_storage(&st[..]).unwrap_err(),
            IdError::KeyMismatch
        );
        assert_eq!(
            LocalIdentity::from_storage(&[0; 96]).unwrap_err(),
            IdError::KeyMismatch
        );
        for len in [0, 1, 32, 63, 65, 95, 97, 128] {
            assert_eq!(
                LocalIdentity::from_storage(&[0; 128][..len]).unwrap_err(),
                IdError::BadLength,
                "len {len}"
            );
        }
    }

    #[test]
    fn import_export() {
        let id = LocalIdentity::from_seed(&hex(RFC8032[2].0));
        let ex = id.export();
        assert_eq!(ex[64..], id.identity().pub_key);
        let back = LocalIdentity::import(&ex[..]).unwrap();
        assert_eq!(*back.export(), *ex);
        let back = LocalIdentity::import(&ex[..64]).unwrap();
        assert_eq!(*back.export(), *ex);

        // Unlike upstream readFrom, a 96-byte pub that does not match prv is refused.
        for i in [64, 95] {
            let mut odd = *ex;
            odd[i] ^= 1;
            assert_eq!(
                LocalIdentity::import(&odd).unwrap_err(),
                IdError::KeyMismatch
            );
        }

        for len in [0, 32, 63, 65, 95, 97] {
            assert_eq!(
                LocalIdentity::import(&[0; 97][..len]).unwrap_err(),
                IdError::BadLength
            );
        }
    }

    #[test]
    fn hash_helpers() {
        let id = Identity::new(core::array::from_fn(|i| i as u8 + 10));
        assert!(id.is_hash_match(&[]));
        assert!(id.is_hash_match(&[10]));
        assert!(id.is_hash_match(&[10, 11, 12]));
        assert!(!id.is_hash_match(&[11]));
        assert!(id.is_hash_match(&id.pub_key));
        assert!(!id.is_hash_match(&[10; 33]));

        let mut d = [0u8; 4];
        assert_eq!(id.copy_hash_to(&mut d), 4);
        assert_eq!(d, [10, 11, 12, 13]);
        let mut big = [0u8; 40];
        assert_eq!(id.copy_hash_to(&mut big), 32);
        assert_eq!(big[..32], id.pub_key);
        assert_eq!(id.copy_hash_to(&mut []), 0);
    }

    #[test]
    fn debug_redacts_secrets() {
        use std::format;
        let id = LocalIdentity::from_seed(&[0; 32]);
        let s = format!("{id:?}");
        assert!(s.contains("redacted"));
        assert!(format!("{:?}", SharedSecret([0xAB; 32])).contains("redacted"));
        let mut ch = GroupChannel {
            hash: [7],
            secret: [9; 32],
        };
        assert!(!format!("{ch:?}").contains("secret: ["));
        ch.zeroize();
        assert_eq!((ch.hash, ch.secret), ([0], [0; 32]));
    }
}

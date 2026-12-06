//! The envelope layer: every peer, anonymous and channel payload is sealed and opened here.
//!
//! An [`Envelope`] names the scheme that protects one payload. [`Envelope::V1`] is MeshCore's
//! `MAC(2) ‖ AES-128-ECB` from [`crate::crypto`]. Sealing with V1 is exactly [`encrypt_then_mac`]
//! and opening a V1 blob is exactly [`mac_then_decrypt`], so the bytes on air do not change. The
//! `crypto` functions stay public for callers that need the raw cipher (the KISS modem,
//! damaged-packet recovery).
//!
//! With the experimental `crypto-v2` feature there is a second scheme, `Envelope::V2Siv`:
//! FluxCore's AES-128-SIV envelope (RFC 5297), which authenticates the associated data and
//! returns the exact plaintext length. Its lengths never fall in the V1 class.
//!
//! The API is shaped so that a later authenticated scheme fits without another breaking change:
//!
//! - [`seal`] and [`open`] take a [`KeyCtx`] (the secret, the kind of key and optional
//!   per-peer state) and a list of associated-data slices. V1 ignores both the state and the
//!   associated data.
//! - [`open`] never changes state. A caller that accepts the result calls [`commit`] afterwards,
//!   after its own checks, so a refused or replayed packet leaves no trace.
//! - [`seal`] can fail ([`SealError`]), and [`open`] tells an impossible length or a failed tag
//!   of another scheme apart from a failed V1 MAC ([`OpenError::counts_as_mac_failure`]).
//! - A received blob's scheme is decided by its length alone ([`classify`]): a V1 blob is always
//!   `2 + 16k` bytes with `k >= 1`.
//!
//! [`encrypt_then_mac`]: crate::crypto::encrypt_then_mac
//! [`mac_then_decrypt`]: crate::crypto::mac_then_decrypt

use core::fmt;

use crate::consts::{CIPHER_BLOCK_SIZE, CIPHER_MAC_SIZE};
use crate::crypto::{encrypt_then_mac, mac_then_decrypt};

#[cfg(feature = "crypto-v2")]
mod siv;

/// The most a `V2Siv` envelope adds to its plaintext (tag and pad byte), FluxCore's
/// `CryptoV2::OVERHEAD_MAX`. FluxCore sends v2 only if the payload fits with this much.
#[cfg(feature = "crypto-v2")]
pub(crate) const V2_SIV_OVERHEAD_MAX: usize = siv::OVERHEAD_MAX;

/// The scheme that protects one sealed payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Envelope {
    /// MeshCore's cipher: a 2-byte truncated HMAC-SHA256 and AES-128-ECB with zero padding.
    V1,
    /// FluxCore's crypto v2: AES-128-SIV (RFC 5297) with a 16-byte tag in front, keyed by
    /// HKDF-SHA256 of the secret, over the associated data. Experimental (`crypto-v2` feature).
    ///
    /// There is no nonce: the same plaintext, key and context always give the same envelope, so
    /// an observer can tell that two payloads are equal. A captured envelope verifies again when
    /// replayed, because nothing in it is fresh; freshness rests on the timestamps the
    /// application carries inside the plaintext. No direction is bound into the key or the
    /// associated data (see [`KeyRole`]).
    #[cfg(feature = "crypto-v2")]
    V2Siv,
    /// A stand-in for a second scheme, so tests can check that non-V1 values are refused. It
    /// seals like V1 and [`classify`] never returns it.
    #[cfg(test)]
    TestOnly,
}

/// Which envelope a node sends to a peer and which ones it accepts from it.
///
/// Only [`V2Only`](Self::V2Only) closes V1's weaknesses. [`V2`](Self::V2) still accepts V1, so
/// an attacker can send V1 payloads to a `V2` peer: they keep V1's 2^-16 forgery chance per try
/// (a 2-byte MAC) and carry no associated-data binding. `V2` upgrades what the node sends, not
/// what an attacker can get it to accept.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CryptoPolicy {
    /// Send V1; accept any scheme.
    #[default]
    Legacy = 0,
    /// Send the newer scheme; accept any scheme. Without the `crypto-v2` feature there is no
    /// newer scheme, so it sends V1.
    V2 = 1,
    /// Send the newer scheme; refuse V1. Without the `crypto-v2` feature there is no newer
    /// scheme, so it sends V1, which a peer with the same policy refuses.
    V2Only = 2,
}

impl CryptoPolicy {
    /// The policy stored as `b`, or `None` for an unknown value.
    pub const fn from_u8(b: u8) -> Option<Self> {
        match b {
            0 => Some(Self::Legacy),
            1 => Some(Self::V2),
            2 => Some(Self::V2Only),
            _ => None,
        }
    }

    /// The stored form of this policy (the inverse of [`from_u8`](Self::from_u8)).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The envelope to seal with: `V2Siv` for `V2` and `V2Only` with the `crypto-v2` feature,
    /// V1 otherwise.
    pub const fn send_envelope(self) -> Envelope {
        match self {
            Self::Legacy => Envelope::V1,
            #[cfg(feature = "crypto-v2")]
            Self::V2 | Self::V2Only => Envelope::V2Siv,
            #[cfg(not(feature = "crypto-v2"))]
            Self::V2 | Self::V2Only => Envelope::V1,
        }
    }

    /// Whether a payload that opened under `env` is accepted. Only `V2Only` refuses V1.
    pub fn accepts(self, env: Envelope) -> bool {
        match self {
            Self::Legacy | Self::V2 => true,
            Self::V2Only => env != Envelope::V1,
        }
    }

    /// The policy to move to after a verified payload under `env`, or `None` to stay. Only a
    /// legacy peer moves, to `V2`, and only on a `V2Siv` payload (`crypto-v2` feature); without
    /// the feature this is always `None`. Nothing moves a policy down.
    pub const fn upgraded(self, env: Envelope) -> Option<Self> {
        match (self, env) {
            #[cfg(feature = "crypto-v2")]
            (Self::Legacy, Envelope::V2Siv) => Some(Self::V2),
            _ => None,
        }
    }
}

/// What a key is used for. The direction is implied by the call: [`seal`] sends, [`open`]
/// receives.
///
/// No direction is bound into the key or the associated data (FluxCore binds none). A payload
/// reflected back to its sender, or between two peers whose 1-byte hashes collide, therefore
/// still verifies; that is an accepted residual, not something a scheme can rely on the role
/// to prevent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRole {
    /// The ECDH secret shared with a contact (TXT_MSG, REQ, RESPONSE, PATH).
    Peer,
    /// The ECDH secret with an ephemeral or unknown sender (ANON_REQ).
    Anon,
    /// A channel's pre-shared secret (GRP_TXT, GRP_DATA).
    Channel,
}

/// Per-peer state a scheme keeps between packets. V1 keeps none, so this has no fields yet.
///
/// Key material and counters must never be `Clone` (a copy forks a counter and reuses a nonce),
/// never `Debug`-printed (the `Debug` below is redacted and stays so) and never compared with a
/// non-constant-time `==`. So `Clone` and `PartialEq` are deliberately not derived.
#[derive(Default)]
#[non_exhaustive]
pub struct EnvelopeState {}

impl fmt::Debug for EnvelopeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redacted: a scheme's fields must not be printed.
        f.debug_struct("EnvelopeState").finish_non_exhaustive()
    }
}

/// The key material for one seal or open: the 32-byte secret, its [`KeyRole`] and optional
/// per-peer [`EnvelopeState`].
///
/// `Debug` does not print the secret.
pub struct KeyCtx<'a> {
    secret: &'a [u8; 32],
    role: KeyRole,
    state: Option<&'a mut EnvelopeState>,
}

impl<'a> KeyCtx<'a> {
    /// A key without per-peer state.
    pub const fn new(secret: &'a [u8; 32], role: KeyRole) -> Self {
        Self {
            secret,
            role,
            state: None,
        }
    }

    /// The same key with per-peer state attached.
    #[must_use]
    pub fn with_state(self, state: &'a mut EnvelopeState) -> Self {
        Self {
            state: Some(state),
            ..self
        }
    }

    /// The secret.
    pub const fn secret(&self) -> &[u8; 32] {
        self.secret
    }

    /// What the key is used for.
    pub const fn role(&self) -> KeyRole {
        self.role
    }

    /// The per-peer state, if any.
    pub fn state(&self) -> Option<&EnvelopeState> {
        self.state.as_deref()
    }
}

impl fmt::Debug for KeyCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The secret is not printed.
        f.debug_struct("KeyCtx")
            .field("role", &self.role)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Why [`seal`] wrote nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealError {
    /// `dest` is shorter than [`sealed_len`] of the plaintext.
    DestTooShort,
    /// The scheme cannot seal an empty plaintext (`V2Siv`).
    #[cfg(feature = "crypto-v2")]
    EmptyPlaintext,
    /// The associated data is longer than the scheme allows (`V2Siv`: 40 bytes).
    #[cfg(feature = "crypto-v2")]
    AdTooLong,
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DestTooShort => f.write_str("destination buffer too short"),
            #[cfg(feature = "crypto-v2")]
            Self::EmptyPlaintext => f.write_str("empty plaintext"),
            #[cfg(feature = "crypto-v2")]
            Self::AdTooLong => f.write_str("associated data too long"),
        }
    }
}

impl core::error::Error for SealError {}

/// Why [`open`] produced no plaintext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// No scheme produces a blob of this length.
    BadLength,
    /// `dest` is shorter than the plaintext would be.
    DestTooShort,
    /// The length fits this scheme, but its MAC or tag did not verify.
    AuthFailed(Envelope),
    /// The associated data is longer than the scheme allows (`V2Siv`: 40 bytes). A caller bug,
    /// not something a received packet can cause.
    #[cfg(feature = "crypto-v2")]
    AdTooLong,
}

impl OpenError {
    /// Whether this failure counts toward the per-source MAC-failure budget
    /// (`MacFailThrottle`).
    ///
    /// Every V1 failure counts, including a length no scheme produces, as ZephCore counts every
    /// datagram no peer key opens (so [`OpenError::BadLength`] counts: parity for V1). A failed
    /// tag of another scheme does not: the budget guards the 16-bit V1 MAC against search. Nor
    /// does `OpenError::AdTooLong` (`crypto-v2`), a local error.
    ///
    /// A future scheme must make [`classify`] claim its own lengths, so that its tag failures
    /// arrive as [`OpenError::AuthFailed`] with its envelope (which does not count) and not as
    /// `BadLength` (which does).
    #[inline]
    pub fn counts_as_mac_failure(self) -> bool {
        match self {
            Self::BadLength | Self::DestTooShort => true,
            Self::AuthFailed(env) => env == Envelope::V1,
            #[cfg(feature = "crypto-v2")]
            Self::AdTooLong => false,
        }
    }
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadLength => f.write_str("no envelope has this length"),
            Self::DestTooShort => f.write_str("destination buffer too short"),
            Self::AuthFailed(env) => write!(f, "{env:?} authentication failed"),
            #[cfg(feature = "crypto-v2")]
            Self::AdTooLong => f.write_str("associated data too long"),
        }
    }
}

impl core::error::Error for OpenError {}

/// A payload that [`open`] verified and decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Opened {
    /// Plaintext bytes written to `dest`. For V1 this is the padded length (the zero padding
    /// up to a multiple of 16 is included), as `mac_then_decrypt` returns. For `V2Siv` it is
    /// the exact length that was sealed, which may be under 16 bytes.
    pub len: usize,
    /// The scheme the payload was sealed with.
    pub env: Envelope,
}

/// The number of bytes [`seal`] writes for `plain_len` bytes of plaintext under `env`.
///
/// For V1 this is `2 + 16 * ceil(plain_len / 16)`. For `V2Siv` it is `16 + plain_len`, plus one
/// pad byte when that sum is 2 mod 16; `V2Siv` refuses to seal an empty plaintext, so its 16
/// for `plain_len == 0` is never written. The result saturates at `usize::MAX`, so a comparison
/// against a buffer size stays correct for any input.
#[inline]
pub const fn sealed_len(env: Envelope, plain_len: usize) -> usize {
    match env {
        Envelope::V1 => v1_sealed_len(plain_len),
        #[cfg(feature = "crypto-v2")]
        Envelope::V2Siv => siv::sealed_len(plain_len),
        #[cfg(test)]
        Envelope::TestOnly => v1_sealed_len(plain_len),
    }
}

const fn v1_sealed_len(plain_len: usize) -> usize {
    plain_len
        .div_ceil(CIPHER_BLOCK_SIZE)
        .saturating_mul(CIPHER_BLOCK_SIZE)
        .saturating_add(CIPHER_MAC_SIZE)
}

/// Seals `src` under `env` into `dest` and returns the length written, [`sealed_len`] bytes.
///
/// `ad` is the associated data: the cleartext context the payload belongs to (payload type,
/// hashes, sender key). A scheme concatenates the slices into ONE associated-data string; the
/// split into slices carries no meaning. FluxCore v2 uses S2V with `AD[0]` = the label
/// `"MeshCore AEAD v2"`, which the scheme adds itself, and `AD[1]` = the concatenated `ad`
/// (type‖dest‖src, type‖dest‖pub32 or type‖chan, see the layouts in `mesh`). V1 ignores it
/// and `key`'s state; its output is exactly
/// [`encrypt_then_mac`] of `src`. `key` is `&mut` so that a
/// scheme with a counter can advance it; such a scheme must have its state persisted before the
/// sealed bytes are sent.
///
/// # Errors
///
/// Nothing is written on an error.
///
/// - [`SealError::DestTooShort`] if `dest` is shorter than [`sealed_len`].
/// - `V2Siv` only: `SealError::EmptyPlaintext` for an empty `src`, `SealError::AdTooLong` if
///   the concatenated `ad` is over 40 bytes.
// Always inlined, like `open`: only the dispatch, the cipher stays out of line.
#[inline(always)]
pub fn seal(
    env: Envelope,
    key: &mut KeyCtx<'_>,
    ad: &[&[u8]],
    dest: &mut [u8],
    src: &[u8],
) -> Result<usize, SealError> {
    let _ = ad; // V1 authenticates the ciphertext only.
    match env {
        Envelope::V1 => seal_v1(key, dest, src),
        #[cfg(feature = "crypto-v2")]
        Envelope::V2Siv => siv::seal(key.secret, ad, dest, src),
        #[cfg(test)]
        Envelope::TestOnly => seal_v1(key, dest, src),
    }
}

#[inline(always)]
fn seal_v1(key: &KeyCtx<'_>, dest: &mut [u8], src: &[u8]) -> Result<usize, SealError> {
    match encrypt_then_mac(key.secret, dest, src) {
        0 => Err(SealError::DestTooShort),
        n => Ok(n),
    }
}

/// The scheme a sealed blob of `sealed_len` bytes must be, or `None` if no scheme produces
/// that length.
///
/// V1 blobs are `2 + 16k` bytes with `k >= 1`. A 2-byte blob (a MAC over no ciphertext) is
/// refused, as `mac_then_decrypt` refuses it. With the `crypto-v2` feature every other length
/// from 17 to 184 bytes is `V2Siv`: its envelopes are a 16-byte tag and at least one byte, never
/// 2 mod 16 long (a pad byte avoids it), and never over the 184-byte packet payload.
#[inline]
pub const fn classify(sealed_len: usize) -> Option<Envelope> {
    if sealed_len > CIPHER_MAC_SIZE
        && (sealed_len - CIPHER_MAC_SIZE).is_multiple_of(CIPHER_BLOCK_SIZE)
    {
        return Some(Envelope::V1);
    }
    #[cfg(feature = "crypto-v2")]
    if siv::is_envelope_len(sealed_len) {
        return Some(Envelope::V2Siv);
    }
    None
}

/// Classifies `src` by length, verifies it (in constant time) and decrypts it into `dest`.
///
/// `ad` must be the same associated data the sender sealed with. A scheme concatenates the
/// slices into ONE associated-data string (FluxCore v2: S2V with `AD[0]` = the label
/// `"MeshCore AEAD v2"` added inside the scheme, `AD[1]` = the concatenated `ad`); V1 ignores it.
/// `open` never
/// changes `key`'s state: call [`commit`] once the payload is accepted. For V1 the result is
/// exactly [`mac_then_decrypt`]: the same plaintext and the
/// same padded length, and an error exactly where it returns `None`.
///
/// `V2Siv` returns the exact plaintext length, writes nothing to `dest` on an error, and
/// accepts a final `0x00` pad byte only where the sender adds one (see [`sealed_len`]).
///
/// # Errors
///
/// - [`OpenError::BadLength`] if [`classify`] knows no scheme of this length.
/// - [`OpenError::DestTooShort`] if `dest` cannot hold the plaintext.
/// - [`OpenError::AuthFailed`] if the MAC or tag does not verify; for V1 `dest` may then hold
///   nothing useful.
/// - `V2Siv` only: `OpenError::AdTooLong` if the concatenated `ad` is over 40 bytes.
// Always inlined: this is only the dispatch over schemes, the cipher work stays in the shared
// out-of-line functions of `crypto`. Inlined, an unused associated data list and the result
// variants a caller treats alike cost nothing at the call site.
#[inline(always)]
pub fn open(
    key: &KeyCtx<'_>,
    ad: &[&[u8]],
    dest: &mut [u8],
    src: &[u8],
) -> Result<Opened, OpenError> {
    let _ = ad; // V1 authenticates the ciphertext only.
    #[cfg(feature = "crypto-v2")]
    if siv::is_envelope_len(src.len()) {
        return siv::open(key.secret, ad, dest, src).map(|len| Opened {
            len,
            env: Envelope::V2Siv,
        });
    }
    // Every other length is V1 or no scheme, and `mac_then_decrypt` itself refuses every length
    // `classify` does not give V1. So the blob goes straight to it, and the length is classified
    // only to tell the failures apart. A caller that treats them alike then pays nothing for that.
    match mac_then_decrypt(key.secret, dest, src) {
        Some(len) => Ok(Opened {
            len,
            env: Envelope::V1,
        }),
        None => Err(match classify(src.len()) {
            Some(Envelope::V1) if dest.len() < src.len() - CIPHER_MAC_SIZE => {
                OpenError::DestTooShort
            }
            Some(env) => OpenError::AuthFailed(env),
            None => OpenError::BadLength,
        }),
    }
}

/// Applies the state change of an accepted payload to `key`'s state.
///
/// Call it after the receiver has accepted `opened` (the envelope policy and any freshness
/// check passed). V1 keeps no state, so for V1 this does nothing.
///
/// It may only change scheme state that does not depend on replay. The policy auto-upgrade
/// ([`CryptoPolicy::upgraded`]) must not hang off `commit` or `accept_envelope`:
/// it belongs in the chat layer, after the application timestamp check, so a replayed packet
/// cannot raise the policy.
///
/// A stateful (counter) scheme needs, beyond this: replay rejection inside [`open`] without
/// mutating state; a `commit` after every refusing check, not only on acceptance; its state
/// persisted before the next transmission; and a rollback of the counters after a restore from
/// backup, so no counter value is reused.
#[inline]
pub fn commit(key: &mut KeyCtx<'_>, opened: &Opened) {
    match opened.env {
        Envelope::V1 => {}
        #[cfg(feature = "crypto-v2")]
        Envelope::V2Siv => {}
        #[cfg(test)]
        Envelope::TestOnly => {}
    }
    let _ = key;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::MAX_PACKET_PAYLOAD;

    const SECRET: [u8; 32] = [0x5A; 32];

    fn plain(n: usize) -> [u8; MAX_PACKET_PAYLOAD] {
        let mut p = [0u8; MAX_PACKET_PAYLOAD];
        for (i, b) in p.iter_mut().take(n).enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(1);
        }
        p
    }

    /// The V2 class of a length: 17..=184 and not 2 mod 16, only with the feature.
    fn v2_class(len: usize) -> Option<Envelope> {
        #[cfg(feature = "crypto-v2")]
        if len > 16 && len % 16 != 2 && len <= MAX_PACKET_PAYLOAD {
            return Some(Envelope::V2Siv);
        }
        let _ = len;
        None
    }

    #[test]
    fn classify_every_length_up_to_max_payload() {
        for len in 0..=MAX_PACKET_PAYLOAD + 40 {
            let want = (len > 2 && (len - 2) % 16 == 0)
                .then_some(Envelope::V1)
                .or_else(|| v2_class(len));
            assert_eq!(classify(len), want, "len {len}");
        }
        // The V1 lengths in range, spelled out.
        let v1: std::vec::Vec<usize> = (0..=MAX_PACKET_PAYLOAD)
            .filter(|&l| classify(l) == Some(Envelope::V1))
            .collect();
        assert_eq!(v1, [18, 34, 50, 66, 82, 98, 114, 130, 146, 162, 178]);
        // Nothing classifies 0..=16 except never; the V1 class is never V2.
        for len in 0..=16 {
            assert_eq!(classify(len), None, "len {len}");
        }
    }

    #[test]
    fn classify_large_lengths_do_not_overflow() {
        assert_eq!(classify(usize::MAX), None); // usize::MAX - 2 is odd
        assert_eq!(classify(2 + 16 * 1000), Some(Envelope::V1));
    }

    #[test]
    fn sealed_len_matches_encrypt_then_mac_and_saturates() {
        let p = plain(MAX_PACKET_PAYLOAD);
        for n in 0..=MAX_PACKET_PAYLOAD - 18 {
            let mut out = [0u8; MAX_PACKET_PAYLOAD + 16];
            let written = encrypt_then_mac(&SECRET, &mut out, &p[..n]);
            assert_eq!(sealed_len(Envelope::V1, n), written, "n {n}");
        }
        assert_eq!(sealed_len(Envelope::V1, 0), 2);
        assert_eq!(sealed_len(Envelope::V1, 1), 18);
        assert_eq!(sealed_len(Envelope::V1, 16), 18);
        assert_eq!(sealed_len(Envelope::V1, 17), 34);
        assert_eq!(sealed_len(Envelope::V1, usize::MAX), usize::MAX);
        assert_eq!(sealed_len(Envelope::V1, usize::MAX - 5), usize::MAX);
    }

    #[test]
    fn seal_v1_is_encrypt_then_mac_and_ignores_ad_and_state() {
        let p = plain(MAX_PACKET_PAYLOAD);
        let mut state = EnvelopeState::default();
        for n in 0..=160 {
            let mut want = [0u8; MAX_PACKET_PAYLOAD];
            let wn = encrypt_then_mac(&SECRET, &mut want, &p[..n]);

            let mut got = [0u8; MAX_PACKET_PAYLOAD];
            let mut key = KeyCtx::new(&SECRET, KeyRole::Peer);
            let gn = seal(Envelope::V1, &mut key, &[], &mut got, &p[..n]).unwrap();
            assert_eq!((gn, &got[..gn]), (wn, &want[..wn]));

            let mut got2 = [0u8; MAX_PACKET_PAYLOAD];
            let mut key = KeyCtx::new(&SECRET, KeyRole::Channel).with_state(&mut state);
            let ad: [&[u8]; 3] = [&[2], &[0x11], &[0x22]];
            let gn2 = seal(Envelope::V1, &mut key, &ad, &mut got2, &p[..n]).unwrap();
            assert_eq!(&got2[..gn2], &want[..wn]);
        }
    }

    #[test]
    fn seal_refuses_short_dest_and_writes_nothing() {
        let mut key = KeyCtx::new(&SECRET, KeyRole::Peer);
        let mut dest = [0xEEu8; 33];
        assert_eq!(
            seal(Envelope::V1, &mut key, &[], &mut dest, &[1u8; 17]),
            Err(SealError::DestTooShort)
        );
        assert_eq!(dest, [0xEE; 33]);
        let mut exact = [0u8; 34];
        assert_eq!(
            seal(Envelope::V1, &mut key, &[], &mut exact, &[1u8; 17]),
            Ok(34)
        );
        let mut tiny = [0u8; 1];
        assert_eq!(
            seal(Envelope::V1, &mut key, &[], &mut tiny, &[]),
            Err(SealError::DestTooShort)
        );
    }

    #[test]
    fn open_matches_mac_then_decrypt_for_every_length() {
        let key = KeyCtx::new(&SECRET, KeyRole::Peer);
        let p = plain(MAX_PACKET_PAYLOAD);
        for len in 0..=MAX_PACKET_PAYLOAD {
            // A forged blob of this length.
            let src = plain(len);
            let mut a = [0u8; MAX_PACKET_PAYLOAD];
            let mut b = [0u8; MAX_PACKET_PAYLOAD];
            let want = mac_then_decrypt(&SECRET, &mut a, &src[..len]);
            let got = open(&key, &[], &mut b, &src[..len]);
            match got {
                Err(OpenError::BadLength) => assert!(classify(len).is_none()),
                Err(OpenError::AuthFailed(Envelope::V1)) => {
                    assert_eq!(classify(len), Some(Envelope::V1));
                }
                // A forged 128-bit tag never verifies; nothing is written.
                #[cfg(feature = "crypto-v2")]
                Err(OpenError::AuthFailed(Envelope::V2Siv)) => {
                    assert_eq!(classify(len), Some(Envelope::V2Siv));
                    assert_eq!(b, [0u8; MAX_PACKET_PAYLOAD], "len {len}");
                    assert_eq!(want, None, "len {len}");
                    continue;
                }
                Ok(_) => {} // a forged MAC can match by chance
                Err(e) => panic!("len {len}: {e:?}"),
            }
            assert_eq!(got.ok().map(|o| o.len), want, "forged len {len}");
        }
        // An empty plaintext seals to a bare MAC, which neither side opens (checked above).
        for n in 1..=MAX_PACKET_PAYLOAD - 18 {
            let mut ct = [0u8; MAX_PACKET_PAYLOAD];
            let cn = encrypt_then_mac(&SECRET, &mut ct, &p[..n]);
            let mut a = [0u8; MAX_PACKET_PAYLOAD];
            let mut b = [0u8; MAX_PACKET_PAYLOAD];
            let want = mac_then_decrypt(&SECRET, &mut a, &ct[..cn]).unwrap();
            let got = open(&key, &[&[1], &[2]], &mut b, &ct[..cn]).unwrap();
            assert_eq!(
                got,
                Opened {
                    len: want,
                    env: Envelope::V1
                }
            );
            assert_eq!(a, b);
            assert_eq!(&b[..n], &p[..n]);
        }
    }

    #[test]
    fn open_reports_each_error() {
        let key = KeyCtx::new(&SECRET, KeyRole::Anon);
        let mut ct = [0u8; 64];
        let n = encrypt_then_mac(&SECRET, &mut ct, b"hello");
        assert_eq!(n, 18);

        let mut dest = [0u8; 16];
        assert_eq!(
            open(&key, &[], &mut dest, &ct[..17]),
            Err(v2_class(17).map_or(OpenError::BadLength, OpenError::AuthFailed))
        );
        assert_eq!(
            open(&key, &[], &mut dest, &ct[..16]),
            Err(OpenError::BadLength)
        );
        assert_eq!(open(&key, &[], &mut dest, &[]), Err(OpenError::BadLength));
        assert_eq!(
            open(&key, &[], &mut dest, &ct[..2]),
            Err(OpenError::BadLength)
        );

        let mut short = [0u8; 15];
        assert_eq!(
            open(&key, &[], &mut short, &ct[..n]),
            Err(OpenError::DestTooShort)
        );

        let mut bad = ct;
        bad[0] ^= 1;
        assert_eq!(
            open(&key, &[], &mut dest, &bad[..n]),
            Err(OpenError::AuthFailed(Envelope::V1))
        );
        let other = KeyCtx::new(&[0xA5; 32], KeyRole::Anon);
        assert_eq!(
            open(&other, &[], &mut dest, &ct[..n]),
            Err(OpenError::AuthFailed(Envelope::V1))
        );
        assert_eq!(open(&key, &[], &mut dest, &ct[..n]).map(|o| o.len), Ok(16));
        assert_eq!(&dest[..5], b"hello");
    }

    #[test]
    fn mac_failure_budget_counts_v1_only() {
        assert!(OpenError::BadLength.counts_as_mac_failure());
        assert!(OpenError::DestTooShort.counts_as_mac_failure());
        assert!(OpenError::AuthFailed(Envelope::V1).counts_as_mac_failure());
        assert!(!OpenError::AuthFailed(Envelope::TestOnly).counts_as_mac_failure());
        #[cfg(feature = "crypto-v2")]
        {
            assert!(!OpenError::AuthFailed(Envelope::V2Siv).counts_as_mac_failure());
            assert!(!OpenError::AdTooLong.counts_as_mac_failure());
        }
    }

    #[test]
    fn open_and_commit_leave_state_alone() {
        let mut state = EnvelopeState::default();
        let mut ct = [0u8; 64];
        let n = encrypt_then_mac(&SECRET, &mut ct, b"x");
        let mut key = KeyCtx::new(&SECRET, KeyRole::Peer).with_state(&mut state);
        let mut dest = [0u8; 64];
        let o = open(&key, &[], &mut dest, &ct[..n]).unwrap();
        commit(&mut key, &o);
        assert!(key.state().is_some());
        assert_eq!(key.role(), KeyRole::Peer);
        assert_eq!(key.secret(), &SECRET);
    }

    #[test]
    fn key_ctx_debug_hides_the_secret() {
        let key = KeyCtx::new(&[0xAB; 32], KeyRole::Channel);
        let s = std::format!("{key:?}");
        assert!(s.contains("Channel"));
        assert!(!s.contains("171"), "{s}");
    }

    #[test]
    fn policy_from_u8_round_trips_and_rejects_unknown() {
        for b in 0..=u8::MAX {
            match CryptoPolicy::from_u8(b) {
                Some(p) => {
                    assert!(b <= 2);
                    assert_eq!(p.as_u8(), b);
                }
                None => assert!(b > 2),
            }
        }
        assert_eq!(CryptoPolicy::from_u8(0), Some(CryptoPolicy::Legacy));
        assert_eq!(CryptoPolicy::from_u8(1), Some(CryptoPolicy::V2));
        assert_eq!(CryptoPolicy::from_u8(2), Some(CryptoPolicy::V2Only));
        assert_eq!(CryptoPolicy::default(), CryptoPolicy::Legacy);
    }

    #[test]
    fn policy_tables() {
        use CryptoPolicy::*;
        let all = [Legacy, V2, V2Only];
        // (policy, accepts V1, accepts another scheme)
        let accepts = [
            (Legacy, true, true),
            (V2, true, true),
            (V2Only, false, true),
        ];
        for (p, v1, other) in accepts {
            assert_eq!(p.accepts(Envelope::V1), v1, "{p:?} V1");
            assert_eq!(p.accepts(Envelope::TestOnly), other, "{p:?} other");
        }
        for p in all {
            assert_eq!(p.upgraded(Envelope::V1), None);
            assert_eq!(p.upgraded(Envelope::TestOnly), None);
        }
        assert_eq!(Legacy.send_envelope(), Envelope::V1);
        #[cfg(not(feature = "crypto-v2"))]
        for p in all {
            // No other scheme exists to send or to upgrade to.
            assert_eq!(p.send_envelope(), Envelope::V1);
        }
        #[cfg(feature = "crypto-v2")]
        {
            assert_eq!(V2.send_envelope(), Envelope::V2Siv);
            assert_eq!(V2Only.send_envelope(), Envelope::V2Siv);
            for p in all {
                assert!(p.accepts(Envelope::V2Siv), "{p:?}");
            }
            // Only legacy moves, and only up to V2.
            assert_eq!(Legacy.upgraded(Envelope::V2Siv), Some(V2));
            assert_eq!(V2.upgraded(Envelope::V2Siv), None);
            assert_eq!(V2Only.upgraded(Envelope::V2Siv), None);
        }
    }

    /// V2 through the envelope API: exact lengths, the pad, the associated data, every error,
    /// and that a V1 length is never opened as V2 nor a V2 length as V1.
    #[cfg(feature = "crypto-v2")]
    #[test]
    fn v2_seal_open_round_trip_and_errors() {
        let p = plain(MAX_PACKET_PAYLOAD);
        let ad: [&[u8]; 3] = [&[2], &[0x11], &[0x22]];
        for n in 1..=MAX_PACKET_PAYLOAD - 16 {
            let mut key = KeyCtx::new(&SECRET, KeyRole::Peer);
            let mut out = [0u8; MAX_PACKET_PAYLOAD + 1];
            let sn = seal(Envelope::V2Siv, &mut key, &ad, &mut out, &p[..n]).unwrap();
            assert_eq!(sn, sealed_len(Envelope::V2Siv, n), "n {n}");
            assert_eq!(sn, 16 + n + usize::from(n % 16 == 2), "n {n}");
            assert_ne!(classify(sn), Some(Envelope::V1), "n {n}");
            let mut back = [0xEEu8; MAX_PACKET_PAYLOAD];
            let got = open(&key, &ad, &mut back, &out[..sn]);
            if sn > MAX_PACKET_PAYLOAD {
                assert_eq!(got, Err(OpenError::BadLength), "n {n}");
                continue;
            }
            let o = got.unwrap();
            assert_eq!(
                o,
                Opened {
                    len: n,
                    env: Envelope::V2Siv
                },
                "n {n}"
            );
            assert_eq!(&back[..n], &p[..n], "n {n}");
            assert!(back[n..].iter().all(|&b| b == 0xEE), "n {n}");
            // Other associated data, or the same bytes split differently: the split is free,
            // the content is not.
            let mut x = [0u8; MAX_PACKET_PAYLOAD];
            let joined: [&[u8]; 1] = [&[2, 0x11, 0x22]];
            assert!(open(&key, &joined, &mut x, &out[..sn]).is_ok(), "n {n}");
            let other: [&[u8]; 3] = [&[3], &[0x11], &[0x22]];
            assert_eq!(
                open(&key, &other, &mut x, &out[..sn]),
                Err(OpenError::AuthFailed(Envelope::V2Siv)),
                "n {n}"
            );
        }
        let mut key = KeyCtx::new(&SECRET, KeyRole::Peer);
        let mut out = [0xEEu8; 40];
        assert_eq!(
            seal(Envelope::V2Siv, &mut key, &ad, &mut out, &[]),
            Err(SealError::EmptyPlaintext)
        );
        assert_eq!(
            seal(Envelope::V2Siv, &mut key, &[&[0; 41]], &mut out, b"x"),
            Err(SealError::AdTooLong)
        );
        assert_eq!(
            seal(Envelope::V2Siv, &mut key, &ad, &mut out[..18], b"xy"),
            Err(SealError::DestTooShort)
        );
        assert_eq!(out, [0xEE; 40]);
        let n = seal(Envelope::V2Siv, &mut key, &ad, &mut out, b"xy").unwrap();
        assert_eq!((n, out[18]), (19, 0)); // 18 would be V1: padded
        let mut d = [0u8; 8];
        assert_eq!(
            open(&key, &[&[0; 41]], &mut d, &out[..n]),
            Err(OpenError::AdTooLong)
        );
        assert_eq!(
            open(&key, &ad, &mut d[..1], &out[..n]),
            Err(OpenError::DestTooShort)
        );
        assert_eq!(d, [0; 8]);
        // Without its pad the envelope is in the V1 class, and V1 refuses it.
        let mut d16 = [0u8; 16];
        assert_eq!(
            open(&key, &ad, &mut d16, &out[..18]),
            Err(OpenError::AuthFailed(Envelope::V1))
        );
        assert_eq!(open(&key, &ad, &mut d, &out[..n]).map(|o| o.len), Ok(2));
        assert_eq!(&d[..2], b"xy");
    }
}

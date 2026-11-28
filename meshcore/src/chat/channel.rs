//! `ChannelDetails` (upstream `helpers/ChannelDetails.h`) and the channel key rules of
//! `BaseChatMesh::addChannel` / `setChannel`.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::base64;
use crate::identity::GroupChannel;
use crate::txt::strncpy;

/// A group channel and its name. The secret is zeroized on drop and redacted in `Debug`.
#[derive(Clone, Debug, Default)]
pub struct ChannelDetails {
    /// Hash and secret.
    pub channel: GroupChannel,
    /// Channel name, NUL-terminated within 32 bytes.
    pub name: [u8; 32],
}

impl ChannelDetails {
    /// An empty slot, all zero (the `const` form of [`Default`]).
    pub const BLANK: Self = Self {
        channel: GroupChannel::BLANK,
        name: [0; 32],
    };

    /// A channel from a raw PSK of 16 or 32 bytes (zero-padded to 32), `None` for another
    /// length. The hash is the first byte of SHA-256 of the PSK. `name` is a C string, cut to 31
    /// bytes.
    pub fn from_psk(name: &[u8], psk: &[u8]) -> Option<Self> {
        if psk.len() != 16 && psk.len() != 32 {
            return None;
        }
        let mut d = Self::default();
        d.channel.secret[..psk.len()].copy_from_slice(psk);
        d.channel.hash[0] = Sha256::digest(psk)[0];
        strncpy(&mut d.name, name);
        Some(d)
    }

    /// As [`from_psk`](Self::from_psk), with the PSK as base64 decoded like upstream's
    /// `base64.hpp` (see [`base64`]): `None` unless it decodes to 16 or 32 bytes.
    pub fn from_psk_base64(name: &[u8], psk_base64: &[u8]) -> Option<Self> {
        let mut psk = Zeroizing::new([0u8; 32]);
        // A longer decode (upstream overflows its 32-byte secret) is an error here.
        let n = base64::decode(psk_base64, &mut psk[..]).ok()?;
        Self::from_psk(name, &psk[..n])
    }

    /// Hash of a stored secret (`setChannel`): SHA-256 over the first 16 bytes if the upper half
    /// is all zero (a 128-bit key), else over all 32.
    pub fn hash_for_secret(secret: &[u8; 32]) -> u8 {
        let n = if secret[16..].iter().all(|&b| b == 0) {
            16
        } else {
            32
        };
        Sha256::digest(&secret[..n])[0]
    }

    /// Whether this slot is unconfigured: an all-zero secret (ZephCore `isChannelSlotEmpty`).
    pub fn is_empty_slot(&self) -> bool {
        self.channel.secret.iter().all(|&b| b == 0)
    }

    /// The name up to its NUL.
    pub fn name_bytes(&self) -> &[u8] {
        crate::txt::c_str(&self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC_PSK: &[u8] = b"izOH6cXN6mrJ5e26oRXNcg==";

    #[test]
    fn public_channel_hash() {
        let c = ChannelDetails::from_psk_base64(b"Public", PUBLIC_PSK).unwrap();
        assert_eq!(c.channel.hash, [0x11]);
        assert_eq!(c.channel.secret[..4], [0x8b, 0x33, 0x87, 0xe9]);
        assert_eq!(c.channel.secret[16..], [0; 16]);
        assert_eq!(c.name_bytes(), b"Public");
        assert_eq!(ChannelDetails::hash_for_secret(&c.channel.secret), 0x11);
    }

    #[test]
    fn thirty_two_byte_psk() {
        let psk: [u8; 32] = core::array::from_fn(|i| i as u8);
        let c = ChannelDetails::from_psk(b"x", &psk).unwrap();
        assert_eq!(c.channel.hash, [0x63]); // SHA-256(00..1f)[0]
        assert_eq!(c.channel.secret, psk);
        let b64 = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let c2 = ChannelDetails::from_psk_base64(b"x", b64).unwrap();
        assert_eq!(c2.channel.secret, psk);
        assert_eq!(c2.channel.hash, [0x63]);
        assert_eq!(ChannelDetails::hash_for_secret(&psk), 0x63);
    }

    #[test]
    fn sixteen_zero_bytes_hash() {
        // The "null key" hash every empty slot carries after setChannel.
        assert_eq!(ChannelDetails::hash_for_secret(&[0; 32]), 0x37);
    }

    #[test]
    fn psk_edge_cases() {
        // wrong decoded lengths
        for len in [0usize, 1, 15, 17, 24, 31, 33, 64] {
            assert!(
                ChannelDetails::from_psk(b"n", &[7u8; 64][..len]).is_none(),
                "{len}"
            );
        }
        assert!(ChannelDetails::from_psk_base64(b"n", b"").is_none());
        assert!(ChannelDetails::from_psk_base64(b"n", b"AAAA").is_none()); // 3 bytes
        assert!(ChannelDetails::from_psk_base64(b"n", b"!!!!").is_none());
        // 33 decoded bytes: upstream overflows the 32-byte secret, this rejects
        let long = [b'A'; 44];
        assert!(ChannelDetails::from_psk_base64(b"n", &long).is_none());
        let very_long = [b'A'; 4000];
        assert!(ChannelDetails::from_psk_base64(b"n", &very_long).is_none());
        // lenient: missing padding and trailing junk are accepted like base64.hpp
        let a = ChannelDetails::from_psk_base64(b"n", b"izOH6cXN6mrJ5e26oRXNcg").unwrap();
        let b = ChannelDetails::from_psk_base64(b"n", b"izOH6cXN6mrJ5e26oRXNcg==junk").unwrap();
        assert_eq!(a.channel.secret, b.channel.secret);
        // 22 digits is exactly 16 bytes; 21 digits is 15
        assert!(ChannelDetails::from_psk_base64(b"n", b"izOH6cXN6mrJ5e26oRXNc").is_none());
    }

    #[test]
    fn name_is_cut_and_terminated() {
        let long = [b'n'; 40];
        let c = ChannelDetails::from_psk(&long, &[1; 16]).unwrap();
        assert_eq!(c.name_bytes().len(), 31);
        let c = ChannelDetails::from_psk(b"ab\0cd", &[1; 16]).unwrap();
        assert_eq!(c.name_bytes(), b"ab");
    }

    #[test]
    fn empty_slot_and_debug() {
        let d = ChannelDetails::default();
        assert!(d.is_empty_slot());
        let c = ChannelDetails::from_psk(b"n", &[9; 16]).unwrap();
        assert!(!c.is_empty_slot());
        let s = std::format!("{c:?}");
        assert!(s.contains("redacted") && !s.contains("secret: ["));
    }
}

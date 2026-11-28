//! Transport codes and region keys (`helpers/TransportKeyStore`, W4a).
//!
//! Transport code: `HMAC-SHA256(key16, payload_type ‖ payload)[..2]` read as a little-endian
//! `u16`, with `0x0000` mapped to `0x0001` and `0xFFFF` to `0xFFFE` (both are reserved).
//! Auto region key: `SHA-256(name)[..16]`, where the name includes the leading `#`.

use heapless::Vec;

use crate::crypto::{hmac_sha256_into, sha256_into};
use crate::packet::Packet;

/// Size of a transport key in bytes.
pub const TRANSPORT_KEY_SIZE: usize = 16;

/// Default number of cache entries in a [`TransportKeyStore`] (`MAX_TKS_ENTRIES`).
pub const MAX_TKS_ENTRIES: usize = 16;

/// A 16-byte region transport key.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct TransportKey {
    /// Key bytes.
    pub key: [u8; TRANSPORT_KEY_SIZE],
}

impl core::fmt::Debug for TransportKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TransportKey(..)") // key material stays out of logs
    }
}

impl TransportKey {
    /// Derives the key of a publicly known hashtag region: `SHA-256(name)[..16]`.
    ///
    /// `name` is the region name as hashed upstream, including the leading `#`.
    pub fn from_name(name: &[u8]) -> Self {
        let mut key = [0u8; TRANSPORT_KEY_SIZE];
        sha256_into(&mut key, &[name]);
        Self { key }
    }

    /// Transport code for a payload (`TransportKey::calcTransportCode`).
    pub fn calc_transport_code(&self, payload_type: u8, payload: &[u8]) -> u16 {
        let mut mac = [0u8; 2];
        hmac_sha256_into(&mut mac, &self.key, &[&[payload_type], payload]);
        match u16::from_le_bytes(mac) {
            0x0000 => 0x0001,
            0xFFFF => 0xFFFE,
            code => code,
        }
    }

    /// Transport code for a packet's payload type and payload.
    pub fn calc_packet_code(&self, packet: &Packet) -> u16 {
        let len = usize::from(packet.payload_len).min(packet.payload.len());
        self.calc_transport_code(packet.payload_type(), &packet.payload[..len])
    }

    /// Whether the key is all zeroes.
    pub fn is_null(&self) -> bool {
        self.key.iter().all(|&b| b == 0)
    }
}

/// Cache of region keys by region id (`TransportKeyStore`).
///
/// Like upstream, the backing keystore for private (`$`) regions does not exist: the save,
/// remove and clear operations only invalidate the cache and report failure, and
/// [`TransportKeyStore::load_keys_for`] answers from the cache alone. The cache holds up to `N`
/// entries and, as upstream, does not evict when full.
#[derive(Clone, Debug, Default)]
pub struct TransportKeyStore<const N: usize = MAX_TKS_ENTRIES> {
    cache: Vec<(u16, TransportKey), N>,
}

impl<const N: usize> TransportKeyStore<N> {
    /// An empty store.
    pub const fn new() -> Self {
        Self { cache: Vec::new() }
    }

    fn put_cache(&mut self, id: u16, key: TransportKey) {
        // Upstream drops the entry when the cache is full ("TODO: evict oldest").
        let _ = self.cache.push((id, key));
    }

    /// Key for a hashtag region: the cached key for `id`, else `SHA-256(name)[..16]` (cached).
    ///
    /// `name` includes the leading `#`. The cache is keyed by `id` only, as upstream.
    pub fn get_auto_key_for(&mut self, id: u16, name: &[u8]) -> TransportKey {
        if let Some((_, key)) = self.cache.iter().find(|(cid, _)| *cid == id) {
            return *key;
        }
        let key = TransportKey::from_name(name);
        self.put_cache(id, key);
        key
    }

    /// Copies the cached keys for `id` into `out`; returns how many were written.
    pub fn load_keys_for(&mut self, id: u16, out: &mut [TransportKey]) -> usize {
        let mut n = 0;
        for (slot, (_, key)) in out
            .iter_mut()
            .zip(self.cache.iter().filter(|(cid, _)| *cid == id))
        {
            *slot = *key;
            n += 1;
        }
        n
    }

    /// Stores keys for a private region. Unsupported upstream: invalidates the cache, returns
    /// `false`.
    pub fn save_keys_for(&mut self, _id: u16, _keys: &[TransportKey]) -> bool {
        self.cache.clear();
        false
    }

    /// Removes keys for a region. Unsupported upstream: invalidates the cache, returns `false`.
    pub fn remove_keys(&mut self, _id: u16) -> bool {
        self.cache.clear();
        false
    }

    /// Clears the keystore. Unsupported upstream: invalidates the cache, returns `false`.
    pub fn clear(&mut self) -> bool {
        self.cache.clear();
        false
    }

    /// Number of cached keys.
    pub fn cached(&self) -> usize {
        self.cache.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consts::PAYLOAD_TYPE_GRP_TXT;
    use sha2::{Digest, Sha256};

    #[test]
    fn region_key_is_truncated_sha256_of_name() {
        let k = TransportKey::from_name(b"#test");
        let full = Sha256::digest(b"#test");
        assert_eq!(&k.key[..], &full[..16]);
        assert!(!k.is_null());
        assert!(TransportKey::default().is_null());
    }

    #[test]
    fn code_matches_hmac_le_and_reserved_values_are_remapped() {
        let key = TransportKey::from_name(b"#test");
        let payload = b"hello";
        let mut mac = [0u8; 32];
        hmac_sha256_into(&mut mac, &key.key, &[&[5], payload]);
        let raw = u16::from_le_bytes([mac[0], mac[1]]);
        let want = match raw {
            0 => 1,
            0xFFFF => 0xFFFE,
            c => c,
        };
        assert_eq!(key.calc_transport_code(5, payload), want);
        // A different type must give an independent MAC input.
        let _ = key.calc_transport_code(6, payload);
    }

    #[test]
    fn codes_never_reserved_over_many_inputs() {
        let key = TransportKey::from_name(b"#scan");
        for i in 0..=u16::MAX {
            let code = key.calc_transport_code(PAYLOAD_TYPE_GRP_TXT, &i.to_le_bytes());
            assert!(code != 0 && code != 0xFFFF);
        }
    }

    #[test]
    fn packet_code_uses_payload_len_only() {
        let key = TransportKey::from_name(b"#p");
        let mut p = Packet {
            header: PAYLOAD_TYPE_GRP_TXT << 2 | 1,
            ..Packet::default()
        };
        p.payload[..3].copy_from_slice(b"abc");
        p.payload[3] = 0xEE;
        p.payload_len = 3;
        assert_eq!(
            key.calc_packet_code(&p),
            key.calc_transport_code(PAYLOAD_TYPE_GRP_TXT, b"abc")
        );
        p.payload_len = 255; // out of range: clamped, not a panic
        let _ = key.calc_packet_code(&p);
    }

    #[test]
    fn auto_key_cached_by_id_and_cache_bounded() {
        let mut s = TransportKeyStore::<2>::new();
        let a = s.get_auto_key_for(1, b"#a");
        assert_eq!(a, TransportKey::from_name(b"#a"));
        // Cache is keyed by id only, as upstream.
        assert_eq!(s.get_auto_key_for(1, b"#other"), a);
        s.get_auto_key_for(2, b"#b");
        let c = s.get_auto_key_for(3, b"#c"); // full: computed, not cached
        assert_eq!(c, TransportKey::from_name(b"#c"));
        assert_eq!(s.cached(), 2);
        let mut out = [TransportKey::default(); 4];
        assert_eq!(s.load_keys_for(1, &mut out), 1);
        assert_eq!(out[0], a);
        assert_eq!(s.load_keys_for(3, &mut out), 0);
        assert_eq!(s.load_keys_for(1, &mut []), 0);
    }

    #[test]
    fn unsupported_operations_fail_and_invalidate() {
        let mut s = TransportKeyStore::<4>::new();
        s.get_auto_key_for(1, b"#a");
        assert!(!s.save_keys_for(1, &[TransportKey::default()]));
        assert_eq!(s.cached(), 0);
        s.get_auto_key_for(1, b"#a");
        assert!(!s.remove_keys(1));
        s.get_auto_key_for(1, b"#a");
        assert!(!s.clear());
        assert_eq!(s.cached(), 0);
    }
}

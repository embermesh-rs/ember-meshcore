//! The wire packet (`Packet.h`, `Packet.cpp`, with ZephCore's bounds fences).

use core::fmt;

use sha2::{Digest, Sha256};

use crate::consts::*;

/// Why [`Packet::read_from`] rejected a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Frame is shorter than its header, transport codes, or path need, or has no payload
    /// (`Packet.cpp:84,87,97,100` in ZephCore).
    TooShort,
    /// `path_len` has the reserved hash size or a path over [`MAX_PATH_SIZE`] bytes.
    BadPathLen,
    /// Payload would exceed [`MAX_PACKET_PAYLOAD`], or the frame exceeds [`MAX_TRANS_UNIT`].
    PayloadTooLong,
    /// Zero-length frame.
    Empty,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooShort => "frame too short",
            Self::BadPathLen => "invalid path length encoding",
            Self::PayloadTooLong => "payload too long",
            Self::Empty => "empty frame",
        })
    }
}

/// The fundamental transmission unit (`Packet.h:42-`).
#[derive(Clone, Debug)]
pub struct Packet {
    /// Route type, payload type and version bits.
    pub header: u8,
    /// Transport codes; only on the wire when [`Packet::has_transport_codes`].
    pub transport_codes: [u16; 2],
    /// Encoded: bits 6-7 are hash size minus one, bits 0-5 the hash count.
    pub path_len: u8,
    /// Path bytes; the first [`Packet::path_byte_len`] are meaningful.
    pub path: [u8; MAX_PATH_SIZE],
    /// Number of valid bytes in `payload`.
    pub payload_len: u8,
    /// Payload bytes.
    pub payload: [u8; MAX_PACKET_PAYLOAD],
    /// SNR of reception in quarter-dB units (`_snr`).
    pub snr_q4: i8,
}

/// Compares the meaningful bytes only: header, codes, `path_len`, the first
/// [`Packet::path_byte_len`] path bytes, the first `payload_len` payload bytes, and SNR.
/// Stale bytes past those lengths (which [`Packet::read_from`] leaves in place) are ignored.
impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        let pl = self.path_byte_len().min(MAX_PATH_SIZE);
        let ol = other.path_byte_len().min(MAX_PATH_SIZE);
        let n = usize::from(self.payload_len).min(MAX_PACKET_PAYLOAD);
        let on = usize::from(other.payload_len).min(MAX_PACKET_PAYLOAD);
        self.header == other.header
            && self.transport_codes == other.transport_codes
            && self.path_len == other.path_len
            && self.payload_len == other.payload_len
            && self.snr_q4 == other.snr_q4
            && self.path[..pl] == other.path[..ol]
            && self.payload[..n] == other.payload[..on]
    }
}

impl Eq for Packet {}

impl Default for Packet {
    fn default() -> Self {
        Self::new()
    }
}

impl Packet {
    /// An empty packet (`Packet::Packet`, `Packet.cpp:7`).
    pub const fn new() -> Self {
        Self {
            header: 0,
            transport_codes: [0; 2],
            path_len: 0,
            path: [0; MAX_PATH_SIZE],
            payload_len: 0,
            payload: [0; MAX_PACKET_PAYLOAD],
            snr_q4: 0,
        }
    }

    /// Route type, one of the `ROUTE_TYPE_*` values (`Packet.h:58`).
    pub fn route_type(&self) -> u8 {
        self.header & PH_ROUTE_MASK
    }

    /// Payload type, one of the `PAYLOAD_TYPE_*` values (`Packet.h:70`).
    pub fn payload_type(&self) -> u8 {
        (self.header >> PH_TYPE_SHIFT) & PH_TYPE_MASK
    }

    /// Payload version, one of the `PAYLOAD_VER_*` values (`Packet.h:75`).
    pub fn payload_ver(&self) -> u8 {
        (self.header >> PH_VER_SHIFT) & PH_VER_MASK
    }

    /// True for flood and transport-flood routes (`Packet.h:60`).
    pub fn is_route_flood(&self) -> bool {
        matches!(
            self.route_type(),
            ROUTE_TYPE_FLOOD | ROUTE_TYPE_TRANSPORT_FLOOD
        )
    }

    /// True for direct and transport-direct routes (`Packet.h:61`).
    pub fn is_route_direct(&self) -> bool {
        matches!(
            self.route_type(),
            ROUTE_TYPE_DIRECT | ROUTE_TYPE_TRANSPORT_DIRECT
        )
    }

    /// True when the wire format carries the two transport codes (`Packet.h:63`).
    pub fn has_transport_codes(&self) -> bool {
        matches!(
            self.route_type(),
            ROUTE_TYPE_TRANSPORT_FLOOD | ROUTE_TYPE_TRANSPORT_DIRECT
        )
    }

    /// Bytes per path hash, 1 to 4 (`Packet.h:79`).
    pub fn path_hash_size(&self) -> u8 {
        (self.path_len >> PATH_SIZE_SHIFT) + 1
    }

    /// Number of hashes in the path (`Packet.h:80`).
    pub fn path_hash_count(&self) -> u8 {
        self.path_len & PATH_COUNT_MASK
    }

    /// Path length in bytes (`Packet.h:81`).
    pub fn path_byte_len(&self) -> usize {
        usize::from(self.path_hash_count()) * usize::from(self.path_hash_size())
    }

    /// Whether an encoded `path_len` is acceptable (`Packet.cpp:13-18`).
    pub fn is_valid_path_len(path_len: u8) -> bool {
        let count = usize::from(path_len & PATH_COUNT_MASK);
        let size = usize::from(path_len >> PATH_SIZE_SHIFT) + 1;
        size != 4 && count * size <= MAX_PATH_SIZE
    }

    /// Encoded wire length (`Packet.cpp:42`).
    pub fn raw_len(&self) -> usize {
        2 + self.path_byte_len()
            + usize::from(self.payload_len)
            + if self.has_transport_codes() { 4 } else { 0 }
    }

    /// Serialises the packet and returns its length (`Packet.cpp:61-71`).
    ///
    /// Like upstream, a path whose byte length exceeds [`MAX_PATH_SIZE`] gets no path bytes
    /// written, though the `path_len` byte still is (`writePath`, `Packet.cpp:20-30`). A `payload_len` over the buffer is clamped
    /// so this never panics.
    pub fn write_to(&self, dest: &mut [u8; MAX_TRANS_UNIT]) -> usize {
        let mut i = 0;
        dest[i] = self.header;
        i += 1;
        if self.has_transport_codes() {
            dest[i..i + 2].copy_from_slice(&self.transport_codes[0].to_le_bytes());
            dest[i + 2..i + 4].copy_from_slice(&self.transport_codes[1].to_le_bytes());
            i += 4;
        }
        dest[i] = self.path_len;
        i += 1;
        let plen = self.path_byte_len();
        if plen <= MAX_PATH_SIZE {
            dest[i..i + plen].copy_from_slice(&self.path[..plen]);
            i += plen;
        }
        let n = usize::from(self.payload_len).min(MAX_PACKET_PAYLOAD);
        dest[i..i + n].copy_from_slice(&self.payload[..n]);
        i + n
    }

    /// Parses a frame (`Packet.cpp:73-96`) with ZephCore's bounds (`Packet.cpp:84,87,97`).
    ///
    /// `self` is only modified on success, and `snr_q4` is never touched. Bytes of `path` and
    /// `payload` past the parsed lengths keep their old values. A frame needs at least one
    /// payload byte. `PayloadTooLong` covers both a payload over [`MAX_PACKET_PAYLOAD`] and a
    /// frame over [`MAX_TRANS_UNIT`].
    pub fn read_from(&mut self, src: &[u8]) -> Result<(), ParseError> {
        let len = src.len();
        if len == 0 {
            return Err(ParseError::Empty);
        }
        if len < 2 {
            return Err(ParseError::TooShort);
        }
        if len > MAX_TRANS_UNIT {
            return Err(ParseError::PayloadTooLong);
        }
        let header = src[0];
        let mut i = 1;
        let mut codes = [0u16; 2];
        let transport = matches!(
            header & PH_ROUTE_MASK,
            ROUTE_TYPE_TRANSPORT_FLOOD | ROUTE_TYPE_TRANSPORT_DIRECT
        );
        if transport {
            if len < 6 {
                return Err(ParseError::TooShort);
            }
            codes[0] = u16::from_le_bytes([src[1], src[2]]);
            codes[1] = u16::from_le_bytes([src[3], src[4]]);
            i += 4;
        }
        let path_len = src[i];
        i += 1;
        if !Self::is_valid_path_len(path_len) {
            return Err(ParseError::BadPathLen);
        }
        let bl = usize::from(path_len & PATH_COUNT_MASK)
            * (usize::from(path_len >> PATH_SIZE_SHIFT) + 1);
        if i + bl > len {
            return Err(ParseError::TooShort);
        }
        let path = &src[i..i + bl];
        i += bl;
        if i >= len {
            return Err(ParseError::TooShort);
        }
        let payload = &src[i..];
        if payload.len() > MAX_PACKET_PAYLOAD {
            return Err(ParseError::PayloadTooLong);
        }
        self.header = header;
        self.transport_codes = codes;
        self.path_len = path_len;
        self.path[..bl].copy_from_slice(path);
        // Fits in u8: at most MAX_PACKET_PAYLOAD (184).
        self.payload_len = payload.len() as u8;
        self.payload[..payload.len()].copy_from_slice(payload);
        Ok(())
    }

    /// SHA-256 of `type ‖ [TRACE: path_len as u16 LE] ‖ payload`, first 8 bytes
    /// (`Packet.cpp:48-58`; `path_len` is `uint16_t` upstream).
    pub fn packet_hash(&self) -> [u8; MAX_HASH_SIZE] {
        let t = self.payload_type();
        let mut sha = Sha256::new();
        sha.update([t]);
        if t == PAYLOAD_TYPE_TRACE {
            sha.update(u16::from(self.path_len).to_le_bytes());
        }
        let n = usize::from(self.payload_len).min(MAX_PACKET_PAYLOAD);
        sha.update(&self.payload[..n]);
        let digest = sha.finalize();
        let mut out = [0u8; MAX_HASH_SIZE];
        out.copy_from_slice(&digest[..MAX_HASH_SIZE]);
        out
    }

    /// Marks the packet so it is not retransmitted (`Packet.h:87`).
    ///
    /// Sets the header to `0xFF`, which is also a valid wire header (route 3, type 15,
    /// version 3): marking destroys the route and type bits. Kept for upstream compatibility.
    pub fn mark_do_not_retransmit(&mut self) {
        self.header = HEADER_DO_NOT_RETRANSMIT;
    }

    /// Whether [`Packet::mark_do_not_retransmit`] was applied (`Packet.h:88`).
    pub fn is_marked_do_not_retransmit(&self) -> bool {
        self.header == HEADER_DO_NOT_RETRANSMIT
    }

    /// SNR in dB (`getSNR`, `Packet.h:90`).
    pub fn snr(&self) -> f32 {
        f32::from(self.snr_q4) / 4.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn frame(p: &Packet) -> Vec<u8> {
        let mut buf = [0u8; MAX_TRANS_UNIT];
        let n = p.write_to(&mut buf);
        buf[..n].to_vec()
    }

    /// UNIT-PACKET-001: every path encoding.
    #[test]
    fn path_len_encodings() {
        for pl in 0..=255u8 {
            let size = usize::from(pl >> 6) + 1;
            let count = usize::from(pl & 63);
            let valid = size != 4 && size * count <= MAX_PATH_SIZE;
            assert_eq!(Packet::is_valid_path_len(pl), valid, "path_len {pl:#x}");
            let mut p = Packet::new();
            p.path_len = pl;
            assert_eq!(p.path_byte_len(), size * count);
            if valid {
                let mut q = Packet::new();
                q.header = ROUTE_TYPE_FLOOD;
                q.path_len = pl;
                q.payload_len = 1;
                let f = frame(&q);
                assert_eq!(f.len(), q.raw_len());
                let mut r = Packet::new();
                assert_eq!(r.read_from(&f), Ok(()));
                assert_eq!(r, q);
            } else {
                let mut f = [0u8; 255];
                f[0] = ROUTE_TYPE_FLOOD;
                f[1] = pl;
                assert_eq!(p.read_from(&f), Err(ParseError::BadPathLen));
            }
        }
    }

    /// UNIT-PACKET-003: transport-direct wire vector, codes little-endian.
    #[test]
    fn transport_direct_vector() {
        let wire = [
            0x03 | (PAYLOAD_TYPE_TXT_MSG << 2),
            0x34,
            0x12,
            0x78,
            0x56,
            0x42, // size 2, count 2
            0xA1,
            0xA2,
            0xB1,
            0xB2,
            0xDE,
            0xAD,
        ];
        let mut p = Packet::new();
        p.read_from(&wire).unwrap();
        assert_eq!(p.transport_codes, [0x1234, 0x5678]);
        assert!(p.has_transport_codes() && p.is_route_direct() && !p.is_route_flood());
        assert_eq!((p.path_hash_size(), p.path_hash_count()), (2, 2));
        assert_eq!(&p.path[..4], &[0xA1, 0xA2, 0xB1, 0xB2]);
        assert_eq!(&p.payload[..p.payload_len as usize], &[0xDE, 0xAD]);
        assert_eq!(p.payload_type(), PAYLOAD_TYPE_TXT_MSG);
        assert_eq!(frame(&p), wire);
    }

    /// UNIT-PACKET-004: payload boundaries.
    #[test]
    fn payload_boundaries() {
        // Longest flood frame without path: 2 + 184 = 186.
        let mut f = [7u8; 255];
        f[0] = ROUTE_TYPE_FLOOD;
        f[1] = 0;
        let mut p = Packet::new();
        assert_eq!(p.read_from(&f[..2 + MAX_PACKET_PAYLOAD]), Ok(()));
        assert_eq!(usize::from(p.payload_len), MAX_PACKET_PAYLOAD);
        assert_eq!(
            p.read_from(&f[..3 + MAX_PACKET_PAYLOAD]),
            Err(ParseError::PayloadTooLong)
        );
        assert_eq!(p.read_from(&f[..255]), Err(ParseError::PayloadTooLong));
        // Max packet: transport + 64-byte path + 184 payload = 254 bytes.
        f[0] = ROUTE_TYPE_TRANSPORT_FLOOD;
        f[5] = 0x60; // size 2, count 32 = 64 bytes
        assert_eq!(p.read_from(&f[..6 + 64 + MAX_PACKET_PAYLOAD]), Ok(()));
        assert_eq!(p.raw_len(), 254);
        assert_eq!(frame(&p).len(), 254);
    }

    /// UNIT-PACKET-005 and the ZephCore bounds.
    #[test]
    fn rejects_truncated() {
        let mut p = Packet::new();
        assert_eq!(p.read_from(&[]), Err(ParseError::Empty));
        assert_eq!(p.read_from(&[1]), Err(ParseError::TooShort));
        assert_eq!(p.read_from(&[1, 0]), Err(ParseError::TooShort)); // no payload
        assert_eq!(p.read_from(&[1, 0, 9]), Ok(()));
        // transport codes need len >= 6
        assert_eq!(p.read_from(&[0, 0, 0, 0, 0]), Err(ParseError::TooShort));
        assert_eq!(p.read_from(&[0, 0, 0, 0, 0, 0]), Err(ParseError::TooShort));
        assert_eq!(p.read_from(&[0, 0, 0, 0, 0, 0, 1]), Ok(()));
        // path longer than frame (i + bl > len)
        assert_eq!(p.read_from(&[1, 4, 1, 2, 3]), Err(ParseError::TooShort));
        // path fits exactly but no payload byte follows
        assert_eq!(p.read_from(&[1, 4, 1, 2, 3, 4]), Err(ParseError::TooShort));
        assert_eq!(p.read_from(&[1, 4, 1, 2, 3, 4, 5]), Ok(()));
        // path but no payload
        assert_eq!(p.read_from(&[1, 2, 1, 2]), Err(ParseError::TooShort));
    }

    #[test]
    fn failed_read_leaves_packet_unchanged() {
        let mut p = Packet::new();
        p.read_from(&[1, 0, 9]).unwrap();
        let before = p.clone();
        assert!(p.read_from(&[1, 0xC1, 1, 2]).is_err());
        assert_eq!(p, before);
    }

    /// UNIT-PACKET-007: arbitrary input never panics and round-trips when accepted.
    #[test]
    fn arbitrary_input_invariants() {
        let mut seed = 0x1234_5678u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        let mut p = Packet::new();
        for _ in 0..20_000 {
            let len = (next() % 300) as usize;
            let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if len > 1 && next() % 2 == 0 {
                // bias toward valid path_len; transport headers carry it at index 5
                let at = if buf[0] & PH_ROUTE_MASK & 1 == 0 && len > 5 {
                    5
                } else {
                    1
                };
                buf[at] &= 0x3F;
            }
            if p.read_from(&buf).is_ok() {
                assert!(p.payload_len >= 1);
                assert_eq!(p.raw_len(), buf.len());
                assert_eq!(frame(&p), buf);
            }
        }
    }

    /// UNIT-PACKET-008: ordinary and TRACE hash inputs.
    #[test]
    fn hash_inputs() {
        let mut p = Packet::new();
        p.header = ROUTE_TYPE_FLOOD | (PAYLOAD_TYPE_TXT_MSG << 2);
        p.payload_len = 3;
        p.payload[..3].copy_from_slice(b"abc");
        let want = Sha256::digest([PAYLOAD_TYPE_TXT_MSG, b'a', b'b', b'c']);
        assert_eq!(p.packet_hash(), want[..8]);
        // Route type, version and path do not affect ordinary hashes.
        p.header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TXT_MSG << 2) | (1 << PH_VER_SHIFT);
        p.path_len = 3;
        assert_eq!(p.packet_hash(), want[..8]);

        let mut t = Packet::new();
        t.header = ROUTE_TYPE_DIRECT | (PAYLOAD_TYPE_TRACE << 2);
        t.path_len = 0x42;
        t.payload_len = 2;
        t.payload[..2].copy_from_slice(&[9, 8]);
        let want = Sha256::digest([PAYLOAD_TYPE_TRACE, 0x42, 0x00, 9, 8]);
        assert_eq!(t.packet_hash(), want[..8]);
        t.path_len = 0x43;
        assert_ne!(t.packet_hash(), want[..8]);
    }

    #[test]
    fn do_not_retransmit_marker() {
        let mut p = Packet::new();
        assert!(!p.is_marked_do_not_retransmit());
        p.mark_do_not_retransmit();
        assert!(p.is_marked_do_not_retransmit());
    }

    #[test]
    fn write_to_never_panics_on_bad_fields() {
        let mut p = Packet::new();
        p.header = ROUTE_TYPE_TRANSPORT_FLOOD;
        p.path_len = 0xFF;
        p.payload_len = 255;
        let mut buf = [0u8; MAX_TRANS_UNIT];
        let n = p.write_to(&mut buf);
        assert_eq!(n, 1 + 4 + 1 + MAX_PACKET_PAYLOAD);
    }

    #[test]
    fn snr_and_header_fields() {
        let mut p = Packet::new();
        p.snr_q4 = -6;
        assert_eq!(p.snr(), -1.5);
        p.header = 0b1001_1101;
        assert_eq!(p.route_type(), ROUTE_TYPE_FLOOD);
        assert_eq!(p.payload_type(), 0b0111);
        assert_eq!(p.payload_ver(), PAYLOAD_VER_3);
    }
}

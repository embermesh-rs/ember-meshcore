//! C ABI of the oracle (`oracle/include/mcx.h`) and thin safe wrappers.

use std::os::raw::c_int;

/// Which C++ implementation answers a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Oracle {
    /// Upstream MeshCore (`src/`, orlp ed25519, rweather Crypto).
    Upstream,
    /// ZephCore (`zephcore/src`, Monocypher).
    Zephcore,
}

impl Oracle {
    /// Name used in vector files.
    pub fn tag(self) -> &'static str {
        match self {
            Oracle::Upstream => "upstream",
            Oracle::Zephcore => "zephcore",
        }
    }
}

/// `mcx_packet` (C layout).
#[repr(C)]
#[derive(Clone, Debug)]
pub struct CPacket {
    /// Header byte.
    pub header: u8,
    /// Encoded path length byte.
    pub path_len: u8,
    /// Payload length.
    pub payload_len: u16,
    /// Transport codes (native endian as stored by the C++ `Packet`).
    pub transport_codes: [u16; 2],
    /// Path bytes (first `hash_size * hash_count` valid).
    pub path: [u8; 64],
    /// Payload bytes (first `payload_len` valid).
    pub payload: [u8; 184],
}

impl Default for CPacket {
    fn default() -> Self {
        CPacket {
            header: 0,
            path_len: 0,
            payload_len: 0,
            transport_codes: [0; 2],
            path: [0; 64],
            payload: [0; 184],
        }
    }
}

macro_rules! ext {
    ($($name:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)?;)*) => {
        unsafe extern "C" { $(fn $name($($arg: $ty),*) $(-> $ret)?;)* }
    };
}

ext! {
    mcx_abi_version() -> c_int;
    mcx_up_packet_read(src: *const u8, len: u8, out: *mut CPacket) -> c_int;
    mcx_zc_packet_read(src: *const u8, len: u8, out: *mut CPacket) -> c_int;
    mcx_up_packet_write(p: *const CPacket, dest: *mut u8) -> c_int;
    mcx_zc_packet_write(p: *const CPacket, dest: *mut u8) -> c_int;
    mcx_up_packet_hash(p: *const CPacket, out: *mut u8);
    mcx_zc_packet_hash(p: *const CPacket, out: *mut u8);
    mcx_up_packet_raw_len(p: *const CPacket) -> c_int;
    mcx_zc_packet_raw_len(p: *const CPacket) -> c_int;
    mcx_up_packet_valid_path_len(v: u8) -> c_int;
    mcx_zc_packet_valid_path_len(v: u8) -> c_int;
    mcx_up_sha256(msg: *const u8, len: c_int, out: *mut u8, n: usize);
    mcx_up_sha256_2(a: *const u8, al: c_int, b: *const u8, bl: c_int, out: *mut u8, n: usize);
    mcx_up_hmac_sha256(key: *const u8, data: *const u8, len: c_int, out: *mut u8, n: usize);
    mcx_up_encrypt(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_up_decrypt(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_up_encrypt_then_mac(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_up_mac_then_decrypt(s: *const u8, d: *mut u8, src: *const u8, n: c_int) -> c_int;
    mcx_up_keypair_from_seed(seed: *const u8, pubk: *mut u8, prv: *mut u8);
    mcx_zc_keypair_from_seed(seed: *const u8, pubk: *mut u8, prv: *mut u8);
    mcx_up_derive_pub(prv: *const u8, pubk: *mut u8);
    mcx_zc_derive_pub(prv: *const u8, pubk: *mut u8);
    mcx_up_sign(prv: *const u8, pubk: *const u8, m: *const u8, n: c_int, sig: *mut u8);
    mcx_zc_sign(prv: *const u8, pubk: *const u8, m: *const u8, n: c_int, sig: *mut u8);
    mcx_up_verify(pubk: *const u8, m: *const u8, n: c_int, sig: *const u8) -> c_int;
    mcx_zc_verify(pubk: *const u8, m: *const u8, n: c_int, sig: *const u8) -> c_int;
    mcx_up_ecdh(prv: *const u8, peer: *const u8, secret: *mut u8);
    mcx_zc_ecdh(prv: *const u8, peer: *const u8, secret: *mut u8);
    mcx_up_validate_prv(prv: *const u8) -> c_int;
    mcx_zc_validate_prv(prv: *const u8) -> c_int;
    mcx_up_point_decodes(pubk: *const u8) -> c_int;
    mcx_up_export(prv: *const u8, pubk: *const u8, max_len: usize, dest: *mut u8) -> usize;
    mcx_zc_export(prv: *const u8, pubk: *const u8, max_len: usize, dest: *mut u8) -> usize;
    mcx_up_import(src: *const u8, len: usize, prv: *mut u8, pubk: *mut u8) -> c_int;
    mcx_zc_import(src: *const u8, len: usize, prv: *mut u8, pubk: *mut u8) -> c_int;
    mcx_up_stream_write(prv: *const u8, pubk: *const u8, out: *mut u8);
    mcx_up_stream_read(inp: *const u8, len: usize, prv: *mut u8, pubk: *mut u8) -> c_int;
    mcx_zc_storage_write(prv: *const u8, pubk: *const u8, max_len: usize, dest: *mut u8) -> usize;
    mcx_zc_storage_read(src: *const u8, len: usize, prv: *mut u8, pubk: *mut u8) -> c_int;
    mcx_zc_storage_recover(src: *const u8, len: usize, prv: *mut u8, pubk: *mut u8) -> c_int;
    mcx_zc_airtime_ms(sf: u8, bw_khz: f32, cr: u8, len_bytes: c_int, sx127x: c_int) -> u32;
    mcx_zc_preamble_for_sf(sf: u8) -> u16;
}

/// ABI version compiled into the oracle.
pub fn abi_version() -> i32 {
    unsafe { mcx_abi_version() }
}

/// Outcome of `Packet::readFrom`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    /// Accepted, with the parsed packet.
    Accept(CPacketEq),
    /// Refused.
    Reject,
    /// The oracle read beyond the input buffer: behaviour undefined, nothing recorded.
    Fault,
}

/// Comparable copy of the meaningful part of a [`CPacket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CPacketEq {
    /// Header byte.
    pub header: u8,
    /// Encoded path length.
    pub path_len: u8,
    /// Transport codes.
    pub transport_codes: [u16; 2],
    /// Path bytes (only the valid prefix).
    pub path: Vec<u8>,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

/// Number of path bytes encoded by `path_len` (no validity check).
pub fn path_byte_len(path_len: u8) -> usize {
    usize::from(path_len & 63) * (usize::from(path_len >> 6) + 1)
}

impl CPacket {
    /// Builds a packet image from parts (truncating to the C capacities is the caller's concern).
    pub fn from_parts(
        header: u8,
        tc: [u16; 2],
        path_len: u8,
        path: &[u8],
        payload: &[u8],
    ) -> CPacket {
        let mut p = CPacket {
            header,
            path_len,
            payload_len: payload.len() as u16,
            transport_codes: tc,
            ..Default::default()
        };
        p.path[..path.len()].copy_from_slice(path);
        p.payload[..payload.len()].copy_from_slice(payload);
        p
    }
    fn to_eq(&self) -> CPacketEq {
        let pl = path_byte_len(self.path_len).min(64);
        CPacketEq {
            header: self.header,
            path_len: self.path_len,
            transport_codes: self.transport_codes,
            path: self.path[..pl].to_vec(),
            payload: self.payload[..usize::from(self.payload_len).min(184)].to_vec(),
        }
    }
}

impl Oracle {
    /// `Packet::readFrom` on `src`.
    pub fn packet_read(self, src: &[u8]) -> ReadOutcome {
        assert!(src.len() <= 255);
        let mut out = CPacket::default();
        let r = unsafe {
            match self {
                Oracle::Upstream => mcx_up_packet_read(src.as_ptr(), src.len() as u8, &mut out),
                Oracle::Zephcore => mcx_zc_packet_read(src.as_ptr(), src.len() as u8, &mut out),
            }
        };
        match r {
            1 => ReadOutcome::Accept(out.to_eq()),
            0 => ReadOutcome::Reject,
            _ => ReadOutcome::Fault,
        }
    }
    /// `Packet::writeTo`; returns the bytes the oracle reports (`len` is the uint8 return value).
    pub fn packet_write(self, p: &CPacket) -> Vec<u8> {
        let mut buf = [0u8; 256];
        let n = unsafe {
            match self {
                Oracle::Upstream => mcx_up_packet_write(p, buf.as_mut_ptr()),
                Oracle::Zephcore => mcx_zc_packet_write(p, buf.as_mut_ptr()),
            }
        };
        buf[..n as usize].to_vec()
    }
    /// `Packet::calculatePacketHash`.
    pub fn packet_hash(self, p: &CPacket) -> [u8; 8] {
        let mut h = [0u8; 8];
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_packet_hash(p, h.as_mut_ptr()),
                Oracle::Zephcore => mcx_zc_packet_hash(p, h.as_mut_ptr()),
            }
        }
        h
    }
    /// `Packet::getRawLength`.
    pub fn packet_raw_len(self, p: &CPacket) -> i32 {
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_packet_raw_len(p),
                Oracle::Zephcore => mcx_zc_packet_raw_len(p),
            }
        }
    }
    /// `Packet::isValidPathLen`.
    pub fn valid_path_len(self, v: u8) -> bool {
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_packet_valid_path_len(v) != 0,
                Oracle::Zephcore => mcx_zc_packet_valid_path_len(v) != 0,
            }
        }
    }
    /// Key pair from a seed: (pub, expanded prv).
    pub fn keypair(self, seed: &[u8; 32]) -> ([u8; 32], [u8; 64]) {
        let (mut p, mut s) = ([0u8; 32], [0u8; 64]);
        unsafe {
            match self {
                Oracle::Upstream => {
                    mcx_up_keypair_from_seed(seed.as_ptr(), p.as_mut_ptr(), s.as_mut_ptr())
                }
                Oracle::Zephcore => {
                    mcx_zc_keypair_from_seed(seed.as_ptr(), p.as_mut_ptr(), s.as_mut_ptr())
                }
            }
        }
        (p, s)
    }
    /// Public key as derived by the 64-byte import path.
    pub fn derive_pub(self, prv: &[u8; 64]) -> [u8; 32] {
        let mut p = [0u8; 32];
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_derive_pub(prv.as_ptr(), p.as_mut_ptr()),
                Oracle::Zephcore => mcx_zc_derive_pub(prv.as_ptr(), p.as_mut_ptr()),
            }
        }
        p
    }
    /// `LocalIdentity::sign`.
    pub fn sign(self, prv: &[u8; 64], pubk: &[u8; 32], msg: &[u8]) -> [u8; 64] {
        let mut s = [0u8; 64];
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_sign(
                    prv.as_ptr(),
                    pubk.as_ptr(),
                    msg.as_ptr(),
                    msg.len() as c_int,
                    s.as_mut_ptr(),
                ),
                Oracle::Zephcore => mcx_zc_sign(
                    prv.as_ptr(),
                    pubk.as_ptr(),
                    msg.as_ptr(),
                    msg.len() as c_int,
                    s.as_mut_ptr(),
                ),
            }
        }
        s
    }
    /// `Identity::verify`.
    pub fn verify(self, pubk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
        unsafe {
            match self {
                Oracle::Upstream => {
                    mcx_up_verify(
                        pubk.as_ptr(),
                        msg.as_ptr(),
                        msg.len() as c_int,
                        sig.as_ptr(),
                    ) != 0
                }
                Oracle::Zephcore => {
                    mcx_zc_verify(
                        pubk.as_ptr(),
                        msg.as_ptr(),
                        msg.len() as c_int,
                        sig.as_ptr(),
                    ) != 0
                }
            }
        }
    }
    /// `LocalIdentity::calcSharedSecret`.
    pub fn ecdh(self, prv: &[u8; 64], peer: &[u8; 32]) -> [u8; 32] {
        let mut s = [0u8; 32];
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_ecdh(prv.as_ptr(), peer.as_ptr(), s.as_mut_ptr()),
                Oracle::Zephcore => mcx_zc_ecdh(prv.as_ptr(), peer.as_ptr(), s.as_mut_ptr()),
            }
        }
        s
    }
    /// `LocalIdentity::validatePrivateKey`.
    pub fn validate_prv(self, prv: &[u8; 64]) -> bool {
        unsafe {
            match self {
                Oracle::Upstream => mcx_up_validate_prv(prv.as_ptr()) != 0,
                Oracle::Zephcore => mcx_zc_validate_prv(prv.as_ptr()) != 0,
            }
        }
    }
    /// `LocalIdentity::writeTo(dest, max_len)` (prv || pub).
    pub fn export(self, prv: &[u8; 64], pubk: &[u8; 32], max_len: usize) -> Vec<u8> {
        let mut buf = [0u8; 128];
        let n = unsafe {
            match self {
                Oracle::Upstream => {
                    mcx_up_export(prv.as_ptr(), pubk.as_ptr(), max_len, buf.as_mut_ptr())
                }
                Oracle::Zephcore => {
                    mcx_zc_export(prv.as_ptr(), pubk.as_ptr(), max_len, buf.as_mut_ptr())
                }
            }
        };
        buf[..n].to_vec()
    }
    /// `LocalIdentity::readFrom(src, len)`: `(applied, prv, pub)`.
    pub fn import(self, src: &[u8]) -> (bool, [u8; 64], [u8; 32]) {
        let (mut s, mut p) = ([0u8; 64], [0u8; 32]);
        let r = unsafe {
            match self {
                Oracle::Upstream => {
                    mcx_up_import(src.as_ptr(), src.len(), s.as_mut_ptr(), p.as_mut_ptr())
                }
                Oracle::Zephcore => {
                    mcx_zc_import(src.as_ptr(), src.len(), s.as_mut_ptr(), p.as_mut_ptr())
                }
            }
        };
        (r != 0, s, p)
    }
}

/// Upstream-only: orlp point decode succeeds.
pub fn up_point_decodes(pubk: &[u8; 32]) -> bool {
    unsafe { mcx_up_point_decodes(pubk.as_ptr()) != 0 }
}
/// Upstream-only: `Utils::sha256`.
pub fn up_sha256(msg: &[u8], n: usize) -> Vec<u8> {
    let mut o = vec![0u8; n];
    unsafe { mcx_up_sha256(msg.as_ptr(), msg.len() as c_int, o.as_mut_ptr(), n) };
    o
}
/// Upstream-only: two-fragment `Utils::sha256`.
pub fn up_sha256_2(a: &[u8], b: &[u8], n: usize) -> Vec<u8> {
    let mut o = vec![0u8; n];
    unsafe {
        mcx_up_sha256_2(
            a.as_ptr(),
            a.len() as c_int,
            b.as_ptr(),
            b.len() as c_int,
            o.as_mut_ptr(),
            n,
        )
    };
    o
}
/// Upstream-only: HMAC-SHA256 with a 32-byte key, truncated to `n`.
pub fn up_hmac(key: &[u8; 32], data: &[u8], n: usize) -> Vec<u8> {
    let mut o = vec![0u8; n];
    unsafe {
        mcx_up_hmac_sha256(
            key.as_ptr(),
            data.as_ptr(),
            data.len() as c_int,
            o.as_mut_ptr(),
            n,
        )
    };
    o
}
/// Upstream-only: `Utils::encrypt`.
pub fn up_encrypt(secret: &[u8; 32], src: &[u8]) -> Vec<u8> {
    let mut o = vec![0u8; src.len() + 32];
    let n = unsafe {
        mcx_up_encrypt(
            secret.as_ptr(),
            o.as_mut_ptr(),
            src.as_ptr(),
            src.len() as c_int,
        )
    };
    o.truncate(n as usize);
    o
}
/// Upstream-only: `Utils::decrypt` (src length must be a multiple of 16).
pub fn up_decrypt(secret: &[u8; 32], src: &[u8]) -> Vec<u8> {
    let mut o = vec![0u8; src.len() + 32];
    let n = unsafe {
        mcx_up_decrypt(
            secret.as_ptr(),
            o.as_mut_ptr(),
            src.as_ptr(),
            src.len() as c_int,
        )
    };
    o.truncate(n as usize);
    o
}
/// Upstream-only: `Utils::encryptThenMAC`.
pub fn up_encrypt_then_mac(secret: &[u8; 32], src: &[u8]) -> Vec<u8> {
    let mut o = vec![0u8; src.len() + 64];
    let n = unsafe {
        mcx_up_encrypt_then_mac(
            secret.as_ptr(),
            o.as_mut_ptr(),
            src.as_ptr(),
            src.len() as c_int,
        )
    };
    o.truncate(n as usize);
    o
}
/// Upstream-only: `Utils::MACThenDecrypt`; returns the reported length and the whole output buffer prefix.
pub fn up_mac_then_decrypt(secret: &[u8; 32], src: &[u8]) -> Vec<u8> {
    let mut o = vec![0xEEu8; src.len() + 32];
    let n = unsafe {
        mcx_up_mac_then_decrypt(
            secret.as_ptr(),
            o.as_mut_ptr(),
            src.as_ptr(),
            src.len() as c_int,
        )
    };
    o.truncate(n as usize);
    o
}
/// Upstream-only Stream layout write (pub || prv).
pub fn up_stream_write(prv: &[u8; 64], pubk: &[u8; 32]) -> [u8; 96] {
    let mut o = [0u8; 96];
    unsafe { mcx_up_stream_write(prv.as_ptr(), pubk.as_ptr(), o.as_mut_ptr()) };
    o
}
/// Upstream-only Stream layout read: `(ok, prv, pub)`.
pub fn up_stream_read(src: &[u8]) -> (bool, [u8; 64], [u8; 32]) {
    let (mut s, mut p) = ([0u8; 64], [0u8; 32]);
    let r = unsafe { mcx_up_stream_read(src.as_ptr(), src.len(), s.as_mut_ptr(), p.as_mut_ptr()) };
    (r != 0, s, p)
}
/// ZephCore-only storage write (pub || prv).
pub fn zc_storage_write(prv: &[u8; 64], pubk: &[u8; 32], max_len: usize) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let n = unsafe { mcx_zc_storage_write(prv.as_ptr(), pubk.as_ptr(), max_len, buf.as_mut_ptr()) };
    buf[..n].to_vec()
}
/// ZephCore-only storage read: `(ok, prv, pub)`.
pub fn zc_storage_read(src: &[u8]) -> (bool, [u8; 64], [u8; 32]) {
    let (mut s, mut p) = ([0u8; 64], [0u8; 32]);
    let r = unsafe { mcx_zc_storage_read(src.as_ptr(), src.len(), s.as_mut_ptr(), p.as_mut_ptr()) };
    (r != 0, s, p)
}
/// ZephCore-only storage recovery: `(ok, prv, pub)`.
pub fn zc_storage_recover(src: &[u8]) -> (bool, [u8; 64], [u8; 32]) {
    let (mut s, mut p) = ([0u8; 64], [0u8; 32]);
    let r =
        unsafe { mcx_zc_storage_recover(src.as_ptr(), src.len(), s.as_mut_ptr(), p.as_mut_ptr()) };
    (r != 0, s, p)
}
/// ZephCore airtime in milliseconds.
pub fn zc_airtime_ms(sf: u8, bw_khz: f32, cr: u8, len: i32, sx127x: bool) -> u32 {
    unsafe { mcx_zc_airtime_ms(sf, bw_khz, cr, len, c_int::from(sx127x)) }
}
/// ZephCore preamble symbols for an SF.
pub fn zc_preamble(sf: u8) -> u16 {
    unsafe { mcx_zc_preamble_for_sf(sf) }
}

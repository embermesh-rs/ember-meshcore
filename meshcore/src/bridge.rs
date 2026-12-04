//! Packet bridge codecs: Fletcher-16, the serial (RS232) frame and the ESP-NOW frame
//! (upstream `helpers/bridges/BridgeBase.cpp`, `RS232Bridge.cpp`, `ESPNowBridge.cpp`).
//!
//! Pure byte codecs: no I/O, no allocation. The bridge role feeds them raw mesh packets (the
//! bytes `Packet::write_to` produces) and gets raw mesh packets back.
//!
//! # Frames
//!
//! * Serial: `C0 3E ‖ len (BE u16) ‖ raw ‖ fletcher16(raw) (BE u16)`.
//! * ESP-NOW: `C0 3E ‖ XOR(secret, fletcher16(raw) (BE u16) ‖ raw)`. The key index starts at the
//!   checksum, so the checksum is encrypted too. The XOR only keeps networks apart; it is not
//!   cryptography.
//!
//! # Deliberate differences from upstream
//!
//! * An empty secret means no XOR. Upstream's `xorCrypt` divides by zero (`i % strlen`).
//! * A packet over [`ESPNOW_MAX_PAYLOAD`] bytes is refused ([`encode_espnow`] returns `None`).
//!   Upstream writes it into a 246-byte buffer first and overflows.
//! * A secret is cut at its first NUL, as upstream's `strlen` does, so a NUL-terminated
//!   `[u8; 16]` can be passed as it is.

use crate::consts::MAX_TRANS_UNIT;

/// Frame magic, sent big-endian (`C0 3E`) (`BridgeBase::BRIDGE_PACKET_MAGIC`).
pub const BRIDGE_PACKET_MAGIC: u16 = 0xC03E;
/// Serial framing bytes: magic, length (BE), checksum (BE).
pub const SERIAL_OVERHEAD: usize = 6;
/// Longest serial frame: a payload of `MAX_TRANS_UNIT + 1` bytes plus the framing.
pub const MAX_SERIAL_FRAME: usize = MAX_TRANS_UNIT + 1 + SERIAL_OVERHEAD;
/// Longest ESP-NOW frame (`MAX_ESPNOW_PACKET_SIZE`).
pub const ESPNOW_MAX_FRAME: usize = 250;
/// Longest raw packet in an ESP-NOW frame: the frame less magic and checksum.
pub const ESPNOW_MAX_PAYLOAD: usize = 246;

const MAGIC: [u8; 2] = BRIDGE_PACKET_MAGIC.to_be_bytes();
/// Largest payload length the serial deframer accepts (`MAX_TRANS_UNIT + 1`).
const MAX_SERIAL_PAYLOAD: usize = MAX_TRANS_UNIT + 1;

/// Fletcher-16 as the bridges use it: both sums modulo 255, `(sum2 << 8) | sum1`
/// (`BridgeBase::fletcher16`).
pub fn fletcher16(data: &[u8]) -> u16 {
    let (mut sum1, mut sum2) = (0u16, 0u16);
    for &b in data {
        sum1 = (sum1 + u16::from(b)) % 255;
        sum2 = (sum2 + sum1) % 255;
    }
    (sum2 << 8) | sum1
}

/// Writes the serial frame for `raw` into `out` and returns its length, or `None` if `raw` is
/// longer than `MAX_TRANS_UNIT + 1` bytes.
pub fn encode_serial(raw: &[u8], out: &mut [u8; MAX_SERIAL_FRAME]) -> Option<usize> {
    let len = raw.len();
    if len > MAX_SERIAL_PAYLOAD {
        return None;
    }
    out[..2].copy_from_slice(&MAGIC);
    // Fits in u16: at most MAX_TRANS_UNIT + 1.
    out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    out[4..4 + len].copy_from_slice(raw);
    out[4 + len..6 + len].copy_from_slice(&fletcher16(raw).to_be_bytes());
    Some(len + SERIAL_OVERHEAD)
}

/// Byte-at-a-time serial deframer: the state machine of `RS232Bridge::loop`.
///
/// It resynchronises on `C0`, drops a frame whose length field is over `MAX_TRANS_UNIT + 1`
/// and a frame whose checksum is bad, and in both cases starts looking for a magic again at the
/// next byte (no rewind, as upstream).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialDeframer {
    buf: [u8; MAX_SERIAL_FRAME],
    pos: usize,
}

impl Default for SerialDeframer {
    fn default() -> Self {
        Self::new()
    }
}

impl SerialDeframer {
    /// A deframer waiting for a magic.
    pub const fn new() -> Self {
        Self {
            buf: [0; MAX_SERIAL_FRAME],
            pos: 0,
        }
    }

    /// Forgets any partial frame.
    pub fn reset(&mut self) {
        self.pos = 0;
    }

    /// Feeds one byte. Returns the payload of a frame that has just completed with a good
    /// checksum. The payload is not checked as a mesh packet, and can be empty.
    pub fn push(&mut self, b: u8) -> Option<&[u8]> {
        if self.pos < 2 {
            if b == MAGIC[self.pos] {
                self.buf[self.pos] = b;
                self.pos += 1;
            } else {
                // Not the expected magic byte: start over, but this byte may begin a new magic.
                self.pos = 0;
                if b == MAGIC[0] {
                    self.buf[0] = b;
                    self.pos = 1;
                }
            }
            return None;
        }
        self.buf[self.pos] = b;
        self.pos += 1;
        if self.pos < 4 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]));
        if len > MAX_SERIAL_PAYLOAD {
            self.pos = 0;
            return None;
        }
        if self.pos != len + SERIAL_OVERHEAD {
            return None;
        }
        self.pos = 0;
        let payload = &self.buf[4..4 + len];
        let rcv = u16::from_be_bytes([self.buf[4 + len], self.buf[5 + len]]);
        (fletcher16(payload) == rcv).then_some(payload)
    }
}

/// `data[i] ^= key[i % key.len()]`, the key being `secret` up to its first NUL. No key, no change.
fn xor_crypt(data: &mut [u8], secret: &[u8]) {
    let key = secret.split(|&b| b == 0).next().unwrap_or(&[]);
    if key.is_empty() {
        return;
    }
    for (b, k) in data.iter_mut().zip(key.iter().cycle()) {
        *b ^= k;
    }
}

/// Writes the ESP-NOW frame for `raw` into `out` and returns its length, or `None` if `raw` is
/// longer than [`ESPNOW_MAX_PAYLOAD`] bytes. An empty `secret` leaves the frame unencrypted.
pub fn encode_espnow(raw: &[u8], secret: &[u8], out: &mut [u8; ESPNOW_MAX_FRAME]) -> Option<usize> {
    let len = raw.len();
    if len > ESPNOW_MAX_PAYLOAD {
        return None;
    }
    out[..2].copy_from_slice(&MAGIC);
    out[2..4].copy_from_slice(&fletcher16(raw).to_be_bytes());
    out[4..4 + len].copy_from_slice(raw);
    xor_crypt(&mut out[2..4 + len], secret);
    Some(len + 4)
}

/// Decodes an ESP-NOW frame. The packet is returned from `scratch`. `None` if the frame is
/// under 4 or over [`ESPNOW_MAX_FRAME`] bytes, has a bad magic, or its checksum does not match
/// (which is also what a frame from a network with another secret looks like).
pub fn decode_espnow<'a>(
    frame: &[u8],
    secret: &[u8],
    scratch: &'a mut [u8; ESPNOW_MAX_FRAME],
) -> Option<&'a [u8]> {
    let n = frame.len();
    if !(4..=ESPNOW_MAX_FRAME).contains(&n) || frame[..2] != MAGIC {
        return None;
    }
    let body = &mut scratch[..n - 2];
    body.copy_from_slice(&frame[2..]);
    xor_crypt(body, secret);
    let rcv = u16::from_be_bytes([body[0], body[1]]);
    let payload = &scratch[2..n - 2];
    (fletcher16(payload) == rcv).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    #[test]
    fn fletcher_known_values() {
        // Wikipedia's Fletcher-16 examples.
        assert_eq!(fletcher16(b"abcde"), 0xC8F0);
        assert_eq!(fletcher16(b"abcdef"), 0x2057);
        assert_eq!(fletcher16(b"abcdefgh"), 0x0627);
        assert_eq!(fletcher16(b""), 0);
        // 255 is 0 mod 255: a run of 0xFF adds nothing.
        assert_eq!(fletcher16(&[0xFF; 300]), 0);
        assert_eq!(fletcher16(&[0xFE]), 0xFEFE);
    }

    fn feed(d: &mut SerialDeframer, bytes: &[u8]) -> Vec<Vec<u8>> {
        bytes
            .iter()
            .filter_map(|&b| d.push(b).map(<[u8]>::to_vec))
            .collect()
    }

    fn frame(raw: &[u8]) -> Vec<u8> {
        let mut out = [0u8; MAX_SERIAL_FRAME];
        let n = encode_serial(raw, &mut out).unwrap();
        out[..n].to_vec()
    }

    #[test]
    fn serial_round_trip_all_lengths() {
        let mut d = SerialDeframer::new();
        for len in 0..=MAX_SERIAL_PAYLOAD {
            let raw: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
            let f = frame(&raw);
            assert_eq!(f.len(), len + SERIAL_OVERHEAD);
            assert_eq!(&f[..4], &[0xC0, 0x3E, (len >> 8) as u8, len as u8]);
            assert_eq!(feed(&mut d, &f), [raw]);
        }
    }

    #[test]
    fn serial_refuses_oversize() {
        let mut out = [0u8; MAX_SERIAL_FRAME];
        assert!(encode_serial(&[0; MAX_SERIAL_PAYLOAD], &mut out).is_some());
        assert_eq!(encode_serial(&[0; MAX_SERIAL_PAYLOAD + 1], &mut out), None);
    }

    #[test]
    fn deframer_resyncs_after_garbage_and_repeated_c0() {
        let mut d = SerialDeframer::new();
        let mut s = vec![0x00, 0x3E, 0xC0, 0x01, 0xFF];
        s.extend([0xC0, 0xC0, 0x3E]); // C0 C0 3E: the second C0 restarts the magic
        s.extend(&frame(b"hi")[2..]);
        s.extend(&frame(b"ok"));
        assert_eq!(feed(&mut d, &s), [b"hi".to_vec(), b"ok".to_vec()]);
    }

    #[test]
    fn deframer_drops_bad_length_and_bad_sum() {
        let mut d = SerialDeframer::new();
        // length 257 is over the limit: dropped at the fourth byte
        let mut s = vec![0xC0, 0x3E, 0x01, 0x01];
        s.extend(frame(b"a"));
        assert_eq!(feed(&mut d, &s), [b"a".to_vec()]);
        // a bad sum drops the frame, and the bytes of the frame are not rescanned
        let mut bad = frame(b"xyz");
        let last = bad.len() - 1;
        bad[last] ^= 1;
        let mut s = bad.clone();
        s.extend(frame(b"b"));
        assert_eq!(feed(&mut d, &s), [b"b".to_vec()]);
        // a frame inside the payload of a bad one is consumed with it, as upstream
        let mut outer = frame(&frame(b"in"));
        let last = outer.len() - 1;
        outer[last] ^= 1;
        assert!(feed(&mut d, &outer).is_empty());
    }

    #[test]
    fn deframer_accepts_len_256_and_zero() {
        let mut d = SerialDeframer::new();
        assert_eq!(feed(&mut d, &frame(&[])), [Vec::<u8>::new()]);
        let big = [0xA5u8; MAX_SERIAL_PAYLOAD];
        assert_eq!(feed(&mut d, &frame(&big)), [big.to_vec()]);
        // reset forgets a partial frame
        feed(&mut d, &frame(b"abc")[..5]);
        d.reset();
        assert_eq!(feed(&mut d, &frame(b"d")), [b"d".to_vec()]);
    }

    #[test]
    fn espnow_round_trip() {
        let mut out = [0u8; ESPNOW_MAX_FRAME];
        let mut scratch = [0u8; ESPNOW_MAX_FRAME];
        for secret in [&b"LVSITANOS"[..], b"x", b"123456789012345", b"", b"\0"] {
            for len in 0..=ESPNOW_MAX_PAYLOAD {
                let raw: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
                let n = encode_espnow(&raw, secret, &mut out).unwrap();
                assert_eq!(n, len + 4);
                assert_eq!(&out[..2], &[0xC0, 0x3E]);
                assert_eq!(
                    decode_espnow(&out[..n], secret, &mut scratch),
                    Some(&raw[..])
                );
            }
        }
    }

    #[test]
    fn espnow_layout_and_empty_secret() {
        let mut out = [0u8; ESPNOW_MAX_FRAME];
        let n = encode_espnow(b"abcde", b"", &mut out).unwrap();
        assert_eq!(&out[..n], b"\xC0\x3E\xC8\xF0abcde");
        // the key index starts at the checksum
        let n = encode_espnow(b"abcde", b"AB", &mut out).unwrap();
        let want = [
            0xC0,
            0x3E,
            0xC8 ^ b'A',
            0xF0 ^ b'B',
            b'a' ^ b'A',
            b'b' ^ b'B',
            b'c' ^ b'A',
            b'd' ^ b'B',
            b'e' ^ b'A',
        ];
        assert_eq!(&out[..n], &want);
        // the secret ends at its first NUL
        let mut other = [0u8; ESPNOW_MAX_FRAME];
        let m = encode_espnow(b"abcde", b"AB\0CD", &mut other).unwrap();
        assert_eq!(&other[..m], &want);
    }

    #[test]
    fn espnow_refusals() {
        let mut out = [0u8; ESPNOW_MAX_FRAME];
        let mut scratch = [0u8; ESPNOW_MAX_FRAME];
        assert!(encode_espnow(&[0; ESPNOW_MAX_PAYLOAD], b"k", &mut out).is_some());
        assert_eq!(
            encode_espnow(&[0; ESPNOW_MAX_PAYLOAD + 1], b"k", &mut out),
            None
        );
        let n = encode_espnow(b"hello", b"key", &mut out).unwrap();
        let good = out[..n].to_vec();
        assert!(decode_espnow(&good, b"key", &mut scratch).is_some());
        // wrong secret, no secret
        assert_eq!(decode_espnow(&good, b"kez", &mut scratch), None);
        assert_eq!(decode_espnow(&good, b"", &mut scratch), None);
        // too short, too long, bad magic, bad sum
        assert_eq!(decode_espnow(&[], b"key", &mut scratch), None);
        assert_eq!(decode_espnow(&good[..3], b"key", &mut scratch), None);
        assert_eq!(
            decode_espnow(&[0u8; ESPNOW_MAX_FRAME + 1], b"", &mut scratch),
            None
        );
        let mut bad = good.clone();
        bad[0] = 0xC1;
        assert_eq!(decode_espnow(&bad, b"key", &mut scratch), None);
        let mut bad = good.clone();
        bad[6] ^= 1;
        assert_eq!(decode_espnow(&bad, b"key", &mut scratch), None);
        // a 4-byte frame is an empty packet with a good sum
        let n = encode_espnow(&[], b"key", &mut out).unwrap();
        assert_eq!(n, 4);
        assert_eq!(
            decode_espnow(&out[..n], b"key", &mut scratch),
            Some(&[][..])
        );
        // a full-size frame decodes
        let n = encode_espnow(&[7; ESPNOW_MAX_PAYLOAD], b"key", &mut out).unwrap();
        assert_eq!(n, ESPNOW_MAX_FRAME);
        assert_eq!(
            decode_espnow(&out[..n], b"key", &mut scratch),
            Some(&[7u8; ESPNOW_MAX_PAYLOAD][..])
        );
    }
}

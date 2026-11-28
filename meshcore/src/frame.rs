//! Serial `'<'`/`'>'` frame codec (DESIGN 3.7; `ArduinoSerialInterface.cpp:24-73`).
//!
//! Host to node: `'<'`, length (u16 LE), payload. Node to host: `'>'`, length (u16 LE), payload.
//! Frames longer than [`MAX_FRAME_SIZE`] are accepted on input and truncated to their first
//! [`MAX_FRAME_SIZE`] bytes, as upstream does; oversize frames are refused on output.

use crate::consts::MAX_FRAME_SIZE;

/// Marker byte that starts a host-to-node frame.
pub const FRAME_IN_START: u8 = b'<';
/// Marker byte that starts a node-to-host frame.
pub const FRAME_OUT_START: u8 = b'>';
/// Size of the frame header: marker plus the u16 LE length.
pub const FRAME_HEADER_SIZE: usize = 3;
/// Size of the buffer [`encode_frame`] writes into.
pub const MAX_ENCODED_FRAME_SIZE: usize = MAX_FRAME_SIZE + FRAME_HEADER_SIZE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    HeaderFound,
    Len1Found,
    Body,
}

/// Incremental decoder for host-to-node serial frames.
///
/// Feed bytes with [`push`](Self::push). Bytes outside a frame are ignored; the decoder does not
/// resynchronise on a `'<'` inside a frame body (upstream behaviour). A zero-length frame is
/// dropped without being reported.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    state: State,
    frame_len: u16,
    rx_len: u16,
    buf: [u8; MAX_FRAME_SIZE],
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameDecoder {
    /// Creates a decoder waiting for a frame start.
    pub const fn new() -> Self {
        Self {
            state: State::Idle,
            frame_len: 0,
            rx_len: 0,
            buf: [0; MAX_FRAME_SIZE],
        }
    }

    /// Drops any partially received frame (upstream `enable()`).
    pub fn reset(&mut self) {
        self.state = State::Idle;
    }

    /// Consumes one byte. Returns the payload when it completes a frame.
    ///
    /// A declared length above [`MAX_FRAME_SIZE`] is consumed in full, and the returned payload is
    /// its first [`MAX_FRAME_SIZE`] bytes. The slice is valid until the next call.
    pub fn push(&mut self, b: u8) -> Option<&[u8]> {
        match self.state {
            State::Idle => {
                if b == FRAME_IN_START {
                    self.state = State::HeaderFound;
                }
                None
            }
            State::HeaderFound => {
                self.frame_len = u16::from(b);
                self.state = State::Len1Found;
                None
            }
            State::Len1Found => {
                self.frame_len |= u16::from(b) << 8;
                self.rx_len = 0;
                self.state = if self.frame_len > 0 {
                    State::Body
                } else {
                    State::Idle
                };
                None
            }
            State::Body => {
                if let Some(slot) = self.buf.get_mut(usize::from(self.rx_len)) {
                    *slot = b;
                }
                self.rx_len += 1;
                if self.rx_len >= self.frame_len {
                    self.state = State::Idle;
                    let n = usize::from(self.frame_len).min(MAX_FRAME_SIZE);
                    self.buf.get(..n)
                } else {
                    None
                }
            }
        }
    }
}

/// Encodes `payload` as a node-to-host frame (`'>'`, u16 LE length, payload) into `out`.
///
/// Returns the number of bytes written, or `None` when `payload` is longer than
/// [`MAX_FRAME_SIZE`] (upstream `writeFrame` returns 0 and writes nothing).
pub fn encode_frame(payload: &[u8], out: &mut [u8; MAX_ENCODED_FRAME_SIZE]) -> Option<usize> {
    let len = u16::try_from(payload.len())
        .ok()
        .filter(|&l| usize::from(l) <= MAX_FRAME_SIZE)?;
    let [lo, hi] = len.to_le_bytes();
    let [m, l, h, body @ ..] = out;
    *m = FRAME_OUT_START;
    *l = lo;
    *h = hi;
    body.get_mut(..payload.len())?.copy_from_slice(payload);
    Some(FRAME_HEADER_SIZE + payload.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn feed(d: &mut FrameDecoder, bytes: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for &b in bytes {
            if let Some(f) = d.push(b) {
                out.push(f.to_vec());
            }
        }
        out
    }

    fn wire(len: u16, body: &[u8]) -> Vec<u8> {
        let mut v = std::vec![b'<', len as u8, (len >> 8) as u8];
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn decodes_simple_frame() {
        let mut d = FrameDecoder::new();
        assert_eq!(feed(&mut d, &wire(3, &[1, 2, 3])), [std::vec![1, 2, 3]]);
    }

    #[test]
    fn ignores_noise_before_marker_and_decodes_back_to_back() {
        let mut d = FrameDecoder::new();
        let mut bytes = std::vec![0x00, b'>', 0xFF];
        bytes.extend(wire(1, &[9]));
        bytes.extend(wire(2, &[8, 7]));
        assert_eq!(feed(&mut d, &bytes), [std::vec![9], std::vec![8, 7]]);
    }

    #[test]
    fn zero_length_frame_is_dropped() {
        let mut d = FrameDecoder::new();
        let mut bytes = wire(0, &[]);
        bytes.extend(wire(1, &[5]));
        assert_eq!(feed(&mut d, &bytes), [std::vec![5]]);
    }

    #[test]
    fn marker_inside_body_is_data() {
        let mut d = FrameDecoder::new();
        assert_eq!(
            feed(&mut d, &wire(3, &[b'<', 0, 1])),
            [std::vec![b'<', 0, 1]]
        );
    }

    #[test]
    fn max_size_frame_is_exact() {
        let mut d = FrameDecoder::new();
        let body: Vec<u8> = (0..MAX_FRAME_SIZE).map(|i| i as u8).collect();
        assert_eq!(feed(&mut d, &wire(MAX_FRAME_SIZE as u16, &body)), [body]);
    }

    #[test]
    fn oversize_frame_is_truncated_after_consuming_all_bytes() {
        let mut d = FrameDecoder::new();
        let n = MAX_FRAME_SIZE + 1;
        let body: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let mut bytes = wire(n as u16, &body);
        bytes.extend(wire(1, &[0x42]));
        let got = feed(&mut d, &bytes);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], body[..MAX_FRAME_SIZE]);
        assert_eq!(got[1], [0x42]);
    }

    #[test]
    fn huge_declared_length_consumes_exactly_that_many_bytes() {
        let mut d = FrameDecoder::new();
        let body = std::vec![0xAA; 65535];
        let got = feed(&mut d, &wire(65535, &body));
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], body[..MAX_FRAME_SIZE]);
        // Decoder is back at idle.
        assert_eq!(feed(&mut d, &wire(1, &[1])), [std::vec![1]]);
    }

    #[test]
    fn truncated_frame_yields_nothing_and_reset_recovers() {
        let mut d = FrameDecoder::new();
        assert!(feed(&mut d, &wire(10, &[1, 2, 3])).is_empty());
        d.reset();
        assert_eq!(feed(&mut d, &wire(1, &[4])), [std::vec![4]]);
    }

    #[test]
    fn every_byte_value_never_panics() {
        let mut d = FrameDecoder::default();
        for round in 0..3u32 {
            for b in 0..=255u8 {
                let _ = d.push(b.wrapping_add(round as u8));
            }
        }
    }

    #[test]
    fn encode_layout_and_limits() {
        let mut out = [0u8; MAX_ENCODED_FRAME_SIZE];
        assert_eq!(encode_frame(&[], &mut out), Some(3));
        assert_eq!(out[..3], [b'>', 0, 0]);
        assert_eq!(encode_frame(&[7, 8], &mut out), Some(5));
        assert_eq!(out[..5], [b'>', 2, 0, 7, 8]);
        let full = [1u8; MAX_FRAME_SIZE];
        assert_eq!(encode_frame(&full, &mut out), Some(MAX_ENCODED_FRAME_SIZE));
        assert_eq!(out[..3], [b'>', MAX_FRAME_SIZE as u8, 0]);
        let over = [1u8; MAX_FRAME_SIZE + 1];
        let mut out2 = [0u8; MAX_ENCODED_FRAME_SIZE];
        assert_eq!(encode_frame(&over, &mut out2), None);
        assert_eq!(out2, [0u8; MAX_ENCODED_FRAME_SIZE]);
        let huge = std::vec![0u8; 70_000];
        assert_eq!(encode_frame(&huge, &mut out2), None);
    }

    #[test]
    fn encoded_output_uses_out_marker_not_in_marker() {
        let mut out = [0u8; MAX_ENCODED_FRAME_SIZE];
        let n = encode_frame(&[1], &mut out).unwrap();
        let mut d = FrameDecoder::new();
        assert!(feed(&mut d, &out[..n]).is_empty());
    }
}

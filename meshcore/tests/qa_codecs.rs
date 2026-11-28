//! QA: packet, serial frame and KISS parsers against independent reference models.
#![allow(missing_docs)]
mod qa_common;
use meshcore::consts::*;
use meshcore::frame::*;
use meshcore::kiss::*;
use meshcore::packet::{Packet, ParseError};
use qa_common::Rng;

// ---------------- packet ----------------

/// Independent model of upstream/ZephCore Packet::readFrom.
fn model_parse(src: &[u8]) -> Result<(), ()> {
    if src.len() < 2 || src.len() > MAX_TRANS_UNIT {
        return Err(());
    }
    let h = src[0];
    let mut i = 1;
    if h & 3 == 0 || h & 3 == 3 {
        if src.len() < 6 {
            return Err(());
        }
        i += 4;
    }
    let pl = src[i];
    i += 1;
    let size = (pl >> 6) as usize + 1;
    let cnt = (pl & 63) as usize;
    if size == 4 || size * cnt > 64 {
        return Err(());
    }
    i += size * cnt;
    if i >= src.len() {
        return Err(());
    }
    if src.len() - i > MAX_PACKET_PAYLOAD {
        return Err(());
    }
    Ok(())
}

#[test]
fn packet_read_from_matches_model_and_roundtrips() {
    let mut r = Rng(0xA11CE);
    let mut p = Packet::new();
    let mut accepted = 0;
    for it in 0..200_000u32 {
        let len = match it % 5 {
            0 => r.below(8),
            1 => 250 + r.below(10),
            _ => r.below(260),
        };
        let mut f = r.bytes(len);
        if f.len() > 6 && it % 2 == 0 {
            // bias path_len toward valid
            let idx = if f[0] & 3 == 0 || f[0] & 3 == 3 { 5 } else { 1 };
            f[idx] &= 0x3F | if it % 4 == 0 { 0x40 } else { 0 };
            f[idx] = (f[idx] & 0x3F).min(20) | (f[idx] & 0x40);
        }
        let before = p.clone();
        let res = p.read_from(&f);
        assert_eq!(
            res.is_ok(),
            model_parse(&f).is_ok(),
            "frame {f:02x?} -> {res:?}"
        );
        if res.is_ok() {
            accepted += 1;
            let mut out = [0u8; MAX_TRANS_UNIT];
            let n = p.write_to(&mut out);
            assert_eq!(&out[..n], &f[..], "roundtrip");
            assert_eq!(p.raw_len(), f.len());
            let _ = p.packet_hash();
        } else {
            assert_eq!(p, before, "failed parse modified packet");
        }
    }
    assert!(accepted > 10_000, "generator too hostile: {accepted}");
}

#[test]
fn packet_exhaustive_short_frames() {
    let mut p = Packet::new();
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            let _ = p.read_from(&[a, b]);
            let _ = p.read_from(&[a, b, 1]);
            for c in [0u8, 1, 0x3F, 0x40, 0x7F, 0xFF] {
                let _ = p.read_from(&[a, b, c, 9, 9, 9, 9, 9]);
            }
        }
    }
}

#[test]
fn packet_boundary_sizes() {
    let mut p = Packet::new();
    // flood, path_len 0, payload 184 ok / 185 rejected
    let mut f = vec![ROUTE_TYPE_FLOOD, 0];
    f.extend(std::iter::repeat_n(7, 184));
    assert_eq!(p.read_from(&f), Ok(()));
    f.push(7);
    assert_eq!(p.read_from(&f), Err(ParseError::PayloadTooLong));
    // path of 64 bytes (count 64? mask 63 -> 63*1, 32*2, 21*3) max
    let mut f = vec![ROUTE_TYPE_FLOOD, 63];
    f.extend(std::iter::repeat_n(1, 63 + 1));
    assert_eq!(p.read_from(&f), Ok(()));
    let mut f = vec![ROUTE_TYPE_FLOOD, 0x40 | 32];
    f.extend(std::iter::repeat_n(1, 64 + 1));
    assert_eq!(p.read_from(&f), Ok(()));
    let mut f = vec![ROUTE_TYPE_FLOOD, 0x40 | 33];
    f.extend(std::iter::repeat_n(1, 66 + 1));
    assert_eq!(p.read_from(&f), Err(ParseError::BadPathLen));
    let mut f = vec![ROUTE_TYPE_FLOOD, 0x80 | 21];
    f.extend(std::iter::repeat_n(1, 63 + 1));
    assert_eq!(p.read_from(&f), Ok(()));
    let mut f = vec![ROUTE_TYPE_FLOOD, 0xC0];
    f.extend(std::iter::repeat_n(1, 5));
    assert_eq!(p.read_from(&f), Err(ParseError::BadPathLen));
    // 255 byte frame with transport codes, path 64, payload 184 => 1+4+1+64+184 = 254
    let mut f = vec![ROUTE_TYPE_TRANSPORT_FLOOD, 1, 2, 3, 4, 0x40 | 32];
    f.extend(std::iter::repeat_n(1, 64 + 184));
    assert_eq!(p.read_from(&f), Ok(()));
    assert_eq!(p.raw_len(), 254);
}

// ---------------- frame decoder ----------------

/// Reference decoder: scans for '<', reads len, collects bytes. Returns frames.
fn model_frames(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = vec![];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if i + 3 > bytes.len() {
            break;
        }
        let len = bytes[i + 1] as usize | (bytes[i + 2] as usize) << 8;
        i += 3;
        if len == 0 {
            continue;
        }
        if i + len > bytes.len() {
            break;
        }
        out.push(bytes[i..i + len.min(MAX_FRAME_SIZE)].to_vec());
        i += len;
    }
    out
}

fn feed(d: &mut FrameDecoder, bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut v = vec![];
    for &b in bytes {
        if let Some(f) = d.push(b) {
            v.push(f.to_vec());
        }
    }
    v
}

#[test]
fn frame_decoder_matches_model() {
    let mut r = Rng(77);
    for it in 0..3000 {
        let mut s = vec![];
        for _ in 0..r.below(6) {
            s.extend(r.upto(4).into_iter().filter(|&b| b != b'<'));
            let len = match r.below(4) {
                0 => r.below(4),
                1 => MAX_FRAME_SIZE - 1 + r.below(3),
                2 => r.below(600),
                _ => r.below(60),
            };
            s.push(b'<');
            s.push(len as u8);
            s.push((len >> 8) as u8);
            s.extend(r.bytes(len));
        }
        if it % 3 == 0 {
            s.extend(r.upto(100));
        }
        let mut d = FrameDecoder::new();
        assert_eq!(
            feed(&mut d, &s),
            model_frames(&s),
            "input {} bytes",
            s.len()
        );
    }
}

#[test]
fn frame_decoder_max_declared_len_and_garbage_never_panic() {
    let mut d = FrameDecoder::new();
    // declared 65535 bytes, feed 70_000 bytes (more than declared)
    let mut s = vec![b'<', 0xFF, 0xFF];
    s.extend(std::iter::repeat_n(0xAA, 70_000));
    let fr = feed(&mut d, &s);
    assert_eq!(fr.len(), 1);
    assert_eq!(fr[0].len(), MAX_FRAME_SIZE);
    // decoder usable afterward
    let fr = feed(&mut d, &[b'<', 2, 0, 5, 6]);
    assert_eq!(fr, vec![vec![5, 6]]);
    let mut r = Rng(5);
    let g = r.bytes(200_000);
    feed(&mut d, &g);
}

#[test]
fn frame_encode_decode_roundtrip_and_limits() {
    let mut out = [0u8; MAX_ENCODED_FRAME_SIZE];
    for n in [0usize, 1, 2, 100, MAX_FRAME_SIZE] {
        let payload: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let k = encode_frame(&payload, &mut out).expect("fits");
        assert_eq!(k, n + 3);
        assert_eq!(out[0], b'>');
        assert_eq!(u16::from_le_bytes([out[1], out[2]]) as usize, n);
    }
    assert!(encode_frame(&[0; MAX_FRAME_SIZE + 1], &mut out).is_none());
    assert!(encode_frame(&vec![0; 70_000], &mut out).is_none());
}

// ---------------- KISS ----------------

fn model_kiss(bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = vec![];
    let (mut active, mut esc, mut buf) = (false, false, Vec::<u8>::new());
    for &b in bytes {
        if b == FEND {
            if active && !buf.is_empty() {
                out.push((buf[0], buf[1..].to_vec()));
            }
            buf.clear();
            esc = false;
            active = true;
            continue;
        }
        if !active {
            continue;
        }
        if b == FESC {
            esc = true;
            continue;
        }
        let mut b = b;
        if esc {
            esc = false;
            b = match b {
                TFEND => FEND,
                TFESC => FESC,
                _ => continue,
            };
        }
        if buf.len() < KISS_MAX_FRAME_SIZE {
            buf.push(b);
        } else {
            buf.clear();
            esc = false;
            active = false;
        }
    }
    out
}

#[test]
fn kiss_decoder_matches_model() {
    let mut r = Rng(999);
    for it in 0..4000 {
        let n = match it % 4 {
            0 => r.below(40),
            1 => 500 + r.below(60),
            _ => r.below(1200),
        };
        let alphabet = [FEND, FESC, TFEND, TFESC, 0, 1, 0x55];
        let s: Vec<u8> = (0..n)
            .map(|_| {
                if it % 2 == 0 {
                    alphabet[r.below(alphabet.len())]
                } else if r.below(40) == 0 {
                    FEND
                } else {
                    r.byte()
                }
            })
            .collect();
        let mut d = KissDecoder::new();
        let mut got = vec![];
        for &b in &s {
            if let Some(f) = d.push(b) {
                got.push((f.type_byte, f.data.to_vec()));
            }
        }
        assert_eq!(got, model_kiss(&s), "case {it}");
    }
}

#[test]
fn kiss_encode_decode_roundtrip_all_sizes() {
    let mut r = Rng(31337);
    let mut out = [0u8; KISS_MAX_ENCODED_FRAME_SIZE];
    for n in (0..=KISS_MAX_FRAME_SIZE)
        .step_by(7)
        .chain([KISS_MAX_FRAME_SIZE - 1, KISS_MAX_FRAME_SIZE])
    {
        // worst case: all escapable
        for mode in 0..3 {
            let data: Vec<u8> = (0..n)
                .map(|_| match mode {
                    0 => FEND,
                    1 => FESC,
                    _ => {
                        if r.below(2) == 0 {
                            FEND
                        } else {
                            r.byte()
                        }
                    }
                })
                .collect();
            let ty = [0u8, 0xC0, 0xDB, 0xFF][r.below(4)];
            let k = encode(ty, &data, &mut out);
            if n + 1 > KISS_MAX_FRAME_SIZE {
                // type byte + data > max frame: decoder cannot accept; encode itself may succeed
            }
            assert!(k > 0, "n={n} should fit in KISS_MAX_ENCODED_FRAME_SIZE");
            let mut d = KissDecoder::new();
            let mut got = vec![];
            for &b in &out[..k] {
                if let Some(f) = d.push(b) {
                    got.push((f.type_byte, f.data.to_vec()));
                }
            }
            if n < KISS_MAX_FRAME_SIZE {
                assert_eq!(got, vec![(ty, data.clone())], "n={n} mode={mode}");
            }
        }
    }
}

#[test]
fn kiss_encode_small_buffers_never_panic() {
    let data = [FEND, FESC, 1, 2, 3, FEND];
    for cap in 0..30 {
        let mut out = vec![0u8; cap];
        let k = encode(0xC0, &data, &mut out);
        assert!(k <= cap);
        let k = encode_hardware(1, &data, &mut out);
        assert!(k <= cap);
    }
    let mut big = vec![0u8; KISS_MAX_ENCODED_FRAME_SIZE];
    assert_eq!(
        encode_hardware(1, &vec![0; KISS_MAX_FRAME_SIZE + 1], &mut big),
        0
    );
    // largest hardware frame, all escapes, fits the documented buffer
    assert!(encode_hardware(FEND, &vec![FEND; KISS_MAX_FRAME_SIZE], &mut big) > 0);
}

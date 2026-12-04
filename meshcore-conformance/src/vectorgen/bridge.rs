//! Bridge suite: the packet bridges of upstream MeshCore (`helpers/bridges/BridgeBase.cpp`,
//! `RS232Bridge.cpp`, `ESPNowBridge.cpp`), compiled unmodified over a scripted serial port, ESP-NOW
//! and `PacketManager` (`oracle/src/bridge_harness.cpp`). Upstream only: ZephCore has no bridges.
//!
//! Kinds: `fletcher`; `serial_tx` and `espnow_tx` (a mesh packet in, the frame the bridge wrote out);
//! `serial_rx` and `espnow_rx` (bytes or a frame in, the packets the bridge queued with
//! `queueInbound`, and how many it allocated, which is the number of frames whose checksum was good).
//!
//! The frames fed to the RX side are built here (magic, length, `fletcher16` from the oracle, XOR),
//! or are TX output of the oracle; only the bridge's answer is an expected value. Packets that upstream
//! cannot send (under 3 bytes, or over 254) have no TX case; the RX sweep covers every payload length
//! 1..=256. A TX case also holds for `sendPacket` called twice (one write): the harness does both.

use super::{Rng, Sources, emit, hex};
use crate::ffi_bridge::{up_espnow_rx, up_espnow_tx, up_fletcher16, up_rs232_rx, up_rs232_tx};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Packet bridges of upstream MeshCore (BridgeBase, RS232Bridge, ESPNowBridge, compiled unmodified over a scripted serial port, ESP-NOW and PacketManager): Fletcher-16, serial frames for every sendable length, serial RX streams (garbage, C0 C0 3E, bad length, bad checksum, truncation), ESP-NOW frames with several secrets and their decoding";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "src/helpers/bridges/BridgeBase.cpp",
        "src/helpers/bridges/BridgeBase.h",
        "src/helpers/bridges/RS232Bridge.cpp",
        "src/helpers/bridges/RS232Bridge.h",
        "src/helpers/bridges/ESPNowBridge.cpp",
        "src/helpers/bridges/ESPNowBridge.h",
        "src/helpers/AbstractBridge.h",
        "src/helpers/SimpleMeshTables.h",
        "src/helpers/CommonCLI.h",
    ],
    zephcore: &[],
    up_project: Some(
        "MeshCore src/helpers/bridges (BridgeBase, RS232Bridge, ESPNowBridge) over oracle/bshim (HardwareSerial, WiFi, esp_now, esp_wifi, RTClib) and a scripted serial port, ESP-NOW and PacketManager",
    ),
    zc_project: Some("(not used: ZephCore has no bridges)"),
};

/// ESP-NOW secrets: the default, one character, the longest (15), and one with high bytes.
const SECRETS: [&[u8]; 4] = [
    b"LVSITANOS",
    b"x",
    b"123456789012345",
    b"\x80\xff\xa5k\x01 Z",
];
const BROADCAST: &str = "ffffffffffff";

/// A mesh packet of exactly `len` bytes (3..=254) in wire form.
fn packet(rng: &mut Rng, len: usize, max_path_hint: usize) -> Vec<u8> {
    assert!((3..=254).contains(&len));
    let ty = (rng.below(16)) as u8;
    let mut raw = Vec::with_capacity(len);
    // route: 0 transport flood, 1 flood, 2 direct, 3 transport direct
    let transport = len > 190 || (len.is_multiple_of(5) && len >= 7);
    let route: u8 = if transport {
        [0, 3][(len / 5) % 2]
    } else {
        1 + (len % 2) as u8
    };
    raw.push((ty << 2) | route);
    let fixed = if transport { 6 } else { 2 };
    if transport {
        raw.extend(rng.bytes(4));
    }
    // payload 184 once the path is needed, else everything after the fixed part
    let (path_bytes, payload) = if len - fixed <= 184 {
        (0, len - fixed)
    } else {
        (len - fixed - 184, 184)
    };
    assert!(path_bytes <= max_path_hint.min(64));
    if path_bytes == 0 {
        raw.push(0);
    } else if path_bytes == 64 || (path_bytes.is_multiple_of(2) && rng.below(2) == 1) {
        raw.push(0x40 | (path_bytes / 2) as u8); // 2-byte hashes
    } else {
        raw.push(path_bytes as u8); // 1-byte hashes (at most 63)
    }
    raw.extend(rng.bytes(path_bytes));
    raw.extend(rng.bytes(payload));
    assert_eq!(raw.len(), len);
    raw
}

/// `C0 3E ‖ len ‖ payload ‖ fletcher16(payload)`.
fn serial_frame(payload: &[u8]) -> Vec<u8> {
    let mut f = vec![0xC0, 0x3E];
    f.extend((payload.len() as u16).to_be_bytes());
    f.extend(payload);
    f.extend(up_fletcher16(payload).to_be_bytes());
    f
}

/// `C0 3E ‖ XOR(secret, fletcher16(payload) ‖ payload)`, built here for inputs the oracle's TX cannot make.
fn espnow_frame(payload: &[u8], secret: &[u8]) -> Vec<u8> {
    let mut body = up_fletcher16(payload).to_be_bytes().to_vec();
    body.extend(payload);
    for (i, b) in body.iter_mut().enumerate() {
        *b ^= secret[i % secret.len()];
    }
    let mut f = vec![0xC0, 0x3E];
    f.extend(body);
    f
}

fn unhex_s(v: &Value) -> Vec<u8> {
    super::unhex(v.as_str().expect("hex string"))
}

fn rx_expect(r: &Value) -> Value {
    json!({"allocs": r["allocs"], "delivered": r["delivered"]})
}

fn fletcher(out: &mut Vec<Value>) {
    let mut rng = Rng(0x4252_4447_464c_0001);
    let mut n = 0;
    let mut add = |out: &mut Vec<Value>, data: &[u8], note: &str| {
        emit(
            out,
            &format!("bridge/fletcher/{n:03}"),
            "fletcher",
            json!({"data": hex(data)}),
            Some(json!({"sum": hex(&up_fletcher16(data).to_be_bytes())})),
            None,
            Some(note),
        );
        n += 1;
    };
    add(out, b"", "empty");
    add(out, b"abcde", "Wikipedia example: 0xC8F0");
    add(out, b"abcdef", "Wikipedia example: 0x2057");
    add(out, b"abcdefgh", "Wikipedia example: 0x0627");
    for len in [1usize, 2, 3, 254, 255, 256, 257, 510, 511, 765] {
        add(out, &vec![0xFF; len], "0xFF is 0 mod 255");
        add(out, &vec![0xFE; len], "0xFE");
    }
    add(out, &[0; 300], "zeros");
    add(out, &(0..=255u8).collect::<Vec<_>>(), "0..=255");
    add(out, &[0x01; 256], "ones: sum1 wraps at 255");
    for len in (1..=24).chain([63, 64, 127, 128, 184, 250, 255, 256, 300, 1000]) {
        add(out, &rng.bytes(len), "random");
    }
}

fn serial_tx(out: &mut Vec<Value>) {
    let mut rng = Rng(0x4252_4447_5458_0001);
    for len in 3..=254usize {
        let raw = packet(&mut rng, len, 64);
        let r = up_rs232_tx(&raw);
        assert_eq!(r["parsed"], true, "{len}");
        assert_eq!(r["canonical"], true, "{len}");
        assert_eq!(r["writes"].as_array().unwrap().len(), 1, "{len}: one write");
        emit(
            out,
            &format!("bridge/serial_tx/{len:03}"),
            "serial_tx",
            json!({"raw": hex(&raw)}),
            Some(json!({"frame": r["writes"][0]})),
            None,
            (len == 3).then_some("a mesh packet of this length (raw bytes, as Packet::writeTo) and the one Stream::write the bridge made; length 3 is the shortest packet readFrom accepts"),
        );
    }
}

struct Rx {
    id: String,
    stream: Vec<u8>,
    now: u32,
    delay: u16,
    note: &'static str,
}

fn serial_rx(out: &mut Vec<Value>) {
    let mut rng = Rng(0x4252_4447_5258_0001);
    let mut cases: Vec<Rx> = Vec::new();
    let mut add = |id: &str, stream: Vec<u8>, now: u32, delay: u16, note: &'static str| {
        cases.push(Rx {
            id: id.to_string(),
            stream,
            now,
            delay,
            note,
        })
    };
    // every payload length: a packet where one exists, else random bytes (readFrom refuses them)
    for len in 1..=256usize {
        let payload = if (3..=254).contains(&len) {
            packet(&mut rng, len, 64)
        } else {
            rng.bytes(len)
        };
        add(
            &format!("len-{len:03}"),
            serial_frame(&payload),
            1000 + len as u32 * 37,
            ((len * 13) % 2000) as u16,
            if len == 1 {
                "one frame per payload length 1..=256 (256 = MAX_TRANS_UNIT + 1, the largest the length check accepts): a packet where one exists; lengths 1, 2, 255 and 256 cannot be a packet, so the checksum is good (allocs 1) and readFrom refuses"
            } else {
                ""
            },
        );
    }
    let p = |rng: &mut Rng, len| packet(rng, len, 64);
    let (a, b, c) = (p(&mut rng, 40), p(&mut rng, 77), p(&mut rng, 120));
    let (fa, fb, fc) = (serial_frame(&a), serial_frame(&b), serial_frame(&c));
    let no_c0 = |v: Vec<u8>| -> Vec<u8> { v.into_iter().filter(|&x| x != 0xC0).collect() };
    add("empty", vec![], 5, 500, "no bytes");
    add(
        "garbage",
        no_c0(rng.bytes(300)),
        10,
        500,
        "300 bytes without C0: nothing starts a frame",
    );
    let mut s = rng.bytes(64);
    s.extend(&fa);
    add(
        "garbage-then-frame",
        s,
        20,
        500,
        "random bytes (may hold C0 and 3E), then a frame: resynchronises unless the garbage ends mid-frame",
    );
    let mut s = vec![0x00, 0x3E, 0xFF, 0x13, 0xC0, 0x01, 0x3E];
    s.extend(&fa);
    add(
        "garbage-with-c0-then-frame",
        s,
        21,
        500,
        "C0 followed by a byte that is not 3E restarts the magic search",
    );
    let mut s = vec![0xC0];
    s.extend(&fa);
    add(
        "c0-c0-3e",
        s,
        30,
        500,
        "C0 C0 3E: the second C0 starts the magic again",
    );
    let mut s = vec![0xC0, 0xC0, 0xC0, 0xC0];
    s.extend(&fa);
    add("c0-run", s, 31, 500, "four C0 in a row, then a frame");
    let mut s = vec![0xC0, 0x3E];
    s.extend(&fa);
    add(
        "half-magic-then-frame",
        s,
        32,
        500,
        "a whole magic with no frame behind it swallows the next frame's magic as a length (C03E is over the limit): that frame is lost",
    );
    for (name, len) in [("257", 257u16), ("ffff", 0xFFFF), ("0200", 0x200)] {
        let mut s = vec![0xC0, 0x3E];
        s.extend(len.to_be_bytes());
        s.extend(&fa);
        add(
            &format!("bad-length-{name}-then-frame"),
            s,
            40,
            500,
            "a length field over 256 resets at its second byte; the frame that follows is read from its first C0",
        );
    }
    let mut bad = fa.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    let mut s = bad.clone();
    s.extend(&fb);
    add(
        "bad-sum-low-then-frame",
        s,
        50,
        500,
        "low checksum byte wrong: dropped, the next frame is read",
    );
    let mut bad = fa.clone();
    let n = bad.len();
    bad[n - 2] ^= 0x80;
    let mut s = bad;
    s.extend(&fb);
    add(
        "bad-sum-high-then-frame",
        s,
        51,
        500,
        "high checksum byte wrong",
    );
    let mut bad = fb.clone();
    bad[10] ^= 0x04;
    let mut s = fa.clone();
    s.extend(&bad);
    s.extend(&fc);
    add(
        "bad-payload-between-good",
        s,
        52,
        500,
        "good, a payload bit flipped, good",
    );
    let mut bad = serial_frame(&fa);
    *bad.last_mut().unwrap() ^= 0x01;
    let mut s = bad;
    s.extend(&fb);
    add(
        "frame-inside-bad-frame",
        s,
        53,
        500,
        "a good frame carried as the payload of a frame with a bad checksum: lost with it",
    );
    let mut s = serial_frame(&fa);
    s.extend(serial_frame(&fb));
    add(
        "frame-inside-good-frame",
        s,
        54,
        500,
        "two frames back to back (the second one is not nested): both delivered",
    );
    let mut s = fa[..12].to_vec();
    s.extend(&fb);
    s.extend(&fc);
    add(
        "truncated-then-frames",
        s,
        55,
        500,
        "a frame cut short: the next frame's bytes fill it up, the checksum fails, and the bytes after are read as a new search",
    );
    let mut s = fa.clone();
    s.extend(&fb);
    s.extend(&fc);
    add("three-frames", s, 60, 500, "three good frames");
    let mut s = fa.clone();
    s.extend(&fa);
    add(
        "duplicate-frame",
        s,
        61,
        500,
        "the same packet twice: the seen table drops the second (allocs 2, one delivered)",
    );
    let mut s = vec![0xC0, 0x3E, 0, 0, 0, 0];
    s.extend(&fa);
    add(
        "zero-length-frame",
        s,
        62,
        500,
        "length 0, checksum 0 is a good frame; readFrom refuses it",
    );
    let mut s = serial_frame(&[0x01, 0xC0, 1, 2, 3, 4, 5, 6]);
    s.extend(&fb);
    add(
        "bad-path-len-packet",
        s,
        63,
        500,
        "checksum good, path length byte invalid: refused by readFrom",
    );
    let mut s = serial_frame(&[0x05, 0x02, 0xAA]);
    s.extend(&fa);
    add(
        "path-overruns-packet",
        s,
        64,
        500,
        "checksum good, the path is longer than the packet: refused",
    );
    let mut s = vec![0xC0, 0x3E, 0x00];
    s.extend(&fa);
    add(
        "split-length",
        s,
        65,
        500,
        "a frame whose length high byte is 00 and low byte is the next frame's C0: 192 bytes expected, the rest of the stream is swallowed",
    );
    add(
        "clock-wrap",
        fa.clone(),
        0xFFFF_FF00,
        500,
        "millis + bridge_delay wraps past u32::MAX",
    );
    add("delay-zero", fa.clone(), 1234, 0, "bridge_delay 0");
    add(
        "delay-max",
        fa.clone(),
        1234,
        65535,
        "bridge_delay 65535 (a uint16_t)",
    );
    for r in cases {
        let res = up_rs232_rx(&r.stream, r.now, r.delay);
        emit(
            out,
            &format!("bridge/serial_rx/{}", r.id),
            "serial_rx",
            json!({"stream": hex(&r.stream), "now": r.now, "delay": r.delay}),
            Some(rx_expect(&res)),
            None,
            (!r.note.is_empty()).then_some(r.note),
        );
    }
}

/// ESP-NOW packet lengths with a TX case, per secret.
fn espnow_lens() -> Vec<usize> {
    let mut v: Vec<usize> = (3..=12).collect();
    v.extend([
        16, 17, 31, 32, 33, 63, 64, 65, 100, 127, 128, 129, 150, 183, 184, 185, 186, 187, 188, 200,
        220, 240, 244, 245, 246,
    ]);
    v
}

fn espnow(out: &mut Vec<Value>) {
    let mut rng = Rng(0x4252_4447_4e4f_0001);
    // TX, and for each TX frame an RX case that decodes the oracle's own output
    let mut frames: Vec<(usize, Vec<u8>, Vec<u8>)> = Vec::new(); // (secret index, packet, frame)
    for (si, secret) in SECRETS.iter().enumerate() {
        for len in espnow_lens() {
            let raw = packet(&mut rng, len, 60);
            let r = up_espnow_tx(secret, &raw);
            assert_eq!(r["parsed"], true);
            assert_eq!(r["canonical"], true);
            assert_eq!(r["running"], true);
            assert_eq!(r["sends"].as_array().unwrap().len(), 1, "one send");
            assert_eq!(r["dests"][0], BROADCAST);
            let frame = unhex_s(&r["sends"][0]);
            assert_eq!(frame.len(), len + 4);
            emit(
                out,
                &format!("bridge/espnow_tx/s{si}/{len:03}"),
                "espnow_tx",
                json!({"secret": hex(secret), "raw": hex(&raw)}),
                Some(json!({"frame": r["sends"][0], "dest": BROADCAST})),
                None,
                (si == 0 && len == 3).then_some("secret as hex bytes (at most 15, no NUL); one esp_now_send to the broadcast address; s0 is the default LVSITANOS, s1 one character, s2 fifteen, s3 has bytes over 0x7F"),
            );
            frames.push((si, raw, frame));
        }
    }
    let mut n = 0;
    let mut rx = |out: &mut Vec<Value>,
                  tag: &str,
                  secret: &[u8],
                  frame: &[u8],
                  now: u32,
                  delay: u16,
                  note: &str| {
        let res = up_espnow_rx(secret, frame, now, delay);
        emit(
            out,
            &format!("bridge/espnow_rx/{n:03}-{tag}"),
            "espnow_rx",
            json!({"secret": hex(secret), "frame": hex(frame), "now": now, "delay": delay}),
            Some(rx_expect(&res)),
            None,
            (!note.is_empty()).then_some(note),
        );
        n += 1;
        res
    };
    for (i, (si, raw, frame)) in frames.iter().enumerate() {
        let res = rx(
            out,
            "decode",
            SECRETS[*si],
            frame,
            2000 + i as u32,
            (i % 700) as u16,
            if i == 0 {
                "the oracle's own TX frame decoded again, per secret and length"
            } else {
                ""
            },
        );
        assert_eq!(res["delivered"][0]["raw"], hex(raw), "round trip");
    }
    // another network
    for (si, len_idx) in [
        (0usize, 0usize),
        (0, 12),
        (0, 34),
        (1, 20),
        (2, 5),
        (3, 34),
        (2, 33),
    ] {
        let (_, _, frame) = &frames[si * espnow_lens().len() + len_idx];
        let other = SECRETS[(si + 1) % SECRETS.len()];
        rx(
            out,
            "wrong-secret",
            other,
            frame,
            100,
            500,
            "a frame from another network: the checksum fails (a 16-bit check, so about 1 in 65536 would pass)",
        );
    }
    let good = frames[12].2.clone(); // secret 0
    let s0 = SECRETS[0];
    for len in [0usize, 1, 2, 3] {
        rx(
            out,
            "short",
            s0,
            &good[..len],
            100,
            500,
            "under 4 bytes: ignored",
        );
    }
    let mut four = vec![0xC0, 0x3E];
    four.extend(&espnow_frame(&[], s0)[2..]);
    rx(
        out,
        "empty-payload",
        s0,
        &four,
        100,
        500,
        "4 bytes, checksum 0: a good frame with an empty packet; readFrom refuses",
    );
    for len in [249usize, 250, 251, 252, 255, 300] {
        let payload = rng.bytes(len - 4);
        rx(
            out,
            "long",
            s0,
            &espnow_frame(&payload, s0),
            100,
            500,
            "a frame of this length (checksum good) over 250 bytes is ignored; 249 and 250 pass the size check, then readFrom decides",
        );
    }
    for k in [0usize, 1] {
        let mut bad = good.clone();
        bad[k] ^= 0x01;
        rx(out, "bad-magic", s0, &bad, 100, 500, "a magic byte changed");
    }
    let mut bad = good.clone();
    bad.swap(0, 1);
    rx(out, "bad-magic", s0, &bad, 100, 500, "magic bytes swapped");
    for k in [2usize, 3, 4, 9, good.len() - 1] {
        let mut bad = good.clone();
        bad[k] ^= 0x10;
        rx(
            out,
            "bad-sum",
            s0,
            &bad,
            100,
            500,
            "one bit flipped after the magic: checksum fails",
        );
    }
    let nonsense: [&[u8]; 4] = [
        &[0x01, 0xC0, 1, 2, 3, 4],
        &[0x05, 0x02, 0xAA, 0xBB],
        &[0x01, 0x00],
        b"hello, bridge",
    ];
    for p in nonsense {
        for secret in [s0, SECRETS[1]] {
            rx(
                out,
                "unparsable",
                secret,
                &espnow_frame(p, secret),
                100,
                500,
                "checksum good, not a mesh packet: allocated, then refused",
            );
        }
    }
    rx(
        out,
        "clock-wrap",
        s0,
        &good,
        0xFFFF_FF00,
        500,
        "millis + bridge_delay wraps",
    );
    rx(out, "delay-zero", s0, &good, 77, 0, "");
    rx(out, "delay-max", s0, &good, 77, 65535, "");
    // an unencrypted-looking frame sent to a node with a secret, and a frame that decodes under a longer key prefix
    let plain = {
        let mut f = vec![0xC0, 0x3E];
        f.extend(up_fletcher16(&frames[0].1).to_be_bytes());
        f.extend(&frames[0].1);
        f
    };
    rx(
        out,
        "plain-to-keyed",
        s0,
        &plain,
        100,
        500,
        "a frame sent without XOR does not pass for a node with a secret",
    );
}

/// All cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    fletcher(&mut out);
    serial_tx(&mut out);
    serial_rx(&mut out);
    espnow(&mut out);
    out
}

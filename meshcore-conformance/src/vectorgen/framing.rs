//! Framing suite: companion serial '<'/'>' framing (upstream ArduinoSerialInterface, ZephCore USB
//! deframer/writer) and KISS modem sessions (the real KissModem classes).

use super::{Rng, Sources, emit, hex};
use crate::ffi::{Oracle, up_encrypt_then_mac};
use crate::ffi_p2::{Kiss, KissConfig, RADIO_BUSY, RADIO_FAIL_NEXT, RADIO_REFUSE, RADIO_WRITE_CAP};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Companion serial framing (writeFrame / checkRecvFrame; ZephCore USB usb_rx_work_fn) and KISS modem sessions (KissModem over a scripted serial line, radio and clock)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "src/helpers/ArduinoSerialInterface.cpp",
        "src/helpers/ArduinoSerialInterface.h",
        "src/helpers/BaseSerialInterface.h",
        "examples/kiss_modem/KissModem.cpp",
        "examples/kiss_modem/KissModem.h",
    ],
    zephcore: &[
        "zephcore/adapters/usb/ZephyrCompanionUSB.cpp",
        "zephcore/adapters/transport/companion_framing.h",
        "zephcore/app/KissModem.cpp",
        "zephcore/app/KissModem.h",
        "zephcore/src/Utils.cpp",
    ],
    up_project: Some(
        "MeshCore helpers/ArduinoSerialInterface.cpp, examples/kiss_modem/KissModem.cpp (+ src/ Identity, Utils, orlp, rweather)",
    ),
    zc_project: Some(
        "ZephCore adapters/usb/ZephyrCompanionUSB.cpp (rx/tx functions extracted), app/KissModem.cpp (+ src/Utils.cpp over the host PSA model, Monocypher)",
    ),
};

fn both_events(f: impl Fn(Oracle) -> Value) -> (Option<Value>, Option<Value>) {
    (Some(f(Oracle::Upstream)), Some(f(Oracle::Zephcore)))
}

fn serial_cases(out: &mut Vec<Value>) {
    for (i, len) in [0usize, 1, 2, 10, 175, 176, 177, 255, 300]
        .into_iter()
        .enumerate()
    {
        let payload: Vec<u8> = (0..len)
            .map(|k| (k as u8).wrapping_mul(37).wrapping_add(0x3c))
            .collect();
        let (u, z) = both_events(|o| {
            let (r, bytes) = o.frame_encode(&payload);
            json!({"returned": r, "wire": hex(&bytes)})
        });
        emit(
            out,
            &format!("framing/encode/{i}-len{len}"),
            "frame_encode",
            json!({"payload": hex(&payload)}),
            u,
            z,
            Some(
                "writeFrame(src,len): `returned` is the function's result, `wire` the bytes put on the serial line",
            ),
        );
    }
    let fr = |b: &[u8]| -> Vec<u8> {
        let mut v = vec![b'<', b.len() as u8, (b.len() >> 8) as u8];
        v.extend_from_slice(b);
        v
    };
    let body = |n: usize, seed: u8| -> Vec<u8> { (0..n).map(|k| (k as u8) ^ seed).collect() };
    type Chunks = Vec<(u32, Vec<u8>)>;
    let mut dec: Vec<(&str, Chunks, &str)> = vec![
        ("simple", vec![(0, fr(&[0x16, 0x03]))], ""),
        (
            "two-in-one-chunk",
            vec![(0, [fr(&[1, 2, 3]), fr(&[4])].concat())],
            "",
        ),
        (
            "byte-by-byte",
            fr(&body(20, 5)).into_iter().map(|b| (0, vec![b])).collect(),
            "",
        ),
        (
            "declared-0",
            vec![(0, [vec![b'<', 0, 0], fr(&[7, 8])].concat())],
            "length 0: upstream returns to idle (no frame); ZephCore resyncs",
        ),
        ("declared-1", vec![(0, fr(&[0x42]))], ""),
        (
            "declared-176",
            vec![(0, fr(&body(176, 1)))],
            "MAX_FRAME_SIZE",
        ),
        (
            "declared-177",
            vec![(0, [fr(&body(177, 2)), fr(&[9])].concat())],
            "upstream: reads all 177 bytes, returns the first 176 (truncation); ZephCore: refuses the length and resyncs on the next '<'",
        ),
        (
            "declared-300",
            vec![(0, [fr(&body(300, 3)), fr(&[9])].concat())],
            "the body contains '<' (0x3c) bytes",
        ),
        (
            "declared-65535-partial",
            vec![(0, [vec![b'<', 0xff, 0xff], body(400, 4)].concat())],
            "",
        ),
        (
            "noise-before",
            vec![(0, [b"\x00\xff>\x10".to_vec(), fr(&[5, 6])].concat())],
            "non-printable noise before '<'",
        ),
        (
            "lt-inside-body",
            vec![(0, fr(&[b'<', 3, 0, b'<', b'<']))],
            "",
        ),
        (
            "split-header",
            vec![
                (0, vec![b'<']),
                (1, vec![2]),
                (2, vec![0, 0xaa]),
                (3, vec![0xbb]),
            ],
            "",
        ),
        (
            "text-before",
            vec![(0, b"hello".to_vec()), (5, fr(&[0x16]))],
            "printable bytes before any session: ZephCore enters its text-CLI line mode (banner + echo); upstream ignores bytes until '<'",
        ),
        (
            "text-line",
            vec![(0, b"ver\r".to_vec()), (10, fr(&[0x16]))],
            "ZephCore dispatches 'ver' as a CLI line and starts a TEXT session",
        ),
        (
            "binary-then-text",
            vec![(0, fr(&[0x16])), (1, b"abc\r".to_vec()), (2, fr(&[0x01]))],
            "after a binary session starts, printable bytes are ignored by ZephCore",
        ),
        (
            "timeout-2001",
            vec![
                (0, vec![b'<', 4, 0, 1]),
                (2001, vec![2, 3, 4]),
                (2002, fr(&[9])),
            ],
            "ZephCore resets a partial frame when bytes arrive more than 2000 ms after its '<'",
        ),
        (
            "timeout-2000",
            vec![(0, vec![b'<', 4, 0, 1]), (2000, vec![2, 3, 4])],
            "2000 ms is not yet a timeout (strict >)",
        ),
        ("backspace-text", vec![(0, b"ab\x7fc\r".to_vec())], ""),
    ];
    dec.push((
        "max-then-min",
        vec![(0, [fr(&body(176, 9)), fr(&[1])].concat())],
        "",
    ));
    for (i, (label, chunks, note)) in dec.into_iter().enumerate() {
        let input = json!({"chunks": chunks.iter().map(|(t, b)| json!({"t": t, "bytes": hex(b)})).collect::<Vec<_>>()});
        let (u, z) = both_events(|o| json!({"events": o.frame_decode(&chunks)}));
        emit(
            out,
            &format!("framing/decode/{i:02}-{label}"),
            "frame_decode",
            input,
            u,
            z,
            Some(if note.is_empty() {
                "events: frame = a completed inbound frame (cli/echo exist only on ZephCore)"
            } else {
                note
            }),
        );
    }
}

// ---------------------------------------------------------------- KISS

pub(crate) const FEND: u8 = 0xC0;
pub(crate) const FESC: u8 = 0xDB;

pub(crate) fn kiss_frame(ty: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![FEND];
    for &b in std::iter::once(&ty).chain(data) {
        match b {
            FEND => v.extend_from_slice(&[FESC, 0xDC]),
            FESC => v.extend_from_slice(&[FESC, 0xDD]),
            _ => v.push(b),
        }
    }
    v.push(FEND);
    v
}
pub(crate) fn hw(sub: u8, data: &[u8]) -> Vec<u8> {
    kiss_frame(0x06, &[&[sub][..], data].concat())
}

/// One step of a KISS session.
#[derive(Clone)]
pub(crate) enum Ev {
    In(Vec<u8>),
    Rx(i8, i8, Vec<u8>),
    Radio(&'static str, i32),
}

pub(crate) struct Session {
    pub(crate) label: &'static str,
    pub(crate) callbacks: bool,
    pub(crate) temp: f32,
    pub(crate) write_cap: i32,
    pub(crate) t_end: u32,
    pub(crate) events: Vec<(u32, Ev)>,
    pub(crate) note: &'static str,
}

pub(crate) fn kiss_identity() -> ([u8; 64], [u8; 32]) {
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = 0x4b ^ i as u8;
    }
    let (pubk, prv) = Oracle::Upstream.keypair(&seed);
    (prv, pubk)
}

pub(crate) fn run_kiss(
    o: Oracle,
    s: &Session,
    prv: &[u8; 64],
    pubk: &[u8; 32],
    rng: &[u8],
) -> Value {
    let mut id = [0u8; 96];
    id[..64].copy_from_slice(prv);
    id[64..].copy_from_slice(pubk);
    let cfg = KissConfig {
        self_prv_pub: id,
        rng: std::ptr::null(),
        rng_len: 0,
        airtime_base_ms: 40,
        airtime_per_byte_ms: 1,
        callbacks: s.callbacks as i32,
        battery_mv: 3987,
        mcu_temp_c: s.temp,
        write_cap: s.write_cap,
    };
    let mut k = Kiss::new(o, cfg, rng.to_vec());
    let mut evs = Vec::new();
    for t in 0..=s.t_end {
        k.tick(t);
        for (_, e) in s.events.iter().filter(|(et, _)| *et == t) {
            match e {
                Ev::In(b) => k.input(b),
                Ev::Rx(snr, rssi, b) => k.rx(*snr, *rssi, b),
                Ev::Radio(w, v) => k.radio(
                    match *w {
                        "busy" => RADIO_BUSY,
                        "refuse" => RADIO_REFUSE,
                        "fail_next" => RADIO_FAIL_NEXT,
                        _ => RADIO_WRITE_CAP,
                    },
                    *v,
                ),
            }
        }
        k.run_loop();
        evs.extend(k.events());
    }
    json!({"out": evs})
}

fn sessions(prv: &[u8; 64], pubk: &[u8; 32]) -> Vec<Session> {
    let mut rng = Rng(0x4b49_5353_0000_0001);
    let msg = b"sign me \xc0\xdb";
    let sig = Oracle::Upstream.sign(prv, pubk, msg);
    let peer = rng.arr::<32>();
    let secret: [u8; 32] = rng.arr();
    let ct = up_encrypt_then_mac(&secret, b"hello kiss \xc0");
    let mut bad_ct = ct.clone();
    bad_ct[0] ^= 1;
    let q = |sub: u8, d: &[u8]| Ev::In(hw(sub, d));
    let s = |label, events: Vec<(u32, Ev)>, note| Session {
        label,
        callbacks: true,
        temp: 23.45,
        write_cap: 4096,
        t_end: 5,
        events,
        note,
    };
    let mut v = vec![
        s("ping", vec![(0, q(0x17, &[]))], ""),
        s("get-identity", vec![(0, q(0x01, &[]))], ""),
        s(
            "get-random",
            vec![
                (0, q(0x02, &[8])),
                (1, q(0x02, &[0])),
                (2, q(0x02, &[65])),
                (3, q(0x02, &[])),
                (4, q(0x02, &[64])),
            ],
            "RNG bytes come from the session rng",
        ),
        s(
            "hash-escapes",
            vec![(0, q(0x08, &[0xc0, 0xdb, 0xdc, 0xdd])), (1, q(0x08, &[]))],
            "",
        ),
        s("sign", vec![(0, q(0x04, msg)), (1, q(0x04, &[]))], ""),
        s(
            "verify",
            vec![
                (0, q(0x03, &[&pubk[..], &sig[..], msg].concat())),
                (1, q(0x03, &[&pubk[..], &[0u8; 64][..], msg].concat())),
                (2, q(0x03, &[&pubk[..], &sig[..]].concat())),
            ],
            "valid, invalid, too short (needs pub+sig+1)",
        ),
        s(
            "encrypt-decrypt",
            vec![
                (0, q(0x05, &[&secret[..], b"hello kiss \xc0"].concat())),
                (1, q(0x06, &[&secret[..], &ct[..]].concat())),
                (2, q(0x06, &[&secret[..], &bad_ct[..]].concat())),
                (3, q(0x05, &secret)),
                (4, q(0x06, &[&secret[..], &ct[..2]].concat())),
            ],
            "",
        ),
        s(
            "key-exchange",
            vec![(0, q(0x07, &peer)), (1, q(0x07, &peer[..31]))],
            "",
        ),
        s(
            "radio-config",
            vec![
                (
                    0,
                    q(0x09, &[0x20, 0x8b, 0xd5, 0x33, 0x24, 0xf4, 0, 0, 8, 5]),
                ),
                (1, q(0x0b, &[])),
                (2, q(0x0a, &[22])),
                (3, q(0x0c, &[])),
                (4, q(0x09, &[1, 2, 3])),
            ],
            "set radio 869.525 MHz / 62.5 kHz SF8 CR5",
        ),
        s(
            "radio-config-out-of-range",
            vec![
                (0, q(0x09, &[0x40, 0x42, 0x0f, 0, 0x24, 0xf4, 0, 0, 8, 5])),
                (
                    1,
                    q(0x09, &[0x20, 0x8b, 0xd5, 0x33, 0x24, 0xf4, 0, 0, 13, 5]),
                ),
            ],
            "1 MHz, then SF13: ZephCore range-checks, upstream does not",
        ),
        s(
            "info",
            vec![
                (0, q(0x11, &[])),
                (1, q(0x0d, &[])),
                (1, q(0x0f, &[100])),
                (2, q(0x10, &[])),
                (2, q(0x12, &[])),
                (3, q(0x13, &[])),
                (3, q(0x14, &[])),
                (4, q(0x16, &[])),
                (4, q(0x15, &[0x07])),
                (5, q(0x1a, &[])),
                (5, q(0x19, &[0])),
                (5, q(0x0f, &[])),
            ],
            "",
        ),
        s(
            "channel-busy",
            vec![
                (0, Ev::Radio("busy", 1)),
                (0, q(0x0e, &[])),
                (1, Ev::Radio("busy", 0)),
                (1, q(0x0e, &[])),
            ],
            "",
        ),
        s(
            "unknown-and-ports",
            vec![
                (0, q(0x7f, &[])),
                (1, Ev::In(kiss_frame(0x16, &[0x17]))),
                (2, Ev::In(kiss_frame(0xff, &[1]))),
                (3, Ev::In(vec![FEND, FEND, FEND])),
                (4, Ev::In(kiss_frame(0x07, &[1]))),
            ],
            "unknown hw cmd, port 1, 0xFF return, empty frames, unknown cmd 7",
        ),
        s(
            "escapes-in",
            vec![
                (0, Ev::In(vec![FEND, 0x06, 0x08, FESC, FESC, 0xdc, FEND])),
                (
                    1,
                    Ev::In(vec![FEND, 0x06, 0x08, FESC, FEND, 0x06, 0x17, FEND]),
                ),
                (2, Ev::In(vec![FEND, 0x06, 0x08, FESC, 0x41, 0x42, FEND])),
                (3, Ev::In(vec![0x06, 0x17, FEND])),
                (4, Ev::In(vec![FEND, 0x06, 0x08, FESC, 0xdd, FEND])),
            ],
            "double FESC, FESC then FEND, invalid escape (byte dropped), bytes before the first FEND, valid TFESC",
        ),
        s(
            "frame-512-513",
            vec![
                (
                    0,
                    Ev::In([vec![FEND, 0x06, 0x08], vec![0x55; 510], vec![FEND]].concat()),
                ),
                (
                    1,
                    Ev::In([vec![FEND, 0x06, 0x08], vec![0x55; 511], vec![FEND]].concat()),
                ),
                (2, q(0x17, &[])),
            ],
            "512 buffered bytes (type + sub + 510) is the limit; the 513th byte resets the receiver",
        ),
        s(
            "no-callbacks",
            vec![
                (
                    0,
                    q(0x09, &[0x20, 0x8b, 0xd5, 0x33, 0x24, 0xf4, 0, 0, 8, 5]),
                ),
                (1, q(0x0a, &[1])),
                (2, q(0x0d, &[])),
                (3, q(0x12, &[])),
            ],
            "callbacks not registered -> NO_CALLBACK errors",
        ),
    ];
    v.last_mut().unwrap().callbacks = false;
    let mut nan = s("mcu-temp-nan", vec![(0, q(0x14, &[]))], "board reports NaN");
    nan.temp = f32::NAN;
    v.push(nan);
    let pkt: Vec<u8> = (0..40u8).map(|k| k.wrapping_mul(7) ^ 0xc0).collect();
    let mut tx = s(
        "data-tx",
        vec![(0, Ev::In(kiss_frame(0x00, &pkt)))],
        "CSMA: rng byte <= persistence 63 -> TX_DELAY 500 ms, airtime 40+len ms, TX_DONE 0xF8 01",
    );
    tx.t_end = 700;
    v.push(tx);
    let mut tx2 = s(
        "data-tx-slot-wait",
        vec![
            (0, q(0x02, &[1])),
            (0, Ev::In(kiss_frame(0x01, &[5]))),
            (0, Ev::In(kiss_frame(0x03, &[2]))),
            (0, Ev::In(kiss_frame(0x00, &pkt))),
        ],
        "GET_RANDOM consumes rng 0x10; then 0x80 and 0xf0 (> persistence 63) force two 20 ms slot waits (slottime 2) before 0x20 wins; txdelay 5 = 50 ms",
    );
    tx2.t_end = 400;
    v.push(tx2);
    let mut busy = s(
        "data-tx-busy",
        vec![
            (0, Ev::Radio("busy", 1)),
            (0, Ev::In(kiss_frame(0x00, &pkt))),
            (0, Ev::In(kiss_frame(0x00, &pkt))),
            (500, Ev::Radio("busy", 0)),
        ],
        "second DATA while one is pending -> TX_BUSY error; channel busy delays the send",
    );
    busy.t_end = 1200;
    v.push(busy);
    let mut refuse = s(
        "data-tx-refused",
        vec![
            (0, Ev::Radio("refuse", 2)),
            (0, Ev::In(kiss_frame(0x00, &pkt))),
            (0, Ev::In(kiss_frame(0x05, &[1]))),
        ],
        "full duplex; startSendRaw refused twice: upstream reports TX_DONE 00, ZephCore goes back to CSMA",
    );
    refuse.t_end = 1500;
    v.push(refuse);
    let mut refuse2 = s(
        "data-tx-refused-csma",
        vec![
            (0, Ev::Radio("refuse", 2)),
            (0, Ev::In(kiss_frame(0x01, &[1]))),
            (0, Ev::In(kiss_frame(0x00, &pkt))),
        ],
        "half duplex, txdelay 1 (10 ms); startSendRaw refused twice: upstream reports TX_DONE 00 at once; ZephCore re-enters CSMA (slot wait) while within the wait-clear bound, then sends",
    );
    refuse2.t_end = 2500;
    v.push(refuse2);
    let mut fail = s(
        "data-tx-timeout",
        vec![
            (0, Ev::Radio("fail_next", 1)),
            (0, Ev::In(kiss_frame(0x05, &[1]))),
            (0, Ev::In(kiss_frame(0x00, &pkt))),
        ],
        "transmit never completes: timeout after 1.5 x airtime -> TX_DONE 00",
    );
    fail.t_end = 700;
    v.push(fail);
    let mut rx = s(
        "rx-packet",
        vec![
            (0, Ev::Rx(-12, -90, pkt.clone())),
            (1, q(0x19, &[0])),
            (2, Ev::Rx(5, -40, vec![0xc0, 0xdb])),
        ],
        "RX -> DATA frame + RX_META (snr, rssi); signal report off suppresses RX_META",
    );
    rx.t_end = 3;
    v.push(rx);
    let mut bp = s(
        "backpressure",
        vec![
            (0, Ev::Radio("write_cap", 0)),
            (0, q(0x17, &[])),
            (0, q(0x17, &[])),
            (0, q(0x17, &[])),
            (3, Ev::Radio("write_cap", 5)),
            (6, Ev::Radio("write_cap", 4096)),
        ],
        "availableForWrite 0: two frames queue, the third is dropped (TX_BUSY error queued); then 5-byte chunks",
    );
    bp.t_end = 8;
    v.push(bp);
    v.push(s("reboot", vec![(0, q(0x18, &[]))], ""));
    v
}

fn kiss_cases(out: &mut Vec<Value>) {
    let (prv, pubk) = kiss_identity();
    let mut r = Rng(0x4b49_5353_524e_4701);
    let mut rng = vec![0x10u8, 0x80, 0xf0, 0x20];
    rng.extend(r.bytes(252));
    for (i, s) in sessions(&prv, &pubk).into_iter().enumerate() {
        let input = json!({
            "self_prv": hex(&prv), "self_pub": hex(&pubk), "rng": hex(&rng),
            "airtime_base_ms": 40, "airtime_per_byte_ms": 1, "callbacks": s.callbacks,
            "battery_mv": 3987, "mcu_temp_c": if s.temp.is_nan() { Value::Null } else { json!(s.temp) },
            "write_cap": s.write_cap, "t_end": s.t_end,
            "events": s.events.iter().map(|(t, e)| match e {
                Ev::In(b) => json!({"t": t, "ev": "in", "bytes": hex(b)}),
                Ev::Rx(a, b, d) => json!({"t": t, "ev": "rx", "snr": a, "rssi": b, "bytes": hex(d)}),
                Ev::Radio(w, v) => json!({"t": t, "ev": w, "value": v}),
            }).collect::<Vec<_>>(),
        });
        let u = run_kiss(Oracle::Upstream, &s, &prv, &pubk, &rng);
        let z = run_kiss(Oracle::Zephcore, &s, &prv, &pubk, &rng);
        emit(
            out,
            &format!("framing/kiss/{i:02}-{}", s.label),
            "kiss_session",
            input,
            Some(u),
            Some(z),
            Some(if s.note.is_empty() {
                "see README: KISS session model"
            } else {
                s.note
            }),
        );
    }
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    serial_cases(&mut out);
    kiss_cases(&mut out);
    out
}

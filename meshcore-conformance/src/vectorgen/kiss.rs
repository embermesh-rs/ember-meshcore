//! P5 KISS suite: sessions beyond `framing.json`'s 28, run on both real `KissModem` classes
//! (upstream `examples/kiss_modem`, ZephCore `app/KissModem`): crypto commands at the frame limit,
//! KEY_EXCHANGE with valid and invalid peer points, SET_RADIO / SET_TX_POWER bounds, GET_CURRENT_RSSI,
//! CSMA corner cases, oversize DATA, LBT refusal until the wait bound, RX during TX, host
//! back-pressure with RX. Same replay model as `kiss_session` in `framing.json`.

use super::framing::{Ev, FEND, Session, hw, kiss_frame, kiss_identity, run_kiss};
use super::{Rng, Sources, emit, hex};
use crate::ffi::{Oracle, up_encrypt_then_mac};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "P5 KISS modem sessions beyond framing.json: crypto at the frame limit, KEY_EXCHANGE valid/invalid points, radio and TX power bounds, RSSI, CSMA corners, LBT until the bound, RX during TX, back-pressure (the real KissModem classes over a scripted serial line, radio and clock)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "examples/kiss_modem/KissModem.cpp",
        "examples/kiss_modem/KissModem.h",
    ],
    zephcore: &["zephcore/app/KissModem.cpp", "zephcore/app/KissModem.h"],
    up_project: Some(
        "MeshCore examples/kiss_modem/KissModem.cpp (+ src/ Identity, Utils, orlp, rweather)",
    ),
    zc_project: Some(
        "ZephCore app/KissModem.cpp (+ src/Utils.cpp over the host PSA model, Monocypher)",
    ),
};

fn sessions(prv: &[u8; 64], pubk: &[u8; 32]) -> Vec<Session> {
    let mut rng = Rng(0x4b49_5353_5035_0001);
    let q = |sub: u8, d: &[u8]| Ev::In(hw(sub, d));
    let s = |label, events: Vec<(u32, Ev)>, note| Session {
        label,
        callbacks: true,
        temp: 23.45,
        write_cap: 4096,
        t_end: 6,
        events,
        note,
    };
    let (valid_pub, _) = {
        let mut seed = [0u8; 32];
        for (i, b) in seed.iter_mut().enumerate() {
            *b = 0x77 ^ (i as u8).wrapping_mul(3);
        }
        Oracle::Upstream.keypair(&seed)
    };
    let secret: [u8; 32] = rng.arr();
    let big = rng.bytes(510);
    let msg414 = rng.bytes(414);
    let sig = Oracle::Upstream.sign(prv, pubk, &msg414);
    let ct = up_encrypt_then_mac(&secret, &rng.bytes(400));
    let pkt255: Vec<u8> = (0..255u32).map(|k| (k * 13 + 5) as u8).collect();
    let pkt40: Vec<u8> = (0..40u8).map(|k| k.wrapping_mul(7) ^ 0xc0).collect();

    let mut peers: Vec<(u32, Ev)> = (0..8).map(|i| (i, q(0x07, &rng.arr::<32>()))).collect();
    peers.push((8, q(0x07, &[0u8; 32])));
    peers.push((9, q(0x07, &[0xffu8; 32])));
    peers.push((10, q(0x07, &[&[1u8][..], &[0u8; 31][..]].concat())));
    let mut kx = s(
        "key-exchange-points",
        peers,
        "8 random peers, all-zero, all-ones, y = 1: a random 32-byte string is a curve point about half the time",
    );
    kx.t_end = 12;

    let radio: Vec<(u32, Ev)> = [
        // freq Hz, bw Hz, sf, cr
        (150_000_000u32, 62_500u32, 8u8, 5u8),
        (149_999_999, 62_500, 8, 5),
        (960_000_000, 62_500, 8, 5),
        (960_000_001, 62_500, 8, 5),
        (869_525_000, 7_800, 8, 5),
        (869_525_000, 7_799, 8, 5),
        (869_525_000, 500_000, 8, 5),
        (869_525_000, 500_001, 8, 5),
        (869_525_000, 62_500, 5, 5),
        (869_525_000, 62_500, 4, 5),
        (869_525_000, 62_500, 12, 5),
        (869_525_000, 62_500, 13, 5),
        (869_525_000, 62_500, 8, 4),
        (869_525_000, 62_500, 8, 8),
        (869_525_000, 62_500, 8, 9),
    ]
    .iter()
    .enumerate()
    .map(|(i, (f, b, sf, cr))| {
        let mut d = f.to_le_bytes().to_vec();
        d.extend(b.to_le_bytes());
        d.extend([*sf, *cr]);
        (i as u32, q(0x09, &d))
    })
    .chain([
        (15, q(0x0b, &[])),
        (15, q(0x09, &[0u8; 9])),
        (16, q(0x09, &[0u8; 12])),
    ])
    .collect();
    let mut radio = s(
        "radio-bounds",
        radio,
        "SET_RADIO at and just beyond each bound (ZephCore range-checks; upstream accepts), 9 and 12 data bytes",
    );
    radio.t_end = 17;

    let mut v = vec![
        s(
            "key-exchange-valid",
            vec![(0, q(0x07, &valid_pub)), (1, q(0x07, pubk))],
            "ECDH with a real public key and with the modem's own",
        ),
        kx,
        s(
            "sign-max",
            vec![(0, q(0x04, &big)), (1, q(0x04, &big[..509]))],
            "SIGN_DATA at 510 and 509 data bytes (the 512-byte frame limit)",
        ),
        s(
            "verify-max",
            vec![
                (0, q(0x03, &[&pubk[..], &sig[..], &msg414[..]].concat())),
                (1, q(0x03, &[&pubk[..], &sig[..], &msg414[..413]].concat())),
            ],
            "VERIFY at 510 data bytes: valid, then the message cut by one byte",
        ),
        s(
            "encrypt-478-upstream-only",
            vec![
                (0, q(0x05, &[&secret[..], &big[..478]].concat())),
                (1, q(0x05, &[&secret[..], &big[..193]].concat())),
            ],
            "ENCRYPT 478 and 193 bytes: ZephCore's Utils::encrypt copies the plaintext into a 200-byte stack temporary and overflows it (the oracle aborts: stack smashing), so only upstream (block by block) is recorded",
        ),
        s(
            "crypto-max",
            vec![
                (0, q(0x05, &[&secret[..], &big[..192]].concat())),
                (1, q(0x06, &[&secret[..], &ct[..]].concat())),
                (2, q(0x08, &big)),
                (3, q(0x05, &[&secret[..], &[0u8; 1]].concat())),
                (3, q(0x05, &[&secret[..31]].concat())),
            ],
            "ENCRYPT 192 bytes (the most ZephCore's 200-byte stack temporary takes), DECRYPT of a 400-byte plaintext, HASH 510, ENCRYPT 1 byte, ENCRYPT with a short key",
        ),
        radio,
        s(
            "tx-power",
            vec![
                (0, q(0x0a, &[0])),
                (0, q(0x0c, &[])),
                (1, q(0x0a, &[30])),
                (1, q(0x0c, &[])),
                (2, q(0x0a, &[31])),
                (2, q(0x0c, &[])),
                (3, q(0x0a, &[255])),
                (3, q(0x0c, &[])),
                (4, q(0x0a, &[])),
            ],
            "SET_TX_POWER 0, 30, 31, 255 (clamped to 30) and no data; GET_TX_POWER after each",
        ),
        s(
            "rssi",
            vec![(0, q(0x0d, &[])), (1, q(0x0d, &[1]))],
            "GET_CURRENT_RSSI (the oracle's callback returns -97.5)",
        ),
        {
            let mut t = s(
                "csma-persistence-zero",
                vec![
                    (0, q(0x02, &[0])),
                    (0, q(0x03, &[1])),
                    (0, Ev::In(kiss_frame(0x00, &pkt40))),
                ],
                "persistence 0, slot time 10 ms: every draw loses; the wait-clear bound ends it",
            );
            t.t_end = 3000;
            t
        },
        {
            let mut t = s(
                "tx-oversize",
                vec![
                    (0, Ev::In(kiss_frame(0x05, &[1]))),
                    (0, Ev::In(kiss_frame(0x00, &pkt255))),
                    (
                        500,
                        Ev::In(kiss_frame(0x00, &[&pkt255[..], &[1u8][..]].concat())),
                    ),
                    (1000, Ev::In(kiss_frame(0x00, &[]))),
                    (1100, Ev::In(kiss_frame(0x00, &pkt255[..1]))),
                ],
                "DATA of 255 bytes (the maximum), 256 bytes, empty, 1 byte",
            );
            t.t_end = 1500;
            t
        },
        {
            let mut t = s(
                "lbt-until-bound",
                vec![
                    (0, Ev::Radio("refuse", 1000)),
                    (0, Ev::In(kiss_frame(0x01, &[1]))),
                    (0, Ev::In(kiss_frame(0x00, &pkt40))),
                ],
                "half duplex, txdelay 1, start refused 1000 times: ZephCore keeps retrying to its bound; upstream reports TX_DONE 00 at once",
            );
            t.t_end = 8000;
            t
        },
        {
            let mut t = s(
                "rx-during-tx",
                vec![
                    (0, Ev::In(kiss_frame(0x00, &pkt40))),
                    (300, Ev::Rx(-3, -80, pkt40.clone())),
                    (600, Ev::Rx(4, -70, pkt255.clone())),
                ],
                "RX frames while the TX is waiting for its delay and while it is on the air",
            );
            t.t_end = 900;
            t
        },
        {
            let mut t = s(
                "rx-backpressure",
                vec![
                    (0, Ev::Radio("write_cap", 0)),
                    (0, Ev::Rx(1, -50, pkt40.clone())),
                    (0, Ev::Rx(2, -51, pkt40.clone())),
                    (0, Ev::Rx(3, -52, pkt40.clone())),
                    (3, Ev::Radio("write_cap", 7)),
                    (30, Ev::Radio("write_cap", 4096)),
                ],
                "RX with the host not reading: how many fit the output queue, then chunked drain",
            );
            t.t_end = 40;
            t
        },
        s(
            "param-lengths",
            vec![
                (0, Ev::In(kiss_frame(0x01, &[]))),
                (0, Ev::In(kiss_frame(0x02, &[]))),
                (1, Ev::In(kiss_frame(0x03, &[]))),
                (1, Ev::In(kiss_frame(0x04, &[9]))),
                (2, Ev::In(kiss_frame(0x05, &[]))),
                (2, Ev::In(kiss_frame(0x01, &[7, 8]))),
                (3, Ev::In(kiss_frame(0x06, &[]))),
                (3, Ev::In(vec![FEND, 0x06, FEND])),
            ],
            "TXDELAY / persistence / slot time / duplex frames with no and two data bytes, empty SETHARDWARE",
        ),
        s(
            "reboot-then-ping",
            vec![(0, q(0x18, &[])), (1, q(0x17, &[]))],
            "REBOOT acknowledges first; the scripted board only logs",
        ),
    ];
    // The second GET_CURRENT_RSSI frame has a data byte: ignored by both.
    v.last_mut().unwrap().t_end = 4;
    v
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let (prv, pubk) = kiss_identity();
    let mut r = Rng(0x4b49_5353_5035_0002);
    let mut rng = vec![0x10u8, 0x80, 0xf0, 0x20];
    rng.extend(r.bytes(252));
    let mut out = Vec::new();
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
        // ZephCore overflows a stack temporary in `Utils::encrypt` for these: no oracle result.
        let z = (!s.label.ends_with("upstream-only"))
            .then(|| run_kiss(Oracle::Zephcore, &s, &prv, &pubk, &rng));
        emit(
            &mut out,
            &format!("kiss/{i:02}-{}", s.label),
            "kiss_session",
            input,
            Some(u),
            z,
            Some(s.note),
        );
    }
    out
}

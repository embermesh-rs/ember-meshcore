//! Packet suite: `Packet::writeTo` / `readFrom` / `calculatePacketHash` / `getRawLength` / `isValidPathLen`.

use super::{Rng, both, emit, hex};
use crate::ffi::{CPacket, CPacketEq, Oracle, ReadOutcome, path_byte_len};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "Packet wire format: write/read round trips, packet hash (incl. TRACE), path_len validity, malformed input";

fn has_tc(header: u8) -> bool {
    matches!(header & 3, 0 | 3)
}

fn parsed(e: &CPacketEq) -> Value {
    json!({
        "header": e.header, "path_len": e.path_len, "transport_codes": e.transport_codes,
        "path": hex(&e.path), "payload": hex(&e.payload),
    })
}

fn read_json(r: &ReadOutcome) -> Value {
    match r {
        ReadOutcome::Accept(e) => json!({"result": "accept", "packet": parsed(e)}),
        ReadOutcome::Reject => json!({"result": "reject"}),
        ReadOutcome::Fault => json!({"result": "oob_read"}),
    }
}

fn input_json(header: u8, tc: [u16; 2], path_len: u8, path: &[u8], payload: &[u8]) -> Value {
    json!({
        "header": header,
        "transport_codes": if has_tc(header) { json!(tc) } else { Value::Null },
        "path_len": path_len, "path": hex(path), "payload": hex(payload),
    })
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut rng = Rng(0x5041_434B_4554_0001);

    // ---- round trips: every route type x payload type, several path encodings and payload sizes ----
    // (hash_size, hash_count, payload_len); hash_count is 6 bits, so size 1 tops out at 63 bytes.
    let configs: [(u8, u8, usize); 6] = [
        (1, 0, 1),
        (1, 1, 17),
        (1, 63, 184),
        (2, 3, 33),
        (2, 32, 120),
        (3, 21, 100),
    ];
    let mut n = 0;
    let mut roundtrip = |out: &mut Vec<Value>,
                         rng: &mut Rng,
                         header: u8,
                         size: u8,
                         count: u8,
                         plen: usize,
                         label: &str| {
        let path_len = ((size - 1) << 6) | count;
        let tc: [u16; 2] = if has_tc(header) {
            [rng.next_u64() as u16, rng.next_u64() as u16]
        } else {
            [0, 0]
        };
        let path = rng.bytes(usize::from(size) * usize::from(count));
        let payload = rng.bytes(plen);
        let p = CPacket::from_parts(header, tc, path_len, &path, &payload);
        let run = |o: Oracle| {
            let wire = o.packet_write(&p);
            let read = o.packet_read(&wire);
            json!({
                "wire": hex(&wire), "raw_len": o.packet_raw_len(&p), "hash": hex(&o.packet_hash(&p)),
                "read_back": read_json(&read),
            })
        };
        let (u, z) = both(run);
        emit(
            out,
            &format!("packet/roundtrip/{n:04}-{label}"),
            "roundtrip",
            input_json(header, tc, path_len, &path, &payload),
            u,
            z,
            None,
        );
        n += 1;
    };
    for route in 0..4u8 {
        for ptype in 0..16u8 {
            for (size, count, plen) in configs {
                let header = route | (ptype << 2);
                roundtrip(
                    &mut out,
                    &mut rng,
                    header,
                    size,
                    count,
                    plen,
                    &format!("r{route}-t{ptype}-h{size}x{count}-p{plen}"),
                );
            }
        }
    }
    // payload version bits and a header with every bit set
    for ver in 1..4u8 {
        roundtrip(
            &mut out,
            &mut rng,
            1 | (4 << 2) | (ver << 6),
            1,
            2,
            40,
            &format!("ver{ver}"),
        );
    }
    roundtrip(&mut out, &mut rng, 0xFF, 2, 1, 10, "header-ff");

    // ---- path_len validity table (all 256 encodings) ----
    let (u, z) =
        both(|o| json!({"valid": (0..=255u8).map(|v| o.valid_path_len(v)).collect::<Vec<_>>()}));
    emit(
        &mut out,
        "packet/path_len_valid/all",
        "path_len_valid",
        json!({}),
        u,
        z,
        Some("expect.valid[i] is isValidPathLen(i) for i in 0..=255"),
    );

    // ---- packet hash: TRACE includes path_len, others do not ----
    let payload = rng.bytes(9);
    let mut h = 0;
    for ptype in [8u8, 9, 10] {
        for path_len in [
            0x00u8, 0x01, 0x05, 0x3F, 0x40, 0x41, 0x45, 0x80, 0x83, 0x95, 0xC0, 0xC1, 0xFF,
        ] {
            let header = 2 | (ptype << 2);
            let p = CPacket::from_parts(header, [0, 0], path_len, &[], &payload);
            let (u, z) = both(|o| json!({"hash": hex(&o.packet_hash(&p))}));
            emit(
                &mut out,
                &format!("packet/hash/{h:03}-t{ptype}-pl{path_len:02x}"),
                "hash",
                input_json(header, [0, 0], path_len, &[], &payload),
                u,
                z,
                Some("path bytes are not hashed; path_len need not be valid for hashing"),
            );
            h += 1;
        }
    }

    // ---- write with an invalid path_len: path_len byte is written, no path bytes ----
    for (i, path_len) in [0x41 | 0x20u8, 0xC1, 0x80 | 22, 0x7F]
        .into_iter()
        .enumerate()
    {
        let header = 1 | (2 << 2);
        let payload = rng.bytes(5);
        let p = CPacket::from_parts(header, [0, 0], path_len, &[0xAA; 64], &payload);
        let (u, z) =
            both(|o| json!({"wire": hex(&o.packet_write(&p)), "raw_len": o.packet_raw_len(&p)}));
        emit(
            &mut out,
            &format!("packet/write_invalid_path/{i}"),
            "write",
            input_json(header, [0, 0], path_len, &[0xAA; 64], &payload),
            u,
            z,
            Some(
                "input.path holds 64 filler bytes in the C++ Packet; writeTo copies none of them for an invalid path_len",
            ),
        );
    }
    // zero-length payload: writeTo emits it, readFrom refuses it
    for header in [1u8 | (2 << 2), 3 | (2 << 2)] {
        let tc = [0x1234u16, 0xABCD];
        let p = CPacket::from_parts(header, tc, 0, &[], &[]);
        let (u, z) = both(|o| {
            let wire = o.packet_write(&p);
            let read = o.packet_read(&wire);
            json!({"wire": hex(&wire), "raw_len": o.packet_raw_len(&p), "read_back": read_json(&read)})
        });
        emit(
            &mut out,
            &format!("packet/write_empty_payload/h{header:02x}"),
            "write",
            input_json(header, tc, 0, &[], &[]),
            u,
            z,
            None,
        );
    }

    // ---- malformed / boundary input to readFrom ----
    let mut m = 0;
    let mut parse = |out: &mut Vec<Value>, wire: &[u8], label: &str| {
        let (u, z) = both(|o| read_json(&o.packet_read(wire)));
        let oob = |v: &Option<Value>| v.as_ref().is_some_and(|v| v["result"] == "oob_read");
        let note = (oob(&u) || oob(&z)).then_some(
            "result oob_read: the oracle read past the end of its input (undefined; no value recorded)",
        );
        emit(
            out,
            &format!("packet/parse/{m:04}-{label}"),
            "parse",
            json!({"wire": hex(wire)}),
            u,
            z,
            note,
        );
        m += 1;
    };
    parse(&mut out, &[], "empty");
    for header in [0x04u8, 0x05, 0x06, 0x07] {
        parse(&mut out, &[header], &format!("one-byte-h{header:02x}"));
        parse(&mut out, &[header, 0], &format!("two-bytes-h{header:02x}"));
        parse(
            &mut out,
            &[header, 0, 0xAA],
            &format!("minimal-h{header:02x}"),
        );
    }
    let tc4 = [0x11, 0x22, 0x33, 0x44];
    for header in [0x04u8, 0x07] {
        for cut in 1..=7usize {
            let full = [&[header][..], &tc4, &[0], &[0xAA]].concat();
            parse(
                &mut out,
                &full[..cut],
                &format!("transport-truncated-h{header:02x}-len{cut}"),
            );
        }
    }
    for path_len in [
        0x40u8, 0x41, 0x7F, 0x80, 0x95, 0xBF, 0xC0, 0xC1, 0xFF, 0x3F, 0x20, 0x21, 0x15, 0x16,
    ] {
        let need = path_byte_len(path_len);
        let wire = [&[0x05u8, path_len][..], &vec![0x5A; need.min(250)], &[0xBB]].concat();
        parse(
            &mut out,
            &wire[..wire.len().min(255)],
            &format!("path-len-{path_len:02x}"),
        );
    }
    parse(&mut out, &[0x05, 0x0A, 1, 2, 3], "path-claims-10-has-3");
    parse(
        &mut out,
        &[0x05, 0x03, 1, 2, 3],
        "path-fills-input-no-payload",
    );
    parse(
        &mut out,
        &[0x05, 0x43, 1, 2, 3, 4, 5, 6, 0xEE],
        "path-2x3-payload-1",
    );
    for plen in [1usize, 183, 184, 185, 200, 253] {
        let wire = [&[0x05u8, 0x00][..], &vec![0x77; plen]].concat();
        parse(&mut out, &wire, &format!("payload-{plen}"));
    }
    let max = [&[0x04u8][..], &tc4, &[0x40 | 32], &[0x33; 64], &[0x99; 184]].concat();
    parse(&mut out, &max, "max-254-transport-2x32-payload-184");
    parse(
        &mut out,
        &[&max[..], &[0x01]].concat(),
        "255-bytes-payload-185",
    );
    let max3 = [&[0x05u8][..], &[0x80 | 21], &[0x33; 63], &[0x99; 184]].concat();
    parse(&mut out, &max3, "max-3x21-payload-184");
    // random frames: half structured-valid, half arbitrary
    for i in 0..500 {
        let wire: Vec<u8> = if i % 2 == 0 {
            let route = rng.below(4) as u8;
            let header = route | ((rng.below(16) as u8) << 2) | ((rng.below(4) as u8) << 6);
            let size = 1 + rng.below(3) as u8;
            let maxc = (64 / u64::from(size)).min(63);
            let count = rng.below(maxc + 1) as u8;
            let plen = 1 + rng.below(184) as usize;
            let mut w = vec![header];
            if has_tc(header) {
                w.extend(rng.bytes(4));
            }
            w.push(((size - 1) << 6) | count);
            w.extend(rng.bytes(usize::from(size) * usize::from(count)));
            w.extend(rng.bytes(plen));
            if rng.below(8) == 0 {
                let cut = 1 + rng.below(w.len() as u64) as usize;
                w.truncate(cut);
            }
            w.truncate(255);
            w
        } else {
            let len = rng.below(256) as usize;
            rng.bytes(len)
        };
        parse(&mut out, &wire, &format!("random-{i:03}"));
    }
    out
}

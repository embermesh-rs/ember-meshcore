//! Helpers suite: transport codes, region keys and RegionMap, ClientACL records, advert app_data,
//! UTF-8 prefix, StrHelper, LPP, channel hash and ACK hash.

use super::{Rng, Sources, emit, hex};
use crate::ffi::{CPacket, Oracle, up_sha256, up_sha256_2};
use crate::ffi_p2::{
    AclClient, LppItem, up_advert_valid_name, up_from_hex, up_ftoa, up_relative_time, zc_hmac,
    zc_lpp_encode, zc_sha256,
};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "TransportKey/TransportKeyStore, RegionMap (keys, findMatch, exportNamesTo, regions2 file), ClientACL (records, putClient, applyPermissions), AdvertDataBuilder/Parser, validUtf8PrefixLength, StrHelper, LPPDataHelpers, CayenneLPP (ZephCore), channel hash, ACK hash";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "src/helpers/TransportKeyStore.cpp",
        "src/helpers/RegionMap.cpp",
        "src/helpers/RegionMap.h",
        "src/helpers/ClientACL.cpp",
        "src/helpers/ClientACL.h",
        "src/helpers/AdvertDataHelpers.cpp",
        "src/helpers/AdvertDataHelpers.h",
        "src/helpers/UTF8Helpers.h",
        "src/helpers/TxtDataHelpers.cpp",
        "src/helpers/sensors/LPPDataHelpers.h",
        "src/helpers/BaseChatMesh.cpp",
    ],
    zephcore: &[
        "zephcore/helpers/TransportKeyStore.cpp",
        "zephcore/helpers/RegionMap.cpp",
        "zephcore/helpers/RegionMap.h",
        "zephcore/helpers/ClientACL.cpp",
        "zephcore/helpers/ClientACL.h",
        "zephcore/helpers/AdvertDataHelpers.cpp",
        "zephcore/helpers/AdvertDataHelpers.h",
        "zephcore/helpers/UTF8Helpers.h",
        "zephcore/helpers/TxtDataHelpers.h",
        "zephcore/helpers/sensors/LPPDataHelpers.h",
        "zephcore/helpers/compat/CayenneLPP.h",
        "zephcore/helpers/compat/SHA256.cpp",
        "zephcore/helpers/BaseChatMesh.cpp",
    ],
    up_project: Some(
        "MeshCore src/helpers (TransportKeyStore, RegionMap, ClientACL, AdvertDataHelpers, TxtDataHelpers, UTF8Helpers, LPPDataHelpers) over an in-memory FILESYSTEM",
    ),
    zc_project: Some(
        "ZephCore helpers (same set + compat/CayenneLPP.h, compat/SHA256.cpp over the host PSA model) over an in-memory ZephyrFS",
    ),
};

fn both(f: impl Fn(Oracle) -> Value) -> (Option<Value>, Option<Value>) {
    (Some(f(Oracle::Upstream)), Some(f(Oracle::Zephcore)))
}

fn transport(out: &mut Vec<Value>, rng: &mut Rng) {
    let key: [u8; 16] = rng.arr();
    let mk = |ty: u8, payload: &[u8]| CPacket::from_parts((ty << 2) | 1, [0, 0], 0, &[], payload);
    let mut n = 0;
    let mut add = |out: &mut Vec<Value>, key: &[u8; 16], ty: u8, payload: &[u8], note: &str| {
        let p = mk(ty, payload);
        let raw = zc_hmac(key, &[&[ty][..], payload].concat(), 2);
        let (u, z) = both(|o| json!({"code": o.transport_code(key, &p)}));
        emit(
            out,
            &format!("helpers/transport_code/{n:02}"),
            "transport_code",
            json!({"key": hex(key), "payload_type": ty, "payload": hex(payload), "hmac2": hex(&raw)}),
            u,
            z,
            Some(note),
        );
        n += 1;
    };
    for (ty, len) in [(2u8, 20usize), (4, 100), (5, 1), (0, 0), (15, 184), (9, 13)] {
        let payload = rng.bytes(len);
        add(
            out,
            &key,
            ty,
            &payload,
            "code = HMAC-SHA256(key16, type || payload)[0..2] read little-endian; hmac2 is that raw prefix (informational)",
        );
    }
    // brute-force payloads whose raw code is 0x0000 / 0xFFFF (reserved, remapped)
    for target in [[0u8, 0], [0xff, 0xff]] {
        let mut found = 0;
        let mut ctr = 0u32;
        while found < 2 {
            let payload = ctr.to_le_bytes();
            ctr += 1;
            if zc_hmac(&key, &[&[2u8][..], &payload].concat(), 2) == target {
                add(
                    out,
                    &key,
                    2,
                    &payload,
                    "raw HMAC prefix is a reserved code: 0000 -> 0001, FFFF -> FFFE",
                );
                found += 1;
            }
        }
    }
    let one = [0x01u8; 16];
    let p = rng.bytes(9);
    add(out, &one, 6, &p, "");
}

fn regions(out: &mut Vec<Value>) {
    for (i, name) in [
        "#public",
        "public",
        "#",
        "$private",
        "#Österreich",
        "a-b$c#d",
        "x",
        "#abcdefghijklmnopqrstuvwxyz0123",
        "bad name",
        "bad,comma",
    ]
    .into_iter()
    .enumerate()
    {
        let (u, z) = both(|o| {
            let (n, keys) = o.region_keys(name);
            json!({"count": n, "keys": hex(&keys)})
        });
        let auto = up_sha256(format!("#{}", name.trim_start_matches('#')).as_bytes(), 16);
        emit(
            out,
            &format!("helpers/region_keys/{i}"),
            "region_keys",
            json!({"name": name, "sha256_hash_name_16": hex(&auto)}),
            u,
            z,
            Some(
                "putRegion(name) then getTransportKeysFor: '#x' and plain 'x' -> one key SHA-256(\"#x\")[..16]; '$x' -> keystore (empty); count -1 = putRegion refused the name",
            ),
        );
    }
    // a map, matched against a packet carrying a code made with one region's key
    let k_eu = &up_sha256(b"#eu", 16);
    let mut keyb = [0u8; 16];
    keyb.copy_from_slice(k_eu);
    let payload = b"region scoped".to_vec();
    let mut p = CPacket::from_parts(2 << 2, [0, 0], 0, &[], &payload);
    let code = Oracle::Upstream.transport_code(&keyb, &p);
    let specs: [(&str, &str, [u16; 2], u8); 5] = [
        (
            "eu\t*\t0\nde\teu\t0\n#fr\teu\t1\n$priv\t*\t0\n",
            "flood code made with #eu's key",
            [code, 0],
            1,
        ),
        (
            "eu\t*\t1\nde\teu\t0\n",
            "region eu denies flood (flags 1) with mask 1",
            [code, 0],
            1,
        ),
        ("eu\t*\t0\n", "code 0 -> wildcard", [0, 0], 1),
        (
            "de\t*\t0\nnl\t*\t0\n",
            "no region matches",
            [code ^ 1, 0],
            1,
        ),
        (
            "eu\t*\t0\neu\tde\t0\nde\teu\t0\nbad name\t*\t0\n",
            "re-parent and invalid names",
            [code, 0],
            1,
        ),
    ];
    for (i, (spec, note, tc, mask)) in specs.into_iter().enumerate() {
        p.transport_codes = tc;
        p.header = 2 << 2;
        let (u, z) = both(|o| o.regions(spec, &p, mask));
        emit(
            out,
            &format!("helpers/regions/{i}"),
            "regions",
            json!({"spec": spec, "packet_type": 2, "payload": hex(&payload), "transport_codes": tc, "mask": mask}),
            u,
            z,
            Some(note),
        );
    }
    let big: String = (0..34).map(|k| format!("r{k}\t*\t{}\n", k % 2)).collect();
    p.transport_codes = [0, 0];
    let (u, z) = both(|o| o.regions(&big, &p, 1));
    emit(
        out,
        "helpers/regions/5-full",
        "regions",
        json!({"spec": big, "packet_type": 2, "payload": hex(&payload), "transport_codes": [0, 0], "mask": 1}),
        u,
        z,
        Some("34 puts into MAX_REGION_ENTRIES = 32"),
    );
}

fn acl(out: &mut Vec<Value>, rng: &mut Rng) {
    let (spub, sprv) = Oracle::Upstream.keypair(&rng.arr());
    let mut id = [0u8; 96];
    id[..64].copy_from_slice(&sprv);
    id[64..].copy_from_slice(&spub);
    let peers: Vec<[u8; 32]> = (0..4)
        .map(|_| Oracle::Upstream.keypair(&rng.arr()).0)
        .collect();
    let cl = |pk: &[u8; 32], perm: u8, opl: u8, sync: u32| {
        let mut c = AclClient {
            pubk: *pk,
            permissions: perm,
            out_path_len: opl,
            out_path: [0; 64],
            sync_since: sync,
        };
        for (k, b) in c.out_path.iter_mut().enumerate() {
            *b = k as u8 ^ pk[0];
        }
        c
    };
    let sets: Vec<(&str, Vec<AclClient>)> = vec![
        (
            "admin-and-rw",
            vec![
                cl(&peers[0], 3, 2, 1_700_000_000),
                cl(&peers[1], 2, 0xff, 0),
            ],
        ),
        (
            "guest-removes",
            vec![
                cl(&peers[0], 3, 1, 5),
                cl(&peers[1], 1, 0x41, 6),
                cl(&peers[1], 0, 0xfe, 0),
            ],
        ),
        ("guest-unknown", vec![cl(&peers[2], 0, 0xfe, 0)]),
        ("partial-key-nonguest", vec![cl(&peers[2], 2, 0xfe, 0)]),
        (
            "update-perms",
            vec![cl(&peers[3], 1, 3, 9), cl(&peers[3], 3, 0xc1, 10)],
        ),
        ("perm-zero-bits", vec![cl(&peers[0], 0x84, 0, 1)]),
    ];
    for (i, (label, c)) in sets.iter().enumerate() {
        let (u, z) = both(|o| o.acl(&id, c));
        emit(
            out,
            &format!("helpers/acl/{i}-{label}"),
            "acl",
            json!({"self_prv": hex(&sprv), "self_pub": hex(&spub), "ops": c.iter().map(|c| json!({"pub": hex(&c.pubk), "permissions": c.permissions, "key_len": if c.out_path_len == 0xfe {4} else {32}, "out_path_len": c.out_path_len, "out_path": hex(&c.out_path), "sync_since": c.sync_since})).collect::<Vec<_>>()}),
            u,
            z,
            Some(
                "applyPermissions per op (key_len 4 = partial key; out_path/sync_since set afterwards when key_len 32), then save() (136-byte records: pub, perms, sync_since LE, 2 zero, out_path_len, out_path[64], secret[32]) and load(); file paths differ: upstream /s_contacts, ZephCore /acl",
            ),
        );
    }
    // load of crafted files
    let rec = |pk: &[u8; 32], perm: u8, opl: u8| {
        let mut r = pk.to_vec();
        r.push(perm);
        r.extend_from_slice(&7u32.to_le_bytes());
        r.extend_from_slice(&[0xaa, 0xbb]);
        r.push(opl);
        r.extend((0..64u8).map(|k| k ^ 0x5a));
        r.extend_from_slice(&[0x77; 32]);
        r
    };
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("one", rec(&peers[0], 3, 2)),
        (
            "two-plus-partial",
            [
                rec(&peers[0], 3, 2),
                rec(&peers[1], 2, 0xff),
                rec(&peers[2], 1, 1)[..100].to_vec(),
            ]
            .concat(),
        ),
        ("bad-path-len", rec(&peers[1], 2, 0xc5)),
        ("empty", vec![]),
    ];
    for (i, (label, f)) in files.iter().enumerate() {
        let (u, z) = both(|o| json!({"clients": o.acl_load(&id, f)}));
        emit(
            out,
            &format!("helpers/acl_load/{i}-{label}"),
            "acl_load",
            json!({"self_prv": hex(&sprv), "self_pub": hex(&spub), "file": hex(f)}),
            u,
            z,
            Some(
                "shared_secret is recomputed from self prv; the stored 32 bytes are ignored. ZephCore maps a reserved out_path_len (0xC0-0xFE) to 0xFF",
            ),
        );
    }
    // putClient eviction
    let pubs: Vec<[u8; 32]> = (0..34)
        .map(|k| {
            let mut p = [0u8; 32];
            p[0] = k as u8;
            p[1] = 0x99;
            p
        })
        .collect();
    let perms: Vec<u8> = (0..34).map(|k| if k % 5 == 0 { 3 } else { 1 }).collect();
    let act: Vec<u32> = (0..34).map(|k| 1000 - (k * 7 % 23) as u32).collect();
    let (u, z) = both(|o| o.acl_put(&pubs, &perms, &act));
    emit(
        out,
        "helpers/acl_put/0-eviction",
        "acl_put",
        json!({"pubs": pubs.iter().map(|p| hex(p)).collect::<Vec<_>>(), "permissions": perms, "last_activity": act}),
        u,
        z,
        Some(
            "putClient per pub then last_activity set; MAX_CLIENTS 32: puts 33 and 34 evict the least-active non-admin; slots = index returned",
        ),
    );
}

fn adverts(out: &mut Vec<Value>) {
    let mut n = 0;
    let mut enc = |out: &mut Vec<Value>,
                   ty: u8,
                   name: Option<&[u8]>,
                   loc: Option<(f64, f64)>,
                   f1: u16,
                   f2: u16| {
        let (u, z) = both(|o| json!({"app_data": hex(&o.advert_encode(ty, name, loc, f1, f2))}));
        emit(
            out,
            &format!("helpers/advert_encode/{n:02}"),
            "advert_encode",
            json!({"type": ty, "name": name.map(hex), "lat": loc.map(|l| format!("{:016x}", l.0.to_bits())), "lon": loc.map(|l| format!("{:016x}", l.1.to_bits())), "feat1": f1, "feat2": f2}),
            u,
            z,
            Some("lat/lon are f64 bit patterns; encoded as (int32)(deg * 1E6) little-endian"),
        );
        n += 1;
    };
    enc(out, 1, None, None, 0, 0);
    enc(out, 1, Some(b"Alice"), None, 0, 0);
    enc(
        out,
        2,
        Some(b"Repeater-1"),
        Some((-33.865143, 151.2099)),
        0,
        0,
    );
    enc(
        out,
        3,
        Some(b"Room"),
        Some((0.0000005, -0.0000015)),
        0x1234,
        0xabcd,
    );
    enc(out, 4, Some(b""), None, 0, 7);
    enc(out, 1, Some(&[b'n'; 40]), None, 0, 0);
    enc(out, 1, Some(&[b'n'; 40]), Some((1.0, 2.0)), 1, 1);
    enc(out, 1, Some("ééééééééééééééééé".as_bytes()), None, 0, 0);
    enc(
        out,
        1,
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa€".as_bytes()),
        None,
        0,
        0,
    );
    enc(out, 1, Some(b"\xff\xfe bad"), None, 0, 0);
    enc(out, 2, Some(b"x"), Some((90.0, 180.0)), 0, 0);
    enc(out, 2, Some(b"x"), Some((-2147.483648, 2147.483647)), 0, 0);
    enc(out, 0x0f, Some(b"t"), None, 0, 0);
    for (i, d) in [
        vec![0x01u8],
        b"\x81Alice".to_vec(),
        [
            vec![0x92],
            1i32.to_le_bytes().to_vec(),
            (-2i32).to_le_bytes().to_vec(),
            b"R".to_vec(),
        ]
        .concat(),
        [
            vec![0xf3],
            vec![1; 8],
            vec![2, 0],
            vec![3, 0],
            b"all".to_vec(),
        ]
        .concat(),
        vec![0x11, 1, 2, 3],
        vec![0x21, 1],
        vec![0x80],
        [vec![0x81], vec![b'z'; 31]].concat(),
        vec![0x01, b'x', b'y'],
        vec![],
    ]
    .into_iter()
    .enumerate()
    {
        let (u, z) = both(|o| match o.advert_parse(&d) {
            None => json!({"result": "oob_read"}),
            Some(p) => {
                let end = p.name.iter().position(|&b| b == 0).unwrap_or(32);
                json!({"result": "ok", "valid": p.valid != 0, "type": p.ty, "lat": p.lat, "lon": p.lon, "feat1": p.feat1, "feat2": p.feat2, "name": hex(&p.name[..end])})
            }
        });
        emit(
            out,
            &format!("helpers/advert_parse/{i:02}"),
            "advert_parse",
            json!({"app_data": hex(&d)}),
            u,
            z,
            Some(
                "AdvertDataParser over a buffer whose end touches an unmapped page: oob_read = it read past app_data_len (upstream, short inputs)",
            ),
        );
    }
    for (k, name) in [
        "Alice", "a[b", "a]b", "a\\b", "a:b", "a,b", "a?b", "a*b", "", "é",
    ]
    .into_iter()
    .enumerate()
    {
        emit(
            out,
            &format!("helpers/advert_valid_name/{k}"),
            "advert_valid_name",
            json!({"name": hex(name.as_bytes())}),
            Some(json!({"valid": up_advert_valid_name(name.as_bytes())})),
            None,
            Some("upstream only (ZephCore removed isValidName)"),
        );
    }
}

fn utf8_and_str(out: &mut Vec<Value>) {
    let strs: Vec<&[u8]> = vec![
        b"hello",
        "héllo".as_bytes(),
        "€uro".as_bytes(),
        "😀x".as_bytes(),
        b"\xc3",
        b"a\xc3",
        b"a\xe2\x82",
        b"\x80abc",
        b"a\xc0\x80b",
        b"\xed\xa0\x80",
        b"\xf4\x90\x80\x80",
        b"\xf0\x9f\x98",
        b"",
    ];
    let mut n = 0;
    for s in &strs {
        for max in [0usize, 1, 2, 3, 4, 5, 32] {
            let (u, z) = both(|o| json!({"len": o.utf8_prefix(s, max)}));
            emit(
                out,
                &format!("helpers/utf8_prefix/{n:03}"),
                "utf8_prefix",
                json!({"s": hex(s), "max": max}),
                u,
                z,
                None,
            );
            n += 1;
        }
    }
    let mut n = 0;
    for s in [&b"hello"[..], b"", b"abcdefghij"] {
        for sz in [1usize, 2, 5, 6, 8] {
            for pad in [false, true] {
                let (u, z) = both(|o| json!({"buf": hex(&o.str_copy(s, sz, pad))}));
                emit(
                    out,
                    &format!("helpers/str_copy/{n:02}"),
                    if pad { "strzcpy" } else { "strncpy" },
                    json!({"src": hex(s), "buf_sz": sz}),
                    u,
                    z,
                    Some(
                        "buffer prefilled with 0xaa; strncpy writes the copy + one NUL, strzcpy NUL-pads to buf_sz",
                    ),
                );
                n += 1;
            }
        }
    }
    for (n, f) in [
        0.0f32,
        -0.0,
        1.0,
        -1.5,
        869.618,
        915.0,
        62.5,
        0.0000001,
        0.00000001,
        123456.79,
        2147483520.0,
        3e9,
        -0.125,
        7.8,
        0.1,
        10.0,
        1e-3,
    ]
    .into_iter()
    .enumerate()
    {
        emit(
            out,
            &format!("helpers/ftoa/{n:02}"),
            "ftoa",
            json!({"f32": format!("{:08x}", f.to_bits())}),
            Some(
                json!({"ftoa": hex(up_ftoa(f, false).as_bytes()), "ftoa3": hex(up_ftoa(f, true).as_bytes())}),
            ),
            None,
            Some("upstream StrHelper::ftoa / ftoa3 (ZephCore has neither)"),
        );
    }
    for (k, s) in [
        "0",
        "ff",
        "FF",
        "deadbeef",
        "DEADBEEF",
        "123456789",
        "xyz",
        "",
        "1g",
        "ffffffffff",
    ]
    .into_iter()
    .enumerate()
    {
        emit(
            out,
            &format!("helpers/from_hex/{k}"),
            "str_from_hex",
            json!({"src": hex(s.as_bytes())}),
            Some(json!({"value": up_from_hex(s)})),
            None,
            Some("upstream StrHelper::fromHex"),
        );
    }
    for (k, secs) in [
        0i32,
        1,
        59,
        60,
        61,
        3599,
        3600,
        86399,
        86400,
        172800,
        -1,
        -59,
        -60,
        -86400,
        i32::MAX,
        i32::MIN + 1,
    ]
    .into_iter()
    .enumerate()
    {
        emit(
            out,
            &format!("helpers/relative_time/{k:02}"),
            "relative_time",
            json!({"seconds": secs}),
            Some(
                json!({"long": hex(up_relative_time(secs, false).as_bytes()), "short": hex(up_relative_time(secs, true).as_bytes())}),
            ),
            None,
            Some("upstream AdvertTimeHelper::formatRelativeTimeDiff"),
        );
    }
}

fn lpp(out: &mut Vec<Value>) {
    let it = |kind: u8, channel: u8, a: f32, b: f32, c: f32, u: u32| LppItem {
        kind,
        channel,
        a,
        b,
        c,
        u,
    };
    let item_json = |x: &LppItem| json!({"kind": x.kind, "channel": x.channel, "a": format!("{:08x}", x.a.to_bits()), "b": format!("{:08x}", x.b.to_bits()), "c": format!("{:08x}", x.c.to_bits()), "u": x.u});
    // LPPWriter (kind = LPP type code; u = 1 selects writeVoltage / writeGPS)
    let wsets: Vec<(u8, Vec<LppItem>)> = vec![
        (
            64,
            vec![
                it(103, 1, 21.55, 0., 0., 0),
                it(104, 1, 45.5, 0., 0., 0),
                it(115, 1, 1013.25, 0., 0., 0),
                it(116, 1, 3.987, 0., 0., 0),
                it(116, 2, 4.2, 0., 0., 1),
            ],
        ),
        (
            64,
            vec![
                it(103, 1, -12.34, 0., 0., 0),
                it(117, 1, -0.123, 0., 0., 0),
                it(121, 1, -15.0, 0., 0., 0),
                it(128, 1, 123.0, 0., 0., 0),
            ],
        ),
        (
            64,
            vec![
                it(136, 1, -33.865143, 151.2099, 58.5, 0),
                it(136, 1, -33.865143, 151.2099, 58.5, 1),
            ],
        ),
        (
            8,
            vec![
                it(103, 1, 1.0, 0., 0., 0),
                it(103, 2, 2.0, 0., 0., 0),
                it(103, 3, 3.0, 0., 0., 0),
            ],
        ),
        (
            64,
            vec![
                it(103, 1, 0.05, 0., 0., 0),
                it(103, 1, 0.04999, 0., 0., 0),
                it(103, 1, -0.05, 0., 0., 0),
                it(116, 1, 2.675, 0., 0., 0),
                it(116, 1, 2.675, 0., 0., 1),
            ],
        ),
        (
            64,
            vec![
                it(2, 1, -1.5, 0., 0., 0),
                it(100, 1, 70000.0, 0., 0., 0),
                it(130, 1, 1.2345, 0., 0., 0),
                it(101, 1, 400.0, 0., 0., 0),
                it(250, 1, 1.0, 0., 0., 0),
            ],
        ),
    ];
    for (i, (max, items)) in wsets.iter().enumerate() {
        let (u, z) = both(|o| o.lpp_write(*max, items));
        emit(
            out,
            &format!("helpers/lpp_write/{i}"),
            "lpp_write",
            json!({"max_len": max, "items": items.iter().map(item_json).collect::<Vec<_>>()}),
            u,
            z,
            Some(
                "LPPWriter: writeData(channel, type, a) or (u=1) writeVoltage / writeGPS; floats are f32 bit patterns",
            ),
        );
    }
    let rsets: Vec<Vec<u8>> = vec![
        vec![
            1, 103, 0x00, 0xd8, 1, 104, 0x5b, 1, 116, 0x01, 0x8f, 2, 115, 0x27, 0x95,
        ],
        vec![1, 136, 0xfa, 0xd5, 0x66, 0x17, 0x12, 0x2f, 0x00, 0x16, 0xda],
        vec![
            1, 103, 0xff, 0x38, 1, 117, 0xff, 0x85, 1, 121, 0xff, 0xf1, 1, 128, 0, 123,
        ],
        vec![1, 104, 0x5b, 1, 103, 0, 0xd8],
        vec![1, 101, 0, 1, 1, 103, 0, 10],
        vec![0, 103, 0, 1],
        vec![1, 103, 0],
        vec![1, 136, 0, 0, 0],
        vec![1, 250, 9, 9, 9],
    ];
    for (i, d) in rsets.iter().enumerate() {
        let (u, z) = both(|o| json!({"records": o.lpp_read(d)}));
        emit(
            out,
            &format!("helpers/lpp_read/{i}"),
            "lpp_read",
            json!({"data": hex(d)}),
            u,
            z,
            Some(
                "LPPReader readHeader loop; known types decoded (a/b/c = f32 bits), others skipData; ZephCore's getDataSize treats RELATIVE_HUMIDITY as 1 byte, upstream as 2",
            ),
        );
    }
    // CayenneLPP add* (ZephCore compat). Upstream links the electroniccats library, which the oracle lacks.
    let csets: Vec<(u8, Vec<LppItem>)> = vec![
        (
            51,
            vec![
                it(1, 1, 21.55, 0., 0., 0),
                it(2, 1, 45.5, 0., 0., 0),
                it(3, 1, 0., 0., 0., 400),
                it(4, 1, 1013.25, 0., 0., 0),
                it(5, 1, 3.987, 0., 0., 0),
            ],
        ),
        (
            51,
            vec![
                it(1, 1, -12.34, 0., 0., 0),
                it(6, 1, -0.1235, 0., 0., 0),
                it(7, 1, 123.6, 0., 0., 0),
                it(8, 1, -15.5, 0., 0., 0),
                it(9, 1, 1.2345, 0., 0., 0),
            ],
        ),
        (
            51,
            vec![
                it(10, 1, -1.555, 0., 0., 0),
                it(11, 1, 70000.4, 0., 0., 0),
                it(12, 1, -33.865143, 151.2099, 58.505, 0),
            ],
        ),
        (
            51,
            vec![
                it(1, 1, 0.05, 0., 0., 0),
                it(1, 1, 0.04999, 0., 0., 0),
                it(1, 1, -0.05, 0., 0., 0),
                it(5, 1, 2.675, 0., 0., 0),
                it(5, 1, 0.005, 0., 0., 0),
            ],
        ),
        (
            8,
            vec![
                it(1, 1, 1.0, 0., 0., 0),
                it(1, 2, 2.0, 0., 0., 0),
                it(12, 1, 1., 1., 1., 0),
            ],
        ),
        (
            255,
            vec![
                it(1, 1, 3276.8, 0., 0., 0),
                it(1, 1, -3276.9, 0., 0., 0),
                it(5, 1, 700.0, 0., 0., 0),
            ],
        ),
    ];
    for (i, (max, items)) in csets.iter().enumerate() {
        let (rets, buf) = zc_lpp_encode(*max, items);
        emit(
            out,
            &format!("helpers/cayenne_lpp/{i}"),
            "cayenne_lpp",
            json!({"max_size": max, "items": items.iter().map(item_json).collect::<Vec<_>>()}),
            None,
            Some(json!({"returns": rets, "buffer": hex(&buf)})),
            Some(
                "ZephCore helpers/compat/CayenneLPP.h only (rounds half away from zero); kind = MCX_LPP_* add method (1 temperature .. 12 GPS); max_size is clamped to 192",
            ),
        );
    }
}

fn hashes(out: &mut Vec<Value>, rng: &mut Rng) {
    for (i, (len, upper_zero)) in [(16usize, true), (32, false), (32, true), (16, false)]
        .into_iter()
        .enumerate()
    {
        let mut secret = [0u8; 32];
        secret[..16].copy_from_slice(&rng.bytes(16));
        if !upper_zero {
            secret[16..].copy_from_slice(&rng.bytes(16));
        }
        let add_len = len;
        let set_len = if secret[16..].iter().all(|&b| b == 0) {
            16
        } else {
            32
        };
        let f = |o: Oracle| {
            let h = |n: usize| match o {
                Oracle::Upstream => up_sha256(&secret[..n], 1),
                Oracle::Zephcore => zc_sha256(&secret[..n], None, 1),
            };
            json!({"add_channel_hash": hex(&h(add_len)), "set_channel_hash": hex(&h(set_len))})
        };
        emit(
            out,
            &format!("helpers/channel_hash/{i}"),
            "channel_hash",
            json!({"secret": hex(&secret), "psk_len": add_len}),
            Some(f(Oracle::Upstream)),
            Some(f(Oracle::Zephcore)),
            Some(
                "construction transcribed from BaseChatMesh::addChannel (hash = SHA-256(secret[..psk_len])[0]) and setChannel (16 bytes if secret[16..32] is zero, else 32); SHA-256 is each oracle's Utils::sha256. psk base64 decoding is NOT covered (densaugeo/base64 not available)",
            ),
        );
    }
    let (pubk, _) = Oracle::Upstream.keypair(&rng.arr());
    for (i, (ts, attempt, text)) in [
        (1_700_000_000u32, 0u8, "hello"),
        (1_700_000_001, 3, ""),
        (0xffff_ffff, 1, "é ünïcode"),
        (5, 2, &"x".repeat(150)[..]),
    ]
    .into_iter()
    .enumerate()
    {
        let mut data = ts.to_le_bytes().to_vec();
        data.push(attempt & 3);
        data.extend_from_slice(text.as_bytes());
        let f = |o: Oracle| {
            let h = match o {
                Oracle::Upstream => up_sha256_2(&data, &pubk, 4),
                Oracle::Zephcore => zc_sha256(&data, Some(&pubk), 4),
            };
            json!({"ack_bytes": hex(&h), "ack_u32": u32::from_le_bytes(h.try_into().unwrap())})
        };
        emit(
            out,
            &format!("helpers/ack_hash/{i}"),
            "ack_hash",
            json!({"timestamp": ts, "attempt": attempt, "text": hex(text.as_bytes()), "pub_key": hex(&pubk)}),
            Some(f(Oracle::Upstream)),
            Some(f(Oracle::Zephcore)),
            Some(
                "construction transcribed from BaseChatMesh::composeMsgPacket: SHA-256(ts_le32 || (attempt & 3) || text, pub_key)[..4] read little-endian; pub_key = sender's own key when composing, the sender's key on receipt",
            ),
        );
    }
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let mut rng = Rng(0x4845_4c50_4552_0001);
    transport(&mut out, &mut rng);
    regions(&mut out);
    acl(&mut out, &mut rng);
    adverts(&mut out);
    utf8_and_str(&mut out);
    lpp(&mut out);
    hashes(&mut out, &mut rng);
    out
}

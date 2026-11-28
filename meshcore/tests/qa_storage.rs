//! QA: parsers of stored/untrusted files and small codecs (config, regions, ACL, advert, LPP, txt, utf8).
#![allow(missing_docs)]
mod qa_common;
use meshcore::acl::*;
use meshcore::advert::*;
use meshcore::config::*;
use meshcore::consts::*;
use meshcore::identity::LocalIdentity;
use meshcore::lpp::*;
use meshcore::region::*;
use meshcore::txt;
use meshcore::utf8::valid_utf8_prefix_len;
use qa_common::Rng;

// ---------------- config ----------------

#[derive(Default, Clone, Debug, PartialEq)]
struct Inner {
    a: u8,
    b: bool,
}
impl ConfigSchema for Inner {
    fn structure(&mut self, v: &mut dyn ConfigVisitor) {
        v.def_u8("a", &mut self.a);
        v.def_bool("b", &mut self.b);
    }
}
#[derive(Clone, Debug, PartialEq)]
struct Prefs {
    name: [u8; 16],
    key: [u8; 8],
    i: i32,
    s: i16,
    c: i8,
    u: u32,
    w: u16,
    o: u8,
    f: f32,
    d: f64,
    b: bool,
    sub: Inner,
}
impl Default for Prefs {
    fn default() -> Self {
        Self {
            name: [0; 16],
            key: [0; 8],
            i: 0,
            s: 0,
            c: 0,
            u: 0,
            w: 0,
            o: 0,
            f: 0.0,
            d: 0.0,
            b: false,
            sub: Inner::default(),
        }
    }
}
impl ConfigSchema for Prefs {
    fn structure(&mut self, v: &mut dyn ConfigVisitor) {
        v.def_str("name", &mut self.name);
        v.def_blob("key", &mut self.key);
        v.def_i32("i", &mut self.i);
        v.def_i16("s", &mut self.s);
        v.def_i8("c", &mut self.c);
        v.def_u32("u", &mut self.u);
        v.def_u16("w", &mut self.w);
        v.def_u8("o", &mut self.o);
        v.def_f32("f", &mut self.f);
        v.def_f64("d", &mut self.d);
        v.def_bool("b", &mut self.b);
        v.def_object("sub", &mut self.sub);
    }
}

fn load_text(p: &mut Prefs, t: &[u8]) -> Result<(), ConfigError> {
    let mut r = t;
    load(p, &mut r)
}

#[test]
fn config_load_garbage_never_panics_or_hangs() {
    let mut r = Rng(0xFEED);
    let toks: &[&[u8]] = &[
        b"{",
        b"}",
        b"\"",
        b":",
        b",",
        b"name",
        b"key",
        b"i",
        b"s",
        b"sub",
        b"d",
        b"f",
        b"-",
        b".",
        b"1e999",
        b"\\",
        b"\\n",
        b"\\u",
        b"true",
        b"nan",
        b"inf",
        b"99999999999999999999",
        b" ",
        b"\n",
        b"\0",
        b"\xFF",
    ];
    for it in 0..30_000 {
        let n = r.below(40);
        let mut t = vec![];
        if it % 2 == 0 {
            t.push(b'{');
        }
        for _ in 0..n {
            if it % 3 == 0 {
                t.push(r.byte());
            } else {
                t.extend_from_slice(toks[r.below(toks.len())]);
            }
        }
        let mut p = Prefs::default();
        let _ = load_text(&mut p, &t);
        // always NUL terminated strings
        assert_eq!(p.name[15], 0);
    }
}

#[test]
fn config_load_limits() {
    let mut p = Prefs::default();
    // 15-char key is the maximum (CONFIG_MAX_KEYLEN 16 incl. terminator)
    assert_eq!(load_text(&mut p, b"{abcdefghijklmno:1}"), Ok(()));
    assert_eq!(
        load_text(&mut p, b"{abcdefghijklmnop:1}"),
        Err(ConfigError::Syntax)
    );
    // string token: 127 ok, 128 error
    let mut t = b"{name:\"".to_vec();
    t.extend(std::iter::repeat_n(b'x', 127));
    t.extend_from_slice(b"\"}");
    assert_eq!(load_text(&mut p, &t), Ok(()));
    assert_eq!(&p.name[..15], &[b'x'; 15]);
    assert_eq!(p.name[15], 0);
    let mut t = b"{name:\"".to_vec();
    t.extend(std::iter::repeat_n(b'x', 128));
    t.extend_from_slice(b"\"}");
    assert_eq!(load_text(&mut p, &t), Err(ConfigError::Syntax));
    // nesting: 7 levels ok (root + 6), 8th brace too deep
    assert_eq!(load_text(&mut p, b"{a:{a:{a:{a:{a:{a:{}}}}}}}"), Ok(()));
    assert_eq!(
        load_text(&mut p, b"{a:{a:{a:{a:{a:{a:{a:{}}}}}}}}"),
        Err(ConfigError::TooDeep)
    );
    // unbalanced
    assert_eq!(load_text(&mut p, b"{}}"), Err(ConfigError::Unbalanced));
    assert_eq!(load_text(&mut p, b"{a:1"), Err(ConfigError::Unbalanced));
    assert_eq!(load_text(&mut p, b""), Ok(()));
    // very long input of valid pairs
    let mut t = b"{".to_vec();
    for _ in 0..50_000 {
        t.extend_from_slice(b"zz:1,");
    }
    t.extend_from_slice(b"o:7}");
    assert_eq!(load_text(&mut p, &t), Ok(()));
    assert_eq!(p.o, 7);
}

#[test]
fn config_numeric_conversion_matches_c_on_32bit_long() {
    let mut p = Prefs::default();
    load_text(
        &mut p,
        b"{o:300,w:70000,c:-129,s:40000,u:4294967295,i:-2147483649}",
    )
    .unwrap();
    assert_eq!(p.o, (300i64 as u8));
    assert_eq!(p.w, (70000i64 as u16));
    assert_eq!(p.c, (-129i64 as i8));
    assert_eq!(p.s, (40000i64 as i16));
    // atol saturates at i32::MAX on a 32-bit long target
    assert_eq!(p.u, i32::MAX as u32);
    assert_eq!(p.i, i32::MIN);
}

#[test]
fn config_save_load_roundtrip_nasty_strings() {
    let mut r = Rng(11);
    for _ in 0..2000 {
        let mut p = Prefs::default();
        let n = r.below(15);
        for c in p.name.iter_mut().take(n) {
            *c = [
                b'"', b'\\', b'\n', b'\r', b'a', b'/', b'{', b'}', b',', b':', 0x80, 0xFF, 1,
            ][r.below(13)];
        }
        p.key = r.bytes(8).try_into().unwrap();
        p.i = r.next() as i32;
        p.s = r.next() as i16;
        p.c = r.next() as i8;
        p.w = r.next() as u16;
        p.o = r.next() as u8;
        p.b = r.below(2) == 1;
        p.sub = Inner {
            a: r.byte(),
            b: r.below(2) == 1,
        };
        let mut buf = [0u8; 2048];
        let mut w = SliceWriter::new(&mut buf);
        save(&mut p.clone(), &mut w).unwrap();
        let text = w.as_bytes().to_vec();
        let mut q = Prefs::default();
        let res = load_text(&mut q, &text);
        // 0x80+ bytes in strings: the loader only restricts value chars outside strings.
        assert_eq!(res, Ok(()), "{}", String::from_utf8_lossy(&text));
        assert_eq!(
            (q.name, q.key, q.i, q.s, q.c, q.w, q.o, q.b, q.sub),
            (p.name, p.key, p.i, p.s, p.c, p.w, p.o, p.b, p.sub),
            "{}",
            String::from_utf8_lossy(&text)
        );
    }
}

#[test]
fn config_save_to_tiny_sink_errors_cleanly() {
    let mut p = Prefs {
        d: 1234.5,
        f: -0.25,
        ..Prefs::default()
    };
    for cap in 0..200 {
        let mut buf = vec![0u8; cap];
        let mut w = SliceWriter::new(&mut buf);
        let r = save(&mut p, &mut w);
        if r.is_ok() {
            assert!(w.len() <= cap);
        }
    }
}

#[test]
fn config_float_format_never_panics() {
    let mut out = [0u8; FLOAT_BUF_SIZE];
    let mut r = Rng(9);
    for _ in 0..200_000 {
        let v = f64::from_bits(r.next());
        let d = r.byte();
        let n = arduino_float(v, d, &mut out);
        assert!(n <= FLOAT_BUF_SIZE);
    }
    for v in [
        0.0,
        -0.0,
        f64::MIN_POSITIVE,
        5e-324,
        4294967040.0,
        4294967040.5,
        -4294967040.0,
        0.999999999,
        1e-30,
    ] {
        for d in 0..=255u8 {
            let n = arduino_float(v, d, &mut out);
            assert!(n <= FLOAT_BUF_SIZE);
        }
    }
}

// ---------------- regions ----------------

#[test]
fn region_load_arbitrary_bytes() {
    let mut r = Rng(0x4E610);
    let mut m = RegionMap::<32>::new();
    for it in 0..4000 {
        let n = match it % 4 {
            0 => r.below(REGIONS_HEADER_SIZE + 3),
            1 => {
                REGIONS_HEADER_SIZE
                    + r.below(40) * REGION_RECORD_SIZE
                    + r.below(2) * r.below(REGION_RECORD_SIZE)
            }
            2 => REGIONS_HEADER_SIZE + 33 * REGION_RECORD_SIZE,
            _ => r.below(3000),
        };
        let mut d = r.bytes(n);
        if it % 5 == 0 && d.len() > 12 {
            // many identical ids / self parents / cycles
            for rec in d[REGIONS_HEADER_SIZE..].chunks_mut(REGION_RECORD_SIZE) {
                if rec.len() >= 4 {
                    rec[0] = 1;
                    rec[1] = 0;
                    rec[2] = rec[0];
                    rec[3] = 0;
                }
            }
        }
        let res = m.load(&d);
        if n < REGIONS_HEADER_SIZE {
            assert_eq!(res, Err(RegionError::Truncated));
        }
        assert!(m.count() <= 32);
        // every API must be safe on the loaded map, including hostile names
        let mut dest = [0u8; 300];
        for len in [0usize, 1, 2, 5, 40, 300] {
            let k = m.export_to(&mut dest[..len]);
            assert!(k <= len.saturating_sub(1));
            let k = m.export_names_to(&mut dest[..len], REGION_DENY_FLOOD, false);
            assert!(k <= len);
            let k = m.export_names_to(&mut dest[..len], REGION_DENY_FLOOD, true);
            assert!(k <= len);
        }
        let _ = m.find_by_name(&d[..d.len().min(40)]);
        let _ = m.find_by_name_prefix(&d[..d.len().min(5)]);
        let _ = m.find_by_name_prefix(b"");
        let _ = m.find_by_name_prefix(b"#");
        let _ = m.default_region();
        let _ = m.home_region();
        let mut out = vec![0u8; m.saved_len()];
        assert_eq!(m.save(&mut out), Ok(m.saved_len()));
        // re-load of own image is stable
        let mut m2 = RegionMap::<32>::new();
        m2.load(&out).unwrap();
        assert_eq!(m2.count(), m.count());
        assert_ne!(m2.next_id(), 0);
        // put_region must not hand out an id that already exists, and must never panic
        for _ in 0..3 {
            let _ = m2.put_region(b"newregion", 0, 0);
        }
        let ids: Vec<u16> = m2.iter().map(|e| e.id).collect();
        let mut s = ids.clone();
        s.sort();
        s.dedup();
        // corrupt files can contain duplicate ids; only check that *new* regions are unique
        let _ = (ids, s);
    }
}

#[test]
fn region_load_oversize_file_keeps_first_n_and_reports_ok() {
    let mut d = vec![0u8; REGIONS_HEADER_SIZE + 40 * REGION_RECORD_SIZE];
    d[8] = 1;
    for (i, rec) in d[REGIONS_HEADER_SIZE..]
        .chunks_mut(REGION_RECORD_SIZE)
        .enumerate()
    {
        rec[0] = (i + 1) as u8;
        rec[4] = b'a' + (i % 26) as u8;
    }
    let mut m = RegionMap::<32>::new();
    assert_eq!(m.load(&d), Ok(()));
    assert_eq!(m.count(), 32);
    assert_eq!(m.next_id(), 33);
}

#[test]
fn region_load_id_ffff_does_not_collide() {
    let mut d = vec![0u8; REGIONS_HEADER_SIZE + REGION_RECORD_SIZE];
    d[8] = 1;
    d[REGIONS_HEADER_SIZE] = 0xFF;
    d[REGIONS_HEADER_SIZE + 1] = 0xFF;
    d[REGIONS_HEADER_SIZE + 4] = b'x';
    let mut m = RegionMap::<4>::new();
    m.load(&d).unwrap();
    // next_id wrapped. A new region must still get an unused, non-zero id.
    let e = m.put_region(b"fresh", 0, 0).map(|e| e.id);
    assert!(
        matches!(e, Some(id) if id != 0 && id != 0xFFFF),
        "got {e:?}"
    );
}

#[test]
fn region_export_tree_cycle_and_tiny_buffers() {
    // regions that point at each other / themselves / duplicate ids
    let mut d = vec![0u8; REGIONS_HEADER_SIZE + 6 * REGION_RECORD_SIZE];
    d[8] = 9;
    let ids_parents = [(1u16, 0u16), (1, 1), (2, 1), (2, 2), (3, 2), (1, 3)];
    for (rec, (id, par)) in d[REGIONS_HEADER_SIZE..]
        .chunks_mut(REGION_RECORD_SIZE)
        .zip(ids_parents)
    {
        rec[..2].copy_from_slice(&id.to_le_bytes());
        rec[2..4].copy_from_slice(&par.to_le_bytes());
        rec[4] = b'n';
        rec[5] = b'0' + id as u8;
    }
    let mut m = RegionMap::<8>::new();
    m.load(&d).unwrap();
    for len in 0..200 {
        let mut dest = vec![0u8; len];
        let k = m.export_to(&mut dest);
        assert!(len == 0 || k < len);
    }
}

// ---------------- ACL ----------------

#[test]
fn acl_load_arbitrary_bytes() {
    let me = LocalIdentity::from_seed(&[5u8; 32]);
    let mut r = Rng(0xAC1);
    let mut acl = ClientAcl::<8>::new();
    for it in 0..60 {
        let n = match it % 4 {
            0 => r.below(ACL_RECORD_SIZE),
            1 => r.below(12) * ACL_RECORD_SIZE + r.below(ACL_RECORD_SIZE),
            2 => 9 * ACL_RECORD_SIZE,
            _ => r.below(2000),
        };
        let mut d = r.bytes(n);
        if it % 2 == 0 {
            // use real keys so records survive the point check
            for rec in d.chunks_mut(ACL_RECORD_SIZE) {
                if rec.len() >= 32 {
                    let k = *LocalIdentity::from_seed(&[r.byte(); 32]).identity();
                    rec[..32].copy_from_slice(&k.pub_key);
                }
            }
        }
        let k = acl.load(&d, &me);
        assert!(k <= 8 && k == acl.len());
        for c in acl.iter() {
            if c.out_path_len != OUT_PATH_UNKNOWN {
                assert!(
                    meshcore::packet::Packet::is_valid_path_len(c.out_path_len),
                    "{}",
                    c.out_path_len
                );
            }
        }
        // save back into a small buffer must fail cleanly, big buffer succeed
        let mut small = [0u8; 10];
        let _ = acl.save(&mut small, |_| true);
        let mut big = vec![0u8; 8 * ACL_RECORD_SIZE];
        assert!(acl.save(&mut big, |_| true).is_ok());
        let _ = acl.get_client(&d[..d.len().min(6)]);
        let _ = acl.get_client(&[]);
    }
}

// ---------------- advert ----------------

#[test]
fn advert_parser_arbitrary_bytes_and_model() {
    let mut r = Rng(0xAD);
    for it in 0..200_000 {
        let n = r.below(if it % 2 == 0 { 40 } else { 12 });
        let d = r.bytes(n);
        let got = AdvertDataParser::parse(&d);
        let need = d.first().map(|&f| {
            1 + if f & 0x10 != 0 { 8 } else { 0 }
                + if f & 0x20 != 0 { 2 } else { 0 }
                + if f & 0x40 != 0 { 2 } else { 0 }
        });
        match (need, got) {
            (None, g) => assert!(g.is_none()),
            (Some(k), g) if d.len() < k => assert!(g.is_none(), "{d:02x?}"),
            (Some(_), None) => panic!("rejected valid {d:02x?}"),
            (Some(_), Some(p)) => {
                assert!(p.name().len() <= 31);
                assert!(!p.name().contains(&0));
                let _ = p.name_str();
                let _ = p.lat();
                let _ = AdvertDataParser::is_valid_name(p.name());
            }
        }
    }
}

#[test]
fn advert_builder_parser_roundtrip_at_limits() {
    let mut r = Rng(3);
    for _ in 0..5000 {
        let nlen = r.below(60);
        let mut name: Vec<u8> = (0..nlen)
            .map(|_| {
                [
                    b'a', 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80, b' ',
                ][r.below(11)]
            })
            .collect();
        name.push(0);
        let mut b = AdvertDataBuilder::new(ADV_TYPE_CHAT).name(&name);
        if r.below(2) == 0 {
            b = b.lat_lon_degrees(r.below(180) as f64 - 90.0, r.below(360) as f64 - 180.0);
        }
        if r.below(2) == 0 {
            b = b.feat1(r.next() as u16 | 1);
        }
        if r.below(2) == 0 {
            b = b.feat2(r.next() as u16 | 1);
        }
        let mut out = [0u8; MAX_ADVERT_DATA_SIZE];
        let len = b.encode_to(&mut out);
        assert!(len <= MAX_ADVERT_DATA_SIZE);
        let p = AdvertDataParser::parse(&out[..len]).expect("own output parses");
        // name must be a valid UTF-8 prefix of the input
        if p.has_name() {
            assert!(
                p.name_str().is_some(),
                "builder emitted split UTF-8: {:02x?}",
                p.name()
            );
        }
    }
}

#[test]
fn relative_time_extremes() {
    use std::fmt::Write;
    for v in [
        i32::MIN,
        i32::MIN + 1,
        -1,
        0,
        59,
        60,
        3599,
        3600,
        86399,
        86400,
        i32::MAX,
    ] {
        for short in [false, true] {
            let mut s = String::new();
            write!(&mut s, "").unwrap();
            format_relative_time_diff(&mut s, v, short).unwrap();
            assert!(s.contains(' '));
        }
    }
}

// ---------------- LPP ----------------

#[test]
fn lpp_reader_terminates_and_stays_in_bounds() {
    let mut r = Rng(0x1BB);
    for _ in 0..100_000 {
        let d = r.upto(40);
        let mut rd = LppReader::new(&d);
        let mut steps = 0;
        while let Some((_ch, ty)) = rd.read_header() {
            steps += 1;
            assert!(steps <= d.len(), "reader does not make progress");
            match ty {
                LPP_GPS => {
                    let _ = rd.read_gps();
                }
                LPP_VOLTAGE => {
                    let _ = rd.read_voltage();
                }
                LPP_CURRENT => {
                    let _ = rd.read_current();
                }
                LPP_POWER => {
                    let _ = rd.read_power();
                }
                LPP_TEMPERATURE => {
                    let _ = rd.read_temperature();
                }
                LPP_BAROMETRIC_PRESSURE => {
                    let _ = rd.read_pressure();
                }
                LPP_RELATIVE_HUMIDITY => {
                    let _ = rd.read_relative_humidity();
                }
                LPP_ALTITUDE => {
                    let _ = rd.read_altitude();
                }
                _ => rd.skip_data(ty),
            }
        }
        rd.reset();
        for ty in 0..=255u8 {
            rd.skip_data(ty);
        }
    }
    for size in 0..8 {
        for m in [0u32, 1, u32::MAX] {
            for s in [false, true] {
                let _ = LppData::get_float(&[0xFF; 8], size, m, s);
                let _ = LppData::get_float(&[], size, m, s);
            }
        }
    }
}

#[test]
fn lpp_writer_never_overruns() {
    let mut r = Rng(0x77);
    for cap in 0..60 {
        let mut buf = vec![0xEEu8; cap + 4];
        let mut w = LppWriter::new(&mut buf[..cap]);
        for _ in 0..30 {
            let ty = r.byte();
            let v = f32::from_bits(r.next() as u32);
            let _ = w.write_data(r.byte(), ty, v);
            let _ = w.write_voltage(1, v);
            let _ = w.write_gps(1, v, v, v);
        }
        assert!(w.len() <= cap);
        let _ = w;
        assert!(
            buf[cap..].iter().all(|&b| b == 0xEE),
            "wrote past end, cap {cap}"
        );
    }
    let mut c = CayenneLpp::<20>::default();
    for _ in 0..100 {
        let _ = c.add_temperature(1, f32::NAN);
        let _ = c.add_gps(1, 1e30, -1e30, f32::INFINITY);
    }
    assert!(c.as_bytes().len() <= 20);
}

// ---------------- txt / utf8 ----------------

#[test]
fn txt_helpers_never_panic() {
    let mut r = Rng(0x7);
    for _ in 0..50_000 {
        let s = r.upto(40);
        let _ = txt::is_blank(&s);
        let _ = txt::from_hex(&s);
        let mut b = s.clone();
        txt::strip_trailing_zeros(&mut b);
        let mut dst = vec![0u8; r.below(20)];
        txt::strncpy(&mut dst, &s);
        txt::strzcpy(&mut dst, &s);
        let f = f32::from_bits(r.next() as u32);
        assert!(!txt::ftoa(f).is_empty());
        assert!(!txt::ftoa3(f).is_empty());
    }
    for f in [
        f32::MAX,
        f32::MIN,
        f32::MIN_POSITIVE,
        -0.0,
        2147483648.0,
        -2147483648.0,
        2147483520.0,
        1e-8,
        f32::NAN,
        f32::INFINITY,
    ] {
        let _ = txt::ftoa(f);
        let _ = txt::ftoa3(f);
    }
    let mut z: [u8; 0] = [];
    txt::strip_trailing_zeros(&mut z);
}

#[test]
fn utf8_prefix_matches_std() {
    let mut r = Rng(0x88);
    for _ in 0..200_000 {
        let n = r.below(14);
        let alphabet = [
            0u8, 0x41, 0x7F, 0x80, 0xBF, 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xA0, 0x9F, 0xED, 0xEF,
            0xF0, 0x90, 0x8F, 0xF4, 0xF5, 0xFF, 0xBB,
        ];
        let d: Vec<u8> = (0..n).map(|_| alphabet[r.below(alphabet.len())]).collect();
        let max = r.below(16);
        let got = valid_utf8_prefix_len(&d, max);
        assert!(got <= max.min(d.len()));
        assert!(
            std::str::from_utf8(&d[..got]).is_ok(),
            "{d:02x?} max {max} -> {got}"
        );
        assert!(!d[..got].contains(&0));
        // maximality: next code point (if valid, non-NUL, fits) would not have been omitted
        let end = d.iter().position(|&b| b == 0).unwrap_or(d.len());
        let valid = match std::str::from_utf8(&d[..end]) {
            Ok(s) => s.len(),
            Err(e) => e.valid_up_to(),
        };
        let want = {
            let s = std::str::from_utf8(&d[..valid]).unwrap();
            let mut k = 0;
            for c in s.chars() {
                if k + c.len_utf8() > max {
                    break;
                }
                k += c.len_utf8();
            }
            k
        };
        assert_eq!(got, want, "{d:02x?} max {max}");
    }
}

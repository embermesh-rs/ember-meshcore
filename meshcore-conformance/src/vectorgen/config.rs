//! Config suite: ConfigSerializer save/load over a schema covering every `def` overload, and the Print
//! number printers it uses (Arduino `printFloat` / `printNumber`).

use super::{Sources, emit, hex};
use crate::ffi::Oracle;
use crate::ffi_p2::{FieldSpec, Schema};
use serde_json::{Map, Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "ConfigSerializer saveSerial/loadSerial (schema-driven) and Print::print(double, digits) / print(int, DEC)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[
        "src/helpers/ConfigSerializer.cpp",
        "src/helpers/ConfigSerializer.h",
    ],
    zephcore: &[
        "zephcore/helpers/ConfigSerializer.cpp",
        "zephcore/helpers/ConfigSerializer.h",
        "zephcore/helpers/compat/Stream.h",
        "zephcore/src/Utils.cpp",
    ],
    up_project: Some(
        "MeshCore helpers/ConfigSerializer.cpp + Utils.cpp (printHex/fromHex); Print number printers TRANSCRIBED from the Arduino core (oracle/shim/Stream.h)",
    ),
    zc_project: Some(
        "ZephCore helpers/ConfigSerializer.cpp + helpers/compat/Stream.h + src/Utils.cpp",
    ),
};

#[derive(Clone, Copy, PartialEq)]
enum T {
    Str(u16),
    Blob(u16),
    I32,
    I16,
    I8,
    U32,
    U16,
    U8,
    F32,
    F64,
    Bool,
    Obj(i16),
}

impl T {
    fn code(self) -> u8 {
        match self {
            T::Str(_) => 1,
            T::Blob(_) => 2,
            T::I32 => 3,
            T::I16 => 4,
            T::I8 => 5,
            T::U32 => 6,
            T::U16 => 7,
            T::U8 => 8,
            T::F32 => 9,
            T::F64 => 10,
            T::Bool => 11,
            T::Obj(_) => 12,
        }
    }
    fn name(self) -> &'static str {
        match self {
            T::Str(_) => "str",
            T::Blob(_) => "blob",
            T::I32 => "int32",
            T::I16 => "int16",
            T::I8 => "int8",
            T::U32 => "uint32",
            T::U16 => "uint16",
            T::U8 => "uint8",
            T::F32 => "float",
            T::F64 => "double",
            T::Bool => "bool",
            T::Obj(_) => "obj",
        }
    }
    fn size(self) -> usize {
        match self {
            T::Str(n) | T::Blob(n) => n as usize,
            T::I32 | T::U32 | T::F32 => 4,
            T::I16 | T::U16 => 2,
            T::I8 | T::U8 | T::Bool => 1,
            T::F64 => 8,
            T::Obj(_) => 0,
        }
    }
}

/// A schema with a laid-out value image.
struct Sch {
    objs: Vec<Vec<(String, T, usize)>>, // key, type, offset
    image_len: usize,
}

impl Sch {
    fn new(objs: &[&[(&str, T)]]) -> Sch {
        let mut off = 0usize;
        let mut out = Vec::new();
        for o in objs {
            let mut v = Vec::new();
            for (k, t) in o.iter() {
                let al = t.size().clamp(1, 8);
                let al = if matches!(t, T::Str(_) | T::Blob(_)) {
                    1
                } else {
                    al
                };
                off = off.div_ceil(al) * al;
                v.push((k.to_string(), *t, off));
                off += t.size();
            }
            out.push(v);
        }
        Sch {
            objs: out,
            image_len: off.max(1),
        }
    }
    fn c(&self) -> Schema {
        let o: Vec<Vec<FieldSpec>> = self
            .objs
            .iter()
            .map(|o| {
                o.iter()
                    .map(|(k, t, off)| {
                        let (size, sub) = match t {
                            T::Str(n) | T::Blob(n) => (*n, -1),
                            T::Obj(s) => (0, *s),
                            _ => (t.size() as u16, -1),
                        };
                        (k.clone(), t.code(), size, *off as u16, sub)
                    })
                    .collect()
            })
            .collect();
        Schema::new(&o)
    }
    fn describe(&self) -> Value {
        json!(
            self.objs
                .iter()
                .map(|o| o
                    .iter()
                    .map(|(k, t, _)| {
                        let mut m = Map::new();
                        m.insert("key".into(), json!(k));
                        m.insert("type".into(), json!(t.name()));
                        match t {
                            T::Str(n) | T::Blob(n) => {
                                m.insert("size".into(), json!(n));
                            }
                            T::Obj(s) => {
                                m.insert("object".into(), json!(s));
                            }
                            _ => {}
                        }
                        Value::Object(m)
                    })
                    .collect::<Vec<_>>())
                .collect::<Vec<_>>()
        )
    }
    /// Typed values of object `oi` read from `img`.
    fn values(&self, img: &[u8], oi: usize) -> Value {
        let mut m = Map::new();
        for (k, t, off) in &self.objs[oi] {
            let b = &img[*off..*off + t.size()];
            let v = match t {
                T::Str(_) => {
                    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
                    json!({"s": hex(&b[..end])})
                }
                T::Blob(_) => json!(hex(b)),
                T::I32 => json!(i32::from_le_bytes(b.try_into().unwrap())),
                T::I16 => json!(i16::from_le_bytes(b.try_into().unwrap())),
                T::I8 => json!(b[0] as i8),
                T::U32 => json!(u32::from_le_bytes(b.try_into().unwrap())),
                T::U16 => json!(u16::from_le_bytes(b.try_into().unwrap())),
                T::U8 => json!(b[0]),
                T::F32 => {
                    json!({"f32": format!("{:08x}", u32::from_le_bytes(b.try_into().unwrap()))})
                }
                T::F64 => {
                    json!({"f64": format!("{:016x}", u64::from_le_bytes(b.try_into().unwrap()))})
                }
                T::Bool => json!(b[0] != 0),
                T::Obj(s) => self.values(img, *s as usize),
            };
            m.insert(k.clone(), v);
        }
        Value::Object(m)
    }
    fn set(&self, img: &mut [u8], path: &[&str], v: V) {
        let mut oi = 0usize;
        for (i, key) in path.iter().enumerate() {
            let (_, t, off) = self.objs[oi]
                .iter()
                .find(|(k, _, _)| k == key)
                .unwrap_or_else(|| panic!("no key {key}"))
                .clone();
            if let T::Obj(s) = t {
                oi = s as usize;
                continue;
            }
            assert_eq!(i, path.len() - 1);
            let dst = &mut img[off..off + t.size()];
            match (t, v) {
                (T::Str(n), V::S(s)) => {
                    dst.fill(0);
                    let l = s.len().min(n as usize - 1);
                    dst[..l].copy_from_slice(&s[..l]);
                }
                (T::Blob(_), V::S(s)) => dst.copy_from_slice(s),
                (T::I32 | T::U32, V::I(x)) => dst.copy_from_slice(&(x as u32).to_le_bytes()),
                (T::I16 | T::U16, V::I(x)) => dst.copy_from_slice(&(x as u16).to_le_bytes()),
                (T::I8 | T::U8 | T::Bool, V::I(x)) => dst[0] = x as u8,
                (T::F32, V::F(x)) => dst.copy_from_slice(&(x as f32).to_le_bytes()),
                (T::F32, V::Fb(b)) => dst.copy_from_slice(&(b as u32).to_le_bytes()),
                (T::F64, V::F(x)) => dst.copy_from_slice(&x.to_le_bytes()),
                (T::F64, V::Fb(b)) => dst.copy_from_slice(&b.to_le_bytes()),
                _ => panic!("bad value for {key}"),
            }
        }
    }
}

#[derive(Clone, Copy)]
enum V<'a> {
    S(&'a [u8]),
    I(i64),
    F(f64),
    Fb(u64),
}

fn full_schema() -> Sch {
    Sch::new(&[
        &[
            ("name", T::Str(32)),
            ("lat", T::F64),
            ("lon", T::F64),
            ("i32", T::I32),
            ("i16", T::I16),
            ("i8", T::I8),
            ("u32", T::U32),
            ("u16", T::U16),
            ("u8", T::U8),
            ("flt", T::F32),
            ("flag", T::Bool),
            ("key", T::Blob(16)),
            ("radio", T::Obj(1)),
            ("custom", T::Obj(2)),
            ("abcdefghijklmno", T::U8),
            ("long", T::Str(128)),
            ("d1", T::Obj(3)),
        ],
        &[
            ("freq", T::F32),
            ("bw", T::F32),
            ("sf", T::U8),
            ("tx", T::I8),
            ("gr_1hop", T::U8),
        ],
        &[],
        &[("v", T::U8), ("d2", T::Obj(4))],
        &[("v", T::U8), ("d3", T::Obj(5))],
        &[("v", T::U8), ("d4", T::Obj(6))],
        &[("v", T::U8), ("d5", T::Obj(7))],
        &[("v", T::U8), ("d6", T::Obj(8))],
        &[("v", T::U8), ("d7", T::Obj(9))],
        &[("v", T::U8)],
    ])
}

fn defaults(s: &Sch) -> Vec<u8> {
    let mut img = vec![0u8; s.image_len];
    s.set(&mut img, &["name"], V::S(b"Node"));
    s.set(&mut img, &["lat"], V::F(-33.865143));
    s.set(&mut img, &["lon"], V::F(151.2099));
    s.set(&mut img, &["i32"], V::I(-123456));
    s.set(&mut img, &["i16"], V::I(-1234));
    s.set(&mut img, &["i8"], V::I(-12));
    s.set(&mut img, &["u32"], V::I(123456));
    s.set(&mut img, &["u16"], V::I(54321));
    s.set(&mut img, &["u8"], V::I(200));
    s.set(&mut img, &["flt"], V::F(1.5));
    s.set(&mut img, &["flag"], V::I(1));
    s.set(
        &mut img,
        &["key"],
        V::S(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]),
    );
    s.set(&mut img, &["radio", "freq"], V::F(869.618));
    s.set(&mut img, &["radio", "bw"], V::F(62.5));
    s.set(&mut img, &["radio", "sf"], V::I(8));
    s.set(&mut img, &["radio", "tx"], V::I(22));
    s.set(&mut img, &["radio", "gr_1hop"], V::I(1));
    img
}

fn print_cases(out: &mut Vec<Value>) {
    // (value as f64, label). f32 values are promoted exactly as ConfigSerializer's def(float) does.
    let mut vals: Vec<(f64, String)> = vec![
        (0.0, "0".into()),
        (-0.0, "-0".into()),
        (0.00005, "0.00005".into()),
        (0.00015, "0.00015".into()),
        (0.000049, "0.000049".into()),
        (-0.00001, "-0.00001".into()),
        (-0.00005, "-0.00005".into()),
        (2.675, "2.675".into()),
        (1.005, "1.005".into()),
        (0.5, "0.5".into()),
        (1.0, "1".into()),
        (-1.0, "-1".into()),
        (9.99995, "9.99995".into()),
        (0.99999999, "0.99999999".into()),
        (123456.789, "123456.789".into()),
        (-33.865143, "-33.865143".into()),
        (151.2099, "151.2099".into()),
        (4294967040.0, "4294967040".into()),
        (-4294967040.0, "-4294967040".into()),
        (4294967040.5, "4294967040.5".into()),
        (4294967041.0, "4294967041".into()),
        (-4294967041.0, "-4294967041".into()),
        (4294967295.0, "4294967295".into()),
        (1e300, "1e300".into()),
        (f64::NAN, "nan".into()),
        (f64::INFINITY, "+inf".into()),
        (f64::NEG_INFINITY, "-inf".into()),
        (f64::MIN_POSITIVE, "min_positive".into()),
        (5e-324, "denormal".into()),
    ];
    for f in [
        869.618f32,
        915.0,
        868.0,
        433.175,
        62.5,
        250.0,
        7.8,
        0.1,
        1.005,
        2.675,
        0.2,
        1.0e-5,
        -45.123_46,
        3.4028235e38,
    ] {
        vals.push((f as f64, format!("f32({f:?})")));
    }
    let mut i = 0;
    for (v, label) in &vals {
        for d in [4, 6, 2, 0] {
            let input = json!({"f64": format!("{:016x}", v.to_bits()), "digits": d, "label": format!("value {label}")});
            emit(
                out,
                &format!("config/print_double/{i:03}"),
                "print_double",
                input,
                Some(json!({"text": hex(Oracle::Upstream.print_double(*v, d).as_bytes())})),
                Some(json!({"text": hex(Oracle::Zephcore.print_double(*v, d).as_bytes())})),
                Some(
                    "upstream = Arduino core printFloat (transcribed: nan, inf, ovf, -ovf); zephcore = helpers/compat/Stream.h (no inf branch). ConfigSerializer uses digits 4 (float) and 6 (double) and writes \"0\" itself for 0.0",
                ),
            );
            i += 1;
        }
    }
    for (j, (v, u)) in [
        (0i64, false),
        (1, false),
        (-1, false),
        (i32::MIN as i64, false),
        (i32::MAX as i64, false),
        (0, true),
        (u32::MAX as i64, true),
        (4_000_000_000, true),
    ]
    .into_iter()
    .enumerate()
    {
        emit(
            out,
            &format!("config/print_int/{j}"),
            "print_int",
            json!({"value": v, "unsigned": u}),
            Some(json!({"text": hex(Oracle::Upstream.print_int(v, u).as_bytes())})),
            Some(json!({"text": hex(Oracle::Zephcore.print_int(v, u).as_bytes())})),
            None,
        );
    }
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    print_cases(&mut out);
    let s = full_schema();
    let cs = s.c();
    let schema = s.describe();

    // ---- save ----
    type Edit = (&'static [&'static str], V<'static>);
    let saves: Vec<(&str, Vec<Edit>)> = vec![
        ("defaults", vec![]),
        ("escapes", vec![(&["name"], V::S(b"a\"b\\c\rd\ne/f\tg"))]),
        ("utf8", vec![(&["name"], V::S(b"caf\xc3\xa9 \xe2\x82\xac"))]),
        ("high-bytes", vec![(&["name"], V::S(b"\x01\x7f\x80\xff"))]),
        ("empty-string", vec![(&["name"], V::S(b""))]),
        (
            "zero-floats",
            vec![
                (&["lat"], V::F(0.0)),
                (&["lon"], V::F(-0.0)),
                (&["flt"], V::F(0.0)),
                (&["radio", "freq"], V::Fb(0x8000_0000)),
            ],
        ),
        (
            "int-limits",
            vec![
                (&["i32"], V::I(i32::MIN as i64)),
                (&["i16"], V::I(i16::MIN as i64)),
                (&["i8"], V::I(-128)),
                (&["u32"], V::I(u32::MAX as i64)),
                (&["u16"], V::I(65535)),
                (&["u8"], V::I(255)),
            ],
        ),
        (
            "int-max",
            vec![
                (&["i32"], V::I(i32::MAX as i64)),
                (&["i16"], V::I(32767)),
                (&["i8"], V::I(127)),
            ],
        ),
        (
            "float-specials",
            vec![
                (&["flt"], V::Fb(0x7fc0_0000)),
                (&["lat"], V::Fb(f64::INFINITY.to_bits())),
                (&["lon"], V::Fb(f64::NEG_INFINITY.to_bits())),
                (&["radio", "bw"], V::F(5e9)),
            ],
        ),
        (
            "float-rounding",
            vec![
                (&["flt"], V::F(2.675)),
                (&["lat"], V::F(1.0000005)),
                (&["lon"], V::F(-0.0000004)),
                (&["radio", "freq"], V::F(915.0)),
                (&["radio", "bw"], V::F(0.00005)),
            ],
        ),
        ("bool-false", vec![(&["flag"], V::I(0))]),
        ("long-127", vec![(&["long"], V::S(&[b'x'; 127]))]),
    ];
    for (i, (label, edits)) in saves.iter().enumerate() {
        let mut img = defaults(&s);
        for (p, v) in edits {
            s.set(&mut img, p, *v);
        }
        let values = s.values(&img, 0);
        let res = |o: Oracle| {
            let mut im = img.clone();
            let (ok, text) = o.cfg_save(&cs, &mut im, 1 << 20);
            json!({"success": ok, "text": hex(&text)})
        };
        let (u, z) = (res(Oracle::Upstream), res(Oracle::Zephcore));
        emit(
            &mut out,
            &format!("config/save/{i:02}-{label}"),
            "cfg_save",
            json!({"schema": schema, "values": values, "sink_cap": null}),
            Some(u),
            Some(z),
            Some(
                "text is the hex of the bytes written; floats printed with 4 (f32) / 6 (f64) digits, 0.0 and -0.0 as \"0\"; strings escape only \" \\ \\n \\r",
            ),
        );
    }
    // sink refusing bytes: saveSerial only checks the final "}" write
    let img = defaults(&s);
    let (_, full) = Oracle::Upstream.cfg_save(&cs, &mut img.clone(), 1 << 20);
    for (i, cap) in [0usize, 1, 10, full.len() - 1, full.len()]
        .into_iter()
        .enumerate()
    {
        let res = |o: Oracle| {
            let (ok, text) = o.cfg_save(&cs, &mut img.clone(), cap);
            json!({"success": ok, "text": hex(&text)})
        };
        emit(
            &mut out,
            &format!("config/save_sink/{i}-cap{cap}"),
            "cfg_save",
            json!({"schema": schema, "values": s.values(&img, 0), "sink_cap": cap}),
            Some(res(Oracle::Upstream)),
            Some(res(Oracle::Zephcore)),
            Some(
                "sink accepts at most sink_cap bytes; success is false only when a closing \"}\" write is refused",
            ),
        );
    }

    // ---- load ----
    let k16 = "abcdefghijklmnop";
    let t127 = "x".repeat(127);
    let t128 = "x".repeat(128);
    let deep7 = "{d1:{d2:{d3:{d4:{d5:{d6:{v:7}}}}}}}";
    let deep8 = "{d1:{d2:{d3:{d4:{d5:{d6:{d7:{v:8}}}}}}}}";
    let loads: Vec<(&str, String)> = vec![
        ("basic", "{name:\"Bob\",i32:-5,u8:7,flag:true}".into()),
        (
            "whitespace",
            "  { name :  \"Bob\" ,\r\n\ti32:\t-5 , u8 : 7 }  ".into(),
        ),
        (
            "nested",
            "{radio:{freq:915.5,bw:250,sf:11,tx:-3,gr_1hop:2}}".into(),
        ),
        ("escapes", "{name:\"a\\\"b\\\\c\\/d\\ne\\rf\"}".into()),
        ("bad-escape", "{name:\"a\\tb\",u8:9}".into()),
        ("unicode-escape", "{name:\"\\u0041\"}".into()),
        (
            "unknown-keys",
            "{nope:1,u8:9,radio:{nope:{x:1},sf:12},zz:\"q\"}".into(),
        ),
        ("empty-object", "{custom:{},u8:3}".into()),
        ("empty-root", "{}".into()),
        ("empty-input", "".into()),
        ("whitespace-only", "   ".into()),
        ("no-brace", "u8:3".into()),
        ("unbalanced-open", "{u8:3".into()),
        ("unbalanced-open-nested", "{radio:{sf:9}".into()),
        ("unbalanced-close", "{u8:3}}".into()),
        ("trailing-garbage", "{u8:3}x".into()),
        ("trailing-object", "{u8:3}{u8:4}".into()),
        (
            "partial-then-error",
            "{u8:4,i32:9,name:\"x\",bad key:1,u16:5}".into(),
        ),
        ("key-15", "{abcdefghijklmno:42}".into()),
        ("key-16", format!("{{{k16}:42,u8:1}}")),
        ("token-127", format!("{{long:\"{t127}\"}}")),
        ("token-128", format!("{{long:\"{t128}\"}}")),
        ("number-127", format!("{{u32:{}}}", "1".repeat(127))),
        ("depth-7", deep7.into()),
        ("depth-8", deep8.into()),
        ("bool-forms", "{flag:false}".into()),
        ("bool-number", "{flag:2}".into()),
        ("bool-word", "{flag:yes}".into()),
        ("bool-zero-string", "{flag:\"0\"}".into()),
        (
            "int-overflow-i32",
            "{i32:2147483648,u32:4294967296,i16:40000,i8:300,u16:70000,u8:256}".into(),
        ),
        ("int-negative-unsigned", "{u32:-1,u16:-1,u8:-1}".into()),
        ("int-garbage", "{i32:12ab,u8:0x10}".into()),
        (
            "int-huge",
            "{i32:99999999999999999999,u32:99999999999999999999}".into(),
        ),
        (
            "float-forms",
            "{flt:-6.123,lat:12.123456,lon:1e3,radio:{freq:nan,bw:inf}}".into(),
        ),
        ("float-garbage", "{flt:1.2.3,lat:-.5,lon:.}".into()),
        (
            "blob-ok",
            "{key:\"0102030405060708090a0b0c0d0e0f10\"}".into(),
        ),
        (
            "blob-upper",
            "{key:\"0102030405060708090A0B0C0D0E0F10\"}".into(),
        ),
        ("blob-short", "{key:\"0102\"}".into()),
        (
            "blob-nonhex",
            "{key:\"zz02030405060708090a0b0c0d0e0f10\"}".into(),
        ),
        (
            "string-truncate",
            format!("{{name:\"{}\"}}", "n".repeat(40)),
        ),
        ("unquoted-string", "{name:bob}".into()),
        ("uppercase-value", "{name:\"A\",u8:1E}".into()),
        ("colon-missing", "{u8 3}".into()),
        ("comma-leading", "{,u8:3}".into()),
        ("comma-double", "{u8:3,,u16:4}".into()),
        ("quoted-key", "{\"u8\":3}".into()),
        ("value-then-object", "{u8:3 {}}".into()),
        ("duplicate-key", "{u8:3,u8:4}".into()),
        ("object-for-scalar", "{u8:{v:1},u16:2}".into()),
        ("scalar-for-object", "{radio:5,u16:2}".into()),
        ("key-digit-start", "{1abc:5,u8:6}".into()),
        ("nested-key-shadow", "{d1:{v:5},v:6}".into()),
    ];
    for (i, (label, textv)) in loads.iter().enumerate() {
        let img = defaults(&s);
        let res = |o: Oracle| {
            let mut im = img.clone();
            let ok = o.cfg_load(&cs, &mut im, textv.as_bytes());
            json!({"success": ok, "values": s.values(&im, 0)})
        };
        let note = if label.starts_with("int-") {
            "integers are parsed with atol/atoi on the HOST (64-bit long): out-of-range values differ from 32-bit targets, where atol saturates/wraps at 32 bits; allow-list rather than fail"
        } else {
            "starting values = the 'defaults' save case; success = loadSerial()"
        };
        emit(
            &mut out,
            &format!("config/load/{i:02}-{label}"),
            "cfg_load",
            json!({"schema": schema, "initial": s.values(&img, 0), "text": hex(textv.as_bytes())}),
            Some(res(Oracle::Upstream)),
            Some(res(Oracle::Zephcore)),
            Some(note),
        );
    }
    out
}

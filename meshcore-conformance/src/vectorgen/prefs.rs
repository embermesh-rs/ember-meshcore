//! ZephCore `prefs.json` suite: `helpers/PrefsJson.cpp` (real) through `oracle/src/prefs_harness.cpp`,
//! nRF52 build defaults.
//!
//! Input texts in `oracle/fixtures/prefs/` are ZephCore `*PrefsToJson` output for the fixtures of
//! ZephCore's `tests/unit/prefs_json_tests.cpp` (`sample()` and its "odd" variant with escapes, a
//! 4-byte UTF-8 name and extreme radio values), from the W7 host driver. They are inputs only; every
//! expected value here is the oracle's.

use super::{Sources, emit, hex};
use crate::ffi_p3::{PrefsRole, zc_prefs_json, zc_prefs_json_guard};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "ZephCore prefs.json: companionPrefsToJson / serverPrefsToJson of the role defaults, and *PrefsFromJson over the role defaults followed by *PrefsToJson (nRF52 build defaults)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/helpers/PrefsJson.cpp",
        "zephcore/helpers/PrefsJson.h",
        "zephcore/helpers/NodePrefs.h",
        "zephcore/helpers/ConfigSerializer.cpp",
        "zephcore/helpers/ConfigSerializer.h",
        "zephcore/helpers/LoRaConfig.h",
        "zephcore/helpers/tz_offset.h",
        "zephcore/app/RepeaterMesh.cpp",
        "zephcore/app/RoomServerMesh.cpp",
        "zephcore/src/main_companion.cpp",
        "zephcore/Kconfig",
    ],
    up_project: None,
    zc_project: Some(
        "ZephCore helpers/PrefsJson.cpp + ConfigSerializer.cpp + NodePrefs.h (initNodePrefs); role constructor defaults TRANSCRIBED (oracle/src/prefs_harness.cpp); CONFIG_ZEPHCORE_AUTO_SHUTDOWN_MILLIVOLTS=3200, GPS_POLL_INTERVAL_SEC=300, REPEATER_GPS_INTERVAL_SEC=172800; prefs/guard/* with CONFIG_ZEPHCORE_GPS_GUARD (gps.fence, gps.guard)",
    ),
};

const COMPANION_SAMPLE: &str = include_str!("../../oracle/fixtures/prefs/companion_sample.txt");
const SERVER_SAMPLE: &str = include_str!("../../oracle/fixtures/prefs/server_sample.txt");
const COMPANION_ODD: &str = include_str!("../../oracle/fixtures/prefs/companion_odd.txt");
const SERVER_ODD: &str = include_str!("../../oracle/fixtures/prefs/server_odd.txt");

fn role_name(r: PrefsRole) -> &'static str {
    match r {
        PrefsRole::Companion => "companion",
        PrefsRole::Repeater => "repeater",
        PrefsRole::Room => "room",
    }
}

/// Load texts common to all roles: (label, text).
const COMMON: &[(&str, &str)] = &[
    ("empty-object", "{}"),
    ("empty-input", ""),
    ("whitespace", "  \n "),
    ("malformed-open", "{name:\"x\""),
    ("malformed-garbage", "nonsense"),
    ("unknown-keys", "{nope:1,radio:{nope:{a:1},sf:8},zz:\"q\"}"),
    // A GPS guard build's keys: a build without the guard drops them.
    ("gps-guard-keys", "{gps:{ffix:30,fence:500,guard:0}}"),
    (
        "name-long",
        "{name:\"nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn\"}",
    ),
    ("name-escapes", "{name:\"a\\\"b\\\\c\\/d\"}"),
    (
        "radio-implausible-freq",
        "{radio:{freq:5000,bw:250,sf:11,cr:7,tx:5}}",
    ),
    (
        "radio-implausible-sf",
        "{radio:{freq:915,bw:250,sf:13,cr:7,tx:5}}",
    ),
    (
        "radio-implausible-bw",
        "{radio:{freq:915,bw:6.5,sf:9,cr:7,tx:5}}",
    ),
    ("radio-bw-max", "{radio:{freq:915,bw:500,sf:9,cr:8,tx:5}}"),
    (
        "radio-bw-over",
        "{radio:{freq:915,bw:500.5,sf:9,cr:8,tx:5}}",
    ),
    (
        "radio-ok",
        "{radio:{freq:433.175,bw:125,sf:12,cr:8,tx:-9,af:1.5,int_thr:5}}",
    ),
    ("af-out-of-range", "{radio:{af:12}}"),
    ("af-negative", "{radio:{af:-1}}"),
    ("af-nan", "{radio:{af:nan}}"),
    ("rxdelay-huge", "{radio:{rxdelay:99999}}"),
    ("txdelay-factors", "{radio:{f_txdelay:3.75,d_txdelay:-2}}"),
    ("hash-mode", "{radio:{hash_mode:3,multi_ack:2}}"),
    ("gps", "{gps:{en:1,int:5,adv_loc:7}}"),
    ("gps-int-max", "{gps:{int:999999999}}"),
    (
        "zc-leds",
        "{zc:{leds_off:2,leds_radio:9,leds_hb:9,leds_brightness:255}}",
    ),
    (
        "zc-cad",
        "{zc:{cad_auto:0,cad_off:50,cad_base:-4,probe_int:0,busycap:200}}",
    ),
    ("zc-cad-neg", "{zc:{cad_off:-50}}"),
    ("zc-xsf", "{zc:{xsf:\"070C05\"}}"),
    ("zc-xsf-bad", "{zc:{xsf:\"zz\"}}"),
    ("tz", "{zc:{tz_offset:5.75},comp:{tz_offset:-9.5}}"),
    ("tz-bad", "{zc:{tz_offset:20},comp:{tz_offset:0.3}}"),
    (
        "int-overflow",
        "{radio:{sf:300,tx:200},zc:{probe_int:70000}}",
    ),
    ("duplicate-key", "{radio:{sf:8,sf:9}}"),
];

/// Companion-only texts.
const COMPANION: &[(&str, &str)] = &[
    ("comp-repeat-on", "{repeat:{disable:0}}"),
    ("comp-repeat-off", "{repeat:{disable:1}}"),
    ("comp-aoff-old-default", "{zc:{auto_off_mv:3300}}"),
    (
        "comp-aoff-old-default-marked",
        "{zc:{auto_off_mv:3300,aoff_set:1}}",
    ),
    ("comp-aoff-other", "{zc:{auto_off_mv:3400}}"),
    ("comp-pwr-sav-unmarked", "{zc:{pwr_sav_en:0}}"),
    (
        "comp-defs-key",
        "{comp:{defs_nm:\"#hu\",defs_key:\"0102030405060708090A0B0C0D0E0F10\"}}",
    ),
    ("comp-defs-key-short", "{comp:{defs_key:\"0102\"}}"),
    (
        "comp-wifi",
        "{wifi:{ssid:\"n\\\"et\",pwd:\"p\\\\w\",enabled:0}}",
    ),
    (
        "comp-misc",
        "{comp:{auto_max:200,pin:9999999,buzz_q:3,auto_add:255,man_add:2,tel_base:9,tel_loc:9,tel_env:9},zc:{vbat_mv:100,vc_flags:255,og_home:3000}}",
    ),
];

/// Server-only texts.
const SERVER: &[(&str, &str)] = &[
    ("srv-gps-unmarked-off", "{gps:{en:0}}"),
    ("srv-gps-marked-off", "{gps:{en:0},zc:{gps_set:1}}"),
    ("srv-gps-marked-zero", "{zc:{gps_set:0}}"),
    (
        "srv-repeat",
        "{repeat:{disable:1,f_max:0,f_max_uns:255,f_max_adv:300,loop:9}}",
    ),
    (
        "srv-passwords",
        "{pass:\"pppppppppppppppppppppp\",guest:\"g\",owner:\"line1\\nline2\"}",
    ),
    ("srv-adv", "{adv_int:5,f_adv_int:1000}"),
    ("srv-backoff", "{zc:{backoff:-1,disc_ts:4294967295}}"),
    ("srv-backoff-big", "{zc:{backoff:12.5}}"),
    (
        "srv-power",
        "{power:{adc_mult:2.5,pwr_sav_en:1},room:{rd_only:1}}",
    ),
];

/// Load texts of the GPS guard build (`CONFIG_ZEPHCORE_GPS_GUARD`), every role: (label, text).
const GUARD: &[(&str, &str)] = &[
    ("set", "{gps:{fence:500,guard:0}}"),
    ("defaults", "{gps:{fence:-1,guard:1}}"),
    ("off-only", "{gps:{guard:0}}"),
    ("fence-zero", "{gps:{fence:0}}"),
    ("fence-max", "{gps:{fence:20000000,guard:1}}"),
    ("fence-over", "{gps:{fence:20000001,guard:2}}"),
    ("fence-below", "{gps:{fence:-2,guard:255}}"),
    ("fence-big", "{gps:{fence:4294967296}}"),
    ("fence-frac", "{gps:{fence:12.5,guard:1}}"),
    ("plain-file", "{gps:{en:1,int:600,ffix:-1}}"),
];

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let roles = [PrefsRole::Companion, PrefsRole::Repeater, PrefsRole::Room];
    for r in roles {
        let (_, text) = zc_prefs_json(r, None);
        emit(
            &mut out,
            &format!("prefs/default/{}", role_name(r)),
            "prefs_default",
            json!({"role": role_name(r)}),
            None,
            Some(json!({"text": hex(&text)})),
            Some(
                "role defaults (initNodePrefs + role constructor), then *PrefsToJson; text is hex",
            ),
        );
    }
    for r in roles {
        let comp = r == PrefsRole::Companion;
        let mut texts: Vec<(&str, &str)> = if comp {
            vec![
                ("sample", COMPANION_SAMPLE),
                ("odd", COMPANION_ODD),
                ("server-file", SERVER_SAMPLE),
            ]
        } else {
            vec![
                ("sample", SERVER_SAMPLE),
                ("odd", SERVER_ODD),
                ("companion-file", COMPANION_SAMPLE),
            ]
        };
        texts.extend(COMMON.iter().chain(if comp { COMPANION } else { SERVER }));
        for (label, t) in texts {
            let (ok, text) = zc_prefs_json(r, Some(t.as_bytes()));
            emit(
                &mut out,
                &format!("prefs/load/{}/{label}", role_name(r)),
                "prefs_load",
                json!({"role": role_name(r), "text": hex(t.as_bytes())}),
                None,
                Some(json!({"load_ok": ok, "text": hex(&text)})),
                Some(
                    "*PrefsFromJson(input) over the role defaults, then *PrefsToJson; on a load error the defaults are saved unchanged",
                ),
            );
        }
    }
    // The same prefs.json as a GPS guard build reads and writes it.
    for r in roles {
        let (_, text) = zc_prefs_json_guard(r, None);
        emit(
            &mut out,
            &format!("prefs/guard/default/{}", role_name(r)),
            "prefs_default",
            json!({"role": role_name(r), "gps_guard": true}),
            None,
            Some(json!({"text": hex(&text)})),
            Some(
                "as prefs/default, built with CONFIG_ZEPHCORE_GPS_GUARD (gps.fence and gps.guard)",
            ),
        );
        for (label, t) in GUARD {
            let (ok, text) = zc_prefs_json_guard(r, Some(t.as_bytes()));
            emit(
                &mut out,
                &format!("prefs/guard/load/{}/{label}", role_name(r)),
                "prefs_load",
                json!({"role": role_name(r), "text": hex(t.as_bytes()), "gps_guard": true}),
                None,
                Some(json!({"load_ok": ok, "text": hex(&text)})),
                Some(
                    "as prefs/load, built with CONFIG_ZEPHCORE_GPS_GUARD (gps.fence and gps.guard)",
                ),
            );
        }
    }
    out
}

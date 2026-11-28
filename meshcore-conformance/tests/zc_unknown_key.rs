//! Downgrade guard: ZephCore's real companion loader must skip EmberMesh's `zc.msg_lt` key
//! and keep every other setting.
#![cfg(feature = "oracle")]

use meshcore_conformance::ffi_p3::{PrefsRole, zc_prefs_json};

#[test]
fn zephcore_skips_zc_msg_lt() {
    let base =
        "{name:\"Dn\",lat:1.5,radio:{freq:869.5,sf:9},zc:{leds_off:1,wake:0,msg_lt:1,bright:77}}";
    let without = "{name:\"Dn\",lat:1.5,radio:{freq:869.5,sf:9},zc:{leds_off:1,wake:0,bright:77}}";
    let (ok, a) = zc_prefs_json(PrefsRole::Companion, Some(base.as_bytes()));
    let (ok2, b) = zc_prefs_json(PrefsRole::Companion, Some(without.as_bytes()));
    assert!(ok && ok2, "load must succeed");
    let t = String::from_utf8(a.clone()).unwrap();
    assert_eq!(a, b, "msg_lt must not change anything");
    assert!(
        t.contains("name:\"Dn\"")
            && t.contains("sf:9")
            && t.contains("bright:77")
            && t.contains("wake:0"),
        "{t}"
    );
    assert!(!t.contains("msg_lt"));
    // key at end of the zc object, as EmberMesh writes it
    let (ok3, _) = zc_prefs_json(PrefsRole::Companion, Some(b"{zc:{og_home:0,msg_lt:1}}"));
    assert!(ok3);
}

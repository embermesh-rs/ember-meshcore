//! ZephCore repeater CLI suite: `helpers/CommonCLI.cpp` (real) and `RepeaterMesh::handleCommand` /
//! region-load / neighbour members (text extracted from `app/RepeaterMesh.cpp`) through
//! `oracle/src/cli_harness.cpp`, over a fixed board model (see that file and vectors/README.md).
//!
//! A case is one session: a fresh repeater (role defaults, nRF52 build), then the commands in
//! order; each command records the reply, the console output, the side effects the shell recorded
//! and the server `prefs.json` afterwards.

use super::{Sources, emit, hex};
use crate::ffi::Oracle;
use crate::ffi_p3::{
    CliNeighbour, DEFAULT_BOOTLOADER, zc_cli_session, zc_cli_session_ext, zc_cli_session_gps,
    zc_cli_session_lbt,
};
use serde_json::{Value, json};

/// Suite description.
pub const DESCRIPTION: &str = "ZephCore repeater CLI: CommonCLI + RepeaterMesh::handleCommand replies, console output, recorded side effects and prefs.json after every command, per scripted session (local and remote senders)";

/// Provenance.
pub const SOURCES: Sources = Sources {
    upstream: &[],
    zephcore: &[
        "zephcore/helpers/CommonCLI.cpp",
        "zephcore/helpers/CommonCLI.h",
        "zephcore/app/RepeaterMesh.cpp",
        "zephcore/app/RepeaterMesh.h",
        "zephcore/helpers/StatsFormatHelper.h",
        "zephcore/helpers/NodePrefs.h",
        "zephcore/helpers/PrefsJson.cpp",
        "zephcore/helpers/RegionMap.cpp",
        "zephcore/helpers/ClientACL.cpp",
        "zephcore/helpers/battery_curve.c",
        "zephcore/helpers/gps_guard.cpp",
        "zephcore/helpers/gps_guard.h",
        "zephcore/adapters/gps/ZephyrGPSManager.cpp",
        "zephcore/helpers/boot_prefs.h",
    ],
    up_project: None,
    zc_project: Some(
        "ZephCore helpers/CommonCLI.cpp + RepeaterMesh members (extracted text) over oracle/cshim; board model XIAO nRF52840, no display / Wi-Fi / OTA / MeshTimeSync / GPS module; version 1.18.2-zephcore, build date 2026 Nov 24",
    ),
};

/// The build day the GPS guard sessions' guard starts its time window from (2026 Nov 24, the
/// harness's build date; `MCX_GUARD_BUILD_EPOCH` in `oracle/src/cli_harness.cpp`).
pub const GUARD_BUILD_EPOCH: u32 = 1_795_478_400;

/// The GPS guard sessions: (label, receiver answered, steps). `#` steps drive the receiver side
/// (`oracle/src/cli_harness.cpp`): `#fix <lat ndeg> <lon ndeg> <sats> <hdop x10> <gps time>`,
/// `#nofix <sats>`, `#time <gps time>`, `#wait <ms>`, `#manual`.
fn gps_sessions() -> Vec<(&'static str, bool, Vec<(&'static str, u32)>)> {
    let local = |v: &[&'static str]| v.iter().map(|c| (*c, 0u32)).collect::<Vec<_>>();
    let mut guard = local(&[
        "gps guard",
        "gps fence",
        "gps ref",
        "gps guard accept",
        "set lat 47.5",
        "set lon 19.05",
        "gps ref",
        "#fix 47500000000 19050000000 3 12 1800000001",
        "gps guard",
        "#fix 47500000000 19050000000 8 41 1800000001",
        "gps guard",
        "#fix 47500000000 19050000000 8 255 1800000001",
        "#fix 100670000000 19050000000 8 12 1800000001",
        "gps guard",
        "#fix 47520000000 19050000000 8 12 1800000001",
        "gps guard",
        "#fix 0 0 8 12 1800000001",
        "#nofix 2",
        "gps guard",
        "#time 1800000002",
        "gps guard",
        "#fix 47500000000 19050000000 8 12 1800000001",
        "#fix 47500000000 19050000000 8 12 1800000001",
        "gps guard",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800000002",
        "gps guard",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 40 1800000003",
        "#wait 1000",
        "#fix 47500100000 19050000000 8 12 1800000004",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800000005",
        "gps guard",
        "#time 1800000004",
        "gps guard",
        "clock",
        "#wait 1000",
        "#fix 47500900000 19050000000 8 12 1800000006",
        "gps guard",
        "#wait 6000",
        "gps guard",
        "#time 1800000012",
        "gps guard",
        "gps fence 0",
        "gps fence",
        "#fix 47520000000 19050000000 8 12 1800000013",
        "gps guard",
        "gps fence 20000001",
        "gps fence abc",
        "gps fence -1",
        "gps fence +5",
        "gps fence ",
        "gps fence 5 ",
        "gps fence 4294967296",
        "gps fence 007",
        "gps fence",
        "gps fence 20000000",
        "gps fence",
        "gps guard  on",
        "gps guardx",
        "gps guard bogus",
        "gps fencex",
        "gps ref x",
        "gps guard off",
        "gps guard",
        "#fix 500000000 500000000 1 255 1800000100",
        "gps guard on",
        "gps guard",
        "gps setloc",
        "gps ref",
        "set lat 47.5",
    ]);
    guard.extend([
        ("gps guard", RTC - 10),
        ("gps fence", RTC - 10),
        ("gps ref", RTC - 10),
        ("gps fence 1000", RTC - 10),
        ("gps guard off", RTC - 10),
    ]);
    let alert = local(&[
        "set lat 47.5",
        "set lon 19.05",
        "#fix 47500000000 19050000000 8 12 1800003600",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800003601",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800003602",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800003603",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800003604",
        "#time 1800003604",
        "gps guard",
        "gps guard accept",
        "#wait 1800000",
        "#fix 47500000000 19050000000 8 12 1800003604",
        "#time 1800003630",
        "gps guard",
        "#wait 1800000",
        "#fix 47500000000 19050000000 8 12 1800003604",
        "#time 1800003604",
        "gps guard",
        "#wait 6000",
        "gps guard",
        "gps guard accept",
        "#fix 47500000000 19050000000 8 12 1800003610",
        "gps guard accept",
        "gps guard",
        "clock",
        "gps guard accept",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800003611",
        "#time 1800003671",
        "gps guard",
        "#manual",
        "#time 1800003671",
        "gps guard",
        "#wait 1000",
        "#fix 47500000000 19050000000 8 12 1800003672",
        "#time 1800001000",
        "gps guard",
    ]);
    let nogps = local(&[
        "gps guard",
        "gps guard on",
        "gps guard accept",
        "gps guardx",
        "gps fence",
        "gps fence 5",
        "gps fence x",
        "gps ref",
        "gps ref x",
        "gps",
    ]);
    vec![
        ("gps-guard", true, guard),
        ("gps-guard-alert", true, alert),
        ("gps-guard-no-receiver", false, nogps),
    ]
}

/// Uptime of every session, ms.
pub const UPTIME_MS: i64 = 3_723_456;
/// RTC of every session (UNIX seconds).
pub const RTC: u32 = 1_800_000_000;

/// The sessions: (label, [(command, sender timestamp)]). Sender 0 = local console.
fn sessions() -> Vec<(&'static str, Vec<(&'static str, u32)>)> {
    let local = |v: &[&'static str]| v.iter().map(|c| (*c, 0u32)).collect::<Vec<_>>();
    let remote = |v: &[&'static str]| v.iter().map(|c| (*c, RTC - 10)).collect::<Vec<_>>();
    vec![
        (
            "system",
            local(&[
                "ver",
                "board",
                "power",
                "clock",
                "time 1800000100",
                "clock",
                "time 100",
                "clock",
                "powersaving",
                "powersaving on",
                "powersaving off",
                "",
                "   ",
                "nonsense",
                "  ver",
                "help",
                "get role",
                "get name",
                "get board",
                "get version",
                "get public.key",
                "get prv.key",
                "advert",
                "advert.zerohop",
                "clock sync",
                "password secret",
                "password",
                "start ota",
                "stop ota",
                "clkreboot",
            ]),
        ),
        (
            "get-all",
            local(&[
                "get name",
                "get repeat",
                "get radio",
                "get freq",
                "get freqerr",
                "get tx",
                "get lat",
                "get lon",
                "get dutycycle",
                "get af",
                "get txdelay",
                "get rxdelay",
                "get direct.txdelay",
                "get backoff.multiplier",
                "get flood.max",
                "get flood.max.unscoped",
                "get flood.max.advert",
                "get flood.advert.interval",
                "get advert.interval",
                "get allow.read.only",
                "get guest.password",
                "get owner.info",
                "get int.thresh",
                "get leds",
                "get leds.radio",
                "get leds.hb",
                "get leds.brightness",
                "get buzzer",
                "get agc.reset.interval",
                "get multi.acks",
                "get path.hash.mode",
                "get loop.detect",
                "get radio.rxgain",
                "get radio.fem.rxgain",
                "get rxduty",
                "get display.rotate",
                "get input.rotate",
                "get tz.offset",
                "get gps",
                "get gps duty",
                "get gps standby",
                "get gps diag",
                "get meshtimesync",
                "get probe.interval",
                "get loop.wakes",
                "get mem",
                "get mem 0",
                "get dc.restarts",
                "get cad",
                "get cad.auto",
                "get cad.offset",
                "get cad.busycap",
                "get cad.stats",
                "get extra.sf",
                "get adc.multiplier",
                "get bootloader.ver",
                "get pm",
                "get pwrmgt.support",
                "get pwrmgt.source",
                "get pwrmgt.bootreason",
                "get pwrmgt.bootmv",
                "get v.contact",
                "get v.batteryalert",
                "get autoshutdown",
                "get nosuchkey",
                "get",
            ]),
        ),
        (
            "set-radio",
            local(&[
                "set radio 915.5,250,10,7",
                "get radio",
                "set radio 915.5,250,10",
                "set radio 5000,250,10,7",
                "set radio 915,600,10,7",
                "set radio 915,250,4,7",
                "set radio 915,250,10,9",
                "set radio abc",
                "get radio",
                "set freq 869.525",
                "get freq",
                "set freq 869525000",
                "get freq",
                "set freq 10",
                "get freq",
                "set tx 14",
                "get tx",
                "set tx 40",
                "get tx",
                "set tx -20",
                "get tx",
                "set af 3.5",
                "get af",
                "get dutycycle",
                "set af 20",
                "get af",
                "set dutycycle 25",
                "get dutycycle",
                "get af",
                "set dutycycle 0",
                "set dutycycle 33",
                "get af",
                "set dutycycle 150",
                "set int.thresh 14",
                "get int.thresh",
                "set radio.rxgain off",
                "get radio.rxgain",
                "set radio.rxgain default",
                "set radio.fem.rxgain 0",
                "get radio.fem.rxgain",
                "set rxduty on",
                "get rxduty",
                "set extra.sf 9 10",
                "get extra.sf",
                "set extra.sf 13",
                "set extra.sf",
                "tempradio 915.0,250,9,5,30",
                "tempradio 915.0,250,9",
                "tempradio 1,2,3,4,5",
            ]),
        ),
        (
            "set-routing",
            local(&[
                "set repeat off",
                "get repeat",
                "set repeat on",
                "get repeat",
                "set repeat maybe",
                "set txdelay 1.5",
                "get txdelay",
                "set txdelay -1",
                "get txdelay",
                "set rxdelay 2",
                "get rxdelay",
                "set direct.txdelay 0.75",
                "get direct.txdelay",
                "set backoff.multiplier 0.5",
                "get backoff.multiplier",
                "set backoff.multiplier 9",
                "set flood.max 30",
                "get flood.max",
                "set flood.max 300",
                "get flood.max",
                "set flood.max.unscoped 5",
                "get flood.max.unscoped",
                "set flood.max.advert 2",
                "get flood.max.advert",
                "set flood.advert.interval 12",
                "get flood.advert.interval",
                "set flood.advert.interval 1",
                "set flood.advert.interval 0",
                "set advert.interval 120",
                "get advert.interval",
                "set advert.interval 30",
                "set advert.interval 0",
                "set multi.acks 1",
                "get multi.acks",
                "set path.hash.mode 2",
                "get path.hash.mode",
                "set path.hash.mode 9",
                "set loop.detect strict",
                "get loop.detect",
                "set loop.detect off",
                "get loop.detect",
                "set loop.detect bogus",
                "set agc.reset.interval 500",
            ]),
        ),
        (
            "set-node",
            local(&[
                "set name Hilltop-1",
                "get name",
                "set name bad,name",
                "set name ",
                "set name nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn",
                "get name",
                "set lat 47.4979",
                "get lat",
                "set lon 19.0402",
                "get lon",
                "set lat 95",
                "set lon -190",
                "set guest.password guestpw",
                "get guest.password",
                "set owner.info Owner: Zed",
                "get owner.info",
                "set allow.read.only on",
                "get allow.read.only",
                "set tz.offset 5.5",
                "get tz.offset",
                "set tz.offset 20",
                "set leds off",
                "get leds",
                "set leds on",
                "set leds.radio rx",
                "get leds.radio",
                "set leds.radio bogus",
                "set leds.hb unread",
                "get leds.hb",
                "set leds.brightness 40",
                "get leds.brightness",
                "set leds.brightness 200",
                "set buzzer 1",
                "set display.rotate on",
                "set input.rotate on",
                "get input.rotate",
                "set adc.multiplier 1.25",
                "get adc.multiplier",
                "set adc.multiplier target 4000",
                "get adc.multiplier",
                "set adc.multiplier full",
                "get adc.multiplier",
                "set adc.multiplier 0",
                "set v.contact off",
                "set v.batteryalert 3500",
                "set autoshutdown 3300",
                "set nosuchkey 1",
                "set",
            ]),
        ),
        (
            "gps",
            local(&[
                "gps",
                "gps on",
                "gps off",
                "gps sync",
                "gps diag",
                "gps setloc",
                "gps advert",
                "gps advert none",
                "get gps",
                "gps advert share",
                "gps advert prefs",
                "gps advert bogus",
                "set gps duty 600",
                "get gps duty",
                "set gps duty 5",
                "set gps duty default",
                "get gps duty",
                "set gps standby 120",
                "get gps standby",
                "set gps standby default",
                "set gps diag on",
                "get gps diag",
                "set gps diag 0",
                "sensor list",
                "sensor list 3",
                "sensor get gps",
                "sensor set gps 1",
            ]),
        ),
        (
            "regions",
            local(&[
                "region",
                "region put eu",
                "region put de eu",
                "region put #fr eu",
                "region put bad,name",
                "region get de",
                "region get nope",
                "region list allowed",
                "region list denied",
                "region allowf de",
                "region list allowed",
                "region denyf de",
                "region home de",
                "region home",
                "region default eu",
                "region default",
                "region default <null>",
                "region default",
                "region remove eu",
                "region remove de",
                "region remove de",
                "region",
                "region save",
                "region def eu de/fr",
                "region",
                "region load",
                "  at F",
                "    vienna",
                "  ch",
                "",
                "region",
                "region load",
                "  x",
                "ver",
                "region",
                "region bogus",
            ]),
        ),
        (
            "acl-neighbors",
            local(&[
                "neighbors",
                "neighbor.remove aabbccdd",
                "neighbors",
                "neighbor.remove 11223344",
                "neighbors",
                "discover.neighbors",
                "discover.neighbors now",
                "setperm 03 4cc2b3a79c5c0f7e665e9b217698794271ad1861993e592b83ec1f51559e8d91",
                "setperm 66a4d285c63a616a6efbc6e1feb14e13deccadb6a7333541bd8ca96618a583d9 2",
                "get acl",
                "setperm 00 4cc2b3a79c5c0f7e665e9b217698794271ad1861993e592b83ec1f51559e8d91",
                "get acl",
                "setperm 03 zz",
                "setperm 03",
                "setperm 03 4cc2b3a7",
            ]),
        ),
        (
            "stats-logs",
            local(&[
                "stats-core",
                "stats-radio",
                "stats-packets",
                "clear stats",
                "log start",
                "log stop",
                "log erase",
                "log",
                "room.post hello",
            ]),
        ),
        (
            "out-of-scope",
            local(&[
                "get uplink.status",
                "set uplink.enable on",
                "get uplink.mqtt.host",
                "set wifi.ssid net",
                "get wifi.ssid",
                "get wifi.status",
                "get wifi.ip",
                "set meshtimesync on",
                "get meshtimesync",
                "set cad.auto off",
                "get cad.auto",
                "set cad.offset 3",
                "get cad.offset",
                "set probe.interval 30",
                "set cad.busycap 40",
                "set cad.reset",
                "get cad.stats",
                "get mqtt.status",
                "set mqtt.host x",
                "get loop.wakes",
                "get mem 1",
                "get pm",
            ]),
        ),
        (
            "remote",
            remote(&[
                "ver",
                "ab|ver",
                "ab|",
                "get acl",
                "get prv.key",
                "set freq 915",
                "log",
                "stats-core",
                "stats-radio",
                "stats-packets",
                "erase",
                "get radio",
                "get public.key",
                "neighbors",
                "password remotepw",
                "set name Remote",
                "get name",
                "clock",
                "setperm 03 4cc2b3a79c5c0f7e665e9b217698794271ad1861993e592b83ec1f51559e8d91",
                "region",
                "get owner.info",
                "set owner.info ooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooo",
                "get owner.info",
                "cd|get owner.info",
                "help",
                "reboot",
            ]),
        ),
        (
            "destructive",
            local(&[
                "set prv.key zz",
                "set prv.key 20605ec642229025a237e22ec6c428b6e58fd4cae3bf1be114bb39e3c6359846c59f8c2841ed1ae554925142aa9ef9c477461844bb544548ca533d573cc08951",
                "get public.key",
                "erase",
                "start dfu",
                "reboot",
                "poweroff",
            ]),
        ),
    ]
}

/// The fixed neighbour table of every session.
pub fn neighbours() -> Vec<CliNeighbour> {
    vec![
        CliNeighbour {
            pub_key: [
                0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            ],
            advert_ts: RTC - 500,
            heard_ts: (UPTIME_MS / 1000) as u32 - 120,
            snr: 25,
        },
        CliNeighbour {
            pub_key: [
                0x11, 0x22, 0x33, 0x44, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
                9, 9, 9, 9, 9, 9, 9, 9,
            ],
            advert_ts: RTC - 9000,
            heard_ts: (UPTIME_MS / 1000) as u32 - 3600,
            snr: -9,
        },
    ]
}

/// The node identity: keypair from a fixed test seed.
pub fn identity() -> [u8; 96] {
    let (pubk, prv) = Oracle::Zephcore.keypair(&[0x43; 32]);
    let mut b = [0u8; 96];
    b[..64].copy_from_slice(&prv);
    b[64..].copy_from_slice(&pubk);
    b
}

/// Generates the cases.
pub fn cases() -> Vec<Value> {
    let mut out = Vec::new();
    let id = identity();
    let nb = neighbours();
    for (label, cmds) in sessions() {
        let res = zc_cli_session(&id, &nb, UPTIME_MS, &cmds);
        let steps: Vec<Value> = cmds
            .iter()
            .map(|(c, ts)| json!({"cmd": hex(c.as_bytes()), "sender_ts": ts}))
            .collect();
        emit(
            &mut out,
            &format!("cli/repeater/{label}"),
            "cli_session",
            json!({
                "self_prv": hex(&id[..64]), "self_pub": hex(&id[64..]),
                "uptime_ms": UPTIME_MS, "rtc": RTC,
                "neighbours": nb.iter().map(|n| json!({"pub": hex(&n.pub_key), "advert_ts": n.advert_ts, "heard_ts": n.heard_ts, "snr": n.snr})).collect::<Vec<_>>(),
                "steps": steps,
            }),
            None,
            Some(json!({"results": res})),
            Some(
                "results[i] = {reply, console, prefs} (hex) and effects (text, harness-recorded callback calls) after steps[i]",
            ),
        );
    }
    // A board with a GPS and the GPS guard (a CONFIG_ZEPHCORE_GPS_GUARD build).
    for (label, found, cmds) in gps_sessions() {
        let res = zc_cli_session_gps(&id, &nb, UPTIME_MS, &cmds, found);
        let steps: Vec<Value> = cmds
            .iter()
            .map(|(c, ts)| json!({"cmd": hex(c.as_bytes()), "sender_ts": ts}))
            .collect();
        emit(
            &mut out,
            &format!("cli/repeater/{label}"),
            "cli_session",
            json!({
                "self_prv": hex(&id[..64]), "self_pub": hex(&id[64..]),
                "uptime_ms": UPTIME_MS, "rtc": RTC,
                "neighbours": nb.iter().map(|n| json!({"pub": hex(&n.pub_key), "advert_ts": n.advert_ts, "heard_ts": n.heard_ts, "snr": n.snr})).collect::<Vec<_>>(),
                "gps": {"found": found, "guard_build_epoch": GUARD_BUILD_EPOCH, "fence_default_m": 1000},
                "steps": steps,
            }),
            None,
            Some(json!({"results": res})),
            Some(
                "as the other sessions, on a board with a GPS and a CONFIG_ZEPHCORE_GPS_GUARD build (prefs.json with gps.fence and gps.guard): input.gps.found = the receiver answered (isGPSDetected); the guard is built for input.gps.guard_build_epoch with a 1000 m default fence and set from the prefs at boot. A step whose cmd starts with `#` drives the receiver side instead of the CLI and replies what happened: `#fix <lat ndeg> <lon ndeg> <sats> <hdop x10> <gps time>` (REJECT/SETTLE/TRUSTED, `ignored` for 0,0; a trusted fix becomes the position `gps guard accept` reads), `#nofix <sats>`, `#time <gps time>` (taken: the RTC is set to it; refused), `#wait <ms>` (uptime), `#manual` (another source set the clock)",
            ),
        );
    }
    // The replies that depend on board/radio state, with that state set (restarts 7, shutdown
    // 'L'/'U'/legacy-unknown, a cad.stats text that fits locally, a long one that is cut remotely).
    let cad_short = "a:on o:0 pk:20(b20/4s) sp:0.0/0% bc:15% probe:n/a\n*+0(20) 0p 0b 0f 0t 0%";
    let cad_long = format!("{}\n{}", "x".repeat(150), "y".repeat(60));
    let ext_cmds: Vec<(&str, u32)> = vec![
        ("get dc.restarts", 0),
        ("get pwrmgt.bootreason", 0),
        ("get cad.stats", 0),
        ("get cad.stats", RTC - 10),
        ("get rxduty", 0),
        ("set rxduty 1", 0),
        ("set rxduty on", 0),
        ("set rxduty off", 0),
        ("set rxduty maybe", 0),
        ("set rxduty default", 0),
        ("set rxduty 2", 0),
        ("get cad", 0),
        ("get cad.", 0),
        ("get cad.auto", 0),
        ("set cad.auto default", 0),
        ("set cad.auto x", 0),
        ("set cad.offset 99", 0),
        ("set cad.offset -13", 0),
        ("set cad.offset 12", 0),
        ("set cad.offset -12", 0),
        ("set cad.offset zz", 0),
        ("set cad.offset default", 0),
        ("get cad.offset", 0),
        ("set probe.interval 9", 0),
        ("set probe.interval 256", 0),
        ("set probe.interval 0", 0),
        ("set probe.interval 10", 0),
        ("set probe.interval 255", 0),
        ("set probe.interval abc", 0),
        ("set probe.interval default", 0),
        ("get probe.interval", 0),
        ("set cad.busycap 5", 0),
        ("set cad.busycap 91", 0),
        ("set cad.busycap 0", 0),
        ("get cad.busycap", 0),
        ("set cad.busycap 90", 0),
        ("get cad.busycap", 0),
        ("set cad.busycap x", 0),
        ("set cad.reset", 0),
        ("get cad.offset", 0),
        ("get autoshutdown", 0),
        ("set autoshutdown 3300", 0),
    ];
    for (label, dc, shut, cad) in [
        ("p5c-low-voltage", 7u32, 0x4Cu8, Some(cad_short)),
        ("p5c-user", 4_000_000_000, 0x55, Some(cad_long.as_str())),
        ("p5c-unknown", 0, 0x01, None),
        ("p5c-none", 1, 0, Some("cad n/a")),
    ] {
        let res = zc_cli_session_ext(
            &id,
            &nb,
            UPTIME_MS,
            &ext_cmds,
            dc,
            shut,
            cad,
            Some(DEFAULT_BOOTLOADER),
        );
        let steps: Vec<Value> = ext_cmds
            .iter()
            .map(|(c, ts)| json!({"cmd": hex(c.as_bytes()), "sender_ts": ts}))
            .collect();
        emit(
            &mut out,
            &format!("cli/repeater/{label}"),
            "cli_session",
            json!({
                "self_prv": hex(&id[..64]), "self_pub": hex(&id[64..]),
                "uptime_ms": UPTIME_MS, "rtc": RTC,
                "neighbours": nb.iter().map(|n| json!({"pub": hex(&n.pub_key), "advert_ts": n.advert_ts, "heard_ts": n.heard_ts, "snr": n.snr})).collect::<Vec<_>>(),
                "ext": {"dc_restarts": dc, "shutdown_reason": shut, "cad_text": cad},
                "steps": steps,
            }),
            None,
            Some(json!({"results": res})),
            Some(
                "as the other sessions, with input.ext = the board/radio state: duty-cycle restarts, shutdown-reason code (what getShutdownReason returns), the text formatCadStatus returns (null: returns 0)",
            ),
        );
    }
    // The nRF52 `start ota` branch that depends on the bootloader: a version token starting with
    // "gdfu-" replies with FICR DEVICEADDR[0] (the shim's 0xC0FFEE01); anything else, or no version,
    // the BLE text. Run locally and as a remote admin.
    let boot_cmds: Vec<(&str, u32)> = vec![
        ("get bootloader.ver", 0),
        ("start ota", 0),
        ("start ota", RTC - 10),
    ];
    for (label, boot) in [
        ("ota-gdfu", Some("gdfu-1.0.0")),
        ("ota-gdfu-upper", Some("GDFU-1.0.0")),
        ("ota-no-bootloader", None),
    ] {
        let res = zc_cli_session_ext(&id, &nb, UPTIME_MS, &boot_cmds, 0, 0, None, boot);
        let steps: Vec<Value> = boot_cmds
            .iter()
            .map(|(c, ts)| json!({"cmd": hex(c.as_bytes()), "sender_ts": ts}))
            .collect();
        emit(
            &mut out,
            &format!("cli/repeater/{label}"),
            "cli_session",
            json!({
                "self_prv": hex(&id[..64]), "self_pub": hex(&id[64..]),
                "uptime_ms": UPTIME_MS, "rtc": RTC,
                "neighbours": nb.iter().map(|n| json!({"pub": hex(&n.pub_key), "advert_ts": n.advert_ts, "heard_ts": n.heard_ts, "snr": n.snr})).collect::<Vec<_>>(),
                "ext": {"dc_restarts": 0, "shutdown_reason": 0, "cad_text": Value::Null, "bootloader": boot},
                "steps": steps,
            }),
            None,
            Some(json!({"results": res})),
            Some(
                "as the other sessions, with input.ext.bootloader = what the board's getBootloaderVersion returns (null: returns false); the other ext fields are zero/null. The shim's FICR DEVICEADDR[0] is 0xC0FFEE01",
            ),
        );
    }
    // ZephCore's listen-before-talk commands: `get txdelay` (contention estimate and window in slots, both
    // set by the board), `get lbt.stats` (the text the dispatcher and radio produce, set by the board; local
    // and remote), `get/set cad.ceiling`, and the commands that went away or exist only in LBT-logging builds.
    let lbt_cmds: Vec<(&str, u32)> = vec![
        ("get txdelay", 0),
        ("get txdelay", RTC - 10),
        ("set txdelay 5", 0),
        ("get direct.txdelay", 0),
        ("get rxdelay", 0),
        ("get lbt.stats", 0),
        ("get lbt.stats", RTC - 10),
        ("get cad.ceiling", 0),
        ("get cad.ceiling", RTC - 10),
        ("set cad.ceiling 5", 0),
        ("get cad.ceiling", 0),
        ("set cad.ceiling 59", 0),
        ("get cad.ceiling", 0),
        ("set cad.ceiling 4", 0),
        ("set cad.ceiling 60", 0),
        ("set cad.ceiling 0", 0),
        ("set cad.ceiling -1", 0),
        ("set cad.ceiling 256", 0),
        ("set cad.ceiling 15.5", 0),
        ("set cad.ceiling abc", 0),
        ("set cad.ceiling 12abc", 0),
        ("set cad.ceiling  30", 0),
        ("set cad.ceiling ", 0),
        ("set cad.ceiling", 0),
        ("get cad.ceiling", 0),
        ("set cad.ceiling default", 0),
        ("get cad.ceiling", 0),
        ("set cad.ceiling DEFAULT", 0),
        ("set cad.ceiling 20", RTC - 10),
        ("get cad.ceiling", RTC - 10),
        ("get backoff.multiplier", 0),
        ("set backoff.multiplier 0.5", 0),
        ("get lbt.cadsym", 0),
        ("set lbt.cadsym 8", 0),
        ("get cad.stats", 0),
        ("clear stats", 0),
    ];
    let lbt_status = " clr:120 busy:30(20%) rx:25 err:1 gate:4 slot:12ms cad:4s";
    let lbt_full = format!("streak:5000ms max:7000ms ref:4 ceil:1{lbt_status}");
    // a status text longer than the 154 characters a remote reply can carry after "> "
    let lbt_long = format!(
        "streak:123456ms max:4294967295ms ref:255 ceil:4294967295 {}",
        "x".repeat(150)
    );
    for (label, est, win, text) in [
        ("lbt", 2.25f32, 14u32, Some(lbt_full.as_str())),
        (
            "lbt-cold",
            -1.0,
            10,
            Some("streak:0ms max:0ms ref:0 ceil:0 lbt:none gate:0 slot:10ms"),
        ),
        ("lbt-long", 63.96, 64, Some(lbt_long.as_str())),
        ("lbt-unavailable", 0.05, 0, None),
    ] {
        let res = zc_cli_session_lbt(&id, &nb, UPTIME_MS, &lbt_cmds, est, win, text);
        let steps: Vec<Value> = lbt_cmds
            .iter()
            .map(|(c, ts)| json!({"cmd": hex(c.as_bytes()), "sender_ts": ts}))
            .collect();
        emit(
            &mut out,
            &format!("cli/repeater/{label}"),
            "cli_session",
            json!({
                "self_prv": hex(&id[..64]), "self_pub": hex(&id[64..]),
                "uptime_ms": UPTIME_MS, "rtc": RTC,
                "neighbours": nb.iter().map(|n| json!({"pub": hex(&n.pub_key), "advert_ts": n.advert_ts, "heard_ts": n.heard_ts, "snr": n.snr})).collect::<Vec<_>>(),
                "ext": {"dc_restarts": 0, "shutdown_reason": 0, "cad_text": Value::Null, "contention_est": est, "lbt_win": win, "lbt_text": text},
                "steps": steps,
            }),
            None,
            Some(json!({"results": res})),
            Some(
                "as the other sessions, with input.ext.contention_est and input.ext.lbt_win = what the node's getContentionEstimate and getLbtWindowSlots return (`get txdelay`) and input.ext.lbt_text = the text its formatLbtStats writes (`get lbt.stats`; null: it returns 0); the other ext fields are zero/null. The text is cut to the reply buffer as snprintf does, and Dispatcher::formatLbtStatus' length contract (at most cap - 1) holds",
            ),
        );
    }
    out
}

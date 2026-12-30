//! Builds the C++ oracle when the `oracle` feature is on; does nothing otherwise.
//!
//! Inputs (all read-only, never modified):
//!   * upstream MeshCore  : `$MESHCORE_UPSTREAM`  (default `<workspace>/../meshcore`)
//!   * ZephCore           : `$ZEPHCORE_UPSTREAM`  (default `<workspace>/../zephcore`)
//!   * FluxCore           : `$FLUXCORE_UPSTREAM`   (default `<workspace>/../fluxcore`)
//!   * rweather Crypto    : vendored in `oracle/third_party/rweather-crypto`

#[cfg(not(feature = "oracle"))]
fn main() {}

#[cfg(feature = "oracle")]
fn main() {
    oracle::build();
}

#[cfg(feature = "oracle")]
mod oracle {
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Returns the text of the item that starts at the line containing `marker`, up to and including its
    /// matching closing brace (braces in comments or strings are not expected in the extracted items).
    fn extract(src: &str, marker: &str) -> String {
        let start = src
            .find(marker)
            .unwrap_or_else(|| panic!("ZephCore source no longer contains `{marker}`"));
        let line_start = src[..start].rfind('\n').map_or(0, |i| i + 1);
        let mut depth = 0i32;
        let mut seen = false;
        for (i, ch) in src[line_start..].char_indices() {
            match ch {
                '{' => {
                    depth += 1;
                    seen = true;
                }
                '}' => {
                    depth -= 1;
                    if seen && depth == 0 {
                        return src[line_start..line_start + i + 1].to_string();
                    }
                }
                _ => {}
            }
        }
        panic!("unbalanced braces after `{marker}`");
    }

    fn cpp_files(dir: &Path, names: &[&str]) -> Vec<PathBuf> {
        names.iter().map(|n| dir.join(n)).collect()
    }

    pub fn build() {
        let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let ws = manifest.parent().unwrap().to_path_buf();
        let root = |var: &str, name: &str| -> PathBuf {
            std::env::var_os(var)
                .map(PathBuf::from)
                .unwrap_or_else(|| ws.parent().unwrap().join(name))
        };
        let up = root("MESHCORE_UPSTREAM", "meshcore");
        let zc = root("ZEPHCORE_UPSTREAM", "zephcore");
        let fx = root("FLUXCORE_UPSTREAM", "fluxcore");
        let oracle = manifest.join("oracle");
        let rw = oracle.join("third_party/rweather-crypto/Crypto");
        for p in [&up, &zc, &fx, &rw] {
            assert!(p.is_dir(), "oracle input missing: {}", p.display());
        }
        println!("cargo:rerun-if-changed={}", oracle.display());
        println!("cargo:rerun-if-changed=build.rs");
        println!("cargo:rerun-if-env-changed=MESHCORE_UPSTREAM");
        println!("cargo:rerun-if-env-changed=ZEPHCORE_UPSTREAM");
        println!("cargo:rerun-if-env-changed=FLUXCORE_UPSTREAM");
        println!("cargo:rerun-if-changed={}", fx.join("src").display());
        for p in [
            up.join("src"),
            up.join("lib/ed25519"),
            zc.join("zephcore/src"),
            zc.join("zephcore/include"),
            zc.join("zephcore/lib/monocypher"),
            zc.join("zephcore/adapters/radio"),
            zc.join("zephcore/adapters/usb"),
            zc.join("zephcore/adapters/transport"),
            zc.join("zephcore/helpers"),
            zc.join("zephcore/app"),
            up.join("examples/kiss_modem"),
        ] {
            println!("cargo:rerun-if-changed={}", p.display());
        }

        let zcp = zc.join("zephcore");

        // ---- ZephCore airtime: extract the real function text, compile it against a stub class ----
        let lora_cpp = fs::read_to_string(zcp.join("adapters/radio/LoRaRadio.cpp")).unwrap();
        let radio_common = fs::read_to_string(zcp.join("adapters/radio/radio_common.h")).unwrap();
        fs::write(
            out.join("zc_preamble.inc"),
            extract(&lora_cpp, "static uint16_t preambleLengthForSF"),
        )
        .unwrap();
        fs::write(
            out.join("zc_airtime.inc"),
            extract(&lora_cpp, "uint32_t LoRaRadio::getEstAirtimeFor"),
        )
        .unwrap();
        let bw = format!(
            "{}\n{}\n",
            extract(&radio_common, "static inline uint32_t bandwidth_to_hz"),
            extract(
                &radio_common,
                "static inline enum lora_signal_bandwidth bw_khz_to_enum"
            )
        );
        fs::write(out.join("zc_bw.inc"), bw).unwrap();

        let common = |b: &mut cc::Build| {
            b.cpp(true)
                .std("c++17")
                .opt_level(2)
                .warnings(false)
                .extra_warnings(false);
            b.flag("-ffp-contract=off").flag("-fno-strict-aliasing");
            b.include(oracle.join("include"))
                .include(oracle.join("src"));
        };

        // Global (non-namespaced) class names that both oracles define: renamed per oracle so the two
        // copies can share one process (ODR). `mesh::` is renamed the same way.
        const GLOBALS: &[&str] = &[
            "Stream",
            "Print",
            "File",
            "KissModem",
            "SensorManager",
            "LocationProvider",
            "CayenneLPP",
            "ConfigSerializer",
            "ClientACL",
            "ClientInfo",
            "RegionMap",
            "RegionEntry",
            "TransportKey",
            "TransportKeyStore",
            "AdvertDataBuilder",
            "AdvertDataParser",
            "AdvertTimeHelper",
            "StrHelper",
            "LPPData",
            "LPPReader",
            "LPPWriter",
            "StaticPoolPacketManager",
            "PacketQueue",
            "SimpleMeshTables",
            "RadioConfig",
            "TxState",
            "BaseSerialInterface",
            "ArduinoSerialInterface",
            "IdentityStore",
            "KeyValueStore",
            "mcx_script",
            "BufStream",
        ];
        let rename = |b: &mut cc::Build, tag: &str| {
            b.define("mesh", format!("{tag}_mesh").as_str());
            for g in GLOBALS {
                b.define(g, format!("{tag}_{g}").as_str());
            }
        };
        let upsrc = up.join("src");
        let uph = upsrc.join("helpers");

        // ---- upstream oracle ----
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(oracle.join("shim"))
            .include(&upsrc)
            .include(up.join("examples/kiss_modem"))
            .include(up.join("lib/ed25519"))
            .include(&rw)
            .include(oracle.join("third_party/densaugeo-base64/src"));
        rename(&mut b, "up");
        b.define("FILESYSTEM", "up_McxFS")
            .define("McxFS", "up_McxFS")
            .flag("-include")
            .flag(oracle.join("shim/mcx_fs.h").to_str().unwrap());
        for f in [
            "upstream.cpp",
            "cfg_harness.cpp",
            "mesh_harness.cpp",
            "kiss_harness.cpp",
            "up_frame.cpp",
            "helpers_harness.cpp",
            "b64_harness.cpp",
        ] {
            b.file(oracle.join("src").join(f));
        }
        for f in [
            "Identity.cpp",
            "Packet.cpp",
            "Utils.cpp",
            "Dispatcher.cpp",
            "Mesh.cpp",
        ] {
            b.file(upsrc.join(f));
        }
        for f in [
            "ConfigSerializer.cpp",
            "StaticPoolPacketManager.cpp",
            "ArduinoSerialInterface.cpp",
            "TransportKeyStore.cpp",
            "RegionMap.cpp",
            "ClientACL.cpp",
            "AdvertDataHelpers.cpp",
            "TxtDataHelpers.cpp",
        ] {
            b.file(uph.join(f));
        }
        b.file(up.join("examples/kiss_modem/KissModem.cpp"));
        b.compile("mcx_up");

        // ---- upstream bridges: helpers/bridges/{BridgeBase,RS232Bridge,ESPNowBridge}.cpp, unmodified,
        // #included by bridge_harness.cpp over oracle/bshim (HardwareSerial, WiFi, esp_now, esp_wifi,
        // RTClib) and a scripted serial port, ESP-NOW and PacketManager. Same `up_` renames as the
        // upstream oracle: Packet and the rest come from `mcx_up`. ----
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(oracle.join("shim"))
            .include(oracle.join("bshim"))
            .include(&upsrc)
            .include(up.join("lib/ed25519"))
            .include(&rw);
        rename(&mut b, "up");
        b.define("FILESYSTEM", "up_McxFS")
            .define("McxFS", "up_McxFS")
            .flag("-include")
            .flag(oracle.join("shim/mcx_fs.h").to_str().unwrap());
        b.file(oracle.join("src/bridge_harness.cpp"));
        b.compile("mcx_up_bridge");
        println!("cargo:rerun-if-changed={}", uph.join("bridges").display());

        // ---- ZephCore oracle ----
        // ZephCore's real src/Utils.cpp and helpers/compat/SHA256.cpp run over a host model of PSA Crypto
        // (oracle/zshim/psa, implemented in psa_shim.cpp on rweather). zshim comes first so its ZephyrFS.h
        // (in-memory) and psa/crypto.h are found before anything in the ZephCore tree.
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zcp.join("app"))
            .include(zcp.join("adapters/radio"))
            .include(zc.join("tests/support"))
            .include(zcp.join("lib/monocypher"));
        rename(&mut b, "zc");
        b.define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("CONFIG_ZEPHCORE_PACKET_LOGGING", "0")
            .define(
                "MCX_ZC_POOL_CPP",
                format!(
                    "\"{}\"",
                    zcp.join("src/StaticPoolPacketManager.cpp").display()
                )
                .as_str(),
            );
        for f in [
            "zephcore.cpp",
            "cfg_harness.cpp",
            "mesh_harness.cpp",
            "kiss_harness.cpp",
            "helpers_harness.cpp",
            "zc_ext.cpp",
        ] {
            b.file(oracle.join("src").join(f));
        }
        for f in [
            "src/Packet.cpp",
            "src/Identity.cpp",
            "src/Utils.cpp",
            "src/Dispatcher.cpp",
            "src/Mesh.cpp",
            "src/ContentionTracker.cpp",
            "helpers/compat/SHA256.cpp",
            "helpers/ConfigSerializer.cpp",
            "helpers/TransportKeyStore.cpp",
            "helpers/RegionMap.cpp",
            "helpers/ClientACL.cpp",
            "helpers/AdvertDataHelpers.cpp",
            "app/KissModem.cpp",
        ] {
            b.file(zcp.join(f));
        }
        b.compile("mcx_zc");

        // ---- upstream sensor: examples/simple_sensor SensorMesh.cpp + TimeSeriesData.cpp + the example's
        // own MyMesh class (extracted from main.cpp), nRF52 build, over oracle/sshim (target.h, RTClib,
        // Adafruit_LittleFS, CayenneLPP). A third copy of the upstream mesh classes under the `us_` rename so
        // that its CayenneLPP / FILESYSTEM differ from the `up_` build's without an ODR clash. ----
        let sensor_dir = up.join("examples/simple_sensor");
        let main_cpp = fs::read_to_string(sensor_dir.join("main.cpp")).unwrap();
        fs::write(
            out.join("up_sensor_mymesh.inc"),
            format!(
                "{};\n",
                extract(&main_cpp, "class MyMesh : public SensorMesh {")
            ),
        )
        .unwrap();
        println!("cargo:rerun-if-changed={}", sensor_dir.display());
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(oracle.join("sshim"))
            .include(oracle.join("shim"))
            .include(&out)
            .include(&sensor_dir)
            .include(&upsrc)
            .include(up.join("lib/ed25519"))
            .include(&rw);
        rename(&mut b, "us");
        // `rename` maps these to the `us_` names; the sensor build has its own filesystem and LPP classes.
        b.define("McxFS", "us_McxFS")
            .define("McxInternalFS", "us_McxInternalFS")
            .define("McxSerial", "us_McxSerial")
            .define("McxBoard", "us_McxBoard")
            .define("McxRadioDriver", "us_McxRadioDriver")
            .define("MyMesh", "us_MyMesh")
            .define("board", "us_board")
            .define("radio_driver", "us_radio_driver")
            .define("sensors", "us_sensors")
            .define("Serial", "us_Serial")
            .define("InternalFS", "us_InternalFS")
            .define("NRF52_PLATFORM", "1")
            .define("FIRMWARE_VERSION", "\"1.18.2-zephcore\"")
            .define("FIRMWARE_BUILD_DATE", "\"2026 Nov 24\"")
            .define("TimeSeriesData", "us_TimeSeriesData")
            .define("MinMaxAvg", "us_MinMaxAvg")
            .define("SensorMesh", "us_SensorMesh");
        b.file(oracle.join("src/sensor_harness.cpp"));
        for f in ["SensorMesh.cpp", "TimeSeriesData.cpp"] {
            b.file(sensor_dir.join(f));
        }
        for f in [
            "Identity.cpp",
            "Packet.cpp",
            "Utils.cpp",
            "Dispatcher.cpp",
            "Mesh.cpp",
        ] {
            b.file(upsrc.join(f));
        }
        for f in [
            "ConfigSerializer.cpp",
            "DynamicConfigSerializer.cpp",
            "CommonRadioPrefs.cpp",
            "CommonCLI.cpp",
            // MeshCore 1.19 moved the `gps` commands and the GPS prefs out of CommonCLI.cpp.
            "CommonGpsPrefs.cpp",
            "IdentityStore.cpp",
            "StaticPoolPacketManager.cpp",
            "TransportKeyStore.cpp",
            "RegionMap.cpp",
            "ClientACL.cpp",
            "AdvertDataHelpers.cpp",
            "TxtDataHelpers.cpp",
        ] {
            b.file(uph.join(f));
        }
        b.compile("mcx_up_sensor");

        // ---- ZephCore prefs.json (helpers/PrefsJson.cpp, real), nRF52 build defaults ----
        // Same renames as mcx_zc so ConfigSerializer/Stream/Utils resolve to the ZephCore copies.
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zc.join("tests/support"));
        rename(&mut b, "zc");
        b.define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("CONFIG_ZEPHCORE_AUTO_SHUTDOWN_MILLIVOLTS", "3200")
            .define("CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC", "300")
            .define("CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC", "172800");
        b.file(oracle.join("src/prefs_harness.cpp"))
            .file(zcp.join("helpers/PrefsJson.cpp"));
        b.compile("mcx_zc_prefs");

        // ---- The same prefs.json as a GPS guard build writes it (CONFIG_ZEPHCORE_GPS_GUARD adds
        // `gps.fence` and `gps.guard`), its entry points renamed so both share the process ----
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zc.join("tests/support"));
        rename(&mut b, "zc");
        for f in [
            "companionPrefsToJson",
            "serverPrefsToJson",
            "companionPrefsFromJson",
            "serverPrefsFromJson",
        ] {
            b.define(f, format!("mcxg_{f}").as_str());
        }
        b.define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("CONFIG_ZEPHCORE_GPS_GUARD", "1")
            .define("mcx_zc_prefs_json", "mcx_zc_prefs_json_guard")
            .define("CONFIG_ZEPHCORE_AUTO_SHUTDOWN_MILLIVOLTS", "3200")
            .define("CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC", "300")
            .define("CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC", "172800");
        b.file(oracle.join("src/prefs_harness.cpp"))
            .file(zcp.join("helpers/PrefsJson.cpp"));
        b.compile("mcx_zc_prefs_guard");

        // ---- ZephCore repeater CLI: helpers/CommonCLI.cpp (real) + RepeaterMesh members (text
        // extracted from app/RepeaterMesh.cpp), over oracle/cshim (host Zephyr stand-ins, board model) ----
        let rep_cpp = fs::read_to_string(zcp.join("app/RepeaterMesh.cpp")).unwrap();
        let rep_h = fs::read_to_string(zcp.join("app/RepeaterMesh.h")).unwrap();
        fs::write(
            out.join("zc_cli_repeater_types.inc"),
            format!(
                "{};\n{}\n",
                extract(&rep_h, "struct NeighbourInfo {"),
                extract(
                    &rep_cpp,
                    "template<typename T, typename Comparator>\nstatic void simple_sort("
                )
            ),
        )
        .unwrap();
        let fns = [
            "void RepeaterMesh::handleCommand(uint32_t sender_timestamp, char* command, char* reply) {",
            "void RepeaterMesh::handleRegionLoadLine(uint32_t sender_timestamp, char* command, char* reply) {",
            "void RepeaterMesh::startRegionsLoad() {",
            "void RepeaterMesh::onDefaultRegionChanged(const RegionEntry* r) {",
            "void RepeaterMesh::formatNeighborsReply(char* reply) {",
            "void RepeaterMesh::removeNeighbor(const uint8_t* pubkey, int key_len) {",
            // ZephCore 1.19.1: the dead-pair filter's minute clock, read by `filter ...`.
            "uint16_t RepeaterMesh::filterNow() {",
        ]
        .iter()
        .map(|m| extract(&rep_cpp, m))
        .collect::<Vec<_>>()
        .join("\n");
        fs::write(out.join("zc_cli_repeater_fns.inc"), fns).unwrap();
        let mut b = cc::Build::new();
        common(&mut b);
        b.flag("-include")
            .flag(oracle.join("cshim/prelude.h").to_str().unwrap());
        b.include(&out)
            .include(oracle.join("cshim"))
            .include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zcp.join("app"))
            .include(zcp.join("adapters/radio"));
        rename(&mut b, "zc");
        for g in [
            "CommonCLI",
            "CommonCLICallbacks",
            "RepeaterMesh",
            "NeighbourInfo",
            "ConsoleSerial",
            "Serial",
            "MeshTimeSync",
        ] {
            b.define(g, format!("zc_{g}").as_str());
        }
        b.define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("ZEPHCORE_REPEATER", "1")
            // A GPS guard build (its commands answer only in the GPS sessions, see cli_harness.cpp).
            .define("CONFIG_ZEPHCORE_GPS_GUARD", "1")
            .define("CONFIG_ZEPHCORE_GPS_GUARD_FENCE_M", "1000")
            // The KISS harness defines the uptime functions for its own clock.
            .define("k_uptime_get", "mcx_cli_k_uptime_get")
            .define("k_uptime_get_32", "mcx_cli_k_uptime_get_32")
            .define("k_msleep", "mcx_cli_k_msleep");
        b.file(oracle.join("src/cli_harness.cpp"))
            .file(zcp.join("helpers/CommonCLI.cpp"))
            .file(zcp.join("helpers/FwdFilter.cpp"))
            // The `gps` reply texts (plain C++, no Zephyr), shared by every CommonCLI build.
            .file(zcp.join("helpers/gps_cli_text.cpp"))
            .file(zcp.join("helpers/gps_guard.cpp"));
        b.compile("mcx_zc_cli");

        // ---- ZephCore companion: app/CompanionMesh.cpp, app/VContact.cpp,
        // helpers/BaseChatMesh.cpp, helpers/MeshTimeSync.cpp, helpers/CommonCLI.cpp (companion build)
        // and src/StaticPoolPacketManager.cpp (#included by the harness), all real, over oracle/ccshim
        // + oracle/cshim. Names the CLI oracle also defines are renamed `zcc_` here. ----
        // The `v.*` CLI (function text extracted from src/main_companion.cpp, not retyped).
        let mc_cpp = fs::read_to_string(zcp.join("src/main_companion.cpp")).unwrap();
        fs::write(
            out.join("zc_companion_vcli.inc"),
            extract(
                &mc_cpp,
                "static bool handle_vcontact_cli(const char *line, char *reply)",
            ),
        )
        .unwrap();
        let mut b = cc::Build::new();
        common(&mut b);
        b.flag("-include")
            .flag(oracle.join("cshim/prelude.h").to_str().unwrap());
        b.include(&out)
            .include(oracle.join("ccshim"))
            .include(oracle.join("cshim"))
            .include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zcp.join("app"))
            .include(zcp.join("adapters/radio"))
            .include(zcp.join("adapters/datastore"))
            .include(zcp.join("adapters/gps"))
            .include(zcp.join("adapters/ble"))
            .include(zcp.join("adapters/transport"))
            .include(zcp.join("adapters/sensors"));
        rename(&mut b, "zc");
        for g in [
            "CommonCLI",
            "CommonCLICallbacks",
            "ConsoleSerial",
            "Serial",
            "MeshTimeSync",
            "ZephyrBoard",
            "StaticPoolPacketManager",
            // C functions the CLI oracle defines for its own board model.
            "k_uptime_get",
            "k_uptime_get_32",
            "k_msleep",
            "mcx_k_work_record",
            "gps_is_enabled",
            "gps_request_fresh_fix",
            "gps_set_diag",
            "gps_get_diag_report",
            "gps_format_diagnostics",
            "gps_set_standby_max_sec",
            "gps_set_poll_interval_sec",
            "gps_get_poll_interval_sec",
            "gps_get_state_info",
            "gps_get_last_known_position",
            "gps_start_once",
            "gps_get_fix_stats",
            "gps_set_first_fix_timeout_sec",
            "gps_get_first_fix_timeout_sec",
            "zephcore_leds_set_disabled",
            "zephcore_leds_set_radio_mode",
            "zephcore_leds_set_hb_mode",
            "zephcore_led_set_brightness_pct",
            "zephcore_input_set_flipped",
            "zephcore_input_is_flipped",
            "ui_set_buzzer_mode",
            "zephcore_buzzer_mode_from_prefs",
            "zephcore_buzzer_prefs_from_mode",
            "zephcore_buzzer_mode_name",
            "zephcore_buzzer_set_mode",
            "zephcore_buzzer_has_vibrate",
        ] {
            b.define(g, format!("zcc_{g}").as_str());
        }
        b.define("mcx_script", "mcx_script_zcc")
            .define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("ZEPHCORE_COMPANION", "1")
            .define("CONFIG_ZEPHCORE_ROLE_COMPANION", "1")
            .define("CONFIG_ZEPHCORE_BOARD_NAME", "\"XIAO nRF52840\"")
            .define("CONFIG_ZEPHCORE_MAX_CONTACTS", "250")
            .define("CONFIG_ZEPHCORE_MAX_CHANNELS", "40")
            .define("CONFIG_ZEPHCORE_MAX_CONNECTIONS", "16")
            .define("CONFIG_ZEPHCORE_OFFLINE_QUEUE_SIZE", "256")
            .define("CONFIG_ZEPHCORE_ACK_TABLE_SIZE", "16")
            .define("CONFIG_ZEPHCORE_ADVERT_PATH_TABLE_SIZE", "16")
            .define("FIRMWARE_VERSION", "\"1.18.2-zephcore\"")
            .define("FIRMWARE_BUILD_DATE", "\"2026 Nov 24\"")
            .define("FIRMWARE_BUILD_EPOCH", "1795478400u")
            .define(
                "MCX_ZC_POOL_CPP",
                format!(
                    "\"{}\"",
                    zcp.join("src/StaticPoolPacketManager.cpp").display()
                )
                .as_str(),
            );
        b.file(oracle.join("src/companion_harness.cpp"));
        for f in [
            "app/CompanionMesh.cpp",
            "app/VContact.cpp",
            "helpers/BaseChatMesh.cpp",
            "helpers/MeshTimeSync.cpp",
            "helpers/CommonCLI.cpp",
        ] {
            b.file(zcp.join(f));
        }
        b.compile("mcx_zc_companion");

        // ---- ZephCore room server: app/RoomServerMesh.cpp, helpers/CommonCLI.cpp (room build),
        // helpers/MeshTimeSync.cpp, real, over oracle/rshim (LoRaRadio, lora.h, devicetree.h) + ccshim +
        // cshim. A third copy of the role-level classes under `zcr_` names so that it links beside the
        // repeater CLI and companion oracles. ----
        let mut b = cc::Build::new();
        common(&mut b);
        b.flag("-include")
            .flag(oracle.join("cshim/prelude.h").to_str().unwrap());
        b.include(oracle.join("rshim"))
            .include(oracle.join("ccshim"))
            .include(oracle.join("cshim"))
            .include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zcp.join("app"))
            .include(zcp.join("adapters/radio"))
            .include(zcp.join("adapters/datastore"))
            .include(zcp.join("adapters/gps"))
            .include(zcp.join("adapters/ble"))
            .include(zcp.join("adapters/transport"))
            .include(zcp.join("adapters/sensors"))
            .include(zc.join("tests/support"));
        rename(&mut b, "zc");
        for g in [
            "CommonCLI",
            "CommonCLICallbacks",
            "ConsoleSerial",
            "Serial",
            "MeshTimeSync",
            "ZephyrBoard",
            "StaticPoolPacketManager",
            "ZephyrSensorManager",
            "sensors",
            "RoomServerMesh",
            "RepeaterDataStore",
            "k_uptime_get",
            "k_uptime_get_32",
            "k_msleep",
            "mcx_k_work_record",
            "mcx_comp_sys_reboot",
            "gps_is_available",
            "gps_is_enabled",
            "gps_enable",
            "gps_has_time_sync",
            "gps_request_fresh_fix",
            "gps_set_diag",
            "gps_get_diag_report",
            "gps_format_diagnostics",
            "gps_set_standby_max_sec",
            "gps_set_poll_interval_sec",
            "gps_get_poll_interval_sec",
            "gps_get_state_info",
            "gps_get_last_known_position",
            "gps_start_once",
            "gps_get_fix_stats",
            "gps_set_first_fix_timeout_sec",
            "gps_get_first_fix_timeout_sec",
            "zephcore_leds_set_disabled",
            "zephcore_leds_set_radio_mode",
            "zephcore_leds_set_hb_mode",
            "zephcore_led_set_brightness_pct",
            "zephcore_input_set_flipped",
            "zephcore_input_is_flipped",
            "ui_set_buzzer_mode",
            "zephcore_buzzer_mode_from_prefs",
            "zephcore_buzzer_prefs_from_mode",
            "zephcore_buzzer_mode_name",
            "zephcore_buzzer_set_mode",
            "zephcore_buzzer_has_vibrate",
        ] {
            b.define(g, format!("zcr_{g}").as_str());
        }
        b.define("mcx_script", "mcx_script_zcr")
            .define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("ZEPHCORE_ROOM_SERVER", "1")
            .define("CONFIG_ZEPHCORE_ROLE_ROOM_SERVER", "1")
            .define("CONFIG_ZEPHCORE_BOARD_NAME", "\"XIAO nRF52840\"")
            .define("CONFIG_ZEPHCORE_MAX_CONTACTS", "250")
            .define("CONFIG_ZEPHCORE_MAX_CONNECTIONS", "16")
            .define("CONFIG_ZEPHCORE_MAX_CHANNELS", "40")
            .define("CONFIG_ZEPHCORE_OFFLINE_QUEUE_SIZE", "256")
            .define("CONFIG_ZEPHCORE_ACK_TABLE_SIZE", "16")
            .define("CONFIG_ZEPHCORE_ADVERT_PATH_TABLE_SIZE", "16")
            .define("FIRMWARE_VERSION", "\"1.18.2-zephcore\"")
            .define("FIRMWARE_BUILD_DATE", "\"2026 Nov 24\"")
            .define("FIRMWARE_BUILD_EPOCH", "1795478400u")
            .define(
                "MCX_ZC_POOL_CPP",
                format!(
                    "\"{}\"",
                    zcp.join("src/StaticPoolPacketManager.cpp").display()
                )
                .as_str(),
            );
        b.file(oracle.join("src/room_harness.cpp"));
        for f in [
            "app/RoomServerMesh.cpp",
            "helpers/CommonCLI.cpp",
            "helpers/MeshTimeSync.cpp",
        ] {
            b.file(zcp.join(f));
        }
        b.compile("mcx_zc_room");

        // ---- ZephCore observer: app/ObserverMesh.cpp, app/observer_creds.cpp, helpers/MeshTimeSync.cpp
        // (real) with helpers/MeshcoreJson.h and adapters/mqtt/uplink_creds.h (real headers), plus the
        // console functions of app/main_observer.cpp (function text extracted), over oracle/oshim (LoRaRadio
        // stand-in, Zephyr fs model) + cshim + zshim. A fourth copy of the role-level classes under `zco_`
        // names so that it links beside the other role oracles. ----
        let obs_main = fs::read_to_string(zcp.join("app/main_observer.cpp")).unwrap();
        let mut macros = String::new();
        for d in [
            "#define CLI_REPLY_SIZE",
            "#define USB_RING_BUF_SIZE",
            "#define CLI_LINE_BUF_SIZE",
        ] {
            let line = obs_main
                .lines()
                .find(|l| l.starts_with(d))
                .unwrap_or_else(|| panic!("ZephCore source no longer contains `{d}`"));
            macros.push_str(line);
            macros.push('\n');
        }
        fs::write(out.join("zc_obs_main_macros.inc"), macros).unwrap();
        let obs_fns = [
            "static void cli_print(const char *s)\n{",
            "static void cli_println(const char *s)\n{",
            "static void print_banner(void)\n{",
            "static bool cli_system_command(const char *line, char *reply, size_t reply_size)\n{",
            "static void process_cli_rx(void)\n{",
        ]
        .iter()
        .map(|m| extract(&obs_main, m))
        .collect::<Vec<_>>()
        .join("\n");
        fs::write(out.join("zc_obs_main_fns.inc"), obs_fns).unwrap();
        println!(
            "cargo:rerun-if-changed={}",
            zcp.join("adapters/mqtt").display()
        );
        let mut b = cc::Build::new();
        common(&mut b);
        b.flag("-include")
            .flag(oracle.join("cshim/prelude.h").to_str().unwrap());
        b.include(&out)
            .include(oracle.join("oshim"))
            .include(oracle.join("cshim"))
            .include(oracle.join("zshim"))
            .include(zcp.join("include"))
            .include(&zcp)
            .include(zcp.join("helpers"))
            .include(zcp.join("helpers/compat"))
            .include(zcp.join("app"))
            .include(zcp.join("adapters/mqtt"))
            .include(zcp.join("adapters/wifi"))
            .include(zcp.join("adapters/radio"))
            .include(zc.join("tests/support"));
        rename(&mut b, "zc");
        for g in [
            "MeshTimeSync",
            "StaticPoolPacketManager",
            "RepeaterDataStore",
            "k_uptime_get",
            "k_uptime_get_32",
            "k_msleep",
            "mcx_k_work_record",
        ] {
            b.define(g, format!("zco_{g}").as_str());
        }
        b.define("mcx_script", "mcx_script_zco")
            .define("SHA256", "zc_SHA256")
            .define("MCX_ZC", "1")
            .define("CONFIG_ZEPHCORE_BOARD_NAME", "\"XIAO ESP32S3\"")
            .define("FIRMWARE_VERSION", "\"1.18.2-zephcore\"")
            .define("FIRMWARE_BUILD_DATE", "\"2026 Nov 24\"")
            .define("FIRMWARE_BUILD_EPOCH", "1795478400u")
            .define(
                "MCX_ZC_POOL_CPP",
                format!(
                    "\"{}\"",
                    zcp.join("src/StaticPoolPacketManager.cpp").display()
                )
                .as_str(),
            );
        b.file(oracle.join("src/observer_harness.cpp"));
        for f in [
            "app/ObserverMesh.cpp",
            "app/observer_creds.cpp",
            "helpers/MeshTimeSync.cpp",
        ] {
            b.file(zcp.join(f));
        }
        b.compile("mcx_zc_obs");

        let mut b = cc::Build::new();
        b.opt_level(2)
            .warnings(false)
            .include(zcp.join("helpers"))
            .file(zcp.join("helpers/battery_curve.c"));
        b.compile("mcx_zc_battery_curve");

        // ---- ZephCore USB companion framing: function text extracted from ZephyrCompanionUSB.cpp ----
        let usb = fs::read_to_string(zcp.join("adapters/usb/ZephyrCompanionUSB.cpp")).unwrap();
        let mut decls = String::new();
        for d in [
            "#define USB_FRAME_TIMEOUT_MS",
            "#define USB_FRAME_RX_SYNC",
            "#define USB_FRAME_TX_SYNC",
            "#define USB_TEXT_LINE_MAX",
            "#define USB_CLI_BANNER",
        ] {
            let line = usb
                .lines()
                .find(|l| l.starts_with(d))
                .unwrap_or_else(|| panic!("ZephCore source no longer contains `{d}`"));
            decls.push_str(line);
            decls.push('\n');
        }
        decls.push_str(&extract(&usb, "enum usb_rx_state {"));
        decls.push_str(";\n");
        fs::write(out.join("zc_usb_decls.inc"), decls).unwrap();
        let fns = [
            extract(
                &usb,
                "static inline void usb_cli_echo(const char *s, size_t n)",
            ),
            extract(
                &usb,
                "static void usb_session_begin(uint8_t log_tag, bool is_text)\n{",
            ),
            extract(&usb, "static void usb_rx_work_fn(struct k_work *work)\n{"),
            extract(
                &usb,
                "size_t zephcore_usb_companion_write_frame(const uint8_t *src, size_t len)\n{",
            ),
        ]
        .join("\n");
        fs::write(out.join("zc_usb_fns.inc"), fns).unwrap();
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(&out)
            .include(zcp.join("adapters/transport"))
            .define("mcx_script", "mcx_script_zcf");
        b.file(oracle.join("src/zc_frame.cpp"));
        b.compile("mcx_zc_frame");

        // ---- ZephCore LBT slot model: include/mesh/LbtBackoff.h in place, plus the text of
        // Dispatcher::formatLbtStatus extracted from src/Dispatcher.cpp ----
        let disp_cpp = fs::read_to_string(zcp.join("src/Dispatcher.cpp")).unwrap();
        fs::write(
            out.join("zc_lbt_status.inc"),
            extract(
                &disp_cpp,
                "int Dispatcher::formatLbtStatus(char* buf, int cap) {",
            ),
        )
        .unwrap();
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(&out).include(zcp.join("include"));
        rename(&mut b, "zl");
        b.file(oracle.join("src/lbt_harness.cpp"));
        b.compile("mcx_lbt");

        // ---- ZephCore airtime ----
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(&out).file(oracle.join("src/airtime.cpp"));
        b.compile("mcx_airtime");

        // ---- C libraries: orlp ed25519 (upstream), Monocypher (ZephCore) ----
        let mut b = cc::Build::new();
        b.opt_level(2)
            .warnings(false)
            .include(up.join("lib/ed25519"))
            .define("ED25519_NO_SEED", "1");
        for f in [
            "add_scalar.c",
            "fe.c",
            "ge.c",
            "key_exchange.c",
            "keypair.c",
            "sc.c",
            "sha512.c",
            "sign.c",
            "verify.c",
        ] {
            b.file(up.join("lib/ed25519").join(f));
        }
        b.compile("mcx_orlp");

        let mut b = cc::Build::new();
        b.opt_level(2)
            .warnings(false)
            .include(zcp.join("lib/monocypher"));
        b.file(zcp.join("lib/monocypher/monocypher.c"))
            .file(zcp.join("lib/monocypher/monocypher-ed25519.c"));
        b.compile("mcx_monocypher");

        // ---- FluxCore crypto v2: AesSiv.cpp and CryptoV2.cpp compiled unmodified ----
        // Only FluxCore's `src` is on the include path (its own MeshCore.h compiles on the host, so no shim
        // is needed) plus rweather's AES.h / SHA256.h. `mesh` is renamed like for the other oracles.
        let mut b = cc::Build::new();
        common(&mut b);
        rename(&mut b, "fx");
        b.include(fx.join("src")).include(&rw);
        b.file(fx.join("src/AesSiv.cpp"))
            .file(fx.join("src/CryptoV2.cpp"))
            .file(oracle.join("src/flux_harness.cpp"));
        b.compile("mcx_flux");

        // ---- rweather Crypto 0.4.x (real, not the mocks) ----
        let mut b = cc::Build::new();
        common(&mut b);
        b.include(&rw);
        for f in cpp_files(
            &rw,
            &[
                "AES128.cpp",
                "AESCommon.cpp",
                "BlockCipher.cpp",
                "Crypto.cpp",
                "Curve25519.cpp",
                "BigNumberUtil.cpp",
                "Ed25519.cpp",
                "Hash.cpp",
                "SHA256.cpp",
                "SHA512.cpp",
            ],
        ) {
            b.file(f);
        }
        b.file(oracle.join("src/rweather_rng_stub.cpp"))
            .file(oracle.join("src/psa_shim.cpp"));
        b.compile("mcx_rweather");
    }
}

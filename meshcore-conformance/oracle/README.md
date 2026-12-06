# C++ oracle

Built by `build.rs` (feature `oracle`, `cc` crate, host g++/gcc). Nothing here is shipped; nothing in the read-only
upstream trees is modified.

* `include/mcx.h`: the C ABI. Naming `mcx_<oracle>_<area>_<op>` (`up` = upstream MeshCore, `zc` = ZephCore), flat
  byte buffers, `int` accept/refuse results, `mcx_abi_version()`. New areas (ConfigSerializer `cfg_`, KISS `kiss_`,
  serial `frame_`, scripted `mesh_`) add functions only; existing signatures stay.
* `src/upstream.cpp`: wrappers around upstream `Packet`, `Identity`/`LocalIdentity`, `Utils`. Compiled with
  `-Dmesh=up_mesh -DStream=up_Stream -DPrint=up_Print`, together with upstream `Identity.cpp`, `Packet.cpp`,
  `Utils.cpp`, so that the ZephCore copies of the same classes can live in the same process.
* `src/zephcore.cpp`: the same for ZephCore (`-Dmesh=zc_mesh ...`); ZephCore's own `Packet.cpp`,
  `Identity.cpp`, `Utils.cpp`, `helpers/compat/SHA256.cpp` and Monocypher are compiled unmodified.
  `Utils.cpp`/`SHA256.cpp` call PSA Crypto: `zshim/psa/crypto.h` + `src/psa_shim.cpp` are a host model of the
  PSA subset they use, backed by rweather (an earlier version used a hand-written `zc_utils_shim.cpp` instead; removed).
* Harnesses (each one source compiled for both oracles; `-DMCX_ZC` selects ZephCore):
  `cfg_harness.cpp` (schema-driven ConfigSerializer + Print printers), `mesh_harness.cpp` (scripted
  Mesh/Dispatcher; ZephCore's `StaticPoolPacketManager.cpp` is `#include`d so its file-static pool can be
  reset per scenario), `kiss_harness.cpp` (KissModem), `helpers_harness.cpp` (TransportKeyStore, RegionMap,
  ClientACL, AdvertDataHelpers, UTF8Helpers, StrHelper, LPPDataHelpers), `script_env.hpp` /
  `script_radio.hpp` (scripted clock, RNG, RTC, radio, JSON-lines log). Upstream only: `up_frame.cpp`
  (ArduinoSerialInterface), `bridge_harness.cpp` (helpers/bridges/*.cpp `#include`d unmodified over `bshim/`:
  HardwareSerial, WiFi, esp_now, esp_wifi, RTClib). ZephCore only: `zc_frame.cpp` (USB framing functions extracted from
  `adapters/usb/ZephyrCompanionUSB.cpp` by `build.rs`), `zc_ext.cpp` (Utils crypto, CayenneLPP).
* Global class names that both trees define (`KissModem`, `RegionMap`, `ConfigSerializer`, …) are renamed per
  oracle with `-D` (list in `build.rs`, `GLOBALS`), like `mesh`/`Stream`/`Print`.
* `src/flux_harness.cpp`: C ABI (`mcx_fx_*`) over FluxCore's own `src/AesSiv.cpp` and `src/CryptoV2.cpp` (crypto v2,
  AES-SIV), compiled unmodified with `-Dmesh=fx_mesh` against rweather's AES128 and SHA256. FluxCore's own
  `MeshCore.h` compiles on the host, so no shim directory is needed. Tree: `$FLUXCORE_UPSTREAM` (default `../fluxcore`).
* `src/airtime.cpp`: ZephCore airtime; function text extracted from the ZephCore tree by `build.rs`.
* `src/guard.hpp`: runs `readFrom` on a buffer whose end touches an unmapped page (SIGSEGV -> "oob_read").
* `shim/Stream.h`: Arduino `Print`/`Stream` for upstream (shape of `meshcore/test/mocks/Stream.h` plus `println`,
  `printf`, and the number printers TRANSCRIBED from the Arduino core's `printNumber`/`printFloat`).
  `shim/Arduino.h` (scripted `millis()`, `ltoa`), `shim/mcx_fs.h` (in-memory FILESYSTEM/File, force-included),
  `shim/CayenneLPP.h` (stand-in for the external library; KissModem only constructs it).
* `src/observer_harness.cpp` + `oshim/`: the ZephCore observer (ObserverMesh.cpp, observer_creds.cpp, MeshcoreJson.h, console functions of
  main_observer.cpp extracted by `build.rs`), library `mcx_zc_obs`; `oshim` has the `LoRaRadio.h` stand-in and a model of the Zephyr fs calls.
  Stubs and the one transcribed line are listed in `vectors/README.md` (Observer suite).
* `zshim/`: host stand-ins for ZephCore: `psa/crypto.h`, `ZephyrFS.h` (in-memory), `zephyr/sys/{printk,reboot}.h`;
  ZephCore's own `tests/support` provides the logging/kernel stubs.
* `src/rweather_rng_stub.cpp`: aborting stand-in for rweather's global `RNG`.
* `third_party/rweather-crypto`: real Crypto 0.4.0 (see its README).
* Link inputs: orlp `lib/ed25519` (all but `seed.c`), Monocypher, rweather. Upstream's own mocks `SHA256.h` / `AES.h`
  are never on the include path.

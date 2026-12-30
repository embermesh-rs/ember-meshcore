// ZephCore room-server oracle. Compiled once, ZephCore only, as library mcx_zc_room.
//
// Real code: app/RoomServerMesh.cpp (the whole role: login, posts, push engine, requests,
// KEEP_ALIVE, remote CLI) and helpers/CommonCLI.cpp (room build: CONFIG_ZEPHCORE_ROLE_ROOM_SERVER),
// helpers/MeshTimeSync.cpp, on the ZephCore Mesh/Dispatcher/Packet/Identity/Utils already in mcx_zc.
//
// Harness (not ZephCore code):
//   * an in-memory RepeaterDataStore (its header's interface; identity and prefs are kept, the
//     /lfs/repeater directory is the in-memory ZephyrFS, so the real ClientACL / RegionMap files exist);
//   * the boot of src/server_main_common.cpp reduced to what the role needs: identity, default
//     prefs (no prefs.json), begin(store), one `loop()` + `maintenanceLoop()` per scripted millisecond;
//   * the ZephyrSensorManager / GPS / LED / buzzer stand-ins of companion_harness.cpp (no GNSS, no sensors);
//   * mesh::LoRaRadio is rshim/adapters/radio/LoRaRadio.h (an idle radio's statistics, no override);
//   * board XIAO nRF52840, battery 3987 mV, MCU 23.5 C; the scripted radio of script_radio.hpp.
#include <new>
#include <map>
#include <string>
#include <vector>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <RoomServerMesh.h>
#include <helpers/CommonCLI.h>
#include <ZephyrSensorManager.h>
#include <adapters/gps/ZephyrGPSManager.h>
#include <Serial.h>
#include <mesh/SimpleMeshTables.h>
#include MCX_ZC_POOL_CPP
#include "mcx.h"
#include "script_env.hpp"
#include "script_radio.hpp"

using mcx_script::Log;

static uint32_t g_now = 0;
extern "C" int64_t k_uptime_get(void) { return g_now; }
extern "C" uint32_t k_uptime_get_32(void) { return g_now; }
extern "C" int32_t k_msleep(int32_t) { return 0; }
extern "C" void mcx_k_work_record(const char *, struct k_work_delayable *, k_timeout_t) {}

extern "C" bool gps_is_available(void) { return false; }
extern "C" bool gps_is_enabled(void) { return false; }
extern "C" void gps_enable(bool) {}
extern "C" bool gps_has_time_sync(void) { return false; }
extern "C" void gps_request_fresh_fix(void) {}
extern "C" void gps_set_diag(bool) {}
extern "C" void gps_get_diag_report(char *buf, size_t len) { snprintf(buf, len, "never run"); }
extern "C" void gps_format_diagnostics(char *out, size_t n) { snprintf(out, n, "off"); }
extern "C" void gps_set_standby_max_sec(uint32_t) {}
extern "C" void gps_set_poll_interval_sec(uint32_t) {}
extern "C" uint32_t gps_get_poll_interval_sec(void) { return CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC; }
// ZephCore 1.18.3 `gps` commands: no receiver on this board model.
extern "C" int gps_start_once(void) { return GPS_ONCE_UNAVAILABLE; }
extern "C" void gps_get_fix_stats(struct gps_fix_stats *s) { memset(s, 0, sizeof *s); }
extern "C" void gps_set_first_fix_timeout_sec(uint32_t) {}
extern "C" uint32_t gps_get_first_fix_timeout_sec(void) { return 0; }
extern "C" void gps_get_state_info(struct gps_state_info *i) { memset(i, 0, sizeof *i); }
extern "C" bool gps_get_last_known_position(struct gps_position *p) {
  memset(p, 0, sizeof *p);
  return false;
}
extern "C" void zephcore_leds_set_disabled(bool) {}
extern "C" void zephcore_leds_set_radio_mode(uint8_t) {}
extern "C" void zephcore_leds_set_hb_mode(uint8_t) {}
extern "C" void zephcore_led_set_brightness_pct(uint8_t) {}
static bool g_input_flipped = false;
extern "C" void zephcore_input_set_flipped(bool f) { g_input_flipped = f; }
extern "C" bool zephcore_input_is_flipped(void) { return g_input_flipped; }
extern "C" void ui_set_buzzer_mode(uint8_t) {}
extern "C" uint8_t zephcore_buzzer_mode_from_prefs(uint8_t b) { return b; }
extern "C" uint8_t zephcore_buzzer_prefs_from_mode(uint8_t m) { return m; }
extern "C" const char *zephcore_buzzer_mode_name(uint8_t m) { return m ? "quiet" : "on"; }
extern "C" void zephcore_buzzer_set_mode(uint8_t, bool) {}
extern "C" bool zephcore_buzzer_has_vibrate(void) { return false; }
#include <adapters/board/ZephyrBoard.h>
void mesh::ZephyrBoard::rebootToBootloader() { abort(); }
mesh::ZephyrBoard::GdfuBootloader mesh::ZephyrBoard::gdfuBootloader() { return GDFU_BL_NONE; }

ConsoleSerial Serial;
size_t ConsoleSerial::write(const uint8_t *, size_t n) { return n; }

ZephyrSensorManager sensors;
bool ZephyrSensorManager::begin() { return true; }
bool ZephyrSensorManager::querySensors(uint8_t, CayenneLPP &) { return true; }
int ZephyrSensorManager::getNumSettings() const { return 0; }
const char *ZephyrSensorManager::getSettingName(int) const { return nullptr; }
const char *ZephyrSensorManager::getSettingValue(int) const { return nullptr; }
bool ZephyrSensorManager::setSettingValue(const char *, const char *) { return false; }
bool ZephyrSensorManager::isGPSDetected() const { return false; }

extern "C" void mcx_comp_sys_reboot(int) {}

namespace {
struct Board : public mesh::MainBoard {
  Log *log = nullptr;
  uint16_t mv = 3987;
  uint16_t getBattMilliVolts() override { return mv; }
  float getMCUTemperature() override { return 23.5f; }
  const char *getManufacturerName() const override { return "XIAO nRF52840"; }
  void reboot() override {
    log->begin("reboot");
    log->end();
  }
  uint8_t getStartupReason() const override { return 0; }
};

struct Rtc : mesh::RTCClock {
  uint32_t base = 0;
  uint32_t getCurrentTime() override { return base + g_now / 1000; }
  void setCurrentTime(uint32_t v) override { base = v - g_now / 1000; }
};
}  // namespace

// ---- in-memory RepeaterDataStore (the header's interface) --------------------------------------
namespace {
struct StoreState {
  bool has_id = false;
  mesh::LocalIdentity id;
  int prefs_saves = 0;
};
StoreState g_store;
}  // namespace
RepeaterDataStore::RepeaterDataStore() : _initialized(false) {}
bool RepeaterDataStore::begin() { return true; }
bool RepeaterDataStore::loadIdentity(mesh::LocalIdentity &id) {
  if (!g_store.has_id) return false;
  id = g_store.id;
  return true;
}
bool RepeaterDataStore::saveIdentity(const mesh::LocalIdentity &id) {
  g_store.id = id;
  g_store.has_id = true;
  return true;
}
bool RepeaterDataStore::loadPrefs(NodePrefs &) { return false; }  // no prefs.json: the defaults stand
bool RepeaterDataStore::savePrefs(const NodePrefs &) {
  g_store.prefs_saves++;
  return true;
}
bool RepeaterDataStore::formatFileSystem() { return true; }
bool RepeaterDataStore::hasRoleData() const { return true; }
const char *RepeaterDataStore::getBasePath() const { return BASE_PATH; }

namespace {
struct H {
  uint32_t now = 0;
  Log log;
  mcx_script::Clock clock;
  mcx_script::ScriptRng rng;
  Rtc rtc;
  mcx_script::ScriptRadio radio;
  Board board;
  SimpleMeshTables tables;
  RepeaterDataStore store;
  RoomServerMesh *mesh = nullptr;
  bool advert_done = false;
};
H *cur = nullptr;
}  // namespace

extern "C" void *mcx_zc_room_new(const mcx_room_config *c) {
  if (cur) return nullptr;
  g_store = StoreState();
  g_now = c->t_start;
  cur = new H();
  H &h = *cur;
  h.log.now = &h.now;
  h.clock.now = h.now = c->t_start;
  h.rng.bytes.assign(c->rng, c->rng + c->rng_len);
  h.rtc.base = c->rtc_base;
  h.radio.now = &h.now;
  h.radio.log = &h.log;
  h.radio.air_base = c->airtime_base_ms;
  h.radio.air_per_byte = c->airtime_per_byte_ms;
  h.board.log = &h.log;
  // Zeroed storage, as a firmware global in .bss: RegionMap writes uninitialised bytes to its file.
  h.mesh = new (calloc(1, sizeof(RoomServerMesh))) RoomServerMesh(h.board, h.radio, h.clock, h.rng, h.rtc, h.tables);
  mesh::LocalIdentity id;
  id.readFrom(c->self_prv_pub, 96);
  g_store.id = id;
  g_store.has_id = true;
  h.mesh->self_id = id;
  h.store.loadPrefs(*h.mesh->getNodePrefs());
  h.mesh->begin(&h.store);
  return cur;
}
extern "C" void mcx_zc_room_free(void *) {
  delete cur;
  cur = nullptr;
}
extern "C" void mcx_zc_room_tick(void *, uint32_t now) {
  H &h = *cur;
  h.now = h.clock.now = g_now = now;
  h.radio.isr();
  // server_main_common.cpp: initial_advert_work (K_SECONDS(10)) sends the first advert 500 ms out.
  if (!h.advert_done && now >= 10000) {
    h.advert_done = true;
    h.mesh->sendSelfAdvertisement(500, false);
  }
  h.mesh->loop();
  h.mesh->maintenanceLoop();
}
extern "C" void mcx_zc_room_rx(void *, const uint8_t *b, size_t n, float snr, float rssi, float score) {
  cur->radio.rxq.push_back({std::vector<uint8_t>(b, b + n), snr, rssi, score});
}
extern "C" void mcx_zc_room_set(void *, int what, int value) {
  switch (what) {
    case MCX_ROOM_BATTERY_MV: cur->board.mv = (uint16_t)value; break;
    case MCX_ROOM_BUSY: cur->radio.busy = value != 0; break;
    default: break;
  }
}
extern "C" void mcx_zc_room_cli(void *, const char *cmd) {
  H &h = *cur;
  char command[160];
  strncpy(command, cmd, sizeof command - 1);
  command[sizeof command - 1] = 0;
  char reply[256] = {0};
  h.mesh->handleCommand(0, command, reply);
  h.log.begin("cli");
  h.log.h("reply", (const uint8_t *)reply, strlen(reply));
  h.log.end();
}
extern "C" size_t mcx_zc_room_events(void *, char *out, size_t cap) { return cur->log.take(out, cap); }
extern "C" size_t mcx_zc_room_file(void *, const char *path, uint8_t *out, size_t cap) {
  auto *d = cur->store.getFS()->data(path);
  if (!d) return (size_t)-1;
  if (d->size() <= cap) memcpy(out, d->data(), d->size());
  return d->size();
}

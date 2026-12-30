// ZephCore companion oracle. Compiled once, ZephCore only, as library mcx_zc_companion.
//
// Real code: app/CompanionMesh.cpp, app/VContact.cpp, helpers/BaseChatMesh.cpp,
// helpers/MeshTimeSync.cpp, helpers/CommonCLI.cpp (companion build: ZEPHCORE_COMPANION), on top of
// the ZephCore Mesh/Dispatcher/Packet/Identity/Utils/ContentionTracker already in mcx_zc, and
// ZephCore's src/StaticPoolPacketManager.cpp (#included below, renamed, so its file-static pool is
// this harness's and can be reset per session).
//
// Harness (not ZephCore code):
//   * an in-memory ZephyrDataStore: identity, prefs (save counter only), contacts3 / channels2
//     records (record layout and the anon-skip transcribed from ZephyrDataStore.cpp), the
//     adv_blobs store (7-byte key match, least-recent-slot reuse, length gate, 100 slots as on a
//     board with /ext: transcribed), storage figures fixed at 12 / 1984 KiB;
//   * the boot sequence of src/main_companion.cpp (transcribed): initNodePrefs, the GPS-interval
//     override, offgridNormalize, contacts and channels loaded, the Public channel on first boot,
//     the identity, the default node name, callbacks, begin();
//   * companion_cli_exec without the v-contact and power-policy commands (out of scope here), over a
//     CommonCLICallbacks shell transcribed from app/CompanionCLI.h with the radio-driver calls
//     stubbed (no adaptive CAD, no FEM, no side detectors);
//   * the main loop of mesh_event_loop reduced to one pass per scripted millisecond: inbound app
//     frame (handleCmdFrame, ERR_UNSUPPORTED when it returns false, as process_companion_rx),
//     the contact dump to completion, loop(), maintenanceLoop() when due, and the 5 s housekeeping
//     tick's msgWaitingWatchdog() while a client is connected;
//   * board: XIAO nRF52840, no GNSS module (gps_* as ZephyrGPSManager.cpp builds without GNSS),
//     no environment sensors, battery 3987 mV, MCU 23.5 C; the scripted radio of script_radio.hpp.
// The model is documented in vectors/README.md (companion.json) and mirrored by
// em-conformance/tests/p3_companion.rs (embermesh repository).
#include <map>
#include <string>
#include <vector>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <CompanionMesh.h>
#include <CompanionProtocol.h>
#include <helpers/CommonCLI.h>
#include <helpers/StatsFormatHelper.h>
#include <helpers/OffgridPolicy.h>
#include <helpers/time_sync.h>
#include <ZephyrSensorManager.h>
#include <adapters/gps/ZephyrGPSManager.h>
#include <mesh/SimpleMeshTables.h>
#include MCX_ZC_POOL_CPP
#include "mcx.h"
#include "script_env.hpp"
#include "script_radio.hpp"

using mcx_script::Clock;
using mcx_script::Log;
using mcx_script::ScriptRadio;
using mcx_script::ScriptRng;

// ---- session clock (k_uptime_get is the harness millisecond clock) ------------------------------
static uint32_t g_now = 0;
extern "C" int64_t k_uptime_get(void) { return g_now; }
extern "C" uint32_t k_uptime_get_32(void) { return g_now; }
extern "C" int32_t k_msleep(int32_t) { return 0; }
// k_work_schedule / k_work_reschedule (oracle/cshim/zephyr/kernel.h) call this: the harness keeps the due
// time of every delayable work and runs the ones inside the CompanionMesh object (the v-contact's
// SEND_CONFIRMED, 300 ms) from the session loop. Works elsewhere (CommonCLI's reboot work) are only
// recorded: the reboot is an effect, not run.
namespace {
struct DueWork {
  struct k_work_delayable *dw;
  int64_t due;
};
std::vector<DueWork> g_due;
}  // namespace
extern "C" void mcx_k_work_record(const char *, struct k_work_delayable *dw, k_timeout_t t) {
  for (auto &w : g_due) {
    if (w.dw == dw) {
      w.due = g_now + t.ticks;
      return;
    }
  }
  g_due.push_back({dw, (int64_t)g_now + t.ticks});
}

// ---- board model: XIAO nRF52840, no GNSS, no environment sensors --------------------------------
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
void mesh::ZephyrBoard::rebootToBootloader() { abort(); }  // the reboot work never runs
mesh::ZephyrBoard::GdfuBootloader mesh::ZephyrBoard::gdfuBootloader() { return GDFU_BL_NONE; }

// ZephyrSensorManager over no GNSS and no environment sensors: querySensors adds nothing
// (ZephyrSensorManager.cpp with gps_is_enabled() false and env_sensor_count() 0).
ZephyrSensorManager sensors;
bool ZephyrSensorManager::begin() { return true; }
bool ZephyrSensorManager::querySensors(uint8_t, CayenneLPP &) { return true; }
int ZephyrSensorManager::getNumSettings() const { return 0; }
const char *ZephyrSensorManager::getSettingName(int) const { return nullptr; }
const char *ZephyrSensorManager::getSettingValue(int) const { return nullptr; }
bool ZephyrSensorManager::setSettingValue(const char *, const char *) { return false; }
bool ZephyrSensorManager::isGPSDetected() const { return false; }

namespace {
std::string g_effects;
void effect(const char *what) {
  if (!g_effects.empty()) g_effects += ",";
  g_effects += what;
}
}  // namespace

extern "C" void mcx_comp_sys_reboot(int) { effect("sys_reboot"); }

namespace {
struct McxBoard : public mesh::MainBoard {
  uint16_t getBattMilliVolts() override { return 3987; }
  float getMCUTemperature() override { return 23.5f; }
  const char *getManufacturerName() const override { return CONFIG_ZEPHCORE_BOARD_NAME; }
  void reboot() override { effect("board_reboot"); }
  uint8_t getStartupReason() const override { return 0; }
};
McxBoard g_board;
uint16_t get_battery_mv(void) { return g_board.getBattMilliVolts(); }

// RTC: base + clock / 1000, settable (CMD_SET_DEVICE_TIME moves the base).
struct McxRtc : mesh::RTCClock {
  uint32_t base = 0;
  uint32_t getCurrentTime() override { return base + g_now / 1000; }
  void setCurrentTime(uint32_t v) override { base = v - g_now / 1000; }
};

// Scripted radio that also files each started transmit under the current step.
struct CompRadio : ScriptRadio {
  std::vector<std::string> *sink = nullptr;
  bool startSendRaw(const uint8_t *b, int len) override {
    bool r = ScriptRadio::startSendRaw(b, len);
    if (r && sink) {
      std::string s;
      mcx_script::hex_append(s, b, (size_t)len);
      sink->push_back(s);
    }
    return r;
  }
};

// Every frame the companion writes to the app, filed under the current step.
struct FrameSerial : public BaseSerialInterface {
  bool connected = true;
  std::vector<std::string> *sink = nullptr;
  void enable() override {}
  void disable() override {}
  bool isEnabled() const override { return true; }
  bool isConnected() const override { return connected; }
  bool isWriteBusy() const override { return false; }
  size_t writeFrame(const uint8_t src[], size_t len) override {
    if (!connected) return 0;
    std::string s;
    mcx_script::hex_append(s, src, len);
    if (sink) sink->push_back(s);
    return len;
  }
  size_t checkRecvFrame(uint8_t[]) override { return 0; }
};
}  // namespace

// ---- in-memory ZephyrDataStore ------------------------------------------------------------------
namespace {
constexpr size_t CONTACT_DATA_SZ = 152;
#define MAX_ADVERT_PKT_LEN (2 + 32 + PUB_KEY_SIZE + 4 + SIGNATURE_SIZE + MAX_ADVERT_DATA_SIZE)
struct BlobRec {
  uint32_t timestamp;
  uint8_t key[7];
  uint8_t len;
  uint8_t data[MAX_ADVERT_PKT_LEN];
};
constexpr int BLOB_RECS = 100;  // a board with /ext (the XIAO's QSPI)

struct MemFs {
  bool has_id = false;
  mesh::LocalIdentity id;
  std::vector<std::vector<uint8_t>> contacts;  // contacts3 records
  bool has_contacts = false;
  std::vector<ChannelDetails> channels;
  bool has_channels = false;
  std::vector<BlobRec> blobs;  // empty = file absent
  int prefs_saves = 0, contacts_saves = 0, channels_saves = 0, id_saves = 0;
};
MemFs g_fs;

void contact_to_record(const ContactInfo &c, uint8_t rec[CONTACT_DATA_SZ]) {
  uint8_t *p = rec;
  memcpy(p, c.id.pub_key, 32);
  p += 32;
  memcpy(p, c.name, 32);
  p += 32;
  *p++ = c.type;
  *p++ = c.flags;
  *p++ = 0;
  memcpy(p, &c.sync_since, 4);
  p += 4;
  *p++ = c.out_path_len;
  memcpy(p, &c.last_advert_timestamp, 4);
  p += 4;
  memcpy(p, c.out_path, 64);
  p += 64;
  memcpy(p, &c.lastmod, 4);
  p += 4;
  memcpy(p, &c.gps_lat, 4);
  p += 4;
  memcpy(p, &c.gps_lon, 4);
}

void record_to_contact(const uint8_t rec[CONTACT_DATA_SZ], ContactInfo &c) {
  const uint8_t *p = rec;
  uint8_t pub_key[32];
  memcpy(pub_key, p, 32);
  p += 32;
  memcpy(c.name, p, 32);
  p += 32;
  c.type = *p++;
  c.flags = *p++;
  p++;
  memcpy(&c.sync_since, p, 4);
  p += 4;
  c.out_path_len = *p++;
  memcpy(&c.last_advert_timestamp, p, 4);
  p += 4;
  memcpy(c.out_path, p, 64);
  p += 64;
  memcpy(&c.lastmod, p, 4);
  p += 4;
  memcpy(&c.gps_lat, p, 4);
  p += 4;
  memcpy(&c.gps_lon, p, 4);
  c.id = mesh::Identity(pub_key);
}
}  // namespace

ZephyrDataStore::ZephyrDataStore(mesh::RTCClock &clock) : _clock(&clock), _has_ext_fs(true) {}
void ZephyrDataStore::begin() {}
bool ZephyrDataStore::formatFileSystem() { return true; }
bool ZephyrDataStore::loadMainIdentity(mesh::LocalIdentity &identity) {
  if (!g_fs.has_id) return false;
  identity = g_fs.id;
  return true;
}
bool ZephyrDataStore::saveMainIdentity(const mesh::LocalIdentity &identity) {
  g_fs.id = identity;
  g_fs.has_id = true;
  g_fs.id_saves++;
  return true;
}
void ZephyrDataStore::loadPrefs(NodePrefs &) {}  // no prefs.json: the defaults stand
void ZephyrDataStore::savePrefs(const NodePrefs &) { g_fs.prefs_saves++; }
void ZephyrDataStore::loadContacts(DataStoreHost *host) {
  for (auto &r : g_fs.contacts) {
    ContactInfo c;
    record_to_contact(r.data(), c);
    if (!host->onContactLoaded(c)) break;
  }
}
// With `step` ZephCore stores one chunk file per call and leaves step->idx at 0 after the last one. The
// in-memory store writes the whole list in one call, so `step` stays 0: done.
void ZephyrDataStore::saveContacts(DataStoreHost *host, struct zephcore_chunks_step *) {
  std::vector<std::vector<uint8_t>> out;
  uint32_t idx = 0;
  ContactInfo c;
  while (host->getContactForSave(idx, c)) {
    if (c.type != ADV_TYPE_NONE) {
      std::vector<uint8_t> r(CONTACT_DATA_SZ);
      contact_to_record(c, r.data());
      out.push_back(r);
    }
    idx++;
  }
  g_fs.contacts = out;
  g_fs.contacts_saves++;
}
void ZephyrDataStore::loadChannels(DataStoreHost *host) {
  uint8_t idx = 0;
  for (auto &ch : g_fs.channels) {
    if (host->onChannelLoaded(idx, ch)) idx++;
  }
}
void ZephyrDataStore::saveChannels(DataStoreHost *host) {
  std::vector<ChannelDetails> out;
  ChannelDetails ch;
  for (uint8_t i = 0; host->getChannelForSave(i, ch); i++) out.push_back(ch);
  g_fs.channels = out;
  g_fs.channels_saves++;
}
uint8_t ZephyrDataStore::getBlobByKey(const uint8_t key[], int, uint8_t dest_buf[]) {
  for (auto &b : g_fs.blobs) {
    if (memcmp(key, b.key, 7) == 0) {
      memcpy(dest_buf, b.data, b.len);
      return b.len;
    }
  }
  return 0;
}
bool ZephyrDataStore::putBlobByKey(const uint8_t key[], int, const uint8_t src_buf[], uint8_t len) {
  if (len < PUB_KEY_SIZE + 4 + SIGNATURE_SIZE || len > MAX_ADVERT_PKT_LEN) return false;
  if (g_fs.blobs.empty()) {
    BlobRec z;
    memset(&z, 0, sizeof z);
    g_fs.blobs.assign(BLOB_RECS, z);
  }
  size_t found = 0;
  uint32_t min_ts = 0xFFFFFFFF;
  for (size_t i = 0; i < g_fs.blobs.size(); i++) {
    if (memcmp(key, g_fs.blobs[i].key, 7) == 0) {
      found = i;
      break;
    }
    if (g_fs.blobs[i].timestamp < min_ts) {
      min_ts = g_fs.blobs[i].timestamp;
      found = i;
    }
  }
  BlobRec &t = g_fs.blobs[found];
  memcpy(t.key, key, 7);
  memcpy(t.data, src_buf, len);
  t.len = len;
  t.timestamp = _clock->getCurrentTime();
  return true;
}
bool ZephyrDataStore::deleteBlobByKey(const uint8_t[], int) { return true; }
uint32_t ZephyrDataStore::getStorageUsedKb() const { return 12; }
uint32_t ZephyrDataStore::getStorageTotalKb() const { return 1984; }
bool ZephyrDataStore::factoryReset() {
  effect("factory_reset");
  return true;
}
void ZephyrDataStore::adoptVolume() {}
bool ZephyrDataStore::mount() { return true; }
void ZephyrDataStore::unmount() {}

// ---- the companion CLI (main_companion.cpp companion_cli_exec, CompanionCLI.h) -------------------
namespace {
struct CompCliCallbacks : public CommonCLICallbacks {
  ZephyrDataStore *store = nullptr;
  CompanionMesh *mesh = nullptr;
  mesh::MillisecondClock *ms = nullptr;
  mesh::PacketManager *pool = nullptr;
  mesh::Radio *radio = nullptr;

  void savePrefs() override { store->savePrefs(mesh->prefs); }
  void onNodeNameChanged() override { mesh->publishNodeName(); }  // CompanionCLI.h
  const char *getFirmwareVer() override { return FIRMWARE_VERSION; }
  const char *getBuildDate() override { return FIRMWARE_BUILD_DATE; }
  const char *getRole() override { return "companion"; }
  bool formatFileSystem() override { return store->factoryReset(); }
  void sendSelfAdvertisement(int, bool flood) override { mesh->sendSelfAdvert(flood); }
  void updateAdvertTimer() override {}
  void updateFloodAdvertTimer() override {}
  bool transportTxIdle() override { return !mesh->vcontactConfirmPending(); }
  void setLoggingOn(bool) override {}
  void eraseLogFile() override {}
  void dumpLogFile() override {}
  void setTxPower(int8_t) override {}
  bool setRxBoostedGain(bool) override { return true; }  // SX1262
  mesh::LocalIdentity &getSelfId() override { return mesh->self_id; }
  void saveIdentity(const mesh::LocalIdentity &new_id) override {
    mesh->self_id = new_id;
    store->saveMainIdentity(new_id);
  }
  void clearStats() override { mesh->resetStats(); }
  void applyTempRadioParams(float, float, uint8_t, uint8_t, int) override {}
  bool hasOffgridMode() const override { return true; }
  bool isOffgridActive() const override { return mesh->isOffgridActive(); }
  void setOffgridMode(bool on, char *reply) override {
    if (mesh->setOffgridMode(on) == mesh::OFFGRID_NO_BAND) {
      strcpy(reply, "Error: no off-grid frequency for this band");
    } else {
      snprintf(reply, CLI_REPLY_SIZE, "OK - repeat is now %s (%.3f MHz)",
               mesh->isOffgridActive() ? "ON" : "OFF", (double)mesh->prefs.freq);
    }
  }
  MeshTimeSync *getMeshTimeSync() override { return mesh->getMeshTimeSync(); }
};

struct Session;
Session *g_session = nullptr;
}  // namespace

namespace {
struct Session {
  Clock clock;
  ScriptRng rng;
  McxRtc rtc;
  Log log;
  CompRadio radio;
  StaticPoolPacketManager pool;
  SimpleMeshTables tables;
  ZephyrDataStore store{rtc};
  CompanionMesh mesh{radio, clock, rng, rtc, pool, tables, store};
  FrameSerial serial;
  CompCliCallbacks cbs;
  CommonCLI cli{g_board, rtc, sensors, nullptr, nullptr, &mesh.prefs, &cbs};
};

// ---- the `v.*` commands: handle_vcontact_cli of src/main_companion.cpp, function text extracted at
// build time (build.rs), over the session's CompanionMesh. Not run: `help` / `?` (their text lists
// `autoshutdown` only when CONFIG_ZEPHCORE_AUTO_SHUTDOWN_MILLIVOLTS is set, which this board model does not
// define) and `get/set v.batteryalert` (power_policy is a stub with no threshold: out of scope here).
#define companion_mesh (g_session->mesh)
#define ZEPHCORE_HAS_AUTO_SHUTDOWN 0
#define MESH_EVENT_PREFS_DIRTY 0
struct McxEvents {
  int unused;
} mesh_events;
static inline void k_event_post(void *, uint32_t) {}
struct McxPowerPolicy {
  uint16_t alertThresholdMv() { return 0; }
  void rearmAlert() {}
} power_policy;
#include "zc_companion_vcli.inc"
#undef companion_mesh

void cli_exec(const char *line, uint32_t sender_timestamp, uint8_t reply_hdr_used, char *reply) {
  reply[0] = '\0';
  // companion_cli_exec: the v.* commands first, then the common CLI.
  if (strcmp(line, "help") != 0 && strcmp(line, "?") != 0 && strstr(line, "v.batteryalert") == nullptr &&
      handle_vcontact_cli(line, reply)) {
    return;
  }
  g_session->cli.setReplyHeaderUsed(reply_hdr_used);
  g_session->cli.handleCommand(sender_timestamp, line, reply);
}
}  // namespace

static_assert(COMPANION_CLI_REPLY_SIZE == CLI_REPLY_SIZE, "companion CLI reply buffer");

// Runs one session (see mcx.h). Output: one JSON object per line, the first for boot, then one per
// step: {"app":[hex frames],"tx":[hex frames],"effects":"..."} for everything from that step's
// millisecond up to (excluding) the next step's.
extern "C" size_t mcx_zc_companion_session(const mcx_comp_config *cfg, const mcx_comp_step *steps,
                                           int n_steps, char *out, size_t cap) {
  // ZephCore's packet pool is one static per process (this harness's copy): start it empty.
  unused._num = 0;  // (each manager has its own send queue since ZephCore 1.18.3)
  initialized = false;
  g_fs = MemFs();
  g_effects.clear();
  g_due.clear();
  g_now = cfg->t_start;

  Session *s = new Session();
  g_session = s;
  std::vector<std::vector<std::string>> app(n_steps + 1), tx(n_steps + 1);
  std::vector<std::string> fx(n_steps + 1);
  int cur = 0;
  s->clock.now = g_now;
  s->log.now = &g_now;
  s->radio.now = &g_now;
  s->radio.log = &s->log;
  s->radio.air_base = cfg->airtime_base_ms;
  s->radio.air_per_byte = cfg->airtime_per_byte_ms;
  s->radio.sink = &tx[0];
  s->serial.sink = &app[0];
  s->serial.connected = cfg->connected != 0;
  s->rng.bytes.assign(cfg->rng, cfg->rng + cfg->rng_len);
  s->rtc.base = cfg->rtc_base - g_now / 1000;

  // Storage before boot.
  g_fs.id.readFrom(cfg->self_prv_pub, 96);
  g_fs.has_id = true;
  for (int i = 0; i < cfg->n_boot_contacts; i++) {
    g_fs.contacts.push_back(std::vector<uint8_t>(cfg->boot_contacts + i * CONTACT_DATA_SZ,
                                                 cfg->boot_contacts + (i + 1) * CONTACT_DATA_SZ));
  }
  {
    const uint8_t *p = cfg->boot_blobs;
    for (int i = 0; i < cfg->n_boot_blobs; i++) {
      uint8_t len = p[0];
      // Keyed by the advert's public key: the payload starts after header and path_len (empty path).
      s->store.putBlobByKey(p + 1 + 2, PUB_KEY_SIZE, p + 1, len);
      p += 1 + len;
    }
  }

  // Boot (main_companion.cpp main(), the parts that reach CompanionMesh).
  CompanionMesh &m = s->mesh;
  initNodePrefs(&m.prefs);
  m.prefs.gps_interval = CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC;
  s->store.loadPrefs(m.prefs);
  m.prefs.v_contact_enabled = cfg->vcontact ? 1 : 0;  // harness: sessions run without it
  if (mesh::offgridNormalize(m.prefs)) s->store.savePrefs(m.prefs);
  s->store.loadContacts(&m);
  s->store.loadChannels(&m);
  if (m.getNumChannels() == 0) {
    static const uint8_t public_psk[16] = {0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
                                           0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72};
    m.addChannel("Public", public_psk, 16);
    s->store.saveChannels(&m);
  }
  mesh::LocalIdentity self_identity;
  s->store.loadMainIdentity(self_identity);
  m.self_id = self_identity;
  if (m.prefs.node_name[0] == '\0') {
    snprintf(m.prefs.node_name, sizeof(m.prefs.node_name), "%02X%02X%02X%02X",
             self_identity.pub_key[0], self_identity.pub_key[1], self_identity.pub_key[2],
             self_identity.pub_key[3]);
  }
  s->cbs.store = &s->store;
  s->cbs.mesh = &m;
  s->cbs.ms = &s->clock;
  s->cbs.pool = &s->pool;
  s->cbs.radio = &s->radio;
  m.setBatteryCallback(get_battery_mv);
  m.setBoard(&g_board);
  m.setCLICallback(cli_exec);
  m.startInterface(s->serial);
  m.begin();

  const uint32_t housekeeping = 5000;
  int si = 0;
  for (uint32_t t = cfg->t_start; t <= cfg->t_end; t++) {
    g_now = t;
    s->clock.now = t;
    s->radio.isr();
    // Delayable works due now (before this millisecond's steps; Zephyr's work queue is asynchronous to the
    // main loop, so this order is a model choice: the generator avoids steps exactly on a due time).
    for (size_t k = 0; k < g_due.size(); k++) {
      DueWork w = g_due[k];
      const char *base = (const char *)&m;
      const char *p = (const char *)w.dw;
      if (w.dw->scheduled && w.due <= (int64_t)t && p >= base && p < base + sizeof(m)) {
        w.dw->scheduled = 0;
        w.dw->work.handler(&w.dw->work);
      }
    }
    while (si < n_steps && steps[si].t == t) {
      const mcx_comp_step &st = steps[si];
      fx[cur] = g_effects;
      g_effects.clear();
      cur = ++si;
      s->radio.sink = &tx[cur];
      s->serial.sink = &app[cur];
      switch (st.kind) {
        case MCX_COMP_APP:
          if (!m.handleCmdFrame(st.data, (size_t)st.len)) {
            uint8_t err_rsp[] = {0x01, 0x01};  // PACKET_ERROR, ERR_UNSUPPORTED
            s->serial.writeFrame(err_rsp, sizeof err_rsp);
          }
          break;
        case MCX_COMP_RX: {
          mcx_script::RxFrame f;
          f.bytes.assign(st.data, st.data + st.len);
          f.snr = st.snr;
          f.rssi = st.rssi;
          f.score = 1.0f;
          s->radio.rxq.push_back(f);
          break;
        }
        case MCX_COMP_CONNECT:
          s->serial.connected = true;
          break;
        case MCX_COMP_DISCONNECT:
          // process_link_change on the last client leaving.
          s->serial.connected = false;
          m.cancelContactIterator();
          m.cancelSyncPending();
          m.cleanupSignState();
          break;
      }
    }
    // run_contact_iteration: only while a client is connected (no write succeeds otherwise).
    while (s->serial.connected && m.continueContactIteration()) {
    }
    m.loop();
    if (m.msUntilNextMaintenance() == 0) m.maintenanceLoop();
    if (t != cfg->t_start && (t - cfg->t_start) % housekeeping == 0 && s->serial.connected) {
      m.msgWaitingWatchdog();
    }
  }
  fx[cur] = g_effects;

  std::string o;
  for (int i = 0; i <= n_steps; i++) {
    o += "{\"app\":[";
    for (size_t k = 0; k < app[i].size(); k++) o += (k ? ",\"" : "\"") + app[i][k] + "\"";
    o += "],\"tx\":[";
    for (size_t k = 0; k < tx[i].size(); k++) o += (k ? ",\"" : "\"") + tx[i][k] + "\"";
    o += "],\"effects\":\"" + fx[i] + "\"}\n";
  }
  g_session = nullptr;
  delete s;
  if (o.size() <= cap) memcpy(out, o.data(), o.size());
  return o.size();
}

// ---- peer packets: a second ZephCore mesh::Mesh holding the peer's identity ----------------------
namespace {
struct HeapMgr : mesh::PacketManager {
  mesh::Packet *allocNew() override { return new mesh::Packet(); }
  void free(mesh::Packet *p) override { delete p; }
  void queueOutbound(mesh::Packet *, uint8_t, uint32_t) override {}
  mesh::Packet *getNextOutbound(uint32_t) override { return nullptr; }
  int getOutboundCount(uint32_t) const override { return 0; }
  int getOutboundTotal() const override { return 0; }
  int getFreeCount() const override { return 1; }
  mesh::Packet *getOutboundByIdx(int) override { return nullptr; }
  mesh::Packet *removeOutboundByIdx(int) override { return nullptr; }
  uint32_t getOutboundSchedule(int) const override { return 0; }
  uint8_t getOutboundPriority(int) const override { return 0xFF; }
  uint8_t peekNextOutboundPriority(uint32_t) const override { return 0xFF; }
};
struct FixedRtc : mesh::RTCClock {
  uint32_t t = 0;
  uint32_t getCurrentTime() override { return t; }
  void setCurrentTime(uint32_t v) override { t = v; }
};
struct PeerMesh : mesh::Mesh {
  PeerMesh(mesh::Radio &r, mesh::MillisecondClock &c, mesh::RNG &g, mesh::RTCClock &t,
           mesh::PacketManager &m, mesh::MeshTables &tb)
      : mesh::Mesh(r, c, g, t, m, tb) {}
};
}  // namespace

// Builds one packet as a peer node would (see mcx.h for `kind`). Returns the wire length (0 = the
// mesh refused to build it).
extern "C" int mcx_zc_peer_packet(const mcx_peer_req *rq, uint8_t *out) {
  Clock clock;
  ScriptRng rng;
  FixedRtc rtc;
  rtc.t = rq->rtc;
  Log log;
  uint32_t now = 0;
  log.now = &now;
  ScriptRadio radio;
  radio.now = &now;
  radio.log = &log;
  HeapMgr mgr;
  SimpleMeshTables tables;
  PeerMesh pm(radio, clock, rng, rtc, mgr, tables);
  pm.self_id.readFrom(rq->peer_prv_pub, 96);
  mesh::Identity dest(rq->dest_pub);
  mesh::Packet *p = nullptr;
  switch (rq->kind) {
    case MCX_PEER_ADVERT:
      p = pm.createAdvert(pm.self_id, rq->data, (size_t)rq->len);
      break;
    case MCX_PEER_DATAGRAM: {
      uint8_t secret[PUB_KEY_SIZE];
      pm.self_id.calcSharedSecret(secret, rq->dest_pub);
      p = pm.createDatagram(rq->type, dest, secret, rq->data, (size_t)rq->len);
      break;
    }
    case MCX_PEER_GROUP: {
      mesh::GroupChannel ch;
      memset(&ch, 0, sizeof ch);
      memcpy(ch.secret, rq->channel_secret, 16);
      mesh::Utils::sha256(ch.hash, sizeof(ch.hash), ch.secret, 16);
      p = pm.createGroupDatagram(rq->type, ch, rq->data, (size_t)rq->len);
      break;
    }
    case MCX_PEER_PATH: {
      uint8_t secret[PUB_KEY_SIZE];
      pm.self_id.calcSharedSecret(secret, rq->dest_pub);
      p = pm.createPathReturn(dest, secret, rq->path, rq->path_len, rq->type, rq->data, (size_t)rq->len);
      break;
    }
    case MCX_PEER_ACK:
      p = pm.createAck(rq->ack);
      break;
    case MCX_PEER_TRACE:
      p = pm.createTrace(rq->ack, 0, 0);
      break;
    case MCX_PEER_RAW:
      p = pm.createRawData(rq->data, (size_t)rq->len);
      break;
    case MCX_PEER_CONTROL:
      p = pm.createControlData(rq->data, (size_t)rq->len);
      break;
  }
  if (!p) return 0;
  // Route: 0 flood with `path_len` hops of 1-byte hashes already taken, 1 direct (zero hop).
  if (rq->route == 0) {
    p->header = (p->header & ~PH_ROUTE_MASK) | ROUTE_TYPE_FLOOD;
    p->path_len = 0;
    for (int i = 0; i < rq->flood_hops && i < 63; i++) p->path[i] = (uint8_t)(0x10 + i);
    p->path_len = (uint8_t)rq->flood_hops;
  } else {
    p->header = (p->header & ~PH_ROUTE_MASK) | ROUTE_TYPE_DIRECT;
    p->path_len = 0;
  }
  int n = p->writeTo(out);
  mgr.free(p);
  return n;
}

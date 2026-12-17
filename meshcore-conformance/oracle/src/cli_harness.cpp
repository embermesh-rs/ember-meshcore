// ZephCore repeater CLI oracle. Compiled once, ZephCore only.
//
// Real code: helpers/CommonCLI.cpp (unmodified), and these RepeaterMesh members, whose text build.rs
// extracts from app/RepeaterMesh.cpp into zc_cli_repeater.inc: NeighbourInfo, simple_sort,
// handleCommand, handleRegionLoadLine, startRegionsLoad, onDefaultRegionChanged,
// formatNeighborsReply, removeNeighbor. StatsFormatHelper.h is used as is.
//
// Harness (not ZephCore code): the `RepeaterMesh` shell below holding the members those functions
// use, a fixed board / RTC / radio / packet-manager model, and host stubs for the Zephyr, GPS, LED
// and UI functions CommonCLI calls (oracle/cshim). Features outside the repeater CLI's scope are configured as
// compiled out: no display, no Wi-Fi/BLE OTA, no mem/power/loop-wake stats, no MeshTimeSync, no GPS
// module (SensorManager without GPS), adaptive CAD at the base Radio defaults.
//
// The fixture values are listed in vectors/README.md (cli.json) and mirrored by
// em-conformance/tests/p3_cli.rs (embermesh repository).
#include <string>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <CommonCLI.h>
#include <StatsFormatHelper.h>
#include <PrefsJson.h>
#include <Serial.h>
#include <TxtDataHelpers.h>
#include <led_gate.h>
#include <buzzer_gate.h>
#include <adapters/gps/ZephyrGPSManager.h>
#include <helpers/ui/ui_task.h>
#include <helpers/MeshTimeSync.h>
#include <helpers/FwdFilter.h>
#include <adapters/board/ZephyrBoard.h>
#include "mcx.h"

#define FIRMWARE_VERSION "1.18.2-zephcore"
#define FIRMWARE_BUILD_DATE "2026 Nov 24"
#define FIRMWARE_ROLE "repeater"
#define MAX_NEIGHBOURS 50
#define LAZY_CONTACTS_WRITE_DELAY 5000

// ---- recorded side effects -------------------------------------------------------------------
static std::string g_console;
static std::string g_effects;
static int64_t g_uptime_ms = 0;
static void effect(const char *what) {
  if (!g_effects.empty()) g_effects += ",";
  g_effects += what;
}

ConsoleSerial Serial;
size_t ConsoleSerial::write(const uint8_t *b, size_t n) {
  g_console.append((const char *)b, n);
  return n;
}

// ---- Zephyr / platform stubs ----------------------------------------------------------------
extern "C" int64_t k_uptime_get(void) { return g_uptime_ms; }
extern "C" uint32_t k_uptime_get_32(void) { return (uint32_t)g_uptime_ms; }
extern "C" int32_t k_msleep(int32_t ms) {
  (void)ms;
  return 0;
}
extern "C" void mcx_k_work_record(const char *what, struct k_work_delayable *dw, k_timeout_t t) {
  (void)dw;
  char b[64];
  snprintf(b, sizeof b, "work_%s(%lld)", what, (long long)t.ticks);
  effect(b);
}
static uint32_t g_gps_poll = CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC;
extern "C" bool gps_is_enabled(void) { return false; }
extern "C" void gps_request_fresh_fix(void) { effect("gps_fresh_fix"); }
extern "C" void gps_set_diag(bool on) { effect(on ? "gps_diag_on" : "gps_diag_off"); }
extern "C" void gps_get_diag_report(char *buf, size_t len) { snprintf(buf, len, "never run"); }
extern "C" void gps_format_diagnostics(char *out, size_t n) { snprintf(out, n, "off"); }
extern "C" void gps_set_standby_max_sec(uint32_t s) { (void)s; effect("gps_standby"); }
extern "C" void gps_set_poll_interval_sec(uint32_t s) {
  g_gps_poll = s;
  effect("gps_poll");
}
extern "C" uint32_t gps_get_poll_interval_sec(void) { return g_gps_poll; }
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
extern "C" void zephcore_leds_set_disabled(bool d) { effect(d ? "leds_off" : "leds_on"); }
extern "C" void zephcore_leds_set_radio_mode(uint8_t m) { (void)m; effect("leds_radio"); }
extern "C" void zephcore_leds_set_hb_mode(uint8_t m) { (void)m; effect("leds_hb"); }
extern "C" void zephcore_led_set_brightness_pct(uint8_t p) { (void)p; effect("led_brightness"); }
static bool g_input_flipped = false;
// Board/radio state the CLI reads (defaults = the original fixture: restarts 0, shutdown None, no cad.stats).
static uint32_t g_dc_restarts = 0;
static uint8_t g_shutdown_reason = 0;
// What the board's getBootloaderVersion returns (ok = false: it returns false). The default is the
// harness's long-standing "UF2 Bootloader 0.9.2"; a session sets it with mcx_zc_cli_ext.
static std::string g_bootloader_ver = "UF2 Bootloader 0.9.2";
static bool g_bootloader_ok = true;
static std::string g_cad_text;  // empty: formatCadStatus returns 0 ("not available")

void zephcore_input_set_flipped(bool f) { g_input_flipped = f; }
bool zephcore_input_is_flipped(void) { return g_input_flipped; }
void ui_set_buzzer_mode(uint8_t m) { (void)m; }
extern "C" uint8_t zephcore_buzzer_mode_from_prefs(uint8_t b) { return b; }
extern "C" uint8_t zephcore_buzzer_prefs_from_mode(uint8_t m) { return m; }
extern "C" const char *zephcore_buzzer_mode_name(uint8_t m) { return m ? "quiet" : "on"; }
extern "C" void zephcore_buzzer_set_mode(uint8_t m, bool d) {
  (void)m;
  (void)d;
}
extern "C" bool zephcore_buzzer_has_vibrate(void) { return false; }
void MeshTimeSync::noteManualSync(uint32_t) { abort(); }  // getMeshTimeSync() is nullptr
int MeshTimeSync::formatStatus(char *, size_t, uint32_t, uint32_t, bool) const { abort(); }
void mesh::ZephyrBoard::rebootToBootloader() { abort(); }  // the reboot work never runs

// ---- board, clock, radio, packet manager ------------------------------------------------------
namespace {
struct McxBoard : public mesh::MainBoard {
  float adc_mult = 0.0f;
  uint16_t getBattMilliVolts() override { return 3987; }
  bool setAdcMultiplier(float m) override {
    adc_mult = m;
    return true;
  }
  float getAdcMultiplier() const override { return adc_mult; }
  const char *getManufacturerName() const override { return "Seeed XIAO nRF52840"; }
  void reboot() override { effect("board_reboot"); }
  void powerOff() override { effect("board_poweroff"); }
  uint8_t getStartupReason() const override { return 0; }
  bool getBootloaderVersion(char *v, size_t n) override {
    if (!g_bootloader_ok) return false;
    snprintf(v, n, "%s", g_bootloader_ver.c_str());
    return true;
  }
  bool isExternalPowered() override { return true; }
  bool hasUsbPowerDetect() const override { return true; }
  bool isUsbPowered() override { return true; }
  uint16_t getBootVoltage() override { return 4012; }
  uint32_t getResetReason() const override { return 1; }
  const char *getResetReasonString(uint32_t) override { return "Reset pin"; }
  uint8_t getShutdownReason() const override { return g_shutdown_reason; }
  // zephcore_shutdown_reason_str (adapters/board/zephyr_poweroff.c), same table.
  const char *getShutdownReasonString(uint8_t r) override {
    switch (r) {
      case 0x00: return "None";
      case 0x4C: return "Low Voltage";
      case 0x55: return "User Request";
    }
    return "Unknown";
  }
};

struct McxRtc : public mesh::RTCClock {
  uint32_t t = 1800000000u;
  uint32_t getCurrentTime() override { return t; }
  void setCurrentTime(uint32_t v) override { t = v; }
};

struct McxMs : public mesh::MillisecondClock {
  unsigned long getMillis() override { return (unsigned long)g_uptime_ms; }
};

struct McxRadio : public mesh::Radio {
  int recvRaw(uint8_t *, int) override { return 0; }
  uint32_t getEstAirtimeFor(int len) override { return 20 + (uint32_t)len; }
  float packetScore(float, int) override { return 0.5f; }
  bool startSendRaw(const uint8_t *, int) override { return false; }
  bool isSendComplete() override { return false; }
  void onSendFinished() override {}
  bool isInRecvMode() const override { return true; }
  int getNoiseFloor() const override { return -112; }
};

struct McxDriver {
  float getLastRSSI() const { return -97.0f; }
  float getLastSNR() const { return 6.25f; }
  uint32_t getPacketsRecv() const { return 1234; }
  uint32_t getPacketsSent() const { return 567; }
  uint32_t getPacketsRecvErrors() const { return 89; }
};

struct McxMgr : public mesh::PacketManager {
  mesh::Packet *allocNew() override { return nullptr; }
  void free(mesh::Packet *) override {}
  void queueOutbound(mesh::Packet *, uint8_t, uint32_t) override {}
  mesh::Packet *getNextOutbound(uint32_t) override { return nullptr; }
  int getOutboundCount(uint32_t) const override { return 0; }
  int getOutboundTotal() const override { return 2; }
  int getFreeCount() const override { return 30; }
  mesh::Packet *getOutboundByIdx(int) override { return nullptr; }
  mesh::Packet *removeOutboundByIdx(int) override { return nullptr; }
  uint32_t getOutboundSchedule(int) const override { return 0; }
  uint8_t peekNextOutboundPriority(uint32_t) const override { return 0xFF; }
};
}  // namespace

// ---- the RepeaterMesh shell ---------------------------------------------------------------------
#include "zc_cli_repeater_types.inc"  // NeighbourInfo, simple_sort (extracted)

class RepeaterMesh : public CommonCLICallbacks {
 public:
  McxBoard board;
  McxRtc rtc;
  McxMs ms;
  McxRadio radio;
  McxDriver driver;
  McxMgr mgr;
  SensorManager sensors;
  TransportKeyStore key_store;
  RegionMap region_map{key_store};
  RegionMap temp_map{key_store};
  RegionEntry *load_stack[8];
  TransportKey default_scope;
  ClientACL acl;
  NodePrefs _prefs;
  mesh::LocalIdentity self_id;
  CommonCLI _cli;
  bool region_load_active = false;
  uint32_t dirty_contacts_expiry = 0;
  NeighbourInfo neighbours[MAX_NEIGHBOURS];
  uint32_t total_air_ms = 61500, rx_air_ms = 254300;
  uint32_t n_sent_flood = 11, n_sent_direct = 22, n_recv_flood = 333, n_recv_direct = 44;
  uint16_t _err_flags = 0;
  // ZephCore 1.18.3 members the extracted code reads: the flood filter (real, helpers/FwdFilter),
  // the forwarder side tag and the boot replay floor.
  FwdFilter _filter;
  bool _tag_neighbour_side = false;
  uint32_t _replay_floor = 0;
  void saveFilter() { effect("save_filter"); }
  static uint16_t filterNow();  // ZephCore 1.19.1: defined from app/RepeaterMesh.cpp (build.rs)

  RepeaterMesh()
      : _cli(board, rtc, sensors, &region_map, &acl, &_prefs, this) {
    memset(load_stack, 0, sizeof load_stack);
    memset(default_scope.key, 0, sizeof default_scope.key);
    for (auto &n : neighbours) n.clear();
    initNodePrefs(&_prefs);
    strcpy(_prefs.node_name, "Repeater");
    _prefs.advert_loc_policy = ADVERT_LOC_PREFS;
    _prefs.loop_detect = LOOP_DETECT_MODERATE;
    _prefs.gps_interval = CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC;
    _prefs.gps_enabled = 1;
    _prefs.gps_enabled_set = 1;
  }

  mesh::RTCClock *getRTCClock() { return &rtc; }
  uint32_t futureMillis(int ms_from_now) { return (uint32_t)g_uptime_ms + ms_from_now; }
  void sendNodeDiscoverReq() { effect("discover_req"); }

  // CommonCLICallbacks: recorded or fixed (RepeaterMesh's own implementations need the radio
  // driver, data store and scheduler, which the oracle does not model).
  void savePrefs() override { effect("save_prefs"); }
  const char *getFirmwareVer() override { return FIRMWARE_VERSION; }
  const char *getBuildDate() override { return FIRMWARE_BUILD_DATE; }
  const char *getRole() override { return FIRMWARE_ROLE; }
  bool formatFileSystem() override {
    effect("format_fs");
    return true;
  }
  void sendSelfAdvertisement(int delay, bool flood) override {
    char b[48];
    snprintf(b, sizeof b, "advert(%d,%s)", delay, flood ? "flood" : "zero_hop");
    effect(b);
  }
  void updateAdvertTimer() override { effect("advert_timer"); }
  void updateFloodAdvertTimer() override { effect("flood_advert_timer"); }
  void setLoggingOn(bool e) override { effect(e ? "log_on" : "log_off"); }
  void eraseLogFile() override { effect("log_erase"); }
  void dumpLogFile() override { effect("log_dump"); }
  void setTxPower(int8_t p) override {
    char b[32];
    snprintf(b, sizeof b, "tx_power(%d)", p);
    effect(b);
  }
  bool setRxBoostedGain(bool) override { return true; }     // SX1262
  bool setFemRxGain(bool) override { return true; }         // no FEM wired: true, no-op
  bool configSideDetectors(const uint8_t *, uint8_t) override { return false; }  // not LR2021
  void formatNeighborsReply(char *reply) override;
  void removeNeighbor(const uint8_t *pubkey, int key_len) override;
  void formatStatsReply(char *reply) override {
    StatsFormatHelper::formatCoreStats(reply, board, ms, _err_flags, &mgr);
  }
  void formatRadioStatsReply(char *reply) override {
    StatsFormatHelper::formatRadioStats(reply, &radio, driver, total_air_ms, rx_air_ms);
  }
  void formatPacketStatsReply(char *reply) override {
    StatsFormatHelper::formatPacketStats(reply, driver, n_sent_flood, n_sent_direct, n_recv_flood,
                                         n_recv_direct);
  }
  mesh::LocalIdentity &getSelfId() override { return self_id; }
  void saveIdentity(const mesh::LocalIdentity &) override { effect("save_identity"); }
  void clearStats() override { effect("clear_stats"); }
  void applyTempRadioParams(float f, float bw, uint8_t sf, uint8_t cr, int mins) override {
    char b[96];
    snprintf(b, sizeof b, "temp_radio(%.3f,%.1f,%u,%u,%d)", (double)f, (double)bw, sf, cr, mins);
    effect(b);
  }
  void startRegionsLoad() override;
  bool saveRegions() override {
    effect("save_regions");
    return true;
  }
  void onDefaultRegionChanged(const RegionEntry *r) override;
  void freezeRadioParams(float, float, uint8_t, uint8_t) override { effect("freeze_radio"); }
  uint32_t getDutyCycleTimeoutRestarts() const override { return g_dc_restarts; }
  int formatCadStatus(char *buf, int cap) override {
    if (g_cad_text.empty()) return 0;
    return snprintf(buf, cap, "%s", g_cad_text.c_str());  // the radio's own snprintf contract
  }
  float getContentionEstimate() const override { return 0.0f; }
  uint32_t getDefaultGpsIntervalSec() const override { return CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC; }

  void handleCommand(uint32_t sender_timestamp, char *command, char *reply);
  void handleRegionLoadLine(uint32_t sender_timestamp, char *command, char *reply);
};

#include "zc_cli_repeater_fns.inc"  // RepeaterMesh:: members (extracted)

// ---- entry point --------------------------------------------------------------------------------
namespace {
void hex_append(std::string &s, const uint8_t *b, size_t n) {
  static const char *d = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    s.push_back(d[b[i] >> 4]);
    s.push_back(d[b[i] & 15]);
  }
}
struct MemOut : public Stream {
  std::string data;
  size_t write(uint8_t c) override {
    data.push_back((char)c);
    return 1;
  }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
};
}  // namespace

// Runs one session: a fresh repeater, then each command in order with its sender timestamp (0 =
// local console). Neighbours: `nb` entries of (pub[32], advert_ts u32 LE, heard_ts u32 LE, snr i8).
// Output: one JSON object per command and line: {"reply","console","effects","prefs"} (hex
// strings except effects). Returns the length (written to out when it fits).
extern "C" size_t mcx_zc_cli_session(const uint8_t self_prv_pub[96], const uint8_t *neighbours, int nb,
                                     int64_t uptime_ms, const char *const *cmds, const uint32_t *sender_ts,
                                     int n, char *out, size_t cap) {
  g_uptime_ms = uptime_ms;
  g_gps_poll = CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC;
  g_input_flipped = false;
  RepeaterMesh *m = new RepeaterMesh();
  m->self_id.readFrom(self_prv_pub, 96);
  for (int i = 0; i < nb && i < MAX_NEIGHBOURS; i++) {
    const uint8_t *e = neighbours + i * 41;
    memcpy(m->neighbours[i].id.pub_key, e, 32);
    memcpy(&m->neighbours[i].advert_timestamp, e + 32, 4);
    memcpy(&m->neighbours[i].heard_timestamp, e + 36, 4);
    m->neighbours[i].snr = (int8_t)e[40];
  }
  std::string s;
  for (int i = 0; i < n; i++) {
    g_console.clear();
    g_effects.clear();
    char cmd[512];
    strncpy(cmd, cmds[i], sizeof cmd - 1);
    cmd[sizeof cmd - 1] = 0;
    uint8_t temp[5 + CLI_REMOTE_REPLY_SIZE + 64];
    char local[CLI_REPLY_SIZE + 64];
    memset(temp, 0, sizeof temp);
    memset(local, 0, sizeof local);
    char *reply = sender_ts[i] ? (char *)&temp[5] : local;
    m->handleCommand(sender_ts[i], cmd, reply);
    MemOut prefs;
    serverPrefsToJson(m->_prefs, prefs);
    s += "{\"reply\":\"";
    hex_append(s, (const uint8_t *)reply, strlen(reply));
    s += "\",\"console\":\"";
    hex_append(s, (const uint8_t *)g_console.data(), g_console.size());
    s += "\",\"effects\":\"" + g_effects + "\",\"prefs\":\"";
    hex_append(s, (const uint8_t *)prefs.data.data(), prefs.data.size());
    s += "\"}\n";
  }
  delete m;
  if (s.size() <= cap) memcpy(out, s.data(), s.size());
  return s.size();
}

// Sets the board/radio state of the sessions that follow (restarts, shutdown code, cad.stats text;
// NULL/"" = unavailable) and what getBootloaderVersion returns (NULL = it returns false).
// `mcx_zc_cli_ext(0, 0, NULL, "UF2 Bootloader 0.9.2")` restores the defaults.
extern "C" void mcx_zc_cli_ext(uint32_t dc_restarts, uint8_t shutdown_reason, const char *cad_text,
                               const char *bootloader) {
  g_bootloader_ok = bootloader != nullptr;
  g_bootloader_ver = bootloader ? bootloader : "";
  g_dc_restarts = dc_restarts;
  g_shutdown_reason = shutdown_reason;
  g_cad_text = cad_text ? cad_text : "";
}

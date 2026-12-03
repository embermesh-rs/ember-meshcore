// ZephCore observer oracle. Compiled once, ZephCore only, as library mcx_zc_obs.
//
// Real code (compiled unmodified): helpers/MeshcoreJson.h (packet and status JSON builders),
// adapters/mqtt/uplink_creds.h (struct ObserverCreds, observer_creds_init), app/observer_creds.cpp
// (load and save), app/ObserverMesh.cpp (begin, handleCLI, enqueuePacket, publishStatus, publishSelfAdvert,
// timesync hooks), helpers/MeshTimeSync.cpp, on the ZephCore Dispatcher/Packet/Identity/Utils already in mcx_zc.
//
// Extracted from app/main_observer.cpp by build.rs (function text, not retyped; build.rs fails if it
// disappears): cli_print, cli_println, print_banner, cli_system_command, process_cli_rx and the three buffer
// size macros. Their Zephyr surroundings are stubbed below.
//
// Harness (not ZephCore code):
//   * the UART, ring buffer, k_work, `usb_dev`, the WiFi station and the MQTT publisher are stubs; the
//     publisher stub records mqtt_publisher_commit() messages, with the same payload clamp as
//     adapters/mqtt/ZephyrMQTTPublisher.c:491-511 (staging buffer 1024 bytes, PUB_PAYLOAD_MAX);
//   * an in-memory RepeaterDataStore (the header's interface; identity kept, prefs saves counted);
//   * the in-memory fs of oshim/zephyr/fs/fs.h under observer_creds.cpp;
//   * the part of main() that names an unnamed node ("Observer-%.8s", main_observer.cpp:412-419) is
//     TRANSCRIBED in MCX_OBS_GET_DEFAULT_NAME (it is inline in main());
//   * board name "XIAO ESP32S3", version "1.18.2-zephcore (2026 Nov 24)" (build defines, build.rs).
#include <map>
#include <new>
#include <string>
#include <vector>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <ObserverMesh.h>
#include <ZephyrMQTTPublisher.h>
#include <zephyr/kernel.h>
#include <adapters/rng/ZephyrRNG.h>
#include <helpers/MeshcoreJson.h>
#include <mesh/Utils.h>
#include <zephyr/fs/fs.h>
#include MCX_ZC_POOL_CPP
#include "mcx.h"
#include "script_env.hpp"
#include "script_radio.hpp"

// ---- k_uptime_get / k_work (cshim declares them) -------------------------------------------------
static int64_t g_now = 0;
extern "C" int64_t k_uptime_get(void) { return g_now; }
extern "C" uint32_t k_uptime_get_32(void) { return (uint32_t)g_now; }
extern "C" int32_t k_msleep(int32_t) { return 0; }
static uint32_t g_work_scheduled = 0;
extern "C" void mcx_k_work_record(const char *what, struct k_work_delayable *, k_timeout_t) {
  if (strcmp(what, "schedule") == 0) g_work_scheduled++;
}

// ---- counters ----------------------------------------------------------------------------------
static uint32_t g_prefs_saves, g_creds_saves, g_wifi_reconnects, g_mqtt_reconnects, g_reconfigures,
    g_fs_format, g_load_prefs;
extern "C" void mcx_zco_reconfigure(void) { g_reconfigures++; }

// ---- WiFi station and MQTT publisher ---------------------------------------------------------------
static bool g_wifi_up = false, g_mqtt_up = false;
extern "C" bool zc_wifi_station_is_connected(void) { return g_wifi_up; }
extern "C" void zc_wifi_station_reconnect(void) { g_wifi_reconnects++; }
extern "C" const char *zc_wifi_station_ssid(void) { return ""; }

static char g_stage[1024];
static std::string g_published;
extern "C" char *mqtt_publisher_stage(size_t *size) {
  *size = sizeof(g_stage);
  return g_stage;
}
extern "C" void mqtt_publisher_commit(enum mqtt_pub_topic topic, int payload_len) {
  if (payload_len >= (int)sizeof(g_stage)) payload_len = (int)sizeof(g_stage) - 1;  // ZephyrMQTTPublisher.c:504
  g_published.push_back((char)topic);
  g_published.push_back((char)(payload_len & 0xff));
  g_published.push_back((char)((payload_len >> 8) & 0xff));
  g_published.append(g_stage, (size_t)payload_len);
}
extern "C" bool mqtt_publisher_is_connected(void) { return g_mqtt_up; }
extern "C" void mqtt_publisher_reconnect(void) { g_mqtt_reconnects++; }

// ---- Zephyr fs model (oshim/zephyr/fs/fs.h) --------------------------------------------------------
namespace {
std::map<std::string, std::vector<uint8_t>> g_fs;
struct Open {
  std::string path;
  size_t pos;
  int flags;
};
}  // namespace
extern "C" void fs_file_t_init(struct fs_file_t *f) { memset(f, 0, sizeof *f); }
extern "C" int fs_open(struct fs_file_t *f, const char *path, int flags) {
  auto it = g_fs.find(path);
  if (it == g_fs.end()) {
    if (!(flags & FS_O_CREATE)) return -2;
    it = g_fs.emplace(path, std::vector<uint8_t>()).first;
  }
  if (flags & FS_O_TRUNC) it->second.clear();
  f->file = new Open{path, 0, flags};
  return 0;
}
extern "C" ssize_t fs_read(struct fs_file_t *f, void *dst, size_t n) {
  Open *o = (Open *)f->file;
  std::vector<uint8_t> &v = g_fs[o->path];
  size_t avail = o->pos < v.size() ? v.size() - o->pos : 0;
  if (n > avail) n = avail;
  memcpy(dst, v.data() + o->pos, n);
  o->pos += n;
  return (ssize_t)n;
}
extern "C" ssize_t fs_write(struct fs_file_t *f, const void *src, size_t n) {
  Open *o = (Open *)f->file;
  std::vector<uint8_t> &v = g_fs[o->path];
  v.insert(v.end(), (const uint8_t *)src, (const uint8_t *)src + n);
  o->pos += n;
  return (ssize_t)n;
}
extern "C" int fs_sync(struct fs_file_t *) { return 0; }
extern "C" int fs_close(struct fs_file_t *f) {
  delete (Open *)f->file;
  f->file = nullptr;
  return 0;
}
extern "C" int fs_stat(const char *path, struct fs_dirent *e) {
  auto it = g_fs.find(path);
  if (it == g_fs.end()) return -2;
  e->size = it->second.size();
  return 0;
}
extern "C" int fs_unlink(const char *path) { return g_fs.erase(path) ? 0 : -2; }
extern "C" int fs_rename(const char *from, const char *to) {
  auto it = g_fs.find(from);
  if (it == g_fs.end()) return -2;
  g_fs[to] = it->second;
  g_fs.erase(from);
  if (strcmp(to, "/lfs/repeater/obs_creds") == 0) g_creds_saves++;  // observer_creds_save's rename
  return 0;
}

// ---- in-memory RepeaterDataStore ---------------------------------------------------------------------
namespace {
struct StoreState {
  bool has_id = false;
  mesh::LocalIdentity id;
  bool prefs_present = false;
  NodePrefs prefs;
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
bool RepeaterDataStore::loadPrefs(NodePrefs &p) {
  g_load_prefs++;
  if (!g_store.prefs_present) return false;
  p = g_store.prefs;
  return true;
}
bool RepeaterDataStore::savePrefs(const NodePrefs &) {
  g_prefs_saves++;
  return true;
}
bool RepeaterDataStore::formatFileSystem() {
  g_fs_format++;
  return true;
}
bool RepeaterDataStore::hasRoleData() const { return true; }
const char *RepeaterDataStore::getBasePath() const { return BASE_PATH; }

// The RNG the first-boot identity path would use: the oracle always supplies an identity.
void mesh::ZephyrRNG::generateFirstBootIdentity(mesh::LocalIdentity &) { abort(); }

// ---- the console of main_observer.cpp (function text extracted by build.rs) --------------------------
#include "zc_obs_main_macros.inc"
struct device {
  int dummy;
};
struct ring_buf {
  std::string data;
  size_t pos = 0;
};
static std::string g_uart;
static struct device g_dev;
static const struct device *usb_dev = &g_dev;
static struct ring_buf usb_ring_buf;
static char cli_line[CLI_LINE_BUF_SIZE];
static char cli_reply[CLI_REPLY_SIZE];
static uint16_t cli_line_idx;
static mesh::ObserverMesh *s_mesh_ptr;
static struct ObserverCreds s_creds;
static RepeaterDataStore data_store;
static struct k_work_delayable cli_reboot_work;
static void uart_poll_out(const struct device *, unsigned char c) { g_uart.push_back((char)c); }
static uint32_t ring_buf_get(struct ring_buf *rb, uint8_t *dst, uint32_t n) {
  size_t avail = rb->data.size() - rb->pos;
  if (n > avail) n = (uint32_t)avail;
  memcpy(dst, rb->data.data() + rb->pos, n);
  rb->pos += n;
  return n;
}
// main_observer.cpp:243, the build without CONFIG_ZEPHCORE_PACKET_LOGGING.
static inline void cli_echo_resume(void) {}
#include "zc_obs_main_fns.inc"

// ---- the oracle -----------------------------------------------------------------------------------------
namespace {
struct ObsRadio : mcx_script::ScriptRadio {
  int nf = 0;
  uint32_t errs = 0;
  int getNoiseFloor() const override { return nf; }
  uint32_t getPacketsRecvErrors() const override { return errs; }
};
struct Rtc : mesh::RTCClock {
  uint32_t base = 0;
  uint32_t getCurrentTime() override { return base + (uint32_t)(g_now / 1000); }
  void setCurrentTime(uint32_t v) override { base = v - (uint32_t)(g_now / 1000); }  // RTC = base + now / 1000
};
struct H {
  uint32_t now = 0;
  mcx_script::Log log;
  mcx_script::Clock clock;
  Rtc rtc;
  ObsRadio radio;
  mesh::ObserverMesh *mesh = nullptr;
};
H *cur = nullptr;
}  // namespace

extern "C" {

int mcx_zc_obs_packet_json(const mcx_obs_packet *p, char *out, size_t cap) {
  struct MeshcorePacketJson pj = {p->origin,      p->origin_id, p->epoch,   p->raw_len, p->packet_type,
                                  p->route,       p->payload_len, p->raw_hex, p->snr,     p->rssi,
                                  p->score_x1000, p->hash_hex};
  return meshcore_build_packet_json(out, cap, &pj);
}

int mcx_zc_obs_status_json(const mcx_obs_status *s, char *out, size_t cap) {
  struct MeshcoreStatusJson sj = {s->status,       s->epoch,       s->origin,      s->origin_id,
                                  s->radio,        s->model,       s->firmware_version, s->battery_mv,
                                  s->uptime_secs,  s->debug_flags, s->queue_len,   s->noise_floor,
                                  s->tx_air_secs,  s->rx_air_secs, s->recv_errors, s->packets_recv,
                                  s->packets_sent, s->repeat != 0};
  return meshcore_build_status_json(out, cap, &sj);
}

void mcx_zc_obs_creds_layout(uint32_t *o) {
  o[0] = sizeof(struct ObserverCreds);
  o[1] = alignof(struct ObserverCreds);
  o[2] = offsetof(struct ObserverCreds, wifi_ssid);
  o[3] = offsetof(struct ObserverCreds, wifi_psk);
  o[4] = offsetof(struct ObserverCreds, mqtt_host);
  o[5] = offsetof(struct ObserverCreds, mqtt_port);
  o[6] = offsetof(struct ObserverCreds, mqtt_tls);
  o[7] = offsetof(struct ObserverCreds, mqtt_user);
  o[8] = offsetof(struct ObserverCreds, mqtt_password);
  o[9] = offsetof(struct ObserverCreds, mqtt_iata);
  o[10] = offsetof(struct ObserverCreds, _reserved);
  o[11] = offsetof(struct ObserverCreds, lat_e6);
  o[12] = offsetof(struct ObserverCreds, lon_e6);
}

void mcx_zc_obs_creds_default(uint8_t *out) {
  struct ObserverCreds c;
  memset(&c, 0, sizeof c);
  observer_creds_init(&c);
  memcpy(out, &c, sizeof c);
}

void mcx_zc_obs_creds_build(const char *ssid, const char *psk, const char *host, uint16_t port, uint8_t tls,
                            const char *user, const char *password, const char *iata, int32_t lat_e6,
                            int32_t lon_e6, uint8_t *out) {
  struct ObserverCreds c;
  memset(&c, 0, sizeof c);
  strncpy(c.wifi_ssid, ssid, sizeof(c.wifi_ssid) - 1);
  strncpy(c.wifi_psk, psk, sizeof(c.wifi_psk) - 1);
  strncpy(c.mqtt_host, host, sizeof(c.mqtt_host) - 1);
  c.mqtt_port = port;
  c.mqtt_tls = tls;
  strncpy(c.mqtt_user, user, sizeof(c.mqtt_user) - 1);
  strncpy(c.mqtt_password, password, sizeof(c.mqtt_password) - 1);
  strncpy(c.mqtt_iata, iata, sizeof(c.mqtt_iata) - 1);
  c.lat_e6 = lat_e6;
  c.lon_e6 = lon_e6;
  memcpy(out, &c, sizeof c);
}

int mcx_zc_obs_creds_load(int present, const uint8_t *file, size_t n, uint8_t *out) {
  g_fs.clear();
  if (present) g_fs["/lfs/repeater/obs_creds"] = std::vector<uint8_t>(file, file + n);
  struct ObserverCreds c;
  memset(&c, 0, sizeof c);
  observer_creds_init(&c);
  bool ok = observer_creds_load(&c, "/lfs/repeater");
  memcpy(out, &c, sizeof c);
  g_fs.clear();
  return ok;
}

long mcx_zc_obs_creds_save(const uint8_t *creds, uint8_t *file, size_t cap) {
  g_fs.clear();
  struct ObserverCreds c;
  memcpy(&c, creds, sizeof c);
  bool ok = observer_creds_save(&c, "/lfs/repeater");
  long r = -1;
  auto it = g_fs.find("/lfs/repeater/obs_creds");
  // The temp file must be gone (renamed), as the real call leaves it.
  if (ok && it != g_fs.end() && g_fs.size() == 1 && it->second.size() <= cap) {
    memcpy(file, it->second.data(), it->second.size());
    r = (long)it->second.size();
  }
  g_fs.clear();
  return r;
}

void *mcx_zc_obs_new(const mcx_obs_config *c) {
  if (cur) return nullptr;
  g_prefs_saves = g_creds_saves = g_wifi_reconnects = g_mqtt_reconnects = g_reconfigures = g_fs_format =
      g_load_prefs = g_work_scheduled = 0;
  g_published.clear();
  g_uart.clear();
  g_fs.clear();
  cli_line_idx = 0;
  memset(cli_line, 0, sizeof cli_line);
  g_now = c->t_start;
  g_wifi_up = c->wifi_up != 0;
  g_mqtt_up = c->mqtt_up != 0;
  g_store = StoreState();
  mesh::LocalIdentity id;
  id.readFrom(c->self_prv_pub, 96);
  g_store.id = id;
  g_store.has_id = true;
  if (c->prefs_present) {
    // The record loadPrefs() hands back: the observer defaults with the supplied fields on top.
    initNodePrefs(&g_store.prefs);
    memset(g_store.prefs.node_name, 0, sizeof g_store.prefs.node_name);
    strncpy(g_store.prefs.node_name, c->prefs_name, sizeof(g_store.prefs.node_name) - 1);
    g_store.prefs.freq = c->prefs_freq;
    g_store.prefs.bw = c->prefs_bw;
    g_store.prefs.sf = c->prefs_sf;
    g_store.prefs.cr = c->prefs_cr;
    g_store.prefs.tx_power_dbm = c->prefs_tx_power_dbm;
    g_store.prefs.meshtimesync = c->prefs_meshtimesync;
    g_store.prefs_present = true;
  }
  cur = new H();
  H &h = *cur;
  h.log.now = &h.now;
  h.clock.now = h.now = c->t_start;
  h.rtc.base = c->rtc_base;
  h.radio.now = &h.now;
  h.radio.log = &h.log;
  h.radio.nf = c->noise_floor;
  h.radio.errs = c->recv_errors;
  // main_observer.cpp:388-390 then the load; /lfs/repeater/obs_creds is the in-memory file.
  if (c->creds_present) g_fs["/lfs/repeater/obs_creds"] = std::vector<uint8_t>(c->creds, c->creds + 404);
  memset(&s_creds, 0, sizeof(s_creds));
  observer_creds_init(&s_creds);
  observer_creds_load(&s_creds, data_store.getBasePath());
  // Zeroed storage, as a firmware global in .bss.
  h.mesh = new (calloc(1, sizeof(mesh::ObserverMesh))) mesh::ObserverMesh(h.radio, h.clock, h.rtc);
  s_mesh_ptr = h.mesh;
  h.mesh->begin(&data_store, &s_creds);
  g_creds_saves = 0;  // saves counted from the first command
  g_prefs_saves = 0;
  g_published.clear();
  return cur;
}

void mcx_zc_obs_free(void *) {
  if (!cur) return;
  s_mesh_ptr = nullptr;
  delete cur;
  cur = nullptr;
  g_fs.clear();
}

void mcx_zc_obs_set(void *, int what, int64_t v) {
  H &h = *cur;
  switch (what) {
    case MCX_OBS_NOW: {
      g_now = v;
      h.now = h.clock.now = (uint32_t)v;
      break;
    }
    case MCX_OBS_WIFI: g_wifi_up = v != 0; break;
    case MCX_OBS_MQTT: g_mqtt_up = v != 0; break;
    case MCX_OBS_NOISE: h.radio.nf = (int)v; break;
    case MCX_OBS_RECV_ERRORS: h.radio.errs = (uint32_t)v; break;
  }
}

int mcx_zc_obs_cli(void *, const char *line, char *reply, size_t cap) {
  return cur->mesh->handleCLI(line, reply, (int)cap);
}

size_t mcx_zc_obs_console(void *, const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
  g_uart.clear();
  usb_ring_buf.data.assign((const char *)in, n);
  usb_ring_buf.pos = 0;
  process_cli_rx();
  size_t m = g_uart.size();
  if (m <= cap) memcpy(out, g_uart.data(), m);
  return m;
}

size_t mcx_zc_obs_banner(void *, uint8_t *out, size_t cap) {
  g_uart.clear();
  print_banner();
  size_t m = g_uart.size();
  if (m <= cap) memcpy(out, g_uart.data(), m);
  return m;
}

void mcx_zc_obs_rx(void *, const uint8_t *b, size_t n, float snr, float rssi, float score) {
  H &h = *cur;
  h.radio.rxq.push_back({std::vector<uint8_t>(b, b + n), snr, rssi, score});
  h.mesh->loop();
}

void mcx_zc_obs_publish_status(void *, const char *status) { cur->mesh->publishStatus(status); }
void mcx_zc_obs_publish_self_advert(void *) { cur->mesh->publishSelfAdvert(); }
void mcx_zc_obs_time_sync_tick(void *) { cur->mesh->timeSyncTick(); }

size_t mcx_zc_obs_published(void *, uint8_t *out, size_t cap) {
  size_t n = g_published.size();
  if (n <= cap) {
    memcpy(out, g_published.data(), n);
    g_published.clear();
  }
  return n;
}

size_t mcx_zc_obs_get(void *, int what, uint8_t *out, size_t cap) {
  H &h = *cur;
  std::string s;
  switch (what) {
    case MCX_OBS_GET_CREDS: s.assign((const char *)&s_creds, sizeof s_creds); break;
    case MCX_OBS_GET_PACKETS_TOPIC: s = h.mesh->getPacketsTopic(); break;
    case MCX_OBS_GET_STATUS_TOPIC: s = h.mesh->getStatusTopic(); break;
    case MCX_OBS_GET_PUBKEY_HEX: s = h.mesh->getPubkeyHex(); break;
    case MCX_OBS_GET_NODE_NAME: s = h.mesh->getNodePrefs()->node_name; break;
    case MCX_OBS_GET_PREFS: {
      NodePrefs *p = h.mesh->getNodePrefs();
      char b[160];
      snprintf(b, sizeof b, "freq=%.9g bw=%.9g sf=%u cr=%u tx=%d mts=%u", (double)p->freq, (double)p->bw,
               (unsigned)p->sf, (unsigned)p->cr, (int)p->tx_power_dbm, (unsigned)p->meshtimesync);
      s = b;
      break;
    }
    case MCX_OBS_GET_COUNTERS: {
      uint32_t c[8] = {g_prefs_saves, g_creds_saves,  g_wifi_reconnects, g_mqtt_reconnects,
                       g_reconfigures, g_work_scheduled, g_fs_format,      g_load_prefs};
      s.assign((const char *)c, sizeof c);
      break;
    }
    case MCX_OBS_GET_DEFAULT_NAME: {
      // main_observer.cpp:412-419, transcribed: the name given to an unnamed node.
      char name[32];
      snprintf(name, sizeof(name), "Observer-%.8s", h.mesh->getPubkeyHex());
      s = name;
      break;
    }
  }
  if (s.size() <= cap) memcpy(out, s.data(), s.size());
  return s.size();
}

}  // extern "C"

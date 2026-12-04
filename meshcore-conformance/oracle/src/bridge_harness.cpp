// Bridge oracle: upstream helpers/bridges/{BridgeBase,RS232Bridge,ESPNowBridge}.cpp, compiled
// UNMODIFIED (they are #included below, so that the WITH_* switches and ESP32 can be set for them
// alone), over scripted surroundings:
//   * the serial port is a HardwareSerial stand-in whose write() records the bytes and whose read()
//     serves a byte queue (bshim/HardwareSerial.h);
//   * esp_now_send records the frame, and the receive callback the bridge registers is called with a
//     frame (bshim/esp_now.h, defined here);
//   * the PacketManager hands out heap Packets, counts allocNew/free, and queueInbound records the
//     packet (re-serialised with writeTo) and its due time instead of queueing it.
// Every call builds a fresh bridge (an empty seen table). Output is JSON text, copied only when it
// fits `cap`; the length is always returned. Upstream only: ZephCore has no bridges.
#include <Arduino.h>
#include <Mesh.h>
#include <helpers/CommonCLI.h>
#include <helpers/SimpleMeshTables.h>

#include <string>
#include <vector>

#include "mcx.h"

// Switches the three upstream files test. ESP32 only selects RS232Bridge::begin()'s pin setup and is
// defined after every shared header is in (SimpleMeshTables changes under ESP32).
#define WITH_RS232_BRIDGE
#define WITH_ESPNOW_BRIDGE
#define WITH_RS232_BRIDGE_RX 1
#define WITH_RS232_BRIDGE_TX 2

#include <helpers/bridges/BridgeBase.h>
#include <helpers/bridges/ESPNowBridge.h>
#include <helpers/bridges/RS232Bridge.h>

namespace {
struct EspNowLog {
  esp_now_recv_cb_t recv = nullptr;
  std::vector<std::vector<uint8_t>> sent;
  std::vector<std::vector<uint8_t>> dests;
} g_now;
}  // namespace

extern "C++" {
esp_err_t esp_now_init(void) { return ESP_OK; }
esp_err_t esp_now_deinit(void) { return ESP_OK; }
esp_err_t esp_now_register_recv_cb(esp_now_recv_cb_t cb) {
  g_now.recv = cb;
  return ESP_OK;
}
esp_err_t esp_now_register_send_cb(esp_now_send_cb_t) { return ESP_OK; }
esp_err_t esp_now_add_peer(const esp_now_peer_info_t *) { return ESP_OK; }
esp_err_t esp_now_del_peer(const uint8_t *) { return ESP_OK; }
esp_err_t esp_now_send(const uint8_t *peer_addr, const uint8_t *data, size_t len) {
  g_now.dests.emplace_back(peer_addr, peer_addr + ESP_NOW_ETH_ALEN);
  g_now.sent.emplace_back(data, data + len);
  return ESP_OK;
}
}

// ---- the unmodified upstream sources ----
#include <helpers/bridges/BridgeBase.cpp>
#include <helpers/bridges/ESPNowBridge.cpp>
#define ESP32 1
#include <helpers/bridges/RS232Bridge.cpp>
#undef ESP32

McxWiFi WiFi;

namespace {
std::string hex(const uint8_t *b, size_t n) {
  static const char *d = "0123456789abcdef";
  std::string s;
  for (size_t i = 0; i < n; i++) {
    s += d[b[i] >> 4];
    s += d[b[i] & 15];
  }
  return s;
}

struct Delivered {
  uint32_t at;
  std::vector<uint8_t> raw;
};

struct Mgr : mesh::PacketManager {
  int allocs = 0, frees = 0;
  std::vector<Delivered> delivered;
  mesh::Packet *allocNew() override {
    allocs++;
    return new mesh::Packet();
  }
  void free(mesh::Packet *p) override {
    frees++;
    delete p;
  }
  void queueInbound(mesh::Packet *p, uint32_t at) override {
    uint8_t buf[256];
    uint8_t n = p->writeTo(buf);
    delivered.push_back({at, std::vector<uint8_t>(buf, buf + n)});
    delete p;  // the real manager keeps it until processed; the harness only records it
  }
  void queueOutbound(mesh::Packet *, uint8_t, uint32_t) override { abort(); }
  mesh::Packet *getNextOutbound(uint32_t) override { abort(); }
  int getOutboundCount(uint32_t) const override { return 0; }
  int getOutboundTotal() const override { return 0; }
  int getFreeCount() const override { return 0; }
  mesh::Packet *getOutboundByIdx(int) override { return nullptr; }
  mesh::Packet *removeOutboundByIdx(int) override { return nullptr; }
  mesh::Packet *getNextInbound(uint32_t) override { return nullptr; }
};

// A serial port that records writes and serves queued bytes.
struct Port : HardwareSerial {
  std::vector<std::vector<uint8_t>> writes;
  std::vector<uint8_t> in;
  size_t rd = 0;
  int available() override { return (int)(in.size() - rd); }
  int read() override { return rd < in.size() ? in[rd++] : -1; }
  int peek() override { return rd < in.size() ? in[rd] : -1; }
  size_t write(uint8_t b) override {
    writes.push_back({b});
    return 1;
  }
  size_t write(const uint8_t *b, size_t n) override {
    writes.emplace_back(b, b + n);
    return n;
  }
};

// Exposes BridgeBase's protected static.
struct Probe : BridgeBase {
  static uint16_t sum(const uint8_t *d, size_t n) { return fletcher16(d, n); }
};

void setup_prefs(NodePrefs &p, uint16_t delay, const char *secret) {
  p.bridge_enabled = 1;
  p.bridge_delay = delay;
  p.bridge_baud = 115200;
  p.bridge_channel = 1;
  memset(p.bridge_secret, 0, sizeof p.bridge_secret);
  if (secret) strncpy(p.bridge_secret, secret, sizeof p.bridge_secret - 1);
}

std::string hex_list(const std::vector<std::vector<uint8_t>> &v) {
  std::string s = "[";
  for (size_t i = 0; i < v.size(); i++) s += (i ? ",\"" : "\"") + hex(v[i].data(), v[i].size()) + "\"";
  return s + "]";
}

std::string delivered_json(const Mgr &m) {
  std::string s = "{\"allocs\":" + std::to_string(m.allocs) + ",\"frees\":" + std::to_string(m.frees) +
                  ",\"delivered\":[";
  for (size_t i = 0; i < m.delivered.size(); i++) {
    s += (i ? "," : "");
    s += "{\"at\":" + std::to_string(m.delivered[i].at) + ",\"raw\":\"" +
         hex(m.delivered[i].raw.data(), m.delivered[i].raw.size()) + "\"}";
  }
  return s + "]}";
}

size_t emit(const std::string &s, char *out, size_t cap) {
  if (out && s.size() < cap) memcpy(out, s.c_str(), s.size() + 1);
  return s.size();
}

// The packet `raw` parses to and whether it re-serialises to `raw`.
bool parse(const uint8_t *raw, size_t n, mesh::Packet &p, bool &canonical) {
  if (n > 255 || !p.readFrom(raw, (uint8_t)n)) return false;
  uint8_t buf[256];
  uint8_t w = p.writeTo(buf);
  canonical = w == n && memcmp(buf, raw, n) == 0;
  return true;
}
}  // namespace

extern "C" {
uint16_t mcx_up_bridge_fletcher(const uint8_t *d, size_t n) { return Probe::sum(d, n); }

size_t mcx_up_bridge_rs232_tx(const uint8_t *raw, size_t n, char *out, size_t cap) {
  mesh::Packet pkt;
  bool canon = false;
  if (!parse(raw, n, pkt, canon)) return emit("{\"parsed\":false}", out, cap);
  NodePrefs prefs;
  setup_prefs(prefs, 0, nullptr);
  Mgr mgr;
  Port port;
  RS232Bridge br(&prefs, port, &mgr, nullptr);
  br.begin();
  br.sendPacket(&pkt);
  br.sendPacket(&pkt);  // the seen table: the second send writes nothing
  return emit("{\"parsed\":true,\"canonical\":" + std::string(canon ? "true" : "false") +
                  ",\"writes\":" + hex_list(port.writes) + "}",
              out, cap);
}

size_t mcx_up_bridge_rs232_rx(const uint8_t *in, size_t n, uint32_t now, uint16_t delay, char *out,
                              size_t cap) {
  NodePrefs prefs;
  setup_prefs(prefs, delay, nullptr);
  Mgr mgr;
  Port port;
  port.in.assign(in, in + n);
  RS232Bridge br(&prefs, port, &mgr, nullptr);
  br.begin();
  mcx_arduino_millis = now;
  br.loop();
  return emit(delivered_json(mgr), out, cap);
}

size_t mcx_up_bridge_espnow_tx(const char *secret, const uint8_t *raw, size_t n, char *out, size_t cap) {
  mesh::Packet pkt;
  bool canon = false;
  if (!parse(raw, n, pkt, canon)) return emit("{\"parsed\":false}", out, cap);
  NodePrefs prefs;
  setup_prefs(prefs, 0, secret);
  Mgr mgr;
  ESPNowBridge br(&prefs, &mgr, nullptr);
  g_now = EspNowLog();
  br.begin();
  br.sendPacket(&pkt);
  br.sendPacket(&pkt);
  std::string s = "{\"parsed\":true,\"canonical\":" + std::string(canon ? "true" : "false") +
                  ",\"running\":" + (br.isRunning() ? "true" : "false") +
                  ",\"dests\":" + hex_list(g_now.dests) + ",\"sends\":" + hex_list(g_now.sent) + "}";
  return emit(s, out, cap);
}

size_t mcx_up_bridge_espnow_rx(const char *secret, const uint8_t *frame, size_t n, uint32_t now,
                               uint16_t delay, char *out, size_t cap) {
  NodePrefs prefs;
  setup_prefs(prefs, delay, secret);
  Mgr mgr;
  ESPNowBridge br(&prefs, &mgr, nullptr);
  g_now = EspNowLog();
  br.begin();
  mcx_arduino_millis = now;
  static const uint8_t mac[6] = {1, 2, 3, 4, 5, 6};
  g_now.recv(mac, frame, (int)n);
  return emit(delivered_json(mgr), out, cap);
}
}

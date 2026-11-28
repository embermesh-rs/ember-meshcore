// KISS modem oracle: the real KissModem class (upstream examples/kiss_modem/KissModem.cpp, or with -DMCX_ZC
// ZephCore app/KissModem.cpp) driven over a scripted serial stream, radio, board and clock. One live
// instance per oracle (the callbacks are plain function pointers).
#ifdef MCX_ZC
#include <KissModem.h>
#define MCX_FN(x) mcx_zc_##x
#else
#include <KissModem.h>
#define MCX_FN(x) mcx_up_##x
#endif
#include <cmath>
#include "mcx.h"
#include "script_env.hpp"
#include "script_radio.hpp"

#ifdef MCX_ZC
static uint32_t mcx_kiss_now;
extern "C" uint32_t k_uptime_get_32() { return mcx_kiss_now; }
extern "C" int64_t k_uptime_get() { return mcx_kiss_now; }
extern "C" int32_t k_msleep(int32_t ms) {
  mcx_kiss_now += (uint32_t)ms;
  return 0;
}
static void set_now(uint32_t t) { mcx_kiss_now = t; }
static uint32_t get_now() { return mcx_kiss_now; }
#else
uint32_t mcx_arduino_millis = 0;
static void set_now(uint32_t t) { mcx_arduino_millis = t; }
static uint32_t get_now() { return mcx_arduino_millis; }
#endif

namespace {
using mcx_script::Log;

struct Serial : Stream {
  std::deque<uint8_t> in;
  std::vector<uint8_t> out;
  int cap = 1024;
  int available() override { return (int)in.size(); }
  int read() override {
    if (in.empty()) return -1;
    int b = in.front();
    in.pop_front();
    return b;
  }
  int peek() override { return in.empty() ? -1 : in.front(); }
  size_t write(uint8_t b) override {
    out.push_back(b);
    return 1;
  }
  size_t write(const uint8_t *b, size_t n) override {
    out.insert(out.end(), b, b + n);
    return n;
  }
  int availableForWrite() override { return cap; }
};

struct Board : mesh::MainBoard {
  uint16_t mv = 0;
  float temp = NAN;
  Log *log = nullptr;
  uint16_t getBattMilliVolts() override { return mv; }
  float getMCUTemperature() override { return temp; }
  const char *getManufacturerName() const override { return "mcx-oracle"; }
  void reboot() override {
    log->begin("reboot");
    log->end();
  }
  uint8_t getStartupReason() const override { return 0; }
};

struct H;
H *cur = nullptr;

struct H {
  uint32_t now = 0;
  Log log;
  mcx_script::ScriptRng rng;
  mcx_script::ScriptRadio radio;
  Serial serial;
  Board board;
  SensorManager sensors;
  mesh::LocalIdentity id;
  KissModem modem;
  H(const mcx_kiss_config &c) : modem(serial, id, rng, radio, board, sensors) {
    log.now = &now;
    rng.bytes.assign(c.rng, c.rng + c.rng_len);
    radio.now = &now;
    radio.log = &log;
    radio.air_base = c.airtime_base_ms;
    radio.air_per_byte = c.airtime_per_byte_ms;
    board.mv = c.battery_mv;
    board.temp = c.mcu_temp_c;
    board.log = &log;
    serial.cap = c.write_cap;
    id.readFrom(c.self_prv_pub, 96);
  }
  void flush_out() {
    if (!serial.out.empty()) {
      log.begin("serial");
      log.h("bytes", serial.out.data(), serial.out.size());
      log.end();
      serial.out.clear();
    }
  }
};

void cb_set_radio(float freq, float bw, uint8_t sf, uint8_t cr) {
  uint32_t fb, bb;
  memcpy(&fb, &freq, 4);
  memcpy(&bb, &bw, 4);
  cur->log.begin("set_radio");
  cur->log.u("freq_bits", fb);
  cur->log.u("bw_bits", bb);
  cur->log.u("sf", sf);
  cur->log.u("cr", cr);
  cur->log.end();
}
void cb_set_tx_power(uint8_t p) {
  cur->log.begin("set_tx_power");
  cur->log.u("dbm", p);
  cur->log.end();
}
float cb_rssi() { return -97.5f; }
void cb_stats(uint32_t *rx, uint32_t *tx, uint32_t *err) {
  *rx = 0x01020304;
  *tx = 0x05060708;
  *err = 0x090A0B0C;
}
}  // namespace

extern "C" void *MCX_FN(kiss_new)(const mcx_kiss_config *c) {
  if (cur) return nullptr;
  set_now(0);
  cur = new H(*c);
  if (c->callbacks) {
    cur->modem.setRadioCallback(cb_set_radio);
    cur->modem.setTxPowerCallback(cb_set_tx_power);
    cur->modem.setGetCurrentRssiCallback(cb_rssi);
    cur->modem.setGetStatsCallback(cb_stats);
  }
  cur->modem.begin();
  return cur;
}
extern "C" void MCX_FN(kiss_free)(void *h) {
  delete static_cast<H *>(h);
  cur = nullptr;
}
extern "C" void MCX_FN(kiss_tick)(void *hp, uint32_t now) {
  H *h = static_cast<H *>(hp);
  h->now = now;
  set_now(now);
  h->radio.isr();
}
extern "C" void MCX_FN(kiss_input)(void *hp, const uint8_t *b, size_t n) {
  H *h = static_cast<H *>(hp);
  h->serial.in.insert(h->serial.in.end(), b, b + n);
}
extern "C" void MCX_FN(kiss_rx)(void *hp, int8_t snr, int8_t rssi, const uint8_t *b, size_t n) {
  H *h = static_cast<H *>(hp);
  h->modem.onPacketReceived(snr, rssi, b, (uint16_t)n);
  h->flush_out();
}
extern "C" void MCX_FN(kiss_radio)(void *hp, int what, int value) {
  H *h = static_cast<H *>(hp);
  switch (what) {
    case MCX_RADIO_BUSY: h->radio.busy = value != 0; break;
    case MCX_RADIO_REFUSE: h->radio.refuse = value; break;
    case MCX_RADIO_FAIL_NEXT: h->radio.fail_next = value; break;
    case MCX_RADIO_WRITE_CAP: h->serial.cap = value; break;
    default: break;
  }
}
extern "C" void MCX_FN(kiss_loop)(void *hp) {
  H *h = static_cast<H *>(hp);
  h->modem.loop();
  // KissModem::handleReboot calls delay(50), which advances the scripted clock: put it back.
  set_now(h->now);
  (void)get_now;
  h->flush_out();
}
extern "C" size_t MCX_FN(kiss_events)(void *hp, char *out, size_t cap) { return static_cast<H *>(hp)->log.take(out, cap); }

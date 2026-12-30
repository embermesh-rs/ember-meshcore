// Scripted clock, RNG, RTC and radio (mesh::Radio) shared by the mesh and KISS harnesses. Include after
// the oracle's Mesh/Dispatcher headers. The behaviour is specified in vectors/README.md (scenario.json).
#pragma once
#include "script_env.hpp"

namespace mcx_script {

struct Clock : mesh::MillisecondClock {
  uint32_t now = 0;
  unsigned long getMillis() override { return now; }
};

struct ScriptRng : mesh::RNG {
  std::vector<uint8_t> bytes;
  size_t pos = 0;
  bool exhausted = false;
  void random(uint8_t *dest, size_t sz) override {
    for (size_t i = 0; i < sz; i++) {
      if (pos < bytes.size()) dest[i] = bytes[pos++];
      else {
        exhausted = true;
        dest[i] = 0;
      }
    }
  }
};

struct Rtc : mesh::RTCClock {
  uint32_t base = 0;
  uint32_t *now = nullptr;
  uint32_t getCurrentTime() override { return base + *now / 1000; }
  void setCurrentTime(uint32_t) override {}
};

struct ScriptRadio : mesh::Radio {
  uint32_t *now = nullptr;
  Log *log = nullptr;
  uint32_t air_base = 0, air_per_byte = 0;
  std::deque<RxFrame> rxq;
  float last_snr = 0, last_rssi = 0, last_score = 0;
  bool busy = false;
  int refuse = 0, fail_next = 0;
  bool tx_active = false, tx_latched = false, tx_failing = false;
  uint32_t tx_end = 0;
  // ZephCore listen-before-talk model (scripted, default off): the LBT slot width the driver reports, and the
  // reception-end sequence number and stamp (a trace `rx_end` event moves both), and when that reception
  // began (0 = unknown, as after a CRC or header error; set only when the event gives it).
  uint32_t lbt_slot_ms = 0;
  uint32_t rx_end_seq = 0, rx_end_ms = 0, rx_start_ms = 0;

  uint32_t airtime(int len) const { return air_base + air_per_byte * (uint32_t)len; }
  // Runs at the start of every millisecond, before the trace events of that millisecond.
  void isr() {
    if (tx_active && (int32_t)(*now - tx_end) >= 0) {
      tx_active = false;
      if (!tx_failing) tx_latched = true;
    }
  }
  int recvRaw(uint8_t *bytes, int sz) override {
    if (rxq.empty()) return 0;
    RxFrame f = rxq.front();
    rxq.pop_front();
    int n = (int)f.bytes.size() < sz ? (int)f.bytes.size() : sz;
    memcpy(bytes, f.bytes.data(), (size_t)n);
    last_snr = f.snr;
    last_rssi = f.rssi;
    last_score = f.score;
    return n;
  }
  uint32_t getEstAirtimeFor(int len) override { return airtime(len); }
  float packetScore(float, int) override { return last_score; }
  // A transmit that starts: logged as `ev`, the airtime clock runs.
  bool beginTx(const char *ev, const uint8_t *b, int len) {
    log->begin(ev);
    log->h("bytes", b, (size_t)len);
    log->end();
    tx_active = true;
    tx_latched = false;
    tx_failing = fail_next > 0;
    if (fail_next > 0) fail_next--;
    tx_end = *now + airtime(len);
    return true;
  }
  bool startSendRaw(const uint8_t *b, int len) override {
    if (refuse > 0) {
      refuse--;
      log->begin("tx_refused");
      log->h("bytes", b, (size_t)len);
      log->end();
      return false;
    }
    return beginTx("tx", b, len);
  }
  bool isSendComplete() override {
    if (tx_latched) {
      tx_latched = false;
      return true;
    }
    return false;
  }
  void onSendFinished() override {
    tx_active = false;
    tx_latched = false;
  }
#ifdef MCX_ZC
  // ZephCore cad.ceiling: the same transmit without the driver's LBT CAD. The scripted `refuse` models that
  // CAD refusing, so it does not apply and is not consumed; the transmit is logged as `tx_nolbt`.
  bool startSendRawNoLbt(const uint8_t *b, int len) override { return beginTx("tx_nolbt", b, len); }
  uint32_t getLbtSlotMs() override { return lbt_slot_ms; }
  uint32_t getRxEndSeq() override { return rx_end_seq; }
  uint32_t getLastRxEndMillis() override { return rx_end_ms; }
  uint32_t getLastRxStartMillis() override { return rx_start_ms; }
  bool isTxActive() const override { return tx_active; }
  // ZephCore: called on CAD timeout. Like ZephCore's own host fixture (tests/support/dispatcher_fixture.h)
  // the recovery clears the RX-busy latch.
  void recoverRxState() override {
    log->begin("recover_rx");
    log->end();
    busy = false;
  }
#endif
  bool isInRecvMode() const override { return !tx_active; }
  bool isReceiving() override { return busy; }
  float getLastRSSI() const override { return last_rssi; }
  float getLastSNR() const override { return last_snr; }
};

}  // namespace mcx_script

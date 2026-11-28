// Upstream companion serial framing oracle: helpers/ArduinoSerialInterface.cpp over a scripted Stream.
#include <helpers/ArduinoSerialInterface.h>
#include <deque>
#include "mcx.h"
#include "script_env.hpp"

namespace {
struct Ser : Stream {
  std::deque<uint8_t> in;
  std::vector<uint8_t> out;
  int available() override { return (int)in.size(); }
  int read() override {
    if (in.empty()) return -1;
    int b = in.front();
    in.pop_front();
    return b;
  }
  size_t write(uint8_t b) override {
    out.push_back(b);
    return 1;
  }
};
struct FH {
  uint32_t now = 0;
  mcx_script::Log log;
  Ser ser;
  ArduinoSerialInterface iface;
  FH() {
    log.now = &now;
    iface.begin(ser);
    iface.enable();
  }
};
}  // namespace

extern "C" void *mcx_up_frame_new(void) { return new FH(); }
extern "C" void mcx_up_frame_free(void *h) { delete static_cast<FH *>(h); }
extern "C" void mcx_up_frame_feed(void *hp, const uint8_t *b, size_t n, uint32_t now) {
  FH *h = static_cast<FH *>(hp);
  h->now = now;
  h->ser.in.insert(h->ser.in.end(), b, b + n);
  for (;;) {
    uint8_t dest[MAX_FRAME_SIZE];
    size_t len = h->iface.checkRecvFrame(dest);
    if (len == 0) break;
    h->log.begin("frame");
    h->log.h("bytes", dest, len);
    h->log.end();
  }
}
extern "C" size_t mcx_up_frame_events(void *h, char *out, size_t cap) { return static_cast<FH *>(h)->log.take(out, cap); }
extern "C" size_t mcx_up_frame_encode(const uint8_t *src, size_t len, uint8_t *out, size_t out_cap, size_t *written) {
  FH h;
  size_t r = h.iface.writeFrame(src, len);
  size_t n = h.ser.out.size();
  memcpy(out, h.ser.out.data(), n < out_cap ? n : out_cap);
  *written = n;
  return r;
}

// Scripted environment shared by the mesh and KISS harnesses (compiled once per oracle, inside its
// namespace rename): a millisecond clock, an RNG that replays a byte string, an RTC derived from the
// clock, a radio driven by the trace, and a JSON-lines event log. The model is specified in
// vectors/README.md ("scenario.json"); keep the two in step.
#pragma once
#include <deque>
#include <stdint.h>
#include <stdio.h>
#include <string>
#include <vector>

namespace mcx_script {

inline void hex_append(std::string &s, const uint8_t *b, size_t n) {
  static const char *d = "0123456789abcdef";
  for (size_t i = 0; i < n; i++) {
    s.push_back(d[b[i] >> 4]);
    s.push_back(d[b[i] & 15]);
  }
}

// One JSON object per line: {"t":<ms>,"ev":"<name>",...}
struct Log {
  std::string buf;
  uint32_t *now = nullptr;
  std::string *cur = nullptr;
  void begin(const char *ev) {
    char tmp[64];
    snprintf(tmp, sizeof tmp, "{\"t\":%u,\"ev\":\"%s\"", (unsigned)*now, ev);
    buf += tmp;
  }
  void u(const char *k, uint64_t v) {
    char tmp[64];
    snprintf(tmp, sizeof tmp, ",\"%s\":%llu", k, (unsigned long long)v);
    buf += tmp;
  }
  void i(const char *k, int64_t v) {
    char tmp[64];
    snprintf(tmp, sizeof tmp, ",\"%s\":%lld", k, (long long)v);
    buf += tmp;
  }
  void b(const char *k, bool v) {
    buf += ",\"";
    buf += k;
    buf += v ? "\":true" : "\":false";
  }
  void h(const char *k, const uint8_t *d, size_t n) {
    buf += ",\"";
    buf += k;
    buf += "\":\"";
    hex_append(buf, d, n);
    buf += "\"";
  }
  void end() { buf += "}\n"; }
  size_t take(char *out, size_t cap) {
    size_t n = buf.size();
    if (n <= cap) {
      memcpy(out, buf.data(), n);
      buf.clear();
    }
    return n;
  }
};

struct RxFrame {
  std::vector<uint8_t> bytes;
  float snr, rssi, score;
};

}  // namespace mcx_script

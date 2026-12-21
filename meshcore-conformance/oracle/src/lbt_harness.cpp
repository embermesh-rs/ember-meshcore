// ZephCore listen-before-talk slot model, compiled for the `lbt` vector suite. ZephCore only.
//
// Real code: include/mesh/LbtBackoff.h (lbtBackoffSlots, lbtBackoffDelayMs), compiled in place; it has no
// Zephyr dependency. build.rs also extracts the text of Dispatcher::formatLbtStatus from src/Dispatcher.cpp
// into zc_lbt_status.inc (it is not retyped: the build fails if it disappears), which is compiled below
// against a minimal stand-in for the class members it reads.
//
// Harness (not ZephCore code): the stand-in `Dispatcher` (the clock and the four LBT counters the function
// reads) and `Radio` (formatLbtCounters writes a scripted text with the same snprintf contract as
// LoRaRadio::formatLbtCounters, which returns the untruncated length; 0 = no counters).
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <mesh/LbtBackoff.h>
#include "mcx.h"

namespace mesh {
struct MillisecondClock {
  uint32_t now = 0;
  unsigned long getMillis() const { return now; }
};
struct Radio {
  const char *counters = nullptr;
  int formatLbtCounters(char *buf, int cap) {
    if (!counters) return 0;
    return snprintf(buf, (size_t)cap, "%s", counters);
  }
};
class Dispatcher {
 public:
  MillisecondClock *_ms = nullptr;
  Radio *_radio = nullptr;
  uint32_t lbt_busy_start = 0;
  uint32_t lbt_streak_max = 0;
  uint32_t lbt_forced = 0;
  uint8_t lbt_refusals = 0;
  int formatLbtStatus(char *buf, int cap);
};
#include "zc_lbt_status.inc"
}  // namespace mesh

extern "C" uint32_t mcx_zc_lbt_slots(float est) { return mesh::lbtBackoffSlots(est); }

extern "C" uint32_t mcx_zc_lbt_delay_ms(uint32_t window_ms, uint32_t slot_ms, uint32_t rnd) {
  return mesh::lbtBackoffDelayMs(window_ms, slot_ms, rnd);
}

extern "C" int mcx_zc_lbt_status(uint32_t now, uint32_t busy_start, uint32_t streak_max, uint8_t refusals,
                                 uint32_t forced, const char *radio_text, int cap, char *out) {
  mesh::MillisecondClock clock;
  clock.now = now;
  mesh::Radio radio;
  radio.counters = radio_text;
  mesh::Dispatcher d;
  d._ms = &clock;
  d._radio = &radio;
  d.lbt_busy_start = busy_start;
  d.lbt_streak_max = streak_max;
  d.lbt_refusals = refusals;
  d.lbt_forced = forced;
  return d.formatLbtStatus(cap > 0 ? out : nullptr, cap);
}

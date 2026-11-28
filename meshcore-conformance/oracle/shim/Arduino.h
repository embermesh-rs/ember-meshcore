// Minimal <Arduino.h> for the upstream oracle: Print/Stream (see Stream.h) and a scripted millis().
// Same role as upstream's meshcore/test/mocks/Arduino.h; the clock is set by the oracle harness.
#pragma once
#include <cmath>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "Stream.h"

using std::isnan;

extern uint32_t mcx_arduino_millis;  // defined in upstream_ext.cpp
inline uint32_t millis() { return mcx_arduino_millis; }
inline void delay(uint32_t ms) { mcx_arduino_millis += ms; }

// Arduino/newlib ltoa (StrHelper::ftoa uses it with base 10).
inline char *ltoa(long v, char *buf, int base) {
  if (base == 10) snprintf(buf, 24, "%ld", v);
  else snprintf(buf, 24, "%lx", (unsigned long)v);
  return buf;
}

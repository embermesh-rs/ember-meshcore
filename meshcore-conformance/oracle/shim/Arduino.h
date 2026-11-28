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
// Like the real one it takes no buffer size: the caller owns the buffer (StrHelper::ftoa writes into
// a 16-byte static, and a float's integer part is at most 10 digits). Do not pass snprintf a size
// that is larger than the space left in the caller's buffer: glibc's _FORTIFY_SOURCE (on by default
// in Ubuntu's g++, so on GitHub's runners) aborts on the claimed size even when the write is short.
inline char *ltoa(long v, char *buf, int base) {
  if (base == 10) sprintf(buf, "%ld", v);
  else sprintf(buf, "%lx", (unsigned long)v);
  return buf;
}

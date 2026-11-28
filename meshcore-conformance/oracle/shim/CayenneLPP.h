// Upstream builds use the external electroniccats/CayenneLPP library, which is not available to the
// oracle. KissModem only constructs one and asks for its buffer when a sensor query succeeds (the
// oracle's SensorManager never does), so this stand-in mirrors upstream's own test mock.
#pragma once
#include <stddef.h>
#include <stdint.h>
class CayenneLPP {
 public:
  explicit CayenneLPP(size_t) {}
  const uint8_t *getBuffer() const { return nullptr; }
  uint16_t getSize() const { return 0; }
};

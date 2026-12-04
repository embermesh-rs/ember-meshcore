// <HardwareSerial.h> for RS232Bridge.cpp. The bridge casts its Stream to HardwareSerial to call
// setPins/begin/end, so the harness's serial port derives from this. All no-ops.
#pragma once
#include <Arduino.h>

class HardwareSerial : public Stream {
 public:
  void setPins(int rx, int tx) {}
  void begin(unsigned long baud) {}
  void end() {}
};

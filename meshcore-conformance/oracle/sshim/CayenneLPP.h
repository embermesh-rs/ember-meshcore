// The external electroniccats/CayenneLPP library is not on the machine. This class TRANSCRIBES the part
// of its encoding the sensor example uses (channel, type, big-endian value; float -> integer by C
// truncation, as `int16_t val = celsius * 10;` / `uint16_t val = voltage * 100;`). It is NOT independent
// of the author's memory of that library: vectors that depend on it say so.
// VERIFIED 2026-11-25 against ElectronicCats/CayenneLPP master a83f3e4 (src/CayenneLPP.{h,cpp}):
// the four adders below match `addField` exactly - type ids 116/103/104/115, sizes 2/2/1/2,
// multipliers 100/10/2/10, float->uint32 truncation toward zero, negatives (signed types)
// as big-endian two's complement of the truncated magnitude, high bytes dropped.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <helpers/sensors/LPPDataHelpers.h>  // the LPP_* type constants the real library defines
class CayenneLPP {
  uint8_t _buf[64];
  size_t _max, _cur = 0;
  bool put(uint8_t ch, uint8_t ty, size_t n, uint32_t v) {
    if (_cur + 2 + n > _max) return false;
    _buf[_cur++] = ch;
    _buf[_cur++] = ty;
    for (size_t i = 0; i < n; i++) _buf[_cur++] = (uint8_t)(v >> (8 * (n - 1 - i)));
    return true;
  }
 public:
  explicit CayenneLPP(size_t max = 51) : _max(max < sizeof _buf ? max : sizeof _buf) {}
  void reset() { _cur = 0; }
  size_t getSize() const { return _cur; }
  const uint8_t *getBuffer() const { return _buf; }
  uint8_t addVoltage(uint8_t ch, float v) { uint16_t val = v * 100; return put(ch, 116, 2, val) ? _cur : 0; }
  uint8_t addTemperature(uint8_t ch, float c) { int16_t val = c * 10; return put(ch, 103, 2, (uint16_t)val) ? _cur : 0; }
  uint8_t addRelativeHumidity(uint8_t ch, float rh) { uint8_t val = rh * 2; return put(ch, 104, 1, val) ? _cur : 0; }
  uint8_t addBarometricPressure(uint8_t ch, float hpa) { uint16_t val = hpa * 10; return put(ch, 115, 2, val) ? _cur : 0; }
};

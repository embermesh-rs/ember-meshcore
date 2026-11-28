// Stand-in for Adafruit RTClib's DateTime (the part CommonCLI uses for `clock`). Gregorian civil date
// from a unix time; no time zones. TRANSCRIBED semantics: year()/month()/day()/hour()/minute()/second().
#pragma once
#include <stdint.h>
class DateTime {
  uint32_t _t;
  int _y = 1970, _m = 1, _d = 1;
 public:
  DateTime(uint32_t t = 0) : _t(t) {
    int64_t z = (int64_t)(t / 86400) + 719468;
    int64_t era = z / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    _d = (int)(doy - (153 * mp + 2) / 5 + 1);
    _m = (int)(mp < 10 ? mp + 3 : mp - 9);
    _y = (int)(y + (_m <= 2));
  }
  uint16_t year() const { return (uint16_t)_y; }
  uint8_t month() const { return (uint8_t)_m; }
  uint8_t day() const { return (uint8_t)_d; }
  uint8_t hour() const { return (_t % 86400) / 3600; }
  uint8_t minute() const { return (_t % 3600) / 60; }
  uint8_t second() const { return _t % 60; }
  uint32_t unixtime() const { return _t; }
};

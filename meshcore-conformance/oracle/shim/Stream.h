// Arduino Print/Stream shim for the upstream oracle. Same shape as upstream's native-test mock
// (meshcore/test/mocks/Stream.h) plus println(), which the mock leaves commented out but
// Identity.cpp's printTo() needs.
//
// The number printers (print(int/long/..., base), print(double, digits)) are a TRANSCRIPTION of the
// Arduino core's Print::printNumber / Print::printFloat (ArduinoCore-API Print.cpp; the Adafruit nRF52
// and arduino-esp32 cores carry the same algorithm). No Arduino core is installed on the build machine,
// so this text is not compiled from the core's source: see vectors/README.md (config.json). It models
// the 32-bit targets: `long` is treated as 32 bits.
#pragma once
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define DEC 10
#define HEX 16
#define OCT 8
#define BIN 2

class Print {
  size_t printNumber(uint32_t n, uint8_t base) {
    char buf[8 * sizeof(uint32_t) + 1];
    char *str = &buf[sizeof(buf) - 1];
    *str = '\0';
    if (base < 2) base = 10;
    do {
      char c = (char)(n % base);
      n /= base;
      *--str = c < 10 ? c + '0' : c + 'A' - 10;
    } while (n);
    return write(str);
  }
  size_t printSigned(int32_t n, int base) {
    if (base == 0) return write((uint8_t)n);
    if (base == 10) {
      if (n < 0) {
        size_t t = print('-');
        return printNumber((uint32_t)0 - (uint32_t)n, 10) + t;
      }
      return printNumber((uint32_t)n, 10);
    }
    return printNumber((uint32_t)n, (uint8_t)base);
  }
  size_t printUnsigned(uint32_t n, int base) {
    if (base == 0) return write((uint8_t)n);
    return printNumber(n, (uint8_t)base);
  }
  size_t printFloat(double number, int digits) {
    if (digits < 0) digits = 2;
    size_t n = 0;
    if (isnan(number)) return print("nan");
    if (isinf(number)) return print("inf");
    if (number > 4294967040.0) return print("ovf");   // constant determined empirically
    if (number < -4294967040.0) return print("-ovf");  // constant determined empirically
    if (number < 0.0) {
      n += print('-');
      number = -number;
    }
    double rounding = 0.5;
    for (int i = 0; i < digits; ++i) rounding /= 10.0;
    number += rounding;
    uint32_t int_part = (uint32_t)number;
    double remainder = number - (double)int_part;
    n += printUnsigned(int_part, 10);
    if (digits > 0) n += print(".");
    while (digits-- > 0) {
      remainder *= 10.0;
      unsigned int toPrint = (unsigned int)(remainder);
      n += printUnsigned(toPrint, 10);
      remainder -= toPrint;
    }
    return n;
  }

 public:
  virtual ~Print() = default;
  virtual size_t write(uint8_t b) { return 1; }
  size_t write(const char *str) { return str ? write((const uint8_t *)str, strlen(str)) : 0; }
  virtual size_t write(const uint8_t *buffer, size_t size) {
    // Arduino: stop at the first byte the sink refuses.
    size_t n = 0;
    while (size--) {
      if (write(*buffer++)) n++;
      else break;
    }
    return n;
  }
  size_t write(const char *buffer, size_t size) { return write((const uint8_t *)buffer, size); }
  virtual int availableForWrite() { return 0; }
  size_t print(char c) { return write((uint8_t)c); }
  size_t print(const char *str) { return write(str); }
  size_t print(unsigned char b, int base = DEC) { return printUnsigned(b, base); }
  size_t print(int n, int base = DEC) { return printSigned((int32_t)n, base); }
  size_t print(unsigned int n, int base = DEC) { return printUnsigned((uint32_t)n, base); }
  size_t print(long n, int base = DEC) { return printSigned((int32_t)n, base); }
  size_t print(unsigned long n, int base = DEC) { return printUnsigned((uint32_t)n, base); }
  size_t print(double n, int digits = 2) { return printFloat(n, digits); }
  size_t println() { return write("\r\n"); }
  // Arduino-ESP32 / Adafruit nRF52 Print::printf (vsnprintf into a buffer, then write).
  size_t printf(const char *format, ...) __attribute__((format(printf, 2, 3))) {
    char buf[256];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buf, sizeof buf, format, args);
    va_end(args);
    if (n < 0) return 0;
    return write((const uint8_t *)buf, (size_t)n < sizeof buf ? (size_t)n : sizeof buf - 1);
  }
  virtual void flush() {}
};

class Stream : public Print {
 public:
  virtual int available() { return 0; }
  virtual int read() { return -1; }
  virtual int peek() { return 0; }
  virtual size_t readBytes(char *buffer, size_t length) {
    size_t i = 0;
    while (i < length && available()) buffer[i++] = (char)read();
    return i;
  }
  virtual size_t readBytes(uint8_t *buffer, size_t length) { return readBytes((char *)buffer, length); }
};

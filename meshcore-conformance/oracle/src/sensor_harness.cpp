// Upstream sensor oracle: the real examples/simple_sensor `SensorMesh` (SensorMesh.cpp, TimeSeriesData.cpp)
// and the example's own `MyMesh` class (text extracted from main.cpp by build.rs), compiled for the nRF52
// target over a scripted radio, clock, RTC, RNG, board and in-memory filesystem. The real CommonCLI,
// ClientACL, RegionMap, Mesh and Dispatcher run unmodified. Harness-only: `target.h` (board, radio driver,
// sensors), RTClib's DateTime, Adafruit_LittleFS, CayenneLPP (transcribed: the library is not on the
// machine), and the main() loop, which here is `tick`.
#include <new>
#include <stdlib.h>
#include "SensorMesh.h"
#include "mcx.h"
#include "script_env.hpp"
#include "script_radio.hpp"

#include "up_sensor_mymesh.inc"

McxBoard board;
McxRadioDriver radio_driver;
SensorManager sensors;
McxInternalFS InternalFS;
McxSerial Serial;
extern uint32_t mcx_arduino_millis;

namespace {
using mcx_script::Log;

struct H {
  uint32_t now = 0;
  Log log;
  mcx_script::Clock clock;
  mcx_script::ScriptRng rng;
  mcx_script::Rtc rtc;
  StaticPoolPacketManager pool{32};
  SimpleMeshTables tables;
  MyMesh *mesh;
  McxFS fs;
  H(const mcx_sensor_config &c) {
    log.now = &now;
    clock.now = now = c.t_start;
    mcx_arduino_millis = now;
    rng.bytes.assign(c.rng, c.rng + c.rng_len);
    rtc.base = c.rtc_base;
    rtc.now = &now;
    radio_driver = McxRadioDriver();
    radio_driver.now = &now;
    radio_driver.log = &log;
    radio_driver.air_base = c.airtime_base_ms;
    radio_driver.air_per_byte = c.airtime_per_byte_ms;
    board.mv = c.battery_mv;
    board.temp = c.mcu_temp_c;
    board.gpio = 0;
    board.log = &log;
    // Zeroed storage, as a firmware global in .bss: RegionMap writes uninitialised bytes to its file.
    mesh = new (calloc(1, sizeof(MyMesh))) MyMesh(board, radio_driver, clock, rng, rtc, tables);
    mesh->self_id.readFrom(c.self_prv_pub, 96);
    mesh->begin(&fs);
    mesh->sendSelfAdvertisement(16000, false);  // main.cpp setup()
  }
};

H *cur = nullptr;
}  // namespace

extern "C" void *mcx_up_sensor_new(const mcx_sensor_config *c) {
  if (cur) return nullptr;
  cur = new H(*c);
  return cur;
}
extern "C" void mcx_up_sensor_free(void *) {
  delete cur;
  cur = nullptr;
}
// One scripted millisecond: clock, radio completion, then `loop()`.
extern "C" void mcx_up_sensor_tick(void *hp, uint32_t now) {
  H *h = static_cast<H *>(hp);
  h->now = h->clock.now = mcx_arduino_millis = now;
  radio_driver.isr();
  h->mesh->loop();
}
extern "C" void mcx_up_sensor_rx(void *, const uint8_t *b, size_t n, float snr, float rssi, float score) {
  radio_driver.rxq.push_back({std::vector<uint8_t>(b, b + n), snr, rssi, score});
}
extern "C" void mcx_up_sensor_set(void *, int what, int value) {
  switch (what) {
    case MCX_SENSOR_BATTERY_MV: board.mv = (uint16_t)value; break;
    case MCX_SENSOR_MCU_TEMP_DECI: board.temp = (float)value / 10.0f; break;
    case MCX_SENSOR_GPIO: board.gpio = (uint32_t)value; break;
    case MCX_SENSOR_BUSY: radio_driver.busy = value != 0; break;
    default: break;
  }
}
// Local CLI line (the serial console path: `handleCommand(NULL, 0, ...)`); the reply is logged.
extern "C" void mcx_up_sensor_cli(void *hp, const char *cmd) {
  H *h = static_cast<H *>(hp);
  char command[160];
  strncpy(command, cmd, sizeof command - 1);
  command[sizeof command - 1] = 0;
  char reply[161] = {0};
  h->mesh->handleCommand(NULL, 0, command, reply);
  h->log.begin("cli");
  h->log.h("reply", (const uint8_t *)reply, strlen(reply));
  h->log.end();
}
extern "C" size_t mcx_up_sensor_events(void *, char *out, size_t cap) { return static_cast<H *>(cur)->log.take(out, cap); }
// File bytes (ACL, prefs, regions): returns the length, or SIZE_MAX if the file does not exist.
extern "C" size_t mcx_up_sensor_file(void *hp, const char *path, uint8_t *out, size_t cap) {
  H *h = static_cast<H *>(hp);
  auto *d = h->fs.data(path);
  if (!d) return (size_t)-1;
  if (d->size() <= cap) memcpy(out, d->data(), d->size());
  return d->size();
}

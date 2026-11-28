// `target.h` for the sensor oracle: the board, radio driver, sensor manager and RTC the upstream
// simple_sensor example expects from a variant. All scripted (see sensor_harness.cpp).
#pragma once
#include <Mesh.h>
#include <helpers/ArduinoHelpers.h>
#include <helpers/SensorManager.h>
#include "script_env.hpp"
#include "script_radio.hpp"

struct McxSerial : Stream {
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
  size_t write(uint8_t) override { return 1; }
  size_t write(const uint8_t *, size_t n) override { return n; }
  size_t println(const char *) { return 0; }
};
extern McxSerial Serial;

struct McxBoard : mesh::MainBoard {
  uint16_t mv = 3987;
  float temp = 23.5f;
  uint32_t gpio = 0;
  mcx_script::Log *log = nullptr;
  uint16_t getBattMilliVolts() override { return mv; }
  float getMCUTemperature() override { return temp; }
  const char *getManufacturerName() const override { return "mcx-oracle"; }
  void reboot() override {
    log->begin("reboot");
    log->end();
  }
  uint8_t getStartupReason() const override { return 0; }
  void attachDynamicPrefs(void *) {}
  bool setAdcMultiplier(float) override { return true; }
  uint32_t getGpio() { return gpio; }
  void setGpio(uint32_t v) { gpio = v; }
};

struct McxRadioDriver : mcx_script::ScriptRadio {
  void setParams(float f, float bw, uint8_t sf, uint8_t cr) {
    uint32_t fb, bb;
    memcpy(&fb, &f, 4);
    memcpy(&bb, &bw, 4);
    log->begin("set_radio");
    log->u("freq_bits", fb);
    log->u("bw_bits", bb);
    log->u("sf", sf);
    log->u("cr", cr);
    log->end();
  }
  void setTxPower(int8_t p) {
    log->begin("set_tx_power");
    log->i("dbm", p);
    log->end();
  }
  bool setRxBoostedGainMode(bool) { return true; }
  bool getRxBoostedGainMode() const { return false; }
  uint32_t getPacketsRecv() const { return 0; }
  uint32_t getPacketsSent() const { return 0; }
  uint32_t getPacketsRecvErrors() const { return 0; }
};

extern McxBoard board;
extern McxRadioDriver radio_driver;
extern SensorManager sensors;
extern mcx_script::Rtc rtc_clock_obj;

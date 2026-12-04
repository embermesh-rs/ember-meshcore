// <WiFi.h> for ESPNowBridge.cpp: only WiFi.mode(). No radio; the calls succeed and are ignored.
#pragma once
#include <stdint.h>

enum wifi_mode_t { WIFI_OFF = 0, WIFI_STA = 1 };

struct McxWiFi {
  bool mode(wifi_mode_t) { return true; }
};
extern McxWiFi WiFi;

// <esp_wifi.h> for ESPNowBridge.cpp: esp_wifi_set_channel only (always succeeds).
#pragma once
#include <stdint.h>
#include "esp_now.h"

typedef enum { WIFI_SECOND_CHAN_NONE = 0 } wifi_second_chan_t;
inline esp_err_t esp_wifi_set_channel(uint8_t, wifi_second_chan_t) { return ESP_OK; }

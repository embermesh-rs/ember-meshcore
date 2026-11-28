// NRF52 InternalFS stand-in: the upstream sensor example is built for the nRF52 target.
#pragma once
#include "Adafruit_LittleFS.h"
struct McxInternalFS : McxFS {
  bool format() { return true; }
};
extern McxInternalFS InternalFS;

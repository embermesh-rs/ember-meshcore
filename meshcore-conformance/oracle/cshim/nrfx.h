// Host stand-in for <nrfx.h> (ZephCore 1.19.0 CommonCLI.cpp includes it on nRF52 for the GDFU
// `start ota` reply, which prints FICR DEVICEADDR[0]). Only the one register the CLI reads; the value
// is a fixed, documented placeholder, not a real device address.
#pragma once
#include <stdint.h>
struct mcx_nrf_ficr_t {
  uint32_t DEVICEADDR[2];
};
static mcx_nrf_ficr_t mcx_nrf_ficr = {{0xC0FFEE01u, 0x0000A5A5u}};
#define NRF_FICR (&mcx_nrf_ficr)

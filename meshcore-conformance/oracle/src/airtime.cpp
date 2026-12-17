// ZephCore LoRa time-on-air. The function bodies below are NOT retyped: build.rs extracts the text of
// LoRaRadio::getEstAirtimeFor, preambleLengthForSF, bandwidth_to_hz and bw_khz_to_enum from the ZephCore
// tree at build time and this file compiles that text against a minimal stand-in for the class members it
// reads. If ZephCore renames/removes them the build fails instead of silently diverging.
#include <math.h>
#include <stdint.h>
#include "mcx.h"

#define MAX(a, b) ((a) > (b) ? (a) : (b))

enum lora_signal_bandwidth {
  BW_7_KHZ, BW_10_KHZ, BW_15_KHZ, BW_20_KHZ, BW_31_KHZ, BW_41_KHZ, BW_62_KHZ, BW_125_KHZ, BW_250_KHZ,
  BW_500_KHZ, BW_200_KHZ, BW_400_KHZ, BW_800_KHZ, BW_1000_KHZ
};
#include "zc_bw.inc"

namespace mesh {
#include "zc_preamble.inc"

struct Ops { bool sx127x; };  // ZephCore 1.19.1 name (1.19.0 called it loramac_node)
struct Prefs { float bw; };
class LoRaRadio {
 public:
  Ops _ops;
  Prefs *_prefs;
  bool _has_radio_override = true;
  float _override_bw = 0;
  uint8_t _override_sf = 0, _override_cr = 0;
  uint8_t getActiveSpreadingFactor() const { return _override_sf; }
  uint8_t getActiveCodingRate() const { return _override_cr; }
  uint32_t getEstAirtimeFor(int len_bytes);
};
#include "zc_airtime.inc"
}  // namespace mesh

extern "C" uint32_t mcx_zc_airtime_ms(uint8_t sf, float bw_khz, uint8_t cr, int len_bytes, int sx127x) {
  mesh::LoRaRadio r;
  r._ops.sx127x = sx127x != 0;
  r._override_sf = sf;
  r._override_bw = bw_khz;
  r._override_cr = cr;
  return r.getEstAirtimeFor(len_bytes);
}
extern "C" uint16_t mcx_zc_preamble_for_sf(uint8_t sf) { return mesh::preambleLengthForSF(sf); }

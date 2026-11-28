// ZephCore prefs.json oracle: helpers/PrefsJson.cpp (+ ConfigSerializer, PrefsCodec) compiled
// unmodified. Build defaults are the nRF52 (XIAO) build: CONFIG_ZEPHCORE_AUTO_SHUTDOWN_MILLIVOLTS=3200,
// CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC=300, CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC=172800 (set in
// build.rs).
//
// Role defaults: initNodePrefs() (real, NodePrefs.h) plus the per-role changes TRANSCRIBED from
//   companion : src/main_companion.cpp     gps_interval = CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC
//   repeater  : app/RepeaterMesh.cpp ctor  name "Repeater", ADVERT_LOC_PREFS, LOOP_DETECT_MODERATE,
//                                          REPEATER_GPS_INTERVAL, gps_enabled(+_set) = 1
//   room      : app/RoomServerMesh.cpp ctor name "Room", ADVERT_LOC_PREFS, disable_fwd = 1,
//                                          REPEATER_GPS_INTERVAL, gps_enabled(+_set) = 1
#include <string>
#include <string.h>
#include "PrefsJson.h"
#include "mcx.h"

namespace {
struct MemStream : public Stream {
  std::string data;
  size_t pos = 0;
  size_t write(uint8_t c) override {
    data.push_back((char)c);
    return 1;
  }
  int available() override { return (int)(data.size() - pos); }
  int read() override { return pos < data.size() ? (uint8_t)data[pos++] : -1; }
  int peek() override { return pos < data.size() ? (uint8_t)data[pos] : -1; }
};

NodePrefs role_defaults(int role) {
  NodePrefs p;
  initNodePrefs(&p);
  if (role == MCX_PREFS_COMPANION) {
    p.gps_interval = CONFIG_ZEPHCORE_GPS_POLL_INTERVAL_SEC;
  } else if (role == MCX_PREFS_REPEATER) {
    strcpy(p.node_name, "Repeater");
    p.advert_loc_policy = ADVERT_LOC_PREFS;
    p.loop_detect = LOOP_DETECT_MODERATE;
    p.gps_interval = CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC;
    p.gps_enabled = 1;
    p.gps_enabled_set = 1;
  } else {
    strcpy(p.node_name, "Room");
    p.advert_loc_policy = ADVERT_LOC_PREFS;
    p.disable_fwd = 1;
    p.gps_interval = CONFIG_ZEPHCORE_REPEATER_GPS_INTERVAL_SEC;
    p.gps_enabled = 1;
    p.gps_enabled_set = 1;
  }
  return p;
}
}  // namespace

// Role defaults, optionally loaded from `in` (*PrefsFromJson), then saved (*PrefsToJson).
// Returns the saved length (written to out when it fits); *load_ok = the load result (1 if no input).
extern "C" size_t mcx_zc_prefs_json(int role, const uint8_t *in, size_t in_len, int has_in, int *load_ok,
                                    uint8_t *out, size_t cap) {
  NodePrefs p = role_defaults(role);
  bool comp = role == MCX_PREFS_COMPANION;
  *load_ok = 1;
  if (has_in) {
    MemStream s;
    s.data.assign((const char *)in, in_len);
    *load_ok = comp ? companionPrefsFromJson(p, s) : serverPrefsFromJson(p, s);
  }
  MemStream o;
  if (comp) companionPrefsToJson(p, o);
  else serverPrefsToJson(p, o);
  if (o.data.size() <= cap) memcpy(out, o.data.data(), o.data.size());
  return o.data.size();
}

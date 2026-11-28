// Stand-in for ZephCore adapters/radio/LoRaRadio.h for the room oracle: RoomServerMesh.cpp casts its
// mesh::Radio to LoRaRadio for statistics and radio-override calls. The oracle's radio is the scripted
// radio; this class adds no data members, so the cast is a no-op and every method here is a stub with
// the behaviour of an idle radio (counters 0, no override, accepts boost / FEM / detector settings).
#pragma once
#include <mesh/Mesh.h>
namespace mesh {
class LoRaRadio : public Radio {
 public:
  bool setRxBoost(bool) { return true; }
  bool setFemRxEnable(bool) { return true; }
  bool configSideDetectors(const uint8_t *, uint8_t) { return true; }
  uint32_t getPacketsRecv() const { return 0; }
  uint32_t getPacketsSent() const { return 0; }
  uint32_t getPacketsRecvErrors() const { return 0; }
  void resetStats() {}
  uint32_t getDutyCycleTimeoutRestarts() const { return 0; }
  void resetDutyCycleTimeoutRestarts() {}
  bool hasRadioOverride() const { return false; }
  void setRadioOverride(float, float, uint8_t, uint8_t, bool = true) {}
  void clearRadioOverride() {}
};
}  // namespace mesh

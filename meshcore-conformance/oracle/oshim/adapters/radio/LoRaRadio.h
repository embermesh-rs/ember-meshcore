// Stand-in for ZephCore adapters/radio/LoRaRadio.h for the observer oracle: ObserverMesh.cpp casts its
// mesh::Radio to LoRaRadio for getNoiseFloor(), getPacketsRecvErrors() (both virtual members of Radio, so
// they reach the scripted radio) and reconfigure() (a driver call; here it only reports to the harness).
// The class adds no data members and no virtuals, so the cast is a no-op.
#pragma once
#include <mesh/Dispatcher.h>
extern "C" void mcx_zco_reconfigure(void);
namespace mesh {
class LoRaRadio : public Radio {
 public:
  void reconfigure() { mcx_zco_reconfigure(); }
};
}  // namespace mesh

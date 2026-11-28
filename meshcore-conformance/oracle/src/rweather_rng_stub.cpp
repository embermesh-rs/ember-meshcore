// Link stub for rweather's global RNG object. Ed25519::verify, SHA256, SHA512 and AES128 never touch
// it; Ed25519::generatePrivateKey / Curve25519::dh1 would, and the oracle never calls those.
// (The real RNG.cpp needs Arduino timers/EEPROM.) Any call aborts rather than returning bytes.
#include <cstdlib>
#include "RNG.h"
RNGClass::RNGClass() {}
RNGClass::~RNGClass() {}
void RNGClass::rand(uint8_t *, size_t) { abort(); }
RNGClass RNG;

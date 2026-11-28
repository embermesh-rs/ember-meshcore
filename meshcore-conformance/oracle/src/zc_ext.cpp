// ZephCore crypto (the real src/Utils.cpp and helpers/compat/SHA256.cpp over the host PSA model) and
// CayenneLPP (helpers/compat/CayenneLPP.h).
#include <mesh/Utils.h>
#include <SHA256.h>
#include <CayenneLPP.h>
#include "mcx.h"

using namespace mesh;

extern "C" void mcx_zc_sha256(const uint8_t *m, int n, uint8_t *out, size_t k) { Utils::sha256(out, k, m, n); }
extern "C" void mcx_zc_sha256_2(const uint8_t *a, int al, const uint8_t *b, int bl, uint8_t *out, size_t k) {
  Utils::sha256(out, k, a, al, b, bl);
}
extern "C" int mcx_zc_encrypt(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) { return Utils::encrypt(s, d, src, n); }
extern "C" int mcx_zc_decrypt(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) { return Utils::decrypt(s, d, src, n); }
extern "C" int mcx_zc_encrypt_then_mac(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) {
  return Utils::encryptThenMAC(s, d, src, n);
}
extern "C" int mcx_zc_mac_then_decrypt(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) {
  return Utils::MACThenDecrypt(s, d, src, n);
}
extern "C" void mcx_zc_hmac_sha256(const uint8_t *key, size_t kl, const uint8_t *data, int len, uint8_t *out, size_t n) {
  SHA256 sha;
  sha.resetHMAC(key, kl);
  sha.update(data, (size_t)len);
  sha.finalizeHMAC(key, kl, out, n);
}

extern "C" int mcx_zc_lpp_encode(uint8_t maxsize, const mcx_lpp_item *it, int n, uint8_t *rets, uint8_t out[192]) {
  CayenneLPP lpp(maxsize);
  for (int i = 0; i < n; i++) {
    uint8_t r = 0;
    switch (it[i].kind) {
      case MCX_LPP_TEMPERATURE: r = lpp.addTemperature(it[i].channel, it[i].a); break;
      case MCX_LPP_HUMIDITY: r = lpp.addRelativeHumidity(it[i].channel, it[i].a); break;
      case MCX_LPP_LUMINOSITY: r = lpp.addLuminosity(it[i].channel, it[i].u); break;
      case MCX_LPP_PRESSURE: r = lpp.addBarometricPressure(it[i].channel, it[i].a); break;
      case MCX_LPP_VOLTAGE: r = lpp.addVoltage(it[i].channel, it[i].a); break;
      case MCX_LPP_CURRENT: r = lpp.addCurrent(it[i].channel, it[i].a); break;
      case MCX_LPP_POWER: r = lpp.addPower(it[i].channel, it[i].a); break;
      case MCX_LPP_ALTITUDE: r = lpp.addAltitude(it[i].channel, it[i].a); break;
      case MCX_LPP_DISTANCE: r = lpp.addDistance(it[i].channel, it[i].a); break;
      case MCX_LPP_ANALOG: r = lpp.addAnalogInput(it[i].channel, it[i].a); break;
      case MCX_LPP_GENERIC: r = lpp.addGenericSensor(it[i].channel, it[i].a); break;
      case MCX_LPP_GPS: r = lpp.addGPS(it[i].channel, it[i].a, it[i].b, it[i].c); break;
      default: break;
    }
    rets[i] = r;
  }
  memcpy(out, lpp.getBuffer(), lpp.getSize());
  return lpp.getSize();
}

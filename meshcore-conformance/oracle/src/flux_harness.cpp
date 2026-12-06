// FluxCore crypto v2 (AES-SIV) oracle: C ABI over the unmodified `src/AesSiv.cpp` and `src/CryptoV2.cpp` of
// the pinned FluxCore tree (beala/MeshCore). Compiled with -Dmesh=fx_mesh so it can share a process with the
// upstream and ZephCore oracles. No shim file is needed: FluxCore's own MeshCore.h compiles on the host,
// and AesSiv.cpp / CryptoV2.cpp use only rweather's AES128 and SHA256 (the real library, oracle/third_party).
#include "AesSiv.h"
#include "CryptoV2.h"
#include "MeshCore.h"
#include "mcx.h"

using namespace mesh;

extern "C" void mcx_fx_consts(int32_t out[6]) {
  out[0] = AesSiv::KEY_SIZE;
  out[1] = AesSiv::TAG_SIZE;
  out[2] = AesSiv::MAX_AD;
  out[3] = CryptoV2::OVERHEAD_MAX;
  out[4] = CryptoV2::CTX_MAX;
  out[5] = MAX_PACKET_PAYLOAD;
}

extern "C" void mcx_fx_derive_key(const uint8_t *secret, uint8_t *key) { CryptoV2::deriveKey(secret, key); }
extern "C" void mcx_fx_policy_id(const uint8_t *secret, uint8_t *id) { CryptoV2::policyId(secret, id); }
extern "C" int mcx_fx_is_legacy_len(int n) { return CryptoV2::isLegacyEnvelope(n) ? 1 : 0; }

extern "C" int mcx_fx_seal(const uint8_t *secret, uint8_t *dest, const uint8_t *src, int n, const uint8_t *ctx, int ctx_len) {
  return CryptoV2::seal(secret, dest, src, n, ctx, ctx_len);
}
extern "C" int mcx_fx_open(const uint8_t *secret, uint8_t *dest, const uint8_t *src, int n, const uint8_t *ctx, int ctx_len) {
  return CryptoV2::open(secret, dest, src, n, ctx, ctx_len);
}

// Raw AES-SIV: the ADs are given back to back in `ad_flat`, with their lengths in `ad_lens`.
static int split_ad(const uint8_t *flat, const size_t *lens, int n, const uint8_t **ad) {
  if (n < 0 || n > 16) return 0;
  size_t off = 0;
  for (int i = 0; i < n; i++) { ad[i] = flat + off; off += lens[i]; }
  return 1;
}
extern "C" int mcx_fx_siv_seal(const uint8_t *key, const uint8_t *ad_flat, const size_t *ad_lens, int n_ad,
                               const uint8_t *p, size_t p_len, uint8_t *out) {
  const uint8_t *ad[16];
  if (!split_ad(ad_flat, ad_lens, n_ad, ad)) return -1;
  return AesSiv::seal(key, ad, ad_lens, n_ad, p, p_len, out);
}
extern "C" int mcx_fx_siv_open(const uint8_t *key, const uint8_t *ad_flat, const size_t *ad_lens, int n_ad,
                               const uint8_t *in, size_t in_len, uint8_t *out) {
  const uint8_t *ad[16];
  if (!split_ad(ad_flat, ad_lens, n_ad, ad)) return -1;
  return AesSiv::open(key, ad, ad_lens, n_ad, in, in_len, out);
}
extern "C" void mcx_fx_cmac(const uint8_t *key, const uint8_t *msg, size_t len, uint8_t *mac) { AesSiv::cmac(key, msg, len, mac); }
extern "C" void mcx_fx_s2v(const uint8_t *k1, const uint8_t *ad_flat, const size_t *ad_lens, int n_ad, const uint8_t *p,
                           size_t p_len, uint8_t *v) {
  const uint8_t *ad[16];
  if (!split_ad(ad_flat, ad_lens, n_ad, ad)) return;
  AesSiv::s2v(k1, ad, ad_lens, n_ad, p, p_len, v);
}
extern "C" int mcx_fx_hw_aes(void) { return AesSiv::usingHardwareAes() ? 1 : 0; }

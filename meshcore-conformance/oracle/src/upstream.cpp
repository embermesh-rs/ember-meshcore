// Upstream MeshCore oracle. Compiled with -Dmesh=up_mesh -DStream=up_Stream -DPrint=up_Print so that it
// can share a process with the ZephCore oracle (which defines the same classes).
#include <Identity.h>
#include <Packet.h>
#include <Utils.h>
#include <Ed25519.h>
#include <SHA256.h>
#include <ed_25519.h>
extern "C" {
#include "ge.h"
}
#include "guard.hpp"
#include <array>
#include "mcx.h"

using namespace mesh;

extern "C" int mcx_abi_version(void) { return MCX_ABI_VERSION; }

static void to_c(const Packet &p, mcx_packet *o) {
  memset(o, 0, sizeof *o);
  o->header = p.header;
  o->path_len = (uint8_t)p.path_len;
  o->payload_len = p.payload_len;
  o->transport_codes[0] = p.transport_codes[0];
  o->transport_codes[1] = p.transport_codes[1];
  memcpy(o->path, p.path, sizeof o->path);
  memcpy(o->payload, p.payload, sizeof o->payload);
}
static void from_c(const mcx_packet *c, Packet &p) {
  p.header = c->header;
  p.path_len = c->path_len;
  p.payload_len = c->payload_len;
  p.transport_codes[0] = c->transport_codes[0];
  p.transport_codes[1] = c->transport_codes[1];
  memcpy(p.path, c->path, sizeof p.path);
  memcpy(p.payload, c->payload, sizeof p.payload);
}

extern "C" int mcx_up_packet_read(const uint8_t *src, uint8_t len, mcx_packet *out) {
  Packet pkt;
  memset(&pkt, 0, sizeof pkt);
  bool res = false;
  bool ok = mcx_guard::run_guarded(src, len, [&](const uint8_t *p) { res = pkt.readFrom(p, len); });
  if (!ok) return MCX_READ_FAULT;
  to_c(pkt, out);
  return res ? MCX_READ_ACCEPT : MCX_READ_REJECT;
}
extern "C" int mcx_up_packet_write(const mcx_packet *c, uint8_t *dest) {
  Packet p; from_c(c, p);
  return p.writeTo(dest);
}
extern "C" void mcx_up_packet_hash(const mcx_packet *c, uint8_t out[8]) {
  Packet p; from_c(c, p);
  p.calculatePacketHash(out);
}
extern "C" int mcx_up_packet_raw_len(const mcx_packet *c) { Packet p; from_c(c, p); return p.getRawLength(); }
extern "C" int mcx_up_packet_valid_path_len(uint8_t v) { return Packet::isValidPathLen(v); }

// ---- crypto ----
extern "C" void mcx_up_sha256(const uint8_t *msg, int len, uint8_t *out, size_t n) { Utils::sha256(out, n, msg, len); }
extern "C" void mcx_up_sha256_2(const uint8_t *a, int al, const uint8_t *b, int bl, uint8_t *out, size_t n) {
  Utils::sha256(out, n, a, al, b, bl);
}
extern "C" void mcx_up_hmac_sha256(const uint8_t key[32], const uint8_t *data, int len, uint8_t *out, size_t n) {
  SHA256 sha;  // same call sequence as Utils::encryptThenMAC (Utils.cpp)
  sha.resetHMAC(key, PUB_KEY_SIZE);
  sha.update(data, len);
  sha.finalizeHMAC(key, PUB_KEY_SIZE, out, n);
}
extern "C" int mcx_up_encrypt(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) { return Utils::encrypt(s, d, src, n); }
extern "C" int mcx_up_decrypt(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) { return Utils::decrypt(s, d, src, n); }
extern "C" int mcx_up_encrypt_then_mac(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) {
  return Utils::encryptThenMAC(s, d, src, n);
}
extern "C" int mcx_up_mac_then_decrypt(const uint8_t s[32], uint8_t *d, const uint8_t *src, int n) {
  return Utils::MACThenDecrypt(s, d, src, n);
}

// ---- identity ----
namespace {
struct SeedRNG : RNG {
  const uint8_t *seed;
  explicit SeedRNG(const uint8_t *s) : seed(s) {}
  void random(uint8_t *dest, size_t sz) override { memcpy(dest, seed, sz); }
};
// A Stream that records writes and replays a fixed byte string for reads.
struct CapStream : Stream {
  uint8_t out[256]; size_t out_len = 0;
  const uint8_t *in = nullptr; size_t in_len = 0, in_pos = 0;
  size_t write(uint8_t b) override { if (out_len < sizeof out) out[out_len++] = b; return 1; }
  size_t write(const uint8_t *b, size_t n) override { size_t t = 0; for (size_t i = 0; i < n; i++) t += write(b[i]); return t; }
  int available() override { return (int)(in_len - in_pos); }
  int read() override { return in_pos < in_len ? in[in_pos++] : -1; }
};
LocalIdentity load96(const uint8_t prv[64], const uint8_t pub[32]) {
  uint8_t buf[96];
  memcpy(buf, prv, 64); memcpy(buf + 64, pub, 32);
  LocalIdentity id; id.readFrom(buf, 96);
  return id;
}
}  // namespace

extern "C" void mcx_up_keypair_from_seed(const uint8_t seed[32], uint8_t pub[32], uint8_t prv[64]) {
  SeedRNG rng(seed);
  LocalIdentity id(&rng);  // LocalIdentity(RNG*) -> ed25519_create_keypair
  uint8_t buf[96];
  id.writeTo(buf, 96);
  memcpy(prv, buf, 64); memcpy(pub, buf + 64, 32);
}
extern "C" void mcx_up_derive_pub(const uint8_t prv[64], uint8_t pub[32]) {
  LocalIdentity id; id.readFrom(prv, 64);
  memcpy(pub, id.pub_key, 32);
}
extern "C" void mcx_up_sign(const uint8_t prv[64], const uint8_t pub[32], const uint8_t *m, int n, uint8_t sig[64]) {
  load96(prv, pub).sign(sig, m, n);
}
extern "C" int mcx_up_verify(const uint8_t pub[32], const uint8_t *m, int n, const uint8_t sig[64]) {
  Identity id(pub);
  return id.verify(sig, m, n);
}
extern "C" void mcx_up_ecdh(const uint8_t prv[64], const uint8_t peer[32], uint8_t secret[32]) {
  LocalIdentity id; id.readFrom(prv, 64);
  id.calcSharedSecret(secret, peer);
}
extern "C" int mcx_up_validate_prv(const uint8_t prv[64]) { return LocalIdentity::validatePrivateKey(prv); }
extern "C" int mcx_up_point_decodes(const uint8_t pub[32]) {
  ge_p3 h;
  return ge_frombytes_negate_vartime(&h, pub) == 0;
}
extern "C" size_t mcx_up_export(const uint8_t prv[64], const uint8_t pub[32], size_t max_len, uint8_t *dest) {
  LocalIdentity id = load96(prv, pub);
  return id.writeTo(dest, max_len);
}
extern "C" int mcx_up_import(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]) {
  // The call returns void, so "applied" is detected by running it from two different sentinel states.
  int applied = 0;
  for (uint8_t fill : {(uint8_t)0xA5, (uint8_t)0x5A}) {
    uint8_t sa[96];
    memset(sa, fill, 96);
    LocalIdentity id = load96(sa, sa + 64);
    id.readFrom(src, len);
    uint8_t out[96];
    id.writeTo(out, 96);
    if (memcmp(out, sa, 96) != 0) applied = 1;
    if (fill == 0xA5) { memcpy(prv, out, 64); memcpy(pub, out + 64, 32); }
  }
  return applied;
}
extern "C" void mcx_up_stream_write(const uint8_t prv[64], const uint8_t pub[32], uint8_t out[96]) {
  LocalIdentity id = load96(prv, pub);
  CapStream s;
  id.writeTo(s);
  memcpy(out, s.out, s.out_len < 96 ? s.out_len : 96);
}
extern "C" int mcx_up_stream_read(const uint8_t *in, size_t len, uint8_t prv[64], uint8_t pub[32]) {
  uint8_t zero[96] = {0};
  LocalIdentity id = load96(zero, zero + 64);
  CapStream s; s.in = in; s.in_len = len;
  bool ok = id.readFrom(s);
  uint8_t out[96];
  id.writeTo(out, 96);
  memcpy(prv, out, 64); memcpy(pub, out + 64, 32);
  return ok;
}

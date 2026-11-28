// ZephCore oracle. Compiled with -Dmesh=zc_mesh -DStream=zc_Stream -DPrint=zc_Print (see upstream.cpp).
#include <mesh/Identity.h>
#include <mesh/Packet.h>
#include <mesh/Utils.h>
#include <array>
#include "mcx.h"

using namespace mesh;

static void to_c(const Packet &p, mcx_packet *o) {
  memset(o, 0, sizeof *o);
  o->header = p.header;
  o->path_len = p.path_len;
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

// Same guard-page technique as upstream; ZephCore's readFrom is expected to stay inside `len`.
#include "guard.hpp"
extern "C" int mcx_zc_packet_read(const uint8_t *src, uint8_t len, mcx_packet *out) {
  Packet pkt;
  memset(&pkt, 0, sizeof pkt);
  bool res = false;
  bool ok = mcx_guard::run_guarded(src, len, [&](const uint8_t *p) { res = pkt.readFrom(p, len); });
  if (!ok) return MCX_READ_FAULT;
  to_c(pkt, out);
  return res ? MCX_READ_ACCEPT : MCX_READ_REJECT;
}
extern "C" int mcx_zc_packet_write(const mcx_packet *c, uint8_t *dest) {
  Packet p; from_c(c, p);
  return p.writeTo(dest);
}
extern "C" void mcx_zc_packet_hash(const mcx_packet *c, uint8_t out[8]) {
  Packet p; from_c(c, p);
  p.calculatePacketHash(out);
}
extern "C" int mcx_zc_packet_raw_len(const mcx_packet *c) { Packet p; from_c(c, p); return p.getRawLength(); }
extern "C" int mcx_zc_packet_valid_path_len(uint8_t v) { return Packet::isValidPathLen(v); }

namespace {
LocalIdentity load96(const uint8_t prv[64], const uint8_t pub[32]) {
  uint8_t buf[96];
  memcpy(buf, prv, 64); memcpy(buf + 64, pub, 32);
  LocalIdentity id; id.readFrom(buf, 96);
  return id;
}
void dump(const LocalIdentity &id, uint8_t prv[64], uint8_t pub[32]) {
  uint8_t out[96];
  id.writeTo(out, 96);  // prv || pub
  memcpy(prv, out, 64); memcpy(pub, out + 64, 32);
}
}  // namespace

extern "C" void mcx_zc_keypair_from_seed(const uint8_t seed[32], uint8_t pub[32], uint8_t prv[64]) {
  LocalIdentity id; id.fromSeed(seed);
  dump(id, prv, pub);
}
extern "C" void mcx_zc_derive_pub(const uint8_t prv[64], uint8_t pub[32]) {
  LocalIdentity id; id.readFrom(prv, 64);
  memcpy(pub, id.pub_key, 32);
}
extern "C" void mcx_zc_sign(const uint8_t prv[64], const uint8_t pub[32], const uint8_t *m, int n, uint8_t sig[64]) {
  load96(prv, pub).sign(sig, m, n);
}
extern "C" int mcx_zc_verify(const uint8_t pub[32], const uint8_t *m, int n, const uint8_t sig[64]) {
  Identity id(pub);
  return id.verify(sig, m, n);
}
extern "C" void mcx_zc_ecdh(const uint8_t prv[64], const uint8_t peer[32], uint8_t secret[32]) {
  LocalIdentity id; id.readFrom(prv, 64);
  id.calcSharedSecret(secret, peer);
}
extern "C" int mcx_zc_validate_prv(const uint8_t prv[64]) { return LocalIdentity::validatePrivateKey(prv); }
extern "C" size_t mcx_zc_export(const uint8_t prv[64], const uint8_t pub[32], size_t max_len, uint8_t *dest) {
  return load96(prv, pub).writeTo(dest, max_len);
}
extern "C" int mcx_zc_import(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]) {
  uint8_t sa[96];
  memset(sa, 0xA5, 96);
  LocalIdentity id = load96(sa, sa + 64);
  bool ok = id.readFrom(src, len);
  dump(id, prv, pub);
  return ok;
}
extern "C" size_t mcx_zc_storage_write(const uint8_t prv[64], const uint8_t pub[32], size_t max_len, uint8_t *dest) {
  return load96(prv, pub).writeToStorage(dest, max_len);
}
extern "C" int mcx_zc_storage_read(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]) {
  uint8_t sa[96];
  memset(sa, 0xA5, 96);
  LocalIdentity id = load96(sa, sa + 64);
  bool ok = id.readFromStorage(src, len);
  dump(id, prv, pub);
  return ok;
}
extern "C" int mcx_zc_storage_recover(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]) {
  uint8_t sa[96];
  memset(sa, 0xA5, 96);
  LocalIdentity id = load96(sa, sa + 64);
  bool ok = id.recoverFromStorage(src, len);
  dump(id, prv, pub);
  return ok;
}

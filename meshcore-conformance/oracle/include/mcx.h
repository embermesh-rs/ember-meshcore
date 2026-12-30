/*
 * mcx.h - C ABI of the meshcore-conformance C++ oracle.
 *
 * Naming: mcx_<oracle>_<area>_<op>, oracle = up (upstream MeshCore) or zc (ZephCore).
 * Rules (so that ConfigSerializer, KISS, serial framing and a scripted Mesh can be
 * added later without breaking existing callers):
 *   - flat byte buffers and plain integers only, no C++ types, no ownership transfer;
 *   - every output buffer size is stated here and is fixed unless a length argument says otherwise;
 *   - an operation that can be refused returns an int: 1 = accepted, 0 = refused;
 *   - mcx_abi_version() is bumped when an existing signature changes (additions do not bump it).
 * Additions (ABI version unchanged; additions only): cfg_ / print_ (ConfigSerializer, Print),
 * frame_ (companion serial framing), kiss_ (KissModem), helpers (transport codes, regions, ACL,
 * advert app_data, UTF-8 prefix, LPP), zc crypto (ZephCore Utils.cpp over a host PSA model), and
 * mesh_ (scripted Mesh/Dispatcher). Stateful areas use an opaque handle (void*), created by *_new
 * and released by *_free; their event logs are JSON lines, drained with *_events(h, out, cap)
 * which copies and clears the log only when it fits in cap and always returns the log length.
 */
#ifndef MCX_H
#define MCX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MCX_ABI_VERSION 1
int mcx_abi_version(void);

/* ---- packet ---------------------------------------------------------------- */

#define MCX_MAX_PATH 64
#define MCX_MAX_PAYLOAD 184

/* Neutral packet image (not the C++ class layout). transport_codes are meaningful only
 * when the route type has transport codes; the readers zero them otherwise. */
typedef struct mcx_packet {
  uint8_t header;
  uint8_t path_len;       /* encoded: (hash_size-1)<<6 | hash_count */
  uint16_t payload_len;
  uint16_t transport_codes[2];
  uint8_t path[MCX_MAX_PATH];
  uint8_t payload[MCX_MAX_PAYLOAD];
} mcx_packet;

#define MCX_READ_REJECT 0
#define MCX_READ_ACCEPT 1
#define MCX_READ_FAULT (-1) /* the oracle read past the end of the input buffer (guard page hit) */

/* Packet::readFrom on a copy of src placed so that byte src[len] is on an unmapped page. */
int mcx_up_packet_read(const uint8_t *src, uint8_t len, mcx_packet *out);
int mcx_zc_packet_read(const uint8_t *src, uint8_t len, mcx_packet *out);
/* Packet::writeTo; dest must hold 256 bytes; returns the (uint8_t) length it reports. */
int mcx_up_packet_write(const mcx_packet *p, uint8_t *dest);
int mcx_zc_packet_write(const mcx_packet *p, uint8_t *dest);
/* Packet::calculatePacketHash -> 8 bytes. */
void mcx_up_packet_hash(const mcx_packet *p, uint8_t out[8]);
void mcx_zc_packet_hash(const mcx_packet *p, uint8_t out[8]);
int mcx_up_packet_raw_len(const mcx_packet *p);
int mcx_zc_packet_raw_len(const mcx_packet *p);
/* Packet::isValidPathLen */
int mcx_up_packet_valid_path_len(uint8_t path_len);
int mcx_zc_packet_valid_path_len(uint8_t path_len);

/* ---- crypto (upstream only: ZephCore's Utils.cpp needs PSA and is not host-compilable) ---- */

/* Utils::sha256, hash_len <= 32. */
void mcx_up_sha256(const uint8_t *msg, int len, uint8_t *out, size_t hash_len);
/* Utils::sha256 two-fragment overload. */
void mcx_up_sha256_2(const uint8_t *a, int alen, const uint8_t *b, int blen, uint8_t *out, size_t hash_len);
/* HMAC-SHA256 as Utils.cpp builds it (rweather resetHMAC/update/finalizeHMAC), key = 32 bytes. */
void mcx_up_hmac_sha256(const uint8_t key[32], const uint8_t *data, int len, uint8_t *out, size_t out_len);
/* Utils::encrypt / decrypt (AES-128-ECB, key = secret[0..16]); return bytes written. */
int mcx_up_encrypt(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
int mcx_up_decrypt(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
/* Utils::encryptThenMAC / MACThenDecrypt; dest must hold src_len+32 bytes. */
int mcx_up_encrypt_then_mac(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
int mcx_up_mac_then_decrypt(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);

/* ---- identity ---------------------------------------------------------------- */
/* up: orlp ed25519 (keypair, sign, ECDH) + rweather Ed25519::verify.
 * zc: Monocypher (everything). pub 32, prv 64 (expanded), sig 64, secret 32. */

void mcx_up_keypair_from_seed(const uint8_t seed[32], uint8_t pub[32], uint8_t prv[64]);
void mcx_zc_keypair_from_seed(const uint8_t seed[32], uint8_t pub[32], uint8_t prv[64]);
/* Public key derived by the 64-byte import path (LocalIdentity::readFrom with len 64). */
void mcx_up_derive_pub(const uint8_t prv[64], uint8_t pub[32]);
void mcx_zc_derive_pub(const uint8_t prv[64], uint8_t pub[32]);
/* LocalIdentity::sign with the given (prv, pub) pair loaded through the 96-byte import path. */
void mcx_up_sign(const uint8_t prv[64], const uint8_t pub[32], const uint8_t *msg, int len, uint8_t sig[64]);
void mcx_zc_sign(const uint8_t prv[64], const uint8_t pub[32], const uint8_t *msg, int len, uint8_t sig[64]);
/* Identity::verify: 1 valid, 0 invalid. */
int mcx_up_verify(const uint8_t pub[32], const uint8_t *msg, int len, const uint8_t sig[64]);
int mcx_zc_verify(const uint8_t pub[32], const uint8_t *msg, int len, const uint8_t sig[64]);
/* LocalIdentity::calcSharedSecret with a prv-only import (pub derived). */
void mcx_up_ecdh(const uint8_t prv[64], const uint8_t peer[32], uint8_t secret[32]);
void mcx_zc_ecdh(const uint8_t prv[64], const uint8_t peer[32], uint8_t secret[32]);
/* LocalIdentity::validatePrivateKey */
int mcx_up_validate_prv(const uint8_t prv[64]);
int mcx_zc_validate_prv(const uint8_t prv[64]);
/* orlp ge_frombytes_negate_vartime succeeds (informational: is the encoding a curve point). */
int mcx_up_point_decodes(const uint8_t pub[32]);

/* LocalIdentity::writeTo(dest,max_len) -> bytes written (0, 64 or 96); dest must hold 96. */
size_t mcx_up_export(const uint8_t prv[64], const uint8_t pub[32], size_t max_len, uint8_t *dest);
size_t mcx_zc_export(const uint8_t prv[64], const uint8_t pub[32], size_t max_len, uint8_t *dest);
/* LocalIdentity::readFrom(src,len) starting from prv=pub=0xA5 sentinels.
 * Returns 1 if the identity changed, 0 if the call was a no-op (upstream returns void). */
int mcx_up_import(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]);
int mcx_zc_import(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]);
/* upstream Stream layout (pub||prv, 96 bytes): LocalIdentity::writeTo(Stream&) / readFrom(Stream&). */
void mcx_up_stream_write(const uint8_t prv[64], const uint8_t pub[32], uint8_t out[96]);
int mcx_up_stream_read(const uint8_t *in, size_t len, uint8_t prv[64], uint8_t pub[32]);
/* ZephCore storage layout (writeToStorage / readFromStorage / recoverFromStorage). */
size_t mcx_zc_storage_write(const uint8_t prv[64], const uint8_t pub[32], size_t max_len, uint8_t *dest);
int mcx_zc_storage_read(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]);
int mcx_zc_storage_recover(const uint8_t *src, size_t len, uint8_t prv[64], uint8_t pub[32]);

/* ---- airtime (ZephCore LoRaRadio::getEstAirtimeFor, copied verbatim, see airtime.cpp) ---- */

/* sx127x != 0 selects the SX127x ops table (LoRaRadioOps::sx127x). Returns milliseconds (uint32 truncation). */
uint32_t mcx_zc_airtime_ms(uint8_t sf, float bw_khz, uint8_t cr, int len_bytes, int sx127x);
/* preambleLengthForSF as used by the function above. */
uint16_t mcx_zc_preamble_for_sf(uint8_t sf);

/* ==== Additions ======================================================== */

/* ---- ConfigSerializer (helpers/ConfigSerializer.cpp; both oracles) ---- */
#define MCX_CFG_STR 1   /* def(key, char*, size)   size = max_len incl. NUL */
#define MCX_CFG_BLOB 2  /* def(key, void*, size)   hex blob */
#define MCX_CFG_I32 3
#define MCX_CFG_I16 4
#define MCX_CFG_I8 5
#define MCX_CFG_U32 6
#define MCX_CFG_U16 7
#define MCX_CFG_U8 8
#define MCX_CFG_F32 9
#define MCX_CFG_F64 10
#define MCX_CFG_BOOL 11 /* one byte in the image, 0/1 */
#define MCX_CFG_OBJ 12  /* def(key, sub_obj)       sub = object index */

typedef struct mcx_cfg_field {
  const char *key;
  uint8_t type;
  uint16_t size;
  uint16_t offset; /* into the value image */
  int16_t sub;
} mcx_cfg_field;
typedef struct mcx_cfg_object {
  const mcx_cfg_field *fields;
  int n;
} mcx_cfg_object;

/* saveSerial into a sink that accepts at most sink_cap bytes; returns saveSerial's result,
 * *out_len = bytes the sink accepted (copied to out up to out_cap). objs[0] is the root. */
int mcx_up_cfg_save(const mcx_cfg_object *objs, int nobj, uint8_t *image, size_t sink_cap, uint8_t *out,
                    size_t out_cap, size_t *out_len);
int mcx_zc_cfg_save(const mcx_cfg_object *objs, int nobj, uint8_t *image, size_t sink_cap, uint8_t *out,
                    size_t out_cap, size_t *out_len);
/* loadSerial over `text`, updating `image` in place; returns loadSerial's result. */
int mcx_up_cfg_load(const mcx_cfg_object *objs, int nobj, uint8_t *image, const uint8_t *text, size_t text_len);
int mcx_zc_cfg_load(const mcx_cfg_object *objs, int nobj, uint8_t *image, const uint8_t *text, size_t text_len);
/* Print::print(double, digits) / print(int32 or uint32, DEC). up = Arduino core algorithm
 * (transcribed, shim/Stream.h), zc = helpers/compat/Stream.h. Return the text length. */
size_t mcx_up_print_double(double value, int digits, char *out, size_t cap);
size_t mcx_zc_print_double(double value, int digits, char *out, size_t cap);
size_t mcx_up_print_int(int64_t value, int is_unsigned, char *out, size_t cap);
size_t mcx_zc_print_int(int64_t value, int is_unsigned, char *out, size_t cap);

/* ---- companion serial framing ----
 * up: helpers/ArduinoSerialInterface.cpp (checkRecvFrame / writeFrame).
 * zc: adapters/usb/ZephyrCompanionUSB.cpp usb_rx_work_fn / usb_session_begin /
 *     zephcore_usb_companion_write_frame, function text extracted at build time (one live instance).
 * feed() appends bytes at time `now` and runs the receiver; events: {"ev":"frame","bytes"},
 * zc also {"ev":"cli","line"} and {"ev":"echo","bytes"}. */
void *mcx_up_frame_new(void);
void *mcx_zc_frame_new(void);
void mcx_up_frame_free(void *h);
void mcx_zc_frame_free(void *h);
void mcx_up_frame_feed(void *h, const uint8_t *bytes, size_t n, uint32_t now);
void mcx_zc_frame_feed(void *h, const uint8_t *bytes, size_t n, uint32_t now);
size_t mcx_up_frame_events(void *h, char *out, size_t cap);
size_t mcx_zc_frame_events(void *h, char *out, size_t cap);
/* writeFrame(src, len): returns its result; *written = bytes put on the serial line (copied to out). */
size_t mcx_up_frame_encode(const uint8_t *src, size_t len, uint8_t *out, size_t out_cap, size_t *written);
size_t mcx_zc_frame_encode(const uint8_t *src, size_t len, uint8_t *out, size_t out_cap, size_t *written);

/* ---- KISS modem (up: examples/kiss_modem/KissModem.cpp, zc: app/KissModem.cpp) ---- */
typedef struct mcx_kiss_config {
  uint8_t self_prv_pub[96]; /* LocalIdentity::readFrom(.., 96) layout: prv(64) || pub(32) */
  const uint8_t *rng;
  size_t rng_len;
  uint32_t airtime_base_ms, airtime_per_byte_ms;
  int callbacks;      /* 1: register set-radio / tx-power / rssi / stats callbacks */
  uint16_t battery_mv;
  float mcu_temp_c;   /* NaN: board reports no temperature */
  int write_cap;      /* Stream::availableForWrite() per call */
} mcx_kiss_config;
void *mcx_up_kiss_new(const mcx_kiss_config *cfg);
void *mcx_zc_kiss_new(const mcx_kiss_config *cfg);
void mcx_up_kiss_free(void *h);
void mcx_zc_kiss_free(void *h);
void mcx_up_kiss_tick(void *h, uint32_t now);          /* set clock, radio completion */
void mcx_zc_kiss_tick(void *h, uint32_t now);
void mcx_up_kiss_input(void *h, const uint8_t *b, size_t n);   /* host -> modem serial bytes */
void mcx_zc_kiss_input(void *h, const uint8_t *b, size_t n);
void mcx_up_kiss_rx(void *h, int8_t snr, int8_t rssi, const uint8_t *b, size_t n);  /* onPacketReceived */
void mcx_zc_kiss_rx(void *h, int8_t snr, int8_t rssi, const uint8_t *b, size_t n);
void mcx_up_kiss_radio(void *h, int what, int value);  /* MCX_RADIO_* */
void mcx_zc_kiss_radio(void *h, int what, int value);
void mcx_up_kiss_loop(void *h);
void mcx_zc_kiss_loop(void *h);
size_t mcx_up_kiss_events(void *h, char *out, size_t cap);
size_t mcx_zc_kiss_events(void *h, char *out, size_t cap);

/* ---- helpers ---- */
/* TransportKey::calcTransportCode (helpers/TransportKeyStore.cpp; zc over compat/SHA256 + PSA model). */
uint16_t mcx_up_transport_code(const uint8_t key[16], const mcx_packet *p);
uint16_t mcx_zc_transport_code(const uint8_t key[16], const mcx_packet *p);
/* RegionMap::putRegion(name, 0) then getTransportKeysFor: returns key count, keys in out (16 each, max 4). */
int mcx_up_region_keys(const char *name, uint8_t out[64]);
int mcx_zc_region_keys(const char *name, uint8_t out[64]);
/* RegionMap from `spec` lines "name\tparent\tflags\n" (parent "*" = wildcard; putRegion then flags),
 * then findMatch(p, mask), exportNamesTo(.., mask, false/true), save() and a reload. Writes a JSON
 * object {put, match, names, names_inverted, saved, file, reload_ok, reload_count, reload_next_id};
 * returns its length (copied only if <= cap). */
size_t mcx_up_regions(const char *spec, const mcx_packet *p, uint8_t mask, char *out, size_t cap);
size_t mcx_zc_regions(const char *spec, const mcx_packet *p, uint8_t mask, char *out, size_t cap);

typedef struct mcx_acl_client {
  uint8_t pub[32];
  uint8_t permissions;
  uint8_t out_path_len; /* 0xFE: apply with a 4-byte partial key and leave path/sync untouched */
  uint8_t out_path[64];
  uint32_t sync_since;
} mcx_acl_client;
/* ClientACL::applyPermissions(self, pub, 32|4, perms) per entry, then out_path/sync_since, save() and
 * load() into a fresh ClientACL. JSON {apply, clients, file, reloaded}. */
size_t mcx_up_acl(const uint8_t self_prv_pub[96], const mcx_acl_client *c, int n, char *out, size_t cap);
size_t mcx_zc_acl(const uint8_t self_prv_pub[96], const mcx_acl_client *c, int n, char *out, size_t cap);
/* ClientACL::load over raw file bytes. JSON array of clients. */
size_t mcx_up_acl_load(const uint8_t self_prv_pub[96], const uint8_t *file, size_t len, char *out, size_t cap);
size_t mcx_zc_acl_load(const uint8_t self_prv_pub[96], const uint8_t *file, size_t len, char *out, size_t cap);
/* ClientACL::putClient for n pubs (32 bytes each), setting last_activity after each put.
 * JSON {slots: index returned per put, clients}. */
size_t mcx_up_acl_put(const uint8_t *pubs, const uint8_t *perms, const uint32_t *activity, int n, char *out, size_t cap);
size_t mcx_zc_acl_put(const uint8_t *pubs, const uint8_t *perms, const uint32_t *activity, int n, char *out, size_t cap);

/* StrHelper::strncpy (pad=0) / strzcpy (pad=1) into out[buf_sz] prefilled with 0xAA. */
void mcx_up_str_copy(const char *src, size_t buf_sz, int pad, uint8_t *out);
void mcx_zc_str_copy(const char *src, size_t buf_sz, int pad, uint8_t *out);
/* upstream-only StrHelper::ftoa / ftoa3, StrHelper::fromHex, AdvertTimeHelper::formatRelativeTimeDiff. */
size_t mcx_up_str_ftoa(float f, int three, char *out, size_t cap);
uint32_t mcx_up_str_from_hex(const char *src);
size_t mcx_up_relative_time(int32_t secs, int short_fmt, char *out, size_t cap);

/* AdvertDataBuilder(type[, name[, lat, lon]]) + setFeat1/2 + encodeTo. name may be NULL. */
int mcx_up_advert_encode(uint8_t type, const char *name, int has_loc, double lat, double lon, uint16_t feat1,
                         uint16_t feat2, uint8_t out[32]);
int mcx_zc_advert_encode(uint8_t type, const char *name, int has_loc, double lat, double lon, uint16_t feat1,
                         uint16_t feat2, uint8_t out[32]);
typedef struct mcx_advert_parsed {
  int valid;
  uint8_t type;
  uint8_t flags;
  int32_t lat, lon;
  uint16_t feat1, feat2;
  char name[33];
} mcx_advert_parsed;
/* AdvertDataParser over data[0..len) placed against a guard page: MCX_READ_FAULT if it read past len. */
int mcx_up_advert_parse(const uint8_t *data, uint8_t len, mcx_advert_parsed *out);
int mcx_zc_advert_parse(const uint8_t *data, uint8_t len, mcx_advert_parsed *out);
/* AdvertDataParser::isValidName (upstream only; ZephCore dropped it) */
int mcx_up_advert_valid_name(const char *name);
/* mesh::validUtf8PrefixLength(s, max) (helpers/UTF8Helpers.h) */
size_t mcx_up_utf8_prefix(const char *s, size_t max);
size_t mcx_zc_utf8_prefix(const char *s, size_t max);

typedef struct mcx_lpp_item {
  uint8_t kind, channel;
  float a, b, c; /* value (GPS: lat, lon, alt) */
  uint32_t u;    /* luminosity */
} mcx_lpp_item;
/* helpers/sensors/LPPDataHelpers.h LPPWriter: item.kind = LPP type code, written with writeData;
 * item.u == 1 selects writeVoltage (type 116) / writeGPS (type 136). JSON {ok:[..], bytes}. */
size_t mcx_up_lpp_write(uint8_t max_len, const mcx_lpp_item *items, int n, char *out, size_t cap);
size_t mcx_zc_lpp_write(uint8_t max_len, const mcx_lpp_item *items, int n, char *out, size_t cap);
/* LPPReader loop over data (guard page): JSON array of {channel,type[,ok,a_bits,b_bits,c_bits]}
 * (float results as IEEE-754 bit patterns), or "oob_read". */
size_t mcx_up_lpp_read(const uint8_t *data, uint8_t len, char *out, size_t cap);
size_t mcx_zc_lpp_read(const uint8_t *data, uint8_t len, char *out, size_t cap);

/* CayenneLPP (ZephCore helpers/compat/CayenneLPP.h; upstream uses the external electroniccats
 * library, not available to the oracle). kind = MCX_LPP_* (the add* method). */
#define MCX_LPP_TEMPERATURE 1
#define MCX_LPP_HUMIDITY 2
#define MCX_LPP_LUMINOSITY 3
#define MCX_LPP_PRESSURE 4
#define MCX_LPP_VOLTAGE 5
#define MCX_LPP_CURRENT 6
#define MCX_LPP_POWER 7
#define MCX_LPP_ALTITUDE 8
#define MCX_LPP_DISTANCE 9
#define MCX_LPP_ANALOG 10
#define MCX_LPP_GENERIC 11
#define MCX_LPP_GPS 12
/* CayenneLPP(maxsize) + add* per item; rets[i] = each add*'s return. Returns getSize(). */
int mcx_zc_lpp_encode(uint8_t maxsize, const mcx_lpp_item *items, int n, uint8_t *rets, uint8_t out[192]);

/* ---- ZephCore crypto: the real src/Utils.cpp over the host PSA model (zshim/psa) ---- */
void mcx_zc_sha256(const uint8_t *msg, int len, uint8_t *out, size_t hash_len);
void mcx_zc_sha256_2(const uint8_t *a, int alen, const uint8_t *b, int blen, uint8_t *out, size_t hash_len);
int mcx_zc_encrypt(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
int mcx_zc_decrypt(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
int mcx_zc_encrypt_then_mac(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
int mcx_zc_mac_then_decrypt(const uint8_t secret[32], uint8_t *dest, const uint8_t *src, int src_len);
/* helpers/compat/SHA256 resetHMAC/update/finalizeHMAC (TransportKeyStore's HMAC path). */
void mcx_zc_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, int len, uint8_t *out, size_t out_len);
/* Keys still imported in the PSA model (0 after every call = no key leak). */
int mcx_psa_live_keys(void);

/* ---- scripted Mesh / Dispatcher (see vectors/README.md, scenario.json) ---- */
typedef struct mcx_mesh_policy {
  uint8_t forward;      /* allowPacketForward() */
  uint8_t extra_acks;   /* getExtraAckTransmitCount() */
  uint8_t path_accept;  /* onPeerPathRecv() return */
  uint8_t zc_adaptive_delays; /* zc: get(Direct)RetransmitDelay = computeAdaptive{Flood,Direct}Delay */
  uint8_t zc_duty_pct;  /* zc: getDutyCyclePercent() */
  float up_airtime_budget_factor; /* up: getAirtimeBudgetFactor() */
  uint32_t duty_window_ms;        /* getDutyCycleWindowMs() */
  uint32_t zc_lbt_ceiling_ms;     /* zc: getLbtCeilingMs() (cad.ceiling in ms; 0 = never) */
} mcx_mesh_policy;
typedef struct mcx_mesh_config {
  uint8_t self_prv_pub[96];
  mcx_mesh_policy policy;
  const uint8_t *rng;
  size_t rng_len;
  uint32_t rtc_base, t_start;
  uint32_t airtime_base_ms, airtime_per_byte_ms;
} mcx_mesh_config;
#define MCX_RADIO_BUSY 1      /* isReceiving() = value */
#define MCX_RADIO_REFUSE 2    /* the next `value` startSendRaw() calls return false */
#define MCX_RADIO_FAIL_NEXT 3 /* the next `value` transmits end without a completion */
#define MCX_RADIO_WRITE_CAP 4 /* kiss: availableForWrite() */
#define MCX_RADIO_LBT_SLOT 5  /* zc mesh: getLbtSlotMs() = value (0 = unknown, the default) */
#define MCX_RADIO_RX_END 6    /* zc mesh: a reception ended: getRxEndSeq() += 1, getLastRxEndMillis() = value,
                                 getLastRxStartMillis() = 0 (unknown) */
#define MCX_RADIO_RX_START 7  /* zc mesh, after RX_END: getLastRxStartMillis() = value */

#define MCX_SEND_ADVERT 0
#define MCX_SEND_DATAGRAM 1
#define MCX_SEND_ANON 2
#define MCX_SEND_GROUP 3
#define MCX_SEND_ACK 4
#define MCX_SEND_MULTI_ACK 5
#define MCX_SEND_PATH_RETURN 6
#define MCX_SEND_RAW 7
#define MCX_SEND_TRACE 8
#define MCX_SEND_CONTROL 9
#define MCX_ROUTE_FLOOD 0
#define MCX_ROUTE_DIRECT 1
#define MCX_ROUTE_ZERO_HOP 2
#define MCX_ROUTE_TRANSPORT_FLOOD 3
#define MCX_ROUTE_TRANSPORT_ZERO_HOP 4
typedef struct mcx_mesh_send {
  uint8_t kind, route, path_hash_size, path_len, rpath_len;
  uint16_t codes[2];
  uint32_t a0, a1, a2, delay_ms;
  const uint8_t *path;  /* sendDirect path (TRACE: path_len raw bytes appended to the payload) */
  const uint8_t *rpath; /* createPathReturn path (encoded length rpath_len) */
  const uint8_t *data;
  uint16_t data_len;
} mcx_mesh_send;
typedef struct mcx_mesh_stats {
  uint32_t sent_flood, sent_direct, recv_flood, recv_direct;
  uint32_t total_air_ms, rx_air_ms, tx_budget_ms;
  uint32_t free_packets, queued_outbound, rng_consumed, rng_exhausted;
  uint32_t flood_dups, direct_dups, rx_pending;
  uint16_t err_flags;
} mcx_mesh_stats;
void *mcx_up_mesh_new(const mcx_mesh_config *cfg); /* constructs and calls begin() */
void *mcx_zc_mesh_new(const mcx_mesh_config *cfg); /* NULL if a zc node is already live (static pool) */
void mcx_up_mesh_free(void *h);
void mcx_zc_mesh_free(void *h);
void mcx_up_mesh_add_peer(void *h, const uint8_t pub[32]);
void mcx_zc_mesh_add_peer(void *h, const uint8_t pub[32]);
void mcx_up_mesh_add_channel(void *h, uint8_t hash, const uint8_t secret[32]);
void mcx_zc_mesh_add_channel(void *h, uint8_t hash, const uint8_t secret[32]);
void mcx_up_mesh_tick(void *h, uint32_t now); /* set the clock, then the radio's TX-completion check */
void mcx_zc_mesh_tick(void *h, uint32_t now);
void mcx_up_mesh_rx(void *h, const uint8_t *frame, int len, float snr, float rssi, float score);
void mcx_zc_mesh_rx(void *h, const uint8_t *frame, int len, float snr, float rssi, float score);
void mcx_up_mesh_radio(void *h, int what, int value);
void mcx_zc_mesh_radio(void *h, int what, int value);
void mcx_up_mesh_loop(void *h); /* Mesh::loop() */
void mcx_zc_mesh_loop(void *h); /* Mesh::loop(), then maintenanceLoop() if msUntilNextMaintenance()==0 */
int mcx_up_mesh_send(void *h, const mcx_mesh_send *s);
int mcx_zc_mesh_send(void *h, const mcx_mesh_send *s);
void mcx_up_mesh_stats(void *h, mcx_mesh_stats *st);
void mcx_zc_mesh_stats(void *h, mcx_mesh_stats *st);
size_t mcx_up_mesh_events(void *h, char *out, size_t cap);
size_t mcx_zc_mesh_events(void *h, char *out, size_t cap);


/* ---- upstream bridges (bridge_harness.cpp: helpers/bridges/{BridgeBase,RS232Bridge,ESPNowBridge}.cpp) ----
 * Each call builds a fresh bridge. The JSON result is copied (NUL-terminated) only if its length < cap;
 * the length is always returned.
 *   rs232_tx / espnow_tx: `raw` is parsed with Packet::readFrom; {"parsed":false} if it is refused, else
 *     {"parsed":true,"canonical":<writeTo gives raw back>,"writes":[hex..]} (rs232: every Stream::write)
 *     or {...,"running":b,"dests":[hex..],"sends":[hex..]} (espnow: every esp_now_send). The packet is
 *     sent twice, so the seen table shows (one write).
 *   rs232_rx / espnow_rx: `in` bytes (a frame for espnow) go in with millis() = now and bridge_delay =
 *     delay; {"allocs":n,"frees":n,"delivered":[{"at":millis+delay,"raw":hex}..]} (queueInbound calls).
 *   secret: NUL-terminated, at most 15 characters, not empty (upstream divides by zero on an empty one). */
uint16_t mcx_up_bridge_fletcher(const uint8_t *d, size_t n);
size_t mcx_up_bridge_rs232_tx(const uint8_t *raw, size_t n, char *out, size_t cap);
size_t mcx_up_bridge_rs232_rx(const uint8_t *in, size_t n, uint32_t now, uint16_t delay, char *out,
                              size_t cap);
size_t mcx_up_bridge_espnow_tx(const char *secret, const uint8_t *raw, size_t n, char *out, size_t cap);
size_t mcx_up_bridge_espnow_rx(const char *secret, const uint8_t *frame, size_t n, uint32_t now,
                               uint16_t delay, char *out, size_t cap);

/* ---- ZephCore prefs.json (prefs_harness.cpp) ---- */
#define MCX_PREFS_COMPANION 0
#define MCX_PREFS_REPEATER 1
#define MCX_PREFS_ROOM 2
size_t mcx_zc_prefs_json(int role, const uint8_t *in, size_t in_len, int has_in, int *load_ok, uint8_t *out,
                         size_t cap);

/* ---- upstream channel PSK base64 (b64_harness.cpp, densaugeo/base64 1.4.0) ---- */
unsigned mcx_up_base64_decode_psk(const char *psk, uint8_t *out);

/* ---- ZephCore companion session (companion_harness.cpp) ---- */
#define MCX_COMP_APP 0        /* a frame from the app: handleCmdFrame */
#define MCX_COMP_RX 1         /* a frame on the radio */
#define MCX_COMP_CONNECT 2    /* a client connects */
#define MCX_COMP_DISCONNECT 3 /* the last client leaves */
typedef struct mcx_comp_config {
  const uint8_t *self_prv_pub; /* 96: the stored identity */
  uint32_t rtc_base;           /* RTC (UNIX s) at t_start */
  uint32_t t_start, t_end;     /* scripted milliseconds, inclusive */
  uint32_t airtime_base_ms, airtime_per_byte_ms;
  const uint8_t *rng;
  size_t rng_len;
  int connected; /* a client is connected at boot */
  int vcontact;  /* prefs.v_contact_enabled */
  const uint8_t *boot_contacts; /* contacts3 records, 152 bytes each */
  int n_boot_contacts;
  const uint8_t *boot_blobs; /* adv_blobs before boot: [len][raw advert packet, empty path] ... */
  int n_boot_blobs;
} mcx_comp_config;
typedef struct mcx_comp_step {
  uint32_t t;
  int kind;
  const uint8_t *data;
  int len;
  float snr, rssi;
} mcx_comp_step;
size_t mcx_zc_companion_session(const mcx_comp_config *cfg, const mcx_comp_step *steps, int n_steps, char *out,
                                size_t cap);
#define MCX_PEER_ADVERT 0   /* createAdvert(peer, data) */
#define MCX_PEER_DATAGRAM 1 /* createDatagram(type, dest, ECDH(peer, dest), data) */
#define MCX_PEER_GROUP 2    /* createGroupDatagram(type, channel(secret16), data) */
#define MCX_PEER_PATH 3     /* createPathReturn(dest, secret, path, path_len, type, data) */
#define MCX_PEER_ACK 4      /* createAck(ack) */
#define MCX_PEER_TRACE 5    /* createTrace(ack, 0, 0) */
#define MCX_PEER_RAW 6      /* createRawData(data) */
#define MCX_PEER_CONTROL 7  /* createControlData(data) */
typedef struct mcx_peer_req {
  int kind;
  const uint8_t *peer_prv_pub; /* 96 */
  const uint8_t *dest_pub;     /* 32 */
  const uint8_t *channel_secret; /* 16 */
  uint8_t type;
  const uint8_t *data;
  int len;
  const uint8_t *path;
  uint8_t path_len;
  uint32_t ack;
  uint32_t rtc;
  int route;      /* 0 flood, 1 direct (zero hop) */
  int flood_hops; /* flood: 1-byte path hashes already taken */
} mcx_peer_req;
int mcx_zc_peer_packet(const mcx_peer_req *rq, uint8_t *out);


/* ---- sensor (up: examples/simple_sensor SensorMesh + MyMesh, nRF52 build, scripted target) ---- */
typedef struct mcx_sensor_config {
  uint8_t self_prv_pub[96];
  const uint8_t *rng;
  size_t rng_len;
  uint32_t airtime_base_ms;
  uint32_t airtime_per_byte_ms;
  uint32_t rtc_base;   /* RTC = rtc_base + ms / 1000 */
  uint32_t t_start;
  uint16_t battery_mv;
  float mcu_temp_c;
} mcx_sensor_config;
#define MCX_SENSOR_BATTERY_MV 1
#define MCX_SENSOR_MCU_TEMP_DECI 2 /* tenths of a degree C */
#define MCX_SENSOR_GPIO 3
#define MCX_SENSOR_BUSY 4
void *mcx_up_sensor_new(const mcx_sensor_config *cfg);
void mcx_up_sensor_free(void *h);
void mcx_up_sensor_tick(void *h, uint32_t now);
void mcx_up_sensor_rx(void *h, const uint8_t *b, size_t n, float snr, float rssi, float score);
void mcx_up_sensor_set(void *h, int what, int value);
void mcx_up_sensor_cli(void *h, const char *cmd);
size_t mcx_up_sensor_events(void *h, char *out, size_t cap);
size_t mcx_up_sensor_file(void *h, const char *path, uint8_t *out, size_t cap);


/* ---- room (zc: app/RoomServerMesh.cpp + CommonCLI.cpp, scripted target) ---- */
typedef struct mcx_room_config {
  uint8_t self_prv_pub[96];
  const uint8_t *rng;
  size_t rng_len;
  uint32_t airtime_base_ms;
  uint32_t airtime_per_byte_ms;
  uint32_t rtc_base;
  uint32_t t_start;
} mcx_room_config;
#define MCX_ROOM_BATTERY_MV 1
#define MCX_ROOM_BUSY 2
void *mcx_zc_room_new(const mcx_room_config *cfg);
void mcx_zc_room_free(void *h);
void mcx_zc_room_tick(void *h, uint32_t now);
void mcx_zc_room_rx(void *h, const uint8_t *b, size_t n, float snr, float rssi, float score);
void mcx_zc_room_set(void *h, int what, int value);
void mcx_zc_room_cli(void *h, const char *cmd);
size_t mcx_zc_room_events(void *h, char *out, size_t cap);
size_t mcx_zc_room_file(void *h, const char *path, uint8_t *out, size_t cap);

/* ---- observer (zc: helpers/MeshcoreJson.h, adapters/mqtt/uplink_creds.h, app/observer_creds.cpp,
 * app/ObserverMesh.cpp, the console and banner functions of app/main_observer.cpp; scripted target) ---- */
typedef struct mcx_obs_packet {  /* struct MeshcorePacketJson */
  const char *origin, *origin_id;
  uint32_t epoch;
  int raw_len;
  unsigned packet_type;
  const char *route;
  unsigned payload_len;
  const char *raw_hex;
  int snr, rssi, score_x1000;
  const char *hash_hex;
} mcx_obs_packet;
typedef struct mcx_obs_status {  /* struct MeshcoreStatusJson */
  const char *status;
  uint32_t epoch;
  const char *origin, *origin_id, *radio, *model, *firmware_version;
  unsigned battery_mv, uptime_secs, debug_flags, queue_len;
  int noise_floor;
  unsigned tx_air_secs, rx_air_secs, recv_errors;
  unsigned packets_recv, packets_sent; /* ZephCore 1.18.3 */
  int repeat;
} mcx_obs_status;
/* snprintf's return value; `out` is written as snprintf writes it (NUL-terminated when cap > 0). */
int mcx_zc_obs_packet_json(const mcx_obs_packet *p, char *out, size_t cap);
int mcx_zc_obs_status_json(const mcx_obs_status *s, char *out, size_t cap);
/* sizeof, alignof, then offsetof of the 11 fields of struct ObserverCreds, in declaration order (13 values). */
void mcx_zc_obs_creds_layout(uint32_t *out);
/* memset 0 + observer_creds_init (404 bytes). */
void mcx_zc_obs_creds_default(uint8_t *out);
/* memset 0, strncpy(dst, src, sizeof - 1) per string field, plain assignment for the numbers (404 bytes). */
void mcx_zc_obs_creds_build(const char *ssid, const char *psk, const char *host, uint16_t port, uint8_t tls,
                            const char *user, const char *password, const char *iata, int32_t lat_e6,
                            int32_t lon_e6, uint8_t *out);
/* observer_creds_load over an in-memory file (present = 0: no file). `out` (404 bytes) starts as default
 * creds (main_observer.cpp:388-390) and is what the call leaves. Returns the function's bool. */
int mcx_zc_obs_creds_load(int present, const uint8_t *file, size_t n, uint8_t *out);
/* observer_creds_save of a 404-byte image; copies the file bytes written to `file` (cap), returns the length
 * or -1 on failure. */
long mcx_zc_obs_creds_save(const uint8_t *creds, uint8_t *file, size_t cap);

typedef struct mcx_obs_config {
  uint8_t self_prv_pub[96];
  uint32_t rtc_base;        /* RTC = rtc_base + now_ms / 1000 */
  uint32_t t_start;         /* scripted millisecond clock at begin() */
  int32_t noise_floor;      /* Radio::getNoiseFloor() */
  uint32_t recv_errors;     /* Radio::getPacketsRecvErrors() */
  int wifi_up, mqtt_up;
  int creds_present;        /* 1: observer_creds_load reads `creds` as /lfs/repeater/obs_creds */
  uint8_t creds[404];
  int prefs_present;        /* 1: loadPrefs hands back a prefs record with the fields below */
  char prefs_name[32];
  float prefs_freq, prefs_bw;
  uint8_t prefs_sf, prefs_cr;
  int8_t prefs_tx_power_dbm;
  uint8_t prefs_meshtimesync;
} mcx_obs_config;
#define MCX_OBS_NOW 1        /* scripted clock, ms (k_uptime_get and the RTC follow) */
#define MCX_OBS_WIFI 2
#define MCX_OBS_MQTT 3
#define MCX_OBS_NOISE 4
#define MCX_OBS_RECV_ERRORS 5
void *mcx_zc_obs_new(const mcx_obs_config *cfg);
void mcx_zc_obs_free(void *h);
void mcx_zc_obs_set(void *h, int what, int64_t value);
/* ObserverMesh::handleCLI. Returns its bool (banner wanted); `reply` is the 256-byte reply buffer. */
int mcx_zc_obs_cli(void *h, const char *line, char *reply, size_t cap);
/* main_observer.cpp's process_cli_rx fed `n` console bytes; `out` is every byte it writes to the UART (a
 * 'reboot' / 'erase' line goes through cli_system_command). Returns the length. */
size_t mcx_zc_obs_console(void *h, const uint8_t *in, size_t n, uint8_t *out, size_t cap);
/* The banner: print_banner() output as the console receives it. */
size_t mcx_zc_obs_banner(void *h, uint8_t *out, size_t cap);
/* A received frame, then ObserverMesh::loop() (Dispatcher::checkRecv -> onRecvPacket). */
void mcx_zc_obs_rx(void *h, const uint8_t *b, size_t n, float snr, float rssi, float score);
void mcx_zc_obs_publish_status(void *h, const char *status);
void mcx_zc_obs_publish_self_advert(void *h);
void mcx_zc_obs_time_sync_tick(void *h);
/* Drains the messages passed to mqtt_publisher_commit as [topic u8][len u16 LE][payload]. */
size_t mcx_zc_obs_published(void *h, uint8_t *out, size_t cap);
#define MCX_OBS_GET_CREDS 1       /* 404 bytes */
#define MCX_OBS_GET_PACKETS_TOPIC 2
#define MCX_OBS_GET_STATUS_TOPIC 3
#define MCX_OBS_GET_PUBKEY_HEX 4
#define MCX_OBS_GET_NODE_NAME 5
#define MCX_OBS_GET_PREFS 6       /* text of the live prefs: "freq=%.9g bw=%.9g sf=%u cr=%u tx=%d mts=%u" */
#define MCX_OBS_GET_COUNTERS 7    /* 8 x uint32 LE: prefs_saves, creds_saves, wifi_reconnects, mqtt_reconnects,
                                     radio_reconfigures, reboot_scheduled, fs_format, load_prefs_calls */
#define MCX_OBS_GET_DEFAULT_NAME 8 /* "Observer-%.8s" of main_observer.cpp:416 over the pubkey hex (transcribed) */
size_t mcx_zc_obs_get(void *h, int what, uint8_t *out, size_t cap);

/* ---- FluxCore crypto v2 (AES-SIV), the unmodified AesSiv.cpp / CryptoV2.cpp of beala/MeshCore ---- */
/* KEY_SIZE, TAG_SIZE, MAX_AD, OVERHEAD_MAX, CTX_MAX, MAX_PACKET_PAYLOAD. */
void mcx_fx_consts(int32_t out[6]);
/* HKDF-SHA256 key (32 bytes) and policy id (8 bytes) from a 32-byte secret. */
void mcx_fx_derive_key(const uint8_t *secret, uint8_t *key);
void mcx_fx_policy_id(const uint8_t *secret, uint8_t *id);
int mcx_fx_is_legacy_len(int n);
/* CryptoV2::seal / open. seal: dest needs n + 17 bytes; returns the envelope length or 0. open: dest needs 184
 * bytes; returns the plaintext length (> 0) or 0 (dest untouched). */
int mcx_fx_seal(const uint8_t *secret, uint8_t *dest, const uint8_t *src, int n, const uint8_t *ctx, int ctx_len);
int mcx_fx_open(const uint8_t *secret, uint8_t *dest, const uint8_t *src, int n, const uint8_t *ctx, int ctx_len);
/* AesSiv::seal / open / s2v / cmac. ADs are concatenated in ad_flat with lengths in ad_lens (n_ad <= 4 for seal/open). */
int mcx_fx_siv_seal(const uint8_t *key, const uint8_t *ad_flat, const size_t *ad_lens, int n_ad, const uint8_t *p,
                    size_t p_len, uint8_t *out);
int mcx_fx_siv_open(const uint8_t *key, const uint8_t *ad_flat, const size_t *ad_lens, int n_ad, const uint8_t *in,
                    size_t in_len, uint8_t *out);
void mcx_fx_s2v(const uint8_t *k1, const uint8_t *ad_flat, const size_t *ad_lens, int n_ad, const uint8_t *p,
                size_t p_len, uint8_t *v);
void mcx_fx_cmac(const uint8_t *key, const uint8_t *msg, size_t len, uint8_t *mac);
int mcx_fx_hw_aes(void);

/* ---- ZephCore listen-before-talk slot model (mesh/LbtBackoff.h; see vectors/README.md, lbt.json) ---- */
/* mesh::lbtBackoffSlots(est): the window in slots for a contention estimate. */
uint32_t mcx_zc_lbt_slots(float est);
/* mesh::lbtBackoffDelayMs(window_ms, slot_ms, rnd). */
uint32_t mcx_zc_lbt_delay_ms(uint32_t window_ms, uint32_t slot_ms, uint32_t rnd);
/* Dispatcher::formatLbtStatus(buf, cap) (function text extracted from src/Dispatcher.cpp at build time) over
 * a dispatcher whose clock reads `now`, with lbt_busy_start / lbt_streak_max / lbt_refusals / lbt_forced set.
 * The radio's formatLbtCounters writes radio_text (snprintf "%s"; NULL: returns 0). The buffer is `cap`
 * bytes; out must hold max(cap, 1) bytes, and only the first `cap` bytes are written. Returns the function's
 * result (the buffer holds that many characters and a NUL, unless the result is 0 or cap <= 0). */
int mcx_zc_lbt_status(uint32_t now, uint32_t busy_start, uint32_t streak_max, uint8_t refusals, uint32_t forced,
                      const char *radio_text, int cap, char *out);

#ifdef __cplusplus
}
#endif
#endif

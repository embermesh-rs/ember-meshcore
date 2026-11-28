// Helper oracles: TransportKeyStore, RegionMap, ClientACL, AdvertDataHelpers, UTF8Helpers, LPPDataHelpers
// (and upstream-only StrHelper / AdvertTimeHelper). One source, compiled for upstream and with -DMCX_ZC for
// ZephCore. FILESYSTEM is the in-memory McxFS (upstream) / ZephyrFS (ZephCore, zshim) model.
#include <helpers/AdvertDataHelpers.h>
#include <helpers/ClientACL.h>
#include <helpers/RegionMap.h>
#include <helpers/TransportKeyStore.h>
#include <helpers/TxtDataHelpers.h>
#include <helpers/UTF8Helpers.h>
#include <helpers/sensors/LPPDataHelpers.h>
#include <new>
#include <string>
#include "guard.hpp"
#include "mcx.h"
#include "script_env.hpp"

#ifdef MCX_ZC
#define MCX_FN(x) mcx_zc_##x
#define MCX_ACL_PATH "/acl"
#else
#define MCX_FN(x) mcx_up_##x
#define MCX_ACL_PATH "/s_contacts"
#endif

namespace {
void from_c(const mcx_packet *c, mesh::Packet &p) {
  p.header = c->header;
  p.path_len = c->path_len;
  p.payload_len = c->payload_len;
  p.transport_codes[0] = c->transport_codes[0];
  p.transport_codes[1] = c->transport_codes[1];
  memcpy(p.path, c->path, sizeof p.path);
  memcpy(p.payload, c->payload, sizeof p.payload);
}
// RegionMap leaves RegionEntry bytes past each name's NUL (and the unused table) uninitialised, and
// save() writes them to the file. On firmware the map is a global, i.e. zero-filled .bss; the oracle
// reproduces that by constructing it in zeroed storage, so the vectors are deterministic.
// (zeroing through a non-inlined call: GCC's lifetime-DSE removes a memset that directly precedes
// placement new.)
__attribute__((noinline)) void zero_bytes(void *p, size_t n) { memset(p, 0, n); }
template <typename T> struct Zeroed {
  alignas(T) unsigned char buf[sizeof(T)];
  T *p;
  template <typename... A> explicit Zeroed(A &&...a) {
    zero_bytes(buf, sizeof buf);
    p = new (buf) T(a...);
  }
  ~Zeroed() { p->~T(); }
  T &operator*() { return *p; }
  T *operator->() { return p; }
};
size_t put_json(const std::string &s, char *out, size_t cap) {
  if (s.size() <= cap) memcpy(out, s.data(), s.size());
  return s.size();
}
void jhex(std::string &s, const char *k, const uint8_t *b, size_t n) {
  s += "\"";
  s += k;
  s += "\":\"";
  mcx_script::hex_append(s, b, n);
  s += "\"";
}
void jnum(std::string &s, const char *k, long long v) {
  char t[64];
  snprintf(t, sizeof t, "\"%s\":%lld", k, v);
  s += t;
}
void jf32(std::string &s, const char *k, float v) {
  uint32_t b;
  memcpy(&b, &v, 4);
  jnum(s, k, b);
}
}  // namespace

extern "C" uint16_t MCX_FN(transport_code)(const uint8_t key[16], const mcx_packet *c) {
  mesh::Packet p;
  from_c(c, p);
  TransportKey k;
  memcpy(k.key, key, 16);
  return k.calcTransportCode(&p);
}

extern "C" int MCX_FN(region_keys)(const char *name, uint8_t out[64]) {
  TransportKeyStore store;
  Zeroed<RegionMap> map(store);
  RegionEntry *r = map->putRegion(name, 0);
  if (!r) return -1;
  TransportKey keys[4];
  memset(keys, 0, sizeof keys);
  int n = map->getTransportKeysFor(*r, keys, 4);
  for (int i = 0; i < n && i < 4; i++) memcpy(out + 16 * i, keys[i].key, 16);
  return n;
}

// spec: lines "name\tparent\tflags" (parent "*" = wildcard). Output JSON object.
extern "C" size_t MCX_FN(regions)(const char *spec, const mcx_packet *c, uint8_t mask, char *out, size_t cap) {
  TransportKeyStore store;
  Zeroed<RegionMap> zmap(store);
  RegionMap &map = *zmap;
  std::string s = "{\"put\":[";
  std::string text(spec);
  size_t pos = 0;
  bool first = true;
  while (pos < text.size()) {
    size_t eol = text.find('\n', pos);
    if (eol == std::string::npos) eol = text.size();
    std::string line = text.substr(pos, eol - pos);
    pos = eol + 1;
    size_t t1 = line.find('\t'), t2 = line.find('\t', t1 + 1);
    std::string name = line.substr(0, t1), parent = line.substr(t1 + 1, t2 - t1 - 1);
    int flags = atoi(line.substr(t2 + 1).c_str());
    RegionEntry *pe = map.findByName(parent.c_str());
    RegionEntry *r = map.putRegion(name.c_str(), pe ? pe->id : 0);
    if (r) r->flags = (uint8_t)flags;
    if (!first) s += ",";
    first = false;
    char t[32];
    snprintf(t, sizeof t, "%d", r ? (int)r->id : -1);
    s += t;
  }
  s += "],";
  mesh::Packet p;
  from_c(c, p);
  RegionEntry *m = map.findMatch(&p, mask);
  s += "\"match\":";
  s += m ? "\"" + std::string(m->name) + "\"" : "null";
  char names[256];
  map.exportNamesTo(names, sizeof names, mask, false);
  s += ",\"names\":\"" + std::string(names) + "\"";
  map.exportNamesTo(names, sizeof names, mask, true);
  s += ",\"names_inverted\":\"" + std::string(names) + "\",";
  FILESYSTEM fs("/");
  bool saved = map.save(&fs);
  std::vector<uint8_t> *d = fs.data("/regions2");
  jnum(s, "saved", saved);
  s += ",";
  jhex(s, "file", d ? d->data() : nullptr, d ? d->size() : 0);
  TransportKeyStore store2;
  Zeroed<RegionMap> zmap2(store2);
  RegionMap &map2 = *zmap2;
  bool loaded = map2.load(&fs);
  s += ",";
  jnum(s, "reload_ok", loaded);
  s += ",";
  jnum(s, "reload_count", map2.getCount());
  RegionEntry *nr = map2.putRegion("mcxprobe", 0);  // reveals the reloaded next_id
  s += ",";
  jnum(s, "reload_next_id", nr ? nr->id : -1);
  s += "}";
  return put_json(s, out, cap);
}

namespace {
void acl_json(std::string &s, ClientACL &acl) {
  s += "[";
  for (int i = 0; i < acl.getNumClients(); i++) {
    ClientInfo *ci = acl.getClientByIdx(i);
    if (i) s += ",";
    s += "{";
    jhex(s, "pub", ci->id.pub_key, 32);
    s += ",";
    jnum(s, "permissions", ci->permissions);
    s += ",";
    jnum(s, "out_path_len", ci->out_path_len);
    s += ",";
    jhex(s, "out_path", ci->out_path, 64);
    s += ",";
    jnum(s, "sync_since", ci->extra.room.sync_since);
    s += ",";
    jhex(s, "shared_secret", ci->shared_secret, 32);
    s += "}";
  }
  s += "]";
}
}  // namespace

// ops: applyPermissions per client; then (if set_path) out_path/sync_since; save; reload.
extern "C" size_t MCX_FN(acl)(const uint8_t self_prv_pub[96], const mcx_acl_client *c, int n, char *out, size_t cap) {
  mesh::LocalIdentity self;
  self.readFrom(self_prv_pub, 96);
  ClientACL acl;
  std::string s = "{\"apply\":[";
  for (int i = 0; i < n; i++) {
    bool ok = acl.applyPermissions(self, c[i].pub, c[i].out_path_len == 0xFE ? 4 : 32, c[i].permissions);
    if (i) s += ",";
    s += ok ? "true" : "false";
    ClientInfo *ci = acl.getClient(c[i].pub, 32);
    if (ok && ci && c[i].out_path_len != 0xFE) {
      ci->out_path_len = c[i].out_path_len;
      memcpy(ci->out_path, c[i].out_path, 64);
      ci->extra.room.sync_since = c[i].sync_since;
    }
  }
  s += "],\"clients\":";
  acl_json(s, acl);
  FILESYSTEM fs("/");
  acl.save(&fs);
  std::vector<uint8_t> *d = fs.data(MCX_ACL_PATH);
  s += ",";
  jhex(s, "file", d ? d->data() : nullptr, d ? d->size() : 0);
  ClientACL acl2;
  acl2.load(&fs, self);
  s += ",\"reloaded\":";
  acl_json(s, acl2);
  s += "}";
  return put_json(s, out, cap);
}

extern "C" size_t MCX_FN(acl_load)(const uint8_t self_prv_pub[96], const uint8_t *file, size_t len, char *out, size_t cap) {
  mesh::LocalIdentity self;
  self.readFrom(self_prv_pub, 96);
  FILESYSTEM fs("/");
  fs.put(MCX_ACL_PATH, file, len);
  ClientACL acl;
  acl.load(&fs, self);
  std::string s;
  acl_json(s, acl);
  return put_json(s, out, cap);
}

// putClient eviction: put n clients (permissions/last_activity given), return final table.
extern "C" size_t MCX_FN(acl_put)(const uint8_t *pubs, const uint8_t *perms, const uint32_t *activity, int n,
                                  char *out, size_t cap) {
  ClientACL acl;
  std::string s = "{\"slots\":[";
  for (int i = 0; i < n; i++) {
    ClientInfo *ci = acl.putClient(mesh::Identity(pubs + 32 * i), perms[i]);
    ci->last_activity = activity[i];
    if (i) s += ",";
    char t[16];
    snprintf(t, sizeof t, "%d", (int)(ci - acl.getClientByIdx(0)));
    s += t;
  }
  s += "],\"clients\":";
  acl_json(s, acl);
  s += "}";
  return put_json(s, out, cap);
}

extern "C" int MCX_FN(advert_encode)(uint8_t type, const char *name, int has_loc, double lat, double lon,
                                     uint16_t feat1, uint16_t feat2, uint8_t out[32]) {
  if (has_loc) {
    AdvertDataBuilder b(type, name, lat, lon);
    b.setFeat1(feat1);
    b.setFeat2(feat2);
    return b.encodeTo(out);
  } else if (name) {
    AdvertDataBuilder b(type, name);
    b.setFeat1(feat1);
    b.setFeat2(feat2);
    return b.encodeTo(out);
  }
  AdvertDataBuilder b(type);
  b.setFeat1(feat1);
  b.setFeat2(feat2);
  return b.encodeTo(out);
}

extern "C" int MCX_FN(advert_parse)(const uint8_t *data, uint8_t len, mcx_advert_parsed *o) {
  memset(o, 0, sizeof *o);
  bool ok = mcx_guard::run_guarded(data, len, [&](const uint8_t *p) {
    AdvertDataParser ps(p, len);
    o->valid = ps.isValid();
    o->type = ps.getType();
    o->flags = (uint8_t)(ps.getType() | (ps.hasLatLon() ? ADV_LATLON_MASK : 0));
    o->lat = ps.getIntLat();
    o->lon = ps.getIntLon();
    o->feat1 = ps.getFeat1();
    o->feat2 = ps.getFeat2();
    strncpy(o->name, ps.getName(), 32);
  });
  return ok ? MCX_READ_ACCEPT : MCX_READ_FAULT;
}

extern "C" size_t MCX_FN(utf8_prefix)(const char *s, size_t max) { return mesh::validUtf8PrefixLength(s, max); }

extern "C" void MCX_FN(str_copy)(const char *src, size_t buf_sz, int pad, uint8_t *out) {
  // out must hold buf_sz bytes; it is prefilled with 0xAA so untouched bytes are visible.
  memset(out, 0xAA, buf_sz);
  if (pad) StrHelper::strzcpy((char *)out, src, buf_sz);
  else StrHelper::strncpy((char *)out, src, buf_sz);
}

#ifndef MCX_ZC
extern "C" int mcx_up_advert_valid_name(const char *name) { return AdvertDataParser::isValidName(name); }
extern "C" size_t mcx_up_str_ftoa(float f, int three, char *out, size_t cap) {
  const char *r = three ? StrHelper::ftoa3(f) : StrHelper::ftoa(f);
  size_t n = strlen(r);
  if (n <= cap) memcpy(out, r, n);
  return n;
}
extern "C" uint32_t mcx_up_str_from_hex(const char *src) { return StrHelper::fromHex(src); }
extern "C" size_t mcx_up_relative_time(int32_t secs, int short_fmt, char *out, size_t cap) {
  char buf[64];
  AdvertTimeHelper::formatRelativeTimeDiff(buf, secs, short_fmt != 0);
  size_t n = strlen(buf);
  if (n <= cap) memcpy(out, buf, n);
  return n;
}
#endif

// LPPWriter: items with kind = LPP type code (writeData), or 0x1000|type for writeVoltage / writeGPS.
extern "C" size_t MCX_FN(lpp_write)(uint8_t max_len, const mcx_lpp_item *items, int n, char *out, size_t cap) {
  uint8_t buf[256];
  memset(buf, 0, sizeof buf);
  LPPWriter w(buf, max_len);
  std::string s = "{\"ok\":[";
  for (int i = 0; i < n; i++) {
    const mcx_lpp_item &it = items[i];
    bool ok;
    if (it.u == 1 && it.kind == LPP_VOLTAGE) ok = w.writeVoltage(it.channel, it.a);
    else if (it.u == 1 && it.kind == LPP_GPS) ok = w.writeGPS(it.channel, it.a, it.b, it.c);
    else ok = w.writeData(it.channel, it.kind, it.a);
    if (i) s += ",";
    s += ok ? "true" : "false";
  }
  s += "],";
  jhex(s, "bytes", buf, w.length());
  s += "}";
  return put_json(s, out, cap);
}

// LPPReader: readHeader loop; known types decoded with the matching read*, others skipData.
extern "C" size_t MCX_FN(lpp_read)(const uint8_t *data, uint8_t len, char *out, size_t cap) {
  std::string s = "[";
  bool okall = mcx_guard::run_guarded(data, len, [&](const uint8_t *p) {
    LPPReader r(p, len);
    uint8_t ch, type;
    bool first = true;
    int guard = 0;
    while (guard++ < 64 && r.readHeader(ch, type)) {
      if (!first) s += ",";
      first = false;
      s += "{";
      jnum(s, "channel", ch);
      s += ",";
      jnum(s, "type", type);
      float a = 0, b = 0, c = 0;
      bool ok = true, known = true;
      switch (type) {
        case LPP_GPS: ok = r.readGPS(a, b, c); break;
        case LPP_VOLTAGE: ok = r.readVoltage(a); break;
        case LPP_CURRENT: ok = r.readCurrent(a); break;
        case LPP_POWER: ok = r.readPower(a); break;
        case LPP_TEMPERATURE: ok = r.readTemperature(a); break;
        case LPP_BAROMETRIC_PRESSURE: ok = r.readPressure(a); break;
        case LPP_RELATIVE_HUMIDITY: ok = r.readRelativeHumidity(a); break;
        case LPP_ALTITUDE: ok = r.readAltitude(a); break;
        default: known = false; r.skipData(type); break;
      }
      if (known) {
        s += ",";
        jnum(s, "ok", ok);
        s += ",";
        jf32(s, "a_bits", a);
        if (type == LPP_GPS) {
          s += ",";
          jf32(s, "b_bits", b);
          s += ",";
          jf32(s, "c_bits", c);
        }
      }
      s += "}";
    }
  });
  s += "]";
  if (!okall) s = "\"oob_read\"";
  return put_json(s, out, cap);
}

// ConfigSerializer oracle: a schema-driven ConfigSerializer subclass whose structure() replays a field list
// (mcx_cfg_object) over a value image, plus the Print number printers. Compiled twice: for upstream
// (helpers/ConfigSerializer.cpp + shim/Stream.h Arduino printers) and with -DMCX_ZC for ZephCore
// (helpers/ConfigSerializer.cpp + helpers/compat/Stream.h). ConfigSerializer itself is compiled unmodified.
#include <helpers/ConfigSerializer.h>
#include <string>
#include <vector>
#include "mcx.h"

#ifdef MCX_ZC
#define MCX_FN(x) mcx_zc_##x
#else
#define MCX_FN(x) mcx_up_##x
#endif

namespace {

struct Sink : Stream {
  std::string out;
  size_t cap;
  explicit Sink(size_t c) : cap(c) {}
  size_t write(uint8_t b) override {
    if (out.size() >= cap) return 0;
    out.push_back((char)b);
    return 1;
  }
  size_t write(const uint8_t *b, size_t n) override {
    size_t k = 0;
    while (k < n && write(b[k])) k++;
    return k;
  }
  int available() override { return 0; }
  int read() override { return -1; }
  int peek() override { return -1; }
};

struct Src : Stream {
  const uint8_t *d;
  size_t n, pos = 0;
  Src(const uint8_t *data, size_t len) : d(data), n(len) {}
  size_t write(uint8_t) override { return 0; }
  int available() override { return (int)(n - pos); }
  int read() override { return pos < n ? d[pos++] : -1; }
  int peek() override { return pos < n ? d[pos] : -1; }
};

struct Obj : ConfigSerializer {
  const mcx_cfg_object *objs = nullptr;
  int idx = 0;
  uint8_t *img = nullptr;
  std::vector<Obj> *all = nullptr;

  template <typename T> void num(const char *key, uint8_t *p) {
    T v;
    memcpy(&v, p, sizeof v);
    def(key, v);
    memcpy(p, &v, sizeof v);
  }
  void structure() override {
    const mcx_cfg_object &o = objs[idx];
    for (int i = 0; i < o.n; i++) {
      const mcx_cfg_field &f = o.fields[i];
      uint8_t *p = img + f.offset;
      switch (f.type) {
        case MCX_CFG_STR: def(f.key, (char *)p, (size_t)f.size); break;
        case MCX_CFG_BLOB: def(f.key, (void *)p, (size_t)f.size); break;
        case MCX_CFG_I32: num<int32_t>(f.key, p); break;
        case MCX_CFG_I16: num<int16_t>(f.key, p); break;
        case MCX_CFG_I8: num<int8_t>(f.key, p); break;
        case MCX_CFG_U32: num<uint32_t>(f.key, p); break;
        case MCX_CFG_U16: num<uint16_t>(f.key, p); break;
        case MCX_CFG_U8: num<uint8_t>(f.key, p); break;
        case MCX_CFG_F32: num<float>(f.key, p); break;
        case MCX_CFG_F64: num<double>(f.key, p); break;
        case MCX_CFG_BOOL: {
          bool v = *p != 0;
          def(f.key, v);
          *p = v ? 1 : 0;
          break;
        }
        case MCX_CFG_OBJ: def(f.key, (*all)[f.sub]); break;
        default: break;
      }
    }
  }
};

std::vector<Obj> build(const mcx_cfg_object *objs, int nobj, uint8_t *img) {
  std::vector<Obj> v((size_t)nobj);
  for (int i = 0; i < nobj; i++) {
    v[i].objs = objs;
    v[i].idx = i;
    v[i].img = img;
    v[i].all = &v;
  }
  return v;
}
}  // namespace

extern "C" int MCX_FN(cfg_save)(const mcx_cfg_object *objs, int nobj, uint8_t *image, size_t sink_cap, uint8_t *out,
                                size_t out_cap, size_t *out_len) {
  std::vector<Obj> v = build(objs, nobj, image);
  Sink s(sink_cap);
  bool ok = v[0].saveSerial(s);
  size_t n = s.out.size() < out_cap ? s.out.size() : out_cap;
  memcpy(out, s.out.data(), n);
  *out_len = s.out.size();
  return ok ? 1 : 0;
}

extern "C" int MCX_FN(cfg_load)(const mcx_cfg_object *objs, int nobj, uint8_t *image, const uint8_t *text,
                                size_t text_len) {
  std::vector<Obj> v = build(objs, nobj, image);
  Src s(text, text_len);
  return v[0].loadSerial(s) ? 1 : 0;
}

extern "C" size_t MCX_FN(print_double)(double value, int digits, char *out, size_t cap) {
  Sink s(4096);
  s.print(value, digits);
  size_t n = s.out.size() < cap ? s.out.size() : cap;
  memcpy(out, s.out.data(), n);
  return s.out.size();
}

extern "C" size_t MCX_FN(print_int)(int64_t value, int is_unsigned, char *out, size_t cap) {
  Sink s(4096);
  if (is_unsigned) s.print((uint32_t)value, 10);
  else s.print((int32_t)value, 10);
  size_t n = s.out.size() < cap ? s.out.size() : cap;
  memcpy(out, s.out.data(), n);
  return s.out.size();
}

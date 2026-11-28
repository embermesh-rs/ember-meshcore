/*
 * Arduino FILESYSTEM / File stand-in for the upstream oracle (upstream code picks fs::FS or
 * Adafruit_LittleFS per platform in helpers/IdentityStore.h; build.rs passes -DFILESYSTEM=McxFS and
 * force-includes this file). In-memory file table, so the real ClientACL / RegionMap save+load run on
 * the host. Same implementation as zshim/ZephyrFS.h. read() returns the bytes available (short read
 * at EOF), write() appends; open(path, "w", ...) truncates.
 */
#pragma once
#include "Stream.h"
#include <map>
#include <string>
#include <vector>

struct McxFileData { std::vector<uint8_t> bytes; };

class File : public Stream {
  McxFileData *_d = nullptr;
  size_t _pos = 0;
public:
  File() {}
  explicit File(McxFileData *d) : _d(d) {}
  File(File &&o) : _d(o._d), _pos(o._pos) { o._d = nullptr; }
  File(const File &) = delete;
  File &operator=(const File &) = delete;
  explicit operator bool() const { return _d != nullptr; }
  size_t read(uint8_t *buf, size_t size) {
    if (!_d) return 0;
    size_t n = _d->bytes.size() - _pos < size ? _d->bytes.size() - _pos : size;
    memcpy(buf, _d->bytes.data() + _pos, n);
    _pos += n;
    return n;
  }
  size_t write(const uint8_t *buf, size_t size) override {
    if (!_d) return 0;
    _d->bytes.insert(_d->bytes.end(), buf, buf + size);
    return size;
  }
  size_t write(uint8_t c) override { return write(&c, 1); }
  using Print::write;
  int read() override { uint8_t b; return read(&b, 1) == 1 ? b : -1; }
  int peek() override { return (_d && _pos < _d->bytes.size()) ? _d->bytes[_pos] : -1; }
  int available() override { return _d ? (int)(_d->bytes.size() - _pos) : 0; }
  void close() { _d = nullptr; }
};

class McxFS {
  std::map<std::string, McxFileData> _files;
public:
  McxFS() {}
  explicit McxFS(const char *) {}
  bool exists(const char *path) { return _files.count(path) != 0; }
  File open(const char *path, const char *mode = "r", bool create = false) {
    (void)create;
    if (mode[0] == 'w') { _files[path].bytes.clear(); return File(&_files[path]); }
    auto it = _files.find(path);
    return it == _files.end() ? File() : File(&it->second);
  }
  bool remove(const char *path) { return _files.erase(path) != 0; }
  bool mkdir(const char *) { return true; }
  std::vector<uint8_t> *data(const char *path) { auto it = _files.find(path); return it == _files.end() ? nullptr : &it->second.bytes; }
  void put(const char *path, const uint8_t *b, size_t n) { _files[path].bytes.assign(b, b + n); }
};

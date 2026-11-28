// Guard-page helper: run Packet::readFrom on a buffer whose end touches an unmapped page,
// so a read past `len` faults instead of silently returning garbage.
#pragma once
#include <csetjmp>
#include <csignal>
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

namespace mcx_guard {
static sigjmp_buf jb;
static void on_segv(int) { siglongjmp(jb, 1); }

// Returns false if fn faulted. fn gets a pointer p such that p[len] is unmapped.
template <typename F> static bool run_guarded(const uint8_t *src, size_t len, F fn) {
  const size_t page = (size_t)sysconf(_SC_PAGESIZE);
  uint8_t *base = (uint8_t *)mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  mprotect(base + page, page, PROT_NONE);
  uint8_t *p = base + page - len;
  if (len) memcpy(p, src, len);
  struct sigaction sa, old_segv, old_bus;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_segv;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_NODEFER;
  sigaction(SIGSEGV, &sa, &old_segv);
  sigaction(SIGBUS, &sa, &old_bus);
  bool ok = true;
  if (sigsetjmp(jb, 1) == 0) fn(p);
  else ok = false;
  sigaction(SIGSEGV, &old_segv, nullptr);
  sigaction(SIGBUS, &old_bus, nullptr);
  munmap(base, 2 * page);
  return ok;
}
}  // namespace mcx_guard

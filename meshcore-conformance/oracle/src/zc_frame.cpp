// ZephCore companion USB framing oracle. The receive state machine (usb_rx_work_fn), the session start
// (usb_session_begin), the CLI echo helper and the frame writer (zephcore_usb_companion_write_frame) are
// copied verbatim out of zephcore/adapters/usb/ZephyrCompanionUSB.cpp by build.rs (zc_usb_*.inc), and
// compiled here against a minimal stand-in for the Zephyr calls they make (ring buffer, uptime, message
// queue, logging, spinlock). The receive queue is modelled as always drained (never full); the backend
// is the CDC one (COMPANION_HAS_DTR = 1). Only one instance exists (the file's state is static).
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>
#include "companion_framing.h"
#include "mcx.h"
#include "script_env.hpp"

#define COMPANION_HAS_DTR 1
#define ARG_UNUSED(x) ((void)(x))
#define LOG_WRN(...) ((void)0)
#define LOG_DBG(...) ((void)0)
#define LOG_INF(...) ((void)0)
#define LOG_ERR(...) ((void)0)
#define K_NO_WAIT 0

struct k_work {};
struct device {};
struct k_spinlock {};
typedef int k_spinlock_key_t;
struct ring_buf {
  std::vector<uint8_t> d;
  size_t pos = 0;
  size_t cap = 0;
};
struct k_msgq {};

static uint32_t mcx_now;
static mcx_script::Log mcx_log;
static uint32_t k_uptime_get_32(void) { return mcx_now; }
static uint32_t ring_buf_get(struct ring_buf *r, uint8_t *b, uint32_t n) {
  uint32_t k = 0;
  while (k < n && r->pos < r->d.size()) b[k++] = r->d[r->pos++];
  return k;
}
static uint32_t ring_buf_space_get(struct ring_buf *r) { return (uint32_t)(r->cap - r->d.size()); }
static uint32_t ring_buf_put(struct ring_buf *r, const uint8_t *b, uint32_t n) {
  r->d.insert(r->d.end(), b, b + n);
  return n;
}
static k_spinlock_key_t k_spin_lock(struct k_spinlock *) { return 0; }
static void k_spin_unlock(struct k_spinlock *, k_spinlock_key_t) {}
static void uart_irq_tx_enable(const struct device *) {}
static int k_msgq_put(struct k_msgq *, const void *item, int) {
  const struct frame *f = (const struct frame *)item;
  mcx_log.begin("frame");
  mcx_log.h("bytes", f->buf, f->len);
  mcx_log.end();
  return 0;
}
static void zephcore_usb_companion_write_text(const char *s, size_t n) {
  mcx_log.begin("echo");
  mcx_log.h("bytes", (const uint8_t *)s, n);
  mcx_log.end();
}
static void usb_link_update(void) {}
static void zc_pm_block_sleep(void) {}

#include "zc_usb_decls.inc"

static struct device mcx_dev;
static const struct device *usb_dev;
static struct ring_buf usb_ring_buf;
static uint8_t usb_rx_buf[MAX_FRAME_SIZE];
static enum usb_rx_state usb_rx_st;
static uint16_t usb_rx_idx;
static uint16_t usb_frame_len;
static uint32_t usb_frame_start_time;
static struct ring_buf usb_tx_ring_buf;
static struct k_spinlock usb_tx_lock;
static const struct companion_link_cbs *s_link;
static struct k_msgq usb_recv_queue;
static bool usb_session_active;
static bool usb_link_up;
static void (*s_cli_line_cb)(const char *line);
static char usb_text_line[USB_TEXT_LINE_MAX];
static uint8_t usb_text_len;
static bool usb_text_banner_sent;
static bool usb_session_is_text;

static void mcx_cli_line(const char *line) {
  mcx_log.begin("cli");
  mcx_log.h("line", (const uint8_t *)line, strlen(line));
  mcx_log.end();
}

#include "zc_usb_fns.inc"

static int mcx_live = 0;
static void mcx_reset() {
  usb_dev = &mcx_dev;
  usb_ring_buf = ring_buf();
  usb_tx_ring_buf = ring_buf();
  usb_tx_ring_buf.cap = 4096;  // USB_TX_RING_BUF_SIZE is board config; large enough for one frame
  usb_rx_st = USB_RX_IDLE;
  usb_rx_idx = usb_frame_len = 0;
  usb_frame_start_time = 0;
  s_link = nullptr;
  usb_session_active = usb_link_up = false;
  s_cli_line_cb = mcx_cli_line;
  usb_text_len = 0;
  usb_text_banner_sent = usb_session_is_text = false;
  mcx_log.buf.clear();
  mcx_log.now = &mcx_now;
  mcx_now = 0;
}

extern "C" void *mcx_zc_frame_new(void) {
  if (mcx_live) return nullptr;
  mcx_live = 1;
  mcx_reset();
  return &mcx_dev;
}
extern "C" void mcx_zc_frame_free(void *) { mcx_live = 0; }
extern "C" void mcx_zc_frame_feed(void *, const uint8_t *bytes, size_t n, uint32_t now) {
  mcx_now = now;
  ring_buf_put(&usb_ring_buf, bytes, (uint32_t)n);
  usb_rx_work_fn(nullptr);
}
extern "C" size_t mcx_zc_frame_events(void *, char *out, size_t cap) { return mcx_log.take(out, cap); }
extern "C" size_t mcx_zc_frame_encode(const uint8_t *src, size_t len, uint8_t *out, size_t out_cap, size_t *written) {
  usb_dev = &mcx_dev;
  usb_tx_ring_buf = ring_buf();
  usb_tx_ring_buf.cap = 4096;
  size_t r = zephcore_usb_companion_write_frame(src, len);
  size_t n = usb_tx_ring_buf.d.size();
  memcpy(out, usb_tx_ring_buf.d.data(), n < out_cap ? n : out_cap);
  *written = n;
  return r;
}

#pragma once
// Host stand-in for the Zephyr kernel surface ZephCore's CLI uses (oracle only).
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <zephyr/sys/util.h>
#ifdef __cplusplus
extern "C" {
#endif
int64_t k_uptime_get(void);
uint32_t k_uptime_get_32(void);
int32_t k_msleep(int32_t ms);
// Whole seconds of uptime, rounded down, as Zephyr's own.
static inline uint32_t k_uptime_seconds(void) { return (uint32_t)(k_uptime_get() / 1000); }
typedef struct { int64_t ticks; } k_timeout_t;
#define K_MSEC(ms) ((k_timeout_t){(int64_t)(ms)})
#define K_SECONDS(s) ((k_timeout_t){(int64_t)(s) * 1000})
#define K_NO_WAIT ((k_timeout_t){0})
#define K_FOREVER ((k_timeout_t){-1})
struct k_work;
typedef void (*k_work_handler_t)(struct k_work *work);
struct k_work { k_work_handler_t handler; };
struct k_work_delayable { struct k_work work; int scheduled; };
void mcx_k_work_record(const char *what, struct k_work_delayable *dw, k_timeout_t t);
static inline void k_work_init(struct k_work *w, k_work_handler_t h) { w->handler = h; }
static inline void k_work_init_delayable(struct k_work_delayable *dw, k_work_handler_t h) { dw->work.handler = h; dw->scheduled = 0; }
static inline int k_work_schedule(struct k_work_delayable *dw, k_timeout_t t) { dw->scheduled = 1; mcx_k_work_record("schedule", dw, t); return 1; }
static inline int k_work_reschedule(struct k_work_delayable *dw, k_timeout_t t) { dw->scheduled = 1; mcx_k_work_record("reschedule", dw, t); return 1; }
static inline int k_work_cancel_delayable(struct k_work_delayable *dw) { dw->scheduled = 0; return 0; }
static inline int k_work_submit(struct k_work *w) { (void)w; return 1; }
static inline struct k_work_delayable *k_work_delayable_from_work(struct k_work *w) { return (struct k_work_delayable *)w; }
typedef struct k_thread *k_tid_t;
struct k_mutex { int dummy; };
static inline int k_mutex_init(struct k_mutex *m) { (void)m; return 0; }
static inline int k_mutex_lock(struct k_mutex *m, k_timeout_t t) { (void)m; (void)t; return 0; }
static inline int k_mutex_unlock(struct k_mutex *m) { (void)m; return 0; }
#define K_MUTEX_DEFINE(name) struct k_mutex name
#ifdef __cplusplus
}
#endif
#ifndef CONTAINER_OF
#define CONTAINER_OF(ptr, type, field) ((type *)(((char *)(ptr)) - offsetof(type, field)))
#endif
#ifndef ARRAY_SIZE
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#endif

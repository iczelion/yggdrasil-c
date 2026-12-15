/* Cooperative select-based event loop for gateway sockets and timers. */
#ifndef YGGDRASIL_EVENT_LOOP_H
#define YGGDRASIL_EVENT_LOOP_H

#include <stdint.h>
#include <stddef.h>

typedef struct ygg_event_loop ygg_event_loop;
typedef uintptr_t ygg_event_socket;
typedef uint64_t ygg_event_id;

#define YGG_EVENT_SOCKET_INVALID ((ygg_event_socket)UINTPTR_MAX)
#define YGG_EVENT_LOOP_MAX_SOCKETS 96u
#define YGG_EVENT_LOOP_MAX_TIMERS 128u
#define YGG_EVENT_LOOP_MAX_DELAY_MS 0x7fffffffu

typedef enum ygg_event_mask {
    YGG_EVENT_READ = 0x01,
    YGG_EVENT_WRITE = 0x02,
    YGG_EVENT_EXCEPT = 0x04
} ygg_event_mask;

typedef enum ygg_event_loop_result {
    YGG_EVENT_LOOP_OK = 0,
    YGG_EVENT_LOOP_STOPPED = 1,
    YGG_EVENT_LOOP_ERR_ARGUMENT = -1,
    YGG_EVENT_LOOP_ERR_LIMIT = -2,
    YGG_EVENT_LOOP_ERR_NOT_FOUND = -3,
    YGG_EVENT_LOOP_ERR_SOCKET = -4
} ygg_event_loop_result;

typedef void (*ygg_event_socket_fn)(ygg_event_loop *loop,
                                    ygg_event_id watch_id,
                                    ygg_event_socket socket,
                                    unsigned events, void *context);
typedef void (*ygg_event_timer_fn)(ygg_event_loop *loop,
                                   ygg_event_id timer_id, void *context);

/* Single-thread-affine and cooperative. Windows callers must initialize
 * Winsock (iw_tcp_init does this). No callback is invoked concurrently.
 * Callbacks may add/update/remove watches and schedule/cancel timers. */
ygg_event_loop *ygg_event_loop_create(void);
void ygg_event_loop_destroy(ygg_event_loop *loop);

/* Socket values are native SOCKET handles on Windows and file descriptors on
 * POSIX, cast to ygg_event_socket. The loop does not close watched sockets. */
ygg_event_loop_result ygg_event_loop_add_socket(
    ygg_event_loop *loop, ygg_event_socket socket, unsigned events,
    ygg_event_socket_fn callback, void *context, ygg_event_id *watch_id_out);
ygg_event_loop_result ygg_event_loop_update_socket(
    ygg_event_loop *loop, ygg_event_id watch_id, unsigned events);
ygg_event_loop_result ygg_event_loop_remove_socket(
    ygg_event_loop *loop, ygg_event_id watch_id);

/* One-shot timers. Delay is relative to the XP-safe 32-bit tick counter;
 * delays must not exceed 2^31-1 milliseconds. */
ygg_event_loop_result ygg_event_loop_add_timer(
    ygg_event_loop *loop, uint32_t delay_ms,
    ygg_event_timer_fn callback, void *context, ygg_event_id *timer_id_out);
ygg_event_loop_result ygg_event_loop_cancel_timer(
    ygg_event_loop *loop, ygg_event_id timer_id);

/* Run one cooperative turn. max_wait_ms is also capped at 2^31-1. */
ygg_event_loop_result ygg_event_loop_run_once(ygg_event_loop *loop,
                                               uint32_t max_wait_ms);
ygg_event_loop_result ygg_event_loop_run(ygg_event_loop *loop);
void ygg_event_loop_stop(ygg_event_loop *loop);
int ygg_event_loop_is_stopped(const ygg_event_loop *loop);
int ygg_event_loop_last_os_error(const ygg_event_loop *loop);

#endif /* YGGDRASIL_EVENT_LOOP_H */

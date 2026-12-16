/* Cooperative XP-compatible select loop with wrap-safe one-shot timers. */
#include "yggstack/event_loop.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef FD_SETSIZE
#define FD_SETSIZE 128
#endif
#include <winsock2.h>
#else
#include <errno.h>
#include <limits.h>
#include <sys/select.h>
#include <sys/time.h>
#include <unistd.h>
#endif

typedef struct ygg_socket_watch {
    int active;
    ygg_event_id id;
    ygg_event_socket socket;
    unsigned events;
    ygg_event_socket_fn callback;
    void *context;
} ygg_socket_watch;

typedef struct ygg_timer_watch {
    int active;
    ygg_event_id id;
    uint32_t deadline;
    ygg_event_timer_fn callback;
    void *context;
} ygg_timer_watch;

struct ygg_event_loop {
    ygg_socket_watch sockets[YGG_EVENT_LOOP_MAX_SOCKETS];
    ygg_timer_watch timers[YGG_EVENT_LOOP_MAX_TIMERS];
    ygg_event_id next_id;
    int stopped;
    int last_os_error;
};

typedef struct ready_socket {
    ygg_event_id id;
    ygg_event_socket socket;
    unsigned events;
} ready_socket;

static ygg_event_id next_id(ygg_event_loop *loop)
{
    ygg_event_id id = loop->next_id++;
    if (id == 0)
        id = loop->next_id++;
    if (loop->next_id == 0)
        loop->next_id = 1;
    return id;
}

static int valid_events(unsigned events)
{
    const unsigned allowed = YGG_EVENT_READ | YGG_EVENT_WRITE | YGG_EVENT_EXCEPT;
    return events != 0 && (events & ~allowed) == 0;
}

static ygg_socket_watch *find_socket_watch(ygg_event_loop *loop,
                                            ygg_event_id id)
{
    size_t i;
    for (i = 0; i < YGG_EVENT_LOOP_MAX_SOCKETS; i++) {
        if (loop->sockets[i].active && loop->sockets[i].id == id)
            return &loop->sockets[i];
    }
    return NULL;
}

static ygg_timer_watch *find_timer_watch(ygg_event_loop *loop,
                                          ygg_event_id id)
{
    size_t i;
    for (i = 0; i < YGG_EVENT_LOOP_MAX_TIMERS; i++) {
        if (loop->timers[i].active && loop->timers[i].id == id)
            return &loop->timers[i];
    }
    return NULL;
}

/* GetTickCount wraps at 2^32. All scheduled delays are less than 2^31, so
 * unsigned deltas distinguish a nearby deadline from one already expired. */
static int deadline_due(uint32_t now, uint32_t deadline)
{
    return (uint32_t)(now - deadline) < 0x80000000u;
}

static uint32_t deadline_remaining(uint32_t now, uint32_t deadline)
{
    uint32_t remaining = (uint32_t)(deadline - now);
    return remaining > YGG_EVENT_LOOP_MAX_DELAY_MS ? 0u : remaining;
}

static int native_select(ygg_event_loop *loop,
                         fd_set *read_set, fd_set *write_set,
                         fd_set *except_set, struct timeval *timeout,
                         int max_fd)
{
#ifdef _WIN32
    int result;
    (void)max_fd;
    result = select(0, read_set, write_set, except_set, timeout);
    if (result == SOCKET_ERROR) {
        struct timeval nap;
        loop->last_os_error = WSAGetLastError();
        if (loop->last_os_error == WSAEINTR ||
            loop->last_os_error == WSAENETDOWN ||
            loop->last_os_error == WSAENETRESET) {
            nap.tv_sec = 0;
            nap.tv_usec = 100000;
            (void)select(0, NULL, NULL, NULL, &nap);
            return 0;
        }
        return -1;
    }
#else
    int result = select(max_fd + 1, read_set, write_set, except_set, timeout);
    if (result < 0) {
        loop->last_os_error = errno;
        if (errno == EINTR || errno == ENETDOWN || errno == ENETRESET) {
            struct timeval nap;
            nap.tv_sec = 0;
            nap.tv_usec = 100000;
            (void)select(0, NULL, NULL, NULL, &nap);
            return 0;
        }
        return -1;
    }
#endif
    return result;
}

ygg_event_loop *ygg_event_loop_create(void)
{
    ygg_event_loop *loop = (ygg_event_loop *)calloc(1, sizeof *loop);
    if (loop != NULL)
        loop->next_id = 1;
    return loop;
}

void ygg_event_loop_destroy(ygg_event_loop *loop)
{
    if (loop != NULL) {
        memset(loop, 0, sizeof *loop);
        free(loop);
    }
}

ygg_event_loop_result ygg_event_loop_add_socket(
    ygg_event_loop *loop, ygg_event_socket socket, unsigned events,
    ygg_event_socket_fn callback, void *context, ygg_event_id *watch_id_out)
{
    size_t i;
    if (loop == NULL || callback == NULL || watch_id_out == NULL ||
        socket == YGG_EVENT_SOCKET_INVALID || !valid_events(events))
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
#ifndef _WIN32
    if (socket > (ygg_event_socket)INT_MAX ||
        socket >= (ygg_event_socket)FD_SETSIZE)
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
#endif
    for (i = 0; i < YGG_EVENT_LOOP_MAX_SOCKETS; i++) {
        if (loop->sockets[i].active && loop->sockets[i].socket == socket)
            return YGG_EVENT_LOOP_ERR_ARGUMENT;
    }
    for (i = 0; i < YGG_EVENT_LOOP_MAX_SOCKETS; i++) {
        if (!loop->sockets[i].active) {
            ygg_socket_watch *watch = &loop->sockets[i];
            watch->active = 1;
            watch->id = next_id(loop);
            watch->socket = socket;
            watch->events = events;
            watch->callback = callback;
            watch->context = context;
            *watch_id_out = watch->id;
            return YGG_EVENT_LOOP_OK;
        }
    }
    return YGG_EVENT_LOOP_ERR_LIMIT;
}

ygg_event_loop_result ygg_event_loop_update_socket(
    ygg_event_loop *loop, ygg_event_id watch_id, unsigned events)
{
    ygg_socket_watch *watch;
    if (loop == NULL || !valid_events(events))
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
    watch = find_socket_watch(loop, watch_id);
    if (watch == NULL)
        return YGG_EVENT_LOOP_ERR_NOT_FOUND;
    watch->events = events;
    return YGG_EVENT_LOOP_OK;
}

ygg_event_loop_result ygg_event_loop_remove_socket(
    ygg_event_loop *loop, ygg_event_id watch_id)
{
    ygg_socket_watch *watch;
    if (loop == NULL)
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
    watch = find_socket_watch(loop, watch_id);
    if (watch == NULL)
        return YGG_EVENT_LOOP_ERR_NOT_FOUND;
    memset(watch, 0, sizeof *watch);
    return YGG_EVENT_LOOP_OK;
}

ygg_event_loop_result ygg_event_loop_add_timer(
    ygg_event_loop *loop, uint32_t delay_ms,
    ygg_event_timer_fn callback, void *context, ygg_event_id *timer_id_out)
{
    size_t i;
    if (loop == NULL || callback == NULL || timer_id_out == NULL ||
        delay_ms > YGG_EVENT_LOOP_MAX_DELAY_MS)
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
    for (i = 0; i < YGG_EVENT_LOOP_MAX_TIMERS; i++) {
        if (!loop->timers[i].active) {
            ygg_timer_watch *timer = &loop->timers[i];
            timer->active = 1;
            timer->id = next_id(loop);
            timer->deadline = (uint32_t)iw_now_ms() + delay_ms;
            timer->callback = callback;
            timer->context = context;
            *timer_id_out = timer->id;
            return YGG_EVENT_LOOP_OK;
        }
    }
    return YGG_EVENT_LOOP_ERR_LIMIT;
}

ygg_event_loop_result ygg_event_loop_cancel_timer(
    ygg_event_loop *loop, ygg_event_id timer_id)
{
    ygg_timer_watch *timer;
    if (loop == NULL)
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
    timer = find_timer_watch(loop, timer_id);
    if (timer == NULL)
        return YGG_EVENT_LOOP_ERR_NOT_FOUND;
    memset(timer, 0, sizeof *timer);
    return YGG_EVENT_LOOP_OK;
}

ygg_event_loop_result ygg_event_loop_run_once(ygg_event_loop *loop,
                                               uint32_t max_wait_ms)
{
    fd_set read_set, write_set, except_set;
    struct timeval timeout;
    uint32_t now;
    uint32_t wait_ms;
    int max_fd = -1;
    int socket_count = 0;
    int selected = 0;
    size_t i;
    ready_socket ready[YGG_EVENT_LOOP_MAX_SOCKETS];
    size_t ready_count = 0;
    ygg_event_id due[YGG_EVENT_LOOP_MAX_TIMERS];
    size_t due_count = 0;

    if (loop == NULL)
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
    if (loop->stopped)
        return YGG_EVENT_LOOP_STOPPED;
    if (max_wait_ms > YGG_EVENT_LOOP_MAX_DELAY_MS)
        max_wait_ms = YGG_EVENT_LOOP_MAX_DELAY_MS;
    loop->last_os_error = 0;

    now = (uint32_t)iw_now_ms();
    wait_ms = max_wait_ms;
    for (i = 0; i < YGG_EVENT_LOOP_MAX_TIMERS; i++) {
        if (loop->timers[i].active) {
            uint32_t remaining = deadline_remaining(now,
                                                    loop->timers[i].deadline);
            if (remaining < wait_ms)
                wait_ms = remaining;
        }
    }

    FD_ZERO(&read_set);
    FD_ZERO(&write_set);
    FD_ZERO(&except_set);
    for (i = 0; i < YGG_EVENT_LOOP_MAX_SOCKETS; i++) {
        ygg_socket_watch *watch = &loop->sockets[i];
        if (!watch->active)
            continue;
        socket_count++;
#ifdef _WIN32
        {
            SOCKET socket = (SOCKET)watch->socket;
            if ((watch->events & YGG_EVENT_READ) != 0)
                FD_SET(socket, &read_set);
            if ((watch->events & YGG_EVENT_WRITE) != 0)
                FD_SET(socket, &write_set);
            if ((watch->events & YGG_EVENT_EXCEPT) != 0)
                FD_SET(socket, &except_set);
        }
#else
        {
            int socket = (int)watch->socket;
            if ((watch->events & YGG_EVENT_READ) != 0)
                FD_SET(socket, &read_set);
            if ((watch->events & YGG_EVENT_WRITE) != 0)
                FD_SET(socket, &write_set);
            if ((watch->events & YGG_EVENT_EXCEPT) != 0)
                FD_SET(socket, &except_set);
            if (socket > max_fd)
                max_fd = socket;
        }
#endif
    }

    /* Wait. The host clock can be coarse (GetTickCount advances every
     * ~15.6 ms), so one sleep of `wait_ms` may return before the timer
     * clock has advanced past a short deadline. Re-wait until something
     * is due, a socket wakes us, or the budget is spent. */
    {
        uint32_t budget_start = (uint32_t)iw_now_ms();
        for (;;) {
            uint32_t spent;
            timeout.tv_sec = (long)(wait_ms / 1000u);
            timeout.tv_usec = (long)((wait_ms % 1000u) * 1000u);
            if (socket_count != 0) {
                selected = native_select(loop, &read_set, &write_set,
                                         &except_set, &timeout, max_fd);
                if (selected < 0)
                    return YGG_EVENT_LOOP_ERR_SOCKET;
            } else if (wait_ms != 0) {
                iw_sleep_ms(wait_ms);
            }
            spent = (uint32_t)iw_now_ms() - budget_start;
            if (selected > 0 || wait_ms == 0 || spent >= max_wait_ms)
                break;
            now = (uint32_t)iw_now_ms();
            {
                int due_seen = 0;
                uint32_t next_wait = max_wait_ms - spent;
                for (i = 0; i < YGG_EVENT_LOOP_MAX_TIMERS; i++) {
                    if (!loop->timers[i].active)
                        continue;
                    if (deadline_due(now, loop->timers[i].deadline)) {
                        due_seen = 1;
                        break;
                    }
                    {
                        uint32_t remaining =
                            deadline_remaining(now, loop->timers[i].deadline);
                        if (remaining < next_wait)
                            next_wait = remaining;
                    }
                }
                if (due_seen)
                    break;
                wait_ms = next_wait != 0 ? next_wait : 1u;
            }
        }
    }

    if (selected > 0) {
        for (i = 0; i < YGG_EVENT_LOOP_MAX_SOCKETS; i++) {
            ygg_socket_watch *watch = &loop->sockets[i];
            unsigned events = 0;
            if (!watch->active)
                continue;
#ifdef _WIN32
            {
                SOCKET socket = (SOCKET)watch->socket;
                if ((watch->events & YGG_EVENT_READ) != 0 &&
                    FD_ISSET(socket, &read_set))
                    events |= YGG_EVENT_READ;
                if ((watch->events & YGG_EVENT_WRITE) != 0 &&
                    FD_ISSET(socket, &write_set))
                    events |= YGG_EVENT_WRITE;
                if ((watch->events & YGG_EVENT_EXCEPT) != 0 &&
                    FD_ISSET(socket, &except_set))
                    events |= YGG_EVENT_EXCEPT;
            }
#else
            {
                int socket = (int)watch->socket;
                if ((watch->events & YGG_EVENT_READ) != 0 &&
                    FD_ISSET(socket, &read_set))
                    events |= YGG_EVENT_READ;
                if ((watch->events & YGG_EVENT_WRITE) != 0 &&
                    FD_ISSET(socket, &write_set))
                    events |= YGG_EVENT_WRITE;
                if ((watch->events & YGG_EVENT_EXCEPT) != 0 &&
                    FD_ISSET(socket, &except_set))
                    events |= YGG_EVENT_EXCEPT;
            }
#endif
            if (events != 0) {
                ready[ready_count].id = watch->id;
                ready[ready_count].socket = watch->socket;
                ready[ready_count].events = events;
                ready_count++;
            }
        }
    }

    /* Snapshot due timers before callbacks. Timers scheduled by a callback
     * fire on the next run_once turn, even if their delay is zero. */
    now = (uint32_t)iw_now_ms();
    for (i = 0; i < YGG_EVENT_LOOP_MAX_TIMERS; i++) {
        if (loop->timers[i].active &&
            deadline_due(now, loop->timers[i].deadline))
            due[due_count++] = loop->timers[i].id;
    }

    for (i = 0; i < ready_count && !loop->stopped; i++) {
        ygg_socket_watch *watch = find_socket_watch(loop, ready[i].id);
        if (watch != NULL)
            watch->callback(loop, watch->id, ready[i].socket,
                            ready[i].events, watch->context);
    }
    for (i = 0; i < due_count && !loop->stopped; i++) {
        ygg_timer_watch *timer = find_timer_watch(loop, due[i]);
        if (timer != NULL) {
            ygg_event_timer_fn callback = timer->callback;
            void *context = timer->context;
            ygg_event_id id = timer->id;
            memset(timer, 0, sizeof *timer);
            callback(loop, id, context);
        }
    }
    return loop->stopped ? YGG_EVENT_LOOP_STOPPED : YGG_EVENT_LOOP_OK;
}

ygg_event_loop_result ygg_event_loop_run(ygg_event_loop *loop)
{
    ygg_event_loop_result result;
    if (loop == NULL)
        return YGG_EVENT_LOOP_ERR_ARGUMENT;
    while (!loop->stopped) {
        result = ygg_event_loop_run_once(loop, 1000u);
        if (result < 0)
            return result;
    }
    return YGG_EVENT_LOOP_STOPPED;
}

void ygg_event_loop_stop(ygg_event_loop *loop)
{
    if (loop != NULL)
        loop->stopped = 1;
}

int ygg_event_loop_is_stopped(const ygg_event_loop *loop)
{
    return loop != NULL && loop->stopped;
}

int ygg_event_loop_last_os_error(const ygg_event_loop *loop)
{
    return loop == NULL ? 0 : loop->last_os_error;
}

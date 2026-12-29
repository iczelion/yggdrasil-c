/* ironwood-c: portable platform layer - threads, mutexes, message queue.
 * Replaces Go's phony actor inboxes: one queue per actor, one consumer.
 * Win32 (XP+) and POSIX (pthreads) implementations; core stays C23.
 * XP note: no CONDITION_VARIABLE/SRWLOCK (Vista+) - the queue uses a
 * mutex + auto-reset event on Windows instead of a condition variable. */
#ifndef IRONWOOD_IW_PLATFORM_H
#define IRONWOOD_IW_PLATFORM_H

#include <stdint.h>
#include <stddef.h>

typedef struct iw_mutex iw_mutex;
typedef struct iw_thread iw_thread;
typedef struct iw_queue iw_queue;

/* One inter-thread message: small header + payload. */
typedef struct iw_msg {
    uint32_t type;
    void *data;
    size_t len;
    void (*free_fn)(void *data);   /* called by iw_msg_free if data != NULL */
    struct iw_msg *next;
} iw_msg;

iw_msg *iw_msg_new(uint32_t type, void *data, size_t len,
                   void (*free_fn)(void *data));
void iw_msg_free(iw_msg *m);       /* payload via free_fn, then the node */

/* Mutex */
iw_mutex *iw_mutex_create(void);
void iw_mutex_destroy(iw_mutex *m);
void iw_mutex_lock(iw_mutex *m);
void iw_mutex_unlock(iw_mutex *m);
int  iw_mutex_trylock(iw_mutex *m);  /* 1 acquired, 0 busy */

/* Thread: create/join, handle owned by the wrapper (join frees it). */
iw_thread *iw_thread_create(void *(*fn)(void *), void *arg);
int iw_thread_join(iw_thread *t);    /* 0 ok */

/* Queue: blocking FIFO with close(). Push wakes one popper; close wakes
 * all remaining poppers (they then get NULL). This is the phony.Inbox.
 * Destroy is only safe after all poppers have joined. */
iw_queue *iw_queue_create(void);
void iw_queue_destroy(iw_queue *q);  /* frees pending messages, then the queue */
void iw_queue_push(iw_queue *q, iw_msg *m);
iw_msg *iw_queue_pop(iw_queue *q);   /* NULL when closed and empty */
/* NULL on timeout or closed-and-empty. */
iw_msg *iw_queue_pop_timeout(iw_queue *q, uint64_t timeout_ms);
iw_msg *iw_queue_try_pop(iw_queue *q);
void iw_queue_close(iw_queue *q);
int iw_queue_is_closed(iw_queue *q);
size_t iw_queue_len(iw_queue *q);

/* Monotonic-ish milliseconds (Win32: GetTickCount, wrap-safe deltas). */
uint64_t iw_now_ms(void);
uint64_t iw_now_ns(void);
uint64_t iw_unix_seconds(void); /* wall-clock seconds (Go time.Now().Unix()) */
/* Test seam: replace the wall-clock source behind iw_unix_seconds()
 * (NULL restores the OS clock). Default behaviour is the OS clock. */
void iw_platform_set_unix_seconds_fn(uint64_t (*fn)(void));

/* Blocking sleep (Sleep / nanosleep). */
void iw_sleep_ms(uint64_t ms);

#endif /* IRONWOOD_IW_PLATFORM_H */

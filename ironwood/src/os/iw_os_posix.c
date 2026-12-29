/* ironwood-c: POSIX platform backend (Linux, macOS, OpenWRT, *BSD).
 * pthreads + condition variables; no dependencies beyond libc/pthreads. */
#if !defined(_WIN32)

/* Strict -std=c23 hides POSIX declarations unless requested explicitly. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif

#include "ironwood/iw_platform.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

/* ---- mutex ---- */

struct iw_mutex {
    pthread_mutex_t m;
};

iw_mutex *iw_mutex_create(void)
{
    iw_mutex *m = (iw_mutex *)malloc(sizeof *m);
    if (!m)
        return NULL;
    if (pthread_mutex_init(&m->m, NULL) != 0) {
        free(m);
        return NULL;
    }
    return m;
}

void iw_mutex_destroy(iw_mutex *m)
{
    if (!m)
        return;
    pthread_mutex_destroy(&m->m);
    free(m);
}

void iw_mutex_lock(iw_mutex *m)   { pthread_mutex_lock(&m->m); }
void iw_mutex_unlock(iw_mutex *m) { pthread_mutex_unlock(&m->m); }

int iw_mutex_trylock(iw_mutex *m)
{
    return pthread_mutex_trylock(&m->m) == 0 ? 1 : 0;
}

/* ---- thread ---- */

struct iw_thread {
    pthread_t t;
};

iw_thread *iw_thread_create(void *(*fn)(void *), void *arg)
{
    iw_thread *t;
    if (!fn)
        return NULL;
    t = (iw_thread *)malloc(sizeof *t);
    if (!t)
        return NULL;
    if (pthread_create(&t->t, NULL, fn, arg) != 0) {
        free(t);
        return NULL;
    }
    return t;
}

int iw_thread_join(iw_thread *t)
{
    int rc;
    if (!t)
        return -1;
    rc = pthread_join(t->t, NULL);
    free(t);
    return rc == 0 ? 0 : -1;
}

/* ---- queue ---- */

struct iw_queue {
    pthread_mutex_t lock;
    pthread_cond_t cv;
    iw_msg *head, *tail;
    int closed;
    size_t len;
};

iw_queue *iw_queue_create(void)
{
    iw_queue *q = (iw_queue *)malloc(sizeof *q);
    if (!q)
        return NULL;
    if (pthread_mutex_init(&q->lock, NULL) != 0) {
        free(q);
        return NULL;
    }
    if (pthread_cond_init(&q->cv, NULL) != 0) {
        pthread_mutex_destroy(&q->lock);
        free(q);
        return NULL;
    }
    q->head = q->tail = NULL;
    q->closed = 0;
    q->len = 0;
    return q;
}

void iw_queue_push(iw_queue *q, iw_msg *m)
{
    if (!q || !m)
        return;
    pthread_mutex_lock(&q->lock);
    if (q->tail)
        q->tail->next = m;
    else
        q->head = m;
    q->tail = m;
    q->len++;
    pthread_cond_signal(&q->cv);
    pthread_mutex_unlock(&q->lock);
}

iw_msg *iw_queue_pop(iw_queue *q)
{
    iw_msg *m;
    pthread_mutex_lock(&q->lock);
    while (!q->head && !q->closed)
        pthread_cond_wait(&q->cv, &q->lock);
    m = q->head;
    if (m) {
        q->head = m->next;
        if (!q->head)
            q->tail = NULL;
        q->len--;
    }
    pthread_mutex_unlock(&q->lock);
    if (m)
        m->next = NULL;
    return m;
}

iw_msg *iw_queue_try_pop(iw_queue *q)
{
    iw_msg *m;
    pthread_mutex_lock(&q->lock);
    m = q->head;
    if (m) {
        q->head = m->next;
        if (!q->head)
            q->tail = NULL;
        q->len--;
    }
    pthread_mutex_unlock(&q->lock);
    if (m)
        m->next = NULL;
    return m;
}

iw_msg *iw_queue_pop_timeout(iw_queue *q, uint64_t timeout_ms)
{
    iw_msg *m;
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000u);
    deadline.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&q->lock);
    while (!q->head && !q->closed) {
        if (pthread_cond_timedwait(&q->cv, &q->lock, &deadline) != 0)
            break; /* timed out */
    }
    m = q->head;
    if (m) {
        q->head = m->next;
        if (!q->head)
            q->tail = NULL;
        q->len--;
    }
    pthread_mutex_unlock(&q->lock);
    if (m)
        m->next = NULL;
    return m;
}

void iw_queue_close(iw_queue *q)
{
    if (!q)
        return;
    pthread_mutex_lock(&q->lock);
    q->closed = 1;
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->lock);
}

int iw_queue_is_closed(iw_queue *q)
{
    int c;
    if (!q)
        return 1;
    pthread_mutex_lock(&q->lock);
    c = q->closed;
    pthread_mutex_unlock(&q->lock);
    return c;
}

size_t iw_queue_len(iw_queue *q)
{
    size_t n;
    if (!q)
        return 0;
    pthread_mutex_lock(&q->lock);
    n = q->len;
    pthread_mutex_unlock(&q->lock);
    return n;
}

void iw_queue_destroy(iw_queue *q)
{
    iw_msg *m;
    if (!q)
        return;
    while ((m = iw_queue_try_pop(q)) != NULL)
        iw_msg_free(m);
    pthread_cond_destroy(&q->cv);
    pthread_mutex_destroy(&q->lock);
    free(q);
}

/* ---- time ---- */

uint64_t iw_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

uint64_t iw_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t (*iw_unix_fn)(void) = NULL;

void iw_platform_set_unix_seconds_fn(uint64_t (*fn)(void))
{
    iw_unix_fn = fn;
}

uint64_t iw_unix_seconds(void)
{
    return iw_unix_fn != NULL ? iw_unix_fn() : (uint64_t)time(NULL);
}

#endif /* !_WIN32 */


/* Blocking sleep (nanosleep). */
void iw_sleep_ms(uint64_t ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

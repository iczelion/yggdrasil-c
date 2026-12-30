/* ironwood-c: Win32 platform backend (Windows XP and later).
 * Deliberately avoids Vista+ APIs: no CONDITION_VARIABLE, no SRWLOCK,
 * no GetTickCount64. Queue = CRITICAL_SECTION + auto-reset event. */
#if defined(_WIN32)

#include "ironwood/iw_platform.h"

#include <windows.h>
#include <stdlib.h>
#include <time.h>

/* ---- mutex ---- */

struct iw_mutex {
    CRITICAL_SECTION cs;
};

iw_mutex *iw_mutex_create(void)
{
    iw_mutex *m = (iw_mutex *)malloc(sizeof *m);
    if (!m)
        return NULL;
    /* AndSpinCount variant never raises on low memory (plain
     * InitializeCriticalSection can on pre-Vista). */
    if (!InitializeCriticalSectionAndSpinCount(&m->cs, 4000)) {
        free(m);
        return NULL;
    }
    return m;
}

void iw_mutex_destroy(iw_mutex *m)
{
    if (!m)
        return;
    DeleteCriticalSection(&m->cs);
    free(m);
}

void iw_mutex_lock(iw_mutex *m)   { EnterCriticalSection(&m->cs); }
void iw_mutex_unlock(iw_mutex *m) { LeaveCriticalSection(&m->cs); }

int iw_mutex_trylock(iw_mutex *m)
{
    return TryEnterCriticalSection(&m->cs) ? 1 : 0;
}

/* ---- thread ---- */

struct iw_thread {
    HANDLE h;
};

struct iw_thread_bundle {
    void *(*fn)(void *);
    void *arg;
};

static DWORD WINAPI iw_thread_trampoline(LPVOID p)
{
    struct iw_thread_bundle *b = (struct iw_thread_bundle *)p;
    void *(*fn)(void *) = b->fn;
    void *arg = b->arg;
    free(b);
    fn(arg);
    return 0;
}

iw_thread *iw_thread_create(void *(*fn)(void *), void *arg)
{
    struct iw_thread_bundle *b;
    iw_thread *t;

    if (!fn)
        return NULL;
    b = (struct iw_thread_bundle *)malloc(sizeof *b);
    t = (iw_thread *)malloc(sizeof *t);
    if (!b || !t) {
        free(b);
        free(t);
        return NULL;
    }
    b->fn = fn;
    b->arg = arg;
    t->h = CreateThread(NULL, 0, iw_thread_trampoline, b, 0, NULL);
    if (!t->h) {
        free(b);
        free(t);
        return NULL;
    }
    return t;
}

int iw_thread_join(iw_thread *t)
{
    if (!t)
        return -1;
    WaitForSingleObject(t->h, INFINITE);
    CloseHandle(t->h);
    free(t);
    return 0;
}

/* ---- queue ---- */

struct iw_queue {
    CRITICAL_SECTION lock;
    HANDLE wake;              /* auto-reset event */
    iw_msg *head, *tail;
    int waiters;
    int closed;
    size_t len;
};

iw_queue *iw_queue_create(void)
{
    iw_queue *q = (iw_queue *)malloc(sizeof *q);
    if (!q)
        return NULL;
    InitializeCriticalSection(&q->lock);
    q->wake = CreateEvent(NULL, FALSE, FALSE, NULL); /* auto-reset, non-signalled */
    if (!q->wake) {
        DeleteCriticalSection(&q->lock);
        free(q);
        return NULL;
    }
    q->head = q->tail = NULL;
    q->waiters = 0;
    q->closed = 0;
    q->len = 0;
    return q;
}

void iw_queue_push(iw_queue *q, iw_msg *m)
{
    if (!q || !m)
        return;
    EnterCriticalSection(&q->lock);
    if (q->tail)
        q->tail->next = m;
    else
        q->head = m;
    q->tail = m;
    q->len++;
    LeaveCriticalSection(&q->lock);
    SetEvent(q->wake);
}

iw_msg *iw_queue_pop(iw_queue *q)
{
    for (;;) {
        iw_msg *m;
        EnterCriticalSection(&q->lock);
        m = q->head;
        if (m) {
            q->head = m->next;
            if (!q->head)
                q->tail = NULL;
            q->len--;
            LeaveCriticalSection(&q->lock);
            m->next = NULL;
            return m;
        }
        if (q->closed) {
            LeaveCriticalSection(&q->lock);
            return NULL;
        }
        q->waiters++;
        LeaveCriticalSection(&q->lock);

        WaitForSingleObject(q->wake, INFINITE);

        EnterCriticalSection(&q->lock);
        q->waiters--;
        LeaveCriticalSection(&q->lock);
        /* loop: re-check head/closed (a push may have raced us) */
    }
}

iw_msg *iw_queue_try_pop(iw_queue *q)
{
    iw_msg *m;
    EnterCriticalSection(&q->lock);
    m = q->head;
    if (m) {
        q->head = m->next;
        if (!q->head)
            q->tail = NULL;
        q->len--;
    }
    LeaveCriticalSection(&q->lock);
    if (m)
        m->next = NULL;
    return m;
}

iw_msg *iw_queue_pop_timeout(iw_queue *q, uint64_t timeout_ms)
{
    uint64_t start = GetTickCount();
    uint64_t budget = timeout_ms;
    for (;;) {
        iw_msg *m;
        uint64_t elapsed, now;
        DWORD wait_ms;
        EnterCriticalSection(&q->lock);
        m = q->head;
        if (m) {
            q->head = m->next;
            if (!q->head)
                q->tail = NULL;
            q->len--;
            LeaveCriticalSection(&q->lock);
            m->next = NULL;
            return m;
        }
        if (q->closed) {
            LeaveCriticalSection(&q->lock);
            return NULL;
        }
        now = GetTickCount();
        elapsed = (uint64_t)(DWORD)(now - start); /* wrap-safe */
        if (elapsed >= budget) {
            LeaveCriticalSection(&q->lock);
            return NULL;
        }
        wait_ms = (DWORD)(budget - elapsed);
        q->waiters++;
        LeaveCriticalSection(&q->lock);

        WaitForSingleObject(q->wake, wait_ms);

        EnterCriticalSection(&q->lock);
        q->waiters--;
        LeaveCriticalSection(&q->lock);
    }
}

void iw_queue_close(iw_queue *q)
{
    int n, i;
    if (!q)
        return;
    EnterCriticalSection(&q->lock);
    q->closed = 1;
    n = q->waiters;
    LeaveCriticalSection(&q->lock);
    /* Auto-reset event wakes one waiter per SetEvent. */
    for (i = 0; i < n; i++)
        SetEvent(q->wake);
}

int iw_queue_is_closed(iw_queue *q)
{
    int c;
    if (!q)
        return 1;
    EnterCriticalSection(&q->lock);
    c = q->closed;
    LeaveCriticalSection(&q->lock);
    return c;
}

size_t iw_queue_len(iw_queue *q)
{
    size_t n;
    if (!q)
        return 0;
    EnterCriticalSection(&q->lock);
    n = q->len;
    LeaveCriticalSection(&q->lock);
    return n;
}

void iw_queue_destroy(iw_queue *q)
{
    iw_msg *m;
    if (!q)
        return;
    while ((m = iw_queue_try_pop(q)) != NULL)
        iw_msg_free(m);
    CloseHandle(q->wake);
    DeleteCriticalSection(&q->lock);
    free(q);
}

/* ---- time ---- */

/* GetTickCount() wraps every 49.7 days; accumulate a 64-bit tick so
 * uint64 deltas stay sane across the wrap (XP-safe: GetTickCount64
 * needs Vista+). IW2-06. */
static volatile LONG iw_tick_last = 0;
static volatile LONG64 iw_tick_epoch = 0;

uint64_t iw_now_ms(void)
{
    uint32_t now = GetTickCount();
    for (;;) {
        LONG prev = iw_tick_last;
        if ((uint32_t)prev == now)
            break;
        if (InterlockedCompareExchange(&iw_tick_last, (LONG)now, prev) == prev) {
            if (now < (uint32_t)prev)
                InterlockedIncrement64(&iw_tick_epoch);
            break;
        }
    }
    return (uint64_t)InterlockedCompareExchange64(
               &iw_tick_epoch, iw_tick_epoch, iw_tick_epoch) *
           UINT64_C(4294967296) + (uint64_t)now;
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

uint64_t iw_now_ns(void)
{
    /* GetTickCount64 is Vista+; iw_now_ms() is the XP-safe
     * wrap-accumulated tick at the same millisecond resolution. */
    return iw_now_ms() * UINT64_C(1000000);
}

#endif /* _WIN32 */


/* Blocking sleep (Sleep). */
void iw_sleep_ms(uint64_t ms)
{
    Sleep((DWORD)ms);
}

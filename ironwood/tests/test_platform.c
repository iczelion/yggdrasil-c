/* ironwood-c platform tests: mutex contention, blocking queue, close,
 * messages, monotonic time. Mirrors what the phony actors will use. */
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

/* ---- mutex + threads ---- */

static iw_mutex *g_mtx;
static long g_counter;

static void *inc_worker(void *arg)
{
    int i;
    (void)arg;
    for (i = 0; i < 10000; i++) {
        iw_mutex_lock(g_mtx);
        g_counter++;
        iw_mutex_unlock(g_mtx);
    }
    return NULL;
}

static void test_threads(void)
{
    iw_thread *t[4];
    int i;

    g_mtx = iw_mutex_create();
    CHECK(g_mtx != NULL);
    g_counter = 0;

    for (i = 0; i < 4; i++) {
        t[i] = iw_thread_create(inc_worker, NULL);
        CHECK(t[i] != NULL);
    }
    for (i = 0; i < 4; i++)
        CHECK(iw_thread_join(t[i]) == 0);

    CHECK(g_counter == 40000L);

    CHECK(iw_mutex_trylock(g_mtx) == 1);
    iw_mutex_unlock(g_mtx);
    iw_mutex_destroy(g_mtx);
}

/* ---- queue: producer thread, consumer = main thread ---- */

#define QCOUNT 5000

static iw_queue *g_q;

static void *producer(void *arg)
{
    int i;
    (void)arg;
    for (i = 0; i < QCOUNT; i++) {
        iw_msg *m = iw_msg_new((uint32_t)i, NULL, 0, NULL);
        iw_queue_push(g_q, m);
    }
    return NULL;
}

static void test_queue(void)
{
    iw_thread *t;
    uint32_t expect;
    iw_msg *m;

    g_q = iw_queue_create();
    CHECK(g_q != NULL);
    CHECK(iw_queue_try_pop(g_q) == NULL);      /* empty */
    CHECK(iw_queue_len(g_q) == 0);

    t = iw_thread_create(producer, NULL);
    CHECK(t != NULL);

    /* Pop EXACTLY QCOUNT messages (the producer never closes - joining
     * the producer from inside a blocking pop would deadlock). */
    for (expect = 0; expect < QCOUNT; expect++) {
        m = iw_queue_pop(g_q);
        CHECK(m != NULL);
        if (!m)
            break;
        CHECK(m->type == expect);
        iw_msg_free(m);
    }
    CHECK(iw_thread_join(t) == 0);

    /* Queue is dry but open: try_pop sees nothing. */
    CHECK(iw_queue_try_pop(g_q) == NULL);
    CHECK(iw_queue_len(g_q) == 0);

    /* close wakes a blocked popper: close-then-pop returns NULL at once,
     * and a pop blocked before close would be released by it. */
    iw_queue_close(g_q);
    CHECK(iw_queue_pop(g_q) == NULL);
    CHECK(iw_queue_is_closed(g_q) == 1);

    iw_queue_destroy(g_q);
}

/* ---- message payload + destructor ---- */

static int g_freed;

static void payload_free(void *p)
{
    g_freed++;
    free(p);
}

static void test_msg(void)
{
    iw_msg *m;
    char *p = (char *)malloc(16);

    CHECK(p != NULL);
    memcpy(p, "ironwood", 9);
    g_freed = 0;
    m = iw_msg_new(42, p, 9, payload_free);
    CHECK(m != NULL);
    CHECK(m->type == 42 && m->len == 9);
    iw_msg_free(m);
    CHECK(g_freed == 1);

    iw_msg_free(NULL); /* must not crash */
}

/* ---- time ---- */

static void test_time(void)
{
    uint64_t t1 = iw_now_ms();
    uint64_t t2;
    volatile unsigned spin = 0;

    CHECK(t1 > 0);
    t2 = iw_now_ms();
    CHECK(t2 >= t1);
    while (iw_now_ms() < t1 + 50)
        spin++;                 /* portable ~50ms busy wait */
    CHECK(iw_now_ms() >= t1 + 50);
    (void)spin;
}

int main(void)
{
    test_threads();
    test_queue();
    test_msg();
    test_time();

    printf("plat_checks=%d plat_fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_PLATFORM_TESTS_PASSED\n");
    else
        printf("PLATFORM_TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}

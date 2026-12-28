/* ironwood-c peer monitor tests: response-deadline semantics parity with
 * Go network/peers.go peerMonitor. Three scenarios:
 *   1. half-open conn (no responses ever) -> peer dropped after peer_timeout;
 *   2. healthy idle peers -> survive well past peer_timeout (keepalive reply);
 *   3. mid-stream one-way freeze -> sender drops, receiver unaffected.
 * Uses fast test-only deadlines (600 ms timeout / 200 ms keepalive delay). */
#include "ironwood/iw_config.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_peers.h"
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

/* ---- valve conn pair: in-memory link with per-direction freeze ---- */

typedef struct valve {
    iw_conn c;
    struct valve *peer;
    iw_queue *rx;
    iw_msg *cur;
    size_t cur_off;
    volatile int out_frozen; /* write(): deliver into the void */
    volatile int closed;
} valve;

static int valve_read(iw_conn *c, void *buf, size_t len)
{
    valve *v = (valve *)c->impl;
    if (!v->cur) {
        v->cur = iw_queue_pop(v->rx);
        if (!v->cur)
            return 0; /* EOF */
        v->cur_off = 0;
    }
    {
        size_t avail = v->cur->len - v->cur_off;
        size_t n = len < avail ? len : avail;
        memcpy(buf, (const uint8_t *)v->cur->data + v->cur_off, n);
        v->cur_off += n;
        if (v->cur_off >= v->cur->len) {
            iw_msg_free(v->cur);
            v->cur = NULL;
        }
        return (int)n;
    }
}

static int valve_write(iw_conn *c, const void *buf, size_t len)
{
    valve *v = (valve *)c->impl;
    void *copy;
    if (v->closed)
        return -1;
    if (v->out_frozen)
        return (int)len; /* lost in the "network" */
    copy = malloc(len ? len : 1);
    if (!copy)
        return -1;
    memcpy(copy, buf, len);
    iw_queue_push(v->peer->rx, iw_msg_new(0, copy, len, free));
    return (int)len;
}

static void valve_close(iw_conn *c)
{
    valve *v = (valve *)c->impl;
    if (v->closed)
        return;
    v->closed = 1;
    iw_queue_close(v->rx); /* wakes our reader only */
}

static void valve_destroy(iw_conn *c)
{
    valve *v = (valve *)c->impl;
    valve_close(c);
    if (v->cur) {
        iw_msg_free(v->cur);
        v->cur = NULL;
    }
    iw_queue_destroy(v->rx);
    free(v);
}

static void valve_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    (void)c;
    (void)ms;
}

static const iw_conn_ops valve_ops = {
    valve_read, valve_write, valve_close, valve_destroy, valve_set_recv_timeout
};

static void valve_pair(valve **a_out, valve **b_out)
{
    valve *a = (valve *)calloc(1, sizeof *a);
    valve *b = (valve *)calloc(1, sizeof *b);
    a->c.ops = &valve_ops;
    a->c.impl = a;
    b->c.ops = &valve_ops;
    b->c.impl = b;
    a->peer = b;
    b->peer = a;
    a->rx = iw_queue_create();
    b->rx = iw_queue_create();
    *a_out = a;
    *b_out = b;
}

/* ---- helpers ---- */

typedef struct hc_ctx {
    iw_packetconn *pc;
    iw_pubkey key;
    iw_conn *conn;
    volatile int done;
    int ret;
} hc_ctx;

static void *hc_fn(void *arg)
{
    hc_ctx *x = (hc_ctx *)arg;
    x->ret = iw_packetconn_handle_conn(x->pc, &x->key, x->conn, 0);
    x->done = 1;
    return NULL;
}

static int peer_count(iw_packetconn *pc)
{
    iw_core *c = iw_packetconn_core(pc);
    iw_net_peer *np;
    int n = 0;
    iw_mutex_lock(c->lock);
    for (np = iw_peers_first(c->peers); np; np = iw_peers_next(np))
        n++;
    iw_mutex_unlock(c->lock);
    return n;
}

static void cfg_fast(iw_config *cfg)
{
    iw_config_defaults(cfg);
    /* Windows timers/scheduling under load (observed on DEV-PC
     * 2026-12-28: the 600ms window flaked once during a parallel
     * build) can skip several 100ms maintenance ticks; keep the
     * keepalive ratio but widen the response window. */
    cfg->peer_timeout_ms = 900;
    cfg->peer_keepalive_ms = 200;
}

/* ---- 1. half-open: silent peer -> dropped ---- */

static void test_halfopen_blackhole(void)
{
    iw_crypto kA, kB;
    iw_config cfg;
    iw_packetconn *pcA;
    valve *vA, *vB;
    hc_ctx hA;
    iw_thread *tA;
    int i, dropped = 0;

    CHECK(iw_crypto_keygen(&kA) == 0);
    CHECK(iw_crypto_keygen(&kB) == 0);
    cfg_fast(&cfg);
    pcA = iw_packetconn_create_with_config((const uint8_t *)&kA.privateKey, &cfg);
    CHECK(pcA != NULL);
    valve_pair(&vA, &vB);
    vB->out_frozen = 1; /* nothing reaches A */
    vA->out_frozen = 1; /* nothing reaches the void either */

    hA.pc = pcA;
    hA.key = kB.publicKey;
    hA.conn = &vA->c;
    hA.done = 0;
    tA = iw_thread_create(hc_fn, &hA);
    CHECK(tA != NULL);

    for (i = 0; i < 20 && peer_count(pcA) < 1; i++)
        iw_sleep_ms(25);
    CHECK(peer_count(pcA) == 1); /* registered */

    for (i = 0; i < 30 && peer_count(pcA) > 0; i++)
        iw_sleep_ms(100);
    dropped = (peer_count(pcA) == 0);
    CHECK(dropped); /* response deadline expired -> conn closed */

    iw_packetconn_close(pcA);
    for (i = 0; i < 100 && !hA.done; i++)
        iw_sleep_ms(25);
    CHECK(hA.done); /* reader tore down */
    iw_thread_join(tA);
    iw_packetconn_free(pcA);
    vB->c.ops->destroy(&vB->c);
}

/* ---- 2. healthy idle peers survive (keepalive replies) ---- */

static void test_idle_survives(void)
{
    iw_crypto kA, kB;
    iw_config cfg;
    iw_packetconn *pcA, *pcB;
    valve *vA, *vB;
    hc_ctx hA, hB;
    iw_thread *tA, *tB;
    int i;

    CHECK(iw_crypto_keygen(&kA) == 0);
    CHECK(iw_crypto_keygen(&kB) == 0);
    cfg_fast(&cfg);
    pcA = iw_packetconn_create_with_config((const uint8_t *)&kA.privateKey, &cfg);
    pcB = iw_packetconn_create_with_config((const uint8_t *)&kB.privateKey, &cfg);
    CHECK(pcA != NULL && pcB != NULL);
    valve_pair(&vA, &vB);

    hA.pc = pcA; hA.key = kB.publicKey; hA.conn = &vA->c; hA.done = 0;
    hB.pc = pcB; hB.key = kA.publicKey; hB.conn = &vB->c; hB.done = 0;
    tA = iw_thread_create(hc_fn, &hA);
    tB = iw_thread_create(hc_fn, &hB);
    CHECK(tA != NULL && tB != NULL);

    for (i = 0; i < 40 && (peer_count(pcA) < 1 || peer_count(pcB) < 1); i++)
        iw_sleep_ms(25);
    CHECK(peer_count(pcA) == 1 && peer_count(pcB) == 1);

    /* idle for >3x peer_timeout: keepalives must keep both sides alive */
    iw_sleep_ms(3000);
    CHECK(peer_count(pcA) == 1);
    CHECK(peer_count(pcB) == 1);

    iw_packetconn_close(pcA);
    iw_packetconn_close(pcB);
    for (i = 0; i < 100 && (!hA.done || !hB.done); i++)
        iw_sleep_ms(25);
    CHECK(hA.done && hB.done);
    iw_thread_join(tA);
    iw_thread_join(tB);
    iw_packetconn_free(pcA);
    iw_packetconn_free(pcB);
}

/* ---- 3. mid-stream one-way freeze: sender drops, receiver stays ---- */

static void test_midstream_freeze_drop(void)
{
    iw_crypto kA, kB;
    iw_config cfg;
    iw_packetconn *pcA, *pcB;
    valve *vA, *vB;
    hc_ctx hA, hB;
    iw_thread *tA, *tB;
    int i, a_dropped;

    CHECK(iw_crypto_keygen(&kA) == 0);
    CHECK(iw_crypto_keygen(&kB) == 0);
    cfg_fast(&cfg);
    pcA = iw_packetconn_create_with_config((const uint8_t *)&kA.privateKey, &cfg);
    pcB = iw_packetconn_create_with_config((const uint8_t *)&kB.privateKey, &cfg);
    CHECK(pcA != NULL && pcB != NULL);
    valve_pair(&vA, &vB);

    hA.pc = pcA; hA.key = kB.publicKey; hA.conn = &vA->c; hA.done = 0;
    hB.pc = pcB; hB.key = kA.publicKey; hB.conn = &vB->c; hB.done = 0;
    tA = iw_thread_create(hc_fn, &hA);
    tB = iw_thread_create(hc_fn, &hB);
    CHECK(tA != NULL && tB != NULL);

    for (i = 0; i < 40 && (peer_count(pcA) < 1 || peer_count(pcB) < 1); i++)
        iw_sleep_ms(25);
    CHECK(peer_count(pcA) == 1 && peer_count(pcB) == 1);
    iw_sleep_ms(600); /* settle: announce/ack/keepalive exchange done */

    /* freeze B -> A: A's traffic is never answered again */
    vB->out_frozen = 1;
    CHECK(iw_packetconn_write_to(pcA, (const uint8_t *)"x", 1,
                                 iw_packetconn_local_addr(pcB)) >= 0);

    /* Receiver unaffected WITHIN the response window: B arms its
     * own deadline when it acks "x" (~now + peer_timeout), A arms
     * its deadline sending "x" (~now + peer_timeout) — the two
     * expiries are a processing-latency apart, so asserting pcB==1
     * after first observing A's drop races (B may legitimately
     * expire in the same instant; Go has the same race). Mid-window
     * is deterministic. */
    iw_sleep_ms(300); /* < peer_timeout (600 ms): neither may drop yet */
    CHECK(peer_count(pcB) == 1); /* B never noticed (unidirectional loss) */
    CHECK(peer_count(pcA) == 1); /* A still inside its window too */

    for (i = 0; i < 30 && peer_count(pcA) > 0; i++)
        iw_sleep_ms(100);
    a_dropped = (peer_count(pcA) == 0);
    CHECK(a_dropped); /* A's response deadline expired */

    iw_packetconn_close(pcA);
    iw_packetconn_close(pcB);
    for (i = 0; i < 100 && (!hA.done || !hB.done); i++)
        iw_sleep_ms(25);
    CHECK(hA.done && hB.done);
    iw_thread_join(tA);
    iw_thread_join(tB);
    iw_packetconn_free(pcA);
    iw_packetconn_free(pcB);
}

int main(void)
{
    test_halfopen_blackhole();
    test_idle_survives();
    test_midstream_freeze_drop();

    printf("pmon_checks=%d pmon_fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_PMON_TESTS_PASSED\n");
    else
        printf("PMON_TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}

/* ironwood-c signed PacketConn tests (signed/packetconn.go parity,
 * contract A12): sign/verify roundtrip over a valve pair, MTU
 * overhead, ErrBadAddress on NULL dest, and silent strategy-drop of
 * short / garbage / tampered packets injected via the underlying
 * unsigned conn. */
#include "ironwood/iw_config.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_peers.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_signed.h"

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

/* ---- valve conn pair (same harness as test_peer_monitor) ---- */

typedef struct valve {
    iw_conn c;
    struct valve *peer;
    iw_queue *rx;
    iw_msg *cur;
    size_t cur_off;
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
    iw_queue_close(v->rx);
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
    cfg->peer_timeout_ms = 600;
    cfg->peer_keepalive_ms = 200;
}

int main(void)
{
    iw_crypto kA, kB;
    iw_config cfg;
    iw_signed_packetconn *spcA, *spcB;
    iw_packetconn *pcB_raw;
    valve *vA, *vB;
    hc_ctx hA, hB;
    iw_thread *tA, *tB;
    uint8_t buf[2048];
    iw_pubkey from;
    int i, n;

    CHECK(iw_crypto_keygen(&kA) == 0);
    CHECK(iw_crypto_keygen(&kB) == 0);
    cfg_fast(&cfg);

    /* A via the Go-style create(secret, opts); B via wrap(). */
    spcA = iw_signed_packetconn_create(kA.privateKey.b, &cfg);
    pcB_raw = iw_packetconn_create_with_config(kB.privateKey.b, &cfg);
    spcB = pcB_raw != NULL ? iw_signed_packetconn_wrap(pcB_raw, &kB) : NULL;
    CHECK(spcA != NULL && spcB != NULL);
    if (spcA == NULL || spcB == NULL)
        return 1;
    CHECK(iw_signed_packetconn_underlying(spcB) == pcB_raw);

    /* IW-03/IW-04: deadlines + PrivateKey() (cleared right away so the
     * rest of main is unaffected). */
    CHECK(iw_signed_packetconn_private_key(spcA) != NULL);
    CHECK(memcmp(iw_signed_packetconn_private_key(spcA)->b,
                 kA.privateKey.b, 64) == 0);
    CHECK(iw_signed_packetconn_set_write_deadline(spcA, 99) == 0);
    CHECK(iw_signed_packetconn_set_read_deadline(spcA, 1) == 0);
    n = iw_signed_packetconn_read_from(spcA, buf, sizeof buf, &from);
    CHECK(n == -IW_ERR_TIMEOUT);
    CHECK(iw_signed_packetconn_set_deadline(spcA, 0) == 0);

    valve_pair(&vA, &vB);
    memset(&hA, 0, sizeof hA);
    memset(&hB, 0, sizeof hB);
    hA.pc = iw_signed_packetconn_underlying(spcA);
    hA.key = kB.publicKey;
    hA.conn = &vA->c;
    hB.pc = pcB_raw;
    hB.key = kA.publicKey;
    hB.conn = &vB->c;
    tA = iw_thread_create(hc_fn, &hA);
    tB = iw_thread_create(hc_fn, &hB);
    CHECK(tA != NULL && tB != NULL);

    for (i = 0; i < 40 &&
         (peer_count(iw_signed_packetconn_underlying(spcA)) < 1 ||
          peer_count(pcB_raw) < 1); i++)
        iw_sleep_ms(25);
    CHECK(peer_count(iw_signed_packetconn_underlying(spcA)) == 1 &&
          peer_count(pcB_raw) == 1);
    iw_sleep_ms(600); /* settle announce/ack (pmon parity) */

    /* MTU: underlying minus signature size (Go MTU()). */
    CHECK(iw_signed_packetconn_mtu(spcA) ==
          iw_packetconn_mtu(iw_signed_packetconn_underlying(spcA)) - 64);
    CHECK(iw_signed_packetconn_underlying(spcA) != NULL &&
          iw_signed_packetconn_local_addr(spcA) != NULL &&
          memcmp(iw_signed_packetconn_local_addr(spcA)->b,
                 kA.publicKey.b, 32) == 0);

    /* NULL destination -> ErrBadAddress. */
    CHECK(iw_signed_packetconn_write_to(spcA, (const uint8_t *)"x", 1,
                                        NULL) == IW_ERR_BAD_ADDRESS);

    /* Warmup: the first user packet after registration rides the
     * path lookup — the packetqueue holds it until a path appears
     * (observed delayed well past 5 s on this harness; the retries
     * below are raw packets, invisible to the signed reader which
     * skips bad signatures). Signed assertions stay strict. */
    {
        int warmed = 0, attempt;
        for (attempt = 0; attempt < 60 && !warmed; attempt++) {
            uint8_t rb[64];
            iw_pubkey rf;
            iw_packetconn_write_to(iw_signed_packetconn_underlying(spcA),
                                   (const uint8_t *)"warmup", 6,
                                   &kB.publicKey);
            warmed = iw_packetconn_read_from_ex(pcB_raw, rb, sizeof rb,
                                                &rf, 500) >= 0;
        }
        CHECK(warmed);
    }

    /* Roundtrip: Go WriteTo returns the payload length. */
    n = iw_signed_packetconn_write_to(spcA, (const uint8_t *)"hello", 5,
                                      &kB.publicKey);
    CHECK(n == 5);
    n = iw_signed_packetconn_read_from_ex(spcB, buf, sizeof buf, &from, 5000);
    CHECK(n == 5 && memcmp(buf, "hello", 5) == 0 &&
          memcmp(from.b, kA.publicKey.b, 32) == 0);

    /* Junk injection through the UNSIGNED underlying conn must be
     * skipped by the signed reader: (a) too short, (b) garbage with
     * an invalid signature, (c) valid signature over a tampered
     * payload. The next signed packet must be delivered intact. */
    {
        static const char junk_short[] = "tiny";
        uint8_t garbage[100];
        uint8_t tampered[64 + 16];
        uint8_t sign_input[32 + 16];
        iw_signature sig;
        memset(garbage, 0xAB, sizeof garbage);
        CHECK(iw_packetconn_write_to(
                  iw_signed_packetconn_underlying(spcA),
                  (const uint8_t *)junk_short, 4, &kB.publicKey) >= 0);
        CHECK(iw_packetconn_write_to(
                  iw_signed_packetconn_underlying(spcA),
                  garbage, sizeof garbage, &kB.publicKey) >= 0);
        memcpy(sign_input, kB.publicKey.b, 32);
        memcpy(sign_input + 32, "forged-payload!!", 16);
        iw_crypto_sign(&kA.privateKey, sign_input, sizeof sign_input, &sig);
        memcpy(tampered, sig.b, 64);
        memcpy(tampered + 64, "forged-payload!!", 16);
        tampered[70] ^= 1; /* flip one payload byte after signing */
        CHECK(iw_packetconn_write_to(
                  iw_signed_packetconn_underlying(spcA),
                  tampered, sizeof tampered, &kB.publicKey) >= 0);
    }
    CHECK(iw_signed_packetconn_write_to(spcA, (const uint8_t *)"good", 4,
                                        &kB.publicKey) == 4);
    n = iw_signed_packetconn_read_from_ex(spcB, buf, sizeof buf, &from, 5000);
    CHECK(n == 4 && memcmp(buf, "good", 4) == 0 &&
          memcmp(from.b, kA.publicKey.b, 32) == 0);

    /* Reverse direction roundtrip (B signs, A verifies). */
    CHECK(iw_signed_packetconn_write_to(spcB, (const uint8_t *)"reply", 5,
                                        &kA.publicKey) == 5);
    n = iw_signed_packetconn_read_from_ex(spcA, buf, sizeof buf, &from, 5000);
    CHECK(n == 5 && memcmp(buf, "reply", 5) == 0 &&
          memcmp(from.b, kB.publicKey.b, 32) == 0);

    iw_signed_packetconn_close(spcA);
    iw_signed_packetconn_close(spcB);
    for (i = 0; i < 100 && (!hA.done || !hB.done); i++)
        iw_sleep_ms(25);
    CHECK(hA.done && hB.done);
    iw_thread_join(tA);
    iw_thread_join(tB);
    iw_signed_packetconn_free(spcA);
    iw_signed_packetconn_free(spcB);

    printf("signed_checks=%d signed_fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_SIGNED_TESTS_PASSED\n");
    return g_fails == 0 ? 0 : 1;
}

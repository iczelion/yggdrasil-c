/* ironwood-c integration tests, ported from network/core_test.go:
 * TestTwoNodes, TestLineNetwork (8 nodes), TestRandomTreeNetwork (8
 * nodes) over in-memory pipes, plus a TCP loopback variant proving the
 * real socket I/O path. Traffic uses the full wire stack: framing,
 * sigReq/Res, announce, bloom, pathfinder lookup/notify, traffic. */
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_router.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_session.h"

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

/* ---- helpers ---- */

typedef struct hc_ctx {
    iw_packetconn *pc;
    iw_pubkey key;
    iw_conn *conn;
    int ret;
} hc_ctx;

static void *hc_fn(void *arg)
{
    hc_ctx *x = (hc_ctx *)arg;
    x->ret = iw_packetconn_handle_conn(x->pc, &x->key, x->conn, 0);
    return NULL;
}

typedef struct wr_ctx {
    iw_packetconn *pc;
    iw_pubkey dest;
    volatile int *stop;
} wr_ctx;

static void *wr_fn(void *arg)
{
    wr_ctx *w = (wr_ctx *)arg;
    while (!*w->stop) {
        if (iw_packetconn_write_to(w->pc, (const uint8_t *)"testdata", 8,
                                   &w->dest) < 0)
            break;
        iw_sleep_ms(1000);
    }
    return NULL;
}

/* Root of a node (Go: _getRootAndDists(self) + validity). */
static int node_root(iw_packetconn *pc, iw_pubkey *root)
{
    iw_core *c = iw_packetconn_core(pc);
    iw_path p;
    iw_pubkey parent;
    int ok;

    iw_path_init(&p);
    iw_mutex_lock(c->lock);
    iw_router_root_path(c->router, &c->crypto.publicKey, root, &p);
    ok = iw_router_get_info(c->router, root, &parent);
    iw_mutex_unlock(c->lock);
    iw_path_free(&p);
    return ok && memcmp(parent.b, root->b, IW_PUBKEY_SIZE) == 0;
}

/* waitForRoot: sleep 1s, then poll until every node reports the same root. */
static int wait_roots(iw_packetconn **pcs, int n, uint64_t timeout_ms)
{
    uint64_t start = iw_now_ms();
    iw_sleep_ms(1000);
    for (;;) {
        iw_pubkey ref;
        int i, ref_ok = 0, all = 1;
        for (i = 0; i < n && all; i++) {
            iw_pubkey r;
            if (!node_root(pcs[i], &r)) {
                all = 0;
                break;
            }
            if (!ref_ok) {
                ref = r;
                ref_ok = 1;
            } else if (memcmp(ref.b, r.b, IW_PUBKEY_SIZE) != 0) {
                all = 0;
            }
        }
        if (ref_ok && all)
            return 1;
        if (iw_now_ms() - start >= timeout_ms)
            return 0;
        iw_sleep_ms(500);
    }
}

/* One ordered pair exchange: writer retries every second; reader loops
 * until a packet from the expected source arrives (Go semantics). */
static void pair_exchange(iw_packetconn *from, iw_packetconn *to,
                          const iw_pubkey *from_addr)
{
    volatile int stop = 0;
    wr_ctx w;
    iw_thread *t;
    uint64_t start = iw_now_ms();
    uint8_t buf[2048];
    iw_pubkey src;
    int done = 0;

    w.pc = from;
    w.dest = *iw_packetconn_local_addr(to);
    w.stop = &stop;
    t = iw_thread_create(wr_fn, &w);
    while (!done) {
        int n = iw_packetconn_read_from_ex(to, buf, sizeof buf, &src, 5000);
        if (n == -IW_ERR_TIMEOUT) {
            if (iw_now_ms() - start >= 30000) {
                CHECK(0); /* timeout waiting for the pair's traffic */
                break;
            }
            continue;
        }
        if (n < 0) {
            CHECK(0);
            break;
        }
        if (memcmp(src.b, from_addr->b, IW_PUBKEY_SIZE) != 0)
            continue; /* stray packet from an earlier pair */
        CHECK(n == 8);
        if (n == 8)
            CHECK(memcmp(buf, "testdata", 8) == 0);
        done = 1;
    }
    stop = 1;
    iw_thread_join(t);
}

static void teardown(iw_packetconn **pcs, int n, iw_thread **threads, int nth)
{
    int i;
    for (i = 0; i < n; i++)
        iw_packetconn_close(pcs[i]);
    for (i = 0; i < nth; i++)
        iw_thread_join(threads[i]);
    for (i = 0; i < n; i++)
        iw_packetconn_free(pcs[i]);
}

/* ---- TestTwoNodes (pipes) ---- */

static void test_two_nodes(void)
{
    iw_crypto kA, kB;
    iw_packetconn *pcs[2];
    iw_conn *cA, *cB;
    hc_ctx hA, hB;
    iw_thread *th[2];
    wr_ctx w;
    iw_thread *wt;
    volatile int stop = 0;
    iw_pubkey addrA, from;
    uint8_t buf[64];
    int n, i, done = 0;
    uint64_t start;

    printf("== test_two_nodes ==\n");
    CHECK(iw_crypto_keygen(&kA) == 0);
    CHECK(iw_crypto_keygen(&kB) == 0);
    pcs[0] = iw_packetconn_create((const uint8_t *)&kA.privateKey);
    pcs[1] = iw_packetconn_create((const uint8_t *)&kB.privateKey);
    CHECK(pcs[0] != NULL && pcs[1] != NULL);
    if (!pcs[0] || !pcs[1])
        return;
    addrA = *iw_packetconn_local_addr(pcs[0]);

    CHECK(iw_conn_pipe(&cA, &cB) == 0);
    hA.pc = pcs[0]; hA.key = kB.publicKey; hA.conn = cA; hA.ret = 0;
    hB.pc = pcs[1]; hB.key = kA.publicKey; hB.conn = cB; hB.ret = 0;
    th[0] = iw_thread_create(hc_fn, &hA);
    th[1] = iw_thread_create(hc_fn, &hB);

    if (!wait_roots(pcs, 2, 30000)) {
        CHECK(0);
    }

    w.pc = pcs[0];
    w.dest = *iw_packetconn_local_addr(pcs[1]);
    w.stop = &stop;
    wt = iw_thread_create(wr_fn, &w);

    start = iw_now_ms();
    while (!done) {
        n = iw_packetconn_read_from_ex(pcs[1], buf, sizeof buf, &from, 5000);
        if (n == -IW_ERR_TIMEOUT) {
            if (iw_now_ms() - start >= 30000) {
                CHECK(0);
                break;
            }
            continue;
        }
        if (n < 0) {
            CHECK(0);
            break;
        }
        if (memcmp(from.b, addrA.b, IW_PUBKEY_SIZE) != 0)
            continue;
        CHECK(n == 8);
        if (n == 8)
            CHECK(memcmp(buf, "testdata", 8) == 0);
        done = 1;
    }
    stop = 1;
    iw_thread_join(wt);
    teardown(pcs, 2, th, 2);
    for (i = 0; i < 2; i++) { (void)i; }
}

/* ---- shared multi-node runner: line or random tree ---- */

#define MAXN 8

static void run_mesh(const int (*edges)[2], int nedges, const char *name)
{
    iw_crypto keys[MAXN];
    iw_packetconn *pcs[MAXN];
    hc_ctx hcs[2 * MAXN];
    iw_thread *th[2 * MAXN];
    int nth = 0, i, a, b;

    printf("== %s ==\n", name);
    for (i = 0; i < MAXN; i++) {
        CHECK(iw_crypto_keygen(&keys[i]) == 0);
        pcs[i] = iw_packetconn_create((const uint8_t *)&keys[i].privateKey);
        CHECK(pcs[i] != NULL);
        if (!pcs[i])
            return;
    }
    for (i = 0; i < nedges; i++) {
        int u = edges[i][0], v = edges[i][1];
        iw_conn *cu, *cv;
        CHECK(iw_conn_pipe(&cu, &cv) == 0);
        hcs[nth].pc = pcs[u]; hcs[nth].key = keys[v].publicKey;
        hcs[nth].conn = cu; hcs[nth].ret = 0;
        th[nth] = iw_thread_create(hc_fn, &hcs[nth]);
        nth++;
        hcs[nth].pc = pcs[v]; hcs[nth].key = keys[u].publicKey;
        hcs[nth].conn = cv; hcs[nth].ret = 0;
        th[nth] = iw_thread_create(hc_fn, &hcs[nth]);
        nth++;
    }

    CHECK(wait_roots(pcs, MAXN, 30000));

    /* Every ordered pair exchanges one message (Go: nested loops). */
    for (a = 0; a < MAXN; a++) {
        for (b = 0; b < MAXN; b++) {
            if (a == b)
                continue;
            pair_exchange(pcs[a], pcs[b],
                          iw_packetconn_local_addr(pcs[a]));
        }
    }
    teardown(pcs, MAXN, th, nth);
}

/* ---- TestLineNetwork ---- */

static void test_line_network(void)
{
    static const int edges[MAXN - 1][2] = {
        {0, 1}, {1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 6}, {6, 7}
    };
    run_mesh(edges, MAXN - 1, "test_line_network");
}

/* ---- TestRandomTreeNetwork (deterministic LCG tree) ---- */

static void test_random_tree_network(void)
{
    static int edges[MAXN - 1][2];
    static uint32_t s = 0x2545f491;
    int i;

    for (i = 1; i < MAXN; i++) {
        s = s * 1664525u + 1013904223u;
        edges[i - 1][0] = (int)(s % (uint32_t)i); /* parent in [0, i) */
        edges[i - 1][1] = i;
    }
    run_mesh((const int (*)[2])edges, MAXN - 1, "test_random_tree_network");
}

/* ---- TCP loopback TwoNodes (real I/O) ---- */

typedef struct acc_ctx {
    iw_packetconn *pc;
    iw_pubkey key;
    iw_tcp_listener *l;
    int ret;
} acc_ctx;

static void *acc_fn(void *arg)
{
    acc_ctx *x = (acc_ctx *)arg;
    iw_conn *c = NULL;
    if (iw_tcp_accept(x->l, &c) != 0) {
        x->ret = -1;
        return NULL;
    }
    x->ret = iw_packetconn_handle_conn(x->pc, &x->key, c, 0);
    iw_tcp_listener_close(x->l);
    return NULL;
}

static void test_tcp_two_nodes(void)
{
    iw_crypto kA, kB;
    iw_packetconn *pcs[2];
    iw_tcp_listener *l = NULL;
    iw_conn *cB = NULL;
    acc_ctx ac;
    hc_ctx hB;
    iw_thread *tA, *tB;
    wr_ctx w;
    iw_thread *wt;
    volatile int stop = 0;
    iw_pubkey addrA, from;
    uint8_t buf[64];
    uint16_t port;
    int n, done = 0;
    uint64_t start;

    printf("== test_tcp_two_nodes ==\n");
    CHECK(iw_tcp_init() == 0);
    CHECK(iw_crypto_keygen(&kA) == 0);
    CHECK(iw_crypto_keygen(&kB) == 0);
    pcs[0] = iw_packetconn_create((const uint8_t *)&kA.privateKey);
    pcs[1] = iw_packetconn_create((const uint8_t *)&kB.privateKey);
    CHECK(pcs[0] != NULL && pcs[1] != NULL);
    if (!pcs[0] || !pcs[1])
        return;
    addrA = *iw_packetconn_local_addr(pcs[0]);

    CHECK(iw_tcp_listen(0x7f000001u, 0, &l) == 0); /* 127.0.0.1, ephemeral */
    if (!l)
        return;
    port = iw_tcp_listener_port(l);
    CHECK(port != 0);

    ac.pc = pcs[0]; ac.key = kB.publicKey; ac.l = l; ac.ret = 0;
    tA = iw_thread_create(acc_fn, &ac);

    CHECK(iw_tcp_connect(0x7f000001u, port, &cB) == 0);
    if (!cB)
        return;
    hB.pc = pcs[1]; hB.key = kA.publicKey; hB.conn = cB; hB.ret = 0;
    tB = iw_thread_create(hc_fn, &hB);

    if (!wait_roots(pcs, 2, 30000)) {
        CHECK(0);
    }

    w.pc = pcs[0];
    w.dest = *iw_packetconn_local_addr(pcs[1]);
    w.stop = &stop;
    wt = iw_thread_create(wr_fn, &w);

    start = iw_now_ms();
    while (!done) {
        n = iw_packetconn_read_from_ex(pcs[1], buf, sizeof buf, &from, 5000);
        if (n == -IW_ERR_TIMEOUT) {
            if (iw_now_ms() - start >= 30000) {
                CHECK(0);
                break;
            }
            continue;
        }
        if (n < 0) {
            CHECK(0);
            break;
        }
        if (memcmp(from.b, addrA.b, IW_PUBKEY_SIZE) != 0)
            continue;
        CHECK(n == 8);
        if (n == 8)
            CHECK(memcmp(buf, "testdata", 8) == 0);
        done = 1;
    }
    stop = 1;
    iw_thread_join(wt);
    teardown(pcs, 2, (iw_thread *[]){tA, tB}, 2);
}


/* IW-03/IW-04: persistent deadlines and PrivateKey() accessors. */
static void test_deadlines_and_privatekey(void)
{
    iw_crypto k;
    iw_packetconn *pc;
    iw_sessionconn *sc;
    uint8_t buf[64];
    iw_pubkey from;
    uint64_t t0;
    int n;

    CHECK(iw_crypto_from_seed(&k,
          (const uint8_t *)"0123456789abcdef0123456789abcdef") == 0);
    pc = iw_packetconn_create(k.privateKey.b);
    CHECK(pc != NULL);
    if (pc == NULL)
        return;
    CHECK(iw_packetconn_private_key(pc) != NULL);
    CHECK(memcmp(iw_packetconn_private_key(pc)->b, k.privateKey.b, 64) == 0);
    CHECK(iw_packetconn_set_write_deadline(pc, 12345) == 0); /* Go no-op */
    /* Past read deadline: immediate timeout even with no per-call one. */
    CHECK(iw_packetconn_set_read_deadline(pc, 1) == 0);
    t0 = iw_now_ms();
    n = iw_packetconn_read_from(pc, buf, sizeof buf, &from);
    CHECK(n == -IW_ERR_TIMEOUT);
    CHECK(iw_now_ms() - t0 < 1000);
    /* Clearing (SetDeadline(0)) restores per-call-timeout behaviour. */
    CHECK(iw_packetconn_set_deadline(pc, 0) == 0);
    n = iw_packetconn_read_from_ex(pc, buf, sizeof buf, &from, 30);
    CHECK(n == -IW_ERR_TIMEOUT);

    /* Session layer: same surface over the encrypted conn. */
    sc = iw_sessionconn_create(pc, k.privateKey.b, NULL, 0);
    CHECK(sc != NULL);
    if (sc != NULL) {
        CHECK(iw_sessionconn_private_key(sc) != NULL);
        CHECK(memcmp(iw_sessionconn_private_key(sc)->b,
                     k.privateKey.b, 64) == 0);
        CHECK(iw_sessionconn_set_write_deadline(sc, 7) == 0);
        CHECK(iw_sessionconn_set_read_deadline(sc, 1) == 0);
        n = iw_sessionconn_read_from(sc, buf, sizeof buf, &from);
        CHECK(n == -IW_ERR_TIMEOUT);
        CHECK(iw_sessionconn_set_deadline(sc, 0) == 0);
        iw_sessionconn_close(sc);
        iw_sessionconn_free(sc);
    }
    iw_packetconn_close(pc);
    iw_packetconn_free(pc);
}


/* IW-14: absurd peerMaxMessageSize wraps identically (Go uint64
 * subtraction in PacketConn.MTU); the formula must not crash and
 * must agree with the default-mtu overhead. */
static void test_peer_max_wrap(void)
{
    iw_crypto k;
    iw_config cfg;
    iw_packetconn *pc_default, *pc_tiny;
    uint64_t overhead, tiny_mtu;

    CHECK(iw_crypto_from_seed(&k,
          (const uint8_t *)"fedcba9876543210fedcba9876543210") == 0);
    pc_default = iw_packetconn_create(k.privateKey.b);
    CHECK(pc_default != NULL);
    iw_config_defaults(&cfg);
    cfg.peer_max_message_size = 10; /* below any possible overhead */
    pc_tiny = iw_packetconn_create_with_config(k.privateKey.b, &cfg);
    CHECK(pc_default != NULL && pc_tiny != NULL);
    if (pc_default == NULL || pc_tiny == NULL)
        return;
    /* default peer_max is 1MiB (config defaults): overhead recovered
     * from the default conn's MTU, then the tiny conn must wrap to
     * exactly 10 - overhead in uint64 arithmetic, like Go. */
    overhead = (uint64_t)(1024 * 1024) - iw_packetconn_mtu(pc_default);
    tiny_mtu = iw_packetconn_mtu(pc_tiny);
    CHECK(overhead > 10);
    CHECK(tiny_mtu == (uint64_t)10 - overhead);
    iw_packetconn_close(pc_default);
    iw_packetconn_free(pc_default);
    iw_packetconn_close(pc_tiny);
    iw_packetconn_free(pc_tiny);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_two_nodes();
    test_line_network();
    test_random_tree_network();
    test_tcp_two_nodes();
    test_deadlines_and_privatekey();
    test_peer_max_wrap();

    printf("core_checks=%d core_fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_CORE_TESTS_PASSED\n");
    else
        printf("CORE_TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}

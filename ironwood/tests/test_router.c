/* ironwood-c router tests: two nodes over a mocked synchronous transport,
 * ported from network/core_test.go (topology convergence + traffic round
 * trip through pathfinder lookups/notifies). Runs the scenario with many
 * random keypairs to shake out key-ordering dependent bugs. */
#include "ironwood/iw_router.h"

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

/* ---- mock peer: delivers to the opposite router synchronously ---- */

typedef struct mock_peer {
    iw_peer base;               /* must be first */
    iw_router *dest;
    iw_peer *dest_peer;
    int n_req, n_res, n_ann, n_bloom, n_queued;
    uint8_t last_wtype;
} mock_peer;

static void m_sig_req(iw_peer *p, const iw_sig_req *req)
{
    mock_peer *m = (mock_peer *)p;
    m->n_req++;
    iw_router_handle_request(m->dest, m->dest_peer, req);
}

static void m_sig_res(iw_peer *p, const iw_sig_res *res)
{
    mock_peer *m = (mock_peer *)p;
    m->n_res++;
    iw_router_handle_response(m->dest, m->dest_peer, res, 1000000); /* 1ms */
}

static void m_announce(iw_peer *p, const iw_announce *ann)
{
    mock_peer *m = (mock_peer *)p;
    m->n_ann++;
    iw_router_handle_announce(m->dest, m->dest_peer, ann);
}

static void m_bloom(iw_peer *p, const iw_bloom *b)
{
    mock_peer *m = (mock_peer *)p;
    m->n_bloom++;
    iw_router_handle_bloom(m->dest, m->dest_peer, b);
}

static void m_queued(iw_peer *p, uint8_t wtype, const iw_pubkey *src,
                     const iw_pubkey *dst, uint8_t *body, size_t len)
{
    mock_peer *m = (mock_peer *)p;
    (void)src;
    (void)dst;
    m->n_queued++;
    m->last_wtype = wtype;
    switch (wtype) {
    case IW_WT_PATH_LOOKUP: {
        iw_path_lookup lk;
        memset(&lk, 0, sizeof lk);
        if (iw_lookup_decode(&lk, body, len) == 0) {
            iw_router_handle_lookup(m->dest, m->dest_peer, &lk);
            iw_lookup_free(&lk);
        }
        break;
    }
    case IW_WT_PATH_NOTIFY: {
        iw_path_notify nt;
        memset(&nt, 0, sizeof nt);
        if (iw_notify_decode(&nt, body, len) == 0) {
            iw_router_handle_notify(m->dest, m->dest_peer, &nt);
            iw_notify_free(&nt);
        }
        break;
    }
    case IW_WT_PATH_BROKEN: {
        iw_path_broken br;
        memset(&br, 0, sizeof br);
        if (iw_broken_decode(&br, body, len) == 0) {
            iw_router_handle_broken(m->dest, m->dest_peer, &br);
            iw_broken_free(&br);
        }
        break;
    }
    case IW_WT_TRAFFIC: {
        iw_traffic *tr = (iw_traffic *)calloc(1, sizeof *tr);
        if (!tr)
            break;
        if (iw_traffic_decode(tr, body, len) == 0) {
            iw_router_handle_traffic(m->dest, m->dest_peer, tr);
        } else {
            iw_traffic_free(tr);
            free(tr);
        }
        break;
    }
    default:
        break;
    }
    free(body);
}

static const iw_peer_ops mops = {
    m_sig_req, m_sig_res, m_announce, m_bloom, m_queued
};

/* ---- pconn sink ---- */

typedef struct sink {
    int n;
    uint8_t last[256];
    size_t last_len;
    iw_pubkey last_src;
} sink;

static void sink_handle(void *impl, iw_traffic *tr)
{
    sink *s = (sink *)impl;
    s->n++;
    s->last_len = tr->payload_len < sizeof s->last ? tr->payload_len
                                                   : sizeof s->last;
    memcpy(s->last, tr->payload, s->last_len);
    memcpy(s->last_src.b, tr->source, 32);
    iw_traffic_free(tr);
    free(tr);
}

static const iw_pconn_ops sink_ops = { sink_handle };

/* ---- path notify callback ---- */

static int g_notify_calls;
static iw_pubkey g_notify_key;

static void path_notify_cb(void *context, const uint8_t *key)
{
    (void)context;
    g_notify_calls++;
    memcpy(g_notify_key.b, key, 32);
}

/* Test transform with the same lookup property as Yggdrasil's subnet xform:
 * a full key and a partial key sharing the known prefix map to one bloom key. */
static void test_bloom_transform(const uint8_t in[32], uint8_t out[32])
{
    memcpy(out, in, 12);
    memset(out + 12, 0xff, 20);
}

/* ---- helpers ---- */

static iw_traffic *mk_traffic(const iw_pubkey *src, const iw_pubkey *dst,
                              const char *msg)
{
    iw_traffic *tr = (iw_traffic *)calloc(1, sizeof *tr);
    iw_path_init(&tr->path);
    iw_path_init(&tr->from);
    memcpy(tr->source, src->b, 32);
    memcpy(tr->dest, dst->b, 32);
    tr->watermark = UINT64_MAX;
    tr->payload_len = strlen(msg);
    tr->payload = (uint8_t *)malloc(tr->payload_len);
    memcpy(tr->payload, msg, tr->payload_len);
    return tr;
}

/* one scenario with fresh keys; returns number of failed checks */
static int run_once(int verbose)
{
    iw_config cfgA, cfgB;
    iw_crypto keyA, keyB;
    iw_router *rA, *rB;
    mock_peer pB, pA;
    sink sinkA;
    uint64_t t;
    int i;
    int before = g_fails;
    iw_pubkey a_on_a, b_on_a, a_on_b, b_on_b;
    int a_root, b_root;

    iw_config_defaults(&cfgA);
    iw_config_defaults(&cfgB);
    cfgA.path_notify = path_notify_cb;
    cfgB.path_notify = path_notify_cb;
    cfgA.bloom_transform = test_bloom_transform;
    cfgB.bloom_transform = test_bloom_transform;

    CHECK(iw_crypto_keygen(&keyA) == 0);
    CHECK(iw_crypto_keygen(&keyB) == 0);
    while (iw_pubkey_equal(&keyA.publicKey, &keyB.publicKey))
        CHECK(iw_crypto_keygen(&keyB) == 0);

    t = 1000000;
    rA = iw_router_create(&cfgA, &keyA, t);
    rB = iw_router_create(&cfgB, &keyB, t);
    CHECK(rA != NULL && rB != NULL);
    if (!rA || !rB)
        return g_fails - before;

    /* a lone node roots itself immediately (Go: doRoot2 + first act) */
    CHECK(iw_router_get_info(rA, &keyA.publicKey, &a_on_a));
    CHECK(iw_pubkey_equal(&a_on_a, &keyA.publicKey));
    CHECK(iw_router_get_info(rB, &keyB.publicKey, &b_on_b));
    CHECK(iw_pubkey_equal(&b_on_b, &keyB.publicKey));

    memset(&pB, 0, sizeof pB);
    memset(&pA, 0, sizeof pA);
    pB.base.ops = &mops;
    pB.base.key = keyB.publicKey;
    pB.base.port = 1;   /* link id: B-side port toward A (Go peer.port) */
    pB.dest = rB;
    pB.dest_peer = &pA.base;
    pA.base.ops = &mops;
    pA.base.key = keyA.publicKey;
    pA.base.port = 2;   /* A-side port toward B */
    pA.dest = rA;
    pA.dest_peer = &pB.base;

    iw_router_add_peer(rA, &pB.base);
    iw_router_add_peer(rB, &pA.base);
    CHECK(pB.n_req >= 1 && pA.n_req >= 1);
    CHECK(pB.n_res >= 1 && pA.n_res >= 1);

    for (i = 0; i < 12; i++) {
        iw_router_tick(rA, t);
        iw_router_tick(rB, t);
        t += 1000;
    }
    CHECK(pB.n_ann > 0 && pA.n_ann > 0);
    CHECK(pB.n_bloom > 0 && pA.n_bloom > 0);

    CHECK(iw_router_get_info(rA, &keyA.publicKey, &a_on_a));
    CHECK(iw_router_get_info(rA, &keyB.publicKey, &b_on_a));
    CHECK(iw_router_get_info(rB, &keyA.publicKey, &a_on_b));
    CHECK(iw_router_get_info(rB, &keyB.publicKey, &b_on_b));
    a_root = iw_pubkey_equal(&a_on_a, &keyA.publicKey);
    b_root = iw_pubkey_equal(&b_on_b, &keyB.publicKey);
    CHECK(a_root != b_root);
    if (a_root) {
        CHECK(iw_pubkey_equal(&b_on_a, &keyA.publicKey));
        CHECK(iw_pubkey_equal(&b_on_b, &keyA.publicKey));
    } else {
        CHECK(iw_pubkey_equal(&a_on_b, &keyB.publicKey));
        CHECK(iw_pubkey_equal(&a_on_a, &keyB.publicKey));
    }

    /* traffic round trip B -> A */
    memset(&sinkA, 0, sizeof sinkA);
    iw_router_set_pconn(rA, &sink_ops, &sinkA);
    g_notify_calls = 0;
    {
        iw_pubkey partial = keyA.publicKey;
        memset(partial.b + 12, 0xff, 20);
        g_notify_calls = 0;
        iw_pf_rumor_send_lookup(rB, &partial);
        CHECK(g_notify_calls >= 1);
        CHECK(iw_pubkey_equal(&g_notify_key, &keyA.publicKey));
    }
    {
        iw_traffic *tr1 = mk_traffic(&keyB.publicKey, &keyA.publicKey,
                                     "hello-ironwood");
        const char *want = "hello-ironwood";
        iw_router_send_traffic(rB, tr1);
        CHECK(sinkA.n == 1);
        CHECK(sinkA.last_len == strlen(want));
        CHECK(memcmp(sinkA.last, want, strlen(want)) == 0);
        CHECK(iw_pubkey_equal(&sinkA.last_src, &keyB.publicKey));
        CHECK(g_notify_calls >= 1);
        CHECK(iw_pubkey_equal(&g_notify_key, &keyA.publicKey));
    }
    {
        iw_traffic *tr2 = mk_traffic(&keyB.publicKey, &keyA.publicKey, "two");
        iw_router_send_traffic(rB, tr2);
        CHECK(sinkA.n == 2);
        CHECK(sinkA.last_len == 3 && memcmp(sinkA.last, "two", 3) == 0);
    }

    CHECK(iw_router_remove_peer(rA, &pB.base) == 0);
    CHECK(iw_router_remove_peer(rA, &pB.base) == IW_ERR_PEER_NOT_FOUND);

    iw_router_shutdown(rA);
    iw_router_shutdown(rB);
    iw_router_destroy(rA);
    iw_router_destroy(rB);

    if (verbose && g_fails != before) {
        printf("  diag: A=%.2x B=%.2x root=%c queuedA=%d/%d queuedB=%d/%d "
               "notify=%d sink=%d annA=%d annB=%d\n",
               keyA.publicKey.b[0], keyB.publicKey.b[0],
               a_root ? 'A' : 'B',
               pA.n_queued, pA.last_wtype, pB.n_queued, pB.last_wtype,
               g_notify_calls, sinkA.n, pA.n_ann, pB.n_ann);
    }
    return g_fails - before;
}

int main(void)
{
    int attempt, failed_runs = 0;
    const int runs = 40;

    for (attempt = 0; attempt < runs; attempt++)
        if (run_once(1) != 0)
            failed_runs++;

    printf("router_checks=%d router_fails=%d runs=%d failed_runs=%d\n",
           g_checks, g_fails, runs, failed_runs);
    if (g_fails == 0)
        printf("ALL_ROUTER_TESTS_PASSED\n");
    else
        printf("ROUTER_TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}

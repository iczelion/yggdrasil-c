/* ironwood-c router tests: two nodes over a mocked synchronous transport,
 * ported from network/core_test.go (topology convergence + traffic round
 * trip through pathfinder lookups/notifies). Runs the scenario with many
 * random keypairs to shake out key-ordering dependent bugs. */
#include "ironwood/iw_router.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;

/* Notify seqs come from the wall clock (Go time.Now().Unix()); the
 * scenario advances a fake monotonic clock, so drive the wall
 * clock seam in lockstep to get deterministic seq increases. */
static uint64_t g_fake_unix;
static uint64_t fake_unix_seconds(void) { return g_fake_unix; }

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

    /* ---- 0.5.16 pathfinder regression checks ---- */
    {
        /* B now has a healthy path to A (seq S, coordinates P). */
        iw_path stored;
        uint64_t stored_seq = 0;
        int broken = -1;
        int found;
        iw_path_init(&stored);
        found = iw_router_get_path(rB, &keyA.publicKey, &stored, &stored_seq,
                                   &broken);
        CHECK(found == 1);
        CHECK(broken == 0);
        /* A is the root here, so its path may legitimately be empty. */

        /* Advance both clocks so the next lookup response carries a higher
         * seq (Go: notify seq is derived from the wall clock seconds). */
        g_fake_unix += 2; /* wall-clock notify seq must advance too */
        t += 2000;
        iw_router_tick(rA, t);
        iw_router_tick(rB, t);

        {
            int notify_before = g_notify_calls;
            uint64_t seq_after = 0;
            int broken_after = -1;
            iw_path_broken br;
            /* Simulate a broken-path report addressed to B (source = self
             * on rB). This marks the path broken and triggers a lookup;
             * A answers with a notify whose coordinates are UNCHANGED.
             * 0.5.16: a broken path must recover from such a notify.
             * (0.5.15 dropped it as a delayed duplicate.) */
            memset(&br, 0, sizeof br);
            iw_path_init(&br.path);
            memcpy(br.source, keyB.publicKey.b, 32);
            memcpy(br.dest, keyA.publicKey.b, 32);
            br.watermark = UINT64_MAX;
            iw_pf_handle_broken(rB, &br);
            CHECK(g_notify_calls > notify_before);
            CHECK(iw_router_get_path(rB, &keyA.publicKey, NULL, &seq_after,
                                     &broken_after) == 1);
            CHECK(broken_after == 0);          /* recovered */
            CHECK(seq_after > stored_seq);     /* seq advanced */
            stored_seq = seq_after;
        }

        {
            /* 0.5.16: on a healthy path a delayed notify with unchanged
             * coordinates only advances the seq — no second path_notify
             * callback, no traffic replay. Craft such a notify (signed by
             * A) with seq+1 and deliver it to B. */
            int notify_before = g_notify_calls;
            uint64_t seq_after = 0;
            iw_path_notify nt;
            uint8_t bs[512];
            size_t n;
            memset(&nt, 0, sizeof nt);
            iw_path_init(&nt.path);
            iw_path_init(&nt.info.path);
            memcpy(nt.source, keyA.publicKey.b, 32);
            memcpy(nt.dest, keyB.publicKey.b, 32);
            nt.watermark = UINT64_MAX;
            nt.info.seq = stored_seq + 1;
            {
                size_t i;
                for (i = 0; i < stored.len; i++)
                    iw_path_push(&nt.info.path, stored.ports[i]);
            }
            n = iw_notify_info_bytes_for_sig(&nt.info, bs);
            CHECK(n > 0 && n <= sizeof bs);
            iw_crypto_sign(&keyA.privateKey, bs, n,
                           (iw_signature *)nt.info.sig);
            iw_router_handle_notify(rB, &pB.base, &nt);
            CHECK(g_notify_calls == notify_before);  /* no replay */
            CHECK(iw_router_get_path(rB, &keyA.publicKey, NULL, &seq_after,
                                     NULL) == 1);
            CHECK(seq_after == stored_seq + 1);      /* seq advanced */
            iw_notify_free(&nt);
        }
        iw_path_free(&stored);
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

    g_fake_unix = iw_unix_seconds();
    iw_platform_set_unix_seconds_fn(fake_unix_seconds);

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

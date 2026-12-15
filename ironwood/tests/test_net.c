/* ironwood-c network-foundation tests: config, key map, packet queue. */
#include "ironwood/iw_config.h"
#include "ironwood/iw_map.h"
#include "ironwood/iw_pq.h"
#include "ironwood/iw_core.h"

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

static iw_pubkey mkkey(uint32_t n)
{
    iw_pubkey k;
    memset(&k, 0, sizeof k);
    k.b[0] = (uint8_t)(n);
    k.b[1] = (uint8_t)(n >> 8);
    k.b[2] = (uint8_t)(n >> 16);
    k.b[3] = (uint8_t)(n >> 24);
    k.b[31] = (uint8_t)(n * 7 + 1);
    return k;
}

/* ---- config ---- */

static void test_config(void)
{
    iw_config c;
    iw_config_defaults(&c);
    CHECK(c.router_refresh_ms == 240000);
    CHECK(c.router_timeout_ms == 300000);
    CHECK(c.peer_keepalive_ms == 1000);
    CHECK(c.peer_timeout_ms == 3000);
    CHECK(c.peer_max_message_size == 1048576);
    CHECK(c.bloom_transform == NULL);
    CHECK(c.path_notify == NULL);
    CHECK(c.path_notify_context == NULL);
    CHECK(c.path_timeout_ms == 60000);
    CHECK(c.path_throttle_ms == 1000);
}

/* ---- map ---- */

static void test_map(void)
{
    iw_pkey_map *m = iw_pkey_map_create();
    int i;
    size_t iter, count;
    iw_pubkey k;

    CHECK(m != NULL);
    CHECK(iw_pkey_map_len(m) == 0);
    CHECK(iw_pkey_map_get(m, &(iw_pubkey){{0}}) == NULL);

    /* insert1000 */
    for (i = 0; i < 1000; i++) {
        iw_pubkey key = mkkey((uint32_t)i);
        CHECK(iw_pkey_map_set(m, &key, (void *)(intptr_t)(i + 1)) == NULL);
    }
    CHECK(iw_pkey_map_len(m) == 1000);

    /* lookup all */
    for (i = 0; i < 1000; i++) {
        iw_pubkey key = mkkey((uint32_t)i);
        void *v = iw_pkey_map_get(m, &key);
        CHECK(v == (void *)(intptr_t)(i + 1));
    }
    /* absent key */
    {
        iw_pubkey key = mkkey(123456);
        CHECK(iw_pkey_map_get(m, &key) == NULL);
    }

    /* overwrite returns previous */
    for (i = 0; i < 1000; i += 2) {
        iw_pubkey key = mkkey((uint32_t)i);
        void *prev = iw_pkey_map_set(m, &key, (void *)(intptr_t)(i + 10000));
        CHECK(prev == (void *)(intptr_t)(i + 1));
    }
    CHECK(iw_pkey_map_len(m) == 1000);
    {
        iw_pubkey key = mkkey(10);
        CHECK(iw_pkey_map_get(m, &key) == (void *)(intptr_t)10010);
    }

    /* delete half */
    for (i = 0; i < 1000; i += 2) {
        iw_pubkey key = mkkey((uint32_t)i);
        void *prev = iw_pkey_map_del(m, &key);
        CHECK(prev == (void *)(intptr_t)(i + 10000));
        CHECK(iw_pkey_map_get(m, &key) == NULL);
        CHECK(iw_pkey_map_del(m, &key) == NULL);   /* double delete */
    }
    CHECK(iw_pkey_map_len(m) == 500);

    /* tombstone reuse: re-insert deleted keys */
    for (i = 0; i < 1000; i += 2) {
        iw_pubkey key = mkkey((uint32_t)i);
        CHECK(iw_pkey_map_set(m, &key, (void *)(intptr_t)(i + 1)) == NULL);
    }
    CHECK(iw_pkey_map_len(m) == 1000);

    /* iteration counts live entries exactly once */
    count = 0;
    iter = 0;
    while (iw_pkey_map_next(m, &iter, &k) != NULL)
        count++;
    CHECK(count == 1000);

    /* grow stress: insert2000 more */
    for (i = 1000; i < 3000; i++) {
        iw_pubkey key = mkkey((uint32_t)i);
        iw_pkey_map_set(m, &key, (void *)(intptr_t)(i + 1));
    }
    CHECK(iw_pkey_map_len(m) == 3000);
    for (i = 0; i < 3000; i++) {
        iw_pubkey key = mkkey((uint32_t)i);
        CHECK(iw_pkey_map_get(m, &key) == (void *)(intptr_t)(i + 1));
    }

    iw_pkey_map_destroy(m);
}

/* ---- packet queue ---- */

static uint8_t *mkdata(size_t n, uint8_t seed)
{
    uint8_t *p = (uint8_t *)malloc(n);
    size_t i;
    if (!p)
        return NULL;
    for (i = 0; i < n; i++)
        p[i] = (uint8_t)(seed + i);
    return p;
}

static void test_pq_basics(void)
{
    iw_packet_queue *q = iw_pq_create();
    iw_pubkey a = mkkey(1), b = mkkey(2);
    uint8_t wt;
    iw_pubkey s, d;
    uint8_t *data;
    const uint8_t *cdata;
    size_t len;

    CHECK(q != NULL);
    CHECK(iw_pq_size(q) == 0);
    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 0);
    CHECK(iw_pq_peek(q, &wt, &s, &d, &cdata, &len) == 0);
    CHECK(iw_pq_drop(q) == 0);

    /* push3, sizes add up */
    CHECK(iw_pq_push(q, 9, &a, &b, mkdata(100, 1), 100) == 0);
    CHECK(iw_pq_push(q, 6, &b, &a, mkdata(50, 2), 50) == 0);
    CHECK(iw_pq_push(q, 9, &a, &b, mkdata(70, 3), 70) == 0);
    CHECK(iw_pq_size(q) == 220);

    /* peek is borrowed and does not consume */
    CHECK(iw_pq_peek(q, &wt, &s, &d, &cdata, &len) == 1);
    CHECK(wt == 9 && len == 100);
    CHECK(iw_pq_size(q) == 220);

    /* pop order = global push order (ticks) */
    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 1);
    CHECK(wt == 9 && len == 100 && data[0] == 1);
    CHECK(iw_pubkey_equal(&s, &a) && iw_pubkey_equal(&d, &b));
    free(data);

    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 1);
    CHECK(wt == 6 && len == 50 && data[0] == 2);
    CHECK(iw_pubkey_equal(&s, &b) && iw_pubkey_equal(&d, &a));
    free(data);

    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 1);
    CHECK(wt == 9 && len == 70 && data[0] == 3);
    free(data);

    CHECK(iw_pq_size(q) == 0);
    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 0);

    /* push again after drain, then free with pending data */
    CHECK(iw_pq_push(q, 9, &a, &b, mkdata(10, 9), 10) == 0);
    iw_pq_free(q);   /* must free the pending packet */
}

static void test_pq_drop(void)
{
    iw_packet_queue *q = iw_pq_create();
    iw_pubkey a = mkkey(1), b = mkkey(2), big = mkkey(3);
    int i;
    uint8_t wt;
    iw_pubkey s, d;
    uint8_t *data;
    size_t len;

    /* dest 'big' gets10 packets (ticks0..9, first tagged99/seed0),
     * dest a gets1 small packet from source b (tick10).
     * drop() must evict big/source-a's OLDEST (tick0). */
    for (i = 0; i < 10; i++)
        CHECK(iw_pq_push(q, (uint8_t)(i == 0 ? 99 : 9), &a, &big,
                         mkdata(100, (uint8_t)i), 100) == 0);
    CHECK(iw_pq_push(q, 6, &b, &a, mkdata(10, 200), 10) == 0);
    CHECK(iw_pq_size(q) == 1010);

    CHECK(iw_pq_drop(q) == 1);
    CHECK(iw_pq_size(q) == 910);

    /* Oldest remaining = tick1 (big/a, seed1). If drop had failed, the
     * first pop would instead be type99 / seed0 - that's the assertion
     * that actually proves the eviction. */
    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 1);
    CHECK(wt == 9 && len == 100);
    CHECK(data[0] == 1);                 /* seed0 was dropped */
    free(data);
    CHECK(iw_pq_pop(q, &wt, &s, &d, &data, &len) == 1);
    CHECK(wt == 9 && len == 100);
    CHECK(data[0] == 2);
    free(data);

    /* Drain:7 remaining big packets (seeds3..9) + the small packet
     * (tick10, newest) =8 pops; last one must be the small packet. */
    {
        int left = 0;
        uint8_t last_wt = 0;
        while (iw_pq_pop(q, &wt, &s, &d, &data, &len) == 1) {
            last_wt = wt;
            free(data);
            left++;
        }
        CHECK(left == 8);
        CHECK(last_wt == 6);
    }
    CHECK(iw_pq_size(q) == 0);
    CHECK(iw_pq_drop(q) == 0);
    iw_pq_free(q);
}

static void test_core(void)
{
    iw_core c;
    iw_crypto ref;
    uint8_t secret[64];

    CHECK(iw_crypto_keygen(&ref) == 0);
    memcpy(secret, ref.privateKey.b, 64);
    CHECK(iw_core_init(&c, secret) == 0);
    CHECK(iw_pubkey_equal(&c.crypto.publicKey, &ref.publicKey));
    CHECK(c.config.peer_max_message_size == 1048576);

    /* corrupt public half to garbage -> ErrBadKey */
    memset(secret + 32, 0xff, 32);
    CHECK(iw_core_init(&c, secret) == IW_ERR_BAD_KEY);
}

int main(void)
{
    test_config();
    test_map();
    test_pq_basics();
    test_pq_drop();
    test_core();

    printf("net_checks=%d net_fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_NET_TESTS_PASSED\n");
    else
        printf("NET_TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}

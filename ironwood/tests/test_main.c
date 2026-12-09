/* ironwood-c unit tests: ports of types/crypto_test, network/bloomfilter_test
 * plus wire primitives and strictness checks. Runs on Windows XP+ (console). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "ironwood/iw_types.h"
#include "ironwood/iw_wire.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_bloom.h"

static int g_checks = 0, g_fails = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    } \
} while (0)

/* ---------------- wire ---------------- */

static void test_wire(void)
{
    static const struct { uint64_t v; uint8_t enc[10]; size_t n; } vec[] = {
        { 0,            {0x00},1 },
        { 1,            {0x01},1 },
        { 127,          {0x7f},1 },
        { 128,          {0x80,0x01},2 },
        { 300,          {0xac,0x02},2 },          /* Go: PutUvarint(300) */
        { 16383,        {0xff,0x7f},2 },
        { 16384,        {0x80,0x80,0x01},3 },
        { 4294967296ULL,{0x80,0x80,0x80,0x80,0x10},5 },   /*2^32 */
        { UINT64_MAX,   {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x01},10 }
    };
    size_t i;
    uint8_t buf[16];
    uint64_t u = 0;
    int n;

    for (i = 0; i < sizeof vec / sizeof vec[0]; i++) {
        CHECK(iw_uvarint_size(vec[i].v) == vec[i].n);
        CHECK(iw_uvarint_encode(vec[i].v, buf) == vec[i].n);
        CHECK(memcmp(buf, vec[i].enc, vec[i].n) == 0);
        n = iw_uvarint_decode(&u, buf, vec[i].n);
        CHECK(n == (int)vec[i].n);
        CHECK(u == vec[i].v);
    }

    /* Go binary.Uvarint:10 bytes all0xff never hits a byte<0x80 and never
     * reaches i==10, so it falls out with (0,0) — failure via <=0, not a
     * negative overflow code. An11th byte trips i==10 -> negative. */
    {
        uint8_t bad[12];
        memset(bad, 0xff, sizeof bad);
        CHECK(iw_uvarint_decode(&u, bad, 10) == 0);
        bad[10] = 0x00;
        CHECK(iw_uvarint_decode(&u, bad, 11) < 0);
    }
    /* Empty / truncated. */
    CHECK(iw_uvarint_decode(&u, buf, 0) == 0);
    {
        uint8_t trunc[1] = {0x80};
        CHECK(iw_uvarint_decode(&u, trunc, 1) == 0);
    }

    /* chop helpers. */
    {
        uint8_t data[6] = {0xde,0xad,0xbe,0xef,0x99,0x08};
        const uint8_t *p = data;
        size_t left = sizeof data;
        uint8_t out[4];
        uint64_t q = 0;

        CHECK(iw_wire_chop_slice(out, 4, &p, &left));
        CHECK(left == 2 && p == data + 4);
        CHECK(out[0] == 0xde && out[3] == 0xef);
        CHECK(iw_wire_chop_uint(&q, &p, &left));   /*0x99,0x08 =1049 */
        CHECK(q == 1049 && left == 0);
        CHECK(!iw_wire_chop_slice(out, 1, &p, &left));
    }
}

/* ---------------- types ---------------- */

static void test_types(void)
{
    iw_pubkey a, b;
    iw_addr addr;
    char hex[65];
    int i;

    CHECK(strcmp(iw_error_str(IW_ERR_UNDEFINED), "ErrUndefined") == 0);
    CHECK(strcmp(iw_error_str(IW_ERR_DECODE), "ErrDecode") == 0);
    CHECK(strcmp(iw_error_str(IW_ERR_BAD_KEY), "ErrBadKey") == 0);
    CHECK(strcmp(iw_error_str(IW_ERR_UNRECOGNIZED_MESSAGE),
                 "ErrUnrecognizedMessage") == 0);

    memset(&addr, 0, sizeof addr);
    iw_addr_hex(&addr, hex);
    for (i = 0; i < 64; i++)
        CHECK(hex[i] == '0');
    CHECK(hex[64] == '\0');

    memset(&a, 0, sizeof a);
    memset(&b, 0, sizeof b);
    CHECK(iw_pubkey_equal(&a, &b));
    CHECK(!iw_pubkey_less(&a, &b));
    b.b[31] = 1;
    CHECK(iw_pubkey_less(&a, &b));
    CHECK(!iw_pubkey_equal(&a, &b));
    a.b[0] = 2; b.b[0] = 1;
    CHECK(iw_pubkey_less(&b, &a));   /* byte0 dominates */
}

/* ---------------- crypto ---------------- */

static void test_crypto(void)
{
    iw_crypto c1, c2;
    iw_signature sig;
    const char *msg = "ironwood-c test message";
    size_t mlen = strlen(msg);
    uint8_t secret[64];
    int i;

    CHECK(iw_crypto_keygen(&c1) == 0);

    /* Key validity: our fresh key is valid; identity and encodings are not. */
    CHECK(iw_pubkey_valid(c1.publicKey.b));
    {
        uint8_t id[32];
        memset(id, 0, sizeof id);
        id[0] = 1;                       /* compressed identity (0,1) */
        CHECK(!iw_pubkey_valid(id));
    }
    {
        uint8_t y_eq_p[32];              /* y == p (non-canonical) */
        memset(y_eq_p, 0xff, 31);
        y_eq_p[31] = 0x7f;
        CHECK(!iw_pubkey_valid(y_eq_p));
    }
    {
        uint8_t all_ff[32];              /* y >= p after sign strip */
        memset(all_ff, 0xff, sizeof all_ff);
        CHECK(!iw_pubkey_valid(all_ff));
    }
    {
        uint8_t zeros[32];               /* y=0 point: on curve, order4 */
        memset(zeros, 0, sizeof zeros);
        CHECK(!iw_pubkey_valid(zeros));
    }

    /* init from Go-layout private key (seed||pub). */
    memcpy(secret, c1.privateKey.b, 64);
    CHECK(iw_crypto_init(&c2, secret) == 0);
    CHECK(iw_pubkey_equal(&c1.publicKey, &c2.publicKey));

    /* Corrupt the public half to an encoding that can never be a point
     * (y >= p) -> init must fail with ErrBadKey. Flipping a single bit of
     * a valid key still decodes to a point ~half the time, so that would
     * be a flaky negative test. */
    memset(secret + 32, 0xff, 32);
    CHECK(iw_crypto_init(&c2, secret) == IW_ERR_BAD_KEY);

    /* Sign/verify. */
    iw_crypto_sign(&c1.privateKey, (const uint8_t *)msg, mlen, &sig);
    CHECK(iw_crypto_verify(&c1.publicKey, (const uint8_t *)msg, mlen, &sig));

    /* Tampered message. */
    CHECK(!iw_crypto_verify(&c1.publicKey, (const uint8_t *)msg, mlen - 1, &sig));
    /* Tampered signature. */
    {
        iw_signature bad = sig;
        bad.b[0] ^= 1;
        CHECK(!iw_crypto_verify(&c1.publicKey, (const uint8_t *)msg, mlen, &bad));
    }
    /* Signature malleability: S' = S + L must be rejected (Go does; raw
     * TweetNaCl would accept because [S+L]B == [S]B). */
    {
        static const uint8_t L[32] = {
            0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10
        };
        iw_signature mall = sig;
        unsigned carry = 0;
        int j;
        for (j = 0; j < 32; j++) {           /* S += L (little endian) */
            unsigned v = mall.b[32 + j] + L[j] + carry;
            mall.b[32 + j] = (uint8_t)v;
            carry = v >> 8;
        }
        CHECK(carry == 0);
        /* Equation still holds for TweetNaCl... */
        CHECK(!iw_crypto_verify(&c1.publicKey, (const uint8_t *)msg, mlen, &mall));
    }

    /* Different key must not verify. */
    CHECK(iw_crypto_keygen(&c2) == 0);
    CHECK(!iw_crypto_verify(&c2.publicKey, (const uint8_t *)msg, mlen, &sig));

    /* Determinism: same key+msg -> same signature (Ed25519 is deterministic). */
    {
        iw_signature sig2;
        iw_crypto_sign(&c1.privateKey, (const uint8_t *)msg, mlen, &sig2);
        CHECK(memcmp(sig.b, sig2.b, IW_SIG_SIZE) == 0);
    }

    /* Larger message (heap path in sign/verify). */
    {
        size_t big = 1024 * 1024;
        uint8_t *bm = (uint8_t *)malloc(big);
        CHECK(bm != NULL);
        if (bm) {
            for (i = 0; i < (int)big; i++)
                bm[i] = (uint8_t)i;
            iw_crypto_sign(&c1.privateKey, bm, big, &sig);
            CHECK(iw_crypto_verify(&c1.publicKey, bm, big, &sig));
            bm[0] ^= 1;
            CHECK(!iw_crypto_verify(&c1.publicKey, bm, big, &sig));
            free(bm);
        }
    }
}

/* ---------------- bloom ---------------- */

static void test_bloom(void)
{
    iw_bloom b, c;
    uint8_t buf[4096];
    size_t n;
    iw_pubkey k;
    int i;

    /* Zero-value round trip (Go TestBloom, part1). */
    iw_bloom_init(&b);
    iw_bloom_init(&c);
    n = iw_bloom_encode(&b, buf);
    CHECK(n == iw_bloom_size(&b));
    CHECK(n == IW_BLOOM_F * 2);            /* empty filter: only flags */
    CHECK(iw_bloom_decode(&c, buf, n) == 0);
    CHECK(iw_bloom_equal(&b, &c));

    /* Intermediate: add keys (Go TestBloom, part2). */
    memset(&k, 0, sizeof k);
    iw_bloom_add_key(&b, &k);
    for (i = 0; i < IW_PUBKEY_SIZE; i++) {
        k.b[i] = (uint8_t)~k.b[i];
        iw_bloom_add_key(&b, &k);
    }
    CHECK(iw_bloom_test(&b, k.b, IW_PUBKEY_SIZE));
    n = iw_bloom_encode(&b, buf);
    CHECK(n == iw_bloom_size(&b));
    CHECK(iw_bloom_decode(&c, buf, n) == 0);
    CHECK(iw_bloom_equal(&b, &c));
    /* A zero key was added first. */
    memset(&k, 0, sizeof k);
    CHECK(iw_bloom_test(&b, k.b, IW_PUBKEY_SIZE));

    /* Saturated filter (Go TestBloom, part3): every word all-ones. */
    for (i = 0; i < IW_BLOOM_U; i++)
        b.w[i] = ~(uint64_t)0;
    n = iw_bloom_encode(&b, buf);
    CHECK(n == IW_BLOOM_F * 2);            /* all words covered by flags1 */
    CHECK(n == iw_bloom_size(&b));
    CHECK(iw_bloom_decode(&c, buf, n) == 0);
    CHECK(iw_bloom_equal(&b, &c));

    /* Merge. */
    iw_bloom_init(&b);
    iw_bloom_init(&c);
    memset(&k, 7, sizeof k);
    iw_bloom_add_key(&b, &k);
    iw_bloom_add_filter(&c, &b);
    CHECK(iw_bloom_test(&c, k.b, IW_PUBKEY_SIZE));

    /* Decode errors. */
    {
        uint8_t bad[64];
        memset(bad, 0, sizeof bad);
        CHECK(iw_bloom_decode(&c, bad, 8) == IW_ERR_DECODE);   /* too short */
        bad[0] = 0x80; bad[16] = 0x80;                         /* both flags */
        CHECK(iw_bloom_decode(&c, bad, IW_BLOOM_F * 2) == IW_ERR_DECODE);
        /* Trailing garbage after a valid encoding. */
        iw_bloom_init(&b);
        n = iw_bloom_encode(&b, buf);
        buf[n] = 0;
        CHECK(iw_bloom_decode(&c, buf, n + 1) == IW_ERR_DECODE);
    }
}

int main(void)
{
    test_wire();
    test_types();
    test_crypto();
    test_bloom();

    printf("checks=%d fails=%d\n", g_checks, g_fails);
    if (g_fails == 0)
        printf("ALL_TESTS_PASSED\n");
    else
        printf("TESTS_FAILED\n");
    return g_fails ? 1 : 0;
}

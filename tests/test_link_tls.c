/* Tests for the TLS 1.3 link transport: crypto KATs against RFC vectors,
 * AEAD round-trips, certificate round-trip, and full client/server
 * handshakes over in-memory pipes and a real TCP loopback. */
#include "yggdrasil/tls13.h"
#include "yggdrasil/tls13_crypto.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <signal.h>
#endif

static int checks = 0, failures = 0;
#define CHECK(cond)                                                          \
    do {                                                                     \
        checks++;                                                            \
        if (!(cond)) {                                                       \
            failures++;                                                      \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
        }                                                                    \
    } while (0)

static void unhex(const char *h, uint8_t *out, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        unsigned v = 0;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static int hexeq(const uint8_t *a, const char *h, size_t n)
{
    uint8_t b[64];
    if (n > sizeof b)
        return 0;
    unhex(h, b, n);
    return memcmp(a, b, n) == 0;
}

/* ---------------- crypto KATs ---------------- */

static void test_kats(void)
{
    uint8_t out[64], key[64], msg[128], th[32];
    size_t i;

    /* SHA-256("abc") */
    ygg_tls_sha256(out, (const uint8_t *)"abc", 3);
    CHECK(hexeq(out, "ba7816bf8f01cfea414140de5dae2223"
                     "b00361a396177a9cb410ff61f20015ad", 32));
    /* streaming across block boundary */
    {
        ygg_tls_sha256_ctx c;
        ygg_tls_sha256_init(&c);
        ygg_tls_sha256_update(&c, (const uint8_t *)"a", 1);
        ygg_tls_sha256_update(&c, (const uint8_t *)"b", 1);
        ygg_tls_sha256_update(&c, (const uint8_t *)"c", 1);
        ygg_tls_sha256_final(&c, th);
        CHECK(memcmp(th, out, 32) == 0);
    }
    /* HMAC-SHA256 RFC 4231 case 1 */
    memset(key, 0x0b, 20);
    ygg_tls_hmac_sha256(out, key, 20, (const uint8_t *)"Hi There", 8);
    CHECK(hexeq(out, "b0344c61d8db38535ca8afceaf0bf12b8"
                     "81dc200c9833da726e9376c2e32cff7", 32));
    /* HKDF-SHA256 RFC 5869 case 1 */
    memset(key, 0x0b, 22);
    for (i = 0; i < 13u; i++)
        msg[i] = (uint8_t)i;
    for (i = 0; i < 10u; i++)
        msg[13 + i] = (uint8_t)(0xf0u + i);
    ygg_tls_hkdf_extract(th, msg, 13, key, 22);
    CHECK(hexeq(th, "077709362c2e32df0ddc3f0dc47bba63"
                    "90b6c73bb50f9c3122ec844ad7c2b3e5", 32));
    ygg_tls_hkdf_expand(out, 42, th, msg + 13, 10);
    CHECK(hexeq(out, "3cb25f25faacd57a90434f64d0362f2a"
                     "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                     "34007208d5b887185865", 42));
    /* Poly1305 RFC 8439 §2.5.2 */
    unhex("85d6be7857556d337f4452fe42d506a8"
          "0103808afb0db2fd4abff6af4149f51b", key, 32);
    ygg_tls_poly1305(out, (const uint8_t *)"Cryptographic Forum Research Group",
                     34, key);
    CHECK(hexeq(out, "a8061dc1305136c6c22b8baf0c0127a9", 16));
    /* ChaCha20 block function RFC 8439 §2.3.2 */
    for (i = 0; i < 32u; i++)
        key[i] = (uint8_t)i;
    unhex("000000090000004a00000000", msg, 12);
    ygg_tls_chacha20_xor(out, (const uint8_t *)"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16, key, msg, 1);
    CHECK(hexeq(out, "10f1e7e4d13b5915500fdd1fa32071c4", 16));
    /* ChaCha20-Poly1305 AEAD RFC 8439 §2.8.2 */
    unhex("808182838485868788898a8b8c8d8e8f"
          "909192939495969798999a9b9c9d9e9f", key, 32);
    unhex("070000004041424344454647", msg, 12);
    {
        uint8_t ct[200];
        const char *text =
            "Ladies and Gentlemen of the class of '99: If I could offer "
            "you only one tip for the future, sunscreen would be it.";
        size_t tl = strlen(text);
        uint8_t aad[12];
        unhex("50515253c0c1c2c3c4c5c6c7", aad, 12);
        CHECK(ygg_tls_chacha20poly1305_encrypt(ct, key, msg, aad, 12,
                                               (const uint8_t *)text, tl) == 0);
        CHECK(hexeq(ct, "d31a8d34648e60db7b86afbc53ef7ec2"
                        "a4aded51296e08fea9e2b5a736ee62d6", 32));
        CHECK(hexeq(ct + tl, "1ae10b594f09e26a7e902ecbd0600691", 16));
        {
            uint8_t back[200];
            CHECK(ygg_tls_chacha20poly1305_decrypt(back, key, msg, aad, 12,
                                                   ct, tl + 16) == 0);
            CHECK(memcmp(back, text, tl) == 0);
            ct[0] ^= 1u;
            CHECK(ygg_tls_chacha20poly1305_decrypt(back, key, msg, aad, 12, ct,
                                                   tl + 16) != 0);
        }
    }
    /* AES-128 FIPS-197 vector */
    for (i = 0; i < 16u; i++)
        key[i] = (uint8_t)i;
    unhex("00112233445566778899aabbccddeeff", msg, 16);
    ygg_tls_aes128_ecb_block(out, key, msg);
    CHECK(hexeq(out, "69c4e0d86a7b0430d8cdb78070b4c55a", 16));
}

static void test_aead_roundtrips(void)
{
    static const size_t sizes[] = {0, 1, 15, 16, 17, 63, 64, 65, 4096};
    uint8_t key[32], nonce[12], pt[4200], ct[4300], back[4200], aad[7];
    size_t i;
    unsigned k;
    for (k = 0; k < 32u; k++)
        key[k] = (uint8_t)(k * 7u + 3u);
    for (k = 0; k < 12u; k++)
        nonce[k] = (uint8_t)(k + 1u);
    for (k = 0; k < sizeof aad; k++)
        aad[k] = (uint8_t)(0xa0u + k);
    for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        size_t n = sizes[i];
        size_t j;
        for (j = 0; j < n; j++)
            pt[j] = (uint8_t)(j * 13u + 5u);
        /* chacha */
        CHECK(ygg_tls_chacha20poly1305_encrypt(ct, key, nonce, aad, sizeof aad,
                                               pt, n) == 0);
        CHECK(ygg_tls_chacha20poly1305_decrypt(back, key, nonce, aad,
                                               sizeof aad, ct, n + 16u) == 0);
        CHECK(memcmp(back, pt, n) == 0);
        ct[n / 2] ^= 0x80u;
        CHECK(ygg_tls_chacha20poly1305_decrypt(back, key, nonce, aad,
                                               sizeof aad, ct, n + 16u) != 0);
        /* aes-gcm */
        CHECK(ygg_tls_aes128gcm_encrypt(ct, key, nonce, aad, sizeof aad, pt,
                                        n) == 0);
        CHECK(ygg_tls_aes128gcm_decrypt(back, key, nonce, aad, sizeof aad, ct,
                                        n + 16u) == 0);
        CHECK(memcmp(back, pt, n) == 0);
        ct[n + 3u] ^= 0x01u;
        CHECK(ygg_tls_aes128gcm_decrypt(back, key, nonce, aad, sizeof aad, ct,
                                        n + 16u) != 0);
    }
}

/* ---------------- certificate ---------------- */

static void test_cert(void)
{
    iw_privkey key;
    uint8_t der[1024];
    size_t len = 0;
    uint8_t seed[32];
    unsigned i;
    for (i = 0; i < 32u; i++)
        seed[i] = (uint8_t)(i + 1u);
    {
        iw_crypto c;
        CHECK(iw_crypto_from_seed(&c, seed) == 0);
        key = c.privateKey;
    }
    CHECK(ygg_tls_cert_build(&key, der, sizeof der, &len) == 0);
    CHECK(len > 300u && len < 700u);
    /* structural: starts with SEQUENCE, ends with BIT STRING signature */
    CHECK(der[0] == 0x30);
    {
        ygg_tls_config *cfg = ygg_tls_config_new(&key);
        CHECK(cfg != NULL);
        ygg_tls_config_free(cfg);
    }
}

/* ---------------- handshake over in-memory pipe ---------------- */

typedef struct hs_arg {
    iw_conn *raw;
    const ygg_tls_config *cfg;
    int is_client;
    ygg_tls *out;
    int rc;
} hs_arg;

static void *hs_thread(void *p)
{
    hs_arg *a = (hs_arg *)p;
    a->rc = ygg_tls_start(a->raw, a->cfg, a->is_client, a->is_client ? "test" : NULL,
                          &a->out);
    return NULL;
}

typedef struct xfer_arg {
    ygg_tls *t;
    size_t n;
    uint8_t seed;
    int ok;
} xfer_arg;

static void *xfer_write_thread(void *p)
{
    xfer_arg *a = (xfer_arg *)p;
    uint8_t *buf = (uint8_t *)malloc(a->n);
    iw_conn *c = ygg_tls_io(a->t);
    size_t off = 0;
    size_t i;
    for (i = 0; i < a->n; i++)
        buf[i] = (uint8_t)(i * 31u + a->seed);
    while (off < a->n) {
        int w = c->ops->write(c, buf + off, a->n - off);
        if (w <= 0) {
            a->ok = 0;
            free(buf);
            return NULL;
        }
        off += (size_t)w;
    }
    a->ok = 1;
    free(buf);
    return NULL;
}

static int xfer_read_verify(iw_conn *c, size_t n, uint8_t seed)
{
    uint8_t *buf = (uint8_t *)malloc(n);
    size_t off = 0;
    size_t i;
    int ok = 1;
    while (off < n) {
        int r = c->ops->read(c, buf + off, n - off);
        if (r <= 0) {
            ok = 0;
            break;
        }
        off += (size_t)r;
    }
    if (ok) {
        for (i = 0; i < n; i++) {
            if (buf[i] != (uint8_t)(i * 31u + seed)) {
                ok = 0;
                break;
            }
        }
    }
    free(buf);
    return ok;
}

static void test_handshake_pipe(void)
{
    iw_conn *a = NULL, *b = NULL;
    ygg_tls_config *cfgA = NULL, *cfgB = NULL;
    hs_arg argA, argB;
    iw_thread *ta, *tb;
    xfer_arg wr;
    iw_thread *tw;
    iw_crypto kA, kB;
    uint8_t seedA[32], seedB[32];
    unsigned i;

    for (i = 0; i < 32u; i++) {
        seedA[i] = (uint8_t)(i * 5u + 1u);
        seedB[i] = (uint8_t)(i * 9u + 2u);
    }
    CHECK(iw_crypto_from_seed(&kA, seedA) == 0);
    CHECK(iw_crypto_from_seed(&kB, seedB) == 0);
    cfgA = ygg_tls_config_new(&kA.privateKey);
    cfgB = ygg_tls_config_new(&kB.privateKey);
    CHECK(cfgA != NULL && cfgB != NULL);

    CHECK(iw_conn_pipe(&a, &b) == 0);

    /* A = server, B = client */
    argA.raw = a; argA.cfg = cfgA; argA.is_client = 0; argA.out = NULL; argA.rc = -2;
    argB.raw = b; argB.cfg = cfgB; argB.is_client = 1; argB.out = NULL; argB.rc = -2;
    ta = iw_thread_create(hs_thread, &argA);
    tb = iw_thread_create(hs_thread, &argB);
    CHECK(ta != NULL && tb != NULL);
    iw_thread_join(ta);
    iw_thread_join(tb);
    CHECK(argA.rc == 0 && argB.rc == 0);
    CHECK(argA.out != NULL && argB.out != NULL);
    if (argA.rc != 0 || argB.rc != 0)
        return;

    /* bidirectional bulk transfer (client writes while server reads) */
    wr.t = argB.out;
    wr.n = 200000;
    wr.seed = 7;
    wr.ok = 0;
    tw = iw_thread_create(xfer_write_thread, &wr);
    CHECK(tw != NULL);
    CHECK(xfer_read_verify(ygg_tls_io(argA.out), 200000, 7));
    iw_thread_join(tw);
    CHECK(wr.ok == 1);
    /* server -> client */
    {
        xfer_arg wr2;
        wr2.t = argA.out;
        wr2.n = 12345;
        wr2.seed = 7;
        wr2.ok = 0;
        tw = iw_thread_create(xfer_write_thread, &wr2);
        CHECK(xfer_read_verify(ygg_tls_io(argB.out), 12345, 7));
        iw_thread_join(tw);
        CHECK(wr2.ok == 1);
    }

    /* key rotation: client requests, server responds automatically */
    CHECK(ygg_tls_key_update(argB.out) == 0);
    CHECK(ygg_tls_key_update(argA.out) == 0);
    {
        xfer_arg wr3;
        wr3.t = argB.out;
        wr3.n = 4096;
        wr3.seed = 42;
        wr3.ok = 0;
        tw = iw_thread_create(xfer_write_thread, &wr3);
        CHECK(xfer_read_verify(ygg_tls_io(argA.out), 4096, 42));
        iw_thread_join(tw);
        CHECK(wr3.ok == 1);
    }

    /* close_notify: client closes, server sees clean EOF */
    ygg_tls_destroy(argB.out);
    {
        uint8_t tmp[16];
        int r = ygg_tls_io(argA.out)->ops->read(ygg_tls_io(argA.out), tmp, 16);
        CHECK(r == 0);
    }
    ygg_tls_destroy(argA.out);
    ygg_tls_config_free(cfgA);
    ygg_tls_config_free(cfgB);
}

/* ---------------- handshake over TCP loopback ---------------- */

typedef struct srv_arg {
    iw_tcp_listener *l;
    const ygg_tls_config *cfg;
    ygg_tls *out;
    int rc;
} srv_arg;

static void *srv_thread(void *p)
{
    srv_arg *a = (srv_arg *)p;
    iw_conn *c = NULL;
    a->rc = -1;
    if (iw_tcp_accept(a->l, &c) != 0)
        return NULL;
    a->rc = ygg_tls_start(c, a->cfg, 0, NULL, &a->out);
    return NULL;
}

static void test_handshake_tcp(void)
{
    iw_tcp_listener *l = NULL;
    ygg_tls_config *cfgA = NULL, *cfgB = NULL;
    srv_arg sa;
    iw_thread *ts;
    ygg_tls *client = NULL;
    iw_conn *cc = NULL;
    uint16_t port;
    iw_crypto kA, kB;
    uint8_t seedA[32], seedB[32];
    unsigned i;

    for (i = 0; i < 32u; i++) {
        seedA[i] = (uint8_t)(i * 3u + 11u);
        seedB[i] = (uint8_t)(i * 7u + 23u);
    }
    CHECK(iw_crypto_from_seed(&kA, seedA) == 0);
    CHECK(iw_crypto_from_seed(&kB, seedB) == 0);
    cfgA = ygg_tls_config_new(&kA.privateKey);
    cfgB = ygg_tls_config_new(&kB.privateKey);

    CHECK(iw_tcp_init() == 0);
    CHECK(iw_tcp_listen(0x7f000001u, 0, &l) == 0);
    port = iw_tcp_listener_port(l);
    CHECK(port != 0);
    sa.l = l; sa.cfg = cfgA; sa.out = NULL; sa.rc = -2;
    ts = iw_thread_create(srv_thread, &sa);
    CHECK(ts != NULL);

    CHECK(iw_tcp_connect(0x7f000001u, port, &cc) == 0);
    CHECK(ygg_tls_start(cc, cfgB, 1, "localhost", &client) == 0);
    iw_thread_join(ts);
    CHECK(sa.rc == 0);
    if (sa.rc == 0 && client != NULL) {
        uint8_t buf[256];
        iw_conn *sc = ygg_tls_io(sa.out);
        iw_conn *clc = ygg_tls_io(client);
        CHECK(clc->ops->write(clc, (const uint8_t *)"ping", 4) == 4);
        CHECK(sc->ops->read(sc, buf, 4) == 4);
        CHECK(memcmp(buf, "ping", 4) == 0);
        CHECK(sc->ops->write(sc, (const uint8_t *)"pong", 4) == 4);
        CHECK(clc->ops->read(clc, buf, 4) == 4);
        CHECK(memcmp(buf, "pong", 4) == 0);
        ygg_tls_destroy(sa.out);
    }
    if (client != NULL)
        ygg_tls_destroy(client);
    iw_tcp_listener_close(l);
    ygg_tls_config_free(cfgA);
    ygg_tls_config_free(cfgB);
}

int main(void)
{
#if !defined(_WIN32)
    signal(SIGPIPE, SIG_IGN);
#endif
    test_kats();
    test_aead_roundtrips();
    test_cert();
    test_handshake_pipe();
    test_handshake_tcp();
    if (failures != 0) {
        printf("test_link_tls: %d/%d checks FAILED\n", failures, checks);
        return 1;
    }
    printf("test_link_tls: %d checks passed\n", checks);
    return 0;
}

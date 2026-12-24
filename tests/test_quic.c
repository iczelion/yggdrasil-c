/* Tests for the QUIC v1 link transport (quic://):
 *   - varint coding against RFC 9000 Appendix A.1,
 *   - initial secrets against RFC 9001 Appendix A.1,
 *   - header protection round-trip,
 *   - transport parameter marshal/parse round-trip,
 *   - full client<->server loopback (handshake, stream data both ways,
 *     clean shutdown) over 127.0.0.1.
 * Run: test_ygg_quic[.exe] — prints "quic: N checks, M failures". */
#include "yggdrasil/quic.h"
#include "yggdrasil/quic_tls.h"
#include "yggdrasil/tls13.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <signal.h>
#else
#include <winsock2.h>
#endif

static void dbg(const char *m) { printf("[test] %s\n", m); fflush(stdout); }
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

/* ---------------- varint (RFC 9000 A.1) ---------------- */

static void test_varint(void)
{
    uint8_t buf[8];
    uint64_t v;
    size_t n;
    /* Verified against quic-go v0.66.0 quicvarint.Append/Parse:
     * 37 -> 25, 15293 -> 7b bd, 494878333 -> 9d 7f 3e 7d,
     * 151288 -> 80 02 4e f8. */
    n = ygg_quic_test_varint_encode(buf, 37);
    CHECK(n == 1 && buf[0] == 0x25);
    n = ygg_quic_test_varint_decode(buf, 1, &v);
    CHECK(n == 1 && v == 37);
    n = ygg_quic_test_varint_encode(buf, 15293);
    CHECK(n == 2 && buf[0] == 0x7b && buf[1] == 0xbd);
    n = ygg_quic_test_varint_decode(buf, 2, &v);
    CHECK(n == 2 && v == 15293);
    n = ygg_quic_test_varint_encode(buf, 494878333);
    CHECK(n == 4 && buf[0] == 0x9d && buf[1] == 0x7f && buf[2] == 0x3e &&
          buf[3] == 0x7d);
    n = ygg_quic_test_varint_decode(buf, 4, &v);
    CHECK(n == 4 && v == 494878333);
    n = ygg_quic_test_varint_encode(buf, 151288);
    CHECK(n == 4 && buf[0] == 0x80 && buf[1] == 0x02 && buf[2] == 0x4e &&
          buf[3] == 0xf8);
    n = ygg_quic_test_varint_decode(buf, 4, &v);
    CHECK(n == 4 && v == 151288);
    /* 8-byte: quic-go encodes the max 62-bit value as ff*8 */
    n = ygg_quic_test_varint_encode(buf, 4611686018427387903ull);
    CHECK(n == 8);
    {
        uint8_t ff[8];
        memset(ff, 0xff, 8);
        CHECK(memcmp(buf, ff, 8) == 0);
    }
    n = ygg_quic_test_varint_decode(buf, 8, &v);
    CHECK(n == 8 && v == 4611686018427387903ull);
    /* decode quic-go's 8-byte sample */
    unhex("c2197c5eff14e88c", buf, 8);
    n = ygg_quic_test_varint_decode(buf, 8, &v);
    CHECK(n == 8 && v == 151288809941952652ull);
    /* minimal-form 8-byte round-trip of a big value */
    {
        uint64_t big = 0x123456789abull;
        n = ygg_quic_test_varint_encode(buf, big);
        CHECK(n == 8);
        n = ygg_quic_test_varint_decode(buf, 8, &v);
        CHECK(n == 8 && v == big);
    }
    /* truncated input fails */
    n = ygg_quic_test_varint_decode(buf, 3, &v);
    CHECK(n == 0);
}

/* ---------------- initial secrets (RFC 9001 A.1) ---------------- */

static void test_initial_secrets(void)
{
    uint8_t dcid[8];
    uint8_t csec[32], ssec[32];
    unhex("8394c8f03e515708", dcid, 8);
    ygg_quic_test_initial_secrets(dcid, 8, csec, ssec);
    CHECK(hexeq(csec,
                "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
                32));
    CHECK(hexeq(ssec,
                "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b",
                32));
}

/* ---------------- header protection round-trip ---------------- */

static void test_header_protect(void)
{
    uint8_t hp[16];
    uint8_t pkt[64], orig[64];
    size_t pn_off = 7, pn_len = 4;
    unsigned i;
    for (i = 0; i < 16u; i++)
        hp[i] = (uint8_t)(0xa0u + i);
    for (i = 0; i < sizeof pkt; i++)
        pkt[i] = (uint8_t)(i * 7u + 3u);
    pkt[0] = 0xc3; /* long header, 4-byte pn */
    memcpy(orig, pkt, sizeof pkt);
    CHECK(ygg_quic_test_header_protect(hp, pkt, sizeof pkt, pn_off, pn_len) ==
          0);
    CHECK(pkt[0] != orig[0]); /* first byte was masked */
    CHECK(ygg_quic_test_header_protect(hp, pkt, sizeof pkt, pn_off, pn_len) ==
          0);
    CHECK(memcmp(pkt, orig, sizeof pkt) == 0); /* twice = identity */
}

/* ---------------- transport parameters round-trip ---------------- */

static void test_tp(void)
{
    uint8_t scid[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t buf[512];
    uint8_t out_scid[20];
    size_t out_scid_len = 0, n;
    uint64_t max_data = 0;
    ygg_quic_params p;
    memset(&p, 0, sizeof p);
    p.initial_max_data = 262144;
    p.initial_max_stream_data = 131072;
    p.initial_max_streams_bidi = 4;
    p.idle_timeout_ms = 30000;
    n = ygg_quic_test_tp_marshal(buf, &p, scid, 8);
    CHECK(n > 20 && n < sizeof buf);
    CHECK(ygg_quic_test_tp_parse(out_scid, &out_scid_len, &max_data, buf, n) ==
          0);
    CHECK(out_scid_len == 8 && memcmp(out_scid, scid, 8) == 0);
    CHECK(max_data == 262144);
    /* garbage is rejected */
    CHECK(ygg_quic_test_tp_parse(out_scid, &out_scid_len, &max_data, buf, 3) !=
          0);
}

/* ---------------- loopback client <-> server ---------------- */

typedef struct srv_arg {
    const ygg_tls_config *cfg;
    int ready;
    int stop;
    int force_kp; /* force a key update after the first echo round-trip */
    int srv_rx_ku; /* key updates the SERVER has accepted (client-initiated) */
    int srv_rx_kp; /* server-side receive Key Phase */
    char err[128];
} srv_arg;

static uint16_t g_port;

static void *server_thread(void *arg)
{
    srv_arg *a = (srv_arg *)arg;
    uint8_t addr[16];
    ygg_quic_listener *l = NULL;
    memset(addr, 0, sizeof addr);
    addr[0] = 127;
    addr[3] = 1; /* 127.0.0.1 */
    if (ygg_quic_listen(a->cfg, 0, addr, 0, 0, &l, a->err, sizeof a->err) != 0) {
        a->ready = -1;
        return NULL;
    }
    g_port = ygg_quic_listener_port(l);
    a->ready = 1;
    for (;;) {
        iw_conn *c = NULL;
        int rc;
        if (a->stop)
            break;
        rc = ygg_quic_listener_accept(l, &c, 200);
        if (rc == 1) {
            /* echo: read a chunk, write it back, until EOF */
            uint8_t buf[2048];
            int kp_done = 0;
            for (;;) {
                int n = c->ops->read(c, buf, sizeof buf);
                if (n <= 0)
                    break;
                if (c->ops->write(c, buf, (size_t)n) != n)
                    break;
                if (a->force_kp && !kp_done) {
                    /* server-initiated key update (RFC 9001 §6) */
                    ygg_quic_test_force_key_update(c);
                    kp_done = 1;
                }
                /* publish server-side key update state to the test */
                {
                    int skp = 0;
                    ygg_quic_test_key_phase(c, NULL, &skp);
                    a->srv_rx_ku = ygg_quic_test_rx_key_updates(c);
                    a->srv_rx_kp = skp;
                }
            }
            c->ops->close(c);
            c->ops->destroy(c);
        } else if (rc < 0) {
            break;
        }
    }
    ygg_quic_listener_close(l);
    return NULL;
}

static void make_config(const uint8_t seed_byte, ygg_tls_config **out)
{
    uint8_t seed[32];
    iw_crypto c;
    memset(seed, seed_byte, sizeof seed);
    if (iw_crypto_from_seed(&c, seed) != 0) {
        CHECK(0 && "keypair");
        return;
    }
    *out = ygg_tls_config_new(&c.privateKey);
    CHECK(*out != NULL);
}

static void test_loopback(void)
{
    ygg_tls_config *cfg_srv = NULL, *cfg_cli = NULL;
    srv_arg a;
    iw_thread *t;
    uint8_t addr[16];
    char err[128];
    iw_conn *c = NULL;
    int i, n;
    static uint8_t msg[70000], back[70000];
    make_config(0x11, &cfg_srv);
    make_config(0x22, &cfg_cli);
    memset(&a, 0, sizeof a);
    a.cfg = cfg_srv;
    t = iw_thread_create(server_thread, &a);
    CHECK(t != NULL);
    if (t == NULL)
        return;
    for (i = 0; i < 100 && a.ready == 0; i++)
        iw_sleep_ms(20);
    CHECK(a.ready == 1);
    if (a.ready != 1) {
        printf("listen error: %s\n", a.err);
        a.stop = 1;
        iw_thread_join(t);
        ygg_tls_config_free(cfg_srv);
        ygg_tls_config_free(cfg_cli);
        return;
    }
    CHECK(g_port != 0);
    /* client dials the listener */
    memset(addr, 0, sizeof addr);
    addr[0] = 127;
    addr[3] = 1;
    err[0] = '\0';
    printf("dialing port %u...\n", (unsigned)g_port); fflush(stdout);
    CHECK(ygg_quic_dial(cfg_cli, 0, addr, 0, g_port, NULL, &c, err,
                        sizeof err) == 0);
    printf("dial rc done, c=%p err=%s\n", (void *)c, err); fflush(stdout);
    if (c == NULL) {
        printf("dial error: %s\n", err);
    } else {
        /* echo several sizes, including one that needs flow control */
        static const size_t sizes[] = {1, 100, 1000, 4000, 60000};
        unsigned s;
        for (s = 0; s < sizeof sizes / sizeof sizes[0]; s++) {
            size_t want = sizes[s];
            size_t got = 0, sent = 0;
            printf("echo size %u\n", (unsigned)want); fflush(stdout);
            for (i = 0; i < (int)want; i++)
                msg[i] = (uint8_t)(i * 31u + s);
            while (sent < want) {
                n = c->ops->write(c, msg + sent, want - sent);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                sent += (size_t)n;
            }
            while (got < want) {
                n = c->ops->read(c, back + got, want - got);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            CHECK(got == want && memcmp(msg, back, want) == 0);
            if (!(got == want && memcmp(msg, back, want) == 0))
                printf("  got=%u want=%u first_diff=%d\n", (unsigned)got,
                       (unsigned)want, (int)(back[0] - msg[0]));
        }
        /* peer address is reported as 127.0.0.1:<ephemeral> */
        {
            int is_v6 = -1;
            uint8_t pa[16];
            uint32_t scope = 0;
            uint16_t port = 0;
            CHECK(ygg_quic_conn_peer_addr6(c, &is_v6, pa, &scope, &port) == 0);
            CHECK(is_v6 == 0 && pa[0] == 127 && pa[3] == 1 && port != 0);
        }
        dbg("closing client"); c->ops->close(c);
        dbg("destroying client"); c->ops->destroy(c);
        dbg("client gone");
    }
    /* accept on a listener with no pending connection times out */
    {
        ygg_quic_listener *l2 = NULL;
        iw_conn *c2 = NULL;
        CHECK(ygg_quic_listen(cfg_srv, 0, addr, 0, 0, &l2, err,
                              sizeof err) == 0);
        if (l2 != NULL) {
            CHECK(ygg_quic_listener_port(l2) != 0);
            CHECK(ygg_quic_listener_accept(l2, &c2, 50) == 0 && c2 == NULL);
            ygg_quic_listener_close(l2);
            dbg("l2 closed");
        }
    }
    dbg("stopping server");
    a.stop = 1;
    dbg("joining server");
    iw_thread_join(t);
    dbg("server joined");
    ygg_tls_config_free(cfg_srv);
    ygg_tls_config_free(cfg_cli);
}

/* ---------------- dial failure paths ---------------- */

static void test_dial_fail(void)
{
    ygg_tls_config *cfg = NULL;
    uint8_t addr[16];
    iw_conn *c = NULL;
    char err[128];
    make_config(0x33, &cfg);
    memset(addr, 0, sizeof addr);
    addr[0] = 127;
    addr[3] = 1; /* 127.0.0.1 — nothing listens on this port */
    err[0] = 'X';
    /* port 9 (discard) — no QUIC server there */
    CHECK(ygg_quic_dial(cfg, 0, addr, 0, 9, NULL, &c, err, sizeof err) != 0);
    CHECK(c == NULL && err[0] != '\0');
    ygg_tls_config_free(cfg);
}

/* ---------------- key update (RFC 9001 §6) ---------------- */

static void test_key_update(void)
{
    /* RFC 9001 §6.1: a new key update may only be initiated after the
     * previous one is confirmed, so each direction gets its own
     * connection here — no two updates back to back. */
    ygg_tls_config *cfg_srv = NULL, *cfg_cli = NULL;
    srv_arg a;
    iw_thread *t;
    uint8_t addr[16];
    char err[128];
    iw_conn *c = NULL;
    int i, n, tx_kp = -1, rx_kp = -1;
    uint8_t msg[256], back[256];
    make_config(0x44, &cfg_srv);
    make_config(0x55, &cfg_cli);
    memset(&a, 0, sizeof a);
    a.cfg = cfg_srv;
    a.force_kp = 1; /* server initiates a key update after the first echo */
    t = iw_thread_create(server_thread, &a);
    CHECK(t != NULL);
    if (t == NULL)
        return;
    for (i = 0; i < 100 && a.ready == 0; i++)
        iw_sleep_ms(20);
    CHECK(a.ready == 1);
    if (a.ready != 1) {
        a.stop = 1;
        iw_thread_join(t);
        ygg_tls_config_free(cfg_srv);
        ygg_tls_config_free(cfg_cli);
        return;
    }
    memset(addr, 0, sizeof addr);
    addr[0] = 127;
    addr[3] = 1;
    err[0] = '\0';
    CHECK(ygg_quic_dial(cfg_cli, 0, addr, 0, g_port, NULL, &c, err,
                        sizeof err) == 0);
    if (c == NULL) {
        printf("key update dial error: %s\n", err);
    } else {
        /* phase A: server-initiated key update */
        memset(msg, 0x5a, sizeof msg);
        CHECK(c->ops->write(c, msg, sizeof msg) == (int)sizeof msg);
        {
            size_t got = 0;
            while (got < sizeof back) {
                n = c->ops->read(c, back + got, sizeof back - got);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            CHECK(got == sizeof back && memcmp(msg, back, sizeof msg) == 0);
        }
        /* client must have accepted the server's key update */
        for (i = 0; i < 100 && ygg_quic_test_rx_key_updates(c) < 1; i++)
            iw_sleep_ms(20);
        CHECK(ygg_quic_test_rx_key_updates(c) >= 1);
        CHECK(ygg_quic_test_key_phase(c, &tx_kp, &rx_kp) == 0);
        /* NOTE: the absolute phase is not asserted here — after we accept
         * a key update we rotate our own send keys in lockstep (RFC 9001
         * §6.1), and the server may answer with its own update, flipping
         * the phase back. The counters below are the stable facts. */
        CHECK(ygg_quic_test_rx_key_updates(c) >= 1);
        CHECK(ygg_quic_test_tx_key_updates(c) >= 1); /* lockstep rotation */
        /* data must still flow both ways after the key update */
        memset(msg, 0xa5, sizeof msg);
        CHECK(c->ops->write(c, msg, sizeof msg) == (int)sizeof msg);
        {
            size_t got = 0;
            while (got < sizeof back) {
                n = c->ops->read(c, back + got, sizeof back - got);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            CHECK(got == sizeof back && memcmp(msg, back, sizeof msg) == 0);
        }
        /* our own send keys were rotated in lockstep (RFC 9001 §6.1) */
        CHECK(ygg_quic_test_tx_key_updates(c) >= 1);
        c->ops->close(c);
        c->ops->destroy(c);
        c = NULL;
    }
    /* phase B: client-initiated key update on a fresh connection */
    a.force_kp = 0; /* server stays passive this time */
    a.srv_rx_ku = 0;
    a.srv_rx_kp = -1;
    CHECK(ygg_quic_dial(cfg_cli, 0, addr, 0, g_port, NULL, &c, err,
                        sizeof err) == 0);
    if (c == NULL) {
        printf("key update dial error: %s\n", err);
    } else {
        int tx2 = -1;
        /* initiate the key update BEFORE any data flows — exactly one
         * update, then traffic proves both sides followed it */
        CHECK(ygg_quic_test_force_key_update(c) == 0);
        CHECK(ygg_quic_test_key_phase(c, &tx2, NULL) == 0);
        CHECK(tx2 == 1); /* our own Key Phase bit flipped */
        memset(msg, 0x3c, sizeof msg);
        CHECK(c->ops->write(c, msg, sizeof msg) == (int)sizeof msg);
        {
            size_t got = 0;
            while (got < sizeof back) {
                n = c->ops->read(c, back + got, sizeof back - got);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            CHECK(got == sizeof back && memcmp(msg, back, sizeof msg) == 0);
        }
        /* the server must have accepted our key update */
        for (i = 0; i < 100 && a.srv_rx_ku < 1; i++)
            iw_sleep_ms(20);
        CHECK(a.srv_rx_ku >= 1);
        /* and our side accepted the server's lockstep update in return */
        for (i = 0; i < 100 && ygg_quic_test_rx_key_updates(c) < 1; i++)
            iw_sleep_ms(20);
        CHECK(ygg_quic_test_rx_key_updates(c) >= 1);
        CHECK(ygg_quic_test_tx_key_updates(c) >= 1);
        memset(msg, 0xc3, sizeof msg);
        CHECK(c->ops->write(c, msg, sizeof msg) == (int)sizeof msg);
        {
            size_t got = 0;
            while (got < sizeof back) {
                n = c->ops->read(c, back + got, sizeof back - got);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            CHECK(got == sizeof back && memcmp(msg, back, sizeof msg) == 0);
        }
        c->ops->close(c);
        c->ops->destroy(c);
        c = NULL;
    }
    a.stop = 1;
    iw_thread_join(t);
    ygg_tls_config_free(cfg_srv);
    ygg_tls_config_free(cfg_cli);
}

/* ---------------- zero-length client SCID (RFC 9000 §7.3) ---------------- */

static void test_zero_scid(void)
{
    ygg_tls_config *cfg_srv = NULL, *cfg_cli = NULL;
    srv_arg a;
    iw_thread *t;
    uint8_t addr[16];
    char err[128];
    iw_conn *c = NULL;
    int i, n;
    uint8_t msg[300], back[300];
    make_config(0x66, &cfg_srv);
    make_config(0x77, &cfg_cli);
    memset(&a, 0, sizeof a);
    a.cfg = cfg_srv;
    t = iw_thread_create(server_thread, &a);
    CHECK(t != NULL);
    if (t == NULL)
        return;
    for (i = 0; i < 100 && a.ready == 0; i++)
        iw_sleep_ms(20);
    CHECK(a.ready == 1);
    if (a.ready != 1) {
        a.stop = 1;
        iw_thread_join(t);
        ygg_tls_config_free(cfg_srv);
        ygg_tls_config_free(cfg_cli);
        return;
    }
    memset(addr, 0, sizeof addr);
    addr[0] = 127;
    addr[3] = 1;
    err[0] = '\0';
    ygg_quic_test_set_zero_scid(1);
    CHECK(ygg_quic_dial(cfg_cli, 0, addr, 0, g_port, NULL, &c, err,
                        sizeof err) == 0);
    ygg_quic_test_set_zero_scid(0);
    if (c == NULL) {
        printf("zero-scid dial error: %s\n", err);
    } else {
        memset(msg, 0x3c, sizeof msg);
        CHECK(c->ops->write(c, msg, sizeof msg) == (int)sizeof msg);
        {
            size_t got = 0;
            while (got < sizeof back) {
                n = c->ops->read(c, back + got, sizeof back - got);
                CHECK(n > 0);
                if (n <= 0)
                    break;
                got += (size_t)n;
            }
            CHECK(got == sizeof back && memcmp(msg, back, sizeof msg) == 0);
        }
        c->ops->close(c);
        c->ops->destroy(c);
    }
    a.stop = 1;
    iw_thread_join(t);
    ygg_tls_config_free(cfg_srv);
    ygg_tls_config_free(cfg_cli);
}

int main(void)
{
#if !defined(_WIN32)
    signal(SIGPIPE, SIG_IGN);
#else
    {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
#endif
    { void dbg(const char *m); dbg("varint"); test_varint(); }
    { void dbg(const char *m); dbg("initial_secrets"); test_initial_secrets(); }
    { void dbg(const char *m); dbg("header_protect"); test_header_protect(); }
    { void dbg(const char *m); dbg("tp"); test_tp(); }
    { void dbg(const char *m); dbg("loopback"); test_loopback(); }
    { void dbg(const char *m); dbg("key_update"); test_key_update(); }
    { void dbg(const char *m); dbg("zero_scid"); test_zero_scid(); }
    { void dbg(const char *m); dbg("dial_fail"); test_dial_fail(); }
    printf("quic: %d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}

/* test_ygg_punch: stage-3 checks for UDP hole punching over the
 * udp+kcp transport.
 *
 *  - offer string codec (round-trip, corruption rejection),
 *  - punch_connect timeout against a silent offer,
 *  - direct loopback punching: fake STUN server + make_offer on the
 *    listener socket, punch_connect from the other listener,
 *    KCP over the dialed-on-endpoint session, bytes intact,
 *  - NAT simulation: two relay sockets playing "external faces"
 *    with mapping gating (inbound dropped until local outbound,
 *    STUN answered with the external port), address rewriting so
 *    each side sees the other's external ip:port — the punched
 *    KCP session must traverse it, and 15 s NAT keepalives must
 *    keep flowing while the stream is idle.
 *
 * Exit code 0 iff all checks pass. Runtime ~20 s (keepalive wait). */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif
#include "yggdrasil/udp_link.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

static int g_pass, g_fail;

#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (cond) {                                                        \
            g_pass++;                                                      \
            printf("[ok] %s\n", name);                                     \
            fflush(stdout);                                                \
        } else {                                                           \
            g_fail++;                                                      \
            printf("[FAIL] %s\n", name);                                   \
            fflush(stdout);                                                \
        }                                                                  \
    } while (0)

static void sock_close(ygg_stun_sock_t s)
{
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

static int write_all(iw_conn *c, const uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        int n;
        if (chunk > 65536u)
            chunk = 65536u;
        n = c->ops->write(c, buf + off, chunk);
        if (n <= 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

static int read_exact(iw_conn *c, uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n = c->ops->read(c, buf + off, len - off);
        if (n <= 0)
            return -1;
        off += (size_t)n;
    }
    return 0;
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Build a Binding Response (type 0x0101) whose XOR-MAPPED-ADDRESS is
 * (ipv4_host, port_host). Txn bytes are copied from the request. */
static size_t build_stun_response(uint8_t *resp, const uint8_t txn[12],
                                  uint32_t ipv4_host, uint16_t port_host)
{
    uint8_t val[8];
    size_t off = 20;
    memset(resp, 0, 64);
    wr16(resp, 0x0101);
    wr32(resp + 4, YGG_STUN_MAGIC_COOKIE);
    memcpy(resp + 8, txn, 12);
    val[0] = 0;
    val[1] = 1;
    wr16(val + 2, (uint16_t)(port_host ^ (YGG_STUN_MAGIC_COOKIE >> 16)));
    wr32(val + 4, ipv4_host ^ YGG_STUN_MAGIC_COOKIE);
    wr16(resp + off, 0x0020);
    wr16(resp + off + 2, 8);
    memcpy(resp + off + 4, val, 8);
    off += 12;
    wr16(resp + 2, (uint16_t)(off - 20));
    return off;
}

static void udp_send(ygg_stun_sock_t s, const uint8_t *buf, size_t len,
                     const struct sockaddr *to, socklen_t tolen)
{
#ifdef _WIN32
    (void)sendto(s, (const char *)buf, (int)len, 0, to, (int)tolen);
#else
    (void)sendto(s, buf, len, 0, to, tolen);
#endif
}

static int udp_recv(ygg_stun_sock_t s, uint8_t *buf, size_t cap,
                    struct sockaddr_storage *from, socklen_t *fromlen)
{
    int n;
    memset(from, 0, sizeof *from);
    *fromlen = (socklen_t)sizeof *from;
#ifdef _WIN32
    n = recvfrom(s, (char *)buf, (int)cap, 0, (struct sockaddr *)from,
                 fromlen);
#else
    n = (int)recvfrom(s, buf, cap, 0, (struct sockaddr *)from, fromlen);
#endif
    return n;
}

static int wait_readable(ygg_stun_sock_t s, int timeout_ms)
{
    fd_set rf;
    struct timeval tv;
    FD_ZERO(&rf);
    FD_SET(s, &rf);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (long)(timeout_ms % 1000) * 1000;
#ifdef _WIN32
    return select(0, &rf, NULL, NULL, &tv);
#else
    return select((int)s + 1, &rf, NULL, NULL, &tv);
#endif
}

static int is_binding_request(const uint8_t *buf, int n)
{
    return n >= 20 && ygg_stun_is_packet(buf, (size_t)n) && buf[0] == 0x00 &&
           buf[1] == 0x01;
}

/* -------------------------------------------------------- fake STUN */

typedef struct {
    ygg_stun_sock_t sock;
    uint16_t port; /* host order, published after bind */
    volatile int stop;
} fake_stun;

static void *fake_stun_thread(void *arg)
{
    fake_stun *fs = (fake_stun *)arg;
    struct sockaddr_in sin;
    socklen_t slen;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(0x7F000001u);
    sin.sin_port = 0;
    if (bind(fs->sock, (struct sockaddr *)&sin, sizeof sin) != 0)
        return NULL;
    slen = sizeof sin;
    if (getsockname(fs->sock, (struct sockaddr *)&sin, &slen) != 0)
        return NULL;
    fs->port = ntohs(sin.sin_port);

    while (!fs->stop) {
        struct sockaddr_storage from;
        socklen_t flen;
        uint8_t buf[2048];
        int n;
        if (wait_readable(fs->sock, 100) <= 0)
            continue;
        n = udp_recv(fs->sock, buf, sizeof buf, &from, &flen);
        if (!is_binding_request(buf, n))
            continue;
        {
            uint8_t resp[64];
            struct sockaddr_in *src = (struct sockaddr_in *)&from;
            size_t rlen = build_stun_response(
                resp, buf + 8, ntohl(src->sin_addr.s_addr),
                ntohs(src->sin_port));
            udp_send(fs->sock, resp, rlen, (struct sockaddr *)&from, flen);
        }
    }
    return NULL;
}

static fake_stun *fake_stun_start(iw_thread **thread_out)
{
    fake_stun *fs = (fake_stun *)calloc(1, sizeof *fs);
    int tries;
    if (fs == NULL)
        return NULL;
#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        free(fs);
        return NULL;
    }
#endif
    fs->sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fs->sock == YGG_STUN_INVALID_SOCKET) {
        free(fs);
        return NULL;
    }
    *thread_out = iw_thread_create(fake_stun_thread, fs);
    if (*thread_out == NULL) {
        sock_close(fs->sock);
        free(fs);
        return NULL;
    }
    for (tries = 0; tries < 200 && fs->port == 0; tries++)
        iw_sleep_ms(10);
    if (fs->port == 0) {
        fs->stop = 1;
        (void)iw_thread_join(*thread_out);
        sock_close(fs->sock);
        free(fs);
        return NULL;
    }
    return fs;
}

static void fake_stun_stop(fake_stun *fs, iw_thread *thread)
{
    fs->stop = 1;
    (void)iw_thread_join(thread);
    sock_close(fs->sock);
    free(fs);
}

/* ------------------------------------------------------------ offer */

static void fill_offer(ygg_punch_offer *o)
{
    int i;
    memset(o, 0, sizeof *o);
    for (i = 0; i < 32; i++)
        o->pubkey[i] = (uint8_t)(i * 7 + 1);
    for (i = 0; i < 16; i++)
        o->token[i] = (uint8_t)(0xA0 + i);
    o->ext_is_v6 = 0;
    o->ext_addr[0] = 127;
    o->ext_addr[3] = 1;
    o->ext_port = 54321;
    o->has_local = 1;
    o->local_is_v6 = 0;
    o->local_addr[0] = 10;
    o->local_addr[3] = 2;
    o->local_port = 1234;
}

static void test_offer_codec(void)
{
    ygg_punch_offer o, d;
    char text[512];
    char bad[512];

    fill_offer(&o);
    CHECK(ygg_punch_offer_encode(&o, text, sizeof text) == 0 &&
              strncmp(text, "yggp1-", 6) == 0,
          "offer: encode has prefix");
    CHECK(ygg_punch_offer_decode(text, &d) == 0 &&
              memcmp(d.pubkey, o.pubkey, 32) == 0 &&
              memcmp(d.token, o.token, 16) == 0 && d.ext_is_v6 == 0 &&
              d.ext_addr[0] == 127 && d.ext_addr[3] == 1 &&
              d.ext_port == 54321 && d.has_local == 1 &&
              d.local_addr[0] == 10 && d.local_port == 1234,
          "offer: round-trip fields");
    CHECK(ygg_punch_offer_decode("hello", &d) != 0,
          "offer: garbage rejected");
    strcpy(bad, text);
    bad[strlen(bad) - 1] = '\0';
    CHECK(ygg_punch_offer_decode(bad, &d) != 0,
          "offer: truncated rejected");
    strcpy(bad, text);
    bad[20] = bad[20] == '0' ? '1' : '0';
    CHECK(ygg_punch_offer_decode(bad, &d) != 0,
          "offer: corrupted (CRC) rejected");
    {
        char padded[600];
        (void)snprintf(padded, sizeof padded, "  %s\n", text);
        CHECK(ygg_punch_offer_decode(padded, &d) == 0,
              "offer: surrounding whitespace tolerated");
    }
}

/* ------------------------------------------------------- accept job */

typedef struct {
    ygg_udp_endpoint *ep;
    iw_conn *conn;
    int rc;
} accept_job;

static void *accept_thread(void *arg)
{
    accept_job *j = (accept_job *)arg;
    j->conn = NULL;
    j->rc = ygg_udp_accept(j->ep, &j->conn, 15000);
    return NULL;
}

static void endpoints_close(ygg_udp_endpoint *a, ygg_udp_endpoint *b,
                            iw_conn *ca, iw_conn *cb)
{
    /* Close listeners first: handed-out sessions keep the endpoint
     * alive until destroyed (refcounted). */
    ygg_udp_endpoint_close(a);
    ygg_udp_endpoint_close(b);
    if (ca != NULL)
        ca->ops->destroy(ca);
    if (cb != NULL)
        cb->ops->destroy(cb);
}

static void test_punch_timeout(void)
{
    ygg_udp_endpoint *ep = NULL;
    ygg_punch_offer o;
    char err[192];
    char text[512];
    int is_v6 = -1;
    uint8_t addr[16];
    uint32_t scope = 0;
    uint16_t port = 0;
    uint64_t t0, elapsed;
    int rc;

    err[0] = '\0';
    if (ygg_udp_listen4(0x7F000001u, 0, &ep, err, sizeof err) != 0) {
        CHECK(0, "timeout: listener opens");
        return;
    }
    fill_offer(&o);
    o.ext_port = 59999; /* nobody listening there */
    o.has_local = 0;
    (void)ygg_punch_offer_encode(&o, text, sizeof text);

    err[0] = '\0';
    t0 = iw_now_ms();
    rc = ygg_udp_punch_connect(ep, text, 800, &is_v6, addr, &scope, &port,
                               err, sizeof err);
    elapsed = iw_now_ms() - t0;
    CHECK(rc != 0 && elapsed >= 700 && elapsed < 3000 &&
              strstr(err, "timed out") != NULL,
          "timeout: silent offer times out(800ms)");
    printf("       err=\"%s\" elapsed=%llu ms\n", err,
           (unsigned long long)elapsed);

    {
        int v6 = -1;
        uint32_t sc = 9;
        uint16_t p = 0;
        CHECK(ygg_udp_endpoint_addr(ep, &v6, addr, &sc, &p) == 0 &&
                  v6 == 0 && addr[0] == 127 && addr[3] == 1 &&
                  p == ygg_udp_listen_port(ep),
              "timeout: endpoint_addr reports bound addr");
    }
    ygg_udp_endpoint_close(ep);
}

/* ------------------------------------------------------ direct test */

static void test_direct(void)
{
    ygg_udp_endpoint *ep_a = NULL, *ep_b = NULL;
    iw_thread *fst = NULL;
    fake_stun *fs;
    accept_job job;
    iw_thread *at = NULL;
    iw_conn *conn_a = NULL, *conn_b = NULL;
    char err[192];
    char stunspec[64];
    char offer[512];
    ygg_punch_offer decoded;
    uint8_t pubkey[32];
    uint16_t port_a, port_b;
    int i, is_v6 = -1;
    uint8_t addr[16];
    uint32_t scope = 0;
    uint16_t port = 0;
    uint64_t t0, elapsed;
    int rc;
    static const char ping[] = "punch ping";
    static const char pong[] = "punch pong";
    uint8_t buf[64];

    fs = fake_stun_start(&fst);
    CHECK(fs != NULL, "direct: fake STUN starts");
    if (fs == NULL)
        return;

    err[0] = '\0';
    if (ygg_udp_listen4(0x7F000001u, 0, &ep_a, err, sizeof err) != 0 ||
        ygg_udp_listen4(0x7F000001u, 0, &ep_b, err, sizeof err) != 0) {
        CHECK(0, "direct: listeners open");
        endpoints_close(ep_a, ep_b, NULL, NULL);
        fake_stun_stop(fs, fst);
        return;
    }
    port_a = ygg_udp_listen_port(ep_a);
    port_b = ygg_udp_listen_port(ep_b);
    for (i = 0; i < 32; i++)
        pubkey[i] = (uint8_t)(i * 11 + 3);

    (void)snprintf(stunspec, sizeof stunspec, "127.0.0.1:%u",
                   (unsigned)fs->port);
    err[0] = '\0';
    rc = ygg_udp_punch_make_offer(ep_a, pubkey, stunspec, offer,
                                  sizeof offer, err, sizeof err);
    CHECK(rc == 0, "direct: make_offer via endpoint STUN");
    if (rc != 0) {
        printf("       err=\"%s\"\n", err);
        endpoints_close(ep_a, ep_b, NULL, NULL);
        fake_stun_stop(fs, fst);
        return;
    }
    CHECK(ygg_punch_offer_decode(offer, &decoded) == 0 &&
              decoded.ext_is_v6 == 0 && decoded.ext_addr[0] == 127 &&
              decoded.ext_addr[3] == 1 && decoded.ext_port == port_a &&
              memcmp(decoded.pubkey, pubkey, 32) == 0,
          "direct: offer external == reflexive listener addr");

    job.ep = ep_a;
    job.conn = NULL;
    job.rc = -99;
    at = iw_thread_create(accept_thread, &job);

    err[0] = '\0';
    t0 = iw_now_ms();
    rc = ygg_udp_punch_connect(ep_b, offer, 5000, &is_v6, addr, &scope, &port,
                               err, sizeof err);
    elapsed = iw_now_ms() - t0;
    CHECK(rc == 0 && elapsed < 3000, "direct: punch_connect succeeds fast");
    if (rc != 0)
        printf("       err=\"%s\"\n", err);
    CHECK(rc == 0 && is_v6 == 0 && addr[0] == 127 && addr[3] == 1 &&
              port == port_a,
          "direct: learned peer == offer external");

    err[0] = '\0';
    rc = ygg_udp_dial_on_endpoint(ep_b, is_v6, addr, scope, port, &conn_b,
                                  err, sizeof err);
    CHECK(rc == 0 && conn_b != NULL, "direct: dial_on_endpoint");
    if (rc != 0)
        printf("       err=\"%s\"\n", err);

    if (at != NULL)
        (void)iw_thread_join(at);
    CHECK(job.rc == 1 && job.conn != NULL, "direct: A accepts punched conn");
    conn_a = job.conn;

    if (conn_a != NULL && conn_b != NULL) {
        conn_a->ops->set_recv_timeout(conn_a, 10000);
        conn_b->ops->set_recv_timeout(conn_b, 10000);
        CHECK(write_all(conn_a, (const uint8_t *)ping, sizeof ping - 1) ==
                      0 &&
                  read_exact(conn_b, buf, sizeof ping - 1) == 0 &&
                  memcmp(buf, ping, sizeof ping - 1) == 0,
              "direct: A->B bytes intact");
        CHECK(write_all(conn_b, (const uint8_t *)pong, sizeof pong - 1) ==
                      0 &&
                  read_exact(conn_a, buf, sizeof pong - 1) == 0 &&
                  memcmp(buf, pong, sizeof pong - 1) == 0,
              "direct: B->A bytes intact");
        {
            int v6 = -1;
            uint32_t sc = 0;
            uint16_t p = 0;
            CHECK(ygg_udp_conn_peer_addr6(conn_a, &v6, addr, &sc, &p) == 0 &&
                      p == port_b,
                  "direct: A sees B listener addr");
        }
    }
    endpoints_close(ep_a, ep_b, conn_a, conn_b);
    fake_stun_stop(fs, fst);
}

/* --------------------------------------------------------- NAT sim */
/*
 * Two relay sockets are the "external faces" of A and B:
 *   FA bound PFA (A's advertised external), FB bound PFB (B's).
 * Forwarding rules model a NAT with endpoint-independent mappings:
 *  - inbound to FA is dropped until A has sent outbound (its STUN
 *    query to PFA both creates A's mapping and is answered with the
 *    reflexive addr 127.0.0.1:PFA),
 *  - inbound to FB is dropped until B has sent outbound (seen at FA),
 *  - forwarded packets are relayed from the *peer's* face socket so
 *    the receiver sees the sender's external ip:port as source.
 */
typedef struct {
    ygg_stun_sock_t fa, fb;
    uint16_t pfa, pfb;
    struct sockaddr_in a_real, b_real;
    volatile int stop;
    volatile int seen_a, seen_b;
    volatile long forwarded, dropped;
} nat_sim;

static int same_in(const struct sockaddr_in *x, const struct sockaddr_in *y)
{
    return x->sin_port == y->sin_port &&
           x->sin_addr.s_addr == y->sin_addr.s_addr;
}

static void nat_handle_fa(nat_sim *ns, const uint8_t *buf, int n,
                          struct sockaddr_in *from, socklen_t flen)
{
    if (same_in(from, &ns->b_real))
        ns->seen_b = 1;
    if (is_binding_request(buf, n)) {
        uint8_t resp[64];
        size_t rlen;
        ns->seen_a = 1; /* A's outbound STUN creates A's mapping */
        rlen = build_stun_response(resp, buf + 8, 0x7F000001u, ns->pfa);
        udp_send(ns->fa, resp, rlen, (struct sockaddr *)from, flen);
        return;
    }
    if (!ns->seen_a) {
        ns->dropped++;
        return;
    }
    udp_send(ns->fb, buf, (size_t)n, (struct sockaddr *)&ns->a_real,
             (socklen_t)sizeof ns->a_real);
    ns->forwarded++;
}

static void nat_handle_fb(nat_sim *ns, const uint8_t *buf, int n,
                          struct sockaddr_in *from)
{
    (void)from;
    if (!ns->seen_b) {
        ns->dropped++;
        return;
    }
    udp_send(ns->fa, buf, (size_t)n, (struct sockaddr *)&ns->b_real,
             (socklen_t)sizeof ns->b_real);
    ns->forwarded++;
}

static void *nat_thread(void *arg)
{
    nat_sim *ns = (nat_sim *)arg;
    while (!ns->stop) {
        fd_set rf;
        struct timeval tv;
        int sel;
        FD_ZERO(&rf);
        FD_SET(ns->fa, &rf);
        FD_SET(ns->fb, &rf);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
#ifdef _WIN32
        sel = select(0, &rf, NULL, NULL, &tv);
#else
        sel = select((int)(ns->fa > ns->fb ? ns->fa : ns->fb) + 1, &rf, NULL,
                     NULL, &tv);
#endif
        if (sel <= 0)
            continue;
        if (FD_ISSET(ns->fa, &rf)) {
            uint8_t buf[2048];
            struct sockaddr_storage from;
            socklen_t flen;
            int n = udp_recv(ns->fa, buf, sizeof buf, &from, &flen);
            if (n > 0) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&from;
                if (same_in(sin, &ns->a_real))
                    ns->seen_a = 1;
                nat_handle_fa(ns, buf, n, sin, flen);
            }
        }
        if (FD_ISSET(ns->fb, &rf)) {
            uint8_t buf[2048];
            struct sockaddr_storage from;
            socklen_t flen;
            int n = udp_recv(ns->fb, buf, sizeof buf, &from, &flen);
            if (n > 0) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&from;
                if (same_in(sin, &ns->a_real))
                    ns->seen_a = 1;
                nat_handle_fb(ns, buf, n, sin);
            }
        }
    }
    return NULL;
}

/* NAT-sim listeners bind the wildcard address on purpose: a
 * specific 127.0.0.1 bind would put the loopback local candidate
 * into A's offer and B would punch straight through, bypassing
 * the simulated NAT faces entirely. */
static ygg_udp_endpoint *listen_loopback(char *err, size_t errcap)
{
    ygg_udp_endpoint *ep = NULL;
    if (ygg_udp_listen4(0, 0, &ep, err, errcap) != 0)
        return NULL;
    return ep;
}

static void test_nat(void)
{
    ygg_udp_endpoint *ep_a = NULL, *ep_b = NULL;
    nat_sim ns;
    iw_thread *nt = NULL;
    accept_job job;
    iw_thread *at = NULL;
    iw_conn *conn_a = NULL, *conn_b = NULL;
    char err[192];
    char stunspec[64];
    char offer[512];
    ygg_punch_offer decoded;
    uint8_t pubkey[32];
    uint16_t port_a, port_b;
    int i, is_v6 = -1;
    uint8_t addr[16];
    uint32_t scope = 0;
    uint16_t port = 0;
    long fwd_before;
    int rc;
    static const char m1[] = "through the nat";
    static const char m2[] = "back through the nat";
    uint8_t buf[64];
    struct sockaddr_in sin;

    memset(&ns, 0, sizeof ns);
    ns.fa = YGG_STUN_INVALID_SOCKET;
    ns.fb = YGG_STUN_INVALID_SOCKET;

    err[0] = '\0';
    ep_a = listen_loopback(err, sizeof err);
    ep_b = ep_a != NULL ? listen_loopback(err, sizeof err) : NULL;
    CHECK(ep_a != NULL && ep_b != NULL, "nat: listeners open");
    if (ep_a == NULL || ep_b == NULL)
        goto out;
    port_a = ygg_udp_listen_port(ep_a);
    port_b = ygg_udp_listen_port(ep_b);

    memset(&ns.a_real, 0, sizeof ns.a_real);
    ns.a_real.sin_family = AF_INET;
    ns.a_real.sin_addr.s_addr = htonl(0x7F000001u);
    ns.a_real.sin_port = htons(port_a);
    memcpy(&ns.b_real, &ns.a_real, sizeof ns.b_real);
    ns.b_real.sin_port = htons(port_b);

#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        CHECK(0, "nat: winsock init");
        goto out;
    }
#endif
    ns.fa = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    ns.fb = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(0x7F000001u);
    sin.sin_port = 0;
    if (ns.fa == YGG_STUN_INVALID_SOCKET || ns.fb == YGG_STUN_INVALID_SOCKET ||
        bind(ns.fa, (struct sockaddr *)&sin, sizeof sin) != 0 ||
        bind(ns.fb, (struct sockaddr *)&sin, sizeof sin) != 0) {
        CHECK(0, "nat: relay sockets bind");
        goto out;
    }
    {
        socklen_t sl = sizeof sin;
        struct sockaddr_in bound;
        memset(&bound, 0, sizeof bound);
        sl = sizeof bound;
        (void)getsockname(ns.fa, (struct sockaddr *)&bound, &sl);
        ns.pfa = ntohs(bound.sin_port);
        memset(&bound, 0, sizeof bound);
        sl = sizeof bound;
        (void)getsockname(ns.fb, (struct sockaddr *)&bound, &sl);
        ns.pfb = ntohs(bound.sin_port);
    }
    nt = iw_thread_create(nat_thread, &ns);
    CHECK(nt != NULL, "nat: relay thread starts");
    if (nt == NULL)
        goto out;

    /* Inbound to A's external face before A ever sent outbound:
     * must be dropped by the (simulated) NAT. */
    {
        ygg_stun_sock_t probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in dst;
        static const uint8_t junk[] = "YGP1probe";
        memset(&dst, 0, sizeof dst);
        dst.sin_family = AF_INET;
        dst.sin_addr.s_addr = htonl(0x7F000001u);
        dst.sin_port = htons(ns.pfa);
        if (probe != YGG_STUN_INVALID_SOCKET)
            udp_send(probe, junk, sizeof junk - 1, (struct sockaddr *)&dst,
                     (socklen_t)sizeof dst);
        iw_sleep_ms(200);
        CHECK(ns.dropped >= 1, "nat: pre-mapping inbound dropped");
        if (probe != YGG_STUN_INVALID_SOCKET)
            sock_close(probe);
    }

    for (i = 0; i < 32; i++)
        pubkey[i] = (uint8_t)(i * 5 + 9);
    (void)snprintf(stunspec, sizeof stunspec, "127.0.0.1:%u",
                   (unsigned)ns.pfa);
    err[0] = '\0';
    rc = ygg_udp_punch_make_offer(ep_a, pubkey, stunspec, offer,
                                  sizeof offer, err, sizeof err);
    CHECK(rc == 0, "nat: make_offer (STUN via A external face)");
    if (rc != 0) {
        printf("       err=\"%s\"\n", err);
        goto out;
    }
    CHECK(ygg_punch_offer_decode(offer, &decoded) == 0 &&
              decoded.ext_port == ns.pfa && decoded.ext_addr[0] == 127,
          "nat: STUN taught A its external port (PFA)");

    job.ep = ep_a;
    job.conn = NULL;
    job.rc = -99;
    at = iw_thread_create(accept_thread, &job);

    err[0] = '\0';
    rc = ygg_udp_punch_connect(ep_b, offer, 8000, &is_v6, addr, &scope, &port,
                               err, sizeof err);
    CHECK(rc == 0, "nat: punch_connect through NAT sim");
    if (rc != 0)
        printf("       err=\"%s\"\n", err);
    CHECK(rc == 0 && is_v6 == 0 && port == ns.pfa,
          "nat: B learned A's external port (PFA)");

    if (rc == 0) {
        err[0] = '\0';
        rc = ygg_udp_dial_on_endpoint(ep_b, is_v6, addr, scope, port, &conn_b,
                                      err, sizeof err);
        CHECK(rc == 0 && conn_b != NULL, "nat: dial_on_endpoint");
        if (rc != 0)
            printf("       err=\"%s\"\n", err);
    }
    if (at != NULL)
        (void)iw_thread_join(at);
    CHECK(job.rc == 1 && job.conn != NULL, "nat: A accepts through NAT");
    conn_a = job.conn;

    if (conn_a != NULL && conn_b != NULL) {
        int v6 = -1;
        uint32_t sc = 0;
        uint16_t p = 0;
        conn_a->ops->set_recv_timeout(conn_a, 10000);
        conn_b->ops->set_recv_timeout(conn_b, 10000);
        CHECK(write_all(conn_a, (const uint8_t *)m1, sizeof m1 - 1) == 0 &&
                  read_exact(conn_b, buf, sizeof m1 - 1) == 0 &&
                  memcmp(buf, m1, sizeof m1 - 1) == 0,
              "nat: A->B stream intact");
        CHECK(write_all(conn_b, (const uint8_t *)m2, sizeof m2 - 1) == 0 &&
                  read_exact(conn_a, buf, sizeof m2 - 1) == 0 &&
                  memcmp(buf, m2, sizeof m2 - 1) == 0,
              "nat: B->A stream intact");
        CHECK(ygg_udp_conn_peer_addr6(conn_a, &v6, addr, &sc, &p) == 0 &&
                  p == ns.pfb,
              "nat: A sees B's external port (PFB)");
        CHECK(ygg_udp_conn_peer_addr6(conn_b, &v6, addr, &sc, &p) == 0 &&
                  p == ns.pfa,
              "nat: B session peer == PFA");
    }

    /* Idle keepalives: with no stream traffic, 15 s punch keepalives
     * from both sides must traverse the NAT relay. */
    fwd_before = ns.forwarded;
    iw_sleep_ms(16500);
    CHECK(ns.forwarded > fwd_before,
          "nat: keepalives flow while idle (15 s)");
    printf("       nat relay: forwarded=%ld dropped=%ld\n", ns.forwarded,
           ns.dropped);

out:
    endpoints_close(ep_a, ep_b, conn_a, conn_b);
    if (nt != NULL) {
        ns.stop = 1;
        (void)iw_thread_join(nt);
    }
    if (ns.fa != YGG_STUN_INVALID_SOCKET)
        sock_close(ns.fa);
    if (ns.fb != YGG_STUN_INVALID_SOCKET)
        sock_close(ns.fb);
}

int main(void)
{
    test_offer_codec();
    test_punch_timeout();
    test_direct();
    test_nat();
    printf("test_ygg_punch: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

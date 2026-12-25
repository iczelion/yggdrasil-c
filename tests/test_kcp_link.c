/* test_ygg_kcp_link: stage-2 checks for the udp+kcp link transport.
 *
 *  - loopback dial/accept pair over ygg_udp_dial4/ygg_udp_listen4,
 *  - byte-stream semantics: small message, 256 KiB bulk one-way,
 *    128 KiB bidirectional concurrently,
 *  - the same bulk transfer through an in-process UDP forwarder
 *    dropping 20% of datagrams both ways (KCP retransmission),
 *  - accept timeout / endpoint-close semantics, peer address query.
 *
 * Exit code 0 iff all checks pass. */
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

static uint8_t pattern_at(size_t i)
{
    return (uint8_t)((i * 31u + (i >> 8) * 7u + 0x5Au) & 0xFFu);
}

static void fill_pattern(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = pattern_at(i);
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

typedef struct {
    iw_conn *c;
    const uint8_t *buf;
    size_t len;
    int rc;
} writer_job;

static void *writer_thread(void *arg)
{
    writer_job *j = (writer_job *)arg;
    size_t off = 0;
    j->rc = -1;
    while (off < j->len) {
        size_t chunk = j->len - off;
        int n;
        if (chunk > 4096u)
            chunk = 4096u;
        n = j->c->ops->write(j->c, j->buf + off, chunk);
        if (n <= 0)
            return NULL;
        off += (size_t)n;
        if ((off & 0xFFFFu) == 0)
            iw_sleep_ms(1);
    }
    j->rc = 0;
    return NULL;
}

/* One connected pair: listener endpoint (returned) + accepted conn +
 * dialed conn. Caller destroys conns, then closes the endpoint. */
typedef struct {
    ygg_udp_endpoint *ep;
    iw_conn *server_side;
    iw_conn *client_side;
} pair;

static int pair_open(pair *p, uint16_t dial_port_override)
{
    char err[128];
    uint16_t port;
    p->ep = NULL;
    p->server_side = NULL;
    p->client_side = NULL;
    err[0] = '\0';
    if (ygg_udp_listen4(0x7F000001u, 0, &p->ep, err, sizeof err) != 0) {
        printf("listen4 failed: %s\n", err);
        return -1;
    }
    port = ygg_udp_listen_port(p->ep);
    if (dial_port_override != 0)
        port = dial_port_override;
    err[0] = '\0';
    if (ygg_udp_dial4(0x7F000001u, port, &p->client_side, err,
                     sizeof err) != 0) {
        printf("dial4 failed: %s\n", err);
        ygg_udp_endpoint_close(p->ep);
        return -1;
    }
    p->client_side->ops->set_recv_timeout(p->client_side, 30000);
    {
        int r = ygg_udp_accept(p->ep, &p->server_side, 3000);
        if (r != 1) {
            printf("accept failed: %d\n", r);
            p->client_side->ops->destroy(p->client_side);
            ygg_udp_endpoint_close(p->ep);
            return -1;
        }
    }
    p->server_side->ops->set_recv_timeout(p->server_side, 30000);
    return 0;
}

static void pair_close(pair *p)
{
    /* Close the listener first: accepted conns keep the endpoint
     * alive until destroyed (refcounted), so this order is safe. */
    if (p->ep != NULL)
        ygg_udp_endpoint_close(p->ep);
    if (p->client_side != NULL)
        p->client_side->ops->destroy(p->client_side);
    if (p->server_side != NULL)
        p->server_side->ops->destroy(p->server_side);
}

static void test_direct(void)
{
    pair p;
    uint8_t buf[8192];
    static const char msg[] = "hello kcp";
    uint8_t *big;
    const size_t big_len = 256u * 1024u;
    writer_job job;
    iw_thread *wt;

    if (pair_open(&p, 0) != 0) {
        CHECK(0, "direct: pair opens");
        return;
    }
    CHECK(1, "direct: pair opens");

    /* peer address of the accepted conn */
    {
        int is_v6 = -1;
        uint8_t addr[16];
        uint32_t scope = 99;
        uint16_t port = 0;
        int ok = ygg_udp_conn_peer_addr6(p.server_side, &is_v6, addr,
                                         &scope, &port) == 0 &&
                 is_v6 == 0 && addr[0] == 127 && addr[1] == 0 &&
                 addr[2] == 0 && addr[3] == 1 && port != 0;
        CHECK(ok, "direct: accepted conn peer addr is dialer");
    }

    /* small message server -> client */
    CHECK(write_all(p.server_side, (const uint8_t *)msg,
                    sizeof msg - 1) == 0 &&
              read_exact(p.client_side, buf, sizeof msg - 1) == 0 &&
              memcmp(buf, msg, sizeof msg - 1) == 0,
          "direct: small message");

    /* 256 KiB one way, writer thread + main reader */
    big = (uint8_t *)malloc(big_len);
    fill_pattern(big, big_len);
    job.c = p.client_side;
    job.buf = big;
    job.len = big_len;
    job.rc = -1;
    wt = iw_thread_create(writer_thread, &job);
    CHECK(wt != NULL && read_exact(p.server_side, buf, 0) == 0,
          "direct: bulk writer started");
    {
        uint8_t rbuf[16384];
        size_t off = 0;
        int ok = 1;
        while (off < big_len) {
            int n = p.server_side->ops->read(p.server_side, rbuf,
                                             sizeof rbuf);
            if (n <= 0) {
                ok = 0;
                break;
            }
            if (memcmp(rbuf, big + off, (size_t)n) != 0) {
                ok = 0;
                break;
            }
            off += (size_t)n;
        }
        CHECK(ok && off == big_len, "direct: 256 KiB one-way intact");
    }
    if (wt != NULL)
        (void)iw_thread_join(wt);
    CHECK(job.rc == 0, "direct: bulk writer completed");
    free(big);
    pair_close(&p);
}

static void test_bidirectional(void)
{
    pair p;
    const size_t len = 128u * 1024u;
    uint8_t *a2b, *b2a, *got;
    writer_job j1, j2;
    iw_thread *t1, *t2;

    if (pair_open(&p, 0) != 0) {
        CHECK(0, "bidir: pair opens");
        return;
    }
    a2b = (uint8_t *)malloc(len);
    b2a = (uint8_t *)malloc(len);
    got = (uint8_t *)malloc(len);
    fill_pattern(a2b, len);
    {
        size_t i;
        for (i = 0; i < len; i++)
            b2a[i] = pattern_at(i + 1000003u);
    }
    j1.c = p.client_side;
    j1.buf = a2b;
    j1.len = len;
    j1.rc = -1;
    j2.c = p.server_side;
    j2.buf = b2a;
    j2.len = len;
    j2.rc = -1;
    t1 = iw_thread_create(writer_thread, &j1);
    t2 = iw_thread_create(writer_thread, &j2);
    CHECK(t1 != NULL && t2 != NULL, "bidir: writers started");

    CHECK(read_exact(p.server_side, got, len) == 0 &&
              memcmp(got, a2b, len) == 0,
          "bidir: client->server 128 KiB intact");
    CHECK(read_exact(p.client_side, got, len) == 0 &&
              memcmp(got, b2a, len) == 0,
          "bidir: server->client 128 KiB intact");
    if (t1 != NULL)
        (void)iw_thread_join(t1);
    if (t2 != NULL)
        (void)iw_thread_join(t2);
    CHECK(j1.rc == 0 && j2.rc == 0, "bidir: writers completed");
    free(a2b);
    free(b2a);
    free(got);
    pair_close(&p);
}

/* ------------------------------------------- lossy UDP forwarder */

typedef struct {
    ygg_stun_sock_t sock;
    struct sockaddr_in server;
    struct sockaddr_in client;
    int have_client;
    volatile int stop;
    uint32_t rng;
    int drop_pct;
    long dropped, forwarded;
} forwarder;

static int fwd_should_drop(forwarder *f)
{
    f->rng = f->rng * 1664525u + 1013904223u;
    return (int)((f->rng >> 16) % 100u) < f->drop_pct;
}

static void *forwarder_thread(void *arg)
{
    forwarder *f = (forwarder *)arg;
    uint8_t buf[YGG_UDP_MAX_DATAGRAM];
    while (!f->stop) {
        fd_set rf;
        struct timeval tv;
        int sel, n;
        struct sockaddr_in from;
        socklen_t flen = (socklen_t)sizeof from;
        FD_ZERO(&rf);
        FD_SET(f->sock, &rf);
        tv.tv_sec = 0;
        tv.tv_usec = 50000;
#ifdef _WIN32
        sel = select(0, &rf, NULL, NULL, &tv);
#else
        sel = select((int)f->sock + 1, &rf, NULL, NULL, &tv);
#endif
        if (sel <= 0)
            continue;
        memset(&from, 0, sizeof from);
#ifdef _WIN32
        {
            int ilen = (int)sizeof from;
            n = recvfrom(f->sock, (char *)buf, (int)sizeof buf, 0,
                         (struct sockaddr *)&from, &ilen);
            (void)flen;
        }
#else
        n = (int)recvfrom(f->sock, buf, sizeof buf, 0,
                          (struct sockaddr *)&from, &flen);
#endif
        if (n <= 0)
            continue;
        if (from.sin_port == f->server.sin_port &&
            from.sin_addr.s_addr == f->server.sin_addr.s_addr) {
            if (!f->have_client)
                continue;
            if (fwd_should_drop(f)) {
                f->dropped++;
                continue;
            }
#ifdef _WIN32
            (void)sendto(f->sock, (const char *)buf, n, 0,
                         (struct sockaddr *)&f->client,
                         (int)sizeof f->client);
#else
            (void)sendto(f->sock, buf, (size_t)n, 0,
                         (struct sockaddr *)&f->client,
                         (socklen_t)sizeof f->client);
#endif
            f->forwarded++;
        } else {
            f->client = from;
            f->have_client = 1;
            if (fwd_should_drop(f)) {
                f->dropped++;
                continue;
            }
#ifdef _WIN32
            (void)sendto(f->sock, (const char *)buf, n, 0,
                         (struct sockaddr *)&f->server,
                         (int)sizeof f->server);
#else
            (void)sendto(f->sock, buf, (size_t)n, 0,
                         (struct sockaddr *)&f->server,
                         (socklen_t)sizeof f->server);
#endif
            f->forwarded++;
        }
    }
    return NULL;
}

static void test_lossy(void)
{
    forwarder f;
    iw_thread *ft;
    pair p;
    uint16_t proxy_port;
    const size_t len = 256u * 1024u;
    uint8_t *big, *got;
    writer_job job;
    iw_thread *wt;

    memset(&f, 0, sizeof f);
    f.rng = 0x12345678u;
    f.drop_pct = 20;
    f.sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (f.sock == YGG_STUN_INVALID_SOCKET) {
        CHECK(0, "lossy: forwarder socket");
        return;
    }
    {
        struct sockaddr_in sin;
        socklen_t slen = (socklen_t)sizeof sin;
        memset(&sin, 0, sizeof sin);
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(0x7F000001u);
        if (bind(f.sock, (struct sockaddr *)&sin, sizeof sin) != 0 ||
            getsockname(f.sock, (struct sockaddr *)&sin, &slen) != 0) {
            CHECK(0, "lossy: forwarder bind");
            sock_close(f.sock);
            return;
        }
        proxy_port = ntohs(sin.sin_port);
    }
    /* The real listener is created first; the forwarder must know
     * its address before thread start, so: open listener manually,
     * then point the dial at the proxy port. */
    {
        char err[128];
        err[0] = '\0';
        if (ygg_udp_listen4(0x7F000001u, 0, &p.ep, err, sizeof err) != 0) {
            CHECK(0, "lossy: listener");
            sock_close(f.sock);
            return;
        }
        memset(&f.server, 0, sizeof f.server);
        f.server.sin_family = AF_INET;
        f.server.sin_addr.s_addr = htonl(0x7F000001u);
        f.server.sin_port = htons(ygg_udp_listen_port(p.ep));
    }
    ft = iw_thread_create(forwarder_thread, &f);
    if (ft == NULL) {
        CHECK(0, "lossy: forwarder thread");
        ygg_udp_endpoint_close(p.ep);
        sock_close(f.sock);
        return;
    }
    {
        char err2[128];
        err2[0] = '\0';
        if (ygg_udp_dial4(0x7F000001u, proxy_port, &p.client_side, err2,
                         sizeof err2) != 0) {
            CHECK(0, "lossy: dial via proxy");
            f.stop = 1;
            (void)iw_thread_join(ft);
            sock_close(f.sock);
            ygg_udp_endpoint_close(p.ep);
            return;
        }
    }
    p.client_side->ops->set_recv_timeout(p.client_side, 60000);
    {
        int r = ygg_udp_accept(p.ep, &p.server_side, 5000);
        CHECK(r == 1, "lossy: accept through forwarder");
        if (r != 1) {
            p.client_side->ops->destroy(p.client_side);
            f.stop = 1;
            (void)iw_thread_join(ft);
            sock_close(f.sock);
            ygg_udp_endpoint_close(p.ep);
            return;
        }
    }
    p.server_side->ops->set_recv_timeout(p.server_side, 60000);

    big = (uint8_t *)malloc(len);
    got = (uint8_t *)malloc(len);
    fill_pattern(big, len);
    job.c = p.client_side;
    job.buf = big;
    job.len = len;
    job.rc = -1;
    wt = iw_thread_create(writer_thread, &job);
    CHECK(wt != NULL &&
              read_exact(p.server_side, got, len) == 0 &&
              memcmp(got, big, len) == 0,
          "lossy: 256 KiB intact at 20% drop");
    if (wt != NULL)
        (void)iw_thread_join(wt);
    CHECK(job.rc == 0, "lossy: writer completed");
    printf("lossy: forwarded=%ld dropped=%ld\n", f.forwarded,
           f.dropped);
    CHECK(f.dropped > 0, "lossy: drops actually occurred");
    free(big);
    free(got);
    ygg_udp_endpoint_close(p.ep);
    p.client_side->ops->destroy(p.client_side);
    p.server_side->ops->destroy(p.server_side);
    f.stop = 1;
    (void)iw_thread_join(ft);
    sock_close(f.sock);
}

static void test_accept_semantics(void)
{
    ygg_udp_endpoint *ep = NULL;
    iw_conn *c = NULL;
    char err[128];
    err[0] = '\0';
    if (ygg_udp_listen4(0x7F000001u, 0, &ep, err, sizeof err) != 0) {
        CHECK(0, "accept: listener opens");
        return;
    }
    CHECK(ygg_udp_accept(ep, &c, 250) == 0,
          "accept: timeout with no peer returns 0");
    ygg_udp_endpoint_close(ep);
    /* ep may already be freed here (no sessions held a ref): only
     * check accept-before-close semantics on a fresh endpoint whose
     * ref we keep via a live session is overkill — instead verify
     * close is idempotent-safe by closing again through a pair. */
    {
        pair p;
        if (pair_open(&p, 0) == 0) {
            ygg_udp_endpoint_close(p.ep);
            /* accepted conn still holds the endpoint alive */
            CHECK(ygg_udp_accept(p.ep, &c, 100) == -1,
                  "accept: closed endpoint returns -1");
            pair_close(&p);
        } else {
            CHECK(0, "accept: pair for close check");
        }
    }
}

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;
#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "test_ygg_kcp_link: WSAStartup failed\n");
        return 1;
    }
#endif
    test_direct();
    test_bidirectional();
    test_lossy();
    test_accept_semantics();
    printf("test_ygg_kcp_link: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

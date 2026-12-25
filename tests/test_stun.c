/* test_ygg_stun: stage-1 checks for the udp+kcp link extension.
 *
 *  - STUN codec: build/parse (XOR-MAPPED preferred over MAPPED,
 *    transaction-id and cookie validation, malformed inputs),
 *  - server-spec parsing and dotted-quad formatting,
 *  - UDP demux classification (STUN / "YGP1" punch / KCP / DROP),
 *  - loopback round-trip against a fake STUN server thread on the
 *    very socket the query runs over (one-socket-per-endpoint rule).
 *
 * With "--stun-test" as argv[1] the binary instead runs the live
 * discovery CLI (same driver as the daemon's hidden intercept):
 * binds a UDP socket, prints the local endpoint and the reflexive
 * IP:port learned from real STUN servers. */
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
#include "yggdrasil/stun_client.h"
#include "yggdrasil/udp_link.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

static int g_pass, g_fail;

#define CHECK(cond, name)                                                  \
    do {                                                                   \
        if (cond) {                                                        \
            g_pass++;                                                      \
            printf("[ok] %s\n", name);                                     \
        } else {                                                           \
            g_fail++;                                                      \
            printf("[FAIL] %s\n", name);                                   \
        }                                                                  \
    } while (0)

static void t_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void t_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static size_t t_attr(uint8_t *buf, size_t off, uint16_t type,
                     const uint8_t *val, uint16_t len)
{
    size_t padded = ((size_t)len + 3u) & ~(size_t)3u;
    t_put16(buf + off, type);
    t_put16(buf + off + 2, len);
    if (len > 0)
        memcpy(buf + off + 4, val, len);
    memset(buf + off + 4 + len, 0, padded - len);
    return off + 4 + padded;
}

/* Build a raw STUN response with app-provided attribute payload. */
static size_t t_response(uint8_t *buf, const uint8_t txn[12],
                         size_t attrs_len)
{
    memset(buf, 0, 20);
    t_put16(buf, 0x0101);
    t_put16(buf + 2, (uint16_t)attrs_len);
    t_put32(buf + 4, YGG_STUN_MAGIC_COOKIE);
    memcpy(buf + 8, txn, 12);
    return 20 + attrs_len;
}

static void t_mapped_attr(uint8_t *val, uint16_t type, uint32_t ip_ho,
                          uint16_t port_ho, const uint8_t txn[12])
{
    (void)txn;
    val[0] = 0;
    val[1] = 1; /* IPv4 */
    if (type == 0x0020) { /* XOR-MAPPED */
        t_put16(val + 2, (uint16_t)(port_ho ^ 0x2112u));
        t_put32(val + 4, ip_ho ^ YGG_STUN_MAGIC_COOKIE);
    } else {
        t_put16(val + 2, port_ho);
        t_put32(val + 4, ip_ho);
    }
}

/* ------------------------------------------------------------ codec */

static void test_codec(void)
{
    uint8_t txn[12];
    uint8_t buf[128];
    uint32_t ip = 0;
    uint16_t port = 0;
    int i;
    for (i = 0; i < 12; i++)
        txn[i] = (uint8_t)i;

    ygg_stun_build_binding_request(buf, txn);
    CHECK(buf[0] == 0x00 && buf[1] == 0x01 && buf[2] == 0 && buf[3] == 0,
          "request header type/length");
    CHECK(buf[4] == 0x21 && buf[5] == 0x12 && buf[6] == 0xA4 &&
              buf[7] == 0x42,
          "request magic cookie");
    CHECK(memcmp(buf + 8, txn, 12) == 0, "request transaction id");
    CHECK(ygg_stun_is_packet(buf, 20) == 1, "request classifies as STUN");

    /* XOR-MAPPED preferred over an earlier bogus MAPPED, with a
     * padded SOFTWARE attribute in between. */
    {
        uint8_t val[8];
        size_t off = 20;
        off = t_attr(buf, off, 0x8022, (const uint8_t *)"ygg", 3);
        t_mapped_attr(val, 0x0001, 0x0A090807u, 1111, txn);
        off = t_attr(buf, off, 0x0001, val, 8);
        t_mapped_attr(val, 0x0020, 0xCB007107u /* 203.0.113.7 */, 54321,
                      txn);
        off = t_attr(buf, off, 0x0020, val, 8);
        (void)t_response(buf, txn, off - 20);
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  0 &&
                  ip == 0xCB007107u && port == 54321,
              "parse XOR-MAPPED (preferred, padding skipped)");
    }
    /* MAPPED-only fallback. */
    {
        uint8_t val[8];
        size_t off = 20;
        t_mapped_attr(val, 0x0001, 0xC00002u /* 192.0.2.0 + 55 below */,
                      3478, txn);
        t_put32(val + 4, 0xC0000237u /* 192.0.2.55 */);
        off = t_attr(buf, off, 0x0001, val, 8);
        (void)t_response(buf, txn, off - 20);
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  0 &&
                  ip == 0xC0000237u && port == 3478,
              "parse MAPPED-ADDRESS fallback");
    }
    /* Rejections. */
    {
        size_t off = 20;
        uint8_t val[8];
        uint8_t bad_txn[12];
        memcpy(bad_txn, txn, 12);
        bad_txn[0] ^= 0xFF;
        t_mapped_attr(val, 0x0020, 0xCB007107u, 54321, txn);
        off = t_attr(buf, off, 0x0020, val, 8);
        (void)t_response(buf, txn, off - 20);
        CHECK(ygg_stun_parse_binding_response(buf, off, bad_txn, &ip,
                                              &port) == -1,
              "wrong transaction id rejected");
        buf[5] = 0x13; /* break the cookie */
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  -1,
              "bad magic cookie rejected");
        buf[5] = 0x12;
        buf[1] = 0x11; /* 0x0111 error response type */
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  -1,
              "error response type rejected");
        buf[1] = 0x01;
        CHECK(ygg_stun_parse_binding_response(buf, off - 4, txn, &ip,
                                              &port) == -1,
              "truncated message rejected");
    }
    /* Valid STUN but no mapped address at all. */
    {
        size_t off = 20;
        off = t_attr(buf, off, 0x8022, (const uint8_t *)"ygg", 3);
        (void)t_response(buf, txn, off - 20);
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  -2,
              "no mapped address -> -2");
    }
    /* Message length not a multiple of 4. */
    {
        size_t off = 20 + 6;
        (void)t_response(buf, txn, 6);
        memset(buf + 20, 0, 6);
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  -1,
              "non-multiple-of-4 length rejected");
    }
    /* Attribute length overrunning the message. */
    {
        size_t off = 20;
        t_put16(buf + off, 0x0020);
        t_put16(buf + off + 2, 8);
        memset(buf + off + 4, 0, 4);
        off += 8;
        (void)t_response(buf, txn, off - 20);
        CHECK(ygg_stun_parse_binding_response(buf, off, txn, &ip, &port) ==
                  -1,
              "attribute overrun rejected");
    }
}

static void test_specs(void)
{
    ygg_stun_server s;
    char text[16];
    CHECK(ygg_stun_parse_server_spec("stun.example.org", &s) == 0 &&
              strcmp(s.host, "stun.example.org") == 0 && s.port == 3478,
          "spec default port 3478");
    CHECK(ygg_stun_parse_server_spec("stun.example.org:19302", &s) == 0 &&
              s.port == 19302,
          "spec explicit port");
    CHECK(ygg_stun_parse_server_spec("[2001:db8::1]:3479", &s) == 0 &&
              strcmp(s.host, "2001:db8::1") == 0 && s.port == 3479,
          "spec bracketed IPv6");
    CHECK(ygg_stun_parse_server_spec("", &s) == -1, "spec empty rejected");
    CHECK(ygg_stun_parse_server_spec("host:0", &s) == -1,
          "spec port 0 rejected");
    CHECK(ygg_stun_parse_server_spec("host:99999", &s) == -1,
          "spec port range rejected");
    CHECK(ygg_stun_parse_server_spec("host:abc", &s) == -1,
          "spec non-numeric port rejected");
    ygg_stun_format_ipv4(0x7F000001u, text, sizeof text);
    CHECK(strcmp(text, "127.0.0.1") == 0, "format 127.0.0.1");
    ygg_stun_format_ipv4(0u, text, sizeof text);
    CHECK(strcmp(text, "0.0.0.0") == 0, "format 0.0.0.0");
    ygg_stun_format_ipv4(0xCB007107u, text, sizeof text);
    CHECK(strcmp(text, "203.0.113.7") == 0, "format 203.0.113.7");
}

/* ---------------------------------------------------------- classify */

static void test_classify(void)
{
    uint8_t txn[12] = {0};
    uint8_t req[YGG_STUN_REQUEST_LEN];
    uint8_t kcp[YGG_KCP_HEADER_LEN];
    uint8_t junk[32];

    ygg_stun_build_binding_request(req, txn);
    CHECK(ygg_udp_classify(req, sizeof req) == YGG_UDP_PKT_STUN,
          "classify: STUN request");
    CHECK(ygg_udp_classify((const uint8_t *)"YGP1", 4) == YGG_UDP_PKT_PUNCH,
          "classify: bare punch magic");
    CHECK(ygg_udp_classify((const uint8_t *)"YGP1\x02hello", 10) ==
              YGG_UDP_PKT_PUNCH,
          "classify: punch packet with payload");

    memset(kcp, 0xAA, sizeof kcp);
    kcp[0] = 0x59; /* future KCP conv first byte: >= 0x40 by design */
    CHECK(ygg_udp_classify(kcp, sizeof kcp) == YGG_UDP_PKT_KCP,
          "classify: KCP segment (24 bytes)");

    memset(junk, 0xAB, sizeof junk);
    CHECK(ygg_udp_classify(junk, 10) == YGG_UDP_PKT_DROP,
          "classify: short junk dropped");
    CHECK(ygg_udp_classify(junk, 3) == YGG_UDP_PKT_DROP,
          "classify: tiny junk dropped");
    CHECK(ygg_udp_classify(NULL, 0) == YGG_UDP_PKT_DROP,
          "classify: NULL/empty dropped");

    /* Cookie in place but RFC 5389 leading bits set: not STUN. */
    memset(junk, 0, sizeof junk);
    junk[0] = 0x40;
    junk[4] = 0x21;
    junk[5] = 0x12;
    junk[6] = 0xA4;
    junk[7] = 0x42;
    CHECK(ygg_udp_classify(junk, 20) == YGG_UDP_PKT_DROP,
          "classify: cookie with top bits set is not STUN");
    CHECK(ygg_udp_classify(junk, 24) == YGG_UDP_PKT_KCP,
          "classify: 24-byte non-STUN falls through to KCP");
}

/* ------------------------------------------------- fake STUN server */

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
        fd_set rf;
        struct timeval tv;
        int sel;
        uint8_t buf[2048];
        struct sockaddr_in from;
        socklen_t flen = sizeof from;
        int n;
        FD_ZERO(&rf);
        FD_SET(fs->sock, &rf);
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
#ifdef _WIN32
        sel = select(0, &rf, NULL, NULL, &tv);
#else
        sel = select((int)fs->sock + 1, &rf, NULL, NULL, &tv);
#endif
        if (sel <= 0)
            continue;
#ifdef _WIN32
        n = recvfrom(fs->sock, (char *)buf, (int)sizeof buf, 0,
                     (struct sockaddr *)&from, &flen);
#else
        n = (int)recvfrom(fs->sock, buf, sizeof buf, 0,
                          (struct sockaddr *)&from, &flen);
#endif
        if (n < 20 || !ygg_stun_is_packet(buf, (size_t)n))
            continue;
        if (buf[0] != 0x00 || buf[1] != 0x01)
            continue; /* not a Binding Request */
        {
            uint8_t resp[128];
            uint8_t val[8];
            size_t off = 20;
            uint16_t txn_off = 8;
            /* SOFTWARE (odd length -> padding), then XOR-MAPPED of
             * the client's reflexive endpoint. */
            off = t_attr(resp, off, 0x8022, (const uint8_t *)"ygg", 3);
            t_mapped_attr(val, 0x0020, (uint32_t)ntohl(from.sin_addr.s_addr),
                          ntohs(from.sin_port), buf + txn_off);
            off = t_attr(resp, off, 0x0020, val, 8);
            (void)t_response(resp, buf + txn_off, off - 20);
#ifdef _WIN32
            (void)sendto(fs->sock, (const char *)resp, (int)off, 0,
                         (struct sockaddr *)&from, (int)flen);
#else
            (void)sendto(fs->sock, resp, off, 0,
                         (struct sockaddr *)&from, flen);
#endif
            /* Demux exercisers delivered right behind the response:
             * a 3-byte junk datagram, then a punch packet. */
            {
                static const uint8_t junk[3] = {0x01, 0x02, 0x03};
                static const uint8_t punch[] = "YGP1\x02hello";
#ifdef _WIN32
                (void)sendto(fs->sock, (const char *)junk, 3, 0,
                             (struct sockaddr *)&from, (int)flen);
#else
                (void)sendto(fs->sock, junk, 3, 0,
                             (struct sockaddr *)&from, flen);
#endif
                iw_sleep_ms(30);
#ifdef _WIN32
                (void)sendto(fs->sock, (const char *)punch,
                             (int)(sizeof punch - 1), 0,
                             (struct sockaddr *)&from, (int)flen);
#else
                (void)sendto(fs->sock, punch, sizeof punch - 1, 0,
                             (struct sockaddr *)&from, flen);
#endif
            }
        }
    }
    return NULL;
}

static ygg_udp_packet_kind recv_classified(ygg_stun_sock_t sock,
                                           uint32_t timeout_ms)
{
    fd_set rf;
    struct timeval tv;
    uint8_t buf[YGG_UDP_MAX_DATAGRAM];
    int sel, n;
    FD_ZERO(&rf);
    FD_SET(sock, &rf);
    tv.tv_sec = (long)(timeout_ms / 1000u);
    tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
#ifdef _WIN32
    sel = select(0, &rf, NULL, NULL, &tv);
#else
    sel = select((int)sock + 1, &rf, NULL, NULL, &tv);
#endif
    if (sel <= 0)
        return YGG_UDP_PKT_DROP;
#ifdef _WIN32
    n = recvfrom(sock, (char *)buf, (int)sizeof buf, 0, NULL, NULL);
#else
    n = (int)recvfrom(sock, buf, sizeof buf, 0, NULL, NULL);
#endif
    if (n < 0)
        return YGG_UDP_PKT_DROP;
    return ygg_udp_classify(buf, (size_t)n);
}

static void test_loopback(void)
{
    fake_stun fs;
    iw_thread *thread;
    ygg_stun_sock_t sock;
    struct sockaddr_in sin;
    uint16_t client_port = 0;
    uint32_t ip = 0;
    uint16_t port = 0;
    int waited;

    memset(&fs, 0, sizeof fs);
    fs.sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fs.sock == YGG_STUN_INVALID_SOCKET) {
        CHECK(0, "loopback: server socket created");
        return;
    }
    thread = iw_thread_create(fake_stun_thread, &fs);
    if (thread == NULL) {
        CHECK(0, "loopback: server thread created");
        return;
    }
    for (waited = 0; waited < 2000 && fs.port == 0; waited += 5)
        iw_sleep_ms(5);
    CHECK(fs.port != 0, "loopback: fake STUN server bound");

    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == YGG_STUN_INVALID_SOCKET) {
        CHECK(0, "loopback: client socket created");
        fs.stop = 1;
        (void)iw_thread_join(thread);
        return;
    }
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(0x7F000001u);
    sin.sin_port = 0;
    if (bind(sock, (struct sockaddr *)&sin, sizeof sin) != 0) {
        CHECK(0, "loopback: client bound");
        fs.stop = 1;
        (void)iw_thread_join(thread);
        return;
    }
    {
        socklen_t slen = sizeof sin;
        if (getsockname(sock, (struct sockaddr *)&sin, &slen) == 0)
            client_port = ntohs(sin.sin_port);
    }
    CHECK(ygg_stun_query(sock, "127.0.0.1", fs.port, 2000, &ip, &port) ==
              0 &&
              ip == 0x7F000001u && port == client_port,
          "loopback: query returns reflexive endpoint on same socket");

    /* Extras the fake server queued behind its response must demux
     * as DROP (3 junk bytes) and PUNCH ("YGP1..."). */
    CHECK(recv_classified(sock, 2000) == YGG_UDP_PKT_DROP,
          "loopback demux: junk datagram dropped");
    CHECK(recv_classified(sock, 2000) == YGG_UDP_PKT_PUNCH,
          "loopback demux: punch packet recognised");

    /* discover(): dead first server, live second. */
    {
        ygg_stun_server specs[2];
        const ygg_stun_server *used = NULL;
        memset(specs, 0, sizeof specs);
        (void)snprintf(specs[0].host, sizeof specs[0].host, "127.0.0.1");
        specs[0].port = 1;
        (void)snprintf(specs[1].host, sizeof specs[1].host, "127.0.0.1");
        specs[1].port = fs.port;
        ip = 0;
        port = 0;
        CHECK(ygg_stun_discover(sock, specs, 2, 400, &ip, &port, &used) ==
                  0 &&
                  used == &specs[1] && ip == 0x7F000001u &&
                  port == client_port,
              "loopback: discover falls through to answering server");
    }

#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    fs.stop = 1;
    (void)iw_thread_join(thread);
#ifdef _WIN32
    closesocket(fs.sock);
#else
    close(fs.sock);
#endif
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "test_ygg_stun: WSAStartup failed\n");
        return 1;
    }
#endif
    if (argc > 1 &&
        (strcmp(argv[1], "-stun-test") == 0 ||
         strcmp(argv[1], "--stun-test") == 0))
        return ygg_stun_test_cli(argc - 1, argv + 1);

    test_codec();
    test_specs();
    test_classify();
    test_loopback();
    printf("test_ygg_stun: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

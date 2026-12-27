/* yggdrasil-c: minimal RFC 5389 STUN client — see stun_client.h.
 *
 * Windows XP notes: only ws2_32 (select/FD_SETSIZE bump above), timing
 * via ironwood's iw_now_ms() (GetTickCount-based, wrap-safe), no
 * inet_pton/inet_ntop. */
#ifndef _WIN32
#define _DEFAULT_SOURCE 1
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <process.h> /* _getpid */
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#endif
#include "yggdrasil/stun_client.h"
#include "ironwood/iw_conn.h"     /* iw_tcp_init (WSAStartup) */
#include "ironwood/iw_platform.h" /* iw_now_ms */

/* ---- big-endian helpers ---- */

static void stun_put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void stun_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint16_t stun_get16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t stun_get32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* ---- transaction id randomness ----
 * The transaction id is copied into XOR-MAPPED-ADDRESS masking and
 * matched against responses; RFC 5389 asks for unpredictability, not
 * secrecy against a cryptanalytic adversary. xorshift32 seeded from
 * time/tick/pid/address bits is sufficient here (no BCrypt on XP). */

static uint32_t stun_rng_state;

static uint32_t stun_rng_next(void)
{
    uint32_t x = stun_rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    stun_rng_state = x;
    return x;
}

static long stun_pid(void)
{
#ifdef _WIN32
    return (long)_getpid();
#else
    return (long)getpid();
#endif
}

static void stun_random_txn(uint8_t txn[12])
{
    int i;
    if (stun_rng_state == 0) {
        uint32_t seed = (uint32_t)time(NULL);
        seed ^= (uint32_t)iw_now_ms() * 2654435761u;
        seed ^= ((uint32_t)stun_pid() + 1u) * 40503u;
        seed ^= (uint32_t)(uintptr_t)&seed;
        stun_rng_state = seed != 0 ? seed : 0x9E3779B9u;
    }
    /* Stir the clock in on every call so successive ids differ even
     * within the same millisecond batch. */
    stun_rng_state ^= (uint32_t)iw_now_ms() + 0x9E3779B9u;
    for (i = 0; i < 12; i += 4) {
        uint32_t r = stun_rng_next();
        txn[i] = (uint8_t)(r >> 24);
        txn[i + 1] = (uint8_t)(r >> 16);
        txn[i + 2] = (uint8_t)(r >> 8);
        txn[i + 3] = (uint8_t)r;
    }
}

/* ---- codec ---- */

int ygg_stun_is_packet(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < 8)
        return 0;
    if ((buf[0] & 0xC0u) != 0)
        return 0;
    return buf[4] == 0x21 && buf[5] == 0x12 && buf[6] == 0xA4 &&
           buf[7] == 0x42;
}

void ygg_stun_build_binding_request(uint8_t out[YGG_STUN_REQUEST_LEN],
                                    const uint8_t txn_id[12])
{
    memset(out, 0, YGG_STUN_REQUEST_LEN);
    stun_put16(out, 0x0001); /* Binding Request */
    stun_put16(out + 2, 0);  /* no attributes */
    stun_put32(out + 4, YGG_STUN_MAGIC_COOKIE);
    memcpy(out + 8, txn_id, 12);
}

int ygg_stun_parse_binding_response(const uint8_t *buf, size_t len,
                                    const uint8_t txn_id[12],
                                    uint32_t *ipv4_out, uint16_t *port_out)
{
    uint16_t msg_len;
    size_t off, limit;
    int have_xor = 0, have_mapped = 0;
    uint32_t xor_ip = 0, mapped_ip = 0;
    uint16_t xor_port = 0, mapped_port = 0;

    if (buf == NULL || len < YGG_STUN_REQUEST_LEN)
        return -1;
    if (stun_get16(buf) != 0x0101) /* Binding Success Response */
        return -1;
    if (stun_get32(buf + 4) != YGG_STUN_MAGIC_COOKIE)
        return -1;
    if (txn_id != NULL && memcmp(buf + 8, txn_id, 12) != 0)
        return -1;
    msg_len = stun_get16(buf + 2);
    if ((msg_len & 3u) != 0 || (size_t)msg_len + YGG_STUN_REQUEST_LEN > len)
        return -1;

    off = YGG_STUN_REQUEST_LEN;
    limit = YGG_STUN_REQUEST_LEN + msg_len;
    while (off + 4 <= limit) {
        uint16_t atype = stun_get16(buf + off);
        uint16_t alen = stun_get16(buf + off + 2);
        const uint8_t *val = buf + off + 4;
        if ((size_t)alen > limit - (off + 4))
            return -1; /* attribute overruns the message */
        if ((atype == 0x0020 || atype == 0x0001) && alen >= 8 &&
            val[1] == 1 /* IPv4 family */) {
            uint16_t port = stun_get16(val + 2);
            uint32_t ip = stun_get32(val + 4);
            if (atype == 0x0020) {
                port = (uint16_t)(port ^ (YGG_STUN_MAGIC_COOKIE >> 16));
                ip ^= YGG_STUN_MAGIC_COOKIE;
                xor_ip = ip;
                xor_port = port;
                have_xor = 1;
            } else {
                mapped_ip = ip;
                mapped_port = port;
                have_mapped = 1;
            }
        }
        off += 4u + (((size_t)alen + 3u) & ~(size_t)3u);
    }

    if (have_xor) {
        if (ipv4_out != NULL)
            *ipv4_out = xor_ip;
        if (port_out != NULL)
            *port_out = xor_port;
        return 0;
    }
    if (have_mapped) {
        if (ipv4_out != NULL)
            *ipv4_out = mapped_ip;
        if (port_out != NULL)
            *port_out = mapped_port;
        return 0;
    }
    return -2;
}

int ygg_stun_parse_server_spec(const char *text, ygg_stun_server *out)
{
    const char *host_begin, *host_end, *port_begin = NULL;
    size_t host_len;
    unsigned long port = YGG_STUN_DEFAULT_PORT;

    if (text == NULL || *text == '\0' || out == NULL)
        return -1;
    memset(out, 0, sizeof *out);
    host_begin = text;
    if (text[0] == '[') {
        const char *close = strchr(text, ']');
        if (close == NULL)
            return -1;
        host_begin = text + 1;
        host_end = close;
        if (close[1] == ':')
            port_begin = close + 2;
        else if (close[1] != '\0')
            return -1;
    } else {
        const char *colon = strchr(text, ':');
        if (colon != NULL) {
            host_end = colon;
            port_begin = colon + 1;
        } else {
            host_end = text + strlen(text);
        }
    }
    if (port_begin != NULL) {
        char *endp = NULL;
        if (*port_begin == '\0')
            return -1;
        port = strtoul(port_begin, &endp, 10);
        if (endp == NULL || *endp != '\0' || port == 0 || port > 65535u)
            return -1;
    }
    host_len = (size_t)(host_end - host_begin);
    if (host_len == 0 || host_len >= sizeof out->host)
        return -1;
    memcpy(out->host, host_begin, host_len);
    out->host[host_len] = '\0';
    out->port = (uint16_t)port;
    return 0;
}

void ygg_stun_format_ipv4(uint32_t ipv4_host_order, char *buf, size_t cap)
{
    if (buf == NULL || cap == 0)
        return;
    (void)snprintf(buf, cap, "%u.%u.%u.%u",
                   (unsigned)((ipv4_host_order >> 24) & 0xffu),
                   (unsigned)((ipv4_host_order >> 16) & 0xffu),
                   (unsigned)((ipv4_host_order >> 8) & 0xffu),
                   (unsigned)(ipv4_host_order & 0xffu));
}

/* ---- query over a bound socket ---- */

int ygg_stun_query(ygg_stun_sock_t sock, const char *host, uint16_t port,
                   uint32_t timeout_ms, uint32_t *ipv4_out,
                   uint16_t *port_out)
{
    char port_text[8];
    struct addrinfo hints;
    struct addrinfo *res = NULL, *ai;
    uint8_t txn[12];
    uint8_t req[YGG_STUN_REQUEST_LEN];
    int result = -1;

    if (host == NULL || *host == '\0')
        return -1;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    (void)snprintf(port_text, sizeof port_text, "%u", (unsigned)port);
    if (getaddrinfo(host, port_text, &hints, &res) != 0)
        return -1;

    stun_random_txn(txn);
    ygg_stun_build_binding_request(req, txn);

    for (ai = res; ai != NULL && result != 0; ai = ai->ai_next) {
        uint8_t buf[1500];
        uint64_t deadline;
        int sent;
#ifdef _WIN32
        sent = sendto(sock, (const char *)req, (int)sizeof req, 0,
                      ai->ai_addr, (int)ai->ai_addrlen);
#else
        sent = (int)sendto(sock, req, sizeof req, 0, ai->ai_addr,
                           ai->ai_addrlen);
#endif
        if (sent < 0)
            continue;
        deadline = iw_now_ms() + timeout_ms;
        for (;;) {
            uint64_t now = iw_now_ms();
            uint64_t remain;
            fd_set rf;
            struct timeval tv;
            int sel, n;
            if (now >= deadline)
                break;
            remain = deadline - now;
            FD_ZERO(&rf);
            FD_SET(sock, &rf);
            tv.tv_sec = (long)(remain / 1000u);
            tv.tv_usec = (long)((remain % 1000u) * 1000u);
#ifdef _WIN32
            sel = select(0, &rf, NULL, NULL, &tv); /* nfds ignored */
#else
            sel = select((int)sock + 1, &rf, NULL, NULL, &tv);
#endif
            if (sel <= 0)
                break; /* timeout or error: try the next address */
#ifdef _WIN32
            n = recvfrom(sock, (char *)buf, (int)sizeof buf, 0, NULL, NULL);
#else
            n = (int)recvfrom(sock, buf, sizeof buf, 0, NULL, NULL);
#endif
            if (n < 0)
                break;
            if (!ygg_stun_is_packet(buf, (size_t)n))
                continue; /* demux: not STUN — keep waiting */
            {
                int pr = ygg_stun_parse_binding_response(
                    buf, (size_t)n, txn, ipv4_out, port_out);
                if (pr == 0) {
                    result = 0;
                    break;
                }
                if (pr == -2)
                    break; /* valid STUN, no IPv4 mapping: next addr */
                /* pr == -1: mismatched transaction id etc. — a stray
                 * or spoofed packet; keep waiting for ours. */
            }
        }
    }
    freeaddrinfo(res);
    return result;
}

int ygg_stun_discover(ygg_stun_sock_t sock,
                      const ygg_stun_server *servers, size_t count,
                      uint32_t timeout_ms_each, uint32_t *ipv4_out,
                      uint16_t *port_out,
                      const ygg_stun_server **used_out)
{
    size_t i;
    if (used_out != NULL)
        *used_out = NULL;
    for (i = 0; i < count; i++) {
        if (ygg_stun_query(sock, servers[i].host, servers[i].port,
                           timeout_ms_each, ipv4_out, port_out) == 0) {
            if (used_out != NULL)
                *used_out = &servers[i];
            return 0;
        }
    }
    return -1;
}

/* ---- --stun-test driver ---- */

static int stun_test_usage(void)
{
    fprintf(stderr,
            "usage: yggdrasil-c --stun-test [--port N] [--timeout MS] "
            "[host[:port] ...]\n"
            "  Bind a UDP socket and discover its reflexive (external)\n"
            "  IP:port via STUN Binding Requests (RFC 5389).\n"
            "  Default servers: stun.l.google.com:19302,\n"
            "  stun.cloudflare.com:3478 (default port 3478).\n");
    return 2;
}

static int stun_arg_is(const char *arg, const char *name)
{
    /* Accept -name and --name (Go flag style). */
    size_t n = strlen(name);
    if (arg[0] != '-')
        return 0;
    arg++;
    if (arg[0] == '-')
        arg++;
    return strncmp(arg, name, n) == 0 && arg[n] == '\0';
}

int ygg_stun_test_cli(int argc, char **argv)
{
    static const char *const default_hosts[2] = {"stun.l.google.com",
                                                 "stun.cloudflare.com"};
    static const uint16_t default_ports[2] = {19302, 3478};
    ygg_stun_server servers[16];
    size_t nservers = 0;
    uint16_t bind_port = 0;
    uint32_t timeout_ms = 3000;
    int i, rc = 1;
    ygg_stun_sock_t sock;
    struct sockaddr_in sin;
    uint32_t ip = 0;
    uint16_t mapped_port = 0;
    const ygg_stun_server *used = NULL;
    char ip_text[16];

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (stun_arg_is(arg, "port") || stun_arg_is(arg, "timeout")) {
            unsigned long v;
            char *endp = NULL;
            if (i + 1 >= argc)
                return stun_test_usage();
            v = strtoul(argv[i + 1], &endp, 10);
            if (endp == NULL || *endp != '\0')
                return stun_test_usage();
            if (stun_arg_is(arg, "port")) {
                if (v > 65535u)
                    return stun_test_usage();
                bind_port = (uint16_t)v;
            } else {
                if (v == 0 || v > 600000u)
                    return stun_test_usage();
                timeout_ms = (uint32_t)v;
            }
            i++;
        } else if (arg[0] == '-') {
            return stun_test_usage();
        } else {
            if (nservers >= sizeof servers / sizeof servers[0]) {
                fprintf(stderr, "--stun-test: too many servers\n");
                return 2;
            }
            if (ygg_stun_parse_server_spec(arg, &servers[nservers]) != 0) {
                fprintf(stderr, "--stun-test: bad server spec '%s'\n", arg);
                return 2;
            }
            nservers++;
        }
    }
    if (nservers == 0) {
        for (i = 0; i < 2; i++) {
            memset(&servers[nservers], 0, sizeof servers[nservers]);
            (void)snprintf(servers[nservers].host,
                           sizeof servers[nservers].host, "%s",
                           default_hosts[i]);
            servers[nservers].port = default_ports[i];
            nservers++;
        }
    }

#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "--stun-test: WSAStartup failed\n");
        return 1;
    }
#endif
    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == YGG_STUN_INVALID_SOCKET) {
        fprintf(stderr, "--stun-test: socket() failed\n");
        return 1;
    }
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_ANY);
    sin.sin_port = htons(bind_port);
    if (bind(sock, (struct sockaddr *)&sin, sizeof sin) != 0) {
        fprintf(stderr, "--stun-test: bind port %u failed\n",
                (unsigned)bind_port);
        goto out;
    }
    {
        struct sockaddr_in bound;
        socklen_t blen = sizeof bound;
        memset(&bound, 0, sizeof bound);
        if (getsockname(sock, (struct sockaddr *)&bound, &blen) == 0) {
            ygg_stun_format_ipv4((uint32_t)ntohl(bound.sin_addr.s_addr),
                                 ip_text, sizeof ip_text);
            printf("local: %s:%u\n", ip_text,
                   (unsigned)ntohs(bound.sin_port));
            fflush(stdout);
        }
    }
    {
        size_t s;
        for (s = 0; s < nservers; s++) {
            printf("querying %s:%u ... ", servers[s].host,
                   (unsigned)servers[s].port);
            fflush(stdout);
            if (ygg_stun_query(sock, servers[s].host, servers[s].port,
                               timeout_ms, &ip, &mapped_port) == 0) {
                used = &servers[s];
                printf("ok\n");
                break;
            }
            printf("no answer\n");
            fflush(stdout);
        }
    }
    if (used != NULL) {
        ygg_stun_format_ipv4(ip, ip_text, sizeof ip_text);
        printf("external: %s:%u (via %s:%u)\n", ip_text,
               (unsigned)mapped_port, used->host, (unsigned)used->port);
        rc = 0;
    } else {
        printf("external: <no STUN server answered>\n");
        rc = 1;
    }
out:
#ifdef _WIN32
    closesocket(sock);
#else
    close(sock);
#endif
    return rc;
}

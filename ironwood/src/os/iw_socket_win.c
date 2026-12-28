/* ironwood-c: TCP over Winsock2 (Windows XP+). Host-order IPv4 args;
 * iw_tcp_*6 use network-order IPv6 with an interface scope index. */
#ifdef _WIN32
#include "ironwood/iw_conn.h"
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdlib.h>
#include <string.h>

static int g_wsa = 0;

int iw_tcp_init(void)
{
    WSADATA d;
    if (g_wsa)
        return 0;
    if (WSAStartup(MAKEWORD(2, 2), &d) != 0)
        return -1;
    g_wsa = 1;
    return 0;
}

struct iw_tcp_listener {
    SOCKET s;
};

typedef struct sock_conn {
    iw_conn conn;              /* must be first */
    SOCKET s;
    int closed;
} sock_conn;

static int sock_read(iw_conn *c, void *buf, size_t len)
{
    sock_conn *sc = (sock_conn *)c->impl;
    int n;
    if (sc->closed)
        return -1;
    n = recv(sc->s, (char *)buf, (int)len, 0);
    if (n > 0) {
        iw_conn_add_rx(c, (uint64_t)n);
        return n;
    }
    if (n == 0)
        return 0;              /* graceful EOF */
    return -1;                 /* error (incl. SO_RCVTIMEO timeout) */
}

static int sock_write(iw_conn *c, const void *buf, size_t len)
{
    sock_conn *sc = (sock_conn *)c->impl;
    size_t sent = 0;
    if (sc->closed)
        return -1;
    while (sent < len) {
        int n = send(sc->s, (const char *)buf + sent, (int)(len - sent), 0);
        if (n <= 0)
            return -1;
        sent += (size_t)n;
    }
    iw_conn_add_tx(c, (uint64_t)len);
    return (int)len;
}

static void sock_close(iw_conn *c)
{
    sock_conn *sc = (sock_conn *)c->impl;
    if (sc->closed)
        return;
    sc->closed = 1;
    closesocket(sc->s);        /* unblocks a reader stuck in recv */
}

static void sock_destroy(iw_conn *c)
{
    sock_close(c);
    free(c->impl);
}

static void sock_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    sock_conn *sc = (sock_conn *)c->impl;
    DWORD t = (DWORD)ms;
    setsockopt(sc->s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof t);
}

static const iw_conn_ops sock_ops = {
    sock_read, sock_write, sock_close, sock_destroy, sock_set_recv_timeout
};

int iw_tcp_conn_peer_addr(iw_conn *c, uint32_t *ip_host_order, uint16_t *port)
{
    sock_conn *sc;
    struct sockaddr_in a;
    int alen = (int)sizeof a;
    if (c == NULL || c->impl == NULL || c->ops != &sock_ops)
        return -1;
    sc = (sock_conn *)c->impl;
    if (getpeername(sc->s, (struct sockaddr *)&a, &alen) != 0)
        return -1;
    if (a.sin_family != AF_INET)
        return -1;
    if (ip_host_order)
        *ip_host_order = ntohl(a.sin_addr.s_addr);
    if (port)
        *port = ntohs(a.sin_port);
    return 0;
}

int iw_tcp_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port)
{
    sock_conn *sc;
    struct sockaddr_storage a;
    int alen = (int)sizeof a;
    if (c == NULL || c->impl == NULL || c->ops != &sock_ops)
        return -1;
    sc = (sock_conn *)c->impl;
    if (getsockname(sc->s, (struct sockaddr *)&a, &alen) != 0)
        return -1;
    if (a.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&a;
        if (is_v6)
            *is_v6 = 1;
        if (addr16)
            memcpy(addr16, &a6->sin6_addr, 16);
        if (scope_id)
            *scope_id = a6->sin6_scope_id;
        if (port)
            *port = ntohs(a6->sin6_port);
        return 0;
    }
    if (a.ss_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)&a;
        uint32_t ip = ntohl(a4->sin_addr.s_addr);
        if (is_v6)
            *is_v6 = 0;
        if (addr16) {
            memset(addr16, 0, 16);
            addr16[0] = (uint8_t)((ip >> 24) & 255u);
            addr16[1] = (uint8_t)((ip >> 16) & 255u);
            addr16[2] = (uint8_t)((ip >> 8) & 255u);
            addr16[3] = (uint8_t)(ip & 255u);
        }
        if (scope_id)
            *scope_id = 0;
        if (port)
            *port = ntohs(a4->sin_port);
        return 0;
    }
    return -1;
}

int iw_tcp_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                           uint32_t *scope_id, uint16_t *port)
{
    sock_conn *sc;
    struct sockaddr_storage a;
    int alen = (int)sizeof a;
    if (c == NULL || c->impl == NULL || c->ops != &sock_ops)
        return -1;
    sc = (sock_conn *)c->impl;
    if (getpeername(sc->s, (struct sockaddr *)&a, &alen) != 0)
        return -1;
    if (a.ss_family == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&a;
        if (is_v6)
            *is_v6 = 1;
        if (addr16)
            memcpy(addr16, &a6->sin6_addr, 16);
        if (scope_id)
            *scope_id = a6->sin6_scope_id;
        if (port)
            *port = ntohs(a6->sin6_port);
        return 0;
    }
    if (a.ss_family == AF_INET) {
        const struct sockaddr_in *a4 = (const struct sockaddr_in *)&a;
        uint32_t ip = ntohl(a4->sin_addr.s_addr);
        if (is_v6)
            *is_v6 = 0;
        if (addr16) {
            memset(addr16, 0, 16);
            addr16[0] = (uint8_t)((ip >> 24) & 255u);
            addr16[1] = (uint8_t)((ip >> 16) & 255u);
            addr16[2] = (uint8_t)((ip >> 8) & 255u);
            addr16[3] = (uint8_t)(ip & 255u);
        }
        if (scope_id)
            *scope_id = 0;
        if (port)
            *port = ntohs(a4->sin_port);
        return 0;
    }
    return -1;
}

static iw_conn *sock_wrap(SOCKET s)
{
    sock_conn *sc = (sock_conn *)calloc(1, sizeof *sc);
    if (!sc) {
        closesocket(s);
        return NULL;
    }
    sc->conn.ops = &sock_ops;
    sc->conn.impl = sc;
    sc->s = s;
    return &sc->conn;
}

int iw_tcp_listen(uint32_t ip, uint16_t port, iw_tcp_listener **out)
{
    SOCKET s;
    struct sockaddr_in a;
    iw_tcp_listener *l;
    int one = 1;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(s);
        return -1;
    }
    if (listen(s, 16) != 0) {
        closesocket(s);
        return -1;
    }
    l = (iw_tcp_listener *)malloc(sizeof *l);
    if (!l) {
        closesocket(s);
        return -1;
    }
    l->s = s;
    *out = l;
    return 0;
}

int iw_tcp_listen6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                   iw_tcp_listener **out)
{
    SOCKET s;
    struct sockaddr_in6 a;
    iw_tcp_listener *l;
    int one = 1;
    int v6only = 1;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only,
               sizeof v6only);
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_scope_id = scope_id;
    memcpy(&a.sin6_addr, addr16, 16);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(s);
        return -1;
    }
    if (listen(s, 16) != 0) {
        closesocket(s);
        return -1;
    }
    l = (iw_tcp_listener *)malloc(sizeof *l);
    if (!l) {
        closesocket(s);
        return -1;
    }
    l->s = s;
    *out = l;
    return 0;
}

int iw_tcp_accept(iw_tcp_listener *l, iw_conn **out)
{
    SOCKET s = accept(l->s, NULL, NULL);
    if (s == INVALID_SOCKET)
        return -1;
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}


int iw_tcp_accept_timeout(iw_tcp_listener *l, iw_conn **out, int timeout_ms)
{
    fd_set rfds;
    struct timeval tv;
    int r;
    /* select(), not WSAPoll: the XP target (_WIN32_WINNT=0x0501) has no
     * WSAPoll in ws2_32.dll. */
    FD_ZERO(&rfds);
    FD_SET(l->s, &rfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    r = select(0, &rfds, NULL, NULL, &tv);
    if (r == 0)
        return 0;
    if (r <= 0 || FD_ISSET(l->s, &rfds) == 0)
        return -1;
    return iw_tcp_accept(l, out) == 0 ? 1 : -1;
}

uint16_t iw_tcp_listener_port(const iw_tcp_listener *l)
{
    struct sockaddr_in6 a;
    int alen = sizeof a;
    if (getsockname(l->s, (struct sockaddr *)&a, &alen) != 0)
        return 0;
    return ntohs(a.sin6_port);
}

void iw_tcp_listener_close(iw_tcp_listener *l)
{
    if (!l)
        return;
    (void)shutdown(l->s, SD_BOTH);
    closesocket(l->s);
    free(l);
}

int iw_tcp_connect(uint32_t ip, uint16_t port, iw_conn **out)
{
    SOCKET s;
    struct sockaddr_in a;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET)
        return -1;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(s);
        return -1;
    }
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}

int iw_tcp_connect6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                    iw_conn **out)
{
    SOCKET s;
    struct sockaddr_in6 a;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET)
        return -1;
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_scope_id = scope_id;
    memcpy(&a.sin6_addr, addr16, 16);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(s);
        return -1;
    }
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}

int iw_socket_wrap_fd(int fd, iw_conn **out)
{
    if (out == NULL || fd < 0)
        return -1;
    *out = sock_wrap((SOCKET)fd);
    return *out != NULL ? 0 : -1;
}
#endif /* _WIN32 */

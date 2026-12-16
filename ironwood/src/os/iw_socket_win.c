/* ironwood-c: TCP over Winsock2 (Windows XP+). Host-order IPv4 args. */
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
    if (n > 0)
        return n;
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
    if (c == NULL || c->impl == NULL)
        return -1;
    sc = (sock_conn *)c->impl;
    if (getpeername(sc->s, (struct sockaddr *)&a, &alen) != 0)
        return -1;
    if (ip_host_order)
        *ip_host_order = ntohl(a.sin_addr.s_addr);
    if (port)
        *port = ntohs(a.sin_port);
    return 0;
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

int iw_tcp_accept(iw_tcp_listener *l, iw_conn **out)
{
    SOCKET s = accept(l->s, NULL, NULL);
    if (s == INVALID_SOCKET)
        return -1;
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}

uint16_t iw_tcp_listener_port(const iw_tcp_listener *l)
{
    struct sockaddr_in a;
    int alen = sizeof a;
    if (getsockname(l->s, (struct sockaddr *)&a, &alen) != 0)
        return 0;
    return ntohs(a.sin_port);
}

void iw_tcp_listener_close(iw_tcp_listener *l)
{
    if (!l)
        return;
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
#endif /* _WIN32 */

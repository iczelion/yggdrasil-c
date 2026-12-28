/* ironwood-c: TCP over POSIX sockets (Linux/macOS/OpenWRT). */
#ifndef _WIN32
#include "ironwood/iw_conn.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

int iw_tcp_init(void)
{
    return 0;
}

struct iw_tcp_listener {
    int s;
};

typedef struct sock_conn {
    iw_conn conn;              /* must be first */
    int s;
    int closed;
} sock_conn;

static int sock_read(iw_conn *c, void *buf, size_t len)
{
    sock_conn *sc = (sock_conn *)c->impl;
    ssize_t n;
    if (sc->closed)
        return -1;
    do {
        n = read(sc->s, buf, len);
    } while (n < 0 && errno == EINTR);
    if (n > 0) {
        iw_conn_add_rx(c, (uint64_t)n);
        return (int)n;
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
        ssize_t n = write(sc->s, (const char *)buf + sent, len - sent);
        if (n < 0 && errno == EINTR)
            continue;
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
    shutdown(sc->s, SHUT_RDWR);
    close(sc->s);              /* unblocks a reader stuck in read */
}

static void sock_destroy(iw_conn *c)
{
    sock_close(c);
    free(c->impl);
}

static void sock_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    sock_conn *sc = (sock_conn *)c->impl;
    struct timeval tv;
    tv.tv_sec = (time_t)(ms / 1000);
    tv.tv_usec = (suseconds_t)((ms % 1000) * 1000);
    setsockopt(sc->s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

static const iw_conn_ops sock_ops = {
    sock_read, sock_write, sock_close, sock_destroy, sock_set_recv_timeout
};

int iw_tcp_conn_peer_addr(iw_conn *c, uint32_t *ip_host_order, uint16_t *port)
{
    sock_conn *sc;
    struct sockaddr_in a;
    socklen_t alen = (socklen_t)sizeof a;
    if (c == NULL || c->impl == NULL || c->ops != &sock_ops)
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

static iw_conn *sock_wrap(int s);

int iw_socket_wrap_fd(int fd, iw_conn **out)
{
    if (out == NULL || fd < 0)
        return -1;
    *out = sock_wrap(fd);
    return *out != NULL ? 0 : -1;
}

static iw_conn *sock_wrap(int s)
{
    sock_conn *sc = (sock_conn *)calloc(1, sizeof *sc);
    if (!sc) {
        close(s);
        return NULL;
    }
    sc->conn.ops = &sock_ops;
    sc->conn.impl = sc;
    sc->s = s;
    return &sc->conn;
}

int iw_tcp_listen(uint32_t ip, uint16_t port, iw_tcp_listener **out)
{
    int s;
    struct sockaddr_in a;
    iw_tcp_listener *l;
    int one = 1;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#if defined(__APPLE__)
    {
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
        int anyif = 1;
        /* Go link_tcp_darwin tcpContext: SO_RECV_ANYIF on every TCP
         * dial/listen socket. */
        (void)setsockopt(s, SOL_SOCKET, SO_RECV_ANYIF, &anyif,
                         sizeof anyif);
    }
#endif
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) {
        close(s);
        return -1;
    }
    if (listen(s, 16) != 0) {
        close(s);
        return -1;
    }
    l = (iw_tcp_listener *)malloc(sizeof *l);
    if (!l) {
        close(s);
        return -1;
    }
    l->s = s;
    *out = l;
    return 0;
}

int iw_tcp_accept(iw_tcp_listener *l, iw_conn **out)
{
    int s = accept(l->s, NULL, NULL);
    if (s < 0)
        return -1;
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}


int iw_tcp_accept_timeout(iw_tcp_listener *l, iw_conn **out, int timeout_ms)
{
    struct pollfd pfd;
    int r;
    int s;
    int flags;
    pfd.fd = l->s;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        r = poll(&pfd, 1, timeout_ms);
    } while (r < 0 && errno == EINTR);
    if (r == 0)
        return 0;
    if (r < 0 || (pfd.revents & POLLIN) == 0)
        return -1;
    /* Nonblocking accept: a connection aborted between poll and accept
     * must not hang the caller (the very failure this API exists to
     * avoid). Direct-accept fds inherit O_NONBLOCK on Linux, so clear
     * it again before wrapping. */
    flags = fcntl(l->s, F_GETFL, 0);
    if (flags < 0)
        return -1;
    (void)fcntl(l->s, F_SETFL, flags | O_NONBLOCK);
    s = accept(l->s, NULL, NULL);
    (void)fcntl(l->s, F_SETFL, flags);
    if (s < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return 0;
        return -1;
    }
    flags = fcntl(s, F_GETFL, 0);
    if (flags >= 0)
        (void)fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
    *out = sock_wrap(s);
    return *out ? 1 : -1;
}

uint16_t iw_tcp_listener_port(const iw_tcp_listener *l)
{
    struct sockaddr_in a;
    socklen_t alen = sizeof a;
    if (getsockname(l->s, (struct sockaddr *)&a, &alen) != 0)
        return 0;
    return ntohs(a.sin_port);
}

void iw_tcp_listener_close(iw_tcp_listener *l)
{
    if (!l)
        return;
    /* shutdown first: a thread blocked in accept() on this listener is
     * woken by it (close() alone does not wake it on Linux). */
    (void)shutdown(l->s, SHUT_RDWR);
    close(l->s);
    free(l);
}

int iw_tcp_connect(uint32_t ip, uint16_t port, iw_conn **out)
{
    int s;
    struct sockaddr_in a;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
#if defined(__APPLE__)
    {
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
        int anyif = 1;
        /* Go link_tcp_darwin tcpContext: SO_RECV_ANYIF on every TCP
         * dial/listen socket. */
        (void)setsockopt(s, SOL_SOCKET, SO_RECV_ANYIF, &anyif,
                         sizeof anyif);
    }
#endif
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ip);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        close(s);
        return -1;
    }
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}

int iw_tcp_listen6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                   iw_tcp_listener **out)
{
    int s;
    struct sockaddr_in6 a;
    iw_tcp_listener *l;
    int one = 1;
    int v6only = 1;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#if defined(__APPLE__)
    {
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
        int anyif = 1;
        /* Go link_tcp_darwin tcpContext: SO_RECV_ANYIF on every TCP
         * dial/listen socket. */
        (void)setsockopt(s, SOL_SOCKET, SO_RECV_ANYIF, &anyif,
                         sizeof anyif);
    }
#endif
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_scope_id = scope_id;
    memcpy(&a.sin6_addr, addr16, 16);
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) {
        close(s);
        return -1;
    }
    if (listen(s, 16) != 0) {
        close(s);
        return -1;
    }
    l = (iw_tcp_listener *)malloc(sizeof *l);
    if (!l) {
        close(s);
        return -1;
    }
    l->s = s;
    *out = l;
    return 0;
}

int iw_tcp_connect6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                    iw_conn **out)
{
    int s;
    struct sockaddr_in6 a;

    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET6, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
#if defined(__APPLE__)
    {
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
        int anyif = 1;
        /* Go link_tcp_darwin tcpContext: SO_RECV_ANYIF on every TCP
         * dial/listen socket. */
        (void)setsockopt(s, SOL_SOCKET, SO_RECV_ANYIF, &anyif,
                         sizeof anyif);
    }
#endif
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_scope_id = scope_id;
    memcpy(&a.sin6_addr, addr16, 16);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        close(s);
        return -1;
    }
    *out = sock_wrap(s);
    return *out ? 0 : -1;
}

int iw_tcp_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port)
{
    sock_conn *sc;
    struct sockaddr_storage a;
    socklen_t alen = (socklen_t)sizeof a;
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
    socklen_t alen = (socklen_t)sizeof a;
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
#endif /* !_WIN32 */

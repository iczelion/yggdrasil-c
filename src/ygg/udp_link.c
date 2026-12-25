/* yggdrasil-c: udp+kcp link transport (C-only extension).
 *
 * One bound UDP socket per endpoint carries STUN, punch packets and
 * KCP segments, demultiplexed by ygg_udp_classify(). Each peer
 * ip:port gets one KCP session exposed as a blocking iw_conn byte
 * stream (the same framing/handshake layer as TCP links rides on
 * top). A demux service thread per endpoint owns the socket:
 * recvfrom -> classify -> ikcp_input, plus a 10 ms tick driving
 * ikcp_update() and draining reassembled messages into per-session
 * receive queues.
 *
 * Lifetime rules (sessions can be touched by the demux thread, the
 * application reader/writer threads and destroy at the same time):
 *  - the endpoint is reference counted (listener handle + one ref
 *    per live session); the last release stops the thread, closes
 *    the socket and frees the endpoint;
 *  - a session being fed by the demux thread holds an "inflight"
 *    count (bumped under the endpoint mutex); destroy unlinks the
 *    session first, then waits for inflight to drain before tearing
 *    down the KCP state;
 *  - lock order is endpoint mutex -> session mutex, never reversed;
 *    the application write path takes only the session mutex.
 *
 * Windows XP: ws2_32 only (select/sendto/recvfrom), timing via
 * iw_now_ms() (GetTickCount, wrap-safe). */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include "yggdrasil/udp_link.h"
#include "ironwood/iw_conn.h"     /* iw_tcp_init */
#include "ironwood/iw_platform.h" /* iw_now_ms, iw_thread, iw_queue */
#include "ikcp.h"

/* ------------------------------------------------------------ demux */

ygg_udp_packet_kind ygg_udp_classify(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < 4)
        return YGG_UDP_PKT_DROP;
    if (memcmp(buf, YGG_PUNCH_MAGIC, 4) == 0)
        return YGG_UDP_PKT_PUNCH;
    if (len >= 8 && ygg_stun_is_packet(buf, len))
        return YGG_UDP_PKT_STUN;
    if (len >= YGG_KCP_HEADER_LEN)
        return YGG_UDP_PKT_KCP;
    return YGG_UDP_PKT_DROP;
}

/* ------------------------------------------------------------ impl */

typedef struct udp_chunk {
    size_t len;
    uint8_t data[];
} udp_chunk;

typedef struct ygg_udp_session {
    iw_conn conn; /* must be first: handed out by accept/dial */
    ygg_udp_endpoint *ep;
    struct sockaddr_storage peer;
    socklen_t peer_len;
    ikcpcb *kcp;
    iw_mutex *mutex; /* guards kcp, dead */
    iw_queue *recv_q;
    volatile int closed; /* conn close() called: reads drain then EOF */
    int dead;            /* destroy in progress: writes/inputs stop */
    int inflight;        /* demux users; guarded by ep->mutex */
    uint64_t recv_timeout_ms;
    int seen_inbound;      /* sess mutex: first valid KCP input seen */
    uint64_t last_kick_ms; /* sess mutex: dial empty-segment kicks */
    udp_chunk *cur; /* reader-side leftover */
    size_t cur_off;
    struct ygg_udp_session *next;
} udp_session;

struct ygg_udp_endpoint {
    ygg_stun_sock_t sock;
    int family; /* AF_INET / AF_INET6 */
    uint16_t bound_port;
    iw_thread *thread;
    volatile int stop;
    volatile int listener_closed;
    iw_mutex *mutex;
    udp_session *sessions;
    iw_queue *accept_q;
    int refs; /* listener handle + live sessions; guarded by mutex */
    int is_listener;
};

static const iw_conn_ops udp_conn_ops;

static void udp_sock_close(ygg_stun_sock_t s)
{
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

static uint32_t udp_now32(void)
{
    return (uint32_t)iw_now_ms();
}

/* xorshift32 for conversation ids (not cryptographic). */
static uint32_t udp_rand32(void)
{
    static uint32_t state;
    if (state == 0) {
        uint32_t seed = (uint32_t)iw_now_ms() ^ (uint32_t)time(NULL);
        seed ^= (uint32_t)(uintptr_t)&state;
        state = seed != 0 ? seed : 0x9E3779B9u;
    }
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

/* Dial-side conv: first byte (least significant, emitted first on the
 * wire) in [0x41..0x7E] except 0x59 — KCP datagrams then never
 * classify as STUN (top bits set) nor as punch ("YGP1"). */
static uint32_t udp_random_conv(void)
{
    uint32_t r = udp_rand32();
    uint32_t b0 = 0x41u + (r % 0x3Eu);
    if (b0 == 0x59u)
        b0 = 0x58u;
    return (r & 0xFFFFFF00u) | b0;
}

/* KCP output: one datagram to the session peer via the endpoint
 * socket. Called with the session mutex held (from the demux tick
 * or the application write path). */
static int udp_kcp_output(const char *buf, int size, struct IKCPCB *kcp,
                          void *user)
{
    udp_session *s = (udp_session *)user;
    (void)kcp;
    if (size <= 0)
        return 0;
#ifdef _WIN32
    (void)sendto(s->ep->sock, buf, size, 0,
                 (struct sockaddr *)&s->peer, (int)s->peer_len);
#else
    (void)sendto(s->ep->sock, buf, (size_t)size, 0,
                 (struct sockaddr *)&s->peer, s->peer_len);
#endif
    return size; /* best effort: KCP timers recover losses */
}

static void udp_chunk_free(void *data)
{
    free(data);
}

/* Drain every complete KCP message into the receive queue.
 * Caller holds s->mutex. */
static void session_drain_recv(udp_session *s)
{
    for (;;) {
        int peek = ikcp_peeksize(s->kcp);
        udp_chunk *ch;
        int n;
        if (peek < 0)
            break;
        if (peek == 0) {
            /* Zero-length message (dial kick segment): consume and
             * discard so it cannot wedge the receive queue. */
            char scratch;
            if (ikcp_recv(s->kcp, &scratch, 1) < 0)
                break;
            continue;
        }
        ch = (udp_chunk *)malloc(sizeof *ch + (size_t)peek);
        if (ch == NULL)
            break; /* OOM: retry next tick */
        n = ikcp_recv(s->kcp, (char *)ch->data, peek);
        if (n <= 0) {
            free(ch);
            break;
        }
        ch->len = (size_t)n;
        iw_queue_push(s->recv_q,
                      iw_msg_new(0, ch, (size_t)n, udp_chunk_free));
    }
}

/* Caller holds s->mutex (or the session is not yet published). */
static void session_kcp_configure(udp_session *s)
{
    ikcp_setoutput(s->kcp, udp_kcp_output);
    ikcp_setmtu(s->kcp, (int)YGG_UDP_KCP_MTU);
    ikcp_nodelay(s->kcp, 1, 10, 2, 1); /* fast mode, low latency */
    ikcp_wndsize(s->kcp, 256, 256);
    s->kcp->nocwnd = 1; /* disable congestion-window limiting */
}

static udp_session *session_create(ygg_udp_endpoint *ep,
                                   const struct sockaddr_storage *peer,
                                   socklen_t peer_len, uint32_t conv)
{
    udp_session *s = (udp_session *)calloc(1, sizeof *s);
    if (s == NULL)
        return NULL;
    s->ep = ep;
    memcpy(&s->peer, peer, sizeof s->peer);
    s->peer_len = peer_len;
    s->mutex = iw_mutex_create();
    s->recv_q = iw_queue_create();
    s->conn.ops = &udp_conn_ops;
    s->conn.impl = s;
    s->kcp = ikcp_create(conv, s);
    if (s->mutex == NULL || s->recv_q == NULL || s->kcp == NULL) {
        if (s->kcp != NULL)
            ikcp_release(s->kcp);
        if (s->recv_q != NULL)
            iw_queue_destroy(s->recv_q);
        if (s->mutex != NULL)
            iw_mutex_destroy(s->mutex);
        free(s);
        return NULL;
    }
    session_kcp_configure(s);
    return s;
}

static void ep_release(ygg_udp_endpoint *ep);

/* Unlink + full teardown. Safe from udp_conn_destroy and from the
 * endpoint-close sweep (unaccepted sessions). */
static void session_destroy(udp_session *s)
{
    ygg_udp_endpoint *ep = s->ep;
    iw_msg *m;

    s->closed = 1;
    iw_queue_close(s->recv_q);

    iw_mutex_lock(ep->mutex);
    {
        udp_session **pp = &ep->sessions;
        while (*pp != NULL && *pp != s)
            pp = &(*pp)->next;
        if (*pp == s)
            *pp = s->next;
        s->next = NULL;
    }
    iw_mutex_unlock(ep->mutex);

    /* Wait out in-flight demux inputs (they hold inflight). */
    for (;;) {
        int refs;
        iw_mutex_lock(ep->mutex);
        refs = s->inflight;
        iw_mutex_unlock(ep->mutex);
        if (refs == 0)
            break;
        iw_sleep_ms(1);
    }

    iw_mutex_lock(s->mutex);
    s->dead = 1;
    if (s->kcp != NULL) {
        ikcp_release(s->kcp);
        s->kcp = NULL;
    }
    iw_mutex_unlock(s->mutex);

    while ((m = iw_queue_try_pop(s->recv_q)) != NULL)
        iw_msg_free(m);
    iw_queue_destroy(s->recv_q);
    if (s->cur != NULL)
        free(s->cur);
    iw_mutex_destroy(s->mutex);
    free(s);
    ep_release(ep);
}

static void ep_release(ygg_udp_endpoint *ep)
{
    int last;
    iw_mutex_lock(ep->mutex);
    ep->refs--;
    last = ep->refs == 0;
    iw_mutex_unlock(ep->mutex);
    if (!last)
        return;
    ep->stop = 1;
    if (ep->thread != NULL) {
        (void)iw_thread_join(ep->thread); /* join frees the wrapper */
        ep->thread = NULL;
    }
    udp_sock_close(ep->sock);
    iw_queue_destroy(ep->accept_q);
    iw_mutex_destroy(ep->mutex);
    free(ep);
}

/* -------------------------------------------------------- conn ops */

static int udp_conn_read(iw_conn *c, void *buf, size_t len)
{
    udp_session *s = (udp_session *)c->impl;
    if (len == 0)
        return 0;
    while (s->cur == NULL) {
        iw_msg *m;
        if (s->recv_timeout_ms == 0)
            m = iw_queue_pop(s->recv_q);
        else
            m = iw_queue_pop_timeout(s->recv_q, s->recv_timeout_ms);
        if (m == NULL)
            return s->closed ? 0 : -1;
        s->cur = (udp_chunk *)m->data;
        s->cur_off = 0;
        m->data = NULL; /* take ownership of the chunk */
        iw_msg_free(m);
    }
    {
        size_t avail = s->cur->len - s->cur_off;
        size_t n = len < avail ? len : avail;
        memcpy(buf, s->cur->data + s->cur_off, n);
        s->cur_off += n;
        if (s->cur_off >= s->cur->len) {
            free(s->cur);
            s->cur = NULL;
            s->cur_off = 0;
        }
        return (int)n;
    }
}

static int udp_conn_write(iw_conn *c, const void *buf, size_t len)
{
    udp_session *s = (udp_session *)c->impl;
    int r;
    if (len > 0x7FFFFFFFu)
        return -1;
    if (len == 0)
        return 0;
    iw_mutex_lock(s->mutex);
    if (s->dead || s->closed || s->kcp == NULL) {
        iw_mutex_unlock(s->mutex);
        return -1;
    }
    r = ikcp_send(s->kcp, (const char *)buf, (int)len);
    if (r >= 0)
        ikcp_update(s->kcp, udp_now32());
    iw_mutex_unlock(s->mutex);
    return r >= 0 ? (int)len : -1;
}

static void udp_conn_close(iw_conn *c)
{
    udp_session *s = (udp_session *)c->impl;
    s->closed = 1;
    iw_queue_close(s->recv_q); /* wakes a blocked reader with EOF */
}

static void udp_conn_destroy(iw_conn *c)
{
    session_destroy((udp_session *)c->impl);
}

static void udp_conn_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    udp_session *s = (udp_session *)c->impl;
    s->recv_timeout_ms = ms;
}

static const iw_conn_ops udp_conn_ops = {
    udp_conn_read,
    udp_conn_write,
    udp_conn_close,
    udp_conn_destroy,
    udp_conn_set_recv_timeout,
};

/* ------------------------------------------------------- demux core */

/* Caller holds ep->mutex. */
static udp_session *ep_find_locked(ygg_udp_endpoint *ep,
                                   const struct sockaddr_storage *peer,
                                   socklen_t peer_len)
{
    udp_session *s;
    for (s = ep->sessions; s != NULL; s = s->next) {
        if (s->peer_len == peer_len &&
            memcmp(&s->peer, peer, peer_len) == 0)
            return s;
    }
    return NULL;
}

static void handle_packet(ygg_udp_endpoint *ep, const uint8_t *buf,
                          size_t len,
                          const struct sockaddr_storage *from,
                          socklen_t from_len)
{
    ygg_udp_packet_kind kind = ygg_udp_classify(buf, len);
    udp_session *s = NULL;

    if (kind != YGG_UDP_PKT_KCP)
        return; /* STUN/PUNCH handling lands in stage 3; dropped here */

    iw_mutex_lock(ep->mutex);
    s = ep_find_locked(ep, from, from_len);
    if (s != NULL) {
        s->inflight++;
    } else if (ep->is_listener && !ep->listener_closed) {
        uint32_t conv;
        memcpy(&conv, buf, 4); /* peer-chosen conv, echoed back */
        s = session_create(ep, from, from_len, conv);
        if (s != NULL) {
            s->inflight = 1;
            s->next = ep->sessions;
            ep->sessions = s;
            ep->refs++;
            iw_queue_push(ep->accept_q,
                          iw_msg_new(0, s, sizeof *s, NULL));
        }
    }
    iw_mutex_unlock(ep->mutex);
    if (s == NULL)
        return;

    iw_mutex_lock(s->mutex);
    if (!s->dead && s->kcp != NULL) {
        if (ikcp_input(s->kcp, (const char *)buf, (int)len) >= 0) {
            s->seen_inbound = 1;
            session_drain_recv(s);
            ikcp_update(s->kcp, udp_now32());
            session_drain_recv(s);
        }
    }
    iw_mutex_unlock(s->mutex);

    iw_mutex_lock(ep->mutex);
    s->inflight--;
    iw_mutex_unlock(ep->mutex);
}

/* 10 ms tick under the endpoint mutex (lock order ep -> session). */
static void ep_tick(ygg_udp_endpoint *ep)
{
    udp_session *s;
    iw_mutex_lock(ep->mutex);
    for (s = ep->sessions; s != NULL; s = s->next) {
        iw_mutex_lock(s->mutex);
        if (!s->dead && s->kcp != NULL) {
            if (!ep->is_listener && !s->seen_inbound &&
                iw_now_ms() - s->last_kick_ms >= 250u) {
                /* Dial kick lost on the wire: re-emit the empty
                 * segment so the listener creates its side. Stops
                 * as soon as any inbound KCP arrives. */
                s->last_kick_ms = iw_now_ms();
                if (ikcp_send(s->kcp, "", 0) >= 0)
                    ikcp_update(s->kcp, udp_now32());
            }
            ikcp_update(s->kcp, udp_now32());
            session_drain_recv(s);
        }
        iw_mutex_unlock(s->mutex);
    }
    iw_mutex_unlock(ep->mutex);
}

static void *ep_thread(void *arg)
{
    ygg_udp_endpoint *ep = (ygg_udp_endpoint *)arg;
    uint8_t buf[YGG_UDP_MAX_DATAGRAM];
    while (!ep->stop) {
        fd_set rf;
        struct timeval tv;
        int sel;
        FD_ZERO(&rf);
        FD_SET(ep->sock, &rf);
        tv.tv_sec = 0;
        tv.tv_usec = 10000; /* 10 ms: matches KCP nodelay interval */
#ifdef _WIN32
        sel = select(0, &rf, NULL, NULL, &tv);
#else
        sel = select((int)ep->sock + 1, &rf, NULL, NULL, &tv);
#endif
        if (sel > 0) {
            struct sockaddr_storage from;
            socklen_t flen = (socklen_t)sizeof from;
            int n;
            memset(&from, 0, sizeof from);
#ifdef _WIN32
            {
                int ilen = (int)sizeof from;
                n = recvfrom(ep->sock, (char *)buf, (int)sizeof buf, 0,
                             (struct sockaddr *)&from, &ilen);
                flen = (socklen_t)ilen;
            }
#else
            n = (int)recvfrom(ep->sock, buf, sizeof buf, 0,
                              (struct sockaddr *)&from, &flen);
#endif
            if (n >= 4)
                handle_packet(ep, buf, (size_t)n, &from, flen);
        }
        ep_tick(ep);
    }
    return NULL;
}

/* ----------------------------------------------------- endpoint api */

static ygg_udp_endpoint *endpoint_create(ygg_stun_sock_t sock, int family,
                                         int is_listener, int initial_refs)
{
    ygg_udp_endpoint *ep =
        (ygg_udp_endpoint *)calloc(1, sizeof *ep);
    if (ep == NULL)
        return NULL;
    ep->sock = sock;
    ep->family = family;
    ep->is_listener = is_listener;
    ep->refs = initial_refs;
    ep->mutex = iw_mutex_create();
    ep->accept_q = iw_queue_create();
    if (ep->mutex == NULL || ep->accept_q == NULL) {
        if (ep->accept_q != NULL)
            iw_queue_destroy(ep->accept_q);
        if (ep->mutex != NULL)
            iw_mutex_destroy(ep->mutex);
        free(ep);
        return NULL;
    }
    return ep;
}

static int endpoint_start_thread(ygg_udp_endpoint *ep)
{
    ep->thread = iw_thread_create(ep_thread, ep);
    return ep->thread != NULL ? 0 : -1;
}

static void set_err(char *err, size_t errcap, const char *msg)
{
    if (err != NULL && errcap > 0)
        (void)snprintf(err, errcap, "%s", msg);
}

static int listen_common(int family, const struct sockaddr *addr,
                         socklen_t addr_len, uint16_t port,
                         ygg_udp_endpoint **out, char *err, size_t errcap)
{
    ygg_stun_sock_t sock;
    ygg_udp_endpoint *ep;
    struct sockaddr_storage bound;
    socklen_t blen = (socklen_t)sizeof bound;

#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        set_err(err, errcap, "socket: WSAStartup failed");
        return -1;
    }
#endif
    sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == YGG_STUN_INVALID_SOCKET) {
        set_err(err, errcap, "socket: failed");
        return -1;
    }
    if (bind(sock, addr, addr_len) != 0) {
        udp_sock_close(sock);
        set_err(err, errcap, "bind: failed");
        return -1;
    }
    memset(&bound, 0, sizeof bound);
    if (getsockname(sock, (struct sockaddr *)&bound, &blen) == 0) {
        if (bound.ss_family == AF_INET)
            port = ntohs(((struct sockaddr_in *)&bound)->sin_port);
        else if (bound.ss_family == AF_INET6)
            port = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
    }
    ep = endpoint_create(sock, family, 1, 1); /* +1: listener handle */
    if (ep == NULL || endpoint_start_thread(ep) != 0) {
        if (ep != NULL) {
            ep->stop = 1;
            iw_queue_destroy(ep->accept_q);
            iw_mutex_destroy(ep->mutex);
            free(ep);
        }
        udp_sock_close(sock);
        set_err(err, errcap, "thread: failed");
        return -1;
    }
    ep->bound_port = port;
    *out = ep;
    return 0;
}

int ygg_udp_listen4(uint32_t ipv4_host_order, uint16_t port,
                    ygg_udp_endpoint **out, char *err, size_t errcap)
{
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(ipv4_host_order);
    sin.sin_port = htons(port);
    return listen_common(AF_INET, (struct sockaddr *)&sin,
                         (socklen_t)sizeof sin, port, out, err, errcap);
}

int ygg_udp_listen6(const uint8_t addr16[16], uint32_t scope_id,
                    uint16_t port, ygg_udp_endpoint **out, char *err,
                    size_t errcap)
{
    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof sin6);
    sin6.sin6_family = AF_INET6;
    memcpy(&sin6.sin6_addr, addr16, 16);
    sin6.sin6_scope_id = scope_id;
    sin6.sin6_port = htons(port);
    return listen_common(AF_INET6, (struct sockaddr *)&sin6,
                         (socklen_t)sizeof sin6, port, out, err, errcap);
}

int ygg_udp_accept(ygg_udp_endpoint *ep, iw_conn **out,
                   uint64_t timeout_ms)
{
    iw_msg *m = iw_queue_pop_timeout(ep->accept_q, timeout_ms);
    if (m == NULL)
        return iw_queue_is_closed(ep->accept_q) ? -1 : 0;
    *out = &((udp_session *)m->data)->conn;
    m->data = NULL; /* session ownership passes to the conn user */
    iw_msg_free(m);
    return 1;
}

uint16_t ygg_udp_listen_port(const ygg_udp_endpoint *ep)
{
    return ep != NULL ? ep->bound_port : 0;
}

void ygg_udp_endpoint_close(ygg_udp_endpoint *ep)
{
    iw_msg *m;
    if (ep == NULL)
        return;
    iw_mutex_lock(ep->mutex);
    if (ep->listener_closed) {
        iw_mutex_unlock(ep->mutex);
        return;
    }
    ep->listener_closed = 1;
    iw_mutex_unlock(ep->mutex);
    iw_queue_close(ep->accept_q); /* accepts fail; queued items stay */
    while ((m = iw_queue_pop(ep->accept_q)) != NULL) {
        udp_session *s = (udp_session *)m->data;
        m->data = NULL;
        iw_msg_free(m);
        session_destroy(s); /* also releases the session's ep ref */
    }
    ep_release(ep); /* the listener handle ref */
}

static int dial_common(int family, const struct sockaddr *bind_addr,
                       socklen_t bind_len,
                       const struct sockaddr_storage *peer,
                       socklen_t peer_len, iw_conn **out, char *err,
                       size_t errcap)
{
    ygg_stun_sock_t sock;
    ygg_udp_endpoint *ep;
    udp_session *s;

#ifdef _WIN32
    if (iw_tcp_init() != 0) {
        set_err(err, errcap, "socket: WSAStartup failed");
        return -1;
    }
#endif
    sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == YGG_STUN_INVALID_SOCKET) {
        set_err(err, errcap, "socket: failed");
        return -1;
    }
    if (bind(sock, bind_addr, bind_len) != 0) {
        udp_sock_close(sock);
        set_err(err, errcap, "bind: failed");
        return -1;
    }
    ep = endpoint_create(sock, family, 0, 0);
    if (ep == NULL) {
        udp_sock_close(sock);
        set_err(err, errcap, "out of memory");
        return -1;
    }
    s = session_create(ep, peer, peer_len, udp_random_conv());
    if (s == NULL) {
        iw_queue_destroy(ep->accept_q);
        iw_mutex_destroy(ep->mutex);
        free(ep);
        udp_sock_close(sock);
        set_err(err, errcap, "out of memory");
        return -1;
    }
    /* Publish the session (and its endpoint ref) before the demux
     * thread starts seeing traffic. */
    iw_mutex_lock(ep->mutex);
    s->next = ep->sessions;
    ep->sessions = s;
    ep->refs++;
    iw_mutex_unlock(ep->mutex);
    if (endpoint_start_thread(ep) != 0) {
        session_destroy(s); /* releases the session ref -> teardown */
        set_err(err, errcap, "thread: failed");
        return -1;
    }
    /* Opening kick: one zero-length segment so the listener creates
     * its session immediately (the peer handshake bytes follow it in
     * the same stream). Tick re-kicks until the first inbound. */
    iw_mutex_lock(s->mutex);
    s->last_kick_ms = iw_now_ms();
    if (ikcp_send(s->kcp, "", 0) >= 0)
        ikcp_update(s->kcp, udp_now32());
    iw_mutex_unlock(s->mutex);
    *out = &s->conn;
    return 0;
}

int ygg_udp_dial4(uint32_t ipv4_host_order, uint16_t port, iw_conn **out,
                  char *err, size_t errcap)
{
    struct sockaddr_in local, rem;
    struct sockaddr_storage peer;
    memset(&local, 0, sizeof local);
    local.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    memset(&peer, 0, sizeof peer);
    memset(&rem, 0, sizeof rem);
    rem.sin_family = AF_INET;
    rem.sin_addr.s_addr = htonl(ipv4_host_order);
    rem.sin_port = htons(port);
    memcpy(&peer, &rem, sizeof rem);
    return dial_common(AF_INET, (struct sockaddr *)&local,
                       (socklen_t)sizeof local, &peer,
                       (socklen_t)sizeof rem, out, err, errcap);
}

int ygg_udp_dial6(const uint8_t addr16[16], uint32_t scope_id,
                  uint16_t port, iw_conn **out, char *err,
                  size_t errcap)
{
    struct sockaddr_in6 local, rem;
    struct sockaddr_storage peer;
    memset(&local, 0, sizeof local);
    local.sin6_family = AF_INET6;
    local.sin6_addr = in6addr_any;
    memset(&peer, 0, sizeof peer);
    memset(&rem, 0, sizeof rem);
    rem.sin6_family = AF_INET6;
    memcpy(&rem.sin6_addr, addr16, 16);
    rem.sin6_scope_id = scope_id;
    rem.sin6_port = htons(port);
    memcpy(&peer, &rem, sizeof rem);
    return dial_common(AF_INET6, (struct sockaddr *)&local,
                       (socklen_t)sizeof local, &peer,
                       (socklen_t)sizeof rem, out, err, errcap);
}

int ygg_udp_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port)
{
    udp_session *s;
    if (c == NULL || c->ops != &udp_conn_ops)
        return -1;
    s = (udp_session *)c->impl;
    memset(addr16, 0, 16);
    *scope_id = 0;
    if (s->peer.ss_family == AF_INET) {
        const struct sockaddr_in *sin =
            (const struct sockaddr_in *)&s->peer;
        *is_v6 = 0;
        memcpy(addr16, &sin->sin_addr, 4);
        *port = ntohs(sin->sin_port);
        return 0;
    }
    if (s->peer.ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 =
            (const struct sockaddr_in6 *)&s->peer;
        *is_v6 = 1;
        memcpy(addr16, &sin6->sin6_addr, 16);
        *scope_id = sin6->sin6_scope_id;
        *port = ntohs(sin6->sin6_port);
        return 0;
    }
    return -1;
}

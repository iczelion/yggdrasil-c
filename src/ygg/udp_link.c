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
#define _DEFAULT_SOURCE 1
#endif
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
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
    int is_dialer;         /* dial/dial_on_endpoint session: the
                            empty-segment kick applies (also on
                            listener endpoints used for punching) */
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
    /* Stage 3: single active punch state + pending STUN query.
     * Both guarded by mutex; the demux thread writes, the API
     * caller polls (5 ms slices). */
    struct {
        int active;
        int role; /* 1 = offer side (listen), 2 = connect side */
        uint8_t token[YGG_PUNCH_TOKEN_LEN];
        int established;
        int saw_ack;
        int saw_req;
        struct sockaddr_storage peer;
        socklen_t peer_len;
        int have_peer;
        uint64_t last_keepalive_ms;
    } punch;
    struct {
        int active;
        uint8_t txn[12];
        int done;
        int ok;
        uint32_t ipv4; /* host order */
        uint16_t port; /* host order */
    } stun;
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
        iw_conn_add_rx(c, (uint64_t)n);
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
    if (r >= 0)
        iw_conn_add_tx(c, (uint64_t)len);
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

/* --------------------------------------------------- stage 3 pieces */

#define YGG_PUNCH_PKT_LEN 24u
#define YGG_PUNCH_TYPE_REQ 1u
#define YGG_PUNCH_TYPE_ACK 2u
#define YGG_PUNCH_TYPE_KEEPALIVE 3u

static void ep_sendto(ygg_udp_endpoint *ep, const uint8_t *buf, size_t len,
                      const struct sockaddr_storage *to, socklen_t to_len)
{
#ifdef _WIN32
    (void)sendto(ep->sock, (const char *)buf, (int)len, 0,
                 (struct sockaddr *)to, (int)to_len);
#else
    (void)sendto(ep->sock, buf, len, 0, (struct sockaddr *)to, to_len);
#endif
}

/* Punch datagram: magic(4) type(1) flags(1) token(16) reserved(2).
 * flags bit0: sender is the punch initiator (connect side). */
static void build_punch_packet(uint8_t out[YGG_PUNCH_PKT_LEN], uint8_t type,
                               int sender_is_initiator,
                               const uint8_t token[YGG_PUNCH_TOKEN_LEN])
{
    memset(out, 0, YGG_PUNCH_PKT_LEN);
    memcpy(out, YGG_PUNCH_MAGIC, 4);
    out[4] = type;
    out[5] = sender_is_initiator ? 1u : 0u;
    memcpy(out + 6, token, YGG_PUNCH_TOKEN_LEN);
}

static void handle_stun_packet(ygg_udp_endpoint *ep, const uint8_t *buf,
                               size_t len)
{
    uint8_t txn[12];
    uint32_t ipv4 = 0;
    uint16_t port = 0;
    int pr;

    iw_mutex_lock(ep->mutex);
    if (!ep->stun.active || ep->stun.done) {
        iw_mutex_unlock(ep->mutex);
        return;
    }
    memcpy(txn, ep->stun.txn, sizeof txn);
    iw_mutex_unlock(ep->mutex);

    pr = ygg_stun_parse_binding_response(buf, len, txn, &ipv4, &port);
    if (pr == -1)
        return; /* stray/mismatched STUN: keep waiting */

    iw_mutex_lock(ep->mutex);
    if (ep->stun.active && !ep->stun.done &&
        memcmp(ep->stun.txn, txn, sizeof txn) == 0) {
        ep->stun.done = 1;
        ep->stun.ok = (pr == 0);
        if (pr == 0) {
            ep->stun.ipv4 = ipv4;
            ep->stun.port = port;
        }
    }
    iw_mutex_unlock(ep->mutex);
}

static void handle_punch_packet(ygg_udp_endpoint *ep, const uint8_t *buf,
                                size_t len,
                                const struct sockaddr_storage *from,
                                socklen_t from_len)
{
    uint8_t type;
    int send_ack = 0;
    int send_req = 0;
    int is_initiator;

    if (len < YGG_PUNCH_PKT_LEN)
        return;
    type = buf[4];
    if (type != YGG_PUNCH_TYPE_REQ && type != YGG_PUNCH_TYPE_ACK)
        return; /* keepalives and unknowns need no reaction */

    iw_mutex_lock(ep->mutex);
    if (!ep->punch.active ||
        memcmp(ep->punch.token, buf + 6, YGG_PUNCH_TOKEN_LEN) != 0) {
        iw_mutex_unlock(ep->mutex);
        return; /* not our punch session: drop */
    }
    memcpy(&ep->punch.peer, from, sizeof ep->punch.peer);
    ep->punch.peer_len = from_len;
    ep->punch.have_peer = 1;
    if (!ep->punch.established) {
        ep->punch.established = 1;
        ep->punch.last_keepalive_ms = iw_now_ms();
    }
    is_initiator = (ep->punch.role == 2);
    if (type == YGG_PUNCH_TYPE_REQ) {
        ep->punch.saw_req = 1;
        send_ack = 1; /* the other side learns our mapping exists */
        if (!is_initiator)
            send_req = 1; /* offer side probes back to open the
                           * initiator's NAT for our socket */
    } else {
        ep->punch.saw_ack = 1;
    }
    iw_mutex_unlock(ep->mutex);

    {
        uint8_t pkt[YGG_PUNCH_PKT_LEN];
        /* token bytes echo the inbound packet's own token field */
        if (send_ack) {
            build_punch_packet(pkt, YGG_PUNCH_TYPE_ACK, is_initiator,
                               buf + 6);
            ep_sendto(ep, pkt, sizeof pkt, from, from_len);
        }
        if (send_req) {
            build_punch_packet(pkt, YGG_PUNCH_TYPE_REQ, is_initiator,
                               buf + 6);
            ep_sendto(ep, pkt, sizeof pkt, from, from_len);
        }
    }
}

static void handle_packet(ygg_udp_endpoint *ep, const uint8_t *buf,
                          size_t len,
                          const struct sockaddr_storage *from,
                          socklen_t from_len)
{
    ygg_udp_packet_kind kind = ygg_udp_classify(buf, len);
    udp_session *s = NULL;

    if (kind == YGG_UDP_PKT_STUN) {
        handle_stun_packet(ep, buf, len);
        return;
    }
    if (kind == YGG_UDP_PKT_PUNCH) {
        handle_punch_packet(ep, buf, len, from, from_len);
        return;
    }
    if (kind != YGG_UDP_PKT_KCP)
        return;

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
    /* NAT keepalive for a punched peer: one outbound datagram every
     * YGG_PUNCH_KEEPALIVE_MS keeps the mapping (and with it the
     * inbound path) alive while the KCP stream is idle. The peer
     * classifies it as punch/keepalive and ignores it. */
    if (ep->punch.active && ep->punch.established && ep->punch.have_peer &&
        iw_now_ms() - ep->punch.last_keepalive_ms >=
            (uint64_t)YGG_PUNCH_KEEPALIVE_MS) {
        uint8_t pkt[YGG_PUNCH_PKT_LEN];
        ep->punch.last_keepalive_ms = iw_now_ms();
        build_punch_packet(pkt, YGG_PUNCH_TYPE_KEEPALIVE,
                           ep->punch.role == 2, ep->punch.token);
        ep_sendto(ep, pkt, sizeof pkt, &ep->punch.peer, ep->punch.peer_len);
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
    s->is_dialer = 1;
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

/* ------------------------------------------------- stage 3: API */

static void set_err_fmt(char *err, size_t errcap, const char *fmt, ...)
{
    va_list ap;
    if (err == NULL || errcap == 0)
        return;
    va_start(ap, fmt);
    (void)vsnprintf(err, errcap, fmt, ap);
    va_end(ap);
}

static int ep_bound_addr(ygg_udp_endpoint *ep, struct sockaddr_storage *out,
                         socklen_t *len_out)
{
    socklen_t len = (socklen_t)sizeof *out;
    memset(out, 0, sizeof *out);
    if (getsockname(ep->sock, (struct sockaddr *)out, &len) != 0)
        return -1;
    *len_out = len;
    return 0;
}

static int storage_to_addr16(const struct sockaddr_storage *ss, int *is_v6,
                             uint8_t addr16[16], uint32_t *scope_id,
                             uint16_t *port)
{
    memset(addr16, 0, 16);
    *scope_id = 0;
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        *is_v6 = 0;
        memcpy(addr16, &sin->sin_addr, 4);
        *port = ntohs(sin->sin_port);
        return 0;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        *is_v6 = 1;
        memcpy(addr16, &sin6->sin6_addr, 16);
        *scope_id = sin6->sin6_scope_id;
        *port = ntohs(sin6->sin6_port);
        return 0;
    }
    return -1;
}

int ygg_udp_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                             uint32_t *scope_id, uint16_t *port)
{
    udp_session *s;
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    if (c == NULL || c->ops != &udp_conn_ops)
        return -1;
    s = (udp_session *)c->impl;
    if (ep_bound_addr(s->ep, &ss, &slen) != 0)
        return -1;
    return storage_to_addr16(&ss, is_v6, addr16, scope_id, port);
}

static int addr16_to_storage(int family, int is_v6,
                             const uint8_t addr16[16], uint32_t scope_id,
                             uint16_t port, struct sockaddr_storage *out,
                             socklen_t *len_out)
{
    memset(out, 0, sizeof *out);
    if (family == AF_INET && !is_v6) {
        struct sockaddr_in *sin = (struct sockaddr_in *)out;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, addr16, 4);
        sin->sin_port = htons(port);
        *len_out = (socklen_t)sizeof *sin;
        return 0;
    }
    if (family == AF_INET6 && is_v6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)out;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, addr16, 16);
        sin6->sin6_scope_id = scope_id;
        sin6->sin6_port = htons(port);
        *len_out = (socklen_t)sizeof *sin6;
        return 0;
    }
    return -1;
}

/* Teardown for a session that was never published (no endpoint ref
 * taken yet, unlike session_destroy). */
static void session_free_unpublished(udp_session *s)
{
    if (s->kcp != NULL)
        ikcp_release(s->kcp);
    if (s->recv_q != NULL)
        iw_queue_destroy(s->recv_q);
    if (s->mutex != NULL)
        iw_mutex_destroy(s->mutex);
    free(s);
}

int ygg_udp_endpoint_addr(const ygg_udp_endpoint *ep, int *is_v6,
                          uint8_t addr16[16], uint32_t *scope_id,
                          uint16_t *port)
{
    struct sockaddr_storage ss;
    socklen_t len;
    if (ep == NULL)
        return -1;
    if (ep_bound_addr((ygg_udp_endpoint *)ep, &ss, &len) != 0)
        return -1;
    return storage_to_addr16(&ss, is_v6, addr16, scope_id, port);
}

/* ---- offer codec: "yggp1-" + hex(payload || CRC-16 BE) ---- */

#define PUNCH_OFFER_VERSION 1u
#define PUNCH_OFFER_PAYLOAD_LEN 97u
#define PUNCH_OFFER_HEX_LEN (2u * PUNCH_OFFER_PAYLOAD_LEN)

static uint16_t punch_crc16(const uint8_t *p, size_t n)
{
    uint16_t crc = 0xFFFFu;
    size_t i;
    int b;
    for (i = 0; i < n; i++) {
        crc = (uint16_t)(crc ^ ((uint16_t)p[i] << 8));
        for (b = 0; b < 8; b++)
            crc = (crc & 0x8000u) ? (uint16_t)((crc << 1) ^ 0x1021u)
                                  : (uint16_t)(crc << 1);
    }
    return crc;
}

static void wr16be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint16_t rd16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void wr32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t rd32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int punch_hex_val(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int ygg_punch_offer_encode(const ygg_punch_offer *offer, char *out,
                           size_t cap)
{
    static const char digits[] = "0123456789abcdef";
    uint8_t p[PUNCH_OFFER_PAYLOAD_LEN];
    uint16_t crc;
    size_t i;

    if (offer == NULL || out == NULL)
        return -1;
    if (cap < 6u + PUNCH_OFFER_HEX_LEN + 1u)
        return -1;
    memset(p, 0, sizeof p);
    p[0] = PUNCH_OFFER_VERSION;
    p[1] = (uint8_t)((offer->has_local ? 1u : 0u) |
                     (offer->ext_is_v6 ? 2u : 0u) |
                     (offer->local_is_v6 ? 4u : 0u));
    p[2] = 32; /* public key length */
    memcpy(p + 3, offer->pubkey, 32);
    memcpy(p + 35, offer->token, YGG_PUNCH_TOKEN_LEN);
    memcpy(p + 51, offer->ext_addr, 16);
    wr16be(p + 67, offer->ext_port);
    wr32be(p + 69, offer->ext_scope);
    memcpy(p + 73, offer->local_addr, 16);
    wr16be(p + 89, offer->local_port);
    wr32be(p + 91, offer->local_scope);
    crc = punch_crc16(p, PUNCH_OFFER_PAYLOAD_LEN - 2u);
    wr16be(p + PUNCH_OFFER_PAYLOAD_LEN - 2u, crc);

    memcpy(out, "yggp1-", 6);
    for (i = 0; i < PUNCH_OFFER_PAYLOAD_LEN; i++) {
        out[6 + 2 * i] = digits[(p[i] >> 4) & 15];
        out[6 + 2 * i + 1] = digits[p[i] & 15];
    }
    out[6 + PUNCH_OFFER_HEX_LEN] = '\0';
    return 0;
}

int ygg_punch_offer_decode(const char *text, ygg_punch_offer *offer)
{
    uint8_t p[PUNCH_OFFER_PAYLOAD_LEN];
    char buf[512];
    const char *hexp;
    size_t n, hl, i;

    if (text == NULL || offer == NULL)
        return -1;
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n')
        text++;
    n = strlen(text);
    while (n > 0 && (text[n - 1] == ' ' || text[n - 1] == '\t' ||
                     text[n - 1] == '\r' || text[n - 1] == '\n'))
        n--;
    if (n == 0 || n >= sizeof buf)
        return -1;
    memcpy(buf, text, n);
    buf[n] = '\0';

    hexp = buf;
    hl = n;
    if (n > 6) {
        const char *prefix = "yggp1-";
        int match = 1;
        size_t k;
        for (k = 0; k < 6; k++) {
            if (tolower((unsigned char)buf[k]) != prefix[k]) {
                match = 0;
                break;
            }
        }
        if (match) {
            hexp = buf + 6;
            hl = n - 6;
        }
    }
    if (hl != PUNCH_OFFER_HEX_LEN)
        return -1;
    for (i = 0; i < PUNCH_OFFER_PAYLOAD_LEN; i++) {
        int hi = punch_hex_val(hexp[2 * i]);
        int lo = punch_hex_val(hexp[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        p[i] = (uint8_t)((hi << 4) | lo);
    }
    if (p[0] != PUNCH_OFFER_VERSION || p[2] != 32)
        return -1;
    if (punch_crc16(p, PUNCH_OFFER_PAYLOAD_LEN - 2u) !=
        rd16be(p + PUNCH_OFFER_PAYLOAD_LEN - 2u))
        return -1;

    memset(offer, 0, sizeof *offer);
    offer->has_local = (p[1] & 1u) != 0;
    offer->ext_is_v6 = (p[1] & 2u) != 0;
    offer->local_is_v6 = (p[1] & 4u) != 0;
    memcpy(offer->pubkey, p + 3, 32);
    memcpy(offer->token, p + 35, YGG_PUNCH_TOKEN_LEN);
    memcpy(offer->ext_addr, p + 51, 16);
    offer->ext_port = rd16be(p + 67);
    offer->ext_scope = rd32be(p + 69);
    memcpy(offer->local_addr, p + 73, 16);
    offer->local_port = rd16be(p + 89);
    offer->local_scope = rd32be(p + 91);
    return 0;
}

static int addr_is_specific(int is_v6, const uint8_t addr16[16])
{
    size_t i, n = is_v6 ? 16u : 4u;
    for (i = 0; i < n; i++) {
        if (addr16[i] != 0)
            return 1;
    }
    return 0;
}

/* ---- endpoint STUN / punch operations ---- */

int ygg_udp_stun_discover(ygg_udp_endpoint *ep, const char *host,
                          uint16_t port, uint32_t timeout_ms,
                          uint32_t *ipv4_out, uint16_t *port_out,
                          char *err, size_t errcap)
{
    char port_text[8];
    struct addrinfo hints;
    struct addrinfo *res = NULL, *ai = NULL;
    uint8_t txn[12];
    uint8_t req[YGG_STUN_REQUEST_LEN];
    uint64_t deadline, last_send = 0;
    uint32_t rip = 0;
    uint16_t rport = 0;
    int have_result = 0;
    int k;

    if (ep == NULL || host == NULL || host[0] == '\0') {
        set_err(err, errcap, "stun: missing endpoint or server");
        return -1;
    }
    if (timeout_ms == 0)
        timeout_ms = 3000;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = ep->family;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    (void)snprintf(port_text, sizeof port_text, "%u", (unsigned)port);
    if (getaddrinfo(host, port_text, &hints, &res) != 0) {
        set_err_fmt(err, errcap, "stun: cannot resolve %s", host);
        return -1;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        if (ai->ai_family == ep->family)
            break;
    }
    if (ai == NULL) {
        freeaddrinfo(res);
        set_err_fmt(err, errcap, "stun: no usable address for %s", host);
        return -1;
    }

    for (k = 0; k < 3; k++) {
        uint32_t r = udp_rand32();
        wr32be(txn + 4 * k, r);
    }
    ygg_stun_build_binding_request(req, txn);

    iw_mutex_lock(ep->mutex);
    if (ep->stun.active) {
        iw_mutex_unlock(ep->mutex);
        freeaddrinfo(res);
        set_err(err, errcap, "stun: query already in progress");
        return -1;
    }
    ep->stun.active = 1;
    memcpy(ep->stun.txn, txn, sizeof txn);
    ep->stun.done = 0;
    ep->stun.ok = 0;
    ep->stun.ipv4 = 0;
    ep->stun.port = 0;
    iw_mutex_unlock(ep->mutex);

    deadline = iw_now_ms() + timeout_ms;
    for (;;) {
        uint64_t now = iw_now_ms();
        int done, ok;
        if (now >= deadline)
            break;
        if (last_send == 0 || now - last_send >= 700u) {
#ifdef _WIN32
            (void)sendto(ep->sock, (const char *)req, (int)sizeof req, 0,
                         ai->ai_addr, (int)ai->ai_addrlen);
#else
            (void)sendto(ep->sock, req, sizeof req, 0, ai->ai_addr,
                         ai->ai_addrlen);
#endif
            last_send = now;
        }
        iw_sleep_ms(5);
        if (ep->stop)
            break;
        iw_mutex_lock(ep->mutex);
        done = ep->stun.done;
        ok = ep->stun.ok;
        if (ok) {
            rip = ep->stun.ipv4;
            rport = ep->stun.port;
        }
        iw_mutex_unlock(ep->mutex);
        if (done) {
            have_result = ok;
            break;
        }
    }

    iw_mutex_lock(ep->mutex);
    ep->stun.active = 0;
    ep->stun.done = 0;
    iw_mutex_unlock(ep->mutex);
    freeaddrinfo(res);

    if (!have_result) {
        if (ep->stop)
            set_err(err, errcap, "stun: endpoint closed");
        else
            set_err_fmt(err, errcap, "stun: no response from %s:%u", host,
                        (unsigned)port);
        return -1;
    }
    if (ipv4_out != NULL)
        *ipv4_out = rip;
    if (port_out != NULL)
        *port_out = rport;
    return 0;
}

int ygg_udp_punch_make_offer(ygg_udp_endpoint *ep,
                             const uint8_t pubkey[32],
                             const char *stun_hostport, char *offer_out,
                             size_t offer_cap, char *err, size_t errcap)
{
    ygg_punch_offer o;
    struct sockaddr_storage bound_ss;
    socklen_t bound_len;
    uint8_t token[YGG_PUNCH_TOKEN_LEN];
    int i;

    if (ep == NULL || pubkey == NULL || offer_out == NULL) {
        set_err(err, errcap, "punch: bad argument");
        return -1;
    }
    memset(&o, 0, sizeof o);
    memcpy(o.pubkey, pubkey, 32);

    if (ep_bound_addr(ep, &bound_ss, &bound_len) != 0 ||
        storage_to_addr16(&bound_ss, &o.local_is_v6, o.local_addr,
                          &o.local_scope, &o.local_port) != 0) {
        set_err(err, errcap, "punch: getsockname failed");
        return -1;
    }
    o.has_local = addr_is_specific(o.local_is_v6, o.local_addr);

    /* External candidate defaults to the bound address; STUN over
     * this very socket replaces it with the reflexive mapping. */
    o.ext_is_v6 = o.local_is_v6;
    memcpy(o.ext_addr, o.local_addr, 16);
    o.ext_scope = o.local_scope;
    o.ext_port = o.local_port;

    if (stun_hostport != NULL && stun_hostport[0] != '\0') {
        ygg_stun_server srv;
        uint32_t ip = 0;
        uint16_t prt = 0;
        uint32_t net;
        if (ygg_stun_parse_server_spec(stun_hostport, &srv) != 0) {
            set_err_fmt(err, errcap, "stun: bad server \"%s\"",
                        stun_hostport);
            return -1;
        }
        if (ep->family != AF_INET) {
            set_err(err, errcap,
                    "stun: endpoint is not IPv4 (advertise the bound "
                    "address instead)");
            return -1;
        }
        if (ygg_udp_stun_discover(ep, srv.host, srv.port, 3000, &ip, &prt,
                                  err, errcap) != 0)
            return -1;
        net = htonl(ip);
        memset(o.ext_addr, 0, 16);
        memcpy(o.ext_addr, &net, 4);
        o.ext_is_v6 = 0;
        o.ext_scope = 0;
        o.ext_port = prt;
    }

    for (i = 0; i < 4; i++) {
        uint32_t r = udp_rand32();
        wr32be(token + 4 * i, r);
    }
    memcpy(o.token, token, sizeof token);

    iw_mutex_lock(ep->mutex);
    ep->punch.active = 1;
    ep->punch.role = 1;
    memcpy(ep->punch.token, token, sizeof token);
    ep->punch.established = 0;
    ep->punch.saw_ack = 0;
    ep->punch.saw_req = 0;
    ep->punch.have_peer = 0;
    ep->punch.peer_len = 0;
    ep->punch.last_keepalive_ms = 0;
    iw_mutex_unlock(ep->mutex);

    if (ygg_punch_offer_encode(&o, offer_out, offer_cap) != 0) {
        iw_mutex_lock(ep->mutex);
        ep->punch.active = 0;
        iw_mutex_unlock(ep->mutex);
        set_err(err, errcap, "punch: offer buffer too small");
        return -1;
    }
    return 0;
}

int ygg_udp_punch_connect(ygg_udp_endpoint *ep, const char *offer,
                          uint32_t timeout_ms, int *is_v6_out,
                          uint8_t addr16[16], uint32_t *scope_out,
                          uint16_t *port_out, char *err, size_t errcap)
{
    ygg_punch_offer o;
    struct sockaddr_storage cands[2];
    socklen_t cand_len[2];
    struct sockaddr_storage peer_ss;
    int ncand = 0;
    int success = 0;
    int have_peer = 0;
    uint64_t deadline, next_send = 0;

    if (ep == NULL || offer == NULL) {
        set_err(err, errcap, "punch: bad argument");
        return -1;
    }
    if (ygg_punch_offer_decode(offer, &o) != 0) {
        set_err(err, errcap, "punch: invalid offer string");
        return -1;
    }
    if (timeout_ms == 0)
        timeout_ms = YGG_PUNCH_DEFAULT_TIMEOUT_MS;

    if (addr16_to_storage(ep->family, o.ext_is_v6, o.ext_addr, o.ext_scope,
                          o.ext_port, &cands[ncand], &cand_len[ncand]) != 0) {
        set_err(err, errcap,
                "punch: offer family does not match endpoint");
        return -1;
    }
    ncand++;
    if (o.has_local) {
        struct sockaddr_storage local_ss;
        socklen_t local_len;
        if (addr16_to_storage(ep->family, o.local_is_v6, o.local_addr,
                              o.local_scope, o.local_port, &local_ss,
                              &local_len) == 0 &&
            memcmp(&local_ss, &cands[0], local_len) != 0) {
            cands[ncand] = local_ss;
            cand_len[ncand] = local_len;
            ncand++;
        }
    }

    iw_mutex_lock(ep->mutex);
    ep->punch.active = 1;
    ep->punch.role = 2;
    memcpy(ep->punch.token, o.token, YGG_PUNCH_TOKEN_LEN);
    ep->punch.established = 0;
    ep->punch.saw_ack = 0;
    ep->punch.saw_req = 0;
    ep->punch.have_peer = 0;
    ep->punch.peer_len = 0;
    ep->punch.last_keepalive_ms = 0;
    iw_mutex_unlock(ep->mutex);

    deadline = iw_now_ms() + timeout_ms;
    for (;;) {
        uint64_t now = iw_now_ms();
        int ok;
        if (ep->stop)
            break;
        if (now >= next_send) {
            uint8_t pkt[YGG_PUNCH_PKT_LEN];
            int k;
            build_punch_packet(pkt, YGG_PUNCH_TYPE_REQ, 1, o.token);
            for (k = 0; k < ncand; k++)
                ep_sendto(ep, pkt, sizeof pkt, &cands[k], cand_len[k]);
            next_send = now + YGG_PUNCH_REQ_INTERVAL_MS;
        }
        iw_mutex_lock(ep->mutex);
        ok = ep->punch.saw_ack || ep->punch.saw_req;
        iw_mutex_unlock(ep->mutex);
        if (ok) {
            success = 1;
            break;
        }
        if (now >= deadline)
            break;
        iw_sleep_ms(5);
    }

    if (!success) {
        iw_mutex_lock(ep->mutex);
        ep->punch.active = 0;
        ep->punch.established = 0;
        iw_mutex_unlock(ep->mutex);
        if (ep->stop)
            set_err(err, errcap, "punch: endpoint closed");
        else
            set_err_fmt(err, errcap,
                        "punch: timed out after %u ms (no response)",
                        (unsigned)timeout_ms);
        return -1;
    }

    iw_mutex_lock(ep->mutex);
    have_peer = ep->punch.have_peer;
    memcpy(&peer_ss, &ep->punch.peer, sizeof peer_ss);
    if (!ep->punch.established) {
        ep->punch.established = 1;
        ep->punch.last_keepalive_ms = iw_now_ms();
    }
    iw_mutex_unlock(ep->mutex);
    if (!have_peer)
        memcpy(&peer_ss, &cands[0], sizeof peer_ss);

    if (storage_to_addr16(&peer_ss, is_v6_out, addr16, scope_out,
                          port_out) != 0) {
        iw_mutex_lock(ep->mutex);
        ep->punch.active = 0;
        iw_mutex_unlock(ep->mutex);
        set_err(err, errcap, "punch: peer address unusable");
        return -1;
    }
    return 0;
}

int ygg_udp_dial_on_endpoint(ygg_udp_endpoint *ep, int is_v6,
                             const uint8_t addr16[16], uint32_t scope_id,
                             uint16_t port, iw_conn **out, char *err,
                             size_t errcap)
{
    struct sockaddr_storage peer;
    socklen_t peer_len;
    udp_session *s;

    if (ep == NULL || addr16 == NULL || out == NULL) {
        set_err(err, errcap, "punch: bad argument");
        return -1;
    }
    if (addr16_to_storage(ep->family, is_v6, addr16, scope_id, port, &peer,
                          &peer_len) != 0) {
        set_err(err, errcap,
                "punch: peer family does not match endpoint");
        return -1;
    }
    s = session_create(ep, &peer, peer_len, udp_random_conv());
    if (s == NULL) {
        set_err(err, errcap, "out of memory");
        return -1;
    }
    s->is_dialer = 1;

    iw_mutex_lock(ep->mutex);
    if (ep_find_locked(ep, &peer, peer_len) != NULL) {
        iw_mutex_unlock(ep->mutex);
        session_free_unpublished(s);
        set_err(err, errcap,
                "punch: session to peer already exists on endpoint");
        return -1;
    }
    s->next = ep->sessions;
    ep->sessions = s;
    ep->refs++;
    iw_mutex_unlock(ep->mutex);

    /* Same opening kick as dial_common: the peer's listener creates
     * its side immediately; the tick re-kicks until the first
     * inbound segment. */
    iw_mutex_lock(s->mutex);
    s->last_kick_ms = iw_now_ms();
    if (ikcp_send(s->kcp, "", 0) >= 0)
        ikcp_update(s->kcp, udp_now32());
    iw_mutex_unlock(s->mutex);

    *out = &s->conn;
    return 0;
}

/* ironwood-c: connection abstraction (the net.Conn subset peers need),
 * an in-memory pipe pair (core_test.go dummyConn) and TCP (real I/O). */
#ifndef IRONWOOD_IW_CONN_H
#define IRONWOOD_IW_CONN_H

#include <stdint.h>
#include <stddef.h>

typedef struct iw_conn iw_conn;

typedef struct iw_conn_ops {
    int  (*read)(iw_conn *c, void *buf, size_t len);       /* >0, 0=EOF, <0=err */
    int  (*write)(iw_conn *c, const void *buf, size_t len); /* len, <0=err */
    void (*close)(iw_conn *c);                             /* idempotent, wakes I/O */
    void (*destroy)(iw_conn *c);                           /* close + free */
    void (*set_recv_timeout)(iw_conn *c, uint64_t ms);     /* best effort */
} iw_conn_ops;

struct iw_conn {
    const iw_conn_ops *ops;
    void *impl;
    uint64_t rx_bytes;          /* counted by conn impls (Go linkConn) */
    uint64_t tx_bytes;
};

/* Byte counters mirroring Go's linkConn wrapper (all bytes through
 * the conn, incl. handshake). Incremented by conn implementations. */
static inline void iw_conn_add_rx(iw_conn *c, uint64_t n)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_add_fetch(&c->rx_bytes, n, __ATOMIC_RELAXED);
#else
    c->rx_bytes += n;
#endif
}
static inline void iw_conn_add_tx(iw_conn *c, uint64_t n)
{
#if defined(__GNUC__) || defined(__clang__)
    __atomic_add_fetch(&c->tx_bytes, n, __ATOMIC_RELAXED);
#else
    c->tx_bytes += n;
#endif
}
void iw_conn_counters(iw_conn *c, uint64_t *rx_out, uint64_t *tx_out);

/* In-memory duplex pipe (queue-backed, blocking). Both conns are heap;
 * destroying one keeps buffers alive until the peer destroys too. */
int iw_conn_pipe(iw_conn **a_out, iw_conn **b_out);

/* TCP with host-order IPv4. iw_tcp_init() is idempotent (WSAStartup). */
typedef struct iw_tcp_listener iw_tcp_listener;
int iw_tcp_init(void);
int iw_tcp_listen(uint32_t ip_host_order, uint16_t port, iw_tcp_listener **out);
int iw_tcp_accept(iw_tcp_listener *l, iw_conn **out);      /* blocking */
/* Timed accept: 1 = accepted (*out set), 0 = timeout, -1 = error.*/
int iw_tcp_accept_timeout(iw_tcp_listener *l, iw_conn **out, int timeout_ms);
uint16_t iw_tcp_listener_port(const iw_tcp_listener *l);
void iw_tcp_listener_close(iw_tcp_listener *l);
int iw_tcp_connect(uint32_t ip_host_order, uint16_t port, iw_conn **out);
/* Remote address of an accepted/connected TCP conn (host-order IPv4).
 * 0 ok, -1 error (including non-IPv4 peers). */
int iw_tcp_conn_peer_addr(iw_conn *c, uint32_t *ip_host_order,
                          uint16_t *port);

/* IPv6-aware TCP (link-local peers for multicast discovery). addr16 is the
 * network-order IPv6 address; scope_id is the interface index for
 * link-local addresses (0 otherwise). */
int iw_tcp_listen6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                   iw_tcp_listener **out);
int iw_tcp_connect6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                    iw_conn **out);
/* Remote address of a TCP conn of either family. *is_v6 is set to 1 for
 * IPv6 (addr16 = 16 network-order bytes, scope_id = peer zone) or 0 for
 * IPv4 (addr16[0..3] = the four octets a.b.c.d, scope_id = 0).
 * 0 ok, -1 error. */
int iw_tcp_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                           uint32_t *scope_id, uint16_t *port);
/* Local address of a TCP conn of either family (Go conn.LocalAddr()). */
int iw_tcp_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port);

/* Wrap an existing stream socket fd/SOCKET (e.g. a pre-connected socket
 * or a unix-socket accept). 0 ok. */
int iw_socket_wrap_fd(int fd, iw_conn **out);

#endif /* IRONWOOD_IW_CONN_H */

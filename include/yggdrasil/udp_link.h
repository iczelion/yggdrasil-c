/* yggdrasil-c: udp+kcp link transport (C-only extension, no Go parity
 * counterpart) — STUN + UDP hole punching + KCP over one bound UDP
 * socket per endpoint.
 *
 * Inbound datagrams on that socket are demultiplexed by their first
 * bytes:
 *   bytes [4..7] == STUN magic cookie (top bits 00) -> STUN
 *   bytes [0..3] == "YGP1"                          -> punch / keepalive
 *   otherwise                                       -> KCP segment
 *
 * The KCP conversation id this transport picks for dialed sessions
 * starts with a byte >= 0x40 (and never spells "YGP1"), so KCP
 * datagrams can never be mistaken for STUN (RFC 5389 leading bits
 * must be zero) or punch packets.
 *
 * Reliability/ordering is KCP's (third_party/kcp, skywind3000, MIT);
 * the byte stream it presents carries the ordinary yggdrasil link
 * handshake and framing — confidentiality and authentication come
 * from ironwood session crypto, no DTLS/SCTP/WebRTC involved.
 *
 * Stage 1: packet classification (ygg_udp_classify).
 * Stage 2: endpoints below — listener (one socket, sessions keyed by
 * peer ip:port) and dialer (one socket, one session), each session
 * exposed as a blocking iw_conn stream.
 * Stage 3: STUN discovery + PUNCHING state machine on the same
 * sockets. */
#ifndef YGGDRASIL_UDP_LINK_H
#define YGGDRASIL_UDP_LINK_H

#include <stddef.h>
#include <stdint.h>
#include "yggdrasil/stun_client.h" /* ygg_stun_sock_t */
#include "ironwood/iw_conn.h"

/* NAT punch / keepalive datagram signature: 0x59 0x47 0x50 0x31. */
#define YGG_PUNCH_MAGIC "YGP1"

/* KCP segment header size (IKCP_OVERHEAD in ikcp.h). */
#define YGG_KCP_HEADER_LEN 24u

/* Largest datagram this transport emits or accepts. KCP datagrams
 * are capped at YGG_UDP_KCP_MTU payload bytes (header included in
 * the KCP accounting), leaving IP/UDP overhead far below any path
 * MTU (no IP fragmentation). */
#define YGG_UDP_MAX_DATAGRAM 2048u
#define YGG_UDP_KCP_MTU 1200u

typedef enum {
    YGG_UDP_PKT_DROP = 0, /* too short / unrecognised */
    YGG_UDP_PKT_STUN,     /* RFC 5389 packet */
    YGG_UDP_PKT_PUNCH,    /* "YGP1" punch/keepalive packet */
    YGG_UDP_PKT_KCP       /* KCP segment */
} ygg_udp_packet_kind;

/* Classify one inbound datagram. Order matters only for crafted
 * collisions: punch magic is checked before the STUN cookie slot, and
 * a short non-STUN/non-punch remainder is dropped rather than fed to
 * KCP (real KCP segments always carry a full 24-byte header). */
ygg_udp_packet_kind ygg_udp_classify(const uint8_t *buf, size_t len);

/* ---- stage 2: KCP stream links ---- */

typedef struct ygg_udp_endpoint ygg_udp_endpoint;

/* Listener endpoint: bind ip:port (host-order IPv4, or 16 network
 * bytes + scope for IPv6), start the demux service thread. Inbound
 * KCP from a new source ip:port creates a session queued for
 * ygg_udp_accept(). On failure returns -1 and fills err (when given)
 * with a "bind: ..." / "socket: ..." style message. */
int ygg_udp_listen4(uint32_t ipv4_host_order, uint16_t port,
                    ygg_udp_endpoint **out, char *err, size_t errcap);
int ygg_udp_listen6(const uint8_t addr16[16], uint32_t scope_id,
                    uint16_t port, ygg_udp_endpoint **out, char *err,
                    size_t errcap);

/* Next inbound session as iw_conn (ownership passes to caller).
 * 1 = got connection, 0 = timeout, -1 = endpoint closed. */
int ygg_udp_accept(ygg_udp_endpoint *ep, iw_conn **out,
                   uint64_t timeout_ms);
uint16_t ygg_udp_listen_port(const ygg_udp_endpoint *ep);
/* Close the listener side: pending accepts fail with -1, unaccepted
 * sessions are dropped; sessions already handed out keep working
 * (their socket stays open until the last session is destroyed),
 * exactly like a closed TCP listener. NULL-safe, idempotent. */
void ygg_udp_endpoint_close(ygg_udp_endpoint *ep);

/* Dialer: bind an ephemeral local UDP socket, create the single
 * session to ip:port and return its stream conn immediately (punch
 * probing that precedes real traffic is stage 3; on a reachable
 * path the peer handshake bytes flow at once). */
int ygg_udp_dial4(uint32_t ipv4_host_order, uint16_t port, iw_conn **out,
                  char *err, size_t errcap);
int ygg_udp_dial6(const uint8_t addr16[16], uint32_t scope_id,
                  uint16_t port, iw_conn **out, char *err,
                  size_t errcap);

/* Remote address of a udp/kcp conn (either direction of
 * ygg_udp_accept / ygg_udp_dial*): v4 in addr16[0..3] with
 * *is_v6 == 0, v6 network bytes with *is_v6 == 1. 0 ok, -1 error. */
int ygg_udp_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port);

#endif /* YGGDRASIL_UDP_LINK_H */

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
int ygg_udp_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                             uint32_t *scope_id, uint16_t *port);

/* ---- stage 3: STUN discovery + UDP hole punching ---- */

#define YGG_PUNCH_TOKEN_LEN 16u
#define YGG_PUNCH_OFFER_TEXT_MAX 256u
#define YGG_PUNCH_DEFAULT_TIMEOUT_MS 15000u
#define YGG_PUNCH_REQ_INTERVAL_MS 250u
#define YGG_PUNCH_KEEPALIVE_MS 15000u

/* A punch offer is the manual-signaling artifact (any out-of-band
 * channel: chat, mail, phone): one self-contained string carrying
 * the offerer's public key, a fresh random session token, the
 * STUN-reflexive external address and (when bound specifically) the
 * local candidate. Wire form: "yggp1-" + hex(versioned binary
 * payload + CRC-16). The punched KCP link itself is authenticated by
 * the ordinary ironwood handshake (the offer pubkey can also be
 * pinned by the node layer); the token only steers the punch probes. */
typedef struct ygg_punch_offer {
    uint8_t pubkey[32];
    uint8_t token[YGG_PUNCH_TOKEN_LEN];
    int ext_is_v6;
    uint8_t ext_addr[16]; /* network bytes; v4 in the first 4 */
    uint32_t ext_scope;
    uint16_t ext_port; /* host order */
    int has_local;
    int local_is_v6;
    uint8_t local_addr[16];
    uint32_t local_scope;
    uint16_t local_port; /* host order */
} ygg_punch_offer;

/* Encode/decode an offer string. 0 ok, -1 invalid. */
int ygg_punch_offer_encode(const ygg_punch_offer *offer, char *out,
                           size_t cap);
int ygg_punch_offer_decode(const char *text, ygg_punch_offer *offer);

/* Bound address of an endpoint socket: v4 in addr16[0..3] with
 * *is_v6 == 0, v6 network bytes with *is_v6 == 1. 0 ok, -1 error. */
int ygg_udp_endpoint_addr(const ygg_udp_endpoint *ep, int *is_v6,
                          uint8_t addr16[16], uint32_t *scope_id,
                          uint16_t *port);

/* STUN Binding query over the endpoint's own socket, integrated with
 * the demux thread (the response is delivered to the pending query,
 * other traffic keeps flowing). IPv4 endpoints/servers only, like
 * the rest of the stage-1 client. 0 ok, -1 with err filled. */
int ygg_udp_stun_discover(ygg_udp_endpoint *ep, const char *host,
                          uint16_t port, uint32_t timeout_ms,
                          uint32_t *ipv4_out, uint16_t *port_out,
                          char *err, size_t errcap);

/* Offer side: optionally discover the reflexive address via STUN
 * (stun_hostport "host[:port]"; NULL or "" skips STUN and advertises
 * the bound address), register a fresh punch-listen state (random
 * token) on the endpoint and write the offer string. From this
 * moment the endpoint answers matching PUNCH_REQ probes with
 * PUNCH_ACK (and probes back), keeping the socket's NAT mapping
 * alive with 15 s keepalives once contact is made. A later call
 * replaces the state. 0 ok, -1 with err filled. */
int ygg_udp_punch_make_offer(ygg_udp_endpoint *ep,
                             const uint8_t pubkey[32],
                             const char *stun_hostport, char *offer_out,
                             size_t offer_cap, char *err, size_t errcap);

/* Connect side: parse the offer, then send PUNCH_REQ every
 * YGG_PUNCH_REQ_INTERVAL_MS to the external candidate (and the
 * local candidate when distinct) until a matching PUNCH_ACK or
 * PUNCH_REQ arrives or timeout_ms elapses (0 = default 15 s).
 * On success the learned peer address (the ACK's source, i.e. the
 * offerer's mapping as seen from here) is returned in the same
 * addr16 convention as ygg_udp_conn_peer_addr6, and the endpoint
 * keeps the punch state for NAT keepalives. -1 = timeout/error. */
int ygg_udp_punch_connect(ygg_udp_endpoint *ep, const char *offer,
                          uint32_t timeout_ms, int *is_v6_out,
                          uint8_t addr16[16], uint32_t *scope_out,
                          uint16_t *port_out, char *err, size_t errcap);

/* Create a KCP session on an existing endpoint (the socket already
 * punched open by ygg_udp_punch_connect), returned as a stream conn.
 * The endpoint may be a listener: the session is dialer-flavoured
 * (zero-length kick + re-kick until the peer answers). Fails when a
 * session to this peer already exists on the endpoint. */
int ygg_udp_dial_on_endpoint(ygg_udp_endpoint *ep, int is_v6,
                             const uint8_t addr16[16], uint32_t scope_id,
                             uint16_t port, iw_conn **out, char *err,
                             size_t errcap);

#endif /* YGGDRASIL_UDP_LINK_H */

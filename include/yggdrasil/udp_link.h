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
 * The KCP conversation id used by this transport (stage 2+) starts
 * with a byte >= 0x40, so KCP datagrams can never look like STUN
 * (RFC 5389 leading bits must be zero).
 *
 * Stage 1 (this header): classification only. The endpoint socket
 * owner, the KCP iw_conn and the PUNCHING state machine follow in
 * stages 2-3. Encoding (Ironwood session crypto over the KCP byte
 * stream) needs no DTLS: confidentiality/authentication come from
 * ironwood itself. */
#ifndef YGGDRASIL_UDP_LINK_H
#define YGGDRASIL_UDP_LINK_H

#include <stddef.h>
#include <stdint.h>
#include "yggdrasil/stun_client.h" /* ygg_stun_sock_t (endpoint, stage 2) */

/* NAT punch / keepalive datagram signature: 0x59 0x47 0x50 0x31. */
#define YGG_PUNCH_MAGIC "YGP1"

/* KCP segment header size (IKCP_OVERHEAD in ikcp.h). */
#define YGG_KCP_HEADER_LEN 24u

/* Largest datagram this transport emits or accepts. KCP segments are
 * capped at 1200 bytes of payload per datagram (stage 2), so 2048
 * leaves headroom for the header and future punch payloads. */
#define YGG_UDP_MAX_DATAGRAM 2048u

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

#endif /* YGGDRASIL_UDP_LINK_H */

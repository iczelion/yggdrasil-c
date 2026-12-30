/* yggdrasil-c: virtual IPv6 interface backed by a packet transport. */
#ifndef YGGDRASIL_NETIF_H
#define YGGDRASIL_NETIF_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/ip6.h"

typedef struct ygg_netif ygg_netif;

typedef enum ygg_netif_result {
    YGG_NETIF_OK = 0,
    YGG_NETIF_QUEUED = 1, /* Accepted and buffered pending a path lookup. */
    YGG_NETIF_ERR_ARGUMENT = -1,
    YGG_NETIF_ERR_PACKET = -2,
    YGG_NETIF_ERR_MTU = -3,
    YGG_NETIF_ERR_SOURCE = -4,
    YGG_NETIF_ERR_DESTINATION = -5,
    YGG_NETIF_ERR_NO_ROUTE = -6,
    YGG_NETIF_ERR_AMBIGUOUS_ROUTE = -7,
    YGG_NETIF_ERR_ROUTE = -8,
    YGG_NETIF_ERR_TRANSPORT = -9,
    YGG_NETIF_ERR_SOURCE_KEY = -10,
    YGG_NETIF_ERR_DELIVERY = -11,
    YGG_NETIF_ERR_PENDING_FULL = -12
} ygg_netif_result;

#define YGG_NETIF_ROUTE_PENDING 2
/* Go ipv6rwc keyStoreTimeout: buffered packets and key entries alike
 * live for two minutes; overwriting a destination's buffer restarts
 * its timer. Buffers are per-destination single slots (addrBuffer /
 * subnetBuffer) — there is no global queue cap. */
#define YGG_NETIF_PENDING_TIMEOUT_MS 120000u

/* route: 1 found, 0 absent, -1 ambiguous, YGG_NETIF_ROUTE_PENDING means a
 * partial-key lookup was accepted and the packet should be buffered; other
 * values indicate an error. transmit: 0 on success. receive: called
 * synchronously with borrowed packet fields; return 0 on success. */
typedef int (*ygg_netif_route_fn)(void *context, const uint8_t destination[16],
                                  uint8_t peer_key_out[32]);
typedef int (*ygg_netif_transmit_fn)(void *context,
                                     const uint8_t peer_key[32],
                                     const uint8_t *packet, size_t length);
typedef int (*ygg_netif_receive_fn)(void *context,
                                    const ygg_ip6_view *packet,
                                    const uint8_t from_key[32]);

ygg_netif *ygg_netif_create(const uint8_t local_key[32], uint32_t mtu,
                             ygg_netif_route_fn route,
                             ygg_netif_transmit_fn transmit,
                             ygg_netif_receive_fn receive,
                             void *context);
void ygg_netif_destroy(ygg_netif *netif);

/* send validates source/MTU and emits one raw IPv6 packet. If route() returns
 * YGG_NETIF_ROUTE_PENDING, the packet replaces the single buffered packet
 * for its destination (Go sendToAddress/sendToSubnet semantics; the
 * 2-minute timer restarts) and YGG_NETIF_QUEUED is returned. Callers should
 * treat OK and QUEUED as accepted. ERR_PENDING_FULL is only reported when
 * the buffer copy cannot be allocated. */
ygg_netif_result ygg_netif_send(ygg_netif *netif,
                                const uint8_t *packet, size_t length);
/* Retry buffered packets after route notifications, expiring buffers
 * older than YGG_NETIF_PENDING_TIMEOUT_MS (addr-form buffers first, then
 * subnet-form, as in Go keyStore.update). Returns the number sent
 * locally/remotely or expired during this pass. */
size_t ygg_netif_flush_pending(ygg_netif *netif, uint64_t now_ms);

/* input validates destination and that source equals AddrForKey(from_key),
 * then synchronously delivers to the protocol stack. */
ygg_netif_result ygg_netif_input(ygg_netif *netif,
                                 const uint8_t from_key[32],
                                 const uint8_t *packet, size_t length);

const uint8_t *ygg_netif_address(const ygg_netif *netif);
const uint8_t *ygg_netif_subnet(const ygg_netif *netif);
const uint8_t *ygg_netif_local_key(const ygg_netif *netif);
uint32_t ygg_netif_mtu(const ygg_netif *netif);
/* Raises the hard packet-length validation cap above mtu (used by
 * yggstack, whose Go NIC runs at MaxMTU and passes full-size packets:
 * a 65507-byte UDP payload is a 65555-byte IPv6 packet). The mtu
 * itself (PTB quoting, TUN semantics) is unchanged. */
void ygg_netif_set_packet_cap(ygg_netif *netif, uint32_t packet_cap);
/* Enables gVisor-style IPv6 fragmentation/reassembly at 65535 (the
 * yggstack NIC MTU): oversize outbound packets are fragmented,
 * inbound fragments reassembled, unfragmented oversize dropped.
 * TUN netifs leave this off and deliver fragments verbatim. */
void ygg_netif_set_reassemble(ygg_netif *netif, int enabled);

#endif /* YGGDRASIL_NETIF_H */

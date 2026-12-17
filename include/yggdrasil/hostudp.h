/* yggdrasil-c: host UDP endpoint for Core.ReadFrom packet delivery.
 *
 * The Go daemon hands Core.ReadFrom packets to a TUN device. This endpoint is
 * the portable TUN-less equivalent: each UDP datagram carries exactly one raw
 * IPv6 packet, and any host application with a UDP socket can exchange them.
 *
 * Semantics:
 *  - The endpoint binds a local UDP socket (HOST:PORT).
 *  - A zero-length datagram attaches the sending socket as THE host
 *    application; every mesh->host packet is delivered there as one datagram.
 *  - Each non-empty datagram is one raw IPv6 packet injected into the mesh
 *    (validated like a TUN write: source must be this node's own address).
 *  - Until a host application attaches, mesh->host packets are dropped.
 */
#ifndef YGGDRASIL_HOSTUDP_H
#define YGGDRASIL_HOSTUDP_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/node.h"

typedef struct ygg_hostudp ygg_hostudp;

typedef struct ygg_hostudp_error {
    char field[96];
    char message[192];
} ygg_hostudp_error;

/* node is borrowed; it must outlive the endpoint. host is an IPv4 literal
 * string ("127.0.0.1", "0.0.0.0"). Returns NULL on failure with error set. */
ygg_hostudp *ygg_hostudp_create(ygg_node *node, const char *host, uint16_t port,
                                ygg_hostudp_error *error);

/* Deliver one packet received from the mesh (ygg_node_read_packet output).
 * Returns 0 when the attached host application received it, -1 when dropped
 * (no app attached) or rejected by validation. */
int ygg_hostudp_deliver(ygg_hostudp *ep, const uint8_t from_key[32],
                        const uint8_t *packet, size_t length);

/* Drain pending host datagrams (non-blocking). Returns the number of packets
 * injected into the mesh. */
int ygg_hostudp_pump(ygg_hostudp *ep);

/* Flush packets buffered while their routes were under lookup. Wire this to
 * ygg_node_set_path_notify. */
void ygg_hostudp_path_notify(ygg_hostudp *ep);

uint16_t ygg_hostudp_port(const ygg_hostudp *ep);

void ygg_hostudp_destroy(ygg_hostudp *ep);

#endif /* YGGDRASIL_HOSTUDP_H */

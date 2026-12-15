/* yggdrasil-c: embeddable Yggdrasil node core (port of yggdrasil-go core.Core).
 * The node owns the peer transport, encrypted sessions, route table, and
 * partial-key lookups. Consumers (yggstack-c, a future TUN endpoint) exchange
 * raw IPv6 packets and receive full-key PathNotify callbacks. */
#ifndef YGGDRASIL_NODE_H
#define YGGDRASIL_NODE_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/config.h"
#include "ironwood/iw_types.h"

typedef struct ygg_node ygg_node;

typedef enum ygg_node_result {
    YGG_NODE_OK = 0,
    YGG_NODE_ERR_ARGUMENT = -1,
    YGG_NODE_ERR_CONFIG = -2,
    YGG_NODE_ERR_NOMEM = -3,
    YGG_NODE_ERR_RUNTIME = -4,
    YGG_NODE_ERR_LIMIT = -5
} ygg_node_result;

typedef struct ygg_node_error {
    char field[96];
    char message[192];
} ygg_node_error;

/* Called when a full key is learned through partial-key lookup.
 * newly_added is 1 only the first time the key is registered. */
typedef void (*ygg_node_path_notify_fn)(void *context, const uint8_t key[32],
                                        int newly_added);

/* config is borrowed and must stay valid until ygg_node_destroy. */
ygg_node_result ygg_node_create(const ygg_config *config, ygg_node **node_out,
                                ygg_node_error *error);
void ygg_node_set_path_notify(ygg_node *node, ygg_node_path_notify_fn fn,
                              void *context);

ygg_node_result ygg_node_start(ygg_node *node, ygg_node_error *error);
void ygg_node_request_stop(ygg_node *node); /* async-signal-safe */
int ygg_node_stopping(const ygg_node *node);
ygg_node_result ygg_node_stop(ygg_node *node); /* idempotent */
void ygg_node_destroy(ygg_node *node);

const iw_pubkey *ygg_node_public_key(const ygg_node *node);
const uint8_t *ygg_node_address(const ygg_node *node);
const uint8_t *ygg_node_subnet(const ygg_node *node);
uint32_t ygg_node_mtu(const ygg_node *node);

/* Route contract matches ygg_netif_route_fn: 1 found (peer_key_out set),
 * 0 no route, -1 ambiguous, 2 partial-key lookup started (buffer the packet),
 * -2 or lower error. */
int ygg_node_route(ygg_node *node, const uint8_t destination[16],
                   uint8_t peer_key_out[32]);

/* Raw IPv6 packet I/O over the encrypted session layer (Go Core.WriteTo /
 * ReadFrom equivalents). send returns 0 on acceptance. read returns the
 * packet length, 0 on timeout, -1 when closed, -2 on error. */
int ygg_node_send_packet(ygg_node *node, const uint8_t *packet, size_t length,
                         const uint8_t dest_key[32]);
int ygg_node_read_packet(ygg_node *node, uint8_t *packet, size_t capacity,
                         uint8_t from_key_out[32], uint64_t timeout_ms);

#endif /* YGGDRASIL_NODE_H */

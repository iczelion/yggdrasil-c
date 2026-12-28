/* yggdrasil-c: thread-safe address/subnet to Ed25519-key table. */
#ifndef YGGDRASIL_KEYSTORE_H
#define YGGDRASIL_KEYSTORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct ygg_keystore ygg_keystore;

typedef enum ygg_keystore_result {
    YGG_KEYSTORE_OK = 0,
    YGG_KEYSTORE_EXISTS = 1,
    YGG_KEYSTORE_ERR_ARGUMENT = -1,
    YGG_KEYSTORE_ERR_NOMEM = -2,
    YGG_KEYSTORE_ERR_ADDR_COLLISION = -3,
    YGG_KEYSTORE_ERR_AMBIGUOUS = -4,
    YGG_KEYSTORE_ERR_NOT_FOUND = -5
} ygg_keystore_result;

ygg_keystore *ygg_keystore_create(void);
void ygg_keystore_destroy(ygg_keystore *store);

/* Add/remove a full public key. Address collisions are rejected; different
 * keys may share a /64, in which case subnet-only routing is ambiguous. */
ygg_keystore_result ygg_keystore_add(ygg_keystore *store,
                                     const uint8_t key[32]);
ygg_keystore_result ygg_keystore_remove(ygg_keystore *store,
                                        const uint8_t key[32]);

/* Resolve an exact IPv6 node address only. A /64 match cannot identify a host;
 * callers should request a partial-key path lookup on a miss. */
ygg_keystore_result ygg_keystore_lookup(ygg_keystore *store,
                                        const uint8_t destination[16],
                                        uint8_t key_out[32]);

/* Resolve a node subnet (300::/64 form) by its /64 prefix, mirroring
 * Go's subnetToInfo routing. On shared prefixes the last-added key
 * wins (Go keys its map by the full 16-byte subnet). */
ygg_keystore_result ygg_keystore_lookup_subnet(ygg_keystore *store,
                                               const uint8_t subnet[16],
                                               uint8_t key_out[32]);
size_t ygg_keystore_count(ygg_keystore *store);

/* Drop entries idle for at least the Go keyStoreTimeout (2 minutes).
 * Lookups refresh the idle timer, as Go's resetTimeout does on
 * update/send hits; expiry is swept opportunistically on every
 * keystore operation (Go uses per-entry timers). */
void ygg_keystore_expire(ygg_keystore *store, uint64_t now_ms);

/* ygg_netif route-callback adapter: 1 found, 0 no route, -1 ambiguous,
 * -2 bad arguments/other error. */
int ygg_keystore_route(void *store, const uint8_t destination[16],
                       uint8_t key_out[32]);

#endif /* YGGDRASIL_KEYSTORE_H */

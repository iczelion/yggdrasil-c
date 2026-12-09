/* ironwood-c: open-addressing hash map, iw_pubkey -> void*.
 * Owns entries, NOT values (caller frees). Linear probing, FNV-1a,
 * tombstones, power-of-two capacity. Used by router/peers/pathfinder. */
#ifndef IRONWOOD_IW_MAP_H
#define IRONWOOD_IW_MAP_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"

typedef struct iw_pkey_map iw_pkey_map;

iw_pkey_map *iw_pkey_map_create(void);
void iw_pkey_map_destroy(iw_pkey_map *m);      /* does not free values */

/* NULL = absent (values must not be NULL). */
void *iw_pkey_map_get(const iw_pkey_map *m, const iw_pubkey *key);

/* Insert or replace; returns previous value (NULL if newly inserted). */
void *iw_pkey_map_set(iw_pkey_map *m, const iw_pubkey *key, void *val);

/* Remove; returns removed value (NULL if absent). */
void *iw_pkey_map_del(iw_pkey_map *m, const iw_pubkey *key);

size_t iw_pkey_map_len(const iw_pkey_map *m);

/* Iteration: *iter starts at0; returns NULL when done. If key_out is
 * non-NULL, the key is copied out. Values may be modified in place. */
void *iw_pkey_map_next(iw_pkey_map *m, size_t *iter, iw_pubkey *key_out);

#endif /* IRONWOOD_IW_MAP_H */

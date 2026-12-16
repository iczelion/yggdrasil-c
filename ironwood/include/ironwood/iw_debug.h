/* ironwood-c: debug/state enumeration (network/debug.go + encrypted/debug.go).
 * Read-only snapshots of router/peers state, one entry per callback call.
 * Callers must not hold the core lock; these functions take it themselves. */
#ifndef IRONWOOD_IW_DEBUG_H
#define IRONWOOD_IW_DEBUG_H

#include <stddef.h>
#include <stdint.h>
#include "ironwood/iw_types.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_session.h"

typedef struct iw_debug_peer {
    const struct iw_conn *conn;  /* link conn identity for node-level merge */
    iw_pubkey key;
    uint64_t port;
    uint8_t prio;
    uint64_t cost;          /* max(lag_ms, 1); 1 while lag unknown */
    uint64_t latency_ns;    /* last sig RTT, 0 = not measured */
    uint64_t rx_bytes;      /* wire bytes read on this link */
    uint64_t tx_bytes;      /* wire bytes written on this link */
    uint64_t rate_rx;       /* bytes/s estimate */
    uint64_t rate_tx;
} iw_debug_peer;

typedef struct iw_debug_tree_ent {
    iw_pubkey key;
    iw_pubkey parent;
    uint64_t seq;
} iw_debug_tree_ent;

typedef struct iw_debug_path_ent {
    iw_pubkey key;
    const uint64_t *ports;  /* borrowed, valid only during the callback */
    size_t nports;
    uint64_t seq;
} iw_debug_path_ent;

typedef struct iw_debug_session_ent {
    iw_pubkey key;
    uint64_t rx_bytes;      /* plaintext payload bytes received */
    uint64_t tx_bytes;      /* plaintext payload bytes sent */
    uint64_t uptime_ms;
} iw_debug_session_ent;

typedef void (*iw_debug_peer_fn)(void *ctx, const iw_debug_peer *ent);
typedef void (*iw_debug_tree_fn)(void *ctx, const iw_debug_tree_ent *ent);
typedef void (*iw_debug_path_fn)(void *ctx, const iw_debug_path_ent *ent);
typedef void (*iw_debug_session_fn)(void *ctx,
                                    const iw_debug_session_ent *ent);

/* key_out/routing_entries_out may be NULL. routing_entries = len(infos). */
void iw_debug_get_self(iw_core *c, iw_pubkey *key_out,
                       uint64_t *routing_entries_out);
void iw_debug_enum_peers(iw_core *c, iw_debug_peer_fn fn, void *ctx);
void iw_debug_enum_tree(iw_core *c, iw_debug_tree_fn fn, void *ctx);
void iw_debug_enum_paths(iw_core *c, iw_debug_path_fn fn, void *ctx);

/* Session layer (locked with the session state lock). */
void iw_debug_enum_sessions(iw_sessionconn *sessions,
                            iw_debug_session_fn fn, void *ctx);

#endif /* IRONWOOD_IW_DEBUG_H */

/* ironwood-c: debug enumeration (network/debug.go). Snapshot router/peers
 * state under the core lock, mirroring Go's Debug.Get* fields. */
#include "ironwood/iw_debug.h"
#include "ironwood/iw_router.h"
#include "ironwood/iw_peers.h"
#include "ironwood/iw_map.h"
#include "ironwood/iw_platform.h"
#include <string.h>

void iw_debug_get_self(iw_core *c, iw_pubkey *key_out,
                       uint64_t *routing_entries_out)
{
    if (c == NULL)
        return;
    if (key_out != NULL)
        *key_out = c->crypto.publicKey;
    if (routing_entries_out != NULL) {
        iw_mutex_lock(c->lock);
        *routing_entries_out = c->router ? iw_pkey_map_len(c->router->infos) : 0;
        iw_mutex_unlock(c->lock);
    }
}

void iw_debug_enum_peers(iw_core *c, iw_debug_peer_fn fn, void *ctx)
{
    iw_net_peer *np;
    if (c == NULL || fn == NULL || c->peers == NULL)
        return;
    iw_mutex_lock(c->lock);
    for (np = iw_peers_first(c->peers); np != NULL;
         np = iw_peers_next(np)) {
        iw_debug_peer ent;
        memset(&ent, 0, sizeof ent);
        ent.conn = np->conn;
        ent.key = np->key;
        ent.port = np->port;
        ent.prio = np->prio;
        /* Go GetPeers: the costs map holds only peers with a lag
         * entry; for any other peer the lookup yields the map zero
         * value, cost 0. With an entry, _getCost is ms, minimum 1. */
        if (np->base.lag_ns == IW_ROUTER_UNKNOWN_LAG)
            ent.cost = 0;
        else {
            uint64_t ms = np->base.lag_ns / 1000000u;
            ent.cost = ms == 0 ? 1 : ms;
        }
        /* Go: Latency = (srrt - srst).Round(0.1ms), kept only if > 0; a
         * sub-half-step RTT rounds to 0 and stays unset. */
        if (np->base.last_rtt_ns > 0) {
            uint64_t rtt = np->base.last_rtt_ns;
            ent.latency_ns = (rtt + 50000u) / 100000u * 100000u;
        }
        /* Go GetPeers never populates RX/TX (zero values). */
        ent.rx_bytes = 0;
        ent.tx_bytes = 0;
        /* Lazy 1s rate window (Go link conn rxrate/txrate analogue). */
        {
            uint64_t now = iw_now_ms();
            if (np->rate_window_ms == 0)
                np->rate_window_ms = now;
            if (now - np->rate_window_ms >= 1000u) {
                uint64_t elapsed = now - np->rate_window_ms;
                np->rate_rx = (np->rx_bytes - np->rate_base_rx) * 1000u /
                              (elapsed ? elapsed : 1u);
                np->rate_tx = (np->tx_bytes - np->rate_base_tx) * 1000u /
                              (elapsed ? elapsed : 1u);
                np->rate_base_rx = np->rx_bytes;
                np->rate_base_tx = np->tx_bytes;
                np->rate_window_ms = now;
            }
        }
        ent.rate_rx = np->rate_rx;
        ent.rate_tx = np->rate_tx;
        fn(ctx, &ent);
    }
    iw_mutex_unlock(c->lock);
}

void iw_debug_enum_tree(iw_core *c, iw_debug_tree_fn fn, void *ctx)
{
    size_t it = 0;
    iw_pubkey key;
    void *val;
    if (c == NULL || fn == NULL || c->router == NULL)
        return;
    iw_mutex_lock(c->lock);
    while ((val = iw_pkey_map_next(c->router->infos, &it, &key)) != NULL) {
        iw_router_info *info = (iw_router_info *)val;
        iw_debug_tree_ent ent;
        ent.key = key;
        ent.parent = info->parent;
        ent.seq = info->res.req.seq;
        fn(ctx, &ent);
    }
    iw_mutex_unlock(c->lock);
}

void iw_debug_enum_paths(iw_core *c, iw_debug_path_fn fn, void *ctx)
{
    size_t it = 0;
    iw_pubkey key;
    void *val;
    if (c == NULL || fn == NULL || c->router == NULL)
        return;
    iw_mutex_lock(c->lock);
    while ((val = iw_pkey_map_next(c->router->paths, &it, &key)) != NULL) {
        iw_pathinfo *pinfo = (iw_pathinfo *)val;
        iw_debug_path_ent ent;
        ent.key = key;
        ent.ports = pinfo->path.ports;
        ent.nports = pinfo->path.len;
        ent.seq = pinfo->seq;
        fn(ctx, &ent);
    }
    iw_mutex_unlock(c->lock);
}

void iw_debug_enum_blooms(iw_core *c, iw_debug_bloom_fn fn, void *ctx)
{
    size_t it = 0;
    iw_pubkey key;
    void *val;
    if (c == NULL || fn == NULL || c->router == NULL)
        return;
    iw_mutex_lock(c->lock);
    while ((val = iw_pkey_map_next(c->router->blooms, &it, &key)) != NULL) {
        iw_bloominfo *binfo = (iw_bloominfo *)val;
        iw_debug_bloom_ent ent;
        ent.key = key;
        memcpy(ent.send, binfo->send.w, sizeof ent.send);
        memcpy(ent.recv, binfo->recv.w, sizeof ent.recv);
        fn(ctx, &ent);
    }
    iw_mutex_unlock(c->lock);
}

void iw_debug_set_lookup_logger(iw_core *c, iw_debug_lookup_log_fn fn,
                                void *context)
{
    if (c == NULL || c->router == NULL)
        return;
    if (c->lock != NULL)
        iw_mutex_lock(c->lock);
    iw_router_set_lookup_logger(c->router, fn, context);
    if (c->lock != NULL)
        iw_mutex_unlock(c->lock);
}

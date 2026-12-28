/* ironwood-c: router + pathfinder + blooms state machine, ported from
 * network/{router,pathfinder,bloomfilter}.go. No I/O here: the transport
 * is abstracted through iw_peer_ops (real peer in milestone2e, mocks in
 * tests). Timers are explicit: call iw_router_tick(now_ms) periodically
 * (daemon thread / test loop). All entry points must be serialized by
 * the caller (single-threaded in tests, router mutex in milestone2e). */
#ifndef IRONWOOD_IW_ROUTER_H
#define IRONWOOD_IW_ROUTER_H

#include <stdint.h>
#include <stddef.h>
#include "ironwood/iw_types.h"
#include "ironwood/iw_config.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_bloom.h"
#include "ironwood/iw_wiremsg.h"
#include "ironwood/iw_map.h"

typedef struct iw_router iw_router;

/* Debug lookup logger (network/debug.go SetDebugLookupLogger):
 * called from iw_pf_handle_lookup with source key, from-path ports
 * (borrowed) and target key, mirroring Go DebugLookupInfo. */
typedef void (*iw_lookup_log_fn)(void *context, const iw_pubkey *key,
                                 const uint64_t *path, size_t path_len,
                                 const iw_pubkey *target);

typedef struct iw_peer iw_peer;

/* ---- peer transport (port of (*peer).send* methods) ---- */

typedef struct iw_peer_ops {
    void (*sig_req)(iw_peer *p, const iw_sig_req *req);
    void (*sig_res)(iw_peer *p, const iw_sig_res *res);
    void (*announce)(iw_peer *p, const iw_announce *ann);
    void (*bloom)(iw_peer *p, const iw_bloom *b);
    /* Queued packet (notify/broken/lookup/traffic). Takes ownership of
     * body (heap, already encoded). src/dst feed queue drop logic. */
    void (*queued)(iw_peer *p, uint8_t wtype,
                   const iw_pubkey *src, const iw_pubkey *dst,
                   uint8_t *body, size_t len);
} iw_peer_ops;

struct iw_peer {
    const iw_peer_ops *ops;
    void *impl;                 /* owning layer */
    iw_pubkey key;              /* remote node's public key */
    uint64_t port;              /* peerPort: router-facing link id */
    uint8_t prio;
    uint64_t order;             /* connection order (tie-break) */
    /* router-side per-peer state (maps keyed by *peer in Go) */
    uint64_t lag_ns;            /* IW_ROUTER_UNKNOWN_LAG until first response */
    uint64_t last_rtt_ns;       /* last sig RTT (DebugPeerInfo.Latency) */
    int responded;
};

/* Go: routerUnknownLatency = time.Duration(^uint32(0)) */
#define IW_ROUTER_UNKNOWN_LAG UINT64_C(0xffffffff)

/* pconn sink (port of PacketConn.handleTraffic) */
typedef struct iw_pconn_ops {
    void (*handle_traffic)(void *impl, iw_traffic *tr); /* takes ownership */
} iw_pconn_ops;

/* ---- lifecycle ---- */

iw_router *iw_router_create(const iw_config *cfg, const iw_crypto *crypto,
                            uint64_t now_ms);
void iw_router_destroy(iw_router *r);
void iw_router_tick(iw_router *r, uint64_t now_ms);   /* fire due timers */
void iw_router_shutdown(iw_router *r);
void iw_router_set_pconn(iw_router *r, const iw_pconn_ops *ops, void *impl);

/* ---- peer lifecycle (router side; peers layer calls this) ---- */

void iw_router_add_peer(iw_router *r, iw_peer *p);
int  iw_router_remove_peer(iw_router *r, iw_peer *p); /* IW_ERR_PEER_NOT_FOUND? */

/* ---- inbound protocol (decoded, non-owning) ---- */

void iw_router_handle_request(iw_router *r, iw_peer *p, const iw_sig_req *req);
void iw_router_handle_response(iw_router *r, iw_peer *p, const iw_sig_res *res,
                               uint64_t rtt_ns);
void iw_router_handle_announce(iw_router *r, iw_peer *p, const iw_announce *ann);
void iw_router_handle_bloom(iw_router *r, iw_peer *p, const iw_bloom *b);
void iw_router_handle_lookup(iw_router *r, iw_peer *p, const iw_path_lookup *lk);
void iw_router_handle_notify(iw_router *r, iw_peer *p, const iw_path_notify *nt);
void iw_router_handle_broken(iw_router *r, iw_peer *p, const iw_path_broken *br);

/* ---- traffic (OWNING: exactly one consumer: queue/pconn/cache/free) ---- */

void iw_router_send_traffic(iw_router *r, iw_traffic *tr);      /* outbound */
void iw_router_handle_traffic(iw_router *r, iw_peer *p, iw_traffic *tr);

/* ---- shared helpers ---- */

/* Go (*routerSigRes).check: port==0 requires node==parent; psig verified
 * against parent over bytesForSig(node, parent). Returns1/0. */
int iw_sig_res_check(const iw_sig_res *res, const iw_pubkey *node,
                     const iw_pubkey *parent);
/* Go (*routerAnnounce).check: port==0 requires key==parent; sig by key and
 * psig by parent over bytesForSig(key, parent). Returns1/0. */
int iw_announce_check(const iw_announce *ann);

/* Test/diagnostic: returns1 if info known, copies parent out. */
int iw_router_get_info(iw_router *r, const iw_pubkey *key, iw_pubkey *parent_out);

/* Test/diagnostic: copy out the stored path info for a destination key.
 * Any out pointer may be NULL. Returns 1 if an entry exists. */
void iw_router_set_lookup_logger(iw_router *r, iw_lookup_log_fn fn,
                               void *context);
int iw_router_get_path(iw_router *r, const iw_pubkey *key, iw_path *path_out,
                       uint64_t *seq_out, int *broken_out);

/* ---- internals shared across router/pathfinder/blooms .c files ---- */

typedef struct iw_keylist {
    iw_pubkey *k;
    size_t len, cap;
} iw_keylist;

void iw_keylist_init(iw_keylist *l);
void iw_keylist_free(iw_keylist *l);
void iw_keylist_push(iw_keylist *l, const iw_pubkey *key);
int  iw_keylist_contains(const iw_keylist *l, const iw_pubkey *key);

typedef struct iw_rnode {           /* per-connection list + sent-set */
    iw_peer **peers;
    size_t len, cap;
    iw_pkey_map *sent;              /* set: infoKey -> (void *)1 */
} iw_rnode;

typedef struct iw_router_info {     /* routerInfo.go */
    iw_pubkey parent;
    iw_sig_res res;                 /* seq/nonce/port/psig */
    uint8_t sig[IW_SIG_SIZE];
} iw_router_info;

typedef struct iw_rpath {           /* cache entry */
    iw_pubkey root;
    iw_path path;
} iw_rpath;

typedef struct iw_pathinfo {        /* pathfinder pathInfo */
    iw_path path;
    uint64_t seq;
    uint64_t req_time_ms;
    uint64_t updated_ms;            /* 0.5.16: last accept/refresh time */
    uint64_t timer_due_ms;
    int has_timer;
    iw_traffic *traffic;
    int broken;
} iw_pathinfo;

typedef struct iw_rumor {           /* pathfinder pathRumor */
    uint64_t send_time_ms;
    uint64_t timer_due_ms;
    int has_timer;
    iw_traffic *traffic;
} iw_rumor;

typedef struct iw_bloominfo {       /* bloomfilter bloomInfo */
    iw_bloom send, recv;
    uint16_t seq;
    uint8_t on_tree, z_dirty;
} iw_bloominfo;

typedef struct iw_rtimer {
    int kind;                       /* IW_RT_* */
    iw_pubkey key;
    uint64_t due_ms;
} iw_rtimer;

enum {
    IW_RT_MAINT = 1,
    IW_RT_REFRESH,                  /* self info refresh -> refresh flag */
    IW_RT_TIMEOUT,                  /* other info expiry */
    IW_RT_PATH,                     /* pathfinder path expiry */
    IW_RT_RUMOR                     /* pathfinder rumor expiry */
};

struct iw_router {
    const iw_config *cfg;
    const iw_crypto *crypto;
    uint64_t now_ms;
    int running;

    iw_pkey_map *nodes;             /* peerKey -> iw_rnode* */
    iw_pkey_map *infos;             /* key -> iw_router_info* */
    iw_pkey_map *ancs;              /* key -> iw_keylist* */
    iw_pkey_map *cache;             /* key -> iw_rpath* */
    iw_pkey_map *reqs;              /* key -> iw_sig_req* */
    iw_pkey_map *ress;              /* key -> iw_sig_res* */

    iw_rtimer *timers;
    size_t ntimers, timers_cap;

    int refresh, do_root1, do_root2;

    /* pathfinder (only touched from router entry points) */
    iw_pkey_map *paths;             /* key -> iw_pathinfo* */
    iw_pkey_map *rumors;            /* xform -> iw_rumor* */
    iw_notify_info pf_info;

    /* blooms */
    iw_pkey_map *blooms;
    iw_lookup_log_fn lookup_log;      /* pathfinder debug (IW-02) */
    void *lookup_log_ctx;            /* key -> iw_bloominfo* */

    const iw_pconn_ops *pconn_ops;
    void *pconn_impl;
};

/* pathfinder.c */
void iw_pf_init(iw_router *r);
void iw_pf_handle_lookup(iw_router *r, const iw_pubkey *from,
                         const iw_path_lookup *lk);
void iw_pf_handle_notify(iw_router *r, const iw_pubkey *from,
                         const iw_path_notify *nt);
void iw_pf_handle_broken(iw_router *r, const iw_path_broken *br);
void iw_pf_handle_traffic(iw_router *r, iw_traffic *tr);   /* owning */
void iw_pf_do_broken(iw_router *r, const iw_traffic *tr);
void iw_pf_reset_timeout(iw_router *r, const iw_pubkey *key);
void iw_pf_rumor_send_lookup(iw_router *r, const iw_pubkey *dest);
void iw_pf_destroy(iw_router *r);
void iw_pf_timer_fire(iw_router *r, int kind, const iw_pubkey *key);

/* bloomfilter.c */
void iw_blm_init(iw_router *r);
void iw_blm_add_info(iw_router *r, const iw_pubkey *key);
void iw_blm_remove_info(iw_router *r, const iw_pubkey *key);
int  iw_blm_is_on_tree(iw_router *r, const iw_pubkey *key);
void iw_blm_handle(iw_router *r, iw_peer *p, const iw_bloom *b);
void iw_blm_send(iw_router *r, iw_peer *p);
void iw_blm_maintenance(iw_router *r);
void iw_blm_multicast(iw_router *r, uint8_t wtype,
                      const iw_pubkey *src, const iw_pubkey *dst,
                      const uint8_t *body, size_t len,
                      const iw_pubkey *from);
iw_pubkey iw_blm_xkey(iw_router *r, const iw_pubkey *key);
void iw_blm_destroy(iw_router *r);

/* router.c exports used by pathfinder.c */
void iw_router_root_path(iw_router *r, const iw_pubkey *dest,
                         iw_pubkey *root_out, iw_path *path_out);
iw_peer *iw_router_lookup(iw_router *r, const iw_path *path,
                          uint64_t *watermark);
void iw_router_deliver(iw_router *r, iw_traffic *tr);   /* owning */
iw_rnode *iw_router_node(iw_router *r, const iw_pubkey *key);
const iw_router_info *iw_router_info_get(iw_router *r, const iw_pubkey *key);
void iw_rt_add(iw_router *r, int kind, const iw_pubkey *key, uint64_t due_ms);
void iw_rt_cancel(iw_router *r, int kind, const iw_pubkey *key);
int iw_router_update(iw_router *r, const iw_announce *ann);
void iw_router_send_queued(iw_router *r, iw_peer *p, uint8_t wtype,
                           const iw_pubkey *src, const iw_pubkey *dst,
                           const uint8_t *body, size_t len);
iw_keylist *iw_router_ancestry(iw_router *r, const iw_pubkey *key,
                               iw_keylist *out);

#endif /* IRONWOOD_IW_ROUTER_H */

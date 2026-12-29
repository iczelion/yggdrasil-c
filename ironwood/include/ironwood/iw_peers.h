/* ironwood-c: peers layer (network/peers.go): connection registry,
 * per-peer writer thread + outbox, reader loop, and the real iw_peer_ops
 * that put protocol traffic on the wire. */
#ifndef IRONWOOD_IW_PEERS_H
#define IRONWOOD_IW_PEERS_H

#include "ironwood/iw_types.h"
#include "ironwood/iw_router.h"    /* iw_peer */
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_pq.h"

typedef struct iw_core iw_core;
typedef struct iw_peers iw_peers;
typedef struct iw_net_peer iw_net_peer;

struct iw_net_peer {
    iw_peer base;              /* router-facing view (MUST be first) */
    iw_peers *ps;
    iw_conn *conn;
    iw_pubkey key;
    uint64_t port;
    uint8_t prio;
    uint64_t order;
    iw_packet_queue *outq;     /* queued packets (pq owns payloads) */
    iw_mutex *lock;            /* guards outq */
    iw_queue *mailbox;         /* frames to write (iw_msg data = frame) */
    iw_thread *writer;
    uint64_t last_write_ms;    /* writer: last successful conn write */
    uint64_t resp_deadline_ms; /* monitor: response deadline (0 = off) */
    uint64_t keepalive_due_ms; /* monitor: delayed keepalive (0 = none) */
    uint64_t srst_ns;          /* sigReq send time in ns (for RTT) */
    uint64_t rx_bytes;         /* wire bytes read (link-level counters) */
    uint64_t tx_bytes;         /* wire bytes written */
    /* lazy 1s rate window for debug snapshots */
    uint64_t rate_window_ms;
    uint64_t rate_base_rx, rate_base_tx;
    uint64_t rate_rx, rate_tx; /* bytes/s estimates */
    iw_net_peer *next_key;     /* per-key list (peers->by_key holds head) */
    iw_net_peer *next_all;     /* global list (peers->all) */
};

iw_peers *iw_peers_create(iw_core *c);
void iw_peers_free(iw_peers *ps);

/* Caller holds the core lock. Returns NULL on OOM. */
iw_net_peer *iw_peers_add(iw_peers *ps, const iw_pubkey *key,
                          iw_conn *conn, uint8_t prio);
/* Unlinks from maps/lists; caller frees the net_peer after joining its
 * writer. Caller holds the core lock. */
int iw_peers_remove(iw_peers *ps, iw_net_peer *np); /* 0 ok, IW_ERR_PEER_NOT_FOUND */
/* Close every conn (PacketConn.Close); caller holds the core lock. */
void iw_peers_close_all(iw_peers *ps);
/* Peer monitor tick (Go peerMonitor, network/peers.go): send delayed
 * keepalives whose timer fired and close conns whose response deadline
 * expired. Caller holds the core lock. */
void iw_peers_monitor_tick(iw_peers *ps, uint64_t now_ms);

/* Global-list iteration for debug snapshots; caller holds the core lock. */
iw_net_peer *iw_peers_first(iw_peers *ps);
iw_net_peer *iw_peers_next(iw_net_peer *np);

/* Reader loop (Go peer.handler): blocks until the conn dies. Adds the
 * peer to the router on entry; stops the writer and removes it on exit. */
int iw_net_peer_run(iw_net_peer *np);

#endif /* IRONWOOD_IW_PEERS_H */

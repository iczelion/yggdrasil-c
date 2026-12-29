/* ironwood-c: PacketConn (network/packetconn.go). Lock order:
 * close_lock -> core.lock -> {recv_lock, outq locks}; never the reverse. */
#include "ironwood/iw_packetconn.h"
#include <stdio.h>
#include "ironwood/iw_peers.h"
#include "ironwood/iw_router.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_wiremsg.h"
#include <stdlib.h>
#include <string.h>

/* Receive queue (Go network packetQueue). Go groups packets by
 * (dest, source); here dest is always our own key, so only the
 * per-source queues remain. Sizes are Go traffic.size() values. */
typedef struct iw_recv_pkt {
    iw_traffic *tr;
    uint64_t size;
    uint64_t seq;      /* arrival counter: pop takes the oldest */
} iw_recv_pkt;

typedef struct iw_recv_src {
    uint8_t key[IW_PUBKEY_SIZE];
    iw_recv_pkt *pkts; /* FIFO ring: [head, len) */
    size_t head, len, cap;
    uint64_t size;
} iw_recv_src;

struct iw_packetconn {
    iw_core core;              /* MUST be first (container idiom) */
    iw_recv_src *recv_srcs;    /* per-source receive FIFOs */
    size_t recv_nsrcs;
    size_t recv_cap_srcs;
    uint64_t recv_seq;
    iw_mutex *recv_lock;       /* guards recv_srcs/recv_bytes/closed-read */
    uint64_t recv_bytes;       /* sum of traffic.size() over queued pkts */
    iw_mutex *close_lock;      /* serializes close() */
    int closed;
    uint64_t read_deadline_ms; /* IW-03: absolute, 0 = none */
    iw_thread *maint;          /* router tick + keepalives */
};

static void tr_free_fn(void *p)
{
    iw_traffic *tr = (iw_traffic *)p;
    iw_traffic_free(tr);
    free(tr);
}

/* ---- receive queue (Go packetQueue pop/drop semantics) ---- */

/* caller holds recv_lock */
static void recvq_remove_src(iw_packetconn *pc, size_t idx)
{
    free(pc->recv_srcs[idx].pkts);
    if (idx + 1 < pc->recv_nsrcs)
        memmove(&pc->recv_srcs[idx], &pc->recv_srcs[idx + 1],
                (pc->recv_nsrcs - idx - 1) * sizeof *pc->recv_srcs);
    pc->recv_nsrcs--;
}

/* caller holds recv_lock; removes and returns src head packet */
static iw_traffic *recvq_pop_head(iw_packetconn *pc, size_t idx)
{
    iw_recv_src *s = &pc->recv_srcs[idx];
    iw_recv_pkt pkt = s->pkts[s->head];
    s->size -= pkt.size;
    pc->recv_bytes -= pkt.size;
    s->head++;
    if (s->head == s->len) {
        s->head = s->len = 0;
        recvq_remove_src(pc, idx);
    }
    return pkt.tr;
}

/* Go packetQueue.drop(): drop the oldest packet of the largest
 * source stream (ties: first stream with the maximum size). */
static int recvq_drop(iw_packetconn *pc)
{
    size_t i, best = 0;
    int have = 0;
    if (pc->recv_bytes == 0 || pc->recv_nsrcs == 0)
        return 0;
    for (i = 0; i < pc->recv_nsrcs; i++) {
        if (pc->recv_srcs[i].len <= pc->recv_srcs[i].head)
            continue;
        if (!have || pc->recv_srcs[i].size > pc->recv_srcs[best].size) {
            best = i;
            have = 1;
        }
    }
    if (!have)
        return 0;
    tr_free_fn(recvq_pop_head(pc, best));
    return 1;
}

/* Go packetQueue.push + handleTraffic eviction loop. Takes tr. */
static void recvq_push(iw_packetconn *pc, iw_traffic *tr)
{
    iw_recv_src *src = NULL;
    uint64_t size = (uint64_t)iw_traffic_size(tr);
    size_t i;
    for (i = 0; i < pc->recv_nsrcs; i++) {
        if (memcmp(pc->recv_srcs[i].key, tr->source, IW_PUBKEY_SIZE) == 0) {
            src = &pc->recv_srcs[i];
            break;
        }
    }
    if (src == NULL) {
        if (pc->recv_nsrcs == pc->recv_cap_srcs) {
            size_t ncap = pc->recv_cap_srcs ? pc->recv_cap_srcs * 2 : 8;
            iw_recv_src *grown = (iw_recv_src *)realloc(
                pc->recv_srcs, ncap * sizeof *grown);
            if (grown == NULL) {
                tr_free_fn(tr);
                return;
            }
            pc->recv_srcs = grown;
            pc->recv_cap_srcs = ncap;
        }
        src = &pc->recv_srcs[pc->recv_nsrcs++];
        memset(src, 0, sizeof *src);
        memcpy(src->key, tr->source, IW_PUBKEY_SIZE);
    }
    if (src->len == src->cap) {
        if (src->head > 0) {
            memmove(src->pkts, src->pkts + src->head,
                    (src->len - src->head) * sizeof *src->pkts);
            src->len -= src->head;
            src->head = 0;
        }
        if (src->len == src->cap) {
            size_t ncap = src->cap ? src->cap * 2 : 8;
            iw_recv_pkt *grown = (iw_recv_pkt *)realloc(
                src->pkts, ncap * sizeof *grown);
            if (grown == NULL) {
                tr_free_fn(tr);
                return;
            }
            src->pkts = grown;
            src->cap = ncap;
        }
    }
    src->pkts[src->len].tr = tr;
    src->pkts[src->len].size = size;
    src->pkts[src->len].seq = pc->recv_seq++;
    src->len++;
    src->size += size;
    pc->recv_bytes += size;
    while (pc->recv_bytes > pc->core.config.peer_max_message_size) {
        if (!recvq_drop(pc))
            break;
    }
}

/* Go packetQueue.pop(): globally oldest queued packet, or NULL. */
static iw_traffic *recvq_pop(iw_packetconn *pc)
{
    size_t i, best = 0;
    int have = 0;
    for (i = 0; i < pc->recv_nsrcs; i++) {
        iw_recv_src *s = &pc->recv_srcs[i];
        if (s->len <= s->head)
            continue;
        if (!have || s->pkts[s->head].seq <
                        pc->recv_srcs[best].pkts[pc->recv_srcs[best].head].seq) {
            best = i;
            have = 1;
        }
    }
    if (!have)
        return NULL;
    return recvq_pop_head(pc, best);
}

/* caller holds no lock (or recv_lock): free every queued packet */
static void recvq_clear(iw_packetconn *pc)
{
    size_t i;
    for (i = 0; i < pc->recv_nsrcs; i++) {
        iw_recv_src *s = &pc->recv_srcs[i];
        size_t j;
        for (j = s->head; j < s->len; j++)
            tr_free_fn(s->pkts[j].tr);
        free(s->pkts);
    }
    free(pc->recv_srcs);
    pc->recv_srcs = NULL;
    pc->recv_nsrcs = pc->recv_cap_srcs = 0;
    pc->recv_bytes = 0;
}

/* ---- router -> pconn (iw_pconn_ops.handle_traffic) ---- */

static void pc_handle_traffic(void *impl, iw_traffic *tr)
{
    iw_packetconn *pc = (iw_packetconn *)impl;

    if (memcmp(tr->dest, pc->core.crypto.publicKey.b, IW_PUBKEY_SIZE) != 0) {
        tr_free_fn(tr);
        return;
    }
    iw_mutex_lock(pc->recv_lock);
    if (pc->closed) {
        iw_mutex_unlock(pc->recv_lock);
        tr_free_fn(tr);
        return;
    }
    recvq_push(pc, tr); /* takes ownership */
    iw_mutex_unlock(pc->recv_lock);
}

static const iw_pconn_ops pc_ops = { pc_handle_traffic };

/* ---- maintenance thread: router tick + peer keepalives ---- */

static void *pc_maint(void *arg)
{
    iw_packetconn *pc = (iw_packetconn *)arg;
    for (;;) {
        iw_sleep_ms(100);
        iw_mutex_lock(pc->core.lock);
        if (pc->closed) {
            iw_mutex_unlock(pc->core.lock);
            break;
        }
        iw_router_tick(pc->core.router, iw_now_ms());
        iw_peers_monitor_tick(pc->core.peers, iw_now_ms());
        iw_mutex_unlock(pc->core.lock);
    }
    return NULL;
}

/* ---- lifecycle ---- */

iw_packetconn *iw_packetconn_create_with_config(const uint8_t *secret,
                                                 const iw_config *config)
{
    iw_packetconn *pc = (iw_packetconn *)calloc(1, sizeof *pc);
    if (!pc)
        return NULL;
    if (iw_core_init(&pc->core, secret) != 0) {
        free(pc);
        return NULL;
    }
    if (config != NULL)
        pc->core.config = *config;
    pc->core.pconn = pc;
    pc->recv_lock = iw_mutex_create();
    pc->close_lock = iw_mutex_create();
    if (!pc->recv_lock || !pc->close_lock) {
        if (pc->recv_lock) iw_mutex_destroy(pc->recv_lock);
        if (pc->close_lock) iw_mutex_destroy(pc->close_lock);
        free(pc);
        return NULL;
    }
    if (iw_core_start(&pc->core) != 0) {
        iw_mutex_destroy(pc->recv_lock);
        iw_mutex_destroy(pc->close_lock);
        free(pc);
        return NULL;
    }
    iw_router_set_pconn(pc->core.router, &pc_ops, pc);
    pc->maint = iw_thread_create(pc_maint, pc);
    return pc;
}

iw_packetconn *iw_packetconn_create(const uint8_t *secret)
{
    return iw_packetconn_create_with_config(secret, NULL);
}

void iw_packetconn_free(iw_packetconn *pc)
{
    if (!pc)
        return;
    iw_packetconn_close(pc);
    recvq_clear(pc);
    iw_mutex_destroy(pc->recv_lock);
    iw_mutex_destroy(pc->close_lock);
    iw_core_stop(&pc->core);
    free(pc);
}

int iw_packetconn_close(iw_packetconn *pc)
{
    iw_mutex_lock(pc->close_lock);
    if (pc->closed) {
        iw_mutex_unlock(pc->close_lock);
        return IW_ERR_CLOSED;
    }
    iw_mutex_lock(pc->core.lock);
    iw_mutex_lock(pc->recv_lock);
    pc->closed = 1; /* stop handing packets to recv_q */
    iw_mutex_unlock(pc->recv_lock);
    iw_peers_close_all(pc->core.peers); /* unblocks readers/writers */
    iw_router_shutdown(pc->core.router);
    iw_mutex_unlock(pc->core.lock);
    iw_mutex_unlock(pc->close_lock);

    /* ReadFrom polls pc->closed under recv_lock; nothing to wake. */
    if (pc->maint) {
        iw_thread_join(pc->maint);
        pc->maint = NULL;
    }
    return 0;
}

int iw_packetconn_is_closed(const iw_packetconn *pc_mut)
{
    iw_packetconn *pc = (iw_packetconn *)pc_mut;
    int c;
    iw_mutex_lock(pc->close_lock);
    c = pc->closed;
    iw_mutex_unlock(pc->close_lock);
    return c;
}

/* ---- HandleConn (Go: addPeer + handler, blocking) ---- */

int iw_packetconn_handle_conn(iw_packetconn *pc, const iw_pubkey *key,
                              iw_conn *conn, uint8_t prio)
{
    iw_net_peer *np;
    int err;

    /* Go HandleConn order: self-key, then addPeer (validity, closed). */
    if (memcmp(key->b, pc->core.crypto.publicKey.b, IW_PUBKEY_SIZE) == 0) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_BAD_KEY;
    }
    if (!iw_pubkey_valid(key->b)) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_BAD_KEY;
    }
    iw_mutex_lock(pc->core.lock);
    if (pc->closed) { /* re-checked under core.lock: closes the race
                       * with Close() registering after close_all */
        iw_mutex_unlock(pc->core.lock);
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_CLOSED;
    }
    np = iw_peers_add(pc->core.peers, key, conn, prio);
    iw_mutex_unlock(pc->core.lock);
    if (!np) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_UNDEFINED;
    }
    err = iw_net_peer_run(np); /* blocks; stops writer; removes router peer */
    {
        int rerr;
        iw_mutex_lock(pc->core.lock);
        rerr = iw_peers_remove(pc->core.peers, np);
        iw_mutex_unlock(pc->core.lock);
        if (rerr != 0)
            err = rerr; /* Go: removePeer error takes precedence */
    }
    conn->ops->close(conn);
    conn->ops->destroy(conn);
    iw_queue_destroy(np->mailbox);
    iw_pq_free(np->outq);
    iw_mutex_destroy(np->lock);
    free(np);
    return err;
}

/* ---- data path ---- */

int iw_packetconn_read_from_ex(iw_packetconn *pc, uint8_t *buf, size_t len,
                               iw_pubkey *from_out, uint64_t timeout_ms)
{
    uint64_t start = iw_now_ms();
    for (;;) {
        iw_traffic *tr;
        int closed;
        uint64_t deadline;

        iw_mutex_lock(pc->recv_lock);
        closed = pc->closed;
        deadline = pc->read_deadline_ms;
        tr = recvq_pop(pc);
        iw_mutex_unlock(pc->recv_lock);

        if (tr) {
            size_t n = tr->payload_len < len ? tr->payload_len : len;
            if (n != 0)
                memcpy(buf, tr->payload, n);
            if (from_out)
                memcpy(from_out->b, tr->source, IW_PUBKEY_SIZE);
            tr_free_fn(tr);
            return (int)n;
        }
        if (closed)
            return -IW_ERR_CLOSED;
        {
            uint64_t now = iw_now_ms();
            if (deadline != 0 && now >= deadline)
                return -IW_ERR_TIMEOUT;
            if (timeout_ms && now - start >= timeout_ms)
                return -IW_ERR_TIMEOUT;
        }
        iw_sleep_ms(20);
    }
}

int iw_packetconn_set_deadline(iw_packetconn *pc, uint64_t abs_ms)
{
    return iw_packetconn_set_read_deadline(pc, abs_ms);
}

int iw_packetconn_set_read_deadline(iw_packetconn *pc, uint64_t abs_ms)
{
    if (pc == NULL)
        return 0; /* Go: always nil */
    iw_mutex_lock(pc->recv_lock);
    pc->read_deadline_ms = abs_ms;
    iw_mutex_unlock(pc->recv_lock);
    return 0;
}

int iw_packetconn_set_write_deadline(iw_packetconn *pc, uint64_t abs_ms)
{
    (void)pc;
    (void)abs_ms;
    return 0; /* Go: no-op */
}

const iw_privkey *iw_packetconn_private_key(const iw_packetconn *pc)
{
    return pc != NULL ? &pc->core.crypto.privateKey : NULL;
}

int iw_packetconn_read_from(iw_packetconn *pc, uint8_t *buf, size_t len,
                            iw_pubkey *from_out)
{
    return iw_packetconn_read_from_ex(pc, buf, len, from_out, 0);
}

uint64_t iw_packetconn_mtu(const iw_packetconn *pc)
{
    iw_traffic tr;
    uint64_t overhead;

    memset(&tr, 0, sizeof tr);
    iw_path_init(&tr.path);
    iw_path_init(&tr.from);
    tr.watermark = UINT64_MAX;
    overhead = (uint64_t)iw_traffic_size(&tr) + 1; /* +1 = type byte */
    return pc->core.config.peer_max_message_size - overhead;
}

int iw_packetconn_write_to(iw_packetconn *pc, const uint8_t *buf, size_t len,
                           const iw_pubkey *dest)
{
    iw_traffic *tr;

    if (pc == NULL || dest == NULL || (len != 0 && buf == NULL))
        return IW_ERR_BAD_ADDRESS; /* Go: types.ErrBadAddress */
    iw_mutex_lock(pc->close_lock);
    if (pc->closed) {
        iw_mutex_unlock(pc->close_lock);
        return IW_ERR_CLOSED;
    }
    iw_mutex_unlock(pc->close_lock);
    if (len > iw_packetconn_mtu(pc))
        return IW_ERR_OVERSIZED_MESSAGE;
    tr = (iw_traffic *)calloc(1, sizeof *tr);
    if (!tr)
        return IW_ERR_UNDEFINED;
    iw_path_init(&tr->path);
    iw_path_init(&tr->from);
    memcpy(tr->source, pc->core.crypto.publicKey.b, IW_PUBKEY_SIZE);
    memcpy(tr->dest, dest->b, IW_PUBKEY_SIZE);
    tr->watermark = UINT64_MAX;
    tr->payload = (uint8_t *)malloc(len ? len : 1);
    if (!tr->payload) {
        free(tr);
        return IW_ERR_UNDEFINED;
    }
    memcpy(tr->payload, buf, len);
    tr->payload_len = len;
    iw_mutex_lock(pc->core.lock);
    if (pc->closed) {
        iw_mutex_unlock(pc->core.lock);
        tr_free_fn(tr);
        return IW_ERR_CLOSED;
    }
    iw_router_send_traffic(pc->core.router, tr); /* takes ownership */
    iw_mutex_unlock(pc->core.lock);
    return (int)len;
}

int iw_packetconn_send_lookup(iw_packetconn *pc, const iw_pubkey *partial_key)
{
    if (pc == NULL || partial_key == NULL)
        return IW_ERR_BAD_ADDRESS;
    iw_mutex_lock(pc->core.lock);
    if (pc->closed) {
        iw_mutex_unlock(pc->core.lock);
        return IW_ERR_CLOSED;
    }
    iw_pf_rumor_send_lookup(pc->core.router, partial_key);
    iw_mutex_unlock(pc->core.lock);
    return 0;
}

/* ---- accessors ---- */

const iw_pubkey *iw_packetconn_local_addr(const iw_packetconn *pc)
{
    return &pc->core.crypto.publicKey;
}

iw_core *iw_packetconn_core(iw_packetconn *pc)
{
    return &pc->core;
}

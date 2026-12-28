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

struct iw_packetconn {
    iw_core core;              /* MUST be first (container idiom) */
    iw_queue *recv_q;          /* incoming traffic: iw_msg data = iw_traffic* */
    iw_mutex *recv_lock;       /* guards recv_q/recv_bytes/closed-read */
    uint64_t recv_bytes;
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
    iw_queue_push(pc->recv_q,
                  iw_msg_new(IW_WT_TRAFFIC, tr, tr->payload_len, tr_free_fn));
    pc->recv_bytes += tr->payload_len;
    while (pc->recv_bytes > pc->core.config.peer_max_message_size) {
        iw_msg *old = iw_queue_try_pop(pc->recv_q);
        if (!old)
            break;
        pc->recv_bytes -= old->len;
        iw_msg_free(old);
    }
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
    pc->recv_q = iw_queue_create();
    pc->recv_lock = iw_mutex_create();
    pc->close_lock = iw_mutex_create();
    if (!pc->recv_q || !pc->recv_lock || !pc->close_lock) {
        if (pc->recv_q) iw_queue_destroy(pc->recv_q);
        if (pc->recv_lock) iw_mutex_destroy(pc->recv_lock);
        if (pc->close_lock) iw_mutex_destroy(pc->close_lock);
        free(pc);
        return NULL;
    }
    if (iw_core_start(&pc->core) != 0) {
        iw_queue_destroy(pc->recv_q);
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
    iw_queue_destroy(pc->recv_q);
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

    iw_queue_close(pc->recv_q); /* wake ReadFrom */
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

    if (iw_packetconn_is_closed(pc)) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_CLOSED;
    }
    if (memcmp(key->b, pc->core.crypto.publicKey.b, IW_PUBKEY_SIZE) == 0) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_BAD_KEY;
    }
    iw_mutex_lock(pc->core.lock);
    np = iw_peers_add(pc->core.peers, key, conn, prio);
    iw_mutex_unlock(pc->core.lock);
    if (!np) {
        conn->ops->close(conn);
        conn->ops->destroy(conn);
        return IW_ERR_UNDEFINED;
    }
    err = iw_net_peer_run(np); /* blocks; stops writer; removes router peer */
    iw_mutex_lock(pc->core.lock);
    iw_peers_remove(pc->core.peers, np);
    iw_mutex_unlock(pc->core.lock);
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
        iw_msg *m;
        int closed;
        uint64_t deadline;

        iw_mutex_lock(pc->recv_lock);
        closed = pc->closed;
        deadline = pc->read_deadline_ms;
        m = iw_queue_try_pop(pc->recv_q);
        if (m)
            pc->recv_bytes -= m->len;
        iw_mutex_unlock(pc->recv_lock);

        if (m) {
            iw_traffic *tr = (iw_traffic *)m->data;
            size_t n = tr->payload_len < len ? tr->payload_len : len;
            memcpy(buf, tr->payload, n);
            if (from_out)
                memcpy(from_out->b, tr->source, IW_PUBKEY_SIZE);
            iw_msg_free(m);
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

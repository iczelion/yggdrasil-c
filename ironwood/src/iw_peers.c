/* ironwood-c: peers layer (network/peers.go + peer methods). Framing:
 * uvarint(1+body_len) || type || body. One writer thread per conn owns
 * all socket writes; the reader runs on the HandleConn caller thread.
 * Go's actor serialization maps to: core lock (router/peers state) and
 * the per-peer outq lock (writer handoff). */
#include "ironwood/iw_peers.h"
#include "ironwood/iw_core.h"
#include "ironwood/iw_wire.h"
#include "ironwood/iw_wiremsg.h"
#include "ironwood/iw_map.h"
#include <stdlib.h>
#include <string.h>

struct iw_peers {
    iw_core *core;
    iw_pkey_map *by_key;   /* key -> iw_net_peer* (list head) */
    iw_net_peer *all;      /* global list */
    uint8_t *ports;        /* port -> used */
    size_t nports;
    uint64_t order;
};


/* ---- outgoing: router ops -> frames in the mailbox ---- */

static void np_send_frame(iw_net_peer *np, uint8_t wtype,
                          const uint8_t *body, size_t len)
{
    /* Go peerWriter.sendPacket: drop oversized direct packets. */
    if ((uint64_t)len + 1 > np->ps->core->config.peer_max_message_size)
        return;
    size_t flen = iw_frame_size(len);
    uint8_t *f = (uint8_t *)malloc(flen);
    if (!f)
        return;
    iw_frame_encode(wtype, body, len, f);
    iw_queue_push(np->mailbox, iw_msg_new(0, f, flen, free));
}

static void n_sig_req(iw_peer *p, const iw_sig_req *req)
{
    iw_net_peer *np = (iw_net_peer *)p;
    uint8_t buf[256];
    size_t n = iw_sig_req_encode(req, buf);
    np->srst_ns = iw_now_ns();
    np_send_frame(np, IW_WT_SIG_REQ, buf, n);
}

static void n_sig_res(iw_peer *p, const iw_sig_res *res)
{
    iw_net_peer *np = (iw_net_peer *)p;
    uint8_t buf[512];
    size_t n = iw_sig_res_encode(res, buf);
    np_send_frame(np, IW_WT_SIG_RES, buf, n);
}

static void n_announce(iw_peer *p, const iw_announce *ann)
{
    iw_net_peer *np = (iw_net_peer *)p;
    uint8_t buf[512];
    size_t n = iw_announce_encode(ann, buf);
    np_send_frame(np, IW_WT_ANNOUNCE, buf, n);
}

static void n_bloom(iw_peer *p, const iw_bloom *b)
{
    iw_net_peer *np = (iw_net_peer *)p;
    uint8_t buf[2048];
    size_t n = iw_bloom_encode(b, buf);
    np_send_frame(np, IW_WT_BLOOM, buf, n);
}

static void n_queued(iw_peer *p, uint8_t wtype, const iw_pubkey *src,
                     const iw_pubkey *dst, uint8_t *body, size_t len)
{
    iw_net_peer *np = (iw_net_peer *)p;
    iw_core *c = np->ps->core;
    iw_mutex_lock(np->lock);
    if (iw_pq_push(np->outq, wtype, src, dst, body, len) != 0)
        free(body); /* OOM: the queue did not take ownership */
    while (iw_pq_size(np->outq) > c->config.peer_max_message_size)
        iw_pq_drop(np->outq);
    iw_mutex_unlock(np->lock);
    /* Nudge the writer (empty msg: type=1, no data). */
    iw_queue_push(np->mailbox, iw_msg_new(1, NULL, 0, NULL));
}

static const iw_peer_ops net_ops = {
    n_sig_req, n_sig_res, n_announce, n_bloom, n_queued
};

/* ---- peer monitor (Go peerMonitor: network/peers.go) ---- */

static uint8_t frame_type(const uint8_t *f, size_t n)
{
    size_t i = 0;
    while (i < n && (f[i] & 0x80))
        i++;
    if (i < n)
        i++;
    return i < n ? f[i] : 0xff;
}

/* Called with the core lock held: non-keepalive traffic arms a
 * response deadline; any send cancels a pending keepalive reply. */
static void np_monitor_sent(iw_net_peer *np, uint8_t wtype, uint64_t now)
{
    iw_core *c = np->ps->core;
    np->keepalive_due_ms = 0;
    if (wtype == IW_WT_DUMMY || wtype == IW_WT_KEEPALIVE)
        return;
    if (np->resp_deadline_ms == 0)
        np->resp_deadline_ms = now + c->config.peer_timeout_ms;
}

/* Called with the core lock held: any packet clears the response
 * deadline; non-keepalive traffic schedules a delayed keepalive. */
static void np_monitor_recv(iw_net_peer *np, uint8_t wtype, uint64_t now)
{
    iw_core *c = np->ps->core;
    np->resp_deadline_ms = 0;
    if (wtype == IW_WT_DUMMY || wtype == IW_WT_KEEPALIVE)
        return;
    if (np->keepalive_due_ms == 0)
        np->keepalive_due_ms = now + c->config.peer_keepalive_ms;
}

/* ---- writer thread ---- */

static void np_drain_outq(iw_net_peer *np)
{
    for (;;) {
        uint8_t wtype, *data;
        iw_pubkey src, dst;
        size_t len, flen;
        uint8_t *f;
        int ok;

        iw_mutex_lock(np->lock);
        ok = iw_pq_pop(np->outq, &wtype, &src, &dst, &data, &len);
        iw_mutex_unlock(np->lock);
        if (!ok)
            break;
        /* Go peerWriter.sendPacket size gate (at write time). */
        if ((uint64_t)len + 1 > np->ps->core->config.peer_max_message_size) {
            free(data);
            continue;
        }
        flen = iw_frame_size(len);
        f = (uint8_t *)malloc(flen);
        if (f) {
            iw_frame_encode(wtype, data, len, f);
            if (np->conn->ops->write(np->conn, f, flen) < 0) {
                free(f);
                free(data);
                break; /* conn dead; the reader will tear down */
            }
            np->last_write_ms = iw_now_ms();
            np->tx_bytes += flen;
            {
                iw_mutex_lock(np->ps->core->lock);
                np_monitor_sent(np, wtype, iw_now_ms());
                iw_mutex_unlock(np->ps->core->lock);
            }
            free(f);
        }
        free(data);
    }
}

static void *np_writer(void *arg)
{
    iw_net_peer *np = (iw_net_peer *)arg;
    for (;;) {
        iw_msg *m = iw_queue_pop(np->mailbox);
        if (!m)
            break; /* mailbox closed */
        if (m->data && m->len) {
            if (np->conn->ops->write(np->conn, m->data, m->len) < 0) {
                iw_msg_free(m);
                break; /* conn dead */
            }
            np->last_write_ms = iw_now_ms();
            np->tx_bytes += m->len;
            {
                uint8_t wt = frame_type((const uint8_t *)m->data, m->len);
                iw_mutex_lock(np->ps->core->lock);
                np_monitor_sent(np, wt, iw_now_ms());
                iw_mutex_unlock(np->ps->core->lock);
            }
        }
        iw_msg_free(m);
        np_drain_outq(np);
    }
    return NULL;
}

/* ---- reader (Go peer.handler) ---- */

static int read_full(iw_conn *c, void *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        int n = c->ops->read(c, (uint8_t *)buf + got, len - got);
        if (n <= 0)
            return -1;
        got += (size_t)n;
    }
    return 0;
}

static int read_uvarint_ex(iw_conn *c, uint64_t *out, size_t *used)
{
    /* Faithful encoding/binary.Uvarint: 10th byte must be <= 1. */
    uint64_t x = 0;
    unsigned s = 0;
    size_t n = 0;
    for (;;) {
        uint8_t b;
        if (c->ops->read(c, &b, 1) != 1)
            return -1;
        if (n == 9 && b > 1)
            return -1; /* overflow */
        x |= (uint64_t)(b & 0x7f) << s;
        n++;
        if (!(b & 0x80)) {
            *out = x;
            if (used)
                *used = n;
            return 0;
        }
        s += 7;
    }
}

static int np_handle_packet(iw_net_peer *np, const uint8_t *bs, size_t len)
{
    iw_core *c = np->ps->core;
    uint8_t t;
    const uint8_t *body;
    size_t blen;
    int err = 0;

    if (!len)
        return IW_ERR_EMPTY_MESSAGE;
    t = bs[0];
    body = bs + 1;
    blen = len - 1;

    iw_mutex_lock(c->lock);
    np_monitor_recv(np, t, iw_now_ms());
    switch (t) {
    case IW_WT_DUMMY:
    case IW_WT_KEEPALIVE:
        break;
    case IW_WT_SIG_REQ: {
        iw_sig_req m;
        memset(&m, 0, sizeof m);
        if (iw_sig_req_decode(&m, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        iw_router_handle_request(c->router, &np->base, &m);
        break;
    }
    case IW_WT_SIG_RES: {
        iw_sig_res m;
        uint64_t rtt_ns;
        memset(&m, 0, sizeof m);
        if (iw_sig_res_decode(&m, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        if (!iw_sig_res_check(&m, &c->crypto.publicKey, &np->key)) {
            err = IW_ERR_BAD_MESSAGE;
            break;
        }
        {
            uint64_t now_ns = iw_now_ns();
            rtt_ns = np->srst_ns != 0 && now_ns > np->srst_ns
                         ? now_ns - np->srst_ns : 0;
        }
        iw_router_handle_response(c->router, &np->base, &m, rtt_ns);
        break;
    }
    case IW_WT_ANNOUNCE: {
        iw_announce m;
        memset(&m, 0, sizeof m);
        if (iw_announce_decode(&m, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        if (!iw_announce_check(&m)) {
            err = IW_ERR_BAD_MESSAGE;
            break;
        }
        iw_router_handle_announce(c->router, &np->base, &m);
        break;
    }
    case IW_WT_BLOOM: {
        iw_bloom b;
        iw_bloom_init(&b);
        if (iw_bloom_decode(&b, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        iw_router_handle_bloom(c->router, &np->base, &b);
        break;
    }
    case IW_WT_PATH_LOOKUP: {
        iw_path_lookup m;
        memset(&m, 0, sizeof m);
        if (iw_lookup_decode(&m, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        iw_router_handle_lookup(c->router, &np->base, &m);
        iw_lookup_free(&m);
        break;
    }
    case IW_WT_PATH_NOTIFY: {
        iw_path_notify m;
        memset(&m, 0, sizeof m);
        if (iw_notify_decode(&m, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        iw_router_handle_notify(c->router, &np->base, &m);
        iw_notify_free(&m);
        break;
    }
    case IW_WT_PATH_BROKEN: {
        iw_path_broken m;
        memset(&m, 0, sizeof m);
        if (iw_broken_decode(&m, body, blen)) {
            err = IW_ERR_DECODE;
            break;
        }
        iw_router_handle_broken(c->router, &np->base, &m);
        iw_broken_free(&m);
        break;
    }
    case IW_WT_TRAFFIC: {
        iw_traffic *tr = (iw_traffic *)calloc(1, sizeof *tr);
        if (!tr) {
            err = IW_ERR_UNDEFINED;
            break;
        }
        if (iw_traffic_decode(tr, body, blen)) {
            iw_traffic_free(tr);
            free(tr);
            err = IW_ERR_DECODE;
            break;
        }
        iw_router_handle_traffic(c->router, &np->base, tr); /* takes ownership */
        break;
    }
    default:
        err = IW_ERR_UNRECOGNIZED_MESSAGE;
    }
    iw_mutex_unlock(c->lock);
    return err;
}

int iw_net_peer_run(iw_net_peer *np)
{
    iw_core *c = np->ps->core;
    int err = 0;

    /*
     * The upstream peer monitor applies peer_timeout only after sending a
     * non-keepalive packet and waiting for a response. A fixed socket receive
     * timeout here disconnects healthy idle peers. Leave reads blocking until
     * response-deadline tracking is implemented; closing the socket still
     * wakes the reader during teardown.
     */
    np->conn->ops->set_recv_timeout(np->conn, 0);
    iw_mutex_lock(c->lock);
    iw_router_add_peer(c->router, &np->base);
    iw_mutex_unlock(c->lock);

    for (;;) {
        uint64_t sz;
        size_t prefix = 0;
        uint8_t *bs;

        if (read_uvarint_ex(np->conn, &sz, &prefix)) {
            err = IW_ERR_UNDEFINED; /* Go: handler returns read error */
            break;
        }
        if (sz > c->config.peer_max_message_size) {
            err = IW_ERR_OVERSIZED_MESSAGE;
            break;
        }
        if (sz == 0) {
            err = IW_ERR_EMPTY_MESSAGE;
            break;
        }
        bs = (uint8_t *)malloc((size_t)sz);
        if (!bs) {
            err = IW_ERR_UNDEFINED;
            break;
        }
        if (read_full(np->conn, bs, (size_t)sz)) {
            free(bs);
            err = IW_ERR_UNDEFINED; /* Go: handler returns read error */
            break;
        }
        np->rx_bytes += prefix + sz;
        err = np_handle_packet(np, bs, (size_t)sz);
        free(bs);
        if (err)
            break;
    }

    /* Teardown: stop the writer first, then unregister from the router
     * (no further sends can reference this peer afterwards). */
    iw_queue_close(np->mailbox);
    if (np->writer) {
        iw_thread_join(np->writer);
        np->writer = NULL;
    }
    iw_mutex_lock(c->lock);
    iw_router_remove_peer(c->router, &np->base);
    iw_mutex_unlock(c->lock);
    return err;
}

/* ---- registry ---- */

iw_peers *iw_peers_create(iw_core *c)
{
    iw_peers *ps = (iw_peers *)calloc(1, sizeof *ps);
    if (!ps)
        return NULL;
    ps->core = c;
    ps->by_key = iw_pkey_map_create();
    if (!ps->by_key) {
        free(ps);
        return NULL;
    }
    return ps;
}

void iw_peers_free(iw_peers *ps)
{
    if (!ps)
        return;
    iw_pkey_map_destroy(ps->by_key); /* values are freed by HandleConn */
    free(ps->ports);
    free(ps);
}

static uint64_t port_alloc(iw_peers *ps)
{
    uint64_t p;
    for (p = 1;; p++) {
        if (p - 1 >= ps->nports) {
            size_t newn = ps->nports ? ps->nports * 2 : 8;
            uint8_t *np;
            while (newn < p)
                newn *= 2;
            np = (uint8_t *)realloc(ps->ports, newn);
            if (!np)
                return 0;
            memset(np + ps->nports, 0, newn - ps->nports);
            ps->ports = np;
            ps->nports = newn;
        }
        if (!ps->ports[p - 1]) {
            ps->ports[p - 1] = 1;
            return p;
        }
    }
}

iw_net_peer *iw_peers_add(iw_peers *ps, const iw_pubkey *key,
                          iw_conn *conn, uint8_t prio)
{
    iw_net_peer *np;
    iw_net_peer *head;

    /* Go addPeer: invalid key -> ErrBadKey before anything (IW2-01). */
    if (!iw_pubkey_valid(key->b))
        return NULL;
    np = (iw_net_peer *)calloc(1, sizeof *np);
    if (!np)
        return NULL;
    np->ps = ps;
    np->conn = conn;
    np->key = *key;
    np->prio = prio;
    np->order = ps->order++;
    np->base.ops = &net_ops;
    np->base.impl = np;
    np->base.key = *key;
    np->base.prio = prio;
    np->base.order = np->order;
    np->base.lag_ns = IW_ROUTER_UNKNOWN_LAG;
    np->base.responded = 0;

    head = (iw_net_peer *)iw_pkey_map_get(ps->by_key, key);
    np->port = head ? head->port : port_alloc(ps);
    if (!np->port) {
        free(np);
        return NULL;
    }
    np->base.port = np->port; /* single allocator (peers layer) */
    np->outq = iw_pq_create();
    np->lock = iw_mutex_create();
    np->mailbox = iw_queue_create();
    if (!np->outq || !np->lock || !np->mailbox) {
        if (np->outq) iw_pq_free(np->outq);
        if (np->lock) iw_mutex_destroy(np->lock);
        if (np->mailbox) iw_queue_destroy(np->mailbox);
        free(np);
        return NULL;
    }
    np->next_key = head;
    iw_pkey_map_set(ps->by_key, key, np);
    np->next_all = ps->all;
    ps->all = np;
    np->last_write_ms = iw_now_ms();
    np->srst_ns = iw_now_ns();
    np->writer = iw_thread_create(np_writer, np);
    return np;
}

int iw_peers_remove(iw_peers *ps, iw_net_peer *np)
{
    iw_net_peer *head = (iw_net_peer *)iw_pkey_map_get(ps->by_key, &np->key);
    int found = 0;

    /* Per-key list (Go: ErrPeerNotFound if absent). */
    if (head == np) {
        found = 1;
        if (np->next_key) {
            iw_pkey_map_set(ps->by_key, &np->key, np->next_key);
        } else {
            iw_pkey_map_del(ps->by_key, &np->key);
            if (np->port - 1 < ps->nports)
                ps->ports[np->port - 1] = 0;
        }
    } else if (head) {
        iw_net_peer *it;
        for (it = head; it; it = it->next_key) {
            if (it->next_key == np) {
                it->next_key = np->next_key;
                found = 1;
                break;
            }
        }
    }
    /* Global list. */
    {
        iw_net_peer **it;
        for (it = &ps->all; *it; it = &(*it)->next_all) {
            if (*it == np) {
                *it = np->next_all;
                break;
            }
        }
    }
    return found ? 0 : IW_ERR_PEER_NOT_FOUND;
}

void iw_peers_close_all(iw_peers *ps)
{
    iw_net_peer *np;
    for (np = ps->all; np; np = np->next_all)
        np->conn->ops->close(np->conn);
}

void iw_peers_monitor_tick(iw_peers *ps, uint64_t now_ms)
{
    iw_net_peer *np;
    for (np = ps->all; np;) {
        iw_net_peer *next = np->next_all;
        if (np->keepalive_due_ms && now_ms >= np->keepalive_due_ms) {
            uint8_t kb[8];
            size_t n = iw_frame_encode(IW_WT_KEEPALIVE, NULL, 0, kb);
            uint8_t *copy = (uint8_t *)malloc(n);
            np->keepalive_due_ms = 0;
            if (copy) {
                memcpy(copy, kb, n);
                if (!iw_queue_is_closed(np->mailbox))
                    iw_queue_push(np->mailbox, iw_msg_new(0, copy, n, free));
                else
                    free(copy);
            }
        }
        if (np->resp_deadline_ms && now_ms >= np->resp_deadline_ms) {
            np->resp_deadline_ms = 0;
            np->conn->ops->close(np->conn); /* wake the reader: teardown */
        }
        np = next;
    }
}

iw_net_peer *iw_peers_first(iw_peers *ps)
{
    return ps != NULL ? ps->all : NULL;
}

iw_net_peer *iw_peers_next(iw_net_peer *np)
{
    return np != NULL ? np->next_all : NULL;
}

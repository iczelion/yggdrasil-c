/* ironwood-c: pathfinder (network/pathfinder.go). Runs in router context. */
#include "ironwood/iw_router.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define pf_self(r) ((r)->crypto->publicKey)

/* ---- helpers ---- */

static void traffic_destroy(iw_traffic *tr);

static iw_pathinfo *path_get(iw_router *r, const iw_pubkey *key)
{
    return (iw_pathinfo *)iw_pkey_map_get(r->paths, key);
}

static void path_store(iw_router *r, const iw_pubkey *key,
                       const iw_pathinfo *info)
{
    iw_pathinfo *nc = (iw_pathinfo *)malloc(sizeof *nc);
    iw_pathinfo *old;
    if (!nc)
        return;
    *nc = *info; /* transfers path/traffic ownership */
    old = (iw_pathinfo *)iw_pkey_map_set(r->paths, key, nc);
    if (old) {
        if (old->traffic && old->traffic != nc->traffic)
            traffic_destroy(old->traffic);
        if (old->path.ports != nc->path.ports)
            iw_path_free(&old->path);
        free(old);
    }
}

static void traffic_destroy(iw_traffic *tr)
{
    if (!tr)
        return;
    iw_traffic_free(tr);
    free(tr);
}

static void rumor_store(iw_router *r, const iw_pubkey *xform,
                        const iw_rumor *rumor)
{
    iw_rumor *nc = (iw_rumor *)malloc(sizeof *nc);
    iw_rumor *old;
    if (!nc)
        return;
    *nc = *rumor;
    old = (iw_rumor *)iw_pkey_map_set(r->rumors, xform, nc);
    if (old) {
        if (old->traffic && old->traffic != nc->traffic)
            traffic_destroy(old->traffic);
        free(old);
    }
}

static void path_assign(iw_path *dst, const iw_path *src)
{
    size_t i;
    iw_path_free(dst);
    for (i = 0; i < src->len; i++)
        iw_path_push(dst, src->ports[i]);
}

static iw_traffic *traffic_clone(const iw_traffic *src)
{
    iw_traffic *t = (iw_traffic *)malloc(sizeof *t);
    size_t i;
    if (!t)
        return NULL;
    memcpy(t, src, sizeof *t);
    iw_path_init(&t->path);
    for (i = 0; i < src->path.len; i++)
        iw_path_push(&t->path, src->path.ports[i]);
    iw_path_init(&t->from);
    for (i = 0; i < src->from.len; i++)
        iw_path_push(&t->from, src->from.ports[i]);
    if (src->payload_len > 0) {
        t->payload = (uint8_t *)malloc(src->payload_len);
        if (!t->payload) {
            t->payload_len = 0;
        } else {
            memcpy(t->payload, src->payload, src->payload_len);
        }
    } else {
        t->payload = NULL;
        t->payload_len = 0;
    }
    return t;
}

static int info_equal(const iw_notify_info *a, const iw_notify_info *b)
{
    size_t i;
    if (a->seq != b->seq)
        return 0;
    if (a->path.len != b->path.len)
        return 0;
    for (i = 0; i < a->path.len; i++)
        if (a->path.ports[i] != b->path.ports[i])
            return 0;
    return 1;
}

static void sign_info(iw_router *r, iw_notify_info *info)
{
    size_t cap = 10 + (info->path.len + 1) * 10;
    uint8_t *bs = (uint8_t *)malloc(cap);
    size_t n;
    if (!bs)
        return;
    n = iw_notify_info_bytes_for_sig(info, bs);
    iw_crypto_sign(&r->crypto->privateKey, bs, n, (iw_signature *)info->sig);
    free(bs);
}

static int notify_check(const iw_path_notify *nt)
{
    iw_pubkey src;
    iw_signature sig;
    size_t cap = 10 + (nt->info.path.len + 1) * 10;
    uint8_t *bs = (uint8_t *)malloc(cap);
    size_t n;
    int ok;
    if (!bs)
        return 0;
    memcpy(src.b, nt->source, 32);
    memcpy(sig.b, nt->info.sig, 64);
    n = iw_notify_info_bytes_for_sig(&nt->info, bs);
    ok = iw_crypto_verify(&src, bs, n, &sig);
    free(bs);
    return ok;
}

/* Go _sendLookup */
static void send_lookup(iw_router *r, const iw_pubkey *dest)
{
    iw_pathinfo *info = path_get(r, dest);
    if (info) {
        if (r->now_ms - info->req_time_ms < r->cfg->path_throttle_ms)
            return; /* don't flood */
        info->req_time_ms = r->now_ms;
    }
    {
        iw_pubkey self = pf_self(r);
        iw_pubkey root;
        iw_path from;
        iw_path_lookup lk;
        iw_path_init(&from);
        memset(&lk, 0, sizeof lk);
        iw_path_init(&lk.from);
        iw_router_root_path(r, &self, &root, &from);
        {
            size_t i;
            for (i = 0; i < from.len; i++)
                iw_path_push(&lk.from, from.ports[i]);
        }
        memcpy(lk.source, self.b, 32);
        memcpy(lk.dest, dest->b, 32);
        iw_pf_handle_lookup(r, &self, &lk);
        iw_path_free(&lk.from);
        iw_path_free(&from);
    }
}

void iw_pf_handle_lookup(iw_router *r, const iw_pubkey *from,
                         const iw_path_lookup *lk)
{
    {
        size_t n = iw_lookup_size(lk);
        uint8_t *body = (uint8_t *)malloc(n);
        if (body) {
            iw_pubkey src, dst;
            iw_lookup_encode(lk, body);
            memcpy(src.b, lk->source, 32);
            memcpy(dst.b, lk->dest, 32);
            iw_blm_multicast(r, IW_WT_PATH_LOOKUP, &src, &dst, body, n, from);
            free(body);
        }
    }
    {
        iw_pubkey dkey, skey, dx, sx;
        memcpy(dkey.b, lk->dest, 32);
        memcpy(skey.b, lk->source, 32);
        dx = iw_blm_xkey(r, &dkey);
        sx = iw_blm_xkey(r, &pf_self(r));
        if (iw_pubkey_equal(&dx, &sx)) {
            iw_path_notify nt;
            iw_pubkey root;
            iw_path own;
            iw_pubkey selfk = pf_self(r);
            memset(&nt, 0, sizeof nt);
            iw_path_init(&nt.path);
            iw_path_init(&nt.info.path);
            {
                size_t i;
                for (i = 0; i < lk->from.len; i++)
                    iw_path_push(&nt.path, lk->from.ports[i]);
            }
            nt.watermark = UINT64_MAX;
            memcpy(nt.source, selfk.b, 32);
            memcpy(nt.dest, lk->source, 32);
            nt.info.seq = r->now_ms / 1000;
            iw_path_init(&own);
            iw_router_root_path(r, &selfk, &root, &own);
            path_assign(&nt.info.path, &own);
            iw_path_free(&own);
            if (!info_equal(&r->pf_info, &nt.info)) {
                sign_info(r, &nt.info);
                r->pf_info.seq = nt.info.seq;
                path_assign(&r->pf_info.path, &nt.info.path);
                memcpy(r->pf_info.sig, nt.info.sig, 64);
            } else {
                nt.info.seq = r->pf_info.seq;
                path_assign(&nt.info.path, &r->pf_info.path);
                memcpy(nt.info.sig, r->pf_info.sig, 64);
            }
            iw_pf_handle_notify(r, &selfk, &nt);
            iw_notify_free(&nt);
        }
    }
}

void iw_pf_handle_notify(iw_router *r, const iw_pubkey *from,
                         const iw_path_notify *nt)
{
    uint64_t wm;
    iw_peer *p;
    (void)from;

    wm = nt->watermark;
    p = iw_router_lookup(r, &nt->path, &wm);
    if (p) {
        iw_path_notify fwd = *nt;
        size_t n;
        uint8_t *body;
        iw_pubkey src, dst;
        fwd.watermark = wm;
        n = iw_notify_size(&fwd);
        body = (uint8_t *)malloc(n);
        if (body) {
            iw_notify_encode(&fwd, body);
            memcpy(src.b, fwd.source, 32);
            memcpy(dst.b, fwd.dest, 32);
            p->ops->queued(p, IW_WT_PATH_NOTIFY, &src, &dst, body, n);
        }
        return;
    }

    {
        iw_pubkey dest, src;
        iw_pathinfo *info;
        memcpy(dest.b, nt->dest, 32);
        if (!iw_pubkey_equal(&dest, &pf_self(r))) {
            return;
        }
        memcpy(src.b, nt->source, 32);
        info = path_get(r, &src);
        if (info) {
            iw_notify_info nfo;
            if (nt->info.seq <= info->seq) {
                return;
            }
            memset(&nfo, 0, sizeof nfo);
            iw_path_init(&nfo.path);
            nfo.seq = nt->info.seq;
            path_assign(&nfo.path, &info->path);
            memcpy(nfo.sig, nt->info.sig, 64);
            if (info_equal(&nfo, &nt->info)) {
                iw_path_free(&nfo.path);
                return;
            }
            iw_path_free(&nfo.path);
            if (!notify_check(nt)) {
                return;
            }
            iw_rt_cancel(r, IW_RT_PATH, &src);
            iw_rt_add(r, IW_RT_PATH, &src,
                      r->now_ms + r->cfg->path_timeout_ms);
        } else {
            iw_pubkey xform = iw_blm_xkey(r, &src);
            iw_rumor *rumor = (iw_rumor *)iw_pkey_map_get(r->rumors, &xform);
            iw_pathinfo ni;
            if (!rumor) {
                return;
            }
            if (!notify_check(nt)) {
                return;
            }
            memset(&ni, 0, sizeof ni);
            iw_path_init(&ni.path);
            ni.req_time_ms = r->now_ms;
            iw_rt_add(r, IW_RT_PATH, &src,
                      r->now_ms + r->cfg->path_timeout_ms);
            if (rumor->traffic) {
                iw_pubkey rd;
                memcpy(rd.b, rumor->traffic->dest, 32);
                if (iw_pubkey_equal(&rd, &src)) {
                    ni.traffic = rumor->traffic;
                    rumor->traffic = NULL;
                }
            }
            path_assign(&ni.path, &nt->info.path);
            ni.seq = nt->info.seq;
            ni.broken = 0;
            {
                iw_traffic *tr = ni.traffic;
                ni.traffic = NULL;
                path_store(r, &src, &ni);
                if (r->cfg->path_notify)
                    r->cfg->path_notify(r->cfg->path_notify_context, src.b);
                if (tr) {
                    iw_pf_handle_traffic(r, tr);
                } else {
                }
            }
            return;
        }
        /* common tail (existing-info branch) */
        {
            iw_traffic *tr;
            path_assign(&info->path, &nt->info.path);
            info->seq = nt->info.seq;
            info->broken = 0;
            tr = info->traffic;
            info->traffic = NULL;
            path_store(r, &src, info);
            if (r->cfg->path_notify)
                r->cfg->path_notify(r->cfg->path_notify_context, src.b);
            if (tr)
                iw_pf_handle_traffic(r, tr);
        }
    }
}

void iw_pf_rumor_send_lookup(iw_router *r, const iw_pubkey *dest)
{
    iw_pubkey xform = iw_blm_xkey(r, dest);
    iw_rumor *rumor = (iw_rumor *)iw_pkey_map_get(r->rumors, &xform);
    if (rumor) {
        if (r->now_ms - rumor->send_time_ms < r->cfg->path_throttle_ms)
            return;
        rumor->send_time_ms = r->now_ms;
        iw_rt_cancel(r, IW_RT_RUMOR, &xform);
        iw_rt_add(r, IW_RT_RUMOR, &xform,
                  r->now_ms + r->cfg->path_timeout_ms);
    } else {
        iw_rumor nr;
        memset(&nr, 0, sizeof nr);
        nr.send_time_ms = r->now_ms;
        rumor_store(r, &xform, &nr);
        iw_rt_add(r, IW_RT_RUMOR, &xform,
                  r->now_ms + r->cfg->path_timeout_ms);
    }
    send_lookup(r, dest);
}

void iw_pf_handle_traffic(iw_router *r, iw_traffic *tr)
{
    iw_pubkey dest;
    iw_pathinfo *info;
    memcpy(dest.b, tr->dest, 32);
    info = path_get(r, &dest);
    if (info) {
        iw_pubkey root;
        iw_path from;
        path_assign(&tr->path, &info->path);
        iw_path_init(&from);
        iw_router_root_path(r, &pf_self(r), &root, &from);
        path_assign(&tr->from, &from);
        iw_path_free(&from);
        if (info->traffic)
            traffic_destroy(info->traffic);
        info->traffic = traffic_clone(tr);
        iw_router_deliver(r, tr);
    } else {
        iw_pubkey xform = iw_blm_xkey(r, &dest);
        iw_rumor *rumor = (iw_rumor *)iw_pkey_map_get(r->rumors, &xform);
        if (!rumor) {
            iw_rumor nr;
            memset(&nr, 0, sizeof nr);
            nr.send_time_ms = r->now_ms - r->cfg->path_throttle_ms;
            rumor_store(r, &xform, &nr);
            iw_rt_add(r, IW_RT_RUMOR, &xform,
                      r->now_ms + r->cfg->path_timeout_ms);
            rumor = (iw_rumor *)iw_pkey_map_get(r->rumors, &xform);
        }
        if (!rumor) {
            traffic_destroy(tr);
            return;
        }
        if (rumor->traffic)
            traffic_destroy(rumor->traffic);
        /* Cache BEFORE sending: a synchronous transport can deliver the
         * notify back inside the call below (Go's actor ordering makes
         * this assignment happen first). */
        rumor->traffic = tr;
        iw_pf_rumor_send_lookup(r, &dest);
    }
}

void iw_pf_do_broken(iw_router *r, const iw_traffic *tr)
{
    iw_path_broken br;
    size_t i;
    memset(&br, 0, sizeof br);
    iw_path_init(&br.path);
    for (i = 0; i < tr->from.len; i++)
        iw_path_push(&br.path, tr->from.ports[i]);
    br.watermark = UINT64_MAX;
    memcpy(br.source, tr->source, 32);
    memcpy(br.dest, tr->dest, 32);
    iw_pf_handle_broken(r, &br);
    iw_broken_free(&br);
}

void iw_pf_handle_broken(iw_router *r, const iw_path_broken *br)
{
    uint64_t wm = br->watermark;
    iw_peer *p = iw_router_lookup(r, &br->path, &wm);
    if (p) {
        iw_path_broken fwd = *br;
        size_t n;
        uint8_t *body;
        iw_pubkey src, dst;
        fwd.watermark = wm;
        n = iw_broken_size(&fwd);
        body = (uint8_t *)malloc(n);
        if (body) {
            iw_broken_encode(&fwd, body);
            memcpy(src.b, fwd.source, 32);
            memcpy(dst.b, fwd.dest, 32);
            p->ops->queued(p, IW_WT_PATH_BROKEN, &src, &dst, body, n);
        }
        return;
    }
    {
        iw_pubkey src, dst;
        memcpy(src.b, br->source, 32);
        if (!iw_pubkey_equal(&src, &pf_self(r)))
            return;
        memcpy(dst.b, br->dest, 32);
        {
            iw_pathinfo *info = path_get(r, &dst);
            if (info) {
                info->broken = 1;
                send_lookup(r, &dst);
            }
        }
    }
}

void iw_pf_reset_timeout(iw_router *r, const iw_pubkey *key)
{
    iw_pathinfo *info = path_get(r, key);
    if (info && !info->broken) {
        iw_rt_cancel(r, IW_RT_PATH, key);
        iw_rt_add(r, IW_RT_PATH, key, r->now_ms + r->cfg->path_timeout_ms);
    }
}

void iw_pf_timer_fire(iw_router *r, int kind, const iw_pubkey *key)
{
    if (kind == IW_RT_PATH) {
        iw_pathinfo *info = path_get(r, key);
        if (!info)
            return;
        iw_pkey_map_del(r->paths, key);
        if (info->traffic)
            traffic_destroy(info->traffic);
        iw_path_free(&info->path);
        free(info);
    } else if (kind == IW_RT_RUMOR) {
        iw_rumor *rumor = (iw_rumor *)iw_pkey_map_get(r->rumors, key);
        if (!rumor)
            return;
        iw_pkey_map_del(r->rumors, key);
        if (rumor->traffic)
            traffic_destroy(rumor->traffic);
        free(rumor);
    }
}

void iw_pf_init(iw_router *r)
{
    memset(&r->pf_info, 0, sizeof r->pf_info);
    iw_path_init(&r->pf_info.path);
    sign_info(r, &r->pf_info);
}

void iw_pf_destroy(iw_router *r)
{
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_pathinfo *v = (iw_pathinfo *)iw_pkey_map_next(r->paths, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->paths, &k);
        if (v->traffic)
            traffic_destroy(v->traffic);
        iw_path_free(&v->path);
        free(v);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_rumor *v = (iw_rumor *)iw_pkey_map_next(r->rumors, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->rumors, &k);
        if (v->traffic)
            traffic_destroy(v->traffic);
        free(v);
    }
    iw_path_free(&r->pf_info.path);
}

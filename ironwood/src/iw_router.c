/* ironwood-c: router core (network/router.go). */
#include "ironwood/iw_router.h"

#include <stdlib.h>
#include <string.h>

int iw_router_update(iw_router *r, const iw_announce *ann); /* below */
static void send_reqs(iw_router *r);

/* ---- keylist ---- */

void iw_keylist_init(iw_keylist *l)
{
    l->k = NULL;
    l->len = 0;
    l->cap = 0;
}

void iw_keylist_free(iw_keylist *l)
{
    free(l->k);
    iw_keylist_init(l);
}

void iw_keylist_push(iw_keylist *l, const iw_pubkey *key)
{
    if (l->len == l->cap) {
        size_t ncap = l->cap ? l->cap * 2 : 8;
        iw_pubkey *nk = (iw_pubkey *)realloc(l->k, ncap * sizeof *nk);
        if (!nk)
            return; /* best-effort: lists are short */
        l->k = nk;
        l->cap = ncap;
    }
    l->k[l->len++] = *key;
}

int iw_keylist_contains(const iw_keylist *l, const iw_pubkey *key)
{
    size_t i;
    for (i = 0; i < l->len; i++)
        if (iw_pubkey_equal(&l->k[i], key))
            return 1;
    return 0;
}

/* ---- small helpers ---- */

static uint64_t min64(uint64_t a, uint64_t b) { return a < b ? a : b; }

#define self_key(r) ((r)->crypto->publicKey)

static iw_rnode *node_get(iw_router *r, const iw_pubkey *key)
{
    return (iw_rnode *)iw_pkey_map_get(r->nodes, key);
}

static iw_router_info *info_get(iw_router *r, const iw_pubkey *key)
{
    return (iw_router_info *)iw_pkey_map_get(r->infos, key);
}

static void info_store(iw_router *r, const iw_pubkey *key,
                       const iw_router_info *info)
{
    iw_router_info *nc = (iw_router_info *)malloc(sizeof *nc);
    iw_router_info *old;
    if (!nc)
        return;
    *nc = *info;
    old = (iw_router_info *)iw_pkey_map_set(r->infos, key, nc);
    free(old);
}

static void cache_store(iw_router *r, const iw_pubkey *key, iw_rpath *rp)
{
    iw_rpath *old = (iw_rpath *)iw_pkey_map_set(r->cache, key, rp);
    if (old) {
        iw_path_free(&old->path);
        free(old);
    }
}

/* ---- timers ---- */

void iw_rt_cancel(iw_router *r, int kind, const iw_pubkey *key)
{
    size_t i;
    for (i = 0; i < r->ntimers; i++) {
        if (r->timers[i].kind == kind &&
            (kind == IW_RT_MAINT || iw_pubkey_equal(&r->timers[i].key, key))) {
            r->timers[i] = r->timers[r->ntimers - 1];
            r->ntimers--;
            return;
        }
    }
}

void iw_rt_add(iw_router *r, int kind, const iw_pubkey *key,
                      uint64_t due_ms)
{
    iw_rtimer t;
    iw_rt_cancel(r, kind, key); /* replace: one timer per (kind, key) */
    if (r->ntimers == r->timers_cap) {
        size_t ncap = r->timers_cap ? r->timers_cap * 2 : 8;
        iw_rtimer *nt = (iw_rtimer *)realloc(r->timers, ncap * sizeof *nt);
        if (!nt)
            return;
        r->timers = nt;
        r->timers_cap = ncap;
    }
    t.kind = kind;
    if (key)
        t.key = *key;
    else
        memset(&t.key, 0, sizeof t.key);
    t.due_ms = due_ms;
    r->timers[r->ntimers++] = t;
}

/* ---- ancestry ---- */

static void backwards_ancestry(iw_router *r, const iw_pubkey *key,
                               iw_keylist *out)
{
    iw_pubkey here = *key;
    for (;;) {
        iw_router_info *info;
        if (iw_keylist_contains(out, &here))
            return;
        info = info_get(r, &here);
        if (!info)
            return; /* dead end */
        iw_keylist_push(out, &here);
        here = info->parent;
    }
}

iw_keylist *iw_router_ancestry(iw_router *r, const iw_pubkey *key,
                               iw_keylist *out)
{
    size_t left, right;
    out->len = 0;
    backwards_ancestry(r, key, out);
    for (left = 0, right = out->len; left + 1 < right; left++, right--) {
        iw_pubkey tmp = out->k[left];
        out->k[left] = out->k[right - 1];
        out->k[right - 1] = tmp;
    }
    return out;
}

static void update_ancestries(iw_router *r)
{
    size_t it = 0;
    iw_pubkey pkey;
    iw_rnode *n;
    while ((n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &pkey)) != NULL) {
        iw_keylist anc;
        iw_keylist *old;
        int diff = 0;
        size_t i;
        iw_keylist_init(&anc);
        iw_router_ancestry(r, &pkey, &anc);
        old = (iw_keylist *)iw_pkey_map_get(r->ancs, &pkey);
        if (!old || old->len != anc.len)
            diff = 1;
        else {
            for (i = 0; i < anc.len; i++) {
                if (!iw_pubkey_equal(&old->k[i], &anc.k[i])) {
                    diff = 1;
                    break;
                }
            }
        }
        if (diff) {
            iw_keylist *store = (iw_keylist *)malloc(sizeof *store);
            if (store) {
                iw_keylist *prev;
                *store = anc;              /* transfer ownership */
                iw_keylist_init(&anc);
                prev = (iw_keylist *)iw_pkey_map_set(r->ancs, &pkey, store);
                if (prev) {
                    iw_keylist_free(prev);
                    free(prev);
                }
            }
        }
        iw_keylist_free(&anc);
    }
}

/* ---- root/path cache ---- */

void iw_router_root_path(iw_router *r, const iw_pubkey *dest,
                         iw_pubkey *root_out, iw_path *path_out)
{
    iw_rpath *cached;
    iw_keylist visited;
    iw_path ports;
    iw_pubkey next = *dest;
    iw_pubkey root = *dest;
    int bad = 0;

    cached = (iw_rpath *)iw_pkey_map_get(r->cache, dest);
    if (cached) {
        size_t i;
        *root_out = cached->root;
        path_out->len = 0;
        for (i = 0; i < cached->path.len; i++)
            iw_path_push(path_out, cached->path.ports[i]);
        return;
    }

    iw_keylist_init(&visited);
    iw_path_init(&ports);
    for (;;) {
        iw_router_info *info;
        if (iw_keylist_contains(&visited, &next)) {
            bad = 1; /* loop */
            break;
        }
        info = info_get(r, &next);
        if (!info) {
            bad = 1; /* dead end */
            break;
        }
        root = next;
        iw_keylist_push(&visited, &next);
        if (iw_pubkey_equal(&next, &info->parent))
            break; /* reached root */
        iw_path_push(&ports, info->res.port);
        next = info->parent;
    }
    iw_keylist_free(&visited);
    if (bad) {
        iw_path_free(&ports);
        *root_out = *dest;
        path_out->len = 0;
        return;
    }
    /* reverse: built node->root, want root->node */
    {
        size_t left = 0, right = ports.len;
        while (left + 1 < right) {
            uint64_t tmp = ports.ports[left];
            ports.ports[left] = ports.ports[right - 1];
            ports.ports[right - 1] = tmp;
            left++;
            right--;
        }
    }
    {
        iw_rpath *rp = (iw_rpath *)malloc(sizeof *rp);
        if (rp) {
            size_t i;
            rp->root = root;
            iw_path_init(&rp->path);
            for (i = 0; i < ports.len; i++)
                iw_path_push(&rp->path, ports.ports[i]);
            cache_store(r, dest, rp);
        }
    }
    *root_out = root;
    path_out->len = 0;
    {
        size_t i;
        for (i = 0; i < ports.len; i++)
            iw_path_push(path_out, ports.ports[i]);
    }
    iw_path_free(&ports);
}

static void reset_cache(iw_router *r)
{
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_rpath *v = (iw_rpath *)iw_pkey_map_next(r->cache, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->cache, &k);
        iw_path_free(&v->path);
        free(v);
    }
}

/* ---- distance walk (Go _getRootAndDists) ---- */

typedef struct iw_distwalk {
    iw_pubkey keys[256];
    uint64_t dists[256];
    size_t n;
} iw_distwalk;

static int root_and_dists(iw_router *r, const iw_pubkey *dest,
                          iw_pubkey *root_out, iw_distwalk *dw)
{
    iw_pubkey next = *dest;
    uint64_t dist = 0;
    dw->n = 0;
    for (;;) {
        iw_router_info *info;
        size_t i;
        int seen = 0;
        for (i = 0; i < dw->n; i++)
            if (iw_pubkey_equal(&dw->keys[i], &next))
                seen = 1;
        if (seen)
            return 0; /* loop -> invalid */
        info = info_get(r, &next);
        if (!info)
            return 0; /* incomplete */
        if (dw->n >= 256)
            return 0;
        dw->keys[dw->n] = next;
        dw->dists[dw->n] = dist;
        dw->n++;
        if (iw_pubkey_equal(&info->parent, &next)) {
            *root_out = next;
            return 1;
        }
        dist++;
        next = info->parent;
    }
}

static uint64_t dist_get(const iw_distwalk *dw, const iw_pubkey *key)
{
    size_t i;
    for (i = 0; i < dw->n; i++)
        if (iw_pubkey_equal(&dw->keys[i], key))
            return dw->dists[i];
    return UINT64_MAX;
}

static int dist_has(const iw_distwalk *dw, const iw_pubkey *key)
{
    size_t i;
    for (i = 0; i < dw->n; i++)
        if (iw_pubkey_equal(&dw->keys[i], key))
            return 1;
    return 0;
}

/* Go _getDist */
static uint64_t get_dist(iw_router *r, const iw_path *dest_path,
                         const iw_pubkey *key)
{
    iw_pubkey key_root, self_root;
    iw_path key_path, self_path;
    iw_router_info *root_info;
    size_t end, idx, common = 0;
    uint64_t dist;

    iw_path_init(&key_path);
    iw_path_init(&self_path);
    iw_router_root_path(r, key, &key_root, &key_path);
    root_info = info_get(r, &key_root);
    if (!root_info || !iw_pubkey_equal(&root_info->parent, &key_root)) {
        iw_path_free(&key_path);
        iw_path_free(&self_path);
        return UINT64_MAX;
    }
    iw_router_root_path(r, &self_key(r), &self_root, &self_path);
    if (!iw_pubkey_equal(&key_root, &self_root)) {
        iw_path_free(&key_path);
        iw_path_free(&self_path);
        return UINT64_MAX;
    }
    end = dest_path->len;
    if (key_path.len < end)
        end = key_path.len;
    for (idx = 0; idx < end; idx++) {
        if (key_path.ports[idx] == dest_path->ports[idx])
            common++;
        else
            break;
    }
    dist = (uint64_t)(key_path.len + dest_path->len) - 2 * common;
    iw_path_free(&key_path);
    iw_path_free(&self_path);
    return dist;
}

/* Go _lookup */
iw_peer *iw_router_lookup(iw_router *r, const iw_path *path,
                          uint64_t *watermark)
{
    iw_peer *best = NULL;
    uint64_t best_dist = UINT64_MAX;
    uint64_t best_cost = UINT64_MAX;
    iw_peer **candidates = NULL;
    size_t ncand = 0, cap = 0;
    size_t it = 0;
    iw_pubkey k;
    iw_rnode *n;

    if (watermark) {
        uint64_t dist = get_dist(r, path, &self_key(r));
        if (dist < *watermark) {
            best_dist = dist;
            *watermark = dist;
        } else {
            return NULL;
        }
    }

    while ((n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &k)) != NULL) {
        uint64_t dist = get_dist(r, path, &k);
        if (dist < best_dist) {
            /* 0.5.16 (_lookup): keep only links with the lowest priority
             * value for this peer. */
            uint8_t prio = 0xff;
            size_t start = ncand;
            size_t i;
            for (i = 0; i < n->len; i++) {
                iw_peer *p = n->peers[i];
                if (p->prio < prio) {
                    ncand = start;
                    prio = p->prio;
                }
                if (p->prio == prio) {
                    if (ncand == cap) {
                        size_t ncap = cap ? cap * 2 : 16;
                        iw_peer **na = (iw_peer **)realloc(candidates,
                                                           ncap * sizeof *na);
                        if (!na)
                            goto done;
                        candidates = na;
                        cap = ncap;
                    }
                    candidates[ncand++] = p;
                }
            }
        }
    }

    best_cost = UINT64_MAX;
    best_dist = UINT64_MAX;
    {
        size_t i;
        for (i = 0; i < ncand; i++) {
            iw_peer *p = candidates[i];
            uint64_t cost = p->lag_ns / 1000000; /* lag.Milliseconds() */
            uint64_t dist;
            int accept = 0;
            if (cost == 0)
                cost = 1;
            dist = get_dist(r, path, &p->key);
            if (best == NULL) {
                accept = 1;
            } else if (cost * dist < best_cost * best_dist) {
                accept = 1;
            } else if (cost * dist > best_cost * best_dist) {
                continue;
            } else if (dist < best_dist) {
                accept = 1;
            } else if (dist > best_dist) {
                continue;
            } else if (cost < best_cost) {
                accept = 1;
            } else if (cost > best_cost) {
                continue;
            } else if (p->order < best->order) {
                accept = 1;
            }
            if (accept) {
                best = p;
                best_cost = cost;
                best_dist = dist;
            }
        }
    }
done:
    free(candidates);
    return best;
}

/* Go _fix */
static void fix_parent(iw_router *r)
{
    iw_pubkey best_root = self_key(r);
    iw_pubkey best_parent = self_key(r);
    uint64_t best_cost = UINT64_MAX;
    iw_pubkey selfk = self_key(r);
    iw_router_info *selfp = info_get(r, &selfk);
    iw_router_info self;
    size_t it = 0;
    iw_pubkey pk;
    iw_sig_res *res;
    int done = 0;
    int port_changed;

    if (selfp)
        self = *selfp;
    else
        memset(&self, 0, sizeof self);

    /* current parent -> a better root? */
    {
        iw_rnode *pn = node_get(r, &self.parent);
        if (pn) {
            iw_pubkey root;
            iw_distwalk dw;
            if (root_and_dists(r, &selfk, &root, &dw) &&
                iw_pubkey_less(&root, &best_root)) {
                uint64_t cost = UINT64_MAX;
                uint64_t d = dist_get(&dw, &root);
                size_t i;
                for (i = 0; i < pn->len; i++) {
                    uint64_t lagms = pn->peers[i]->lag_ns / 1000000;
                    uint64_t costp = lagms ? lagms : 1;
                    uint64_t c = d * costp;
                    if (c < cost)
                        cost = c;
                }
                best_root = root;
                best_parent = self.parent;
                best_cost = cost;
            }
        }
    }

    /* responses: maybe a better root/parent */
    while ((res = (iw_sig_res *)iw_pkey_map_next(r->ress, &it, &pk)) != NULL) {
        iw_pubkey proot;
        iw_distwalk dw;
        uint64_t cost = UINT64_MAX;
        iw_rnode *pn;
        size_t i;
        if (!info_get(r, &pk))
            continue;
        if (!root_and_dists(r, &pk, &proot, &dw))
            continue;
        if (dist_has(&dw, &selfk))
            continue; /* would loop through us */
        pn = node_get(r, &pk);
        if (!pn)
            continue;
        for (i = 0; i < pn->len; i++) {
            uint64_t lagms = pn->peers[i]->lag_ns / 1000000;
            uint64_t costp = lagms ? lagms : 1;
            uint64_t c = (dist_get(&dw, &proot) + 1) * costp;
            if (c < cost)
                cost = c;
        }
        if (iw_pubkey_less(&proot, &best_root)) {
            best_root = proot;
            best_parent = pk;
            best_cost = cost;
        } else if (!iw_pubkey_equal(&proot, &best_root)) {
            continue;
        }
        if ((r->refresh && cost * 2 < best_cost) ||
            (!iw_pubkey_equal(&best_parent, &self.parent) &&
             cost < best_cost)) {
            best_root = proot;
            best_parent = pk;
            best_cost = cost;
        }
    }

    /* 0.5.16: the same parent can assign us a different port after a
     * reconnect, so our announced coordinates must follow even when the
     * parent key itself has not changed. */
    res = (iw_sig_res *)iw_pkey_map_get(r->ress, &best_parent);
    port_changed = (res != NULL && res->port != self.res.port);
    if (r->refresh || r->do_root1 || r->do_root2 ||
        !iw_pubkey_equal(&best_parent, &self.parent) || port_changed) {
        /* case1: somebody else should be root */
        if (res && !iw_pubkey_equal(&best_root, &selfk)) {
            iw_router_info info;
            iw_announce ann;
            uint8_t bs[128];
            size_t n;
            memset(&info, 0, sizeof info);
            info.parent = best_parent;
            info.res = *res;
            n = iw_sig_res_bytes_for_sig(res, selfk.b, best_parent.b, bs);
            iw_crypto_sign(&r->crypto->privateKey, bs, n, (iw_signature *)info.sig);
            memset(&ann, 0, sizeof ann);
            memcpy(ann.key, selfk.b, 32);
            memcpy(ann.parent, info.parent.b, 32);
            ann.res = info.res;
            memcpy(ann.sig, info.sig, 64);
            if (iw_router_update(r, &ann)) {
                r->refresh = 0;
                r->do_root1 = 0;
                r->do_root2 = 0;
                send_reqs(r);
                done = 1;
            }
        }
        /* case2: become root */
        if (!done && r->do_root2) {
            iw_sig_req req;
            iw_sig_res sres;
            iw_announce ann;
            uint8_t bs[128];
            size_t n;
            memset(&req, 0, sizeof req);
            iw_random_bytes((uint8_t *)&req.nonce, 8);
            req.seq = selfp ? selfp->res.req.seq + 1 : 1;
            memset(&sres, 0, sizeof sres);
            sres.req = req;
            sres.port = 0;
            n = iw_sig_res_bytes_for_sig(&sres, selfk.b, selfk.b, bs);
            iw_crypto_sign(&r->crypto->privateKey, bs, n, (iw_signature *)sres.psig);
            memset(&ann, 0, sizeof ann);
            memcpy(ann.key, selfk.b, 32);
            memcpy(ann.parent, selfk.b, 32);
            ann.res = sres;
            memcpy(ann.sig, sres.psig, 64);
            r->refresh = 0;
            r->do_root1 = 0;
            r->do_root2 = 0;
            if (iw_router_update(r, &ann))
                send_reqs(r);
            done = 1;
        }
        /* case3: first step toward self-rooting */
        if (!done && !r->do_root1) {
            r->do_root1 = 1;
        }
        /* default: no-op */
    }
}

/* Go _update: returns1 if accepted */
int iw_router_update(iw_router *r, const iw_announce *ann)
{
    iw_pubkey akey, aparent;
    iw_router_info *have;
    iw_router_info old;

    memcpy(akey.b, ann->key, 32);
    memcpy(aparent.b, ann->parent, 32);
    have = info_get(r, &akey);

    if (have) {
        old = *have;
        /* XXX DO NOT CHANGE: must match every node (Go router.go) */
        if (old.res.req.seq > ann->res.req.seq)
            return 0;
        if (old.res.req.seq < ann->res.req.seq) {
            /* newer seq: accept */
        } else if (iw_pubkey_less(&old.parent, &aparent)) {
            return 0; /* same seq, worse parent */
        } else if (iw_pubkey_less(&aparent, &old.parent)) {
            /* same seq, better parent: accept */
        } else if (ann->res.req.nonce < old.res.req.nonce) {
            /* same seq+parent, lower nonce: accept */
        } else {
            return 0;
        }
    }

    /* clean sent bookkeeping + cache for this key */
    {
        size_t it = 0;
        iw_pubkey k;
        iw_rnode *n;
        while ((n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &k)) != NULL)
            iw_pkey_map_del(n->sent, &akey);
    }
    reset_cache(r);

    /* save info */
    {
        iw_router_info info;
        info.parent = aparent;
        info.res = ann->res;
        memcpy(info.sig, ann->sig, 64);
        info_store(r, &akey, &info);
    }

    /* one timer per key: refresh (self) or timeout (others) */
    iw_rt_cancel(r, IW_RT_REFRESH, &akey);
    iw_rt_cancel(r, IW_RT_TIMEOUT, &akey);
    if (iw_pubkey_equal(&akey, &self_key(r)))
        iw_rt_add(r, IW_RT_REFRESH, &akey,
                  r->now_ms + r->cfg->router_refresh_ms);
    else
        iw_rt_add(r, IW_RT_TIMEOUT, &akey,
                  r->now_ms + r->cfg->router_timeout_ms);
    return 1;
}

/* ---- signature helpers ---- */

int iw_sig_res_check(const iw_sig_res *res, const iw_pubkey *node,
                     const iw_pubkey *parent)
{
    uint8_t bs[128];
    size_t n;
    if (res->port == 0 && !iw_pubkey_equal(node, parent))
        return 0;
    n = iw_sig_res_bytes_for_sig(res, node->b, parent->b, bs);
    return iw_crypto_verify(parent, bs, n, (const iw_signature *)res->psig);
}

int iw_announce_check(const iw_announce *ann)
{
    iw_pubkey key, parent;
    iw_signature sig;
    uint8_t bs[128];
    size_t n;
    memcpy(key.b, ann->key, 32);
    memcpy(parent.b, ann->parent, 32);
    if (ann->res.port == 0 && !iw_pubkey_equal(&key, &parent))
        return 0;
    n = iw_sig_res_bytes_for_sig(&ann->res, ann->key, ann->parent, bs);
    memcpy(sig.b, ann->sig, 64);
    if (!iw_crypto_verify(&key, bs, n, &sig))
        return 0;
    memcpy(sig.b, ann->res.psig, 64);
    return iw_crypto_verify(&parent, bs, n, &sig);
}

/* ---- announcements out (Go _sendAnnounces) ---- */

static void get_announce(const iw_router_info *info, const iw_pubkey *key,
                         iw_announce *ann)
{
    memset(ann, 0, sizeof *ann);
    memcpy(ann->key, key->b, 32);
    memcpy(ann->parent, info->parent.b, 32);
    ann->res = info->res;
    memcpy(ann->sig, info->sig, 64);
}

static void send_announces(iw_router *r)
{
    iw_keylist self_anc, peer_anc, tosend;
    size_t it = 0;
    iw_pubkey peer_key;
    iw_rnode *n;

    iw_keylist_init(&self_anc);
    iw_keylist_init(&peer_anc);
    iw_keylist_init(&tosend);
    iw_router_ancestry(r, &self_key(r), &self_anc);

    while ((n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &peer_key)) != NULL) {
        size_t i;
        iw_announce *anns = NULL;
        size_t nanns = 0;
        tosend.len = 0;
        iw_router_ancestry(r, &peer_key, &peer_anc);

        for (i = 0; i < self_anc.len; i++) {
            if (!iw_pkey_map_get(n->sent, &self_anc.k[i])) {
                iw_keylist_push(&tosend, &self_anc.k[i]);
                iw_pkey_map_set(n->sent, &self_anc.k[i], (void *)1);
            }
        }
        for (i = 0; i < peer_anc.len; i++) {
            if (!iw_pkey_map_get(n->sent, &peer_anc.k[i])) {
                iw_keylist_push(&tosend, &peer_anc.k[i]);
                iw_pkey_map_set(n->sent, &peer_anc.k[i], (void *)1);
            }
        }
        if (tosend.len != 0)
            anns = (iw_announce *)malloc(tosend.len * sizeof *anns);
        for (i = 0; i < tosend.len; i++) {
            iw_router_info *info = info_get(r, &tosend.k[i]);
            if (info && anns)
                get_announce(info, &tosend.k[i], &anns[nanns++]);
        }
        if (anns) {
            size_t c;
            for (c = 0; c < n->len; c++) {
                size_t a;
                for (a = 0; a < nanns; a++)
                    n->peers[c]->ops->announce(n->peers[c], &anns[a]);
            }
            free(anns);
        }
    }
    iw_keylist_free(&self_anc);
    iw_keylist_free(&peer_anc);
    iw_keylist_free(&tosend);
}

/* ---- requests ---- */

static iw_sig_req *new_req(iw_router *r)
{
    iw_sig_req *q = (iw_sig_req *)malloc(sizeof *q);
    iw_router_info *cur;
    if (!q)
        return NULL;
    iw_random_bytes((uint8_t *)&q->nonce, 8);
    cur = info_get(r, &self_key(r));
    q->seq = cur ? cur->res.req.seq + 1 : 1;
    return q;
}

static void clear_reqs(iw_router *r)
{
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_sig_req *v = (iw_sig_req *)iw_pkey_map_next(r->reqs, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->reqs, &k);
        free(v);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_sig_res *v = (iw_sig_res *)iw_pkey_map_next(r->ress, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->ress, &k);
        free(v);
    }
}

static void send_reqs(iw_router *r)
{
    size_t it = 0;
    iw_pubkey k;
    iw_rnode *n;
    clear_reqs(r);
    while ((n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &k)) != NULL) {
        iw_sig_req *q = new_req(r);
        size_t i;
        if (!q)
            continue;
        free(iw_pkey_map_set(r->reqs, &k, q));
        for (i = 0; i < n->len; i++) {
            n->peers[i]->responded = 0;
            n->peers[i]->ops->sig_req(n->peers[i], q);
        }
    }
}

/* ---- maintenance (Go _doMaintenance) ---- */

static void do_maintenance(iw_router *r)
{
    if (!r->running)
        return;
    r->do_root2 = r->do_root2 || r->do_root1;
    reset_cache(r);
    update_ancestries(r);
    fix_parent(r);
    send_announces(r);
    iw_blm_maintenance(r);
}

/* ---- peer lifecycle ---- */

void iw_router_add_peer(iw_router *r, iw_peer *p)
{
    iw_rnode *n = node_get(r, &p->key);
    if (!n) {
        /* Port already assigned by the peers layer: Go has a single
         * allocator in peers.addPeer; router.ports just mirrors it. */
        n = (iw_rnode *)calloc(1, sizeof *n);
        if (!n)
            return;
        n->sent = iw_pkey_map_create();
        free(iw_pkey_map_set(r->nodes, &p->key, n));
        iw_blm_add_info(r, &p->key);
    } else {
        /* reuse node port; replay announcements sent over earlier conns */
        iw_keylist sent_keys;
        size_t it = 0;
        iw_pubkey k;
        p->port = n->peers[0]->port;
        iw_keylist_init(&sent_keys);
        while (iw_pkey_map_next(n->sent, &it, &k) != NULL)
            iw_keylist_push(&sent_keys, &k);
        {
            size_t i;
            for (i = 0; i < sent_keys.len; i++) {
                iw_router_info *info = info_get(r, &sent_keys.k[i]);
                if (info) {
                    iw_announce ann;
                    get_announce(info, &sent_keys.k[i], &ann);
                    p->ops->announce(p, &ann);
                }
            }
        }
        iw_keylist_free(&sent_keys);
    }
    if (n->len == n->cap) {
        size_t ncap = n->cap ? n->cap * 2 : 4;
        iw_peer **na = (iw_peer **)realloc(n->peers, ncap * sizeof *na);
        if (!na)
            return;
        n->peers = na;
        n->cap = ncap;
    }
    n->peers[n->len++] = p;
    p->lag_ns = IW_ROUTER_UNKNOWN_LAG;
    p->responded = 0;
    if (!iw_pkey_map_get(r->reqs, &p->key)) {
        iw_sig_req *q = new_req(r);
        if (q)
            free(iw_pkey_map_set(r->reqs, &p->key, q));
    }
    {
        iw_sig_req *q = (iw_sig_req *)iw_pkey_map_get(r->reqs, &p->key);
        if (q)
            p->ops->sig_req(p, q);
    }
    iw_blm_send(r, p);
}

int iw_router_remove_peer(iw_router *r, iw_peer *p)
{
    iw_rnode *n = node_get(r, &p->key);
    size_t i;
    if (!n)
        return IW_ERR_PEER_NOT_FOUND;
    for (i = 0; i < n->len; i++)
        if (n->peers[i] == p)
            break;
    if (i == n->len)
        return IW_ERR_PEER_NOT_FOUND;
    n->peers[i] = n->peers[n->len - 1];
    n->len--;
    p->lag_ns = IW_ROUTER_UNKNOWN_LAG;
    p->responded = 0;
    if (n->len == 0) {
        iw_sig_req *rq;
        iw_sig_res *rs;
        iw_keylist *anc;
        iw_rpath *rp;
        iw_pkey_map_del(r->nodes, &p->key);
        rq = (iw_sig_req *)iw_pkey_map_del(r->reqs, &p->key);
        free(rq);
        rs = (iw_sig_res *)iw_pkey_map_del(r->ress, &p->key);
        free(rs);
        anc = (iw_keylist *)iw_pkey_map_del(r->ancs, &p->key);
        if (anc) {
            iw_keylist_free(anc);
            free(anc);
        }
        rp = (iw_rpath *)iw_pkey_map_del(r->cache, &p->key);
        if (rp) {
            iw_path_free(&rp->path);
            free(rp);
        }
        iw_blm_remove_info(r, &p->key);
        free(n->peers);
        iw_pkey_map_destroy(n->sent);
        free(n);
        return 0;
    }
    /* Go: resend the current send-bloom to every remaining conn. */
    {
        size_t j;
        for (j = 0; j < n->len; j++)
            iw_blm_send(r, n->peers[j]);
    }
    return 0;
}

/* ---- inbound protocol ---- */

void iw_router_handle_request(iw_router *r, iw_peer *p, const iw_sig_req *req)
{
    iw_sig_res res;
    uint8_t bs[128];
    size_t n;
    memset(&res, 0, sizeof res);
    res.req = *req;
    res.port = p->port;
    n = iw_sig_res_bytes_for_sig(&res, p->key.b, self_key(r).b, bs);
    iw_crypto_sign(&r->crypto->privateKey, bs, n, (iw_signature *)res.psig);
    p->ops->sig_res(p, &res);
}

void iw_router_handle_response(iw_router *r, iw_peer *p, const iw_sig_res *res,
                               uint64_t rtt_ns)
{
    iw_sig_req *rq = (iw_sig_req *)iw_pkey_map_get(r->reqs, &p->key);
    iw_sig_req zero;
    memset(&zero, 0, sizeof zero);
    if (!rq)
        rq = &zero;
    if (rq->seq == res->req.seq && rq->nonce == res->req.nonce) {
        p->last_rtt_ns = rtt_ns;
        if (!iw_pkey_map_get(r->ress, &p->key)) {
            iw_sig_res *store = (iw_sig_res *)malloc(sizeof *store);
            if (store) {
                *store = *res;
                free(iw_pkey_map_set(r->ress, &p->key, store));
            }
        }
        if (!p->responded) {
            p->responded = 1;
            if (p->lag_ns == IW_ROUTER_UNKNOWN_LAG) {
                p->lag_ns = rtt_ns * 2; /* penalty: new link */
            } else {
                uint64_t prev = p->lag_ns;
                p->lag_ns = p->lag_ns * 7 / 8 + min64(rtt_ns, prev * 2) / 8;
            }
        }
    }
}

/* Go: info != oldInfo is a field-wise struct comparison. */
static int router_info_equal(const iw_router_info *a,
                             const iw_router_info *b)
{
    return iw_pubkey_equal(&a->parent, &b->parent) &&
           a->res.req.seq == b->res.req.seq &&
           a->res.req.nonce == b->res.req.nonce &&
           a->res.port == b->res.port &&
           memcmp(a->res.psig, b->res.psig, IW_SIG_SIZE) == 0 &&
           memcmp(a->sig, b->sig, IW_SIG_SIZE) == 0;
}

void iw_router_handle_announce(iw_router *r, iw_peer *p, const iw_announce *ann)
{
    iw_pubkey pkey = p->key;
    iw_rnode *n = node_get(r, &pkey);
    iw_pubkey akey;
    memcpy(akey.b, ann->key, 32);
    if (iw_router_update(r, ann)) {
        if (iw_pubkey_equal(&akey, &self_key(r)))
            r->refresh = 1; /* our seq reset while offline */
        if (n)
            iw_pkey_map_set(n->sent, &akey, (void *)1);
    } else {
        iw_router_info *info = info_get(r, &akey);
        if (n)
            iw_pkey_map_set(n->sent, &akey, (void *)1);
        if (info) {
            iw_router_info incoming;
            memset(&incoming, 0, sizeof incoming);
            incoming.parent = *(const iw_pubkey *)ann->parent;
            incoming.res = ann->res;
            memcpy(incoming.sig, ann->sig, 64);
            if (!router_info_equal(&incoming, info)) {
                /* they sent something worse: tell them what we know */
                iw_announce back;
                get_announce(info, &akey, &back);
                p->ops->announce(p, &back);
            }
        }
    }
}

void iw_router_handle_bloom(iw_router *r, iw_peer *p, const iw_bloom *b)
{
    iw_blm_handle(r, p, b);
}

void iw_router_handle_lookup(iw_router *r, iw_peer *p, const iw_path_lookup *lk)
{
    if (!iw_blm_is_on_tree(r, &p->key))
        return;
    iw_pf_handle_lookup(r, &p->key, lk);
}

void iw_router_handle_notify(iw_router *r, iw_peer *p, const iw_path_notify *nt)
{
    iw_pf_handle_notify(r, &p->key, nt);
}

void iw_router_handle_broken(iw_router *r, iw_peer *p, const iw_path_broken *br)
{
    (void)p;
    iw_pf_handle_broken(r, br);
}

/* ---- queued send helper ---- */

void iw_router_send_queued(iw_router *r, iw_peer *p, uint8_t wtype,
                           const iw_pubkey *src, const iw_pubkey *dst,
                           const uint8_t *body, size_t len)
{
    uint8_t *copy = (uint8_t *)malloc(len);
    (void)r;
    if (!copy)
        return;
    memcpy(copy, body, len);
    p->ops->queued(p, wtype, src, dst, copy, len);
}

/* ---- traffic ---- */

/* Go 0.5.16 handleTraffic: the destination key remains valid even if the
 * tree coordinates are stale, so traffic addressed to us is delivered
 * locally BEFORE any next-hop lookup. Only traffic addressed elsewhere is
 * forwarded, and only then reported broken. */
void iw_router_deliver(iw_router *r, iw_traffic *tr)
{
    iw_pubkey dest, src;
    memcpy(dest.b, tr->dest, 32);
    if (iw_pubkey_equal(&dest, &self_key(r))) {
        memcpy(src.b, tr->source, 32);
        iw_pf_reset_timeout(r, &src);
        if (r->pconn_ops && r->pconn_ops->handle_traffic)
            r->pconn_ops->handle_traffic(r->pconn_impl, tr);
        else {
            iw_traffic_free(tr);
            free(tr);
        }
        return;
    }
    {
        iw_peer *p = iw_router_lookup(r, &tr->path, &tr->watermark);
        if (p) {
            size_t n = iw_traffic_size(tr);
            uint8_t *body = (uint8_t *)malloc(n);
            if (body) {
                iw_traffic_encode(tr, body);
                p->ops->queued(p, IW_WT_TRAFFIC,
                               (const iw_pubkey *)tr->source,
                               (const iw_pubkey *)tr->dest, body, n);
            }
            iw_traffic_free(tr);
            free(tr);
            return;
        }
    }
    iw_pf_do_broken(r, tr);
    iw_traffic_free(tr);
    free(tr);
}

void iw_router_send_traffic(iw_router *r, iw_traffic *tr)
{
    iw_pf_handle_traffic(r, tr);
}

void iw_router_handle_traffic(iw_router *r, iw_peer *p, iw_traffic *tr)
{
    (void)p;
    iw_router_deliver(r, tr);
}

/* ---- tick ---- */

void iw_router_tick(iw_router *r, uint64_t now_ms)
{
    r->now_ms = now_ms;
    /* Go _shutdown stops only the maintenance timer; refresh/
     * timeout/path/rumor timers keep firing. IW_RT_MAINT below
     * re-checks r->running, and do_maintenance() guards on it. */
    for (;;) {
        size_t i, best = (size_t)-1;
        iw_rtimer t;
        for (i = 0; i < r->ntimers; i++) {
            if (r->timers[i].due_ms <= now_ms &&
                (best == (size_t)-1 ||
                 r->timers[i].due_ms < r->timers[best].due_ms))
                best = i;
        }
        if (best == (size_t)-1)
            break;
        t = r->timers[best];
        r->timers[best] = r->timers[r->ntimers - 1];
        r->ntimers--;

        switch (t.kind) {
        case IW_RT_MAINT:
            if (r->running) {
                do_maintenance(r);
                iw_rt_add(r, IW_RT_MAINT, NULL, now_ms + 1000);
            }
            break;
        case IW_RT_REFRESH:
            r->refresh = 1;
            break;
        case IW_RT_TIMEOUT: {
            iw_router_info *info = info_get(r, &t.key);
            size_t it = 0;
            iw_pubkey k;
            iw_rnode *n;
            if (!info)
                break;
            (void)iw_pkey_map_del(r->infos, &t.key);
            free(info);
            while ((n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &k)) != NULL)
                iw_pkey_map_del(n->sent, &t.key);
            reset_cache(r);
            break;
        }
        case IW_RT_PATH:
        case IW_RT_RUMOR:
            iw_pf_timer_fire(r, t.kind, &t.key);
            break;
        default:
            break;
        }
    }
}

/* ---- lifecycle ---- */

iw_router *iw_router_create(const iw_config *cfg, const iw_crypto *crypto,
                            uint64_t now_ms)
{
    iw_router *r = (iw_router *)calloc(1, sizeof *r);
    if (!r)
        return NULL;
    r->cfg = cfg;
    r->crypto = crypto;
    r->now_ms = now_ms;
    r->running = 1;
    r->nodes = iw_pkey_map_create();
    r->infos = iw_pkey_map_create();
    r->ancs = iw_pkey_map_create();
    r->cache = iw_pkey_map_create();
    r->reqs = iw_pkey_map_create();
    r->ress = iw_pkey_map_create();
    r->paths = iw_pkey_map_create();
    r->rumors = iw_pkey_map_create();
    r->blooms = iw_pkey_map_create();
    iw_pf_init(r);
    iw_blm_init(r);
    r->do_root2 = 1;
    do_maintenance(r);              /* become root, like Go's immediate act */
    iw_rt_add(r, IW_RT_MAINT, NULL, now_ms + 1000);
    return r;
}

void iw_router_shutdown(iw_router *r)
{
    r->running = 0;
    iw_rt_cancel(r, IW_RT_MAINT, NULL);
}

void iw_router_set_pconn(iw_router *r, const iw_pconn_ops *ops, void *impl)
{
    r->pconn_ops = ops;
    r->pconn_impl = impl;
}

void iw_router_destroy(iw_router *r)
{
    if (!r)
        return;
    iw_pf_destroy(r);
    iw_blm_destroy(r);
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_rnode *n = (iw_rnode *)iw_pkey_map_next(r->nodes, &it, &k);
        if (!n)
            break;
        iw_pkey_map_del(r->nodes, &k);
        free(n->peers);
        iw_pkey_map_destroy(n->sent);
        free(n);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_router_info *v = (iw_router_info *)iw_pkey_map_next(r->infos, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->infos, &k);
        free(v);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_keylist *v = (iw_keylist *)iw_pkey_map_next(r->ancs, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->ancs, &k);
        iw_keylist_free(v);
        free(v);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_rpath *v = (iw_rpath *)iw_pkey_map_next(r->cache, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->cache, &k);
        iw_path_free(&v->path);
        free(v);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_sig_req *v = (iw_sig_req *)iw_pkey_map_next(r->reqs, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->reqs, &k);
        free(v);
    }
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_sig_res *v = (iw_sig_res *)iw_pkey_map_next(r->ress, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->ress, &k);
        free(v);
    }
    iw_pkey_map_destroy(r->nodes);
    iw_pkey_map_destroy(r->infos);
    iw_pkey_map_destroy(r->ancs);
    iw_pkey_map_destroy(r->cache);
    iw_pkey_map_destroy(r->reqs);
    iw_pkey_map_destroy(r->ress);
    iw_pkey_map_destroy(r->paths);
    iw_pkey_map_destroy(r->rumors);
    iw_pkey_map_destroy(r->blooms);
    free(r->timers);
    free(r);
}

int iw_router_get_info(iw_router *r, const iw_pubkey *key, iw_pubkey *parent_out)
{
    iw_router_info *info = info_get(r, key);
    if (!info)
        return 0;
    if (parent_out)
        *parent_out = info->parent;
    return 1;
}

/* Test/diagnostic (0.5.16 regression tests): copy out the stored path
 * info for a destination key. Any out pointer may be NULL. Returns 1 if
 * an entry exists. */
int iw_router_get_path(iw_router *r, const iw_pubkey *key, iw_path *path_out,
                       uint64_t *seq_out, int *broken_out)
{
    iw_pathinfo *info = (iw_pathinfo *)iw_pkey_map_get(r->paths, key);
    if (!info)
        return 0;
    if (path_out) {
        size_t i;
        iw_path_init(path_out);
        for (i = 0; i < info->path.len; i++)
            iw_path_push(path_out, info->path.ports[i]);
    }
    if (seq_out)
        *seq_out = info->seq;
    if (broken_out)
        *broken_out = info->broken;
    return 1;
}

iw_rnode *iw_router_node(iw_router *r, const iw_pubkey *key) { return node_get(r, key); }
const iw_router_info *iw_router_info_get(iw_router *r, const iw_pubkey *key) { return info_get(r, key); }

void iw_router_set_lookup_logger(iw_router *r, iw_lookup_log_fn fn,
                                 void *context)
{
    if (r == NULL)
        return;
    r->lookup_log = fn;
    r->lookup_log_ctx = context;
}

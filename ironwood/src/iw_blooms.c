/* ironwood-c: blooms (network/bloomfilter.go). Router context only. */
#include "ironwood/iw_router.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#define bl_self(r) ((r)->crypto->publicKey)

void iw_blm_init(iw_router *r)
{
    (void)r; /* map created in router create */
}

void iw_blm_add_info(iw_router *r, const iw_pubkey *key)
{
    iw_bloominfo *bi = (iw_bloominfo *)calloc(1, sizeof *bi);
    iw_bloominfo *old;
    if (!bi)
        return;
    iw_bloom_init(&bi->send);
    iw_bloom_init(&bi->recv);
    old = (iw_bloominfo *)iw_pkey_map_set(r->blooms, key, bi);
    free(old); /* value structs only, no inner heap */
}

void iw_blm_remove_info(iw_router *r, const iw_pubkey *key)
{
    iw_bloominfo *v = (iw_bloominfo *)iw_pkey_map_del(r->blooms, key);
    free(v);
}

int iw_blm_is_on_tree(iw_router *r, const iw_pubkey *key)
{
    iw_bloominfo *bi = (iw_bloominfo *)iw_pkey_map_get(r->blooms, key);
    return bi ? bi->on_tree : 0;
}

iw_pubkey iw_blm_xkey(iw_router *r, const iw_pubkey *key)
{
    iw_pubkey out;
    if (r->cfg->bloom_transform)
        r->cfg->bloom_transform(key->b, out.b);
    else
        out = *key;
    return out;
}

/* Go _fixOnTree */
static void fix_on_tree(iw_router *r)
{
    const iw_router_info *self_info = iw_router_info_get(r, &bl_self(r));
    size_t it = 0;
    iw_pubkey k;
    iw_bloominfo *bi;
    if (!self_info)
        return; /* Go panics; can't happen after first _fix */
    while ((bi = (iw_bloominfo *)iw_pkey_map_next(r->blooms, &it, &k)) != NULL) {
        int was = bi->on_tree;
        bi->on_tree = 0;
        if (iw_pubkey_equal(&self_info->parent, &k)) {
            bi->on_tree = 1;
        } else {
            const iw_router_info *info = iw_router_info_get(r, &k);
            if (info && iw_pubkey_equal(&info->parent, &bl_self(r)))
                bi->on_tree = 1;
        }
        if (was && !bi->on_tree) {
            /* dropped from tree: send a blank update */
            iw_bloom empty;
            iw_rnode *n;
            iw_bloom_init(&empty);
            iw_bloom_copy(&bi->send, &empty);
            n = iw_router_node(r, &k);
            if (n) {
                size_t i;
                for (i = 0; i < n->len; i++)
                    n->peers[i]->ops->bloom(n->peers[i], &empty);
            }
        }
    }
}

/* Go (*blooms)._getBloomFor */
static void get_bloom_for(iw_router *r, const iw_pubkey *key, int keep_ones,
                          iw_bloom *out, int *is_new)
{
    iw_bloominfo *pbi = (iw_bloominfo *)iw_pkey_map_get(r->blooms, key);
    iw_bloom b;
    iw_pubkey sx;
    size_t it = 0;
    iw_pubkey k;
    iw_bloominfo *o;
    if (!pbi) {
        iw_bloom_init(out);
        *is_new = 0;
        return;
    }
    iw_bloom_init(&b);
    sx = iw_blm_xkey(r, &bl_self(r));
    iw_bloom_add_key(&b, &sx);
    while ((o = (iw_bloominfo *)iw_pkey_map_next(r->blooms, &it, &k)) != NULL) {
        if (!o->on_tree)
            continue;
        if (iw_pubkey_equal(&k, key))
            continue;
        iw_bloom_add_filter(&b, &o->recv);
    }
    if (keep_ones) {
        if (!pbi->z_dirty) {
            iw_bloom c;
            iw_bloom_copy(&c, &b);
            iw_bloom_add_filter(&b, &pbi->send);
            if (!iw_bloom_equal(&b, &c))
                pbi->z_dirty = 1;
        } else {
            iw_bloom_add_filter(&b, &pbi->send);
        }
    } else {
        pbi->z_dirty = 0;
    }
    if (iw_bloom_equal(&b, &pbi->send)) {
        iw_bloom_copy(out, &pbi->send);
        *is_new = 0;
    } else {
        iw_bloom_copy(&pbi->send, &b);
        iw_bloom_copy(out, &b);
        *is_new = 1;
    }
}

/* Go _sendAllBlooms */
static void send_all_blooms(iw_router *r)
{
    size_t it = 0;
    iw_pubkey k;
    iw_bloominfo *bi;
    while ((bi = (iw_bloominfo *)iw_pkey_map_next(r->blooms, &it, &k)) != NULL) {
        iw_bloom b;
        int is_new = 0;
        int keep_ones;
        if (!bi->on_tree)
            continue;
        keep_ones = !bi->z_dirty;
        get_bloom_for(r, &k, keep_ones, &b, &is_new);
        bi = (iw_bloominfo *)iw_pkey_map_get(r->blooms, &k);
        if (!bi)
            continue;
        bi->seq++;
        if (is_new || bi->seq >= 3600) {
            iw_rnode *n = iw_router_node(r, &k);
            if (n) {
                size_t i;
                for (i = 0; i < n->len; i++)
                    n->peers[i]->ops->bloom(n->peers[i], &b);
            }
            bi->seq = 0;
        }
    }
}

void iw_blm_maintenance(iw_router *r)
{
    fix_on_tree(r);
    send_all_blooms(r);
}

void iw_blm_handle(iw_router *r, iw_peer *p, const iw_bloom *b)
{
    iw_bloominfo *bi = (iw_bloominfo *)iw_pkey_map_get(r->blooms, &p->key);
    if (!bi)
        return;
    iw_bloom_copy(&bi->recv, b);
}

void iw_blm_send(iw_router *r, iw_peer *p)
{
    iw_bloominfo *bi = (iw_bloominfo *)iw_pkey_map_get(r->blooms, &p->key);
    iw_bloom b;
    if (bi)
        iw_bloom_copy(&b, &bi->send);
    else
        iw_bloom_init(&b); /* Go zero value */
    p->ops->bloom(p, &b);
}

/* Go _sendMulticast: one best-prio peer per interested node */
void iw_blm_multicast(iw_router *r, uint8_t wtype,
                      const iw_pubkey *src, const iw_pubkey *dst,
                      const uint8_t *body, size_t len,
                      const iw_pubkey *from)
{
    iw_pubkey xform = iw_blm_xkey(r, dst);
    size_t it = 0;
    iw_pubkey k;
    iw_bloominfo *bi;
    while ((bi = (iw_bloominfo *)iw_pkey_map_next(r->blooms, &it, &k)) != NULL) {
        iw_rnode *n;
        iw_peer *best;
        size_t i;
        uint8_t *copy;
        if (!bi->on_tree)
            continue;
        if (iw_pubkey_equal(&k, from))
            continue;
        if (!iw_bloom_test(&bi->recv, xform.b, IW_PUBKEY_SIZE))
            continue;
        n = iw_router_node(r, &k);
        if (!n || n->len == 0)
            continue;
        best = n->peers[0];
        for (i = 1; i < n->len; i++)
            if (n->peers[i]->prio < best->prio)
                best = n->peers[i];
        copy = (uint8_t *)malloc(len);
        if (!copy)
            continue;
        memcpy(copy, body, len);
        best->ops->queued(best, wtype, src, dst, copy, len);
    }
}

void iw_blm_destroy(iw_router *r)
{
    for (;;) {
        iw_pubkey k;
        size_t it = 0;
        iw_bloominfo *v = (iw_bloominfo *)iw_pkey_map_next(r->blooms, &it, &k);
        if (!v)
            break;
        iw_pkey_map_del(r->blooms, &k);
        free(v);
    }
}

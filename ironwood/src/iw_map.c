/* ironwood-c: iw_pkey_map implementation. */
#include "ironwood/iw_map.h"

#include <stdlib.h>
#include <string.h>

#define IW_MAP_MIN_CAP 16

enum { IW_SLOT_EMPTY = 0, IW_SLOT_USED = 1, IW_SLOT_TOMB = 2 };

typedef struct iw_slot {
    iw_pubkey key;
    void *val;
    uint8_t state;
} iw_slot;

struct iw_pkey_map {
    iw_slot *slots;
    size_t cap;      /* power of two */
    size_t live;
    size_t used;     /* live + tombstones */
};

static uint64_t iw_map_hash(const iw_pubkey *key)
{
    /* FNV-1a over the32 key bytes. */
    uint64_t h = 1469598103934665603ULL;
    int i;
    for (i = 0; i < IW_PUBKEY_SIZE; i++) {
        h ^= (uint64_t)key->b[i];
        h *= 1099511628211ULL;
    }
    return h;
}

iw_pkey_map *iw_pkey_map_create(void)
{
    iw_pkey_map *m = (iw_pkey_map *)malloc(sizeof *m);
    if (!m)
        return NULL;
    m->slots = (iw_slot *)calloc(IW_MAP_MIN_CAP, sizeof(iw_slot));
    if (!m->slots) {
        free(m);
        return NULL;
    }
    m->cap = IW_MAP_MIN_CAP;
    m->live = 0;
    m->used = 0;
    return m;
}

static iw_slot *iw_map_probe(const iw_pkey_map *m, const iw_pubkey *key,
                             size_t *tomb_out)
{
    size_t mask = m->cap - 1;
    size_t idx = (size_t)iw_map_hash(key) & mask;
    size_t first_tomb = (size_t)-1;
    for (;;) {
        iw_slot *s = &m->slots[idx];
        if (s->state == IW_SLOT_EMPTY)
            return (first_tomb != (size_t)-1)
                       ? &m->slots[first_tomb] : s;
        if (s->state == IW_SLOT_TOMB) {
            if (first_tomb == (size_t)-1)
                first_tomb = idx;
        } else if (memcmp(s->key.b, key->b, IW_PUBKEY_SIZE) == 0) {
            if (tomb_out)
                *tomb_out = (size_t)-1;
            return s;
        }
        idx = (idx + 1) & mask;
    }
}

static int iw_map_grow(iw_pkey_map *m, size_t ncap)
{
    iw_slot *old = m->slots;
    size_t oldcap = m->cap;
    size_t i;
    iw_slot *ns = (iw_slot *)calloc(ncap, sizeof(iw_slot));
    if (!ns)
        return -1;
    m->slots = ns;
    m->cap = ncap;
    m->used = 0;
    for (i = 0; i < oldcap; i++) {
        if (old[i].state == IW_SLOT_USED) {
            size_t mask = ncap - 1;
            size_t idx = (size_t)iw_map_hash(&old[i].key) & mask;
            while (m->slots[idx].state == IW_SLOT_USED)
                idx = (idx + 1) & mask;
            m->slots[idx] = old[i];
            m->used++;
        }
    }
    free(old);
    return 0;
}

void iw_pkey_map_destroy(iw_pkey_map *m)
{
    if (!m)
        return;
    free(m->slots);
    free(m);
}

void *iw_pkey_map_get(const iw_pkey_map *m, const iw_pubkey *key)
{
    iw_slot *s;
    if (!m || !m->live)
        return NULL;
    s = iw_map_probe(m, key, NULL);
    if (s->state == IW_SLOT_USED)
        return s->val;
    return NULL;
}

void *iw_pkey_map_set(iw_pkey_map *m, const iw_pubkey *key, void *val)
{
    iw_slot *s;
    void *prev = NULL;

    /* grow at70% load (counting tombstones for probe health) */
    if ((m->used + 1) * 10 >= m->cap * 7) {
        size_t ncap = m->cap * 2;
        while ((m->live + 1) * 10 >= ncap * 7)
            ncap *= 2;
        if (iw_map_grow(m, ncap) != 0)
            return NULL;    /* OOM: report as "no previous" and fail */
    }
    s = iw_map_probe(m, key, NULL);
    if (s->state == IW_SLOT_USED) {
        prev = s->val;
        s->val = val;
        return prev;
    }
    if (s->state == IW_SLOT_EMPTY)
        m->used++;
    s->state = IW_SLOT_USED;
    s->key = *key;
    s->val = val;
    m->live++;
    return NULL;
}

void *iw_pkey_map_del(iw_pkey_map *m, const iw_pubkey *key)
{
    iw_slot *s;
    void *prev;
    if (!m || !m->live)
        return NULL;
    s = iw_map_probe(m, key, NULL);
    if (s->state != IW_SLOT_USED)
        return NULL;
    prev = s->val;
    s->state = IW_SLOT_TOMB;
    s->val = NULL;
    m->live--;
    return prev;
}

size_t iw_pkey_map_len(const iw_pkey_map *m)
{
    return m ? m->live : 0;
}

void *iw_pkey_map_next(iw_pkey_map *m, size_t *iter, iw_pubkey *key_out)
{
    if (!m)
        return NULL;
    while (*iter < m->cap) {
        iw_slot *s = &m->slots[*iter];
        (*iter)++;
        if (s->state == IW_SLOT_USED) {
            if (key_out)
                *key_out = s->key;
            return s->val;
        }
    }
    return NULL;
}

/* ironwood-c: packet queue (network/packetqueue.go semantics).
 * Go relies on container/heap; here the same invariants are kept with
 * explicit sift-up/down. Pushes need no fix-up: a newly pushed packet
 * always has the largest tick, so it can only append as a maximum
 * (same argument as the Go code, which also skips heap.Fix in push). */
#include "ironwood/iw_pq.h"

#include <stdlib.h>
#include <string.h>

typedef struct pq_source {
    iw_pubkey key;
    iw_pq_info *infos;
    size_t n, cap;
    uint64_t size;
} pq_source;

typedef struct pq_dest {
    iw_pubkey key;
    pq_source *sources;
    size_t n, cap;
    uint64_t size;
} pq_dest;

struct iw_packet_queue {
    pq_dest *dests;
    size_t n, cap;
    uint64_t size;
    uint64_t tick_seq;
};

/* ---- helpers ---- */

/* 0.5.16 (packetqueue.go): clear stale references in the backing arrays
 * when an entry is removed, so no slot beyond n keeps pointing at memory
 * whose ownership has moved elsewhere. */
static void info_clear(iw_pq_info *i)
{
    i->data = NULL;
    i->len = 0;
    i->wtype = 0;
    i->tick = 0;
}

static int grow_array(void **arr, size_t *cap, size_t need, size_t elem)
{
    if (need <= *cap)
        return 0;
    {
        size_t ncap = *cap ? *cap * 2 : 4;
        void *np;
        while (ncap < need)
            ncap *= 2;
        np = realloc(*arr, ncap * elem);
        if (!np)
            return -1;
        *arr = np;
        *cap = ncap;
        return 0;
    }
}

/* ---- dest-level heap (ordered by dest's oldest packet tick) ---- */

static uint64_t d_oldest(const pq_dest *d)
{
    return d->sources[0].infos[0].tick;
}

static void d_swap(iw_packet_queue *q, size_t i, size_t j)
{
    pq_dest t = q->dests[i];
    q->dests[i] = q->dests[j];
    q->dests[j] = t;
}

static void d_fix_up(iw_packet_queue *q, size_t i)
{
    while (i > 0) {
        size_t p = (i - 1) / 2;
        if (d_oldest(&q->dests[p]) <= d_oldest(&q->dests[i]))
            break;
        d_swap(q, i, p);
        i = p;
    }
}

static void d_fix_down(iw_packet_queue *q, size_t i)
{
    for (;;) {
        size_t l = 2 * i + 1, r = l + 1, b = i;
        if (l < q->n && d_oldest(&q->dests[l]) < d_oldest(&q->dests[b]))
            b = l;
        if (r < q->n && d_oldest(&q->dests[r]) < d_oldest(&q->dests[b]))
            b = r;
        if (b == i)
            break;
        d_swap(q, i, b);
        i = b;
    }
}

static void d_fix(iw_packet_queue *q, size_t i)
{
    d_fix_up(q, i);
    d_fix_down(q, i);
}

static void d_remove(iw_packet_queue *q, size_t i)
{
    q->n--;
    if (i < q->n) {
        q->dests[i] = q->dests[q->n];
        memset(&q->dests[q->n], 0, sizeof(pq_dest)); /* clear stale ref */
        if (i > 0 && d_oldest(&q->dests[i]) < d_oldest(&q->dests[(i - 1) / 2]))
            d_fix_up(q, i);
        else
            d_fix_down(q, i);
    } else {
        memset(&q->dests[q->n], 0, sizeof(pq_dest)); /* clear stale ref */
    }
}

/* ---- source-level heap within a dest (same ordering rule) ---- */

static uint64_t s_oldest(const pq_source *s)
{
    return s->infos[0].tick;
}

static void s_swap(pq_dest *d, size_t i, size_t j)
{
    pq_source t = d->sources[i];
    d->sources[i] = d->sources[j];
    d->sources[j] = t;
}

static void s_fix_up(pq_dest *d, size_t i)
{
    while (i > 0) {
        size_t p = (i - 1) / 2;
        if (s_oldest(&d->sources[p]) <= s_oldest(&d->sources[i]))
            break;
        s_swap(d, i, p);
        i = p;
    }
}

static void s_fix_down(pq_dest *d, size_t i)
{
    for (;;) {
        size_t l = 2 * i + 1, r = l + 1, b = i;
        if (l < d->n && s_oldest(&d->sources[l]) < s_oldest(&d->sources[b]))
            b = l;
        if (r < d->n && s_oldest(&d->sources[r]) < s_oldest(&d->sources[b]))
            b = r;
        if (b == i)
            break;
        s_swap(d, i, b);
        i = b;
    }
}

static void s_fix(pq_dest *d, size_t i)
{
    s_fix_up(d, i);
    s_fix_down(d, i);
}

static void s_remove(pq_dest *d, size_t i)
{
    d->n--;
    if (i < d->n) {
        d->sources[i] = d->sources[d->n];
        memset(&d->sources[d->n], 0, sizeof(pq_source)); /* clear stale ref */
        if (i > 0 && s_oldest(&d->sources[i]) < s_oldest(&d->sources[(i - 1) / 2]))
            s_fix_up(d, i);
        else
            s_fix_down(d, i);
    } else {
        memset(&d->sources[d->n], 0, sizeof(pq_source)); /* clear stale ref */
    }
}

/* ---- lifecycle ---- */

iw_packet_queue *iw_pq_create(void)
{
    iw_packet_queue *q = (iw_packet_queue *)calloc(1, sizeof *q);
    return q;
}

static void source_free_contents(pq_source *s)
{
    size_t i;
    for (i = 0; i < s->n; i++)
        free(s->infos[i].data);
    free(s->infos);
}

void iw_pq_free(iw_packet_queue *q)
{
    size_t i, j;
    if (!q)
        return;
    for (i = 0; i < q->n; i++) {
        pq_dest *d = &q->dests[i];
        for (j = 0; j < d->n; j++)
            source_free_contents(&d->sources[j]);
        free(d->sources);
    }
    free(q->dests);
    free(q);
}

/* ---- push ---- */

int iw_pq_push(iw_packet_queue *q, uint8_t wtype,
               const iw_pubkey *src, const iw_pubkey *dst,
               uint8_t *data, size_t len)
{
    size_t dIdx = (size_t)-1, sIdx = (size_t)-1;
    size_t i;
    pq_dest *dest;
    pq_source *source;
    iw_pq_info *info;

    for (i = 0; i < q->n; i++) {
        if (iw_pubkey_equal(&q->dests[i].key, dst)) {
            dIdx = i;
            break;
        }
    }
    if (dIdx == (size_t)-1) {
        if (grow_array((void **)&q->dests, &q->cap, q->n + 1,
                       sizeof(pq_dest)) != 0)
            return -1;
        dIdx = q->n++;
        memset(&q->dests[dIdx], 0, sizeof(pq_dest));
        q->dests[dIdx].key = *dst;
    }
    dest = &q->dests[dIdx];

    for (i = 0; i < dest->n; i++) {
        if (iw_pubkey_equal(&dest->sources[i].key, src)) {
            sIdx = i;
            break;
        }
    }
    if (sIdx == (size_t)-1) {
        if (grow_array((void **)&dest->sources, &dest->cap, dest->n + 1,
                       sizeof(pq_source)) != 0)
            return -1;
        sIdx = dest->n++;
        memset(&dest->sources[sIdx], 0, sizeof(pq_source));
        dest->sources[sIdx].key = *src;
    }
    source = &dest->sources[sIdx];

    if (grow_array((void **)&source->infos, &source->cap, source->n + 1,
                   sizeof(iw_pq_info)) != 0)
        return -1;
    info = &source->infos[source->n++];
    info->data = data;
    info->len = len;
    info->wtype = wtype;
    info->tick = q->tick_seq++;

    source->size += len;
    dest->size += len;
    q->size += len;
    /* no heap fix-up needed: the new tick is the largest (see header) */
    return 0;
}

/* ---- pop ---- */

int iw_pq_pop(iw_packet_queue *q, uint8_t *wtype,
              iw_pubkey *src, iw_pubkey *dst,
              uint8_t **data, size_t *len)
{
    pq_dest *dest;
    pq_source *source;
    iw_pq_info info;

    if (q->size == 0)
        return 0;

    dest = &q->dests[0];
    source = &dest->sources[0];

    /* Capture keys BEFORE any removal (Go gets them from the packet). */
    *src = source->key;
    *dst = dest->key;

    info = source->infos[0];
    source->size -= info.len;
    dest->size -= info.len;
    q->size -= info.len;

    if (source->n > 1) {
        memmove(&source->infos[0], &source->infos[1],
                (source->n - 1) * sizeof(iw_pq_info));
        source->n--;
        info_clear(&source->infos[source->n]); /* clear stale ref */
        s_fix(dest, 0);
    } else {
        s_remove(dest, 0);
    }

    if (dest->n > 0)
        d_fix(q, 0);
    else
        d_remove(q, 0);

    *wtype = info.wtype;
    *data = info.data;
    *len = info.len;
    return 1;
}

int iw_pq_peek(const iw_packet_queue *q, uint8_t *wtype,
               iw_pubkey *src, iw_pubkey *dst,
               const uint8_t **data, size_t *len)
{
    const pq_dest *dest;
    const pq_source *source;
    const iw_pq_info *info;

    if (q->n == 0)
        return 0;
    dest = &q->dests[0];
    source = &dest->sources[0];
    info = &source->infos[0];
    *wtype = info->wtype;
    *src = source->key;
    *dst = dest->key;
    *data = info->data;
    *len = info->len;
    return 1;
}

/* ---- drop (largest dest -> largest source -> oldest packet) ---- */

int iw_pq_drop(iw_packet_queue *q)
{
    size_t dIdx = 0, sIdx = 0, i;
    pq_dest *dest;
    pq_source *source;
    iw_pq_info info;

    if (q->size == 0)
        return 0;

    for (i = 1; i < q->n; i++)
        if (q->dests[i].size > q->dests[dIdx].size)
            dIdx = i;
    dest = &q->dests[dIdx];

    for (i = 1; i < dest->n; i++)
        if (dest->sources[i].size > dest->sources[sIdx].size)
            sIdx = i;
    source = &dest->sources[sIdx];

    info = source->infos[0];
    free(info.data);

    source->size -= info.len;
    if (source->n > 0) {
        memmove(&source->infos[0], &source->infos[1],
                (source->n - 1) * sizeof(iw_pq_info));
        source->n--;
        info_clear(&source->infos[source->n]); /* clear stale ref */
    }
    if (source->size > 0)
        s_fix(dest, sIdx);
    else
        s_remove(dest, sIdx);

    dest->size -= info.len;
    if (dest->size > 0)
        d_fix(q, dIdx);
    else
        d_remove(q, dIdx);

    q->size -= info.len;
    return 1;
}

uint64_t iw_pq_size(const iw_packet_queue *q)
{
    return q ? q->size : 0;
}

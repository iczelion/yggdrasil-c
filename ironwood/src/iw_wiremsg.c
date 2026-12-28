/* ironwood-c: wire message implementation (see header for Go references). */
#include "ironwood/iw_wiremsg.h"
#include "ironwood/iw_wire.h"

#include <stdlib.h>
#include <string.h>

/* ---- path ---- */

void iw_path_init(iw_path *p)
{
    p->ports = NULL;
    p->len = 0;
    p->cap = 0;
}

void iw_path_free(iw_path *p)
{
    free(p->ports);
    iw_path_init(p);
}

int iw_path_push(iw_path *p, uint64_t port)
{
    if (p->len == p->cap) {
        size_t ncap = p->cap ? p->cap * 2 : 8;
        uint64_t *np = (uint64_t *)realloc(p->ports, ncap * sizeof *np);
        if (!np)
            return -1;
        p->ports = np;
        p->cap = ncap;
    }
    p->ports[p->len++] = port;
    return 0;
}

size_t iw_wire_size_path(const iw_path *p)
{
    size_t size = iw_uvarint_size(0);   /* terminator */
    size_t i;
    for (i = 0; i < p->len; i++)
        size += iw_uvarint_size(p->ports[i]);
    return size;
}

size_t iw_wire_encode_path(const iw_path *p, uint8_t *out)
{
    size_t n = 0;
    size_t i;
    for (i = 0; i < p->len; i++)
        n += iw_uvarint_encode(p->ports[i], out + n);
    n += iw_uvarint_encode(0, out + n);
    return n;
}

iw_error iw_wire_decode_path(iw_path *p, const uint8_t **data, size_t *len)
{
    iw_path_init(p);
    for (;;) {
        uint64_t u;
        int n = iw_uvarint_decode(&u, *data, *len);
        if (n <= 0)
            return IW_ERR_DECODE;
        *data += n;
        *len -= (size_t)n;
        if (u == 0)
            return 0;
        if (iw_path_push(p, u) != 0)
            return IW_ERR_DECODE;   /* OOM treated as decode failure */
    }
}

/* ---- sigReq ---- */

size_t iw_sig_req_size(const iw_sig_req *m)
{
    return iw_uvarint_size(m->seq) + iw_uvarint_size(m->nonce);
}

size_t iw_sig_req_encode(const iw_sig_req *m, uint8_t *out)
{
    size_t n = iw_uvarint_encode(m->seq, out);
    n += iw_uvarint_encode(m->nonce, out + n);
    return n;
}

iw_error iw_sig_req_decode(iw_sig_req *m, const uint8_t *data, size_t len)
{
    uint64_t seq, nonce;
    int n1 = iw_uvarint_decode(&seq, data, len);
    int n2;
    if (n1 <= 0)
        return IW_ERR_DECODE;
    n2 = iw_uvarint_decode(&nonce, data + n1, len - (size_t)n1);
    if (n2 <= 0)
        return IW_ERR_DECODE;
    if ((size_t)(n1 + n2) != len)
        return IW_ERR_DECODE;
    m->seq = seq;
    m->nonce = nonce;
    return 0;
}

/* ---- sigRes: chop = consume a prefix (Go's chop); decode = exact ---- */

static iw_error iw_sig_res_chop(iw_sig_res *m, const uint8_t *data,
                                size_t len, size_t *used)
{
    iw_sig_res tmp;
    const uint8_t *p = data;
    size_t left = len;
    uint64_t v;
    int n;

    n = iw_uvarint_decode(&v, p, left);
    if (n <= 0)
        return IW_ERR_DECODE;
    tmp.req.seq = v;
    p += n;
    left -= (size_t)n;

    n = iw_uvarint_decode(&v, p, left);
    if (n <= 0)
        return IW_ERR_DECODE;
    tmp.req.nonce = v;
    p += n;
    left -= (size_t)n;

    n = iw_uvarint_decode(&v, p, left);
    if (n <= 0)
        return IW_ERR_DECODE;
    tmp.port = v;
    p += n;
    left -= (size_t)n;

    if (left < IW_SIG_SIZE)
        return IW_ERR_DECODE;
    memcpy(tmp.psig, p, IW_SIG_SIZE);
    p += IW_SIG_SIZE;

    *m = tmp;
    *used = (size_t)(p - data);
    return 0;
}

size_t iw_sig_res_size(const iw_sig_res *m)
{
    return iw_sig_req_size(&m->req) + iw_uvarint_size(m->port) + IW_SIG_SIZE;
}

size_t iw_sig_res_encode(const iw_sig_res *m, uint8_t *out)
{
    size_t n = iw_sig_req_encode(&m->req, out);
    n += iw_uvarint_encode(m->port, out + n);
    memcpy(out + n, m->psig, IW_SIG_SIZE);
    n += IW_SIG_SIZE;
    return n;
}

iw_error iw_sig_res_decode(iw_sig_res *m, const uint8_t *data, size_t len)
{
    size_t used = 0;
    iw_error err = iw_sig_res_chop(m, data, len, &used);
    if (err)
        return err;
    return used == len ? 0 : IW_ERR_DECODE;
}

/* ---- announce ---- */

size_t iw_announce_size(const iw_announce *m)
{
    return IW_PUBKEY_SIZE + IW_PUBKEY_SIZE + iw_sig_res_size(&m->res) +
           IW_SIG_SIZE;
}

size_t iw_announce_encode(const iw_announce *m, uint8_t *out)
{
    size_t n = 0;
    memcpy(out + n, m->key, IW_PUBKEY_SIZE);      n += IW_PUBKEY_SIZE;
    memcpy(out + n, m->parent, IW_PUBKEY_SIZE);   n += IW_PUBKEY_SIZE;
    n += iw_sig_res_encode(&m->res, out + n);
    memcpy(out + n, m->sig, IW_SIG_SIZE);         n += IW_SIG_SIZE;
    return n;
}

iw_error iw_announce_decode(iw_announce *m, const uint8_t *data, size_t len)
{
    iw_announce tmp;
    const uint8_t *p = data;
    size_t left = len;
    size_t used = 0;
    iw_error err;

    if (left < IW_PUBKEY_SIZE * 2)
        return IW_ERR_DECODE;
    memcpy(tmp.key, p, IW_PUBKEY_SIZE);     p += IW_PUBKEY_SIZE;
    left -= IW_PUBKEY_SIZE;
    memcpy(tmp.parent, p, IW_PUBKEY_SIZE);  p += IW_PUBKEY_SIZE;
    left -= IW_PUBKEY_SIZE;
    err = iw_sig_res_chop(&tmp.res, p, left, &used);   /* prefix, not exact */
    if (err)
        return err;
    p += used;
    left -= used;
    if (left != IW_SIG_SIZE)
        return IW_ERR_DECODE;
    memcpy(tmp.sig, p, IW_SIG_SIZE);
    *m = tmp;
    return 0;
}

/* ---- pathLookup ---- */

size_t iw_lookup_size(const iw_path_lookup *m)
{
    return IW_PUBKEY_SIZE * 2 + iw_wire_size_path(&m->from);
}

size_t iw_lookup_encode(const iw_path_lookup *m, uint8_t *out)
{
    size_t n = 0;
    memcpy(out + n, m->source, IW_PUBKEY_SIZE); n += IW_PUBKEY_SIZE;
    memcpy(out + n, m->dest, IW_PUBKEY_SIZE);   n += IW_PUBKEY_SIZE;
    n += iw_wire_encode_path(&m->from, out + n);
    return n;
}

iw_error iw_lookup_decode(iw_path_lookup *m, const uint8_t *data, size_t len)
{
    iw_path_lookup tmp;
    const uint8_t *p = data;
    size_t left = len;
    iw_path_init(&tmp.from);

    if (left < IW_PUBKEY_SIZE * 2)
        return IW_ERR_DECODE;
    memcpy(tmp.source, p, IW_PUBKEY_SIZE); p += IW_PUBKEY_SIZE;
    left -= IW_PUBKEY_SIZE;
    memcpy(tmp.dest, p, IW_PUBKEY_SIZE);   p += IW_PUBKEY_SIZE;
    left -= IW_PUBKEY_SIZE;
    if (iw_wire_decode_path(&tmp.from, &p, &left) != 0) {
        iw_path_free(&tmp.from);
        return IW_ERR_DECODE;
    }
    if (left != 0) {
        iw_path_free(&tmp.from);
        return IW_ERR_DECODE;
    }
    *m = tmp;
    return 0;
}

void iw_lookup_free(iw_path_lookup *m)
{
    iw_path_free(&m->from);
}

/* ---- notifyInfo ---- */

size_t iw_notify_info_size(const iw_notify_info *m)
{
    return iw_uvarint_size(m->seq) + iw_wire_size_path(&m->path) +
           IW_SIG_SIZE;
}

size_t iw_notify_info_encode(const iw_notify_info *m, uint8_t *out)
{
    size_t n = iw_uvarint_encode(m->seq, out);
    n += iw_wire_encode_path(&m->path, out + n);
    memcpy(out + n, m->sig, IW_SIG_SIZE);
    n += IW_SIG_SIZE;
    return n;
}

iw_error iw_notify_info_decode(iw_notify_info *m, const uint8_t *data,
                               size_t len)
{
    iw_notify_info tmp;
    const uint8_t *p = data;
    size_t left = len;
    int n;
    uint64_t seq;

    iw_path_init(&tmp.path);
    n = iw_uvarint_decode(&seq, p, left);
    if (n <= 0)
        return IW_ERR_DECODE;
    tmp.seq = seq;
    p += n;
    left -= (size_t)n;
    if (iw_wire_decode_path(&tmp.path, &p, &left) != 0) {
        iw_path_free(&tmp.path);
        return IW_ERR_DECODE;
    }
    if (left != IW_SIG_SIZE) {
        iw_path_free(&tmp.path);
        return IW_ERR_DECODE;
    }
    memcpy(tmp.sig, p, IW_SIG_SIZE);
    *m = tmp;
    return 0;
}

void iw_notify_info_free(iw_notify_info *m)
{
    iw_path_free(&m->path);
}

/* ---- pathNotify ---- */

size_t iw_notify_size(const iw_path_notify *m)
{
    return iw_wire_size_path(&m->path) + iw_uvarint_size(m->watermark) +
           IW_PUBKEY_SIZE * 2 + iw_notify_info_size(&m->info);
}

size_t iw_notify_encode(const iw_path_notify *m, uint8_t *out)
{
    size_t n = iw_wire_encode_path(&m->path, out);
    n += iw_uvarint_encode(m->watermark, out + n);
    memcpy(out + n, m->source, IW_PUBKEY_SIZE); n += IW_PUBKEY_SIZE;
    memcpy(out + n, m->dest, IW_PUBKEY_SIZE);   n += IW_PUBKEY_SIZE;
    n += iw_notify_info_encode(&m->info, out + n);
    return n;
}

iw_error iw_notify_decode(iw_path_notify *m, const uint8_t *data, size_t len)
{
    iw_path_notify tmp;
    const uint8_t *p = data;
    size_t left = len;
    int n;
    uint64_t wm;
    iw_error err;

    iw_path_init(&tmp.path);
    iw_path_init(&tmp.info.path);
    if (iw_wire_decode_path(&tmp.path, &p, &left) != 0)
        goto fail;
    n = iw_uvarint_decode(&wm, p, left);
    if (n <= 0)
        goto fail;
    tmp.watermark = wm;
    p += n;
    left -= (size_t)n;
    if (left < IW_PUBKEY_SIZE * 2)
        goto fail;
    memcpy(tmp.source, p, IW_PUBKEY_SIZE); p += IW_PUBKEY_SIZE;
    memcpy(tmp.dest, p, IW_PUBKEY_SIZE);   p += IW_PUBKEY_SIZE;
    left -= IW_PUBKEY_SIZE * 2;
    err = iw_notify_info_decode(&tmp.info, p, left);
    if (err)
        goto fail;
    *m = tmp;
    return 0;
fail:
    iw_path_free(&tmp.path);
    iw_path_free(&tmp.info.path);
    return IW_ERR_DECODE;
}

void iw_notify_free(iw_path_notify *m)
{
    iw_path_free(&m->path);
    iw_path_free(&m->info.path);
}

/* ---- pathBroken ---- */

size_t iw_broken_size(const iw_path_broken *m)
{
    return iw_wire_size_path(&m->path) + iw_uvarint_size(m->watermark) +
           IW_PUBKEY_SIZE * 2;
}

size_t iw_broken_encode(const iw_path_broken *m, uint8_t *out)
{
    size_t n = iw_wire_encode_path(&m->path, out);
    n += iw_uvarint_encode(m->watermark, out + n);
    memcpy(out + n, m->source, IW_PUBKEY_SIZE); n += IW_PUBKEY_SIZE;
    memcpy(out + n, m->dest, IW_PUBKEY_SIZE);   n += IW_PUBKEY_SIZE;
    return n;
}

iw_error iw_broken_decode(iw_path_broken *m, const uint8_t *data, size_t len)
{
    iw_path_broken tmp;
    const uint8_t *p = data;
    size_t left = len;
    int n;
    uint64_t wm;

    iw_path_init(&tmp.path);
    if (iw_wire_decode_path(&tmp.path, &p, &left) != 0)
        goto fail;
    n = iw_uvarint_decode(&wm, p, left);
    if (n <= 0)
        goto fail;
    tmp.watermark = wm;
    p += n;
    left -= (size_t)n;
    if (left != IW_PUBKEY_SIZE * 2)
        goto fail;
    memcpy(tmp.source, p, IW_PUBKEY_SIZE); p += IW_PUBKEY_SIZE;
    memcpy(tmp.dest, p, IW_PUBKEY_SIZE);
    *m = tmp;
    return 0;
fail:
    iw_path_free(&tmp.path);
    return IW_ERR_DECODE;
}

void iw_broken_free(iw_path_broken *m)
{
    iw_path_free(&m->path);
}

/* ---- traffic ---- */

size_t iw_traffic_size(const iw_traffic *m)
{
    return iw_wire_size_path(&m->path) + iw_wire_size_path(&m->from) +
           IW_PUBKEY_SIZE * 2 + iw_uvarint_size(m->watermark) +
           m->payload_len;
}

size_t iw_traffic_encode(const iw_traffic *m, uint8_t *out)
{
    size_t n = iw_wire_encode_path(&m->path, out);
    n += iw_wire_encode_path(&m->from, out + n);
    memcpy(out + n, m->source, IW_PUBKEY_SIZE); n += IW_PUBKEY_SIZE;
    memcpy(out + n, m->dest, IW_PUBKEY_SIZE);   n += IW_PUBKEY_SIZE;
    n += iw_uvarint_encode(m->watermark, out + n);
    if (m->payload_len > 0)
        memcpy(out + n, m->payload, m->payload_len);
    n += m->payload_len;
    return n;
}

iw_error iw_traffic_decode(iw_traffic *m, const uint8_t *data, size_t len)
{
    iw_traffic tmp;
    const uint8_t *p = data;
    size_t left = len;
    int n;
    uint64_t wm;

    iw_path_init(&tmp.path);
    iw_path_init(&tmp.from);
    tmp.payload = NULL;
    tmp.payload_len = 0;
    if (iw_wire_decode_path(&tmp.path, &p, &left) != 0)
        goto fail;
    if (iw_wire_decode_path(&tmp.from, &p, &left) != 0)
        goto fail;
    if (left < IW_PUBKEY_SIZE * 2)
        goto fail;
    memcpy(tmp.source, p, IW_PUBKEY_SIZE); p += IW_PUBKEY_SIZE;
    memcpy(tmp.dest, p, IW_PUBKEY_SIZE);   p += IW_PUBKEY_SIZE;
    left -= IW_PUBKEY_SIZE * 2;
    n = iw_uvarint_decode(&wm, p, left);
    if (n <= 0)
        goto fail;
    tmp.watermark = wm;
    p += n;
    left -= (size_t)n;
    /* rest = payload (no length prefix; truncating it is undetectable,
     * exactly like Go - see traffic.decode) */
    if (left > 0) {
        tmp.payload = (uint8_t *)malloc(left);
        if (!tmp.payload)
            goto fail;
        memcpy(tmp.payload, p, left);
        tmp.payload_len = left;
    }
    *m = tmp;
    return 0;
fail:
    iw_path_free(&tmp.path);
    iw_path_free(&tmp.from);
    free(tmp.payload);
    return IW_ERR_DECODE;
}

void iw_traffic_free(iw_traffic *m)
{
    iw_path_free(&m->path);
    iw_path_free(&m->from);
    free(m->payload);
    m->payload = NULL;
    m->payload_len = 0;
}

/* ---- signature preimages ---- */

size_t iw_sig_req_bytes_for_sig(const iw_sig_req *m,
                                const uint8_t node[32],
                                const uint8_t parent[32], uint8_t *out)
{
    size_t n = 0;
    memcpy(out + n, node, 32);    n += 32;
    memcpy(out + n, parent, 32);  n += 32;
    n += iw_sig_req_encode(m, out + n);
    return n;
}

size_t iw_sig_res_bytes_for_sig(const iw_sig_res *m,
                                const uint8_t node[32],
                                const uint8_t parent[32], uint8_t *out)
{
    size_t n = iw_sig_req_bytes_for_sig(&m->req, node, parent, out);
    n += iw_uvarint_encode(m->port, out + n);
    return n;
}

size_t iw_notify_info_bytes_for_sig(const iw_notify_info *m, uint8_t *out)
{
    size_t n = iw_uvarint_encode(m->seq, out);
    n += iw_wire_encode_path(&m->path, out + n);
    return n;
}

/* ---- framing ---- */

size_t iw_frame_size(size_t body_len)
{
    return iw_uvarint_size((uint64_t)(body_len + 1)) + 1 + body_len;
}

size_t iw_frame_encode(uint8_t type, const uint8_t *body, size_t body_len,
                       uint8_t *out)
{
    size_t n = iw_uvarint_encode((uint64_t)(body_len + 1), out);
    out[n++] = type;
    if (body_len)
        memcpy(out + n, body, body_len);
    n += body_len;
    return n;
}

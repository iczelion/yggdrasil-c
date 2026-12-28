/* ironwood-c: in-memory pipe conn (port of core_test.go dummyConn). */
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"
#include <stdlib.h>
#include <string.h>

typedef struct pipe_buf {
    iw_queue *q;          /* chunks: iw_msg data = malloc'd bytes */
    uint8_t *rest;        /* leftover bytes of the last chunk */
    size_t rest_len;
    int closed;
    int refs;             /* pipe ends referencing this buffer */
} pipe_buf;

typedef struct pipe_end {
    iw_conn conn;         /* must be first */
    pipe_buf *out;
    pipe_buf *in;
    struct pipe_end *peer;
} pipe_end;

static void buf_free(pipe_buf *b)
{
    if (!b)
        return;
    free(b->rest);
    iw_queue_destroy(b->q);
    free(b);
}

static int pipe_read(iw_conn *c, void *buf, size_t len)
{
    pipe_end *e = (pipe_end *)c->impl;
    pipe_buf *b = e->in;
    iw_msg *m;
    size_t n;

    if (len == 0)
        return 0;
    if (b->rest_len) {
        n = b->rest_len < len ? b->rest_len : len;
        memcpy(buf, b->rest, n);
        b->rest_len -= n;
        memmove(b->rest, b->rest + n, b->rest_len);
        return (int)n;
    }
    m = iw_queue_pop(b->q);
    if (!m)
        return 0; /* closed -> EOF */
    n = m->len < len ? m->len : len;
    memcpy(buf, m->data, n);
    if (n < m->len) {
        uint8_t *tail = (uint8_t *)malloc(m->len - n);
        if (tail) {
            memcpy(tail, (uint8_t *)m->data + n, m->len - n);
            b->rest = tail;
            b->rest_len = m->len - n;
        }
    }
    iw_msg_free(m); /* frees the chunk data via free_fn */
    return (int)n;
}

static int pipe_write(iw_conn *c, const void *buf, size_t len)
{
    pipe_end *e = (pipe_end *)c->impl;
    pipe_buf *b = e->out;
    uint8_t *copy;

    if (b->closed)
        return -1;
    copy = (uint8_t *)malloc(len ? len : 1);
    if (!copy)
        return -1;
    memcpy(copy, buf, len);
    iw_queue_push(b->q, iw_msg_new(0, copy, len, free));
    return (int)len;
}

static void pipe_close(iw_conn *c)
{
    pipe_end *e = (pipe_end *)c->impl;
    /* Shared lifecycle (Go dummyConn.closeLock/closed): closing either
     * end closes both directions and wakes every blocked reader/writer. */
    if (!e->out->closed) { e->out->closed = 1; iw_queue_close(e->out->q); }
    if (!e->in->closed)  { e->in->closed  = 1; iw_queue_close(e->in->q); }
}

static void pipe_destroy(iw_conn *c)
{
    pipe_end *e = (pipe_end *)c->impl;
    pipe_close(c);
    if (--e->out->refs <= 0)
        buf_free(e->out);
    if (--e->in->refs <= 0)
        buf_free(e->in);
    free(e);
}

static void pipe_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    (void)c; (void)ms; /* pipes never stall in tests; EOF via close */
}

static const iw_conn_ops pipe_ops = {
    pipe_read, pipe_write, pipe_close, pipe_destroy, pipe_set_recv_timeout
};

int iw_conn_pipe(iw_conn **a_out, iw_conn **b_out)
{
    pipe_buf *ba = (pipe_buf *)calloc(1, sizeof *ba);
    pipe_buf *bb = (pipe_buf *)calloc(1, sizeof *bb);
    pipe_end *ea = (pipe_end *)calloc(1, sizeof *ea);
    pipe_end *eb = (pipe_end *)calloc(1, sizeof *eb);

    if (!ba || !bb || !ea || !eb) {
        free(ba); free(bb); free(ea); free(eb);
        return -1;
    }
    ba->q = iw_queue_create();
    bb->q = iw_queue_create();
    if (!ba->q || !bb->q) {
        if (ba->q) iw_queue_destroy(ba->q);
        if (bb->q) iw_queue_destroy(bb->q);
        free(ba); free(bb); free(ea); free(eb);
        return -1;
    }
    ba->refs = bb->refs = 2; /* each buffer is used by both ends */
    ea->out = ba; ea->in = bb; ea->peer = eb;
    eb->out = bb; eb->in = ba; eb->peer = ea;
    ea->conn.ops = &pipe_ops; ea->conn.impl = ea;
    eb->conn.ops = &pipe_ops; eb->conn.impl = eb;
    *a_out = &ea->conn;
    *b_out = &eb->conn;
    return 0;
}

void iw_conn_counters(iw_conn *c, uint64_t *rx_out, uint64_t *tx_out)
{
    if (rx_out != NULL)
        *rx_out = c != NULL ? c->rx_bytes : 0;
    if (tx_out != NULL)
        *tx_out = c != NULL ? c->tx_bytes : 0;
}

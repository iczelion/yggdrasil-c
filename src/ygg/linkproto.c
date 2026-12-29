/* yggdrasil-c: additional link transports (gap 5 of the Go contract).
 * See include/yggdrasil/linkproto.h for the API and docs/link-compatibility.md
 * for the conformance notes. Reference: yggdrasil-go v0.5.16.
 *
 * Contents:
 *   - WebSocket (RFC 6455) client/server transport, subprotocol "ygg-ws"
 *     (Go link_ws.go / link_wss.go);
 *   - SOCKS5 client dialer with optional username/password auth
 *     (Go link_socks.go, RFC 1928/1929);
 *   - AF_UNIX stream sockets (Go link_unix.go; POSIX only);
 *   - per-interface source-address binding (Go linkTCP.dialerFor). */
#include "yggdrasil/linkproto.h"
#include "yggdrasil/addr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#endif

#include "ironwood/iw_platform.h"
#include "ironwood/iw_crypto.h"

#define WS_GUID "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define WS_MAX_HEADER 8192u
#define WS_MAX_FRAME (2u * 1024u * 1024u)
#define WS_UPGRADE_TIMEOUT_MS 5000u
#define WS_SERVE_TIMEOUT_MS 10000u /* Go http.Server ReadTimeout/WriteTimeout */
#define WS_SUBPROTOCOL "ygg-ws"

/* Go's net package ignores SIGPIPE on socket writes; do the same once so
 * a peer resetting a connection mid-write cannot kill the process. */
static void linkproto_init_signals(void)
{
#ifndef _WIN32
    static int done = 0;
    if (!done) {
        signal(SIGPIPE, SIG_IGN);
        done = 1;
    }
#endif
}

/* ======================================================================
 * small helpers: SHA-1 (RFC 3174), base64, hex, ASCII case
 * ====================================================================== */

typedef struct sha1_ctx {
    uint32_t h[5];
    uint64_t len;
    uint8_t buf[64];
    size_t used;
} sha1_ctx;

static uint32_t rol32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static void sha1_block(sha1_ctx *c, const uint8_t *p)
{
    uint32_t w[80];
    uint32_t a, b, cc, d, e;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
               ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
    for (i = 16; i < 80; i++)
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
    for (i = 0; i < 80; i++) {
        uint32_t f, k, tmp;
        if (i < 20)      { f = (b & cc) | ((~b) & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ cc ^ d;            k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDCu; }
        else             { f = b ^ cc ^ d;            k = 0xCA62C1D6u; }
        tmp = rol32(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = rol32(b, 30); b = a; a = tmp;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

static void sha1_init(sha1_ctx *c)
{
    c->h[0] = 0x67452301u; c->h[1] = 0xEFCDAB89u; c->h[2] = 0x98BADCFEu;
    c->h[3] = 0x10325476u; c->h[4] = 0xC3D2E1F0u;
    c->len = 0; c->used = 0;
}

static void sha1_update(sha1_ctx *c, const uint8_t *p, size_t n)
{
    c->len += (uint64_t)n;
    while (n > 0) {
        size_t take = 64 - c->used;
        if (take > n)
            take = n;
        memcpy(c->buf + c->used, p, take);
        c->used += take;
        p += take;
        n -= take;
        if (c->used == 64) {
            sha1_block(c, c->buf);
            c->used = 0;
        }
    }
}

static void sha1_final(sha1_ctx *c, uint8_t out[20])
{
    uint64_t bits = c->len * 8u;
    uint8_t pad = 0x80;
    uint8_t zero = 0;
    uint8_t lenb[8];
    int i;
    sha1_update(c, &pad, 1);
    while (c->used != 56)
        sha1_update(c, &zero, 1);
    for (i = 0; i < 8; i++)
        lenb[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha1_update(c, lenb, 8);
    for (i = 0; i < 5; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)(c->h[i]);
    }
}

static void sha1(const uint8_t *data, size_t len, uint8_t out[20])
{
    sha1_ctx c;
    sha1_init(&c);
    sha1_update(&c, data, len);
    sha1_final(&c, out);
}

static size_t base64_encode(const uint8_t *in, size_t len, char *out,
                            size_t cap)
{
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = ((len + 2u) / 3u) * 4u + 1u;
    size_t i, o = 0;
    if (cap < need)
        return 0;
    for (i = 0; i + 2 < len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     (uint32_t)in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = tbl[(v >> 6) & 63];
        out[o++] = tbl[v & 63];
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < len)
            v |= (uint32_t)in[i + 1] << 8;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = (i + 1 < len) ? tbl[(v >> 6) & 63] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

static int ascii_tolower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c;
}

#ifdef _WIN32
static int ascii_strcasecmp(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        int ca = ascii_tolower((unsigned char)*a);
        int cb = ascii_tolower((unsigned char)*b);
        if (ca != cb)
            return ca - cb;
        a++;
        b++;
    }
    return ascii_tolower((unsigned char)*a) - ascii_tolower((unsigned char)*b);
}
#endif

static int ascii_strncasecmp(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        int ca = ascii_tolower((unsigned char)a[i]);
        int cb = ascii_tolower((unsigned char)b[i]);
        if (ca != cb)
            return ca - cb;
        if (ca == '\0')
            return 0;
    }
    return 0;
}

/* Case-insensitive header lookup inside a "Key: value\r\n" block. Copies
 * the value (trimmed) into out. Returns 1 when found. */
static int http_header_find(const char *headers, const char *name,
                            char *out, size_t cap)
{
    size_t namelen = strlen(name);
    const char *p = headers;
    while (*p != '\0') {
        const char *eol = strstr(p, "\r\n");
        size_t linelen = eol != NULL ? (size_t)(eol - p) : strlen(p);
        if (linelen > namelen && p[namelen] == ':' &&
            ascii_strncasecmp(p, name, namelen) == 0) {
            const char *v = p + namelen + 1;
            size_t vlen;
            while (v < p + linelen && (*v == ' ' || *v == '\t'))
                v++;
            vlen = (size_t)((p + linelen) - v);
            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
                vlen--;
            if (vlen >= cap)
                vlen = cap - 1;
            memcpy(out, v, vlen);
            out[vlen] = '\0';
            return 1;
        }
        if (eol == NULL)
            break;
        p = eol + 2;
    }
    return 0;
}

/* Does a comma-separated token list contain `token` (case-insensitive)? */
static int token_list_contains(const char *list, const char *token)
{
    size_t tlen = strlen(token);
    const char *p = list;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t n = comma != NULL ? (size_t)(comma - p) : strlen(p);
        const char *s = p;
        while (n > 0 && (*s == ' ' || *s == '\t')) { s++; n--; }
        while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
        if (n == tlen && ascii_strncasecmp(s, token, tlen) == 0)
            return 1;
        if (comma == NULL)
            break;
        p = comma + 1;
    }
    return 0;
}

/* ======================================================================
 * WebSocket framing connection (RFC 6455)
 * ====================================================================== */

typedef struct ws_conn {
    iw_conn conn;             /* ops + impl (= this) */
    iw_conn *raw;             /* owned underlying stream */
    int is_client;            /* client frames are masked */
    int closing;              /* close frame already sent */
    int eof;                  /* stream finished */
    uint8_t *inbuf;           /* payload of the current/next messages */
    size_t inlen, inpos, incap;
    int fail_kind;            /* YGG_WS_FAIL_* of the last read failure */
    int fail_errno;
    /* Socket addresses captured while the raw conn was healthy (after
     * a RST getpeername fails, but Go's OpError still shows both ends;
     * captured again at ws_client entry, before the HTTP upgrade). */
    int have_laddr, have_raddr;
    int l_is_v6, r_is_v6;
    uint8_t l_addr[16], r_addr[16];
    uint32_t l_scope, r_scope;
    uint16_t l_port, r_port;
} ws_conn;

/* 1 = ok, 0 = EOF before any byte, -2 = EOF after a partial read,
 * -1 = error/timeout (errno preserved from the underlying read). */
static int ws_raw_read_exact(ws_conn *ws, uint8_t *buf, size_t len)
{
    size_t got = 0;
    while (got < len) {
        int n = ws->raw->ops->read(ws->raw, buf + got, len - got);
        if (n <= 0)
            return n == 0 ? (got ? -2 : 0) : -1;
        got += (size_t)n;
    }
    return 1;
}

static int ws_raw_write_all(ws_conn *ws, const void *buf, size_t len)
{
    return ws->raw->ops->write(ws->raw, buf, len) == (int)len ? 0 : -1;
}

/* Send one frame with the given opcode (FIN set). The whole frame is
 * written with a single write call, matching coder/websocket: writing
 * header and payload separately lets a peer that reads only the header
 * and closes turn the close into a RST (unread-data), which changes the
 * observable error texts (F-32 probes). */
static int ws_send_frame(ws_conn *ws, uint8_t opcode, const uint8_t *payload,
                         size_t len)
{
    uint8_t header[14];
    size_t hlen = 0;
    uint8_t mask_key[4];
    uint8_t *frame;
    int rc;
    header[hlen++] = (uint8_t)(0x80u | opcode);
    if (len < 126u) {
        header[hlen++] = (uint8_t)len;
    } else if (len < 65536u) {
        header[hlen++] = 126u;
        header[hlen++] = (uint8_t)(len >> 8);
        header[hlen++] = (uint8_t)(len & 0xFFu);
    } else {
        uint64_t l64 = (uint64_t)len;
        int i;
        header[hlen++] = 127u;
        for (i = 7; i >= 0; i--)
            header[hlen++] = (uint8_t)((l64 >> (8 * i)) & 0xFFu);
    }
    if (ws->is_client) {
        header[1] |= 0x80u;
        iw_random_bytes(mask_key, sizeof mask_key);
        memcpy(header + hlen, mask_key, 4);
        hlen += 4;
    }
    frame = (uint8_t *)malloc(hlen + len + 1u);
    if (frame == NULL)
        return -1;
    memcpy(frame, header, hlen);
    if (len > 0) {
        size_t i;
        if (ws->is_client) {
            for (i = 0; i < len; i++)
                frame[hlen + i] =
                    (uint8_t)(payload[i] ^ mask_key[i & 3u]);
        } else {
            memcpy(frame + hlen, payload, len);
        }
    }
    rc = ws_raw_write_all(ws, frame, hlen + len);
    free(frame);
    return rc;
}

static int ws_send_close(ws_conn *ws)
{
    uint8_t payload[2];
    if (ws->closing)
        return 0;
    ws->closing = 1;
    payload[0] = 0x03; /* 1000 normal closure, big endian */
    payload[1] = 0xE8;
    return ws_send_frame(ws, 0x8u, payload, 2);
}

/* Record the coder/websocket-style failure stage of a raw read (F-32). */
static void ws_set_fail(ws_conn *ws, int payload_stage, int rc)
{
    int e = errno;
    if (rc == -1 && (e == EAGAIN || e == EWOULDBLOCK)) {
        ws->fail_kind = payload_stage ? YGG_WS_FAIL_PAY_TIMEOUT
                                      : YGG_WS_FAIL_HDR_TIMEOUT;
        ws->fail_errno = e;
    } else if (rc == -1) {
        ws->fail_kind = payload_stage ? YGG_WS_FAIL_PAY_ERR
                                      : YGG_WS_FAIL_HDR_ERR;
        ws->fail_errno = e;
    } else if (payload_stage) {
        ws->fail_kind = rc == -2 ? YGG_WS_FAIL_PAY_EOFP : YGG_WS_FAIL_PAY_EOF0;
        ws->fail_errno = 0;
    } else {
        /* coder/websocket reports a partial frame header + EOF simply
         * as EOF (verified differentially). */
        ws->fail_kind = YGG_WS_FAIL_HDR_EOF;
        ws->fail_errno = 0;
    }
}

/* Read and process frames until a data payload is buffered, EOF or error.
 * 1 = data buffered, 0 = EOF, -1 = error/timeout. */
static int ws_fill_buffer(ws_conn *ws)
{
    for (;;) {
        uint8_t head[2];
        uint8_t mask_key[4] = {0, 0, 0, 0};
        uint64_t payload_len;
        uint8_t *payload;
        uint8_t opcode, b0, b1;
        int masked, rc;
        if (ws->eof)
            return 0;
        rc = ws_raw_read_exact(ws, head, 2);
        if (rc <= 0) {
            ws->eof = 1;
            ws_set_fail(ws, 0, rc);
            return rc == 0 ? 0 : -1;
        }
        b0 = head[0];
        b1 = head[1];
        opcode = (uint8_t)(b0 & 0x0Fu);
        masked = (b1 & 0x80u) != 0;
        payload_len = (uint64_t)(b1 & 0x7Fu);
        if (payload_len == 126u) {
            uint8_t ext[2];
            rc = ws_raw_read_exact(ws, ext, 2);
            if (rc <= 0) {
                ws->eof = 1;
                ws_set_fail(ws, 0, rc);
                return -1;
            }
            payload_len = ((uint64_t)ext[0] << 8) | (uint64_t)ext[1];
        } else if (payload_len == 127u) {
            uint8_t ext[8];
            int i;
            rc = ws_raw_read_exact(ws, ext, 8);
            if (rc <= 0) {
                ws->eof = 1;
                ws_set_fail(ws, 0, rc);
                return -1;
            }
            payload_len = 0;
            for (i = 0; i < 8; i++)
                payload_len = (payload_len << 8) | (uint64_t)ext[i];
        }
        if (payload_len > WS_MAX_FRAME) {
            ws->eof = 1;
            ws->fail_kind = YGG_WS_FAIL_PAY_ERR;
            ws->fail_errno = EINVAL;
            return -1;
        }
        if (masked) {
            rc = ws_raw_read_exact(ws, mask_key, 4);
            if (rc <= 0) {
                ws->eof = 1;
                ws_set_fail(ws, 0, rc);
                return -1;
            }
        }
        payload = NULL;
        if (payload_len > 0) {
            payload = (uint8_t *)malloc((size_t)payload_len);
            if (payload == NULL) {
                ws->eof = 1;
                return -1;
            }
            rc = ws_raw_read_exact(ws, payload, (size_t)payload_len);
            if (rc <= 0) {
                free(payload);
                ws->eof = 1;
                ws_set_fail(ws, 1, rc);
                return -1;
            }
            if (masked) {
                uint64_t i;
                for (i = 0; i < payload_len; i++)
                    payload[i] = (uint8_t)(payload[i] ^ mask_key[i & 3u]);
            }
        }
        switch (opcode) {
        case 0x0: /* continuation */
        case 0x1: /* text — tolerated, treated as binary */
        case 0x2: /* binary */
            if (payload_len > 0) {
                if (ws->inpos == ws->inlen) {
                    /* previous buffer drained: reuse it */
                    ws->inpos = 0;
                    ws->inlen = 0;
                }
                if (ws->inlen + (size_t)payload_len > ws->incap) {
                    size_t want = ws->inlen + (size_t)payload_len;
                    uint8_t *grown = (uint8_t *)realloc(ws->inbuf, want);
                    if (grown == NULL) {
                        free(payload);
                        ws->eof = 1;
                        return -1;
                    }
                    ws->inbuf = grown;
                    ws->incap = want;
                }
                memcpy(ws->inbuf + ws->inlen, payload, (size_t)payload_len);
                ws->inlen += (size_t)payload_len;
                free(payload);
                return 1;
            }
            free(payload);
            if (opcode == 0x0)
                continue;
            /* empty binary/text message: NetConn yields no data; keep
             * reading (an empty message would look like EOF otherwise). */
            continue;
        case 0x8: /* close */
            free(payload);
            (void)ws_send_close(ws);
            ws->eof = 1;
            return 0;
        case 0x9: /* ping → pong */
            (void)ws_send_frame(ws, 0xAu, payload, (size_t)payload_len);
            free(payload);
            continue;
        case 0xA: /* pong */
            free(payload);
            continue;
        default:
            free(payload);
            ws->eof = 1;
            ws->fail_kind = YGG_WS_FAIL_PAY_ERR;
            ws->fail_errno = EINVAL;
            return -1;
        }
    }
}

static int ws_op_read(iw_conn *c, void *buf, size_t len)
{
    ws_conn *ws = (ws_conn *)c->impl;
    size_t avail, take;
    if (ws == NULL || ws->raw == NULL || ws->eof)
        return ws != NULL && ws->eof ? 0 : -1;
    if (ws->inpos == ws->inlen) {
        int rc = ws_fill_buffer(ws);
        if (rc <= 0)
            return rc;
    }
    avail = ws->inlen - ws->inpos;
    take = avail < len ? avail : len;
    memcpy(buf, ws->inbuf + ws->inpos, take);
    ws->inpos += take;
    iw_conn_add_rx(c, (uint64_t)take);
    return (int)take;
}

static int ws_op_write(iw_conn *c, const void *buf, size_t len)
{
    ws_conn *ws = (ws_conn *)c->impl;
    if (ws == NULL || ws->raw == NULL || ws->eof)
        return -1;
    if (len == 0)
        return 0;
    if (ws_send_frame(ws, 0x2u, (const uint8_t *)buf, len) != 0)
        return -1;
    iw_conn_add_tx(c, (uint64_t)len);
    return (int)len;
}

static void ws_op_close(iw_conn *c)
{
    ws_conn *ws = (ws_conn *)c->impl;
    if (ws == NULL)
        return;
    (void)ws_send_close(ws);
    ws->eof = 1;
    if (ws->raw != NULL)
        ws->raw->ops->close(ws->raw);
}

static void ws_op_destroy(iw_conn *c)
{
    ws_conn *ws = (ws_conn *)c->impl;
    if (ws == NULL)
        return;
    ws_op_close(c);
    if (ws->raw != NULL)
        ws->raw->ops->destroy(ws->raw);
    free(ws->inbuf);
    free(ws);
}

static void ws_op_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    ws_conn *ws = (ws_conn *)c->impl;
    if (ws != NULL && ws->raw != NULL &&
        ws->raw->ops->set_recv_timeout != NULL)
        ws->raw->ops->set_recv_timeout(ws->raw, ms);
}

static const iw_conn_ops ws_ops = {
    ws_op_read, ws_op_write, ws_op_close, ws_op_destroy, ws_op_set_recv_timeout
};

static int ws_capture_addrs(iw_conn *raw, ws_conn *ws)
{
    int ok = 0;
    if (iw_tcp_conn_local_addr6(raw, &ws->l_is_v6, ws->l_addr, &ws->l_scope,
                                &ws->l_port) == 0)
        ws->have_laddr = 1;
    if (iw_tcp_conn_peer_addr6(raw, &ws->r_is_v6, ws->r_addr, &ws->r_scope,
                               &ws->r_port) == 0)
        ws->have_raddr = 1;
    if (!ws->have_laddr || !ws->have_raddr) {
        if (!ws->have_laddr &&
            ygg_tls_conn_local_addr6(raw, &ws->l_is_v6, ws->l_addr,
                                     &ws->l_scope, &ws->l_port) == 0)
            ws->have_laddr = 1;
        if (!ws->have_raddr &&
            ygg_tls_conn_peer_addr6(raw, &ws->r_is_v6, ws->r_addr,
                                    &ws->r_scope, &ws->r_port) == 0)
            ws->have_raddr = 1;
    }
    ok = ws->have_laddr && ws->have_raddr;
    return ok;
}

static iw_conn *ws_wrap(iw_conn *raw, int is_client)
{
    ws_conn *ws = (ws_conn *)calloc(1, sizeof *ws);
    if (ws == NULL) {
        raw->ops->destroy(raw);
        return NULL;
    }
    ws->conn.ops = &ws_ops;
    ws->conn.impl = ws;
    ws->raw = raw;
    ws->is_client = is_client;
    (void)ws_capture_addrs(raw, ws);
    return &ws->conn;
}

/* ======================================================================
 * HTTP upgrade: client side
 * ====================================================================== */

/* ------------------------------------------------------------------ */
/* Go coder/websocket + net/http handshake error texts.               */
/* ------------------------------------------------------------------ */

/* Format the first len bytes of s as a Go %q quoted string. */
static void ws_go_quote(char *out, size_t cap, const char *s, size_t len)
{
    size_t o = 0;
    size_t i = 0;
    if (cap == 0)
        return;
    if (o + 1 < cap)
        out[o++] = '"';
    while (i < len && o + 1 < cap) {
        unsigned char c = (unsigned char)s[i];
        const char *esc = NULL;
        char tmp[8];
        size_t adv = 1;
        switch (c) {
        case '"': esc = "\\\""; break;
        case '\\': esc = "\\\\"; break;
        case '\n': esc = "\\n"; break;
        case '\r': esc = "\\r"; break;
        case '\t': esc = "\\t"; break;
        case '\a': esc = "\\a"; break;
        case '\b': esc = "\\b"; break;
        case '\f': esc = "\\f"; break;
        case '\v': esc = "\\v"; break;
        default: break;
        }
        if (esc != NULL) {
            size_t el = strlen(esc);
            if (o + el >= cap)
                break;
            memcpy(out + o, esc, el);
            o += el;
        } else if (c < 0x20 || c == 0x7f) {
            snprintf(tmp, sizeof tmp, "\\x%02x", c);
            if (o + strlen(tmp) >= cap)
                break;
            o += (size_t)sprintf(out + o, "%s", tmp);
        } else if (c < 0x80) {
            out[o++] = (char)c;
        } else {
            /* Keep printable UTF-8 sequences; escape anything else
             * byte-wise like Go's %q does for invalid runes. */
            uint32_t cp = 0;
            size_t need = 0;
            size_t k;
            int valid = 1;
            if ((c & 0xe0) == 0xc0) { need = 2; cp = c & 0x1f; }
            else if ((c & 0xf0) == 0xe0) { need = 3; cp = c & 0x0f; }
            else if ((c & 0xf8) == 0xf0) { need = 4; cp = c & 0x07; }
            if (need == 0 || i + need > len)
                valid = 0;
            for (k = 1; valid && k < need; k++) {
                unsigned char cc = (unsigned char)s[i + k];
                if ((cc & 0xc0) != 0x80)
                    valid = 0;
                else
                    cp = (cp << 6) | (cc & 0x3f);
            }
            if (valid && cp >= 0xa0) {
                if (o + need >= cap)
                    break;
                memcpy(out + o, s + i, need);
                o += need;
                adv = need;
            } else {
                snprintf(tmp, sizeof tmp, "\\x%02x", c);
                if (o + strlen(tmp) >= cap)
                    break;
                o += (size_t)sprintf(out + o, "%s", tmp);
            }
        }
        i += adv;
    }
    if (o + 1 < cap)
        out[o++] = '"';
    out[o] = '\0';
}

/* "failed to WebSocket dial: failed to send handshake request: Get
 * \"<scheme>://<host><target>\": net/http: HTTP/1.x transport
 * connection broken: <detail>" — Go's http.Client error wrapping. */
static void ws_build_quoted_url(char *qurl, size_t cap, int is_tls,
                                const char *host, const char *target)
{
    char url[768];
    snprintf(url, sizeof url, "%s://%s%s", is_tls ? "https" : "http",
             host != NULL ? host : "",
             (target != NULL && strcmp(target, "/") != 0) ? target : "");
    ws_go_quote(qurl, cap, url, strlen(url));
}

static void ws_transport_err(char *errbuf, size_t errcap, int is_tls,
                             const char *host, const char *target,
                             const char *detail)
{
    char qurl[820];
    if (errbuf == NULL || errcap == 0)
        return;
    ws_build_quoted_url(qurl, sizeof qurl, is_tls, host, target);
    snprintf(errbuf, errcap,
             "failed to WebSocket dial: failed to send handshake request: "
             "Get %s: net/http: HTTP/1.x transport connection broken: %s",
             qurl, detail);
}

/* Bare form for plain EOF (no bytes read): Go's url.Error
 * without the transport-broken wrapping. */
static void ws_bare_err(char *errbuf, size_t errcap, int is_tls,
                        const char *host, const char *target,
                        const char *detail)
{
    char qurl[820];
    if (errbuf == NULL || errcap == 0)
        return;
    ws_build_quoted_url(qurl, sizeof qurl, is_tls, host, target);
    snprintf(errbuf, errcap,
             "failed to WebSocket dial: failed to send handshake request: "
             "Get %s: %s", qurl, detail);
}

/* Parse a response status line the way net/http's readStatusLine
 * does (code checked before version). On success returns 0 and
 * stores the code; on failure returns -1 and fills detail with the
 * "malformed HTTP ..." text (without transport prefix). */
static int ws_parse_status_line(const char *line, size_t len,
                                int *code_out, char *detail,
                                size_t detailcap)
{
    const char *sp = memchr(line, ' ', len);
    const char *rest;
    size_t protolen, restlen, codelen;
    const char *sp2;
    char q[384];
    if (sp == NULL) {
        ws_go_quote(q, sizeof q, line, len);
        snprintf(detail, detailcap, "malformed HTTP response %s", q);
        return -1;
    }
    protolen = (size_t)(sp - line);
    rest = sp + 1;
    restlen = len - protolen - 1;
    while (restlen > 0 && *rest == ' ') {
        rest++;
        restlen--;
    }
    sp2 = memchr(rest, ' ', restlen);
    codelen = sp2 != NULL ? (size_t)(sp2 - rest) : restlen;
    if (codelen != 3 ||
        rest[0] < '0' || rest[0] > '9' ||
        rest[1] < '0' || rest[1] > '9' ||
        rest[2] < '0' || rest[2] > '9') {
        ws_go_quote(q, sizeof q, rest, codelen);
        snprintf(detail, detailcap, "malformed HTTP status code %s", q);
        return -1;
    }
    if (protolen != 8 || memcmp(line, "HTTP/", 5) != 0 ||
        line[5] < '0' || line[5] > '9' || line[6] != '.' ||
        line[7] < '0' || line[7] > '9') {
        ws_go_quote(q, sizeof q, line, protolen);
        snprintf(detail, detailcap, "malformed HTTP version %s", q);
        return -1;
    }
    *code_out = (rest[0] - '0') * 100 + (rest[1] - '0') * 10 +
                (rest[2] - '0');
    return 0;
}

/* net/http MIME header parse: every header line must contain a
 * colon (continuation lines starting with SP/HTAB are exempt). */
static int ws_mime_missing_colon(const char *headers, char *detail,
                                 size_t detailcap)
{
    const char *p = headers;
    while (*p != '\0') {
        const char *eol = strstr(p, "\r\n");
        size_t linelen = eol != NULL ? (size_t)(eol - p) : strlen(p);
        if (linelen == 0)
            break;
        if (p[0] != ' ' && p[0] != '\t' &&
            memchr(p, ':', linelen) == NULL) {
            char q[384];
            ws_go_quote(q, sizeof q, p, linelen);
            snprintf(detail, detailcap,
                     "malformed MIME header: missing colon: %s", q);
            return 1;
        }
        if (eol == NULL)
            break;
        p = eol + 2;
    }
    return 0;
}

int ygg_ws_client_ex(iw_conn *raw, const char *host_header,
                     const char *request_target, int is_tls,
                     iw_conn **out, char *errbuf, size_t errcap)
{
    linkproto_init_signals();
    uint8_t nonce[16];
    char key_b64[32];
    char request[1024];
    int rlen;
    uint8_t *response = NULL;
    size_t used = 0, cap = 0;
    char *end;
    char accept[256];
    char expect[64];
    char combined[128];
    uint8_t digest[20];
    char proto[256];
    int code = 0;
    char detail[512];
    const char *target = request_target;
    iw_conn *wrapped = NULL;
    /* Capture socket addresses now, while the fresh TCP/TLS conn is
     * healthy: a peer that RSTs right after the 101 makes later
     * getpeername calls fail (F-32 ws-rst probe). */
    int early_l_is_v6 = 0, early_r_is_v6 = 0;
    uint8_t early_l_addr[16] = {0}, early_r_addr[16] = {0};
    uint32_t early_l_scope = 0, early_r_scope = 0;
    uint16_t early_l_port = 0, early_r_port = 0;
    int early_have_l = 0, early_have_r = 0;
    if (raw != NULL) {
        early_have_l =
            iw_tcp_conn_local_addr6(raw, &early_l_is_v6, early_l_addr,
                                    &early_l_scope, &early_l_port) == 0 ||
            ygg_tls_conn_local_addr6(raw, &early_l_is_v6, early_l_addr,
                                     &early_l_scope, &early_l_port) == 0;
        early_have_r =
            iw_tcp_conn_peer_addr6(raw, &early_r_is_v6, early_r_addr,
                                   &early_r_scope, &early_r_port) == 0 ||
            ygg_tls_conn_peer_addr6(raw, &early_r_is_v6, early_r_addr,
                                    &early_r_scope, &early_r_port) == 0;
    }

    if (errbuf != NULL && errcap != 0)
        errbuf[0] = '\0';
    if (raw == NULL || out == NULL) {
        if (raw != NULL)
            raw->ops->destroy(raw);
        return -1;
    }
    iw_random_bytes(nonce, sizeof nonce);
    if (base64_encode(nonce, sizeof nonce, key_b64, sizeof key_b64) == 0) {
        raw->ops->destroy(raw);
        return -1;
    }
    if (target == NULL || target[0] == '\0')
        target = "/";
    rlen = snprintf(request, sizeof request,
                    "GET %s HTTP/1.1\r\n"
                    "Host: %s\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Key: %s\r\n"
                    "Sec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Protocol: %s\r\n"
                    "\r\n",
                    target,
                    host_header != NULL ? host_header : "",
                    key_b64, WS_SUBPROTOCOL);
    if (rlen <= 0 || (size_t)rlen >= sizeof request) {
        raw->ops->destroy(raw);
        return -1;
    }
    if (raw->ops->set_recv_timeout != NULL)
        raw->ops->set_recv_timeout(raw, WS_UPGRADE_TIMEOUT_MS);
    if (raw->ops->write(raw, request, (size_t)rlen) != rlen) {
        ws_bare_err(errbuf, errcap, is_tls, host_header,
                    request_target, "EOF");
        raw->ops->destroy(raw);
        return -1;
    }
    /* Read the response head. */
    for (;;) {
        int n;
        if (used + 1 >= WS_MAX_HEADER)
            break;
        if (cap < used + 512) {
            size_t want = used + 512;
            uint8_t *grown = (uint8_t *)realloc(response, want);
            if (grown == NULL)
                break;
            response = grown;
            cap = want;
        }
        n = raw->ops->read(raw, response + used, cap - used - 1);
        if (n <= 0)
            break;
        used += (size_t)n;
        response[used] = '\0';
        if (strstr((char *)response, "\r\n\r\n") != NULL)
            break;
    }
    if (response == NULL) {
        raw->ops->destroy(raw);
        return -1;
    }
    end = strstr((char *)response, "\r\n\r\n");
    if (end == NULL) {
        /* Incomplete head: net/http transport errors. */
        if (used == 0) {
            ws_bare_err(errbuf, errcap, is_tls, host_header,
                        request_target, "EOF");
        } else {
            const char *eol = strstr((char *)response, "\r\n");
            const char *why = "unexpected EOF";
            if (eol != NULL &&
                ws_parse_status_line((char *)response,
                                     (size_t)(eol - (char *)response),
                                     &code, detail, sizeof detail) != 0)
                why = detail;
            else if (eol != NULL &&
                     ws_mime_missing_colon(eol + 2, detail,
                                           sizeof detail))
                why = detail;
            ws_transport_err(errbuf, errcap, is_tls, host_header,
                             request_target, why);
        }
        free(response);
        raw->ops->destroy(raw);
        return -1;
    }
    *end = '\0';
    {
        const char *eol = strstr((char *)response, "\r\n");
        size_t linelen = eol != NULL ? (size_t)(eol - (char *)response)
                                     : strlen((char *)response);
        const char *hdrs = eol != NULL ? eol + 2 : (char *)response + linelen;
        if (ws_parse_status_line((char *)response, linelen, &code,
                                 detail, sizeof detail) != 0 ||
            ws_mime_missing_colon(hdrs, detail, sizeof detail)) {
            ws_transport_err(errbuf, errcap, is_tls, host_header,
                             request_target, detail);
            free(response);
            raw->ops->destroy(raw);
            return -1;
        }
    }
    /* coder/websocket verifyServerHandshake, in Go's check order. */
    if (code != 101) {
        if (errbuf != NULL && errcap != 0)
            snprintf(errbuf, errcap,
                     "failed to WebSocket dial: expected handshake "
                     "response status code 101 but got %d", code);
        free(response);
        raw->ops->destroy(raw);
        return -1;
    }
    {
        char connection[768];
        char upgrade[768];
        char q[820];
        if (!http_header_find((char *)response, "Connection", connection,
                              sizeof connection))
            connection[0] = '\0';
        if (!token_list_contains(connection, "upgrade")) {
            if (errbuf != NULL && errcap != 0) {
                ws_go_quote(q, sizeof q, connection, strlen(connection));
                snprintf(errbuf, errcap,
                         "failed to WebSocket dial: WebSocket protocol "
                         "violation: Connection header %s does not "
                         "contain Upgrade", q);
            }
            free(response);
            raw->ops->destroy(raw);
            return -1;
        }
        if (!http_header_find((char *)response, "Upgrade", upgrade,
                              sizeof upgrade))
            upgrade[0] = '\0';
        if (!token_list_contains(upgrade, "websocket")) {
            if (errbuf != NULL && errcap != 0) {
                ws_go_quote(q, sizeof q, upgrade, strlen(upgrade));
                snprintf(errbuf, errcap,
                         "failed to WebSocket dial: WebSocket protocol "
                         "violation: Upgrade header %s does not "
                         "contain websocket", q);
            }
            free(response);
            raw->ops->destroy(raw);
            return -1;
        }
    }
    if (!http_header_find((char *)response, "Sec-WebSocket-Accept",
                          accept, sizeof accept))
        accept[0] = '\0';
    snprintf(combined, sizeof combined, "%s%s", key_b64, WS_GUID);
    sha1((const uint8_t *)combined, strlen(combined), digest);
    if (base64_encode(digest, sizeof digest, expect, sizeof expect) == 0 ||
        strcmp(accept, expect) != 0) {
        if (errbuf != NULL && errcap != 0) {
            char qa[300];
            char qk[64];
            ws_go_quote(qa, sizeof qa, accept, strlen(accept));
            ws_go_quote(qk, sizeof qk, key_b64, strlen(key_b64));
            snprintf(errbuf, errcap,
                     "failed to WebSocket dial: WebSocket protocol "
                     "violation: invalid Sec-WebSocket-Accept %s, "
                     "key %s", qa, qk);
        }
        free(response);
        raw->ops->destroy(raw);
        return -1;
    }
    /* Go only errors when the server selected a subprotocol we did
     * not offer (exact match); no header is accepted. */
    if (http_header_find((char *)response, "Sec-WebSocket-Protocol",
                         proto, sizeof proto) &&
        proto[0] != '\0' && strcmp(proto, WS_SUBPROTOCOL) != 0) {
        if (errbuf != NULL && errcap != 0) {
            char q[300];
            ws_go_quote(q, sizeof q, proto, strlen(proto));
            snprintf(errbuf, errcap,
                     "failed to WebSocket dial: WebSocket protocol "
                     "violation: unexpected Sec-WebSocket-Protocol "
                     "from server: %s", q);
        }
        free(response);
        raw->ops->destroy(raw);
        return -1;
    }
    free(response);
    wrapped = ws_wrap(raw, 1);
    if (wrapped == NULL)
        return -1;
    {
        ws_conn *wsc = (ws_conn *)wrapped->impl;
        if (early_have_l) {
            wsc->l_is_v6 = early_l_is_v6;
            memcpy(wsc->l_addr, early_l_addr, 16);
            wsc->l_scope = early_l_scope;
            wsc->l_port = early_l_port;
            wsc->have_laddr = 1;
        }
        if (early_have_r) {
            wsc->r_is_v6 = early_r_is_v6;
            memcpy(wsc->r_addr, early_r_addr, 16);
            wsc->r_scope = early_r_scope;
            wsc->r_port = early_r_port;
            wsc->have_raddr = 1;
        }
    }
    if (wrapped->ops->set_recv_timeout != NULL)
        wrapped->ops->set_recv_timeout(wrapped, 0);
    *out = wrapped;
    return 0;
}

int ygg_ws_client(iw_conn *raw, const char *host_header,
                  const char *request_target, iw_conn **out)
{
    return ygg_ws_client_ex(raw, host_header, request_target, 0, out,
                            NULL, 0);
}

int ygg_ws_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                           uint32_t *scope_id, uint16_t *port)
{
    ws_conn *ws;
    if (c == NULL || c->ops != &ws_ops)
        return -1;
    ws = (ws_conn *)c->impl;
    if (ws == NULL || ws->raw == NULL)
        return -1;
    if (iw_tcp_conn_peer_addr6(ws->raw, is_v6, addr16, scope_id, port) == 0)
        return 0;
    if (ygg_tls_conn_peer_addr6(ws->raw, is_v6, addr16, scope_id, port) == 0)
        return 0;
    if (ws->have_raddr) {
        *is_v6 = ws->r_is_v6;
        memcpy(addr16, ws->r_addr, 16);
        *scope_id = ws->r_scope;
        *port = ws->r_port;
        return 0;
    }
    return -1;
}

int ygg_ws_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port)
{
    ws_conn *ws;
    if (c == NULL || c->ops != &ws_ops)
        return -1;
    ws = (ws_conn *)c->impl;
    if (ws == NULL || ws->raw == NULL)
        return -1;
    if (iw_tcp_conn_local_addr6(ws->raw, is_v6, addr16, scope_id, port) == 0)
        return 0;
    if (ygg_tls_conn_local_addr6(ws->raw, is_v6, addr16, scope_id, port) == 0)
        return 0;
    if (ws->have_laddr) {
        *is_v6 = ws->l_is_v6;
        memcpy(addr16, ws->l_addr, 16);
        *scope_id = ws->l_scope;
        *port = ws->l_port;
        return 0;
    }
    return -1;
}

int ygg_ws_conn_fail_kind(iw_conn *c, int *errno_out)
{
    ws_conn *ws;
    if (errno_out != NULL)
        *errno_out = 0;
    if (c == NULL || c->ops != &ws_ops)
        return YGG_WS_FAIL_NONE;
    ws = (ws_conn *)c->impl;
    if (ws == NULL)
        return YGG_WS_FAIL_NONE;
    if (errno_out != NULL)
        *errno_out = ws->fail_errno;
    return ws->fail_kind;
}

/* ======================================================================
 * WebSocket listener: HTTP server side (Go linkWS.listen)
 * ====================================================================== */

struct ygg_ws_listener {
    int fd;                  /* our own listening socket */
    uint16_t port;
    char origins[16][256];
    size_t origin_count;
    int closed;
};

/* ---- Go path.Match port (coder/websocket origin patterns) ---- */
static int ws_utf8_decode(const char *s, size_t len, uint32_t *r_out)
{
    uint8_t c = (uint8_t)s[0];
    uint32_t r;
    size_t n;
    if (len == 0) { *r_out = 0xFFFDu; return 0; }
    if (c < 0x80u) { *r_out = c; return 1; }
    if (c >= 0xC2u && c <= 0xDFu) { n = 2; r = c & 0x1Fu; }
    else if (c >= 0xE0u && c <= 0xEFu) { n = 3; r = c & 0x0Fu; }
    else if (c >= 0xF0u && c <= 0xF4u) { n = 4; r = c & 0x07u; }
    else { *r_out = 0xFFFDu; return 1; }
    if (len < n) { *r_out = 0xFFFDu; return 1; }
    {
        size_t i;
        for (i = 1; i < n; i++) {
            uint8_t cc = (uint8_t)s[i];
            if ((cc & 0xC0u) != 0x80u) { *r_out = 0xFFFDu; return 1; }
            r = (r << 6) | (cc & 0x3Fu);
        }
    }
    if ((n == 2 && r < 0x80u) || (n == 3 && r < 0x800u) ||
        (n == 4 && r < 0x10000u) || r > 0x10FFFFu ||
        (r >= 0xD800u && r <= 0xDFFFu)) {
        *r_out = 0xFFFDu;
        return 1;
    }
    *r_out = r;
    return (int)n;
}
/* Go getEsc: 0 ok, -1 bad pattern. */
static int ws_pm_getesc(const char **chunk_io, uint32_t *r_out)
{
    const char *chunk = *chunk_io;
    uint32_t r;
    int n;
    if (chunk[0] == '\0' || chunk[0] == '-' || chunk[0] == ']')
        return -1;
    if (chunk[0] == '\\') {
        chunk++;
        if (chunk[0] == '\0') return -1;
    }
    n = ws_utf8_decode(chunk, strlen(chunk), &r);
    if (r == 0xFFFDu && n == 1) return -1;
    chunk += n;
    if (chunk[0] == '\0') return -1;
    *chunk_io = chunk;
    *r_out = r;
    return 0;
}
/* Go matchChunk: 1 ok (*rest_out set), 0 no match, -1 bad pattern. */
static int ws_pm_chunk(const char *chunk, const char *s, const char **rest_out)
{
    int failed = 0;
    while (chunk[0] != '\0') {
        if (!failed && s[0] == '\0')
            failed = 1;
        switch (chunk[0]) {
        case '[': {
            uint32_t r = 0;
            int have_r = 0, negated = 0, match = 0, nrange = 0;
            if (!failed) {
                int n = ws_utf8_decode(s, strlen(s), &r);
                s += n;
                have_r = 1;
            }
            chunk++;
            if (chunk[0] == '^') { negated = 1; chunk++; }
            for (;;) {
                uint32_t lo, hi;
                if (chunk[0] == ']' && nrange > 0) { chunk++; break; }
                if (ws_pm_getesc(&chunk, &lo) < 0) return -1;
                hi = lo;
                if (chunk[0] == '-') {
                    chunk++;
                    if (ws_pm_getesc(&chunk, &hi) < 0) return -1;
                }
                if (have_r && lo <= r && r <= hi) match = 1;
                nrange++;
            }
            if (match == negated) failed = 1;
            break;
        }
        case '?':
            if (!failed) {
                if (s[0] == '/') failed = 1;
                s += ws_utf8_decode(s, strlen(s), &(uint32_t){0});
            }
            chunk++;
            break;
        case '\\':
            chunk++;
            if (chunk[0] == '\0') return -1;
            /* fall through */
        default:
            if (!failed) {
                if (chunk[0] != s[0]) failed = 1;
                s++;
            }
            chunk++;
            break;
        }
    }
    if (failed) return 0;
    *rest_out = s;
    return 1;
}
/* Go scanChunk: splits pattern into (star, chunk, rest). */
static void ws_pm_scan(const char *pattern, int *star_out,
                       char *chunk, size_t chunkcap, const char **rest_out)
{
    int star = 0, inrange = 0;
    size_t i = 0, clen;
    while (pattern[0] == '*') { pattern++; star = 1; }
    for (i = 0; pattern[i] != '\0'; i++) {
        switch (pattern[i]) {
        case '\\': if (pattern[i + 1] != '\0') i++; break;
        case '[': inrange = 1; break;
        case ']': inrange = 0; break;
        case '*': if (!inrange) goto done; break;
        }
    }
done:
    clen = i < chunkcap - 1 ? i : chunkcap - 1;
    memcpy(chunk, pattern, clen);
    chunk[clen] = '\0';
    *star_out = star;
    *rest_out = pattern + i;
}
/* Go path.Match: 1 match, 0 no match, -1 bad pattern. */
static int ws_path_match(const char *pattern, const char *name)
{
    char chunk[600];
    const char *pat = pattern, *nm = name;
    while (pat[0] != '\0') {
        int star, r;
        const char *t;
        ws_pm_scan(pat, &star, chunk, sizeof chunk, &pat);
        if (star && chunk[0] == '\0')
            return strchr(nm, '/') == NULL ? 1 : 0;
        r = ws_pm_chunk(chunk, nm, &t);
        if (r > 0 && (t[0] == '\0' || pat[0] != '\0')) {
            nm = t;
            continue;
        }
        if (r < 0) return -1;
        if (star) {
            size_t i;
            int advanced = 0;
            for (i = 0; nm[i] != '\0' && nm[i] != '/'; i++) {
                r = ws_pm_chunk(chunk, nm + i + 1, &t);
                if (r > 0) {
                    if (pat[0] == '\0' && t[0] != '\0')
                        continue;
                    nm = t;
                    advanced = 1;
                    break;
                }
                if (r < 0) return -1;
            }
            if (advanced) continue;
        }
        while (pat[0] != '\0') {
            const char *t2;
            ws_pm_scan(pat, &star, chunk, sizeof chunk, &pat);
            if (ws_pm_chunk(chunk, "", &t2) < 0) return -1;
        }
        return 0;
    }
    return nm[0] == '\0' ? 1 : 0;
}

/* ---- Go net/url Parse subset for the Origin header ---- */
static int ws_url_hexv(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int ws_url_should_escape_host(uint8_t c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9'))
        return 0;
    switch (c) {
    case '!': case '$': case '&': case '\'': case '(':
    case ')': case '*': case '+': case ',': case ';':
    case '=': case ':': case '[': case ']': case '<':
    case '>': case '"': case '-': case '_': case '.':
    case '~':
        return 0;
    default:
        return 1;
    }
}
/* Go strconv.Quote of a single byte (for InvalidHostError text). */
static void ws_quote_byte(char c, char *out, size_t cap)
{
    uint8_t u = (uint8_t)c;
    if (u == '"') snprintf(out, cap, "\"\\\"\"");
    else if (u == '\\') snprintf(out, cap, "\"\\\\\"");
    else if (u >= 0x20u && u < 0x7Fu) snprintf(out, cap, "\"%c\"", u);
    else snprintf(out, cap, "\"\\x%02x\"", u);
}
/* Go unescape() for one URL component. mode: 0 host, 1 zone, 2 generic.
 * Returns 0 ok (decoded into out when out!=NULL), -1 with Go detail in
 * err (without the parse "<url>": wrapper). */
static int ws_url_unescape(const char *s, size_t len, int mode,
                           char *out, size_t outcap,
                           char *err, size_t errcap)
{
    size_t i = 0, o = 0;
    while (i < len) {
        uint8_t c = (uint8_t)s[i];
        if (c == '%') {
            char esc[4];
            size_t elen = len - i < 3 ? len - i : 3;
            int h1, h2, v;
            memcpy(esc, s + i, elen);
            esc[elen] = '\0';
            if (i + 2 >= len || ws_url_hexv(s[i + 1]) < 0 ||
                ws_url_hexv(s[i + 2]) < 0) {
                char q[16];
                ws_go_quote(q, sizeof q, esc, elen);
                snprintf(err, errcap, "invalid URL escape %s", q);
                return -1;
            }
            h1 = ws_url_hexv(s[i + 1]);
            h2 = ws_url_hexv(s[i + 2]);
            v = (h1 << 4) | h2;
            if (mode == 0 && h1 < 8 && !(s[i + 1] == '2' && s[i + 2] == '5')) {
                char q[16];
                ws_go_quote(q, sizeof q, s + i, 3);
                snprintf(err, errcap, "invalid URL escape %s", q);
                return -1;
            }
            if (mode == 1 && !(s[i + 1] == '2' && s[i + 2] == '5') &&
                v != ' ' && ws_url_should_escape_host((uint8_t)v)) {
                char q[16];
                ws_go_quote(q, sizeof q, s + i, 3);
                snprintf(err, errcap, "invalid URL escape %s", q);
                return -1;
            }
            if (out != NULL && o + 1 < outcap)
                out[o++] = (char)v;
            i += 3;
            continue;
        }
        if ((mode == 0 || mode == 1) && c < 0x80u &&
            ws_url_should_escape_host(c)) {
            char qb[8];
            ws_quote_byte((char)c, qb, sizeof qb);
            snprintf(err, errcap, "invalid character %s in host name", qb);
            return -1;
        }
        if (out != NULL && o + 1 < outcap)
            out[o++] = (char)c;
        i++;
    }
    if (out != NULL && o < outcap)
        out[o] = '\0';
    return 0;
}
static int ws_url_valid_port(const char *s, size_t len)
{
    size_t i;
    if (len == 0) return 1;
    if (s[0] != ':') return 0;
    for (i = 1; i < len; i++)
        if (s[i] < '0' || s[i] > '9') return 0;
    return 1;
}
/* Go parseHost: returns 0 ok, -1 with detail. */
static int ws_parse_host(const char *host, size_t len,
                         char *out, size_t outcap,
                         char *err, size_t errcap)
{
    char tmp[600];
    size_t tl = len < sizeof tmp - 1 ? len : sizeof tmp - 1;
    memcpy(tmp, host, tl);
    tmp[tl] = '\0';
    if (tl > 0 && tmp[0] == '[') {
        /* last ']' */
        long i;
        for (i = (long)tl - 1; i >= 0; i--)
            if (tmp[i] == ']') break;
        if (i < 0) {
            snprintf(err, errcap, "missing ']' in host");
            return -1;
        }
        if (!ws_url_valid_port(tmp + i + 1, tl - (size_t)i - 1)) {
            char q[256];
            ws_go_quote(q, sizeof q, tmp + i + 1, tl - (size_t)i - 1);
            snprintf(err, errcap, "invalid port %s after host", q);
            return -1;
        }
        {
            /* zone split at first "%25" before ']' */
            size_t z;
            for (z = 0; z + 2 < (size_t)i; z++) {
                if (memcmp(tmp + z, "%25", 3) == 0) break;
            }
            if (z + 2 < (size_t)i) {
                char p1[600], p2[600], p3[600];
                if (ws_url_unescape(tmp, z, 0, p1, sizeof p1, err, errcap) < 0)
                    return -1;
                if (ws_url_unescape(tmp + z, (size_t)i - z, 1, p2,
                                    sizeof p2, err, errcap) < 0)
                    return -1;
                if (ws_url_unescape(tmp + i, tl - (size_t)i, 0, p3,
                                    sizeof p3, err, errcap) < 0)
                    return -1;
                snprintf(out, outcap, "%s%s%s", p1, p2, p3);
                return 0;
            }
        }
        return ws_url_unescape(tmp, tl, 0, out, outcap, err, errcap);
    }
    {
        long i;
        for (i = (long)tl - 1; i >= 0; i--)
            if (tmp[i] == ':') break;
        if (i >= 0 && !ws_url_valid_port(tmp + i, tl - (size_t)i)) {
            char q[256];
            ws_go_quote(q, sizeof q, tmp + i, tl - (size_t)i);
            snprintf(err, errcap, "invalid port %s after host", q);
            return -1;
        }
    }
    return ws_url_unescape(tmp, tl, 0, out, outcap, err, errcap);
}
static int ws_url_valid_userinfo(const char *s, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        uint8_t c = (uint8_t)s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9'))
            continue;
        switch (c) {
        case '-': case '.': case '_': case ':': case '~': case '!':
        case '$': case '&': case '\'': case '(': case ')': case '*':
        case '+': case ',': case ';': case '=': case '%': case '@':
            continue;
        default:
            return 0;
        }
    }
    return 1;
}
/* Go parseAuthority. */
static int ws_parse_authority(const char *auth, size_t len,
                              char *host_out, size_t hostcap,
                              char *err, size_t errcap)
{
    long at = -1;
    size_t i;
    for (i = 0; i < len; i++)
        if (auth[i] == '@') at = (long)i;
    if (at < 0)
        return ws_parse_host(auth, len, host_out, hostcap, err, errcap);
    if (ws_parse_host(auth + at + 1, len - (size_t)at - 1,
                      host_out, hostcap, err, errcap) < 0)
        return -1;
    if (!ws_url_valid_userinfo(auth, (size_t)at)) {
        snprintf(err, errcap, "net/url: invalid userinfo");
        return -1;
    }
    return ws_url_unescape(auth, (size_t)at, 2, NULL, 0, err, errcap);
}
/* Go url.Parse (via Parse's fragment split) reduced to scheme+host.
 * Returns 0 ok, -1 with Go error detail (no wrapper) in err. */
static int ws_parse_origin(const char *origin,
                           char *scheme_out, size_t schemecap,
                           char *host_out, size_t hostcap,
                           char *err, size_t errcap)
{
    char work[1100];
    const char *hash, *frag;
    size_t mainlen, i;
    char scheme[64];
    const char *rest;
    size_t restlen;
    scheme_out[0] = '\0';
    host_out[0] = '\0';
    snprintf(work, sizeof work, "%s", origin);
    hash = strchr(work, '#');
    frag = hash != NULL ? hash + 1 : work + strlen(work);
    mainlen = hash != NULL ? (size_t)(hash - work) : strlen(work);
    /* control characters in the pre-fragment part */
    for (i = 0; i < mainlen; i++) {
        uint8_t c = (uint8_t)work[i];
        if (c < 0x20u || c == 0x7Fu) {
            snprintf(err, errcap, "net/url: invalid control character in URL");
            return -1;
        }
    }
    if (mainlen == 1 && work[0] == '*')
        return 0;
    /* getScheme */
    scheme[0] = '\0';
    rest = work;
    restlen = mainlen;
    {
        int have_scheme = 0;
        for (i = 0; i < mainlen; i++) {
            char c = work[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
                continue;
            if ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
                if (i == 0) break;
                continue;
            }
            if (c == ':') {
                if (i == 0) {
                    snprintf(err, errcap, "missing protocol scheme");
                    return -1;
                }
                if (i < sizeof scheme) {
                    size_t j;
                    for (j = 0; j < i; j++) {
                        char lc = work[j];
                        if (lc >= 'A' && lc <= 'Z') lc = (char)(lc - 'A' + 'a');
                        scheme[j] = lc;
                    }
                    scheme[i] = '\0';
                }
                rest = work + i + 1;
                restlen = mainlen - i - 1;
                have_scheme = 1;
                break;
            }
            break;
        }
        (void)have_scheme;
    }
    /* query cut */
    for (i = 0; i < restlen; i++) {
        if (rest[i] == '?') { restlen = i; break; }
    }
    if (restlen == 0 || rest[0] != '/') {
        if (scheme[0] != '\0') {
            /* opaque: Host stays empty; fragment still validated */
            snprintf(scheme_out, schemecap, "%s", scheme);
            return ws_url_unescape(frag, strlen(frag), 2, NULL, 0,
                                   err, errcap);
        }
        {
            size_t seg = 0;
            while (seg < restlen && rest[seg] != '/') seg++;
            for (i = 0; i < seg; i++) {
                if (rest[i] == ':') {
                    snprintf(err, errcap,
                             "first path segment in URL cannot contain colon");
                    return -1;
                }
            }
        }
    }
    /* authority */
    if (restlen >= 2 && rest[0] == '/' && rest[1] == '/' &&
        !(scheme[0] == '\0' && restlen >= 3 && rest[2] == '/')) {
        const char *auth = rest + 2;
        size_t authlen = restlen - 2, j;
        for (j = 0; j < authlen; j++) {
            if (auth[j] == '/') { authlen = j; rest += 2 + j; restlen -= 2 + j; break; }
        }
        if (j == restlen - 2) { restlen = 0; }
        if (ws_parse_authority(auth, authlen, host_out, hostcap,
                               err, errcap) < 0)
            return -1;
    }
    /* path escape validation */
    if (ws_url_unescape(rest, restlen, 2, NULL, 0, err, errcap) < 0)
        return -1;
    if (ws_url_unescape(frag, strlen(frag), 2, NULL, 0, err, errcap) < 0)
        return -1;
    snprintf(scheme_out, schemecap, "%s", scheme);
    return 0;
}

/* Check the Origin header against the configured patterns with
 * coder/websocket authenticateOrigin semantics. Absent Origin headers
 * (non-browser peers) are always accepted. Returns 1 allow, 0 deny
 * (denybuf holds the http.Error message), 2 deny bad pattern (Go
 * sends the bare "Forbidden" text in that case). */
static int ws_origin_check(const ygg_ws_listener *l, const char *origin,
                           const char *host_header,
                           char *denybuf, size_t denycap)
{
    char scheme[64], uhost[600], detail[256];
    char q1[600], q2[600];
    size_t i;
    const char *rhost = host_header != NULL ? host_header : "";
    if (origin == NULL || origin[0] == '\0')
        return 1;
    /* Go wsAcceptOptions: a "*" origin value sets InsecureSkipVerify,
     * which skips authenticateOrigin entirely (no Origin parse). */
    for (i = 0; i < l->origin_count; i++)
        if (strcmp(l->origins[i], "*") == 0)
            return 1;
    detail[0] = '\0';
    if (ws_parse_origin(origin, scheme, sizeof scheme, uhost,
                        sizeof uhost, detail, sizeof detail) < 0) {
        char qo[600], qo2[600];
        ws_go_quote(qo, sizeof qo, origin, strlen(origin));
        ws_go_quote(qo2, sizeof qo2, origin, strlen(origin));
        snprintf(denybuf, denycap,
                 "failed to parse Origin header %s: parse %s: %s",
                 qo, qo2, detail);
        return 0;
    }
    if (strlen(rhost) == strlen(uhost) &&
        ascii_strncasecmp(rhost, uhost, strlen(uhost)) == 0)
        return 1;
    for (i = 0; i < l->origin_count; i++) {
        const char *pat = l->origins[i];
        char target[700], lpat[300], ltgt[700];
        size_t j;
        if (strstr(pat, "://") != NULL)
            snprintf(target, sizeof target, "%s://%s", scheme, uhost);
        else
            snprintf(target, sizeof target, "%s", uhost);
        for (j = 0; pat[j] != '\0' && j < sizeof lpat - 1; j++) {
            char c = pat[j];
            lpat[j] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        }
        lpat[j] = '\0';
        for (j = 0; target[j] != '\0' && j < sizeof ltgt - 1; j++) {
            char c = target[j];
            ltgt[j] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
        }
        ltgt[j] = '\0';
        {
            int m = ws_path_match(lpat, ltgt);
            if (m < 0) return 2;
            if (m > 0) return 1;
        }
    }
    if (uhost[0] == '\0') {
        ws_go_quote(q1, sizeof q1, origin, strlen(origin));
        snprintf(denybuf, denycap,
                 "request Origin %s is not a valid URL with a host", q1);
    } else {
        ws_go_quote(q1, sizeof q1, uhost, strlen(uhost));
        ws_go_quote(q2, sizeof q2, rhost, strlen(rhost));
        snprintf(denybuf, denycap,
                 "request Origin %s is not authorized for Host %s", q1, q2);
    }
    return 0;
}

/* Serve one accepted TCP connection: /health → 200 "OK"; otherwise
 * WebSocket upgrade (subprotocol ygg-ws) → wrapped server connection. */
static iw_conn *ws_serve_conn(ygg_ws_listener *l, iw_conn *raw)
{
    char request[WS_MAX_HEADER + 1];
    size_t used = 0;
    char *end;
    char method[8], path[512];
    char host_header[256], upgrade[128], connection[256];
    char ws_key[128], ws_version[32], ws_proto[256], origin[256];
    char response[2048];
    iw_conn *wrapped;
    const char *sp;

    if (raw->ops->set_recv_timeout != NULL)
        raw->ops->set_recv_timeout(raw, WS_SERVE_TIMEOUT_MS);
    for (;;) {
        int n;
        if (used >= WS_MAX_HEADER)
            break;
        n = raw->ops->read(raw, request + used, WS_MAX_HEADER - used);
        if (n <= 0) {
            raw->ops->destroy(raw);
            return NULL;
        }
        used += (size_t)n;
        request[used] = '\0';
        if (strstr(request, "\r\n\r\n") != NULL)
            break;
    }
    end = strstr(request, "\r\n\r\n");
    if (end == NULL) {
        raw->ops->destroy(raw);
        return NULL;
    }
    *end = '\0';
    /* Request line: METHOD SP PATH SP HTTP/1.x */
    {
        const char *line_end = strstr(request, "\r\n");
        size_t line_len = line_end != NULL ? (size_t)(line_end - request)
                                           : strlen(request);
        const char *p = request;
        size_t mlen = 0, plen = 0;
        while (mlen < line_len && p[mlen] != ' ')
            mlen++;
        if (mlen == 0 || mlen >= sizeof method) {
            raw->ops->destroy(raw);
            return NULL;
        }
        memcpy(method, p, mlen);
        method[mlen] = '\0';
        p += mlen;
        while (p < request + line_len && *p == ' ')
            p++;
        while (p + plen < request + line_len && p[plen] != ' ')
            plen++;
        if (plen == 0 || plen >= sizeof path) {
            raw->ops->destroy(raw);
            return NULL;
        }
        memcpy(path, p, plen);
        path[plen] = '\0';
    }
    if (strcmp(method, "GET") != 0) {
        snprintf(response, sizeof response,
                 "HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n"
                 "Content-Length: 0\r\n\r\n");
        (void)raw->ops->write(raw, response, strlen(response));
        raw->ops->destroy(raw);
        return NULL;
    }
    /* Path without query for the health endpoints. */
    {
        char clean[512];
        char *q;
        snprintf(clean, sizeof clean, "%s", path);
        q = strchr(clean, '?');
        if (q != NULL)
            *q = '\0';
        if (strcmp(clean, "/health") == 0 || strcmp(clean, "/healthz") == 0) {
            snprintf(response, sizeof response,
                     "HTTP/1.1 200 OK\r\nContent-Type: text/plain; "
                     "charset=utf-8\r\nContent-Length: 2\r\nConnection: "
                     "close\r\n\r\nOK");
            (void)raw->ops->write(raw, response, strlen(response));
            raw->ops->destroy(raw);
            return NULL;
        }
    }
    if (!http_header_find(request, "Host", host_header, sizeof host_header))
        host_header[0] = '\0';
    if (!http_header_find(request, "Upgrade", upgrade, sizeof upgrade) ||
        !token_list_contains(upgrade, "websocket")) {
        snprintf(response, sizeof response,
                 "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
                 "Content-Length: 0\r\n\r\n");
        (void)raw->ops->write(raw, response, strlen(response));
        raw->ops->destroy(raw);
        return NULL;
    }
    if (!http_header_find(request, "Connection", connection,
                          sizeof connection) ||
        !token_list_contains(connection, "upgrade")) {
        snprintf(response, sizeof response,
                 "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
                 "Content-Length: 0\r\n\r\n");
        (void)raw->ops->write(raw, response, strlen(response));
        raw->ops->destroy(raw);
        return NULL;
    }
    if (!http_header_find(request, "Sec-WebSocket-Key", ws_key,
                          sizeof ws_key)) {
        snprintf(response, sizeof response,
                 "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
                 "Content-Length: 0\r\n\r\n");
        (void)raw->ops->write(raw, response, strlen(response));
        raw->ops->destroy(raw);
        return NULL;
    }
    if (!http_header_find(request, "Sec-WebSocket-Version", ws_version,
                          sizeof ws_version) ||
        strcmp(ws_version, "13") != 0) {
        snprintf(response, sizeof response,
                 "HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: "
                 "13\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        (void)raw->ops->write(raw, response, strlen(response));
        raw->ops->destroy(raw);
        return NULL;
    }
    /* Go rejects the connection unless the client offered the "ygg-ws"
     * subprotocol (negotiated subprotocol must equal ygg-ws). */
    if (!http_header_find(request, "Sec-WebSocket-Protocol", ws_proto,
                          sizeof ws_proto) ||
        !token_list_contains(ws_proto, WS_SUBPROTOCOL)) {
        snprintf(response, sizeof response,
                 "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n"
                 "Content-Length: 0\r\n\r\n");
        (void)raw->ops->write(raw, response, strlen(response));
        raw->ops->destroy(raw);
        return NULL;
    }
    if (http_header_find(request, "Origin", origin, sizeof origin)) {
        char deny[1024];
        int oc = ws_origin_check(l, origin, host_header, deny, sizeof deny);
        if (oc != 1) {
            const char *msg = oc == 2 ? "Forbidden" : deny;
            char datebuf[64];
            time_t now = time(NULL);
            struct tm *gt = gmtime(&now);
            /* Go net/http http.Error wire shape (Date included). */
            datebuf[0] = '\0';
            if (gt != NULL)
                strftime(datebuf, sizeof datebuf, "%a, %d %b %Y %H:%M:%S GMT", gt);
            snprintf(response, sizeof response,
                     "HTTP/1.1 403 Forbidden\r\n"
                     "Content-Type: text/plain; charset=utf-8\r\n"
                     "Date: %s\r\n"
                     "X-Content-Type-Options: nosniff\r\n"
                     "Content-Length: %u\r\n\r\n%s\n",
                     datebuf, (unsigned)strlen(msg) + 1u, msg);
            (void)raw->ops->write(raw, response, strlen(response));
            raw->ops->destroy(raw);
            return NULL;
        }
    }
    /* Sec-WebSocket-Accept = base64(sha1(key + GUID)) */
    {
        char combined[256];
        uint8_t digest[20];
        char accept[64];
        snprintf(combined, sizeof combined, "%s%s", ws_key, WS_GUID);
        sha1((const uint8_t *)combined, strlen(combined), digest);
        if (base64_encode(digest, sizeof digest, accept, sizeof accept) == 0) {
            raw->ops->destroy(raw);
            return NULL;
        }
        snprintf(response, sizeof response,
                 "HTTP/1.1 101 Switching Protocols\r\n"
                 "Upgrade: websocket\r\n"
                 "Connection: Upgrade\r\n"
                 "Sec-WebSocket-Accept: %s\r\n"
                 "Sec-WebSocket-Protocol: %s\r\n"
                 "\r\n",
                 accept, WS_SUBPROTOCOL);
    }
    if (raw->ops->write(raw, response, strlen(response)) !=
        (int)strlen(response)) {
        raw->ops->destroy(raw);
        return NULL;
    }
    (void)sp;
    wrapped = ws_wrap(raw, 0);
    if (wrapped == NULL)
        return NULL;
    return wrapped;
}

static int ws_listener_common(int fd, uint16_t port,
                              const char *const *origins, size_t origin_count,
                              ygg_ws_listener **out)
{
    ygg_ws_listener *l;
    size_t i;
    l = (ygg_ws_listener *)calloc(1, sizeof *l);
    if (l == NULL)
        return -1;
    l->fd = fd;
    l->port = port;
    l->origin_count = origin_count > 16 ? 16 : origin_count;
    for (i = 0; i < l->origin_count; i++)
        snprintf(l->origins[i], sizeof l->origins[i], "%s",
                 origins[i] != NULL ? origins[i] : "");
    *out = l;
    return 0;
}

int ygg_ws_listen(uint32_t ipv4_host_order, uint16_t port,
                  const char *const *origins, size_t origin_count,
                  ygg_ws_listener **out)
{
    linkproto_init_signals();
#ifdef _WIN32
    SOCKET fd;
#else
    int fd;
#endif
    struct sockaddr_in a;
    socklen_t alen;
    if (out == NULL)
        return -1;
    *out = NULL;
    if (iw_tcp_init() != 0)
        return -1;
    fd = socket(AF_INET, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == INVALID_SOCKET)
        return -1;
#else
    if (fd < 0)
        return -1;
#endif
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof one);
#if defined(__APPLE__)
        {
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
            int anyif = 1;
            /* Go link_tcp_darwin tcpContext: SO_RECV_ANYIF on every
             * TCP dial/listen socket. */
            (void)setsockopt(fd, SOL_SOCKET, SO_RECV_ANYIF,
                             (const char *)&anyif, sizeof anyif);
        }
#endif
    }
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    a.sin_addr.s_addr = htonl(ipv4_host_order);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(fd, 16) != 0) {
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
        return -1;
    }
    alen = (socklen_t)sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &alen) == 0)
        port = ntohs(a.sin_port);
    return ws_listener_common((int)fd, port, origins, origin_count, out);
}

int ygg_ws_listen6(const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                   const char *const *origins, size_t origin_count,
                   ygg_ws_listener **out)
{
#ifdef _WIN32
    SOCKET fd;
#else
    int fd;
#endif
    struct sockaddr_in6 a;
    socklen_t alen;
    if (out == NULL)
        return -1;
    *out = NULL;
    if (iw_tcp_init() != 0)
        return -1;
    fd = socket(AF_INET6, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == INVALID_SOCKET)
        return -1;
#else
    if (fd < 0)
        return -1;
#endif
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one,
                   sizeof one);
#if defined(__APPLE__)
        {
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
            int anyif = 1;
            /* Go link_tcp_darwin tcpContext: SO_RECV_ANYIF on every
             * TCP dial/listen socket. */
            (void)setsockopt(fd, SOL_SOCKET, SO_RECV_ANYIF,
                             (const char *)&anyif, sizeof anyif);
        }
#endif
    }
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons(port);
    a.sin6_scope_id = scope_id;
    memcpy(&a.sin6_addr, addr16, 16);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(fd, 16) != 0) {
#ifdef _WIN32
        closesocket(fd);
#else
        close(fd);
#endif
        return -1;
    }
    alen = (socklen_t)sizeof a;
    if (getsockname(fd, (struct sockaddr *)&a, &alen) == 0)
        port = ntohs(a.sin6_port);
    return ws_listener_common((int)fd, port, origins, origin_count, out);
}

int ygg_ws_listener_accept(ygg_ws_listener *l, iw_conn **out,
                           uint64_t timeout_ms)
{
    fd_set readable;
    struct timeval tv;
    int sel;
    if (l == NULL || out == NULL || l->closed)
        return -1;
    *out = NULL;
    FD_ZERO(&readable);
#ifdef _WIN32
    FD_SET((SOCKET)l->fd, &readable);
#else
    FD_SET(l->fd, &readable);
#endif
    tv.tv_sec = (long)(timeout_ms / 1000u);
    tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
    sel = select((int)l->fd + 1, &readable, NULL, NULL, &tv);
    if (sel == 0)
        return 0; /* timeout */
    if (sel < 0)
        return l->closed ? -1 : 0;
    for (;;) {
        /* accept() is guaranteed ready here */
#ifdef _WIN32
        SOCKET s = accept((SOCKET)l->fd, NULL, NULL);
        int sfd;
        if (s == INVALID_SOCKET) {
            if (l->closed)
                return -1;
            return 0;
        }
        sfd = (int)s;
#else
        int sfd = accept(l->fd, NULL, NULL);
        if (sfd < 0) {
            if (errno == EINTR)
                continue;
            return l->closed ? -1 : 0;
        }
#endif
        {
            iw_conn *raw = NULL;
            iw_conn *ws;
            if (iw_socket_wrap_fd(sfd, &raw) != 0) {
#ifdef _WIN32
                closesocket((SOCKET)sfd);
#else
                close(sfd);
#endif
                return 0;
            }
            ws = ws_serve_conn(l, raw);
            if (ws == NULL) {
                /* connection consumed (closed) by ws_serve_conn; keep
                 * waiting for the next one only if more are queued */
                fd_set more;
                struct timeval zero = {0, 0};
                FD_ZERO(&more);
#ifdef _WIN32
                FD_SET((SOCKET)l->fd, &more);
#else
                FD_SET(l->fd, &more);
#endif
                if (select((int)l->fd + 1, &more, NULL, NULL, &zero) <= 0)
                    return 0;
                continue;
            }
            *out = ws;
            return 1;
        }
    }
}

uint16_t ygg_ws_listener_port(const ygg_ws_listener *l)
{
    return l != NULL ? l->port : 0;
}

void ygg_ws_listener_close(ygg_ws_listener *l)
{
    if (l == NULL)
        return;
    l->closed = 1;
#ifdef _WIN32
    closesocket((SOCKET)l->fd);
#else
    close(l->fd);
#endif
    free(l);
}

/* ======================================================================
 * SOCKS5 client dialer (RFC 1928 + RFC 1929)
 * ====================================================================== */

static int socks_parse_target(const char *target, char *host, size_t hostcap,
                              uint16_t *port_out)
{
    const char *colon;
    size_t hostlen;
    if (target == NULL || host == NULL || hostcap == 0 || port_out == NULL)
        return 0;
    if (target[0] == '[') {
        const char *close_bracket = strchr(target, ']');
        if (close_bracket == NULL || close_bracket[1] != ':')
            return 0;
        hostlen = (size_t)(close_bracket - target - 1);
        if (hostlen == 0 || hostlen >= hostcap)
            return 0;
        memcpy(host, target + 1, hostlen);
        host[hostlen] = '\0';
        *port_out = (uint16_t)strtoul(close_bracket + 2, NULL, 10);
        return *port_out != 0;
    }
    colon = strrchr(target, ':');
    if (colon == NULL || colon == target || colon[1] == '\0')
        return 0;
    hostlen = (size_t)(colon - target);
    if (hostlen == 0 || hostlen >= hostcap)
        return 0;
    memcpy(host, target, hostlen);
    host[hostlen] = '\0';
    *port_out = (uint16_t)strtoul(colon + 1, NULL, 10);
    return *port_out != 0;
}

/* XP-safe dotted-quad parser (inet_pton is absent from the XP headers). */
static int ygg_lp_parse_ipv4(const char *s, uint8_t out[4])
{
    int part;
    unsigned long v;
    const char *p = s;
    char *end;
    if (s == NULL || *s == '\0')
        return 0;
    for (part = 0; part < 4; part++) {
        if (*p < '0' || *p > '9')
            return 0;
        v = strtoul(p, &end, 10);
        if (v > 255 || end == p)
            return 0;
        if (end - p > 1 && *p == '0')
            return 0; /* no leading zeros, like inet_pton */
        out[part] = (uint8_t)v;
        p = end;
        if (part < 3) {
            if (*p != '.')
                return 0;
            p++;
        }
    }
    return *p == '\0';
}

int ygg_socks5_client(iw_conn *raw, const char *user, const char *pass,
                      const char *target, char *err, size_t errcap)
{
    linkproto_init_signals();
    char host[256];
    uint16_t port = 0;
    uint8_t buf[600];
    size_t hostlen;
    int have_auth = user != NULL && user[0] != '\0';
    static const char *rep_names[] = {
        "succeeded", "general SOCKS server failure",
        "connection not allowed by ruleset", "network unreachable",
        "host unreachable", "connection refused", "TTL expired",
        "command not supported", "address type not supported"
    };

    if (raw == NULL || target == NULL) {
        if (raw != NULL)
            raw->ops->destroy(raw);
        snprintf(err, errcap, "socks5: invalid arguments");
        return -1;
    }
    if (!socks_parse_target(target, host, sizeof host, &port)) {
        raw->ops->destroy(raw);
        snprintf(err, errcap, "socks5: invalid target address \"%s\"", target);
        return -1;
    }
    hostlen = strlen(host);
    if (hostlen > 255) {
        raw->ops->destroy(raw);
        snprintf(err, errcap, "socks5: target host name too long");
        return -1;
    }
    /* Greeting: VER=5, NMETHODS, METHODS (0 = none, 2 = user/pass). */
    if (have_auth) {
        uint8_t hello[4] = {5, 2, 0, 2};
        if (raw->ops->write(raw, hello, sizeof hello) != (int)sizeof hello)
            goto io_error;
    } else {
        uint8_t hello[3] = {5, 1, 0};
        if (raw->ops->write(raw, hello, sizeof hello) != (int)sizeof hello)
            goto io_error;
    }
    if (raw->ops->read(raw, buf, 2) != 2)
        goto io_error;
    if (buf[0] != 5) {
        snprintf(err, errcap, "socks5: bad greeting reply version %u",
                 (unsigned)buf[0]);
        goto fail;
    }
    if (buf[1] == 0xFF) {
        snprintf(err, errcap,
                 "socks5: no acceptable authentication method offered");
        goto fail;
    }
    if (buf[1] == 2) {
        /* RFC 1929 username/password subnegotiation. */
        size_t ulen = strlen(user != NULL ? user : "");
        size_t plen = strlen(pass != NULL ? pass : "");
        uint8_t auth[512];
        size_t alen = 0;
        if (!have_auth) {
            snprintf(err, errcap,
                     "socks5: proxy requires username/password authentication");
            goto fail;
        }
        if (ulen > 255 || plen > 255) {
            snprintf(err, errcap, "socks5: credentials too long");
            goto fail;
        }
        auth[alen++] = 1;
        auth[alen++] = (uint8_t)ulen;
        memcpy(auth + alen, user, ulen);
        alen += ulen;
        auth[alen++] = (uint8_t)plen;
        if (plen > 0)
            memcpy(auth + alen, pass, plen);
        alen += plen;
        if (raw->ops->write(raw, auth, alen) != (int)alen)
            goto io_error;
        if (raw->ops->read(raw, buf, 2) != 2)
            goto io_error;
        if (buf[1] != 0) {
            snprintf(err, errcap, "socks5: authentication failed (status %u)",
                     (unsigned)buf[1]);
            goto fail;
        }
    } else if (buf[1] != 0) {
        snprintf(err, errcap, "socks5: unsupported auth method %u",
                 (unsigned)buf[1]);
        goto fail;
    }
    /* CONNECT request. */
    {
        uint8_t req[512];
        size_t rlen = 0;
        uint8_t addr4[4];
        uint8_t addr6[16];
        int atyp = 3; /* domain name */
        if (ygg_lp_parse_ipv4(host, addr4)) {
            atyp = 1;
        } else if (ygg_addr_parse(host, addr6)) {
            atyp = 4;
        }
        req[rlen++] = 5; /* VER */
        req[rlen++] = 1; /* CMD = CONNECT */
        req[rlen++] = 0; /* RSV */
        req[rlen++] = (uint8_t)atyp;
        if (atyp == 1) {
            memcpy(req + rlen, addr4, 4);
            rlen += 4;
        } else if (atyp == 4) {
            memcpy(req + rlen, addr6, 16);
            rlen += 16;
        } else {
            req[rlen++] = (uint8_t)hostlen;
            memcpy(req + rlen, host, hostlen);
            rlen += hostlen;
        }
        req[rlen++] = (uint8_t)(port >> 8);
        req[rlen++] = (uint8_t)(port & 0xFFu);
        if (raw->ops->write(raw, req, rlen) != (int)rlen)
            goto io_error;
    }
    /* Reply: VER REP RSV ATYP BND.ADDR BND.PORT */
    if (raw->ops->read(raw, buf, 4) != 4)
        goto io_error;
    if (buf[0] != 5) {
        snprintf(err, errcap, "socks5: bad reply version %u", (unsigned)buf[0]);
        goto fail;
    }
    if (buf[1] != 0) {
        unsigned rep = buf[1];
        snprintf(err, errcap, "socks5: proxy refused connection: %s (code %u)",
                 rep < 9 ? rep_names[rep] : "unknown error", rep);
        goto fail;
    }
    {
        size_t skip;
        switch (buf[3]) {
        case 1: skip = 4; break;
        case 4: skip = 16; break;
        case 3: {
            uint8_t lenb;
            if (raw->ops->read(raw, &lenb, 1) != 1)
                goto io_error;
            skip = lenb;
            break;
        }
        default:
            snprintf(err, errcap, "socks5: bad address type in reply (%u)",
                     (unsigned)buf[3]);
            goto fail;
        }
        if (skip > 0 && raw->ops->read(raw, buf, skip) != (int)skip)
            goto io_error;
        if (raw->ops->read(raw, buf, 2) != 2)
            goto io_error;
    }
    return 0;

io_error:
    snprintf(err, errcap, "socks5: I/O error during proxy handshake");
fail:
    raw->ops->destroy(raw);
    return -1;
}

/* ======================================================================
 * UNIX domain sockets (unix://)
 * ====================================================================== */

#ifdef _WIN32

int ygg_unix_connect(const char *path, iw_conn **out, char *err, size_t errcap)
{
    (void)path;
    if (out != NULL)
        *out = NULL;
    snprintf(err, errcap,
             "unix:// is not supported on this platform (Windows XP has no "
             "AF_UNIX; documented deviation)");
    return -1;
}

int ygg_unix_listen(const char *path, ygg_unix_listener **out, char *err,
                    size_t errcap)
{
    (void)path;
    if (out != NULL)
        *out = NULL;
    snprintf(err, errcap,
             "unix:// is not supported on this platform (Windows XP has no "
             "AF_UNIX; documented deviation)");
    return -1;
}

int ygg_unix_listener_accept(ygg_unix_listener *l, iw_conn **out,
                             uint64_t timeout_ms)
{
    (void)l;
    (void)out;
    (void)timeout_ms;
    return -1;
}

void ygg_unix_listener_close(ygg_unix_listener *l)
{
    (void)l;
}

#else /* POSIX */

int ygg_unix_connect(const char *path, iw_conn **out, char *err, size_t errcap)
{
    int fd;
    struct sockaddr_un a;
    if (out == NULL || path == NULL || path[0] == '\0') {
        snprintf(err, errcap, "unix: invalid socket path");
        return -1;
    }
    *out = NULL;
    if (strlen(path) >= sizeof a.sun_path) {
        snprintf(err, errcap, "unix: socket path too long");
        return -1;
    }
    if (iw_tcp_init() != 0) {
        snprintf(err, errcap, "unix: socket initialization failed");
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err, errcap, "unix: socket creation failed");
        return -1;
    }
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        snprintf(err, errcap, "dial unix %s: connect failed (%s)", path,
                 strerror(errno));
        return -1;
    }
    if (iw_socket_wrap_fd(fd, out) != 0) {
        close(fd);
        snprintf(err, errcap, "unix: could not wrap socket");
        return -1;
    }
    return 0;
}

struct ygg_unix_listener {
    int fd;
    char path[108];
    int closed;
};

int ygg_unix_listen(const char *path, ygg_unix_listener **out, char *err,
                    size_t errcap)
{
    int fd;
    struct sockaddr_un a;
    ygg_unix_listener *l;
    if (out == NULL || path == NULL || path[0] == '\0') {
        snprintf(err, errcap, "unix: invalid socket path");
        return -1;
    }
    *out = NULL;
    if (strlen(path) >= sizeof a.sun_path) {
        snprintf(err, errcap, "unix: socket path too long");
        return -1;
    }
    if (iw_tcp_init() != 0) {
        snprintf(err, errcap, "unix: socket initialization failed");
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        snprintf(err, errcap, "unix: socket creation failed");
        return -1;
    }
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", path);
    unlink(path); /* Go's net.Listen("unix") replaces a stale socket */
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(fd, 16) != 0) {
        close(fd);
        snprintf(err, errcap, "unix: could not listen on %s (%s)", path,
                 strerror(errno));
        return -1;
    }
    l = (ygg_unix_listener *)calloc(1, sizeof *l);
    if (l == NULL) {
        close(fd);
        snprintf(err, errcap, "unix: out of memory");
        return -1;
    }
    l->fd = fd;
    snprintf(l->path, sizeof l->path, "%s", path);
    *out = l;
    return 0;
}

int ygg_unix_listener_accept(ygg_unix_listener *l, iw_conn **out,
                             uint64_t timeout_ms)
{
    fd_set readable;
    struct timeval tv;
    int sel;
    if (l == NULL || out == NULL || l->closed)
        return -1;
    *out = NULL;
    FD_ZERO(&readable);
    FD_SET(l->fd, &readable);
    tv.tv_sec = (long)(timeout_ms / 1000u);
    tv.tv_usec = (long)((timeout_ms % 1000u) * 1000u);
    sel = select(l->fd + 1, &readable, NULL, NULL, &tv);
    if (sel == 0)
        return 0;
    if (sel < 0)
        return l->closed ? -1 : 0;
    for (;;) {
        int sfd = accept(l->fd, NULL, NULL);
        if (sfd < 0) {
            if (errno == EINTR)
                continue;
            return l->closed ? -1 : 0;
        }
        if (iw_socket_wrap_fd(sfd, out) != 0) {
            close(sfd);
            return 0;
        }
        return 1;
    }
}

void ygg_unix_listener_close(ygg_unix_listener *l)
{
    if (l == NULL)
        return;
    l->closed = 1;
    close(l->fd);
    free(l);
}

#endif /* _WIN32 */

/* ======================================================================
 * per-interface source-address binding (Go linkTCP.dialerFor)
 * ====================================================================== */

/* Classification helpers mirroring Go's net.IP predicates. */
static int ip4_is_unspecified(const uint8_t a[4])
{
    return a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0;
}

static int ip4_is_loopback(const uint8_t a[4])
{
    return a[0] == 127;
}

static int ip4_is_multicast(const uint8_t a[4])
{
    return (a[0] & 0xF0u) == 0xE0u;
}

static int ip4_is_linklocal(const uint8_t a[4])
{
    return a[0] == 169 && a[1] == 254;
}

static int ip4_is_global_unicast(const uint8_t a[4])
{
    /* Go: unspecified/loopback/multicast/link-local/broadcast excluded */
    if (ip4_is_unspecified(a) || ip4_is_loopback(a) ||
        ip4_is_multicast(a) || ip4_is_linklocal(a))
        return 0;
    if (a[0] == 255 && a[1] == 255 && a[2] == 255 && a[3] == 255)
        return 0;
    return 1;
}

static int ip6_is_unspecified(const uint8_t a[16])
{
    int i;
    for (i = 0; i < 16; i++)
        if (a[i] != 0)
            return 0;
    return 1;
}

static int ip6_is_loopback(const uint8_t a[16])
{
    int i;
    for (i = 0; i < 15; i++)
        if (a[i] != 0)
            return 0;
    return a[15] == 1;
}

static int ip6_is_multicast(const uint8_t a[16])
{
    return a[0] == 0xFF;
}

static int ip6_is_linklocal(const uint8_t a[16])
{
    return a[0] == 0xFE && (a[1] & 0xC0u) == 0x80;
}

static int ip6_is_global_unicast(const uint8_t a[16])
{
    return !ip6_is_unspecified(a) && !ip6_is_loopback(a) &&
           !ip6_is_multicast(a) && !ip6_is_linklocal(a);
}

typedef struct sintf_addrs {
    uint8_t addr16[16];
    int family; /* 4 or 6 */
} sintf_addrs;

typedef struct sintf_info {
    int found;
    int up;
    uint32_t index;
    sintf_addrs addrs[64];
    size_t count;
} sintf_info;

static int all_digits(const char *s)
{
    if (s == NULL || *s == '\0')
        return 0;
    while (*s != '\0') {
        if (*s < '0' || *s > '9')
            return 0;
        s++;
    }
    return 1;
}

#ifdef _WIN32

static void wchar_to_utf8(const WCHAR *w, char *out, size_t cap)
{
    int n;
    if (w == NULL || out == NULL || cap == 0) {
        if (out != NULL && cap > 0)
            out[0] = '\0';
        return;
    }
    n = WideCharToMultiByte(CP_ACP, 0, w, -1, out, (int)cap, NULL, NULL);
    if (n <= 0)
        out[0] = '\0';
}

/* Enumerate adapters: find by friendly/adapter name (case-insensitive) or
 * by interface index, collect up to 64 usable unicast addresses. */
static void sintf_lookup(const char *sintf, sintf_info *info)
{
    ULONG size = 16384;
    IP_ADAPTER_ADDRESSES *addrs = NULL, *aa;
    ULONG rc;
    int numeric = all_digits(sintf);
    unsigned long want_index = numeric ? strtoul(sintf, NULL, 10) : 0;
    memset(info, 0, sizeof *info);
    addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
    if (addrs == NULL)
        return;
    rc = GetAdaptersAddresses(AF_UNSPEC,
                              GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                              GAA_FLAG_SKIP_DNS_SERVER,
                              NULL, addrs, &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        IP_ADAPTER_ADDRESSES *grown = (IP_ADAPTER_ADDRESSES *)realloc(addrs, size);
        if (grown == NULL) {
            free(addrs);
            return;
        }
        addrs = grown;
        rc = GetAdaptersAddresses(AF_UNSPEC,
                                  GAA_FLAG_SKIP_ANYCAST |
                                  GAA_FLAG_SKIP_MULTICAST |
                                  GAA_FLAG_SKIP_DNS_SERVER,
                                  NULL, addrs, &size);
    }
    if (rc != NO_ERROR) {
        free(addrs);
        return;
    }
    for (aa = addrs; aa != NULL; aa = aa->Next) {
        char friendly[128], adapter[128];
        wchar_to_utf8(aa->FriendlyName, friendly, sizeof friendly);
        /* AdapterName is CHAR[] even in the WCHAR structs. */
        snprintf(adapter, sizeof adapter, "%s", (const char *)aa->AdapterName);
        if (numeric) {
            if (aa->IfIndex != (DWORD)want_index &&
                aa->Ipv6IfIndex != (DWORD)want_index)
                continue;
        } else {
            if (ascii_strcasecmp(sintf, friendly) != 0 &&
                ascii_strcasecmp(sintf, adapter) != 0)
                continue;
        }
        info->found = 1;
        info->up = aa->OperStatus == IfOperStatusUp;
        /* Go uses Ipv6IfIndex for v6 zones, IfIndex for v4. */
        info->index = numeric && aa->IfIndex == (DWORD)want_index
                          ? (uint32_t)aa->IfIndex
                          : (uint32_t)(aa->Ipv6IfIndex != 0 ? aa->Ipv6IfIndex
                                                           : aa->IfIndex);
        {
            IP_ADAPTER_UNICAST_ADDRESS *ua;
            for (ua = aa->FirstUnicastAddress; ua != NULL && info->count < 64;
                 ua = ua->Next) {
                struct sockaddr *sa = ua->Address.lpSockaddr;
                if (sa == NULL)
                    continue;
                if (sa->sa_family == AF_INET) {
                    struct sockaddr_in *a4 = (struct sockaddr_in *)sa;
                    memset(info->addrs[info->count].addr16, 0, 16);
                    memcpy(info->addrs[info->count].addr16, &a4->sin_addr, 4);
                    info->addrs[info->count].family = 4;
                    info->count++;
                } else if (sa->sa_family == AF_INET6) {
                    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)sa;
                    /* Skip v6 addresses not usable for binding (Go's
                     * interface table skips non-preferred DAD states). */
                    if (ua->DadState != IpDadStatePreferred &&
                        ua->DadState != IpDadStateDeprecated)
                        continue;
                    memcpy(info->addrs[info->count].addr16, &a6->sin6_addr, 16);
                    info->addrs[info->count].family = 6;
                    info->count++;
                }
            }
        }
        break;
    }
    free(addrs);
}

uint32_t ygg_sintf_index(const char *sintf)
{
    sintf_info info;
    if (sintf == NULL || sintf[0] == '\0')
        return 0;
    if (all_digits(sintf))
        return (uint32_t)strtoul(sintf, NULL, 10);
    sintf_lookup(sintf, &info);
    return info.found ? info.index : 0;
}

#else /* POSIX */

static void sintf_lookup(const char *sintf, sintf_info *info)
{
    struct ifaddrs *list = NULL, *ifa;
    uint32_t want_index;
    int numeric = all_digits(sintf);
    memset(info, 0, sizeof *info);
    if (sintf == NULL || sintf[0] == '\0')
        return;
    if (numeric) {
        want_index = (uint32_t)strtoul(sintf, NULL, 10);
    } else {
        want_index = if_nametoindex(sintf);
    }
    if (getifaddrs(&list) != 0)
        return;
    for (ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
        int match;
        if (numeric) {
            match = ifa->ifa_addr != NULL &&
                    (uint32_t)if_nametoindex(ifa->ifa_name) == want_index;
        } else {
            match = strcmp(ifa->ifa_name, sintf) == 0;
        }
        if (!match)
            continue;
        info->found = 1;
        if ((ifa->ifa_flags & IFF_UP) != 0)
            info->up = 1;
        info->index = want_index != 0 ? want_index
                                       : (uint32_t)if_nametoindex(ifa->ifa_name);
        if (ifa->ifa_addr == NULL)
            continue;
        if (ifa->ifa_addr->sa_family == AF_INET && info->count < 64) {
            struct sockaddr_in *a4 = (struct sockaddr_in *)ifa->ifa_addr;
            memset(info->addrs[info->count].addr16, 0, 16);
            memcpy(info->addrs[info->count].addr16, &a4->sin_addr, 4);
            info->addrs[info->count].family = 4;
            info->count++;
        } else if (ifa->ifa_addr->sa_family == AF_INET6 && info->count < 64) {
            struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            memcpy(info->addrs[info->count].addr16, &a6->sin6_addr, 16);
            info->addrs[info->count].family = 6;
            info->count++;
        }
    }
    freeifaddrs(list);
}

uint32_t ygg_sintf_index(const char *sintf)
{
    if (sintf == NULL || sintf[0] == '\0')
        return 0;
    if (all_digits(sintf))
        return (uint32_t)strtoul(sintf, NULL, 10);
    return if_nametoindex(sintf);
}

#endif /* _WIN32 */

int ygg_sintf_source(const char *sintf, int dst_family,
                     const uint8_t dst_addr16[16], int dst_is_linklocal,
                     uint8_t src_addr16_out[16], int *src_family_out,
                     uint32_t *scope_out, char *err, size_t errcap)
{
    sintf_info info;
    size_t i;
    int dst_global, dst_ll;
    if (sintf == NULL || sintf[0] == '\0' || dst_addr16 == NULL ||
        src_addr16_out == NULL || src_family_out == NULL || scope_out == NULL) {
        snprintf(err, errcap, "invalid interface binding arguments");
        return -1;
    }
    sintf_lookup(sintf, &info);
    if (!info.found) {
        snprintf(err, errcap, "interface \"%s\" not found", sintf);
        return -1;
    }
    if (!info.up) {
        snprintf(err, errcap, "interface \"%s\" is not up", sintf);
        return -1;
    }
    if (dst_family == 4) {
        dst_global = ip4_is_global_unicast(dst_addr16);
        dst_ll = ip4_is_linklocal(dst_addr16);
    } else {
        dst_global = ip6_is_global_unicast(dst_addr16);
        dst_ll = ip6_is_linklocal(dst_addr16);
    }
    (void)dst_is_linklocal;
    for (i = 0; i < info.count; i++) {
        const uint8_t *src = info.addrs[i].addr16;
        int src_family = info.addrs[i].family;
        int src_global, src_ll, bothglobal, bothll, family_match, accept;
        if (src_family == 4) {
            src_global = ip4_is_global_unicast(src);
            src_ll = ip4_is_linklocal(src);
            family_match = dst_family == 4;
        } else {
            src_global = ip6_is_global_unicast(src);
            src_ll = ip6_is_linklocal(src);
            family_match = dst_family == 6;
        }
        if (!src_global && !src_ll)
            continue;
        if (!family_match)
            continue;
        bothglobal = src_global == dst_global;
        bothll = src_ll == dst_ll;
        if (!bothglobal && !bothll)
            continue; /* Go skips class mismatches outright (its
                       * last-address clause below is unreachable) */
        /* Go: accept when scope classes match, or as the last address
         * (addrindex == len(addrs)-1 fallback). */
        accept = bothglobal || bothll || (i + 1 == info.count);
        if (!accept)
            continue;
        memset(src_addr16_out, 0, 16);
        memcpy(src_addr16_out, src, src_family == 4 ? 4u : 16u);
        *src_family_out = src_family;
        *scope_out = (src_family == 6 && (src_ll || dst_ll)) ? info.index : 0;
        return 0;
    }
    snprintf(err, errcap, "no suitable source address found on interface \"%s\"",
             sintf);
    return -1;
}

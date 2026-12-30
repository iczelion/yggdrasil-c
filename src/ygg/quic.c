/* yggdrasil-c: QUIC v1 (RFC 9000/9001/9002) link transport — the quic://
 * peering scheme of yggdrasil 0.5.16 (yggdrasil-go src/core/link_quic.go,
 * quic-go v0.66.0 backend). Replaces the previously documented deviation.
 *
 * Scope: exactly what the Go contract uses —
 *   - QUIC version 1, TLS 1.3 with the yggdrasil Ed25519 self-signed
 *     certificate (same identity story as tls:// links; no ALPN, no client
 *     certificate — Go's tls.Config has ClientAuth: NoClientCert),
 *   - one client-initiated bidirectional stream per connection carrying
 *     the yggdrasil link handshake and then the packet stream (Go opens
 *     one stream with OpenStreamSync / AcceptStream),
 *   - listener side accepts connections and waits up to 5 s for the
 *     client stream (Go linkQUIC.waitForStream),
 *   - transport parameters per RFC 9000 §18.2 including the mandatory
 *     initial_source_connection_id / original_destination_connection_id;
 *     unknown (greased) transport parameters are ignored,
 *   - idle timeout 60 s, keep-alive PING every 20 s (Go quic.Config),
 *     simplified loss recovery (PTO + retransmission of unacknowledged
 *     CRYPTO/STREAM data), flow control with window updates.
 *
 * The stream is exposed as an iw_conn, so the rest of the link layer
 * (peer handshake, ironwood packetconn) is transport-agnostic. */
#ifndef _WIN32
#define _DEFAULT_SOURCE 1
#endif
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <errno.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>   /* _beginthreadex */
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#endif

#ifndef _WIN32
#include <pthread.h>
#endif
#include "yggdrasil/quic.h"
#include "yggdrasil/quic_tls.h"
#include "yggdrasil/tls13.h"
#include "yggdrasil/tls13_crypto.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"

/* ---- debug tracing (YGG_QUIC_DEBUG=1) ---- */

static int quic_debug_enabled(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *e = getenv("YGG_QUIC_DEBUG");
        cached = (e != NULL && e[0] != '\0' && e[0] != '0') ? 1 : 0;
    }
    return cached;
}

/* side marker for QD() prints: 1=client, 0=server, -1=unknown */
static __thread int quic_debug_side = -1;
static int g_test_zero_scid = 0;

#define QD(...)                                                          \
    do {                                                                 \
        if (quic_debug_enabled()) {                                      \
            fprintf(stderr, "[quic%c] ",                                 \
                    quic_debug_side == 1 ? 'C' :                         \
                    quic_debug_side == 0 ? 'S' : '?');                   \
            fprintf(stderr, __VA_ARGS__);                                \
            fputc('\n', stderr);                                         \
        }                                                                \
    } while (0)

static void qhex(const char *label, const uint8_t *p, size_t n)
{
    size_t i;
    if (!quic_debug_enabled())
        return;
    fprintf(stderr, "[quic%c] %s:", quic_debug_side == 1 ? 'C' :
                                     quic_debug_side == 0 ? 'S' : '?', label);
    for (i = 0; i < n && i < 64; i++)
        fprintf(stderr, "%02x", p[i]);
    fputc('\n', stderr);
}

/* ---- platform shims ---- */

#ifdef _WIN32
typedef SOCKET quic_sock_t;
#define QUIC_INVALID_SOCKET INVALID_SOCKET
static void quic_socket_close(quic_sock_t s) { closesocket(s); }
static int quic_socket_nonblock(quic_sock_t s, int on)
{
    u_long mode = on ? 1 : 0;
    return ioctlsocket(s, FIONBIO, &mode) == 0 ? 0 : -1;
}
#else
typedef int quic_sock_t;
#define QUIC_INVALID_SOCKET (-1)
static void quic_socket_close(quic_sock_t s) { close(s); }
static int quic_socket_nonblock(quic_sock_t s, int on)
{
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (on)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(s, F_SETFL, flags) == 0 ? 0 : -1;
}
#endif

/* iw_now_ms() and iw_sleep_ms() come from ironwood (iw_platform.h):
 * the Win32 builds use GetTickCount(), which exists on Windows XP
 * (GetTickCount64 is Vista+ and must not be used). */

/* ---- connection lock (stream ops vs. service/rx threads) ---- */

#ifdef _WIN32
typedef CRITICAL_SECTION quic_mutex_t;
static void quic_mutex_init(quic_mutex_t *m) { InitializeCriticalSection(m); }
static void quic_mutex_destroy(quic_mutex_t *m) { DeleteCriticalSection(m); }
static void quic_mutex_lock(quic_mutex_t *m) { EnterCriticalSection(m); }
static void quic_mutex_unlock(quic_mutex_t *m) { LeaveCriticalSection(m); }
#else
typedef pthread_mutex_t quic_mutex_t;
static void quic_mutex_init(quic_mutex_t *m) { pthread_mutex_init(m, NULL); }
static void quic_mutex_destroy(quic_mutex_t *m) { pthread_mutex_destroy(m); }
static void quic_mutex_lock(quic_mutex_t *m) { pthread_mutex_lock(m); }
static void quic_mutex_unlock(quic_mutex_t *m) { pthread_mutex_unlock(m); }
#endif

/* ---- QUIC varint (RFC 9000 §16) ---- */

static size_t quic_varint_len(uint64_t v)
{
    if (v < 0x40u)
        return 1;
    if (v < 0x4000u)
        return 2;
    if (v < 0x40000000u)
        return 4;
    return 8;
}

static size_t quic_varint_encode(uint8_t *out, uint64_t v)
{
    if (v < 0x40u) {
        out[0] = (uint8_t)v;
        return 1;
    }
    if (v < 0x4000u) {
        out[0] = (uint8_t)(0x40u | (v >> 8));
        out[1] = (uint8_t)v;
        return 2;
    }
    if (v < 0x40000000u) {
        out[0] = (uint8_t)(0x80u | (v >> 24));
        out[1] = (uint8_t)(v >> 16);
        out[2] = (uint8_t)(v >> 8);
        out[3] = (uint8_t)v;
        return 4;
    }
    out[0] = (uint8_t)(0xc0u | (v >> 56));
    out[1] = (uint8_t)(v >> 48);
    out[2] = (uint8_t)(v >> 40);
    out[3] = (uint8_t)(v >> 32);
    out[4] = (uint8_t)(v >> 24);
    out[5] = (uint8_t)(v >> 16);
    out[6] = (uint8_t)(v >> 8);
    out[7] = (uint8_t)v;
    return 8;
}

static size_t quic_varint_decode(const uint8_t *in, size_t avail, uint64_t *v)
{
    size_t n, i;
    uint64_t val;
    if (avail < 1)
        return 0;
    n = (size_t)1u << ((in[0] >> 6) & 0x03u);
    if (avail < n)
        return 0;
    val = in[0] & 0x3fu;
    for (i = 1; i < n; i++)
        val = (val << 8) | in[i];
    *v = val;
    return n;
}

/* ---- HKDF-Expand-Label (TLS 1.3, RFC 8446 §7.1) ---- */

static void quic_hkdf_expand_label(uint8_t *out, size_t out_len,
                                   const uint8_t secret[32], const char *label)
{
    uint8_t info[128];
    size_t label_len = strlen(label);
    size_t off = 0;
    /* struct HkdfLabel (RFC 8446 §7.1): uint16 length, opaque label<7..255>,
     * opaque context<0..255> */
    info[off++] = (uint8_t)(out_len >> 8);
    info[off++] = (uint8_t)out_len;
    info[off++] = (uint8_t)(6 + label_len);
    memcpy(info + off, "tls13 ", 6);
    off += 6;
    memcpy(info + off, label, label_len);
    off += label_len;
    info[off++] = 0; /* empty context */
    ygg_tls_hkdf_expand(out, out_len, secret, info, off);
}

static void quic_nonce(uint8_t nonce[12], const uint8_t iv[12], uint64_t pn)
{
    unsigned i;
    memcpy(nonce, iv, 12);
    for (i = 0; i < 8u; i++)
        nonce[11 - i] ^= (uint8_t)(pn >> (8u * i));
}

/* ---- packet protection keys ---- */

typedef struct quic_keys {
    int valid;
    uint8_t key[16];
    uint8_t iv[12];
    uint8_t hp[16];
} quic_keys;

static void quic_keys_from_secret(quic_keys *k, const uint8_t secret[32])
{
    quic_hkdf_expand_label(k->key, 16, secret, "quic key");
    quic_hkdf_expand_label(k->iv, 12, secret, "quic iv");
    quic_hkdf_expand_label(k->hp, 16, secret, "quic hp");
    k->valid = 1;
}

/* Apply/remove header protection in place (RFC 9001 §5.4.1).
 * The sample is always taken at pn_off+4. The first byte is masked first,
 * THEN the packet-number length is read from it and exactly pn_len bytes
 * of the packet number are masked. `pn_len` is the caller's hint: when
 * applying (sending) it is the real pn length; when removing (receiving)
 * pass 0 and the function derives it from the unprotected first byte and
 * writes the derived value back. */
static int quic_header_protect(const quic_keys *k, uint8_t *pkt,
                               size_t pkt_len, size_t pn_off, size_t *pn_len)
{
    uint8_t sample[16], mask[16];
    size_t sample_off = pn_off + 4u;
    size_t i;
    if (sample_off + 16u > pkt_len)
        return -1;
    memcpy(sample, pkt + sample_off, 16);
    if (ygg_tls_aes128_ecb_block(mask, k->hp, sample) != 0)
        return -1;
    if (pkt[0] & 0x80u)
        pkt[0] ^= mask[0] & 0x0fu;
    else
        pkt[0] ^= mask[0] & 0x1fu; /* includes the Key Phase bit 0x04 */
    if (*pn_len == 0)
        *pn_len = (size_t)((pkt[0] & 0x03u) + 1u); /* derive after unmask */
    if (pn_off + *pn_len > pkt_len)
        return -1;
    for (i = 0; i < *pn_len; i++)
        pkt[pn_off + i] ^= mask[1 + i];
    return 0;
}

/* Initial secrets (RFC 9001 §5.2). */
static void quic_initial_secrets(const uint8_t *dcid, size_t dcid_len,
                                 uint8_t client_secret[32],
                                 uint8_t server_secret[32])
{
    static const uint8_t initial_salt[20] = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
        0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a
    };
    uint8_t initial_secret[32];
    ygg_tls_hkdf_extract(initial_secret, initial_salt, 20, dcid, dcid_len);
    quic_hkdf_expand_label(client_secret, 32, initial_secret, "client in");
    quic_hkdf_expand_label(server_secret, 32, initial_secret, "server in");
}

/* ---- transport parameters (RFC 9000 §18) ---- */

typedef struct quic_tp {
    uint64_t original_dcid_len;
    uint8_t original_dcid[20];
    uint64_t max_idle_timeout_ms;
    uint64_t stateless_reset_token_len;
    uint8_t stateless_reset_token[16];
    uint64_t max_udp_payload_size;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data_bidi_local;
    uint64_t initial_max_stream_data_bidi_remote;
    uint64_t initial_max_stream_data_uni;
    uint64_t initial_max_streams_bidi;
    uint64_t initial_max_streams_uni;
    uint64_t ack_delay_exponent;
    uint64_t max_ack_delay_ms;
    uint64_t disable_active_migration;
    uint64_t active_connection_id_limit;
    uint64_t initial_scid_len;
    uint8_t initial_scid[20];
    uint64_t retry_scid_len;
    uint8_t retry_scid[20];
} quic_tp;

static void quic_fill_our_tp(quic_tp *tp, const uint8_t *scid, size_t scid_len);

/* per-direction stream buffer (rx window / tx queue) */
#define QUIC_STREAM_BUF (512u * 1024u) /* quic-go DefaultInitialMaxStreamData */
static size_t quic_tp_marshal(uint8_t *out, const quic_tp *tp, int is_server,
                              const uint8_t *odcid, size_t odcid_len);
static int quic_tp_parse(quic_tp *tp, const uint8_t *data, size_t len);

/* ---- transport parameter encoding (RFC 9000 §18.2) ---- */

static void quic_tp_put_varint(uint8_t *out, size_t *off, uint64_t v)
{
    *off += quic_varint_encode(out + *off, v);
}

static size_t quic_tp_marshal(uint8_t *out, const quic_tp *tp, int is_server,
                              const uint8_t *odcid, size_t odcid_len)
{
    size_t off = 0;
    uint64_t v;
    /* each parameter: varint id, varint len, value */
#define PUT_TP(id, val)                                                  \
    do {                                                                 \
        size_t l;                                                        \
        uint8_t tmp[8];                                                  \
        quic_tp_put_varint(out, &off, (id));                             \
        l = quic_varint_encode(tmp, (val));                              \
        quic_tp_put_varint(out, &off, l);                                \
        memcpy(out + off, tmp, l);                                       \
        off += l;                                                        \
    } while (0)
    if (is_server && odcid_len != 0) {
        quic_tp_put_varint(out, &off, 0x00); /* original_destination_connection_id */
        quic_tp_put_varint(out, &off, odcid_len);
        memcpy(out + off, odcid, odcid_len);
        off += odcid_len;
    }
    PUT_TP(0x01, tp->max_idle_timeout_ms);
    if (is_server && tp->stateless_reset_token_len == 16) {
        quic_tp_put_varint(out, &off, 0x02);
        quic_tp_put_varint(out, &off, 16);
        memcpy(out + off, tp->stateless_reset_token, 16);
        off += 16;
    }
    if (tp->max_udp_payload_size != 0)
        PUT_TP(0x03, tp->max_udp_payload_size);
    if (tp->initial_max_data != 0)
        PUT_TP(0x04, tp->initial_max_data);
    if (tp->initial_max_stream_data_bidi_local != 0)
        PUT_TP(0x05, tp->initial_max_stream_data_bidi_local);
    if (tp->initial_max_stream_data_bidi_remote != 0)
        PUT_TP(0x06, tp->initial_max_stream_data_bidi_remote);
    if (tp->initial_max_stream_data_uni != 0)
        PUT_TP(0x07, tp->initial_max_stream_data_uni);
    if (tp->initial_max_streams_bidi != 0)
        PUT_TP(0x08, tp->initial_max_streams_bidi);
    PUT_TP(0x09, tp->initial_max_streams_uni); /* quic-go writes it even when 0 */
    if (tp->ack_delay_exponent != 0 && tp->ack_delay_exponent != 3)
        PUT_TP(0x0a, tp->ack_delay_exponent); /* omitted at Go default */
    if (tp->max_ack_delay_ms != 0 && tp->max_ack_delay_ms != 25)
        PUT_TP(0x0b, tp->max_ack_delay_ms); /* omitted at Go default */
    if (tp->disable_active_migration != 0)
        PUT_TP(0x0c, 1);
    if (tp->active_connection_id_limit != 0 && tp->active_connection_id_limit != 2)
        PUT_TP(0x0e, tp->active_connection_id_limit); /* omitted at Go default */
    /* initial_source_connection_id (mandatory, both sides) */
    quic_tp_put_varint(out, &off, 0x0f);
    quic_tp_put_varint(out, &off, tp->initial_scid_len);
    if (tp->initial_scid_len != 0)
        memcpy(out + off, tp->initial_scid, tp->initial_scid_len);
    off += tp->initial_scid_len;
    /* retry_source_connection_id (only after a Retry — we never send one) */
    if (tp->retry_scid_len != 0) {
        quic_tp_put_varint(out, &off, 0x10);
        quic_tp_put_varint(out, &off, tp->retry_scid_len);
        memcpy(out + off, tp->retry_scid, tp->retry_scid_len);
        off += tp->retry_scid_len;
    }
#undef PUT_TP
    (void)v;
    return off;
}

static int quic_tp_parse(quic_tp *tp, const uint8_t *data, size_t len)
{
    size_t off = 0;
    memset(tp, 0, sizeof *tp);
    while (off < len) {
        uint64_t id, vlen, val;
        size_t n = quic_varint_decode(data + off, len - off, &id);
        if (n == 0)
            return -1;
        off += n;
        n = quic_varint_decode(data + off, len - off, &vlen);
        if (n == 0 || len - off - n < vlen)
            return -1;
        off += n;
        switch (id) {
        case 0x00: /* original_destination_connection_id */
            if (vlen > sizeof tp->original_dcid)
                return -1;
            memcpy(tp->original_dcid, data + off, (size_t)vlen);
            tp->original_dcid_len = vlen;
            break;
        case 0x01: /* max_idle_timeout */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->max_idle_timeout_ms = val;
            break;
        case 0x02: /* stateless_reset_token */
            if (vlen != 16)
                return -1;
            memcpy(tp->stateless_reset_token, data + off, 16);
            tp->stateless_reset_token_len = 16;
            break;
        case 0x03: /* max_udp_payload_size */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->max_udp_payload_size = val;
            break;
        case 0x04: /* initial_max_data */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->initial_max_data = val;
            break;
        case 0x05: /* initial_max_stream_data_bidi_local */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->initial_max_stream_data_bidi_local = val;
            break;
        case 0x06: /* initial_max_stream_data_bidi_remote */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->initial_max_stream_data_bidi_remote = val;
            break;
        case 0x07: /* initial_max_stream_data_uni */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->initial_max_stream_data_uni = val;
            break;
        case 0x08: /* initial_max_streams_bidi */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->initial_max_streams_bidi = val;
            break;
        case 0x09: /* initial_max_streams_uni */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->initial_max_streams_uni = val;
            break;
        case 0x0a: /* ack_delay_exponent */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->ack_delay_exponent = val;
            break;
        case 0x0b: /* max_ack_delay */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->max_ack_delay_ms = val;
            break;
        case 0x0c: /* disable_active_migration */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->disable_active_migration = val;
            break;
        case 0x0e: /* active_connection_id_limit */
            n = quic_varint_decode(data + off, (size_t)vlen, &val);
            if (n == 0)
                return -1;
            tp->active_connection_id_limit = val;
            break;
        case 0x0f: /* initial_source_connection_id (mandatory) */
            if (vlen > sizeof tp->initial_scid)
                return -1;
            memcpy(tp->initial_scid, data + off, (size_t)vlen);
            tp->initial_scid_len = vlen;
            break;
        case 0x10: /* retry_source_connection_id */
            if (vlen > sizeof tp->retry_scid)
                return -1;
            memcpy(tp->retry_scid, data + off, (size_t)vlen);
            tp->retry_scid_len = vlen;
            break;
        default:
            /* RFC 9000 §18.1: unknown transport parameters MUST be ignored
             * (this includes the greased IDs quic-go sends). */
            break;
        }
        off += (size_t)vlen;
    }
    return 0;
}

static void quic_fill_our_tp(quic_tp *tp, const uint8_t *scid, size_t scid_len)
{
    ygg_quic_params p;
    memset(&p, 0, sizeof p);
    memset(tp, 0, sizeof *tp);
    tp->max_idle_timeout_ms = YGG_QUIC_DEFAULT_IDLE_MS;
    tp->max_udp_payload_size = YGG_QUIC_DEFAULT_MAX_UDP_PAYLOAD;
    tp->initial_max_data = YGG_QUIC_DEFAULT_MAX_DATA;
    /* the advertised stream window MUST NOT exceed our receive buffer
     * (QUIC_STREAM_BUF) — otherwise the peer may send more than we can
     * hold and ACKed payload would have to be dropped. */
    tp->initial_max_stream_data_bidi_local = QUIC_STREAM_BUF;
    tp->initial_max_stream_data_bidi_remote = QUIC_STREAM_BUF;
    tp->initial_max_stream_data_uni = QUIC_STREAM_BUF;
    tp->initial_max_streams_bidi = YGG_QUIC_DEFAULT_MAX_STREAMS_BIDI;
    tp->initial_max_streams_uni = YGG_QUIC_DEFAULT_MAX_STREAMS_UNI;
    tp->ack_delay_exponent = 3;      /* quic-go default */
    tp->max_ack_delay_ms = 26;       /* quic-go: 25ms + TimerGranularity */
    iw_random_bytes(tp->stateless_reset_token, 16);
    tp->stateless_reset_token_len = 16; /* server-only on the wire */
    tp->active_connection_id_limit = 2;
    tp->initial_scid_len = scid_len;
    if (scid_len != 0)
        memcpy(tp->initial_scid, scid, scid_len);
    ygg_quic_set_params(NULL); /* no-op read keeps the linker happy */
    (void)p;
}

/* ---- packet builder ---- */

typedef struct pkt_build {
    uint8_t buf[1500];
    size_t len;
    size_t pn_off;
    size_t pn_len;
    int pn_len_idx;
    int is_short;
    int has_payload;
    const quic_keys *txk;
    size_t pad_to;   /* min total sealed size incl. tag (0 = none) */
} pkt_build;

static void pkt_init(pkt_build *pb)
{
    memset(pb, 0, sizeof *pb);
    pb->len = 0;
    pb->has_payload = 0;
}

static int pkt_room(pkt_build *pb, size_t need)
{
    return pb->len + need <= sizeof pb->buf;
}

static void pkt_put(pkt_build *pb, const uint8_t *data, size_t n)
{
    memcpy(pb->buf + pb->len, data, n);
    pb->len += n;
}

static void pkt_put_varint(pkt_build *pb, uint64_t v)
{
    pb->len += quic_varint_encode(pb->buf + pb->len, v);
}

static void pkt_begin_long(pkt_build *pb, const uint8_t *dcid, size_t dcid_len,
                           const uint8_t *scid, size_t scid_len,
                           unsigned type /* 0=Initial 1=0-RTT 2=Handshake */,
                           uint64_t pn, int pn_len)
{
    uint8_t first;
    pb->buf[0] = 0xc0u | (uint8_t)(type << 4);
    pkt_put(pb, pb->buf, 1); /* placeholder first byte, patched later */
    /* version */
    {
        uint8_t ver[4] = { 0x00, 0x00, 0x00, 0x01 };
        pkt_put(pb, ver, 4);
    }
    /* DCID */
    pb->buf[pb->len++] = (uint8_t)dcid_len;
    if (dcid_len != 0)
        pkt_put(pb, dcid, dcid_len);
    /* SCID */
    pb->buf[pb->len++] = (uint8_t)scid_len;
    if (scid_len != 0)
        pkt_put(pb, scid, scid_len);
    /* token: only Initial has one (empty — we never do Retry) */
    if (type == 0x00u) {
        pb->buf[pb->len++] = 0; /* token length = 0 */
    }
    /* length placeholder (2-byte varint reserved, patched in pkt_seal) */
    pb->buf[pb->len++] = 0x40u;
    pb->buf[pb->len++] = 0x00u;
    /* packet number */
    pb->pn_off = pb->len;
    pb->pn_len = (size_t)pn_len;
    pb->pn_len_idx = pn_len - 1;
    first = pb->buf[0];
    first = (uint8_t)((first & 0xfcu) | (uint8_t)(pn_len - 1));
    pb->buf[0] = first;
    {
        unsigned i;
        for (i = 0; i < (unsigned)pn_len; i++)
            pb->buf[pb->len + i] = (uint8_t)(pn >> (8u * (unsigned)(pn_len - 1 - (int)i)));
        pb->len += (size_t)pn_len;
    }
    pb->is_short = 0;
}

static void pkt_begin_short(pkt_build *pb, const uint8_t *dcid, size_t dcid_len,
                            int key_phase, uint64_t pn, int pn_len)
{
    uint8_t first = 0x40u; /* fixed bit */
    if (key_phase & 1)
        first |= 0x04u; /* Key Phase */
    first |= (uint8_t)(pn_len - 1);
    pb->buf[0] = first;
    pb->len = 1;
    if (dcid_len != 0)
        pkt_put(pb, dcid, dcid_len);
    pb->pn_off = pb->len;
    pb->pn_len = (size_t)pn_len;
    pb->pn_len_idx = pn_len - 1;
    {
        unsigned i;
        for (i = 0; i < (unsigned)pn_len; i++)
            pb->buf[pb->len + i] = (uint8_t)(pn >> (8u * (unsigned)(pn_len - 1 - (int)i)));
        pb->len += (size_t)pn_len;
    }
    pb->is_short = 1;
}

static void pkt_put_varint_at(pkt_build *pb, size_t at, uint64_t v, size_t nbytes)
{
    uint8_t tmp[8];
    size_t n = quic_varint_encode(tmp, v);
    /* caller reserved exactly nbytes; n must equal nbytes */
    (void)n;
    memcpy(pb->buf + at, tmp, nbytes);
}

/* Append an ACK frame for the current state of a pn_space. */
struct pn_space;
static void pkt_append_ack(pkt_build *pb, struct pn_space *ps);

/* Append a control frame (PING/PADDING/...) if requested. */
static void pkt_append_ctrl1(pkt_build *pb, uint8_t frame);
static void pkt_append_ctrl2(pkt_build *pb, uint8_t frame, uint64_t a, uint64_t b);

/* ---- packet number decoding (RFC 9000 §A.3) ---- */

static uint64_t quic_pn_decode(uint64_t largest_pn, uint64_t truncated_pn,
                               size_t pn_nbits)
{
    uint64_t expected_pn = largest_pn + 1u;
    uint64_t pn_win = (uint64_t)1u << pn_nbits;
    uint64_t pn_hwin = pn_win / 2u;
    uint64_t pn_mask = pn_win - 1u;
    uint64_t candidate_pn = (expected_pn & ~pn_mask) | truncated_pn;
    if (candidate_pn + pn_hwin <= expected_pn &&
        candidate_pn < ((uint64_t)1u << 62) - pn_win)
        return candidate_pn + pn_win;
    if (candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win)
        return candidate_pn - pn_win;
    return candidate_pn;
}

static size_t quic_pn_read(const uint8_t *p, size_t pn_len, uint64_t *pn)
{
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < pn_len; i++)
        v = (v << 8) | p[i];
    *pn = v;
    return pn_len;
}

/* ---- packet number space ---- */

typedef struct pn_space {
    int have_rx;
    uint64_t rx_largest;
    uint64_t rx_bitmap;   /* bit (i-1) set => rx_largest-i received */
    int ack_needed;
    uint64_t next_pn;
    /* ack ranges recorded for outgoing ACKs (largest + list of ranges) */
    uint64_t ack_ranges[32][2]; /* [start,end] inclusive, descending */
    int ack_range_count;
    /* every received packet number as merged ranges (RFC 9000 §13.2.1:
     * ACKs must be built from what was actually received, not just the
     * contiguous run ending at rx_largest — packets before a gap would
     * otherwise never be acknowledged). */
#define QUIC_ACK_MAX_RANGES 16
    uint64_t rx_ranges[QUIC_ACK_MAX_RANGES][2]; /* [lo,hi] desc, merged */
    int rx_range_count;
    int have_ack_to_send;
    uint64_t largest_rx_time_ms;
} pn_space;

static void pn_space_init(pn_space *ps)
{
    memset(ps, 0, sizeof *ps);
}

static void pn_space_rx_range_add(pn_space *ps, uint64_t pn)
{
    /* insert pn into the descending merged rx_ranges list */
    int i, j;
    uint64_t lo = pn, hi = pn;
    for (i = 0; i < ps->rx_range_count; ) {
        uint64_t rlo = ps->rx_ranges[i][0], rhi = ps->rx_ranges[i][1];
        if (rhi + 1u >= lo && rlo <= hi + 1u) { /* overlap or adjacent */
            if (rlo < lo) lo = rlo;
            if (rhi > hi) hi = rhi;
            for (j = i; j + 1 < ps->rx_range_count; j++) {
                ps->rx_ranges[j][0] = ps->rx_ranges[j + 1][0];
                ps->rx_ranges[j][1] = ps->rx_ranges[j + 1][1];
            }
            ps->rx_range_count--;
        } else {
            i++;
        }
    }
    if (ps->rx_range_count >= QUIC_ACK_MAX_RANGES) {
        /* keep the highest ranges (RFC 9000 allows acking less) */
        if (hi < ps->rx_ranges[ps->rx_range_count - 1][0])
            return;
        ps->rx_range_count--;
    }
    /* insert [lo,hi] keeping descending order */
    {
        int pos = ps->rx_range_count;
        for (i = 0; i < ps->rx_range_count; i++) {
            if (lo > ps->rx_ranges[i][1]) { pos = i; break; }
        }
        for (j = ps->rx_range_count; j > pos; j--) {
            ps->rx_ranges[j][0] = ps->rx_ranges[j - 1][0];
            ps->rx_ranges[j][1] = ps->rx_ranges[j - 1][1];
        }
        ps->rx_ranges[pos][0] = lo;
        ps->rx_ranges[pos][1] = hi;
        ps->rx_range_count++;
    }
}

static void pn_space_on_rx(pn_space *ps, uint64_t pn)
{
    pn_space_rx_range_add(ps, pn);
    if (!ps->have_rx) {
        ps->have_rx = 1;
        ps->rx_largest = pn;
        ps->rx_bitmap = 0;
        /* RFC 9000 §13.2.1: ack_needed is set only for ack-eliciting
         * packets (see quic_process_frames); an ACK-only packet must not
         * trigger another ACK. */
        return;
    }
    if (pn > ps->rx_largest) {
        uint64_t shift = pn - ps->rx_largest;
        if (shift < 64)
            ps->rx_bitmap = (ps->rx_bitmap << shift) | ((uint64_t)1u << (shift - 1u));
        else
            ps->rx_bitmap = 0;
        ps->rx_largest = pn;
    } else {
        uint64_t d = ps->rx_largest - pn;
        if (d >= 1 && d <= 64)
            ps->rx_bitmap |= (uint64_t)1u << (d - 1u);
    }
    /* ack_needed set only by quic_process_frames for ack-eliciting packets */
}

/* ---- seal: encrypt + header protect (RFC 9001 §5.3) ---- */

/* Encrypt payload in place and apply header protection. The AAD covers the
 * header INCLUDING the final Length field, so the length is patched BEFORE
 * encryption (RFC 9001 §5.3). Returns total packet length, 0 on error. */
static size_t pkt_seal(pkt_build *pb, uint64_t pn)
{
    const quic_keys *k = pb->txk;
    size_t payload_off = pb->pn_off + pb->pn_len;
    size_t hdr_len = payload_off;
    size_t payload_len, total;
    uint8_t nonce[12];
    if (k == NULL || !k->valid)
        return 0;
    /* RFC 9000 §14.1: a client MUST expand every UDP datagram carrying an
     * Initial packet to at least 1200 bytes, by adding PADDING frames to
     * the Initial packet itself. Must happen before the Length patch, since
     * Length covers the padded payload (RFC 9000 §17.2). */
    if (!pb->is_short && pb->pad_to > 0 && pb->len + 16u < pb->pad_to) {
        size_t pad = pb->pad_to - (pb->len + 16u);
        if (pb->len + pad + 16u > sizeof pb->buf)
            return 0;
        memset(pb->buf + pb->len, 0x00, pad); /* PADDING frames */
        pb->len += pad;
    }
    if (!pb->is_short) {
        /* patch the 2-byte Length varint: it covers pn + payload + tag */
        size_t len_at;
        uint64_t v = (uint64_t)(pb->pn_len + (pb->len - payload_off) + 16u);
        /* locate: length field sits right before pn_off, 2 bytes wide */
        len_at = pb->pn_off - 2u;
        if (pb->buf[len_at] != 0x40u)
            return 0; /* placeholder not found */
        pb->buf[len_at] = (uint8_t)(0x40u | (v >> 8));
        pb->buf[len_at + 1] = (uint8_t)v;
    }
    payload_len = pb->len - payload_off;
    total = pb->len + 16u;
    /* RFC 9001 §5.4.1: the HP sample is taken at pn_off+4 and needs 16
     * bytes; if the packet would be too short, pad it (PADDING frames are
     * allowed in every packet). */
    {
        size_t need = pb->pn_off + 4u + 16u;
        if (total < need) {
            size_t pad = need - total;
            if (pb->len + pad + 16u > sizeof pb->buf)
                return 0;
            memset(pb->buf + pb->len, 0x00, pad); /* PADDING */
            pb->len += pad;
            payload_len = pb->len - payload_off;
            total = pb->len + 16u;
        }
    }
    if (total > sizeof pb->buf)
        return 0;
    quic_nonce(nonce, k->iv, pn);
    QD("seal pn=%llu payload_len=%u hdr_len=%u",
       (unsigned long long)pn, (unsigned)payload_len, (unsigned)hdr_len);
    {
        char lb[64];
        snprintf(lb, sizeof lb, "seal aad:");
        qhex(lb, pb->buf, hdr_len);
        snprintf(lb, sizeof lb, "seal nonce:");
        qhex(lb, nonce, 12);
    }
    if (ygg_tls_aes128gcm_encrypt(pb->buf + payload_off, k->key, nonce,
                                  pb->buf, hdr_len,
                                  pb->buf + payload_off, payload_len) != 0)
        return 0;
    {
        char lb[64];
        snprintf(lb, sizeof lb, "seal ct head:");
        qhex(lb, pb->buf + payload_off, payload_len + 16u > 16 ? 16 : payload_len + 16u);
    }
    pb->len = total;
    {
        size_t pnl = pb->pn_len;
        if (quic_header_protect(k, pb->buf, pb->len, pb->pn_off, &pnl) != 0)
            return 0;
    }
    return pb->len;
}

/* ---- sent packets (loss recovery bookkeeping) ---- */

typedef struct sent_pkt {
    int in_use;
    uint64_t pn;
    int level;
    uint64_t time_ms;
    int ack_eliciting;
    size_t crypto_off;    /* offset in crypto_out buffer, or (size_t)-1 */
    size_t crypto_len;
    size_t stream_off;    /* offset in stream_out buffer, or (size_t)-1 */
    size_t stream_len;
    int ping;
} sent_pkt;

#define QUIC_MAX_SENT 256

/* ---- crypto stream send/receive buffers ---- */

typedef struct crypto_out {
    uint8_t buf[16384];
    size_t len;        /* bytes queued */
    size_t sent;       /* bytes already sent at least once */
    size_t acked;      /* cumulative acked offset */
} crypto_out;

typedef struct crypto_in {
    uint8_t buf[16384];
    size_t len;        /* contiguous bytes available */
    size_t frag_next;  /* next expected offset for reassembly */
    int have_frag;
    uint8_t frag[16384];
    size_t frag_off;
    size_t frag_len;
} crypto_in;

/* ---- stream buffers (single bidi stream, id 0) ---- */

typedef struct quic_stream {
    /* Receive side: an offset-addressed window [rx_base, rx_base+rx_cap).
     * Stream data is stored at its ABSOLUTE stream offset, so out-of-order
     * frames are buffered instead of discarded (RFC 9000 §2.2 / §13: an
     * ACKed packet's payload must be kept — dropping it would leave a
     * permanent hole the sender believes was delivered). */
    uint8_t *rx;
    size_t rx_cap;
    uint64_t rx_base;     /* absolute stream offset of rx[0] */
    uint64_t rx_app_off;  /* next absolute offset to hand to the app */
    uint64_t rx_off_next; /* contiguous received watermark (absolute) */
    /* per-byte "received" bitmap over the window: 1 bit per stream byte.
     * An interval list was tried first and deadlocked when it overflowed
     * under loss — the bitmap is exact and bounded. */
    uint8_t *rx_seen;
    int rx_fin;
    uint64_t rx_max;   /* our advertised max for the peer */
    int rx_blocked_reported;
    /* out */
    uint8_t *tx;
    size_t tx_cap;
    size_t tx_head;    /* acked offset within tx[] */
    size_t tx_sent;    /* bytes sent at least once within tx[] */
    size_t tx_len;     /* bytes queued in tx[] */
    size_t tx_off_base;/* stream offset of tx[0] (grows when compacting) */
    size_t resend_off; /* retransmission cursor within tx[] */
    /* contiguous acked watermark (absolute stream offset): every byte
     * below it was acknowledged. tx_head only ever advances to this —
     * acknowledging a packet that carries a later range must NOT skip
     * over a hole left by a lost packet (RFC 9000 §13.1: stream data is
     * acknowledged per packet, the sender tracks offsets). */
    uint64_t tx_acked_upto;
    /* acked ranges above tx_acked_upto waiting to be connected */
#define QUIC_ACK_IV 16
    uint64_t acked_iv[QUIC_ACK_IV][2];
    int acked_iv_count;
    int tx_fin;
    int tx_fin_sent;   /* FIN already put on the wire — do not repeat it */
    uint64_t tx_max;   /* peer's advertised max for us */
    int tx_blocked_reported;
    uint64_t max_data; /* connection-level */
    uint64_t max_data_sent;
} quic_stream;

/* ---- encryption levels ---- */

#define QLEVEL_INITIAL  0
#define QLEVEL_HANDSHAKE 1
#define QLEVEL_APP      2
#define QLEVEL_COUNT    3

/* ---- the connection ---- */

typedef struct ygg_quic_conn {
    iw_conn iw;
    const iw_conn_ops *ops_saved;
    /* identity / config */
    const ygg_tls_config *tls_cfg;
    int is_client;
    quic_sock_t sock;
    int sock_shared;    /* 1 = listener owns the socket */
    /* addresses */
    int is_v6;
    uint8_t peer_addr16[16];
    uint32_t peer_scope;
    uint16_t peer_port;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
    /* connection IDs */
#define QUIC_CID_LEN 8
    uint8_t our_cid[QUIC_CID_LEN];
    size_t our_cid_len;   /* our SCID length (0 allowed, RFC 9000 §7.3) */
    uint8_t peer_cid[20];
    size_t peer_cid_len;
    uint8_t odcid[20];
    size_t odcid_len;
    /* transport parameters */
    quic_tp our_tp;
    quic_tp peer_tp;
    int have_peer_tp;
    /* TLS */
    ygg_qtls *qtls;
    int handshake_done;
    int handshake_confirmed;
    int got_handshake_done;
    /* keys per level */
    quic_keys tx_keys[QLEVEL_COUNT];
    quic_keys rx_keys[QLEVEL_COUNT];
    /* 1-RTT secrets (kept for key updates, RFC 9001 §6) */
    uint8_t app_tx_secret[32];
    uint8_t app_rx_secret[32];
    int have_app_secrets;
    int tx_key_phase;
    int rx_key_phase;
    quic_keys rx_keys_prev;
    int rx_keys_prev_valid;
    int rx_key_updates;   /* received key updates (test hook) */
    int tx_key_updates;
    /* packet number spaces */
    pn_space space[QLEVEL_COUNT];
    /* RFC 9002 §A.3: largest packet number of OURS the peer has acked
     * (learned from incoming ACK frames) — used for loss detection. */
    uint64_t largest_acked_pn[QLEVEL_COUNT];
    /* sent packets */
    sent_pkt sent[QUIC_MAX_SENT];
    /* crypto streams */
    crypto_out crypto_out[QLEVEL_COUNT];
    crypto_in crypto_in[QLEVEL_COUNT];
    /* the single stream */
    quic_stream st;
    int stream_open_seen;
    /* flow control (connection level) */
    uint64_t rx_max_data;
    uint64_t rx_data_used;
    uint64_t tx_max_data;
    uint64_t tx_data_sent;
    /* closing */
    int closing;
    int closed;
    int close_sent;
    uint64_t close_deadline_ms;
    uint64_t idle_deadline_ms;
    uint64_t last_rx_ms;
    uint64_t last_tx_ms;
    int eof_to_app;
    int err_to_app;
    char err_msg[128];
    /* timers */
    uint64_t pto_deadline_ms;
    uint64_t keepalive_deadline_ms;
    int pto_count;
    int ping_needed;
    /* app-facing conn (iw_conn) */
    int app_closed;
    /* listener side */
    struct ygg_quic_listener *listener;
    int accepted;
    uint64_t accept_deadline_ms;
    /* thread control (client connections) */
    int stop;
    void *loop_thread;
    int loop_running;
    /* guards all mutable connection state: stream ops run on the app
     * thread while rx/timers run on the service thread — packet numbers
     * and buffers must not be touched concurrently. */
    quic_mutex_t lock;
    /* retransmit flags */
    int crypto_resend[QLEVEL_COUNT];
    int stream_resend;
    int ack_send_needed;
} ygg_quic_conn;

/* ---- forward declarations ---- */

static void quic_on_ack(ygg_quic_conn *c, int level, uint64_t lo, uint64_t hi);
static void quic_handle_qtls_events(ygg_quic_conn *c);
static void quic_flush(ygg_quic_conn *c);
static void quic_on_datagram(ygg_quic_conn *c, const uint8_t *data, size_t dlen);
static size_t quic_pack_level(ygg_quic_conn *c, int level, pkt_build *pb);
static void quic_on_pto(ygg_quic_conn *c);
static void quic_close_internal(ygg_quic_conn *c, int send_close);
static int quic_send_datagram(ygg_quic_conn *c, const uint8_t *data, size_t len);
static void quic_conn_service(ygg_quic_conn *c);



/* Record that stream bytes [s,e) have been received (already stored in the
 * rx window) and advance the contiguous watermark as far as possible. */
static void rx_mark_received(quic_stream *st, uint64_t s, uint64_t e)
{
    uint64_t i;
    if (e <= s || st->rx_seen == NULL)
        return;
    if (s < st->rx_base)
        s = st->rx_base;
    if (e > st->rx_base + st->rx_cap)
        e = st->rx_base + st->rx_cap;
    for (i = s; i < e; i++) {
        uint64_t b = i - st->rx_base;
        st->rx_seen[b >> 3] |= (uint8_t)(1u << (b & 7u));
    }
    /* advance the contiguous watermark over every received byte */
    while (st->rx_off_next < st->rx_base + st->rx_cap) {
        uint64_t b = st->rx_off_next - st->rx_base;
        if ((st->rx_seen[b >> 3] & (1u << (b & 7u))) == 0)
            break;
        st->rx_off_next++;
    }
}

/* ---- frame processing (RFC 9000 §19) ---- */

/* Returns 0 ok, -1 protocol error. *ack_eliciting is set when the packet
 * contains any frame other than ACK/PADDING/CONNECTION_CLOSE. */
static int quic_process_frames(ygg_quic_conn *c, int level,
                               const uint8_t *p, size_t len,
                               int *ack_eliciting)
{
    size_t off = 0;
    *ack_eliciting = 0;
    while (off < len) {
        uint64_t ftype;
        size_t n = quic_varint_decode(p + off, len - off, &ftype);
        if (n == 0)
            return -1;
        off += n;
        QD("frame 0x%llx remaining=%u", (unsigned long long)ftype,
           (unsigned)(len - off));
        switch (ftype) {
        case 0x00: /* PADDING */
            while (off < len && p[off] == 0x00)
                off++;
            break;
        case 0x01: /* PING */
            *ack_eliciting = 1;
            break;
        case 0x02: /* ACK */
        case 0x03: { /* ACK with ECN */
            uint64_t largest, ack_delay, range_count, first_range;
            uint64_t i;
            n = quic_varint_decode(p + off, len - off, &largest);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &ack_delay);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &range_count);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &first_range);
            if (n == 0) return -1;
            off += n;
            /* process the acknowledged ranges */
            {
                uint64_t hi = largest;
                uint64_t lo = largest >= first_range ? largest - first_range : 0;
                uint64_t ri;
                quic_on_ack(c, level, lo, hi);
                for (ri = 0; ri < range_count; ri++) {
                    uint64_t gap, range_len;
                    n = quic_varint_decode(p + off, len - off, &gap);
                    if (n == 0) return -1;
                    off += n;
                    n = quic_varint_decode(p + off, len - off, &range_len);
                    if (n == 0) return -1;
                    off += n;
                    if (lo < gap + 2u)
                        break;
                    hi = lo - gap - 2u;
                    if (hi < range_len)
                        break;
                    lo = hi - range_len;
                    quic_on_ack(c, level, lo, hi);
                }
            }
            if (ftype == 0x03) {
                uint64_t ecn;
                for (i = 0; i < 3; i++) {
                    n = quic_varint_decode(p + off, len - off, &ecn);
                    if (n == 0) return -1;
                    off += n;
                }
            }
            break;
        }
        case 0x04: { /* RESET_STREAM */
            uint64_t sid, code, fsize;
            n = quic_varint_decode(p + off, len - off, &sid);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &code);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &fsize);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            if (sid == 0 && !c->st.rx_fin) {
                c->st.rx_fin = 1;
                c->eof_to_app = 1;
            }
            break;
        }
        case 0x05: /* STOP_SENDING */
        {
            uint64_t sid, code;
            n = quic_varint_decode(p + off, len - off, &sid);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &code);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            break;
        }
        case 0x06:   /* CRYPTO */
        case 0x07: { /* CRYPTO without length */
            uint64_t coff, clen;
            n = quic_varint_decode(p + off, len - off, &coff);
            if (n == 0) return -1;
            off += n;
            if (ftype == 0x06) {
                n = quic_varint_decode(p + off, len - off, &clen);
                if (n == 0) return -1;
                off += n;
            } else {
                clen = len - off;
            }
            if (len - off < clen)
                return -1;
            *ack_eliciting = 1;
            if (level == QLEVEL_APP) {
                /* RFC 9001 §4.1.3: CRYPTO frames on 1-RTT (e.g. TLS
                 * NewSessionTicket) MUST be ignored without error. */
                QD("crypto_new on 1-RTT ignored len=%llu",
                   (unsigned long long)clen);
                off += (size_t)clen;
                break;
            }
            QD("crypto_new level=%d off=%llu len=%llu ci_len=%u", level,
               (unsigned long long)coff, (unsigned long long)clen,
               (unsigned)c->crypto_in[level].len);
            {
                crypto_in *ci = &c->crypto_in[level];
                size_t added_from = ci->len; /* bytes appended by this frame */
                int have_new = 0;
                if (coff == ci->len) {
                    if (ci->len + clen > sizeof ci->buf)
                        return -1;
                    memcpy(ci->buf + ci->len, p + off, (size_t)clen);
                    ci->len += (size_t)clen;
                    have_new = 1;
                } else if (coff > ci->len) {
                    /* out of order — hold in the fragment buffer */
                    if (clen > sizeof ci->frag || coff + clen > sizeof ci->frag)
                        return -1;
                    memcpy(ci->frag + coff, p + off, (size_t)clen);
                    ci->frag_off = coff;
                    ci->frag_len = (size_t)clen;
                    ci->have_frag = 1;
                }
                if (ci->have_frag && ci->frag_off <= ci->len) {
                    size_t avail = ci->frag_len;
                    if (ci->frag_off + avail > ci->len) {
                        size_t start = ci->len - ci->frag_off;
                        if (ci->len + (avail - start) > sizeof ci->buf)
                            return -1;
                        memcpy(ci->buf + ci->len, ci->frag + ci->frag_off + start,
                               avail - start);
                        ci->len += avail - start;
                    }
                    ci->have_frag = 0;
                    have_new = 1;
                }
                /* Feed TLS only with genuinely new contiguous data.
                 * Retransmitted CRYPTO frames (offset below what we already
                 * hold) MUST be ignored — feeding them would make the TLS
                 * parser see a second ClientHello and fail. */
                if (have_new && ci->len > added_from) {
                    const uint8_t *nd = ci->buf + added_from;
                    size_t nlen = ci->len - added_from;
                    if (c->qtls != NULL) {
                        if (ygg_qtls_recv(c->qtls, level, nd, nlen) != 0) {
                            QD("qtls recv fail: %s", ygg_qtls_error(c->qtls));
                            return -1;
                        }
                        quic_handle_qtls_events(c);
                    }
                }
            }
            off += (size_t)clen;
            break;
        }
        case 0x08: case 0x09: case 0x0a: case 0x0b:
        case 0x0c: case 0x0d: case 0x0e: case 0x0f: { /* STREAM */
            int fin = (ftype & 0x01u) != 0;
            int has_len = (ftype & 0x02u) != 0;
            int has_off = (ftype & 0x04u) != 0;
            uint64_t sid = 0, soff = 0, slen;
            n = quic_varint_decode(p + off, len - off, &sid);
            if (n == 0) return -1;
            off += n;
            if (has_off) {
                n = quic_varint_decode(p + off, len - off, &soff);
                if (n == 0) return -1;
                off += n;
            }
            if (has_len) {
                n = quic_varint_decode(p + off, len - off, &slen);
                if (n == 0) return -1;
                off += n;
            } else {
                slen = len - off;
            }
            if (len - off < slen)
                return -1;
            *ack_eliciting = 1;
            if (sid != 0) {
                /* we only use the client-initiated bidi stream 0 */
                off += (size_t)slen;
                break;
            }
            if (c->st.rx == NULL) {
                c->st.rx_cap = QUIC_STREAM_BUF;
                c->st.rx = (uint8_t *)malloc(c->st.rx_cap);
                c->st.rx_seen = (uint8_t *)calloc(1, c->st.rx_cap / 8u + 1u);
                if (c->st.rx == NULL || c->st.rx_seen == NULL) {
                    free(c->st.rx);
                    c->st.rx = NULL;
                    return -1;
                }
                c->st.rx_max = c->st.rx_cap;
                c->st.rx_base = 0;
                c->st.rx_app_off = 0;
                c->st.rx_off_next = 0;
                c->rx_max_data = YGG_QUIC_DEFAULT_MAX_DATA;
            }
            c->stream_open_seen = 1;
            QD("STREAM rx: soff=%llu slen=%llu rx_cap=%u rx_off_next=%llu rx_base=%llu",
               (unsigned long long)soff, (unsigned long long)slen,
               (unsigned)c->st.rx_cap, (unsigned long long)c->st.rx_off_next,
               (unsigned long long)c->st.rx_base);
            {
                /* clip to the window: a retransmitted chunk may START below
                 * rx_base (already consumed) and END above it (the new data
                 * that fills the current hole) — such straddlers must be
                 * stored for the in-window part, not dropped, or the hole
                 * would never fill (the sender already counts them as
                 * delivered because the packet was ACKed). */
                uint64_t ws = c->st.rx_base;
                uint64_t we = c->st.rx_base + c->st.rx_cap;
                uint64_t s0 = soff, e0 = soff + slen;
                if (e0 <= ws) {
                    QD("STREAM rx: duplicate below window, ignored");
                } else if (s0 >= we) {
                    QD("STREAM rx: beyond window (soff=%llu slen=%llu base=%llu cap=%u) dropped",
                       (unsigned long long)soff, (unsigned long long)slen,
                       (unsigned long long)c->st.rx_base, (unsigned)c->st.rx_cap);
                } else {
                    uint64_t cs = s0 < ws ? ws : s0;
                    uint64_t ce = e0 > we ? we : e0;
                    memcpy(c->st.rx + (cs - ws), p + off + (cs - s0),
                           (size_t)(ce - cs));
                    rx_mark_received(&c->st, cs, ce);
                    QD("STREAM rx: stored [%llu,%llu) rx_off_next=%llu app_off=%llu",
                       (unsigned long long)cs, (unsigned long long)ce,
                       (unsigned long long)c->st.rx_off_next,
                       (unsigned long long)c->st.rx_app_off);
                }
            }
            if (fin && !c->st.rx_fin) {
                c->st.rx_fin = 1;
                c->eof_to_app = 1;
            }
            off += (size_t)slen;
            break;
        }
        case 0x10: /* MAX_DATA */
        {
            uint64_t m;
            n = quic_varint_decode(p + off, len - off, &m);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            if (m > c->tx_max_data)
                c->tx_max_data = m;
            break;
        }
        case 0x11: /* MAX_STREAM_DATA */
        {
            uint64_t sid, m;
            n = quic_varint_decode(p + off, len - off, &sid);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &m);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            if (sid == 0 && m > c->st.tx_max)
                c->st.tx_max = m;
            break;
        }
        case 0x12: /* MAX_STREAMS bidi */
        case 0x13: /* MAX_STREAMS uni */
        {
            uint64_t m;
            n = quic_varint_decode(p + off, len - off, &m);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            break;
        }
        case 0x14: /* DATA_BLOCKED */
        case 0x16: /* STREAMS_BLOCKED bidi */
        case 0x17: /* STREAMS_BLOCKED uni */
        {
            uint64_t m;
            n = quic_varint_decode(p + off, len - off, &m);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            break;
        }
        case 0x15: /* STREAM_DATA_BLOCKED */
        {
            uint64_t sid, m;
            n = quic_varint_decode(p + off, len - off, &sid);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &m);
            if (n == 0) return -1;
            off += n;
            *ack_eliciting = 1;
            break;
        }
        case 0x18: /* NEW_CONNECTION_ID (RFC 9000 §19.15) */
        {
            uint64_t seq, retire_prior;
            size_t cid_len;
            n = quic_varint_decode(p + off, len - off, &seq);
            if (n == 0) return -1;
            off += n;
            n = quic_varint_decode(p + off, len - off, &retire_prior);
            if (n == 0) return -1;
            off += n;
            if (len - off < 1) return -1;
            cid_len = p[off++];
            if (cid_len > 20 || len - off < cid_len + 16u) return -1;
            /* store nothing: our link never migrates; just skip the
             * connection ID and the 16-byte stateless reset token. */
            QD("NEW_CONNECTION_ID seq=%llu retire_prior=%llu cid_len=%u",
               (unsigned long long)seq, (unsigned long long)retire_prior,
               (unsigned)cid_len);
            off += cid_len + 16u;
            *ack_eliciting = 1;
            break;
        }
        case 0x19: /* RETIRE_CONNECTION_ID (RFC 9000 §19.16) */
        {
            uint64_t seq;
            n = quic_varint_decode(p + off, len - off, &seq);
            if (n == 0) return -1;
            off += n;
            QD("RETIRE_CONNECTION_ID seq=%llu", (unsigned long long)seq);
            *ack_eliciting = 1;
            break;
        }
        case 0x1a: /* PATH_CHALLENGE */
        {
            if (len - off < 8) return -1;
            *ack_eliciting = 1;
            off += 8;
            break;
        }
        case 0x1b: /* PATH_RESPONSE */
        {
            if (len - off < 8) return -1;
            *ack_eliciting = 1;
            off += 8;
            break;
        }
        case 0x1c: /* CONNECTION_CLOSE transport */
        case 0x1d: /* CONNECTION_CLOSE application */
        {
            uint64_t code, ftype_off, rlen;
            n = quic_varint_decode(p + off, len - off, &code);
            if (n == 0) return -1;
            off += n;
            if (ftype == 0x1c) {
                n = quic_varint_decode(p + off, len - off, &ftype_off);
                if (n == 0) return -1;
                off += n;
            }
            n = quic_varint_decode(p + off, len - off, &rlen);
            if (n == 0) return -1;
            off += n;
            if (len - off < rlen) return -1;
            *ack_eliciting = 1;
            if (!c->closing) {
                QD("peer sent CONNECTION_CLOSE code=%llu", (unsigned long long)code);
                c->closing = 1;
                c->closed = 1;
                c->eof_to_app = 1;
                if (c->err_msg[0] == '\0' && rlen != 0 && rlen < sizeof c->err_msg) {
                    memcpy(c->err_msg, p + off, (size_t)rlen);
                    c->err_msg[rlen] = '\0';
                }
            }
            off += (size_t)rlen;
            break;
        }
        case 0x1e: /* HANDSHAKE_DONE */
            *ack_eliciting = 1;
            c->handshake_confirmed = 1;
            c->got_handshake_done = 1;
            if (c->is_client) {
                /* RFC 9001 §4.9.2: the client MAY discard handshake keys
                 * once HANDSHAKE_DONE is received. */
                QD("HANDSHAKE_DONE: dropping handshake keys + crypto_out[1]");
                memset(&c->tx_keys[QLEVEL_HANDSHAKE], 0, sizeof c->tx_keys[QLEVEL_HANDSHAKE]);
                memset(&c->rx_keys[QLEVEL_HANDSHAKE], 0, sizeof c->rx_keys[QLEVEL_HANDSHAKE]);
                memset(&c->crypto_out[QLEVEL_HANDSHAKE], 0, sizeof c->crypto_out[QLEVEL_HANDSHAKE]);
            }
            break;
        default:
            QD("UNKNOWN FRAME TYPE 0x%llx", (unsigned long long)ftype);
            return -1;
        }
    }
    return 0;
}

/* ---- ACK processing: mark sent packets acknowledged ---- */

static void quic_on_ack(ygg_quic_conn *c, int level, uint64_t lo, uint64_t hi)
{
    int i;
    QD("on_ack level=%d lo=%llu hi=%llu tx_acked_upto=%llu tx_head=%u tx_off_base=%u",
       level, (unsigned long long)lo, (unsigned long long)hi,
       (unsigned long long)c->st.tx_acked_upto, (unsigned)c->st.tx_head,
       (unsigned)c->st.tx_off_base);
    /* RFC 9002 §6.1: an acked packet with a much higher number declares
     * older packets lost (packet threshold) — free their sent[] slots so
     * the array cannot fill up with entries that will never be acked, and
     * schedule retransmission of the stream/crypto data they carried. */
    if (hi > c->largest_acked_pn[level])
        c->largest_acked_pn[level] = hi;
    {
    uint64_t largest_acked = c->largest_acked_pn[level];
    for (i = 0; i < QUIC_MAX_SENT; i++) {
        sent_pkt *sp = &c->sent[i];
        if (!sp->in_use || sp->level != level)
            continue;
        if (sp->pn <= hi && sp->pn >= lo)
            continue; /* this range covers it — handled below */
        if (largest_acked >= 4 && sp->pn + 3u < largest_acked) {
            QD("lost packet pn=%llu (largest_acked=%llu) level=%d",
               (unsigned long long)sp->pn, (unsigned long long)largest_acked,
               level);
            if (sp->stream_off != (size_t)-1 && sp->stream_len != 0) {
                quic_stream *st = &c->st;
                size_t idx = sp->stream_off + sp->stream_len - st->tx_off_base;
                if (idx > st->tx_head && idx <= st->tx_len && !c->stream_resend) {
                    c->stream_resend = 1;
                    st->resend_off = st->tx_head;
                }
            }
            if (sp->crypto_off != (size_t)-1)
                c->crypto_resend[level] = 1;
            sp->in_use = 0;
        }
    }
    }
    for (i = 0; i < QUIC_MAX_SENT; i++) {
        sent_pkt *sp = &c->sent[i];
        if (!sp->in_use || sp->level != level)
            continue;
        if (sp->pn < lo || sp->pn > hi)
            continue;
        if (sp->crypto_off != (size_t)-1) {
            crypto_out *co = &c->crypto_out[level];
            size_t end = sp->crypto_off + sp->crypto_len;
            if (end > co->acked)
                co->acked = end;
            if (co->acked >= co->sent && co->acked >= co->len) {
                /* everything acknowledged — nothing to resend */
            }
        }
        if (sp->stream_off != (size_t)-1) {
            quic_stream *st = &c->st;
            /* sp->stream_off is an absolute stream offset; tx_head is an
             * index into tx[] — convert. The watermark advances only
             * CONTIGUOUSLY: a hole below the acked range must not be
             * skipped, or the lost bytes would never be retransmitted. */
            uint64_t s0 = (uint64_t)sp->stream_off;
            uint64_t e0 = s0 + (uint64_t)sp->stream_len;
            int merged = 0;
            if (s0 <= st->tx_acked_upto) {
                if (e0 > st->tx_acked_upto)
                    st->tx_acked_upto = e0;
                merged = 1;
            } else {
                /* record [s0,e0) and merge later if it connects */
                int k;
                for (k = 0; k < st->acked_iv_count; k++) {
                    if (st->acked_iv[k][1] + 1u >= s0 &&
                        st->acked_iv[k][0] <= e0 + 1u) {
                        if (st->acked_iv[k][0] > s0) st->acked_iv[k][0] = s0;
                        if (st->acked_iv[k][1] < e0) st->acked_iv[k][1] = e0;
                        merged = 1;
                        break;
                    }
                }
                if (!merged && st->acked_iv_count < QUIC_ACK_IV) {
                    st->acked_iv[st->acked_iv_count][0] = s0;
                    st->acked_iv[st->acked_iv_count][1] = e0;
                    st->acked_iv_count++;
                }
            }
            /* connect any pending intervals to the watermark */
            {
                int k, j;
                int again = 1;
                while (again) {
                    again = 0;
                    for (k = 0; k < st->acked_iv_count; k++) {
                        if (st->acked_iv[k][0] <= st->tx_acked_upto + 1u) {
                            if (st->acked_iv[k][1] > st->tx_acked_upto)
                                st->tx_acked_upto = st->acked_iv[k][1];
                            for (j = k; j + 1 < st->acked_iv_count; j++) {
                                st->acked_iv[j][0] = st->acked_iv[j + 1][0];
                                st->acked_iv[j][1] = st->acked_iv[j + 1][1];
                            }
                            st->acked_iv_count--;
                            again = 1;
                            break;
                        }
                    }
                }
            }
            QD("on_ack stream: s0=%llu e0=%llu upto=%llu iv=%d tx_len=%u",
               (unsigned long long)s0, (unsigned long long)e0,
               (unsigned long long)st->tx_acked_upto, st->acked_iv_count,
               (unsigned)st->tx_len);
            if (st->tx_acked_upto >= st->tx_off_base) {
                size_t idx = (size_t)(st->tx_acked_upto - st->tx_off_base);
                if (idx > st->tx_head && idx <= st->tx_len)
                    st->tx_head = idx;
            }
        }
        sp->in_use = 0;
    }
    /* RFC 9002 §6.2.1: reset the PTO backoff on newly acked packets, and
     * stop resending stream data once everything sent is acknowledged. */
    c->pto_count = 0;
    if (c->st.tx_head >= c->st.tx_sent)
        c->stream_resend = 0;
    if (level == QLEVEL_HANDSHAKE && c->handshake_done)
        c->handshake_confirmed = 1;
}

/* ---- loss recovery: PTO (RFC 9002 §6.2) ---- */

static uint64_t quic_pto_ms(ygg_quic_conn *c)
{
    uint64_t base = 300; /* simplified: constant initial PTO */
    uint64_t shift = (uint64_t)(c->pto_count < 4 ? c->pto_count : 4);
    return base << shift;
}

static void quic_on_pto(ygg_quic_conn *c)
{
    int level;
    QD("PTO fired (count=%d)", c->pto_count);
    c->pto_count++;
    for (level = 0; level < QLEVEL_COUNT; level++) {
        if (c->crypto_out[level].len > c->crypto_out[level].acked)
            c->crypto_resend[level] = 1;
    }
    QD("PTO state: tx_len=%u tx_sent=%u tx_head=%u off_base=%u resend=%d tx_max=%llu tx_max_data=%llu",
       (unsigned)c->st.tx_len, (unsigned)c->st.tx_sent, (unsigned)c->st.tx_head,
       (unsigned)c->st.tx_off_base, c->stream_resend,
       (unsigned long long)c->st.tx_max, (unsigned long long)c->tx_max_data);
    if (c->st.tx_len > 0 && c->st.tx_sent > c->st.tx_head &&
        !c->stream_resend) {
        c->stream_resend = 1;
        c->st.resend_off = c->st.tx_head;
    }
    /* allow the FIN to be retransmitted after a PTO */
    if (c->st.tx_fin)
        c->st.tx_fin_sent = 0;
    if (!c->handshake_done)
        c->ping_needed = 1;
    quic_flush(c);
}

static void quic_on_timeout_check(ygg_quic_conn *c, uint64_t now)
{
    /* idle timeout (RFC 9000 §10.1) */
    if (c->idle_deadline_ms != 0 && now >= c->idle_deadline_ms) {
        QD("idle timeout: now=%llu idle_deadline=%llu last_rx=%llu",
           (unsigned long long)now, (unsigned long long)c->idle_deadline_ms,
           (unsigned long long)c->last_rx_ms);
        c->closing = 1;
        c->closed = 1;
        c->eof_to_app = 1;
        return;
    }
    /* keepalive PING (Go sends one every 20 s) */
    if (c->keepalive_deadline_ms != 0 && now >= c->keepalive_deadline_ms) {
        c->ping_needed = 1;
        c->keepalive_deadline_ms = now + YGG_QUIC_DEFAULT_KEEPALIVE_MS;
        quic_flush(c);
    }
    /* PTO */
    if (c->pto_deadline_ms != 0 && now >= c->pto_deadline_ms) {
        c->pto_deadline_ms = 0;
        quic_on_pto(c);
    }
    /* close deadline */
    if (c->closing && c->close_deadline_ms != 0 && now >= c->close_deadline_ms)
        c->closed = 1;
}

/* ---- key update (RFC 9001 §6) ---- */

/* Derive the next 1-RTT secret ("quic ku") and rotate key/IV. The HP key
 * is NEVER rotated (RFC 9001 §6.1). */
static void quic_rotate_keys(quic_keys *k, uint8_t secret[32])
{
    uint8_t new_secret[32];
    quic_hkdf_expand_label(new_secret, 32, secret, "quic ku");
    memcpy(secret, new_secret, 32);
    quic_hkdf_expand_label(k->key, 16, new_secret, "quic key");
    quic_hkdf_expand_label(k->iv, 12, new_secret, "quic iv");
    /* k->hp is deliberately untouched */
}

/* Try to decrypt with a rotated key set (RFC 9001 §6.2: on a Key Phase
 * flip, attempt the next keys). Returns 0 on success with keys rotated
 * and previous rx keys kept for late packets. */
static int quic_try_rx_key_update(ygg_quic_conn *c, int kp,
                                  const uint8_t *pkt, size_t pkt_len,
                                  size_t pn_off, size_t pn_len,
                                  uint64_t pn, uint8_t *out, size_t *out_len,
                                  size_t hdr_len)
{
    quic_keys next;
    uint8_t secret[32];
    uint8_t nonce[12];
    memcpy(&next, &c->rx_keys[QLEVEL_APP], sizeof next);
    memcpy(secret, c->app_rx_secret, 32);
    quic_rotate_keys(&next, secret);
    quic_nonce(nonce, next.iv, pn);
    if (ygg_tls_aes128gcm_decrypt(out, next.key, nonce, pkt, hdr_len,
                                  pkt + pn_off + pn_len,
                                  pkt_len - (pn_off + pn_len)) != 0)
        return -1;
    /* success: install new rx keys, keep old ones for packets in flight */
    c->rx_keys_prev = c->rx_keys[QLEVEL_APP];
    c->rx_keys_prev_valid = 1;
    c->rx_keys[QLEVEL_APP] = next;
    memcpy(c->app_rx_secret, secret, 32);
    c->rx_key_phase = kp;
    c->rx_key_updates++;
    QD("rx key update accepted (kp=%d, total=%d)", kp, c->rx_key_updates);
    /* RFC 9001 §6.1: on a successful key update the endpoint MUST also
     * rotate its own send keys. */
    if (c->have_app_secrets) {
        /* RFC 9001 §6.1: the HP key is NOT updated by a key update — it
         * stays whatever it was (quic_rotate_keys leaves k->hp alone).
         * msquic reference: "Move the header key forward. Don't copy the
         * header key backwards." */
        quic_rotate_keys(&c->tx_keys[QLEVEL_APP], c->app_tx_secret);
        c->tx_key_phase ^= 1;
        c->tx_key_updates++;
        QD("tx keys rotated in lockstep (tx_kp=%d)", c->tx_key_phase);
        /* RFC 9001 §6.1: the peer learns about our own key rotation only
         * when we send a packet carrying the new Key Phase bit — make sure
         * one goes out. */
        c->ping_needed = 1;
    }
    *out_len = pkt_len - (pn_off + pn_len) - 16u;
    return 0;
}

/* ---- ACK ranges for outgoing ACK frames ---- */

static void pn_space_build_ranges(pn_space *ps)
{
    /* ACK every received packet number: the full merged range list, not
     * just the contiguous run ending at rx_largest (RFC 9000 §13.2.1). */
    int i, n;
    if (!ps->have_rx || ps->rx_range_count == 0) {
        ps->ack_range_count = 0;
        return;
    }
    n = ps->rx_range_count;
    if (n > 32)
        n = 32;
    for (i = 0; i < n; i++) {
        ps->ack_ranges[i][0] = ps->rx_ranges[i][0];
        ps->ack_ranges[i][1] = ps->rx_ranges[i][1];
    }
    ps->ack_range_count = n;
    ps->have_ack_to_send = 1;
}

static void pkt_append_ack(pkt_build *pb, pn_space *ps)
{
    uint8_t tmp[256];
    size_t off = 0;
    int i;
    if (!ps->have_rx || !ps->ack_needed)
        return;
    pn_space_build_ranges(ps);
    if (ps->ack_range_count == 0)
        return;
    /* ACK frame 0x02 */
    tmp[off++] = 0x02;
    /* Largest Acknowledged */
    off += quic_varint_encode(tmp + off, ps->ack_ranges[0][1]);
    /* ACK Delay (0) */
    off += quic_varint_encode(tmp + off, 0);
    /* ACK Range Count */
    off += quic_varint_encode(tmp + off, (uint64_t)(ps->ack_range_count - 1));
    /* First ACK Range */
    off += quic_varint_encode(tmp + off,
                               ps->ack_ranges[0][1] - ps->ack_ranges[0][0]);
    for (i = 1; i < ps->ack_range_count; i++) {
        uint64_t gap = ps->ack_ranges[i - 1][0] - ps->ack_ranges[i][1] - 2u;
        uint64_t range = ps->ack_ranges[i][1] - ps->ack_ranges[i][0];
        off += quic_varint_encode(tmp + off, gap);
        off += quic_varint_encode(tmp + off, range);
    }
    if (!pkt_room(pb, off))
        return;
    pkt_put(pb, tmp, off);
    pb->has_payload = 1;
    /* RFC 9000 §13.2: the ACK is now scheduled — clear the flag so we do
     * not keep emitting ACK-only packets every tick. */
    ps->ack_needed = 0;
}

static void pkt_append_ctrl1(pkt_build *pb, uint8_t frame)
{
    if (!pkt_room(pb, 1))
        return;
    pkt_put(pb, &frame, 1);
    pb->has_payload = 1;
}

static void pkt_append_ctrl2(pkt_build *pb, uint8_t frame, uint64_t a, uint64_t b)
{
    uint8_t tmp[32];
    size_t off = 0;
    tmp[off++] = frame;
    off += quic_varint_encode(tmp + off, a);
    off += quic_varint_encode(tmp + off, b);
    if (!pkt_room(pb, off))
        return;
    pkt_put(pb, tmp, off);
    pb->has_payload = 1;
}

/* Append a CRYPTO frame carrying bytes from crypto_out[level]. */
static void pkt_append_crypto_new(pkt_build *pb, ygg_quic_conn *c, int level,
                                  sent_pkt *sp)
{
    crypto_out *co = &c->crypto_out[level];
    uint8_t hdr[32];
    size_t off = 0;
    size_t take, room;
    size_t start;
    if (co->sent >= co->len && !c->crypto_resend[level])
        return;
    start = c->crypto_resend[level] ? co->acked : co->sent;
    if (start >= co->len)
        return;
    room = 1200 - pb->len - 32u;
    if (room > co->len - start)
        room = co->len - start;
    take = room;
    if (take == 0)
        return;
    /* CRYPTO frame 0x06: offset + length + data */
    hdr[off++] = 0x06;
    off += quic_varint_encode(hdr + off, (uint64_t)start);
    off += quic_varint_encode(hdr + off, (uint64_t)take);
    if (!pkt_room(pb, off + take))
        return;
    pkt_put(pb, hdr, off);
    pkt_put(pb, co->buf + start, take);
    pb->has_payload = 1;
    if (sp != NULL) {
        sp->crypto_off = start;
        sp->crypto_len = take;
    }
    if (start + take > co->sent)
        co->sent = start + take;
    c->crypto_resend[level] = 0;
    QD("crypto_new level=%d off=%u take=%u", level, (unsigned)start,
       (unsigned)take);
}

/* Append a STREAM frame for stream 0 (offset + length always present). */
static void pkt_append_stream(pkt_build *pb, ygg_quic_conn *c, sent_pkt *sp)
{
    quic_stream *st = &c->st;
    uint8_t hdr[32];
    size_t off = 0;
    size_t start, take, room;
    uint64_t allowed;
    if (st->tx == NULL || st->tx_len == 0)
        return;
    if (st->tx_head >= st->tx_len && !c->stream_resend &&
        (!st->tx_fin || st->tx_fin_sent))
        return;
    if (c->stream_resend) {
        if (st->resend_off < st->tx_head)
            st->resend_off = st->tx_head; /* already acked — skip */
        start = st->resend_off;
    } else {
        start = st->tx_sent;
    }
    if (start > st->tx_len)
        start = st->tx_len;
    /* stream offset of tx[start] */
    start += st->tx_off_base;
    /* flow control: min(stream, connection) */
    allowed = st->tx_max;
    if (c->tx_max_data < allowed)
        allowed = c->tx_max_data;
    if (start >= allowed)
        return;
    if (start < st->tx_off_base)
        return;
    room = 1200 - pb->len - 32u;
    if (start < st->tx_off_base)
        return;
    if (room > st->tx_len - (start - st->tx_off_base))
        room = st->tx_len - (start - st->tx_off_base);
    if (room > (size_t)(allowed - start))
        room = (size_t)(allowed - start);
    take = room;
    {
        int fin_now = (st->tx_fin && !st->tx_fin_sent &&
                       start + take == st->tx_len) ? 1 : 0;
        if (take == 0 && !fin_now)
            return;
        /* STREAM frame: type 0x08|OFF|LEN(|FIN) = 0x0e / 0x0f */
        hdr[off++] = (uint8_t)(0x08u | 0x06u | (fin_now ? 0x01u : 0x00u));
        off += quic_varint_encode(hdr + off, 0); /* stream id 0 */
        off += quic_varint_encode(hdr + off, (uint64_t)start);
        off += quic_varint_encode(hdr + off, (uint64_t)take);
        if (!pkt_room(pb, off + take))
            return;
        pkt_put(pb, hdr, off);
        if (take != 0)
            pkt_put(pb, st->tx + (start - st->tx_off_base), take);
        pb->has_payload = 1;
        if (sp != NULL) {
            sp->stream_off = start;
            sp->stream_len = take;
        }
        if (start + take - st->tx_off_base > st->tx_sent)
            st->tx_sent = start + take - st->tx_off_base;
        if (fin_now)
            st->tx_fin_sent = 1;
        if (c->stream_resend) {
            /* advance the retransmission cursor; stop once the unacked
             * range is fully covered (the next pass waits for the next
             * PTO — no per-tick resend storm). */
            size_t idx_next = start + take - st->tx_off_base;
            st->resend_off = idx_next;
            if (idx_next >= st->tx_sent || idx_next >= st->tx_len)
                c->stream_resend = 0;
        }
        QD("stream off=%u take=%u fin=%d", (unsigned)start, (unsigned)take,
           fin_now);
    }
}

/* ---- pack a packet for one encryption level ---- */

static sent_pkt *sent_alloc(ygg_quic_conn *c, int level, uint64_t pn)
{
    int i;
    sent_pkt *victim = NULL;
    for (i = 0; i < QUIC_MAX_SENT; i++) {
        if (!c->sent[i].in_use) {
            memset(&c->sent[i], 0, sizeof c->sent[i]);
            c->sent[i].in_use = 1;
            c->sent[i].pn = pn;
            c->sent[i].level = level;
            c->sent[i].time_ms = iw_now_ms();
            c->sent[i].crypto_off = (size_t)-1;
            c->sent[i].stream_off = (size_t)-1;
            return &c->sent[i];
        }
        if (c->sent[i].level == level &&
            (victim == NULL || c->sent[i].pn < victim->pn))
            victim = &c->sent[i];
    }
    /* array full: evict the oldest entry for this level (it was either
     * lost or its ACK is still in flight — its data stays covered by the
     * stream resend logic). Never fail: an untracked packet would make
     * ACK processing unable to advance tx_head (livelock). */
    if (victim != NULL) {
        QD("sent[] full: evicting pn=%llu level=%d",
           (unsigned long long)victim->pn, level);
        memset(victim, 0, sizeof *victim);
        victim->in_use = 1;
        victim->pn = pn;
        victim->level = level;
        victim->time_ms = iw_now_ms();
        victim->crypto_off = (size_t)-1;
        victim->stream_off = (size_t)-1;
        return victim;
    }
    return NULL;
}

static size_t quic_pack_level(ygg_quic_conn *c, int level, pkt_build *pb)
{
    pn_space *ps = &c->space[level];
    uint64_t pn;
    sent_pkt *sp = NULL;
    uint8_t dcid_buf[20];
    size_t dcid_len;
    pkt_init(pb);
    if (!c->tx_keys[level].valid)
        return 0;
    pn = ps->next_pn;
    /* choose DCID */
    if (level == QLEVEL_INITIAL && c->is_client) {
        memcpy(dcid_buf, c->odcid, c->odcid_len);
        dcid_len = c->odcid_len;
    } else {
        memcpy(dcid_buf, c->peer_cid, c->peer_cid_len);
        dcid_len = c->peer_cid_len;
    }
    if (level == QLEVEL_APP) {
        pkt_begin_short(pb, dcid_buf, dcid_len, c->tx_key_phase, pn, 2);
    } else {
        unsigned type = (level == QLEVEL_INITIAL) ? 0x00u : 0x02u;
        if (c->is_client && level == QLEVEL_HANDSHAKE) {
            pkt_begin_long(pb, dcid_buf, dcid_len, c->our_cid, c->our_cid_len,
                           type, pn, 2);
        } else if (level == QLEVEL_INITIAL && !c->is_client) {
            pkt_begin_long(pb, dcid_buf, dcid_len, c->our_cid, c->our_cid_len,
                           type, pn, 2);
        } else {
            pkt_begin_long(pb, dcid_buf, dcid_len, c->our_cid, c->our_cid_len,
                           type, pn, 2);
        }
    }
    pb->txk = &c->tx_keys[level];
    /* RFC 9000 §14.1: client Initial datagrams must be >= 1200 bytes */
    if (level == QLEVEL_INITIAL && c->is_client)
        pb->pad_to = 1200;
    /* ACK if needed */
    pkt_append_ack(pb, ps);
    if (level == QLEVEL_INITIAL || level == QLEVEL_HANDSHAKE) {
        sp = sent_alloc(c, level, pn);
        pkt_append_crypto_new(pb, c, level, sp);
        if (!pb->has_payload) {
            if (sp != NULL)
                sp->in_use = 0;
            if (ps->ack_needed || c->crypto_out[level].len > c->crypto_out[level].acked) {
                /* keep going next tick */
            }
            return 0;
        }
    } else {
        /* 1-RTT */
        int need_ping = c->ping_needed;
        int need_ack = ps->ack_needed;
        int need_stream = (c->st.tx != NULL &&
                           (c->st.tx_sent < c->st.tx_len || c->st.tx_fin ||
                            c->stream_resend));
        if (c->stream_resend)
            QD("pack: resend=1 need_stream=%d tx_sent=%u tx_len=%u tx_head=%u",
               need_stream, (unsigned)c->st.tx_sent, (unsigned)c->st.tx_len,
               (unsigned)c->st.tx_head);
        if (need_stream) {
            sp = sent_alloc(c, level, pn);
            pkt_append_stream(pb, c, sp);
        }
        if (need_ping) {
            pkt_append_ctrl1(pb, 0x01); /* PING */
            c->ping_needed = 0;
        }
        if (!pb->has_payload) {
            if (sp != NULL)
                sp->in_use = 0;
            (void)need_ack;
            return 0;
        }
    }
    if (!pb->has_payload) {
        if (sp != NULL)
            sp->in_use = 0;
        return 0;
    }
    {
        size_t n = pkt_seal(pb, pn);
        if (n == 0) {
            if (sp != NULL)
                sp->in_use = 0;
            return 0;
        }
        ps->next_pn = pn + 1u;
        if (sp != NULL) {
            sp->ack_eliciting = 1;
            c->pto_deadline_ms = iw_now_ms() + quic_pto_ms(c);
        }
        return n;
    }
}

static void quic_flush(ygg_quic_conn *c)
{
    int level;
    uint8_t out[1500];
    for (level = 0; level < QLEVEL_COUNT; level++) {
        pkt_build pb;
        size_t n;
        int any = 1;
        int guard = 0;
        while (any && guard++ < 8) {
            any = 0;
            n = quic_pack_level(c, level, &pb);
            if (n != 0) {
                memcpy(out, pb.buf, n);
                quic_send_datagram(c, out, n);
                any = 1;
            }
        }
    }
}

/* ---- incoming packet parsing ---- */

/* A parsed packet: the bytes are copied into `buf` and header protection
 * is removed there, so AAD/pn are the unprotected values. */
typedef struct quic_pkt_view {
    int is_long;
    int level;
    unsigned type;
    uint64_t pn;
    size_t pn_off;
    size_t pn_len;
    size_t hdr_len;
    uint8_t buf[1500];   /* working copy with HP removed */
    const uint8_t *payload;
    size_t payload_len;
    uint8_t scid[20];
    size_t scid_len;
    uint8_t dcid[20];
    size_t dcid_len;
    int key_phase;
} quic_pkt_view;

static size_t quic_parse_packet(ygg_quic_conn *c, const uint8_t *data,
                                 size_t dlen, quic_pkt_view *out)
{
    memset(out, 0, sizeof *out);
    if (dlen < 5)
        return 0;
    if (dlen > sizeof out->buf)
        dlen = sizeof out->buf;
    memcpy(out->buf, data, dlen);
    QD("parse_packet: dlen=%u first=%02x", (unsigned)dlen, data[0]);
    if (data[0] & 0x80u) {
        uint32_t version;
        uint8_t dcid_len, scid_len;
        size_t off;
        if (dlen < 7)
            return 0;
        version = ((uint32_t)data[1] << 24) | ((uint32_t)data[2] << 16) |
                  ((uint32_t)data[3] << 8) | data[4];
        if (version != YGG_QUIC_VERSION_1)
            return dlen; /* version negotiation / unknown — drop rest */
        dcid_len = data[5];
        if (dlen < 6u + dcid_len + 1u)
            return 0;
        scid_len = data[6u + dcid_len];
        off = 6u + dcid_len + 1u + scid_len;
        if (dlen < off + 2)
            return 0;
        out->is_long = 1;
        out->dcid_len = dcid_len;
        if (dcid_len != 0)
            memcpy(out->dcid, data + 6u, dcid_len);
        out->scid_len = scid_len;
        if (scid_len != 0)
            memcpy(out->scid, data + 7u + dcid_len, scid_len);
        /* RFC 9000 §7.2: a client adopts the server's source connection ID
         * from the first long-header packet the server sends. */
        if (c->is_client && c->peer_cid_len == 0 && scid_len != 0 &&
            scid_len <= sizeof c->peer_cid) {
            memcpy(c->peer_cid, out->scid, scid_len);
            c->peer_cid_len = scid_len;
            qhex("adopted server scid", c->peer_cid, scid_len);
        }
        {
            unsigned type = (data[0] >> 4) & 0x03u;
            size_t pn_off;
            uint64_t len_field = 0;
            size_t n;
            int level;
            QD("parse long: type=%u off=%u", type, (unsigned)off);
            if (type == 0x03u)
                return dlen; /* Retry — not used */
            if (type == 0x00u) {
                uint64_t tlen = 0;
                n = quic_varint_decode(data + off, dlen - off, &tlen);
                QD("initial token: n=%u tlen=%llu off=%u", (unsigned)n,
                   (unsigned long long)tlen, (unsigned)off);
                if (n == 0 || dlen - off - n < tlen) {
                    QD("token parse fail n=%u", (unsigned)n);
                    return 0;
                }
                off += n + (size_t)tlen;
                level = QLEVEL_INITIAL;
            } else if (type == 0x02u) {
                level = QLEVEL_HANDSHAKE;
            } else {
                return dlen; /* 0-RTT — not supported */
            }
            n = quic_varint_decode(data + off, dlen - off, &len_field);
            QD("len_field: n=%u val=%llu off=%u level=%d", (unsigned)n,
               (unsigned long long)len_field, (unsigned)off, level);
            if (n == 0)
                return 0;
            off += n;
            out->level = level;
            pn_off = off;
            {
                const quic_keys *rxk = &c->rx_keys[level];
                size_t pn_len = 0; /* derived from the first byte after HP */
                size_t pkt_total;
                QD("long: pn_off=%u dlen=%u rxk_valid=%d", (unsigned)pn_off,
                   (unsigned)dlen, rxk->valid);
                if (dlen < pn_off + 4u + 16u) {
                    QD("long: too short for HP sample");
                    return 0;
                }
                if (!rxk->valid) {
                    /* no keys yet: skip the packet by its Length field
                     * (RFC 9000 §12.2) */
                    pkt_total = pn_off + (size_t)len_field;
                    if (pkt_total > dlen)
                        return 0;
                    QD("long: no rx keys for level %d, skipping %u bytes",
                       level, (unsigned)pkt_total);
                    return pkt_total;
                }
                if (quic_header_protect(rxk, out->buf, dlen, pn_off, &pn_len) != 0) {
                    QD("long: HP unprotect failed");
                    return 0;
                }
                QD("long: HP ok first=%02x pn_len=%u", out->buf[0],
                   (unsigned)pn_len);
                if (pn_off + pn_len > dlen) {
                    QD("long: pn_off+pn_len > dlen");
                    return 0;
                }
                quic_pn_read(out->buf + pn_off, pn_len, &out->pn);
                {
                    uint64_t largest = c->space[level].have_rx ?
                                        c->space[level].rx_largest : 0;
                    out->pn = quic_pn_decode(largest, out->pn, pn_len * 8u);
                }
                out->pn_off = pn_off;
                out->pn_len = pn_len;
                out->hdr_len = pn_off + pn_len;
                /* RFC 9000 §17.2: Length covers pn + payload + tag */
                pkt_total = pn_off + (size_t)len_field;
                QD("long: pn=%llu hdr_len=%u pkt_total=%u",
                   (unsigned long long)out->pn, (unsigned)out->hdr_len,
                   (unsigned)pkt_total);
                if (pkt_total > dlen) {
                    QD("long: pkt_total > dlen");
                    return 0;
                }
                out->payload_len = (size_t)len_field >= pn_len + 16u ?
                                   (size_t)len_field - pn_len - 16u : 0;
                out->payload = out->buf + out->hdr_len;
                return pkt_total;
            }
        }
    } else {
        /* short header (1-RTT) */
        size_t off;
        uint8_t dcid_len;
        int kp;
        size_t pn_off, pn_len;
        const quic_keys *rxk = &c->rx_keys[QLEVEL_APP];
        out->is_long = 0;
        out->level = QLEVEL_APP;
        dcid_len = (uint8_t)c->our_cid_len;
        off = 1u + dcid_len;
        if (dlen < off + 4u + 16u)
            return 0;
        /* DCID check (zero-length SCID → zero-length DCID, RFC 9000 §7.3) */
        if (dcid_len != 0 && memcmp(data + 1, c->our_cid, dcid_len) != 0) {
            QD("short: DCID mismatch len=%u want=%u", (unsigned)dcid_len,
               (unsigned)c->our_cid_len);
            return 0;
        }
        pn_off = off;
        pn_len = 0; /* derived from the first byte after HP removal */
        if (!rxk->valid) {
            QD("short: no app rx keys");
            return 0;
        }
        if (quic_header_protect(rxk, out->buf, dlen, pn_off, &pn_len) != 0) {
            QD("short: HP unprotect failed");
            return 0;
        }
        /* Key Phase is HP-protected (RFC 9001 §5.4.1) — read it AFTER
         * removing header protection. */
        kp = (out->buf[0] & 0x04u) ? 1 : 0;
        if (pn_off + pn_len + 16u > dlen)
            return 0;
        quic_pn_read(out->buf + pn_off, pn_len, &out->pn);
        /* RFC 9000 §A.3: reconstruct the full packet number from the
         * truncated value and the largest packet number received so far. */
        {
            uint64_t largest = c->space[QLEVEL_APP].have_rx ?
                                c->space[QLEVEL_APP].rx_largest : 0;
            out->pn = quic_pn_decode(largest, out->pn, pn_len * 8u);
        }
        out->pn_off = pn_off;
        out->pn_len = pn_len;
        out->hdr_len = pn_off + pn_len;
        out->key_phase = kp;
        out->payload = out->buf + out->hdr_len;
        out->payload_len = dlen - out->hdr_len - 16u;
        return dlen;
    }
}

/* ---- datagram processing ---- */

static void quic_on_datagram(ygg_quic_conn *c, const uint8_t *data, size_t dlen)
{
    size_t off = 0;
    int guard = 0;
    quic_mutex_lock(&c->lock);
    c->last_rx_ms = iw_now_ms();
    while (off < dlen && guard++ < 32) {
        quic_pkt_view pv;
        size_t consumed;
        int level;
        uint8_t pt[1500];
        size_t pt_len;
        int decrypted = 0;
        consumed = quic_parse_packet(c, data + off, dlen - off, &pv);
        QD("on_datagram: consumed=%u level=%d pn=%llu is_long=%d", (unsigned)consumed,
           pv.level, (unsigned long long)pv.pn, pv.is_long);
        if (consumed == 0) {
            QD("parse returned 0, dropping rest (%u bytes)", (unsigned)(dlen - off));
            quic_mutex_unlock(&c->lock);
            return;
        }
        level = pv.level;
        {
            const quic_keys *rxk = &c->rx_keys[level];
            uint8_t nonce[12];
            quic_nonce(nonce, rxk->iv, pv.pn);
            QD("decrypt pn=%llu ct=%u hdr=%u rxk_valid=%d",
               (unsigned long long)pv.pn, (unsigned)(pv.payload_len + 16u),
               (unsigned)pv.hdr_len, rxk->valid);
            {
                char lb[64];
                snprintf(lb, sizeof lb, "dec aad:");
                qhex(lb, pv.buf, pv.hdr_len);
                snprintf(lb, sizeof lb, "dec nonce:");
                qhex(lb, nonce, 12);
                snprintf(lb, sizeof lb, "dec ct head:");
                qhex(lb, pv.payload, pv.payload_len + 16u > 16 ? 16 : pv.payload_len + 16u);
            }
            if (rxk->valid &&
                ygg_tls_aes128gcm_decrypt(pt, rxk->key, nonce, pv.buf, pv.hdr_len,
                                          pv.payload, pv.payload_len + 16u) == 0) {
                decrypted = 1;
                pt_len = pv.payload_len;
            } else if (rxk->valid && level == QLEVEL_APP) {
                /* key update path (RFC 9001 §6): if the Key Phase bit
                 * flipped, try the next keys; if the packet is old, try
                 * the previous keys. */
                if (pv.key_phase != c->rx_key_phase) {
                    QD("kp=%d != rx_kp=%d — trying key update", pv.key_phase,
                       c->rx_key_phase);
                    if (quic_try_rx_key_update(c, pv.key_phase, pv.buf,
                                               pv.hdr_len + pv.payload_len + 16u,
                                               pv.pn_off, pv.pn_len, pv.pn,
                                               pt, &pt_len, pv.hdr_len) == 0) {
                        decrypted = 1;
                    }
                } else if (c->rx_keys_prev_valid) {
                    quic_nonce(nonce, c->rx_keys_prev.iv, pv.pn);
                    if (ygg_tls_aes128gcm_decrypt(pt, c->rx_keys_prev.key, nonce,
                                                  pv.buf, pv.hdr_len,
                                                  pv.payload, pv.payload_len + 16u) == 0) {
                        decrypted = 1;
                        pt_len = pv.payload_len;
                    }
                }
                if (!decrypted) {
                    /* diagnostic fallback: try ku^1..3 (quic-go may be
                     * several key updates ahead) */
                    int k;
                    uint8_t secret[32];
                    quic_keys probe;
                    for (k = 1; k <= 3 && !decrypted; k++) {
                        int j;
                        memcpy(secret, c->app_rx_secret, 32);
                        probe = c->rx_keys[QLEVEL_APP];
                        for (j = 0; j < k; j++)
                            quic_rotate_keys(&probe, secret);
                        quic_nonce(nonce, probe.iv, pv.pn);
                        if (ygg_tls_aes128gcm_decrypt(pt, probe.key, nonce,
                                                      pv.buf, pv.hdr_len,
                                                      pv.payload,
                                                      pv.payload_len + 16u) == 0) {
                            c->rx_keys_prev = c->rx_keys[QLEVEL_APP];
                            c->rx_keys_prev_valid = 1;
                            c->rx_keys[QLEVEL_APP] = probe;
                            memcpy(c->app_rx_secret, secret, 32);
                            c->rx_key_phase = pv.key_phase;
                            c->rx_key_updates++;
                            decrypted = 1;
                            pt_len = pv.payload_len;
                            QD("rx key update via ku^%d fallback", k);
                        }
                    }
                }
            }
        }
        if (!decrypted) {
            QD("AEAD decrypt fail level=%d pn=%llu ct=%u hdr=%u", level,
               (unsigned long long)pv.pn, (unsigned)(pv.payload_len + 16u),
               (unsigned)pv.hdr_len);
            /* RFC 9000 §12.2: skip the rest of this packet by its length */
            off += consumed;
            continue;
        }
        QD("rx packet level %d pn %llu payload %u", level,
           (unsigned long long)pv.pn, (unsigned)pt_len);
        pn_space_on_rx(&c->space[level], pv.pn);
        {
            int ack_eliciting = 0;
            if (quic_process_frames(c, level, pt, pt_len, &ack_eliciting) != 0) {
                QD("frame processing failed level %d", level);
                quic_close_internal(c, 1);
                quic_mutex_unlock(&c->lock);
                return;
            }
            /* RFC 9000 §13.2.1: only ack-eliciting packets set ack_needed */
            if (ack_eliciting) {
                c->space[level].ack_needed = 1;
                c->space[level].largest_rx_time_ms = iw_now_ms();
            }
        }
        if (c->idle_deadline_ms != 0)
            c->idle_deadline_ms = iw_now_ms() + YGG_QUIC_DEFAULT_IDLE_MS;
        off += consumed;
    }
    quic_flush(c);
    quic_mutex_unlock(&c->lock);
}

/* ---- TLS event pump ---- */

static void quic_handle_qtls_events(ygg_quic_conn *c)
{
    for (;;) {
        int level = -1;
        uint8_t *data = NULL;
        size_t len = 0;
        uint8_t secret[32];
        int suite = 0;
        ygg_qtls_event_kind ev;
        if (c->qtls == NULL)
            return;
        ev = ygg_qtls_next_event(c->qtls, &level, &data, &len, secret, &suite);
        if (ev == YGG_QTLS_EV_NONE)
            return;
        switch (ev) {
        case YGG_QTLS_EV_SEND_CRYPTO: {
            crypto_out *co = &c->crypto_out[level];
            QD("tls: SEND_CRYPTO level=%d len=%u", level, (unsigned)len);
            if (co->len + len <= sizeof co->buf) {
                memcpy(co->buf + co->len, data, len);
                co->len += len;
            }
            break;
        }
        case YGG_QTLS_EV_SET_READ_SECRET:
            QD("tls: SET_READ_SECRET level=%d suite=%d", level, suite);
            if (level == YGG_QTLS_LEVEL_APPLICATION) {
                memcpy(c->app_rx_secret, secret, 32);
                c->have_app_secrets = 1;
                quic_keys_from_secret(&c->rx_keys[QLEVEL_APP], secret);
                c->rx_key_phase = 0;
            } else if (level == YGG_QTLS_LEVEL_HANDSHAKE) {
                quic_keys_from_secret(&c->rx_keys[QLEVEL_HANDSHAKE], secret);
            }
            break;
        case YGG_QTLS_EV_SET_WRITE_SECRET:
            QD("tls: SET_WRITE_SECRET level=%d suite=%d", level, suite);
            if (level == YGG_QTLS_LEVEL_APPLICATION) {
                memcpy(c->app_tx_secret, secret, 32);
                c->have_app_secrets = 1;
                quic_keys_from_secret(&c->tx_keys[QLEVEL_APP], secret);
                c->tx_key_phase = 0;
            } else if (level == YGG_QTLS_LEVEL_HANDSHAKE) {
                quic_keys_from_secret(&c->tx_keys[QLEVEL_HANDSHAKE], secret);
            }
            break;
        case YGG_QTLS_EV_HANDSHAKE_DONE:
            QD("tls: HANDSHAKE_DONE (is_client=%d)", c->is_client);
            /* Learn the peer's transport parameters (needed on the server
             * side too: the client's initial_max_stream_data_bidi_remote
             * limits what the server may send on stream 0). */
            if (!c->have_peer_tp) {
                const uint8_t *tp;
                size_t tplen;
                if (ygg_qtls_peer_tp(c->qtls, &tp, &tplen)) {
                    if (quic_tp_parse(&c->peer_tp, tp, tplen) == 0) {
                        c->have_peer_tp = 1;
                        if (!c->is_client) {
                            /* server: the client opened stream 0, so the
                             * client's initial_max_stream_data_bidi_local
                             * governs what WE may send on it */
                            c->st.tx_max = c->peer_tp.initial_max_stream_data_bidi_local;
                        }
                        if (c->peer_tp.initial_max_data != 0)
                            c->tx_max_data = c->peer_tp.initial_max_data;
                        QD("peer tp (done): max_data=%llu stream_local=%llu stream_remote=%llu",
                           (unsigned long long)c->peer_tp.initial_max_data,
                           (unsigned long long)c->peer_tp.initial_max_stream_data_bidi_local,
                           (unsigned long long)c->peer_tp.initial_max_stream_data_bidi_remote);
                    }
                }
            }
            /* TLS-level completion. Do NOT touch crypto_out[1] here: the
             * client's own Finished may still be queued there. Handshake
             * keys are dropped later on the QUIC HANDSHAKE_DONE frame
             * (RFC 9001 §4.9.2, see quic_process_frames case 0x1e). */
            c->handshake_done = 1;
            break;
        default:
            break;
        }
    }
}

/* ---- address helpers ---- */

static void quic_addr_to_sockaddr(int is_v6, const uint8_t addr16[16],
                                  uint32_t scope_id, uint16_t port,
                                  struct sockaddr_storage *ss, socklen_t *len)
{
    memset(ss, 0, sizeof *ss);
    if (is_v6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ss;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        memcpy(&sin6->sin6_addr, addr16, 16);
        sin6->sin6_scope_id = scope_id;
        *len = (socklen_t)sizeof(struct sockaddr_in6);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)ss;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        /* Accept both plain IPv4 in the first 4 bytes (unit tests) and the
         * IPv4-mapped IPv6 form ::ffff:a.b.c.d that the node dialer passes
         * (node.c fills addr16 with the mapped address). Taking the first
         * 4 bytes of a mapped address would yield 0.0.0.0 — connect() to
         * 0.0.0.0 works on Linux but fails with WSAEADDRNOTAVAIL on WinXP. */
        if (addr16[0] == 0 && addr16[1] == 0 && addr16[2] == 0 &&
            addr16[3] == 0 && addr16[4] == 0 && addr16[5] == 0 &&
            addr16[6] == 0 && addr16[7] == 0 && addr16[8] == 0 &&
            addr16[9] == 0 && addr16[10] == 0xff && addr16[11] == 0xff)
            memcpy(&sin->sin_addr, addr16 + 12, 4);
        else
            memcpy(&sin->sin_addr, addr16, 4);
        *len = (socklen_t)sizeof(struct sockaddr_in);
    }
}

static void quic_peer_from_sockaddr(const struct sockaddr_storage *ss,
                                    int *is_v6, uint8_t addr16[16],
                                    uint32_t *scope, uint16_t *port)
{
    memset(addr16, 0, 16);
    *scope = 0;
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        *is_v6 = 1;
        memcpy(addr16, &sin6->sin6_addr, 16);
        *scope = sin6->sin6_scope_id;
        *port = ntohs(sin6->sin6_port);
    } else {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        *is_v6 = 0;
        memcpy(addr16, &sin->sin_addr, 4);
        *port = ntohs(sin->sin_port);
    }
}

/* ---- datagram send ---- */

static int quic_send_datagram(ygg_quic_conn *c, const uint8_t *data, size_t len)
{
    ssize_t n;
    if (c->sock == QUIC_INVALID_SOCKET)
        return -1;
#ifdef _WIN32
    n = sendto(c->sock, (const char *)data, (int)len, 0,
               (const struct sockaddr *)&c->peer_addr, (int)c->peer_addr_len);
#else
    n = sendto(c->sock, data, len, 0,
               (const struct sockaddr *)&c->peer_addr, c->peer_addr_len);
#endif
    if (n < 0)
        return -1;
    c->last_tx_ms = iw_now_ms();
    return 0;
}

/* ---- connection close ---- */

static void quic_send_close(ygg_quic_conn *c)
{
    pkt_build pb;
    uint8_t frame[32];
    size_t off = 0;
    size_t n;
    int level = QLEVEL_APP;
    if (c->close_sent)
        return;
    if (!c->tx_keys[QLEVEL_APP].valid) {
        level = c->tx_keys[QLEVEL_HANDSHAKE].valid ? QLEVEL_HANDSHAKE : QLEVEL_INITIAL;
        if (!c->tx_keys[level].valid)
            return;
    }
    pkt_init(&pb);
    if (level == QLEVEL_APP) {
        pkt_begin_short(&pb, c->peer_cid, c->peer_cid_len, c->tx_key_phase,
                        c->space[level].next_pn, 2);
    } else {
        pkt_begin_long(&pb, c->peer_cid, c->peer_cid_len, c->our_cid,
                       c->our_cid_len, level == QLEVEL_INITIAL ? 0x00u : 0x02u,
                       c->space[level].next_pn, 2);
    }
    pb.txk = &c->tx_keys[level];
    if (level == QLEVEL_INITIAL && c->is_client)
        pb.pad_to = 1200;
    frame[off++] = 0x1c; /* CONNECTION_CLOSE (transport) */
    off += quic_varint_encode(frame + off, 0); /* NO_ERROR */
    off += quic_varint_encode(frame + off, 0); /* frame type 0 */
    off += quic_varint_encode(frame + off, 0); /* reason length 0 */
    pkt_put(&pb, frame, off);
    pb.has_payload = 1;
    n = pkt_seal(&pb, c->space[level].next_pn);
    if (n != 0) {
        c->space[level].next_pn++;
        quic_send_datagram(c, pb.buf, n);
        c->close_sent = 1;
    }
}

static void quic_close_internal(ygg_quic_conn *c, int send_close)
{
    if (c->closing && c->close_sent)
        return;
    c->closing = 1;
    c->eof_to_app = 1;
    if (send_close)
        quic_send_close(c);
    c->close_deadline_ms = iw_now_ms() + 300;
}

/* ---- connection lifecycle ---- */

static ygg_quic_conn *quic_conn_new(int is_client)
{
    ygg_quic_conn *c = (ygg_quic_conn *)calloc(1, sizeof *c);
    if (c == NULL)
        return NULL;
    c->is_client = is_client;
    c->sock = QUIC_INVALID_SOCKET;
    quic_mutex_init(&c->lock);
    pn_space_init(&c->space[QLEVEL_INITIAL]);
    pn_space_init(&c->space[QLEVEL_HANDSHAKE]);
    pn_space_init(&c->space[QLEVEL_APP]);
    c->st.tx_max = 0;
    c->st.tx_acked_upto = 0;
    c->st.acked_iv_count = 0;
    c->st.resend_off = 0;
    c->rx_max_data = YGG_QUIC_DEFAULT_MAX_DATA;
    c->tx_max_data = YGG_QUIC_DEFAULT_MAX_DATA;
    return c;
}

static void quic_conn_free(ygg_quic_conn *c)
{
    if (c == NULL)
        return;
    quic_mutex_destroy(&c->lock);
    if (c->qtls != NULL)
        ygg_qtls_free(c->qtls);
    free(c->st.rx);
    free(c->st.rx_seen);
    free(c->st.tx);
    free(c);
}

/* ---- stream as iw_conn ---- */

typedef struct quic_stream_conn {
    iw_conn iw;
    ygg_quic_conn *qc;
} quic_stream_conn;

static int stream_read(iw_conn *ic, void *buf, size_t len)
{
    quic_stream_conn *sc = (quic_stream_conn *)ic->impl;
    ygg_quic_conn *c = sc->qc;
    quic_stream *st = &c->st;
    QD("stream_read: want=%u rx=%p app_off=%llu off_next=%llu", (unsigned)len,
       (void *)st->rx, (unsigned long long)st->rx_app_off,
       (unsigned long long)st->rx_off_next);
    for (;;) {
        quic_mutex_lock(&c->lock);
        if (st->rx != NULL && st->rx_off_next > st->rx_app_off) {
            uint64_t avail = st->rx_off_next - st->rx_app_off;
            if (avail > len)
                avail = (uint64_t)len;
            memcpy(buf, st->rx + (st->rx_app_off - st->rx_base), (size_t)avail);
            st->rx_app_off += avail;
            /* slide the window forward so new data always fits */
            if (st->rx_app_off > st->rx_base) {
                size_t shift = (size_t)(st->rx_app_off - st->rx_base);
                memmove(st->rx, st->rx + shift, st->rx_cap - shift);
                if (st->rx_seen != NULL) {
                    /* shift the bitmap by `shift` bits */
                    size_t nbits = st->rx_cap - shift;
                    size_t i;
                    for (i = 0; i < nbits; i++) {
                        size_t src = i + shift;
                        uint8_t bit = (uint8_t)((st->rx_seen[src >> 3] >>
                                                 (src & 7u)) & 1u);
                        if (bit)
                            st->rx_seen[i >> 3] |= (uint8_t)(1u << (i & 7u));
                        else
                            st->rx_seen[i >> 3] &= (uint8_t)~(1u << (i & 7u));
                    }
                    for (i = nbits; i < st->rx_cap; i++)
                        st->rx_seen[i >> 3] &= (uint8_t)~(1u << (i & 7u));
                }
                st->rx_base = st->rx_app_off;
            }
            quic_mutex_unlock(&c->lock);
            iw_conn_add_rx(ic, (uint64_t)avail);
            return (int)avail;
        }
        if (c->eof_to_app || c->closed || c->app_closed) {
            QD("stream_read EOF: eof_to_app=%d closed=%d app_closed=%d rx_fin=%d err=%d",
               c->eof_to_app, c->closed, c->app_closed, st->rx_fin, c->err_to_app);
            quic_mutex_unlock(&c->lock);
            return 0; /* EOF */
        }
        if (c->err_to_app) {
            QD("stream_read ERR: err_to_app=1 err_msg=%s", c->err_msg);
            quic_mutex_unlock(&c->lock);
            return -1;
        }
        quic_mutex_unlock(&c->lock);
        /* Blocking read (like quic-go's stream.Read): wait for data, EOF,
         * connection close or an error — never a read timeout. */
        iw_sleep_ms(2);
    }
}

static int stream_write(iw_conn *ic, const void *buf, size_t len)
{
    quic_stream_conn *sc = (quic_stream_conn *)ic->impl;
    ygg_quic_conn *c = sc->qc;
    quic_stream *st = &c->st;
    QD("stream_write: len=%u closed=%d app_closed=%d tx_max=%llu tx_len=%u",
       (unsigned)len, c->closed, c->app_closed,
       (unsigned long long)st->tx_max, (unsigned)st->tx_len);
    for (;;) {
        quic_mutex_lock(&c->lock);
        if (c->closed || c->app_closed) {
            quic_mutex_unlock(&c->lock);
            return -1;
        }
        if (st->tx == NULL) {
            st->tx_cap = QUIC_STREAM_BUF;
            st->tx = (uint8_t *)malloc(st->tx_cap);
            if (st->tx == NULL) {
                quic_mutex_unlock(&c->lock);
                return -1;
            }
        }
        if (st->tx_len + len <= st->tx_cap) {
            /* compact if possible */
            if (st->tx_head > 0 && st->tx_head == st->tx_sent) {
                memmove(st->tx, st->tx + st->tx_head, st->tx_len - st->tx_head);
                st->tx_len -= st->tx_head;
                st->tx_sent -= st->tx_head;
                st->tx_off_base += st->tx_head;
                st->tx_head = 0;
            }
            if (st->tx_len + len <= st->tx_cap) {
                memcpy(st->tx + st->tx_len, buf, len);
                st->tx_len += len;
                quic_flush(c);
                iw_conn_add_tx(ic, (uint64_t)len);
                quic_mutex_unlock(&c->lock);
                return (int)len;
            }
        }
        quic_flush(c);
        quic_mutex_unlock(&c->lock);
        /* Blocking write (like quic-go's stream.Write): wait for buffer
         * space until the connection closes or errors. */
        iw_sleep_ms(2);
    }
}

static void stream_close(iw_conn *ic)
{
    quic_stream_conn *sc = (quic_stream_conn *)ic->impl;
    ygg_quic_conn *c = sc->qc;
    quic_mutex_lock(&c->lock);
    c->app_closed = 1;
    c->st.tx_fin = 1;
    quic_flush(c);
    quic_close_internal(c, 1);
    quic_mutex_unlock(&c->lock);
}

/* ---- client service thread ---- */

typedef struct quic_thread_arg {
    ygg_quic_conn *c;
} quic_thread_arg;

#ifndef _WIN32
#include <pthread.h>
typedef pthread_t quic_thread_t;
#define QUIC_THREAD_FN(name) static void *name(void *arg)
#define QUIC_THREAD_RET return NULL
static int quic_thread_create(quic_thread_t *t, void *(*fn)(void *), void *arg)
{
    return pthread_create(t, NULL, fn, arg) == 0 ? 0 : -1;
}
static void quic_thread_join(quic_thread_t t) { pthread_join(t, NULL); }
#else
typedef HANDLE quic_thread_t;
/* Win32 _beginthreadex requires __stdcall and an unsigned return. */
#define QUIC_THREAD_FN(name) static unsigned __stdcall name(void *arg)
#define QUIC_THREAD_RET return 0
typedef unsigned (__stdcall *quic_thread_fn)(void *);
static int quic_thread_create(quic_thread_t *t, quic_thread_fn fn, void *arg)
{
    *t = (HANDLE)_beginthreadex(NULL, 0, fn, arg, 0, NULL);
    return *t != NULL ? 0 : -1;
}
static void quic_thread_join(quic_thread_t t)
{
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
}
#endif

static void stream_destroy(iw_conn *ic)
{
    quic_stream_conn *sc = (quic_stream_conn *)ic->impl;
    ygg_quic_conn *c = sc->qc;
    quic_mutex_lock(&c->lock);
    c->app_closed = 1;
    c->st.tx_fin = 1;
    quic_close_internal(c, 1);
    if (c->listener != NULL) {
        /* server-side connection: the listener owns the conn */
        quic_mutex_unlock(&c->lock);
        free(sc);
        return;
    }
    /* client connection: stop the service thread and free */
    c->stop = 1;
    quic_mutex_unlock(&c->lock);
    {
        uint64_t deadline = iw_now_ms() + 2000u;
        while (c->loop_running && iw_now_ms() < deadline)
            iw_sleep_ms(2);
    }
    if (c->sock != QUIC_INVALID_SOCKET && !c->sock_shared)
        quic_socket_close(c->sock);
    if (c->loop_thread != NULL) {
        /* join and free the service thread handle */
        quic_thread_join(*(quic_thread_t *)c->loop_thread);
        free(c->loop_thread);
        c->loop_thread = NULL;
    }
    free(sc);
    quic_conn_free(c);
}

static void stream_set_recv_timeout(iw_conn *ic, uint64_t ms)
{
    (void)ic;
    (void)ms;
}

static const iw_conn_ops quic_stream_ops = {
    stream_read,
    stream_write,
    stream_close,
    stream_destroy,
    stream_set_recv_timeout
};

static iw_conn *quic_stream_conn_new(ygg_quic_conn *c)
{
    quic_stream_conn *sc = (quic_stream_conn *)calloc(1, sizeof *sc);
    if (sc == NULL)
        return NULL;
    sc->iw.ops = &quic_stream_ops;
    sc->iw.impl = sc;
    sc->qc = c;
    return &sc->iw;
}

/* ---- per-connection service (called from a loop thread) ---- */

static void quic_conn_service(ygg_quic_conn *c)
{
    uint64_t now = iw_now_ms();
    quic_mutex_lock(&c->lock);
    quic_on_timeout_check(c, now);
    quic_flush(c);
    quic_mutex_unlock(&c->lock);
}

QUIC_THREAD_FN(quic_loop_thread)
{
    ygg_quic_conn *c = (ygg_quic_conn *)arg;
    c->loop_running = 1;
    while (!c->stop && !c->closed) {
        uint8_t buf[2048];
        ssize_t n;
#ifdef _WIN32
        int from_len = (int)sizeof c->peer_addr;
        n = recvfrom(c->sock, (char *)buf, (int)sizeof buf, 0,
                     (struct sockaddr *)&c->peer_addr, &from_len);
#else
        socklen_t from_len = (socklen_t)sizeof c->peer_addr;
        n = recvfrom(c->sock, buf, sizeof buf, 0,
                     (struct sockaddr *)&c->peer_addr, &from_len);
#endif
        if (n > 0)
            quic_on_datagram(c, buf, (size_t)n);
        /* Timers (PTO, idle, keepalive) must be serviced EVERY tick, not
         * only when the socket is quiet — otherwise a lost packet is never
         * retransmitted while inbound traffic keeps arriving (msquic runs
         * its timer wheel regardless of rx activity). */
        quic_conn_service(c);
        if (n <= 0)
            iw_sleep_ms(2);
    }
    c->loop_running = 0;
    QUIC_THREAD_RET;
}

/* ---- global params ---- */

static ygg_quic_params g_params;
static int g_params_set = 0;

void ygg_quic_set_params(const ygg_quic_params *params)
{
    if (params == NULL) {
        /* keep as-is (internal read) */
        return;
    }
    g_params = *params;
    g_params_set = 1;
}

/* ---- client dial ---- */

int ygg_quic_dial(const ygg_tls_config *cfg, int is_v6,
                  const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                  const char *sni, iw_conn **out, char *err, size_t errcap)
{
    ygg_quic_conn *c;
    uint8_t tp_buf[512];
    size_t tp_len;
    uint8_t csec[32], ssec[32];
    uint64_t deadline;
    if (cfg == NULL || addr16 == NULL || out == NULL)
        return -1;
    *out = NULL;
    if (err != NULL && errcap != 0)
        err[0] = '\0';
    quic_debug_side = 1;
    c = quic_conn_new(1);
    if (c == NULL) {
        if (err != NULL)
            snprintf(err, errcap, "out of memory");
        return -1;
    }
    c->tls_cfg = cfg;
    c->sock_shared = 0;
    c->sock = socket(is_v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (c->sock == QUIC_INVALID_SOCKET) {
        if (err != NULL)
            snprintf(err, errcap, "UDP socket creation failed");
        quic_conn_free(c);
        return -1;
    }
    quic_addr_to_sockaddr(is_v6, addr16, scope_id, port, &c->peer_addr,
                          &c->peer_addr_len);
    c->is_v6 = is_v6;
    memcpy(c->peer_addr16, addr16, 16);
    c->peer_scope = scope_id;
    c->peer_port = port;
    if (connect(c->sock, (const struct sockaddr *)&c->peer_addr,
                c->peer_addr_len) != 0) {
        if (err != NULL)
            snprintf(err, errcap, "connect failed");
        quic_socket_close(c->sock);
        quic_conn_free(c);
        return -1;
    }
    quic_socket_nonblock(c->sock, 1);
    /* random original DCID + our SCID */
    iw_random_bytes(c->odcid, QUIC_CID_LEN);
    c->odcid_len = QUIC_CID_LEN;
    if (g_test_zero_scid) {
        /* RFC 9000 §7.3 test: zero-length Source Connection ID */
        c->our_cid_len = 0;
    } else {
        iw_random_bytes(c->our_cid, QUIC_CID_LEN);
        c->our_cid_len = QUIC_CID_LEN;
    }
    /* Initial keys from the original DCID */
    quic_initial_secrets(c->odcid, c->odcid_len, csec, ssec);
    quic_keys_from_secret(&c->tx_keys[QLEVEL_INITIAL], csec);
    quic_keys_from_secret(&c->rx_keys[QLEVEL_INITIAL], ssec);
    qhex("client odcid", c->odcid, c->odcid_len);
    qhex("client init tx.key", c->tx_keys[QLEVEL_INITIAL].key, 16);
    qhex("client init tx.iv", c->tx_keys[QLEVEL_INITIAL].iv, 12);
    qhex("client init tx.hp", c->tx_keys[QLEVEL_INITIAL].hp, 16);
    /* transport parameters + TLS client */
    quic_fill_our_tp(&c->our_tp, c->our_cid, c->our_cid_len);
    if (g_params_set) {
        if (g_params.initial_max_data)
            c->our_tp.initial_max_data = g_params.initial_max_data;
        if (g_params.initial_max_stream_data) {
            c->our_tp.initial_max_stream_data_bidi_local = g_params.initial_max_stream_data;
            c->our_tp.initial_max_stream_data_bidi_remote = g_params.initial_max_stream_data;
            c->our_tp.initial_max_stream_data_uni = g_params.initial_max_stream_data;
        }
        if (g_params.initial_max_streams_bidi)
            c->our_tp.initial_max_streams_bidi = g_params.initial_max_streams_bidi;
        if (g_params.initial_max_streams_uni)
            c->our_tp.initial_max_streams_uni = g_params.initial_max_streams_uni;
        if (g_params.idle_timeout_ms)
            c->our_tp.max_idle_timeout_ms = g_params.idle_timeout_ms;
    }
    tp_len = quic_tp_marshal(tp_buf, &c->our_tp, 0, NULL, 0);
    c->qtls = ygg_qtls_client_new(cfg, sni, tp_buf, tp_len);
    if (c->qtls == NULL) {
        if (err != NULL)
            snprintf(err, errcap, "TLS client setup failed");
        quic_socket_close(c->sock);
        quic_conn_free(c);
        return -1;
    }
    quic_handle_qtls_events(c);
    /* initial deadlines */
    c->idle_deadline_ms = iw_now_ms() + YGG_QUIC_DEFAULT_IDLE_MS;
    c->keepalive_deadline_ms = iw_now_ms() + YGG_QUIC_DEFAULT_KEEPALIVE_MS;
    c->last_rx_ms = iw_now_ms();
    c->last_tx_ms = iw_now_ms();
    c->ping_needed = 0;
    /* kick off the handshake */
    quic_flush(c);
    /* run the handshake to completion (blocking) */
    deadline = iw_now_ms() + 8000u;
    while (!c->handshake_done && !c->closed && iw_now_ms() < deadline) {
        uint8_t buf[2048];
        ssize_t n;
#ifdef _WIN32
        int from_len = (int)sizeof c->peer_addr;
        n = recvfrom(c->sock, (char *)buf, (int)sizeof buf, 0,
                     (struct sockaddr *)&c->peer_addr, &from_len);
#else
        socklen_t from_len = (socklen_t)sizeof c->peer_addr;
        n = recvfrom(c->sock, buf, sizeof buf, 0,
                     (struct sockaddr *)&c->peer_addr, &from_len);
#endif
        if (n > 0) {
            quic_on_datagram(c, buf, (size_t)n);
        } else {
            quic_conn_service(c);
            iw_sleep_ms(2);
        }
    }
    if (!c->handshake_done) {
        if (err != NULL) {
            if (c->err_msg[0] != '\0')
                snprintf(err, errcap, "dial quic: %s", c->err_msg);
            else
                snprintf(err, errcap, "dial quic: handshake timeout");
        }
        quic_socket_close(c->sock);
        quic_conn_free(c);
        return -1;
    }
    /* client drops Initial keys after the first Handshake packet */
    memset(&c->tx_keys[QLEVEL_INITIAL], 0, sizeof c->tx_keys[QLEVEL_INITIAL]);
    memset(&c->rx_keys[QLEVEL_INITIAL], 0, sizeof c->rx_keys[QLEVEL_INITIAL]);
    /* peer transport parameters */
    {
        const uint8_t *tp;
        size_t tplen;
        if (ygg_qtls_peer_tp(c->qtls, &tp, &tplen)) {
            if (quic_tp_parse(&c->peer_tp, tp, tplen) == 0) {
                c->have_peer_tp = 1;
                /* peer's initial_max_stream_data_bidi_remote limits our
                 * sending on the client-initiated stream 0 */
                c->st.tx_max = c->peer_tp.initial_max_stream_data_bidi_remote;
                c->tx_max_data = c->peer_tp.initial_max_data != 0 ?
                                 c->peer_tp.initial_max_data : c->tx_max_data;
                QD("peer tp: max_data=%llu max_stream=%llu",
                   (unsigned long long)c->peer_tp.initial_max_data,
                   (unsigned long long)c->peer_tp.initial_max_stream_data_bidi_remote);
            }
        }
    }
    /* our receive window for the peer's stream data */
    c->st.rx_max = c->our_tp.initial_max_stream_data_bidi_local;
    c->rx_max_data = c->our_tp.initial_max_data;
    *out = quic_stream_conn_new(c);
    if (*out == NULL) {
        if (err != NULL)
            snprintf(err, errcap, "out of memory");
        quic_socket_close(c->sock);
        quic_conn_free(c);
        return -1;
    }
    /* start the background service thread */
    {
        quic_thread_t *t = (quic_thread_t *)malloc(sizeof *t);
        if (t == NULL || quic_thread_create(t, quic_loop_thread, c) != 0) {
            if (err != NULL)
                snprintf(err, errcap, "thread creation failed");
            free(t);
            quic_socket_close(c->sock);
            quic_conn_free(c);
            *out = NULL;
            return -1;
        }
        c->loop_thread = t;
    }
    QD("dial complete, stream ready");
    return 0;
}

/* ---- listener (server side) ---- */

struct ygg_quic_listener {
    quic_sock_t sock;
    int is_v6;
    uint8_t addr16[16];
    uint32_t scope_id;
    uint16_t port;
    const ygg_tls_config *tls_cfg;
    ygg_quic_conn *conns[32];
    int conn_count;
    iw_conn *accepted[32];
    int accepted_count;
    int stop;
    int running;
    quic_thread_t thread;
    char err[128];
};

static int server_new_conn(ygg_quic_listener *l, const uint8_t *data,
                           size_t dlen, const struct sockaddr_storage *from,
                           socklen_t from_len);

static void server_on_datagram(ygg_quic_listener *l, const uint8_t *data,
                               size_t dlen, const struct sockaddr_storage *from,
                               socklen_t from_len)
{
    size_t off = 0;
    int is_long;
    uint8_t dcid[20];
    size_t dcid_len = 0;
    (void)from_len;
    if (dlen < 1)
        return;
    is_long = (data[0] & 0x80u) != 0;
    if (is_long) {
        if (dlen < 7)
            return;
        dcid_len = data[5];
        if (dlen < 6u + dcid_len + 1u)
            return;
        if (dcid_len != 0)
            memcpy(dcid, data + 6u, dcid_len);
    } else {
        /* short header: DCID length is our_cid_len */
        dcid_len = 8;
        if (dlen < 1u + dcid_len)
            return;
        memcpy(dcid, data + 1u, dcid_len);
    }
    QD("server got %u bytes, long=%d dcid_len=%u conns=%d first=%02x ver=%02x%02x%02x%02x",
       (unsigned)dlen, is_long, (unsigned)dcid_len, l->conn_count,
       dlen ? data[0] : 0,
       dlen > 4 ? data[1] : 0, dlen > 4 ? data[2] : 0,
       dlen > 4 ? data[3] : 0, dlen > 4 ? data[4] : 0);
    {
        unsigned i;
        for (i = 0; i < (unsigned)l->conn_count; i++) {
            ygg_quic_conn *c = l->conns[i];
            if (dcid_len == c->our_cid_len && dcid_len != 0 &&
                memcmp(dcid, c->our_cid, dcid_len) == 0) {
                quic_on_datagram(c, data, dlen);
                return;
            }
            /* until the client learns our SCID it keeps sending to its random
             * original DCID — match retransmitted Initials by that. */
            if (is_long && dcid_len != 0 && dcid_len == c->odcid_len &&
                c->is_client == 0 && memcmp(dcid, c->odcid, dcid_len) == 0 &&
                is_long && dlen >= 1 && (((data[0] >> 4) & 0x03u) == 0x00u)) {
                quic_on_datagram(c, data, dlen);
                return;
            }
        }
    }
    /* unknown DCID: a new connection starts with an Initial packet */
    if (is_long && dlen >= 1 && (((data[0] >> 4) & 0x03u) == 0x00u)) {
        uint8_t buf[2048];
        size_t n = dlen < sizeof buf ? dlen : sizeof buf;
        memcpy(buf, data, n);
        server_new_conn(l, buf, n, from, from_len);
    }
}

static int server_new_conn(ygg_quic_listener *l, const uint8_t *data,
                           size_t dlen, const struct sockaddr_storage *from,
                           socklen_t from_len)
{
    ygg_quic_conn *c;
    uint8_t scid_len, odcid_len;
    const uint8_t *odcid, *scid;
    size_t off;
    uint8_t csec[32], ssec[32];
    uint8_t tp_buf[512];
    size_t tp_len;
    (void)from_len;
    quic_debug_side = 0;
    if (l->conn_count >= 32)
        return 0;
    /* parse the Initial header to learn odcid (client's random) and scid */
    if (dlen < 7)
        return 0;
    odcid_len = data[5];
    if (dlen < 6u + odcid_len + 1u)
        return 0;
    odcid = data + 6u;
    scid_len = data[6u + odcid_len];
    off = 6u + odcid_len + 1u;
    if (dlen < off + scid_len)
        return 0;
    scid = data + off;
    QD("new conn: odcid_len=%u scid_len=%u", (unsigned)odcid_len,
       (unsigned)scid_len);
    c = quic_conn_new(0);
    if (c == NULL)
        return 0;
    c->listener = l;
    c->tls_cfg = l->tls_cfg;
    c->sock = l->sock;
    c->sock_shared = 1;
    c->is_v6 = l->is_v6;
    quic_peer_from_sockaddr(from, &c->is_v6, c->peer_addr16, &c->peer_scope,
                            &c->peer_port);
    memcpy(&c->peer_addr, from, sizeof c->peer_addr);
    c->peer_addr_len = (socklen_t)from_len;
    /* the client's SCID becomes our DCID for packets sent to it (RFC 9000
     * §7.3); a zero-length client SCID is legal and means we send with an
     * empty DCID. */
    c->peer_cid_len = scid_len;
    if (scid_len != 0)
        memcpy(c->peer_cid, scid, scid_len);
    else
        QD("client uses zero-length SCID");
    /* original DCID from the client's Initial */
    c->odcid_len = odcid_len;
    if (odcid_len != 0)
        memcpy(c->odcid, odcid, odcid_len);
    /* our SCID (server always uses 8 bytes) */
    iw_random_bytes(c->our_cid, QUIC_CID_LEN);
    c->our_cid_len = QUIC_CID_LEN;
    /* Initial keys: server reads with client_initial_secret, writes with
     * server_initial_secret (RFC 9001 §5.2) */
    quic_initial_secrets(odcid, odcid_len, csec, ssec);
    quic_keys_from_secret(&c->rx_keys[QLEVEL_INITIAL], csec);
    quic_keys_from_secret(&c->tx_keys[QLEVEL_INITIAL], ssec);
    qhex("server odcid", c->odcid, c->odcid_len);
    qhex("server init rx.key", c->rx_keys[QLEVEL_INITIAL].key, 16);
    qhex("server init rx.iv", c->rx_keys[QLEVEL_INITIAL].iv, 12);
    qhex("server init rx.hp", c->rx_keys[QLEVEL_INITIAL].hp, 16);
    /* transport parameters (server: original_destination_connection_id +
     * initial_source_connection_id) */
    quic_fill_our_tp(&c->our_tp, c->our_cid, c->our_cid_len);
    if (g_params_set) {
        if (g_params.initial_max_data)
            c->our_tp.initial_max_data = g_params.initial_max_data;
        if (g_params.initial_max_stream_data) {
            c->our_tp.initial_max_stream_data_bidi_local = g_params.initial_max_stream_data;
            c->our_tp.initial_max_stream_data_bidi_remote = g_params.initial_max_stream_data;
            c->our_tp.initial_max_stream_data_uni = g_params.initial_max_stream_data;
        }
        if (g_params.initial_max_streams_bidi)
            c->our_tp.initial_max_streams_bidi = g_params.initial_max_streams_bidi;
        if (g_params.initial_max_streams_uni)
            c->our_tp.initial_max_streams_uni = g_params.initial_max_streams_uni;
        if (g_params.idle_timeout_ms)
            c->our_tp.max_idle_timeout_ms = g_params.idle_timeout_ms;
    }
    tp_len = quic_tp_marshal(tp_buf, &c->our_tp, 1, c->odcid, c->odcid_len);
    c->qtls = ygg_qtls_server_new(l->tls_cfg, tp_buf, tp_len);
    if (c->qtls == NULL) {
        quic_conn_free(c);
        return 0;
    }
    /* deadlines: Go waits up to 5 s for the client stream */
    c->idle_deadline_ms = iw_now_ms() + YGG_QUIC_DEFAULT_IDLE_MS;
    c->keepalive_deadline_ms = iw_now_ms() + YGG_QUIC_DEFAULT_KEEPALIVE_MS;
    c->last_rx_ms = iw_now_ms();
    c->last_tx_ms = iw_now_ms();
    c->accept_deadline_ms = iw_now_ms() + 5000u;
    l->conns[l->conn_count++] = c;
    /* process this first datagram on the new connection */
    quic_on_datagram(c, data, dlen);
    QD("handing conn to accept, contig=%d", c->handshake_done);
    return 1;
}

/* listener thread: owns the shared UDP socket */
QUIC_THREAD_FN(quic_listener_thread)
{
    ygg_quic_listener *l = (ygg_quic_listener *)arg;
    l->running = 1;
    while (!l->stop) {
        uint8_t buf[2048];
        ssize_t n;
        struct sockaddr_storage from;
#ifdef _WIN32
        int from_len = (int)sizeof from;
        n = recvfrom(l->sock, (char *)buf, (int)sizeof buf, 0,
                     (struct sockaddr *)&from, &from_len);
#else
        socklen_t from_len = (socklen_t)sizeof from;
        n = recvfrom(l->sock, buf, sizeof buf, 0,
                     (struct sockaddr *)&from, &from_len);
#endif
        if (n > 0) {
            quic_debug_side = 0;
            QD("listener readable");
            server_on_datagram(l, buf, (size_t)n, &from, (socklen_t)from_len);
        }
        {
            /* service all connections + reap dead ones — every tick,
             * regardless of rx activity (PTO must fire even while the
             * socket is busy) */
            unsigned i;
            uint64_t now = iw_now_ms();
            for (i = 0; i < (unsigned)l->conn_count; i++) {
                ygg_quic_conn *c = l->conns[i];
                quic_conn_service(c);
                /* reap: dead connections (closed and not accepted) or
                 * accepted ones whose app conn is gone */
                if ((c->closed && !c->accepted) ||
                    (c->accepted && c->app_closed && c->closed) ||
                    (!c->accepted && c->accept_deadline_ms != 0 &&
                     now >= c->accept_deadline_ms && !c->handshake_done)) {
                    QD("reaping connection %u (closed=%d accepted=%d hs=%d)",
                       i, c->closed, c->accepted, c->handshake_done);
                    quic_mutex_lock(&c->lock);
                    quic_close_internal(c, 1);
                    quic_mutex_unlock(&c->lock);
                    quic_conn_free(c);
                    l->conns[i] = l->conns[l->conn_count - 1];
                    l->conn_count--;
                    i--;
                } else if (!c->accepted && c->handshake_done &&
                           c->stream_open_seen && l->accepted_count < 32) {
                    /* client stream arrived → queue for accept() */
                    iw_conn *ic = quic_stream_conn_new(c);
                    if (ic != NULL) {
                        c->accepted = 1;
                        l->accepted[l->accepted_count++] = ic;
                        QD("connection accepted, stream ready");
                    }
                } else if (!c->accepted && c->accept_deadline_ms != 0 &&
                           now >= c->accept_deadline_ms) {
                    /* Go linkQUIC.waitForStream: no stream within 5 s →
                     * close the connection */
                    QD("accept deadline: no client stream, closing");
                    quic_close_internal(c, 1);
                }
            }
        }
        if (n <= 0)
            iw_sleep_ms(2);
    }
    l->running = 0;
    QUIC_THREAD_RET;
}

int ygg_quic_listen(const ygg_tls_config *cfg, int is_v6,
                    const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                    ygg_quic_listener **out, char *err, size_t errcap)
{
    ygg_quic_listener *l;
    struct sockaddr_storage ss;
    socklen_t sslen;
    if (cfg == NULL || addr16 == NULL || out == NULL)
        return -1;
    *out = NULL;
    if (err != NULL && errcap != 0)
        err[0] = '\0';
    l = (ygg_quic_listener *)calloc(1, sizeof *l);
    if (l == NULL) {
        if (err != NULL)
            snprintf(err, errcap, "out of memory");
        return -1;
    }
    l->tls_cfg = cfg;
    l->is_v6 = is_v6;
    memcpy(l->addr16, addr16, 16);
    l->scope_id = scope_id;
    l->sock = socket(is_v6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (l->sock == QUIC_INVALID_SOCKET) {
        if (err != NULL)
            snprintf(err, errcap, "UDP socket creation failed");
        free(l);
        return -1;
    }
    {
        int on = 1;
        setsockopt(l->sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&on,
                   sizeof on);
    }
    quic_addr_to_sockaddr(is_v6, addr16, scope_id, port, &ss, &sslen);
    if (bind(l->sock, (const struct sockaddr *)&ss, sslen) != 0) {
        if (err != NULL)
            snprintf(err, errcap, "bind failed");
        quic_socket_close(l->sock);
        free(l);
        return -1;
    }
    quic_socket_nonblock(l->sock, 1);
    /* learn the actual port */
    {
        struct sockaddr_storage actual;
#ifdef _WIN32
        int alen = (int)sizeof actual;
#else
        socklen_t alen = (socklen_t)sizeof actual;
#endif
        if (getsockname(l->sock, (struct sockaddr *)&actual, &alen) == 0) {
            int v6;
            uint8_t a16[16];
            uint32_t sc;
            uint16_t p;
            quic_peer_from_sockaddr(&actual, &v6, a16, &sc, &p);
            l->port = p;
        } else {
            l->port = port;
        }
    }
    if (quic_thread_create(&l->thread, quic_listener_thread, l) != 0) {
        if (err != NULL)
            snprintf(err, errcap, "thread creation failed");
        quic_socket_close(l->sock);
        free(l);
        return -1;
    }
    *out = l;
    return 0;
}

int ygg_quic_listener_accept(ygg_quic_listener *l, iw_conn **out,
                             uint64_t timeout_ms)
{
    uint64_t deadline;
    if (l == NULL || out == NULL)
        return -1;
    *out = NULL;
    deadline = iw_now_ms() + timeout_ms;
    for (;;) {
        if (l->accepted_count > 0) {
            *out = l->accepted[0];
            memmove(&l->accepted[0], &l->accepted[1],
                    (size_t)(l->accepted_count - 1) * sizeof l->accepted[0]);
            l->accepted_count--;
            return 1;
        }
        if (l->stop)
            return -1;
        if (iw_now_ms() >= deadline)
            return 0;
        iw_sleep_ms(2);
    }
}

uint16_t ygg_quic_listener_port(const ygg_quic_listener *l)
{
    return l != NULL ? l->port : 0;
}

void ygg_quic_listener_close(ygg_quic_listener *l)
{
    unsigned i;
    if (l == NULL)
        return;
    l->stop = 1;
    if (l->running)
        quic_thread_join(l->thread);
    for (i = 0; i < (unsigned)l->conn_count; i++) {
        quic_close_internal(l->conns[i], 1);
        quic_conn_free(l->conns[i]);
    }
    for (i = 0; i < (unsigned)l->accepted_count; i++)
        l->accepted[i]->ops->destroy(l->accepted[i]);
    quic_socket_close(l->sock);
    free(l);
}

int ygg_quic_conn_peer_addr6(iw_conn *ic, int *is_v6, uint8_t addr16[16],
                             uint32_t *scope_id, uint16_t *port)
{
    quic_stream_conn *sc;
    ygg_quic_conn *c;
    if (ic == NULL || ic->ops != &quic_stream_ops)
        return -1;
    sc = (quic_stream_conn *)ic->impl;
    c = sc->qc;
    quic_mutex_lock(&c->lock);
    if (is_v6 != NULL)
        *is_v6 = c->is_v6;
    if (addr16 != NULL)
        memcpy(addr16, c->peer_addr16, 16);
    if (scope_id != NULL)
        *scope_id = c->peer_scope;
    if (port != NULL)
        *port = c->peer_port;
    quic_mutex_unlock(&c->lock);
    return 0;
}

int ygg_quic_conn_local_addr6(iw_conn *ic, int *is_v6, uint8_t addr16[16],
                              uint32_t *scope_id, uint16_t *port)
{
    quic_stream_conn *sc;
    ygg_quic_conn *c;
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof ss;
    if (ic == NULL || ic->ops != &quic_stream_ops)
        return -1;
    sc = (quic_stream_conn *)ic->impl;
    c = sc->qc;
    quic_mutex_lock(&c->lock);
    if (getsockname(c->sock, (struct sockaddr *)&ss, &slen) != 0) {
        quic_mutex_unlock(&c->lock);
        return -1;
    }
    quic_mutex_unlock(&c->lock);
    quic_peer_from_sockaddr(&ss, is_v6, addr16, scope_id, port);
    return 0;
}

/* ---- test hooks ---- */

void ygg_quic_test_initial_secrets(const uint8_t *dcid, size_t dcid_len,
                                   uint8_t client[32], uint8_t server[32])
{
    quic_initial_secrets(dcid, dcid_len, client, server);
}

size_t ygg_quic_test_varint_encode(uint8_t *out, uint64_t v)
{
    return quic_varint_encode(out, v);
}

size_t ygg_quic_test_varint_decode(const uint8_t *in, size_t avail,
                                   uint64_t *v)
{
    return quic_varint_decode(in, avail, v);
}

int ygg_quic_test_header_protect(const uint8_t hp[16], uint8_t *pkt,
                                 size_t pkt_len, size_t pn_off, size_t pn_len)
{
    quic_keys k;
    memset(&k, 0, sizeof k);
    memcpy(k.hp, hp, 16);
    k.valid = 1;
    return quic_header_protect(&k, pkt, pkt_len, pn_off, &pn_len);
}

size_t ygg_quic_test_tp_marshal(uint8_t *out, const ygg_quic_params *p,
                                const uint8_t *scid, size_t scid_len)
{
    quic_tp tp;
    quic_fill_our_tp(&tp, scid, scid_len);
    if (p != NULL) {
        if (p->initial_max_data)
            tp.initial_max_data = p->initial_max_data;
        if (p->initial_max_stream_data) {
            tp.initial_max_stream_data_bidi_local = p->initial_max_stream_data;
            tp.initial_max_stream_data_bidi_remote = p->initial_max_stream_data;
            tp.initial_max_stream_data_uni = p->initial_max_stream_data;
        }
        if (p->initial_max_streams_bidi)
            tp.initial_max_streams_bidi = p->initial_max_streams_bidi;
        if (p->initial_max_streams_uni)
            tp.initial_max_streams_uni = p->initial_max_streams_uni;
        if (p->idle_timeout_ms)
            tp.max_idle_timeout_ms = p->idle_timeout_ms;
    }
    return quic_tp_marshal(out, &tp, 1, scid, scid_len);
}

int ygg_quic_test_tp_parse(uint8_t initial_scid[20], size_t *initial_scid_len,
                           uint64_t *max_data, const uint8_t *data,
                           size_t len)
{
    quic_tp tp;
    if (quic_tp_parse(&tp, data, len) != 0)
        return -1;
    memcpy(initial_scid, tp.initial_scid, tp.initial_scid_len);
    *initial_scid_len = tp.initial_scid_len;
    *max_data = tp.initial_max_data;
    return 0;
}

/* Initiate a key update on the send side (RFC 9001 §6) exactly as a peer
 * would see it: derive the next 1-RTT send secret ("quic ku"), rotate the
 * key/IV and flip the Key Phase bit. The HP key is never rotated (§6.1).
 * Returns 0 on success, -1 if the connection has no 1-RTT secrets yet. */
int ygg_quic_test_force_key_update(iw_conn *ic)
{
    quic_stream_conn *sc;
    ygg_quic_conn *c;
    if (ic == NULL || ic->ops != &quic_stream_ops)
        return -1;
    sc = (quic_stream_conn *)ic->impl;
    c = sc->qc;
    quic_mutex_lock(&c->lock);
    if (!c->have_app_secrets || !c->tx_keys[QLEVEL_APP].valid) {
        quic_mutex_unlock(&c->lock);
        return -1;
    }
    quic_rotate_keys(&c->tx_keys[QLEVEL_APP], c->app_tx_secret);
    c->tx_key_phase ^= 1;
    c->tx_key_updates++;
    /* RFC 9001 §6.1: a key update takes effect when we actually SEND a
     * packet with the new Key Phase bit — make sure one goes out. */
    c->ping_needed = 1;
    quic_flush(c);
    quic_mutex_unlock(&c->lock);
    return 0;
}

int ygg_quic_test_key_phase(iw_conn *ic, int *tx_kp, int *rx_kp)
{
    quic_stream_conn *sc;
    ygg_quic_conn *c;
    if (ic == NULL || ic->ops != &quic_stream_ops)
        return -1;
    sc = (quic_stream_conn *)ic->impl;
    c = sc->qc;
    quic_mutex_lock(&c->lock);
    if (tx_kp != NULL)
        *tx_kp = c->tx_key_phase;
    if (rx_kp != NULL)
        *rx_kp = c->rx_key_phase;
    quic_mutex_unlock(&c->lock);
    return 0;
}

int ygg_quic_test_rx_key_updates(iw_conn *ic)
{
    quic_stream_conn *sc;
    ygg_quic_conn *c;
    int n;
    if (ic == NULL || ic->ops != &quic_stream_ops)
        return -1;
    sc = (quic_stream_conn *)ic->impl;
    c = sc->qc;
    quic_mutex_lock(&c->lock);
    n = c->rx_key_updates;
    quic_mutex_unlock(&c->lock);
    return n;
}

int ygg_quic_test_tx_key_updates(iw_conn *ic)
{
    quic_stream_conn *sc;
    ygg_quic_conn *c;
    int n;
    if (ic == NULL || ic->ops != &quic_stream_ops)
        return -1;
    sc = (quic_stream_conn *)ic->impl;
    c = sc->qc;
    quic_mutex_lock(&c->lock);
    n = c->tx_key_updates;
    quic_mutex_unlock(&c->lock);
    return n;
}

void ygg_quic_test_set_zero_scid(int on)
{
    g_test_zero_scid = on ? 1 : 0;
}

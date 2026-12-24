/* yggdrasil-c: TLS 1.3 for QUIC (RFC 9001) — message-driven handshake used
 * by the quic:// link transport. See include/yggdrasil/quic_tls.h.
 *
 * Byte-for-byte compatible with what yggdrasil-go 0.5.16's quic links
 * put on the wire (quic-go v0.66.0 + crypto/tls in QUIC mode):
 *   - ClientHello/ServerHello with legacy_session_id (32 random bytes,
 *     echoed by the server — RFC 9001 §8.4 compatibility mode),
 *   - cipher suites 0x1301/0x1303, group x25519, sigalg ed25519,
 *   - quic_transport_parameters (0x0039) in ClientHello and in
 *     EncryptedExtensions, mandatory from both peers,
 *   - NO ALPN extension, NO client certificate, no certificate
 *     verification (identity lives in the yggdrasil link handshake),
 *   - TLS handshake messages are exchanged in CRYPTO frames at the
 *     Initial (ClientHello, ServerHello) and Handshake (everything
 *     else, including the client Finished — RFC 9001 §4.1.3) levels,
 *   - traffic secrets are handed to the QUIC layer which derives
 *     "quic key"/"quic iv"/"quic hp" per RFC 9001 §5.1. */
#include "yggdrasil/quic_tls.h"
#include "yggdrasil/tls13_crypto.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- constants ---- */

#define CS_AES128GCM 0x1301u
#define CS_CHACHA20  0x1303u
#define GRP_X25519   0x001du
#define SIG_ED25519  0x0807u

#define EXT_SERVER_NAME        0u
#define EXT_SUPPORTED_GROUPS   10u
#define EXT_SIG_ALGS           13u
#define EXT_SUPPORTED_VERSIONS 43u
#define EXT_KEY_SHARE          51u
#define EXT_QUIC_TP            57u /* quic_transport_parameters, RFC 9001 */

#define HS_CLIENT_HELLO         1u
#define HS_SERVER_HELLO         2u
#define HS_ENCRYPTED_EXTENSIONS 8u
#define HS_CERTIFICATE         11u
#define HS_CERTIFICATE_VERIFY  15u
#define HS_FINISHED            20u

#define QTLS_MAX_MSG 8192u
#define QTLS_MAX_TP  512u
#define QTLS_QUEUE   16

/* ---- tiny buffer writer ---- */

typedef struct wbuf {
    uint8_t *p;
    size_t len, cap;
    int err;
} wbuf;

static void w_put(wbuf *b, const uint8_t *data, size_t n)
{
    if (b->len + n > b->cap) {
        b->err = 1;
        return;
    }
    memcpy(b->p + b->len, data, n);
    b->len += n;
}

static void w_u8(wbuf *b, uint8_t v) { w_put(b, &v, 1); }

static void w_u16(wbuf *b, uint16_t v)
{
    uint8_t t[2];
    t[0] = (uint8_t)(v >> 8);
    t[1] = (uint8_t)v;
    w_put(b, t, 2);
}

static void w_u24(wbuf *b, uint32_t v)
{
    uint8_t t[3];
    t[0] = (uint8_t)(v >> 16);
    t[1] = (uint8_t)(v >> 8);
    t[2] = (uint8_t)v;
    w_put(b, t, 3);
}

static void ext_put(wbuf *b, uint16_t id, const uint8_t *data, size_t len)
{
    w_u16(b, id);
    w_u16(b, (uint16_t)len);
    w_put(b, data, len);
}

static int p_u8(const uint8_t **p, const uint8_t *end, uint8_t *v)
{
    if (*p >= end)
        return -1;
    *v = *(*p)++;
    return 0;
}

static int p_u16(const uint8_t **p, const uint8_t *end, uint16_t *v)
{
    if ((size_t)(end - *p) < 2u)
        return -1;
    *v = (uint16_t)((*p)[0] << 8 | (*p)[1]);
    *p += 2;
    return 0;
}

static int p_bytes(const uint8_t **p, const uint8_t *end,
                   const uint8_t **out, size_t n)
{
    if ((size_t)(end - *p) < n)
        return -1;
    *out = *p;
    *p += n;
    return 0;
}

/* ---- key schedule (RFC 8446 §7.1 labels, "tls13 " prefix) ---- */

static void hkdf_expand_label(uint8_t *out, size_t out_len,
                              const uint8_t *secret, const char *label,
                              const uint8_t *ctx, size_t ctx_len)
{
    uint8_t info[256];
    size_t label_len = strlen(label), off = 0;
    if (label_len > 60u)
        label_len = 60u;
    info[off++] = (uint8_t)(out_len >> 8);
    info[off++] = (uint8_t)out_len;
    info[off++] = (uint8_t)(6u + label_len);
    memcpy(info + off, "tls13 ", 6);
    off += 6;
    memcpy(info + off, label, label_len);
    off += label_len;
    info[off++] = (uint8_t)ctx_len;
    if (ctx_len != 0) {
        memcpy(info + off, ctx, ctx_len);
        off += ctx_len;
    }
    ygg_tls_hkdf_expand(out, out_len, secret, info, off);
}

static void derive_secret(uint8_t out[32], const uint8_t *secret,
                          const char *label, const uint8_t *th)
{
    hkdf_expand_label(out, 32, secret, label, th, 32);
}

static void compute_finished(const uint8_t *secret, const uint8_t *th,
                             uint8_t verify_data[32])
{
    uint8_t fk[32];
    hkdf_expand_label(fk, 32, secret, "finished", NULL, 0);
    ygg_tls_hmac_sha256(verify_data, fk, 32, th, 32);
}

/* ---- engine state ---- */

typedef struct qtls_event {
    ygg_qtls_event_kind kind;
    int level;
    uint8_t *data;      /* SEND_CRYPTO payload (heap) */
    size_t len;
    uint8_t secret[32]; /* SET_*_SECRET */
    int suite;
} qtls_event;

struct ygg_qtls {
    const ygg_tls_config *cfg;
    int is_client;
    int dead;
    char error[128];

    uint8_t our_tp[QTLS_MAX_TP];
    size_t our_tp_len;
    uint8_t peer_tp[QTLS_MAX_TP];
    size_t peer_tp_len;
    int have_peer_tp;

    /* transcript through the last message handled */
    uint8_t hs_bytes[QTLS_MAX_MSG * 2u];
    size_t hs_len;

    /* per-level inbound CRYPTO reassembly of handshake messages */
    uint8_t in_init[QTLS_MAX_MSG];
    size_t in_init_len;
    uint8_t in_hs[QTLS_MAX_MSG];
    size_t in_hs_len;

    uint8_t eph_priv[32];
    uint8_t eph_pub[32];
    uint8_t client_random[32];
    uint8_t server_random[32];
    uint8_t session_id[32];
    size_t session_id_len;
    int suite; /* 0 = AES128GCM, 1 = CHACHA20 */

    uint8_t c_hs[32], s_hs[32], c_ap[32], s_ap[32];
    uint8_t master[32];

    uint8_t peer_cert[768];
    size_t peer_cert_len;
    int got_cert, got_cv;

    int sent_client_fin;  /* client: Finished built+queued */
    int got_client_fin;   /* server: Finished verified */
    int server_flight_done;

    /* ECDHE shared secret kept for the application key schedule */
    uint8_t shared[32];

    qtls_event queue[QTLS_QUEUE];
    size_t q_head, q_count;
    uint8_t ev_buf[QTLS_MAX_MSG]; /* backs SEND_CRYPTO data */
};

static void qtls_set_error(ygg_qtls *t, const char *msg)
{
    if (t->error[0] == '\0')
        snprintf(t->error, sizeof t->error, "%s", msg);
    t->dead = 1;
}

static void qtls_transcript_add(ygg_qtls *t, const uint8_t *msg, size_t len)
{
    if (t->hs_len + len > sizeof t->hs_bytes) {
        qtls_set_error(t, "handshake transcript overflow");
        return;
    }
    memcpy(t->hs_bytes + t->hs_len, msg, len);
    t->hs_len += len;
}

static void qtls_transcript_hash(const ygg_qtls *t, uint8_t out[32])
{
    ygg_tls_sha256(out, t->hs_bytes, t->hs_len);
}

static int qtls_push(ygg_qtls *t, ygg_qtls_event_kind kind, int level,
                     const uint8_t *data, size_t len, const uint8_t *secret,
                     int suite)
{
    qtls_event *ev;
    if (t->q_count >= QTLS_QUEUE) {
        qtls_set_error(t, "event queue overflow");
        return -1;
    }
    ev = &t->queue[(t->q_head + t->q_count) % QTLS_QUEUE];
    memset(ev, 0, sizeof *ev);
    ev->kind = kind;
    ev->level = level;
    ev->suite = suite;
    if (data != NULL && len != 0) {
        ev->data = (uint8_t *)malloc(len);
        if (ev->data == NULL) {
            qtls_set_error(t, "out of memory");
            return -1;
        }
        memcpy(ev->data, data, len);
        ev->len = len;
    }
    if (secret != NULL)
        memcpy(ev->secret, secret, 32);
    t->q_count++;
    return 0;
}

static int qtls_send_crypto(ygg_qtls *t, int level, const uint8_t *msg,
                            size_t len)
{
    return qtls_push(t, YGG_QTLS_EV_SEND_CRYPTO, level, msg, len, NULL, 0);
}

static int qtls_set_secret(ygg_qtls *t, ygg_qtls_event_kind kind, int level,
                           const uint8_t secret[32])
{
    return qtls_push(t, kind, level, NULL, 0, secret, t->suite);
}

/* ---- message builders ---- */

static int build_client_hello(ygg_qtls *t, const char *sni, uint8_t *out,
                              size_t *out_len)
{
    uint8_t body[1024], exts[1024];
    wbuf b = {body, 0, sizeof body, 0};
    wbuf e = {exts, 0, sizeof exts, 0};
    w_u8(&b, 0x03);
    w_u8(&b, 0x03);
    w_put(&b, t->client_random, 32);
    /* legacy_session_id: 32 random bytes (RFC 9001 §8.4 compat mode —
     * Go's QUIC client does the same and servers expect the echo). */
    w_u8(&b, 32);
    w_put(&b, t->session_id, 32);
    w_u16(&b, 4);
    w_u16(&b, CS_AES128GCM);
    w_u16(&b, CS_CHACHA20);
    w_u8(&b, 0x01);
    w_u8(&b, 0x00);
    if (sni != NULL && sni[0] != '\0') {
        /* Go's crypto/tls omits server_name for IP literals; the caller
         * passes NULL in that case. */
        uint8_t v[256];
        wbuf vb = {v, 0, sizeof v, 0};
        size_t n = strlen(sni);
        if (n > 250u)
            n = 250u;
        w_u16(&vb, (uint16_t)(n + 3u));
        w_u8(&vb, 0x00);
        w_u16(&vb, (uint16_t)n);
        w_put(&vb, (const uint8_t *)sni, n);
        ext_put(&e, EXT_SERVER_NAME, v, vb.len);
    }
    {
        uint8_t v[4] = {0x00, 0x02, 0x00, (uint8_t)GRP_X25519};
        ext_put(&e, EXT_SUPPORTED_GROUPS, v, 4);
    }
    {
        uint8_t v[4] = {0x00, 0x02, 0x08, 0x07};
        ext_put(&e, EXT_SIG_ALGS, v, 4);
    }
    {
        uint8_t v[40];
        wbuf vb = {v, 0, sizeof v, 0};
        w_u16(&vb, 36);
        w_u16(&vb, GRP_X25519);
        w_u16(&vb, 32);
        w_put(&vb, t->eph_pub, 32);
        ext_put(&e, EXT_KEY_SHARE, v, vb.len);
    }
    {
        uint8_t v[3] = {0x02, 0x03, 0x04};
        ext_put(&e, EXT_SUPPORTED_VERSIONS, v, 3);
    }
    /* quic_transport_parameters — mandatory (RFC 9001 §8.2) */
    ext_put(&e, EXT_QUIC_TP, t->our_tp, t->our_tp_len);
    /* NO ALPN extension: Go's NextProtos is empty and crypto/tls then
     * skips ALPN entirely (checkALPN/negotiateALPN accept that). */
    w_u16(&b, (uint16_t)e.len);
    w_put(&b, exts, e.len);
    if (b.err)
        return -1;
    out[0] = HS_CLIENT_HELLO;
    out[1] = (uint8_t)(b.len >> 16);
    out[2] = (uint8_t)(b.len >> 8);
    out[3] = (uint8_t)b.len;
    memcpy(out + 4, body, b.len);
    *out_len = 4u + b.len;
    return 0;
}

static int build_server_hello(ygg_qtls *t, uint8_t *out, size_t *out_len)
{
    uint8_t body[512], exts[256];
    wbuf b = {body, 0, sizeof body, 0};
    wbuf e = {exts, 0, sizeof exts, 0};
    w_u8(&b, 0x03);
    w_u8(&b, 0x03);
    w_put(&b, t->server_random, 32);
    w_u8(&b, (uint8_t)t->session_id_len);
    w_put(&b, t->session_id, t->session_id_len);
    w_u16(&b, t->suite == 1 ? CS_CHACHA20 : CS_AES128GCM);
    w_u8(&b, 0x00);
    {
        uint8_t v[2] = {0x03, 0x04};
        ext_put(&e, EXT_SUPPORTED_VERSIONS, v, 2);
    }
    {
        uint8_t v[40];
        wbuf vb = {v, 0, sizeof v, 0};
        w_u16(&vb, GRP_X25519);
        w_u16(&vb, 32);
        w_put(&vb, t->eph_pub, 32);
        ext_put(&e, EXT_KEY_SHARE, v, vb.len);
    }
    w_u16(&b, (uint16_t)e.len);
    w_put(&b, exts, e.len);
    if (b.err)
        return -1;
    out[0] = HS_SERVER_HELLO;
    out[1] = (uint8_t)(b.len >> 16);
    out[2] = (uint8_t)(b.len >> 8);
    out[3] = (uint8_t)b.len;
    memcpy(out + 4, body, b.len);
    *out_len = 4u + b.len;
    return 0;
}

static int build_encrypted_extensions(ygg_qtls *t, uint8_t *out, size_t *out_len)
{
    uint8_t exts[QTLS_MAX_TP + 16];
    uint8_t body[QTLS_MAX_TP + 32];
    wbuf b = {body, 0, sizeof body, 0};
    wbuf e = {exts, 0, sizeof exts, 0};
    /* quic_transport_parameters — mandatory from the server (RFC 9001 §8.2) */
    ext_put(&e, EXT_QUIC_TP, t->our_tp, t->our_tp_len);
    w_u16(&b, (uint16_t)e.len);
    w_put(&b, exts, e.len);
    if (b.err)
        return -1;
    out[0] = HS_ENCRYPTED_EXTENSIONS;
    out[1] = (uint8_t)(b.len >> 16);
    out[2] = (uint8_t)(b.len >> 8);
    out[3] = (uint8_t)b.len;
    memcpy(out + 4, body, b.len);
    *out_len = 4u + b.len;
    return 0;
}

static int build_certificate_msg(ygg_qtls *t, uint8_t *out, size_t *out_len)
{
    const uint8_t *cert_der = NULL;
    size_t cert_len = 0;
    ygg_tls_config_cert(t->cfg, &cert_der, &cert_len);
    size_t body_len = 1u + 3u + 3u + cert_len + 2u;
    wbuf b = {out, 0, 1024, 0};
    if (body_len + 4u > 1024u)
        return -1;
    w_u8(&b, HS_CERTIFICATE);
    w_u24(&b, (uint32_t)body_len);
    w_u8(&b, 0x00);
    w_u24(&b, (uint32_t)(cert_len + 5u));
    w_u24(&b, (uint32_t)cert_len);
    w_put(&b, cert_der, cert_len);
    w_u16(&b, 0x00);
    if (b.err)
        return -1;
    *out_len = b.len;
    return 0;
}

static int build_certificate_verify_msg(ygg_qtls *t, uint8_t *out,
                                        size_t *out_len)
{
    uint8_t signed_msg[64 + 40 + 32];
    uint8_t th[32];
    iw_signature sig;
    iw_privkey k;
    ygg_tls_config_key(t->cfg, &k);
    size_t off;
    memset(signed_msg, 0x20, 64);
    off = 64;
    memcpy(signed_msg + off, "TLS 1.3, server CertificateVerify", 33);
    off += 33;
    signed_msg[off++] = 0x00;
    qtls_transcript_hash(t, th);
    memcpy(signed_msg + off, th, 32);
    off += 32;
    iw_crypto_sign(&k, signed_msg, off, &sig);
    out[0] = HS_CERTIFICATE_VERIFY;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 68;
    out[4] = (uint8_t)(SIG_ED25519 >> 8);
    out[5] = (uint8_t)SIG_ED25519;
    out[6] = 0x00;
    out[7] = 64;
    memcpy(out + 8, sig.b, 64);
    *out_len = 72;
    return 0;
}

static int verify_certificate_verify(const uint8_t *cert_der, size_t cert_len,
                                     const uint8_t *sig, size_t sig_len,
                                     const uint8_t *th)
{
    uint8_t pub[32];
    uint8_t signed_msg[64 + 40 + 32];
    iw_pubkey key;
    iw_signature signature;
    size_t off;
    if (sig_len != 64u)
        return -1;
    if (ygg_tls_cert_spki_pub(cert_der, cert_len, pub) != 0)
        return -1;
    memset(signed_msg, 0x20, 64);
    off = 64;
    memcpy(signed_msg + off, "TLS 1.3, server CertificateVerify", 33);
    off += 33;
    signed_msg[off++] = 0x00;
    memcpy(signed_msg + off, th, 32);
    off += 32;
    memcpy(key.b, pub, 32);
    memcpy(signature.b, sig, 64);
    return iw_crypto_verify(&key, signed_msg, off, &signature) ? 0 : -1;
}

static void build_finished_msg(uint8_t *out, const uint8_t *vd)
{
    out[0] = HS_FINISHED;
    out[1] = 0x00;
    out[2] = 0x00;
    out[3] = 32;
    memcpy(out + 4, vd, 32);
}

/* ---- ECDHE + key schedule ---- */

static int ecdhe_shared(ygg_qtls *t, const uint8_t peer_pub[32])
{
    uint8_t priv[32];
    unsigned i, acc = 0;
    memcpy(priv, t->eph_priv, 32);
    if (iw_box_scalarmult(t->shared, peer_pub, priv) != 0)
        return -1;
    for (i = 0; i < 32u; i++)
        acc |= t->shared[i];
    return acc == 0u ? -1 : 0;
}

/* Handshake traffic secrets; transcript currently covers SH. */
static void setup_hs_secrets(ygg_qtls *t)
{
    uint8_t early[32], derived[32], hs[32], th[32], empty_hash[32];
    static const uint8_t zz[32] = {0};
    ygg_tls_sha256(empty_hash, NULL, 0);
    ygg_tls_hkdf_extract(early, zz, 32, zz, 32);
    derive_secret(derived, early, "derived", empty_hash);
    ygg_tls_hkdf_extract(hs, derived, 32, t->shared, 32);
    qtls_transcript_hash(t, th);
    derive_secret(t->c_hs, hs, "c hs traffic", th);
    derive_secret(t->s_hs, hs, "s hs traffic", th);
}

/* Application traffic secrets; transcript covers the server Finished. */
static void setup_app_secrets(ygg_qtls *t)
{
    uint8_t early[32], derived[32], hs[32], derived2[32];
    uint8_t th[32], empty_hash[32];
    static const uint8_t zz[32] = {0};
    ygg_tls_sha256(empty_hash, NULL, 0);
    ygg_tls_hkdf_extract(early, zz, 32, zz, 32);
    derive_secret(derived, early, "derived", empty_hash);
    ygg_tls_hkdf_extract(hs, derived, 32, t->shared, 32);
    derive_secret(derived2, hs, "derived", empty_hash);
    ygg_tls_hkdf_extract(t->master, derived2, 32, zz, 32);
    qtls_transcript_hash(t, th); /* through server Finished */
    derive_secret(t->c_ap, t->master, "c ap traffic", th);
    derive_secret(t->s_ap, t->master, "s ap traffic", th);
}

/* ---- parsers ---- */

static int parse_server_hello(ygg_qtls *t, const uint8_t *body, size_t len,
                              uint8_t peer_pub[32], int *have_peer_key)
{
    const uint8_t *p = body, *end = body + len, *tmp;
    uint8_t v, sid_len;
    uint16_t suite, ext_total;
    static const uint8_t hrr_random[32] = {
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
        0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
        0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
    };
    *have_peer_key = 0;
    if (p_u8(&p, end, &v) != 0 || v != 0x03)
        return -1;
    if (p_u8(&p, end, &v) != 0 || v != 0x03)
        return -1;
    if (p_bytes(&p, end, &tmp, 32) != 0)
        return -1;
    if (memcmp(tmp, hrr_random, 32) == 0) {
        /* HelloRetryRequest: our client always offers x25519 which every
         * TLS 1.3 peer accepts first try (Go included) — an HRR here
         * means a broken peer. Refuse instead of implementing the cookie
         * dance. */
        qtls_set_error(t, "unexpected HelloRetryRequest");
        return -1;
    }
    memcpy(t->server_random, tmp, 32);
    if (p_u8(&p, end, &sid_len) != 0)
        return -1;
    if (sid_len != t->session_id_len)
        return -1;
    if (p_bytes(&p, end, &tmp, sid_len) != 0)
        return -1;
    if (sid_len != 0u && memcmp(tmp, t->session_id, sid_len) != 0)
        return -1;
    if (p_u16(&p, end, &suite) != 0)
        return -1;
    if (suite == CS_AES128GCM)
        t->suite = 0;
    else if (suite == CS_CHACHA20)
        t->suite = 1;
    else
        return -1;
    if (p_u8(&p, end, &v) != 0 || v != 0x00)
        return -1;
    if (p_u16(&p, end, &ext_total) != 0)
        return -1;
    if ((size_t)(end - p) < ext_total)
        return -1;
    end = p + ext_total;
    while (p < end) {
        uint16_t id, l;
        const uint8_t *c;
        if (p_u16(&p, end, &id) != 0 || p_u16(&p, end, &l) != 0)
            return -1;
        if (p_bytes(&p, end, &c, l) != 0)
            return -1;
        switch (id) {
        case EXT_SUPPORTED_VERSIONS:
            if (l != 2u || c[0] != 0x03 || c[1] != 0x04)
                return -1;
            break;
        case EXT_KEY_SHARE: {
            const uint8_t *q = c, *qe = c + l;
            uint16_t g, kl;
            if (p_u16(&q, qe, &g) != 0 || g != GRP_X25519)
                return -1;
            if (p_u16(&q, qe, &kl) != 0 || kl != 32u)
                return -1;
            if (p_bytes(&q, qe, &tmp, 32) != 0)
                return -1;
            memcpy(peer_pub, tmp, 32);
            *have_peer_key = 1;
            break;
        }
        default:
            break;
        }
    }
    return *have_peer_key ? 0 : -1;
}

static int parse_client_hello(ygg_qtls *t, const uint8_t *body, size_t len,
                              uint8_t peer_pub[32], int *have_peer_key)
{
    const uint8_t *p = body, *end = body + len, *tmp;
    uint8_t v, sid_len, comp_len;
    uint16_t suites_len, ext_total;
    int have_versions = 0, have_sigalg = 0;
    *have_peer_key = 0;
    if (p_u8(&p, end, &v) != 0 || v != 0x03)
        return -1;
    if (p_u8(&p, end, &v) != 0 || v != 0x03)
        return -1;
    if (p_bytes(&p, end, &tmp, 32) != 0)
        return -1;
    memcpy(t->client_random, tmp, 32);
    if (p_u8(&p, end, &sid_len) != 0 || sid_len > 32u)
        return -1;
    if (p_bytes(&p, end, &tmp, sid_len) != 0)
        return -1;
    memcpy(t->session_id, tmp, sid_len);
    t->session_id_len = sid_len;
    if (p_u16(&p, end, &suites_len) != 0 || (suites_len & 1u))
        return -1;
    {
        const uint8_t *sp;
        size_t i;
        int found = -1;
        if (p_bytes(&p, end, &sp, suites_len) != 0)
            return -1;
        for (i = 0; i + 1u < suites_len; i += 2) {
            uint16_t s = (uint16_t)(sp[i] << 8 | sp[i + 1]);
            if (s == CS_AES128GCM && found != 0)
                found = 0;
            else if (s == CS_CHACHA20 && found < 0)
                found = 1;
        }
        if (found < 0) {
            qtls_set_error(t, "no common cipher suite");
            return -1;
        }
        t->suite = found;
    }
    if (p_u8(&p, end, &comp_len) != 0)
        return -1;
    {
        const uint8_t *cp;
        size_t i;
        int ok = 0;
        if (p_bytes(&p, end, &cp, comp_len) != 0)
            return -1;
        for (i = 0; i < comp_len; i++)
            if (cp[i] == 0u)
                ok = 1;
        if (!ok)
            return -1;
    }
    if (p_u16(&p, end, &ext_total) != 0)
        return -1;
    if ((size_t)(end - p) < ext_total)
        return -1;
    end = p + ext_total;
    while (p < end) {
        uint16_t id, l;
        const uint8_t *c;
        if (p_u16(&p, end, &id) != 0 || p_u16(&p, end, &l) != 0)
            return -1;
        if (p_bytes(&p, end, &c, l) != 0)
            return -1;
        switch (id) {
        case EXT_SUPPORTED_VERSIONS: {
            uint8_t nv;
            const uint8_t *q = c, *qe = c + l;
            if (p_u8(&q, qe, &nv) != 0)
                return -1;
            for (; q + 1 < qe; q += 2)
                if (q[0] == 0x03 && q[1] == 0x04)
                    have_versions = 1;
            break;
        }
        case EXT_SIG_ALGS: {
            uint16_t sl;
            const uint8_t *q = c, *qe = c + l;
            if (p_u16(&q, qe, &sl) != 0)
                return -1;
            for (; q + 1 < qe; q += 2)
                if (q[0] == 0x08 && q[1] == 0x07)
                    have_sigalg = 1;
            break;
        }
        case EXT_KEY_SHARE: {
            uint16_t shares_len;
            const uint8_t *q = c, *qe = c + l;
            if (p_u16(&q, qe, &shares_len) != 0)
                return -1;
            if ((size_t)(qe - q) < shares_len)
                return -1;
            qe = q + shares_len;
            while (q < qe) {
                uint16_t g, kl;
                const uint8_t *k;
                if (p_u16(&q, qe, &g) != 0 || p_u16(&q, qe, &kl) != 0)
                    return -1;
                if (p_bytes(&q, qe, &k, kl) != 0)
                    return -1;
                if (g == GRP_X25519 && kl == 32u) {
                    memcpy(peer_pub, k, 32);
                    *have_peer_key = 1;
                }
            }
            break;
        }
        case EXT_QUIC_TP:
            if (l > sizeof t->peer_tp) {
                qtls_set_error(t, "transport parameters too large");
                return -1;
            }
            memcpy(t->peer_tp, c, l);
            t->peer_tp_len = l;
            t->have_peer_tp = 1;
            break;
        default:
            break;
        }
    }
    if (!have_versions) {
        qtls_set_error(t, "client did not offer TLS 1.3");
        return -1;
    }
    if (!have_sigalg) {
        qtls_set_error(t, "client does not support ed25519");
        return -1;
    }
    if (!*have_peer_key) {
        qtls_set_error(t, "client key_share missing x25519");
        return -1;
    }
    if (!t->have_peer_tp) {
        /* RFC 9001 §8.2 — same error string as crypto/tls. */
        qtls_set_error(t, "client did not send a quic_transport_parameters extension");
        return -1;
    }
    return 0;
}

/* ---- client-side message handlers ---- */

static int client_handle_server_hello(ygg_qtls *t, const uint8_t *body,
                                      size_t len)
{
    uint8_t peer_pub[32];
    int have_peer_key = 0;
    if (parse_server_hello(t, body, len, peer_pub, &have_peer_key) != 0) {
        qtls_set_error(t, "bad ServerHello");
        return -1;
    }
    qtls_transcript_add(t, body - 4, len + 4);
    if (ecdhe_shared(t, peer_pub) != 0) {
        qtls_set_error(t, "bad ECDHE share");
        return -1;
    }
    setup_hs_secrets(t);
    /* Handshake-level secrets (client: write c_hs, read s_hs). */
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_WRITE_SECRET,
                        YGG_QTLS_LEVEL_HANDSHAKE, t->c_hs) != 0)
        return -1;
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_READ_SECRET,
                        YGG_QTLS_LEVEL_HANDSHAKE, t->s_hs) != 0)
        return -1;
    return 0;
}

static int client_handle_encrypted_extensions(ygg_qtls *t,
                                              const uint8_t *body, size_t len)
{
    const uint8_t *p = body, *end = body + len;
    uint16_t ext_total;
    if (p_u16(&p, end, &ext_total) != 0 || (size_t)(end - p) < ext_total) {
        qtls_set_error(t, "bad EncryptedExtensions");
        return -1;
    }
    end = p + ext_total;
    while (p < end) {
        uint16_t id, l;
        const uint8_t *c;
        if (p_u16(&p, end, &id) != 0 || p_u16(&p, end, &l) != 0 ||
            p_bytes(&p, end, &c, l) != 0) {
            qtls_set_error(t, "bad EncryptedExtensions");
            return -1;
        }
        if (id == EXT_QUIC_TP) {
            if (l > sizeof t->peer_tp) {
                qtls_set_error(t, "transport parameters too large");
                return -1;
            }
            memcpy(t->peer_tp, c, l);
            t->peer_tp_len = l;
            t->have_peer_tp = 1;
        }
    }
    if (!t->have_peer_tp) {
        qtls_set_error(t, "server did not send a quic_transport_parameters extension");
        return -1;
    }
    qtls_transcript_add(t, body - 4, len + 4);
    return 0;
}

static int client_handle_certificate(ygg_qtls *t, const uint8_t *body,
                                     size_t len)
{
    const uint8_t *p = body, *end = body + len;
    uint8_t ctx, b1, b2, b3;
    size_t list_len;
    if (p_u8(&p, end, &ctx) != 0 || p_u8(&p, end, &b1) != 0 ||
        p_u8(&p, end, &b2) != 0 || p_u8(&p, end, &b3) != 0) {
        qtls_set_error(t, "bad Certificate");
        return -1;
    }
    list_len = ((size_t)b1 << 16) | ((size_t)b2 << 8) | b3;
    if ((size_t)(end - p) < list_len || list_len < 3u) {
        qtls_set_error(t, "bad Certificate");
        return -1;
    }
    {
        const uint8_t *lp = p, *lend = p + list_len;
        uint8_t c1, c2, c3;
        size_t cl;
        if (p_u8(&lp, lend, &c1) != 0 || p_u8(&lp, lend, &c2) != 0 ||
            p_u8(&lp, lend, &c3) != 0) {
            qtls_set_error(t, "bad Certificate");
            return -1;
        }
        cl = ((size_t)c1 << 16) | ((size_t)c2 << 8) | c3;
        if (cl > sizeof t->peer_cert || (size_t)(lend - lp) < cl + 2u) {
            qtls_set_error(t, "bad Certificate");
            return -1;
        }
        memcpy(t->peer_cert, lp, cl);
        t->peer_cert_len = cl;
        t->got_cert = 1;
    }
    qtls_transcript_add(t, body - 4, len + 4);
    return 0;
}

static int client_handle_certificate_verify(ygg_qtls *t, const uint8_t *body,
                                            size_t len)
{
    const uint8_t *p = body, *end = body + len, *sig;
    uint16_t scheme, sl;
    uint8_t th[32];
    if (!t->got_cert) {
        qtls_set_error(t, "CertificateVerify before Certificate");
        return -1;
    }
    if (p_u16(&p, end, &scheme) != 0 || scheme != SIG_ED25519 ||
        p_u16(&p, end, &sl) != 0 || p_bytes(&p, end, &sig, sl) != 0) {
        qtls_set_error(t, "bad CertificateVerify");
        return -1;
    }
    qtls_transcript_hash(t, th);
    if (verify_certificate_verify(t->peer_cert, t->peer_cert_len, sig, sl,
                                  th) != 0) {
        qtls_set_error(t, "CertificateVerify signature check failed");
        return -1;
    }
    t->got_cv = 1;
    qtls_transcript_add(t, body - 4, len + 4);
    return 0;
}

static int client_handle_finished(ygg_qtls *t, const uint8_t *body,
                                  size_t len)
{
    uint8_t vd[32], th[32], msg[40];
    if (!t->got_cv || len != 32u) {
        qtls_set_error(t, "bad server Finished");
        return -1;
    }
    qtls_transcript_hash(t, th); /* through server CertificateVerify */
    compute_finished(t->s_hs, th, vd);
    if (memcmp(vd, body, 32) != 0) {
        qtls_set_error(t, "server Finished verify failed");
        return -1;
    }
    qtls_transcript_add(t, body - 4, len + 4);
    /* Transcript now runs through the server Finished → app secrets. */
    setup_app_secrets(t);
    /* Application-level secrets (client: write c_ap, read s_ap). */
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_READ_SECRET,
                        YGG_QTLS_LEVEL_APPLICATION, t->s_ap) != 0)
        return -1;
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_WRITE_SECRET,
                        YGG_QTLS_LEVEL_APPLICATION, t->c_ap) != 0)
        return -1;
    /* Client Finished goes in a CRYPTO frame at the Handshake level
     * (RFC 9001 §4.1.3). */
    qtls_transcript_hash(t, th);
    compute_finished(t->c_hs, th, vd);
    build_finished_msg(msg, vd);
    qtls_transcript_add(t, msg, 36);
    if (qtls_send_crypto(t, YGG_QTLS_LEVEL_HANDSHAKE, msg, 36) != 0)
        return -1;
    t->sent_client_fin = 1;
    if (qtls_push(t, YGG_QTLS_EV_HANDSHAKE_DONE, 0, NULL, 0, NULL, 0) != 0)
        return -1;
    return 0;
}

/* ---- server-side handlers ---- */

static int server_handle_client_hello(ygg_qtls *t, const uint8_t *body,
                                      size_t len)
{
    uint8_t peer_pub[32], msg[1200];
    size_t mlen;
    int have_peer_key = 0;
    if (parse_client_hello(t, body, len, peer_pub, &have_peer_key) != 0) {
        if (t->error[0] == '\0')
            qtls_set_error(t, "bad ClientHello");
        return -1;
    }
    qtls_transcript_add(t, body - 4, len + 4);
    iw_random_bytes(t->server_random, 32);
    iw_box_keypair(t->eph_pub, t->eph_priv);
    /* ServerHello — Initial level. */
    if (build_server_hello(t, msg, &mlen) != 0)
        return -1;
    qtls_transcript_add(t, msg, mlen);
    if (qtls_send_crypto(t, YGG_QTLS_LEVEL_INITIAL, msg, mlen) != 0)
        return -1;
    if (ecdhe_shared(t, peer_pub) != 0) {
        qtls_set_error(t, "bad ECDHE share");
        return -1;
    }
    setup_hs_secrets(t);
    /* Handshake-level secrets (server: write s_hs, read c_hs). */
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_WRITE_SECRET,
                        YGG_QTLS_LEVEL_HANDSHAKE, t->s_hs) != 0)
        return -1;
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_READ_SECRET,
                        YGG_QTLS_LEVEL_HANDSHAKE, t->c_hs) != 0)
        return -1;
    /* Server flight — Handshake level: EE, Certificate, CertificateVerify,
     * Finished. All four messages in one crypto chunk. */
    {
        uint8_t flight[2048];
        size_t off = 0;
        if (build_encrypted_extensions(t, flight + off, &mlen) != 0)
            return -1;
        qtls_transcript_add(t, flight + off, mlen);
        off += mlen;
        if (build_certificate_msg(t, flight + off, &mlen) != 0)
            return -1;
        qtls_transcript_add(t, flight + off, mlen);
        off += mlen;
        if (build_certificate_verify_msg(t, flight + off, &mlen) != 0)
            return -1;
        qtls_transcript_add(t, flight + off, mlen);
        off += mlen;
        {
            uint8_t th[32], vd[32];
            qtls_transcript_hash(t, th);
            compute_finished(t->s_hs, th, vd);
            build_finished_msg(flight + off, vd);
            qtls_transcript_add(t, flight + off, 36);
            off += 36;
        }
        if (qtls_send_crypto(t, YGG_QTLS_LEVEL_HANDSHAKE, flight, off) != 0)
            return -1;
    }
    t->server_flight_done = 1;
    /* Application secrets — the transcript runs through the server
     * Finished. Installed immediately so early client 1-RTT packets can
     * be decrypted (RFC 9001 §5.7 / reordering). */
    setup_app_secrets(t);
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_WRITE_SECRET,
                        YGG_QTLS_LEVEL_APPLICATION, t->s_ap) != 0)
        return -1;
    if (qtls_set_secret(t, YGG_QTLS_EV_SET_READ_SECRET,
                        YGG_QTLS_LEVEL_APPLICATION, t->c_ap) != 0)
        return -1;
    return 0;
}

static int server_handle_finished(ygg_qtls *t, const uint8_t *body, size_t len)
{
    uint8_t vd[32], th[32];
    if (!t->server_flight_done || len != 32u) {
        qtls_set_error(t, "bad client Finished");
        return -1;
    }
    qtls_transcript_hash(t, th); /* through server Finished */
    compute_finished(t->c_hs, th, vd);
    if (memcmp(vd, body, 32) != 0) {
        qtls_set_error(t, "client Finished verify failed");
        return -1;
    }
    qtls_transcript_add(t, body - 4, len + 4);
    t->got_client_fin = 1;
    if (qtls_push(t, YGG_QTLS_EV_HANDSHAKE_DONE, 0, NULL, 0, NULL, 0) != 0)
        return -1;
    return 0;
}

/* ---- inbound dispatch ---- */

static int qtls_consume_messages(ygg_qtls *t, int level)
{
    uint8_t *buf = (level == YGG_QTLS_LEVEL_INITIAL) ? t->in_init : t->in_hs;
    size_t *blen = (level == YGG_QTLS_LEVEL_INITIAL) ? &t->in_init_len
                                                     : &t->in_hs_len;
    for (;;) {
        size_t mlen;
        uint8_t type;
        const uint8_t *body;
        int rc;
        if (t->dead)
            return -1;
        if (*blen < 4u)
            return 0;
        mlen = ((size_t)buf[1] << 16) | ((size_t)buf[2] << 8) | buf[3];
        {
            static int dbg = -1;
            if (dbg < 0) dbg = getenv("YGG_QUIC_DEBUG") != NULL;
            if (dbg)
                fprintf(stderr, "[qtls] consume level=%d blen=%u type=0x%02x mlen=%u\n",
                        level, (unsigned)*blen, buf[0], (unsigned)mlen);
        }
        if (mlen + 4u > QTLS_MAX_MSG) {
            qtls_set_error(t, "handshake message too large");
            return -1;
        }
        if (*blen < mlen + 4u) {
            static int dbg2 = -1;
            if (dbg2 < 0) dbg2 = getenv("YGG_QUIC_DEBUG") != NULL;
            if (dbg2)
                fprintf(stderr, "[qtls] need more: blen=%u need=%u\n",
                        (unsigned)*blen, (unsigned)(mlen + 4u));
            return 0;
        }
        type = buf[0];
        body = buf + 4;
        if (t->is_client) {
            if (level == YGG_QTLS_LEVEL_INITIAL) {
                if (type != HS_SERVER_HELLO) {
                    qtls_set_error(t, "expected ServerHello");
                    return -1;
                }
                rc = client_handle_server_hello(t, body, mlen);
            } else if (level == YGG_QTLS_LEVEL_HANDSHAKE) {
                switch (type) {
                case HS_ENCRYPTED_EXTENSIONS:
                    rc = client_handle_encrypted_extensions(t, body, mlen);
                    break;
                case HS_CERTIFICATE:
                    rc = client_handle_certificate(t, body, mlen);
                    break;
                case HS_CERTIFICATE_VERIFY:
                    rc = client_handle_certificate_verify(t, body, mlen);
                    break;
                case HS_FINISHED:
                    rc = client_handle_finished(t, body, mlen);
                    break;
                default:
                    qtls_set_error(t, "unexpected handshake message");
                    return -1;
                }
            } else {
                qtls_set_error(t, "crypto data at unexpected level");
                return -1;
            }
        } else {
            if (level == YGG_QTLS_LEVEL_INITIAL) {
                if (type != HS_CLIENT_HELLO) {
                    qtls_set_error(t, "expected ClientHello");
                    return -1;
                }
                rc = server_handle_client_hello(t, body, mlen);
            } else if (level == YGG_QTLS_LEVEL_HANDSHAKE) {
                if (type != HS_FINISHED) {
                    /* Certificate/CertificateRequest etc. are never sent
                     * by our client and never requested by us. */
                    qtls_set_error(t, "unexpected handshake message");
                    return -1;
                }
                rc = server_handle_finished(t, body, mlen);
            } else {
                qtls_set_error(t, "crypto data at unexpected level");
                return -1;
            }
        }
        if (rc != 0)
            return -1;
        /* consume the message */
        memmove(buf, buf + 4u + mlen, *blen - 4u - mlen);
        *blen -= 4u + mlen;
    }
}

/* ---- public API ---- */

ygg_qtls *ygg_qtls_client_new(const ygg_tls_config *cfg, const char *sni,
                              const uint8_t *tp, size_t tp_len)
{
    ygg_qtls *t;
    uint8_t msg[1400];
    size_t mlen;
    if (cfg == NULL || tp == NULL || tp_len > QTLS_MAX_TP)
        return NULL;
    t = (ygg_qtls *)calloc(1, sizeof *t);
    if (t == NULL)
        return NULL;
    t->cfg = cfg;
    t->is_client = 1;
    memcpy(t->our_tp, tp, tp_len);
    t->our_tp_len = tp_len;
    iw_random_bytes(t->client_random, 32);
    iw_random_bytes(t->session_id, 32);
    t->session_id_len = 32;
    iw_box_keypair(t->eph_pub, t->eph_priv);
    if (build_client_hello(t, sni, msg, &mlen) != 0) {
        free(t);
        return NULL;
    }
    qtls_transcript_add(t, msg, mlen);
    if (qtls_send_crypto(t, YGG_QTLS_LEVEL_INITIAL, msg, mlen) != 0) {
        ygg_qtls_free(t);
        return NULL;
    }
    return t;
}

ygg_qtls *ygg_qtls_server_new(const ygg_tls_config *cfg,
                              const uint8_t *tp, size_t tp_len)
{
    ygg_qtls *t;
    if (cfg == NULL || tp == NULL || tp_len > QTLS_MAX_TP)
        return NULL;
    t = (ygg_qtls *)calloc(1, sizeof *t);
    if (t == NULL)
        return NULL;
    t->cfg = cfg;
    t->is_client = 0;
    memcpy(t->our_tp, tp, tp_len);
    t->our_tp_len = tp_len;
    return t;
}

void ygg_qtls_free(ygg_qtls *t)
{
    size_t i;
    if (t == NULL)
        return;
    for (i = 0; i < QTLS_QUEUE; i++)
        free(t->queue[i].data);
    memset(t, 0, sizeof *t);
    free(t);
}

int ygg_qtls_recv(ygg_qtls *t, int level, const uint8_t *data, size_t len)
{
    uint8_t *buf;
    size_t *blen;
    if (t == NULL || t->dead || data == NULL)
        return -1;
    if (level == YGG_QTLS_LEVEL_INITIAL) {
        buf = t->in_init;
        blen = &t->in_init_len;
    } else if (level == YGG_QTLS_LEVEL_HANDSHAKE) {
        buf = t->in_hs;
        blen = &t->in_hs_len;
    } else {
        qtls_set_error(t, "crypto data at application level");
        return -1;
    }
    if (*blen + len > QTLS_MAX_MSG) {
        qtls_set_error(t, "handshake buffer overflow");
        return -1;
    }
    memcpy(buf + *blen, data, len);
    *blen += len;
    return qtls_consume_messages(t, level);
}

ygg_qtls_event_kind ygg_qtls_next_event(ygg_qtls *t, int *level,
                                        uint8_t **data, size_t *len,
                                        uint8_t secret_out[32], int *suite_out)
{
    qtls_event *ev;
    if (t == NULL || t->q_count == 0)
        return YGG_QTLS_EV_NONE;
    ev = &t->queue[t->q_head];
    if (level != NULL)
        *level = ev->level;
    if (data != NULL || len != NULL) {
        if (ev->len > sizeof t->ev_buf) {
            /* never happens: handshake messages fit QTLS_MAX_MSG */
            ev->len = sizeof t->ev_buf;
        }
        if (ev->len != 0)
            memcpy(t->ev_buf, ev->data, ev->len);
        if (data != NULL)
            *data = t->ev_buf;
        if (len != NULL)
            *len = ev->len;
    }
    if (secret_out != NULL)
        memcpy(secret_out, ev->secret, 32);
    if (suite_out != NULL)
        *suite_out = ev->suite;
    {
        ygg_qtls_event_kind kind = ev->kind;
        free(ev->data);
        ev->data = NULL; /* ygg_qtls_free must not free it again */
        ev->len = 0;
        t->q_head = (t->q_head + 1u) % QTLS_QUEUE;
        t->q_count--;
        return kind;
    }
}

int ygg_qtls_peer_tp(ygg_qtls *t, const uint8_t **tp, size_t *len)
{
    if (t == NULL || !t->have_peer_tp)
        return 0;
    if (tp != NULL)
        *tp = t->peer_tp;
    if (len != NULL)
        *len = t->peer_tp_len;
    return 1;
}

int ygg_qtls_done(ygg_qtls *t)
{
    if (t == NULL || t->dead)
        return 0;
    return t->is_client ? t->sent_client_fin : t->got_client_fin;
}

const char *ygg_qtls_error(ygg_qtls *t)
{
    if (t == NULL)
        return "no tls state";
    return t->error;
}

/* yggdrasil-c: minimal TLS 1.3 engine (RFC 8446) for tls:// and wss://
 * peering links. Matches what yggdrasil-go 0.5.16 speaks: TLS 1.3 only,
 * self-signed Ed25519 certificates, no chain verification (identity is
 * established by the link handshake that runs inside the tunnel).
 *
 * Cipher suites: TLS_AES_128_GCM_SHA256 (0x1301),
 * TLS_CHACHA20_POLY1305_SHA256 (0x1303). Group: x25519. */
#include "yggdrasil/tls13.h"
#include <errno.h>
#include "yggdrasil/tls13_crypto.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------------- constants ---------------- */

#define CS_AES128GCM 0x1301u
#define CS_CHACHA20  0x1303u
#define GRP_X25519   0x001du
#define SIG_ED25519  0x0807u

#define EXT_SERVER_NAME        0u
#define EXT_SUPPORTED_GROUPS   10u
#define EXT_SIG_ALGS           13u
#define EXT_SUPPORTED_VERSIONS 43u
#define EXT_KEY_SHARE          51u

#define HS_CLIENT_HELLO         1u
#define HS_SERVER_HELLO         2u
#define HS_NEW_SESSION_TICKET   4u
#define HS_ENCRYPTED_EXTENSIONS 8u
#define HS_CERTIFICATE         11u
#define HS_CERTIFICATE_VERIFY  15u
#define HS_FINISHED            20u
#define HS_KEY_UPDATE          24u

#define REC_CHANGE_CIPHER_SPEC 20u
#define REC_ALERT              21u
#define REC_HANDSHAKE          22u
#define REC_APP_DATA           23u

#define ALERT_CLOSE_NOTIFY 0u

/* SHA-256("HelloRetryRequest") — RFC 8446 §4.1.3 */
static const uint8_t hrr_random[32] = {
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c,
    0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb,
    0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c
};

#define REC_MAX_PLAIN 16384u
#define REC_MAX_ENC (REC_MAX_PLAIN + 256u)
#define HS_MAX 8192u

/* ---------------- small buffer writer (DER / handshake) ---------------- */

typedef struct wbuf {
    uint8_t *p;
    size_t len, cap;
    int err;
} wbuf;

static void w_put(wbuf *b, const uint8_t *data, size_t n)
{
    if (b->err || b->len + n > b->cap) {
        b->err = 1;
        return;
    }
    if (n != 0u)
        memcpy(b->p + b->len, data, n);
    b->len += n;
}

static void w_u8(wbuf *b, uint8_t v)
{
    w_put(b, &v, 1);
}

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

static size_t der_len_bytes(size_t n)
{
    size_t k = 1;
    while (n > 0xffu) {
        n >>= 8;
        k++;
    }
    return k;
}

static void w_der_len(wbuf *b, size_t n)
{
    if (n < 0x80u) {
        w_u8(b, (uint8_t)n);
        return;
    }
    {
        uint8_t tmp[6];
        size_t k = der_len_bytes(n), i;
        tmp[0] = (uint8_t)(0x80u | k);
        for (i = k; i >= 1u; i--) {
            tmp[i] = (uint8_t)n;
            n >>= 8;
        }
        w_put(b, tmp, k + 1u);
    }
}

static void w_der_tlv(wbuf *b, uint8_t tag, const uint8_t *data, size_t n)
{
    w_u8(b, tag);
    w_der_len(b, n);
    w_put(b, data, n);
}

/* ---------------- self-signed Ed25519 certificate ---------------- */

static const uint8_t oid_ed25519[3] = {0x2b, 0x65, 0x70};
static const uint8_t oid_cn[3] = {0x55, 0x04, 0x03};
static const uint8_t oid_key_usage[3] = {0x55, 0x1d, 0x0f};
static const uint8_t oid_ext_key_usage[3] = {0x55, 0x1d, 0x25};
static const uint8_t oid_basic_constraints[3] = {0x55, 0x1d, 0x13};
static const uint8_t oid_server_auth[8] = {0x2b, 0x06, 0x01, 0x05,
                                           0x05, 0x07, 0x03, 0x01};

static void der_alg_ed25519(wbuf *b)
{
    uint8_t buf[8];
    wbuf a = {buf, 0, sizeof buf, 0};
    w_der_tlv(&a, 0x06, oid_ed25519, sizeof oid_ed25519);
    w_der_tlv(b, 0x30, buf, a.len);
}

static void der_name(wbuf *b, const uint8_t pub[32])
{
    static const char hexd[] = "0123456789abcdef";
    uint8_t atv[80], atv_seq[88], set[96];
    wbuf a = {atv, 0, sizeof atv, 0};
    wbuf q = {atv_seq, 0, sizeof atv_seq, 0};
    wbuf s = {set, 0, sizeof set, 0};
    uint8_t cn[64];
    unsigned i;
    for (i = 0; i < 32u; i++) {
        cn[2u * i] = (uint8_t)hexd[pub[i] >> 4];
        cn[2u * i + 1] = (uint8_t)hexd[pub[i] & 15u];
    }
    w_der_tlv(&a, 0x06, oid_cn, sizeof oid_cn);
    w_der_tlv(&a, 0x0c, cn, 64);
    /* AttributeTypeAndValue ::= SEQUENCE { type, value } -- the inner
     * SEQUENCE is mandatory; without it x509 parsers reject the Name. */
    w_der_tlv(&q, 0x30, atv, a.len);
    w_der_tlv(&s, 0x31, atv_seq, q.len);
    w_der_tlv(b, 0x30, set, s.len);
}

static void der_validity(wbuf *b)
{
    uint8_t buf[64];
    wbuf v = {buf, 0, sizeof buf, 0};
    time_t now = time(NULL);
    struct tm *tmv;
    struct tm fallback;
    uint8_t nb[13];
    static const uint8_t na[15] = "99991231235959Z";
    memset(&fallback, 0, sizeof fallback);
    fallback.tm_year = 126;
    fallback.tm_mon = 0;
    fallback.tm_mday = 1;
    tmv = gmtime(&now);
    if (tmv == NULL)
        tmv = &fallback;
    nb[0] = (uint8_t)('0' + (tmv->tm_year / 10) % 10);
    nb[1] = (uint8_t)('0' + tmv->tm_year % 10);
    nb[2] = (uint8_t)('0' + (tmv->tm_mon + 1) / 10);
    nb[3] = (uint8_t)('0' + (tmv->tm_mon + 1) % 10);
    nb[4] = (uint8_t)('0' + tmv->tm_mday / 10);
    nb[5] = (uint8_t)('0' + tmv->tm_mday % 10);
    nb[6] = (uint8_t)('0' + tmv->tm_hour / 10);
    nb[7] = (uint8_t)('0' + tmv->tm_hour % 10);
    nb[8] = (uint8_t)('0' + tmv->tm_min / 10);
    nb[9] = (uint8_t)('0' + tmv->tm_min % 10);
    nb[10] = (uint8_t)('0' + tmv->tm_sec / 10);
    nb[11] = (uint8_t)('0' + tmv->tm_sec % 10);
    nb[12] = 'Z';
    w_der_tlv(&v, 0x17, nb, 13);
    w_der_tlv(&v, 0x18, na, 15);
    w_der_tlv(b, 0x30, buf, v.len);
}

static void der_spki(wbuf *b, const uint8_t pub[32])
{
    uint8_t buf[80], bit[35];
    wbuf s = {buf, 0, sizeof buf, 0};
    bit[0] = 0x00;
    memcpy(bit + 1, pub, 32);
    der_alg_ed25519(&s);
    w_der_tlv(&s, 0x03, bit, 33);
    w_der_tlv(b, 0x30, buf, s.len);
}

static void der_extension(wbuf *b, const uint8_t *oid, size_t oid_len,
                          int critical, const uint8_t *value, size_t value_len)
{
    uint8_t buf[128];
    wbuf e = {buf, 0, sizeof buf, 0};
    w_der_tlv(&e, 0x06, oid, oid_len);
    if (critical) {
        uint8_t one = 0xff;
        w_der_tlv(&e, 0x01, &one, 1);
    }
    w_der_tlv(&e, 0x04, value, value_len);
    w_der_tlv(b, 0x30, buf, e.len);
}

static void der_extensions(wbuf *b)
{
    uint8_t exts[256], wrap[256];
    wbuf e = {exts, 0, sizeof exts, 0};
    wbuf w = {wrap, 0, sizeof wrap, 0};
    uint8_t ku[4] = {0x03, 0x02, 0x05, 0xa0}; /* BIT STRING digitalSignature+keyEncipherment */
    uint8_t eku_oid[12], eku_inner[20];
    wbuf eo = {eku_oid, 0, sizeof eku_oid, 0};
    wbuf ei = {eku_inner, 0, sizeof eku_inner, 0};
    uint8_t bc_inner[2] = {0x30, 0x00};
    der_extension(&e, oid_key_usage, sizeof oid_key_usage, 1, ku, 4);
    /* extKeyUsage ::= SEQUENCE OF KeyPurposeId */
    w_der_tlv(&eo, 0x06, oid_server_auth, sizeof oid_server_auth);
    w_der_tlv(&ei, 0x30, eku_oid, eo.len);
    der_extension(&e, oid_ext_key_usage, sizeof oid_ext_key_usage, 0,
                  eku_inner, ei.len);
    der_extension(&e, oid_basic_constraints, sizeof oid_basic_constraints, 1,
                  bc_inner, 2);
    w_der_tlv(&w, 0x30, exts, e.len);
    w_der_tlv(b, 0xa3, wrap, w.len);
}

int ygg_tls_cert_build(const iw_privkey *key, uint8_t *der, size_t capacity,
                       size_t *length_out)
{
    uint8_t tbs_buf[512], tbs_full[512], out[1024], sig_body[65],
        sig_tlv[80];
    wbuf t = {tbs_buf, 0, sizeof tbs_buf, 0};
    wbuf f = {tbs_full, 0, sizeof tbs_full, 0};
    wbuf o = {out, 0, sizeof out, 0};
    wbuf st = {sig_tlv, 0, sizeof sig_tlv, 0};
    const uint8_t *pub;
    iw_privkey k;
    iw_signature signature;
    if (key == NULL || der == NULL || length_out == NULL)
        return -1;
    k = *key;
    pub = k.b + 32;
    /* TBSCertificate content */
    w_u8(&t, 0xa0); w_u8(&t, 0x03); w_u8(&t, 0x02); w_u8(&t, 0x01); w_u8(&t, 0x02);
    w_u8(&t, 0x02); w_u8(&t, 0x01); w_u8(&t, 0x01);
    der_alg_ed25519(&t);
    der_name(&t, pub);
    der_validity(&t);
    der_name(&t, pub);
    der_spki(&t, pub);
    der_extensions(&t);
    if (t.err)
        return -1;
    w_der_tlv(&f, 0x30, tbs_buf, t.len); /* full TBSCertificate */
    if (f.err)
        return -1;
    iw_crypto_sign(&k, f.p, f.len, &signature);
    /* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature } */
    w_u8(&o, 0x30);
    w_der_len(&o, f.len + 7u + 67u);
    w_put(&o, f.p, f.len);
    der_alg_ed25519(&o);
    sig_body[0] = 0x00;
    memcpy(sig_body + 1, signature.b, 64);
    w_der_tlv(&st, 0x03, sig_body, 65);
    w_put(&o, st.p, st.len);
    if (o.err || o.len > capacity)
        return -1;
    memcpy(der, o.p, o.len);
    *length_out = o.len;
    return 0;
}

/* ---------------- minimal DER walking (peer SPKI) ---------------- */

typedef struct der_iter {
    const uint8_t *p, *end;
} der_iter;

static int der_read_len(const uint8_t *p, size_t avail, size_t *len_out,
                        size_t *used_out)
{
    size_t n, i;
    if (avail < 1u)
        return -1;
    if (p[0] < 0x80u) {
        *len_out = p[0];
        *used_out = 1;
        return 0;
    }
    n = p[0] & 0x7fu;
    if (n == 0u || n > 4u || avail < 1u + n)
        return -1;
    *len_out = 0;
    for (i = 0; i < n; i++)
        *len_out = (*len_out << 8) | p[1 + i];
    *used_out = 1 + n;
    return 0;
}

static int der_iter_next(der_iter *it, uint8_t *tag_out, const uint8_t **content,
                         size_t *clen)
{
    size_t len, lused;
    if (it->p >= it->end)
        return -1;
    *tag_out = *it->p;
    if (der_read_len(it->p + 1, (size_t)(it->end - it->p - 1), &len, &lused) != 0)
        return -1;
    if ((size_t)(it->end - it->p) < 1u + lused + len)
        return -1;
    *content = it->p + 1 + lused;
    *clen = len;
    it->p = *content + len;
    return 0;
}

static int extract_spki_pub(const uint8_t *der, size_t der_len, uint8_t pub[32])
{
    der_iter outer, tbs, spki;
    uint8_t tag;
    const uint8_t *c;
    size_t cl;
    int i;
    outer.p = der;
    outer.end = der + der_len;
    if (der_iter_next(&outer, &tag, &c, &cl) != 0 || tag != 0x30)
        return -1;
    tbs.p = c;
    tbs.end = c + cl;
    if (der_iter_next(&tbs, &tag, &c, &cl) != 0 || tag != 0x30)
        return -1;
    tbs.p = c;
    tbs.end = c + cl;
    /* children: [0], INTEGER, SEQ(algid), SEQ(name), SEQ(validity),
     * SEQ(name), SEQ(spki), optional [3] */
    for (i = 0; i < 6; i++) {
        if (der_iter_next(&tbs, &tag, &c, &cl) != 0)
            return -1;
    }
    if (der_iter_next(&tbs, &tag, &c, &cl) != 0 || tag != 0x30)
        return -1;
    spki.p = c;
    spki.end = c + cl;
    if (der_iter_next(&spki, &tag, &c, &cl) != 0 || tag != 0x30)
        return -1;
    if (der_iter_next(&spki, &tag, &c, &cl) != 0 || tag != 0x03)
        return -1;
    if (cl != 33u || c[0] != 0x00)
        return -1;
    memcpy(pub, c + 1, 32);
    return 0;
}

/* Public wrapper (quic_tls.c reuses the SPKI walker for the quic://
 * transport's CertificateVerify check). */
int ygg_tls_cert_spki_pub(const uint8_t *der, size_t der_len, uint8_t pub[32])
{
    return extract_spki_pub(der, der_len, pub);
}


/* ---------------- key schedule ---------------- */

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
    /* RFC 8446 HkdfLabel: opaque label<7..255> carries a one-byte
     * length prefix. A two-byte prefix here derives non-standard keys
     * and breaks interop with every other TLS 1.3 stack. */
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

static void derive_key_iv(const uint8_t *secret, int suite, uint8_t key[32],
                          uint8_t iv[12])
{
    size_t key_len = (suite == 1) ? 32u : 16u;
    hkdf_expand_label(key, key_len, secret, "key", NULL, 0);
    hkdf_expand_label(iv, 12, secret, "iv", NULL, 0);
}

static void compute_finished(const uint8_t *secret, const uint8_t *th,
                             uint8_t verify_data[32])
{
    uint8_t fk[32];
    hkdf_expand_label(fk, 32, secret, "finished", NULL, 0);
    ygg_tls_hmac_sha256(verify_data, fk, 32, th, 32);
}

/* ---------------- engine state ---------------- */

typedef struct tls_keys {
    int active;
    int suite;
    uint8_t key[32];
    uint8_t iv[12];
    uint64_t seq;
} tls_keys;

struct ygg_tls_config {
    iw_privkey key;
    uint8_t cert_der[768];
    size_t cert_len;
};

void ygg_tls_config_cert(const ygg_tls_config *cfg, const uint8_t **der,
                         size_t *len)
{
    if (der != NULL)
        *der = cfg->cert_der;
    if (len != NULL)
        *len = cfg->cert_len;
}

void ygg_tls_config_key(const ygg_tls_config *cfg, iw_privkey *out)
{
    if (out != NULL)
        *out = cfg->key;
}

struct ygg_tls {
    iw_conn conn;
    iw_conn *raw;
    const ygg_tls_config *cfg;
    int is_client;
    int established;
    int dead;
    int peer_closed;
    int rec_fail;             /* last record-layer failure (YGG_TLS_FAIL_*) */
    int rec_errno;
    int rec_alert;
    unsigned rec_len;

    uint8_t hs_bytes[HS_MAX];
    size_t hs_len;
    uint8_t hrr_hash[32];
    int have_hrr;

    uint8_t eph_priv[32];
    uint8_t eph_pub[32];
    uint8_t client_random[32];
    uint8_t server_random[32];
    uint8_t session_id[32];
    size_t session_id_len;
    int suite;

    uint8_t c_hs[32], s_hs[32], c_ap[32], s_ap[32];
    uint8_t read_secret[32], write_secret[32];

    tls_keys rkeys, wkeys;

    uint8_t rec_body[REC_MAX_ENC + 8];
    uint8_t hs_in[HS_MAX];
    size_t hs_in_len;
    uint8_t hs_msg[HS_MAX]; /* stable copy of the message returned by hs_recv */
    uint8_t plain[REC_MAX_PLAIN];
    size_t plain_len, plain_off;

    iw_mutex *wlock;
};

/* ---------------- transcript ---------------- */

static void transcript_add(ygg_tls *t, const uint8_t *msg, size_t len)
{
    if (t->hs_len + len > HS_MAX) {
        t->dead = 1;
        return;
    }
    memcpy(t->hs_bytes + t->hs_len, msg, len);
    t->hs_len += len;
}

static void transcript_hash(const ygg_tls *t, uint8_t out[32])
{
    if (t->have_hrr) {
        ygg_tls_sha256_ctx c;
        static const uint8_t hdr[4] = {0xfe, 0x00, 0x00, 0x20};
        ygg_tls_sha256_init(&c);
        ygg_tls_sha256_update(&c, hdr, 4);
        ygg_tls_sha256_update(&c, t->hrr_hash, 32);
        ygg_tls_sha256_update(&c, t->hs_bytes, t->hs_len);
        ygg_tls_sha256_final(&c, out);
    } else {
        ygg_tls_sha256(out, t->hs_bytes, t->hs_len);
    }
}

static void transcript_snapshot_hrr(ygg_tls *t)
{
    transcript_hash(t, t->hrr_hash);
    t->have_hrr = 1;
    t->hs_len = 0;
}

/* ---------------- record layer ---------------- */

static int raw_read_full(ygg_tls *t, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = t->raw->ops->read(t->raw, buf + got, n - got);
        if (r == 0) {
            t->rec_fail = got == 0 ? YGG_TLS_FAIL_EOF
                                   : YGG_TLS_FAIL_UNEXPECTED_EOF;
            return (got == 0) ? 0 : -1;
        }
        if (r < 0) {
            t->rec_fail = YGG_TLS_FAIL_ERR;
            t->rec_errno = errno;
            return -1;
        }
        got += (size_t)r;
    }
    return 1;
}

static int raw_write_full(ygg_tls *t, const uint8_t *buf, size_t n)
{
    size_t put = 0;
    while (put < n) {
        int w = t->raw->ops->write(t->raw, buf + put, n - put);
        if (w <= 0)
            return -1;
        put += (size_t)w;
    }
    return 0;
}

static void nonce_from_seq(uint8_t nonce[12], const uint8_t iv[12],
                           uint64_t seq)
{
    unsigned i;
    memcpy(nonce, iv, 12);
    for (i = 0; i < 8u; i++)
        nonce[11 - i] ^= (uint8_t)(seq >> (8u * i));
}

static int write_record(ygg_tls *t, uint8_t type, const uint8_t *data,
                        size_t len)
{
    uint8_t hdr[5];
    uint8_t *body;
    size_t body_len;
    int rc;
    if (t->dead)
        return -1;
    if (t->wkeys.active) {
        size_t inner_len = len + 1u;
        uint8_t nonce[12];
        body = (uint8_t *)malloc(inner_len + 16u);
        if (body == NULL)
            return -1;
        memcpy(body, data, len);
        body[len] = type;
        hdr[0] = REC_APP_DATA;
        hdr[1] = 0x03;
        hdr[2] = 0x03;
        hdr[3] = (uint8_t)((inner_len + 16u) >> 8);
        hdr[4] = (uint8_t)(inner_len + 16u);
        nonce_from_seq(nonce, t->wkeys.iv, t->wkeys.seq);
        if (t->wkeys.suite == 1) {
            if (ygg_tls_chacha20poly1305_encrypt(body, t->wkeys.key, nonce, hdr,
                                                 5, body, inner_len) != 0) {
                free(body);
                return -1;
            }
        } else {
            if (ygg_tls_aes128gcm_encrypt(body, t->wkeys.key, nonce, hdr, 5,
                                          body, inner_len) != 0) {
                free(body);
                return -1;
            }
        }
        t->wkeys.seq++;
        body_len = inner_len + 16u;
    } else {
        body = (uint8_t *)malloc(len ? len : 1u);
        if (body == NULL)
            return -1;
        memcpy(body, data, len);
        hdr[0] = type;
        hdr[1] = 0x03;
        hdr[2] = 0x03;
        hdr[3] = (uint8_t)(len >> 8);
        hdr[4] = (uint8_t)len;
        body_len = len;
    }
    iw_mutex_lock(t->wlock);
    {
        /* One write for the whole record, like crypto/tls: separate
         * header/body writes change failure timing against a peer
         * that resets after the first bytes (F-32 probes). */
        uint8_t *frame = (uint8_t *)malloc(5u + body_len);
        if (frame == NULL) {
            rc = -1;
            t->rec_fail = YGG_TLS_FAIL_ERR_WRITE;
            t->rec_errno = ENOMEM;
        } else {
            memcpy(frame, hdr, 5);
            if (body_len != 0u)
                memcpy(frame + 5, body, body_len);
            rc = raw_write_full(t, frame, 5u + body_len);
            free(frame);
            if (rc != 0) {
                t->rec_fail = YGG_TLS_FAIL_ERR_WRITE;
                t->rec_errno = errno;
            }
        }
    }
    iw_mutex_unlock(t->wlock);
    free(body);
    return rc;
}

static void send_alert(ygg_tls *t, uint8_t level, uint8_t desc)
{
    uint8_t a[2];
    if (t->dead)
        return;
    a[0] = level;
    a[1] = desc;
    (void)write_record(t, REC_ALERT, a, 2);
    t->dead = 1;
}

/* Reads one record; 1 ok, 0 clean EOF, -1 error. data/len point into
 * t->rec_body (decrypted in place). */
static int read_record(ygg_tls *t, uint8_t *type, uint8_t **data, size_t *len)
{
    uint8_t hdr[5];
    size_t rlen;
    int r = raw_read_full(t, hdr, 5);
    if (r <= 0)
        return r;
    rlen = ((size_t)hdr[3] << 8) | hdr[4];
    if (hdr[0] < 20u || hdr[0] > 23u || hdr[1] != 0x03u) {
        t->rec_fail = YGG_TLS_FAIL_GARBAGE;
        return -1;
    }
    if (rlen > REC_MAX_ENC + 8u) {
        t->rec_fail = YGG_TLS_FAIL_OVERSIZE;
        t->rec_len = (unsigned)rlen;
        return -1;
    }
    r = raw_read_full(t, t->rec_body, rlen);
    if (r <= 0)
        return -1;
    if (hdr[0] == REC_CHANGE_CIPHER_SPEC) {
        /* RFC 8446 5.1: middlebox-compat dummy CCS. Never protected and
         * never sequenced; the handshake layer ignores it. */
        *type = REC_CHANGE_CIPHER_SPEC;
        *data = t->rec_body;
        *len = rlen;
        return 1;
    }
    if (t->rkeys.active && hdr[0] == REC_APP_DATA) {
        uint8_t nonce[12];
        size_t inner;
        if (rlen < 16u)
            return -1;
        inner = rlen - 16u;
        nonce_from_seq(nonce, t->rkeys.iv, t->rkeys.seq);
        if (t->rkeys.suite == 1) {
            if (ygg_tls_chacha20poly1305_decrypt(t->rec_body, t->rkeys.key,
                                                 nonce, hdr, 5, t->rec_body,
                                                 rlen) != 0)
                return -1;
        } else {
            if (ygg_tls_aes128gcm_decrypt(t->rec_body, t->rkeys.key, nonce, hdr,
                                          5, t->rec_body, rlen) != 0)
                return -1;
        }
        t->rkeys.seq++;
        while (inner > 0u && t->rec_body[inner - 1] == 0u)
            inner--;
        if (inner == 0u)
            return -1;
        *type = t->rec_body[inner - 1];
        *data = t->rec_body;
        *len = inner - 1u;
    } else {
        *type = hdr[0];
        *data = t->rec_body;
        *len = rlen;
    }
    return 1;
}

/* ---------------- handshake message io ---------------- */

static int hs_send(ygg_tls *t, uint8_t type, const uint8_t *payload, size_t len)
{
    uint8_t hdr[4];
    int rc;
    if (len > 0xffffffu || t->hs_len + 4u + len > HS_MAX)
        return -1;
    hdr[0] = type;
    hdr[1] = (uint8_t)(len >> 16);
    hdr[2] = (uint8_t)(len >> 8);
    hdr[3] = (uint8_t)len;
    transcript_add(t, hdr, 4);
    transcript_add(t, payload, len);
    /* send header + payload as one record */
    {
        uint8_t *msg = (uint8_t *)malloc(4u + len);
        if (msg == NULL)
            return -1;
        memcpy(msg, hdr, 4);
        if (len != 0)
            memcpy(msg + 4, payload, len);
        rc = write_record(t, REC_HANDSHAKE, msg, 4u + len);
        free(msg);
    }
    return rc;
}

/* Reads until one complete handshake message is buffered. Returns 1 ok,
 * 0 EOF, -1 error. *payload points into t->hs_in (valid until next call). */
static int hs_recv(ygg_tls *t, uint8_t *type, uint8_t **payload, size_t *len)
{
    for (;;) {
        uint8_t *data;
        size_t dlen, mlen;
        uint8_t rtype;
        if (t->hs_in_len >= 4u) {
            mlen = ((size_t)t->hs_in[1] << 16) | ((size_t)t->hs_in[2] << 8) |
                   t->hs_in[3];
            if (mlen + 4u > HS_MAX)
                return -1;
            if (t->hs_in_len >= mlen + 4u) {
                memcpy(t->hs_msg, t->hs_in, 4u + mlen);
                *type = t->hs_msg[0];
                *payload = t->hs_msg + 4;
                *len = mlen;
                memmove(t->hs_in, t->hs_in + 4u + mlen,
                        t->hs_in_len - 4u - mlen);
                t->hs_in_len -= 4u + mlen;
                return 1;
            }
        }
        {
            int r = read_record(t, &rtype, &data, &dlen);
            if (r <= 0)
                return r;
            if (rtype == REC_CHANGE_CIPHER_SPEC)
                continue;
            if (rtype == REC_ALERT) {
                if (dlen >= 2u && data[1] == ALERT_CLOSE_NOTIFY) {
                    t->peer_closed = 1;
                    t->rec_fail = YGG_TLS_FAIL_EOF;
                    return 0;
                }
                t->dead = 1;
                t->rec_fail = YGG_TLS_FAIL_ALERT;
                t->rec_alert = dlen >= 2u ? data[1] : 80;
                return -1;
            }
            if (rtype != REC_HANDSHAKE) {
                t->dead = 1;
                return -1;
            }
            if (t->hs_in_len + dlen > HS_MAX)
                return -1;
            memcpy(t->hs_in + t->hs_in_len, data, dlen);
            t->hs_in_len += dlen;
        }
    }
}

/* ---------------- message builders ---------------- */

static void ext_put(wbuf *b, uint16_t id, const uint8_t *data, size_t len)
{
    w_u16(b, id);
    w_u16(b, (uint16_t)len);
    w_put(b, data, len);
}

static int build_client_hello(ygg_tls *t, const char *sni, uint8_t *out,
                              size_t *out_len)
{
    uint8_t body[1024], exts[768];
    wbuf b = {body, 0, sizeof body, 0};
    wbuf e = {exts, 0, sizeof exts, 0};
    w_u8(&b, 0x03);
    w_u8(&b, 0x03);
    w_put(&b, t->client_random, 32);
    w_u8(&b, (uint8_t)t->session_id_len);
    w_put(&b, t->session_id, t->session_id_len);
    w_u16(&b, 4);
    w_u16(&b, CS_AES128GCM);
    w_u16(&b, CS_CHACHA20);
    w_u8(&b, 0x01);
    w_u8(&b, 0x00);
    if (sni != NULL && sni[0] != 0) {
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

static int build_server_hello(ygg_tls *t, int is_hrr, uint8_t *out,
                              size_t *out_len)
{
    uint8_t body[512], exts[256];
    wbuf b = {body, 0, sizeof body, 0};
    wbuf e = {exts, 0, sizeof exts, 0};
    w_u8(&b, 0x03);
    w_u8(&b, 0x03);
    if (is_hrr)
        w_put(&b, hrr_random, 32);
    else
        w_put(&b, t->server_random, 32);
    w_u8(&b, (uint8_t)t->session_id_len);
    w_put(&b, t->session_id, t->session_id_len);
    w_u16(&b, t->suite == 1 ? CS_CHACHA20 : CS_AES128GCM);
    w_u8(&b, 0x00);
    {
        uint8_t v[2] = {0x03, 0x04};
        ext_put(&e, EXT_SUPPORTED_VERSIONS, v, 2);
    }
    if (is_hrr) {
        uint8_t v[2] = {(uint8_t)(GRP_X25519 >> 8), (uint8_t)GRP_X25519};
        ext_put(&e, EXT_KEY_SHARE, v, 2);
    } else {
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

static int build_certificate_msg(ygg_tls *t, uint8_t *out, size_t *out_len)
{
    size_t cert_len = t->cfg->cert_len;
    size_t body_len = 1u + 3u + 3u + cert_len + 2u;
    wbuf b = {out, 0, 1024, 0};
    if (body_len + 4u > 1024u)
        return -1;
    w_u8(&b, HS_CERTIFICATE);
    w_u24(&b, (uint32_t)body_len);
    w_u8(&b, 0x00);                 /* certificate_request_context */
    w_u24(&b, (uint32_t)(cert_len + 5u)); /* certificate_list */
    w_u24(&b, (uint32_t)cert_len);  /* entry: cert_data */
    w_put(&b, t->cfg->cert_der, cert_len);
    w_u16(&b, 0x00);                /* entry extensions */
    if (b.err)
        return -1;
    *out_len = b.len;
    return 0;
}

static int build_certificate_verify_msg(ygg_tls *t, uint8_t *out,
                                        size_t *out_len)
{
    uint8_t signed_msg[64 + 40 + 32];
    uint8_t th[32];
    iw_signature sig;
    iw_privkey k = t->cfg->key;
    size_t off;
    memset(signed_msg, 0x20, 64);
    off = 64;
    memcpy(signed_msg + off, "TLS 1.3, server CertificateVerify", 33);
    off += 33;
    signed_msg[off++] = 0x00;
    transcript_hash(t, th);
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
    if (extract_spki_pub(cert_der, cert_len, pub) != 0)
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

/* ---------------- key derivation ---------------- */

static void keys_from_secret(ygg_tls *t, tls_keys *k, const uint8_t *secret)
{
    k->active = 1;
    k->suite = t->suite;
    k->seq = 0;
    derive_key_iv(secret, t->suite, k->key, k->iv);
}

static int ecdhe_shared(ygg_tls *t, const uint8_t peer_pub[32],
                        uint8_t shared[32])
{
    uint8_t priv[32];
    unsigned i, acc = 0;
    memcpy(priv, t->eph_priv, 32);
    if (iw_box_scalarmult(shared, peer_pub, priv) != 0)
        return -1;
    for (i = 0; i < 32u; i++)
        acc |= shared[i];
    return acc == 0u ? -1 : 0; /* reject all-zero shared secret */
}

static void setup_hs_keys(ygg_tls *t, const uint8_t *ecdhe)
{
    uint8_t early[32], derived[32], hs[32], th[32], empty_hash[32];
    static const uint8_t zz[32] = {0};
    ygg_tls_sha256(empty_hash, NULL, 0);
    ygg_tls_hkdf_extract(early, zz, 32, zz, 32);
    derive_secret(derived, early, "derived", empty_hash);
    ygg_tls_hkdf_extract(hs, derived, 32, ecdhe, 32);
    transcript_hash(t, th);
    derive_secret(t->c_hs, hs, "c hs traffic", th);
    derive_secret(t->s_hs, hs, "s hs traffic", th);
    if (t->is_client) {
        keys_from_secret(t, &t->wkeys, t->c_hs);
        keys_from_secret(t, &t->rkeys, t->s_hs);
    } else {
        keys_from_secret(t, &t->wkeys, t->s_hs);
        keys_from_secret(t, &t->rkeys, t->c_hs);
    }
}

static void setup_app_keys(ygg_tls *t, const uint8_t *ecdhe)
{
    uint8_t early[32], derived[32], hs[32], derived2[32], master[32];
    uint8_t th[32], empty_hash[32];
    static const uint8_t zz[32] = {0};
    ygg_tls_sha256(empty_hash, NULL, 0);
    ygg_tls_hkdf_extract(early, zz, 32, zz, 32);
    derive_secret(derived, early, "derived", empty_hash);
    ygg_tls_hkdf_extract(hs, derived, 32, ecdhe, 32);
    derive_secret(derived2, hs, "derived", empty_hash);
    ygg_tls_hkdf_extract(master, derived2, 32, zz, 32);
    transcript_hash(t, th); /* through server Finished */
    derive_secret(t->c_ap, master, "c ap traffic", th);
    derive_secret(t->s_ap, master, "s ap traffic", th);
    if (t->is_client) {
        memcpy(t->write_secret, t->c_ap, 32);
        memcpy(t->read_secret, t->s_ap, 32);
    } else {
        memcpy(t->write_secret, t->s_ap, 32);
        memcpy(t->read_secret, t->c_ap, 32);
    }
}

/* ---------------- handshake parsing helpers ---------------- */

static int p_u8(const uint8_t **p, const uint8_t *end, uint8_t *v)
{
    if (*p >= end)
        return -1;
    *v = *(*p)++;
    return 0;
}

static int p_u16(const uint8_t **p, const uint8_t *end, uint16_t *v)
{
    if (end - *p < 2)
        return -1;
    *v = (uint16_t)((*p)[0] << 8 | (*p)[1]);
    *p += 2;
    return 0;
}

static int p_bytes(const uint8_t **p, const uint8_t *end, const uint8_t **out,
                   size_t n)
{
    if ((size_t)(end - *p) < n)
        return -1;
    *out = *p;
    *p += n;
    return 0;
}

static int parse_server_hello(ygg_tls *t, const uint8_t *body, size_t len,
                              int *is_hrr, uint8_t peer_pub[32],
                              int *have_peer_key)
{
    const uint8_t *p = body, *end = body + len, *tmp;
    uint8_t v, sid_len;
    uint16_t suite, ext_total;
    *is_hrr = 0;
    *have_peer_key = 0;
    if (p_u8(&p, end, &v) != 0 || v != 0x03)
        return -1;
    if (p_u8(&p, end, &v) != 0 || v != 0x03)
        return -1;
    if (p_bytes(&p, end, &tmp, 32) != 0)
        return -1;
    if (memcmp(tmp, hrr_random, 32) == 0)
        *is_hrr = 1;
    else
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
            uint16_t g;
            if (p_u16(&q, qe, &g) != 0 || g != GRP_X25519)
                return -1;
            if (!*is_hrr) {
                uint16_t kl;
                if (p_u16(&q, qe, &kl) != 0 || kl != 32u)
                    return -1;
                if (p_bytes(&q, qe, &tmp, 32) != 0)
                    return -1;
                memcpy(peer_pub, tmp, 32);
                *have_peer_key = 1;
            }
            break;
        }
        default:
            break;
        }
    }
    return (*is_hrr || *have_peer_key) ? 0 : -1;
}

static int parse_client_hello(ygg_tls *t, const uint8_t *body, size_t len,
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
        if (found < 0)
            return -1;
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
            for (; q + 1 < qe; q += 2) {
                if (q[0] == 0x03 && q[1] == 0x04)
                    have_versions = 1;
            }
            break;
        }
        case EXT_SIG_ALGS: {
            uint16_t sl;
            const uint8_t *q = c, *qe = c + l;
            if (p_u16(&q, qe, &sl) != 0)
                return -1;
            for (; q + 1 < qe && (size_t)(qe - q) >= 2u; q += 2) {
                if (q[0] == 0x08 && q[1] == 0x07)
                    have_sigalg = 1;
            }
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
        default:
            break;
        }
    }
    if (!have_versions || !have_sigalg)
        return -1;
    return 0;
}

/* ---------------- handshake flows ---------------- */

static int hs_client(ygg_tls *t, const char *sni)
{
    uint8_t msg[1200];
    size_t mlen;
    uint8_t peer_pub[32], shared[32];
    int have_peer_key = 0;
    int got_hrr = 0;
    uint8_t type, *payload;
    size_t plen;
    uint8_t peer_cert[768];
    size_t peer_cert_len = 0;
    int got_cert = 0, got_cv = 0, got_fin = 0;
    uint8_t vd[32], th[32];

    iw_random_bytes(t->client_random, 32);
    iw_random_bytes(t->session_id, 32);
    t->session_id_len = 32;
    iw_box_keypair(t->eph_pub, t->eph_priv);

    if (build_client_hello(t, sni, msg, &mlen) != 0)
        return -1;
    transcript_add(t, msg, mlen);
    if (write_record(t, REC_HANDSHAKE, msg, mlen) != 0)
        return -1;

    /* ServerHello (possibly after HelloRetryRequest) */
    for (;;) {
        if (hs_recv(t, &type, &payload, &plen) <= 0)
            return -1;
        if (type != HS_SERVER_HELLO)
            return -1;
        {
            int is_hrr = 0;
            if (parse_server_hello(t, payload, plen, &is_hrr, peer_pub,
                                   &have_peer_key) != 0)
                return -1;
            if (is_hrr) {
                if (got_hrr)
                    return -1;
                got_hrr = 1;
                /* RFC 8446 4.4.1: snapshot first (hashes ClientHello1
                 * alone), then the HRR starts the new stream. */
                transcript_snapshot_hrr(t);
                transcript_add(t, payload - 4, plen + 4);
                iw_box_keypair(t->eph_pub, t->eph_priv);
                if (build_client_hello(t, sni, msg, &mlen) != 0)
                    return -1;
                transcript_add(t, msg, mlen);
                if (write_record(t, REC_HANDSHAKE, msg, mlen) != 0)
                    return -1;
                continue;
            }
            transcript_add(t, payload - 4, plen + 4);
            if (!have_peer_key)
                return -1;
            if (ecdhe_shared(t, peer_pub, shared) != 0)
                return -1;
            setup_hs_keys(t, shared);
            break;
        }
    }

    /* server flight */
    while (!got_fin) {
        if (hs_recv(t, &type, &payload, &plen) <= 0)
            return -1;
        if (type == HS_ENCRYPTED_EXTENSIONS) {
            transcript_add(t, payload - 4, plen + 4);
        } else if (type == HS_CERTIFICATE) {
            const uint8_t *p = payload, *end = payload + plen;
            uint8_t ctx;
            uint8_t b1, b2, b3;
            size_t list_len;
            if (p_u8(&p, end, &ctx) != 0)
                return -1;
            if (p_u8(&p, end, &b1) != 0 || p_u8(&p, end, &b2) != 0 ||
                p_u8(&p, end, &b3) != 0)
                return -1;
            list_len = ((size_t)b1 << 16) | ((size_t)b2 << 8) | b3;
            if ((size_t)(end - p) < list_len || list_len < 3u)
                return -1;
            {
                const uint8_t *lp = p, *lend = p + list_len;
                uint8_t c1, c2, c3;
                size_t cl;
                if (p_u8(&lp, lend, &c1) != 0 || p_u8(&lp, lend, &c2) != 0 ||
                    p_u8(&lp, lend, &c3) != 0)
                    return -1;
                cl = ((size_t)c1 << 16) | ((size_t)c2 << 8) | c3;
                if (cl > sizeof peer_cert || (size_t)(lend - lp) < cl + 2u)
                    return -1;
                memcpy(peer_cert, lp, cl);
                peer_cert_len = cl;
                got_cert = 1;
            }
            transcript_add(t, payload - 4, plen + 4);
        } else if (type == HS_CERTIFICATE_VERIFY) {
            const uint8_t *p = payload, *end = payload + plen;
            uint16_t scheme, sl;
            const uint8_t *sig;
            if (!got_cert)
                return -1;
            if (p_u16(&p, end, &scheme) != 0 || scheme != SIG_ED25519)
                return -1;
            if (p_u16(&p, end, &sl) != 0 || p_bytes(&p, end, &sig, sl) != 0)
                return -1;
            transcript_hash(t, th);
            if (verify_certificate_verify(peer_cert, peer_cert_len, sig, sl,
                                          th) != 0)
                return -1;
            got_cv = 1;
            transcript_add(t, payload - 4, plen + 4);
        } else if (type == HS_FINISHED) {
            if (!got_cv || plen != 32u)
                return -1;
            transcript_hash(t, th); /* through CV */
            compute_finished(t->s_hs, th, vd);
            if (memcmp(vd, payload, 32) != 0)
                return -1;
            transcript_add(t, payload - 4, plen + 4);
            got_fin = 1;
        } else {
            return -1;
        }
    }

    /* transcript now runs through the server Finished */
    setup_app_keys(t, shared);

    /* client Finished (still under c_hs write keys) */
    transcript_hash(t, th);
    compute_finished(t->c_hs, th, vd);
    build_finished_msg(msg, vd);
    if (hs_send(t, HS_FINISHED, msg + 4, 32) != 0)
        return -1;

    /* switch to application traffic keys */
    keys_from_secret(t, &t->wkeys, t->write_secret);
    keys_from_secret(t, &t->rkeys, t->read_secret);
    t->established = 1;
    return 0;
}

static int hs_server(ygg_tls *t)
{
    uint8_t msg[1200];
    size_t mlen;
    uint8_t peer_pub[32], shared[32];
    int have_peer_key = 0;
    int got_hrr = 0;
    uint8_t type, *payload;
    size_t plen;
    uint8_t vd[32], th[32];

    /* first ClientHello */
    for (;;) {
        if (hs_recv(t, &type, &payload, &plen) <= 0)
            return -1;
        if (type != HS_CLIENT_HELLO)
            return -1;
        if (parse_client_hello(t, payload, plen, peer_pub, &have_peer_key) != 0)
            return -1;
        transcript_add(t, payload - 4, plen + 4);
        if (have_peer_key)
            break;
        if (got_hrr)
            return -1;
        got_hrr = 1;
        /* send HelloRetryRequest */
        if (build_server_hello(t, 1, msg, &mlen) != 0)
            return -1;
        /* RFC 8446 4.4.1: snapshot hashes ClientHello1 alone, then
         * the HRR starts the new transcript stream. (Adding the HRR
         * first corrupts both the message_hash and the stream; C-to-C
         * never noticed because no HRR occurs there, but Go/OpenSSL
         * clients offering an ML-KEM share first always trigger HRR
         * and failed with "bad record MAC".) */
        transcript_snapshot_hrr(t);
        transcript_add(t, msg, mlen);
        if (write_record(t, REC_HANDSHAKE, msg, mlen) != 0)
            return -1;
        iw_box_keypair(t->eph_pub, t->eph_priv);
    }

    iw_random_bytes(t->server_random, 32);
    iw_box_keypair(t->eph_pub, t->eph_priv);
    if (build_server_hello(t, 0, msg, &mlen) != 0)
        return -1;
    transcript_add(t, msg, mlen);
    if (write_record(t, REC_HANDSHAKE, msg, mlen) != 0)
        return -1;

    if (ecdhe_shared(t, peer_pub, shared) != 0)
        return -1;
    setup_hs_keys(t, shared);

    /* EncryptedExtensions */
    {
        uint8_t ee[8] = {HS_ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00,
                         0x00, 0x00, 0x00};
        if (hs_send(t, HS_ENCRYPTED_EXTENSIONS, ee + 4, 2) != 0)
            return -1;
    }
    /* Certificate */
    if (build_certificate_msg(t, msg, &mlen) != 0)
        return -1;
    if (hs_send(t, HS_CERTIFICATE, msg + 4, mlen - 4) != 0)
        return -1;
    /* CertificateVerify */
    if (build_certificate_verify_msg(t, msg, &mlen) != 0)
        return -1;
    if (hs_send(t, HS_CERTIFICATE_VERIFY, msg + 4, mlen - 4) != 0)
        return -1;
    /* Finished */
    transcript_hash(t, th);
    compute_finished(t->s_hs, th, vd);
    build_finished_msg(msg, vd);
    if (hs_send(t, HS_FINISHED, msg + 4, 32) != 0)
        return -1;

    /* app keys: transcript through server Finished; 0.5-RTT write allowed */
    setup_app_keys(t, shared);
    keys_from_secret(t, &t->wkeys, t->write_secret);

    /* client Finished (still under c_hs read keys) */
    for (;;) {
        if (hs_recv(t, &type, &payload, &plen) <= 0)
            return -1;
        if (type != HS_FINISHED)
            return -1;
        if (plen != 32u)
            return -1;
        transcript_hash(t, th);
        compute_finished(t->c_hs, th, vd);
        if (memcmp(vd, payload, 32) != 0)
            return -1;
        transcript_add(t, payload - 4, plen + 4);
        break;
    }
    keys_from_secret(t, &t->rkeys, t->read_secret);
    t->established = 1;
    return 0;
}

/* ---------------- post-handshake (app phase) ---------------- */

static void handle_key_update(ygg_tls *t, uint8_t request)
{
    uint8_t newsec[32];
    if (t->dead)
        return;
    /* update our read keys */
    hkdf_expand_label(newsec, 32, t->read_secret, "traffic upd", NULL, 0);
    memcpy(t->read_secret, newsec, 32);
    keys_from_secret(t, &t->rkeys, newsec);
    if (request == 1u) {
        uint8_t m[4] = {HS_KEY_UPDATE, 0x00, 0x00, 0x01};
        uint8_t u = 0x00;
        uint8_t neww[32];
        uint8_t full[5];
        memcpy(full, m, 4);
        full[4] = u;
        (void)write_record(t, REC_HANDSHAKE, full, 5);
        hkdf_expand_label(neww, 32, t->write_secret, "traffic upd", NULL, 0);
        memcpy(t->write_secret, neww, 32);
        keys_from_secret(t, &t->wkeys, neww);
    }
}

/* ---------------- post-handshake key rotation ---------------- */

int ygg_tls_key_update(ygg_tls *t)
{
    uint8_t full[5] = {HS_KEY_UPDATE, 0x00, 0x00, 0x01, 0x01};
    uint8_t neww[32];
    if (t == NULL || !t->established || t->dead)
        return -1;
    if (write_record(t, REC_HANDSHAKE, full, 5) != 0) {
        t->dead = 1;
        return -1;
    }
    hkdf_expand_label(neww, 32, t->write_secret, "traffic upd", NULL, 0);
    memcpy(t->write_secret, neww, 32);
    keys_from_secret(t, &t->wkeys, neww);
    return 0;
}

/* ---------------- iw_conn ops ---------------- */

static int tls_read(iw_conn *c, void *buf, size_t len)
{
    ygg_tls *t = (ygg_tls *)c->impl;
    uint8_t *out = (uint8_t *)buf;
    size_t done = 0;
    if (len == 0u)
        return 0;
    while (done < len) {
        if (t->plain_off < t->plain_len) {
            size_t take = t->plain_len - t->plain_off;
            if (take > len - done)
                take = len - done;
            memcpy(out + done, t->plain + t->plain_off, take);
            t->plain_off += take;
            done += take;
            continue;
        }
        if (done > 0)
            return (int)done; /* short read: deliver what we have */
        if (t->peer_closed)
            return done > 0u ? (int)done : 0;
        if (t->dead)
            return done > 0u ? (int)done : -1;
        {
            uint8_t rtype, *data;
            size_t dlen;
            int r = read_record(t, &rtype, &data, &dlen);
            if (r == 0) {
                t->peer_closed = 1;
                return done > 0u ? (int)done : 0;
            }
            if (r < 0) {
                t->dead = 1;
                return done > 0u ? (int)done : -1;
            }
            if (rtype == REC_CHANGE_CIPHER_SPEC)
                continue;
            if (rtype == REC_ALERT) {
                if (dlen >= 2u && data[1] == ALERT_CLOSE_NOTIFY) {
                    t->peer_closed = 1;
                    return done > 0u ? (int)done : 0;
                }
                t->dead = 1;
                return done > 0u ? (int)done : -1;
            }
            if (rtype == REC_APP_DATA) {
                if (dlen > sizeof t->plain)
                    dlen = sizeof t->plain;
                memcpy(t->plain, data, dlen);
                t->plain_len = dlen;
                t->plain_off = 0;
                continue;
            }
            if (rtype == REC_HANDSHAKE) {
                /* post-handshake: NewSessionTicket or KeyUpdate */
                if (dlen < 4u) {
                    t->dead = 1;
                    return done > 0u ? (int)done : -1;
                }
                if (data[0] == HS_KEY_UPDATE) {
                    if (dlen != 5u) {
                        t->dead = 1;
                        return done > 0u ? (int)done : -1;
                    }
                    handle_key_update(t, data[4]);
                    continue;
                }
                /* NewSessionTicket and anything else: ignore */
                continue;
            }
            if (rtype == REC_CHANGE_CIPHER_SPEC)
                continue;
            t->dead = 1;
            return done > 0u ? (int)done : -1;
        }
    }
    return (int)done;
}

static int tls_write(iw_conn *c, const void *buf, size_t len)
{
    ygg_tls *t = (ygg_tls *)c->impl;
    const uint8_t *in = (const uint8_t *)buf;
    size_t done = 0;
    if (t->dead || t->peer_closed)
        return -1;
    while (done < len) {
        size_t take = len - done;
        if (take > REC_MAX_PLAIN)
            take = REC_MAX_PLAIN;
        if (write_record(t, REC_APP_DATA, in + done, take) != 0) {
            t->dead = 1;
            return done > 0u ? (int)done : -1;
        }
        done += take;
    }
    return (int)done;
}

static void tls_close(iw_conn *c)
{
    ygg_tls *t = (ygg_tls *)c->impl;
    if (t->established && !t->dead && !t->peer_closed) {
        send_alert(t, 1, ALERT_CLOSE_NOTIFY);
    }
    t->dead = 1;
    if (t->raw != NULL)
        t->raw->ops->close(t->raw);
}

static void tls_destroy(iw_conn *c)
{
    ygg_tls *t = (ygg_tls *)c->impl;
    if (t == NULL)
        return;
    if (!t->dead)
        tls_close(c);
    if (t->raw != NULL)
        t->raw->ops->destroy(t->raw);
    if (t->wlock != NULL)
        iw_mutex_destroy(t->wlock);
    memset(t, 0, sizeof *t);
    free(t);
}

static void tls_set_recv_timeout(iw_conn *c, uint64_t ms)
{
    ygg_tls *t = (ygg_tls *)c->impl;
    if (t->raw != NULL)
        t->raw->ops->set_recv_timeout(t->raw, ms);
}

static int tls_read_counted(iw_conn *c, void *buf, size_t len)
{
    int n = tls_read(c, buf, len);
    if (n > 0)
        iw_conn_add_rx(c, (uint64_t)n);
    return n;
}

static int tls_write_counted(iw_conn *c, const void *buf, size_t len)
{
    int n = tls_write(c, buf, len);
    if (n > 0)
        iw_conn_add_tx(c, (uint64_t)n);
    return n;
}

static const iw_conn_ops tls_ops = {
    tls_read_counted, tls_write_counted, tls_close, tls_destroy, tls_set_recv_timeout
};

/* ---------------- public API ---------------- */

ygg_tls_config *ygg_tls_config_new(const iw_privkey *key)
{
    ygg_tls_config *cfg;
    if (key == NULL)
        return NULL;
    cfg = (ygg_tls_config *)calloc(1, sizeof *cfg);
    if (cfg == NULL)
        return NULL;
    cfg->key = *key;
    if (ygg_tls_cert_build(key, cfg->cert_der, sizeof cfg->cert_der,
                           &cfg->cert_len) != 0) {
        free(cfg);
        return NULL;
    }
    return cfg;
}

void ygg_tls_config_free(ygg_tls_config *cfg)
{
    if (cfg != NULL) {
        memset(cfg, 0, sizeof *cfg);
        free(cfg);
    }
}

int ygg_tls_start_ex(iw_conn *raw, const ygg_tls_config *cfg, int is_client,
                     const char *sni, ygg_tls **out,
                     int *fail_reason, int *fail_errno, int *fail_alert,
                     unsigned *fail_len)
{
    ygg_tls *t;
    int rc;
    if (raw == NULL || cfg == NULL || out == NULL)
        return -1;
    t = (ygg_tls *)calloc(1, sizeof *t);
    if (t == NULL)
        return -1;
    t->raw = raw;
    t->cfg = cfg;
    t->is_client = is_client;
    t->wlock = iw_mutex_create();
    t->conn.ops = &tls_ops;
    t->conn.impl = t;
    if (t->wlock == NULL) {
        free(t);
        raw->ops->destroy(raw);
        return -1;
    }
    if (raw->ops->set_recv_timeout != NULL)
        raw->ops->set_recv_timeout(raw, 6000);
    rc = is_client ? hs_client(t, sni) : hs_server(t);
    if (raw->ops->set_recv_timeout != NULL)
        raw->ops->set_recv_timeout(raw, 0);
    if (rc != 0) {
        if (fail_reason != NULL)
            *fail_reason = t->rec_fail != YGG_TLS_FAIL_NONE ?
                               t->rec_fail : YGG_TLS_FAIL_OTHER;
        if (fail_errno != NULL)
            *fail_errno = t->rec_errno;
        if (fail_alert != NULL)
            *fail_alert = t->rec_alert;
        if (fail_len != NULL)
            *fail_len = t->rec_len;
        send_alert(t, 2, 40); /* handshake_failure, best effort */
        t->dead = 1;
        raw->ops->destroy(raw);
        t->raw = NULL;
        iw_mutex_destroy(t->wlock);
        free(t);
        return -1;
    }
    *out = t;
    return 0;
}

int ygg_tls_start(iw_conn *raw, const ygg_tls_config *cfg, int is_client,
                  const char *sni, ygg_tls **out)
{
    return ygg_tls_start_ex(raw, cfg, is_client, sni, out, NULL, NULL,
                            NULL, NULL);
}

iw_conn *ygg_tls_io(ygg_tls *t)
{
    return &t->conn;
}

int ygg_tls_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port)
{
    ygg_tls *t;
    if (c == NULL || c->impl == NULL || c->ops != &tls_ops)
        return -1;
    t = (ygg_tls *)c->impl;
    if (t->raw == NULL)
        return -1;
    return iw_tcp_conn_peer_addr6(t->raw, is_v6, addr16, scope_id, port);
}

int ygg_tls_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                             uint32_t *scope_id, uint16_t *port)
{
    ygg_tls *t;
    if (c == NULL || c->impl == NULL || c->ops != &tls_ops)
        return -1;
    t = (ygg_tls *)c->impl;
    if (t->raw == NULL)
        return -1;
    return iw_tcp_conn_local_addr6(t->raw, is_v6, addr16, scope_id, port);
}

void ygg_tls_destroy(ygg_tls *t)
{
    if (t != NULL)
        tls_destroy(&t->conn);
}

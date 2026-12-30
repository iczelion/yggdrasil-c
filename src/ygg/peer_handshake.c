/* Port of yggdrasil-go v0.5.16 src/core/version.go link metadata. */
#include "yggdrasil/peer_handshake.h"
#include "yggdrasil/blake2b.h"
#include "yggdrasil/linkproto.h"
#include "yggdrasil/tls13.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#endif
#define HDR 6u
#define SIG_SIZE IW_SIG_SIZE
#define FIELD_MAJOR 0u
#define FIELD_MINOR 1u
#define FIELD_KEY 2u
#define FIELD_PRIORITY 3u
static uint16_t get16(const uint8_t *p)
{ return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static void put16(uint8_t *p, uint16_t x)
{ p[0] = (uint8_t)(x >> 8); p[1] = (uint8_t)x; }
int ygg_peer_metadata_encode(const uint8_t local_private_key[64],
                             uint8_t priority, const uint8_t *password,
                             size_t password_length, uint8_t *output,
                             size_t output_capacity, size_t *output_length)
{
    const size_t total = 123u; size_t off = HDR; uint8_t digest[64];
    uint8_t public_key[32]; iw_privkey private_key; iw_signature signature;
    if (!local_private_key || !output || !output_length ||
        (password_length && !password) || password_length > 64u ||
        output_capacity < total) return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    memcpy(public_key, local_private_key + 32, 32);
    if (!iw_pubkey_valid(public_key)) return YGG_PEER_HANDSHAKE_ERR_PUBLIC_KEY;
    memcpy(output, "meta", 4); put16(output + 4, (uint16_t)(total - HDR));
    put16(output + off, FIELD_MAJOR); put16(output + off + 2, 2);
    put16(output + off + 4, 0); off += 6;
    put16(output + off, FIELD_MINOR); put16(output + off + 2, 2);
    put16(output + off + 4, 5); off += 6;
    put16(output + off, FIELD_KEY); put16(output + off + 2, 32);
    memcpy(output + off + 4, public_key, 32); off += 36;
    put16(output + off, FIELD_PRIORITY); put16(output + off + 2, 1);
    output[off + 4] = priority; off += 5;
    if (ygg_blake2b512(digest, public_key, sizeof public_key,
                       password, password_length) != 0)
        return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    memcpy(private_key.b, local_private_key, sizeof private_key.b);
    iw_crypto_sign(&private_key, digest, sizeof digest, &signature);
    memcpy(output + off, signature.b, sizeof signature.b); off += sizeof signature.b;
    memset(&private_key, 0, sizeof private_key);
    memset(digest, 0, sizeof digest); memset(&signature, 0, sizeof signature);
    if (off != total) return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
    *output_length = off; return YGG_PEER_HANDSHAKE_OK;
}
enum { PHK_NONE = 0, PHK_PREAMBLE = 1, PHK_LENGTH = 2, PHK_HASHLEN = 3 };
static int ygg_peer_metadata_decode_impl(const uint8_t *input,
                             size_t input_length,
                             const uint8_t *password, size_t password_length,
                             ygg_peer_metadata *remote, int *kind)
{
    size_t body, fields_len, off = 0; const uint8_t *fields, *sig_bytes;
    int pubkey_seen = 0;
    if (kind) *kind = PHK_NONE;
    iw_signature sig; uint8_t digest[64];
    if (!input || !remote || (password_length && !password) ||
        password_length > 64u) return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    if (input_length < HDR || memcmp(input, "meta", 4) != 0) {
        if (kind) *kind = PHK_PREAMBLE;
        return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
    }
    body = get16(input + 4);
    if (body < SIG_SIZE || input_length != HDR + body) {
        if (kind) *kind = PHK_LENGTH;
        return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
    }
    fields_len = body - SIG_SIZE; fields = input + HDR;
    sig_bytes = fields + fields_len; memset(remote, 0, sizeof *remote);
    while (off < fields_len) {
        uint16_t type, length; const uint8_t *value;
        if (fields_len - off < 4) {
            if (kind) *kind = PHK_LENGTH;
            return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
        }
        type = get16(fields + off); length = get16(fields + off + 2); off += 4;
        if ((size_t)length > fields_len - off) {
            if (kind) *kind = PHK_LENGTH;
            return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
        }
        value = fields + off;
        switch (type) {
        case FIELD_MAJOR:
            if (length != 2) { if (kind) *kind = PHK_LENGTH;
                return YGG_PEER_HANDSHAKE_ERR_MALFORMED; }
            remote->major_version = get16(value); break;
        case FIELD_MINOR:
            if (length != 2) { if (kind) *kind = PHK_LENGTH;
                return YGG_PEER_HANDSHAKE_ERR_MALFORMED; }
            remote->minor_version = get16(value); break;
        case FIELD_KEY:
            if (length != 32) { if (kind) *kind = PHK_LENGTH;
                return YGG_PEER_HANDSHAKE_ERR_MALFORMED; }
            memcpy(remote->public_key.b, value, 32);
            pubkey_seen = 1; break;
        case FIELD_PRIORITY:
            if (length != 1) { if (kind) *kind = PHK_LENGTH;
                return YGG_PEER_HANDSHAKE_ERR_MALFORMED; }
            remote->priority = value[0]; break;
        default: break; /* ignore future/unknown TLVs like the Go decoder */
        }
        off += length;
    }
    /* Go decode: an absent key field only fails later, when the hash
     * write comes up short (ErrHandshakeHashFailure). A present but
     * invalid-point key simply fails signature verification. */
    if (!pubkey_seen) {
        if (kind) *kind = PHK_HASHLEN;
        return YGG_PEER_HANDSHAKE_ERR_HASHLEN;
    }
    if (ygg_blake2b512(digest, remote->public_key.b, 32,
                       password, password_length) != 0)
        return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    memcpy(sig.b, sig_bytes, sizeof sig.b);
    if (!iw_crypto_verify(&remote->public_key, digest, sizeof digest, &sig)) {
        memset(digest, 0, sizeof digest); memset(&sig, 0, sizeof sig);
        return YGG_PEER_HANDSHAKE_ERR_SIGNATURE;
    }
    memset(digest, 0, sizeof digest); memset(&sig, 0, sizeof sig);
    if (remote->major_version != 0 || remote->minor_version != 5)
        return YGG_PEER_HANDSHAKE_ERR_VERSION;
    return YGG_PEER_HANDSHAKE_OK;
}
int ygg_peer_metadata_decode(const uint8_t *input, size_t input_length,
                             const uint8_t *password, size_t password_length,
                             ygg_peer_metadata *remote)
{
    return ygg_peer_metadata_decode_impl(input, input_length, password,
                                         password_length, remote, NULL);
}
/* --- Go-style handshake error texts (F-32) ---------------------------- */
static void ph_set_err(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    if (buf == NULL || cap == 0) return;
    va_start(ap, fmt);
    vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
}
static const char *ph_errno_text(int e)
{
    switch (e) {
    case ECONNRESET: return "connection reset by peer";
    case ECONNREFUSED: return "connection refused";
    case EPIPE: return "broken pipe";
    case ETIMEDOUT: return "connection timed out";
    case EHOSTUNREACH: return "no route to host";
    case ENETUNREACH: return "network is unreachable";
    case ECONNABORTED: return "software caused connection abort";
    case ENOTCONN: return "transport endpoint is not connected";
    case EACCES: return "permission denied";
    case EINVAL: return "invalid argument";
    default: return "i/o error";
    }
}
static int ph_fmt_addr(int is_v6, const uint8_t a16[16], uint32_t scope_id,
                       uint16_t port, char *out, size_t cap)
{
    if (!is_v6)
        return snprintf(out, cap, "%u.%u.%u.%u:%u", a16[0], a16[1], a16[2],
                        a16[3], (unsigned)port) >= 0;
    {
        static const uint8_t map_pfx[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        struct sockaddr_in6 sa;
        char host[80];
        if (scope_id == 0 && memcmp(a16, map_pfx, 12) == 0)
            return snprintf(out, cap, "%u.%u.%u.%u:%u", a16[12], a16[13],
                            a16[14], a16[15], (unsigned)port) >= 0;
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(port);
        sa.sin6_scope_id = (unsigned int)scope_id;
        memcpy(&sa.sin6_addr, a16, 16);
        if (getnameinfo((struct sockaddr *)&sa, (socklen_t)sizeof sa, host,
                        (socklen_t)sizeof host, NULL, 0,
                        NI_NUMERICHOST) != 0)
            return 0;
        return snprintf(out, cap, "[%s]:%u", host, (unsigned)port) >= 0;
    }
}
static int ph_conn_addrs(iw_conn *c, int transport, char *lout, size_t lcap,
                         char *rout, size_t rcap)
{
    int lv6 = 0, rv6 = 0, ok = 0;
    uint8_t la[16], ra[16];
    uint32_t ls = 0, rs = 0;
    uint16_t lp = 0, rp = 0;
    if (c == NULL) return 0;
    if (transport == YGG_PEER_LINK_WEBSOCKET) {
        ok = ygg_ws_conn_local_addr6(c, &lv6, la, &ls, &lp) == 0 &&
             ygg_ws_conn_peer_addr6(c, &rv6, ra, &rs, &rp) == 0;
    } else {
        ok = iw_tcp_conn_local_addr6(c, &lv6, la, &ls, &lp) == 0 &&
             iw_tcp_conn_peer_addr6(c, &rv6, ra, &rs, &rp) == 0;
        if (!ok)
            ok = ygg_tls_conn_local_addr6(c, &lv6, la, &ls, &lp) == 0 &&
                 ygg_tls_conn_peer_addr6(c, &rv6, ra, &rs, &rp) == 0;
    }
    if (!ok) return 0;
    return ph_fmt_addr(lv6, la, ls, lp, lout, lcap) &&
           ph_fmt_addr(rv6, ra, rs, rp, rout, rcap);
}
static int ph_write_all(iw_conn *c, const uint8_t *p, size_t len,
                        int *eno_out, uint64_t deadline_ms)
{
    size_t off = 0;
    while (off < len) {
        int n;
        if (iw_now_ms() >= deadline_ms) {
            if (eno_out) *eno_out = EAGAIN;
            return 0;
        }
        errno = 0;
        n = c->ops->write(c, p + off, len - off);
        if (n <= 0 || (size_t)n > len - off) {
            if (eno_out) *eno_out = errno;
            return 0;
        }
        off += (size_t)n;
    }
    return 1;
}
static int ph_read_all(iw_conn *c, uint8_t *p, size_t len, size_t *done_out,
                       int *last_ret, int *eno_out, uint64_t deadline_ms)
{
    size_t off = 0;
    *done_out = 0; *last_ret = 0; *eno_out = 0;
    while (off < len) {
        int n;
        uint64_t now_ms = iw_now_ms();
        if (now_ms >= deadline_ms) {
            *done_out = off; *last_ret = -1; *eno_out = EAGAIN;
            return 0;
        }
        if (c->ops->set_recv_timeout)
            c->ops->set_recv_timeout(c, deadline_ms - now_ms);
        errno = 0;
        n = c->ops->read(c, p + off, len - off);
        if (n <= 0) {
            *done_out = off; *last_ret = n; *eno_out = errno;
            return 0;
        }
        if ((size_t)n > len - off) n = (int)(len - off);
        off += (size_t)n;
    }
    *done_out = off;
    return 1;
}
static void ph_read_fail_text(iw_conn *c, int transport, size_t done,
                              int last_ret, int eno,
                              const char *L, const char *R, int have,
                              char *out, size_t cap)
{
    if (transport == YGG_PEER_LINK_WEBSOCKET) {
        int weno = 0, kind = ygg_ws_conn_fail_kind(c, &weno);
        const char *et = ph_errno_text(weno);
        switch (kind) {
        case YGG_WS_FAIL_HDR_EOF:
        case YGG_WS_FAIL_PAY_EOF0:
            ph_set_err(out, cap, "failed to get reader: failed to read "
                                 "frame header: EOF");
            return;
        case YGG_WS_FAIL_HDR_TIMEOUT:
            ph_set_err(out, cap, "failed to get reader: context canceled");
            return;
        case YGG_WS_FAIL_HDR_ERR:
            if (have)
                ph_set_err(out, cap, "failed to get reader: failed to read "
                                     "frame header: read tcp %s->%s: read: %s",
                           L, R, et);
            else
                ph_set_err(out, cap, "failed to get reader: failed to read "
                                     "frame header: %s", et);
            return;
        case YGG_WS_FAIL_PAY_EOFP:
            ph_set_err(out, cap, "failed to read: failed to read frame "
                                 "payload: unexpected EOF");
            return;
        case YGG_WS_FAIL_PAY_TIMEOUT:
            ph_set_err(out, cap, "failed to read: context canceled");
            return;
        case YGG_WS_FAIL_PAY_ERR:
            if (have)
                ph_set_err(out, cap, "failed to read: failed to read frame "
                                     "payload: read tcp %s->%s: read: %s",
                           L, R, et);
            else
                ph_set_err(out, cap, "failed to read: failed to read frame "
                                     "payload: %s", et);
            return;
        default: break;
        }
    }
    if (last_ret == 0) {
        ph_set_err(out, cap, "%s", done == 0 ? "EOF" : "unexpected EOF");
        return;
    }
    {
        const char *et = ph_errno_text(eno);
        if (eno == EAGAIN || eno == EWOULDBLOCK) {
            if (have) ph_set_err(out, cap, "read tcp %s->%s: i/o timeout", L, R);
            else ph_set_err(out, cap, "i/o timeout");
        } else if (have)
            ph_set_err(out, cap, "read tcp %s->%s: read: %s", L, R, et);
        else
            ph_set_err(out, cap, "%s", et);
    }
}
static void ph_write_fail_text(int transport, int eno,
                               const char *L, const char *R, int have,
                               char *out, size_t cap)
{
    const char *et = ph_errno_text(eno);
    if (transport == YGG_PEER_LINK_WEBSOCKET) {
        if (have)
            ph_set_err(out, cap, "write handshake: failed to write msg: "
                                 "failed to write frame: failed to flush: "
                                 "write tcp %s->%s: write: %s", L, R, et);
        else
            ph_set_err(out, cap, "write handshake: failed to write msg: "
                                 "failed to write frame: failed to flush: %s",
                       et);
    } else if (have)
        ph_set_err(out, cap, "write handshake: write tcp %s->%s: write: %s",
                   L, R, et);
    else
        ph_set_err(out, cap, "write handshake: %s", et);
}
int ygg_peer_handshake_ex(iw_conn *connection, const uint8_t local_private_key[64],
                       uint8_t local_priority, const uint8_t *password,
                       size_t password_length, const iw_pubkey *pinned_keys,
                       size_t pinned_key_count, ygg_peer_metadata *remote,
                       int transport, char *err_text, size_t err_text_cap)
{
    uint8_t outgoing[127], header[HDR], *incoming = NULL;
    size_t out_len = 0, body, in_len, i; int result, kind = PHK_NONE;
    size_t done = 0; int last_ret = 0, eno = 0;
    uint64_t deadline_ms;
    char addrL[96] = "", addrR[96] = "";
    int have_addrs = 0;
    if (err_text != NULL && err_text_cap != 0) err_text[0] = '\0';
    if (!connection || !connection->ops || !connection->ops->read ||
        !connection->ops->write || !local_private_key || !remote ||
        (password_length && !password) || password_length > 64u ||
        (pinned_key_count && !pinned_keys))
        return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    result = ygg_peer_metadata_encode(local_private_key, local_priority,
                                      password, password_length, outgoing,
                                      sizeof outgoing, &out_len);
    if (result != YGG_PEER_HANDSHAKE_OK) {
        ph_set_err(err_text, err_text_cap,
                   "failed to generate handshake: %s",
                   ygg_peer_handshake_strerror(result));
        return result;
    }
    /* Capture socket addresses up front: after a RST, getpeername()
     * fails with ENOTCONN, but Go's OpError still carries both ends. */
    have_addrs = ph_conn_addrs(connection, transport, addrL, sizeof addrL,
                               addrR, sizeof addrR);
    /* Go handler: conn.SetDeadline(now + 6s) covers both directions;
     * enforce the same absolute deadline (per-read budget on reads,
     * checked between write chunks). */
    deadline_ms = iw_now_ms() + YGG_PEER_HANDSHAKE_TIMEOUT_MS;
    if (connection->ops->set_recv_timeout)
        connection->ops->set_recv_timeout(connection,
                                            YGG_PEER_HANDSHAKE_TIMEOUT_MS);
    if (!ph_write_all(connection, outgoing, out_len, &eno, deadline_ms)) {
        result = YGG_PEER_HANDSHAKE_ERR_IO;
        ph_write_fail_text(transport, eno, addrL, addrR, have_addrs,
                           err_text, err_text_cap);
        goto done;
    }
    if (!ph_read_all(connection, header, sizeof header, &done, &last_ret,
                     &eno, deadline_ms)) {
        result = YGG_PEER_HANDSHAKE_ERR_IO;
        ph_read_fail_text(connection, transport, done, last_ret, eno,
                          addrL, addrR, have_addrs, err_text, err_text_cap);
        goto done;
    }
    if (memcmp(header, "meta", 4) != 0) {
        result = YGG_PEER_HANDSHAKE_ERR_MALFORMED;
        ph_set_err(err_text, err_text_cap,
                   "invalid handshake, remote side is not Yggdrasil");
        goto done;
    }
    body = get16(header + 4);
    if (body < SIG_SIZE) {
        result = YGG_PEER_HANDSHAKE_ERR_MALFORMED;
        ph_set_err(err_text, err_text_cap,
                   "invalid handshake length, possible version mismatch");
        goto done;
    }
    in_len = HDR + body; incoming = (uint8_t *)malloc(in_len);
    if (!incoming) { result = YGG_PEER_HANDSHAKE_ERR_NOMEM; goto done; }
    memcpy(incoming, header, HDR);
    if (!ph_read_all(connection, incoming + HDR, body, &done, &last_ret,
                     &eno, deadline_ms)) {
        result = YGG_PEER_HANDSHAKE_ERR_IO;
        ph_read_fail_text(connection, transport, done, last_ret, eno,
                          addrL, addrR, have_addrs, err_text, err_text_cap);
        goto done;
    }
    result = ygg_peer_metadata_decode_impl(incoming, in_len, password,
                                           password_length, remote, &kind);
    if (result == YGG_PEER_HANDSHAKE_ERR_HASHLEN) {
        ph_set_err(err_text, err_text_cap, "invalid hash length");
        goto done;
    }
    if (result == YGG_PEER_HANDSHAKE_ERR_SIGNATURE ||
        result == YGG_PEER_HANDSHAKE_ERR_PUBLIC_KEY) {
        ph_set_err(err_text, err_text_cap,
                   "password does not match remote side");
        goto done;
    }
    if (result == YGG_PEER_HANDSHAKE_ERR_VERSION) {
        ph_set_err(err_text, err_text_cap,
                   "remote node incompatible version (local %u.%u, "
                   "remote %u.%u)",
                   YGG_PEER_PROTOCOL_VERSION_MAJOR,
                   YGG_PEER_PROTOCOL_VERSION_MINOR,
                   (unsigned)remote->major_version,
                   (unsigned)remote->minor_version);
        goto done;
    }
    if (result == YGG_PEER_HANDSHAKE_ERR_ARGUMENT) {
        ph_set_err(err_text, err_text_cap,
                   "invalid password supplied, check your config");
        goto done;
    }
    if (result == YGG_PEER_HANDSHAKE_ERR_MALFORMED) {
        ph_set_err(err_text, err_text_cap, "%s",
                   kind == PHK_PREAMBLE ?
                       "invalid handshake, remote side is not Yggdrasil" :
                       "invalid handshake length, possible version mismatch");
        goto done;
    }
    if (result != YGG_PEER_HANDSHAKE_OK) goto done;
    if (pinned_key_count) {
        int matched = 0;
        for (i = 0; i < pinned_key_count; i++)
            if (iw_pubkey_equal(&remote->public_key, &pinned_keys[i])) {
                matched = 1; break;
            }
        if (!matched) {
            result = YGG_PEER_HANDSHAKE_ERR_PIN;
            ph_set_err(err_text, err_text_cap,
                       "node public key that does not match pinned keys");
            goto done;
        }
    }
    result = YGG_PEER_HANDSHAKE_OK;
done:
    if (connection->ops->set_recv_timeout)
        connection->ops->set_recv_timeout(connection, 0);
    free(incoming); memset(outgoing, 0, sizeof outgoing);
    if (result != YGG_PEER_HANDSHAKE_OK && err_text != NULL &&
        err_text_cap != 0 && err_text[0] == '\0')
        ph_set_err(err_text, err_text_cap, "%s",
                   ygg_peer_handshake_strerror(result));
    return result;
}
int ygg_peer_handshake(iw_conn *connection, const uint8_t local_private_key[64],
                       uint8_t local_priority, const uint8_t *password,
                       size_t password_length, const iw_pubkey *pinned_keys,
                       size_t pinned_key_count, ygg_peer_metadata *remote)
{
    return ygg_peer_handshake_ex(connection, local_private_key, local_priority,
                                 password, password_length, pinned_keys,
                                 pinned_key_count, remote,
                                 YGG_PEER_LINK_STREAM, NULL, 0);
}
const char *ygg_peer_handshake_strerror(int result)
{
    switch (result) {
    case YGG_PEER_HANDSHAKE_OK: return "success";
    case YGG_PEER_HANDSHAKE_ERR_ARGUMENT: return "invalid handshake argument";
    case YGG_PEER_HANDSHAKE_ERR_IO: return "handshake I/O error or timeout";
    case YGG_PEER_HANDSHAKE_ERR_MALFORMED: return "malformed Yggdrasil metadata handshake";
    case YGG_PEER_HANDSHAKE_ERR_SIGNATURE: return "handshake signature/password verification failed";
    case YGG_PEER_HANDSHAKE_ERR_VERSION: return "incompatible Yggdrasil protocol version";
    case YGG_PEER_HANDSHAKE_ERR_PUBLIC_KEY: return "invalid Ed25519 public key in handshake";
    case YGG_PEER_HANDSHAKE_ERR_PIN: return "remote key does not match configured key pin";
    case YGG_PEER_HANDSHAKE_ERR_NOMEM: return "out of memory while reading handshake";
    case YGG_PEER_HANDSHAKE_ERR_HASHLEN: return "invalid hash length";
    default: return "unknown handshake error";
    }
}

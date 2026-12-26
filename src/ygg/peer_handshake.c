/* Port of yggdrasil-go v0.5.16 src/core/version.go link metadata. */
#include "yggdrasil/peer_handshake.h"
#include "yggdrasil/blake2b.h"
#include "ironwood/iw_crypto.h"
#include <stdlib.h>
#include <string.h>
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
int ygg_peer_metadata_decode(const uint8_t *input, size_t input_length,
                             const uint8_t *password, size_t password_length,
                             ygg_peer_metadata *remote)
{
    size_t body, fields_len, off = 0; const uint8_t *fields, *sig_bytes;
    iw_signature sig; uint8_t digest[64];
    if (!input || !remote || (password_length && !password) ||
        password_length > 64u) return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    if (input_length < HDR || memcmp(input, "meta", 4) != 0)
        return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
    body = get16(input + 4);
    if (body < SIG_SIZE || input_length != HDR + body)
        return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
    fields_len = body - SIG_SIZE; fields = input + HDR;
    sig_bytes = fields + fields_len; memset(remote, 0, sizeof *remote);
    while (off < fields_len) {
        uint16_t type, length; const uint8_t *value;
        if (fields_len - off < 4) return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
        type = get16(fields + off); length = get16(fields + off + 2); off += 4;
        if ((size_t)length > fields_len - off)
            return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
        value = fields + off;
        switch (type) {
        case FIELD_MAJOR:
            if (length != 2) return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
            remote->major_version = get16(value); break;
        case FIELD_MINOR:
            if (length != 2) return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
            remote->minor_version = get16(value); break;
        case FIELD_KEY:
            if (length != 32) return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
            memcpy(remote->public_key.b, value, 32); break;
        case FIELD_PRIORITY:
            if (length != 1) return YGG_PEER_HANDSHAKE_ERR_MALFORMED;
            remote->priority = value[0]; break;
        default: break; /* ignore future/unknown TLVs like the Go decoder */
        }
        off += length;
    }
    if (!iw_pubkey_valid(remote->public_key.b))
        return YGG_PEER_HANDSHAKE_ERR_PUBLIC_KEY;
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
static int write_all(iw_conn *c, const uint8_t *p, size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n = c->ops->write(c, p + off, len - off);
        if (n <= 0 || (size_t)n > len - off) return 0;
        off += (size_t)n;
    }
    return 1;
}
static int read_all(iw_conn *c, uint8_t *p, size_t len)
{
    size_t off = 0;
    while (off < len) {
        int n = c->ops->read(c, p + off, len - off);
        if (n <= 0 || (size_t)n > len - off) return 0;
        off += (size_t)n;
    }
    return 1;
}
int ygg_peer_handshake(iw_conn *connection, const uint8_t local_private_key[64],
                       uint8_t local_priority, const uint8_t *password,
                       size_t password_length, const iw_pubkey *pinned_keys,
                       size_t pinned_key_count, ygg_peer_metadata *remote)
{
    uint8_t outgoing[127], header[HDR], *incoming = NULL;
    size_t out_len = 0, body, in_len, i; int result;
    if (!connection || !connection->ops || !connection->ops->read ||
        !connection->ops->write || !local_private_key || !remote ||
        (password_length && !password) || password_length > 64u ||
        (pinned_key_count && !pinned_keys))
        return YGG_PEER_HANDSHAKE_ERR_ARGUMENT;
    result = ygg_peer_metadata_encode(local_private_key, local_priority,
                                      password, password_length, outgoing,
                                      sizeof outgoing, &out_len);
    if (result != YGG_PEER_HANDSHAKE_OK) return result;
    if (connection->ops->set_recv_timeout)
        connection->ops->set_recv_timeout(connection,
                                            YGG_PEER_HANDSHAKE_TIMEOUT_MS);
    if (!write_all(connection, outgoing, out_len) ||
        !read_all(connection, header, sizeof header)) {
        result = YGG_PEER_HANDSHAKE_ERR_IO; goto done;
    }
    if (memcmp(header, "meta", 4) != 0) {
        result = YGG_PEER_HANDSHAKE_ERR_MALFORMED; goto done;
    }
    body = get16(header + 4);
    if (body < SIG_SIZE) {
        result = YGG_PEER_HANDSHAKE_ERR_MALFORMED; goto done;
    }
    in_len = HDR + body; incoming = (uint8_t *)malloc(in_len);
    if (!incoming) { result = YGG_PEER_HANDSHAKE_ERR_NOMEM; goto done; }
    memcpy(incoming, header, HDR);
    if (!read_all(connection, incoming + HDR, body)) {
        result = YGG_PEER_HANDSHAKE_ERR_IO; goto done;
    }
    result = ygg_peer_metadata_decode(incoming, in_len, password,
                                      password_length, remote);
    if (result != YGG_PEER_HANDSHAKE_OK) goto done;
    if (pinned_key_count) {
        int matched = 0;
        for (i = 0; i < pinned_key_count; i++)
            if (iw_pubkey_equal(&remote->public_key, &pinned_keys[i])) {
                matched = 1; break;
            }
        if (!matched) { result = YGG_PEER_HANDSHAKE_ERR_PIN; goto done; }
    }
    result = YGG_PEER_HANDSHAKE_OK;
done:
    if (connection->ops->set_recv_timeout)
        connection->ops->set_recv_timeout(connection, 0);
    free(incoming); memset(outgoing, 0, sizeof outgoing);
    return result;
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
    default: return "unknown handshake error";
    }
}

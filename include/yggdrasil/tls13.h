/* yggdrasil-c: minimal TLS 1.3 engine for the tls:// and wss:// peering
 * transports. Speaks exactly what yggdrasil-go 0.5.16 uses: TLS 1.3 only
 * (RFC 8446), Ed25519 self-signed certificates derived from the node key,
 * cipher suites TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256,
 * group x25519. Certificate chains are not validated (InsecureSkipVerify
 * equivalent) — peer identity is established by the link handshake. */
#ifndef YGGDRASIL_TLS13_H
#define YGGDRASIL_TLS13_H

#include <stddef.h>
#include <stdint.h>
#include "ironwood/iw_conn.h"
#include "ironwood/iw_types.h"

typedef struct ygg_tls_config ygg_tls_config;

/* Build a config presenting the Ed25519 self-signed certificate derived
 * from the Go-layout key (seed32 || pub32). Returns NULL on bad key. */
ygg_tls_config *ygg_tls_config_new(const iw_privkey *key);
void ygg_tls_config_free(ygg_tls_config *cfg);

/* DER-encode the self-signed certificate for `key` (test hook). */
int ygg_tls_cert_build(const iw_privkey *key, uint8_t *der, size_t capacity,
                       size_t *length_out);

/* Extract the Ed25519 public key from a DER certificate's SPKI (used by
 * the quic:// transport's CertificateVerify check). 0 ok, -1 error. */
int ygg_tls_cert_spki_pub(const uint8_t *der, size_t der_len, uint8_t pub[32]);

/* Accessors for the opaque config (used by the quic:// transport). */
void ygg_tls_config_cert(const ygg_tls_config *cfg, const uint8_t **der,
                         size_t *len);
void ygg_tls_config_key(const ygg_tls_config *cfg, iw_privkey *out);

typedef struct ygg_tls ygg_tls;

/* Run the handshake over `raw` (blocking, 6 s deadline). On success the
 * connection takes ownership of `raw`; use ygg_tls_io() for the byte
 * stream. On failure the raw connection is closed and destroyed and -1
 * is returned. is_client selects the role; sni (may be NULL) sets the
 * server_name extension on the client side. Returns 0 or -1. */
int ygg_tls_start(iw_conn *raw, const ygg_tls_config *cfg, int is_client,
                  const char *sni, ygg_tls **out);
/* Client-handshake failure classification for Go crypto/tls error
 * texts (F-32): reason/errno/alert/length of the failing read. */
enum {
    YGG_TLS_FAIL_NONE = 0,
    YGG_TLS_FAIL_EOF = 1,
    YGG_TLS_FAIL_ERR = 2,
    YGG_TLS_FAIL_GARBAGE = 3,
    YGG_TLS_FAIL_ALERT = 4,
    YGG_TLS_FAIL_OVERSIZE = 5,
    YGG_TLS_FAIL_UNEXPECTED_EOF = 6,
    YGG_TLS_FAIL_OTHER = 7,
    YGG_TLS_FAIL_ERR_WRITE = 8
};
int ygg_tls_start_ex(iw_conn *raw, const ygg_tls_config *cfg, int is_client,
                     const char *sni, ygg_tls **out,
                     int *fail_reason, int *fail_errno, int *fail_alert,
                     unsigned *fail_len);

/* The iw_conn view of the established TLS session (borrowed pointer). */
iw_conn *ygg_tls_io(ygg_tls *t);
/* Remote/local address of a TLS conn (delegates to the raw stream). */
int ygg_tls_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                            uint32_t *scope_id, uint16_t *port);
int ygg_tls_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                             uint32_t *scope_id, uint16_t *port);

/* Post-handshake key rotation: send KeyUpdate(update_requested) and
 * switch our write keys (RFC 8446 §4.6.3). 0 ok, -1 error. */
int ygg_tls_key_update(ygg_tls *t);

/* Sends close_notify when possible, closes and destroys the underlying
 * connection, frees everything. */
void ygg_tls_destroy(ygg_tls *t);

#endif /* YGGDRASIL_TLS13_H */

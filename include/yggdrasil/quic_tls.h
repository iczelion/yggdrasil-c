/* yggdrasil-c: TLS 1.3 for QUIC (RFC 9001) — the crypto layer beneath the
 * quic:// link transport. This is the message-driven half of the
 * handshake: it produces/consumes handshake bytes for CRYPTO frames,
 * hands out traffic secrets per encryption level, and carries the
 * quic_transport_parameters extension (0x0039) in ClientHello and
 * EncryptedExtensions.
 *
 * Matches what yggdrasil-go 0.5.16 does over quic-go v0.66.0 (Go's
 * crypto/tls in QUIC mode): TLS 1.3 only, the yggdrasil Ed25519
 * self-signed certificate, NO ALPN extension on either side (Go's
 * NextProtos is empty — crypto/tls then skips ALPN entirely, see
 * checkALPN/negotiateALPN), NO client certificate (ClientAuth:
 * NoClientCert), SNI only for non-IP hostnames, mandatory
 * quic_transport_parameters from both peers. Certificate chains are not
 * verified (InsecureSkipVerify equivalent) — peer identity is
 * established by the yggdrasil link handshake inside the stream. */
#ifndef YGGDRASIL_QUIC_TLS_H
#define YGGDRASIL_QUIC_TLS_H

#include <stddef.h>
#include <stdint.h>
#include "yggdrasil/tls13.h"

/* QUIC encryption levels (RFC 9001). */
#define YGG_QTLS_LEVEL_INITIAL 0
#define YGG_QTLS_LEVEL_HANDSHAKE 1
#define YGG_QTLS_LEVEL_APPLICATION 2

typedef struct ygg_qtls ygg_qtls;

typedef enum ygg_qtls_event_kind {
    YGG_QTLS_EV_NONE = 0,
    YGG_QTLS_EV_SEND_CRYPTO,     /* handshake bytes for a CRYPTO frame */
    YGG_QTLS_EV_SET_READ_SECRET, /* install read keys for a level */
    YGG_QTLS_EV_SET_WRITE_SECRET,/* install write keys for a level */
    YGG_QTLS_EV_HANDSHAKE_DONE   /* TLS handshake finished (both Finished) */
} ygg_qtls_event_kind;

/* Client: builds ClientHello into the event queue immediately.
 * `tp`/`tp_len` are OUR encoded transport parameters (placed in the CH
 * extension). `sni` may be NULL/"" or a hostname (IP literals are
 * dropped like Go's crypto/tls). Returns NULL on bad args. */
ygg_qtls *ygg_qtls_client_new(const ygg_tls_config *cfg, const char *sni,
                              const uint8_t *tp, size_t tp_len);

/* Server: waits for the ClientHello. `tp`/`tp_len` go into
 * EncryptedExtensions. Returns NULL on bad args. */
ygg_qtls *ygg_qtls_server_new(const ygg_tls_config *cfg,
                              const uint8_t *tp, size_t tp_len);

void ygg_qtls_free(ygg_qtls *t);

/* Feed received CRYPTO frame data for `level` (Initial or Handshake).
 * Buffered until a complete handshake message is present. Returns 0 ok,
 * -1 protocol error (details in ygg_qtls_error()). */
int ygg_qtls_recv(ygg_qtls *t, int level, const uint8_t *data, size_t len);

/* Next pending event. SEND_CRYPTO: "data"/"len" point at the handshake
 * bytes and stay valid until the next ygg_qtls_* call; *level receives
 * the encryption level. SET_*_SECRET: secret_out receives the 32-byte
 * traffic secret, *suite_out 0 = AES-128-GCM-SHA256, 1 =
 * CHACHA20-POLY1305-SHA256, *level the level (Handshake or Application).
 * Returns YGG_QTLS_EV_NONE when idle. */
ygg_qtls_event_kind ygg_qtls_next_event(ygg_qtls *t, int *level,
                                        uint8_t **data, size_t *len,
                                        uint8_t secret_out[32],
                                        int *suite_out);

/* Peer transport parameters captured from the handshake (CH for the
 * server, EE for the client). 1 = available, 0 = not yet. */
int ygg_qtls_peer_tp(ygg_qtls *t, const uint8_t **tp, size_t *len);

/* 1 when the TLS handshake completed (client: after its Finished was
 * built; server: after the client Finished verified). */
int ygg_qtls_done(ygg_qtls *t);

const char *ygg_qtls_error(ygg_qtls *t);

#endif /* YGGDRASIL_QUIC_TLS_H */

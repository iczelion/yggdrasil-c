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
#ifndef YGGDRASIL_QUIC_H
#define YGGDRASIL_QUIC_H

#include <stddef.h>
#include <stdint.h>
#include "ironwood/iw_conn.h"
#include "yggdrasil/tls13.h"

/* Wire version: RFC 9000 QUIC v1. */
#define YGG_QUIC_VERSION_1 0x00000001u

/* Default transport parameters (receive side) and Go parity knobs. */
#define YGG_QUIC_DEFAULT_IDLE_MS        60000u
#define YGG_QUIC_DEFAULT_KEEPALIVE_MS   20000u
#define YGG_QUIC_DEFAULT_MAX_DATA       (768u * 1024u) /* quic-go: 1.5 * 512KiB */
#define YGG_QUIC_DEFAULT_MAX_STREAM_DATA (512u * 1024u)
#define YGG_QUIC_DEFAULT_MAX_STREAMS_BIDI 1u /* quic-go MaxIncomingStreams in yggdrasil-go */
#define YGG_QUIC_DEFAULT_MAX_STREAMS_UNI  0u
#define YGG_QUIC_DEFAULT_MAX_UDP_PAYLOAD  1452u /* quic-go protocol.MaxPacketBufferSize */

/* Test hook: override the transport parameters we advertise. Zero in any
 * field keeps the default. Must be set before dial/listen. */
typedef struct ygg_quic_params {
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data; /* bidi local+remote, uni */
    uint64_t initial_max_streams_bidi;
    uint64_t initial_max_streams_uni;
    uint64_t idle_timeout_ms;         /* 0 → 60000 */
    uint64_t keepalive_ms;            /* 0 → 20000 */
} ygg_quic_params;
void ygg_quic_set_params(const ygg_quic_params *params);

/* ---- client (outbound peer) ---- */

/* Dials quic://HOST:PORT: creates a UDP socket to the remote address,
 * runs the QUIC handshake (TLS 1.3, yggdrasil cert) and opens the client
 * bidirectional stream. On success *out is the stream as a blocking
 * iw_conn and the QUIC connection runs a service thread in the background.
 * `cfg` supplies the node identity (borrowed, must outlive the conn);
 * `sni` may be NULL or "" (Go sets ServerName to the URI hostname — pass
 * non-NULL to mirror that; IP literals are omitted like crypto/tls does).
 * `err` receives a Go-style message on failure
 * ("dial quic HOSTPORT: REASON"). Returns 0 ok, -1 error. */
int ygg_quic_dial(const ygg_tls_config *cfg, int is_v6,
                  const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                  const char *sni, iw_conn **out,
                  char *err, size_t errcap);

/* ---- server (Listen: ["quic://..."]) ---- */

typedef struct ygg_quic_listener ygg_quic_listener;

/* Binds a UDP socket on the given address/port (port 0 = ephemeral, see
 * ygg_quic_listener_port). `cfg` supplies the node identity (borrowed,
 * must outlive the listener). Returns 0 ok, -1 error (err filled). */
int ygg_quic_listen(const ygg_tls_config *cfg, int is_v6,
                    const uint8_t addr16[16], uint32_t scope_id, uint16_t port,
                    ygg_quic_listener **out, char *err, size_t errcap);
/* Next connection whose client stream arrived (Go waits up to 5 s for the
 * stream and closes the connection otherwise). 1 = got stream conn,
 * 0 = timeout, -1 = listener closed. */
int ygg_quic_listener_accept(ygg_quic_listener *l, iw_conn **out,
                             uint64_t timeout_ms);
uint16_t ygg_quic_listener_port(const ygg_quic_listener *l);
void ygg_quic_listener_close(ygg_quic_listener *l);

/* Remote UDP address of a QUIC stream conn (either direction): 0 ok,
 * -1 error. Same shape as iw_tcp_conn_peer_addr6 so node.c can build the
 * inbound "quic://HOST:PORT" peer URI. */
int ygg_quic_conn_peer_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                             uint32_t *scope_id, uint16_t *port);
int ygg_quic_conn_local_addr6(iw_conn *c, int *is_v6, uint8_t addr16[16],
                              uint32_t *scope_id, uint16_t *port);

/* ---- test hooks (RFC vector unit tests) ---- */

void ygg_quic_test_initial_secrets(const uint8_t *dcid, size_t dcid_len,
                                   uint8_t client[32], uint8_t server[32]);
size_t ygg_quic_test_varint_encode(uint8_t *out, uint64_t v);
size_t ygg_quic_test_varint_decode(const uint8_t *in, size_t avail,
                                   uint64_t *v);
int ygg_quic_test_header_protect(const uint8_t hp[16], uint8_t *pkt,
                                 size_t pkt_len, size_t pn_off, size_t pn_len);
size_t ygg_quic_test_tp_marshal(uint8_t *out, const ygg_quic_params *p,
                                const uint8_t *scid, size_t scid_len);
int ygg_quic_test_tp_parse(uint8_t initial_scid[20], size_t *initial_scid_len,
                           uint64_t *max_data, const uint8_t *data,
                           size_t len);
/* key update (RFC 9001 §6) unit-test hooks */
int ygg_quic_test_force_key_update(iw_conn *c);
int ygg_quic_test_key_phase(iw_conn *c, int *tx_kp, int *rx_kp);
int ygg_quic_test_rx_key_updates(iw_conn *c);
int ygg_quic_test_tx_key_updates(iw_conn *c);
/* RFC 9000 §7.3: make the next ygg_quic_dial use a zero-length SCID */
void ygg_quic_test_set_zero_scid(int on);

#endif /* YGGDRASIL_QUIC_H */

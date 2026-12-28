/* Yggdrasil 0.5.x signed TCP link metadata handshake. */
#ifndef YGGDRASIL_PEER_HANDSHAKE_H
#define YGGDRASIL_PEER_HANDSHAKE_H
#include <stddef.h>
#include <stdint.h>
#include "ironwood/iw_conn.h"
#include "ironwood/iw_types.h"
#define YGG_PEER_PROTOCOL_VERSION_MAJOR 0u
#define YGG_PEER_PROTOCOL_VERSION_MINOR 5u
#define YGG_PEER_PASSWORD_MAX 64u
#define YGG_PEER_HANDSHAKE_TIMEOUT_MS 6000u
typedef struct ygg_peer_metadata {
    iw_pubkey public_key;
    uint8_t priority;
    uint16_t major_version;
    uint16_t minor_version;
} ygg_peer_metadata;
typedef enum ygg_peer_handshake_result {
    YGG_PEER_HANDSHAKE_OK = 0,
    YGG_PEER_HANDSHAKE_ERR_ARGUMENT = -1,
    YGG_PEER_HANDSHAKE_ERR_IO = -2,
    YGG_PEER_HANDSHAKE_ERR_MALFORMED = -3,
    YGG_PEER_HANDSHAKE_ERR_SIGNATURE = -4,
    YGG_PEER_HANDSHAKE_ERR_VERSION = -5,
    YGG_PEER_HANDSHAKE_ERR_PUBLIC_KEY = -6,
    YGG_PEER_HANDSHAKE_ERR_PIN = -7,
    YGG_PEER_HANDSHAKE_ERR_NOMEM = -8,
    YGG_PEER_HANDSHAKE_ERR_HASHLEN = -9
} ygg_peer_handshake_result;
int ygg_peer_metadata_encode(const uint8_t local_private_key[IW_PRIVKEY_SIZE],
                             uint8_t priority, const uint8_t *password,
                             size_t password_length, uint8_t *output,
                             size_t output_capacity, size_t *output_length);
int ygg_peer_metadata_decode(const uint8_t *input, size_t input_length,
                             const uint8_t *password, size_t password_length,
                             ygg_peer_metadata *remote);
/* On failure the stream is left caller-owned; caller should close it. */
/* Transport flavour for Go-style handshake error texts (F-32):
 * STREAM reproduces io.ReadFull-over-net.Conn errors; WEBSOCKET
 * reproduces coder/websocket frame-reader errors. */
enum {
    YGG_PEER_LINK_STREAM = 0,
    YGG_PEER_LINK_WEBSOCKET = 1
};
int ygg_peer_handshake(iw_conn *connection,
                       const uint8_t local_private_key[IW_PRIVKEY_SIZE],
                       uint8_t local_priority, const uint8_t *password,
                       size_t password_length, const iw_pubkey *pinned_keys,
                       size_t pinned_key_count, ygg_peer_metadata *remote);
/* As ygg_peer_handshake, but on failure fills err_text (when non-NULL)
 * with the message Go's links.handler would report as the peer's
 * last_error for this transport. */
int ygg_peer_handshake_ex(iw_conn *connection,
                          const uint8_t local_private_key[IW_PRIVKEY_SIZE],
                          uint8_t local_priority, const uint8_t *password,
                          size_t password_length, const iw_pubkey *pinned_keys,
                          size_t pinned_key_count, ygg_peer_metadata *remote,
                          int transport, char *err_text, size_t err_text_cap);
const char *ygg_peer_handshake_strerror(int result);
#endif

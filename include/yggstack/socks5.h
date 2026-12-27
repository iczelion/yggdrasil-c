/* Incremental SOCKS5 protocol codec for the no-TUN IPv6 gateway. */
#ifndef YGGDRASIL_SOCKS5_H
#define YGGDRASIL_SOCKS5_H

#include <stddef.h>
#include <stdint.h>

typedef struct ygg_socks5_session ygg_socks5_session;

typedef enum ygg_socks5_result {
    YGG_SOCKS5_NEED_MORE = 0,
    YGG_SOCKS5_METHOD_REPLY_READY = 1,
    YGG_SOCKS5_METHOD_REJECTED = 2,
    YGG_SOCKS5_REQUEST_READY = 3,
    YGG_SOCKS5_PROTOCOL_REJECTED = 4,
    YGG_SOCKS5_ERR_ARGUMENT = -1,
    YGG_SOCKS5_ERR_NOMEM = -2,
    YGG_SOCKS5_ERR_STATE = -3
} ygg_socks5_result;

typedef enum ygg_socks5_command {
    YGG_SOCKS5_CMD_CONNECT = 1,
    YGG_SOCKS5_CMD_BIND = 2,
    YGG_SOCKS5_CMD_UDP_ASSOCIATE = 3
} ygg_socks5_command;

typedef enum ygg_socks5_address_type {
    YGG_SOCKS5_ATYP_IPV4 = 1,
    YGG_SOCKS5_ATYP_DOMAIN = 3,
    YGG_SOCKS5_ATYP_IPV6 = 4
} ygg_socks5_address_type;

typedef enum ygg_socks5_reply_code {
    YGG_SOCKS5_REP_SUCCEEDED = 0,
    YGG_SOCKS5_REP_GENERAL_FAILURE = 1,
    YGG_SOCKS5_REP_NOT_ALLOWED = 2,
    YGG_SOCKS5_REP_NETWORK_UNREACHABLE = 3,
    YGG_SOCKS5_REP_HOST_UNREACHABLE = 4,
    YGG_SOCKS5_REP_CONNECTION_REFUSED = 5,
    YGG_SOCKS5_REP_TTL_EXPIRED = 6,
    YGG_SOCKS5_REP_COMMAND_NOT_SUPPORTED = 7,
    YGG_SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED = 8
} ygg_socks5_reply_code;

typedef struct ygg_socks5_request {
    uint8_t command;
    uint8_t address_type;
    uint8_t address[16]; /* IPv4 occupies the first 4 bytes. */
    char domain[256];
    size_t domain_length;
    uint16_t port;       /* host byte order */
} ygg_socks5_request;

#define YGG_SOCKS5_METHOD_NO_AUTH 0x00u
#define YGG_SOCKS5_METHOD_NONE_ACCEPTABLE 0xffu
#define YGG_SOCKS5_REPLY_IPV4_SIZE 10u
#define YGG_SOCKS5_REPLY_IPV6_SIZE 22u

/* A session handles one SOCKS5 greeting and one request. It is single-thread
 * affine; callers own and must destroy it. */
ygg_socks5_session *ygg_socks5_session_create(void);
void ygg_socks5_session_destroy(ygg_socks5_session *session);

/* Feed arbitrary stream fragments. `consumed` reports how many bytes belong
 * to the current protocol message; trailing bytes are left to the caller.
 * The parser supports IPv4, IPv6, and domain-name request addresses. */
ygg_socks5_result ygg_socks5_feed(ygg_socks5_session *session,
                                    const uint8_t *input, size_t input_length,
                                    size_t *consumed);

/* Read the two-byte method-selection response once after METHOD_REPLY_READY
 * or METHOD_REJECTED. Returns 1 if present, otherwise 0. */
int ygg_socks5_take_method_reply(ygg_socks5_session *session,
                                 uint8_t output[2]);

/* The request pointer is borrowed from the session and becomes valid after
 * REQUEST_READY. */
ygg_socks5_result ygg_socks5_get_request(const ygg_socks5_session *session,
                                          const ygg_socks5_request **request_out);

/* Nonzero only after PROTOCOL_REJECTED. Returns an RFC 1928 REP code. */
uint8_t ygg_socks5_rejection_code(const ygg_socks5_session *session);

/* things-go debug-log parity (TODO T21): for terminal parse failures
 * with no reply (bad greeting/request version, unrecognized address
 * type) this returns the exact error string things-go's Serve loop
 * logs after the "server: " prefix; empty string otherwise. */
const char *ygg_socks5_session_error_text(const ygg_socks5_session *session);

/* Format the things-go error for EOF in the current incomplete stage
 * (io.ReadAtLeast/ReadFull semantics: 0 bytes read -> "EOF", partial
 * -> "unexpected EOF", each at its own read stage). Returns 1 when a
 * message was written, 0 when the session is not mid-message. */
int ygg_socks5_session_eof_text(const ygg_socks5_session *session,
                                char *output, size_t capacity);

/* Build a SOCKS5 reply with an IPv6 BND.ADDR. If bound_address is NULL, zeros
 * are emitted. `bound_port` is host byte order. Returns bytes written, or 0
 * if the output buffer is invalid/too small. */
size_t ygg_socks5_build_reply(uint8_t *output, size_t capacity,
                              uint8_t reply_code,
                              const uint8_t bound_address[16],
                              uint16_t bound_port);

/* IPv4 form used to advertise a host-socket UDP relay. Address bytes are in
 * network order and bound_port is in host byte order. */
size_t ygg_socks5_build_reply_ipv4(uint8_t *output, size_t capacity,
                                  uint8_t reply_code,
                                  const uint8_t bound_address[4],
                                  uint16_t bound_port);

#endif /* YGGDRASIL_SOCKS5_H */

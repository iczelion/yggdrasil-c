/* yggdrasil-c: minimal RFC 5389 STUN client (the subset needed for UDP
 * hole-punching candidate discovery) plus the `--stun-test` driver.
 *
 * Scope:
 *   - plain Binding Requests (no MESSAGE-INTEGRITY, no long-term or
 *     short-term credentials),
 *   - XOR-MAPPED-ADDRESS (0x0020) decoding with MAPPED-ADDRESS (0x0001)
 *     fallback for RFC 3489 servers; IPv4 results only,
 *   - queries run over a caller-owned, already bound UDP socket so the
 *     learned mapping is the one of the very socket that will later
 *     carry punching/KCP traffic (one socket per endpoint).
 *
 * This module belongs to the C-only udp+kcp link extension — Go
 * yggdrasil has no STUN. See docs/peer-transport-compatibility.md.
 * Windows XP safe: only ws2_32 basics (socket/bind/sendto/recvfrom/
 * select/getaddrinfo); no inet_pton/inet_ntop (own dotted-quad
 * formatter below). */
#ifndef YGGDRASIL_STUN_CLIENT_H
#define YGGDRASIL_STUN_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#ifndef FD_SETSIZE
#define FD_SETSIZE 256
#endif
#include <winsock2.h>
typedef SOCKET ygg_stun_sock_t;
#define YGG_STUN_INVALID_SOCKET INVALID_SOCKET
#else
typedef int ygg_stun_sock_t;
#define YGG_STUN_INVALID_SOCKET (-1)
#endif

#define YGG_STUN_MAGIC_COOKIE 0x2112A442u
#define YGG_STUN_DEFAULT_PORT 3478u
#define YGG_STUN_REQUEST_LEN 20u

typedef struct ygg_stun_server {
    char host[128];
    uint16_t port; /* host order */
} ygg_stun_server;

/* Demux predicate: bytes [4..7] carry the magic cookie and the two
 * leading bits are zero (RFC 5389 section 6). */
int ygg_stun_is_packet(const uint8_t *buf, size_t len);

/* Build a 20-byte Binding Request for the given transaction id. */
void ygg_stun_build_binding_request(uint8_t out[YGG_STUN_REQUEST_LEN],
                                    const uint8_t txn_id[12]);

/* Parse a Binding Response: verify type (0x0101), magic cookie and
 * transaction id, then extract the reflexive address (XOR-MAPPED
 * preferred, MAPPED-ADDRESS fallback).
 * Returns 0 on success (outputs host order), -1 on validation/parse
 * failure, -2 when the response is valid STUN but carries no usable
 * IPv4 mapped address. */
int ygg_stun_parse_binding_response(const uint8_t *buf, size_t len,
                                    const uint8_t txn_id[12],
                                    uint32_t *ipv4_out, uint16_t *port_out);

/* Parse "host[:port]" (default port 3478). Bracketed IPv6 literals
 * ("[::1][:port]") are accepted as the host part. Returns 0 / -1. */
int ygg_stun_parse_server_spec(const char *text, ygg_stun_server *out);

/* Send one Binding Request over the bound socket `sock` to host:port
 * (resolved with getaddrinfo) and wait up to timeout_ms for a matching
 * response. Non-STUN or mismatched datagrams are ignored until the
 * deadline. Returns 0 on success, -1 otherwise. */
int ygg_stun_query(ygg_stun_sock_t sock, const char *host, uint16_t port,
                   uint32_t timeout_ms, uint32_t *ipv4_out,
                   uint16_t *port_out);

/* Try each server in order until one answers with a mapped address.
 * When used_out != NULL and the call succeeds, *used_out points at the
 * answering spec. Returns 0 on success, -1 when nobody answered. */
int ygg_stun_discover(ygg_stun_sock_t sock,
                      const ygg_stun_server *servers, size_t count,
                      uint32_t timeout_ms_each, uint32_t *ipv4_out,
                      uint16_t *port_out,
                      const ygg_stun_server **used_out);

/* Dotted-quad formatting of a host-order IPv4 address (XP has no
 * inet_ntop). buf must hold at least 16 bytes. */
void ygg_stun_format_ipv4(uint32_t ipv4_host_order, char *buf, size_t cap);

/* `--stun-test` driver shared by tests/test_stun.c and the daemon's
 * hidden pre-flag intercept in src/main.c. argv[0] is the
 * "-stun-test"/"--stun-test" token itself. Binds a UDP socket (option
 * --port N, default ephemeral), prints the local endpoint, then
 * queries the given server specs (defaults: stun.l.google.com:19302,
 * stun.cloudflare.com:3478) printing the reflexive IP:port.
 * Option --timeout MS sets the per-server budget (default 3000).
 * Returns the process exit code (0 = discovered, 1 = no answer,
 * 2 = usage error). */
int ygg_stun_test_cli(int argc, char **argv);

#endif /* YGGDRASIL_STUN_CLIENT_H */

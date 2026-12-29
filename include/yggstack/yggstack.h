/* yggstack-c: embeddable gateway runtime (Yggdrasil core + project netstack).
 * Mirrors upstream YggStack: the node core plus a userspace IPv6/TCP stack
 * and SOCKS5 gateway, without TUN/TAP. */
#ifndef YGGSTACK_H
#define YGGSTACK_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/config.h"

typedef struct yggstack yggstack;

typedef enum yggstack_result {
    YGGSTACK_OK = 0,
    YGGSTACK_ERR_ARGUMENT = -1,
    YGGSTACK_ERR_CONFIG = -2,
    YGGSTACK_ERR_NOMEM = -3,
    YGGSTACK_ERR_SOCKET = -4,
    YGGSTACK_ERR_RUNTIME = -5,
    YGGSTACK_ERR_LIMIT = -6
} yggstack_result;

typedef struct yggstack_error {
    char field[96];
    char message[192];
} yggstack_error;

/* config is borrowed and must stay valid until yggstack_destroy. */
yggstack_result yggstack_create(const ygg_config *config, yggstack **out,
                                yggstack_error *error);
/* Optional: receive the SOCKS server's things-go-parity debug lines
 * (TODO T21), preformatted. The callback itself decides on gating;
 * yggstack-c mirrors Go by passing one only at debug-enabled levels. */
/* level: YGGSTACK_LOG_ERROR for error-class lines (printed at every
 * level that enables errors, mirroring gologme Errorf) or
 * YGGSTACK_LOG_DEBUG for debug-class lines. */
#define YGGSTACK_LOG_ERROR 0
#define YGGSTACK_LOG_DEBUG 1
typedef void (*yggstack_log_fn)(void *context, int level,
                                const char *message);
void yggstack_set_log_callback(yggstack *stack, yggstack_log_fn fn,
                               void *context);

/* Optional, before start: bind the SOCKS5 gateway (port 0 = ephemeral). */
yggstack_result yggstack_set_socks(yggstack *stack,
                                   uint32_t bind_ipv4_host_order,
                                   uint16_t port);
/* Same, with an IPv6 bind address (bind_ipv6 may be all-zero for the
 * wildcard). Go net.Listen accepts both families for -socks. */
yggstack_result yggstack_set_socks6(yggstack *stack,
                                    const uint8_t bind_ipv6[16],
                                    uint16_t port);

/* Optional, before start: YggStack-style TCP forwards.
 * remote-tcp exposes ygg_port on the node address and relays each accepted
 * connection to host_ipv4_host_order:host_port. local-tcp listens on
 * listen_ipv4_host_order:listen_port (0 = ephemeral) and relays each accepted
 * connection to ygg_target:ygg_target_port. */
yggstack_result yggstack_add_remote_tcp(yggstack *stack, int ygg_port,
                                        int host_is_ipv6,
                                        uint32_t host_ipv4_host_order,
                                        const uint8_t host_ipv6[16],
                                        int host_port);
yggstack_result yggstack_add_local_tcp(yggstack *stack,
                                       uint32_t listen_ipv4_host_order,
                                       int listen_port,
                                       const uint8_t ygg_target[16],
                                       int ygg_target_port);
size_t yggstack_local_tcp_count(const yggstack *stack);
uint16_t yggstack_local_tcp_port(const yggstack *stack, size_t index);

/* Optional, before start: YggStack-style UDP forwards (same shapes as the
 * TCP ones: remote-udp exposes ygg_port and relays to a host target;
 * local-udp listens on the host and relays to a Yggdrasil UDP target). */
yggstack_result yggstack_add_remote_udp(yggstack *stack, int ygg_port,
                                        int host_is_ipv6,
                                        uint32_t host_ipv4_host_order,
                                        const uint8_t host_ipv6[16],
                                        int host_port);
yggstack_result yggstack_add_local_udp(yggstack *stack,
                                       uint32_t listen_ipv4_host_order,
                                       int listen_port,
                                       const uint8_t ygg_target[16],
                                       int ygg_target_port);
size_t yggstack_local_udp_count(const yggstack *stack);
uint16_t yggstack_local_udp_port(const yggstack *stack, size_t index);

/* Optional, before start: DNS nameserver ([Yggdrasil IPv6]:port) used by
 * the SOCKS5 gateway to resolve domain names (yggstack -nameserver). */
yggstack_result yggstack_set_nameserver(yggstack *stack,
                                        const uint8_t address[16],
                                        uint16_t port);

yggstack_result yggstack_start(yggstack *stack, yggstack_error *error);

/* Granular startup steps (the CLI front end drives these in Go order;
 * yggstack_start composes them for embedders). Each is idempotent. */
yggstack_result yggstack_start_node(yggstack *stack, yggstack_error *error);
yggstack_result yggstack_start_multicast(yggstack *stack,
                                         yggstack_error *error);
yggstack_result yggstack_stop_multicast(yggstack *stack);
/* Bind the configured SOCKS5 listener; os_error_out receives the host
 * errno on failure (may be NULL). */
yggstack_result yggstack_start_socks(yggstack *stack, int *os_error_out);
#ifndef _WIN32
/* Create the SOCKS5 server without a TCP listener; accepted AF_UNIX
 * connections are handed over with yggstack_socks_add_unix_client()
 * (which always takes ownership of the fd). */
yggstack_result yggstack_start_socks_unix(yggstack *stack,
                                          int *os_error_out);
int yggstack_socks_add_unix_client(yggstack *stack, int fd);
#endif
/* Start one registered forward by its per-protocol manager index. */
yggstack_result yggstack_start_tcp_forward(yggstack *stack, size_t index,
                                           int *os_error_out);
yggstack_result yggstack_start_udp_forward(yggstack *stack, size_t index,
                                           int *os_error_out);
yggstack_result yggstack_start_forwards(yggstack *stack,
                                        yggstack_error *error);

/* Embedded node access (admin API, diagnostics). */
struct ygg_node;
struct ygg_node *yggstack_get_node(yggstack *stack);
yggstack_result yggstack_run_once(yggstack *stack, uint32_t max_wait_ms);
void yggstack_request_stop(yggstack *stack); /* async-signal-safe */
int yggstack_stopping(const yggstack *stack);
yggstack_result yggstack_stop(yggstack *stack); /* idempotent */
void yggstack_destroy(yggstack *stack);

const uint8_t *yggstack_address(const yggstack *stack);
const uint8_t *yggstack_subnet(const yggstack *stack);
const uint8_t *yggstack_public_key(const yggstack *stack);
uint16_t yggstack_socks_port(const yggstack *stack);

#endif /* YGGSTACK_H */

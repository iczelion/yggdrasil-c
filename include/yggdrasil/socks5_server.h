/* Host-socket SOCKS5 TCP CONNECT gateway over the project-owned TCP stack. */
#ifndef YGGDRASIL_SOCKS5_SERVER_H
#define YGGDRASIL_SOCKS5_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/event_loop.h"
#include "yggdrasil/tcp_stack.h"

typedef struct ygg_socks5_server ygg_socks5_server;

typedef enum ygg_socks5_server_result {
    YGG_SOCKS5_SERVER_OK = 0,
    YGG_SOCKS5_SERVER_ERR_ARGUMENT = -1,
    YGG_SOCKS5_SERVER_ERR_SOCKET = -2,
    YGG_SOCKS5_SERVER_ERR_EVENT_LOOP = -3,
    YGG_SOCKS5_SERVER_ERR_NOMEM = -4
} ygg_socks5_server_result;

#define YGG_SOCKS5_SERVER_MAX_SESSIONS 32u
#define YGG_SOCKS5_SERVER_POLL_INTERVAL_MS 10u

/* Bind a nonblocking host IPv4 TCP listener. ipv4_host_order uses the usual
 * host-order value (for example 0x7f000001 for 127.0.0.1); port 0 asks the OS
 * for an ephemeral port. The server currently implements SOCKS5 TCP CONNECT
 * to IPv6 destinations only; IPv4/domain/UDP/BIND requests get RFC 1928 errors.
 *
 * The event loop, TCP stack, and their packet-input callback must be serialized
 * on the same thread. The server timer ticks the supplied TCP stack, so use one
 * server per stack. Call destroy before destroying the loop or stack. */
ygg_socks5_server_result ygg_socks5_server_create(
    ygg_event_loop *loop, ygg_tcp_stack *stack,
    uint32_t bind_ipv4_host_order, uint16_t port,
    ygg_socks5_server **server_out, int *os_error_out);
void ygg_socks5_server_destroy(ygg_socks5_server *server);
uint16_t ygg_socks5_server_port(const ygg_socks5_server *server);
size_t ygg_socks5_server_active_sessions(const ygg_socks5_server *server);
int ygg_socks5_server_last_os_error(const ygg_socks5_server *server);

#endif /* YGGDRASIL_SOCKS5_SERVER_H */

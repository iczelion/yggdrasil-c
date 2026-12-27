/* Host-socket SOCKS5 TCP/UDP gateway over the project-owned IPv6 stack. */
#ifndef YGGDRASIL_SOCKS5_SERVER_H
#define YGGDRASIL_SOCKS5_SERVER_H

#include <stddef.h>
#include <stdint.h>

#include "yggstack/event_loop.h"
#include "yggdrasil/netif.h"
#include "yggstack/tcp_stack.h"

typedef struct ygg_socks5_server ygg_socks5_server;

/* things-go debug-log parity (TODO T21): when set, the server reports
 * the same lines things-go's logger emits (each already formatted,
 * without the timestamp prefix). The host application gates on its own
 * debug level, mirroring yggstack-go passing WithLogger only when the
 * configured level enables debug. */
typedef void (*ygg_socks5_log_fn)(void *context, const char *message);
void ygg_socks5_server_set_logger(ygg_socks5_server *server,
                                  ygg_socks5_log_fn fn, void *context);

typedef enum ygg_socks5_server_result {
    YGG_SOCKS5_SERVER_OK = 0,
    YGG_SOCKS5_SERVER_ERR_ARGUMENT = -1,
    YGG_SOCKS5_SERVER_ERR_SOCKET = -2,
    YGG_SOCKS5_SERVER_ERR_EVENT_LOOP = -3,
    YGG_SOCKS5_SERVER_ERR_NOMEM = -4
} ygg_socks5_server_result;

#define YGG_SOCKS5_SERVER_MAX_SESSIONS 128u
#define YGG_SOCKS5_SERVER_POLL_INTERVAL_MS 2u /* was 10ms (T13) */

/* Bind a nonblocking host IPv4 TCP listener. ipv4_host_order uses the usual
 * host-order value (for example 0x7f000001 for 127.0.0.1); port 0 asks the OS
 * for an ephemeral port. CONNECT supports IPv6 literals and domain names that
 * resolve to IPv6. UDP ASSOCIATE relays IPv6 datagrams; fragmented and IPv4
 * target datagrams are dropped. BIND is unsupported.
 *
 * The event loop, TCP stack, netif, and their packet-input callback must be
 * serialized on the same thread. The server timer ticks the supplied TCP
 * stack, so use one server per stack. Packet input dispatches UDP packets to
 * ygg_socks5_server_udp_input(). Call destroy before destroying loop, stack,
 * or netif. */
ygg_socks5_server_result ygg_socks5_server_create(
    ygg_event_loop *loop, ygg_tcp_stack *stack, ygg_netif *netif,
    int bind_family, uint32_t bind_ipv4_host_order,
    const uint8_t bind_ipv6[16], uint16_t port,
    ygg_socks5_server **server_out, int *os_error_out);
/* Create the server without a TCP listener (for AF_UNIX front ends);
 * clients arrive via ygg_socks5_server_add_unix_client(). The poll timer
 * still ticks the TCP stack. */
ygg_socks5_server_result ygg_socks5_server_create_no_listener(
    ygg_event_loop *loop, ygg_tcp_stack *stack, ygg_netif *netif,
    ygg_socks5_server **server_out);
#ifndef _WIN32
/* Adopt an accepted AF_UNIX stream fd as a SOCKS client. The fd is always
 * consumed (closed on failure). Returns 1 when registered. UDP ASSOCIATE
 * over a unix connection fails with REP general failure, mirroring the Go
 * library (no TCP local address to derive the UDP bind from). */
int ygg_socks5_server_add_unix_client(ygg_socks5_server *server, int fd);
#endif
void ygg_socks5_server_destroy(ygg_socks5_server *server);
/* Optional Yggdrasil -nameserver for SOCKS5 domain resolution (AAAA over
 * the project UDP stack); without it only <64-hex>.pk.ygg names resolve. */
void ygg_socks5_server_set_nameserver(ygg_socks5_server *server,
                                      const uint8_t address[16],
                                      uint16_t port);
uint16_t ygg_socks5_server_port(const ygg_socks5_server *server);
size_t ygg_socks5_server_active_sessions(const ygg_socks5_server *server);
int ygg_socks5_server_last_os_error(const ygg_socks5_server *server);

/* Dispatch a validated incoming IPv6/UDP packet from the netif callback.
 * Unmatched, malformed, or unsolicited datagrams are silently dropped. */
void ygg_socks5_server_udp_input(ygg_socks5_server *server,
                                 const ygg_ip6_view *packet);

#endif /* YGGDRASIL_SOCKS5_SERVER_H */

/* yggdrasil-c: small cooperative TCP/IPv6 connection engine.
 * All stack APIs are single-thread-affine; serialize calls in the gateway
 * event loop. emit() must consume/copy the packet before it returns. */
#ifndef YGGDRASIL_TCP_STACK_H
#define YGGDRASIL_TCP_STACK_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/ip6.h"

typedef struct ygg_tcp_stack ygg_tcp_stack;
typedef struct ygg_tcp_listener ygg_tcp_listener;
typedef struct ygg_tcp_conn ygg_tcp_conn;

typedef enum ygg_tcp_conn_state {
    YGG_TCP_STATE_CLOSED = 0,
    YGG_TCP_STATE_SYN_SENT,
    YGG_TCP_STATE_SYN_RECEIVED,
    YGG_TCP_STATE_ESTABLISHED,
    YGG_TCP_STATE_FIN_WAIT_1,
    YGG_TCP_STATE_FIN_WAIT_2,
    YGG_TCP_STATE_CLOSE_WAIT,
    YGG_TCP_STATE_CLOSING,
    YGG_TCP_STATE_LAST_ACK,
    YGG_TCP_STATE_TIME_WAIT,
    YGG_TCP_STATE_FAILED
} ygg_tcp_conn_state;

typedef enum ygg_tcp_stack_result {
    YGG_TCP_STACK_OK = 0,
    YGG_TCP_STACK_WOULD_BLOCK = 1,
    YGG_TCP_STACK_EOF = 2,
    YGG_TCP_STACK_ERR_ARGUMENT = -1,
    YGG_TCP_STACK_ERR_NOMEM = -2,
    YGG_TCP_STACK_ERR_STATE = -3,
    YGG_TCP_STACK_ERR_PORT_IN_USE = -4,
    YGG_TCP_STACK_ERR_PACKET = -5,
    YGG_TCP_STACK_ERR_OUTPUT = -6,
    YGG_TCP_STACK_ERR_TIMEOUT = -7,
    YGG_TCP_STACK_ERR_RESET = -8,
    YGG_TCP_STACK_ERR_NO_PORT = -9
} ygg_tcp_stack_result;

/* Per-connection ring size (each direction). 64 KiB so the receive
 * window does not cap stream throughput at window/RTT (T13);
 * allocated per connection, so cost scales with live connections
 * only. Pure ACKs are batched (one per tick flush, as gVisor sends
 * one ACK per segment-processing wake); FIN, out-of-order and
 * window-reopen still ACK immediately. */
#define YGG_TCP_STACK_BUFFER_CAPACITY 65536U
#define YGG_TCP_STACK_DEFAULT_RTO_MS 1000U
#define YGG_TCP_STACK_SYN_MAX_RETRIES 6U
#define YGG_TCP_STACK_MAX_RETRIES 12U
#define YGG_TCP_STACK_TIME_WAIT_MS 60000U

typedef int (*ygg_tcp_emit_fn)(void *context,
                               const uint8_t *ipv6_packet, size_t length);

ygg_tcp_stack *ygg_tcp_stack_create(const uint8_t local_key[32], uint32_t mtu,
                                    ygg_tcp_emit_fn emit, void *context);
void ygg_tcp_stack_destroy(ygg_tcp_stack *stack);
const uint8_t *ygg_tcp_stack_address(const ygg_tcp_stack *stack);
uint32_t ygg_tcp_stack_mtu(const ygg_tcp_stack *stack);

/* Listener accept is nonblocking: WOULD_BLOCK means backlog is empty. */
ygg_tcp_listener *ygg_tcp_listen(ygg_tcp_stack *stack, uint16_t port,
                                 size_t backlog);
ygg_tcp_stack_result ygg_tcp_listener_close(ygg_tcp_listener *listener);
ygg_tcp_stack_result ygg_tcp_accept(ygg_tcp_listener *listener,
                                    ygg_tcp_conn **connection_out);

/* local_port==0 chooses an ephemeral port. Connect is asynchronous: it
 * returns with state SYN_SENT; call input()/tick() until state changes. */
ygg_tcp_stack_result ygg_tcp_connect(ygg_tcp_stack *stack,
                                     const uint8_t destination[16],
                                     uint16_t destination_port,
                                     uint16_t local_port, uint64_t now_ms,
                                     ygg_tcp_conn **connection_out);

/* Feed a previously validated IPv6 packet from ygg_netif. */
ygg_tcp_stack_result ygg_tcp_stack_input(ygg_tcp_stack *stack,
                                         const ygg_ip6_view *packet,
                                         uint64_t now_ms);
/* Retransmission timers, TIME_WAIT expiry, and pending send progress. */
ygg_tcp_stack_result ygg_tcp_stack_tick(ygg_tcp_stack *stack,
                                        uint64_t now_ms);

/* Nonblocking stream operations. write() queues up to available send-buffer
 * space; read() drains received bytes. */
ygg_tcp_stack_result ygg_tcp_write(ygg_tcp_conn *connection,
                                   const void *data, size_t length,
                                   size_t *accepted, uint64_t now_ms);
ygg_tcp_stack_result ygg_tcp_read(ygg_tcp_conn *connection,
                                  void *buffer, size_t capacity,
                                  size_t *received, uint64_t now_ms);
/* Graceful close from ESTABLISHED/CLOSE_WAIT. Closing a connection in
 * SYN_SENT/SYN_RECEIVED aborts the handshake (state FAILED, error RESET)
 * so embryonic connections can be reclaimed immediately. */
ygg_tcp_stack_result ygg_tcp_close(ygg_tcp_conn *connection,
                                   uint64_t now_ms);

/* Release only after CLOSED or FAILED. Stack destroy releases all remaining
 * listeners and connections. */
ygg_tcp_stack_result ygg_tcp_conn_release(ygg_tcp_conn *connection);
ygg_tcp_conn_state ygg_tcp_conn_get_state(const ygg_tcp_conn *connection);
ygg_tcp_stack_result ygg_tcp_conn_get_error(const ygg_tcp_conn *connection);
uint16_t ygg_tcp_conn_local_port(const ygg_tcp_conn *connection);
uint16_t ygg_tcp_conn_remote_port(const ygg_tcp_conn *connection);
const uint8_t *ygg_tcp_conn_remote_address(const ygg_tcp_conn *connection);

#endif /* YGGDRASIL_TCP_STACK_H */

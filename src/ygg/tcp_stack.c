/* yggdrasil-c: cooperative, allocation-bounded TCP over the virtual IPv6 netif.
 * Scope: IPv6 base-header TCP only; one outstanding data segment per flow,
 * cumulative ACKs, a fixed receive window, retransmission, and orderly FIN. */
#include "yggdrasil/tcp_stack.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/tcp_wire.h"
#include "ironwood/iw_crypto.h"

#include <stdlib.h>
#include <string.h>

#define YGG_TCP_DEFAULT_MSS 1220u
#define YGG_TCP_MAX_BACKLOG 128u
#define YGG_TCP_EPHEMERAL_FIRST 49152u
#define YGG_TCP_EPHEMERAL_LAST 65535u
#define YGG_TCP_MAX_RTO_MS 60000u

typedef enum ygg_tcp_out_kind {
    YGG_TCP_OUT_NONE = 0,
    YGG_TCP_OUT_SYN,
    YGG_TCP_OUT_DATA,
    YGG_TCP_OUT_FIN
} ygg_tcp_out_kind;

struct ygg_tcp_listener {
    struct ygg_tcp_listener *next;
    struct ygg_tcp_stack *stack;
    uint16_t port;
    size_t backlog;
    size_t backlog_count;
    int closed;
    struct ygg_tcp_conn *accept_head;
    struct ygg_tcp_conn *accept_tail;
};

struct ygg_tcp_conn {
    struct ygg_tcp_conn *next;
    struct ygg_tcp_conn *accept_next;
    struct ygg_tcp_stack *stack;
    struct ygg_tcp_listener *listener;
    uint8_t remote_address[16];
    uint16_t local_port;
    uint16_t remote_port;
    ygg_tcp_conn_state state;
    ygg_tcp_stack_result error;

    uint32_t iss;
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint32_t out_seq;
    size_t out_length;
    ygg_tcp_out_kind out_kind;
    uint64_t retransmit_at;
    uint64_t time_wait_until;
    uint32_t rto_ms;
    unsigned retries;

    uint16_t peer_mss;
    uint16_t peer_window;
    uint8_t *tx_buffer;
    size_t tx_head;
    size_t tx_length;
    uint8_t *rx_buffer;
    size_t rx_head;
    size_t rx_length;

    int listener_counted;
    int accept_queued;
    int user_accepted;
    int close_requested;
    int local_fin_acked;
    int remote_fin;
};

struct ygg_tcp_stack {
    uint8_t local_key[32];
    uint8_t local_address[16];
    uint32_t mtu;
    uint16_t local_mss;
    uint16_t next_ephemeral;
    ygg_tcp_emit_fn emit;
    void *context;
    uint8_t *scratch;
    ygg_tcp_conn *connections;
    ygg_tcp_listener *listeners;
};

static int seq_after(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) > 0;
}

static uint16_t receive_window(const ygg_tcp_conn *connection)
{
    size_t available = YGG_TCP_STACK_BUFFER_CAPACITY - connection->rx_length;
    if (available > 65535u)
        available = 65535u;
    return (uint16_t)available;
}

static void ring_write(uint8_t *buffer, size_t capacity, size_t head,
                       size_t current_length, const uint8_t *data, size_t length)
{
    size_t tail = (head + current_length) % capacity;
    size_t first = capacity - tail;
    if (first > length)
        first = length;
    if (first != 0)
        memcpy(buffer + tail, data, first);
    if (length > first)
        memcpy(buffer, data + first, length - first);
}

static void ring_read(const uint8_t *buffer, size_t capacity, size_t head,
                      uint8_t *out, size_t length)
{
    size_t first = capacity - head;
    if (first > length)
        first = length;
    if (first != 0)
        memcpy(out, buffer + head, first);
    if (length > first)
        memcpy(out + first, buffer, length - first);
}

static ygg_tcp_conn *connection_allocate(ygg_tcp_stack *stack)
{
    ygg_tcp_conn *connection = (ygg_tcp_conn *)calloc(1, sizeof *connection);
    if (connection == NULL)
        return NULL;
    connection->tx_buffer = (uint8_t *)malloc(YGG_TCP_STACK_BUFFER_CAPACITY);
    connection->rx_buffer = (uint8_t *)malloc(YGG_TCP_STACK_BUFFER_CAPACITY);
    if (connection->tx_buffer == NULL || connection->rx_buffer == NULL) {
        free(connection->tx_buffer);
        free(connection->rx_buffer);
        free(connection);
        return NULL;
    }
    connection->stack = stack;
    connection->state = YGG_TCP_STATE_CLOSED;
    connection->error = YGG_TCP_STACK_OK;
    connection->rto_ms = YGG_TCP_STACK_DEFAULT_RTO_MS;
    connection->peer_mss = (uint16_t)YGG_TCP_DEFAULT_MSS;
    connection->peer_window = 65535u;
    connection->next = stack->connections;
    stack->connections = connection;
    return connection;
}

static void connection_memory_free(ygg_tcp_conn *connection)
{
    free(connection->tx_buffer);
    free(connection->rx_buffer);
    free(connection);
}

static void listener_detach(ygg_tcp_conn *connection)
{
    ygg_tcp_listener *listener = connection->listener;
    if (listener == NULL)
        return;
    if (connection->accept_queued) {
        ygg_tcp_conn **cursor = &listener->accept_head;
        while (*cursor != NULL && *cursor != connection)
            cursor = &(*cursor)->accept_next;
        if (*cursor == connection) {
            *cursor = connection->accept_next;
            if (listener->accept_tail == connection) {
                ygg_tcp_conn *tail = listener->accept_head;
                while (tail != NULL && tail->accept_next != NULL)
                    tail = tail->accept_next;
                listener->accept_tail = tail;
            }
        }
        connection->accept_queued = 0;
        connection->accept_next = NULL;
    }
    if (connection->listener_counted) {
        if (listener->backlog_count != 0)
            listener->backlog_count--;
        connection->listener_counted = 0;
    }
    connection->listener = NULL;
}

static void connection_fail(ygg_tcp_conn *connection,
                            ygg_tcp_stack_result error)
{
    if (connection == NULL || connection->state == YGG_TCP_STATE_CLOSED ||
        connection->state == YGG_TCP_STATE_FAILED)
        return;
    listener_detach(connection);
    connection->out_kind = YGG_TCP_OUT_NONE;
    connection->out_length = 0;
    connection->state = YGG_TCP_STATE_FAILED;
    connection->error = error;
}

static ygg_tcp_conn *find_connection(ygg_tcp_stack *stack,
                                     const uint8_t remote_address[16],
                                     uint16_t local_port,
                                     uint16_t remote_port)
{
    ygg_tcp_conn *connection;
    for (connection = stack->connections; connection != NULL;
         connection = connection->next) {
        if (connection->state == YGG_TCP_STATE_CLOSED ||
            connection->state == YGG_TCP_STATE_FAILED)
            continue;
        if (connection->local_port == local_port &&
            connection->remote_port == remote_port &&
            memcmp(connection->remote_address, remote_address, 16) == 0)
            return connection;
    }
    return NULL;
}

static ygg_tcp_listener *find_listener(ygg_tcp_stack *stack, uint16_t port)
{
    ygg_tcp_listener *listener;
    for (listener = stack->listeners; listener != NULL; listener = listener->next) {
        if (!listener->closed && listener->port == port)
            return listener;
    }
    return NULL;
}

static int local_port_in_use(const ygg_tcp_stack *stack, uint16_t port)
{
    const ygg_tcp_listener *listener;
    const ygg_tcp_conn *connection;
    for (listener = stack->listeners; listener != NULL; listener = listener->next) {
        if (!listener->closed && listener->port == port)
            return 1;
    }
    for (connection = stack->connections; connection != NULL;
         connection = connection->next) {
        if (connection->state != YGG_TCP_STATE_CLOSED &&
            connection->state != YGG_TCP_STATE_FAILED &&
            connection->local_port == port)
            return 1;
    }
    return 0;
}

static uint16_t allocate_ephemeral_port(ygg_tcp_stack *stack)
{
    unsigned i;
    for (i = 0; i <= (unsigned)(YGG_TCP_EPHEMERAL_LAST -
                                YGG_TCP_EPHEMERAL_FIRST); i++) {
        uint16_t candidate = stack->next_ephemeral;
        if (stack->next_ephemeral == YGG_TCP_EPHEMERAL_LAST)
            stack->next_ephemeral = YGG_TCP_EPHEMERAL_FIRST;
        else
            stack->next_ephemeral++;
        if (!local_port_in_use(stack, candidate))
            return candidate;
    }
    return 0;
}

static ygg_tcp_stack_result emit_segment(ygg_tcp_stack *stack,
                                         const uint8_t source[16],
                                         const uint8_t destination[16],
                                         uint16_t source_port,
                                         uint16_t destination_port,
                                         uint32_t sequence,
                                         uint32_t acknowledgment,
                                         uint16_t flags,
                                         uint16_t window,
                                         const uint8_t *options,
                                         size_t options_length,
                                         const uint8_t *payload,
                                         size_t payload_length)
{
    size_t tcp_length = 0, ipv6_length = 0;
    ygg_tcp_result tcp_result;
    ygg_ip6_result ip_result;

    tcp_result = ygg_tcp_build(stack->scratch + YGG_IP6_HEADER_SIZE,
                               stack->mtu - YGG_IP6_HEADER_SIZE,
                               &tcp_length, source, destination,
                               source_port, destination_port, sequence,
                               acknowledgment, flags, window, 0,
                               options, options_length, payload, payload_length);
    if (tcp_result != YGG_TCP_OK)
        return YGG_TCP_STACK_ERR_PACKET;
    ip_result = ygg_ip6_build(stack->scratch, stack->mtu, &ipv6_length,
                              source, destination, 0, 0, YGG_IP6_NH_TCP,
                              YGG_IP6_DEFAULT_HOP_LIMIT,
                              stack->scratch + YGG_IP6_HEADER_SIZE, tcp_length);
    if (ip_result != YGG_IP6_OK)
        return YGG_TCP_STACK_ERR_PACKET;
    if (stack->emit(stack->context, stack->scratch, ipv6_length) != 0)
        return YGG_TCP_STACK_ERR_OUTPUT;
    return YGG_TCP_STACK_OK;
}

static ygg_tcp_stack_result send_ack(ygg_tcp_conn *connection)
{
    return emit_segment(connection->stack, connection->stack->local_address,
                        connection->remote_address, connection->local_port,
                        connection->remote_port, connection->snd_nxt,
                        connection->rcv_nxt, YGG_TCP_FLAG_ACK,
                        receive_window(connection), NULL, 0, NULL, 0);
}

static ygg_tcp_stack_result send_outstanding(ygg_tcp_conn *connection)
{
    uint16_t flags = 0;
    uint32_t acknowledgment = 0;
    uint16_t window = receive_window(connection);
    uint8_t mss_option[4];
    const uint8_t *options = NULL;
    size_t options_length = 0;
    const uint8_t *payload = NULL;
    size_t payload_length = 0;

    switch (connection->out_kind) {
    case YGG_TCP_OUT_SYN:
        flags = YGG_TCP_FLAG_SYN;
        if (connection->state == YGG_TCP_STATE_SYN_RECEIVED) {
            flags |= YGG_TCP_FLAG_ACK;
            acknowledgment = connection->rcv_nxt;
        }
        mss_option[0] = 2;
        mss_option[1] = 4;
        mss_option[2] = (uint8_t)(connection->stack->local_mss >> 8);
        mss_option[3] = (uint8_t)connection->stack->local_mss;
        options = mss_option;
        options_length = sizeof mss_option;
        break;
    case YGG_TCP_OUT_DATA:
        flags = YGG_TCP_FLAG_ACK | YGG_TCP_FLAG_PSH;
        acknowledgment = connection->rcv_nxt;
        payload = connection->tx_buffer + connection->tx_head;
        payload_length = connection->out_length;
        break;
    case YGG_TCP_OUT_FIN:
        flags = YGG_TCP_FLAG_ACK | YGG_TCP_FLAG_FIN;
        acknowledgment = connection->rcv_nxt;
        break;
    case YGG_TCP_OUT_NONE:
    default:
        return YGG_TCP_STACK_ERR_STATE;
    }
    return emit_segment(connection->stack, connection->stack->local_address,
                        connection->remote_address, connection->local_port,
                        connection->remote_port, connection->out_seq,
                        acknowledgment, flags, window, options,
                        options_length, payload, payload_length);
}

static ygg_tcp_stack_result start_outstanding(ygg_tcp_conn *connection,
                                              ygg_tcp_out_kind kind,
                                              size_t length,
                                              uint64_t now_ms)
{
    ygg_tcp_stack_result result;
    if (connection->out_kind != YGG_TCP_OUT_NONE)
        return YGG_TCP_STACK_ERR_STATE;
    connection->out_kind = kind;
    connection->out_length = length;
    connection->out_seq = connection->snd_nxt;
    if (kind == YGG_TCP_OUT_SYN || kind == YGG_TCP_OUT_FIN)
        connection->snd_nxt++;
    else if (kind == YGG_TCP_OUT_DATA)
        connection->snd_nxt += (uint32_t)length;
    connection->rto_ms = YGG_TCP_STACK_DEFAULT_RTO_MS;
    connection->retries = 0;
    connection->retransmit_at = now_ms + connection->rto_ms;
    result = send_outstanding(connection);
    if (result != YGG_TCP_STACK_OK)
        connection_fail(connection, result);
    return result;
}

static ygg_tcp_stack_result send_reset(ygg_tcp_stack *stack,
                                       const ygg_ip6_view *ip,
                                       const ygg_tcp_view *tcp)
{
    uint16_t flags;
    uint32_t sequence = 0;
    uint32_t acknowledgment = 0;
    if ((tcp->flags & YGG_TCP_FLAG_ACK) != 0) {
        flags = YGG_TCP_FLAG_RST;
        sequence = tcp->acknowledgment;
    } else {
        flags = YGG_TCP_FLAG_RST | YGG_TCP_FLAG_ACK;
        acknowledgment = tcp->sequence + (uint32_t)tcp->payload_length;
        if ((tcp->flags & YGG_TCP_FLAG_SYN) != 0)
            acknowledgment++;
        if ((tcp->flags & YGG_TCP_FLAG_FIN) != 0)
            acknowledgment++;
    }
    return emit_segment(stack, ip->destination, ip->source,
                        tcp->destination_port, tcp->source_port,
                        sequence, acknowledgment, flags, 0, NULL, 0, NULL, 0);
}

static void set_peer_options(ygg_tcp_conn *connection,
                             const ygg_tcp_options *options)
{
    uint16_t mss = (uint16_t)YGG_TCP_DEFAULT_MSS;
    if (options->has_mss && options->mss != 0)
        mss = options->mss;
    if (mss > connection->stack->local_mss)
        mss = connection->stack->local_mss;
    if (mss == 0)
        mss = 1;
    connection->peer_mss = mss;
}

static ygg_tcp_stack_result enqueue_accept(ygg_tcp_conn *connection)
{
    ygg_tcp_listener *listener = connection->listener;
    if (listener == NULL || listener->closed || !connection->listener_counted) {
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_ERR_RESET;
    }
    connection->accept_next = NULL;
    if (listener->accept_tail != NULL)
        listener->accept_tail->accept_next = connection;
    else
        listener->accept_head = connection;
    listener->accept_tail = connection;
    connection->accept_queued = 1;
    return YGG_TCP_STACK_OK;
}

static ygg_tcp_stack_result send_fin(ygg_tcp_conn *connection,
                                     uint64_t now_ms)
{
    if (connection->out_kind != YGG_TCP_OUT_NONE)
        return YGG_TCP_STACK_ERR_STATE;
    if (connection->state == YGG_TCP_STATE_ESTABLISHED)
        connection->state = YGG_TCP_STATE_FIN_WAIT_1;
    else if (connection->state == YGG_TCP_STATE_CLOSE_WAIT)
        connection->state = YGG_TCP_STATE_LAST_ACK;
    else
        return YGG_TCP_STACK_ERR_STATE;
    return start_outstanding(connection, YGG_TCP_OUT_FIN, 0, now_ms);
}

static ygg_tcp_stack_result send_next(ygg_tcp_conn *connection,
                                      uint64_t now_ms)
{
    size_t contiguous, length, in_flight;
    if (connection->state != YGG_TCP_STATE_ESTABLISHED &&
        connection->state != YGG_TCP_STATE_CLOSE_WAIT)
        return YGG_TCP_STACK_OK;
    if (connection->out_kind != YGG_TCP_OUT_NONE)
        return YGG_TCP_STACK_OK;

    if (connection->tx_length != 0 && connection->peer_window != 0) {
        in_flight = (uint32_t)(connection->snd_nxt - connection->snd_una);
        if (in_flight < connection->peer_window) {
            contiguous = YGG_TCP_STACK_BUFFER_CAPACITY - connection->tx_head;
            length = connection->tx_length;
            if (length > contiguous)
                length = contiguous;
            if (length > connection->peer_mss)
                length = connection->peer_mss;
            if (length > connection->stack->local_mss)
                length = connection->stack->local_mss;
            if (length > (size_t)(connection->peer_window - in_flight))
                length = (size_t)(connection->peer_window - in_flight);
            if (length != 0)
                return start_outstanding(connection, YGG_TCP_OUT_DATA,
                                         length, now_ms);
        }
    }
    if (connection->close_requested && connection->tx_length == 0)
        return send_fin(connection, now_ms);
    return YGG_TCP_STACK_OK;
}

static void connection_acknowledged_fin(ygg_tcp_conn *connection,
                                        uint64_t now_ms)
{
    connection->local_fin_acked = 1;
    if (connection->state == YGG_TCP_STATE_FIN_WAIT_1) {
        if (connection->remote_fin) {
            connection->state = YGG_TCP_STATE_TIME_WAIT;
            connection->time_wait_until = now_ms + YGG_TCP_STACK_TIME_WAIT_MS;
        } else {
            connection->state = YGG_TCP_STATE_FIN_WAIT_2;
        }
    } else if (connection->state == YGG_TCP_STATE_CLOSING) {
        connection->state = YGG_TCP_STATE_TIME_WAIT;
        connection->time_wait_until = now_ms + YGG_TCP_STACK_TIME_WAIT_MS;
    } else if (connection->state == YGG_TCP_STATE_LAST_ACK) {
        connection->state = YGG_TCP_STATE_CLOSED;
    }
}

static ygg_tcp_stack_result process_ack(ygg_tcp_conn *connection,
                                        const ygg_tcp_view *tcp,
                                        uint64_t now_ms)
{
    ygg_tcp_out_kind acknowledged_kind;
    size_t acknowledged_length;
    if ((tcp->flags & YGG_TCP_FLAG_ACK) == 0)
        return YGG_TCP_STACK_OK;
    connection->peer_window = tcp->window;
    if (!seq_after(tcp->acknowledgment, connection->snd_una) ||
        seq_after(tcp->acknowledgment, connection->snd_nxt))
        return YGG_TCP_STACK_OK;

    connection->snd_una = tcp->acknowledgment;
    if (connection->out_kind == YGG_TCP_OUT_NONE) {
        return send_next(connection, now_ms);
    }
    if (tcp->acknowledgment != connection->snd_nxt) {
        connection->retransmit_at = now_ms + connection->rto_ms;
        return YGG_TCP_STACK_OK; /* partial ACK; retransmit the original range */
    }

    acknowledged_kind = connection->out_kind;
    acknowledged_length = connection->out_length;
    connection->out_kind = YGG_TCP_OUT_NONE;
    connection->out_length = 0;
    connection->retries = 0;
    connection->rto_ms = YGG_TCP_STACK_DEFAULT_RTO_MS;
    if (acknowledged_kind == YGG_TCP_OUT_DATA) {
        connection->tx_head = (connection->tx_head + acknowledged_length) %
                              YGG_TCP_STACK_BUFFER_CAPACITY;
        connection->tx_length -= acknowledged_length;
    } else if (acknowledged_kind == YGG_TCP_OUT_FIN) {
        connection_acknowledged_fin(connection, now_ms);
    }
    return send_next(connection, now_ms);
}

static void remote_fin_received(ygg_tcp_conn *connection, uint64_t now_ms)
{
    connection->remote_fin = 1;
    switch (connection->state) {
    case YGG_TCP_STATE_ESTABLISHED:
        connection->state = YGG_TCP_STATE_CLOSE_WAIT;
        break;
    case YGG_TCP_STATE_FIN_WAIT_1:
        if (connection->local_fin_acked) {
            connection->state = YGG_TCP_STATE_TIME_WAIT;
            connection->time_wait_until = now_ms + YGG_TCP_STACK_TIME_WAIT_MS;
        } else {
            connection->state = YGG_TCP_STATE_CLOSING;
        }
        break;
    case YGG_TCP_STATE_FIN_WAIT_2:
        connection->state = YGG_TCP_STATE_TIME_WAIT;
        connection->time_wait_until = now_ms + YGG_TCP_STACK_TIME_WAIT_MS;
        break;
    default:
        break;
    }
}

static ygg_tcp_stack_result process_payload_fin(ygg_tcp_conn *connection,
                                               const ygg_tcp_view *tcp,
                                               uint64_t now_ms)
{
    size_t available, accepted;
    int has_fin = (tcp->flags & YGG_TCP_FLAG_FIN) != 0;

    if (tcp->payload_length == 0 && !has_fin)
        return YGG_TCP_STACK_OK;
    if (tcp->sequence != connection->rcv_nxt)
        return send_ack(connection); /* duplicate or out-of-order */

    available = YGG_TCP_STACK_BUFFER_CAPACITY - connection->rx_length;
    accepted = tcp->payload_length;
    if (accepted > available)
        accepted = available;
    if (accepted != 0) {
        ring_write(connection->rx_buffer, YGG_TCP_STACK_BUFFER_CAPACITY,
                   connection->rx_head, connection->rx_length,
                   tcp->payload, accepted);
        connection->rx_length += accepted;
        connection->rcv_nxt += (uint32_t)accepted;
    }
    if (accepted == tcp->payload_length && has_fin) {
        connection->rcv_nxt++;
        remote_fin_received(connection, now_ms);
    }
    return send_ack(connection);
}

static ygg_tcp_stack_result retransmit(ygg_tcp_conn *connection,
                                       uint64_t now_ms)
{
    ygg_tcp_stack_result result = send_outstanding(connection);
    if (result != YGG_TCP_STACK_OK) {
        connection_fail(connection, result);
        return result;
    }
    connection->retries++;
    if (connection->rto_ms < YGG_TCP_MAX_RTO_MS / 2u)
        connection->rto_ms *= 2u;
    else
        connection->rto_ms = YGG_TCP_MAX_RTO_MS;
    connection->retransmit_at = now_ms + connection->rto_ms;
    return YGG_TCP_STACK_OK;
}

static ygg_tcp_stack_result handle_new_syn(ygg_tcp_stack *stack,
                                           const ygg_ip6_view *ip,
                                           const ygg_tcp_view *tcp,
                                           uint64_t now_ms)
{
    ygg_tcp_listener *listener = find_listener(stack, tcp->destination_port);
    ygg_tcp_conn *connection;
    ygg_tcp_options options;
    uint8_t random_isn[4];
    ygg_tcp_result options_result;

    if (listener == NULL || listener->backlog_count >= listener->backlog)
        return send_reset(stack, ip, tcp);
    if ((tcp->flags & (YGG_TCP_FLAG_ACK | YGG_TCP_FLAG_FIN | YGG_TCP_FLAG_RST)) != 0)
        return send_reset(stack, ip, tcp);
    options_result = ygg_tcp_options_parse(tcp->options, tcp->options_length,
                                           &options);
    if (options_result != YGG_TCP_OK)
        return send_reset(stack, ip, tcp);
    connection = connection_allocate(stack);
    if (connection == NULL)
        return YGG_TCP_STACK_ERR_NOMEM;
    memcpy(connection->remote_address, ip->source, 16);
    connection->local_port = tcp->destination_port;
    connection->remote_port = tcp->source_port;
    connection->state = YGG_TCP_STATE_SYN_RECEIVED;
    connection->listener = listener;
    connection->listener_counted = 1;
    listener->backlog_count++;
    connection->rcv_nxt = tcp->sequence + 1;
    connection->peer_window = tcp->window;
    set_peer_options(connection, &options);
    iw_random_bytes(random_isn, sizeof random_isn);
    connection->iss = ((uint32_t)random_isn[0] << 24) |
                      ((uint32_t)random_isn[1] << 16) |
                      ((uint32_t)random_isn[2] << 8) |
                      (uint32_t)random_isn[3];
    connection->snd_una = connection->iss;
    connection->snd_nxt = connection->iss;
    if (start_outstanding(connection, YGG_TCP_OUT_SYN, 0, now_ms) !=
        YGG_TCP_STACK_OK)
        return YGG_TCP_STACK_ERR_OUTPUT;
    return YGG_TCP_STACK_OK;
}

static ygg_tcp_stack_result handle_syn_sent(ygg_tcp_conn *connection,
                                            const ygg_tcp_view *tcp,
                                            uint64_t now_ms)
{
    ygg_tcp_options options;
    if ((tcp->flags & YGG_TCP_FLAG_RST) != 0) {
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_OK;
    }
    if ((tcp->flags & (YGG_TCP_FLAG_SYN | YGG_TCP_FLAG_ACK)) !=
        (YGG_TCP_FLAG_SYN | YGG_TCP_FLAG_ACK))
        return YGG_TCP_STACK_OK; /* simultaneous open is not implemented */
    if (tcp->acknowledgment != connection->snd_nxt ||
        connection->out_kind != YGG_TCP_OUT_SYN)
        return YGG_TCP_STACK_OK;
    if (ygg_tcp_options_parse(tcp->options, tcp->options_length, &options) !=
        YGG_TCP_OK) {
        connection_fail(connection, YGG_TCP_STACK_ERR_PACKET);
        return YGG_TCP_STACK_ERR_PACKET;
    }
    set_peer_options(connection, &options);
    connection->peer_window = tcp->window;
    connection->rcv_nxt = tcp->sequence + 1;
    connection->snd_una = tcp->acknowledgment;
    connection->out_kind = YGG_TCP_OUT_NONE;
    connection->out_length = 0;
    connection->retries = 0;
    connection->rto_ms = YGG_TCP_STACK_DEFAULT_RTO_MS;
    connection->state = YGG_TCP_STATE_ESTABLISHED;
    if (send_ack(connection) != YGG_TCP_STACK_OK) {
        connection_fail(connection, YGG_TCP_STACK_ERR_OUTPUT);
        return YGG_TCP_STACK_ERR_OUTPUT;
    }
    return process_payload_fin(connection, tcp, now_ms);
}

static ygg_tcp_stack_result handle_syn_received(ygg_tcp_conn *connection,
                                               const ygg_tcp_view *tcp,
                                               uint64_t now_ms)
{
    ygg_tcp_stack_result result;
    if ((tcp->flags & YGG_TCP_FLAG_RST) != 0) {
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_OK;
    }
    if ((tcp->flags & YGG_TCP_FLAG_SYN) != 0) {
        if (tcp->sequence + 1 == connection->rcv_nxt &&
            connection->out_kind == YGG_TCP_OUT_SYN)
            return retransmit(connection, now_ms);
        return send_ack(connection);
    }
    if ((tcp->flags & YGG_TCP_FLAG_ACK) == 0 ||
        tcp->acknowledgment != connection->snd_nxt ||
        tcp->sequence != connection->rcv_nxt)
        return send_ack(connection);

    connection->snd_una = tcp->acknowledgment;
    connection->peer_window = tcp->window;
    connection->out_kind = YGG_TCP_OUT_NONE;
    connection->out_length = 0;
    connection->retries = 0;
    connection->rto_ms = YGG_TCP_STACK_DEFAULT_RTO_MS;
    connection->state = YGG_TCP_STATE_ESTABLISHED;
    result = enqueue_accept(connection);
    if (result != YGG_TCP_STACK_OK)
        return result;
    return process_payload_fin(connection, tcp, now_ms);
}

static ygg_tcp_stack_result handle_established(ygg_tcp_conn *connection,
                                              const ygg_tcp_view *tcp,
                                              uint64_t now_ms)
{
    ygg_tcp_stack_result result;
    if ((tcp->flags & YGG_TCP_FLAG_RST) != 0) {
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_OK;
    }
    if ((tcp->flags & YGG_TCP_FLAG_SYN) != 0)
        return send_ack(connection);
    if ((tcp->flags & YGG_TCP_FLAG_ACK) != 0) {
        result = process_ack(connection, tcp, now_ms);
        if (result != YGG_TCP_STACK_OK)
            return result;
    }
    if (connection->state == YGG_TCP_STATE_FAILED ||
        connection->state == YGG_TCP_STATE_CLOSED)
        return YGG_TCP_STACK_OK;
    return process_payload_fin(connection, tcp, now_ms);
}

ygg_tcp_stack *ygg_tcp_stack_create(const uint8_t local_key[32], uint32_t mtu,
                                    ygg_tcp_emit_fn emit, void *context)
{
    ygg_tcp_stack *stack;
    if (local_key == NULL || emit == NULL)
        return NULL;
    if (mtu == 0)
        mtu = 1280;
    if (mtu < 1280)
        return NULL;
    if (mtu > 65535)
        mtu = 65535;
    stack = (ygg_tcp_stack *)calloc(1, sizeof *stack);
    if (stack == NULL)
        return NULL;
    stack->scratch = (uint8_t *)malloc(mtu);
    if (stack->scratch == NULL) {
        free(stack);
        return NULL;
    }
    memcpy(stack->local_key, local_key, 32);
    ygg_addr_for_key(local_key, stack->local_address);
    stack->mtu = mtu;
    stack->local_mss = (uint16_t)(mtu - YGG_IP6_HEADER_SIZE - 20u);
    stack->next_ephemeral = YGG_TCP_EPHEMERAL_FIRST;
    stack->emit = emit;
    stack->context = context;
    return stack;
}

void ygg_tcp_stack_destroy(ygg_tcp_stack *stack)
{
    ygg_tcp_conn *connection;
    ygg_tcp_listener *listener;
    if (stack == NULL)
        return;
    connection = stack->connections;
    while (connection != NULL) {
        ygg_tcp_conn *next = connection->next;
        connection_memory_free(connection);
        connection = next;
    }
    listener = stack->listeners;
    while (listener != NULL) {
        ygg_tcp_listener *next = listener->next;
        free(listener);
        listener = next;
    }
    free(stack->scratch);
    free(stack);
}

const uint8_t *ygg_tcp_stack_address(const ygg_tcp_stack *stack)
{
    return stack == NULL ? NULL : stack->local_address;
}

uint32_t ygg_tcp_stack_mtu(const ygg_tcp_stack *stack)
{
    return stack == NULL ? 0 : stack->mtu;
}

ygg_tcp_listener *ygg_tcp_listen(ygg_tcp_stack *stack, uint16_t port,
                                 size_t backlog)
{
    ygg_tcp_listener *listener;
    if (stack == NULL || port == 0 || backlog == 0 ||
        backlog > YGG_TCP_MAX_BACKLOG || local_port_in_use(stack, port))
        return NULL;
    listener = (ygg_tcp_listener *)calloc(1, sizeof *listener);
    if (listener == NULL)
        return NULL;
    listener->stack = stack;
    listener->port = port;
    listener->backlog = backlog;
    listener->next = stack->listeners;
    stack->listeners = listener;
    return listener;
}

ygg_tcp_stack_result ygg_tcp_listener_close(ygg_tcp_listener *listener)
{
    ygg_tcp_conn *connection;
    if (listener == NULL)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    if (listener->closed)
        return YGG_TCP_STACK_OK;
    listener->closed = 1;
    for (connection = listener->stack->connections; connection != NULL; ) {
        ygg_tcp_conn *next = connection->next;
        if (connection->listener == listener && !connection->user_accepted)
            connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        connection = next;
    }
    return YGG_TCP_STACK_OK;
}

ygg_tcp_stack_result ygg_tcp_accept(ygg_tcp_listener *listener,
                                    ygg_tcp_conn **connection_out)
{
    ygg_tcp_conn *connection;
    if (listener == NULL || connection_out == NULL)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    *connection_out = NULL;
    if (listener->closed)
        return YGG_TCP_STACK_ERR_STATE;
    connection = listener->accept_head;
    if (connection == NULL)
        return YGG_TCP_STACK_WOULD_BLOCK;
    listener->accept_head = connection->accept_next;
    if (listener->accept_head == NULL)
        listener->accept_tail = NULL;
    connection->accept_next = NULL;
    connection->accept_queued = 0;
    connection->listener_counted = 0;
    connection->listener = NULL;
    connection->user_accepted = 1;
    if (listener->backlog_count != 0)
        listener->backlog_count--;
    *connection_out = connection;
    return YGG_TCP_STACK_OK;
}

ygg_tcp_stack_result ygg_tcp_connect(ygg_tcp_stack *stack,
                                     const uint8_t destination[16],
                                     uint16_t destination_port,
                                     uint16_t local_port, uint64_t now_ms,
                                     ygg_tcp_conn **connection_out)
{
    ygg_tcp_conn *connection;
    uint8_t random_isn[4];
    if (stack == NULL || destination == NULL || connection_out == NULL ||
        destination_port == 0)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    *connection_out = NULL;
    if (!ygg_addr_is_valid(destination))
        return YGG_TCP_STACK_ERR_ARGUMENT;
    if (local_port == 0)
        local_port = allocate_ephemeral_port(stack);
    else if (local_port_in_use(stack, local_port))
        return YGG_TCP_STACK_ERR_PORT_IN_USE;
    if (local_port == 0)
        return YGG_TCP_STACK_ERR_NO_PORT;

    connection = connection_allocate(stack);
    if (connection == NULL)
        return YGG_TCP_STACK_ERR_NOMEM;
    memcpy(connection->remote_address, destination, 16);
    connection->local_port = local_port;
    connection->remote_port = destination_port;
    connection->state = YGG_TCP_STATE_SYN_SENT;
    connection->peer_mss = (uint16_t)YGG_TCP_DEFAULT_MSS;
    connection->peer_window = 65535u;
    iw_random_bytes(random_isn, sizeof random_isn);
    connection->iss = ((uint32_t)random_isn[0] << 24) |
                      ((uint32_t)random_isn[1] << 16) |
                      ((uint32_t)random_isn[2] << 8) |
                      (uint32_t)random_isn[3];
    connection->snd_una = connection->iss;
    connection->snd_nxt = connection->iss;
    *connection_out = connection;
    if (start_outstanding(connection, YGG_TCP_OUT_SYN, 0, now_ms) !=
        YGG_TCP_STACK_OK)
        return YGG_TCP_STACK_ERR_OUTPUT;
    return YGG_TCP_STACK_OK;
}

ygg_tcp_stack_result ygg_tcp_stack_input(ygg_tcp_stack *stack,
                                         const ygg_ip6_view *packet,
                                         uint64_t now_ms)
{
    ygg_tcp_view tcp;
    ygg_tcp_conn *connection;
    ygg_tcp_result parsed;

    if (stack == NULL || packet == NULL)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    if (packet->next_header != YGG_IP6_NH_TCP || packet->payload == NULL ||
        !ygg_addr_is_valid(packet->source) ||
        !ygg_addr_equal(packet->destination, stack->local_address))
        return YGG_TCP_STACK_ERR_PACKET;
    parsed = ygg_tcp_parse(packet->source, packet->destination,
                           packet->payload, packet->payload_length, &tcp);
    if (parsed != YGG_TCP_OK)
        return YGG_TCP_STACK_ERR_PACKET;

    connection = find_connection(stack, packet->source,
                                  tcp.destination_port, tcp.source_port);
    if (connection == NULL) {
        if ((tcp.flags & YGG_TCP_FLAG_RST) != 0)
            return YGG_TCP_STACK_OK;
        if ((tcp.flags & YGG_TCP_FLAG_SYN) != 0 &&
            (tcp.flags & YGG_TCP_FLAG_ACK) == 0)
            return handle_new_syn(stack, packet, &tcp, now_ms);
        return send_reset(stack, packet, &tcp);
    }

    if (connection->state == YGG_TCP_STATE_SYN_SENT)
        return handle_syn_sent(connection, &tcp, now_ms);
    if (connection->state == YGG_TCP_STATE_SYN_RECEIVED)
        return handle_syn_received(connection, &tcp, now_ms);
    if (connection->state == YGG_TCP_STATE_TIME_WAIT) {
        if ((tcp.flags & YGG_TCP_FLAG_FIN) != 0) {
            connection->time_wait_until = now_ms + YGG_TCP_STACK_TIME_WAIT_MS;
            return send_ack(connection);
        }
        return YGG_TCP_STACK_OK;
    }
    if (connection->state == YGG_TCP_STATE_FAILED ||
        connection->state == YGG_TCP_STATE_CLOSED)
        return YGG_TCP_STACK_OK;
    return handle_established(connection, &tcp, now_ms);
}

ygg_tcp_stack_result ygg_tcp_stack_tick(ygg_tcp_stack *stack,
                                        uint64_t now_ms)
{
    ygg_tcp_conn *connection;
    if (stack == NULL)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    for (connection = stack->connections; connection != NULL; ) {
        ygg_tcp_conn *next = connection->next;
        if (connection->state == YGG_TCP_STATE_TIME_WAIT &&
            connection->out_kind == YGG_TCP_OUT_NONE &&
            now_ms >= connection->time_wait_until) {
            connection->state = YGG_TCP_STATE_CLOSED;
        } else if (connection->out_kind != YGG_TCP_OUT_NONE &&
                   now_ms >= connection->retransmit_at) {
            if (connection->retries >= YGG_TCP_STACK_MAX_RETRIES) {
                connection_fail(connection, YGG_TCP_STACK_ERR_TIMEOUT);
            } else if (retransmit(connection, now_ms) != YGG_TCP_STACK_OK) {
                /* retransmit() records the failure on the connection */
            }
        } else if (connection->out_kind == YGG_TCP_OUT_NONE) {
            (void)send_next(connection, now_ms);
        }
        connection = next;
    }
    return YGG_TCP_STACK_OK;
}

ygg_tcp_stack_result ygg_tcp_write(ygg_tcp_conn *connection,
                                   const void *data, size_t length,
                                   size_t *accepted, uint64_t now_ms)
{
    size_t available, written;
    ygg_tcp_stack_result result;
    if (connection == NULL || accepted == NULL ||
        (length != 0 && data == NULL))
        return YGG_TCP_STACK_ERR_ARGUMENT;
    *accepted = 0;
    if (connection->state == YGG_TCP_STATE_FAILED)
        return connection->error;
    if ((connection->state != YGG_TCP_STATE_ESTABLISHED &&
         connection->state != YGG_TCP_STATE_CLOSE_WAIT) ||
        connection->close_requested)
        return YGG_TCP_STACK_ERR_STATE;
    if (length == 0)
        return YGG_TCP_STACK_OK;
    available = YGG_TCP_STACK_BUFFER_CAPACITY - connection->tx_length;
    if (available == 0)
        return YGG_TCP_STACK_WOULD_BLOCK;
    written = length < available ? length : available;
    ring_write(connection->tx_buffer, YGG_TCP_STACK_BUFFER_CAPACITY,
               connection->tx_head, connection->tx_length,
               (const uint8_t *)data, written);
    connection->tx_length += written;
    *accepted = written;
    result = send_next(connection, now_ms);
    return result;
}

ygg_tcp_stack_result ygg_tcp_read(ygg_tcp_conn *connection,
                                  void *buffer, size_t capacity,
                                  size_t *received, uint64_t now_ms)
{
    size_t length;
    ygg_tcp_stack_result result;
    if (connection == NULL || received == NULL ||
        (capacity != 0 && buffer == NULL))
        return YGG_TCP_STACK_ERR_ARGUMENT;
    *received = 0;
    (void)now_ms; /* reserved for future delayed-ACK/window-update policy */
    if (connection->rx_length == 0) {
        if (connection->state == YGG_TCP_STATE_FAILED)
            return connection->error;
        if (connection->remote_fin || connection->state == YGG_TCP_STATE_CLOSED)
            return YGG_TCP_STACK_EOF;
        return YGG_TCP_STACK_WOULD_BLOCK;
    }
    if (capacity == 0)
        return YGG_TCP_STACK_WOULD_BLOCK;
    length = capacity < connection->rx_length ? capacity : connection->rx_length;
    ring_read(connection->rx_buffer, YGG_TCP_STACK_BUFFER_CAPACITY,
              connection->rx_head, (uint8_t *)buffer, length);
    connection->rx_head = (connection->rx_head + length) %
                          YGG_TCP_STACK_BUFFER_CAPACITY;
    connection->rx_length -= length;
    *received = length;
    result = send_ack(connection); /* window update */
    if (result != YGG_TCP_STACK_OK) {
        connection_fail(connection, result);
        return result;
    }
    return YGG_TCP_STACK_OK;
}

ygg_tcp_stack_result ygg_tcp_close(ygg_tcp_conn *connection,
                                   uint64_t now_ms)
{
    ygg_tcp_stack_result result;
    if (connection == NULL)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    if (connection->state == YGG_TCP_STATE_FAILED)
        return connection->error;
    if (connection->close_requested)
        return YGG_TCP_STACK_OK;
    if (connection->state != YGG_TCP_STATE_ESTABLISHED &&
        connection->state != YGG_TCP_STATE_CLOSE_WAIT)
        return YGG_TCP_STACK_ERR_STATE;
    connection->close_requested = 1;
    result = send_next(connection, now_ms);
    return result;
}

ygg_tcp_stack_result ygg_tcp_conn_release(ygg_tcp_conn *connection)
{
    ygg_tcp_stack *stack;
    ygg_tcp_conn **cursor;
    if (connection == NULL)
        return YGG_TCP_STACK_ERR_ARGUMENT;
    if (connection->state != YGG_TCP_STATE_CLOSED &&
        connection->state != YGG_TCP_STATE_FAILED)
        return YGG_TCP_STACK_ERR_STATE;
    stack = connection->stack;
    listener_detach(connection);
    cursor = &stack->connections;
    while (*cursor != NULL && *cursor != connection)
        cursor = &(*cursor)->next;
    if (*cursor == connection)
        *cursor = connection->next;
    connection_memory_free(connection);
    return YGG_TCP_STACK_OK;
}

ygg_tcp_conn_state ygg_tcp_conn_get_state(const ygg_tcp_conn *connection)
{
    return connection == NULL ? YGG_TCP_STATE_CLOSED : connection->state;
}

ygg_tcp_stack_result ygg_tcp_conn_get_error(const ygg_tcp_conn *connection)
{
    return connection == NULL ? YGG_TCP_STACK_ERR_ARGUMENT : connection->error;
}

uint16_t ygg_tcp_conn_local_port(const ygg_tcp_conn *connection)
{
    return connection == NULL ? 0 : connection->local_port;
}

uint16_t ygg_tcp_conn_remote_port(const ygg_tcp_conn *connection)
{
    return connection == NULL ? 0 : connection->remote_port;
}

const uint8_t *ygg_tcp_conn_remote_address(const ygg_tcp_conn *connection)
{
    return connection == NULL ? NULL : connection->remote_address;
}

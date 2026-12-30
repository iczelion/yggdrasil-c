/* yggdrasil-c: cooperative, allocation-bounded TCP over the virtual IPv6 netif.
 * Scope: IPv6 base-header TCP only; multiple segments in flight up to the peer
 * window, cumulative ACKs with SACK-assisted retransmission (un-sacked holes
 * go back-N on RTO), an RFC6298-style RTO estimator, out-of-order receive
 * buffering with SACK generation, and orderly FIN. Simultaneous open is
 * supported. Option negotiation mirrors gVisor (Linux wire order): active
 * SYN offers MSS+SACKPermitted+Timestamps+WindowScale; passive SYNACK echoes
 * only what the peer offered. Window scaling, SACK blocks and timestamps
 * (with PAWS) apply when negotiated (YS-14). Inbound RST follows RFC 5961:
 * exact RCV.NXT match resets, in-window mismatch gets a rate-limited
 * challenge ACK, out-of-window is dropped (YS-15/16). */
#include "yggstack/tcp_stack.h"
#include "yggdrasil/addr.h"
#include "yggstack/tcp_wire.h"
#include "ironwood/iw_crypto.h"

#include <stdlib.h>
#include <string.h>

#define YGG_TCP_DEFAULT_MSS 1220u
#define YGG_TCP_MAX_BACKLOG 128u
#define YGG_TCP_EPHEMERAL_FIRST 16000u /* gVisor ports.firstEphemeral = 16000 */
#define YGG_TCP_EPHEMERAL_LAST 65535u
#define YGG_TCP_MAX_RTO_MS 60000u
#define YGG_TCP_MIN_RTO_MS 200u
#define YGG_TCP_SYN_MAX_RETRIES 6u
#define YGG_TCP_DATA_MAX_RETRIES 12u

typedef enum ygg_tcp_out_kind {
    YGG_TCP_OUT_NONE = 0,
    YGG_TCP_OUT_SYN,
    YGG_TCP_OUT_DATA,
    YGG_TCP_OUT_FIN
} ygg_tcp_out_kind;

/* One in-flight segment (SYN/FIN consume one sequence number, DATA consumes
 * `length`). The list is in sequence order; the head is the oldest unacked
 * segment and drives the retransmission timer. */
typedef struct ygg_tcp_segment {
    struct ygg_tcp_segment *next;
    ygg_tcp_out_kind kind;
    uint32_t seq;
    size_t length;
    size_t ring_pos;
    uint64_t sent_at_ms;
    int retransmitted;
    int sacked; /* peer SACKed this range: skip on retransmit/flight count */
} ygg_tcp_segment;

/* Out-of-order receive buffer entry (sorted by sequence). */
typedef struct ygg_tcp_ooo_segment {
    struct ygg_tcp_ooo_segment *next;
    uint32_t seq;
    size_t length;
    size_t off; /* prefix already consumed by drain trimming */
    int fin;
    uint8_t data[1];
} ygg_tcp_ooo_segment;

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
    uint64_t time_wait_until;
    uint32_t rto_ms;
    uint32_t srtt_ms;
    uint32_t rttvar_ms;
    unsigned retries;
    unsigned dupacks;
    int fin_queued;

    ygg_tcp_segment *segments;
    size_t tx_send_pos;
    size_t tx_unsent_length;

    uint16_t peer_mss;
    uint32_t peer_window; /* scaled to bytes once wscale is negotiated */
    /* Option negotiation (YS-14): */
    int peer_wscale;       /* -1 = peer offered none, else its shift */
    int wscale_on;         /* both sides offered WS in SYN */
    int sack_perm_peer;    /* peer SYN carried SACKPermitted */
    int sack_on;           /* SACK negotiated: generate + accept blocks */
    int ts_on;             /* timestamps negotiated (peer SYN had TS) */
    uint32_t ts_recent;
    uint32_t ts_offset;
    uint64_t now_ms;       /* last clock seen (drives TSval/challenge) */
    uint64_t last_challenge_ms;
    ygg_tcp_ooo_segment *ooo_head;
    size_t ooo_bytes;
    uint32_t last_ooo_seq; /* start seq of most recently buffered OOO seg */
    uint32_t in_tsval;     /* TSval of the segment being processed */
    int in_has_ts;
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
    int ack_pending; /* in-order data consumed or window grew: ACK at tick */
};

struct ygg_tcp_stack {
    uint8_t local_key[32];
    uint8_t local_address[16];
    uint32_t mtu;
    uint16_t local_mss;
    uint16_t next_ephemeral;
    uint8_t rcv_wscale; /* FindWndScale(YGG_TCP_STACK_BUFFER_CAPACITY) */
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

/* gVisor FindWndScale: smallest shift bringing the window under 64KiB. */
static uint8_t find_wscale(size_t window)
{
    uint32_t max_window = 65535u;
    uint8_t shift = 0;
    if (window < 0x10000u)
        return 0;
    while (window > max_window && shift < 14u) {
        shift++;
        max_window <<= 1;
    }
    return shift;
}

static size_t rcv_space(const ygg_tcp_conn *connection)
{
    return YGG_TCP_STACK_BUFFER_CAPACITY - connection->rx_length -
           connection->ooo_bytes;
}

/* Window field for non-SYN segments (scaled when negotiated). */
static uint16_t advertised_window(const ygg_tcp_conn *connection)
{
    size_t available = rcv_space(connection);
    if (!connection->wscale_on) {
        if (available > 65535u)
            available = 65535u;
        return (uint16_t)available;
    }
    return (uint16_t)(available >> connection->stack->rcv_wscale);
}

/* SYN segments always carry the unscaled window (RFC 7323). */
static uint16_t syn_window(const ygg_tcp_conn *connection)
{
    size_t available = rcv_space(connection);
    if (available > 65535u)
        available = 65535u;
    return (uint16_t)available;
}

static void update_peer_window(ygg_tcp_conn *connection, uint16_t field)
{
    uint32_t shift = 0;
    if (connection->wscale_on && connection->peer_wscale > 0)
        shift = (uint32_t)connection->peer_wscale;
    connection->peer_window = (uint32_t)field << shift;
}

static uint32_t ts_now(const ygg_tcp_conn *connection)
{
    return connection->ts_offset + (uint32_t)connection->now_ms;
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
    connection->peer_wscale = -1;
    connection->next = stack->connections;
    {
        uint8_t random_offset[4];
        iw_random_bytes(random_offset, sizeof random_offset);
        connection->ts_offset =
            ((uint32_t)random_offset[0] << 24) |
            ((uint32_t)random_offset[1] << 16) |
            ((uint32_t)random_offset[2] << 8) | (uint32_t)random_offset[3];
    }
    stack->connections = connection;
    return connection;
}

static void segments_free(ygg_tcp_conn *connection)
{
    ygg_tcp_segment *segment = connection->segments;
    while (segment != NULL) {
        ygg_tcp_segment *next = segment->next;
        free(segment);
        segment = next;
    }
    connection->segments = NULL;
}

static void ooo_free(ygg_tcp_conn *connection)
{
    ygg_tcp_ooo_segment *entry = connection->ooo_head;
    while (entry != NULL) {
        ygg_tcp_ooo_segment *next = entry->next;
        free(entry);
        entry = next;
    }
    connection->ooo_head = NULL;
    connection->ooo_bytes = 0;
}

static void connection_memory_free(ygg_tcp_conn *connection)
{
    segments_free(connection);
    ooo_free(connection);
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
    segments_free(connection);
    ooo_free(connection);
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
    uint8_t random_start[2];
    iw_random_bytes(random_start, sizeof random_start);
    stack->next_ephemeral =
        (uint16_t)(YGG_TCP_EPHEMERAL_FIRST +
                   (((unsigned)random_start[0] << 8) | random_start[1]) %
                       (YGG_TCP_EPHEMERAL_LAST - YGG_TCP_EPHEMERAL_FIRST +
                        1u));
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

/* ---- option encoding and SACK ranges (YS-14) ---- */
#define YGG_TCP_SACK_RANGES_MAX 32u

static size_t sack_ranges(const ygg_tcp_conn *connection,
                          uint32_t ranges[][2], size_t max_ranges)
{
    size_t count = 0;
    const ygg_tcp_ooo_segment *entry = connection->ooo_head;
    while (entry != NULL) {
        uint32_t lo = entry->seq + (uint32_t)entry->off;
        uint32_t hi = entry->seq + (uint32_t)entry->length;
        if (hi > lo) {
            if (count != 0 &&
                (int32_t)(lo - ranges[count - 1u][1]) <= 0) {
                if ((int32_t)(hi - ranges[count - 1u][1]) > 0)
                    ranges[count - 1u][1] = hi;
            } else if (count < max_ranges) {
                ranges[count][0] = lo;
                ranges[count][1] = hi;
                count++;
            }
        }
        entry = entry->next;
    }
    return count;
}

/* Blocks in wire order: the range holding the most recently buffered
 * segment first (RFC 2018 §4, as gVisor), then ascending. Capped at
 * 4 blocks and at what fits the 40-byte option space. */
static size_t collect_sack_blocks(const ygg_tcp_conn *connection,
                                  uint32_t out[][2])
{
    uint32_t ranges[YGG_TCP_SACK_RANGES_MAX][2];
    size_t count, i, budget, chosen = 0, emitted = 0;
    if (!connection->sack_on || connection->ooo_head == NULL)
        return 0;
    count = sack_ranges(connection, ranges, YGG_TCP_SACK_RANGES_MAX);
    if (count == 0)
        return 0;
    budget = (40u - (connection->ts_on ? 12u : 0u) - 4u) / 8u;
    if (budget == 0)
        return 0;
    if (budget > 4u)
        budget = 4u;
    for (i = 0; i < count; i++) {
        chosen = i;
        if ((int32_t)(connection->last_ooo_seq - ranges[i][0]) >= 0 &&
            (int32_t)(connection->last_ooo_seq - ranges[i][1]) < 0)
            break;
        if ((int32_t)(connection->last_ooo_seq - ranges[i][0]) < 0)
            break;
    }
    out[emitted][0] = ranges[chosen][0];
    out[emitted][1] = ranges[chosen][1];
    emitted++;
    for (i = 0; i < count && emitted < budget; i++) {
        if (i == chosen)
            continue;
        out[emitted][0] = ranges[i][0];
        out[emitted][1] = ranges[i][1];
        emitted++;
    }
    return emitted;
}

static size_t seg_options_length(const ygg_tcp_conn *connection)
{
    uint32_t blocks[4][2];
    size_t nblocks = collect_sack_blocks(connection, blocks);
    size_t length = connection->ts_on ? 12u : 0u;
    if (nblocks != 0)
        length += 4u + 8u * nblocks;
    return length;
}

static void put_u32be_at(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static size_t build_seg_options(ygg_tcp_conn *connection, uint8_t *out)
{
    uint32_t blocks[4][2];
    size_t nblocks, i, off = 0;
    if (connection->ts_on) {
        out[off++] = 1;
        out[off++] = 1;
        out[off++] = 8;
        out[off++] = 10;
        put_u32be_at(out + off, ts_now(connection));
        off += 4;
        put_u32be_at(out + off, connection->ts_recent);
        off += 4;
    }
    nblocks = collect_sack_blocks(connection, blocks);
    if (nblocks != 0) {
        out[off++] = 1;
        out[off++] = 1;
        out[off++] = 5;
        out[off++] = (uint8_t)(2u + 8u * nblocks);
        for (i = 0; i < nblocks; i++) {
            put_u32be_at(out + off, blocks[i][0]);
            off += 4;
            put_u32be_at(out + off, blocks[i][1]);
            off += 4;
        }
    }
    return off;
}

/* gVisor/Linux SYN option order (makeSynOptions): MSS, then
 * SACKPermitted+Timestamps (no NOPs when both), else NOP-padded
 * single option, then NOP+WindowScale. Active open offers all;
 * the SYNACK (SYN_RECEIVED) echoes only what the peer SYN offered. */
static size_t build_syn_options(ygg_tcp_conn *connection, uint8_t *out)
{
    size_t off = 0;
    int passive = connection->state == YGG_TCP_STATE_SYN_RECEIVED;
    int want_ts = passive ? connection->ts_on : 1;
    int want_sack = passive ? connection->sack_perm_peer : 1;
    int want_ws = passive ? (connection->peer_wscale >= 0) : 1;
    uint16_t mss = connection->stack->local_mss;
    out[off++] = 2;
    out[off++] = 4;
    out[off++] = (uint8_t)(mss >> 8);
    out[off++] = (uint8_t)mss;
    if (want_ts && want_sack) {
        out[off++] = 4;
        out[off++] = 2;
    } else if (want_ts || want_sack) {
        out[off++] = 1;
        out[off++] = 1;
        if (!want_ts) {
            out[off++] = 4;
            out[off++] = 2;
        }
    }
    if (want_ts) {
        out[off++] = 8;
        out[off++] = 10;
        put_u32be_at(out + off, ts_now(connection));
        off += 4;
        put_u32be_at(out + off, connection->ts_recent);
        off += 4;
    }
    if (want_ws) {
        out[off++] = 1;
        out[off++] = 3;
        out[off++] = 3;
        out[off++] = connection->stack->rcv_wscale;
    }
    return off;
}

static ygg_tcp_stack_result send_ack(ygg_tcp_conn *connection)
{
    uint8_t options[40];
    size_t options_length = build_seg_options(connection, options);
    connection->ack_pending = 0;
    return emit_segment(connection->stack, connection->stack->local_address,
                        connection->remote_address, connection->local_port,
                        connection->remote_port, connection->snd_nxt,
                        connection->rcv_nxt, YGG_TCP_FLAG_ACK,
                        advertised_window(connection),
                        options_length != 0 ? options : NULL, options_length,
                        NULL, 0);
}

/* RFC 5961 challenge ACK (YS-15/16), rate-limited like gVisor's
 * allowOutOfWindowAck: at most one per defaultTCPInvalidRateLimit
 * (500 ms) per endpoint; segments carrying payload always get their
 * ACK and do not touch the limiter timestamp. */
static void maybe_challenge(ygg_tcp_conn *connection, int has_payload)
{
    if (!has_payload) {
        if (connection->last_challenge_ms != 0 &&
            connection->now_ms - connection->last_challenge_ms < 500u)
            return;
        connection->last_challenge_ms = connection->now_ms;
    }
    (void)send_ack(connection);
}

static int segment_is_linked(const ygg_tcp_conn *connection,
                             const ygg_tcp_segment *segment)
{
    const ygg_tcp_segment *cursor = connection->segments;
    while (cursor != NULL) {
        if (cursor == segment)
            return 1;
        cursor = cursor->next;
    }
    return 0;
}

static uint32_t estimated_rto(const ygg_tcp_conn *connection)
{
    uint32_t rto;
    if (connection->srtt_ms == 0)
        return YGG_TCP_STACK_DEFAULT_RTO_MS;
    rto = connection->srtt_ms + 4u * connection->rttvar_ms;
    if (rto < YGG_TCP_MIN_RTO_MS)
        rto = YGG_TCP_MIN_RTO_MS;
    if (rto > YGG_TCP_MAX_RTO_MS)
        rto = YGG_TCP_MAX_RTO_MS;
    return rto;
}

/* RFC6298-style estimator in whole milliseconds (the 200 ms floor absorbs
 * the granularity). Karn's algorithm: callers only pass samples from
 * segments that were never retransmitted. */
static void rtt_update(ygg_tcp_conn *connection, uint64_t sample_ms)
{
    uint32_t sample = sample_ms > 60000u ? 60000u : (uint32_t)sample_ms;
    if (sample == 0)
        sample = 1;
    if (connection->srtt_ms == 0) {
        connection->srtt_ms = sample;
        connection->rttvar_ms = sample / 2u;
    } else {
        uint32_t error = sample > connection->srtt_ms
                             ? sample - connection->srtt_ms
                             : connection->srtt_ms - sample;
        connection->rttvar_ms = (3u * connection->rttvar_ms + error) / 4u;
        connection->srtt_ms = (7u * connection->srtt_ms + sample) / 8u;
    }
    connection->rto_ms = estimated_rto(connection);
}

static ygg_tcp_stack_result transmit_segment(ygg_tcp_conn *connection,
                                             const ygg_tcp_segment *segment)
{
    uint16_t flags;
    uint32_t acknowledgment;
    uint16_t window;
    uint8_t options_buf[40];
    const uint8_t *options = NULL;
    size_t options_length = 0;
    const uint8_t *payload = NULL;
    size_t payload_length = 0;

    switch (segment->kind) {
    case YGG_TCP_OUT_SYN:
        flags = YGG_TCP_FLAG_SYN;
        acknowledgment = 0;
        if (connection->state == YGG_TCP_STATE_SYN_RECEIVED) {
            flags |= YGG_TCP_FLAG_ACK;
            acknowledgment = connection->rcv_nxt;
        }
        options_length = build_syn_options(connection, options_buf);
        options = options_buf;
        window = syn_window(connection);
        break;
    case YGG_TCP_OUT_DATA:
        flags = YGG_TCP_FLAG_ACK | YGG_TCP_FLAG_PSH;
        acknowledgment = connection->rcv_nxt;
        payload = connection->tx_buffer + segment->ring_pos;
        payload_length = segment->length;
        options_length = build_seg_options(connection, options_buf);
        if (options_length != 0)
            options = options_buf;
        window = advertised_window(connection);
        break;
    case YGG_TCP_OUT_FIN:
    default:
        flags = YGG_TCP_FLAG_ACK | YGG_TCP_FLAG_FIN;
        acknowledgment = connection->rcv_nxt;
        options_length = build_seg_options(connection, options_buf);
        if (options_length != 0)
            options = options_buf;
        window = advertised_window(connection);
        break;
    }
    /* The ACK number rides along on this segment: any batched ACK is
     * covered. Cleared before emit so reentrant input during loopback
     * delivery can re-arm it for newer data. */
    if ((flags & YGG_TCP_FLAG_ACK) != 0)
        connection->ack_pending = 0;
    return emit_segment(connection->stack, connection->stack->local_address,
                        connection->remote_address, connection->local_port,
                        connection->remote_port, segment->seq, acknowledgment,
                        flags, window, options, options_length, payload,
                        payload_length);
}

/* Queue a segment at snd_nxt and transmit it. The segment may be freed by a
 * reentrant ACK during transmit (loopback delivery), so nothing may touch it
 * after the transmit call. */
static ygg_tcp_stack_result segment_queue(ygg_tcp_conn *connection,
                                          ygg_tcp_out_kind kind,
                                          size_t length, size_t ring_pos,
                                          uint64_t now_ms)
{
    ygg_tcp_segment *segment;
    ygg_tcp_segment **link;
    ygg_tcp_stack_result result;

    segment = (ygg_tcp_segment *)calloc(1, sizeof *segment);
    if (segment == NULL) {
        connection_fail(connection, YGG_TCP_STACK_ERR_NOMEM);
        return YGG_TCP_STACK_ERR_NOMEM;
    }
    segment->kind = kind;
    segment->seq = connection->snd_nxt;
    segment->length = length;
    segment->ring_pos = ring_pos;
    segment->sent_at_ms = now_ms;
    connection->snd_nxt +=
        kind == YGG_TCP_OUT_DATA ? (uint32_t)length : 1u;
    link = &connection->segments;
    while (*link != NULL)
        link = &(*link)->next;
    *link = segment;
    result = transmit_segment(connection, segment);
    if (result != YGG_TCP_STACK_OK) {
        connection_fail(connection, result);
        return result;
    }
    return YGG_TCP_STACK_OK;
}

/* Retransmit only the oldest unacknowledged segment (fast retransmit). */
static ygg_tcp_stack_result retransmit_head(ygg_tcp_conn *connection,
                                            uint64_t now_ms)
{
    ygg_tcp_segment *segment = connection->segments;
    ygg_tcp_stack_result result;
    while (segment != NULL && segment->sacked)
        segment = segment->next;
    if (segment == NULL)
        return YGG_TCP_STACK_OK;
    segment->sent_at_ms = now_ms;
    segment->retransmitted = 1;
    result = transmit_segment(connection, segment);
    if (result != YGG_TCP_STACK_OK) {
        connection_fail(connection, result);
        return result;
    }
    return YGG_TCP_STACK_OK;
}

/* Retransmit every unacknowledged segment in order (go-back-N), then back
 * the RTO off. Segments may be freed by reentrant ACKs during transmit, so
 * membership is re-checked before each hop. */
static ygg_tcp_stack_result retransmit(ygg_tcp_conn *connection,
                                       uint64_t now_ms)
{
    ygg_tcp_segment *segment = connection->segments;
    while (segment != NULL) {
        ygg_tcp_segment *next = segment->next;
        ygg_tcp_stack_result result;
        if (!segment_is_linked(connection, segment)) {
            segment = next;
            continue;
        }
        if (segment->sacked) {
            segment = next;
            continue; /* peer already has it; holes retransmit alone */
        }
        segment->sent_at_ms = now_ms;
        segment->retransmitted = 1;
        result = transmit_segment(connection, segment);
        if (result != YGG_TCP_STACK_OK) {
            connection_fail(connection, result);
            return result;
        }
        segment = next;
    }
    connection->retries++;
    if (connection->rto_ms < YGG_TCP_MAX_RTO_MS / 2u)
        connection->rto_ms *= 2u;
    else
        connection->rto_ms = YGG_TCP_MAX_RTO_MS;
    return YGG_TCP_STACK_OK;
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
    connection->sack_perm_peer = options->sack_permitted;
    connection->sack_on = options->sack_permitted;
    connection->ts_on = options->has_timestamp;
    if (options->has_timestamp)
        connection->ts_recent = options->timestamp_value;
    if (options->has_window_scale) {
        connection->peer_wscale = options->window_scale;
        connection->wscale_on = 1;
    } else {
        connection->peer_wscale = -1;
        connection->wscale_on = 0;
    }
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

static void tx_advance(ygg_tcp_conn *connection, size_t length)
{
    connection->tx_head =
        (connection->tx_head + length) % YGG_TCP_STACK_BUFFER_CAPACITY;
    connection->tx_length -= length;
}

static ygg_tcp_stack_result send_next(ygg_tcp_conn *connection,
                                      uint64_t now_ms)
{
    if (connection->state != YGG_TCP_STATE_ESTABLISHED &&
        connection->state != YGG_TCP_STATE_CLOSE_WAIT)
        return YGG_TCP_STACK_OK;

    while (connection->tx_unsent_length != 0) {
        size_t in_flight = (size_t)(connection->snd_nxt - connection->snd_una);
        size_t usable, length, ring_pos;
        {
            /* SACKed ranges leave the flight count (RFC 6675 PIPE). */
            const ygg_tcp_segment *cursor;
            for (cursor = connection->segments; cursor != NULL;
                 cursor = cursor->next)
                if (cursor->sacked && cursor->kind == YGG_TCP_OUT_DATA)
                    in_flight -= cursor->length;
        }
        ygg_tcp_stack_result result;

        if (connection->state != YGG_TCP_STATE_ESTABLISHED &&
            connection->state != YGG_TCP_STATE_CLOSE_WAIT)
            break; /* state changed under a reentrant delivery */
        if (in_flight >= connection->peer_window)
            break;
        usable = (size_t)connection->peer_window - in_flight;
        length = connection->tx_unsent_length;
        if (length > YGG_TCP_STACK_BUFFER_CAPACITY - connection->tx_send_pos)
            length = YGG_TCP_STACK_BUFFER_CAPACITY - connection->tx_send_pos;
        if (length > connection->peer_mss)
            length = connection->peer_mss;
        if (length > connection->stack->local_mss)
            length = connection->stack->local_mss;
        if (length > usable)
            length = usable;
        {
            /* MSS counts the TCP header incl. options (TS/SACK add up
             * to 40 bytes here); keep the packet inside the MTU too. */
            size_t opts_len = seg_options_length(connection);
            size_t header_len = 20u + opts_len;
            size_t max_by_mss = (size_t)connection->peer_mss > header_len
                ? (size_t)connection->peer_mss - header_len
                : 0;
            size_t max_by_mtu = (size_t)connection->stack->mtu -
                YGG_IP6_HEADER_SIZE - header_len;
            if (length > max_by_mss)
                length = max_by_mss;
            if (length > max_by_mtu)
                length = max_by_mtu;
        }
        if (length == 0)
            break;
        ring_pos = connection->tx_send_pos;
        connection->tx_send_pos =
            (connection->tx_send_pos + length) % YGG_TCP_STACK_BUFFER_CAPACITY;
        connection->tx_unsent_length -= length;
        result = segment_queue(connection, YGG_TCP_OUT_DATA, length, ring_pos,
                               now_ms);
        if (result != YGG_TCP_STACK_OK)
            return result;
    }

    if (connection->close_requested && !connection->fin_queued &&
        connection->tx_unsent_length == 0 &&
        (connection->state == YGG_TCP_STATE_ESTABLISHED ||
         connection->state == YGG_TCP_STATE_CLOSE_WAIT)) {
        if (connection->state == YGG_TCP_STATE_ESTABLISHED)
            connection->state = YGG_TCP_STATE_FIN_WAIT_1;
        else
            connection->state = YGG_TCP_STATE_LAST_ACK;
        connection->fin_queued = 1;
        return segment_queue(connection, YGG_TCP_OUT_FIN, 0, 0, now_ms);
    }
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
    uint32_t acknowledgment = tcp->acknowledgment;
    ygg_tcp_segment *segment;
    uint32_t remaining;
    uint64_t sample_ms = 0;
    int have_sample = 0;
    int fin_acked = 0;

    if ((tcp->flags & YGG_TCP_FLAG_ACK) == 0)
        return YGG_TCP_STACK_OK;
    if (seq_after(acknowledgment, connection->snd_nxt))
        return YGG_TCP_STACK_OK; /* acknowledges data never sent */
    update_peer_window(connection, tcp->window);

    if (!seq_after(acknowledgment, connection->snd_una)) {
        /* Duplicate ACK: three in a row trigger a fast retransmit of the
         * oldest segment. Pure ACKs on a healthy flow keep this cheap. */
        if (tcp->payload_length == 0 &&
            (tcp->flags & YGG_TCP_FLAG_FIN) == 0 &&
            connection->segments != NULL &&
            connection->state != YGG_TCP_STATE_SYN_SENT &&
            connection->state != YGG_TCP_STATE_SYN_RECEIVED) {
            if (++connection->dupacks >= 3u) {
                connection->dupacks = 0;
                (void)retransmit_head(connection, now_ms);
            }
        } else {
            connection->dupacks = 0;
        }
        return send_next(connection, now_ms);
    }

    remaining = acknowledgment - connection->snd_una;
    connection->snd_una = acknowledgment;
    connection->dupacks = 0;
    while (remaining != 0 && connection->segments != NULL) {
        size_t span;
        segment = connection->segments;
        span = segment->kind == YGG_TCP_OUT_DATA ? segment->length : 1u;
        if (remaining < span) {
            /* Partial acknowledgement of a data segment: trim it; the
             * remainder stays queued for retransmission. SYN/FIN spans
             * are 1 and cannot be partial. */
            segment->seq += remaining;
            segment->ring_pos = (segment->ring_pos + remaining) %
                                YGG_TCP_STACK_BUFFER_CAPACITY;
            segment->length -= remaining;
            tx_advance(connection, remaining);
            remaining = 0;
            break;
        }
        remaining -= (uint32_t)span;
        if (segment->kind == YGG_TCP_OUT_DATA) {
            if (!segment->retransmitted && now_ms >= segment->sent_at_ms) {
                sample_ms = now_ms - segment->sent_at_ms;
                have_sample = 1;
            }
            tx_advance(connection, segment->length);
        } else if (segment->kind == YGG_TCP_OUT_FIN) {
            fin_acked = 1;
        }
        connection->segments = segment->next;
        free(segment);
    }

    if (connection->sack_on) {
        ygg_tcp_options opts;
        if (ygg_tcp_options_parse(tcp->options, tcp->options_length,
                                  &opts) == YGG_TCP_OK &&
            opts.sack_block_count != 0) {
            int b;
            for (segment = connection->segments; segment != NULL;
                 segment = segment->next) {
                uint32_t lo, hi;
                if (segment->kind != YGG_TCP_OUT_DATA)
                    continue;
                lo = segment->seq;
                hi = segment->seq + (uint32_t)segment->length;
                for (b = 0; b < opts.sack_block_count; b++) {
                    if ((int32_t)(lo - opts.sack_blocks[b][0]) >= 0 &&
                        (int32_t)(hi - opts.sack_blocks[b][1]) <= 0) {
                        segment->sacked = 1;
                        break;
                    }
                }
            }
        }
    }
    connection->retries = 0;
    if (have_sample)
        rtt_update(connection, sample_ms);
    else
        connection->rto_ms = estimated_rto(connection);
    if (fin_acked)
        connection_acknowledged_fin(connection, now_ms);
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

static int ooo_insert(ygg_tcp_conn *connection, uint32_t seq,
                      const uint8_t *data, size_t length, int fin)
{
    ygg_tcp_ooo_segment *entry, **link;
    entry = (ygg_tcp_ooo_segment *)malloc(sizeof *entry +
                                          (length != 0 ? length - 1u : 0));
    if (entry == NULL)
        return 0;
    entry->seq = seq;
    entry->length = length;
    entry->off = 0;
    entry->fin = fin;
    if (length != 0)
        memcpy(entry->data, data, length);
    link = &connection->ooo_head;
    while (*link != NULL && (int32_t)((*link)->seq - seq) < 0)
        link = &(*link)->next;
    entry->next = *link;
    *link = entry;
    connection->ooo_bytes += length;
    connection->last_ooo_seq = seq;
    return 1;
}

/* Deliver buffered segments that became contiguous, in order. */
static void ooo_drain(ygg_tcp_conn *connection, uint64_t now_ms)
{
    int progress = 1;
    while (progress) {
        ygg_tcp_ooo_segment **link = &connection->ooo_head;
        ygg_tcp_ooo_segment *entry;
        progress = 0;
        while ((entry = *link) != NULL) {
            uint32_t eff_seq = entry->seq + (uint32_t)entry->off;
            size_t eff_len = entry->length - entry->off;
            int fin;
            if ((int32_t)(eff_seq - connection->rcv_nxt) > 0)
                break; /* sorted: later entries are further ahead */
            fin = entry->fin;
            if ((int32_t)(eff_seq - connection->rcv_nxt) < 0) {
                uint32_t trim = connection->rcv_nxt - eff_seq;
                if (trim >= eff_len) {
                    *link = entry->next;
                    connection->ooo_bytes -= eff_len;
                    free(entry);
                    progress = 1;
                    if (fin &&
                        eff_seq + (uint32_t)eff_len ==
                            connection->rcv_nxt) {
                        connection->rcv_nxt++;
                        remote_fin_received(connection, now_ms);
                    }
                    break;
                }
                entry->off += trim;
                connection->ooo_bytes -= trim;
                eff_len -= trim;
            }
            /* eff_seq == rcv_nxt; rx+ooo<=capacity keeps ring room. */
            *link = entry->next;
            ring_write(connection->rx_buffer,
                       YGG_TCP_STACK_BUFFER_CAPACITY, connection->rx_head,
                       connection->rx_length, entry->data + entry->off,
                       eff_len);
            connection->rx_length += eff_len;
            connection->rcv_nxt += (uint32_t)eff_len;
            connection->ooo_bytes -= eff_len;
            free(entry);
            progress = 1;
            if (fin) {
                connection->rcv_nxt++;
                remote_fin_received(connection, now_ms);
            }
            break;
        }
    }
}

static ygg_tcp_stack_result process_payload_fin(ygg_tcp_conn *connection,
                                               const ygg_tcp_view *tcp,
                                               uint64_t now_ms)
{
    size_t available, accepted;
    int has_fin = (tcp->flags & YGG_TCP_FLAG_FIN) != 0;
    const uint8_t *payload = tcp->payload;
    size_t plen = tcp->payload_length;
    uint32_t seq = tcp->sequence;

    if (plen == 0 && !has_fin)
        return YGG_TCP_STACK_OK;

    /* RFC 7323 §4.3 recency: only segments at/below RCV.NXT update it. */
    if (connection->ts_on && connection->in_has_ts &&
        (int32_t)(seq - connection->rcv_nxt) <= 0 &&
        (int32_t)(connection->in_tsval - connection->ts_recent) > 0)
        connection->ts_recent = connection->in_tsval;

    /* Trim the already-delivered prefix of a retransmission. */
    if ((int32_t)(seq - connection->rcv_nxt) < 0) {
        uint32_t trim = connection->rcv_nxt - seq;
        if (trim >= plen) {
            if (has_fin && seq + (uint32_t)plen == connection->rcv_nxt) {
                connection->rcv_nxt++;
                remote_fin_received(connection, now_ms);
            }
            return send_ack(connection);
        }
        payload += trim;
        plen -= trim;
        seq = connection->rcv_nxt;
    }

    if (seq == connection->rcv_nxt) {
        int fin_before = connection->remote_fin;
        available = YGG_TCP_STACK_BUFFER_CAPACITY - connection->rx_length;
        accepted = plen < available ? plen : available;
        if (accepted != 0) {
            ring_write(connection->rx_buffer, YGG_TCP_STACK_BUFFER_CAPACITY,
                       connection->rx_head, connection->rx_length,
                       payload, accepted);
            connection->rx_length += accepted;
            connection->rcv_nxt += (uint32_t)accepted;
        }
        if (accepted == plen && has_fin) {
            connection->rcv_nxt++;
            remote_fin_received(connection, now_ms);
        }
        if (accepted == plen)
            ooo_drain(connection, now_ms);
        /* Batched ACK: gVisor sends one ACK per segment-processing
         * wake batch, not per segment (no delayed-ACK timer). Defer
         * to the next tick (2 ms gateway cadence); ACK at once when
         * a FIN was consumed (theirs or drained) or the receive
         * buffer slammed shut (window must be re-advertised now). */
        if (accepted < plen ||
            (has_fin && accepted == plen) ||
            (!fin_before && connection->remote_fin))
            return send_ack(connection);
        connection->ack_pending = 1;
        return YGG_TCP_STACK_OK;
    }

    /* Out of order: buffer if it fits inside the advertised window. */
    {
        size_t ahead = (size_t)(seq - connection->rcv_nxt);
        size_t window = YGG_TCP_STACK_BUFFER_CAPACITY -
                        connection->rx_length - connection->ooo_bytes;
        if (ahead + plen + (has_fin ? 1u : 0u) <= window) {
            ygg_tcp_ooo_segment *entry;
            int duplicate = 0;
            for (entry = connection->ooo_head; entry != NULL;
                 entry = entry->next) {
                if (entry->seq == seq &&
                    entry->length - entry->off == plen) {
                    duplicate = 1;
                    if (has_fin)
                        entry->fin = 1;
                    break;
                }
            }
            if (!duplicate)
                (void)ooo_insert(connection, seq, payload, plen, has_fin);
        }
    }
    return send_ack(connection);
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
    set_peer_options(connection, &options);
    update_peer_window(connection, tcp->window);
    iw_random_bytes(random_isn, sizeof random_isn);
    connection->iss = ((uint32_t)random_isn[0] << 24) |
                      ((uint32_t)random_isn[1] << 16) |
                      ((uint32_t)random_isn[2] << 8) |
                      (uint32_t)random_isn[3];
    connection->snd_una = connection->iss;
    connection->snd_nxt = connection->iss;
    if (segment_queue(connection, YGG_TCP_OUT_SYN, 0, 0, now_ms) !=
        YGG_TCP_STACK_OK)
        return YGG_TCP_STACK_ERR_OUTPUT;
    return YGG_TCP_STACK_OK;
}

static ygg_tcp_stack_result handle_syn_sent(ygg_tcp_conn *connection,
                                            const ygg_tcp_view *tcp,
                                            uint64_t now_ms)
{
    ygg_tcp_options options;
    ygg_tcp_segment *segment = connection->segments;

    if ((tcp->flags & YGG_TCP_FLAG_RST) != 0) {
        /* RFC 793 SYN-SENT: drop an RST whose ACK does not match our SYN. */
        if ((tcp->flags & YGG_TCP_FLAG_ACK) != 0 &&
            tcp->acknowledgment != connection->snd_nxt)
            return YGG_TCP_STACK_OK;
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_OK;
    }
    if ((tcp->flags & YGG_TCP_FLAG_SYN) == 0)
        return YGG_TCP_STACK_OK; /* not a handshake segment */

    if ((tcp->flags & YGG_TCP_FLAG_ACK) != 0) {
        /* Normal active open: SYN+ACK acknowledging our SYN. */
        ygg_tcp_stack_result result;
        if (segment == NULL || segment->kind != YGG_TCP_OUT_SYN ||
            tcp->acknowledgment != connection->snd_nxt)
            return YGG_TCP_STACK_OK;
        if (ygg_tcp_options_parse(tcp->options, tcp->options_length,
                                  &options) != YGG_TCP_OK) {
            connection_fail(connection, YGG_TCP_STACK_ERR_PACKET);
            return YGG_TCP_STACK_ERR_PACKET;
        }
        set_peer_options(connection, &options);
        update_peer_window(connection, tcp->window);
        connection->rcv_nxt = tcp->sequence + 1;
        if (!segment->retransmitted && now_ms >= segment->sent_at_ms)
            rtt_update(connection, now_ms - segment->sent_at_ms);
        connection->segments = segment->next;
        free(segment);
        connection->snd_una = tcp->acknowledgment;
        connection->retries = 0;
        connection->dupacks = 0;
        connection->rto_ms = estimated_rto(connection);
        connection->state = YGG_TCP_STATE_ESTABLISHED;
        if (send_ack(connection) != YGG_TCP_STACK_OK) {
            connection_fail(connection, YGG_TCP_STACK_ERR_OUTPUT);
            return YGG_TCP_STACK_ERR_OUTPUT;
        }
        result = process_payload_fin(connection, tcp, now_ms);
        return result;
    }

    /* Simultaneous open (RFC 793): a bare SYN while our SYN is outstanding.
     * Adopt the peer sequence space and answer with SYN+ACK; the queued SYN
     * segment retransmits with the ACK flag because the state is now
     * SYN_RECEIVED (see transmit_segment). Completion happens in
     * handle_syn_received on the peer's ACK of our SYN. */
    if (segment == NULL || segment->kind != YGG_TCP_OUT_SYN)
        return YGG_TCP_STACK_OK;
    if (ygg_tcp_options_parse(tcp->options, tcp->options_length,
                              &options) != YGG_TCP_OK) {
        connection_fail(connection, YGG_TCP_STACK_ERR_PACKET);
        return YGG_TCP_STACK_ERR_PACKET;
    }
    set_peer_options(connection, &options);
    update_peer_window(connection, tcp->window);
    connection->rcv_nxt = tcp->sequence + 1;
    connection->state = YGG_TCP_STATE_SYN_RECEIVED;
    segment->sent_at_ms = now_ms;
    segment->retransmitted = 1;
    if (transmit_segment(connection, segment) != YGG_TCP_STACK_OK) {
        connection_fail(connection, YGG_TCP_STACK_ERR_OUTPUT);
        return YGG_TCP_STACK_ERR_OUTPUT;
    }
    return YGG_TCP_STACK_OK;
}

static ygg_tcp_stack_result handle_syn_received(ygg_tcp_conn *connection,
                                                const ygg_tcp_view *tcp,
                                                uint64_t now_ms)
{
    /* Listener connections complete into the accept queue; simultaneous-open
     * client connections (listener == NULL) complete into ESTABLISHED. */
    const int simultaneous = connection->listener == NULL;
    ygg_tcp_segment *segment = connection->segments;
    ygg_tcp_stack_result result;

    if ((tcp->flags & YGG_TCP_FLAG_RST) != 0) {
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_OK;
    }
    if ((tcp->flags & YGG_TCP_FLAG_SYN) != 0 &&
        (tcp->flags & YGG_TCP_FLAG_ACK) == 0) {
        if (tcp->sequence + 1 == connection->rcv_nxt &&
            segment != NULL && segment->kind == YGG_TCP_OUT_SYN)
            return retransmit(connection, now_ms);
        return send_ack(connection); /* challenge: unexpected SYN */
    }
    if ((tcp->flags & YGG_TCP_FLAG_ACK) == 0 ||
        tcp->acknowledgment != connection->snd_nxt ||
        tcp->sequence != connection->rcv_nxt)
        return send_ack(connection);

    if (segment != NULL && segment->kind == YGG_TCP_OUT_SYN) {
        if (!segment->retransmitted && now_ms >= segment->sent_at_ms)
            rtt_update(connection, now_ms - segment->sent_at_ms);
        connection->segments = segment->next;
        free(segment);
    }
    connection->snd_una = tcp->acknowledgment;
    update_peer_window(connection, tcp->window);
    connection->retries = 0;
    connection->dupacks = 0;
    connection->rto_ms = estimated_rto(connection);
    connection->state = YGG_TCP_STATE_ESTABLISHED;

    if (simultaneous) {
        if (send_ack(connection) != YGG_TCP_STACK_OK) {
            connection_fail(connection, YGG_TCP_STACK_ERR_OUTPUT);
            return YGG_TCP_STACK_ERR_OUTPUT;
        }
        return process_payload_fin(connection, tcp, now_ms);
    }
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

    connection->in_has_ts = 0;
    connection->in_tsval = 0;
    if (connection->ts_on) {
        ygg_tcp_options opts;
        if (ygg_tcp_options_parse(tcp->options, tcp->options_length,
                                  &opts) == YGG_TCP_OK &&
            opts.has_timestamp) {
            connection->in_has_ts = 1;
            connection->in_tsval = opts.timestamp_value;
        }
    }

    if ((tcp->flags & YGG_TCP_FLAG_RST) != 0) {
        /* RFC 5961 §3.2 (gVisor handleReset): exact RCV.NXT match
         * resets; in-window mismatch gets a challenge ACK; anything
         * else is silently dropped (YS-15). */
        int32_t rel = (int32_t)(tcp->sequence - connection->rcv_nxt);
        if (rel == 0) {
            connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
            return YGG_TCP_STACK_OK;
        }
        if (rel > 0 && (uint32_t)rel < rcv_space(connection))
            maybe_challenge(connection, tcp->payload_length != 0);
        return YGG_TCP_STACK_OK;
    }
    if ((tcp->flags & YGG_TCP_FLAG_SYN) != 0) {
        /* RFC 5961 §4.1: challenge ACK and drop (YS-16). */
        maybe_challenge(connection, tcp->payload_length != 0);
        return YGG_TCP_STACK_OK;
    }
    /* PAWS (RFC 7323 §5): drop segments older than the newest TSval. */
    if (connection->in_has_ts &&
        (int32_t)(connection->in_tsval - connection->ts_recent) < 0 &&
        (int32_t)(tcp->sequence - connection->rcv_nxt) >= 0)
        return YGG_TCP_STACK_OK;
    if ((tcp->flags & YGG_TCP_FLAG_ACK) != 0 &&
        seq_after(tcp->acknowledgment, connection->snd_nxt)) {
        /* ACK of data never sent: challenge ACK, drop segment (YS-16). */
        maybe_challenge(connection, tcp->payload_length != 0);
        return YGG_TCP_STACK_OK;
    }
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
    stack->rcv_wscale = find_wscale(YGG_TCP_STACK_BUFFER_CAPACITY);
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
        if (connection->listener == listener && !connection->user_accepted) {
            if (connection->state == YGG_TCP_STATE_SYN_RECEIVED)
                (void)emit_segment(listener->stack,
                                   listener->stack->local_address,
                                   connection->remote_address,
                                   connection->local_port,
                                   connection->remote_port,
                                   connection->snd_nxt, connection->rcv_nxt,
                                   YGG_TCP_FLAG_RST | YGG_TCP_FLAG_ACK, 0,
                                   NULL, 0, NULL, 0);
            connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        }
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
    /* Like gonet, accept any destination: unroutable addresses pend in
     * SYN_SENT (packets are dropped by the netif) until the retry limit,
     * instead of failing instantly. Verified against Go yggstack:
     * SOCKS dial to :: pends ~127 s then REP host-unreachable. */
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
    if (segment_queue(connection, YGG_TCP_OUT_SYN, 0, 0, now_ms) !=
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

    connection->now_ms = now_ms;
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
        connection->now_ms = now_ms;
        if (connection->ack_pending &&
            connection->state != YGG_TCP_STATE_FAILED &&
            connection->state != YGG_TCP_STATE_CLOSED &&
            connection->state != YGG_TCP_STATE_SYN_SENT &&
            connection->state != YGG_TCP_STATE_SYN_RECEIVED) {
            connection->ack_pending = 0;
            (void)send_ack(connection);
        }
        if (connection->state == YGG_TCP_STATE_TIME_WAIT &&
            connection->segments == NULL &&
            now_ms >= connection->time_wait_until) {
            connection->state = YGG_TCP_STATE_CLOSED;
        } else if (connection->segments != NULL &&
                   connection->state != YGG_TCP_STATE_FAILED &&
                   connection->state != YGG_TCP_STATE_CLOSED) {
            ygg_tcp_segment *head = connection->segments;
            if (now_ms >= head->sent_at_ms + connection->rto_ms) {
                unsigned max_retries =
                    (connection->state == YGG_TCP_STATE_SYN_SENT ||
                     connection->state == YGG_TCP_STATE_SYN_RECEIVED)
                        ? YGG_TCP_SYN_MAX_RETRIES
                        : YGG_TCP_DATA_MAX_RETRIES;
                if (connection->retries >= max_retries) {
                    connection_fail(connection, YGG_TCP_STACK_ERR_TIMEOUT);
                } else {
                    (void)retransmit(connection, now_ms);
                }
            } else if (connection->state == YGG_TCP_STATE_ESTABLISHED ||
                       connection->state == YGG_TCP_STATE_CLOSE_WAIT) {
                (void)send_next(connection, now_ms);
            }
        } else if (connection->state == YGG_TCP_STATE_ESTABLISHED ||
                   connection->state == YGG_TCP_STATE_CLOSE_WAIT) {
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
    connection->now_ms = now_ms;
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
    connection->tx_unsent_length += written;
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
    connection->now_ms = now_ms;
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
    {
        uint16_t window_before = advertised_window(connection);
        ring_read(connection->rx_buffer, YGG_TCP_STACK_BUFFER_CAPACITY,
                  connection->rx_head, (uint8_t *)buffer, length);
        connection->rx_head = (connection->rx_head + length) %
                              YGG_TCP_STACK_BUFFER_CAPACITY;
        connection->rx_length -= length;
        *received = length;
        if (window_before == 0 &&
            advertised_window(connection) != 0) {
            /* Window reopened from zero: gVisor ACKs at once. Other
             * growth rides the batched ACK flushed at the next tick. */
            result = send_ack(connection);
            if (result != YGG_TCP_STACK_OK) {
                connection_fail(connection, result);
                return result;
            }
        } else {
            connection->ack_pending = 1;
        }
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
    if (connection->state == YGG_TCP_STATE_SYN_SENT ||
        connection->state == YGG_TCP_STATE_SYN_RECEIVED) {
        /* Abort a pending handshake (embryonic connections have no FIN
         * semantics; callers such as port-forward bridges rely on this to
         * reclaim the connection instead of waiting out the SYN retries). */
        connection_fail(connection, YGG_TCP_STACK_ERR_RESET);
        return YGG_TCP_STACK_OK;
    }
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

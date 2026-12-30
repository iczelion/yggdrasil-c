/* End-to-end TCP stack tests over two in-memory ygg_netifs. */
#include "yggdrasil/addr.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/netif.h"
#include "yggstack/tcp_stack.h"
#include "yggstack/tcp_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct endpoint endpoint;
typedef struct simulator simulator;

typedef struct queued_frame {
    struct queued_frame *next;
    endpoint *source;
    endpoint *destination;
    size_t length;
    uint8_t packet[1];
} queued_frame;

struct simulator {
    queued_frame *head;
    queued_frame *tail;
    size_t queued;
    size_t dropped;
    size_t delivery_errors;
    unsigned drop_next[2];
    uint64_t now_ms;
};

struct endpoint {
    simulator *sim;
    endpoint *peer;
    unsigned side;
    uint8_t key[32];
    ygg_keystore *store;
    ygg_netif *netif;
    ygg_tcp_stack *stack;
    uint64_t now_ms;
};

static int checks;
static int fails;

#define CHECK(expr, label) do { \
    checks++; \
    if (!(expr)) { \
        fails++; \
        printf("FAIL %s (line %d)\n", label, __LINE__); \
    } \
} while (0)

static void make_key(uint8_t key[32], uint8_t seed)
{
    size_t i;
    for (i = 0; i < 32; i++)
        key[i] = (uint8_t)(seed + (uint8_t)(i * 17u));
}

static int route_cb(void *context, const uint8_t destination[16],
                    uint8_t key_out[32])
{
    endpoint *node = (endpoint *)context;
    return ygg_keystore_route(node->store, destination, key_out);
}

static int queue_frame(endpoint *source, const uint8_t *packet, size_t length)
{
    simulator *sim = source->sim;
    queued_frame *frame;
    if (sim->drop_next[source->side] != 0) {
        sim->drop_next[source->side]--;
        sim->dropped++;
        return 0; /* simulate an overlay datagram loss */
    }
    frame = (queued_frame *)malloc(sizeof *frame + length - 1);
    if (frame == NULL)
        return -1;
    frame->next = NULL;
    frame->source = source;
    frame->destination = source->peer;
    frame->length = length;
    memcpy(frame->packet, packet, length);
    if (sim->tail != NULL)
        sim->tail->next = frame;
    else
        sim->head = frame;
    sim->tail = frame;
    sim->queued++;
    return 0;
}

static int netif_transmit(void *context, const uint8_t peer_key[32],
                          const uint8_t *packet, size_t length)
{
    endpoint *source = (endpoint *)context;
    if (source->peer == NULL ||
        memcmp(ygg_netif_local_key(source->peer->netif), peer_key, 32) != 0)
        return -1;
    return queue_frame(source, packet, length);
}

static int netif_receive(void *context, const ygg_ip6_view *packet,
                         const uint8_t from_key[32])
{
    endpoint *destination = (endpoint *)context;
    (void)from_key; /* ygg_netif already authenticated the source address/key */
    return ygg_tcp_stack_input(destination->stack, packet,
                               destination->now_ms) == YGG_TCP_STACK_OK ? 0 : -1;
}

static int tcp_emit(void *context, const uint8_t *packet, size_t length)
{
    endpoint *node = (endpoint *)context;
    return ygg_netif_send(node->netif, packet, length) == YGG_NETIF_OK ? 0 : -1;
}

static int endpoint_init(endpoint *node, simulator *sim, endpoint *peer,
                         unsigned side, const uint8_t key[32],
                         const uint8_t peer_key[32])
{
    memset(node, 0, sizeof *node);
    node->sim = sim;
    node->peer = peer;
    node->side = side;
    memcpy(node->key, key, 32);
    node->store = ygg_keystore_create();
    if (node->store == NULL)
        return 0;
    if (ygg_keystore_add(node->store, key) != YGG_KEYSTORE_OK ||
        ygg_keystore_add(node->store, peer_key) != YGG_KEYSTORE_OK)
        return 0;
    node->netif = ygg_netif_create(key, 1280, route_cb, netif_transmit,
                                   netif_receive, node);
    if (node->netif == NULL)
        return 0;
    node->stack = ygg_tcp_stack_create(key, 1280, tcp_emit, node);
    if (node->stack == NULL)
        return 0;
    return 1;
}

static void endpoint_destroy(endpoint *node)
{
    ygg_tcp_stack_destroy(node->stack);
    ygg_netif_destroy(node->netif);
    ygg_keystore_destroy(node->store);
    memset(node, 0, sizeof *node);
}

static void sim_pump(simulator *sim, uint64_t now_ms)
{
    unsigned guard = 0;
    sim->now_ms = now_ms;
    while (sim->head != NULL && guard++ < 10000u) {
        queued_frame *frame = sim->head;
        ygg_netif_result result;
        sim->head = frame->next;
        if (sim->head == NULL)
            sim->tail = NULL;
        sim->queued--;
        frame->destination->now_ms = now_ms;
        result = ygg_netif_input(frame->destination->netif,
                                 frame->source->key,
                                 frame->packet, frame->length);
        if (result != YGG_NETIF_OK)
            sim->delivery_errors++;
        free(frame);
    }
    if (sim->head != NULL) {
        printf("FAIL simulator queue guard (line %d)\n", __LINE__);
        fails++;
        checks++;
    }
}

static void test_handshake_stream_and_close(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_a[16], addr_b[16];
    ygg_tcp_listener *listener;
    ygg_tcp_conn *client = NULL, *server = NULL, *extra = NULL;
    ygg_tcp_stack_result rc;
    size_t accepted = 0, received = 0;
    int init_a, init_b;
    uint8_t buffer[32];

    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x11);
    make_key(key_b, 0x72);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    init_a = endpoint_init(&a, &sim, NULL, 0, key_a, key_b);
    CHECK(init_a, "endpoint A init");
    if (!init_a) { endpoint_destroy(&a); return; }
    init_b = endpoint_init(&b, &sim, &a, 1, key_b, key_a);
    CHECK(init_b, "endpoint B init");
    if (!init_b) { endpoint_destroy(&a); endpoint_destroy(&b); return; }
    a.peer = &b;
    CHECK(ygg_tcp_stack_address(a.stack) != NULL &&
          ygg_addr_equal(ygg_tcp_stack_address(a.stack), addr_a),
          "A TCP local address");
    CHECK(ygg_tcp_stack_mtu(a.stack) == 1280, "TCP stack MTU");
    listener = ygg_tcp_listen(b.stack, 8080, 4);
    CHECK(listener != NULL, "server listener created");
    if (listener == NULL) {
        endpoint_destroy(&a);
        endpoint_destroy(&b);
        return;
    }
    CHECK(ygg_tcp_accept(listener, &server) == YGG_TCP_STACK_WOULD_BLOCK,
          "empty accept queue is nonblocking");

    /* Drop the first SYN, then drop the client's final ACK. Both should
     * recover through the stack's retransmission logic. */
    sim.drop_next[0] = 1;
    rc = ygg_tcp_connect(a.stack, addr_b, 8080, 0, 100, &client);
    CHECK(rc == YGG_TCP_STACK_OK && client != NULL, "active open starts");
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_SYN_SENT,
          "client enters SYN_SENT");
    CHECK(ygg_tcp_conn_local_port(client) >= 16000,
          "ephemeral source port selected");
    CHECK(sim.queued == 0 && sim.dropped == 1, "initial SYN loss simulated");
    CHECK(ygg_tcp_write(client, "x", 1, &accepted, 100)
          == YGG_TCP_STACK_ERR_STATE, "write before connect rejected");
    CHECK(ygg_tcp_conn_release(client) == YGG_TCP_STACK_ERR_STATE,
          "active connection cannot be released before close");
    CHECK(ygg_tcp_connect(a.stack, addr_b, 8080,
                          ygg_tcp_conn_local_port(client), 100, &extra)
          == YGG_TCP_STACK_ERR_PORT_IN_USE,
          "duplicate local port rejected");

    CHECK(ygg_tcp_stack_tick(a.stack, 1100) == YGG_TCP_STACK_OK,
          "client SYN retransmission timer");
    CHECK(sim.queued == 1, "retransmitted SYN queued");
    /* Deliver SYN to B; its SYN-ACK is queued. Drop the returning ACK. */
    {
        queued_frame *frame = sim.head;
        sim.head = frame->next;
        if (sim.head == NULL) sim.tail = NULL;
        sim.queued--;
        b.now_ms = 1100;
        CHECK(ygg_netif_input(b.netif, a.key, frame->packet, frame->length)
              == YGG_NETIF_OK, "retransmitted SYN delivered");
        free(frame);
    }
    CHECK(sim.queued == 1, "SYN-ACK queued");
    sim.drop_next[0] = 1;
    sim_pump(&sim, 1100);
    CHECK(sim.queued == 0 && sim.dropped == 2,
          "client final ACK loss simulated");
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_ESTABLISHED,
          "client completes handshake");
    CHECK(ygg_tcp_stack_tick(b.stack, 2100) == YGG_TCP_STACK_OK,
          "server SYN-ACK retransmission timer");
    sim_pump(&sim, 2100);
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_ESTABLISHED,
          "duplicate SYN-ACK leaves client established");
    CHECK(ygg_tcp_accept(listener, &server) == YGG_TCP_STACK_OK && server != NULL,
          "server accepts completed connection");
    CHECK(ygg_tcp_conn_get_state(server) == YGG_TCP_STATE_ESTABLISHED,
          "accepted server connection established");
    CHECK(sim.delivery_errors == 0, "handshake packets pass virtual netif");

    /* Drop one data segment; cumulative ACK after RTO must deliver it once. */
    sim.drop_next[0] = 1;
    CHECK(ygg_tcp_write(client, "hello", 5, &accepted, 2200) == YGG_TCP_STACK_OK &&
          accepted == 5, "client queues stream data");
    CHECK(sim.queued == 0 && sim.dropped == 3, "data loss simulated");
    CHECK(ygg_tcp_read(server, buffer, sizeof buffer, &received, 2200)
          == YGG_TCP_STACK_WOULD_BLOCK, "server waits for retransmitted data");
    CHECK(ygg_tcp_stack_tick(a.stack, 3200) == YGG_TCP_STACK_OK,
          "data retransmission timer");
    sim_pump(&sim, 3200);
    CHECK(sim.delivery_errors == 0, "retransmitted data passes netif");
    CHECK(ygg_tcp_read(server, buffer, sizeof buffer, &received, 3200)
          == YGG_TCP_STACK_OK && received == 5 &&
          memcmp(buffer, "hello", 5) == 0, "server reads client stream");
    sim_pump(&sim, 3200); /* receive-window update */

    CHECK(ygg_tcp_write(server, "world", 5, &accepted, 3300) == YGG_TCP_STACK_OK &&
          accepted == 5, "server queues response");
    sim_pump(&sim, 3300);
    CHECK(ygg_tcp_read(client, buffer, sizeof buffer, &received, 3300)
          == YGG_TCP_STACK_OK && received == 5 &&
          memcmp(buffer, "world", 5) == 0, "client reads server stream");
    sim_pump(&sim, 3300);

    CHECK(ygg_tcp_close(client, 3400) == YGG_TCP_STACK_OK,
          "client initiates graceful close");
    sim_pump(&sim, 3400);
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_FIN_WAIT_2,
          "client FIN acknowledged");
    CHECK(ygg_tcp_conn_get_state(server) == YGG_TCP_STATE_CLOSE_WAIT,
          "server receives peer FIN");
    CHECK(ygg_tcp_read(server, buffer, sizeof buffer, &received, 3400)
          == YGG_TCP_STACK_EOF, "server observes EOF");
    CHECK(ygg_tcp_close(server, 3500) == YGG_TCP_STACK_OK,
          "server closes after EOF");
    sim_pump(&sim, 3500);
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_TIME_WAIT,
          "client enters TIME_WAIT");
    CHECK(ygg_tcp_conn_get_state(server) == YGG_TCP_STATE_CLOSED,
          "server LAST_ACK completes");
    CHECK(ygg_tcp_stack_tick(a.stack, 3500 + YGG_TCP_STACK_TIME_WAIT_MS)
          == YGG_TCP_STACK_OK, "TIME_WAIT timer expires");
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_CLOSED,
          "client closes after TIME_WAIT");
    CHECK(ygg_tcp_conn_release(client) == YGG_TCP_STACK_OK,
          "client connection released");
    CHECK(ygg_tcp_conn_release(server) == YGG_TCP_STACK_OK,
          "server connection released");

    /* Unlistened port receives a standards-shaped reset. */
    CHECK(ygg_tcp_connect(a.stack, addr_b, 9099, 0, 70000, &extra)
          == YGG_TCP_STACK_OK, "connect to closed port starts");
    sim_pump(&sim, 70000);
    CHECK(ygg_tcp_conn_get_state(extra) == YGG_TCP_STATE_FAILED,
          "closed port resets active open");
    CHECK(ygg_tcp_conn_get_error(extra) == YGG_TCP_STACK_ERR_RESET,
          "closed port reset error");
    CHECK(ygg_tcp_conn_release(extra) == YGG_TCP_STACK_OK,
          "reset connection released");
    CHECK(sim.delivery_errors == 0, "all packets pass netif validation");

    ygg_tcp_listener_close(listener);
    ygg_tcp_stack_destroy(a.stack);
    ygg_tcp_stack_destroy(b.stack);
    ygg_netif_destroy(a.netif);
    ygg_netif_destroy(b.netif);
    ygg_keystore_destroy(a.store);
    ygg_keystore_destroy(b.store);
}

static void test_timeout_and_api_errors(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_b[16];
    ygg_tcp_listener *listener;
    ygg_tcp_conn *connection = NULL;
    size_t accepted = 0;
    int init_a, init_b;

    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x21);
    make_key(key_b, 0x82);
    ygg_addr_for_key(key_b, addr_b);
    init_a = endpoint_init(&a, &sim, NULL, 0, key_a, key_b);
    CHECK(init_a, "timeout A init");
    if (!init_a) { endpoint_destroy(&a); return; }
    init_b = endpoint_init(&b, &sim, &a, 1, key_b, key_a);
    CHECK(init_b, "timeout B init");
    if (!init_b) { endpoint_destroy(&a); endpoint_destroy(&b); return; }
    a.peer = &b;
    listener = ygg_tcp_listen(b.stack, 8081, 1);
    CHECK(listener != NULL, "timeout listener created");
    CHECK(ygg_tcp_listen(a.stack, 0, 1) == NULL, "zero listen port rejected");
    CHECK(ygg_tcp_listen(a.stack, 40000, 0) == NULL, "zero backlog rejected");
    CHECK(ygg_tcp_stack_input(NULL, NULL, 0) == YGG_TCP_STACK_ERR_ARGUMENT,
          "null stack input rejected");
    CHECK(ygg_tcp_stack_tick(NULL, 0) == YGG_TCP_STACK_ERR_ARGUMENT,
          "null stack tick rejected");
    CHECK(ygg_tcp_connect(a.stack, addr_b, 8081, 0, 100, &connection)
          == YGG_TCP_STACK_OK, "timeout probe starts");
    CHECK(ygg_tcp_write(connection, NULL, 1, &accepted, 100)
          == YGG_TCP_STACK_ERR_ARGUMENT, "null write buffer rejected");

    /* Drop the SYN and every retry: 1, 2, 4, 8, 16, 32, 60 (cap), then timeout. */
    sim.drop_next[0] = 16;
    /* The first SYN was queued before setting the drop count; consume it as
     * loss by deleting the queued frame without delivering it. */
    while (sim.head != NULL) {
        queued_frame *frame = sim.head;
        sim.head = frame->next;
        if (sim.head == NULL) sim.tail = NULL;
        sim.queued--;
        free(frame);
        sim.dropped++;
    }
    CHECK(ygg_tcp_stack_tick(a.stack, 1100) == YGG_TCP_STACK_OK,
          "first retry dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 3100) == YGG_TCP_STACK_OK,
          "second retry dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 7100) == YGG_TCP_STACK_OK,
          "third retry dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 15100) == YGG_TCP_STACK_OK,
          "fourth retry dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 31100) == YGG_TCP_STACK_OK,
          "fifth retry dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 63100) == YGG_TCP_STACK_OK,
          "sixth retry dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 123100) == YGG_TCP_STACK_OK,
          "connection times out after retry budget");
    CHECK(ygg_tcp_conn_get_state(connection) == YGG_TCP_STATE_FAILED,
          "timed-out connection failed");
    CHECK(ygg_tcp_conn_get_error(connection) == YGG_TCP_STACK_ERR_TIMEOUT,
          "timeout reason retained");
    CHECK(ygg_tcp_conn_release(connection) == YGG_TCP_STACK_OK,
          "timed-out connection released");

    ygg_tcp_listener_close(listener);
    ygg_tcp_stack_destroy(a.stack);
    ygg_tcp_stack_destroy(b.stack);
    ygg_netif_destroy(a.netif);
    ygg_netif_destroy(b.netif);
    ygg_keystore_destroy(a.store);
    ygg_keystore_destroy(b.store);
}


static int endpoints_pair(endpoint *a, endpoint *b, simulator *sim,
                          const uint8_t *key_a, const uint8_t *key_b)
{
    int init_a = endpoint_init(a, sim, NULL, 0, key_a, key_b);
    if (!init_a) {
        endpoint_destroy(a);
        return 0;
    }
    int init_b = endpoint_init(b, sim, a, 1, key_b, key_a);
    if (!init_b) {
        endpoint_destroy(a);
        endpoint_destroy(b);
        return 0;
    }
    a->peer = b;
    return 1;
}

static void test_simultaneous_open(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_a[16], addr_b[16];
    ygg_tcp_conn *conn_a = NULL, *conn_b = NULL;
    uint8_t buffer[32];
    size_t received = 0;
    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x31);
    make_key(key_b, 0x47);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    CHECK(endpoints_pair(&a, &b, &sim, key_a, key_b), "simultaneous endpoints init");
    if (a.stack == NULL || b.stack == NULL) return;

    /* Both sides dial each other on mirrored ports at the same instant. */
    CHECK(ygg_tcp_connect(a.stack, addr_b, 5000, 40000, 100, &conn_a)
          == YGG_TCP_STACK_OK, "A simultaneous open starts");
    CHECK(ygg_tcp_connect(b.stack, addr_a, 40000, 5000, 100, &conn_b)
          == YGG_TCP_STACK_OK, "B simultaneous open starts");
    sim_pump(&sim, 100);
    CHECK(ygg_tcp_conn_get_state(conn_a) == YGG_TCP_STATE_ESTABLISHED,
          "A completes simultaneous open");
    CHECK(ygg_tcp_conn_get_state(conn_b) == YGG_TCP_STATE_ESTABLISHED,
          "B completes simultaneous open");
    CHECK(sim.delivery_errors == 0, "simultaneous open passes netif");

    CHECK(ygg_tcp_write(conn_a, "ping", 4, &received, 110) == YGG_TCP_STACK_OK,
          "A writes after simultaneous open");
    sim_pump(&sim, 110);
    CHECK(ygg_tcp_read(conn_b, buffer, sizeof buffer, &received, 110)
          == YGG_TCP_STACK_OK && received == 4 &&
          memcmp(buffer, "ping", 4) == 0, "B reads A stream");
    CHECK(ygg_tcp_write(conn_b, "pong", 4, &received, 120) == YGG_TCP_STACK_OK,
          "B writes after simultaneous open");
    sim_pump(&sim, 120);
    CHECK(ygg_tcp_read(conn_a, buffer, sizeof buffer, &received, 120)
          == YGG_TCP_STACK_OK && received == 4 &&
          memcmp(buffer, "pong", 4) == 0, "A reads B stream");

    CHECK(ygg_tcp_close(conn_a, 200) == YGG_TCP_STACK_OK, "A closes");
    sim_pump(&sim, 200);
    CHECK(ygg_tcp_read(conn_b, buffer, sizeof buffer, &received, 200)
          == YGG_TCP_STACK_EOF, "B observes A FIN");
    CHECK(ygg_tcp_close(conn_b, 210) == YGG_TCP_STACK_OK, "B closes");
    sim_pump(&sim, 210);
    CHECK(ygg_tcp_stack_tick(a.stack, 210 + YGG_TCP_STACK_TIME_WAIT_MS)
          == YGG_TCP_STACK_OK, "A TIME_WAIT expires");
    CHECK(ygg_tcp_conn_release(conn_a) == YGG_TCP_STACK_OK, "A released");
    CHECK(ygg_tcp_conn_release(conn_b) == YGG_TCP_STACK_OK, "B released");

    ygg_tcp_stack_destroy(a.stack);
    ygg_tcp_stack_destroy(b.stack);
    ygg_netif_destroy(a.netif);
    ygg_netif_destroy(b.netif);
    ygg_keystore_destroy(a.store);
    ygg_keystore_destroy(b.store);
}

static void test_many_segments_in_flight(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_b[16];
    ygg_tcp_listener *listener;
    ygg_tcp_conn *client = NULL, *server = NULL;
    uint8_t *sent, *received_buf;
    size_t total = 60000, sent_count = 0, received_count = 0;
    uint64_t now = 100;
    unsigned guard = 0;
    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x52);
    make_key(key_b, 0x68);
    ygg_addr_for_key(key_b, addr_b);
    CHECK(endpoints_pair(&a, &b, &sim, key_a, key_b), "bulk endpoints init");
    if (a.stack == NULL || b.stack == NULL) return;
    listener = ygg_tcp_listen(b.stack, 8080, 4);
    CHECK(listener != NULL, "bulk listener");
    if (listener == NULL) return;
    sent = (uint8_t *)malloc(total);
    received_buf = (uint8_t *)malloc(total);
    CHECK(sent != NULL && received_buf != NULL, "bulk buffers");
    if (sent == NULL || received_buf == NULL) {
        free(sent);
        free(received_buf);
        return;
    }
    for (size_t i = 0; i < total; i++)
        sent[i] = (uint8_t)(i * 31u + 7u);

    CHECK(ygg_tcp_connect(a.stack, addr_b, 8080, 0, now, &client)
          == YGG_TCP_STACK_OK, "bulk connect starts");
    sim_pump(&sim, now);
    CHECK(ygg_tcp_accept(listener, &server) == YGG_TCP_STACK_OK,
          "bulk accept");

    /* Fill the send buffer: many segments must be queued before any ACK
     * comes back (the old stack queued exactly one). */
    {
        size_t accepted = 0;
        CHECK(ygg_tcp_write(client, sent, total, &accepted, now)
              == YGG_TCP_STACK_OK && accepted > 0, "bulk first write");
        sent_count = accepted;
        CHECK(sim.queued >= 8,
              "multiple segments in flight before ACKs");
    }

    while (received_count < total && guard++ < 100000u) {
        size_t accepted = 0, got = 0;
        now += 5;
        if (sent_count < total) {
            ygg_tcp_stack_result rc = ygg_tcp_write(client, sent + sent_count,
                                                    total - sent_count,
                                                    &accepted, now);
            CHECK(rc == YGG_TCP_STACK_OK || rc == YGG_TCP_STACK_WOULD_BLOCK,
                  "bulk write progresses");
            sent_count += accepted;
        }
        (void)ygg_tcp_stack_tick(a.stack, now);
        (void)ygg_tcp_stack_tick(b.stack, now);
        sim_pump(&sim, now);
        if (ygg_tcp_read(server, received_buf + received_count,
                         total - received_count, &got, now)
            == YGG_TCP_STACK_OK)
            received_count += got;
        sim_pump(&sim, now);
    }
    CHECK(received_count == total, "bulk stream delivered whole");
    CHECK(memcmp(sent, received_buf, total) == 0, "bulk stream content intact");
    CHECK(sim.dropped == 0, "bulk stream without loss");

    free(sent);
    free(received_buf);
    ygg_tcp_listener_close(listener);
    ygg_tcp_stack_destroy(a.stack);
    ygg_tcp_stack_destroy(b.stack);
    ygg_netif_destroy(a.netif);
    ygg_netif_destroy(b.netif);
    ygg_keystore_destroy(a.store);
    ygg_keystore_destroy(b.store);
}

static void test_rto_shrinks_after_clean_handshake(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_b[16];
    ygg_tcp_listener *listener;
    ygg_tcp_conn *client = NULL, *server = NULL;
    size_t accepted = 0;
    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x71);
    make_key(key_b, 0x0d);
    ygg_addr_for_key(key_b, addr_b);
    CHECK(endpoints_pair(&a, &b, &sim, key_a, key_b), "rto endpoints init");
    if (a.stack == NULL || b.stack == NULL) return;
    listener = ygg_tcp_listen(b.stack, 8080, 4);
    CHECK(listener != NULL, "rto listener");
    if (listener == NULL) return;

    /* Handshake delivered with a 50 ms RTT and no retransmission: the
     * estimator must pull the RTO down to the 200 ms floor. */
    CHECK(ygg_tcp_connect(a.stack, addr_b, 8080, 0, 100, &client)
          == YGG_TCP_STACK_OK, "rto connect starts");
    sim_pump(&sim, 150);
    CHECK(ygg_tcp_accept(listener, &server) == YGG_TCP_STACK_OK, "rto accept");
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_ESTABLISHED,
          "rto client established");

    sim.drop_next[0] = 1;
    CHECK(ygg_tcp_write(client, "x", 1, &accepted, 1000)
          == YGG_TCP_STACK_OK && accepted == 1, "rto probe write");
    CHECK(sim.dropped == 1, "rto probe segment dropped");
    CHECK(ygg_tcp_stack_tick(a.stack, 1150) == YGG_TCP_STACK_OK,
          "rto tick before deadline");
    CHECK(sim.queued == 0, "no retransmit before estimated deadline");
    CHECK(ygg_tcp_stack_tick(a.stack, 1250) == YGG_TCP_STACK_OK,
          "rto tick after deadline");
    CHECK(sim.queued == 1,
          "retransmit fires near estimated RTO, not the 1 s default");

    ygg_tcp_listener_close(listener);
    ygg_tcp_stack_destroy(a.stack);
    ygg_tcp_stack_destroy(b.stack);
    ygg_netif_destroy(a.netif);
    ygg_netif_destroy(b.netif);
    ygg_keystore_destroy(a.store);
    ygg_keystore_destroy(b.store);
}

/* ---- YS-14/15/16 helpers and tests ---- */

static uint32_t frame_u32(const queued_frame *frame, size_t off)
{
    const uint8_t *p = frame->packet + 40 + off;
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static size_t frame_tcp_hdrlen(const queued_frame *frame)
{
    return (size_t)(frame->packet[40 + 12] >> 4) * 4u;
}

static int frame_options_has_kind(const queued_frame *frame, uint8_t want,
                                  uint8_t *value_out)
{
    size_t hdrlen = frame_tcp_hdrlen(frame);
    size_t i = 40 + 20, end = 40 + hdrlen;
    while (i < end) {
        uint8_t kind = frame->packet[i];
        size_t len;
        if (kind == 0)
            return 0;
        if (kind == 1) {
            i++;
            continue;
        }
        if (i + 1 >= end)
            return 0;
        len = frame->packet[i + 1];
        if (len < 2 || i + len > end)
            return 0;
        if (kind == want) {
            if (value_out != NULL && len >= 3)
                *value_out = frame->packet[i + 2];
            return 1;
        }
        i += len;
    }
    return 0;
}

/* Deliver the head frame now; returns 1 if dropped instead. */
static int deliver_head(simulator *sim, uint64_t now_ms, int drop)
{
    queued_frame *frame = sim->head;
    if (frame == NULL)
        return 0;
    sim->head = frame->next;
    if (sim->head == NULL)
        sim->tail = NULL;
    sim->queued--;
    if (drop) {
        free(frame);
        return 1;
    }
    frame->destination->now_ms = now_ms;
    if (ygg_netif_input(frame->destination->netif, frame->source->key,
                        frame->packet, frame->length) != YGG_NETIF_OK)
        sim->delivery_errors++;
    free(frame);
    return 0;
}

static void inject_segment(endpoint *destination, endpoint *source,
                           const uint8_t source_addr[16],
                           const uint8_t dest_addr[16], uint16_t sport,
                           uint16_t dport, uint32_t seq, uint32_t ack,
                           uint16_t flags, uint16_t window, uint64_t now_ms)
{
    uint8_t tcp[64], packet[128];
    size_t tcp_len = 0, pkt_len = 0;
    CHECK(ygg_tcp_build(tcp, sizeof tcp, &tcp_len, source_addr, dest_addr,
                        sport, dport, seq, ack, flags, window, 0, NULL, 0,
                        NULL, 0) == YGG_TCP_OK, "inject build");
    CHECK(ygg_ip6_build(packet, sizeof packet, &pkt_len, source_addr,
                        dest_addr, 0, 0, YGG_IP6_NH_TCP, 64, tcp, tcp_len)
              == YGG_IP6_OK, "inject wrap");
    destination->now_ms = now_ms;
    CHECK(ygg_netif_input(destination->netif, source->key, packet, pkt_len)
              == YGG_NETIF_OK, "inject deliver");
}

static int queue_has_from(simulator *sim, endpoint *source)
{
    queued_frame *frame;
    for (frame = sim->head; frame != NULL; frame = frame->next)
        if (frame->source == source)
            return 1;
    return 0;
}

static int pair_establish(simulator *sim, endpoint *a, endpoint *b,
                          const uint8_t key_a[32], const uint8_t key_b[32],
                          const uint8_t addr_a[16], const uint8_t addr_b[16],
                          ygg_tcp_conn **client_out,
                          ygg_tcp_conn **server_out, uint64_t now_ms)
{
    ygg_tcp_listener *listener;
    int ok_a = endpoint_init(a, sim, NULL, 0, key_a, key_b);
    int ok_b = endpoint_init(b, sim, NULL, 1, key_b, key_a);
    CHECK(ok_a && ok_b, "pair endpoints init");
    if (!ok_a || !ok_b)
        return 0;
    a->peer = b;
    b->peer = a;
    listener = ygg_tcp_listen(b->stack, 8080, 4);
    CHECK(listener != NULL, "pair listener");
    if (listener == NULL)
        return 0;
    sim->now_ms = now_ms;
    CHECK(ygg_tcp_connect(a->stack, addr_b, 8080, 0, now_ms, client_out)
              == YGG_TCP_STACK_OK, "pair connect");
    sim_pump(sim, now_ms);
    CHECK(ygg_tcp_accept(listener, server_out) == YGG_TCP_STACK_OK,
          "pair accept");
    CHECK(ygg_tcp_conn_get_state(*client_out) == YGG_TCP_STATE_ESTABLISHED &&
          ygg_tcp_conn_get_state(*server_out) == YGG_TCP_STATE_ESTABLISHED,
          "pair established");
    /* caller owns the listener via b stack: leak-free close at teardown */
    (void)listener;
    (void)addr_a;
    return 1;
}

static void pair_teardown(simulator *sim, endpoint *a, endpoint *b)
{
    /* listeners/connections die with the stacks */
    endpoint_destroy(b);
    endpoint_destroy(a);
    (void)sim;
}

static void test_syn_options_and_scale_stream(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_a[16], addr_b[16];
    ygg_tcp_conn *client = NULL, *server = NULL;
    ygg_tcp_listener *listener;
    uint64_t now = 1000;
    int ok_a, ok_b;

    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x23);
    make_key(key_b, 0x51);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    ok_a = endpoint_init(&a, &sim, NULL, 0, key_a, key_b);
    ok_b = endpoint_init(&b, &sim, NULL, 1, key_b, key_a);
    CHECK(ok_a && ok_b, "synopts endpoints");
    if (!ok_a || !ok_b) {
        endpoint_destroy(&a);
        endpoint_destroy(&b);
        return;
    }
    a.peer = &b;
    b.peer = &a;
    listener = ygg_tcp_listen(b.stack, 8080, 4);
    CHECK(listener != NULL, "synopts listener");
    sim.now_ms = now;
    CHECK(ygg_tcp_connect(a.stack, addr_b, 8080, 0, now, &client)
              == YGG_TCP_STACK_OK, "synopts connect");
    /* Active SYN: MSS + SACKPermitted + Timestamps + WindowScale. */
    CHECK(sim.head != NULL && sim.head->source == &a, "SYN queued");
    if (sim.head != NULL) {
        uint8_t v = 99;
        CHECK(frame_options_has_kind(sim.head, 2, NULL), "SYN has MSS");
        CHECK(frame_options_has_kind(sim.head, 4, NULL),
              "SYN has SACKPermitted");
        CHECK(frame_options_has_kind(sim.head, 8, NULL),
              "SYN has Timestamps");
        CHECK(frame_options_has_kind(sim.head, 3, &v), "SYN has WScale");
        /* FindWndScale(65536) = 1 */
        CHECK(v == 1, "SYN WScale shift is 1 for 64KiB buffer");
    }
    /* Deliver only the SYN; the SYNACK must mirror the offered options. */
    CHECK(deliver_head(&sim, now, 0) == 0, "SYN delivered");
    CHECK(sim.head != NULL && sim.head->source == &b, "SYNACK queued");
    if (sim.head != NULL) {
        CHECK(frame_options_has_kind(sim.head, 2, NULL), "SYNACK has MSS");
        CHECK(frame_options_has_kind(sim.head, 4, NULL),
              "SYNACK echoes SACKPermitted");
        CHECK(frame_options_has_kind(sim.head, 8, NULL),
              "SYNACK echoes Timestamps");
        CHECK(frame_options_has_kind(sim.head, 3, NULL),
              "SYNACK echoes WScale");
    }
    sim_pump(&sim, now);
    CHECK(ygg_tcp_accept(listener, &server) == YGG_TCP_STACK_OK,
          "synopts accept");
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_ESTABLISHED &&
          ygg_tcp_conn_get_state(server) == YGG_TCP_STATE_ESTABLISHED,
          "synopts handshake completes with negotiated options");
    ygg_tcp_listener_close(listener);
    pair_teardown(&sim, &a, &b);
}

static void test_ooo_sack_repair(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_a[16], addr_b[16];
    ygg_tcp_conn *client = NULL, *server = NULL;
    uint8_t payload[6000];
    uint8_t buf[8192];
    size_t i, n = 0, first_seg = 0;
    uint32_t seg2_seq = 0;
    int a_seen = 0, dropped = 0, saw_sack = 0, guard = 0;
    uint64_t now = 5000;

    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x37);
    make_key(key_b, 0x6b);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    for (i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)(i * 13u + 5u);
    if (!pair_establish(&sim, &a, &b, key_a, key_b, addr_a, addr_b,
                        &client, &server, now))
        return;
    {
        size_t accepted = 0;
        CHECK(ygg_tcp_write(client, payload, sizeof payload, &accepted, now)
                  == YGG_TCP_STACK_OK && accepted == sizeof payload,
              "ooo payload accepted");
    }
    /* Deliver segment 1; drop segment 2 and its fast retransmit (the
     * duplicate ACKs for segments 3+ would otherwise repair it at once);
     * deliver the rest, which the receiver buffers and SACKs. */
    while (sim.head != NULL && guard++ < 10000) {
        queued_frame *frame = sim.head;
        if (frame->source == &a) {
            uint32_t fseq = frame_u32(frame, 4);
            a_seen++;
            if (a_seen == 1)
                first_seg = frame->length - 40 - frame_tcp_hdrlen(frame);
            if (a_seen == 2)
                seg2_seq = fseq;
            if (fseq == seg2_seq && seg2_seq != 0) {
                dropped++;
                deliver_head(&sim, now, 1);
                continue;
            }
        }
        deliver_head(&sim, now, 0);
        if (a_seen >= 3 && !saw_sack) {
            queued_frame *f;
            for (f = sim.head; f != NULL; f = f->next) {
                if (f->source == &b &&
                    frame_options_has_kind(f, 5, NULL)) {
                    saw_sack = 1;
                    break;
                }
            }
        }
    }
    CHECK(dropped >= 2, "segment 2 and its fast retransmit dropped");
    CHECK(saw_sack, "receiver emitted SACK blocks for OOO data");
    CHECK(ygg_tcp_read(server, buf, sizeof buf, &n, now) == YGG_TCP_STACK_OK,
          "ooo partial read rc");
    CHECK(n == first_seg, "only the in-order prefix is readable");
    CHECK(memcmp(buf, payload, n) == 0, "prefix bytes correct");
    /* RTO fires: only the hole is retransmitted; stream completes. */
    now += 8000;
    a.now_ms = now;
    CHECK(ygg_tcp_stack_tick(a.stack, now) == YGG_TCP_STACK_OK, "ooo tick");
    sim_pump(&sim, now);
    {
        size_t n2 = 0;
        CHECK(ygg_tcp_read(server, buf + n, sizeof buf - n, &n2, now)
                  == YGG_TCP_STACK_OK, "ooo completion read rc");
        CHECK(n + n2 == sizeof payload, "ooo stream fully repaired");
        if (n + n2 == sizeof payload)
            CHECK(memcmp(buf, payload, sizeof payload) == 0,
                  "ooo stream bytes correct after repair");
    }
    pair_teardown(&sim, &a, &b);
}

static void test_rst_validation_and_challenge(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_a[16], addr_b[16];
    ygg_tcp_conn *client = NULL, *server = NULL;
    uint32_t peer_seq, data_seq;
    uint16_t sport, dport;
    uint64_t now = 9000;

    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x41);
    make_key(key_b, 0x59);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    if (!pair_establish(&sim, &a, &b, key_a, key_b, addr_a, addr_b,
                        &client, &server, now))
        return;
    sport = ygg_tcp_conn_local_port(client);
    dport = ygg_tcp_conn_remote_port(client);

    /* Learn A's RCV.NXT from B's first data segment (seq = B_isn+1). */
    {
        size_t accepted = 0;
        CHECK(ygg_tcp_write(server, "z", 1, &accepted, now)
                  == YGG_TCP_STACK_OK && accepted == 1, "rst probe data queued");
    }
    CHECK(sim.head != NULL && sim.head->source == &b, "rst probe frame");
    peer_seq = frame_u32(sim.head, 4);
    sim_pump(&sim, now); /* A rcv_nxt := peer_seq + 1; A ACK drains */
    CHECK(sim.head == NULL, "rst queue drained");

    /* In-window but inexact RST: challenge ACK, connection survives. */
    inject_segment(&a, &b, addr_b, addr_a, dport, sport, peer_seq + 1 + 5000,
                   peer_seq + 1, YGG_TCP_FLAG_RST | YGG_TCP_FLAG_ACK, 8192,
                   now);
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_ESTABLISHED,
          "inexact RST does not reset (RFC5961)");
    CHECK(queue_has_from(&sim, &a), "challenge ACK emitted for inexact RST");
    sim_pump(&sim, now);

    /* Rate limit 500 ms (gVisor defaultTCPInvalidRateLimit). */
    inject_segment(&a, &b, addr_b, addr_a, dport, sport, peer_seq + 1 + 5000,
                   peer_seq + 1, YGG_TCP_FLAG_RST | YGG_TCP_FLAG_ACK, 8192,
                   now + 100);
    CHECK(!queue_has_from(&sim, &a),
          "challenge ACK rate-limited within 500 ms");
    inject_segment(&a, &b, addr_b, addr_a, dport, sport, peer_seq + 1 + 5000,
                   peer_seq + 1, YGG_TCP_FLAG_RST | YGG_TCP_FLAG_ACK, 8192,
                   now + 500);
    CHECK(queue_has_from(&sim, &a),
          "challenge ACK allowed again at 500 ms");
    sim_pump(&sim, now + 500);

    /* Exact RCV.NXT RST: connection resets. */
    inject_segment(&a, &b, addr_b, addr_a, dport, sport, peer_seq + 1,
                   peer_seq + 1, YGG_TCP_FLAG_RST | YGG_TCP_FLAG_ACK, 8192,
                   now);
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_FAILED,
          "exact-seq RST resets connection");
    pair_teardown(&sim, &a, &b);

    /* Stale ACK (ack > snd_nxt): challenge ACK, connection survives. */
    memset(&sim, 0, sizeof sim);
    if (!pair_establish(&sim, &a, &b, key_a, key_b, addr_a, addr_b,
                        &client, &server, now + 1000))
        return;
    sport = ygg_tcp_conn_local_port(client);
    dport = ygg_tcp_conn_remote_port(client);
    {
        size_t accepted = 0;
        CHECK(ygg_tcp_write(client, "xy", 2, &accepted, now + 1000)
                  == YGG_TCP_STACK_OK && accepted == 2, "staleack data queued");
    }
    data_seq = frame_u32(sim.head, 4); /* snd_nxt after data == data_seq+2 */
    sim_pump(&sim, now + 1000);        /* data + ACK processed, queue empty */
    inject_segment(&a, &b, addr_b, addr_a, dport, sport, data_seq + 2,
                   data_seq + 5000, YGG_TCP_FLAG_ACK, 8192, now + 1000);
    CHECK(ygg_tcp_conn_get_state(client) == YGG_TCP_STATE_ESTABLISHED,
          "stale ACK does not kill connection");
    CHECK(queue_has_from(&sim, &a), "challenge ACK emitted for stale ACK");
    pair_teardown(&sim, &a, &b);
}


/* Batched ACKs: in-order data and read window growth do not emit an
 * ACK per segment/call; one ACK goes out at the next tick. A FIN is
 * still ACKed immediately (nothing left pending afterwards). */
static void test_batched_ack(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_b[16];
    ygg_tcp_listener *listener;
    ygg_tcp_conn *client = NULL, *server = NULL;
    uint8_t payload[8192];
    uint8_t received_buf[8192];
    size_t accepted = 0, got = 0;
    uint64_t now = 100;
    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x54);
    make_key(key_b, 0x71);
    ygg_addr_for_key(key_b, addr_b);
    CHECK(endpoints_pair(&a, &b, &sim, key_a, key_b), "batched endpoints init");
    if (a.stack == NULL || b.stack == NULL) return;
    listener = ygg_tcp_listen(b.stack, 8080, 4);
    CHECK(listener != NULL, "batched listener");
    if (listener == NULL) return;
    for (size_t i = 0; i < sizeof payload; i++)
        payload[i] = (uint8_t)(i * 17u + 3u);

    CHECK(ygg_tcp_connect(a.stack, addr_b, 8080, 0, now, &client)
          == YGG_TCP_STACK_OK, "batched connect starts");
    sim_pump(&sim, now);
    CHECK(ygg_tcp_accept(listener, &server) == YGG_TCP_STACK_OK,
          "batched accept");
    CHECK(ygg_tcp_write(client, payload, sizeof payload, &accepted, now)
          == YGG_TCP_STACK_OK && accepted == sizeof payload,
          "batched write accepted");
    CHECK(sim.queued >= 3, "multiple data segments in flight");
    sim_pump(&sim, now);
    CHECK(sim.queued == 0,
          "in-order data does not ACK per segment");
    (void)ygg_tcp_stack_tick(b.stack, now + 2);
    CHECK(sim.queued == 1, "one batched ACK at tick");
    sim_pump(&sim, now + 2);
    CHECK(sim.queued == 0, "batched ACK drained cleanly");

    CHECK(ygg_tcp_read(server, received_buf, sizeof received_buf, &got,
                       now + 2) == YGG_TCP_STACK_OK &&
              got == sizeof payload &&
              memcmp(received_buf, payload, sizeof payload) == 0,
          "server reads the batched data");
    CHECK(sim.queued == 0, "read does not ACK per call");
    (void)ygg_tcp_stack_tick(b.stack, now + 4);
    CHECK(sim.queued == 1, "window update rides the batched ACK");
    sim_pump(&sim, now + 4);

    CHECK(ygg_tcp_close(client, now + 4) == YGG_TCP_STACK_OK,
          "batched client close");
    sim_pump(&sim, now + 4);
    CHECK(ygg_tcp_conn_get_state(server) == YGG_TCP_STATE_CLOSE_WAIT,
          "FIN consumed by server");
    (void)ygg_tcp_stack_tick(b.stack, now + 6);
    CHECK(sim.queued == 0,
          "FIN was ACKed immediately, nothing left for the tick");
    CHECK(ygg_tcp_read(server, received_buf, sizeof received_buf, &got,
                       now + 6) == YGG_TCP_STACK_EOF,
          "server reads EOF after FIN");

    ygg_tcp_listener_close(listener);
    ygg_tcp_stack_destroy(a.stack);
    ygg_tcp_stack_destroy(b.stack);
    ygg_netif_destroy(a.netif);
    ygg_netif_destroy(b.netif);
    ygg_keystore_destroy(a.store);
    ygg_keystore_destroy(b.store);
}

static void test_scaled_window_stream(void)
{
    simulator sim;
    endpoint a, b;
    uint8_t key_a[32], key_b[32], addr_a[16], addr_b[16];
    ygg_tcp_conn *client = NULL, *server = NULL;
    const size_t total = 200000;
    uint8_t *want = (uint8_t *)malloc(total);
    uint8_t *got = (uint8_t *)malloc(total);
    size_t sent = 0, received = 0, i;
    uint64_t now = 20000;
    int rounds = 0;

    memset(&sim, 0, sizeof sim);
    make_key(key_a, 0x4d);
    make_key(key_b, 0x67);
    ygg_addr_for_key(key_a, addr_a);
    ygg_addr_for_key(key_b, addr_b);
    CHECK(want != NULL && got != NULL, "scaled stream buffers");
    if (want == NULL || got == NULL)
        return;
    for (i = 0; i < total; i++)
        want[i] = (uint8_t)(i * 7u + 1u);
    if (!pair_establish(&sim, &a, &b, key_a, key_b, addr_a, addr_b,
                        &client, &server, now)) {
        free(want);
        free(got);
        return;
    }
    while (received < total && rounds++ < 20000) {
        size_t accepted = 0, n = 0;
        if (sent < total) {
            size_t chunk = total - sent < 8192 ? total - sent : 8192;
            if (ygg_tcp_write(client, want + sent, chunk, &accepted, now)
                    == YGG_TCP_STACK_OK)
                sent += accepted;
        }
        sim_pump(&sim, now);
        while (ygg_tcp_read(server, got + received, total - received, &n,
                             now) == YGG_TCP_STACK_OK && n != 0)
            received += n;
        now += 10;
        a.now_ms = now;
        b.now_ms = now;
        (void)ygg_tcp_stack_tick(a.stack, now);
        (void)ygg_tcp_stack_tick(b.stack, now);
    }
    CHECK(received == total, "200KB streams over scaled window");
    if (received == total)
        CHECK(memcmp(got, want, total) == 0, "200KB stream bytes correct");
    pair_teardown(&sim, &a, &b);
    free(want);
    free(got);
}


int main(void)
{
    test_handshake_stream_and_close();
    test_timeout_and_api_errors();
    test_simultaneous_open();
    test_many_segments_in_flight();
    test_rto_shrinks_after_clean_handshake();
    test_syn_options_and_scale_stream();
    test_ooo_sack_repair();
    test_rst_validation_and_challenge();
    test_batched_ack();
    test_scaled_window_stream();
    printf("tcp_stack_checks=%d tcp_stack_fails=%d\n", checks, fails);
    return fails != 0;
}

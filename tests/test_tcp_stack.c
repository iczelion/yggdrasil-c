/* End-to-end TCP stack tests over two in-memory ygg_netifs. */
#include "yggdrasil/addr.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/tcp_stack.h"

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
    CHECK(ygg_tcp_conn_local_port(client) >= 49152,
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

    /* Drop the SYN and every retry: 1, 2, 4, 8, 16, then timeout. */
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

int main(void)
{
    test_handshake_stream_and_close();
    test_timeout_and_api_errors();
    printf("tcp_stack_checks=%d tcp_stack_fails=%d\n", checks, fails);
    return fails != 0;
}

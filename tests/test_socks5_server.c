/* End-to-end SOCKS5 TCP relay across two in-memory Yggdrasil netifs. */
#include "yggdrasil/addr.h"
#include "yggstack/event_loop.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/netif.h"
#include "yggstack/socks5.h"
#include "yggstack/socks5_server.h"
#include "yggstack/tcp_stack.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
typedef SOCKET test_socket;
#define TEST_INVALID_SOCKET INVALID_SOCKET
#define test_close_socket closesocket
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int test_socket;
#define TEST_INVALID_SOCKET (-1)
#define test_close_socket close
#endif

typedef struct endpoint endpoint;
typedef struct simulator simulator;
typedef struct queued_frame queued_frame;

struct queued_frame {
    queued_frame *next;
    endpoint *source;
    endpoint *destination;
    uint8_t source_key[32];
    size_t length;
    uint8_t packet[1];
};

struct simulator {
    queued_frame *head;
    queued_frame *tail;
    size_t queued;
    size_t delivery_errors;
};

struct endpoint {
    simulator *sim;
    endpoint *peer;
    unsigned side;
    uint8_t key[32];
    ygg_keystore *store;
    ygg_netif *netif;
    ygg_tcp_stack *stack;
    ygg_socks5_server *gateway;
    uint64_t now_ms;
};

typedef struct echo_service {
    ygg_tcp_listener *listener;
    ygg_tcp_conn *connection;
    size_t echoed;
} echo_service;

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
    queued_frame *frame;
    if (length == 0)
        return -1;
    frame = (queued_frame *)malloc(sizeof *frame + length - 1);
    if (frame == NULL)
        return -1;
    frame->next = NULL;
    frame->source = source;
    frame->destination = source->peer;
    memcpy(frame->source_key, source->key, sizeof frame->source_key);
    frame->length = length;
    memcpy(frame->packet, packet, length);
    if (source->sim->tail != NULL)
        source->sim->tail->next = frame;
    else
        source->sim->head = frame;
    source->sim->tail = frame;
    source->sim->queued++;
    return 0;
}

static int netif_transmit(void *context, const uint8_t peer_key[32],
                          const uint8_t *packet, size_t length)
{
    endpoint *source = (endpoint *)context;
    if (source->peer == NULL ||
        memcmp(source->peer->key, peer_key, 32) != 0)
        return -1;
    return queue_frame(source, packet, length);
}

static int netif_receive(void *context, const ygg_ip6_view *packet,
                         const uint8_t from_key[32])
{
    endpoint *destination = (endpoint *)context;
    (void)from_key;
    if (packet->next_header == YGG_IP6_NH_UDP) {
        ygg_udp_view udp;
        if (ygg_udp_parse(packet->source, packet->destination,
                          packet->payload, packet->payload_length,
                          &udp) != YGG_IP6_OK)
            return -1;
        if (destination->gateway != NULL) {
            ygg_socks5_server_udp_input(destination->gateway, packet);
            return 0;
        }
        if (udp.destination_port == 19090u) {
            uint8_t segment[1200];
            uint8_t response[1240];
            size_t segment_length = 0;
            size_t response_length = 0;
            if (ygg_udp_build(segment, sizeof segment, &segment_length,
                              packet->destination, packet->source,
                              udp.destination_port, udp.source_port,
                              udp.payload, udp.payload_length) != YGG_IP6_OK ||
                ygg_ip6_build(response, sizeof response, &response_length,
                              packet->destination, packet->source, 0, 0,
                              YGG_IP6_NH_UDP, YGG_IP6_DEFAULT_HOP_LIMIT,
                              segment, segment_length) != YGG_IP6_OK)
                return -1;
            return ygg_netif_send(destination->netif, response,
                                  response_length) == YGG_NETIF_OK ? 0 : -1;
        }
        return 0;
    }
    return ygg_tcp_stack_input(destination->stack, packet,
                               destination->now_ms) == YGG_TCP_STACK_OK ? 0 : -1;
}

static int tcp_emit(void *context, const uint8_t *packet, size_t length)
{
    endpoint *node = (endpoint *)context;
    return ygg_netif_send(node->netif, packet, length) == YGG_NETIF_OK ? 0 : -1;
}

static int endpoint_init(endpoint *node, simulator *sim, unsigned side,
                         const uint8_t key[32], const uint8_t peer_key[32])
{
    memset(node, 0, sizeof *node);
    node->sim = sim;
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
    return node->stack != NULL;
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
    while (sim->head != NULL && guard++ < 10000u) {
        queued_frame *frame = sim->head;
        sim->head = frame->next;
        if (sim->head == NULL)
            sim->tail = NULL;
        sim->queued--;
        if (frame->destination == NULL) {
            sim->delivery_errors++;
        } else {
            frame->destination->now_ms = now_ms;
            if (ygg_netif_input(frame->destination->netif, frame->source_key,
                                frame->packet, frame->length) != YGG_NETIF_OK)
                sim->delivery_errors++;
        }
        free(frame);
    }
    if (sim->head != NULL) {
        sim->delivery_errors++;
    }
}

static void echo_service_step(echo_service *echo, endpoint *node,
                              uint64_t now_ms)
{
    if (echo->connection == NULL) {
        ygg_tcp_conn *accepted = NULL;
        ygg_tcp_stack_result result = ygg_tcp_accept(echo->listener, &accepted);
        if (result == YGG_TCP_STACK_OK)
            echo->connection = accepted;
    }
    if (echo->connection != NULL) {
        uint8_t buffer[128];
        size_t received = 0;
        ygg_tcp_stack_result result = ygg_tcp_read(
            echo->connection, buffer, sizeof buffer, &received, now_ms);
        if (result == YGG_TCP_STACK_OK && received != 0) {
            size_t accepted = 0;
            result = ygg_tcp_write(echo->connection, buffer, received,
                                   &accepted, now_ms);
            if (result == YGG_TCP_STACK_OK)
                echo->echoed += accepted;
        }
        if (ygg_tcp_conn_get_state(echo->connection) == YGG_TCP_STATE_FAILED ||
            ygg_tcp_conn_get_state(echo->connection) == YGG_TCP_STATE_CLOSED) {
            (void)ygg_tcp_conn_release(echo->connection);
            echo->connection = NULL;
        }
    }
    (void)node;
}

static int socket_set_nonblocking(test_socket socket)
{
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
    int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static test_socket connect_loopback(uint16_t port)
{
    test_socket client_socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in address;
    if (client_socket == TEST_INVALID_SOCKET)
        return TEST_INVALID_SOCKET;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if (connect(client_socket, (struct sockaddr *)&address, sizeof address) != 0 ||
        !socket_set_nonblocking(client_socket)) {
        test_close_socket(client_socket);
        return TEST_INVALID_SOCKET;
    }
    return client_socket;
}

static int client_send(test_socket socket, const uint8_t *data, size_t length)
{
#ifdef _WIN32
    int result = send(socket, (const char *)data, (int)length, 0);
    if (result == SOCKET_ERROR)
        return 0;
    return (size_t)result == length;
#else
    ssize_t result = send(socket, data, length, MSG_NOSIGNAL);
    return result >= 0 && (size_t)result == length;
#endif
}

static size_t client_receive(test_socket socket, uint8_t *buffer,
                             size_t capacity)
{
#ifdef _WIN32
    int result = recv(socket, (char *)buffer, (int)capacity, 0);
    if (result == SOCKET_ERROR) {
        int error = WSAGetLastError();
        return error == WSAEWOULDBLOCK || error == WSAEINTR ? 0 : (size_t)-1;
    }
    return (size_t)result;
#else
    ssize_t result = recv(socket, buffer, capacity, 0);
    if (result < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
            ? 0 : (size_t)-1;
    return (size_t)result;
#endif
}

static int client_sendto(test_socket socket, const uint8_t *data,
                         size_t length, const struct sockaddr_in *address)
{
#ifdef _WIN32
    int result = sendto(socket, (const char *)data, (int)length, 0,
                        (const struct sockaddr *)address,
                        (int)sizeof *address);
    return result != SOCKET_ERROR && (size_t)result == length;
#else
    ssize_t result = sendto(socket, data, length, 0,
                            (const struct sockaddr *)address,
                            (socklen_t)sizeof *address);
    return result >= 0 && (size_t)result == length;
#endif
}

static size_t client_recvfrom(test_socket socket, uint8_t *buffer,
                              size_t capacity)
{
#ifdef _WIN32
    int result = recvfrom(socket, (char *)buffer, (int)capacity, 0, NULL, NULL);
    if (result == SOCKET_ERROR) {
        int error = WSAGetLastError();
        return error == WSAEWOULDBLOCK || error == WSAEINTR ? 0 : (size_t)-1;
    }
    return (size_t)result;
#else
    ssize_t result = recvfrom(socket, buffer, capacity, 0, NULL, NULL);
    if (result < 0)
        return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR
            ? 0 : (size_t)-1;
    return (size_t)result;
#endif
}

static int run_overlay_turn(ygg_event_loop *loop, simulator *sim,
                            endpoint *remote, uint32_t wait_ms)
{
    ygg_event_loop_result result = ygg_event_loop_run_once(loop, wait_ms);
    uint64_t now_ms = iw_now_ms();
    if (result < 0)
        return 0;
    sim_pump(sim, now_ms);
    (void)ygg_tcp_stack_tick(remote->stack, now_ms);
    sim_pump(sim, now_ms);
    return sim->delivery_errors == 0;
}

static int run_network_turn(ygg_event_loop *loop, simulator *sim,
                            endpoint *remote, echo_service *echo,
                            test_socket client, uint64_t wait_ms,
                            uint8_t *received, size_t capacity,
                            size_t *received_length)
{
    ygg_event_loop_result loop_result = ygg_event_loop_run_once(
        loop, (uint32_t)wait_ms);
    uint64_t now_ms = iw_now_ms();
    size_t amount;
    if (loop_result < 0)
        return 0;
    sim_pump(sim, now_ms);
    (void)ygg_tcp_stack_tick(remote->stack, now_ms);
    echo_service_step(echo, remote, now_ms);
    sim_pump(sim, now_ms);
    if (sim->delivery_errors != 0)
        return 0;
    if (*received_length >= capacity)
        return 1;
    amount = client_receive(client, received + *received_length,
                            capacity - *received_length);
    if (amount == (size_t)-1)
        return 0;
    *received_length += amount;
    return 1;
}

static int wait_for_bytes(ygg_event_loop *loop, simulator *sim,
                          endpoint *remote, echo_service *echo,
                          test_socket client, uint8_t *buffer,
                          size_t capacity, size_t wanted)
{
    unsigned i;
    size_t length = 0;
    for (i = 0; i < 300u && length < wanted; i++) {
        if (!run_network_turn(loop, sim, remote, echo, client, 5,
                              buffer, capacity, &length))
            return 0;
    }
    return length >= wanted;
}

static void exercise_rejection(ygg_event_loop *loop, simulator *sim,
                               endpoint *remote, echo_service *echo,
                               uint16_t socks_port, uint8_t command,
                               uint8_t address_type, uint8_t expected_reply,
                               const char *label)
{
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    test_socket client = connect_loopback(socks_port);
    uint8_t request[22];
    size_t request_length;
    uint8_t response[22];
    size_t response_length = 0;
    memset(response, 0, sizeof response);
    if (client == TEST_INVALID_SOCKET) {
        CHECK(0, "rejection client connects");
        return;
    }
    CHECK(client_send(client, greeting, sizeof greeting),
          "rejection client sends greeting");
    CHECK(wait_for_bytes(loop, sim, remote, echo, client,
                         response, sizeof response, 2),
          "rejection client receives method response");
    if (address_type == YGG_SOCKS5_ATYP_IPV6) {
        request[0] = 5;
        request[1] = command;
        request[2] = 0;
        request[3] = address_type;
        memcpy(request + 4, ygg_tcp_stack_address(remote->stack), 16);
        request[20] = 0;
        request[21] = 80;
        request_length = 22;
    } else {
        request[0] = 5;
        request[1] = command;
        request[2] = 0;
        request[3] = address_type;
        request[4] = 127;
        request[5] = 0;
        request[6] = 0;
        request[7] = 1;
        request[8] = 0;
        request[9] = 80;
        request_length = 10;
    }
    CHECK(client_send(client, request, request_length),
          "rejection client sends request");
    {
        unsigned i;
        int complete = 0;
        /* failure replies are 10-byte ATYP=IPv4 (things-go SendReply(nil)) */
        for (i = 0; i < 300u && !complete; i++) {
            if (!run_network_turn(loop, sim, remote, echo, client, 5,
                                  response, sizeof response,
                                  &response_length))
                break;
            complete = response_length == YGG_SOCKS5_REPLY_IPV4_SIZE;
        }
        CHECK(complete, label);
    }
    CHECK(response[0] == 5 && response[1] == expected_reply &&
          response[3] == YGG_SOCKS5_ATYP_IPV4,
          "SOCKS5 server returns expected request rejection");
    test_close_socket(client);
}

static void exercise_domain_connect(ygg_event_loop *loop, simulator *sim,
                                    endpoint *remote, echo_service *echo,
                                    uint16_t socks_port)
{
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    static const char hostname[] = "localhost";
    test_socket client = connect_loopback(socks_port);
    uint8_t request[4 + 1 + sizeof hostname - 1 + 2];
    uint8_t response[22];
    size_t response_length = 0;
    unsigned i;
    if (client == TEST_INVALID_SOCKET) {
        CHECK(0, "domain request client connects");
        return;
    }
    CHECK(client_send(client, greeting, sizeof greeting),
          "domain client sends SOCKS greeting");
    CHECK(wait_for_bytes(loop, sim, remote, echo, client,
                         response, sizeof response, 2),
          "domain client receives no-auth response");
    request[0] = 5;
    request[1] = YGG_SOCKS5_CMD_CONNECT;
    request[2] = 0;
    request[3] = YGG_SOCKS5_ATYP_DOMAIN;
    request[4] = (uint8_t)(sizeof hostname - 1);
    memcpy(request + 5, hostname, sizeof hostname - 1);
    request[5 + sizeof hostname - 1] = 0;
    request[6 + sizeof hostname - 1] = 80;
    CHECK(client_send(client, request, sizeof request),
          "client sends domain-name CONNECT request");
    for (i = 0; i < 300u && response_length < YGG_SOCKS5_REPLY_IPV4_SIZE;
         i++) {
        if (!run_network_turn(loop, sim, remote, echo, client, 5,
                              response, sizeof response, &response_length))
            break;
    }
    /* localhost resolves via host fallback to a non-Yggdrasil address.
     * Like Go (whose dial to ::1 pends ~127 s in SYN_SENT before REP
     * host-unreachable), no reply arrives promptly; the connect is
     * pending rather than instantly rejected. */
    CHECK(response_length == 0,
          "domain CONNECT to non-ygg localhost pends like Go");
    test_close_socket(client);
}

static void test_socks5_connect_relay(void)
{
    simulator sim;
    endpoint local, remote;
    uint8_t key_local[32], key_remote[32], local_address[16];
    ygg_tcp_listener *echo_listener = NULL;
    echo_service echo;
    ygg_event_loop *loop = NULL;
    ygg_socks5_server *server = NULL;
    ygg_socks5_server_result server_result;
    int os_error = 0;
    test_socket client = TEST_INVALID_SOCKET;
    uint8_t reply[64];
    uint8_t request[22];
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    static const uint8_t application_data[] = {'h', 'e', 'l', 'l', 'o'};

    memset(&sim, 0, sizeof sim);
    memset(reply, 0, sizeof reply);
    memset(&local, 0, sizeof local);
    memset(&remote, 0, sizeof remote);
    memset(&echo, 0, sizeof echo);
    make_key(key_local, 0x19);
    make_key(key_remote, 0x73);
    CHECK(iw_tcp_init() == 0, "host sockets initialize");
    CHECK(endpoint_init(&local, &sim, 0, key_local, key_remote),
          "local virtual endpoint initialized");
    CHECK(endpoint_init(&remote, &sim, 1, key_remote, key_local),
          "remote virtual endpoint initialized");
    if (local.stack == NULL || remote.stack == NULL)
        goto cleanup;
    local.peer = &remote;
    remote.peer = &local;
    ygg_addr_for_key(key_local, local_address);
    echo_listener = ygg_tcp_listen(remote.stack, 18080, 4);
    CHECK(echo_listener != NULL, "remote echo TCP listener created");
    if (echo_listener == NULL)
        goto cleanup;
    echo.listener = echo_listener;

    loop = ygg_event_loop_create();
    CHECK(loop != NULL, "gateway event loop created");
    if (loop == NULL)
        goto cleanup;
    server_result = ygg_socks5_server_create(
        loop, local.stack, local.netif, AF_INET, 0x7f000001u, NULL, 0, &server, &os_error);
    CHECK(server_result == YGG_SOCKS5_SERVER_OK && server != NULL &&
          ygg_socks5_server_port(server) != 0,
          "loopback SOCKS5 server bound to ephemeral port");
    if (server == NULL)
        goto cleanup;
    local.gateway = server;
    client = connect_loopback(ygg_socks5_server_port(server));
    CHECK(client != TEST_INVALID_SOCKET, "host SOCKS client connects");
    if (client == TEST_INVALID_SOCKET)
        goto cleanup;

    CHECK(client_send(client, greeting, sizeof greeting),
          "client sends no-auth greeting");
    CHECK(wait_for_bytes(loop, &sim, &remote, &echo, client,
                         reply, sizeof reply, 2),
          "server returns SOCKS5 method selection");
    CHECK(reply[0] == 5 && reply[1] == YGG_SOCKS5_METHOD_NO_AUTH,
          "server selects no-auth method");

    request[0] = 5;
    request[1] = YGG_SOCKS5_CMD_CONNECT;
    request[2] = 0;
    request[3] = YGG_SOCKS5_ATYP_IPV6;
    memcpy(request + 4, ygg_tcp_stack_address(remote.stack), 16);
    request[20] = (uint8_t)(18080u >> 8);
    request[21] = (uint8_t)18080u;
    CHECK(client_send(client, request, sizeof request),
          "client sends IPv6 CONNECT request");

    /* Keep the response accumulator separate from the greeting response. */
    {
        uint8_t connect_reply[22];
        size_t connect_reply_length = 0;
        unsigned i;
        for (i = 0; i < 300u && connect_reply_length < sizeof connect_reply;
             i++) {
            if (!run_network_turn(loop, &sim, &remote, &echo, client, 5,
                                  connect_reply, sizeof connect_reply,
                                  &connect_reply_length))
                break;
        }
        CHECK(connect_reply_length == sizeof connect_reply,
              "virtual TCP connection receives SOCKS success reply");
        if (connect_reply_length == sizeof connect_reply) {
            CHECK(connect_reply[0] == 5 && connect_reply[1] == 0 &&
                  connect_reply[2] == 0 && connect_reply[3] == 4,
                  "success reply uses SOCKS5 IPv6 form");
            CHECK(memcmp(connect_reply + 4, local_address, 16) == 0 &&
                  connect_reply[20] != 0,
                  "success reply returns virtual bind endpoint");
        }
    }

    CHECK(client_send(client, application_data, sizeof application_data),
          "host client sends application data");
    {
        uint8_t echoed[16];
        size_t echoed_length = 0;
        unsigned i;
        for (i = 0; i < 300u && echoed_length < sizeof application_data;
             i++) {
            if (!run_network_turn(loop, &sim, &remote, &echo, client, 5,
                                  echoed, sizeof echoed, &echoed_length))
                break;
        }
        CHECK(echoed_length == sizeof application_data &&
              memcmp(echoed, application_data, sizeof application_data) == 0,
              "host bytes relay through virtual TCP and back");
        CHECK(echo.echoed == sizeof application_data,
              "remote TCP service received the relayed stream");
    }
    exercise_rejection(loop, &sim, &remote, &echo,
                       ygg_socks5_server_port(server),
                       YGG_SOCKS5_CMD_BIND, YGG_SOCKS5_ATYP_IPV6,
                       YGG_SOCKS5_REP_COMMAND_NOT_SUPPORTED,
                       "BIND request receives SOCKS reply");
    exercise_rejection(loop, &sim, &remote, &echo,
                       ygg_socks5_server_port(server),
                       YGG_SOCKS5_CMD_CONNECT, YGG_SOCKS5_ATYP_IPV4,
                       YGG_SOCKS5_REP_HOST_UNREACHABLE,
                       "IPv4 request receives SOCKS reply");
    exercise_domain_connect(loop, &sim, &remote, &echo,
                            ygg_socks5_server_port(server));
    CHECK(ygg_socks5_server_active_sessions(server) >= 1,
          "established SOCKS relay remains active");
    CHECK(sim.delivery_errors == 0, "all overlay IPv6 packets validate");

cleanup:
    if (client != TEST_INVALID_SOCKET)
        test_close_socket(client);
    if (server != NULL)
        ygg_socks5_server_destroy(server);
    if (loop != NULL)
        ygg_event_loop_destroy(loop);
    if (echo_listener != NULL)
        (void)ygg_tcp_listener_close(echo_listener);
    endpoint_destroy(&local);
    endpoint_destroy(&remote);
    while (sim.head != NULL) {
        queued_frame *next = sim.head->next;
        free(sim.head);
        sim.head = next;
    }
    sim.tail = NULL;
}

static void test_socks5_udp_associate(void)
{
    simulator sim;
    endpoint local, remote;
    uint8_t key_local[32], key_remote[32];
    ygg_event_loop *loop = NULL;
    ygg_socks5_server *server = NULL;
    int os_error = 0;
    test_socket control = TEST_INVALID_SOCKET;
    test_socket udp_client = TEST_INVALID_SOCKET;
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    static const uint8_t udp_request[] = {5, YGG_SOCKS5_CMD_UDP_ASSOCIATE,
                                          0, YGG_SOCKS5_ATYP_IPV4,
                                          127, 0, 0, 1, 0, 0};
    static const uint8_t payload[] = {'u', 'd', 'p', '-', 'e', 'c', 'h', 'o'};
    uint8_t method_reply[2];
    uint8_t associate_reply[10];
    uint8_t datagram[64];
    uint8_t response[128];
    struct sockaddr_in relay_address;
    size_t method_length = 0;
    size_t associate_length = 0;
    size_t response_length = 0;
    unsigned i;

    memset(&sim, 0, sizeof sim);
    memset(&local, 0, sizeof local);
    memset(&remote, 0, sizeof remote);
    make_key(key_local, 0x21);
    make_key(key_remote, 0x82);
    CHECK(iw_tcp_init() == 0, "UDP test initializes host sockets");
    CHECK(endpoint_init(&local, &sim, 0, key_local, key_remote),
          "UDP test local endpoint initialized");
    CHECK(endpoint_init(&remote, &sim, 1, key_remote, key_local),
          "UDP test remote endpoint initialized");
    if (local.stack == NULL || remote.stack == NULL)
        goto cleanup;
    local.peer = &remote;
    remote.peer = &local;
    loop = ygg_event_loop_create();
    CHECK(loop != NULL, "UDP test event loop created");
    if (loop == NULL)
        goto cleanup;
    CHECK(ygg_socks5_server_create(loop, local.stack, local.netif,
                                   AF_INET, 0x7f000001u, NULL, 0, &server, &os_error) ==
              YGG_SOCKS5_SERVER_OK && server != NULL,
          "UDP test gateway bound");
    if (server == NULL)
        goto cleanup;
    local.gateway = server;
    control = connect_loopback(ygg_socks5_server_port(server));
    CHECK(control != TEST_INVALID_SOCKET, "UDP control TCP connection opens");
    if (control == TEST_INVALID_SOCKET)
        goto cleanup;
    CHECK(client_send(control, greeting, sizeof greeting),
          "UDP client sends SOCKS greeting");
    for (i = 0; i < 300u && method_length < sizeof method_reply; i++) {
        size_t received;
        if (!run_overlay_turn(loop, &sim, &remote, 5))
            break;
        received = client_receive(control, method_reply + method_length,
                                  sizeof method_reply - method_length);
        if (received == (size_t)-1)
            break;
        method_length += received;
    }
    CHECK(method_length == sizeof method_reply && method_reply[0] == 5 &&
          method_reply[1] == YGG_SOCKS5_METHOD_NO_AUTH,
          "UDP control selects no-auth");
    CHECK(client_send(control, udp_request, sizeof udp_request),
          "client sends UDP ASSOCIATE request");
    for (i = 0; i < 300u && associate_length < sizeof associate_reply; i++) {
        size_t received;
        if (!run_overlay_turn(loop, &sim, &remote, 5))
            break;
        received = client_receive(control, associate_reply + associate_length,
                                  sizeof associate_reply - associate_length);
        if (received == (size_t)-1)
            break;
        associate_length += received;
    }
    CHECK(associate_length == sizeof associate_reply &&
          associate_reply[0] == 5 && associate_reply[1] == 0 &&
          associate_reply[3] == YGG_SOCKS5_ATYP_IPV4,
          "UDP ASSOCIATE returns IPv4 relay endpoint");
    if (associate_length != sizeof associate_reply)
        goto cleanup;

    udp_client = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(udp_client != TEST_INVALID_SOCKET && socket_set_nonblocking(udp_client),
          "UDP client socket opens nonblocking");
    if (udp_client == TEST_INVALID_SOCKET)
        goto cleanup;
    memset(&relay_address, 0, sizeof relay_address);
    relay_address.sin_family = AF_INET;
    memcpy(&relay_address.sin_addr.s_addr, associate_reply + 4, 4);
    relay_address.sin_port = htons((uint16_t)(((uint16_t)associate_reply[8] << 8) |
                                               associate_reply[9]));
    datagram[0] = 0;
    datagram[1] = 0;
    datagram[2] = 0;
    datagram[3] = YGG_SOCKS5_ATYP_IPV6;
    memcpy(datagram + 4, ygg_tcp_stack_address(remote.stack), 16);
    datagram[20] = (uint8_t)(19090u >> 8);
    datagram[21] = (uint8_t)19090u;
    memcpy(datagram + 22, payload, sizeof payload);
    CHECK(client_sendto(udp_client, datagram, 22 + sizeof payload,
                        &relay_address),
          "client sends SOCKS UDP datagram");
    for (i = 0; i < 300u && response_length == 0; i++) {
        size_t received;
        if (!run_overlay_turn(loop, &sim, &remote, 5))
            break;
        received = client_recvfrom(udp_client, response, sizeof response);
        if (received == (size_t)-1)
            break;
        response_length = received;
    }
    CHECK(response_length == 22 + sizeof payload,
          "overlay UDP response returns through relay");
    if (response_length == 22 + sizeof payload) {
        CHECK(response[0] == 0 && response[1] == 0 && response[2] == 0 &&
              response[3] == YGG_SOCKS5_ATYP_IPV6,
              "UDP relay emits a valid SOCKS UDP header");
        CHECK(memcmp(response + 4, ygg_tcp_stack_address(remote.stack), 16) == 0 &&
              response[20] == (uint8_t)(19090u >> 8) &&
              response[21] == (uint8_t)19090u,
              "UDP reply preserves source IPv6 address and port");
        CHECK(memcmp(response + 22, payload, sizeof payload) == 0,
              "UDP reply payload is relayed unchanged");
    }
    CHECK(sim.delivery_errors == 0, "UDP overlay packets validate");

cleanup:
    if (udp_client != TEST_INVALID_SOCKET)
        test_close_socket(udp_client);
    if (control != TEST_INVALID_SOCKET)
        test_close_socket(control);
    if (server != NULL)
        ygg_socks5_server_destroy(server);
    if (loop != NULL)
        ygg_event_loop_destroy(loop);
    endpoint_destroy(&local);
    endpoint_destroy(&remote);
    while (sim.head != NULL) {
        queued_frame *next = sim.head->next;
        free(sim.head);
        sim.head = next;
    }
    sim.tail = NULL;
}


/* things-go debug-log parity (TODO T21): the server logger callback
 * receives the same lines the Go server prints at -loglevel debug. */
static char g_log_capture[16384];

static void capture_log_line(void *context, const char *message)
{
    size_t used;
    (void)context;
    used = strlen(g_log_capture);
    (void)snprintf(g_log_capture + used, sizeof g_log_capture - used,
                   "%s\n", message);
}

static int pump_until_logged(ygg_event_loop *loop, simulator *sim,
                             endpoint *remote, const char *needle,
                             unsigned turns)
{
    unsigned i;
    for (i = 0; i < turns; i++) {
        if (strstr(g_log_capture, needle) != NULL)
            return 1;
        if (!run_overlay_turn(loop, sim, remote, 2))
            break;
    }
    return strstr(g_log_capture, needle) != NULL;
}

static void test_socks5_debug_log(void)
{
    static const uint8_t greeting[] = {5, 1, YGG_SOCKS5_METHOD_NO_AUTH};
    static const uint8_t auth_only[] = {5, 1, 2};
    static const uint8_t bad_command[] = {5, 9, 0, 1, 127, 0, 0, 1, 0, 80};
    static const uint8_t associate[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
    simulator sim;
    endpoint local, remote;
    uint8_t key_local[32], key_remote[32];
    ygg_event_loop *loop = NULL;
    ygg_socks5_server *server = NULL;
    ygg_socks5_server_result server_result;
    int os_error = 0;
    test_socket client = TEST_INVALID_SOCKET;
    uint8_t reply[64];

    memset(&sim, 0, sizeof sim);
    memset(&local, 0, sizeof local);
    memset(&remote, 0, sizeof remote);
    memset(reply, 0, sizeof reply);
    g_log_capture[0] = '\0';
    make_key(key_local, 0x19);
    make_key(key_remote, 0x73);
    CHECK(iw_tcp_init() == 0, "log-test host sockets initialize");
    CHECK(endpoint_init(&local, &sim, 0, key_local, key_remote),
          "log-test local endpoint initialized");
    CHECK(endpoint_init(&remote, &sim, 1, key_remote, key_local),
          "log-test remote endpoint initialized");
    if (local.stack == NULL || remote.stack == NULL)
        goto cleanup;
    local.peer = &remote;
    remote.peer = &local;
    loop = ygg_event_loop_create();
    CHECK(loop != NULL, "log-test event loop created");
    if (loop == NULL)
        goto cleanup;
    server_result = ygg_socks5_server_create(
        loop, local.stack, local.netif, AF_INET, 0x7f000001u, NULL, 0,
        &server, &os_error);
    CHECK(server_result == YGG_SOCKS5_SERVER_OK && server != NULL,
          "log-test SOCKS server created");
    if (server == NULL)
        goto cleanup;
    ygg_socks5_server_set_logger(server, capture_log_line, NULL);
    local.gateway = server;

    /* Zero-byte greeting then close. */
    client = connect_loopback(ygg_socks5_server_port(server));
    CHECK(client != TEST_INVALID_SOCKET, "log-test EOF client connects");
    if (client != TEST_INVALID_SOCKET) {
        test_close_socket(client);
        client = TEST_INVALID_SOCKET;
    }
    CHECK(pump_until_logged(loop, &sim, &remote, "server: EOF\n", 300),
          "zero-byte greeting logs server EOF");

    /* No acceptable authentication method. */
    g_log_capture[0] = '\0';
    client = connect_loopback(ygg_socks5_server_port(server));
    CHECK(client != TEST_INVALID_SOCKET, "log-test auth client connects");
    if (client != TEST_INVALID_SOCKET) {
        CHECK(client_send(client, auth_only, sizeof auth_only),
              "log-test auth greeting sent");
        CHECK(pump_until_logged(loop, &sim, &remote,
                                "server: failed to authenticate: no "
                                "supported authentication mechanism\n",
                                300),
              "auth failure is logged");
        test_close_socket(client);
        client = TEST_INVALID_SOCKET;
    }

    /* Unknown command after a valid greeting. */
    g_log_capture[0] = '\0';
    client = connect_loopback(ygg_socks5_server_port(server));
    CHECK(client != TEST_INVALID_SOCKET, "log-test cmd client connects");
    if (client != TEST_INVALID_SOCKET) {
        CHECK(client_send(client, greeting, sizeof greeting),
              "log-test cmd greeting sent");
        CHECK(pump_until_logged(loop, &sim, &remote,
                                "unrecognized", 5) == 0,
              "no log before request arrives");
        CHECK(client_send(client, bad_command, sizeof bad_command),
              "log-test bad command sent");
        CHECK(pump_until_logged(loop, &sim, &remote,
                                "server: unrecognized command[9]\n", 300),
              "bad command is logged");
        test_close_socket(client);
        client = TEST_INVALID_SOCKET;
    }

    /* Successful UDP ASSOCIATE logs the requested destination. */
    g_log_capture[0] = '\0';
    client = connect_loopback(ygg_socks5_server_port(server));
    CHECK(client != TEST_INVALID_SOCKET, "log-test assoc client connects");
    if (client != TEST_INVALID_SOCKET) {
        CHECK(client_send(client, greeting, sizeof greeting),
              "log-test assoc greeting sent");
        {
            size_t received = 0;
            unsigned i;
            for (i = 0; i < 300u && received < 2; i++) {
                size_t amount;
                if (!run_overlay_turn(loop, &sim, &remote, 5))
                    break;
                amount = client_receive(client, reply + received,
                                        sizeof reply - received);
                if (amount == (size_t)-1)
                    break;
                received += amount;
            }
            CHECK(received >= 2 && reply[0] == 5 && reply[1] == 0,
                  "log-test assoc greeting answered");
        }
        CHECK(client_send(client, associate, sizeof associate),
              "log-test associate request sent");
        CHECK(pump_until_logged(
                  loop, &sim, &remote,
                  "client want to used addr 0.0.0.0:0, listen addr: "
                  "127.0.0.1:",
                  300),
              "associate success is logged");
        test_close_socket(client);
        client = TEST_INVALID_SOCKET;
    }

cleanup:
    if (client != TEST_INVALID_SOCKET)
        test_close_socket(client);
    if (server != NULL)
        ygg_socks5_server_destroy(server);
    if (loop != NULL)
        ygg_event_loop_destroy(loop);
    endpoint_destroy(&local);
    endpoint_destroy(&remote);
    while (sim.head != NULL) {
        queued_frame *next = sim.head->next;
        free(sim.head);
        sim.head = next;
    }
    sim.tail = NULL;
}

int main(void)
{
    test_socks5_connect_relay();
    test_socks5_udp_associate();
    test_socks5_debug_log();
    printf("socks5_server_checks=%d socks5_server_fails=%d\n", checks, fails);
    return fails != 0;
}

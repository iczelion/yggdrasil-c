/*
 * Minimal C runtime for the SOCKS5 gateway.
 *
 * This milestone uses explicit peer identities on raw TCP endpoints:
 * tcp://host:port#<64-hex-public-key>. It is intentionally not the Yggdrasil
 * 0.5.x authenticated transport (Milestone 4); see README for the limitation.
 */
#include "yggdrasil/addr.h"
#include "yggdrasil/config.h"
#include "yggdrasil/event_loop.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/socks5_server.h"
#include "yggdrasil/tcp_stack.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_types.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#endif

#define RUNTIME_MAX_WORKERS 128u
#define RUNTIME_PACKET_CAPACITY (YGG_IP6_HEADER_SIZE + YGG_IP6_MAX_PAYLOAD)
#define RUNTIME_MAX_ENDPOINTS 128u

typedef struct runtime runtime;

typedef struct peer_endpoint {
    uint32_t ipv4_host_order;
    uint16_t port;
    iw_pubkey key;
} peer_endpoint;

typedef struct runtime_listener {
    runtime *owner;
    uint32_t ipv4_host_order;
    uint16_t port;
    iw_pubkey expected_peer;
    iw_tcp_listener *socket;
} runtime_listener;

typedef enum worker_kind {
    WORKER_PEER = 1,
    WORKER_LISTENER = 2,
    WORKER_DIAL = 3
} worker_kind;

typedef struct worker_record {
    iw_thread *thread;
    worker_kind kind;
} worker_record;

typedef struct peer_worker_context {
    runtime *owner;
    iw_conn *connection;
    iw_pubkey peer_key;
} peer_worker_context;

typedef struct dial_worker_context {
    runtime *owner;
    peer_endpoint endpoint;
} dial_worker_context;

struct runtime {
    ygg_config config;
    iw_packetconn *packetconn;
    ygg_keystore *keystore;
    ygg_netif *netif;
    ygg_tcp_stack *tcp_stack;
    ygg_event_loop *event_loop;
    ygg_socks5_server *socks5;
    peer_endpoint *peers;
    size_t peer_count;
    runtime_listener *listeners;
    size_t listener_count;
    worker_record workers[RUNTIME_MAX_WORKERS];
    size_t worker_count;
    iw_mutex *worker_lock;
};

static volatile sig_atomic_t stop_requested;

static void request_stop(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static int parse_public_key(const char *hex, iw_pubkey *key)
{
    size_t i;
    if (hex == NULL || key == NULL || strlen(hex) != IW_PUBKEY_SIZE * 2u)
        return 0;
    for (i = 0; i < IW_PUBKEY_SIZE; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return 0;
        key->b[i] = (uint8_t)((hi << 4) | lo);
    }
    return iw_pubkey_valid(key->b);
}

static int parse_port(const char *text, int allow_zero, uint16_t *port_out)
{
    char *end = NULL;
    unsigned long value;
    if (text == NULL || *text == '\0' || port_out == NULL)
        return 0;
    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value > 65535u ||
        (!allow_zero && value == 0))
        return 0;
    *port_out = (uint16_t)value;
    return 1;
}

static int resolve_ipv4(const char *host, uint32_t *host_order_out)
{
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *item;
    int result;
    if (host == NULL || host_order_out == NULL || *host == '\0')
        return 0;
    if (strcmp(host, "*") == 0 || strcmp(host, "0.0.0.0") == 0) {
        *host_order_out = 0;
        return 1;
    }
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    result = getaddrinfo(host, NULL, &hints, &results);
    if (result != 0)
        return 0;
    for (item = results; item != NULL; item = item->ai_next) {
        if (item->ai_family == AF_INET && item->ai_addr != NULL) {
            const struct sockaddr_in *address =
                (const struct sockaddr_in *)item->ai_addr;
            *host_order_out = ntohl(address->sin_addr.s_addr);
            freeaddrinfo(results);
            return 1;
        }
    }
    freeaddrinfo(results);
    return 0;
}

static int parse_host_port(const char *text, int allow_zero,
                           uint32_t *ipv4_out, uint16_t *port_out)
{
    const char *colon;
    char host[256];
    size_t host_length;
    if (text == NULL)
        return 0;
    colon = strrchr(text, ':');
    if (colon == NULL || colon == text || colon[1] == '\0')
        return 0;
    host_length = (size_t)(colon - text);
    if (host_length >= sizeof host)
        return 0;
    memcpy(host, text, host_length);
    host[host_length] = '\0';
    return parse_port(colon + 1, allow_zero, port_out) &&
           resolve_ipv4(host, ipv4_out);
}

/* Parse the milestone's explicit identity URI:
 * tcp://host:port#<64 lower/upper-case hex chars>. */
static int parse_peer_uri(const char *text, int allow_zero,
                          peer_endpoint *endpoint_out)
{
    static const char prefix[] = "tcp://";
    const char *identity;
    char host_port[320];
    size_t address_length;
    if (text == NULL || endpoint_out == NULL ||
        strncmp(text, prefix, sizeof prefix - 1) != 0)
        return 0;
    identity = strchr(text + sizeof prefix - 1, '#');
    if (identity == NULL || strchr(identity + 1, '#') != NULL ||
        !parse_public_key(identity + 1, &endpoint_out->key))
        return 0;
    address_length = (size_t)(identity - (text + sizeof prefix - 1));
    if (address_length == 0 || address_length >= sizeof host_port)
        return 0;
    memcpy(host_port, text + sizeof prefix - 1, address_length);
    host_port[address_length] = '\0';
    return parse_host_port(host_port, allow_zero,
                           &endpoint_out->ipv4_host_order,
                           &endpoint_out->port);
}

static void print_usage(FILE *stream, const char *program)
{
    fprintf(stream,
        "Usage: %s [--config FILE] [--socks5-bind IPv4:PORT]\n"
        "       %s --help\n\n"
        "Run the C SOCKS5 gateway. Default bind: 127.0.0.1:1080.\n"
        "Static Peers and Listen entries must use the milestone endpoint form:\n"
        "  tcp://HOST:PORT#<64-hex-remote-public-key>\n"
        "The explicit key suffix is a C-runtime development extension; it is\n"
        "not the Yggdrasil 0.5.x TLS/transport handshake.\n",
        program, program);
}

static int route_packet(void *context, const uint8_t destination[16],
                        uint8_t peer_key_out[32])
{
    runtime *owner = (runtime *)context;
    return ygg_keystore_route(owner->keystore, destination, peer_key_out);
}

static int transmit_packet(void *context, const uint8_t peer_key[32],
                           const uint8_t *packet, size_t length)
{
    runtime *owner = (runtime *)context;
    iw_pubkey destination;
    int result;
    memcpy(destination.b, peer_key, sizeof destination.b);
    result = iw_packetconn_write_to(owner->packetconn, packet, length,
                                    &destination);
    return result == 0 ? 0 : -1;
}

static int tcp_emit(void *context, const uint8_t *packet, size_t length)
{
    runtime *owner = (runtime *)context;
    return ygg_netif_send(owner->netif, packet, length) == YGG_NETIF_OK ? 0 : -1;
}

static int receive_packet(void *context, const ygg_ip6_view *packet,
                          const uint8_t from_key[32])
{
    runtime *owner = (runtime *)context;
    (void)from_key; /* ygg_netif_input has already authenticated source mapping. */
    if (packet->next_header == YGG_IP6_NH_TCP) {
        return ygg_tcp_stack_input(owner->tcp_stack, packet, iw_now_ms()) ==
                       YGG_TCP_STACK_OK ? 0 : -1;
    }
    if (packet->next_header == YGG_IP6_NH_UDP) {
        ygg_socks5_server_udp_input(owner->socks5, packet);
        return 0;
    }
    return -1;
}

static void close_connection(iw_conn *connection)
{
    if (connection == NULL)
        return;
    connection->ops->close(connection);
    connection->ops->destroy(connection);
}

static int start_worker(runtime *owner, void *(*function)(void *),
                        void *argument, worker_kind kind)
{
    iw_thread *thread;
    iw_mutex_lock(owner->worker_lock);
    if (owner->worker_count >= RUNTIME_MAX_WORKERS) {
        iw_mutex_unlock(owner->worker_lock);
        return 0;
    }
    thread = iw_thread_create(function, argument);
    if (thread == NULL) {
        iw_mutex_unlock(owner->worker_lock);
        return 0;
    }
    owner->workers[owner->worker_count].thread = thread;
    owner->workers[owner->worker_count].kind = kind;
    owner->worker_count++;
    iw_mutex_unlock(owner->worker_lock);
    return 1;
}

static void *peer_worker(void *argument)
{
    peer_worker_context *context = (peer_worker_context *)argument;
    runtime *owner = context->owner;
    iw_conn *connection = context->connection;
    iw_pubkey peer_key = context->peer_key;
    free(context);
    (void)iw_packetconn_handle_conn(owner->packetconn, &peer_key,
                                    connection, 0);
    return NULL;
}

static int start_peer_connection(runtime *owner, iw_conn *connection,
                                 const iw_pubkey *peer_key)
{
    peer_worker_context *context;
    if (connection == NULL || peer_key == NULL || stop_requested)
        return 0;
    context = (peer_worker_context *)calloc(1, sizeof *context);
    if (context == NULL)
        return 0;
    context->owner = owner;
    context->connection = connection;
    context->peer_key = *peer_key;
    if (!start_worker(owner, peer_worker, context, WORKER_PEER)) {
        free(context);
        return 0;
    }
    return 1;
}

static void *dial_peer_worker(void *argument)
{
    dial_worker_context *context = (dial_worker_context *)argument;
    runtime *owner = context->owner;
    peer_endpoint endpoint = context->endpoint;
    iw_conn *connection = NULL;
    free(context);
    if (iw_tcp_connect(endpoint.ipv4_host_order, endpoint.port,
                       &connection) != 0) {
        fprintf(stderr, "peer connect failed: %u.%u.%u.%u:%u\n",
                (unsigned)((endpoint.ipv4_host_order >> 24) & 255u),
                (unsigned)((endpoint.ipv4_host_order >> 16) & 255u),
                (unsigned)((endpoint.ipv4_host_order >> 8) & 255u),
                (unsigned)(endpoint.ipv4_host_order & 255u),
                (unsigned)endpoint.port);
        return NULL;
    }
    if (stop_requested) {
        close_connection(connection);
        return NULL;
    }
    if (!start_peer_connection(owner, connection, &endpoint.key))
        close_connection(connection);
    return NULL;
}

static void *listener_worker(void *argument)
{
    runtime_listener *listener = (runtime_listener *)argument;
    runtime *owner = listener->owner;
    while (!stop_requested) {
        iw_conn *connection = NULL;
        if (iw_tcp_accept(listener->socket, &connection) != 0) {
            if (stop_requested)
                break;
            iw_sleep_ms(50);
            continue;
        }
        if (stop_requested) {
            close_connection(connection);
            break;
        }
        if (!start_peer_connection(owner, connection,
                                   &listener->expected_peer)) {
            close_connection(connection);
            fprintf(stderr, "could not start inbound peer worker\n");
        }
    }
    return NULL;
}

static void join_workers(runtime *owner, worker_kind kind)
{
    size_t i;
    for (i = 0; i < owner->worker_count; i++) {
        iw_thread *thread = NULL;
        if (owner->workers[i].kind != kind || owner->workers[i].thread == NULL)
            continue;
        thread = owner->workers[i].thread;
        owner->workers[i].thread = NULL;
        (void)iw_thread_join(thread);
    }
}

static void wake_listeners(runtime *owner)
{
    size_t i;
    for (i = 0; i < owner->listener_count; i++) {
        runtime_listener *listener = &owner->listeners[i];
        uint32_t address = listener->ipv4_host_order;
        iw_conn *connection = NULL;
        if (listener->socket == NULL || listener->port == 0)
            continue;
        if (address == 0)
            address = 0x7f000001u;
        if (iw_tcp_connect(address, listener->port, &connection) == 0)
            close_connection(connection);
    }
}

static int parse_command_line(int argc, char **argv,
                              const char **config_path,
                              uint32_t *bind_ipv4, uint16_t *bind_port)
{
    int i;
    *config_path = NULL;
    *bind_ipv4 = 0x7f000001u;
    *bind_port = 1080u;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(stdout, argv[0]);
            return 2;
        }
        if ((strcmp(argv[i], "--config") == 0 ||
             strcmp(argv[i], "-c") == 0) && i + 1 < argc) {
            *config_path = argv[++i];
            continue;
        }
        if (strcmp(argv[i], "--socks5-bind") == 0 && i + 1 < argc) {
            if (!parse_host_port(argv[++i], 1, bind_ipv4, bind_port)) {
                fprintf(stderr, "invalid --socks5-bind value\n");
                return 0;
            }
            continue;
        }
        fprintf(stderr, "unknown or incomplete option: %s\n", argv[i]);
        print_usage(stderr, argv[0]);
        return 0;
    }
    return 1;
}

static void cleanup_runtime(runtime *owner)
{
    size_t i;
    stop_requested = 1;
    if (owner->socks5 != NULL) {
        ygg_socks5_server_destroy(owner->socks5);
        owner->socks5 = NULL;
    }
    if (owner->event_loop != NULL) {
        ygg_event_loop_destroy(owner->event_loop);
        owner->event_loop = NULL;
    }

    /* Wake blocking accept calls, join acceptors, then release listeners. */
    wake_listeners(owner);
    join_workers(owner, WORKER_LISTENER);
    for (i = 0; i < owner->listener_count; i++) {
        if (owner->listeners[i].socket != NULL) {
            iw_tcp_listener_close(owner->listeners[i].socket);
            owner->listeners[i].socket = NULL;
        }
    }

    /* Dialers can still finish connecting after the stop request; wait for
     * them before closing PacketConn so no peer worker can be added afterward. */
    join_workers(owner, WORKER_DIAL);
    if (owner->packetconn != NULL)
        (void)iw_packetconn_close(owner->packetconn);
    join_workers(owner, WORKER_PEER);
    if (owner->packetconn != NULL) {
        iw_packetconn_free(owner->packetconn);
        owner->packetconn = NULL;
    }
    if (owner->tcp_stack != NULL) {
        ygg_tcp_stack_destroy(owner->tcp_stack);
        owner->tcp_stack = NULL;
    }
    if (owner->netif != NULL) {
        ygg_netif_destroy(owner->netif);
        owner->netif = NULL;
    }
    if (owner->keystore != NULL) {
        ygg_keystore_destroy(owner->keystore);
        owner->keystore = NULL;
    }
    if (owner->worker_lock != NULL) {
        iw_mutex_destroy(owner->worker_lock);
        owner->worker_lock = NULL;
    }
    free(owner->listeners);
    owner->listeners = NULL;
    free(owner->peers);
    owner->peers = NULL;
    ygg_config_free(&owner->config);
}

int main(int argc, char **argv)
{
    runtime owner;
    const char *config_path;
    uint32_t socks_bind_ipv4;
    uint16_t socks_bind_port;
    uint8_t local_address[16];
    char address_text[46];
    char public_key_hex[65];
    iw_addr public_key_address;
    ygg_config_error config_error;
    uint64_t packet_mtu;
    uint32_t interface_mtu;
    size_t i;
    int arg_result;
    int exit_code = 1;

    memset(&owner, 0, sizeof owner);
    ygg_config_init(&owner.config);
    if (iw_tcp_init() != 0) {
        fprintf(stderr, "could not initialize host TCP sockets\n");
        goto cleanup;
    }
    arg_result = parse_command_line(argc, argv, &config_path,
                                    &socks_bind_ipv4, &socks_bind_port);
    if (arg_result == 2)
        return 0;
    if (!arg_result)
        return 2;
    if (config_path != NULL) {
        if (!ygg_config_load_file(config_path, &owner.config, &config_error)) {
            fprintf(stderr, "config error %s: %s\n",
                    config_error.field, config_error.message);
            goto cleanup;
        }
    } else if (!ygg_config_init_defaults(&owner.config, &config_error)) {
        fprintf(stderr, "config defaults failed: %s\n", config_error.message);
        goto cleanup;
    }
    if (!owner.config.has_private_key) {
        fprintf(stderr, "configuration has no Ed25519 private key\n");
        goto cleanup;
    }
    if (owner.config.peers.count > RUNTIME_MAX_ENDPOINTS ||
        owner.config.listen.count > RUNTIME_MAX_ENDPOINTS) {
        fprintf(stderr, "too many peer/listen endpoints (limit %u each)\n",
                (unsigned)RUNTIME_MAX_ENDPOINTS);
        goto cleanup;
    }
    owner.peer_count = owner.config.peers.count;
    for (i = 0; i < owner.config.interface_peers_count; i++) {
        size_t count = owner.config.interface_peers[i].peers.count;
        if (count > RUNTIME_MAX_ENDPOINTS - owner.peer_count) {
            fprintf(stderr, "too many configured peer endpoints (limit %u)\n",
                    (unsigned)RUNTIME_MAX_ENDPOINTS);
            goto cleanup;
        }
        owner.peer_count += count;
    }
    owner.listener_count = owner.config.listen.count;
    if (owner.peer_count != 0)
        owner.peers = (peer_endpoint *)calloc(owner.peer_count,
                                               sizeof *owner.peers);
    if (owner.listener_count != 0)
        owner.listeners = (runtime_listener *)calloc(owner.listener_count,
                                                      sizeof *owner.listeners);
    if ((owner.peer_count != 0 && owner.peers == NULL) ||
        (owner.listener_count != 0 && owner.listeners == NULL)) {
        fprintf(stderr, "out of memory while preparing peer endpoints\n");
        goto cleanup;
    }
    {
        size_t peer_index = 0;
        for (i = 0; i < owner.config.peers.count; i++) {
            if (!parse_peer_uri(owner.config.peers.items[i], 0,
                                &owner.peers[peer_index])) {
                fprintf(stderr,
                        "unsupported Peers entry: %s\n"
                        "expected tcp://HOST:PORT#<64-hex-remote-public-key>\n",
                        owner.config.peers.items[i]);
                goto cleanup;
            }
            peer_index++;
        }
        for (i = 0; i < owner.config.interface_peers_count; i++) {
            size_t j;
            const ygg_config_string_list *list =
                &owner.config.interface_peers[i].peers;
            for (j = 0; j < list->count; j++) {
                if (!parse_peer_uri(list->items[j], 0,
                                    &owner.peers[peer_index])) {
                    fprintf(stderr,
                            "unsupported InterfacePeers entry: %s\n"
                            "expected tcp://HOST:PORT#<64-hex-remote-public-key>\n",
                            list->items[j]);
                    goto cleanup;
                }
                peer_index++;
            }
        }
    }
    for (i = 0; i < owner.listener_count; i++) {
        peer_endpoint parsed;
        if (!parse_peer_uri(owner.config.listen.items[i], 1, &parsed)) {
            fprintf(stderr,
                    "unsupported Listen entry: %s\n"
                    "expected tcp://HOST:PORT#<64-hex-expected-peer-public-key>\n",
                    owner.config.listen.items[i]);
            goto cleanup;
        }
        owner.listeners[i].owner = &owner;
        owner.listeners[i].ipv4_host_order = parsed.ipv4_host_order;
        owner.listeners[i].port = parsed.port;
        owner.listeners[i].expected_peer = parsed.key;
    }
    if (owner.config.interface_peers_count != 0) {
        fprintf(stderr,
                "note: InterfacePeers are started as ordinary TCP peers; "
                "per-interface binding is not implemented\n");
    }
    if (owner.config.multicast_interfaces_count != 0)
        fprintf(stderr, "note: MulticastInterfaces are not started by this runtime\n");

    owner.packetconn = iw_packetconn_create(owner.config.private_key);
    if (owner.packetconn == NULL) {
        fprintf(stderr, "could not create Ironwood PacketConn\n");
        goto cleanup;
    }
    owner.keystore = ygg_keystore_create();
    if (owner.keystore == NULL) {
        fprintf(stderr, "could not create IPv6 peer route table\n");
        goto cleanup;
    }
    {
        const iw_pubkey *local_key = iw_packetconn_local_addr(owner.packetconn);
        ygg_addr_for_key(local_key->b, local_address);
        iw_pubkey_to_addr(local_key, &public_key_address);
        iw_addr_hex(&public_key_address, public_key_hex);
        if (ygg_keystore_add(owner.keystore, local_key->b) < 0) {
            fprintf(stderr, "could not add the local key to route table\n");
            goto cleanup;
        }
        for (i = 0; i < owner.peer_count; i++) {
            ygg_keystore_result result;
            if (memcmp(owner.peers[i].key.b, local_key->b, IW_PUBKEY_SIZE) == 0) {
                fprintf(stderr, "a peer endpoint names this node's own public key\n");
                goto cleanup;
            }
            result = ygg_keystore_add(owner.keystore, owner.peers[i].key.b);
            if (result < 0) {
                fprintf(stderr, "could not add a peer to the route table\n");
                goto cleanup;
            }
        }
        for (i = 0; i < owner.listener_count; i++) {
            ygg_keystore_result result;
            if (memcmp(owner.listeners[i].expected_peer.b, local_key->b,
                       IW_PUBKEY_SIZE) == 0) {
                fprintf(stderr, "a listener's expected key is this node's own key\n");
                goto cleanup;
            }
            result = ygg_keystore_add(owner.keystore,
                                      owner.listeners[i].expected_peer.b);
            if (result < 0) {
                fprintf(stderr, "could not add a listener peer to the route table\n");
                goto cleanup;
            }
        }
    }
    packet_mtu = iw_packetconn_mtu(owner.packetconn);
    if (packet_mtu == 0)
        packet_mtu = YGG_IP6_HEADER_SIZE + YGG_IP6_MAX_PAYLOAD;
    if (packet_mtu > UINT32_MAX)
        packet_mtu = UINT32_MAX;
    interface_mtu = (uint32_t)packet_mtu;
    if (owner.config.if_mtu != 0 && owner.config.if_mtu < interface_mtu)
        interface_mtu = (uint32_t)owner.config.if_mtu;
    owner.netif = ygg_netif_create(iw_packetconn_local_addr(owner.packetconn)->b,
                                   interface_mtu, route_packet,
                                   transmit_packet, receive_packet, &owner);
    if (owner.netif == NULL) {
        fprintf(stderr, "could not create IPv6 netif\n");
        goto cleanup;
    }
    owner.tcp_stack = ygg_tcp_stack_create(
        iw_packetconn_local_addr(owner.packetconn)->b, interface_mtu,
        tcp_emit, &owner);
    if (owner.tcp_stack == NULL) {
        fprintf(stderr, "could not create IPv6 TCP stack\n");
        goto cleanup;
    }
    owner.event_loop = ygg_event_loop_create();
    if (owner.event_loop == NULL) {
        fprintf(stderr, "could not create gateway event loop\n");
        goto cleanup;
    }
    owner.worker_lock = iw_mutex_create();
    if (owner.worker_lock == NULL) {
        fprintf(stderr, "could not create worker lock\n");
        goto cleanup;
    }
    if (ygg_socks5_server_create(owner.event_loop, owner.tcp_stack,
                                 owner.netif, socks_bind_ipv4, socks_bind_port,
                                 &owner.socks5, NULL) != YGG_SOCKS5_SERVER_OK) {
        fprintf(stderr, "could not bind SOCKS5 listener\n");
        goto cleanup;
    }

    for (i = 0; i < owner.listener_count; i++) {
        runtime_listener *listener = &owner.listeners[i];
        if (iw_tcp_listen(listener->ipv4_host_order, listener->port,
                          &listener->socket) != 0) {
            fprintf(stderr, "could not start configured TCP peer listener %lu\n",
                    (unsigned long)i);
            goto cleanup;
        }
        listener->port = iw_tcp_listener_port(listener->socket);
        if (listener->port == 0 ||
            !start_worker(&owner, listener_worker, listener,
                          WORKER_LISTENER)) {
            fprintf(stderr, "could not start peer accept worker\n");
            goto cleanup;
        }
    }
    for (i = 0; i < owner.peer_count; i++) {
        dial_worker_context *context =
            (dial_worker_context *)calloc(1, sizeof *context);
        if (context == NULL) {
            fprintf(stderr, "out of memory while starting peer dialer\n");
            goto cleanup;
        }
        context->owner = &owner;
        context->endpoint = owner.peers[i];
        if (!start_worker(&owner, dial_peer_worker, context, WORKER_DIAL)) {
            free(context);
            fprintf(stderr, "could not start peer dialer\n");
            goto cleanup;
        }
    }

    ygg_addr_format(local_address, address_text);
    fprintf(stdout, "Yggdrasil C gateway address: %s\n", address_text);
    fprintf(stdout, "Ironwood public key: %s\n", public_key_hex);
    fprintf(stdout, "SOCKS5 TCP listening at %u.%u.%u.%u:%u\n",
            (unsigned)((socks_bind_ipv4 >> 24) & 255u),
            (unsigned)((socks_bind_ipv4 >> 16) & 255u),
            (unsigned)((socks_bind_ipv4 >> 8) & 255u),
            (unsigned)(socks_bind_ipv4 & 255u),
            (unsigned)ygg_socks5_server_port(owner.socks5));
    if (owner.peer_count == 0 && owner.listener_count == 0)
        fprintf(stderr, "warning: no static network peers are configured\n");
    fprintf(stdout, "Press Ctrl+C to stop.\n");
    (void)fflush(stdout);
    (void)signal(SIGINT, request_stop);
#ifdef SIGTERM
    (void)signal(SIGTERM, request_stop);
#endif
    exit_code = 0;
    while (!stop_requested) {
        ygg_event_loop_result loop_result = ygg_event_loop_run_once(
            owner.event_loop, 20u);
        unsigned received_count = 0;
        if (loop_result < 0) {
            fprintf(stderr, "gateway event loop failed (%d)\n",
                    (int)loop_result);
            exit_code = 1;
            break;
        }
        while (received_count++ < 64u && !stop_requested) {
            uint8_t packet[RUNTIME_PACKET_CAPACITY];
            iw_pubkey from;
            int length = iw_packetconn_read_from_ex(
                owner.packetconn, packet, sizeof packet, &from, 1u);
            if (length == -IW_ERR_TIMEOUT)
                break;
            if (length == -IW_ERR_CLOSED) {
                stop_requested = 1;
                break;
            }
            if (length < 0)
                continue;
            if (length == 0)
                continue;
            (void)ygg_netif_input(owner.netif, from.b, packet,
                                  (size_t)length);
        }
    }

cleanup:
    cleanup_runtime(&owner);
    return exit_code;
}

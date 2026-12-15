/*
 * C SOCKS5 gateway with the first Yggdrasil 0.5.x peer-link slice:
 * standard tcp:// endpoints, signed metadata handshake, and Ironwood peer wire.
 * Signed peer links, Yggdrasil-compatible encrypted sessions, and the routed
 * IPv6/SOCKS data path are integrated; see the compatibility notes for the
 * remaining end-to-end scope and test boundaries.
 */
#include "yggdrasil/addr.h"
#include "yggdrasil/config.h"
#include "yggdrasil/event_loop.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/peer_handshake.h"
#include "yggdrasil/socks5_server.h"
#include "yggdrasil/tcp_stack.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_session.h"
#include "yggdrasil/session_crypto.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_types.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <ctype.h>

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
#define RUNTIME_SESSION_PACKET_IPV6 1u
#define RUNTIME_MAX_PEER_PINS 8u
#define RUNTIME_DEFAULT_MAX_BACKOFF_MS 4096000u
#define RUNTIME_MIN_MAX_BACKOFF_MS 5000u

typedef struct runtime runtime;

typedef struct peer_endpoint {
    uint32_t ipv4_host_order;
    uint16_t port;
    iw_pubkey pinned_keys[RUNTIME_MAX_PEER_PINS];
    size_t pinned_key_count;
    uint8_t priority;
    uint32_t max_backoff_ms;
    uint8_t password[YGG_PEER_PASSWORD_MAX];
    size_t password_length;
} peer_endpoint;

typedef struct runtime_listener {
    runtime *owner;
    peer_endpoint endpoint;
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
    peer_endpoint endpoint;
} peer_worker_context;

typedef struct dial_worker_context {
    runtime *owner;
    peer_endpoint endpoint;
} dial_worker_context;

struct runtime {
    ygg_config config;
    iw_packetconn *packetconn;
    iw_sessionconn *sessions;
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

static int uri_decode_component(const char *input, size_t input_length,
                                char *output, size_t output_capacity)
{
    size_t in = 0, out = 0;
    if (input == NULL || output == NULL || output_capacity == 0)
        return 0;
    while (in < input_length) {
        unsigned char value = (unsigned char)input[in++];
        if (value == '+') {
            value = ' ';
        } else if (value == '%') {
            int hi, lo;
            if (in + 1 >= input_length)
                return 0;
            hi = hex_nibble(input[in]);
            lo = hex_nibble(input[in + 1]);
            if (hi < 0 || lo < 0)
                return 0;
            value = (unsigned char)((hi << 4) | lo);
            in += 2;
        }
        if (value == 0 || out + 1 >= output_capacity)
            return 0;
        output[out++] = (char)value;
    }
    output[out] = '\0';
    return 1;
}

static int add_peer_pin(peer_endpoint *endpoint, const char *hex)
{
    iw_pubkey key;
    if (endpoint->pinned_key_count >= RUNTIME_MAX_PEER_PINS ||
        !parse_public_key(hex, &key))
        return 0;
    endpoint->pinned_keys[endpoint->pinned_key_count++] = key;
    return 1;
}

static int parse_max_backoff(const char *text, uint32_t *milliseconds_out)
{
    const char *p = text;
    double total = 0.0;
    if (text == NULL || *text == '\0' || milliseconds_out == NULL)
        return 0;
    while (*p != '\0') {
        char *end = NULL;
        double amount = strtod(p, &end);
        double scale;
        if (end == p || amount < 0.0)
            return 0;
        p = end;
        if (p[0] == 'n' && p[1] == 's') { scale = 0.000001; p += 2; }
        else if (p[0] == 'u' && p[1] == 's') { scale = 0.001; p += 2; }
        else if (p[0] == 'm' && p[1] == 's') { scale = 1.0; p += 2; }
        else if (p[0] == 's') { scale = 1000.0; p++; }
        else if (p[0] == 'm') { scale = 60000.0; p++; }
        else if (p[0] == 'h') { scale = 3600000.0; p++; }
        else return 0;
        total += amount * scale;
        if (total > (double)UINT32_MAX)
            return 0;
    }
    if (total < (double)RUNTIME_MIN_MAX_BACKOFF_MS)
        return 0;
    *milliseconds_out = (uint32_t)total;
    return 1;
}

/* Parse upstream tcp://HOST:PORT URIs plus 0.5.x link options. The old
 * #<hex-key> pin remains accepted only as a C-runtime extension. */
static int parse_peer_uri(const char *text, int allow_zero,
                          peer_endpoint *endpoint_out)
{
    static const char scheme[] = "tcp://";
    const char *start, *query, *fragment, *authority_end;
    size_t i, address_length;
    char host_port[320];
    int seen_priority = 0, seen_password = 0, seen_backoff = 0;

    if (text == NULL || endpoint_out == NULL ||
        strlen(text) < sizeof scheme - 1)
        return 0;
    for (i = 0; i < sizeof scheme - 1; i++) {
        if (tolower((unsigned char)text[i]) != scheme[i])
            return 0;
    }
    memset(endpoint_out, 0, sizeof *endpoint_out);
    endpoint_out->max_backoff_ms = RUNTIME_DEFAULT_MAX_BACKOFF_MS;
    start = text + sizeof scheme - 1;
    query = strchr(start, '?');
    fragment = strchr(start, '#');
    if (fragment != NULL && strchr(fragment + 1, '#') != NULL)
        return 0;
    if (query != NULL && fragment != NULL && query > fragment)
        return 0;
    authority_end = text + strlen(text);
    if (query != NULL && query < authority_end)
        authority_end = query;
    if (fragment != NULL && fragment < authority_end)
        authority_end = fragment;
    address_length = (size_t)(authority_end - start);
    if (address_length == 0 || address_length >= sizeof host_port ||
        memchr(start, '/', address_length) != NULL)
        return 0;
    memcpy(host_port, start, address_length);
    host_port[address_length] = '\0';
    if (!parse_host_port(host_port, allow_zero,
                         &endpoint_out->ipv4_host_order,
                         &endpoint_out->port))
        return 0;

    if (fragment != NULL && !add_peer_pin(endpoint_out, fragment + 1))
        return 0;
    if (query != NULL) {
        const char *qend = fragment != NULL ? fragment : text + strlen(text);
        const char *pair = query + 1;
        while (pair < qend) {
            const char *amp = (const char *)memchr(pair, '&',
                                                   (size_t)(qend - pair));
            const char *pair_end = amp != NULL ? amp : qend;
            const char *equals = (const char *)memchr(pair, '=',
                                      (size_t)(pair_end - pair));
            size_t name_length = (size_t)((equals != NULL ? equals : pair_end) - pair);
            size_t value_length = equals != NULL ? (size_t)(pair_end - equals - 1) : 0;
            char name[64], value[512];
            if (!uri_decode_component(pair, name_length, name, sizeof name) ||
                !uri_decode_component(equals != NULL ? equals + 1 : pair_end,
                                      value_length, value, sizeof value))
                return 0;
            if (strcmp(name, "key") == 0) {
                if (value[0] != '\0' && !add_peer_pin(endpoint_out, value))
                    return 0;
            } else if (strcmp(name, "priority") == 0 && !seen_priority) {
                if (value[0] != '\0') {
                    char *end = NULL;
                    unsigned long number = strtoul(value, &end, 10);
                    if (end == value || *end != '\0' || number > 255u)
                        return 0;
                    endpoint_out->priority = (uint8_t)number;
                }
                seen_priority = 1;
            } else if (strcmp(name, "password") == 0 && !seen_password) {
                size_t length = strlen(value);
                if (length > YGG_PEER_PASSWORD_MAX)
                    return 0;
                if (length != 0)
                    memcpy(endpoint_out->password, value, length);
                endpoint_out->password_length = length;
                seen_password = 1;
            } else if (strcmp(name, "maxbackoff") == 0 && !seen_backoff) {
                if (value[0] != '\0' &&
                    !parse_max_backoff(value, &endpoint_out->max_backoff_ms))
                    return 0;
                seen_backoff = 1;
            }
            pair = amp != NULL ? amp + 1 : qend;
        }
    }
    return 1;
}
static void print_usage(FILE *stream, const char *program)
{
    fprintf(stream,
        "Usage: %s [--config FILE] [--socks5-bind IPv4:PORT]\n"
        "       %s --help\n\n"
        "Run the C SOCKS5 gateway. Default bind: 127.0.0.1:1080.\n"
        "Static Peers and Listen accept standard Yggdrasil TCP URIs:\n"
        "  tcp://HOST:PORT[?key=HEX&priority=N&password=TEXT&maxbackoff=4m]\n"
        "The old #<64-hex-key> suffix remains a C-only pin extension.\n"
        "This build supports TCP/IPv4 link transport; see the compatibility\n"
        "document for remaining protocol and data-plane gaps.\n",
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
    uint8_t *framed;
    size_t framed_length;
    int result;

    /* yggdrasil-go Core.WriteTo prepends typeSessionTraffic (1) to every
     * IPv6 packet before passing it to the encrypted session layer. */
    if (peer_key == NULL || packet == NULL || length == 0 ||
        length >= (size_t)INT_MAX)
        return -1;
    framed_length = length + 1u;
    framed = (uint8_t *)malloc(framed_length);
    if (framed == NULL)
        return -1;
    framed[0] = RUNTIME_SESSION_PACKET_IPV6;
    memcpy(framed + 1u, packet, length);
    memcpy(destination.b, peer_key, sizeof destination.b);
    result = iw_sessionconn_write_to(owner->sessions, framed, framed_length,
                                     &destination);
    free(framed);
    return result == (int)framed_length ? 0 : -1;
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

static int inbound_key_allowed(runtime *owner, const iw_pubkey *key)
{
    size_t i;
    if (owner->config.allowed_public_keys.count == 0)
        return 1;
    for (i = 0; i < owner->config.allowed_public_keys.count; i++) {
        iw_pubkey allowed;
        if (parse_public_key(owner->config.allowed_public_keys.items[i], &allowed) &&
            iw_pubkey_equal(&allowed, key))
            return 1;
    }
    return 0;
}

static int complete_peer_handshake(runtime *owner, iw_conn *connection,
                                   const peer_endpoint *endpoint, int inbound,
                                   iw_pubkey *peer_key_out,
                                   uint8_t *priority_out)
{
    ygg_peer_metadata remote;
    const iw_pubkey *local_key;
    ygg_keystore_result route_result;
    int result;
    char key_hex[65];
    iw_addr key_address;

    result = ygg_peer_handshake(connection, owner->config.private_key,
                                endpoint->priority,
                                endpoint->password_length ? endpoint->password : NULL,
                                endpoint->password_length,
                                endpoint->pinned_keys,
                                endpoint->pinned_key_count, &remote);
    if (result != YGG_PEER_HANDSHAKE_OK) {
        fprintf(stderr, "%s TCP peer handshake failed: %s\n",
                inbound ? "inbound" : "outbound",
                ygg_peer_handshake_strerror(result));
        return 0;
    }
    local_key = iw_packetconn_local_addr(owner->packetconn);
    if (iw_pubkey_equal(local_key, &remote.public_key)) {
        fprintf(stderr, "peer handshake rejected: node connected to itself\n");
        return 0;
    }
    if (inbound && !inbound_key_allowed(owner, &remote.public_key)) {
        iw_pubkey_to_addr(&remote.public_key, &key_address);
        iw_addr_hex(&key_address, key_hex);
        fprintf(stderr, "inbound peer %s is not in AllowedPublicKeys\n", key_hex);
        return 0;
    }
    route_result = ygg_keystore_add(owner->keystore, remote.public_key.b);
    if (route_result < 0) {
        fprintf(stderr, "could not register authenticated peer route (%d)\n",
                (int)route_result);
        return 0;
    }
    *peer_key_out = remote.public_key;
    *priority_out = remote.priority > endpoint->priority ?
                    remote.priority : endpoint->priority;
    iw_pubkey_to_addr(&remote.public_key, &key_address);
    iw_addr_hex(&key_address, key_hex);
    fprintf(stdout, "Yggdrasil TCP peer %s key=%s priority=%u\n",
            inbound ? "inbound" : "outbound", key_hex,
            (unsigned)*priority_out);
    (void)fflush(stdout);
    return 1;
}

static void *peer_worker(void *argument)
{
    peer_worker_context *context = (peer_worker_context *)argument;
    runtime *owner = context->owner;
    iw_conn *connection = context->connection;
    peer_endpoint endpoint = context->endpoint;
    iw_pubkey peer_key;
    uint8_t priority = 0;
    char key_hex[65];
    iw_addr key_address;
    int result;
    free(context);
    if (!complete_peer_handshake(owner, connection, &endpoint, 1,
                                 &peer_key, &priority)) {
        close_connection(connection);
        return NULL;
    }
    iw_pubkey_to_addr(&peer_key, &key_address);
    iw_addr_hex(&key_address, key_hex);
    result = iw_packetconn_handle_conn(owner->packetconn, &peer_key,
                                       connection, priority);
    if (!stop_requested)
        fprintf(stderr, "inbound Ironwood peer session ended key=%s (%d)\n",
                key_hex, result);
    return NULL;
}

static int start_peer_connection(runtime *owner, iw_conn *connection,
                                 const peer_endpoint *endpoint)
{
    peer_worker_context *context;
    if (connection == NULL || endpoint == NULL || stop_requested)
        return 0;
    context = (peer_worker_context *)calloc(1, sizeof *context);
    if (context == NULL)
        return 0;
    context->owner = owner;
    context->connection = connection;
    context->endpoint = *endpoint;
    if (!start_worker(owner, peer_worker, context, WORKER_PEER)) {
        free(context);
        return 0;
    }
    return 1;
}

static void wait_before_retry(runtime *owner, uint32_t milliseconds)
{
    while (milliseconds != 0 && !stop_requested &&
           !iw_packetconn_is_closed(owner->packetconn)) {
        uint32_t slice = milliseconds > 100u ? 100u : milliseconds;
        iw_sleep_ms(slice);
        milliseconds -= slice;
    }
}

static void *dial_peer_worker(void *argument)
{
    dial_worker_context *context = (dial_worker_context *)argument;
    runtime *owner = context->owner;
    peer_endpoint endpoint = context->endpoint;
    uint32_t backoff_ms = 2000u;
    free(context);
    while (!stop_requested && !iw_packetconn_is_closed(owner->packetconn)) {
        iw_conn *connection = NULL;
        iw_pubkey peer_key;
        uint8_t priority = 0;
        int session_result;
        if (iw_tcp_connect(endpoint.ipv4_host_order, endpoint.port,
                           &connection) != 0) {
            fprintf(stderr, "peer TCP connect failed: %u.%u.%u.%u:%u\n",
                    (unsigned)((endpoint.ipv4_host_order >> 24) & 255u),
                    (unsigned)((endpoint.ipv4_host_order >> 16) & 255u),
                    (unsigned)((endpoint.ipv4_host_order >> 8) & 255u),
                    (unsigned)(endpoint.ipv4_host_order & 255u),
                    (unsigned)endpoint.port);
        } else if (stop_requested) {
            close_connection(connection);
            break;
        } else if (!complete_peer_handshake(owner, connection, &endpoint, 0,
                                            &peer_key, &priority)) {
            close_connection(connection);
        } else {
            session_result = iw_packetconn_handle_conn(owner->packetconn,
                                                       &peer_key, connection,
                                                       priority);
            if (stop_requested || iw_packetconn_is_closed(owner->packetconn))
                break;
            {
                char key_hex[65];
                iw_addr key_address;
                iw_pubkey_to_addr(&peer_key, &key_address);
                iw_addr_hex(&key_address, key_hex);
                fprintf(stderr, "outbound Ironwood peer session ended key=%s (%d)\n",
                        key_hex, session_result);
            }
            backoff_ms = 2000u;
        }
        wait_before_retry(owner, backoff_ms);
        if (backoff_ms < endpoint.max_backoff_ms) {
            if (backoff_ms > endpoint.max_backoff_ms / 2u)
                backoff_ms = endpoint.max_backoff_ms;
            else
                backoff_ms *= 2u;
        }
    }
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
        if (!start_peer_connection(owner, connection, &listener->endpoint)) {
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
        uint32_t address = listener->endpoint.ipv4_host_order;
        iw_conn *connection = NULL;
        if (listener->socket == NULL || listener->endpoint.port == 0)
            continue;
        if (address == 0)
            address = 0x7f000001u;
        if (iw_tcp_connect(address, listener->endpoint.port, &connection) == 0)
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

    /* Closing PacketConn terminates active Ironwood streams. Outbound workers
     * then stop retrying, and inbound handshakes have a six-second read limit. */
    if (owner->sessions != NULL)
        iw_sessionconn_close(owner->sessions);
    if (owner->packetconn != NULL)
        (void)iw_packetconn_close(owner->packetconn);
    join_workers(owner, WORKER_DIAL);
    join_workers(owner, WORKER_PEER);
    if (owner->sessions != NULL) {
        iw_sessionconn_free(owner->sessions);
        owner->sessions = NULL;
    }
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
    for (i = 0; i < owner.config.allowed_public_keys.count; i++) {
        iw_pubkey allowed;
        if (!parse_public_key(owner.config.allowed_public_keys.items[i], &allowed)) {
            fprintf(stderr, "invalid AllowedPublicKeys entry at index %lu\n",
                    (unsigned long)i);
            goto cleanup;
        }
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
                        "unsupported Peers TCP entry: %s\n"
                        "expected tcp://HOST:PORT with optional key, priority, password, or maxbackoff query options\n",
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
                            "unsupported InterfacePeers TCP entry: %s\n"
                            "expected tcp://HOST:PORT with optional link query options\n",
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
                    "unsupported Listen TCP entry: %s\n"
                    "expected tcp://HOST:PORT with optional link query options\n",
                    owner.config.listen.items[i]);
            goto cleanup;
        }
        owner.listeners[i].owner = &owner;
        owner.listeners[i].endpoint = parsed;
    }
    if (owner.config.interface_peers_count != 0) {
        fprintf(stderr,
                "note: InterfacePeers are started as ordinary TCP peers; "
                "per-interface binding is not implemented\n");
    }
    if (owner.config.multicast_interfaces_count != 0)
        fprintf(stderr, "note: MulticastInterfaces are not started by this runtime\n");

    {
        iw_config packetconn_config;
        iw_config_defaults(&packetconn_config);
        packetconn_config.bloom_transform = ygg_addr_bloom_xform;
        owner.packetconn = iw_packetconn_create_with_config(
            owner.config.private_key, &packetconn_config);
    }
    if (owner.packetconn == NULL) {
        fprintf(stderr, "could not create raw Ironwood PacketConn\n");
        goto cleanup;
    }
    {
        ygg_session_group_auth auth;
        const char *password = owner.config.group_password != NULL ?
                               owner.config.group_password : "";
        const uint8_t *preimage;
        size_t preimage_length;
        if (ygg_session_group_auth_init(&auth, (const uint8_t *)password,
                                        strlen(password)) != 0) {
            fprintf(stderr, "could not derive encrypted-session GroupPassword\n");
            goto cleanup;
        }
        preimage = ygg_session_group_auth_preimage(&auth, &preimage_length);
        owner.sessions = iw_sessionconn_create(owner.packetconn,
                            owner.config.private_key, preimage, preimage_length);
        memset(&auth, 0, sizeof auth);
        if (owner.sessions == NULL) {
            fprintf(stderr, "could not create encrypted Ironwood session layer\n");
            goto cleanup;
        }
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
            size_t j;
            for (j = 0; j < owner.peers[i].pinned_key_count; j++) {
                ygg_keystore_result result;
                const iw_pubkey *key = &owner.peers[i].pinned_keys[j];
                if (iw_pubkey_equal(key, local_key)) {
                    fprintf(stderr, "a peer endpoint pins this node's own public key\n");
                    goto cleanup;
                }
                result = ygg_keystore_add(owner.keystore, key->b);
                if (result < 0) {
                    fprintf(stderr, "could not add a pinned peer route\n");
                    goto cleanup;
                }
            }
        }
        for (i = 0; i < owner.listener_count; i++) {
            size_t j;
            for (j = 0; j < owner.listeners[i].endpoint.pinned_key_count; j++) {
                ygg_keystore_result result;
                const iw_pubkey *key = &owner.listeners[i].endpoint.pinned_keys[j];
                if (iw_pubkey_equal(key, local_key)) {
                    fprintf(stderr, "a listener pins this node's own public key\n");
                    goto cleanup;
                }
                result = ygg_keystore_add(owner.keystore, key->b);
                if (result < 0) {
                    fprintf(stderr, "could not add a listener pin route\n");
                    goto cleanup;
                }
            }
        }
    }
    packet_mtu = iw_sessionconn_mtu(owner.sessions);
    if (packet_mtu <= YGG_IP6_HEADER_SIZE) {
        fprintf(stderr, "encrypted-session MTU is too small for IPv6\n");
        goto cleanup;
    }
    packet_mtu--; /* Match yggdrasil-go Core.MTU()'s one-byte type overhead. */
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
        if (iw_tcp_listen(listener->endpoint.ipv4_host_order,
                          listener->endpoint.port, &listener->socket) != 0) {
            fprintf(stderr, "could not start configured TCP peer listener %lu\n",
                    (unsigned long)i);
            goto cleanup;
        }
        listener->endpoint.port = iw_tcp_listener_port(listener->socket);
        if (listener->endpoint.port == 0 ||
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
    fprintf(stderr,
            "notice: TCP link handshake, Ironwood routing, encrypted sessions, "
            "and GroupPassword authentication are enabled\n");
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
            uint8_t packet[RUNTIME_PACKET_CAPACITY + 1u];
            iw_pubkey from;
            int length = iw_sessionconn_read_from_ex(
                owner.sessions, packet, sizeof packet, &from, 1u);
            if (length == -IW_ERR_TIMEOUT)
                break;
            if (length == -IW_ERR_CLOSED) {
                stop_requested = 1;
                break;
            }
            if (length < 0)
                continue;
            if (length <= 1 || packet[0] != RUNTIME_SESSION_PACKET_IPV6)
                continue; /* Ignore non-IPv6 session protocol frames. */
            (void)ygg_netif_input(owner.netif, from.b, packet + 1u,
                                  (size_t)length - 1u);
        }
    }

cleanup:
    cleanup_runtime(&owner);
    return exit_code;
}

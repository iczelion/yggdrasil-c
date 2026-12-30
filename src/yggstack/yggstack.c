/* yggstack-c: gateway runtime joining the Yggdrasil node core, the project
 * IPv6/TCP stack, and the SOCKS5 server (the gVisor-netstack replacement). */
#include "yggstack/yggstack.h"
#include "yggdrasil/icmp6.h"
#include "yggstack/event_loop.h"
#include "yggstack/socks5_server.h"
#include "yggstack/tcp_forward.h"
#include "yggstack/udp_forward.h"
#include "yggstack/tcp_stack.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/node.h"
#include "yggdrasil/ip6.h"
#include "yggdrasil/multicast.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif
#ifndef _WIN32
#include <unistd.h>
#endif

struct yggstack {
    const ygg_config *config;
    ygg_node *node;
    ygg_multicast *multicast;
    ygg_netif *netif;
    ygg_tcp_stack *tcp_stack;
    ygg_event_loop *event_loop;
    ygg_socks5_server *socks5;
    ygg_tcp_forward_mgr *forwards;
    ygg_udp_forward_mgr *udp_forwards;
    int node_started;
    int multicast_started;
    int nameserver_set;
    uint8_t nameserver_addr[16];
    uint16_t nameserver_port;
    uint32_t socks_ipv4;
    int socks_family;
    uint8_t socks_ipv6[16];
    uint16_t socks_port;
    int socks_enabled;
    yggstack_log_fn log_fn;
    void *log_ctx;
    int started;
};

static void set_error(yggstack_error *error, const char *field,
                      const char *message)
{
    if (error == NULL)
        return;
    snprintf(error->field, sizeof error->field, "%s", field);
    snprintf(error->message, sizeof error->message, "%s", message);
}

static int route_adapter(void *context, const uint8_t destination[16],
                         uint8_t peer_key_out[32])
{
    yggstack *stack = (yggstack *)context;
    return ygg_node_route(stack->node, destination, peer_key_out);
}

static int transmit_adapter(void *context, const uint8_t peer_key[32],
                            const uint8_t *packet, size_t length)
{
    yggstack *stack = (yggstack *)context;
    return ygg_node_send_packet(stack->node, packet, length, peer_key);
}

static int tcp_emit(void *context, const uint8_t *packet, size_t length)
{
    yggstack *stack = (yggstack *)context;
    ygg_netif_result result = ygg_netif_send(stack->netif, packet, length);
    return result == YGG_NETIF_OK || result == YGG_NETIF_QUEUED ? 0 : -1;
}

static int receive_adapter(void *context, const ygg_ip6_view *packet,
                           const uint8_t from_key[32])
{
    yggstack *stack = (yggstack *)context;
    (void)from_key; /* ygg_netif_input has already authenticated source mapping. */
    if (packet->next_header == YGG_IP6_NH_TCP) {
        return ygg_tcp_stack_input(stack->tcp_stack, packet, iw_now_ms()) ==
                       YGG_TCP_STACK_OK ? 0 : -1;
    }
    if (packet->next_header == YGG_IP6_NH_ICMP6) {
        /* ICMPv6 echo requests to the node's own yggdrasil address are
         * answered in-process. The netif also delivers subnet-addressed
         * packets locally, but gVisor registers only the node address,
         * so echo to other subnet addresses stays unanswered (T10). */
        if (ygg_icmp6_is_echo_request(packet) &&
            memcmp(packet->destination, ygg_netif_address(stack->netif),
                   YGG_ADDR_SIZE) == 0) {
            size_t capacity = YGG_IP6_HEADER_SIZE + packet->payload_length;
            uint8_t *reply = (uint8_t *)malloc(capacity);
            if (reply != NULL) {
                size_t written = 0;
                if (ygg_icmp6_build_echo_reply(packet, reply, capacity,
                                              &written) == 0) {
                    ygg_netif_result result =
                        ygg_netif_send(stack->netif, reply, written);
                    free(reply);
                    return (result == YGG_NETIF_OK ||
                            result == YGG_NETIF_QUEUED) ? 0 : -1;
                }
                free(reply);
            }
        }
        return -1;
    }
    if (packet->next_header == YGG_IP6_NH_UDP) {
        ygg_udp_view udp;
        if (ygg_udp_parse(packet->source, packet->destination,
                          packet->payload, packet->payload_length,
                          &udp) == YGG_IP6_OK &&
            stack->udp_forwards != NULL &&
            ygg_udp_forward_input(stack->udp_forwards, packet, &udp))
            return 0;
        if (stack->socks5 != NULL) {
            ygg_socks5_server_udp_input(stack->socks5, packet);
            return 0;
        }
        return -1;
    }
    return -1;
}

yggstack_result yggstack_create(const ygg_config *config, yggstack **out,
                                yggstack_error *error)
{
    yggstack *stack;
    if (config == NULL || out == NULL) {
        set_error(error, "yggstack", "invalid runtime creation arguments");
        return YGGSTACK_ERR_ARGUMENT;
    }
    *out = NULL;
    stack = (yggstack *)calloc(1, sizeof *stack);
    if (stack == NULL) {
        set_error(error, "yggstack", "out of memory");
        return YGGSTACK_ERR_NOMEM;
    }
    stack->config = config;
    stack->socks_ipv4 = 0x7f000001u;
    stack->socks_family = AF_INET;
    stack->socks_port = 1080u;
    {
        ygg_node_error node_error;
        ygg_node *node = NULL;
        if (ygg_node_create(config, &node, &node_error) != YGG_NODE_OK) {
            set_error(error, node_error.field, node_error.message);
            free(stack);
            return YGGSTACK_ERR_CONFIG;
        }
        /* yggstack-go parity: the gateway never creates a TUN module;
         * IfName from the config is ignored on purpose so yggstack runs
         * where a TUN interface cannot exist (e.g. Termux on Android). */
        ygg_node_set_tun_disabled(node, 1);
        stack->node = node;
    }
    stack->netif = ygg_netif_create(ygg_node_public_key(stack->node)->b,
                                    ygg_node_core_mtu(stack->node),
                                    route_adapter, transmit_adapter,
                                    receive_adapter, stack);
    /* Go's yggstack NIC runs at MaxMTU and passes full-size packets
     * (a 65507-byte UDP payload is a 65555-byte IPv6 packet); raise
     * only the validation cap, the PTB MTU stays core_mtu (YS-09). */
    ygg_netif_set_packet_cap(stack->netif, 65575u);
    ygg_netif_set_reassemble(stack->netif, 1);
    if (stack->netif == NULL) {
        set_error(error, "netif", "could not create IPv6 netif");
        yggstack_destroy(stack);
        return YGGSTACK_ERR_NOMEM;
    }
    stack->tcp_stack = ygg_tcp_stack_create(
        ygg_node_public_key(stack->node)->b, ygg_node_core_mtu(stack->node),
        tcp_emit, stack);
    if (stack->tcp_stack == NULL) {
        set_error(error, "tcp", "could not create IPv6 TCP stack");
        yggstack_destroy(stack);
        return YGGSTACK_ERR_NOMEM;
    }
    stack->event_loop = ygg_event_loop_create();
    if (stack->event_loop == NULL) {
        set_error(error, "event_loop", "could not create gateway event loop");
        yggstack_destroy(stack);
        return YGGSTACK_ERR_NOMEM;
    }
    stack->forwards = ygg_tcp_forward_create(stack->event_loop,
                                             stack->tcp_stack);
    if (stack->forwards == NULL) {
        set_error(error, "forwards", "could not create TCP forward manager");
        yggstack_destroy(stack);
        return YGGSTACK_ERR_NOMEM;
    }
    stack->udp_forwards = ygg_udp_forward_create(stack->event_loop,
                                                 stack->netif);
    if (stack->udp_forwards == NULL) {
        set_error(error, "udp_forwards",
                  "could not create UDP forward manager");
        yggstack_destroy(stack);
        return YGGSTACK_ERR_NOMEM;
    }
    *out = stack;
    return YGGSTACK_OK;
}

yggstack_result yggstack_set_socks(yggstack *stack,
                                   uint32_t bind_ipv4_host_order,
                                   uint16_t port)
{
    if (stack == NULL || stack->started)
        return YGGSTACK_ERR_ARGUMENT;
    stack->socks_ipv4 = bind_ipv4_host_order;
    stack->socks_family = AF_INET;
    stack->socks_port = port;
    stack->socks_enabled = 1;
    return YGGSTACK_OK;
}

yggstack_result yggstack_set_socks6(yggstack *stack,
                                    const uint8_t bind_ipv6[16],
                                    uint16_t port)
{
    if (stack == NULL || bind_ipv6 == NULL || stack->started)
        return YGGSTACK_ERR_ARGUMENT;
    memcpy(stack->socks_ipv6, bind_ipv6, 16);
    stack->socks_family = AF_INET6;
    stack->socks_port = port;
    stack->socks_enabled = 1;
    return YGGSTACK_OK;
}

yggstack_result yggstack_add_remote_tcp(yggstack *stack, int ygg_port,
                                        int host_is_ipv6,
                                        uint32_t host_ipv4_host_order,
                                        const uint8_t host_ipv6[16],
                                        int host_port)
{
    ygg_tcp_forward_spec spec;
    if (stack == NULL || stack->started || ygg_port == 0)
        return YGGSTACK_ERR_ARGUMENT;
    memset(&spec, 0, sizeof spec);
    spec.remote = 1;
    spec.host_ipv4_host_order = host_ipv4_host_order;
    if (host_is_ipv6) {
        spec.host_is_ipv6 = 1;
        if (host_ipv6 != NULL)
            memcpy(spec.host_ipv6, host_ipv6, 16);
    }
    spec.host_port = host_port;
    spec.ygg_port = ygg_port;
    return ygg_tcp_forward_add(stack->forwards, &spec) ?
           YGGSTACK_OK : YGGSTACK_ERR_LIMIT;
}

yggstack_result yggstack_add_local_tcp(yggstack *stack,
                                       uint32_t listen_ipv4_host_order,
                                       int listen_port,
                                       const uint8_t ygg_target[16],
                                       int ygg_target_port)
{
    ygg_tcp_forward_spec spec;
    if (stack == NULL || stack->started || ygg_target == NULL ||
        ygg_target_port == 0)
        return YGGSTACK_ERR_ARGUMENT;
    memset(&spec, 0, sizeof spec);
    spec.remote = 0;
    spec.listen_ipv4_host_order = listen_ipv4_host_order;
    spec.listen_port = listen_port;
    memcpy(spec.ygg_target, ygg_target, 16);
    spec.ygg_port = ygg_target_port;
    return ygg_tcp_forward_add(stack->forwards, &spec) ?
           YGGSTACK_OK : YGGSTACK_ERR_LIMIT;
}

yggstack_result yggstack_add_remote_udp(yggstack *stack, int ygg_port,
                                        int host_is_ipv6,
                                        uint32_t host_ipv4_host_order,
                                        const uint8_t host_ipv6[16],
                                        int host_port)
{
    ygg_udp_forward_spec spec;
    if (stack == NULL || stack->started || ygg_port == 0)
        return YGGSTACK_ERR_ARGUMENT;
    memset(&spec, 0, sizeof spec);
    spec.remote = 1;
    spec.host_ipv4_host_order = host_ipv4_host_order;
    if (host_is_ipv6) {
        spec.host_is_ipv6 = 1;
        if (host_ipv6 != NULL)
            memcpy(spec.host_ipv6, host_ipv6, 16);
    }
    spec.host_port = host_port;
    spec.ygg_port = ygg_port;
    return ygg_udp_forward_add(stack->udp_forwards, &spec) ?
           YGGSTACK_OK : YGGSTACK_ERR_LIMIT;
}

yggstack_result yggstack_add_local_udp(yggstack *stack,
                                       uint32_t listen_ipv4_host_order,
                                       int listen_port,
                                       const uint8_t ygg_target[16],
                                       int ygg_target_port)
{
    ygg_udp_forward_spec spec;
    if (stack == NULL || stack->started || ygg_target == NULL ||
        ygg_target_port == 0)
        return YGGSTACK_ERR_ARGUMENT;
    memset(&spec, 0, sizeof spec);
    spec.remote = 0;
    spec.listen_ipv4_host_order = listen_ipv4_host_order;
    spec.listen_port = listen_port;
    memcpy(spec.ygg_target, ygg_target, 16);
    spec.ygg_port = ygg_target_port;
    return ygg_udp_forward_add(stack->udp_forwards, &spec) ?
           YGGSTACK_OK : YGGSTACK_ERR_LIMIT;
}

size_t yggstack_local_udp_count(const yggstack *stack)
{
    return stack == NULL || stack->udp_forwards == NULL ?
           0 : ygg_udp_forward_local_count(stack->udp_forwards);
}

uint16_t yggstack_local_udp_port(const yggstack *stack, size_t index)
{
    if (stack == NULL || stack->udp_forwards == NULL)
        return 0;
    return ygg_udp_forward_local_bound_port(stack->udp_forwards, index);
}

yggstack_result yggstack_set_nameserver(yggstack *stack,
                                        const uint8_t address[16],
                                        uint16_t port)
{
    if (stack == NULL || address == NULL || port == 0 || stack->started)
        return YGGSTACK_ERR_ARGUMENT;
    memcpy(stack->nameserver_addr, address, 16);
    stack->nameserver_port = port;
    stack->nameserver_set = 1;
    return YGGSTACK_OK;
}

size_t yggstack_local_tcp_count(const yggstack *stack)
{
    return stack == NULL || stack->forwards == NULL ?
           0 : ygg_tcp_forward_local_count(stack->forwards);
}

uint16_t yggstack_local_tcp_port(const yggstack *stack, size_t index)
{
    if (stack == NULL || stack->forwards == NULL)
        return 0;
    return ygg_tcp_forward_local_bound_port(stack->forwards, index);
}

struct ygg_node *yggstack_get_node(yggstack *stack)
{
    return stack != NULL ? stack->node : NULL;
}

yggstack_result yggstack_start_node(yggstack *stack, yggstack_error *error)
{
    ygg_node_error node_error;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    if (stack->node_started)
        return YGGSTACK_OK;
    if (ygg_node_start(stack->node, &node_error) != YGG_NODE_OK) {
        set_error(error, node_error.field, node_error.message);
        return YGGSTACK_ERR_RUNTIME;
    }
    stack->node_started = 1;
    return YGGSTACK_OK;
}

yggstack_result yggstack_stop_multicast(yggstack *stack)
{
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    ygg_multicast_stop(stack->multicast);
    return YGGSTACK_OK;
}

yggstack_result yggstack_start_multicast(yggstack *stack,
                                         yggstack_error *error)
{
    ygg_node_error node_error;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    if (stack->multicast_started ||
        stack->config->multicast_interfaces_count == 0)
        return YGGSTACK_OK;
    if (ygg_multicast_start(stack->node, stack->config, &stack->multicast,
                            &node_error) != YGG_NODE_OK) {
        set_error(error, node_error.field, node_error.message);
        stack->multicast = NULL;
        return YGGSTACK_ERR_RUNTIME;
    }
    stack->multicast_started = 1;
    return YGGSTACK_OK;
}

void yggstack_set_log_callback(yggstack *stack, yggstack_log_fn fn,
                               void *context)
{
    if (stack == NULL)
        return;
    stack->log_fn = fn;
    stack->log_ctx = context;
    if (stack->forwards != NULL)
        ygg_tcp_forward_set_logger(stack->forwards, fn, context);
    if (stack->udp_forwards != NULL)
        ygg_udp_forward_set_logger(stack->udp_forwards, fn, context);
}

/* The SOCKS server logger is debug-gated by construction in Go
 * (WithLogger only at debug-enabled levels), so shim its callback
 * into the level-aware stack logger as YGGSTACK_LOG_DEBUG. */
static void socks_log_shim(void *context, const char *message)
{
    yggstack *stack = (yggstack *)context;
    if (stack != NULL && stack->log_fn != NULL)
        stack->log_fn(stack->log_ctx, YGGSTACK_LOG_DEBUG, message);
}

yggstack_result yggstack_start_socks(yggstack *stack, int *os_error_out)
{
    if (os_error_out != NULL)
        *os_error_out = 0;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    if (!stack->socks_enabled || stack->socks5 != NULL)
        return YGGSTACK_OK;
    if (ygg_socks5_server_create(stack->event_loop, stack->tcp_stack,
                                 stack->netif, stack->socks_family,
                                 stack->socks_ipv4, stack->socks_ipv6,
                                 stack->socks_port, &stack->socks5,
                                 os_error_out) != YGG_SOCKS5_SERVER_OK) {
        stack->socks5 = NULL;
        return YGGSTACK_ERR_SOCKET;
    }
    if (stack->nameserver_set)
        ygg_socks5_server_set_nameserver(stack->socks5,
                                         stack->nameserver_addr,
                                         stack->nameserver_port);
    ygg_socks5_server_set_logger(stack->socks5, socks_log_shim, stack);
    return YGGSTACK_OK;
}

#ifndef _WIN32
yggstack_result yggstack_start_socks_unix(yggstack *stack, int *os_error_out)
{
    if (os_error_out != NULL)
        *os_error_out = 0;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    if (stack->socks5 != NULL)
        return YGGSTACK_OK;
    if (ygg_socks5_server_create_no_listener(stack->event_loop,
                                             stack->tcp_stack,
                                             stack->netif,
                                             &stack->socks5) !=
        YGG_SOCKS5_SERVER_OK) {
        stack->socks5 = NULL;
        return YGGSTACK_ERR_SOCKET;
    }
    if (stack->nameserver_set)
        ygg_socks5_server_set_nameserver(stack->socks5,
                                         stack->nameserver_addr,
                                         stack->nameserver_port);
    ygg_socks5_server_set_logger(stack->socks5, socks_log_shim, stack);
    return YGGSTACK_OK;
}

int yggstack_socks_add_unix_client(yggstack *stack, int fd)
{
    if (stack == NULL || stack->socks5 == NULL) {
        if (fd >= 0)
            close(fd);
        return 0;
    }
    return ygg_socks5_server_add_unix_client(stack->socks5, fd);
}
#endif

yggstack_result yggstack_start_tcp_forward(yggstack *stack, size_t index,
                                           int *os_error_out)
{
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    return ygg_tcp_forward_start_one(stack->forwards, index, os_error_out) ?
           YGGSTACK_OK : YGGSTACK_ERR_SOCKET;
}

yggstack_result yggstack_start_udp_forward(yggstack *stack, size_t index,
                                           int *os_error_out)
{
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    return ygg_udp_forward_start_one(stack->udp_forwards, index,
                                     os_error_out) ?
           YGGSTACK_OK : YGGSTACK_ERR_SOCKET;
}

yggstack_result yggstack_start_forwards(yggstack *stack,
                                        yggstack_error *error)
{
    size_t i, count;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    count = ygg_tcp_forward_count(stack->forwards);
    for (i = 0; i < count; i++) {
        if (yggstack_start_tcp_forward(stack, i, NULL) != YGGSTACK_OK) {
            set_error(error, "forwards",
                      "could not bind TCP forward listeners");
            return YGGSTACK_ERR_SOCKET;
        }
    }
    count = ygg_udp_forward_count(stack->udp_forwards);
    for (i = 0; i < count; i++) {
        if (yggstack_start_udp_forward(stack, i, NULL) != YGGSTACK_OK) {
            set_error(error, "udp_forwards",
                      "could not bind UDP forward listeners");
            return YGGSTACK_ERR_SOCKET;
        }
    }
    return YGGSTACK_OK;
}

yggstack_result yggstack_start(yggstack *stack, yggstack_error *error)
{
    yggstack_result result;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    result = yggstack_start_node(stack, error);
    if (result != YGGSTACK_OK)
        return result;
    result = yggstack_start_multicast(stack, error);
    if (result != YGGSTACK_OK)
        return result;
    result = yggstack_start_forwards(stack, error);
    if (result != YGGSTACK_OK)
        return result;
    result = yggstack_start_socks(stack, NULL);
    if (result != YGGSTACK_OK) {
        set_error(error, "socks", "could not bind SOCKS5 listener");
        return result;
    }
    stack->started = 1;
    return YGGSTACK_OK;
}

yggstack_result yggstack_run_once(yggstack *stack, uint32_t max_wait_ms)
{
    ygg_event_loop_result loop_result;
    unsigned received_count = 0;
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    loop_result = ygg_event_loop_run_once(stack->event_loop, max_wait_ms);
    if (loop_result < 0)
        return YGGSTACK_ERR_RUNTIME;
    while (received_count++ < 64u && !ygg_node_stopping(stack->node)) {
        uint8_t packet[65535u + 40u]; /* max IPv6 packet (YS-09) */
        uint8_t from_key[32];
        int length = ygg_node_read_packet(stack->node, packet, sizeof packet,
                                          from_key, 1u);
        if (length == 0 || length == -1)
            break;
        if (length < 0)
            continue;
        (void)ygg_netif_input(stack->netif, from_key, packet,
                              (size_t)length);
    }
    (void)ygg_netif_flush_pending(stack->netif, iw_now_ms());
    /* Drain frames the operating system sent into the TAP device (no-op
     * without a TUN/TAP interface). */
    (void)ygg_node_tun_pump(stack->node);
    return YGGSTACK_OK;
}

void yggstack_request_stop(yggstack *stack)
{
    if (stack != NULL)
        ygg_node_request_stop(stack->node);
}

int yggstack_stopping(const yggstack *stack)
{
    return stack == NULL || ygg_node_stopping(stack->node);
}

yggstack_result yggstack_stop(yggstack *stack)
{
    if (stack == NULL)
        return YGGSTACK_ERR_ARGUMENT;
    if (stack->socks5 != NULL) {
        ygg_socks5_server_destroy(stack->socks5);
        stack->socks5 = NULL;
    }
    if (stack->forwards != NULL) {
        ygg_tcp_forward_destroy(stack->forwards);
        stack->forwards = NULL;
    }
    if (stack->udp_forwards != NULL) {
        ygg_udp_forward_destroy(stack->udp_forwards);
        stack->udp_forwards = NULL;
    }
    if (stack->event_loop != NULL) {
        ygg_event_loop_destroy(stack->event_loop);
        stack->event_loop = NULL;
    }
    ygg_multicast_destroy(stack->multicast);
    stack->multicast = NULL;
    if (stack->node != NULL)
        (void)ygg_node_stop(stack->node);
    if (stack->tcp_stack != NULL) {
        ygg_tcp_stack_destroy(stack->tcp_stack);
        stack->tcp_stack = NULL;
    }
    if (stack->netif != NULL) {
        ygg_netif_destroy(stack->netif);
        stack->netif = NULL;
    }
    stack->started = 0;
    return YGGSTACK_OK;
}

void yggstack_destroy(yggstack *stack)
{
    if (stack == NULL)
        return;
    (void)yggstack_stop(stack);
    if (stack->node != NULL) {
        ygg_node_destroy(stack->node);
        stack->node = NULL;
    }
    free(stack);
}

const uint8_t *yggstack_address(const yggstack *stack)
{
    return stack != NULL ? ygg_node_address(stack->node) : NULL;
}

const uint8_t *yggstack_subnet(const yggstack *stack)
{
    return stack != NULL ? ygg_node_subnet(stack->node) : NULL;
}

const uint8_t *yggstack_public_key(const yggstack *stack)
{
    return stack != NULL ? (const uint8_t *)ygg_node_public_key(stack->node)->b
                         : NULL;
}

uint16_t yggstack_socks_port(const yggstack *stack)
{
    return stack != NULL && stack->socks5 != NULL ?
           ygg_socks5_server_port(stack->socks5) : 0;
}

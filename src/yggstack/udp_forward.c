/* yggstack-c: UDP forward manager. Host sockets are nonblocking and pumped
 * by one event-loop timer (10 ms); Yggdrasil datagrams enter through
 * ygg_udp_forward_input() from the gateway receive path. */
#include "yggstack/udp_forward.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET fwd_socket;
#define FWD_INVALID_SOCKET INVALID_SOCKET
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
typedef int fwd_socket;
#define FWD_INVALID_SOCKET (-1)
#endif

#define UDPFWD_POLL_INTERVAL_MS 2u /* was 10ms (T13) */
#define UDPFWD_SEGMENT_CAPACITY 65535u
#define UDPFWD_FLOW_PORT_BASE 41000u

typedef struct udpfwd_entry {
    ygg_udp_forward_spec spec;
    fwd_socket host;          /* local: bound listener; remote: unused */
    uint16_t bound_port;
} udpfwd_entry;

typedef struct udpfwd_flow {
    int used;
    int remote;
    size_t entry_index;
    uint8_t ygg_addr[16];     /* remote: ygg client; local: ygg target */
    uint16_t ygg_port;        /* remote: ygg client port; local: our source port */
    uint32_t client_ipv4;     /* local: host client */
    uint16_t client_port;
    fwd_socket host;          /* remote: socket connected to target */
    uint64_t last_used_ms;
} udpfwd_flow;

struct ygg_udp_forward_mgr {
    ygg_event_loop *loop;
    ygg_netif *netif;
    udpfwd_entry entries[YGG_UDP_FORWARD_MAX];
    size_t entry_count;
    udpfwd_flow flows[YGG_UDP_FORWARD_MAX_FLOWS];
    ygg_event_id timer_id;
    int started;
    uint8_t *packet_buffer; /* one shared scratch: ip6 packet + udp segment */
};

static int socket_last_error(void)
{
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

static int socket_would_block(int error)
{
#ifdef _WIN32
    return error == WSAEWOULDBLOCK || error == WSAEINTR ||
           error == WSAEINPROGRESS;
#else
    return error == EWOULDBLOCK || error == EAGAIN || error == EINTR ||
           error == EINPROGRESS;
#endif
}

static void socket_close(fwd_socket socket)
{
    if (socket == FWD_INVALID_SOCKET)
        return;
#ifdef _WIN32
    (void)closesocket(socket);
#else
    (void)close(socket);
#endif
}

static int socket_set_nonblocking(fwd_socket socket)
{
#ifdef _WIN32
    u_long enabled = 1;
    return ioctlsocket(socket, FIONBIO, &enabled) == 0;
#else
    int flags = fcntl(socket, F_GETFL, 0);
    return flags >= 0 && fcntl(socket, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static fwd_socket udp_socket_bind(uint32_t ipv4_host_order, uint16_t port,
                                  uint16_t *bound_port, int *os_error_out)
{
    struct sockaddr_in address;
    fwd_socket handle;
    socklen_t length = (socklen_t)sizeof address;
    if (os_error_out != NULL)
        *os_error_out = 0;
    handle = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (handle == FWD_INVALID_SOCKET) {
        if (os_error_out != NULL)
            *os_error_out = socket_last_error();
        return FWD_INVALID_SOCKET;
    }
    {
        int enabled = 1;
        (void)setsockopt(handle, SOL_SOCKET, SO_REUSEADDR,
                         (const char *)&enabled, sizeof enabled);
    }
    if (!socket_set_nonblocking(handle)) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(ipv4_host_order);
    if (bind(handle, (const struct sockaddr *)&address, sizeof address) != 0) {
        if (os_error_out != NULL)
            *os_error_out = socket_last_error();
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    if (getsockname(handle, (struct sockaddr *)&address, &length) != 0) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    *bound_port = ntohs(address.sin_port);
    return handle;
}

static fwd_socket udp_socket_connect(uint32_t ipv4_host_order, uint16_t port)
{
    struct sockaddr_in address;
    fwd_socket handle;
    handle = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (handle == FWD_INVALID_SOCKET)
        return FWD_INVALID_SOCKET;
    if (!socket_set_nonblocking(handle)) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(ipv4_host_order);
    if (connect(handle, (const struct sockaddr *)&address,
                sizeof address) != 0) {
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    return handle;
}

/* Scratch layout: [recv][segment][packet]; the payload handed to send_ygg
 * may live in the recv region, so the segment and packet regions are kept
 * strictly separate from it. */
static int send_ygg(ygg_udp_forward_mgr *mgr, uint16_t source_port,
                    const uint8_t destination[16], uint16_t destination_port,
                    const void *payload, size_t payload_length)
{
    size_t segment_length = 0, packet_length = 0;
    uint8_t *segment = mgr->packet_buffer + UDPFWD_SEGMENT_CAPACITY;
    uint8_t *packet = mgr->packet_buffer + 2u * UDPFWD_SEGMENT_CAPACITY + 16u;
    ygg_ip6_result result;
    if (payload_length > 65507u)
        return 0;
    result = ygg_udp_build(segment, UDPFWD_SEGMENT_CAPACITY, &segment_length,
                           ygg_netif_address(mgr->netif), destination,
                           source_port, destination_port, payload,
                           payload_length);
    if (result != YGG_IP6_OK)
        return 0;
    result = ygg_ip6_build(packet, UDPFWD_SEGMENT_CAPACITY + 40u,
                           &packet_length, ygg_netif_address(mgr->netif),
                           destination, 0, 0, YGG_IP6_NH_UDP,
                           YGG_IP6_DEFAULT_HOP_LIMIT, segment, segment_length);
    if (result != YGG_IP6_OK)
        return 0;
    return ygg_netif_send(mgr->netif, packet, packet_length) >= 0;
}

static udpfwd_flow *flow_alloc(ygg_udp_forward_mgr *mgr, int remote,
                               size_t entry_index, uint64_t now_ms)
{
    size_t i;
    uint16_t port = UDPFWD_FLOW_PORT_BASE;
    udpfwd_flow *flow;
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++) {
        if (!mgr->flows[i].used) {
            flow = &mgr->flows[i];
            memset(flow, 0, sizeof *flow);
            flow->used = 1;
            flow->remote = remote;
            flow->entry_index = entry_index;
            flow->host = FWD_INVALID_SOCKET;
            flow->last_used_ms = now_ms;
            if (!remote) {
                /* unique ygg source port, avoiding entries and live flows */
                size_t j;
                int taken;
                do {
                    taken = 0;
                    for (j = 0; j < mgr->entry_count; j++)
                        if (mgr->entries[j].spec.ygg_port == port)
                            taken = 1;
                    for (j = 0; j < YGG_UDP_FORWARD_MAX_FLOWS; j++)
                        if (mgr->flows[j].used && &mgr->flows[j] != flow &&
                            mgr->flows[j].ygg_port == port)
                            taken = 1;
                    if (taken)
                        port++;
                } while (taken && port != 0);
                flow->ygg_port = port;
            }
            return flow;
        }
    }
    return NULL;
}

static void flow_gc(ygg_udp_forward_mgr *mgr, uint64_t now_ms)
{
    size_t i;
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++) {
        udpfwd_flow *flow = &mgr->flows[i];
        if (flow->used &&
            now_ms - flow->last_used_ms >= YGG_UDP_FORWARD_FLOW_IDLE_MS) {
            if (flow->host != FWD_INVALID_SOCKET)
                socket_close(flow->host);
            memset(flow, 0, sizeof *flow);
            flow->host = FWD_INVALID_SOCKET;
        }
    }
}

static void tick(ygg_event_loop *loop, ygg_event_id timer_id, void *context)
{
    ygg_udp_forward_mgr *mgr = (ygg_udp_forward_mgr *)context;
    uint64_t now_ms = iw_now_ms();
    uint8_t *scratch = mgr->packet_buffer;
    size_t i;
    (void)loop;
    (void)timer_id;

    for (i = 0; i < mgr->entry_count; i++) {
        udpfwd_entry *entry = &mgr->entries[i];
        if (!entry->spec.remote && entry->host != FWD_INVALID_SOCKET) {
            /* local-udp: drain datagrams from host clients */
            for (;;) {
                struct sockaddr_in client;
                socklen_t client_length = (socklen_t)sizeof client;
                int received = recvfrom(entry->host, (char *)scratch,
                                        (int)UDPFWD_SEGMENT_CAPACITY, 0,
                                        (struct sockaddr *)&client,
                                        &client_length);
                udpfwd_flow *flow = NULL;
                size_t f;
                if (received < 0)
                    break; /* EWOULDBLOCK/error; zero-length datagrams are
                              forwarded like Go's local-udp direction */
                for (f = 0; f < YGG_UDP_FORWARD_MAX_FLOWS; f++) {
                    udpfwd_flow *candidate = &mgr->flows[f];
                    if (candidate->used && !candidate->remote &&
                        candidate->entry_index == i &&
                        candidate->client_ipv4 ==
                            ntohl(client.sin_addr.s_addr) &&
                        candidate->client_port == ntohs(client.sin_port)) {
                        flow = candidate;
                        break;
                    }
                }
                if (flow == NULL) {
                    flow = flow_alloc(mgr, 0, i, now_ms);
                    if (flow == NULL)
                        break;
                    flow->client_ipv4 = ntohl(client.sin_addr.s_addr);
                    flow->client_port = ntohs(client.sin_port);
                    memcpy(flow->ygg_addr, entry->spec.ygg_target, 16);
                }
                flow->last_used_ms = now_ms;
                (void)send_ygg(mgr, flow->ygg_port, flow->ygg_addr,
                               entry->spec.ygg_port, scratch,
                               (size_t)received);
            }
        }
    }

    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++) {
        udpfwd_flow *flow = &mgr->flows[i];
        if (flow->used && flow->remote && flow->host != FWD_INVALID_SOCKET) {
            /* remote-udp: drain replies from the host target */
            int received = recv(flow->host, (char *)scratch,
                                (int)UDPFWD_SEGMENT_CAPACITY, 0);
            if (received >= 0) {
                udpfwd_entry *entry = &mgr->entries[flow->entry_index];
                flow->last_used_ms = now_ms;
                /* Go's ReverseProxyUDP drops zero-length reads (n > 0
                 * gate) on this host-to-ygg return path; mirror it. */
                if (received > 0)
                    (void)send_ygg(mgr, entry->spec.ygg_port, flow->ygg_addr,
                                   flow->ygg_port, scratch, (size_t)received);
            } else if (received < 0 && !socket_would_block(socket_last_error())) {
                /* Free the flow entirely: keeping it with an invalid socket
                 * would blackhole the client's datagrams until the idle GC. */
                socket_close(flow->host);
                memset(flow, 0, sizeof *flow);
                flow->host = FWD_INVALID_SOCKET;
            }
        }
    }

    flow_gc(mgr, now_ms);
    if (mgr->started)
        (void)ygg_event_loop_add_timer(mgr->loop, UDPFWD_POLL_INTERVAL_MS,
                                       tick, mgr, &mgr->timer_id);
}

ygg_udp_forward_mgr *ygg_udp_forward_create(ygg_event_loop *loop,
                                            ygg_netif *netif)
{
    ygg_udp_forward_mgr *mgr;
    size_t i;
    if (loop == NULL || netif == NULL)
        return NULL;
    mgr = (ygg_udp_forward_mgr *)calloc(1, sizeof *mgr);
    if (mgr == NULL)
        return NULL;
    mgr->packet_buffer =
        (uint8_t *)malloc((size_t)UDPFWD_SEGMENT_CAPACITY * 3u + 64u);
    if (mgr->packet_buffer == NULL) {
        free(mgr);
        return NULL;
    }
    mgr->loop = loop;
    mgr->netif = netif;
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++)
        mgr->flows[i].host = FWD_INVALID_SOCKET;
    return mgr;
}

int ygg_udp_forward_add(ygg_udp_forward_mgr *mgr,
                        const ygg_udp_forward_spec *spec)
{
    if (mgr == NULL || spec == NULL || mgr->started)
        return 0;
    if (mgr->entry_count >= YGG_UDP_FORWARD_MAX)
        return 0;
    mgr->entries[mgr->entry_count].spec = *spec;
    mgr->entries[mgr->entry_count].host = FWD_INVALID_SOCKET;
    mgr->entry_count++;
    return 1;
}

static int udp_forward_ensure_timer(ygg_udp_forward_mgr *mgr)
{
    if (mgr->timer_id != 0)
        return 1;
    mgr->started = 1;
    return ygg_event_loop_add_timer(mgr->loop, UDPFWD_POLL_INTERVAL_MS, tick,
                                    mgr, &mgr->timer_id) == YGG_EVENT_LOOP_OK;
}

int ygg_udp_forward_start_one(ygg_udp_forward_mgr *mgr, size_t index,
                              int *os_error_out)
{
    udpfwd_entry *entry;
    if (os_error_out != NULL)
        *os_error_out = 0;
    if (mgr == NULL || index >= mgr->entry_count)
        return 0;
    entry = &mgr->entries[index];
    if (entry->spec.remote) {
        size_t j;
        if (entry->spec.ygg_port == 0)
            return 0;
        /* Go/gVisor ListenUDP fails on a duplicate ygg port; mirror
         * it (the input scan would otherwise shadow the first). */
        for (j = 0; j < index; j++) {
            if (mgr->entries[j].spec.remote &&
                mgr->entries[j].spec.ygg_port == entry->spec.ygg_port)
                return 0;
        }
    } else if (entry->host == FWD_INVALID_SOCKET) {
        entry->host = udp_socket_bind(entry->spec.listen_ipv4_host_order,
                                      entry->spec.listen_port,
                                      &entry->bound_port, os_error_out);
        if (entry->host == FWD_INVALID_SOCKET)
            return 0;
    }
    return udp_forward_ensure_timer(mgr);
}

int ygg_udp_forward_start(ygg_udp_forward_mgr *mgr)
{
    size_t i;
    if (mgr == NULL)
        return 0;
    for (i = 0; i < mgr->entry_count; i++)
        if (!ygg_udp_forward_start_one(mgr, i, NULL))
            return 0;
    return udp_forward_ensure_timer(mgr);
}

int ygg_udp_forward_input(ygg_udp_forward_mgr *mgr,
                          const ygg_ip6_view *packet,
                          const ygg_udp_view *udp)
{
    size_t i;
    uint64_t now_ms = iw_now_ms();
    if (mgr == NULL || packet == NULL || udp == NULL)
        return 0;

    /* remote-udp listen ports */
    for (i = 0; i < mgr->entry_count; i++) {
        udpfwd_entry *entry = &mgr->entries[i];
        udpfwd_flow *flow = NULL;
        size_t f;
        if (!entry->spec.remote || entry->spec.ygg_port != udp->destination_port)
            continue;
        for (f = 0; f < YGG_UDP_FORWARD_MAX_FLOWS; f++) {
            udpfwd_flow *candidate = &mgr->flows[f];
            if (candidate->used && candidate->remote &&
                candidate->entry_index == i &&
                candidate->ygg_port == udp->source_port &&
                memcmp(candidate->ygg_addr, packet->source, 16) == 0) {
                flow = candidate;
                break;
            }
        }
        if (flow == NULL) {
            flow = flow_alloc(mgr, 1, i, now_ms);
            if (flow == NULL)
                return 1; /* consumed but dropped: table full */
            memcpy(flow->ygg_addr, packet->source, 16);
            flow->ygg_port = udp->source_port;
            flow->host = udp_socket_connect(entry->spec.host_ipv4_host_order,
                                            entry->spec.host_port);
            if (flow->host == FWD_INVALID_SOCKET) {
                flow->used = 0;
                return 1;
            }
        }
        flow->last_used_ms = now_ms;
        if (flow->host == FWD_INVALID_SOCKET) {
            flow->host = udp_socket_connect(entry->spec.host_ipv4_host_order,
                                            entry->spec.host_port);
            if (flow->host == FWD_INVALID_SOCKET) {
                memset(flow, 0, sizeof *flow);
                flow->host = FWD_INVALID_SOCKET;
                return 1;
            }
        }
        if (udp->payload_length > 0)
            (void)send(flow->host, (const char *)udp->payload,
                       (int)udp->payload_length, 0);
        return 1;
    }

    /* local-udp flow replies (our assigned source ports) */
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++) {
        udpfwd_flow *flow = &mgr->flows[i];
        udpfwd_entry *entry;
        struct sockaddr_in client;
        if (!flow->used || flow->remote || flow->ygg_port != udp->destination_port)
            continue;
        entry = &mgr->entries[flow->entry_index];
        if (entry->spec.remote || entry->host == FWD_INVALID_SOCKET)
            continue;
        /* accept replies from the target address */
        if (memcmp(flow->ygg_addr, packet->source, 16) != 0)
            continue;
        memset(&client, 0, sizeof client);
        client.sin_family = AF_INET;
        client.sin_port = htons(flow->client_port);
        client.sin_addr.s_addr = htonl(flow->client_ipv4);
        flow->last_used_ms = now_ms;
        /* Go's ReverseProxyUDP drops zero-length reads (n > 0 gate) on
         * this ygg-to-host return path; mirror it. */
        if (udp->payload_length > 0)
            (void)sendto(entry->host, (const char *)udp->payload,
                         (int)udp->payload_length, 0,
                         (const struct sockaddr *)&client, sizeof client);
        return 1;
    }
    return 0;
}

size_t ygg_udp_forward_local_count(const ygg_udp_forward_mgr *mgr)
{
    size_t i, count = 0;
    if (mgr == NULL)
        return 0;
    for (i = 0; i < mgr->entry_count; i++)
        if (!mgr->entries[i].spec.remote)
            count++;
    return count;
}

uint16_t ygg_udp_forward_local_bound_port(const ygg_udp_forward_mgr *mgr,
                                          size_t ordinal)
{
    size_t i;
    if (mgr == NULL)
        return 0;
    for (i = 0; i < mgr->entry_count; i++) {
        if (mgr->entries[i].spec.remote)
            continue;
        if (ordinal == 0)
            return mgr->entries[i].bound_port;
        ordinal--;
    }
    return 0;
}

size_t ygg_udp_forward_count(const ygg_udp_forward_mgr *mgr)
{
    return mgr != NULL ? mgr->entry_count : 0;
}

uint16_t ygg_udp_forward_local_port(const ygg_udp_forward_mgr *mgr,
                                    size_t index)
{
    if (mgr == NULL || index >= mgr->entry_count)
        return 0;
    return mgr->entries[index].bound_port;
}

void ygg_udp_forward_destroy(ygg_udp_forward_mgr *mgr)
{
    size_t i;
    if (mgr == NULL)
        return;
    mgr->started = 0;
    if (mgr->timer_id != 0)
        (void)ygg_event_loop_cancel_timer(mgr->loop, mgr->timer_id);
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++)
        if (mgr->flows[i].host != FWD_INVALID_SOCKET)
            socket_close(mgr->flows[i].host);
    for (i = 0; i < mgr->entry_count; i++)
        if (mgr->entries[i].host != FWD_INVALID_SOCKET)
            socket_close(mgr->entries[i].host);
    free(mgr->packet_buffer);
    free(mgr);
}

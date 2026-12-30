/* yggstack-c: UDP forward manager. Host sockets are nonblocking and pumped
 * by one event-loop timer (10 ms); Yggdrasil datagrams enter through
 * ygg_udp_forward_input() from the gateway receive path. */
#include "yggstack/udp_forward.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"
#include "yggdrasil/addr.h"

#include <stdarg.h>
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
#define UDPFWD_FLOW_PORT_BASE 16000u /* gVisor ports.firstEphemeral */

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
    int read_poisoned;        /* remote: host recv died (Go's reverse
                                 goroutine exited, so replies stop);
                                 the session lives until a write
                                 fails (YS-12) */
} udpfwd_flow;

struct ygg_udp_forward_mgr {
    ygg_event_loop *loop;
    ygg_netif *netif;
    ygg_udp_forward_log_fn log_fn;
    void *log_ctx;
    udpfwd_entry entries[YGG_UDP_FORWARD_MAX];
    size_t entry_count;
    udpfwd_flow flows[YGG_UDP_FORWARD_MAX_FLOWS];
    ygg_event_id timer_id;
    int started;
    uint8_t *packet_buffer; /* one shared scratch: ip6 packet + udp segment */
};


/* ---- Go driver log parity (TODO cycle 10) ---- */

static void udpfwd_logf(ygg_udp_forward_mgr *mgr, int level,
                        const char *format, ...)
{
    char message[512];
    va_list arguments;
    if (mgr == NULL || mgr->log_fn == NULL)
        return;
    va_start(arguments, format);
    (void)vsnprintf(message, sizeof message, format, arguments);
    va_end(arguments);
    mgr->log_fn(mgr->log_ctx, level, message);
}

static void format_ipv4_host_order(uint32_t address, char output[16])
{
    (void)snprintf(output, 16, "%u.%u.%u.%u", (unsigned)(address >> 24),
                   (unsigned)((address >> 16) & 0xffu),
                   (unsigned)((address >> 8) & 0xffu),
                   (unsigned)(address & 0xffu));
}

/* Go net.JoinHostPort(ip, port) spelling. */
static void format_ygg_hostport(const uint8_t address[16], long long port,
                                char *output, size_t capacity)
{
    static const uint8_t mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                              0xff, 0xff};
    if (memcmp(address, mapped_prefix, sizeof mapped_prefix) == 0) {
        char dotted[16];
        (void)snprintf(dotted, sizeof dotted, "%u.%u.%u.%u",
                       (unsigned)address[12], (unsigned)address[13],
                       (unsigned)address[14], (unsigned)address[15]);
        (void)snprintf(output, capacity, "%s:%lld", dotted, port);
        return;
    }
    {
        char ip[46];
        ygg_addr_format(address, ip);
        (void)snprintf(output, capacity, "[%s]:%lld", ip, port);
    }
}

/* Go syscall error spellings for host dial/write failures. */
static const char *go_errno_text(int error)
{
    static char buffer[96];
#ifdef _WIN32
    switch (error) {
    case WSAECONNREFUSED: return "connection refused";
    case WSAETIMEDOUT: return "connection timed out";
    case WSAEHOSTUNREACH: return "no route to host";
    case WSAENETUNREACH: return "network is unreachable";
    case WSAECONNRESET: return "connection reset by peer";
    case WSAEACCES: return "permission denied";
    case WSAEINVAL: return "invalid argument";
    default: break;
    }
    (void)snprintf(buffer, sizeof buffer, "winsock error %d", error);
    return buffer;
#else
    switch (error) {
    case ECONNREFUSED: return "connection refused";
    case ETIMEDOUT: return "connection timed out";
    case EHOSTUNREACH: return "no route to host";
    case ENETUNREACH: return "network is unreachable";
    case ECONNRESET: return "connection reset by peer";
    case EACCES: return "permission denied";
    case EINVAL: return "invalid argument";
    default: break;
    }
    (void)snprintf(buffer, sizeof buffer, "%s", strerror(error));
    if (buffer[0] >= 'A' && buffer[0] <= 'Z')
        buffer[0] = (char)(buffer[0] - 'A' + 'a');
    return buffer;
#endif
}

static void log_udp_connect_failure(ygg_udp_forward_mgr *mgr,
                                    const ygg_udp_forward_spec *spec,
                                    int error_code)
{
    char mapped[64];
    if (spec->host_is_ipv6) {
        format_ygg_hostport(spec->host_ipv6, spec->host_port, mapped,
                            sizeof mapped);
    } else {
        char dotted[16];
        format_ipv4_host_order(spec->host_ipv4_host_order, dotted);
        (void)snprintf(mapped, sizeof mapped, "%s:%d", dotted,
                       spec->host_port);
    }
    udpfwd_logf(mgr, YGG_UDP_FORWARD_LOG_ERROR,
                "Failed to connect to %s: dial udp %s: connect: %s",
                mapped, mapped, go_errno_text(error_code));
}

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

static fwd_socket udp_socket_connect(const ygg_udp_forward_spec *spec,
                                     int *error_out)
{
    fwd_socket handle;
    if (error_out != NULL)
        *error_out = 0;
    /* net.DialUDP range-checks the target port, like DialTCP (YS-25). */
    if (spec->host_port < 0 || spec->host_port > 65535) {
        if (error_out != NULL)
#ifdef _WIN32
            *error_out = WSAEINVAL;
#else
            *error_out = EINVAL;
#endif
        return FWD_INVALID_SOCKET;
    }
    handle = socket(spec->host_is_ipv6 ? AF_INET6 : AF_INET,
                    SOCK_DGRAM, IPPROTO_UDP);
    if (handle == FWD_INVALID_SOCKET) {
        if (error_out != NULL)
            *error_out = socket_last_error();
        return FWD_INVALID_SOCKET;
    }
    if (!socket_set_nonblocking(handle)) {
        if (error_out != NULL)
            *error_out = socket_last_error();
        socket_close(handle);
        return FWD_INVALID_SOCKET;
    }
    if (spec->host_is_ipv6) {
        struct sockaddr_in6 address6;
        memset(&address6, 0, sizeof address6);
        address6.sin6_family = AF_INET6;
        address6.sin6_port = htons((uint16_t)spec->host_port);
        memcpy(&address6.sin6_addr, spec->host_ipv6, 16);
        if (connect(handle, (const struct sockaddr *)&address6,
                    sizeof address6) != 0) {
            if (error_out != NULL)
                *error_out = socket_last_error();
            socket_close(handle);
            return FWD_INVALID_SOCKET;
        }
        return handle;
    }
    {
        struct sockaddr_in address;
        memset(&address, 0, sizeof address);
        address.sin_family = AF_INET;
        address.sin_port = htons((uint16_t)spec->host_port);
        address.sin_addr.s_addr = htonl(spec->host_ipv4_host_order);
        if (connect(handle, (const struct sockaddr *)&address,
                    sizeof address) != 0) {
            if (error_out != NULL)
                *error_out = socket_last_error();
            socket_close(handle);
            return FWD_INVALID_SOCKET;
        }
    }
    return handle;
}

/* Scratch layout: [recv][segment][packet]; the payload handed to send_ygg
 * may live in the recv region, so the segment and packet regions are kept
 * strictly separate from it. */
static int send_ygg_ex(ygg_udp_forward_mgr *mgr, uint16_t source_port,
                       const uint8_t destination[16], uint16_t destination_port,
                       const void *payload, size_t payload_length,
                       const char **error_text_out)
{
    size_t segment_length = 0, packet_length = 0;
    uint8_t *segment = mgr->packet_buffer + UDPFWD_SEGMENT_CAPACITY;
    uint8_t *packet = mgr->packet_buffer + 2u * UDPFWD_SEGMENT_CAPACITY + 16u;
    ygg_ip6_result result;
    if (payload_length > 65507u) {
        if (error_text_out != NULL)
            *error_text_out = "message too long";
        return 0;
    }
    result = ygg_udp_build(segment, UDPFWD_SEGMENT_CAPACITY, &segment_length,
                           ygg_netif_address(mgr->netif), destination,
                           source_port, destination_port, payload,
                           payload_length);
    if (result != YGG_IP6_OK) {
        if (error_text_out != NULL)
            *error_text_out = "message too long";
        return 0;
    }
    result = ygg_ip6_build(packet, UDPFWD_SEGMENT_CAPACITY + 40u,
                           &packet_length, ygg_netif_address(mgr->netif),
                           destination, 0, 0, YGG_IP6_NH_UDP,
                           YGG_IP6_DEFAULT_HOP_LIMIT, segment, segment_length);
    if (result != YGG_IP6_OK) {
        if (error_text_out != NULL)
            *error_text_out = "message too long";
        return 0;
    }
    {
        ygg_netif_result send_result =
            ygg_netif_send(mgr->netif, packet, packet_length);
        if (send_result >= 0)
            return 1;
        if (error_text_out != NULL)
            *error_text_out = send_result == YGG_NETIF_ERR_MTU
                                  ? "message too long"
                                  : "no route to host";
        return 0;
    }
}

static int send_ygg(ygg_udp_forward_mgr *mgr, uint16_t source_port,
                    const uint8_t destination[16], uint16_t destination_port,
                    const void *payload, size_t payload_length)
{
    return send_ygg_ex(mgr, source_port, destination, destination_port,
                       payload, payload_length, NULL);
}

static udpfwd_flow *flow_alloc(ygg_udp_forward_mgr *mgr, int remote,
                               size_t entry_index)
{
    size_t i;
    uint16_t port = UDPFWD_FLOW_PORT_BASE;
    udpfwd_flow *flow;
    {
        /* Random starting point like gVisor PickEphemeralPort; the
         * taken-check below then probes upward for a free port. */
        uint8_t random_start[2];
        iw_random_bytes(random_start, sizeof random_start);
        port = (uint16_t)(UDPFWD_FLOW_PORT_BASE +
                          (((unsigned)random_start[0] << 8) | random_start[1]) %
                              (65535u - UDPFWD_FLOW_PORT_BASE + 1u));
    }
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++) {
        if (!mgr->flows[i].used) {
            flow = &mgr->flows[i];
            memset(flow, 0, sizeof *flow);
            flow->used = 1;
            flow->remote = remote;
            flow->entry_index = entry_index;
            flow->host = FWD_INVALID_SOCKET;
            if (!remote) {
                /* unique ygg source port, avoiding entries and live flows */
                size_t j;
                int taken;
                do {
                    taken = 0;
                    for (j = 0; j < mgr->entry_count; j++)
                        if ((uint16_t)mgr->entries[j].spec.ygg_port == port)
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

static void tick(ygg_event_loop *loop, ygg_event_id timer_id, void *context)
{
    ygg_udp_forward_mgr *mgr = (ygg_udp_forward_mgr *)context;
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
                    char dotted[16];
                    flow = flow_alloc(mgr, 0, i);
                    if (flow == NULL)
                        break;
                    flow->client_ipv4 = ntohl(client.sin_addr.s_addr);
                    flow->client_port = ntohs(client.sin_port);
                    memcpy(flow->ygg_addr, entry->spec.ygg_target, 16);
                    format_ipv4_host_order(flow->client_ipv4, dotted);
                    udpfwd_logf(mgr, YGG_UDP_FORWARD_LOG_DEBUG,
                                "Creating new session for %s:%u", dotted,
                                (unsigned)flow->client_port);
                }
                {
                    const char *write_error = "network is unreachable";
                    if (!send_ygg_ex(mgr, flow->ygg_port, flow->ygg_addr,
                                     (uint16_t)entry->spec.ygg_port, scratch,
                                     (size_t)received, &write_error)) {
                        /* Go: Debugf + close + delete on gonet write
                         * failure (YS-13; effectively unreachable). */
                        char local_text[64];
                        char remote_text[64];
                        format_ygg_hostport(ygg_netif_address(mgr->netif),
                                            flow->ygg_port, local_text,
                                            sizeof local_text);
                        format_ygg_hostport(flow->ygg_addr,
                                            (long long)(uint16_t)entry->spec.ygg_port,
                                            remote_text, sizeof remote_text);
                        udpfwd_logf(mgr, YGG_UDP_FORWARD_LOG_DEBUG,
                                    "Cannot write from yggdrasil to udp "
                                    "listener: \"write udp %s->%s: %s\"",
                                    local_text, remote_text, write_error);
                        memset(flow, 0, sizeof *flow);
                        flow->host = FWD_INVALID_SOCKET;
                    }
                }
            }
        }
    }

    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++) {
        udpfwd_flow *flow = &mgr->flows[i];
        if (flow->used && flow->remote && !flow->read_poisoned &&
            flow->host != FWD_INVALID_SOCKET) {
            /* remote-udp: drain replies from the host target */
            int received = recv(flow->host, (char *)scratch,
                                (int)UDPFWD_SEGMENT_CAPACITY, 0);
            if (received >= 0) {
                udpfwd_entry *entry = &mgr->entries[flow->entry_index];
                /* Go's ReverseProxyUDP drops zero-length reads (n > 0
                 * gate) on this host-to-ygg return path; mirror it. */
                if (received > 0)
                    (void)send_ygg(mgr, (uint16_t)entry->spec.ygg_port, flow->ygg_addr,
                                   flow->ygg_port, scratch, (size_t)received);
            } else if (received < 0 && !socket_would_block(socket_last_error())) {
                /* Go's ReverseProxyUDP goroutine exits on the first read
                 * error (e.g. ICMP port-unreachable) but the session
                 * stays until the driver write fails; mark poisoned and
                 * let the write path log + delete (cycle 10). */
                flow->read_poisoned = 1;
            }
        }
    }

    if (mgr->started)
        (void)ygg_event_loop_add_timer(mgr->loop, UDPFWD_POLL_INTERVAL_MS,
                                       tick, mgr, &mgr->timer_id);
}

void ygg_udp_forward_set_logger(ygg_udp_forward_mgr *mgr,
                                ygg_udp_forward_log_fn fn, void *context)
{
    if (mgr == NULL)
        return;
    mgr->log_fn = fn;
    mgr->log_ctx = context;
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
                                      (uint16_t)entry->spec.listen_port,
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
    if (mgr == NULL || packet == NULL || udp == NULL)
        return 0;

    /* gVisor's NIC registers only the node address; datagrams to the
     * node's subnet (or anywhere else) never reach a forward (YS-27). */
    if (memcmp(packet->destination, ygg_netif_address(mgr->netif), 16) != 0)
        return 0;

    /* remote-udp listen ports */
    for (i = 0; i < mgr->entry_count; i++) {
        udpfwd_entry *entry = &mgr->entries[i];
        udpfwd_flow *flow = NULL;
        size_t f;
        if (!entry->spec.remote ||
            (uint16_t)entry->spec.ygg_port != udp->destination_port)
            continue;
        /* Go remote-udp: zero-length datagrams are skipped before
         * any session lookup/creation (YS-10). */
        if (udp->payload_length == 0)
            return 1;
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
            char peer_text[64];
            int connect_error = 0;
            flow = flow_alloc(mgr, 1, i);
            if (flow == NULL)
                return 1; /* consumed but dropped: table full */
            memcpy(flow->ygg_addr, packet->source, 16);
            flow->ygg_port = udp->source_port;
            format_ygg_hostport(flow->ygg_addr, flow->ygg_port, peer_text,
                                sizeof peer_text);
            udpfwd_logf(mgr, YGG_UDP_FORWARD_LOG_DEBUG,
                        "Creating new session for %s", peer_text);
            flow->host = udp_socket_connect(&entry->spec, &connect_error);
            if (flow->host == FWD_INVALID_SOCKET) {
                log_udp_connect_failure(mgr, &entry->spec, connect_error);
                flow->used = 0;
                return 1;
            }
        }
        if (flow->host == FWD_INVALID_SOCKET) {
            int connect_error = 0;
            flow->host = udp_socket_connect(&entry->spec, &connect_error);
            if (flow->host == FWD_INVALID_SOCKET) {
                log_udp_connect_failure(mgr, &entry->spec, connect_error);
                memset(flow, 0, sizeof *flow);
                flow->host = FWD_INVALID_SOCKET;
                return 1;
            }
        }
        int send_error = 0;
        /* Go's driver writes regardless of the dead reverse goroutine;
         * only an actual write failure deletes the session (YS-12). */
        if (udp->payload_length > 0 &&
            send(flow->host, (const char *)udp->payload,
                 (int)udp->payload_length, 0) < 0)
            send_error = socket_last_error();
        if (send_error != 0) {
            /* Mirror the Go driver: debug-log, close the session, drop
             * the datagram (the next one creates a fresh session). */
            int error = send_error;
            struct sockaddr_in local_address;
            socklen_t local_length = (socklen_t)sizeof local_address;
            char local_text[24];
            char dotted[16];
            char mapped[64];
            (void)snprintf(local_text, sizeof local_text, "127.0.0.1:0");
            if (getsockname(flow->host,
                            (struct sockaddr *)&local_address,
                            &local_length) == 0) {
                format_ipv4_host_order(ntohl(local_address.sin_addr.s_addr),
                                       dotted);
                (void)snprintf(local_text, sizeof local_text, "%s:%u",
                               dotted,
                               (unsigned)ntohs(local_address.sin_port));
            }
            if (entry->spec.host_is_ipv6) {
                format_ygg_hostport(entry->spec.host_ipv6,
                                    entry->spec.host_port, mapped,
                                    sizeof mapped);
            } else {
                format_ipv4_host_order(entry->spec.host_ipv4_host_order,
                                       dotted);
                (void)snprintf(mapped, sizeof mapped, "%s:%d", dotted,
                               entry->spec.host_port);
            }
            udpfwd_logf(mgr, YGG_UDP_FORWARD_LOG_DEBUG,
                        "Cannot write from yggdrasil to udp listener: "
                        "\"write udp %s->%s: write: %s\"",
                        local_text, mapped, go_errno_text(error));
            socket_close(flow->host);
            memset(flow, 0, sizeof *flow);
            flow->host = FWD_INVALID_SOCKET;
        }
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
        /* accept replies from the target address:port only; Go's
         * gonet conn is connected to the exact mapped target (YS-11) */
        if (memcmp(flow->ygg_addr, packet->source, 16) != 0 ||
            udp->source_port != (uint16_t)entry->spec.ygg_port)
            continue;
        memset(&client, 0, sizeof client);
        client.sin_family = AF_INET;
        client.sin_port = htons(flow->client_port);
        client.sin_addr.s_addr = htonl(flow->client_ipv4);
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
    /* Go's remote-udp driver logs "udp readFrom error: EOF" (debug)
     * per ReadFrom failure; the closed listener at shutdown makes it
     * spin. Mirror the first occurrence per remote entry (YS-13). */
    if (mgr->started) {
        size_t i;
        for (i = 0; i < mgr->entry_count; i++) {
            if (mgr->entries[i].spec.remote)
                udpfwd_logf(mgr, YGG_UDP_FORWARD_LOG_DEBUG,
                            "udp readFrom error: EOF");
        }
    }
    for (i = 0; i < YGG_UDP_FORWARD_MAX_FLOWS; i++)
        if (mgr->flows[i].host != FWD_INVALID_SOCKET)
            socket_close(mgr->flows[i].host);
    for (i = 0; i < mgr->entry_count; i++)
        if (mgr->entries[i].host != FWD_INVALID_SOCKET)
            socket_close(mgr->entries[i].host);
    free(mgr->packet_buffer);
    free(mgr);
}

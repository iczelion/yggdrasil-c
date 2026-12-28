/* yggdrasil-c: host UDP endpoint - TUN-less Core.ReadFrom delivery.
 * See include/yggdrasil/hostudp.h for the wire and attach semantics. */
#include "yggdrasil/hostudp.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/ip6.h"

#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET hostudp_socket;
#define HOSTUDP_INVALID_SOCKET INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int hostudp_socket;
#define HOSTUDP_INVALID_SOCKET (-1)
#endif

#define HOSTUDP_MAX_DATAGRAM 65535u
#define HOSTUDP_PUMP_BATCH 64

struct ygg_hostudp {
    ygg_node *node;
    ygg_netif *netif;
    hostudp_socket sock;
    struct sockaddr_in app; /* attached host application (last sender) */
    int attached;
    unsigned long injected;
    unsigned long delivered;
    unsigned long dropped_no_app;
    unsigned long rejected;
};

static void socket_close(hostudp_socket sock)
{
    if (sock == HOSTUDP_INVALID_SOCKET)
        return;
#ifdef _WIN32
    (void)closesocket(sock);
#else
    (void)close(sock);
#endif
}

static void set_error(ygg_hostudp_error *error, const char *field,
                      const char *message)
{
    if (error == NULL)
        return;
    snprintf(error->field, sizeof error->field, "%s", field);
    snprintf(error->message, sizeof error->message, "%s", message);
}

static int hostudp_route(void *context, const uint8_t destination[16],
                         uint8_t peer_key_out[32])
{
    ygg_hostudp *ep = (ygg_hostudp *)context;
    return ygg_node_route(ep->node, destination, peer_key_out);
}

static int hostudp_transmit(void *context, const uint8_t peer_key[32],
                            const uint8_t *packet, size_t length)
{
    ygg_hostudp *ep = (ygg_hostudp *)context;
    return ygg_node_send_packet(ep->node, packet, length, peer_key);
}

/* mesh -> host: one raw IPv6 packet per datagram to the attached app.
 * The strict base-header parser guarantees view->payload == packet + 40, so
 * the original bytes are passed through exactly. */
static int hostudp_receive(void *context, const ygg_ip6_view *view,
                           const uint8_t from_key[32])
{
    ygg_hostudp *ep = (ygg_hostudp *)context;
    const uint8_t *raw;
    size_t raw_length;
    int sent;
    (void)from_key;
    if (!ep->attached) {
        ep->dropped_no_app++;
        return 0;
    }
    if (view->packet != NULL) {
        raw = view->packet;
        raw_length = view->packet_length;
    } else {
        raw = view->payload - YGG_IP6_HEADER_SIZE;
        raw_length = (size_t)YGG_IP6_HEADER_SIZE + view->payload_length;
    }
    sent = sendto(ep->sock, (const char *)raw, (int)raw_length, 0,
                  (const struct sockaddr *)&ep->app, sizeof ep->app);
    if (sent != (int)raw_length) {
        ep->rejected++;
        return -1;
    }
    ep->delivered++;
    return 0;
}

ygg_hostudp *ygg_hostudp_create(ygg_node *node, const char *host, uint16_t port,
                                ygg_hostudp_error *error)
{
    struct sockaddr_in address;
    ygg_hostudp *ep;
    hostudp_socket sock;
    socklen_t length;
    int enabled = 1;
#ifdef _WIN32
    u_long nonblocking = 1;
#endif

    if (node == NULL || host == NULL || port == 0) {
        set_error(error, "hostudp", "invalid arguments");
        return NULL;
    }
    (void)iw_tcp_init(); /* idempotent WSAStartup */

    sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == HOSTUDP_INVALID_SOCKET) {
        set_error(error, "hostudp.socket", "socket() failed");
        return NULL;
    }
    (void)setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&enabled,
                     sizeof enabled);
#ifdef _WIN32
    (void)ioctlsocket(sock, FIONBIO, &nonblocking);
#else
    (void)fcntl(sock, F_SETFL, O_NONBLOCK);
#endif
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr(host);
    if (address.sin_addr.s_addr == INADDR_NONE ||
        bind(sock, (const struct sockaddr *)&address, sizeof address) != 0) {
        set_error(error, "hostudp.bind", "bind() failed for HOST:PORT");
        socket_close(sock);
        return NULL;
    }
    length = (socklen_t)sizeof address;
    if (getsockname(sock, (struct sockaddr *)&address, &length) != 0) {
        set_error(error, "hostudp.bind", "getsockname() failed");
        socket_close(sock);
        return NULL;
    }

    ep = (ygg_hostudp *)calloc(1, sizeof *ep);
    if (ep == NULL) {
        set_error(error, "hostudp", "out of memory");
        socket_close(sock);
        return NULL;
    }
    ep->node = node;
    ep->sock = sock;
    ep->netif = ygg_netif_create(ygg_node_public_key(node)->b,
                                 ygg_node_mtu(node),
                                 hostudp_route, hostudp_transmit,
                                 hostudp_receive, ep);
    if (ep->netif == NULL) {
        set_error(error, "hostudp.netif", "netif create failed");
        socket_close(sock);
        free(ep);
        return NULL;
    }
    return ep;
}

int ygg_hostudp_deliver(ygg_hostudp *ep, const uint8_t from_key[32],
                        const uint8_t *packet, size_t length)
{
    ygg_netif_result result;
    if (ep == NULL)
        return -1;
    result = ygg_netif_input(ep->netif, from_key, packet, length);
    return result == YGG_NETIF_OK ? 0 : -1;
}

int ygg_hostudp_pump(ygg_hostudp *ep)
{
    uint8_t buffer[HOSTUDP_MAX_DATAGRAM];
    int injected = 0;
    int batch;

    if (ep == NULL)
        return 0;
    for (batch = 0; batch < HOSTUDP_PUMP_BATCH; batch++) {
        struct sockaddr_in from;
        socklen_t from_length = (socklen_t)sizeof from;
        int received = recvfrom(ep->sock, (char *)buffer, sizeof buffer, 0,
                                (struct sockaddr *)&from, &from_length);
        if (received == 0) {
            /* Zero-length datagram: attach the sender as the host app. */
            ep->app = from;
            ep->attached = 1;
            continue;
        }
        if (received < 0)
            break; /* would-block or fatal; both end the drain */
        ep->app = from;
        ep->attached = 1;
        if (ygg_netif_send(ep->netif, buffer, (size_t)received) ==
            YGG_NETIF_OK) {
            injected++;
            ep->injected++;
        } else {
            ep->rejected++;
        }
    }
    return injected;
}

void ygg_hostudp_path_notify(ygg_hostudp *ep)
{
    if (ep == NULL)
        return;
    (void)ygg_netif_flush_pending(ep->netif, iw_now_ms());
}

uint16_t ygg_hostudp_port(const ygg_hostudp *ep)
{
    struct sockaddr_in address;
    socklen_t length = (socklen_t)sizeof address;
    if (ep == NULL || ep->sock == HOSTUDP_INVALID_SOCKET)
        return 0;
    if (getsockname(ep->sock, (struct sockaddr *)&address, &length) != 0)
        return 0;
    return ntohs(address.sin_port);
}

void ygg_hostudp_destroy(ygg_hostudp *ep)
{
    if (ep == NULL)
        return;
    ygg_netif_destroy(ep->netif);
    socket_close(ep->sock);
    free(ep);
}

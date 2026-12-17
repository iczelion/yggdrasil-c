/* tests/host_udp_app.c: an actual host application for the host UDP endpoint.
 *
 * Talks plain OS UDP sockets only: binds its own socket, attaches to a
 * yggdrasil-c -host-udp endpoint with a zero-length datagram, then exchanges
 * raw IPv6/UDP echo packets through the mesh. This exercises Core.ReadFrom
 * delivery through the OS network stack end to end (see hostudp.h).
 *
 * Usage:
 *   host_udp_app --bind HOST:PORT --endpoint HOST:PORT
 *                --self YGG-IPv6 --peer YGG-IPv6
 *                [--count N] [--interval MS] | [--serve N]
 *
 * Client mode (default): sends N numbered echo requests and verifies the
 * replies. Prints HOSTAPP-PASS ok=N or HOSTAPP-FAIL ok=K of N.
 * Serve mode: answers up to N requests (10 s idle timeout), prints SERVED=K.
 */
#include "yggdrasil/ip6.h"
#include "yggdrasil/addr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET app_socket;
#define APP_INVALID_SOCKET INVALID_SOCKET
static void app_net_init(void)
{
    WSADATA d;
    (void)WSAStartup(MAKEWORD(2, 2), &d);
}
static void app_socket_close(app_socket s) { (void)closesocket(s); }
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int app_socket;
#define APP_INVALID_SOCKET (-1)
static void app_net_init(void) { }
static void app_socket_close(app_socket s) { (void)close(s); }
#endif

#define APP_INNER_PORT_ECHO 40001u /* server-side inner UDP port */
#define APP_INNER_PORT_REQ  40000u /* client-side inner UDP port */

typedef struct app_args {
    char bind_host[64];
    uint16_t bind_port;
    char endpoint_host[64];
    uint16_t endpoint_port;
    uint8_t self[16];
    uint8_t peer[16];
    long count;
    long interval_ms;
    int serve;
} app_args;

static int parse_hostport(const char *spec, char *host, size_t host_cap,
                          uint16_t *port)
{
    const char *colon = strrchr(spec, ':');
    size_t host_length;
    unsigned long value;
    if (colon == NULL || colon == spec || colon[1] == '\0')
        return 0;
    host_length = (size_t)(colon - spec);
    if (host_length >= host_cap)
        return 0;
    memcpy(host, spec, host_length);
    host[host_length] = '\0';
    value = strtoul(colon + 1, NULL, 10);
    if (value == 0 || value > 65535ul)
        return 0;
    *port = (uint16_t)value;
    return 1;
}

static int parse_args(int argc, char **argv, app_args *out)
{
    int i;
    memset(out, 0, sizeof *out);
    out->count = 10;
    out->interval_ms = 500;
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            if (!parse_hostport(argv[++i], out->bind_host,
                                sizeof out->bind_host, &out->bind_port))
                return 0;
        } else if (strcmp(argv[i], "--endpoint") == 0 && i + 1 < argc) {
            if (!parse_hostport(argv[++i], out->endpoint_host,
                                sizeof out->endpoint_host,
                                &out->endpoint_port))
                return 0;
        } else if (strcmp(argv[i], "--self") == 0 && i + 1 < argc) {
            if (!ygg_addr_parse(argv[++i], out->self))
                return 0;
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            if (!ygg_addr_parse(argv[++i], out->peer))
                return 0;
        } else if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) {
            out->count = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            out->interval_ms = strtol(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--serve") == 0 && i + 1 < argc) {
            out->serve = 1;
            out->count = strtol(argv[++i], NULL, 10);
        } else {
            return 0;
        }
    }
    return out->bind_port != 0 && out->endpoint_port != 0 && out->count > 0;
}

static app_socket bind_udp(const char *host, uint16_t port)
{
    struct sockaddr_in address;
    app_socket sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == APP_INVALID_SOCKET)
        return APP_INVALID_SOCKET;
    memset(&address, 0, sizeof address);
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr(host);
    if (address.sin_addr.s_addr == INADDR_NONE ||
        bind(sock, (const struct sockaddr *)&address, sizeof address) != 0) {
        app_socket_close(sock);
        return APP_INVALID_SOCKET;
    }
    return sock;
}

static int send_packet(app_socket sock, const struct sockaddr_in *endpoint,
                       const uint8_t src[16], const uint8_t dst[16],
                       uint16_t src_port, uint16_t dst_port,
                       const void *payload, size_t payload_length)
{
    uint8_t segment[65535];
    uint8_t packet[65535];
    size_t segment_length = 0;
    size_t packet_length = 0;
    if (ygg_udp_build(segment, sizeof segment, &segment_length, src, dst,
                      src_port, dst_port, payload, payload_length) != YGG_IP6_OK)
        return -1;
    if (ygg_ip6_build(packet, sizeof packet, &packet_length, src, dst,
                      0, 0, YGG_IP6_NH_UDP, YGG_IP6_DEFAULT_HOP_LIMIT,
                      segment, segment_length) != YGG_IP6_OK)
        return -1;
    return sendto(sock, (const char *)packet, (int)packet_length, 0,
                  (const struct sockaddr *)endpoint, sizeof *endpoint) ==
           (int)packet_length ? 0 : -1;
}

/* Parse one raw IPv6/UDP echo datagram. Returns 0 on success. */
static int recv_echo(app_socket sock, const app_args *args,
                     uint8_t *payload_out, size_t *payload_length_out,
                     long timeout_ms)
{
    fd_set readable;
    struct timeval timeout;
    uint8_t packet[65535];
    struct sockaddr_in from;
    socklen_t from_length = (socklen_t)sizeof from;
    ygg_ip6_view view;
    ygg_udp_view udp;
    int received;

    FD_ZERO(&readable);
    FD_SET(sock, &readable);
    timeout.tv_sec = (long)(timeout_ms / 1000);
    timeout.tv_usec = (long)(timeout_ms % 1000) * 1000;
    if (select((int)sock + 1, &readable, NULL, NULL, &timeout) <= 0)
        return -1;
    received = recvfrom(sock, (char *)packet, sizeof packet, 0,
                        (struct sockaddr *)&from, &from_length);
    if (received < 0)
        return -1;
    if (ygg_ip6_parse(packet, (size_t)received, &view) != YGG_IP6_OK)
        return -2;
    if (ygg_udp_parse(view.source, view.destination, view.payload,
                      view.payload_length, &udp) != YGG_IP6_OK)
        return -2;
    if (memcmp(view.destination, args->self, 16) != 0 ||
        memcmp(view.source, args->peer, 16) != 0)
        return -3;
    if (payload_out != NULL && payload_length_out != NULL) {
        size_t copy = udp.payload_length;
        if (copy > 256)
            copy = 256;
        memcpy(payload_out, udp.payload, copy);
        *payload_length_out = copy;
    }
    return 0;
}

int main(int argc, char **argv)
{
    app_args args;
    app_socket sock;
    struct sockaddr_in endpoint;
    char address_text[46];
    long ok = 0;
    long i;

    if (!parse_args(argc, argv, &args)) {
        fprintf(stderr,
                "usage: %s --bind HOST:PORT --endpoint HOST:PORT "
                "--self YGG6 --peer YGG6 [--count N] [--interval MS] | "
                "[--serve N]\n", argv[0]);
        return 2;
    }
    app_net_init();
    sock = bind_udp(args.bind_host, args.bind_port);
    if (sock == APP_INVALID_SOCKET) {
        fprintf(stderr, "HOSTAPP-FAIL bind\n");
        return 1;
    }
    memset(&endpoint, 0, sizeof endpoint);
    endpoint.sin_family = AF_INET;
    endpoint.sin_port = htons(args.endpoint_port);
    endpoint.sin_addr.s_addr = inet_addr(args.endpoint_host);

    /* Attach: empty datagram registers this socket as the host app. */
    (void)sendto(sock, (const char *)"", 0, 0,
                 (const struct sockaddr *)&endpoint, sizeof endpoint);

    ygg_addr_format(args.self, address_text);
    fprintf(stdout, "HOSTAPP-INFO self=%s bind=%s:%u endpoint=%s:%u\n",
            address_text, args.bind_host, (unsigned int)args.bind_port,
            args.endpoint_host, (unsigned int)args.endpoint_port);

    if (args.serve) {
        for (i = 0; i < args.count; i++) {
            uint8_t payload[256];
            size_t payload_length = 0;
            int result = recv_echo(sock, &args, payload, &payload_length,
                                   10000);
            if (result != 0) {
                fprintf(stdout, "HOSTAPP-SERVE-DONE served=%ld reason=%d\n",
                        ok, result);
                break;
            }
            if (send_packet(sock, &endpoint, args.self, args.peer,
                            APP_INNER_PORT_ECHO, APP_INNER_PORT_REQ,
                            payload, payload_length) != 0) {
                fprintf(stdout, "HOSTAPP-SERVE-DONE served=%ld send-fail\n",
                        ok);
                break;
            }
            ok++;
        }
        fprintf(stdout, "SERVED=%ld\n", ok);
        app_socket_close(sock);
        return ok > 0 ? 0 : 1;
    }

    for (i = 0; i < args.count; i++) {
        uint8_t payload[256];
        uint8_t echoed[256];
        size_t echoed_length = 0;
        uint32_t seq = (uint32_t)(i + 1);
        int result;
        memset(payload, 0xA5, sizeof payload);
        memcpy(payload, &seq, sizeof seq);
        if (send_packet(sock, &endpoint, args.self, args.peer,
                        APP_INNER_PORT_REQ, APP_INNER_PORT_ECHO,
                        payload, sizeof payload) != 0) {
            fprintf(stdout, "HOSTAPP-FAIL send at %ld\n", i + 1);
            break;
        }
        result = recv_echo(sock, &args, echoed, &echoed_length, 8000);
        if (result != 0 || echoed_length != sizeof payload ||
            memcmp(echoed, payload, sizeof payload) != 0) {
            fprintf(stdout, "HOSTAPP-FAIL recv at %ld result=%d\n",
                    i + 1, result);
            break;
        }
        ok++;
        if (args.interval_ms > 0) {
#ifdef _WIN32
            Sleep((DWORD)args.interval_ms);
#else
            usleep((useconds_t)args.interval_ms * 1000);
#endif
        }
    }
    if (ok == args.count)
        fprintf(stdout, "HOSTAPP-PASS ok=%ld\n", ok);
    else
        fprintf(stdout, "HOSTAPP-FAIL ok=%ld of %ld\n", ok, args.count);
    app_socket_close(sock);
    return ok == args.count ? 0 : 1;
}

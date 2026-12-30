/* Nonblocking host-socket SOCKS5 server backed by ygg_tcp_stack. */
#include "yggstack/socks5_server.h"

#include "yggstack/socks5.h"
#include "yggstack/dns.h"
#include "yggstack/mapping.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET socks_socket;
#define SOCKS_INVALID_SOCKET INVALID_SOCKET
#define SOCKS_SOCKET_ERROR SOCKET_ERROR
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
typedef int socks_socket;
#define SOCKS_INVALID_SOCKET (-1)
#define SOCKS_SOCKET_ERROR (-1)
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#define SOCKS_BUFFER_CAPACITY 16384u
#define SOCKS_IO_CHUNK 4096u
#define SOCKS_LISTEN_BACKLOG 32
#define SOCKS_ACCEPTS_PER_TURN 8u
#define SOCKS_UDP_DATAGRAMS_PER_TURN 8u
#define SOCKS_UDP_MAX_FLOWS 64u
#define SOCKS_UDP_HOST_CAPACITY 65507u
#define SOCKS_UDP_WIRE_CAPACITY 32768u /* things-go bufferpool.NewPool(32 * 1024) */
#define SOCKS_UDP_PACKET_CAPACITY (YGG_IP6_HEADER_SIZE + YGG_IP6_MAX_PAYLOAD)

#define SOCKS_IO_WOULD_BLOCK (-2)
#define SOCKS_IO_FAILED (-1)

typedef enum client_phase {
    CLIENT_PROTOCOL = 0,
    CLIENT_RESOLVING,
    CLIENT_CONNECTING,
    CLIENT_RELAY,
    CLIENT_UDP_RELAY,
    CLIENT_CLOSING,
    CLIENT_DRAINING
} client_phase;

typedef struct socks5_udp_flow {
    int active;
    uint8_t address[16];
    uint16_t port;
    uint8_t frag;
    /* Reply-header template from the creating datagram (YS-23). */
    uint8_t reply_atyp;
    uint8_t reply_domain_len;
    uint8_t reply_domain[255];
} socks5_udp_flow;

typedef struct socks5_client {
    struct ygg_socks5_server *server;
    socks_socket socket;
    ygg_event_id watch_id;
    socks_socket udp_socket;
    ygg_event_id udp_watch_id;
    struct sockaddr_in control_peer;
    struct sockaddr_in udp_client;
    int peer_is_v6;
    struct sockaddr_in6 control_peer6;
    struct sockaddr_in6 udp_client6;
    uint16_t udp_local_port;
    uint16_t udp_expected_client_port;
    uint8_t udp_filter_addr[16];
    int udp_filter_kind; /* 0 any, 1 IPv4, 2 IPv6, 3 drop-all (YS-04) */
    uint16_t udp_stack_port;
    int udp_client_set;
    int udp_associated;
    size_t udp_flow_next;
    socks5_udp_flow udp_flows[SOCKS_UDP_MAX_FLOWS];
    ygg_socks5_session *protocol;
    ygg_tcp_conn *tcp;
    uint8_t connect_destination[16];
    uint16_t connect_port;
    client_phase phase;
    char resolve_domain[256];
    uint16_t resolve_port;
    int resolve_for_associate;
    uint64_t resolve_started_ms;
    uint8_t client_to_stack[SOCKS_BUFFER_CAPACITY];
    size_t client_to_stack_length;
    uint8_t stack_to_client[SOCKS_BUFFER_CAPACITY];
    size_t stack_to_client_length;
    int host_eof;
    int remote_eof;
    int host_write_shutdown;
    int is_unix;
    int tcp_close_requested;
    int close_after_flush;
} socks5_client;

typedef struct dns_tcp_pending dns_tcp_pending;
struct dns_tcp_pending {
    ygg_tcp_conn *connection;
    dns_tcp_pending *next;
};

struct ygg_socks5_server {
    ygg_event_loop *loop;
    ygg_tcp_stack *stack;
    ygg_netif *netif;
    uint32_t bind_ipv4_host_order;
    int bind_family;
    uint8_t bind_ipv6[16];
    uint8_t *udp_packet_buffer;
    uint8_t *udp_segment_buffer;
    uint8_t *udp_host_buffer;
    uint16_t next_udp_stack_port;
    int nameserver_set;
    uint8_t nameserver_addr[16];
    uint16_t nameserver_port;
    ygg_dns_resolver *resolver;
    dns_tcp_pending *dns_tcp_pending_conns;
    ygg_socks5_log_fn log_fn;
    void *log_ctx;
    socks_socket listener;
    ygg_event_id listener_watch_id;
    ygg_event_id timer_id;
    uint16_t port;
    int closed;
    int last_os_error;
    socks5_client *sessions[YGG_SOCKS5_SERVER_MAX_SESSIONS];
};

static int resolve_target(ygg_socks5_server *server, const char *hostname,
                          uint8_t destination[16], int *pending_out);

/* ---- things-go debug-log parity (TODO T21) ---- */

static void socks_logf(ygg_socks5_server *server, const char *format, ...)
{
    char message[768];
    va_list arguments;
    if (server == NULL || server->log_fn == NULL)
        return;
    va_start(arguments, format);
    (void)vsnprintf(message, sizeof message, format, arguments);
    va_end(arguments);
    server->log_fn(server->log_ctx, message);
}

void ygg_socks5_server_set_logger(ygg_socks5_server *server,
                                  ygg_socks5_log_fn fn, void *context)
{
    if (server == NULL)
        return;
    server->log_fn = fn;
    server->log_ctx = context;
}

static void format_ipv4_go(const uint8_t address[4], char output[16])
{
    (void)snprintf(output, 16, "%u.%u.%u.%u", (unsigned)address[0],
                   (unsigned)address[1], (unsigned)address[2],
                   (unsigned)address[3]);
}

/* Go net.IP.String(): an IPv4-in-IPv6 address prints dotted. */
static void format_ip_go(const uint8_t address[16], char output[46])
{
    static const uint8_t mapped_prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                              0xff, 0xff};
    if (memcmp(address, mapped_prefix, sizeof mapped_prefix) == 0) {
        format_ipv4_go(address + 12, output);
        return;
    }
    ygg_addr_format(address, output);
}

/* Go net.JoinHostPort(ip, port) spelling. */
static void format_hostport_go(const uint8_t address[16], uint16_t port,
                               char *output, size_t capacity)
{
    char ip[46];
    format_ip_go(address, ip);
    if (strchr(ip, ':') != NULL)
        (void)snprintf(output, capacity, "[%s]:%u", ip, (unsigned)port);
    else
        (void)snprintf(output, capacity, "%s:%u", ip, (unsigned)port);
}

static int socks_is_hex(unsigned char value)
{
    return (value >= '0' && value <= '9') ||
           (value >= 'a' && value <= 'f') || (value >= 'A' && value <= 'F');
}

/* Go %#U invalid-byte report for one byte: "U+007A 'z'" with the
 * quoted rune only when strconv.IsPrint agrees. */
static void format_hex_invalid_byte(char *output, size_t capacity,
                                    unsigned char byte)
{
    char base[72];
    char quoted[8];
    quoted[0] = '\0';
    if (byte >= 0x20 && byte < 0x7f) {
        if (byte == '\'')
            (void)snprintf(quoted, sizeof quoted, " '\\''");
        else if (byte == '\\')
            (void)snprintf(quoted, sizeof quoted, " '\\\\'");
        else
            (void)snprintf(quoted, sizeof quoted, " '%c'", byte);
    } else if (byte >= 0xa1 && byte != 0xad) {
        /* Latin-1 printable rune as UTF-8. */
        (void)snprintf(quoted, sizeof quoted, " '%c%c'",
                       (unsigned)(0xc0u | (byte >> 6)),
                       (unsigned)(0x80u | (byte & 0x3fu)));
    }
    (void)snprintf(base, sizeof base,
                   "hex.DecodeString: encoding/hex: invalid byte: U+%04X",
                   (unsigned)byte);
    (void)snprintf(output, capacity, "%s%s", base, quoted);
}

/* Replicates the error half of Go hex.DecodeString on the last
 * dot-token of a <token>.pk.ygg name (types.NameResolver): pairs are
 * validated left to right and an invalid byte wins over the
 * odd-length check. Returns 1 and fills output on error. */
static int format_pkygg_hex_error(const char *domain, char *output,
                                  size_t capacity)
{
    size_t length = strlen(domain);
    size_t token_start = 0;
    size_t token_length;
    size_t i;
    if (length < 7 || strcmp(domain + length - 7, ".pk.ygg") != 0)
        return 0;
    token_length = length - 7;
    for (i = token_length; i > 0; i--) {
        if (domain[i - 1] == '.') {
            token_start = i;
            token_length -= i;
            break;
        }
    }
    for (i = 0; i < token_length; i += 2) {
        unsigned char first = (unsigned char)domain[token_start + i];
        unsigned char second;
        if (!socks_is_hex(first)) {
            format_hex_invalid_byte(output, capacity, first);
            return 1;
        }
        if (i + 1 >= token_length) {
            (void)snprintf(output, capacity,
                           "hex.DecodeString: encoding/hex: odd length "
                           "hex string");
            return 1;
        }
        second = (unsigned char)domain[token_start + i + 1];
        if (!socks_is_hex(second)) {
            format_hex_invalid_byte(output, capacity, second);
            return 1;
        }
    }
    return 0;
}

/* Minimal Go %q for a domain string (byte-wise; valid UTF-8 printable
 * multibyte runes are escaped here, unlike Go). */
static void go_quote_name(const char *name, char *output, size_t capacity)
{
    static const char hexdigits[] = "0123456789abcdef";
    size_t pos = 0;
    const unsigned char *p = (const unsigned char *)name;
#define SOCKS_APPEND(ch)                                                       \
    do {                                                                       \
        if (pos + 1 < capacity)                                                \
            output[pos] = (char)(ch);                                          \
        pos++;                                                                 \
    } while (0)
    if (capacity == 0)
        return;
    SOCKS_APPEND('"');
    while (*p != '\0') {
        unsigned char c = *p++;
        if (c == '"' || c == '\\') {
            SOCKS_APPEND('\\');
            SOCKS_APPEND(c);
        } else if (c >= 0x20 && c < 0x7f) {
            SOCKS_APPEND(c);
        } else {
            SOCKS_APPEND('\\');
            SOCKS_APPEND('x');
            SOCKS_APPEND(hexdigits[c >> 4]);
            SOCKS_APPEND(hexdigits[c & 15u]);
        }
    }
    SOCKS_APPEND('"');
    output[pos < capacity ? pos : capacity - 1] = '\0';
#undef SOCKS_APPEND
}

/* The DNS server Go's resolver names in its error strings: the first
 * nameserver in /etc/resolv.conf with port 53. */
static void resolv_conf_server(char *output, size_t capacity)
{
    (void)snprintf(output, capacity, "127.0.0.1:53");
#ifndef _WIN32
    {
        FILE *file = fopen("/etc/resolv.conf", "r");
        if (file != NULL) {
            char line[256];
            while (fgets(line, sizeof line, file) != NULL) {
                char *p = line;
                char token[64];
                size_t token_length;
                while (*p == ' ' || *p == '\t')
                    p++;
                if (strncmp(p, "nameserver", 10) != 0)
                    continue;
                p += 10;
                if (*p != ' ' && *p != '\t')
                    continue;
                while (*p == ' ' || *p == '\t')
                    p++;
                token_length = 0;
                while (p[token_length] != '\0' && p[token_length] != ' ' &&
                       p[token_length] != '\t' && p[token_length] != '\n' &&
                       p[token_length] != '\r' && p[token_length] != '#' &&
                       p[token_length] != ';' &&
                       token_length < sizeof token - 1) {
                    token[token_length] = p[token_length];
                    token_length++;
                }
                if (token_length == 0)
                    continue;
                token[token_length] = '\0';
                if (strchr(token, ':') != NULL)
                    (void)snprintf(output, capacity, "[%s]:53", token);
                else
                    (void)snprintf(output, capacity, "%s:53", token);
                break;
            }
            fclose(file);
        }
    }
#endif
}

/* Last resolver failure (Go DNSError components), stashed by the
 * resolve call sites for log_resolve_failure. The SOCKS server is
 * cooperative/single-threaded, so file-scope state is safe here. */
static int resolve_last_kind;
static char resolve_last_server[64];
static char resolve_last_text[128];

static void resolve_last_clear(void)
{
    resolve_last_kind = 0;
    resolve_last_server[0] = '\0';
    resolve_last_text[0] = '\0';
}

static void resolve_last_store(int kind, const char *server,
                               const char *text)
{
    resolve_last_kind = kind;
    (void)snprintf(resolve_last_server, sizeof resolve_last_server, "%s",
                   server != NULL ? server : "");
    (void)snprintf(resolve_last_text, sizeof resolve_last_text, "%s",
                   text != NULL ? text : "");
}

/* The inner error of things-go's "failed to resolve destination":
 * exact for .pk.ygg hex errors; for ordinary names the Go resolver's
 * DNSError text for the failure that just happened (YS-18/19). */
static void log_resolve_failure(ygg_socks5_server *server,
                                const char *domain)
{
    char inner[160];
    char quoted[1200];
    char dns_server[96];
    char dns_error[800];
    char message[2200];
    if (format_pkygg_hex_error(domain, inner, sizeof inner)) {
        (void)snprintf(message, sizeof message, "%s", inner);
    } else {
        go_quote_name(domain, quoted, sizeof quoted);
        if (resolve_last_kind == YGG_DNS_LOOKUP_NO_SUITABLE) {
            /* AddrError text (filterAddrList): "address <host>: ..." */
            (void)snprintf(message, sizeof message,
                           "address %s: no suitable address found", domain);
            /* types.NameResolver prints failures to stdout too. */
            (void)printf("failed to lookup %s due to error: address %s: "
                         "no suitable address found\n",
                         domain, domain);
            (void)fflush(stdout);
        } else if (resolve_last_kind != 0) {
            if (resolve_last_server[0] != '\0')
                (void)snprintf(dns_error, sizeof dns_error,
                               "lookup %s on %s: %s", domain,
                               resolve_last_server, resolve_last_text);
            else
                (void)snprintf(dns_error, sizeof dns_error, "lookup %s: %s",
                               domain, resolve_last_text);
            (void)snprintf(message, sizeof message,
                           "failed to lookup %s: %s", quoted, dns_error);
            /* types.NameResolver also prints the failure to stdout
             * unconditionally (fmt.Println, any loglevel). */
            (void)printf("failed to lookup %s due to error: %s\n", domain,
                         dns_error);
            (void)fflush(stdout);
        } else {
            resolv_conf_server(dns_server, sizeof dns_server);
            (void)snprintf(message, sizeof message,
                           "failed to lookup %s: lookup %s on %s: "
                           "no such host",
                           quoted, domain, dns_server);
            (void)printf("failed to lookup %s due to error: lookup %s on "
                         "%s: no such host\n",
                         domain, domain, dns_server);
            (void)fflush(stdout);
        }
    }
    socks_logf(server, "server: failed to resolve destination[%s], %s",
               domain, message);
}

/* gonet dial error spellings things-go logs verbatim ("connect tcp
 * <addr>: <text>"); only the refused and timeout forms occur. */
static const char *connect_error_text(ygg_tcp_stack_result result)
{
    if (result == YGG_TCP_STACK_ERR_RESET ||
        result == YGG_TCP_STACK_ERR_ARGUMENT)
        return "connection was refused";
    if (result == YGG_TCP_STACK_ERR_TIMEOUT)
        return "operation timed out";
    return "operation timed out";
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
    return error == WSAEWOULDBLOCK || error == WSAEINTR;
#else
    return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
#endif
}

static void socket_close(socks_socket socket)
{
    if (socket == SOCKS_INVALID_SOCKET)
        return;
#ifdef _WIN32
    (void)closesocket(socket);
#else
    (void)close(socket);
#endif
}

static int socket_set_nonblocking(socks_socket socket, int *error_out)
{
#ifdef _WIN32
    u_long enabled = 1;
    if (ioctlsocket(socket, FIONBIO, &enabled) != 0) {
        if (error_out != NULL)
            *error_out = socket_last_error();
        return 0;
    }
#else
    int flags = fcntl(socket, F_GETFL, 0);
    if (flags < 0 || fcntl(socket, F_SETFL, flags | O_NONBLOCK) < 0) {
        if (error_out != NULL)
            *error_out = socket_last_error();
        return 0;
    }
#ifdef SO_NOSIGPIPE
    {
        int enabled = 1;
        (void)setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE,
                         &enabled, sizeof enabled);
    }
#endif
#endif
    return 1;
}

static int socket_recv(socks_socket socket, uint8_t *buffer, size_t capacity)
{
#ifdef _WIN32
    int result;
    if (capacity > (size_t)0x7fffffff)
        capacity = (size_t)0x7fffffff;
    result = recv(socket, (char *)buffer, (int)capacity, 0);
    if (result == SOCKET_ERROR) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    return result;
#else
    ssize_t result = recv(socket, buffer, capacity, 0);
    if (result < 0) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static int socket_send(socks_socket socket, const uint8_t *buffer, size_t length)
{
#ifdef _WIN32
    int result;
    if (length > (size_t)0x7fffffff)
        length = (size_t)0x7fffffff;
    result = send(socket, (const char *)buffer, (int)length, 0);
    if (result == SOCKET_ERROR) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    return result;
#else
    ssize_t result = send(socket, buffer, length, MSG_NOSIGNAL);
    if (result < 0) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static int socket_recvfrom(socks_socket socket, uint8_t *buffer,
                           size_t capacity, struct sockaddr_in *source)
{
#ifdef _WIN32
    int source_length = (int)sizeof *source;
    int result;
    if (capacity > (size_t)0x7fffffff)
        capacity = (size_t)0x7fffffff;
    result = recvfrom(socket, (char *)buffer, (int)capacity, 0,
                      (struct sockaddr *)source, &source_length);
    if (result == SOCKET_ERROR) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    return result;
#else
    socklen_t source_length = (socklen_t)sizeof *source;
    ssize_t result = recvfrom(socket, buffer, capacity, 0,
                              (struct sockaddr *)source, &source_length);
    if (result < 0) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static int socket_sendto(socks_socket socket, const uint8_t *buffer,
                         size_t length, const struct sockaddr_in *destination)
{
#ifdef _WIN32
    int result;
    if (length > (size_t)0x7fffffff)
        length = (size_t)0x7fffffff;
    result = sendto(socket, (const char *)buffer, (int)length, 0,
                    (const struct sockaddr *)destination,
                    (int)sizeof *destination);
    if (result == SOCKET_ERROR)
        return SOCKS_IO_FAILED;
    return result;
#else
    ssize_t result = sendto(socket, buffer, length, 0,
                            (const struct sockaddr *)destination,
                            (socklen_t)sizeof *destination);
    if (result < 0 || result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static void queue_consume(uint8_t *buffer, size_t *length, size_t consumed)
{
    if (consumed >= *length) {
        *length = 0;
        return;
    }
    memmove(buffer, buffer + consumed, *length - consumed);
    *length -= consumed;
}

static int queue_append(uint8_t *buffer, size_t *length,
                        const uint8_t *data, size_t data_length)
{
    if (data_length > SOCKS_BUFFER_CAPACITY - *length)
        return 0;
    if (data_length != 0)
        memcpy(buffer + *length, data, data_length);
    *length += data_length;
    return 1;
}

static int socket_recvfrom6(socks_socket socket, uint8_t *buffer,
                            size_t capacity, struct sockaddr_in6 *source)
{
#ifdef _WIN32
    int source_length = (int)sizeof *source;
    int result;
    if (capacity > (size_t)0x7fffffff)
        capacity = (size_t)0x7fffffff;
    result = recvfrom(socket, (char *)buffer, (int)capacity, 0,
                      (struct sockaddr *)source, &source_length);
    if (result == SOCKET_ERROR) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    return result;
#else
    socklen_t source_length = (socklen_t)sizeof *source;
    ssize_t result = recvfrom(socket, buffer, capacity, 0,
                              (struct sockaddr *)source, &source_length);
    if (result < 0) {
        int error = socket_last_error();
        return socket_would_block(error) ? SOCKS_IO_WOULD_BLOCK
                                         : SOCKS_IO_FAILED;
    }
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static int socket_sendto6(socks_socket socket, const uint8_t *buffer,
                          size_t length,
                          const struct sockaddr_in6 *destination)
{
#ifdef _WIN32
    int result;
    if (length > (size_t)0x7fffffff)
        length = (size_t)0x7fffffff;
    result = sendto(socket, (const char *)buffer, (int)length, 0,
                    (const struct sockaddr *)destination,
                    (int)sizeof *destination);
    if (result == SOCKET_ERROR)
        return SOCKS_IO_FAILED;
    return result;
#else
    ssize_t result = sendto(socket, buffer, length, 0,
                            (const struct sockaddr *)destination,
                            (socklen_t)sizeof *destination);
    if (result < 0)
        return SOCKS_IO_FAILED;
    if (result > 0x7fffffff)
        return SOCKS_IO_FAILED;
    return (int)result;
#endif
}

static int queue_socks_reply(socks5_client *client, uint8_t reply_code,
                             const uint8_t address[16], uint16_t port)
{
    uint8_t reply[YGG_SOCKS5_REPLY_IPV6_SIZE];
    size_t length;
    if (address == NULL) {
        /* Failure replies match things-go's SendReply(nil): ATYP=IPv4
         * with 0.0.0.0:0, not a zeroed ATYP=IPv6 bound address. */
        static const uint8_t zero_ipv4[4] = {0, 0, 0, 0};
        length = ygg_socks5_build_reply_ipv4(reply, sizeof reply,
                                             reply_code, zero_ipv4, 0);
    } else {
        length = ygg_socks5_build_reply(reply, sizeof reply, reply_code,
                                        address, port);
    }
    return length != 0 && queue_append(client->stack_to_client,
                                       &client->stack_to_client_length,
                                       reply, length);
}

static int queue_socks_reply_ipv4(socks5_client *client,
                                  uint8_t reply_code,
                                  const uint8_t address[4], uint16_t port)
{
    uint8_t reply[YGG_SOCKS5_REPLY_IPV4_SIZE];
    size_t length = ygg_socks5_build_reply_ipv4(
        reply, sizeof reply, reply_code, address, port);
    return length != 0 && queue_append(client->stack_to_client,
                                       &client->stack_to_client_length,
                                       reply, length);
}

static void client_begin_drain(socks5_client *client, uint64_t now_ms);
static void server_update_client_watch(socks5_client *client);
static void server_poll_client(socks5_client *client, uint64_t now_ms);
static void client_udp_event(ygg_event_loop *loop, ygg_event_id watch_id,
                             ygg_event_socket event_socket, unsigned events,
                             void *context);

static uint16_t read_u16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void write_u16be(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static int same_ipv6(const uint8_t a[16], const uint8_t b[16])
{
    return memcmp(a, b, 16) == 0;
}

static int same_udp_endpoint(const socks5_udp_flow *flow,
                             const uint8_t address[16], uint16_t port)
{
    return flow->active && flow->port == port &&
           same_ipv6(flow->address, address);
}

static uint16_t allocate_udp_stack_port(ygg_socks5_server *server)
{
    unsigned attempt;
    for (attempt = 0; attempt < 16384u; attempt++) {
        uint16_t candidate = server->next_udp_stack_port;
        size_t i;
        int used = 0;
        if (candidate < 49152u)
            candidate = 49152u;
        server->next_udp_stack_port = candidate == 65535u
                                          ? 49152u
                                          : (uint16_t)(candidate + 1u);
        for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
            socks5_client *other = server->sessions[i];
            if (other != NULL && other->udp_associated &&
                other->udp_stack_port == candidate) {
                used = 1;
                break;
            }
        }
        if (!used)
            return candidate;
    }
    return 0;
}

static socks5_udp_flow *client_touch_udp_flow(socks5_client *client,
                                               const uint8_t address[16],
                                               uint16_t port, uint8_t frag,
                                               uint8_t address_type,
                                               const uint8_t *domain,
                                               uint8_t domain_length)
{
    socks5_udp_flow *selected = NULL;
    int existed = 0;
    size_t i;
    for (i = 0; i < SOCKS_UDP_MAX_FLOWS; i++) {
        socks5_udp_flow *flow = &client->udp_flows[i];
        if (same_udp_endpoint(flow, address, port)) {
            selected = flow;
            existed = 1;
            break;
        }
        if (!flow->active) {
            if (selected == NULL)
                selected = flow;
        }
    }
    if (selected == NULL) {
        selected = &client->udp_flows[client->udp_flow_next];
        client->udp_flow_next = (client->udp_flow_next + 1u) %
                                SOCKS_UDP_MAX_FLOWS;
    }
    selected->active = 1;
    selected->port = port;
    memcpy(selected->address, address, 16);
    /* things-go builds reply headers from the creating datagram
     * (pk.Header(): FRAG + ATYP form preserved); only a fresh flow
     * adopts the header template (YS-23). */
    if (!existed) {
        selected->frag = frag;
        selected->reply_atyp = address_type;
        selected->reply_domain_len = domain_length;
        if (domain_length != 0)
            memcpy(selected->reply_domain, domain, domain_length);
    }
    return selected;
}

/* things-go handleAssociate forwards a datagram only when the
 * sender matches the requested DestAddr (post-resolution):
 * ((IP.IsUnspecified || IP.Equal(src.IP)) &&
 *  (Port == 0 || Port == src.Port)). IP equality follows
 * net.IP.Equal (an IPv4 address equals its v4-mapped IPv6 form);
 * an empty FQDN leaves DestAddr.IP nil, which matches nothing
 * (YS-03/YS-04). The port half is udp_expected_client_port. */
static int socks_addr_is_v4_mapped(const uint8_t address[16])
{
    static const uint8_t prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(address, prefix, sizeof prefix) == 0;
}

static int udp_filter_match_v4(const socks5_client *client,
                               const uint8_t source[4])
{
    switch (client->udp_filter_kind) {
    case 0: /* unspecified requested IP: any source */
        return 1;
    case 1:
        return memcmp(source, client->udp_filter_addr, 4) == 0;
    case 2:
        return socks_addr_is_v4_mapped(client->udp_filter_addr) &&
               memcmp(source, client->udp_filter_addr + 12, 4) == 0;
    default: /* 3: empty FQDN (nil IP in Go) matches nothing */
        return 0;
    }
}

static int udp_filter_match_v6(const socks5_client *client,
                               const uint8_t source[16])
{
    switch (client->udp_filter_kind) {
    case 0:
        return 1;
    case 1:
        return socks_addr_is_v4_mapped(source) &&
               memcmp(source + 12, client->udp_filter_addr, 4) == 0;
    case 2:
        return memcmp(source, client->udp_filter_addr, 16) == 0;
    default:
        return 0;
    }
}

static int client_accept_udp_peer(socks5_client *client,
                                  const struct sockaddr_in *source)
{
    if (source->sin_family != AF_INET ||
        !udp_filter_match_v4(client,
                             (const uint8_t *)&source->sin_addr.s_addr))
        return 0;
    if (client->udp_expected_client_port != 0 &&
        source->sin_port != htons(client->udp_expected_client_port))
        return 0;
    if (!client->udp_client_set) {
        client->udp_client = *source;
        client->udp_client_set = 1;
        return 1;
    }
    return source->sin_addr.s_addr == client->udp_client.sin_addr.s_addr &&
           source->sin_port == client->udp_client.sin_port;
}

static int client_accept_udp_peer6(socks5_client *client,
                                   const struct sockaddr_in6 *source)
{
    if (source->sin6_family != AF_INET6 ||
        !udp_filter_match_v6(client, source->sin6_addr.s6_addr))
        return 0;
    if (client->udp_expected_client_port != 0 &&
        source->sin6_port != htons(client->udp_expected_client_port))
        return 0;
    if (!client->udp_client_set) {
        client->udp_client6 = *source;
        client->udp_client_set = 1;
        return 1;
    }
    return memcmp(&source->sin6_addr, &client->udp_client6.sin6_addr,
                  sizeof source->sin6_addr) == 0 &&
           source->sin6_port == client->udp_client6.sin6_port;
}

static int client_parse_udp_associate_datagram(socks5_client *client,
                                               const uint8_t *data,
                                               size_t length)
{
    uint8_t destination[16];
    uint16_t destination_port;
    const uint8_t *payload;
    size_t payload_length;
    size_t header_length;
    uint16_t source_port;
    size_t segment_length = 0;
    size_t packet_length = 0;
    uint8_t address_type;
    size_t domain_length = 0;
    char hostname[256];
    ygg_ip6_result result;
    ygg_netif_result send_result;

    if (length < 4)
        return 0;
    /* things-go ParseDatagram ignores RSV and never checks FRAG;
     * fragmented datagrams are forwarded like unfragmented ones. */
    address_type = data[3];
    if (address_type == YGG_SOCKS5_ATYP_IPV6) {
        /* things-go requires len > header for IPv6 (zero-payload
         * datagrams are "too short" and dropped). */
        if (length <= 22)
            return 0;
        memcpy(destination, data + 4, 16);
        destination_port = read_u16be(data + 20);
        header_length = 22;
    } else if (address_type == YGG_SOCKS5_ATYP_DOMAIN) {
        if (length < 5)
            return 0;
        domain_length = data[4];
        if (domain_length == 0 || length <= domain_length + 7)
            return 0;
        memcpy(hostname, data + 5, domain_length);
        hostname[domain_length] = '\0';
        {
            int pending = 0;
            if (!resolve_target(client->server, hostname, destination,
                                &pending))
                return 0; /* dropped; the lookup continues (singleflight) */
        }
        destination_port = read_u16be(data + 5 + domain_length);
        header_length = domain_length + 7;
    } else {
        /* The project network stack is IPv6-only. things-go parses
         * IPv4 datagrams and fails the per-flow dial, logging the
         * gonet error (no "server: " prefix on this path). */
        if (address_type == YGG_SOCKS5_ATYP_IPV4 && length >= 10) {
            char dotted[16];
            uint16_t ipv4_port = read_u16be(data + 8);
            format_ipv4_go(data + 4, dotted);
            socks_logf(client->server,
                       "connect to { %s %u 1} failed, gonet.DialUDP: "
                       "connect udp %s:%u: unknown protocol",
                       dotted, (unsigned)ipv4_port, dotted,
                       (unsigned)ipv4_port);
        }
        return 0;
    }
    payload = data + header_length;
    payload_length = length - header_length;
    source_port = client->udp_stack_port;
    result = ygg_udp_build(client->server->udp_segment_buffer,
                           YGG_IP6_MAX_PAYLOAD, &segment_length,
                           ygg_netif_address(client->server->netif),
                           destination, source_port, destination_port,
                           payload, payload_length);
    if (result != YGG_IP6_OK)
        return 0;
    result = ygg_ip6_build(client->server->udp_packet_buffer,
                           SOCKS_UDP_PACKET_CAPACITY, &packet_length,
                           ygg_netif_address(client->server->netif),
                           destination, 0, 0, YGG_IP6_NH_UDP,
                           YGG_IP6_DEFAULT_HOP_LIMIT,
                           client->server->udp_segment_buffer, segment_length);
    if (result != YGG_IP6_OK)
        return 0;
    send_result = ygg_netif_send(client->server->netif,
                                 client->server->udp_packet_buffer,
                                 packet_length);
    if (send_result != YGG_NETIF_OK && send_result != YGG_NETIF_QUEUED)
        return 0;
    (void)client_touch_udp_flow(client, destination, destination_port,
                                data[2], address_type,
                                address_type == YGG_SOCKS5_ATYP_DOMAIN
                                    ? (const uint8_t *)hostname
                                    : NULL,
                                address_type == YGG_SOCKS5_ATYP_DOMAIN
                                    ? (uint8_t)domain_length
                                    : 0);
    return 1;
}

static void client_udp_event(ygg_event_loop *loop, ygg_event_id watch_id,
                             ygg_event_socket event_socket, unsigned events,
                             void *context)
{
    socks5_client *client = (socks5_client *)context;
    size_t count = 0;
    (void)loop;
    (void)watch_id;
    (void)event_socket;
    if (client == NULL || client->phase != CLIENT_UDP_RELAY)
        return;
    if ((events & YGG_EVENT_EXCEPT) != 0) {
        client->server->last_os_error = -1;
        client_begin_drain(client, iw_now_ms());
        return;
    }
    if ((events & YGG_EVENT_READ) == 0)
        return;
    while (count++ < SOCKS_UDP_DATAGRAMS_PER_TURN) {
        int received;
        int accepted;
        if (client->peer_is_v6) {
            struct sockaddr_in6 source6;
            received = socket_recvfrom6(client->udp_socket,
                                        client->server->udp_host_buffer,
                                        SOCKS_UDP_WIRE_CAPACITY, &source6);
            if (received == SOCKS_IO_WOULD_BLOCK)
                return;
            if (received == SOCKS_IO_FAILED) {
                client->server->last_os_error = socket_last_error();
                client_begin_drain(client, iw_now_ms());
                return;
            }
            accepted = client_accept_udp_peer6(client, &source6);
        } else {
            struct sockaddr_in source;
            received = socket_recvfrom(client->udp_socket,
                                       client->server->udp_host_buffer,
                                       SOCKS_UDP_WIRE_CAPACITY, &source);
            if (received == SOCKS_IO_WOULD_BLOCK)
                return;
            if (received == SOCKS_IO_FAILED) {
                client->server->last_os_error = socket_last_error();
                client_begin_drain(client, iw_now_ms());
                return;
            }
            accepted = client_accept_udp_peer(client, &source);
        }
        if (!accepted)
            continue;
        (void)client_parse_udp_associate_datagram(
            client, client->server->udp_host_buffer, (size_t)received);
    }
}

static void client_close_after_flush(socks5_client *client);

static int client_udp_association_failure(socks5_client *client,
                                          uint8_t reply_code)
{
    static const uint8_t zero_address[4] = {0, 0, 0, 0};
    if (!queue_socks_reply_ipv4(client, reply_code, zero_address, 0))
        return 0;
    client_close_after_flush(client);
    return 1;
}

static int client_start_udp_associate(socks5_client *client,
                                      const ygg_socks5_request *request)
{
    socks_socket udp_socket;
    if (client->is_unix) {
        /* The Go library derives the UDP bind address from the TCP
         * listener's local address; a UNIX listener has none, so it
         * replies with server failure. Mirror that. */
        socks_logf(client->server,
                   "server: local address is not TCP: *net.UnixAddr");
        return client_udp_association_failure(
            client, YGG_SOCKS5_REP_GENERAL_FAILURE);
    }
    struct sockaddr_in local_address;
    struct sockaddr_in advertised_address;
    ygg_event_id watch_id = 0;
    ygg_event_loop_result loop_result;
    int os_error = 0;
#ifdef _WIN32
    int address_length;
#else
    socklen_t address_length;
#endif
    uint8_t bound_ipv4[4];
    uint8_t bound6[16];
    uint16_t bound6_port = 0;
    uint8_t resolved_destination[16];
    int have_resolved = 0;
    int queued = 0;

    if (request->address_type == YGG_SOCKS5_ATYP_DOMAIN &&
        request->domain_length != 0) {
        /* things-go resolves a non-empty FQDN destination before
         * dispatching any command; a resolution failure is answered
         * with REP host-unreachable even for UDP ASSOCIATE. Mirror
         * that (deferring through CLIENT_RESOLVING while pending).
         * The datagram sender check stays control-peer based. */
        uint8_t destination[16];
        int pending = 0;
        if (!resolve_target(client->server, request->domain, destination,
                            &pending)) {
            size_t name_length = strlen(request->domain);
            if (pending) {
                if (name_length >= sizeof client->resolve_domain)
                    name_length = sizeof client->resolve_domain - 1u;
                memcpy(client->resolve_domain, request->domain, name_length);
                client->resolve_domain[name_length] = '\0';
                client->resolve_port = request->port;
                client->resolve_for_associate = 1;
                client->resolve_started_ms = iw_now_ms();
                client->phase = CLIENT_RESOLVING;
                return 1;
            }
            log_resolve_failure(client->server, request->domain);
            return client_udp_association_failure(
                client, YGG_SOCKS5_REP_HOST_UNREACHABLE);
        }
        memcpy(resolved_destination, destination,
               sizeof resolved_destination);
        have_resolved = 1;
    }
    /* things-go performs no requested-address check for UDP
     * ASSOCIATE: any requested DST.ADDR is accepted; the address
     * only filters incoming datagrams (YS-03). */

    udp_socket = socket(client->peer_is_v6 ? AF_INET6 : AF_INET,
                        SOCK_DGRAM, IPPROTO_UDP);
    if (udp_socket == SOCKS_INVALID_SOCKET) {
        client->server->last_os_error = socket_last_error();
        return client_udp_association_failure(
            client, YGG_SOCKS5_REP_GENERAL_FAILURE);
    }
    if (!socket_set_nonblocking(udp_socket, &os_error)) {
        client->server->last_os_error = os_error;
        socket_close(udp_socket);
        return client_udp_association_failure(
            client, YGG_SOCKS5_REP_GENERAL_FAILURE);
    }
    if (client->peer_is_v6) {
        struct sockaddr_in6 local6;
        struct sockaddr_in6 advertised6;
        static const uint8_t zero6[16] = {0};
#ifdef _WIN32
        int length6;
#else
        socklen_t length6;
#endif
        memset(&local6, 0, sizeof local6);
        local6.sin6_family = AF_INET6;
        memcpy(&local6.sin6_addr, client->server->bind_ipv6, 16);
        local6.sin6_port = 0;
        if (bind(udp_socket, (struct sockaddr *)&local6,
                 sizeof local6) != 0) {
            client->server->last_os_error = socket_last_error();
            socket_close(udp_socket);
            return client_udp_association_failure(
                client, YGG_SOCKS5_REP_GENERAL_FAILURE);
        }
        length6 = (int)sizeof local6;
        if (getsockname(udp_socket, (struct sockaddr *)&local6,
                        &length6) != 0) {
            client->server->last_os_error = socket_last_error();
            socket_close(udp_socket);
            return client_udp_association_failure(
                client, YGG_SOCKS5_REP_GENERAL_FAILURE);
        }
        advertised6 = local6;
        if (memcmp(&advertised6.sin6_addr, zero6, 16) == 0) {
            length6 = (int)sizeof advertised6;
            if (getsockname(client->socket,
                            (struct sockaddr *)&advertised6,
                            &length6) != 0) {
                client->server->last_os_error = socket_last_error();
                socket_close(udp_socket);
                return client_udp_association_failure(
                    client, YGG_SOCKS5_REP_GENERAL_FAILURE);
            }
        }
        memcpy(bound6, &advertised6.sin6_addr, 16);
        bound6_port = ntohs(local6.sin6_port);
    } else {
        memset(&local_address, 0, sizeof local_address);
        local_address.sin_family = AF_INET;
        local_address.sin_addr.s_addr = htonl(
            client->server->bind_ipv4_host_order);
        local_address.sin_port = 0;
        if (bind(udp_socket, (struct sockaddr *)&local_address,
                 sizeof local_address) != 0) {
            client->server->last_os_error = socket_last_error();
            socket_close(udp_socket);
            return client_udp_association_failure(
                client, YGG_SOCKS5_REP_GENERAL_FAILURE);
        }
        address_length = (int)sizeof local_address;
        if (getsockname(udp_socket, (struct sockaddr *)&local_address,
                        &address_length) != 0) {
            client->server->last_os_error = socket_last_error();
            socket_close(udp_socket);
            return client_udp_association_failure(
                client, YGG_SOCKS5_REP_GENERAL_FAILURE);
        }
        advertised_address = local_address;
        if (advertised_address.sin_addr.s_addr == htonl(INADDR_ANY)) {
            address_length = (int)sizeof advertised_address;
            if (getsockname(client->socket,
                            (struct sockaddr *)&advertised_address,
                            &address_length) != 0) {
                client->server->last_os_error = socket_last_error();
                socket_close(udp_socket);
                return client_udp_association_failure(
                    client, YGG_SOCKS5_REP_GENERAL_FAILURE);
            }
        }
        memcpy(bound_ipv4, &advertised_address.sin_addr.s_addr,
               sizeof bound_ipv4);
    }

    client->udp_stack_port = allocate_udp_stack_port(client->server);
    if (client->udp_stack_port == 0) {
        socket_close(udp_socket);
        return client_udp_association_failure(
            client, YGG_SOCKS5_REP_GENERAL_FAILURE);
    }
    loop_result = ygg_event_loop_add_socket(
        client->server->loop, (ygg_event_socket)udp_socket,
        YGG_EVENT_READ | YGG_EVENT_EXCEPT,
        client_udp_event, client, &watch_id);
    if (loop_result != YGG_EVENT_LOOP_OK) {
        socket_close(udp_socket);
        return client_udp_association_failure(
            client, YGG_SOCKS5_REP_GENERAL_FAILURE);
    }
    client->udp_socket = udp_socket;
    client->udp_watch_id = watch_id;
    client->udp_local_port = client->peer_is_v6
                                 ? bound6_port
                                 : ntohs(local_address.sin_port);
    client->udp_expected_client_port = request->port;
    if (request->address_type == YGG_SOCKS5_ATYP_DOMAIN &&
        request->domain_length == 0) {
        client->udp_filter_kind = 3;
    } else if (request->address_type == YGG_SOCKS5_ATYP_IPV4) {
        static const uint8_t zero4[4] = {0};
        if (memcmp(request->address, zero4, sizeof zero4) == 0) {
            client->udp_filter_kind = 0;
        } else {
            client->udp_filter_kind = 1;
            memcpy(client->udp_filter_addr, request->address, 4);
        }
    } else if (have_resolved) {
        static const uint8_t zero6[16] = {0};
        if (memcmp(resolved_destination, zero6, sizeof zero6) == 0) {
            client->udp_filter_kind = 0;
        } else {
            client->udp_filter_kind = 2;
            memcpy(client->udp_filter_addr, resolved_destination, 16);
        }
    } else if (request->address_type == YGG_SOCKS5_ATYP_IPV6) {
        static const uint8_t zero6[16] = {0};
        if (memcmp(request->address, zero6, sizeof zero6) == 0) {
            client->udp_filter_kind = 0;
        } else {
            client->udp_filter_kind = 2;
            memcpy(client->udp_filter_addr, request->address, 16);
        }
    } else {
        client->udp_filter_kind = 3;
    }
    client->udp_associated = 1;
    client->phase = CLIENT_UDP_RELAY;
    {
        /* things-go logs the requested destination (post-resolution
         * AddrSpec.String()) and the UDP listener address. */
        char wanted[80];
        char listen_text[64];
        if (request->address_type == YGG_SOCKS5_ATYP_IPV4) {
            char dotted[16];
            format_ipv4_go(request->address, dotted);
            (void)snprintf(wanted, sizeof wanted, "%s:%u", dotted,
                           (unsigned)request->port);
        } else if (request->address_type == YGG_SOCKS5_ATYP_DOMAIN &&
                   request->domain_length == 0) {
            (void)snprintf(wanted, sizeof wanted, ":%u",
                           (unsigned)request->port);
        } else if (have_resolved) {
            format_hostport_go(resolved_destination, request->port, wanted,
                               sizeof wanted);
        } else if (request->address_type == YGG_SOCKS5_ATYP_IPV6) {
            format_hostport_go(request->address, request->port, wanted,
                               sizeof wanted);
        } else {
            (void)snprintf(wanted, sizeof wanted, "%s:%u", request->domain,
                           (unsigned)request->port);
        }
        if (client->peer_is_v6) {
            format_hostport_go(bound6, client->udp_local_port, listen_text,
                               sizeof listen_text);
        } else {
            char dotted[16];
            format_ipv4_go(bound_ipv4, dotted);
            (void)snprintf(listen_text, sizeof listen_text, "%s:%u", dotted,
                           (unsigned)client->udp_local_port);
        }
        socks_logf(client->server,
                   "client want to used addr %s, listen addr: %s", wanted,
                   listen_text);
    }
    if (client->peer_is_v6)
        queued = queue_socks_reply(client, YGG_SOCKS5_REP_SUCCEEDED,
                                   bound6, client->udp_local_port);
    else
        queued = queue_socks_reply_ipv4(client,
                                        YGG_SOCKS5_REP_SUCCEEDED,
                                        bound_ipv4,
                                        client->udp_local_port);
    if (!queued) {
        client_begin_drain(client, iw_now_ms());
        return 0;
    }
    return 1;
}

static void client_close_host(socks5_client *client)
{
    if (client->watch_id != 0) {
        (void)ygg_event_loop_remove_socket(client->server->loop,
                                           client->watch_id);
        client->watch_id = 0;
    }
    if (client->udp_watch_id != 0) {
        (void)ygg_event_loop_remove_socket(client->server->loop,
                                           client->udp_watch_id);
        client->udp_watch_id = 0;
    }
    if (client->socket != SOCKS_INVALID_SOCKET) {
        socket_close(client->socket);
        client->socket = SOCKS_INVALID_SOCKET;
    }
    if (client->udp_socket != SOCKS_INVALID_SOCKET) {
        socket_close(client->udp_socket);
        client->udp_socket = SOCKS_INVALID_SOCKET;
    }
}

static void client_begin_drain(socks5_client *client, uint64_t now_ms)
{
    ygg_tcp_conn_state state;
    if (client->phase == CLIENT_DRAINING)
        return;
    client->phase = CLIENT_DRAINING;
    client_close_host(client);
    if (client->protocol != NULL) {
        ygg_socks5_session_destroy(client->protocol);
        client->protocol = NULL;
    }
    client->client_to_stack_length = 0;
    client->stack_to_client_length = 0;
    if (client->tcp == NULL)
        return;
    state = ygg_tcp_conn_get_state(client->tcp);
    if (!client->tcp_close_requested &&
        (state == YGG_TCP_STATE_ESTABLISHED ||
         state == YGG_TCP_STATE_CLOSE_WAIT)) {
        if (ygg_tcp_close(client->tcp, now_ms) == YGG_TCP_STACK_OK)
            client->tcp_close_requested = 1;
    }
}

static void client_free(socks5_client *client)
{
    if (client == NULL)
        return;
    client_close_host(client);
    if (client->protocol != NULL)
        ygg_socks5_session_destroy(client->protocol);
    free(client);
}

static void server_reap_client(ygg_socks5_server *server, size_t index,
                               uint64_t now_ms)
{
    socks5_client *client = server->sessions[index];
    ygg_tcp_conn_state state;
    if (client == NULL || client->phase != CLIENT_DRAINING)
        return;
    if (client->tcp != NULL) {
        state = ygg_tcp_conn_get_state(client->tcp);
        if (!client->tcp_close_requested &&
            (state == YGG_TCP_STATE_ESTABLISHED ||
             state == YGG_TCP_STATE_CLOSE_WAIT)) {
            if (ygg_tcp_close(client->tcp, now_ms) == YGG_TCP_STACK_OK)
                client->tcp_close_requested = 1;
            state = ygg_tcp_conn_get_state(client->tcp);
        }
        if (state != YGG_TCP_STATE_CLOSED && state != YGG_TCP_STATE_FAILED)
            return;
        (void)ygg_tcp_conn_release(client->tcp);
        client->tcp = NULL;
    }
    server->sessions[index] = NULL;
    client_free(client);
}

static void client_close_after_flush(socks5_client *client)
{
    client->phase = CLIENT_CLOSING;
    client->close_after_flush = 1;
}

static uint8_t map_connect_error(ygg_tcp_stack_result result)
{
    if (result == YGG_TCP_STACK_ERR_RESET)
        return YGG_SOCKS5_REP_CONNECTION_REFUSED;
    if (result == YGG_TCP_STACK_ERR_TIMEOUT)
        return YGG_SOCKS5_REP_HOST_UNREACHABLE;
    if (result == YGG_TCP_STACK_ERR_NO_PORT ||
        result == YGG_TCP_STACK_ERR_NOMEM)
        return YGG_SOCKS5_REP_GENERAL_FAILURE;
    /* Port 0 dials fail in gonet with a "connection refused" error,
     * which things-go maps by substring to REP connection-refused.
     * ERR_ARGUMENT from ygg_tcp_connect is exactly that case here. */
    if (result == YGG_TCP_STACK_ERR_ARGUMENT)
        return YGG_SOCKS5_REP_CONNECTION_REFUSED;
    return YGG_SOCKS5_REP_HOST_UNREACHABLE;
}

static void client_fail_connect(socks5_client *client,
                                ygg_tcp_stack_result reason,
                                uint64_t now_ms)
{
    uint8_t reply_code = map_connect_error(reason);
    {
        char destination_text[64];
        format_hostport_go(client->connect_destination,
                           client->connect_port, destination_text,
                           sizeof destination_text);
        socks_logf(client->server,
                   "server: connect to %s failed, connect tcp %s: %s",
                   destination_text, destination_text,
                   connect_error_text(reason));
    }
    if (client->tcp != NULL) {
        ygg_tcp_conn_state state = ygg_tcp_conn_get_state(client->tcp);
        if (state == YGG_TCP_STATE_CLOSED || state == YGG_TCP_STATE_FAILED) {
            (void)ygg_tcp_conn_release(client->tcp);
            client->tcp = NULL;
        } else if (state == YGG_TCP_STATE_ESTABLISHED ||
                   state == YGG_TCP_STATE_CLOSE_WAIT) {
            if (ygg_tcp_close(client->tcp, now_ms) == YGG_TCP_STACK_OK)
                client->tcp_close_requested = 1;
        }
    }
    if (!queue_socks_reply(client, reply_code, NULL, 0)) {
        client_begin_drain(client, now_ms);
        return;
    }
    client_close_after_flush(client);
}


/* ---- DNS TCP transport (TC retry on the -nameserver path) ---- */

static int server_dns_tcp_map(ygg_tcp_stack_result result)
{
    switch (result) {
    case YGG_TCP_STACK_OK:
        return YGG_DNS_TCP_OK;
    case YGG_TCP_STACK_WOULD_BLOCK:
        return YGG_DNS_TCP_WOULD_BLOCK;
    case YGG_TCP_STACK_EOF:
        return YGG_DNS_TCP_EOF;
    case YGG_TCP_STACK_ERR_RESET:
    case YGG_TCP_STACK_ERR_ARGUMENT:
        return YGG_DNS_TCP_ERR_REFUSED;
    case YGG_TCP_STACK_ERR_TIMEOUT:
        return YGG_DNS_TCP_ERR_TIMEOUT;
    default:
        return YGG_DNS_TCP_ERR_OTHER;
    }
}

static int server_dns_tcp_connect(void *context,
                                  const uint8_t destination[16],
                                  uint16_t port, uint64_t now_ms,
                                  void **connection_out)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    ygg_tcp_conn *connection = NULL;
    ygg_tcp_stack_result result;
    *connection_out = NULL;
    result = ygg_tcp_connect(server->stack, destination, port, 0, now_ms,
                             &connection);
    if (result != YGG_TCP_STACK_OK) {
        if (connection != NULL) {
            (void)ygg_tcp_close(connection, now_ms);
            if (ygg_tcp_conn_get_state(connection) ==
                    YGG_TCP_STATE_CLOSED ||
                ygg_tcp_conn_get_state(connection) ==
                    YGG_TCP_STATE_FAILED)
                (void)ygg_tcp_conn_release(connection);
        }
        return server_dns_tcp_map(result);
    }
    *connection_out = connection;
    return YGG_DNS_TCP_OK;
}

static int server_dns_tcp_state(void *context, void *connection_opaque,
                                int *error_out)
{
    ygg_tcp_conn *connection = (ygg_tcp_conn *)connection_opaque;
    (void)context;
    if (error_out != NULL)
        *error_out = YGG_DNS_TCP_ERR_OTHER;
    switch (ygg_tcp_conn_get_state(connection)) {
    case YGG_TCP_STATE_SYN_SENT:
    case YGG_TCP_STATE_SYN_RECEIVED:
        return YGG_DNS_TCP_STATE_CONNECTING;
    case YGG_TCP_STATE_FAILED:
    case YGG_TCP_STATE_CLOSED:
        if (error_out != NULL)
            *error_out = server_dns_tcp_map(
                ygg_tcp_conn_get_error(connection));
        return ygg_tcp_conn_get_state(connection) == YGG_TCP_STATE_FAILED
                   ? YGG_DNS_TCP_STATE_FAILED
                   : YGG_DNS_TCP_STATE_CLOSED;
    default:
        return YGG_DNS_TCP_STATE_ESTABLISHED;
    }
}

static int server_dns_tcp_write(void *context, void *connection_opaque,
                                const uint8_t *data, size_t length,
                                uint64_t now_ms, size_t *accepted_out)
{
    ygg_tcp_conn *connection = (ygg_tcp_conn *)connection_opaque;
    size_t accepted = 0;
    (void)context;
    if (accepted_out != NULL)
        *accepted_out = 0;
    ygg_tcp_stack_result result =
        ygg_tcp_write(connection, data, length, &accepted, now_ms);
    if (accepted_out != NULL)
        *accepted_out = accepted;
    return server_dns_tcp_map(result);
}

static int server_dns_tcp_read(void *context, void *connection_opaque,
                               uint8_t *buffer, size_t capacity,
                               uint64_t now_ms, size_t *received_out)
{
    ygg_tcp_conn *connection = (ygg_tcp_conn *)connection_opaque;
    size_t received = 0;
    (void)context;
    if (received_out != NULL)
        *received_out = 0;
    ygg_tcp_stack_result result =
        ygg_tcp_read(connection, buffer, capacity, &received, now_ms);
    if (received_out != NULL)
        *received_out = received;
    return server_dns_tcp_map(result);
}

static uint16_t server_dns_tcp_local_port(void *context,
                                          void *connection_opaque)
{
    (void)context;
    return ygg_tcp_conn_local_port((ygg_tcp_conn *)connection_opaque);
}

/* Ownership transfers here: initiate the close and either release at
 * once (terminal state) or park the connection on the pending list,
 * where the server timer releases it once the stack settles. */
static void server_dns_tcp_close(void *context, void *connection_opaque,
                                 uint64_t now_ms)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    ygg_tcp_conn *connection = (ygg_tcp_conn *)connection_opaque;
    ygg_tcp_conn_state state;
    dns_tcp_pending *pending;
    if (server == NULL || connection == NULL)
        return;
    state = ygg_tcp_conn_get_state(connection);
    if (state == YGG_TCP_STATE_ESTABLISHED ||
        state == YGG_TCP_STATE_CLOSE_WAIT ||
        state == YGG_TCP_STATE_SYN_SENT ||
        state == YGG_TCP_STATE_SYN_RECEIVED)
        (void)ygg_tcp_close(connection, now_ms);
    state = ygg_tcp_conn_get_state(connection);
    if (state == YGG_TCP_STATE_CLOSED || state == YGG_TCP_STATE_FAILED) {
        (void)ygg_tcp_conn_release(connection);
        return;
    }
    pending = (dns_tcp_pending *)malloc(sizeof *pending);
    if (pending == NULL)
        return; /* the supplied stack reclaims it when destroyed */
    pending->connection = connection;
    pending->next = server->dns_tcp_pending_conns;
    server->dns_tcp_pending_conns = pending;
}

static const ygg_dns_tcp_ops server_dns_tcp_ops = {
    server_dns_tcp_connect, server_dns_tcp_state, server_dns_tcp_write,
    server_dns_tcp_read, server_dns_tcp_local_port, server_dns_tcp_close};

static void server_reap_dns_tcp_pending(ygg_socks5_server *server)
{
    dns_tcp_pending **link = &server->dns_tcp_pending_conns;
    while (*link != NULL) {
        dns_tcp_pending *pending = *link;
        ygg_tcp_conn_state state =
            ygg_tcp_conn_get_state(pending->connection);
        if (state == YGG_TCP_STATE_CLOSED ||
            state == YGG_TCP_STATE_FAILED) {
            *link = pending->next;
            (void)ygg_tcp_conn_release(pending->connection);
            free(pending);
        } else {
            link = &pending->next;
        }
    }
}

static int server_dns_send(void *context, uint16_t source_port,
                           const uint8_t destination[16],
                           uint16_t destination_port,
                           const uint8_t *payload, size_t payload_length)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    size_t segment_length = 0, packet_length = 0;
    ygg_ip6_result result;
    result = ygg_udp_build(server->udp_segment_buffer, YGG_IP6_MAX_PAYLOAD,
                           &segment_length, ygg_netif_address(server->netif),
                           destination, source_port, destination_port,
                           payload, payload_length);
    if (result != YGG_IP6_OK)
        return 0;
    result = ygg_ip6_build(server->udp_packet_buffer, SOCKS_UDP_PACKET_CAPACITY,
                           &packet_length, ygg_netif_address(server->netif),
                           destination, 0, 0, YGG_IP6_NH_UDP,
                           YGG_IP6_DEFAULT_HOP_LIMIT,
                           server->udp_segment_buffer, segment_length);
    if (result != YGG_IP6_OK)
        return 0;
    return ygg_netif_send(server->netif, server->udp_packet_buffer,
                          packet_length) >= 0;
}

/* YggStack 1.0.7 resolution order: built-in *.pk.ygg key names, then
 * AAAA through the configured -nameserver over the Yggdrasil UDP stack;
 * with no -nameserver, the host system resolver (Go's net.Resolver
 * default when its Dial is unset). Returns 1 with the address filled, 0
 * with *pending_out=1 while the query is in flight, 0 otherwise. */
static int resolve_target(ygg_socks5_server *server, const char *hostname,
                          uint8_t destination[16], int *pending_out)
{
    int start;
    int status;
    uint8_t result[16];
    int error_kind = 0;
    char error_server[64];
    char error_text[128];
    *pending_out = 0;
    resolve_last_clear();
    error_server[0] = '\0';
    error_text[0] = '\0';
    if (ygg_dns_parse_pkygg(hostname, destination))
        return 1;
    {
        /* Go's resolver treats every ".pk.ygg" name as a key name: a
         * hex error there is final and never falls back to DNS. */
        size_t name_length = strlen(hostname);
        if (name_length >= 7 &&
            strcmp(hostname + name_length - 7, ".pk.ygg") == 0)
            return 0;
    }
    {
        /* Go's NameResolver short-circuits net.ParseIP(host) before
         * any DNS lookup: an IP literal sent as a SOCKS domain name
         * never reaches DNS (YS-20). */
        int ip_kind = 0;
        uint32_t ip_v4 = 0;
        uint8_t ip_v6[16];
        if (go_parse_ip(hostname, &ip_kind, &ip_v4, ip_v6)) {
            if (ip_kind == ADDR_V4) {
                memset(destination, 0, 12);
                destination[10] = 0xff;
                destination[11] = 0xff;
                destination[12] = (uint8_t)(ip_v4 >> 24);
                destination[13] = (uint8_t)(ip_v4 >> 16);
                destination[14] = (uint8_t)(ip_v4 >> 8);
                destination[15] = (uint8_t)ip_v4;
            } else {
                memcpy(destination, ip_v6, 16);
            }
            return 1;
        }
    }
    if (!server->nameserver_set) {
        if (ygg_dns_resolver_start_host(server->resolver, hostname) == 0)
            return 0;
        *pending_out = 1;
        status = ygg_dns_resolver_poll_ex(server->resolver, iw_now_ms(),
                                          hostname, result, &error_kind,
                                          error_server,
                                          sizeof error_server, error_text,
                                          sizeof error_text);
        if (status == YGG_DNS_RESOLVER_DONE) {
            *pending_out = 0;
            memcpy(destination, result, 16);
            return 1;
        }
        if (status == YGG_DNS_RESOLVER_FAILED) {
            *pending_out = 0;
            resolve_last_store(error_kind, error_server, error_text);
        }
        return 0;
    }
    start = ygg_dns_resolver_start(server->resolver, hostname,
                                   server->nameserver_addr,
                                   server->nameserver_port);
    if (start == 0)
        return 0;
    status = ygg_dns_resolver_poll_ex(server->resolver, iw_now_ms(), hostname,
                                      result, &error_kind, error_server,
                                      sizeof error_server, error_text,
                                      sizeof error_text);
    if (status == YGG_DNS_RESOLVER_DONE) {
        memcpy(destination, result, 16);
        return 1;
    }
    if (status == YGG_DNS_RESOLVER_FAILED) {
        resolve_last_store(error_kind, error_server, error_text);
        return 0;
    }
    *pending_out = 1;
    return 0;
}

static int client_begin_tcp_connect(socks5_client *client,
                                    const uint8_t destination[16],
                                    uint16_t port, uint64_t now_ms)
{
    ygg_tcp_stack_result result;
    ygg_tcp_conn *connection = NULL;
    memcpy(client->connect_destination, destination,
           sizeof client->connect_destination);
    client->connect_port = port;
    if (socks_addr_is_v4_mapped(destination)) {
        /* gonet rejects IPv4 dials immediately ("unknown protocol");
         * mirror the ATYP_IPV4 branch (YS-20). */
        char dotted[16];
        format_ipv4_go(destination + 12, dotted);
        if (!queue_socks_reply(client, YGG_SOCKS5_REP_HOST_UNREACHABLE,
                               NULL, 0))
            return 0;
        socks_logf(client->server,
                   "server: connect to %s:%u failed, connect tcp "
                   "%s:%u: unknown protocol",
                   dotted, (unsigned)port, dotted, (unsigned)port);
        client_close_after_flush(client);
        return 1;
    }
    result = ygg_tcp_connect(client->server->stack, destination,
                             port, 0, now_ms, &connection);
    if (connection != NULL)
        client->tcp = connection;
    if (result != YGG_TCP_STACK_OK) {
        client_fail_connect(client, result, now_ms);
        return 1;
    }
    if (client->tcp == NULL) {
        client_fail_connect(client, YGG_TCP_STACK_ERR_NOMEM, now_ms);
        return 1;
    }
    client->phase = CLIENT_CONNECTING;
    return 1;
}

static int client_start_connect(socks5_client *client,
                                const ygg_socks5_request *request,
                                uint64_t now_ms)
{
    if (request->command == YGG_SOCKS5_CMD_UDP_ASSOCIATE)
        return client_start_udp_associate(client, request);
    if (request->command != YGG_SOCKS5_CMD_CONNECT) {
        /* BIND also lands here (REP command-not-supported, silently);
         * any other unknown command is logged by things-go. */
        if (request->command != YGG_SOCKS5_CMD_BIND)
            socks_logf(client->server, "server: unrecognized command[%u]",
                       (unsigned)request->command);
        if (!queue_socks_reply(client,
                               YGG_SOCKS5_REP_COMMAND_NOT_SUPPORTED,
                               NULL, 0))
            return 0;
        client_close_after_flush(client);
        return 1;
    }
    {
        uint8_t destination[16];
        if (request->address_type == YGG_SOCKS5_ATYP_IPV6) {
            memcpy(destination, request->address, sizeof destination);
        } else if (request->address_type == YGG_SOCKS5_ATYP_DOMAIN) {
            int pending = 0;
            if (request->domain_length == 0) {
                /* things-go skips resolution for an empty FQDN and dials
                 * the zero address, which pends in the stack like Go. */
                memset(destination, 0, sizeof destination);
            } else if (!resolve_target(client->server, request->domain,
                                       destination, &pending)) {
                if (pending) {
                    {
                        size_t name_length = strlen(request->domain);
                        if (name_length >= sizeof client->resolve_domain)
                            name_length = sizeof client->resolve_domain - 1u;
                        memcpy(client->resolve_domain, request->domain,
                               name_length);
                        client->resolve_domain[name_length] = '\0';
                    }
                    client->resolve_port = request->port;
                    client->resolve_for_associate = 0;
                    client->resolve_started_ms = now_ms;
                    client->phase = CLIENT_RESOLVING;
                    return 1;
                }
                if (!queue_socks_reply(client,
                                       YGG_SOCKS5_REP_HOST_UNREACHABLE,
                                       NULL, 0))
                    return 0;
                log_resolve_failure(client->server, request->domain);
                client_close_after_flush(client);
                return 1;
            }
        } else {
            /* things-go dials IPv4 destinations through the stack
             * dialer, which fails immediately (REP host-unreachable);
             * only unknown address types get REP=8 up front. Verified
             * live against Go yggstack 1.0.8 (TODO T10). */
            uint8_t reply_code =
                request->address_type == YGG_SOCKS5_ATYP_IPV4
                    ? YGG_SOCKS5_REP_HOST_UNREACHABLE
                    : YGG_SOCKS5_REP_ADDRESS_TYPE_NOT_SUPPORTED;
            if (!queue_socks_reply(client, reply_code, NULL, 0))
                return 0;
            if (request->address_type == YGG_SOCKS5_ATYP_IPV4) {
                char dotted[16];
                format_ipv4_go(request->address, dotted);
                socks_logf(client->server,
                           "server: connect to %s:%u failed, connect tcp "
                           "%s:%u: unknown protocol",
                           dotted, (unsigned)request->port, dotted,
                           (unsigned)request->port);
            }
            client_close_after_flush(client);
            return 1;
        }
        return client_begin_tcp_connect(client, destination, request->port,
                                        now_ms);
    }
}

static void client_parse_protocol(socks5_client *client,
                                  const uint8_t *input, size_t length,
                                  uint64_t now_ms)
{
    size_t position = 0;
    while (position < length && client->phase == CLIENT_PROTOCOL) {
        size_t consumed = 0;
        ygg_socks5_result result = ygg_socks5_feed(
            client->protocol, input + position, length - position, &consumed);
        if (consumed > length - position) {
            client_begin_drain(client, now_ms);
            return;
        }
        position += consumed;
        if (result == YGG_SOCKS5_METHOD_REPLY_READY ||
            result == YGG_SOCKS5_METHOD_REJECTED) {
            uint8_t method_reply[2];
            const char *error_text =
                ygg_socks5_session_error_text(client->protocol);
            int have_reply = ygg_socks5_take_method_reply(client->protocol,
                                                          method_reply) &&
                             queue_append(client->stack_to_client,
                                          &client->stack_to_client_length,
                                          method_reply,
                                          sizeof method_reply);
            if (result == YGG_SOCKS5_METHOD_REJECTED) {
                /* Version failures carry their things-go text; the
                 * no-acceptable-method failure is the auth wrap. */
                if (error_text[0] != '\0')
                    socks_logf(client->server, "server: %s", error_text);
                else
                    socks_logf(client->server,
                               "server: failed to authenticate: no "
                               "supported authentication mechanism");
                if (!have_reply) {
                    client_begin_drain(client, now_ms);
                    return;
                }
                client_close_after_flush(client);
                break;
            }
            if (!have_reply) {
                client_begin_drain(client, now_ms);
                return;
            }
            continue;
        }
        if (result == YGG_SOCKS5_REQUEST_READY) {
            const ygg_socks5_request *request = NULL;
            if (ygg_socks5_get_request(client->protocol, &request) !=
                    YGG_SOCKS5_REQUEST_READY || request == NULL ||
                !client_start_connect(client, request, now_ms)) {
                client_begin_drain(client, now_ms);
                return;
            }
            if ((client->phase == CLIENT_CONNECTING ||
                 client->phase == CLIENT_RESOLVING) && position < length &&
                !queue_append(client->client_to_stack,
                              &client->client_to_stack_length,
                              input + position, length - position)) {
                client_begin_drain(client, now_ms);
                return;
            }
            return;
        }
        if (result == YGG_SOCKS5_PROTOCOL_REJECTED) {
            uint8_t reply_code = ygg_socks5_rejection_code(client->protocol);
            const char *error_text =
                ygg_socks5_session_error_text(client->protocol);
            if (!queue_socks_reply(client, reply_code, NULL, 0)) {
                client_begin_drain(client, now_ms);
                return;
            }
            if (error_text[0] != '\0')
                socks_logf(client->server, "server: %s", error_text);
            client_close_after_flush(client);
            return;
        }
        if (result == YGG_SOCKS5_NEED_MORE)
            return;
        if (result < 0) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (consumed == 0)
            return;
    }
}

static int client_flush_host(socks5_client *client)
{
    while (client->stack_to_client_length != 0) {
        int sent = socket_send(client->socket, client->stack_to_client,
                               client->stack_to_client_length);
        if (sent == SOCKS_IO_WOULD_BLOCK)
            return 1;
        if (sent <= 0)
            return 0;
        queue_consume(client->stack_to_client,
                      &client->stack_to_client_length, (size_t)sent);
    }
    return 1;
}

static int client_read_host(socks5_client *client, uint64_t now_ms)
{
    uint8_t input[SOCKS_IO_CHUNK];
    size_t available = SOCKS_BUFFER_CAPACITY -
                       client->client_to_stack_length;
    size_t capacity = sizeof input;
    int received;
    if (available == 0)
        return 1;
    if (capacity > available)
        capacity = available;
    received = socket_recv(client->socket, input, capacity);
    if (received == SOCKS_IO_WOULD_BLOCK)
        return 1;
    if (received == SOCKS_IO_FAILED)
        return 0;
    if (received == 0) {
        client->host_eof = 1;
        if (client->phase == CLIENT_PROTOCOL) {
            char eof_text[192];
            if (ygg_socks5_session_eof_text(client->protocol, eof_text,
                                            sizeof eof_text))
                socks_logf(client->server, "server: %s", eof_text);
        }
        if (client->phase == CLIENT_PROTOCOL ||
            client->phase == CLIENT_UDP_RELAY) {
            client_begin_drain(client, now_ms);
            return 1;
        }
        return 1;
    }
    if (client->phase == CLIENT_PROTOCOL) {
        client_parse_protocol(client, input, (size_t)received, now_ms);
    } else if (client->phase == CLIENT_RELAY ||
               client->phase == CLIENT_CONNECTING ||
               client->phase == CLIENT_RESOLVING) {
        if (!queue_append(client->client_to_stack,
                          &client->client_to_stack_length,
                          input, (size_t)received))
            return 0;
    }
    return 1;
}

static void server_update_client_watch(socks5_client *client)
{
    unsigned events = YGG_EVENT_EXCEPT;
    if (client->socket == SOCKS_INVALID_SOCKET || client->watch_id == 0 ||
        client->phase == CLIENT_DRAINING)
        return;
    if (!client->host_eof &&
        ((client->phase == CLIENT_PROTOCOL ||
          client->phase == CLIENT_UDP_RELAY) ||
         ((client->phase == CLIENT_CONNECTING ||
           client->phase == CLIENT_RELAY) &&
          client->client_to_stack_length < SOCKS_BUFFER_CAPACITY)))
        events |= YGG_EVENT_READ;
    if (client->stack_to_client_length != 0)
        events |= YGG_EVENT_WRITE;
    (void)ygg_event_loop_update_socket(client->server->loop,
                                       client->watch_id, events);
}

static void client_socket_event(ygg_event_loop *loop, ygg_event_id watch_id,
                                ygg_event_socket event_socket,
                                unsigned events, void *context)
{
    socks5_client *client = (socks5_client *)context;
    uint64_t now_ms = iw_now_ms();
    (void)loop;
    (void)watch_id;
    (void)event_socket;
    if ((events & YGG_EVENT_EXCEPT) != 0) {
        client_begin_drain(client, now_ms);
        return;
    }
    if ((events & YGG_EVENT_WRITE) != 0) {
        if (!client_flush_host(client)) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (client->close_after_flush &&
            client->stack_to_client_length == 0) {
            client_begin_drain(client, now_ms);
            return;
        }
    }
    if ((events & YGG_EVENT_READ) != 0 &&
        client->socket != SOCKS_INVALID_SOCKET && !client->host_eof) {
        if (!client_read_host(client, now_ms)) {
            client_begin_drain(client, now_ms);
            return;
        }
    }
    if (client->phase == CLIENT_DRAINING)
        return;
    /* A greeting response can be produced while processing a read event; try
     * an immediate nonblocking write rather than waiting for another select. */
    if (client->stack_to_client_length != 0 &&
        !client_flush_host(client)) {
        client_begin_drain(client, now_ms);
        return;
    }
    if (client->close_after_flush && client->stack_to_client_length == 0) {
        client_begin_drain(client, now_ms);
        return;
    }
    server_update_client_watch(client);
}

static void server_poll_client(socks5_client *client, uint64_t now_ms)
{
    ygg_tcp_conn_state state;
    if (client->phase == CLIENT_DRAINING)
        return;
    if (client->phase == CLIENT_CLOSING) {
        if (client->stack_to_client_length != 0 &&
            !client_flush_host(client)) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (client->stack_to_client_length == 0)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }
    if (client->phase == CLIENT_UDP_RELAY) {
        if (client->host_eof)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }
    if (client->phase == CLIENT_RESOLVING) {
        uint8_t destination[16];
        int status;
        int error_kind = 0;
        char error_server[64];
        char error_text[128];
        /* No artificial deadline: Go waits for its resolver (context
         * cancellation only when the SOCKS connection itself dies). */
        resolve_last_clear();
        error_server[0] = '\0';
        error_text[0] = '\0';
        if (client->server->nameserver_set) {
            (void)ygg_dns_resolver_start(client->server->resolver,
                                         client->resolve_domain,
                                         client->server->nameserver_addr,
                                         client->server->nameserver_port);
            status = ygg_dns_resolver_poll_ex(
                client->server->resolver, now_ms, client->resolve_domain,
                destination, &error_kind, error_server,
                sizeof error_server, error_text, sizeof error_text);
        } else {
            (void)ygg_dns_resolver_start_host(client->server->resolver,
                                              client->resolve_domain);
            status = ygg_dns_resolver_poll_ex(
                client->server->resolver, now_ms, client->resolve_domain,
                destination, &error_kind, error_server,
                sizeof error_server, error_text, sizeof error_text);
        }
        if (status == YGG_DNS_RESOLVER_FAILED)
            resolve_last_store(error_kind, error_server, error_text);
        if (status == YGG_DNS_RESOLVER_DONE) {
            if (client->resolve_for_associate) {
                ygg_socks5_request assoc_request;
                memset(&assoc_request, 0, sizeof assoc_request);
                assoc_request.command = YGG_SOCKS5_CMD_UDP_ASSOCIATE;
                assoc_request.address_type = YGG_SOCKS5_ATYP_DOMAIN;
                memcpy(assoc_request.domain, client->resolve_domain,
                       strlen(client->resolve_domain) + 1u);
                assoc_request.domain_length =
                    (uint8_t)strlen(client->resolve_domain);
                assoc_request.port = client->resolve_port;
                client->resolve_for_associate = 0;
                (void)client_start_udp_associate(client, &assoc_request);
                return;
            }
            (void)client_begin_tcp_connect(client, destination,
                                           client->resolve_port, now_ms);
            return;
        }
        if (status == YGG_DNS_RESOLVER_FAILED) {
            if (!queue_socks_reply(client, YGG_SOCKS5_REP_HOST_UNREACHABLE,
                                   NULL, 0)) {
                client_begin_drain(client, now_ms);
                return;
            }
            log_resolve_failure(client->server, client->resolve_domain);
            client_close_after_flush(client);
        }
        return;
    }
    if (client->phase == CLIENT_CONNECTING) {
        state = ygg_tcp_conn_get_state(client->tcp);
        if (state == YGG_TCP_STATE_ESTABLISHED) {
            if (!queue_socks_reply(client, YGG_SOCKS5_REP_SUCCEEDED,
                                   ygg_tcp_stack_address(client->server->stack),
                                   ygg_tcp_conn_local_port(client->tcp))) {
                client_begin_drain(client, now_ms);
                return;
            }
            client->phase = CLIENT_RELAY;
        } else if (state == YGG_TCP_STATE_FAILED ||
                   state == YGG_TCP_STATE_CLOSED) {
            ygg_tcp_stack_result error = ygg_tcp_conn_get_error(client->tcp);
            client_fail_connect(client, error, now_ms);
            server_update_client_watch(client);
            return;
        } else {
            server_update_client_watch(client);
            return;
        }
    }
    if (client->phase != CLIENT_RELAY || client->tcp == NULL)
        return;

    state = ygg_tcp_conn_get_state(client->tcp);
    if (state == YGG_TCP_STATE_FAILED || state == YGG_TCP_STATE_CLOSED) {
        /* things-go handleConnect: the first proxy error closes both
         * connections at once; pending data is dropped (YS-22). */
        client_begin_drain(client, now_ms);
        return;
    }

    while (client->client_to_stack_length != 0 &&
           (state == YGG_TCP_STATE_ESTABLISHED ||
            state == YGG_TCP_STATE_CLOSE_WAIT)) {
        size_t accepted = 0;
        ygg_tcp_stack_result result = ygg_tcp_write(
            client->tcp, client->client_to_stack,
            client->client_to_stack_length, &accepted, now_ms);
        if (accepted != 0)
            queue_consume(client->client_to_stack,
                          &client->client_to_stack_length, accepted);
        if (result != YGG_TCP_STACK_OK &&
            result != YGG_TCP_STACK_WOULD_BLOCK) {
            client_begin_drain(client, now_ms);
            return;
        }
        if (accepted == 0)
            break;
        state = ygg_tcp_conn_get_state(client->tcp);
    }

    state = ygg_tcp_conn_get_state(client->tcp);
    if (client->host_eof && client->client_to_stack_length == 0 &&
        !client->tcp_close_requested &&
        (state == YGG_TCP_STATE_ESTABLISHED ||
         state == YGG_TCP_STATE_CLOSE_WAIT)) {
        ygg_tcp_stack_result result = ygg_tcp_close(client->tcp, now_ms);
        if (result == YGG_TCP_STACK_OK)
            client->tcp_close_requested = 1;
        else if (result != YGG_TCP_STACK_WOULD_BLOCK) {
            client_begin_drain(client, now_ms);
            return;
        }
    }

    if (client->phase == CLIENT_RELAY) {
        while (client->stack_to_client_length < SOCKS_BUFFER_CAPACITY) {
            size_t received = 0;
            size_t available = SOCKS_BUFFER_CAPACITY -
                               client->stack_to_client_length;
            ygg_tcp_stack_result result = ygg_tcp_read(
                client->tcp,
                client->stack_to_client + client->stack_to_client_length,
                available, &received, now_ms);
            if (result == YGG_TCP_STACK_OK) {
                if (received == 0)
                    break;
                client->stack_to_client_length += received;
                continue;
            }
            if (result == YGG_TCP_STACK_EOF) {
                client->remote_eof = 1;
                break;
            }
            if (result == YGG_TCP_STACK_WOULD_BLOCK)
                break;
            client_begin_drain(client, now_ms);
            return;
        }
    }

    if (client->remote_eof && client->stack_to_client_length == 0 &&
        !client->host_write_shutdown &&
        client->socket != SOCKS_INVALID_SOCKET) {
#ifdef _WIN32
        if (shutdown(client->socket, SD_SEND) != 0) {
#else
        if (shutdown(client->socket, SHUT_WR) != 0) {
#endif
            client_begin_drain(client, now_ms);
            return;
        }
        client->host_write_shutdown = 1;
    }

    if (client->phase == CLIENT_CLOSING) {
        if (client->stack_to_client_length == 0)
            client_begin_drain(client, now_ms);
        else
            server_update_client_watch(client);
        return;
    }
    state = ygg_tcp_conn_get_state(client->tcp);
    if (state == YGG_TCP_STATE_FAILED || state == YGG_TCP_STATE_CLOSED) {
        client_begin_drain(client, now_ms);
        return;
    }
    server_update_client_watch(client);
}

static void server_poll_timer(ygg_event_loop *loop, ygg_event_id timer_id,
                              void *context)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    uint64_t now_ms = iw_now_ms();
    size_t i;
    (void)loop;
    (void)timer_id;
    server->timer_id = 0;
    if (server->closed)
        return;
    (void)ygg_tcp_stack_tick(server->stack, now_ms);
    server_reap_dns_tcp_pending(server);
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        socks5_client *client = server->sessions[i];
        if (client == NULL)
            continue;
        if (client->phase == CLIENT_DRAINING) {
            server_reap_client(server, i, now_ms);
            continue;
        }
        server_poll_client(client, now_ms);
        if (server->sessions[i] != NULL &&
            server->sessions[i]->phase == CLIENT_DRAINING)
            server_reap_client(server, i, now_ms);
    }
    if (!server->closed) {
        ygg_event_loop_result result = ygg_event_loop_add_timer(
            server->loop, YGG_SOCKS5_SERVER_POLL_INTERVAL_MS,
            server_poll_timer, server, &server->timer_id);
        if (result != YGG_EVENT_LOOP_OK) {
            server->last_os_error = (int)result;
            server->timer_id = 0;
        }
    }
}

static void server_accept_client(ygg_socks5_server *server,
                                 socks_socket socket, int is_unix)
{
    socks5_client *client;
    ygg_event_id watch_id = 0;
    ygg_event_loop_result result;
    size_t i;
    int os_error = 0;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        if (server->sessions[i] == NULL)
            break;
    }
    if (i == YGG_SOCKS5_SERVER_MAX_SESSIONS) {
        socket_close(socket);
        return;
    }
    if (!socket_set_nonblocking(socket, &os_error)) {
        server->last_os_error = os_error;
        socket_close(socket);
        return;
    }
    client = (socks5_client *)calloc(1, sizeof *client);
    if (client == NULL) {
        socket_close(socket);
        return;
    }
    client->server = server;
    client->socket = socket;
    client->udp_socket = SOCKS_INVALID_SOCKET;
    client->phase = CLIENT_PROTOCOL;
    client->is_unix = is_unix;
    if (is_unix) {
        /* An AF_UNIX peer has no IPv4 identity; use a loopback placeholder.
         * UDP ASSOCIATE is refused for such clients, so control_peer is
         * never load-bearing on this path. */
        memset(&client->control_peer, 0, sizeof client->control_peer);
        client->control_peer.sin_family = AF_INET;
        client->control_peer.sin_addr.s_addr = htonl(0x7f000001u);
    } else {
        struct sockaddr_storage peer_storage;
#ifdef _WIN32
        int peer_length = (int)sizeof peer_storage;
#else
        socklen_t peer_length = (socklen_t)sizeof peer_storage;
#endif
        memset(&peer_storage, 0, sizeof peer_storage);
        if (getpeername(socket, (struct sockaddr *)&peer_storage,
                        &peer_length) != 0) {
            server->last_os_error = socket_last_error();
            client_free(client);
            return;
        }
        if (peer_storage.ss_family == AF_INET6) {
            struct sockaddr_in6 *peer6 =
                (struct sockaddr_in6 *)&peer_storage;
            static const uint8_t mapped_prefix[12] = {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
            uint8_t peer_addr[16];
            memcpy(peer_addr, &peer6->sin6_addr, 16);
            if (memcmp(peer_addr, mapped_prefix, 12) == 0) {
                /* v4-mapped peer on a dual-stack listener: normalize
                 * to the IPv4 control-peer fields. */
                memset(&client->control_peer, 0,
                       sizeof client->control_peer);
                client->control_peer.sin_family = AF_INET;
                memcpy(&client->control_peer.sin_addr, peer_addr + 12, 4);
                client->control_peer.sin_port = peer6->sin6_port;
            } else {
                client->peer_is_v6 = 1;
                client->control_peer6 = *peer6;
                memset(&client->control_peer, 0,
                       sizeof client->control_peer);
                client->control_peer.sin_family = AF_INET;
                client->control_peer.sin_addr.s_addr =
                    htonl(0x7f000001u);
                client->control_peer.sin_port = peer6->sin6_port;
            }
        } else {
            memset(&client->control_peer, 0, sizeof client->control_peer);
            memcpy(&client->control_peer, &peer_storage,
                   sizeof client->control_peer);
        }
    }
    client->protocol = ygg_socks5_session_create();
    if (client->protocol == NULL) {
        client_free(client);
        return;
    }
    result = ygg_event_loop_add_socket(server->loop,
                                       (ygg_event_socket)socket,
                                       YGG_EVENT_READ | YGG_EVENT_EXCEPT,
                                       client_socket_event, client, &watch_id);
    if (result != YGG_EVENT_LOOP_OK) {
        client_free(client);
        return;
    }
    client->watch_id = watch_id;
    server->sessions[i] = client;
}

#ifndef _WIN32
int ygg_socks5_server_add_unix_client(ygg_socks5_server *server, int fd)
{
    size_t before = 0, after = 0, i;
    if (server == NULL || fd < 0)
        return 0;
    if (server->closed) {
        socket_close((socks_socket)fd);
        return 0;
    }
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++)
        if (server->sessions[i] != NULL)
            before++;
    server_accept_client(server, (socks_socket)fd, 1);
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++)
        if (server->sessions[i] != NULL)
            after++;
    return after > before;
}
#endif

static void server_listener_event(ygg_event_loop *loop, ygg_event_id watch_id,
                                  ygg_event_socket event_socket,
                                  unsigned events, void *context)
{
    ygg_socks5_server *server = (ygg_socks5_server *)context;
    size_t accepted_count = 0;
    (void)loop;
    (void)watch_id;
    (void)event_socket;
    if (server->closed)
        return;
    if ((events & YGG_EVENT_EXCEPT) != 0) {
        server->last_os_error = -1;
        return;
    }
    if ((events & YGG_EVENT_READ) == 0)
        return;
    while (accepted_count++ < SOCKS_ACCEPTS_PER_TURN) {
        socks_socket socket = accept(server->listener, NULL, NULL);
        if (socket == SOCKS_INVALID_SOCKET) {
            int error = socket_last_error();
            if (!socket_would_block(error))
                server->last_os_error = error;
            return;
        }
        server_accept_client(server, socket, 0);
    }
}

void ygg_socks5_server_set_nameserver(ygg_socks5_server *server,
                                      const uint8_t address[16],
                                      uint16_t port)
{
    if (server == NULL || address == NULL || port == 0)
        return;
    memcpy(server->nameserver_addr, address, 16);
    server->nameserver_port = port;
    server->nameserver_set = 1;
}

void ygg_socks5_server_udp_input(ygg_socks5_server *server,
                                 const ygg_ip6_view *packet)
{
    ygg_udp_view udp;
    size_t i;
    uint64_t now_ms;
    if (server == NULL || packet == NULL ||
        packet->next_header != YGG_IP6_NH_UDP ||
        packet->payload == NULL ||
        !same_ipv6(packet->destination, ygg_netif_address(server->netif)))
        return;
    if (ygg_udp_parse(packet->source, packet->destination,
                      packet->payload, packet->payload_length,
                      &udp) != YGG_IP6_OK)
        return;
    now_ms = iw_now_ms();
    if (server->resolver != NULL &&
        ygg_dns_resolver_input(server->resolver, packet->source,
                               udp.source_port, packet->destination,
                               udp.destination_port, udp.payload,
                               udp.payload_length))
        return;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        socks5_client *client = server->sessions[i];
        socks5_udp_flow *flow = NULL;
        size_t j;
        int authorized = 0;
        if (client == NULL || client->phase != CLIENT_UDP_RELAY ||
            !client->udp_associated ||
            client->udp_stack_port != udp.destination_port ||
            !client->udp_client_set ||
            client->udp_socket == SOCKS_INVALID_SOCKET)
            continue;
        for (j = 0; j < SOCKS_UDP_MAX_FLOWS; j++) {
            flow = &client->udp_flows[j];
            if (!same_udp_endpoint(flow, packet->source, udp.source_port))
                continue;
            authorized = 1;
            break;
        }
        if (!authorized)
            continue;
        {
            /* Reply headers are rebuilt from the creating datagram
             * (things-go pk.Header(), YS-23); payloads truncate at
             * things-go's 32 KiB pool buffer instead of dropping
             * (YS-09). */
            size_t header_length;
            size_t copy_length = udp.payload_length;
            size_t max_payload;
            memset(server->udp_host_buffer, 0, 3);
            server->udp_host_buffer[2] = flow->frag;
            if (flow->reply_atyp == YGG_SOCKS5_ATYP_DOMAIN) {
                header_length = 7u + flow->reply_domain_len;
                server->udp_host_buffer[3] = YGG_SOCKS5_ATYP_DOMAIN;
                server->udp_host_buffer[4] = flow->reply_domain_len;
                memcpy(server->udp_host_buffer + 5, flow->reply_domain,
                       flow->reply_domain_len);
                write_u16be(server->udp_host_buffer + 5 +
                            flow->reply_domain_len, udp.source_port);
            } else {
                header_length = 22;
                server->udp_host_buffer[3] = YGG_SOCKS5_ATYP_IPV6;
                memcpy(server->udp_host_buffer + 4, packet->source, 16);
                write_u16be(server->udp_host_buffer + 20, udp.source_port);
            }
            max_payload = SOCKS_UDP_WIRE_CAPACITY - header_length;
            if (copy_length > max_payload)
                copy_length = max_payload;
            if (copy_length != 0)
                memcpy(server->udp_host_buffer + header_length, udp.payload,
                       copy_length);
            {
                int sent;
                size_t total = header_length + copy_length;
                if (client->peer_is_v6)
                    sent = socket_sendto6(client->udp_socket,
                                          server->udp_host_buffer,
                                          total, &client->udp_client6);
                else
                    sent = socket_sendto(client->udp_socket,
                                         server->udp_host_buffer,
                                         total, &client->udp_client);
                if (sent != (int)total)
                    server->last_os_error = socket_last_error();
            }
        }
        return;
    }
}

static int create_listener(ygg_socks5_server *server,
                           int *os_error_out)
{
    socks_socket listener;
    struct sockaddr_storage address;
    int reuse = 1;
    int family = server->bind_family == AF_INET6 ? AF_INET6 : AF_INET;
#ifdef _WIN32
    int address_length;
#else
    socklen_t address_length;
#endif
    listener = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (listener == SOCKS_INVALID_SOCKET) {
        *os_error_out = socket_last_error();
        return 0;
    }
    (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR,
#ifdef _WIN32
                     (const char *)&reuse, (int)sizeof reuse
#else
                     &reuse, sizeof reuse
#endif
    );
    if (!socket_set_nonblocking(listener, os_error_out)) {
        socket_close(listener);
        return 0;
    }
    memset(&address, 0, sizeof address);
    if (family == AF_INET6) {
        struct sockaddr_in6 *address6 =
            (struct sockaddr_in6 *)&address;
        address6->sin6_family = AF_INET6;
        memcpy(&address6->sin6_addr, server->bind_ipv6, 16);
        address6->sin6_port = htons(server->port);
        address_length = (int)sizeof *address6;
    } else {
        struct sockaddr_in *address4 =
            (struct sockaddr_in *)&address;
        address4->sin_family = AF_INET;
        address4->sin_addr.s_addr = htonl(
            server->bind_ipv4_host_order);
        address4->sin_port = htons(server->port);
        address_length = (int)sizeof *address4;
    }
    if (bind(listener, (struct sockaddr *)&address,
             address_length) != 0 ||
        listen(listener, SOCKS_LISTEN_BACKLOG) != 0) {
        *os_error_out = socket_last_error();
        socket_close(listener);
        return 0;
    }
    if (getsockname(listener, (struct sockaddr *)&address,
                    &address_length) != 0) {
        *os_error_out = socket_last_error();
        socket_close(listener);
        return 0;
    }
    server->listener = listener;
    server->port = ntohs(family == AF_INET6
                             ? ((struct sockaddr_in6 *)&address)->sin6_port
                             : ((struct sockaddr_in *)&address)->sin_port);
    return 1;
}

static ygg_socks5_server *server_allocate(ygg_event_loop *loop,
                                          ygg_tcp_stack *stack,
                                          ygg_netif *netif)
{
    ygg_socks5_server *server;
    server = (ygg_socks5_server *)calloc(1, sizeof *server);
    if (server == NULL)
        return NULL;
    server->listener = SOCKS_INVALID_SOCKET;
    server->loop = loop;
    server->stack = stack;
    server->netif = netif;
    server->next_udp_stack_port = (uint16_t)(49152u +
        ((uint32_t)iw_now_ms() % 16384u));
    server->udp_packet_buffer = (uint8_t *)malloc(SOCKS_UDP_PACKET_CAPACITY);
    server->udp_segment_buffer = (uint8_t *)malloc(YGG_IP6_MAX_PAYLOAD);
    server->udp_host_buffer = (uint8_t *)malloc(SOCKS_UDP_HOST_CAPACITY);
    if (server->udp_packet_buffer == NULL ||
        server->udp_segment_buffer == NULL ||
        server->udp_host_buffer == NULL) {
        free(server->udp_host_buffer);
        free(server->udp_segment_buffer);
        free(server->udp_packet_buffer);
        free(server);
        return NULL;
    }
    server->resolver = ygg_dns_resolver_create(server_dns_send, server);
    if (server->resolver != NULL)
        ygg_dns_resolver_set_local_addr(
            server->resolver, ygg_netif_address(server->netif));
    if (server->resolver != NULL)
        ygg_dns_resolver_set_tcp_transport(server->resolver,
                                           &server_dns_tcp_ops);
    if (server->resolver == NULL) {
        free(server->udp_host_buffer);
        free(server->udp_segment_buffer);
        free(server->udp_packet_buffer);
        free(server);
        return NULL;
    }
    return server;
}

static void server_free_unstarted(ygg_socks5_server *server)
{
    free(server->udp_host_buffer);
    free(server->udp_segment_buffer);
    free(server->udp_packet_buffer);
    ygg_dns_resolver_destroy(server->resolver);
    while (server->dns_tcp_pending_conns != NULL) {
        dns_tcp_pending *pending = server->dns_tcp_pending_conns;
        server->dns_tcp_pending_conns = pending->next;
        free(pending); /* the connection stays with the TCP stack */
    }
    free(server);
}

ygg_socks5_server_result ygg_socks5_server_create(
    ygg_event_loop *loop, ygg_tcp_stack *stack, ygg_netif *netif,
    int bind_family, uint32_t bind_ipv4_host_order,
    const uint8_t bind_ipv6[16], uint16_t port,
    ygg_socks5_server **server_out, int *os_error_out)
{
    ygg_socks5_server *server;
    ygg_event_loop_result loop_result;
    int os_error = 0;
    if (server_out != NULL)
        *server_out = NULL;
    if (os_error_out != NULL)
        *os_error_out = 0;
    if (loop == NULL || stack == NULL || netif == NULL ||
        server_out == NULL)
        return YGG_SOCKS5_SERVER_ERR_ARGUMENT;
    if (iw_tcp_init() != 0)
        return YGG_SOCKS5_SERVER_ERR_SOCKET;
    server = server_allocate(loop, stack, netif);
    if (server == NULL)
        return YGG_SOCKS5_SERVER_ERR_NOMEM;
    server->bind_ipv4_host_order = bind_ipv4_host_order;
    server->bind_family = bind_family == AF_INET6 ? AF_INET6 : AF_INET;
    memset(server->bind_ipv6, 0, sizeof server->bind_ipv6);
    if (bind_ipv6 != NULL)
        memcpy(server->bind_ipv6, bind_ipv6, 16);
    server->port = port;
    if (!create_listener(server, &os_error)) {
        if (os_error_out != NULL)
            *os_error_out = os_error;
        server_free_unstarted(server);
        return YGG_SOCKS5_SERVER_ERR_SOCKET;
    }
    loop_result = ygg_event_loop_add_socket(
        loop, (ygg_event_socket)server->listener,
        YGG_EVENT_READ | YGG_EVENT_EXCEPT,
        server_listener_event, server, &server->listener_watch_id);
    if (loop_result != YGG_EVENT_LOOP_OK) {
        socket_close(server->listener);
        server_free_unstarted(server);
        return YGG_SOCKS5_SERVER_ERR_EVENT_LOOP;
    }
    loop_result = ygg_event_loop_add_timer(
        loop, YGG_SOCKS5_SERVER_POLL_INTERVAL_MS,
        server_poll_timer, server, &server->timer_id);
    if (loop_result != YGG_EVENT_LOOP_OK) {
        (void)ygg_event_loop_remove_socket(loop, server->listener_watch_id);
        socket_close(server->listener);
        server_free_unstarted(server);
        return YGG_SOCKS5_SERVER_ERR_EVENT_LOOP;
    }
    *server_out = server;
    return YGG_SOCKS5_SERVER_OK;
}

ygg_socks5_server_result ygg_socks5_server_create_no_listener(
    ygg_event_loop *loop, ygg_tcp_stack *stack, ygg_netif *netif,
    ygg_socks5_server **server_out)
{
    ygg_socks5_server *server;
    ygg_event_loop_result loop_result;
    if (server_out != NULL)
        *server_out = NULL;
    if (loop == NULL || stack == NULL || netif == NULL ||
        server_out == NULL)
        return YGG_SOCKS5_SERVER_ERR_ARGUMENT;
    if (iw_tcp_init() != 0)
        return YGG_SOCKS5_SERVER_ERR_SOCKET;
    server = server_allocate(loop, stack, netif);
    if (server == NULL)
        return YGG_SOCKS5_SERVER_ERR_NOMEM;
    loop_result = ygg_event_loop_add_timer(
        loop, YGG_SOCKS5_SERVER_POLL_INTERVAL_MS,
        server_poll_timer, server, &server->timer_id);
    if (loop_result != YGG_EVENT_LOOP_OK) {
        server_free_unstarted(server);
        return YGG_SOCKS5_SERVER_ERR_EVENT_LOOP;
    }
    *server_out = server;
    return YGG_SOCKS5_SERVER_OK;
}

void ygg_socks5_server_destroy(ygg_socks5_server *server)
{
    size_t i;
    uint64_t now_ms;
    if (server == NULL)
        return;
    server->closed = 1;
    now_ms = iw_now_ms();
    if (server->timer_id != 0)
        (void)ygg_event_loop_cancel_timer(server->loop, server->timer_id);
    server->timer_id = 0;
    if (server->listener_watch_id != 0)
        (void)ygg_event_loop_remove_socket(server->loop,
                                           server->listener_watch_id);
    server->listener_watch_id = 0;
    socket_close(server->listener);
    server->listener = SOCKS_INVALID_SOCKET;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        socks5_client *client = server->sessions[i];
        if (client == NULL)
            continue;
        client_close_host(client);
        if (client->protocol != NULL) {
            ygg_socks5_session_destroy(client->protocol);
            client->protocol = NULL;
        }
        if (client->tcp != NULL) {
            ygg_tcp_conn_state state = ygg_tcp_conn_get_state(client->tcp);
            if (state == YGG_TCP_STATE_ESTABLISHED ||
                state == YGG_TCP_STATE_CLOSE_WAIT)
                (void)ygg_tcp_close(client->tcp, now_ms);
            state = ygg_tcp_conn_get_state(client->tcp);
            if (state == YGG_TCP_STATE_CLOSED ||
                state == YGG_TCP_STATE_FAILED)
                (void)ygg_tcp_conn_release(client->tcp);
            /* Active connections remain owned by the supplied TCP stack and
             * are reclaimed when that stack is destroyed. */
        }
        free(client);
        server->sessions[i] = NULL;
    }
    free(server->udp_host_buffer);
    free(server->udp_segment_buffer);
    free(server->udp_packet_buffer);
    ygg_dns_resolver_destroy(server->resolver);
    server->resolver = NULL;
    while (server->dns_tcp_pending_conns != NULL) {
        dns_tcp_pending *pending = server->dns_tcp_pending_conns;
        server->dns_tcp_pending_conns = pending->next;
        free(pending); /* the connection stays with the TCP stack */
    }
    free(server);
}

uint16_t ygg_socks5_server_port(const ygg_socks5_server *server)
{
    return server == NULL ? 0 : server->port;
}

size_t ygg_socks5_server_active_sessions(const ygg_socks5_server *server)
{
    size_t count = 0;
    size_t i;
    if (server == NULL)
        return 0;
    for (i = 0; i < YGG_SOCKS5_SERVER_MAX_SESSIONS; i++) {
        if (server->sessions[i] != NULL)
            count++;
    }
    return count;
}

int ygg_socks5_server_last_os_error(const ygg_socks5_server *server)
{
    return server == NULL ? 0 : server->last_os_error;
}

/* yggdrasil-c: embeddable Yggdrasil node core extracted from the CLI runtime.
 * Owns the TCP/IPv4 link transport, Ironwood PacketConn, encrypted session
 * layer, exact-host route table, and partial-key lookups. */
#include "yggdrasil/node.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/tuntap.h"
#include "yggdrasil/icmp6.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/peer_handshake.h"
#include "yggdrasil/tls13.h"
#include "yggdrasil/json.h"
#include "yggdrasil/session_crypto.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_session.h"

#include <signal.h>
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <net/if.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#endif

#define NODE_MAX_WORKERS 128u
#define NODE_MAX_ENDPOINTS 128u
#define NODE_SESSION_PACKET_IPV6 1u
#define NODE_MAX_PEER_PINS 8u
#define NODE_DEFAULT_MAX_BACKOFF_MS 4096000u
#define NODE_MIN_MAX_BACKOFF_MS 5000u
#define NODE_PACKET_CAPACITY (65535u + 1u)

typedef struct peer_endpoint {
    int family;                 /* 4 or 6; 0 when unresolved */
    uint32_t ipv4_host_order;
    uint8_t ipv6_addr[16];      /* network byte order (family 6) */
    uint32_t scope_id;          /* interface index for scoped v6 */
    uint16_t port;
    iw_pubkey pinned_keys[NODE_MAX_PEER_PINS];
    size_t pinned_key_count;
    uint8_t priority;
    uint32_t max_backoff_ms;
    uint8_t password[YGG_PEER_PASSWORD_MAX];
    size_t password_length;
    int use_tls;
    char sni[128];
} peer_endpoint;

typedef struct node_listener {
    ygg_node *owner;
    peer_endpoint endpoint;
    iw_tcp_listener *socket;
} node_listener;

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
    ygg_node *owner;
    iw_conn *connection;
    iw_conn *raw;
    peer_endpoint endpoint;
} peer_worker_context;

typedef struct dial_worker_context {
    ygg_node *owner;
    peer_endpoint endpoint;
} dial_worker_context;

/* Session-protocol packet framing (yggdrasil-go in-band session protocol). */
#define NODE_SESSION_PACKET_PROTO 2u
#define NODE_PROTO_NODEINFO_REQUEST 1u
#define NODE_PROTO_NODEINFO_RESPONSE 2u

typedef struct link_record {
    struct link_record *next;
    ygg_node *owner;
    char uri[256];
    char sintf[64];
    peer_endpoint endpoint;
    int has_endpoint;
    int inbound;
    int configured;   /* outbound persistent link: lives until remove */
    int want;         /* dial worker keeps trying while set */
    int removed;      /* unlinked from getPeers; freed at node stop */
    /* 0.5.16: manual retry request (addPeer kick) and self-connect state. */
    volatile int kick;
    volatile int self_connected;
    /* guarded by owner->links_lock */
    iw_conn *conn;
    uint64_t up_since_ms;
    int up;
    char last_error[192];
    uint64_t last_error_ms;
} link_record;

typedef struct ni_waiter {
    struct ni_waiter *next;
    iw_pubkey key;
    char *buf;
    size_t cap;
    size_t len;
    int got;
    iw_queue *signal;
} ni_waiter;

struct ygg_node {
    const ygg_config *config;
    iw_packetconn *packetconn;
    iw_sessionconn *sessions;
    ygg_keystore *keystore;
    ygg_tls_config *tls_cfg;
    peer_endpoint *peers;
    size_t peer_count;
    node_listener *listeners;
    size_t listener_count;
    worker_record workers[NODE_MAX_WORKERS];
    size_t worker_count;
    iw_mutex *worker_lock;
    uint8_t address[YGG_ADDR_SIZE];
    uint8_t subnet[YGG_SUBNET_SIZE];
    uint32_t mtu;
    volatile sig_atomic_t stopping;
    ygg_node_path_notify_fn path_notify;
    void *path_notify_context;
    uint8_t *read_scratch;
    /* session protocol pump + receive queue */
    iw_thread *proto_thread;
    iw_queue *rx_queue;
    /* link registry (admin getPeers / addPeer / removePeer) */
    link_record *links;
    iw_mutex *links_lock;
    /* 0.5.16: SetPeersCallback state (connected peers count). */
    ygg_node_peers_callback_fn peers_callback;
    void *peers_callback_context;
    int connected_peers;
    /* nodeinfo */
    char *nodeinfo_json;
    ni_waiter *ni_waiters;
    iw_mutex *ni_lock;
    /* TUN/TAP interface (OpenVPN TAP-Windows backend) */
    ygg_tuntap *tun;
    ygg_netif *tun_netif;
    uint8_t tun_mac[6];
    uint8_t tun_peer_mac[6];
    char tun_name[64];
    uint16_t tun_mtu;
    int tun_configured;
    unsigned tun_diag_rx;
    unsigned tun_diag_inject;
    unsigned tun_diag_send;
};

static void set_error(ygg_node_error *error, const char *field,
                      const char *message)
{
    if (error == NULL)
        return;
    snprintf(error->field, sizeof error->field, "%s", field);
    snprintf(error->message, sizeof error->message, "%s", message);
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

/* Map an interface name (friendly or adapter) or a numeric index to its
 * interface index. */
static int resolve_scope(const char *name, uint32_t *index_out)
{
    if (name == NULL || index_out == NULL || *name == '\0')
        return 0;
    {
        const char *p = name;
        int all_digits = 1;
        for (; *p != '\0'; p++) {
            if (*p < '0' || *p > '9') {
                all_digits = 0;
                break;
            }
        }
        if (all_digits) {
            *index_out = (uint32_t)strtoul(name, NULL, 10);
            return *index_out != 0;
        }
    }
#ifdef _WIN32
    {
        ULONG size = 15000;
        PIP_ADAPTER_ADDRESSES addrs = NULL;
        PIP_ADAPTER_ADDRESSES cur;
        DWORD ret;
        int found = 0;
        for (;;) {
            addrs = (PIP_ADAPTER_ADDRESSES)malloc(size);
            if (addrs == NULL)
                return 0;
            ret = GetAdaptersAddresses(
                AF_UNSPEC,
                GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                    GAA_FLAG_SKIP_DNS_SERVER,
                NULL, addrs, &size);
            if (ret != ERROR_BUFFER_OVERFLOW)
                break;
            free(addrs);
            addrs = NULL;
        }
        if (ret != NO_ERROR) {
            free(addrs);
            return 0;
        }
        for (cur = addrs; cur != NULL && !found; cur = cur->Next) {
            char friendly[128];
            friendly[0] = '\0';
            if (cur->FriendlyName != NULL)
                (void)WideCharToMultiByte(CP_ACP, 0, cur->FriendlyName, -1,
                                          friendly, (int)sizeof friendly,
                                          NULL, NULL);
            if ((friendly[0] != '\0' && strcmp(friendly, name) == 0) ||
                (cur->AdapterName != NULL &&
                 strcmp((const char *)cur->AdapterName, name) == 0)) {
                *index_out = (uint32_t)cur->Ipv6IfIndex != 0
                                 ? (uint32_t)cur->Ipv6IfIndex
                                 : (uint32_t)cur->IfIndex;
                found = 1;
            }
        }
        free(addrs);
        return found;
    }
#else
    *index_out = (uint32_t)if_nametoindex(name);
    return *index_out != 0;
#endif
}

/* Bounded, abortable connect: a dial in flight must never outlive
 * ygg_node_stop by more than the deadline below, because service stop
 * waits on worker joins. */
#define ENDPOINT_CONNECT_DEADLINE_MS 5000u

static void endpoint_socket_close(int fd)
{
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close(fd);
#endif
}

static int endpoint_socket_nonblock(int fd, int enable)
{
#ifdef _WIN32
    u_long mode = enable ? 1ul : 0ul;
    return ioctlsocket((SOCKET)fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        return -1;
    if (enable)
        flags |= O_NONBLOCK;
    else
        flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) == 0 ? 0 : -1;
#endif
}

static int endpoint_connect(const peer_endpoint *endpoint,
                            const volatile int *stop_flag, iw_conn **out)
{
    struct sockaddr_storage ss;
    socklen_t slen;
    uint64_t start_ms;
    int fd, rc;

    memset(&ss, 0, sizeof ss);
    if (endpoint->family == 6) {
        struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&ss;
        sa6->sin6_family = AF_INET6;
        sa6->sin6_port = htons(endpoint->port);
        memcpy(&sa6->sin6_addr, endpoint->ipv6_addr, 16);
        sa6->sin6_scope_id = endpoint->scope_id;
        slen = (socklen_t)sizeof *sa6;
    } else {
        struct sockaddr_in *sa4 = (struct sockaddr_in *)&ss;
        sa4->sin_family = AF_INET;
        sa4->sin_port = htons(endpoint->port);
        sa4->sin_addr.s_addr = htonl(endpoint->ipv4_host_order);
        slen = (socklen_t)sizeof *sa4;
    }
    if (iw_tcp_init() != 0)
        return -1;
    fd = (int)socket(ss.ss_family, SOCK_STREAM, 0);
#ifdef _WIN32
    if (fd == (int)INVALID_SOCKET)
        return -1;
#else
    if (fd < 0)
        return -1;
#endif
    if (endpoint_socket_nonblock(fd, 1) != 0) {
        endpoint_socket_close(fd);
        return -1;
    }
    start_ms = iw_now_ms();
    rc = connect(fd, (struct sockaddr *)&ss, slen);
    if (rc != 0) {
#ifdef _WIN32
        int err = WSAGetLastError();
        if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
            endpoint_socket_close(fd);
            return -1;
        }
#else
        if (errno != EINPROGRESS) {
            endpoint_socket_close(fd);
            return -1;
        }
#endif
        for (;;) {
            fd_set writable, errored;
            struct timeval tv;
            int sel;
            if (iw_now_ms() - start_ms >= ENDPOINT_CONNECT_DEADLINE_MS ||
                (stop_flag != NULL && *stop_flag != 0)) {
                endpoint_socket_close(fd);
                return -1;
            }
            FD_ZERO(&writable);
            FD_ZERO(&errored);
            FD_SET(fd, &writable);
            FD_SET(fd, &errored);
            tv.tv_sec = 0;
            tv.tv_usec = 50000;
            sel = select(fd + 1, NULL, &writable, &errored, &tv);
            if (sel > 0) {
                int so_error = 0;
                socklen_t sl = (socklen_t)sizeof so_error;
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&so_error,
                               &sl) != 0 ||
                    so_error != 0) {
                    endpoint_socket_close(fd);
                    return -1;
                }
                break;
            }
            if (sel < 0) {
#ifdef _WIN32
                if (WSAGetLastError() != WSAEINTR) {
                    endpoint_socket_close(fd);
                    return -1;
                }
#else
                if (errno != EINTR) {
                    endpoint_socket_close(fd);
                    return -1;
                }
#endif
            }
        }
    }
    (void)endpoint_socket_nonblock(fd, 0);
    if (iw_socket_wrap_fd(fd, out) != 0) {
        endpoint_socket_close(fd);
        return -1;
    }
    return 0;
}

static int endpoint_listen(const peer_endpoint *endpoint,
                           iw_tcp_listener **out)
{
    if (endpoint->family == 6)
        return iw_tcp_listen6(endpoint->ipv6_addr, endpoint->scope_id,
                              endpoint->port, out);
    return iw_tcp_listen(endpoint->ipv4_host_order, endpoint->port, out);
}

static int parse_host_port(const char *text, int allow_zero,
                           peer_endpoint *endpoint_out)
{
    const char *colon;
    char host[256];
    size_t host_length;
    if (text == NULL || endpoint_out == NULL)
        return 0;
    if (text[0] == '[') {
        /* Bracketed IPv6 with optional %zone: [fe80::1%5]:PORT */
        const char *close_bracket = strchr(text, ']');
        char numeric[80];
        size_t zone_at;
        struct addrinfo hints;
        struct addrinfo *results = NULL;
        const struct sockaddr_in6 *sa6;
        if (close_bracket == NULL || close_bracket[1] != ':' ||
            close_bracket < text + 2)
            return 0;
        host_length = (size_t)(close_bracket - text - 1);
        if (host_length >= sizeof numeric)
            return 0;
        memcpy(numeric, text + 1, host_length);
        numeric[host_length] = '\0';
        endpoint_out->scope_id = 0;
        for (zone_at = 0; zone_at < host_length; zone_at++) {
            if (numeric[zone_at] == '%') {
                numeric[zone_at] = '\0';
                if (numeric[zone_at + 1] == '\0')
                    return 0;
                if (!resolve_scope(numeric + zone_at + 1,
                                   &endpoint_out->scope_id))
                    return 0;
                break;
            }
        }
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_NUMERICHOST;
        if (getaddrinfo(numeric, NULL, &hints, &results) != 0 ||
            results == NULL)
            return 0;
        sa6 = (const struct sockaddr_in6 *)results->ai_addr;
        memcpy(endpoint_out->ipv6_addr, &sa6->sin6_addr, 16);
        freeaddrinfo(results);
        endpoint_out->family = 6;
        return parse_port(close_bracket + 2, allow_zero, &endpoint_out->port);
    }
    colon = strrchr(text, ':');
    if (colon == NULL || colon == text || colon[1] == '\0')
        return 0;
    host_length = (size_t)(colon - text);
    if (host_length >= sizeof host)
        return 0;
    memcpy(host, text, host_length);
    host[host_length] = '\0';
    if (!parse_port(colon + 1, allow_zero, &endpoint_out->port))
        return 0;
    if (!resolve_ipv4(host, &endpoint_out->ipv4_host_order))
        return 0;
    endpoint_out->family = 4;
    return 1;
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
    if (endpoint->pinned_key_count >= NODE_MAX_PEER_PINS ||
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
    if (total < (double)NODE_MIN_MAX_BACKOFF_MS)
        return 0;
    *milliseconds_out = (uint32_t)total;
    return 1;
}

/* Parse upstream tcp://HOST:PORT URIs plus 0.5.x link options. The old
 * #<hex-key> pin remains accepted only as a C-runtime extension. */
static int parse_peer_uri(const char *text, int allow_zero,
                          peer_endpoint *endpoint_out)
{
    static const char scheme_tcp[] = "tcp://";
    static const char scheme_tls[] = "tls://";
    const char *start, *query, *fragment, *authority_end;
    size_t i, address_length, scheme_length;
    char host_port[320];
    int seen_priority = 0, seen_password = 0, seen_backoff = 0;
    int seen_sni = 0;
    int is_tls = 0;

    if (text == NULL || endpoint_out == NULL)
        return 0;
    scheme_length = 0;
    if (strlen(text) >= sizeof scheme_tcp - 1) {
        for (i = 0; i < sizeof scheme_tcp - 1; i++) {
            if (tolower((unsigned char)text[i]) != scheme_tcp[i])
                break;
        }
        if (i == sizeof scheme_tcp - 1)
            scheme_length = sizeof scheme_tcp - 1;
    }
    if (scheme_length == 0 && strlen(text) >= sizeof scheme_tls - 1) {
        for (i = 0; i < sizeof scheme_tls - 1; i++) {
            if (tolower((unsigned char)text[i]) != scheme_tls[i])
                break;
        }
        if (i == sizeof scheme_tls - 1) {
            scheme_length = sizeof scheme_tls - 1;
            is_tls = 1;
        }
    }
    if (scheme_length == 0)
        return 0;
    memset(endpoint_out, 0, sizeof *endpoint_out);
    endpoint_out->max_backoff_ms = NODE_DEFAULT_MAX_BACKOFF_MS;
    endpoint_out->use_tls = is_tls;
    start = text + scheme_length;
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
    if (!parse_host_port(host_port, allow_zero, endpoint_out))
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
            } else if (strcmp(name, "sni") == 0 && !seen_sni) {
                size_t length = strlen(value);
                if (length >= sizeof endpoint_out->sni)
                    return 0;
                memcpy(endpoint_out->sni, value, length);
                endpoint_out->sni[length] = '\0';
                seen_sni = 1;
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

static void node_path_notify(void *context, const uint8_t key[32])
{
    ygg_node *owner = (ygg_node *)context;
    ygg_keystore_result result;
    if (owner == NULL || owner->keystore == NULL || key == NULL)
        return;
    result = ygg_keystore_add(owner->keystore, key);
    if (result < 0)
        return;
    if (owner->path_notify != NULL)
        owner->path_notify(owner->path_notify_context, key,
                           result == YGG_KEYSTORE_OK);
}

static void close_connection(iw_conn *connection)
{
    if (connection == NULL)
        return;
    connection->ops->close(connection);
    connection->ops->destroy(connection);
}

/* ---- link registry (admin getPeers / addPeer / removePeer) ---- */

static void link_set_error(link_record *rec, const char *message)
{
    if (rec == NULL)
        return;
    iw_mutex_lock(rec->owner->links_lock);
    snprintf(rec->last_error, sizeof rec->last_error, "%s", message);
    rec->last_error_ms = iw_now_ms();
    iw_mutex_unlock(rec->owner->links_lock);
}

static void link_set_up(link_record *rec, iw_conn *connection)
{
    iw_mutex_lock(rec->owner->links_lock);
    rec->conn = connection;
    rec->up = 1;
    rec->up_since_ms = iw_now_ms();
    rec->last_error[0] = '\0';
    rec->last_error_ms = 0;
    iw_mutex_unlock(rec->owner->links_lock);
}

static void link_set_down(link_record *rec)
{
    iw_mutex_lock(rec->owner->links_lock);
    rec->conn = NULL;
    rec->up = 0;
    iw_mutex_unlock(rec->owner->links_lock);
}

/* 0.5.16 (cdc123b): register the fresh connection only if the record is
 * still active (not removed) and still wants the link. Returns 1 when
 * registered; 0 when the caller must close the new connection. */
static int link_try_set_up(link_record *rec, iw_conn *connection)
{
    int ok;
    iw_mutex_lock(rec->owner->links_lock);
    ok = (!rec->removed && rec->want);
    if (ok) {
        rec->conn = connection;
        rec->up = 1;
        rec->up_since_ms = iw_now_ms();
        rec->last_error[0] = '\0';
        rec->last_error_ms = 0;
    }
    iw_mutex_unlock(rec->owner->links_lock);
    return ok;
}

/* 0.5.16: SetPeersCallback counter, notified on every change. */
static void node_peers_count_add(ygg_node *owner, int delta)
{
    ygg_node_peers_callback_fn fn;
    void *ctx;
    int count;
    iw_mutex_lock(owner->links_lock);
    owner->connected_peers += delta;
    if (owner->connected_peers < 0)
        owner->connected_peers = 0;
    count = owner->connected_peers;
    fn = owner->peers_callback;
    ctx = owner->peers_callback_context;
    iw_mutex_unlock(owner->links_lock);
    if (fn != NULL)
        fn(ctx, count);
}

static link_record *link_add(ygg_node *owner, const char *uri, const char *sintf,
                             int inbound, int configured)
{
    link_record *rec = (link_record *)calloc(1, sizeof *rec);
    if (rec == NULL)
        return NULL;
    rec->owner = owner;
    snprintf(rec->uri, sizeof rec->uri, "%s", uri != NULL ? uri : "");
    if (sintf != NULL)
        snprintf(rec->sintf, sizeof rec->sintf, "%s", sintf);
    rec->inbound = inbound;
    rec->configured = configured;
    rec->want = configured && !inbound;
    iw_mutex_lock(owner->links_lock);
    rec->next = owner->links;
    owner->links = rec;
    iw_mutex_unlock(owner->links_lock);
    return rec;
}

static void link_forget(ygg_node *owner, link_record *rec)
{
    link_record **it;
    iw_mutex_lock(owner->links_lock);
    for (it = &owner->links; *it != NULL; it = &(*it)->next) {
        if (*it == rec) {
            *it = rec->next;
            break;
        }
    }
    iw_mutex_unlock(owner->links_lock);
    free(rec);
}

/* ---- NodeInfo ---- */

/* Go core/nodeinfo.go injects build metadata unless NodeInfoPrivacy is set. */
static const char *node_build_arch(void)
{
#if defined(__x86_64__) || defined(_M_X64)
    return "amd64";
#elif defined(__i386__) || defined(_M_IX86)
    return "386";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__arm__) || defined(_M_ARM)
    return "arm";
#else
    return "unknown";
#endif
}

static const char *node_build_platform(void)
{
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "darwin";
#elif defined(__linux__)
    return "linux";
#elif defined(__FreeBSD__)
    return "freebsd";
#else
    return "unknown";
#endif
}

typedef struct nodeinfo_part {
    const char *name;
    const ygg_hjson_value *value; /* NULL for injected build metadata */
    const char *literal;          /* injected string value */
} nodeinfo_part;

static int nodeinfo_part_cmp(const void *a, const void *b)
{
    return strcmp(((const nodeinfo_part *)a)->name,
                  ((const nodeinfo_part *)b)->name);
}

static int nodeinfo_build(ygg_node *node)
{
    ygg_json_writer w;
    int rc = 0;
    ygg_json_writer_init(&w, 0);
    if (node->config->node_info != NULL &&
        node->config->node_info->type == YGG_HJSON_OBJECT) {
        const ygg_hjson_value *obj = node->config->node_info;
        nodeinfo_part parts[64];
        size_t count = 0, i;
        if (!node->config->node_info_privacy && count + 4 <= 64) {
            parts[count].name = "buildarch";
            parts[count].value = NULL;
            parts[count].literal = node_build_arch();
            count++;
            parts[count].name = "buildname";
            parts[count].value = NULL;
            parts[count].literal = "yggdrasil";
            count++;
            parts[count].name = "buildplatform";
            parts[count].value = NULL;
            parts[count].literal = node_build_platform();
            count++;
            parts[count].name = "buildversion";
            parts[count].value = NULL;
            parts[count].literal = "0.5.16";
            count++;
        }
        for (i = 0; i < obj->as.object.count && count < 64; i++) {
            parts[count].name = obj->as.object.items[i].key;
            parts[count].value = obj->as.object.items[i].value;
            parts[count].literal = NULL;
            count++;
        }
        qsort(parts, count, sizeof parts[0], nodeinfo_part_cmp);
        ygg_json_obj_begin(&w);
        for (i = 0; i < count; i++) {
            ygg_json_key(&w, parts[i].name);
            if (parts[i].value != NULL)
                rc = ygg_hjson_to_json(parts[i].value, &w);
            else
                ygg_json_str(&w, parts[i].literal);
        }
        ygg_json_obj_end(&w);
    } else if (node->config->node_info != NULL)
        rc = ygg_hjson_to_json(node->config->node_info, &w);
    else {
        ygg_json_writer_raw(&w, "null", 4);
        rc = 0;
    }
    if (rc != 0 || w.err) {
        ygg_json_writer_free(&w);
        return -1;
    }
    free(node->nodeinfo_json);
    node->nodeinfo_json = w.buf; /* transfer ownership */
    return 0;
}

static void ni_deliver(ygg_node *node, const iw_pubkey *from,
                       const char *body, size_t len)
{
    ni_waiter *w;
    iw_mutex_lock(node->ni_lock);
    for (w = node->ni_waiters; w != NULL; w = w->next) {
        if (!w->got && iw_pubkey_equal(&w->key, from)) {
            size_t n = len < w->cap ? len : w->cap;
            memcpy(w->buf, body, n);
            w->len = n;
            w->got = 1;
            iw_queue_push(w->signal, iw_msg_new(0, NULL, 0, NULL));
            break;
        }
    }
    iw_mutex_unlock(node->ni_lock);
}

/* ---- TUN/TAP interface (OpenVPN TAP-Windows backend) ---- */

static int tun_route_cb(void *context, const uint8_t destination[16],
                        uint8_t peer_key_out[32])
{
    return ygg_node_route((ygg_node *)context, destination, peer_key_out);
}

static int tun_transmit_cb(void *context, const uint8_t peer_key[32],
                           const uint8_t *packet, size_t length)
{
    return ygg_node_send_packet((ygg_node *)context, packet, length,
                                peer_key);
}

static int tun_receive_cb(void *context, const ygg_ip6_view *packet,
                          const uint8_t from_key[32])
{
    ygg_node *node = (ygg_node *)context;
    uint8_t rebuilt[2048];
    uint8_t frame[2112];
    size_t rebuilt_length = 0;
    size_t written = 0;
    (void)from_key;
    if (node->tun == NULL || packet == NULL)
        return -1;
    if ((size_t)YGG_IP6_HEADER_SIZE + packet->payload_length > sizeof rebuilt)
        return -1; /* larger than the TAP MTU; dropped (no fragmentation) */
    if (ygg_ip6_build(rebuilt, sizeof rebuilt, &rebuilt_length, packet->source,
                      packet->destination, packet->traffic_class,
                      packet->flow_label, packet->next_header,
                      packet->hop_limit, packet->payload,
                      packet->payload_length) != YGG_IP6_OK)
        return -1;
    /* Frames injected into the OS: destination = the adapter MAC, source =
     * the virtual gateway MAC. The source must NOT equal the adapter MAC or
     * the OS stack may drop the frame as a loopback. */
    if (ygg_tuntap_wrap_ethernet(frame, sizeof frame, node->tun_mac,
                                 node->tun_peer_mac, rebuilt, rebuilt_length,
                                 &written) != 0)
        return -1;
    if (node->tun_diag_inject < 16u) {
        node->tun_diag_inject++;
        fprintf(stderr, "tun: inject IPv6 len=%u nh=%u dst0=%02x%02x\n",
                (unsigned)rebuilt_length, (unsigned)packet->next_header,
                packet->destination[0], packet->destination[1]);
        (void)fflush(stderr);
    }
    return ygg_tuntap_write(node->tun, frame, written) == 0 ? 0 : -1;
}

static int tun_address_in_subnet(const uint8_t address[16],
                                 const uint8_t subnet[8])
{
    return (uint8_t)(address[0] | 0x01u) == subnet[0] &&
           memcmp(address + 1, subnet + 1, 7) == 0;
}

/* True when an overlay packet must be delivered into the TAP device instead
 * of the yggstack protocol stack: everything addressed to our 300::/64
 * subnet, plus non-TCP/UDP traffic to our own address (the OS answers echo
 * itself); TCP/UDP to our own address stays with yggstack. */
static int tun_wants_packet(ygg_node *node, const uint8_t *packet,
                            size_t length)
{
    ygg_ip6_view view;
    if (node->tun == NULL || node->tun_netif == NULL)
        return 0;
    if (ygg_ip6_parse(packet, length, &view) != YGG_IP6_OK)
        return 0;
    if (!ygg_addr_equal(view.destination, node->address) &&
        !tun_address_in_subnet(view.destination, node->subnet))
        return 0;
    if (ygg_addr_equal(view.destination, node->address) &&
        (view.next_header == YGG_IP6_NH_TCP ||
         view.next_header == YGG_IP6_NH_UDP))
        return 0;
    return 1;
}

static void node_tun_start(ygg_node *node)
{
    char errbuf[192];
    uint32_t mtu;
    if (node == NULL || node->config == NULL ||
        node->config->if_name == NULL || node->config->if_name[0] == '\0')
        return;
    errbuf[0] = '\0';
    if (ygg_tuntap_open(&node->tun, node->config->if_name, 0u, errbuf,
                        sizeof errbuf) != 0) {
        fprintf(stderr,
                "tun: %s; continuing without a TUN/TAP interface\n", errbuf);
        (void)fflush(stderr);
        node->tun = NULL;
        return;
    }
    (void)ygg_tuntap_mac(node->tun, node->tun_mac);
    node->tun_mtu = ygg_tuntap_mtu(node->tun);
    mtu = node->tun_mtu != 0 ? (uint32_t)node->tun_mtu : 1500u;
    node->tun_netif = ygg_netif_create(ygg_node_public_key(node)->b, mtu,
                                        tun_route_cb, tun_transmit_cb,
                                        tun_receive_cb, node);
    if (node->tun_netif == NULL) {
        fprintf(stderr, "tun: could not create the IPv6 netif; closing TAP\n");
        (void)fflush(stderr);
        ygg_tuntap_close(node->tun);
        node->tun = NULL;
        return;
    }
    if (ygg_tuntap_configure(node->tun, node->address, node->subnet) != 0) {
        fprintf(stderr,
                "tun: could not configure the IPv6 address on \"%s\"; "
                "continuing without a TUN/TAP interface\n",
                ygg_tuntap_os_name(node->tun));
        (void)fflush(stderr);
        ygg_netif_destroy(node->tun_netif);
        node->tun_netif = NULL;
        ygg_tuntap_close(node->tun);
        node->tun = NULL;
        return;
    }
    node->tun_configured = 1;
    /* Virtual gateway MAC: locally administered, distinct from the adapter
     * MAC so injected frames are not mistaken for loopbacks. */
    node->tun_peer_mac[0] = 0x02u;
    node->tun_peer_mac[1] = 0x00u;
    node->tun_peer_mac[2] = 0x00u;
    node->tun_peer_mac[3] = 0x00u;
    node->tun_peer_mac[4] = 0x00u;
    node->tun_peer_mac[5] = 0x01u;
    node->tun_diag_rx = 0;
    node->tun_diag_inject = 0;
    node->tun_diag_send = 0;
    snprintf(node->tun_name, sizeof node->tun_name, "%s",
             ygg_tuntap_os_name(node->tun));
    fprintf(stderr, "tun: TAP interface \"%s\" up, IPv6 address configured\n",
            node->tun_name);
    (void)fflush(stderr);
}

static void node_tun_stop(ygg_node *node)
{
    if (node == NULL || node->tun == NULL)
        return;
    if (node->tun_configured)
        ygg_tuntap_deconfigure(node->tun, node->address);
    ygg_tuntap_close(node->tun);
    node->tun = NULL;
    if (node->tun_netif != NULL) {
        ygg_netif_destroy(node->tun_netif);
        node->tun_netif = NULL;
    }
    node->tun_configured = 0;
    node->tun_name[0] = '\0';
    node->tun_mtu = 0;
}

static void *proto_pump_worker(void *argument)
{
    ygg_node *node = (ygg_node *)argument;
    uint8_t buf[NODE_PACKET_CAPACITY];
    while (!node->stopping && !iw_sessionconn_is_closed(node->sessions)) {
        iw_pubkey from;
        int n = iw_sessionconn_read_from_ex(node->sessions, buf, sizeof buf,
                                            &from, 200u);
        if (n == -IW_ERR_TIMEOUT)
            continue;
        if (n < 0)
            break;
        if (n >= 1 && buf[0] == NODE_SESSION_PACKET_IPV6) {
            /* TUN/TAP up: the operating system owns the yggdrasil address.
             * Subnet traffic and non-TCP/UDP packets (ICMPv6 echo) go into
             * the TAP device instead of the yggstack protocol stack. */
            if (node->tun != NULL && node->tun_netif != NULL) {
                const uint8_t *ipv6 = buf + 1u;
                size_t ipv6_length = (size_t)n - 1u;
                if (tun_wants_packet(node, ipv6, ipv6_length)) {
                    ygg_netif_result tun_result = ygg_netif_input(
                        node->tun_netif, from.b, ipv6, ipv6_length);
                    if (tun_result != YGG_NETIF_OK &&
                        node->tun_diag_inject < 32u) {
                        node->tun_diag_inject++;
                        fprintf(stderr, "tun: netif_input rejected (%d)\n",
                                (int)tun_result);
                        (void)fflush(stderr);
                    }
                    continue;
                }
            }
            /* frame copy: type(1) + payload + source key(32) */
            uint8_t *copy = (uint8_t *)malloc((size_t)n + 32u);
            if (copy != NULL) {
                memcpy(copy, buf, (size_t)n);
                memcpy(copy + n, from.b, 32);
                iw_queue_push(node->rx_queue,
                              iw_msg_new(0, copy, (size_t)n + 32u, free));
            }
        } else if (n >= 2 && buf[0] == NODE_SESSION_PACKET_PROTO) {
            if (buf[1] == NODE_PROTO_NODEINFO_REQUEST) {
                const char *json = node->nodeinfo_json != NULL ?
                                   node->nodeinfo_json : "null";
                size_t jl = strlen(json);
                uint8_t *resp = (uint8_t *)malloc(2u + jl);
                if (resp != NULL) {
                    resp[0] = NODE_SESSION_PACKET_PROTO;
                    resp[1] = NODE_PROTO_NODEINFO_RESPONSE;
                    memcpy(resp + 2u, json, jl);
                    (void)iw_sessionconn_write_to(node->sessions, resp,
                                                   2u + jl, &from);
                    free(resp);
                }
            } else if (buf[1] == NODE_PROTO_NODEINFO_RESPONSE) {
                ni_deliver(node, &from, (const char *)buf + 2, (size_t)n - 2u);
            }
        }
    }
    return NULL;
}

int ygg_node_nodeinfo_local(ygg_node *node, char *buf, size_t cap)
{
    size_t len;
    if (node == NULL || buf == NULL || cap == 0 ||
        node->nodeinfo_json == NULL)
        return -1;
    len = strlen(node->nodeinfo_json);
    if (len + 1u > cap)
        return -1;
    memcpy(buf, node->nodeinfo_json, len + 1u);
    return (int)len;
}

int ygg_node_nodeinfo_request(ygg_node *node, const uint8_t key[32],
                              char *buf, size_t cap, uint64_t timeout_ms)
{
    ni_waiter waiter;
    uint8_t request[2];
    int result = -1;
    if (node == NULL || key == NULL || buf == NULL || cap == 0)
        return -1;
    memset(&waiter, 0, sizeof waiter);
    memcpy(waiter.key.b, key, sizeof waiter.key.b);
    waiter.buf = buf;
    waiter.cap = cap;
    waiter.signal = iw_queue_create();
    if (waiter.signal == NULL)
        return -1;
    iw_mutex_lock(node->ni_lock);
    waiter.next = node->ni_waiters;
    node->ni_waiters = &waiter;
    iw_mutex_unlock(node->ni_lock);
    request[0] = NODE_SESSION_PACKET_PROTO;
    request[1] = NODE_PROTO_NODEINFO_REQUEST;
    if (iw_sessionconn_write_to(node->sessions, request, sizeof request,
                                &waiter.key) != (int)sizeof request) {
        result = -1;
    } else {
        iw_msg *m = iw_queue_pop_timeout(waiter.signal, timeout_ms);
        if (m != NULL) {
            iw_msg_free(m);
            result = waiter.got ? 0 : 1;
        } else {
            result = 1; /* timed out waiting for response */
        }
    }
    iw_mutex_lock(node->ni_lock);
    {
        ni_waiter **it;
        for (it = &node->ni_waiters; *it != NULL; it = &(*it)->next) {
            if (*it == &waiter) {
                *it = waiter.next;
                break;
            }
        }
    }
    iw_mutex_unlock(node->ni_lock);
    iw_queue_close(waiter.signal);
    iw_queue_destroy(waiter.signal);
    return result;
}

static int start_worker(ygg_node *owner, void *(*function)(void *),
                        void *argument, worker_kind kind)
{
    iw_thread *thread;
    iw_mutex_lock(owner->worker_lock);
    if (owner->worker_count >= NODE_MAX_WORKERS) {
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

static int inbound_key_allowed(ygg_node *owner, const iw_pubkey *key)
{
    size_t i;
    if (owner->config->allowed_public_keys.count == 0)
        return 1;
    for (i = 0; i < owner->config->allowed_public_keys.count; i++) {
        iw_pubkey allowed;
        if (parse_public_key(owner->config->allowed_public_keys.items[i],
                             &allowed) &&
            iw_pubkey_equal(&allowed, key))
            return 1;
    }
    return 0;
}

static int connection_start_tls(ygg_node *owner, iw_conn *raw, int is_client,
                               const peer_endpoint *endpoint,
                               iw_conn **wrapped_out)
{
    ygg_tls *tls = NULL;
    const char *sni = NULL;
    if (owner == NULL || raw == NULL || wrapped_out == NULL)
        return 0;
    if (owner->tls_cfg == NULL) {
        close_connection(raw);
        return 0;
    }
    if (is_client && endpoint != NULL && endpoint->sni[0] != '\0')
        sni = endpoint->sni;
    if (ygg_tls_start(raw, owner->tls_cfg, is_client, sni, &tls) != 0) {
        /* ygg_tls_start() destroys raw on failure. */
        return 0;
    }
    *wrapped_out = ygg_tls_io(tls);
    return *wrapped_out != NULL;
}

static int complete_peer_handshake(ygg_node *owner, iw_conn *connection,
                                   const peer_endpoint *endpoint, int inbound,
                                   iw_pubkey *peer_key_out,
                                   uint8_t *priority_out)
{
    ygg_peer_metadata remote;
    const iw_pubkey *local_key;
    int result;
    char key_hex[65];
    iw_addr key_address;

    result = ygg_peer_handshake(connection, owner->config->private_key,
                                endpoint->priority,
                                endpoint->password_length ?
                                    endpoint->password : NULL,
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
        return 2; /* 0.5.16: distinct code for ErrLinkToSelf */
    }
    if (inbound && !inbound_key_allowed(owner, &remote.public_key)) {
        iw_pubkey_to_addr(&remote.public_key, &key_address);
        iw_addr_hex(&key_address, key_hex);
        fprintf(stderr, "inbound peer %s is not in AllowedPublicKeys\n",
                key_hex);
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
    ygg_node *owner = context->owner;
    iw_conn *connection = context->connection;
    iw_conn *raw = context->raw;
    peer_endpoint endpoint = context->endpoint;
    iw_pubkey peer_key;
    uint8_t priority = 0;
    char key_hex[65];
    iw_addr key_address;
    int result;
    link_record *rec;
    free(context);
    if (complete_peer_handshake(owner, connection, &endpoint, 1,
                                &peer_key, &priority) != 1) {
        close_connection(connection);
        return NULL;
    }
    iw_pubkey_to_addr(&peer_key, &key_address);
    iw_addr_hex(&key_address, key_hex);
    /* Register the accepted link (uri = <scheme>://<remote-addr>, like Go). */
    {
        char uri[256];
        const char *scheme = endpoint.use_tls ? "tls" : "tcp";
        int is_v6 = 0;
        uint8_t addr[16];
        uint32_t scope = 0;
        uint16_t port = 0;
        uri[0] = '\0';
        if (iw_tcp_conn_peer_addr6(raw != NULL ? raw : connection,
                                   &is_v6, addr, &scope, &port) == 0) {
            if (is_v6) {
                struct sockaddr_in6 sa;
                char host[80];
                char service[16];
                memset(&sa, 0, sizeof sa);
                sa.sin6_family = AF_INET6;
                sa.sin6_scope_id = scope;
                memcpy(&sa.sin6_addr, addr, 16);
                if (getnameinfo((struct sockaddr *)&sa, (socklen_t)sizeof sa,
                                host, (socklen_t)sizeof host, service,
                                (socklen_t)sizeof service,
                                NI_NUMERICHOST | NI_NUMERICSERV) == 0)
                    snprintf(uri, sizeof uri, "%s://[%s]:%u", scheme, host,
                             (unsigned)port);
            } else {
                snprintf(uri, sizeof uri, "%s://%u.%u.%u.%u:%u", scheme,
                         (unsigned)addr[0], (unsigned)addr[1],
                         (unsigned)addr[2], (unsigned)addr[3],
                         (unsigned)port);
            }
        }
        /* 0.5.16: duplicate incoming connections to the same endpoint are
         * dropped instead of creating a second link entry. */
        {
            link_record *dup;
            int duplicate = 0;
            iw_mutex_lock(owner->links_lock);
            for (dup = owner->links; dup != NULL && uri[0] != '\0';
                 dup = dup->next) {
                if (dup->inbound && !dup->removed &&
                    strcmp(dup->uri, uri) == 0) {
                    duplicate = 1;
                    break;
                }
            }
            iw_mutex_unlock(owner->links_lock);
            if (duplicate) {
                fprintf(stderr,
                        "inbound peer %s: duplicate connection dropped\n",
                        key_hex);
                close_connection(connection);
                return NULL;
            }
        }
        rec = link_add(owner, uri, NULL, 1, 0);
        if (rec != NULL)
            link_set_up(rec, connection);
    }
    node_peers_count_add(owner, 1);
    result = iw_packetconn_handle_conn(owner->packetconn, &peer_key,
                                       connection, priority);
    node_peers_count_add(owner, -1);
    if (rec != NULL)
        link_forget(owner, rec);
    if (!owner->stopping)
        fprintf(stderr, "inbound Ironwood peer session ended key=%s (%d)\n",
                key_hex, result);
    return NULL;
}

static int start_peer_connection(ygg_node *owner, iw_conn *connection,
                                 const peer_endpoint *endpoint)
{
    peer_worker_context *context;
    iw_conn *raw = connection;
    if (connection == NULL || endpoint == NULL || owner->stopping) {
        if (connection != NULL)
            close_connection(connection);
        return 0;
    }
    if (endpoint->use_tls) {
        /* connection_start_tls() consumes the raw connection on every
         * path (wrapped or destroyed), so the caller must not close it. */
        if (!connection_start_tls(owner, connection, 0, endpoint, &connection))
            return 0;
        raw = NULL;
    }
    context = (peer_worker_context *)calloc(1, sizeof *context);
    if (context == NULL) {
        close_connection(connection);
        return 0;
    }
    context->owner = owner;
    context->connection = connection;
    context->raw = raw;
    context->endpoint = *endpoint;
    if (!start_worker(owner, peer_worker, context, WORKER_PEER)) {
        free(context);
        return 0;
    }
    return 1;
}

/* 0.5.16: backoff wait that a manual kick (addPeer) cuts short. */
static void wait_before_retry_link(link_record *rec, uint32_t milliseconds)
{
    ygg_node *owner = rec->owner;
    while (milliseconds != 0 && !owner->stopping && rec->want &&
           !iw_packetconn_is_closed(owner->packetconn)) {
        uint32_t slice;
        if (rec->kick) {
            rec->kick = 0;
            break; /* immediate retry */
        }
        slice = milliseconds > 100u ? 100u : milliseconds;
        iw_sleep_ms(slice);
        milliseconds -= slice;
    }
}

/* 0.5.16 (c3a16d8): after connecting to ourselves, automatic retries are
 * stopped; only a manual kick (addPeer) restores them. */
static void wait_for_kick_only(link_record *rec)
{
    ygg_node *owner = rec->owner;
    while (!owner->stopping && rec->want && rec->self_connected &&
           !iw_packetconn_is_closed(owner->packetconn)) {
        if (rec->kick) {
            rec->kick = 0;
            rec->self_connected = 0; /* manual retry restores auto-retry */
            break;
        }
        iw_sleep_ms(100);
    }
}

static void link_format_hostport(const peer_endpoint *endpoint, char *out,
                                 size_t cap)
{
    if (endpoint->family == 6) {
        struct sockaddr_in6 sa;
        char host[80];
        char service[16];
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port = htons(endpoint->port);
        sa.sin6_scope_id = endpoint->scope_id;
        memcpy(&sa.sin6_addr, endpoint->ipv6_addr, 16);
        if (getnameinfo((struct sockaddr *)&sa, (socklen_t)sizeof sa, host,
                        (socklen_t)sizeof host, service,
                        (socklen_t)sizeof service,
                        NI_NUMERICHOST | NI_NUMERICSERV) == 0) {
            snprintf(out, cap, "[%s]:%s", host, service);
            return;
        }
    }
    snprintf(out, cap, "%u.%u.%u.%u:%u",
             (unsigned)((endpoint->ipv4_host_order >> 24) & 255u),
             (unsigned)((endpoint->ipv4_host_order >> 16) & 255u),
             (unsigned)((endpoint->ipv4_host_order >> 8) & 255u),
             (unsigned)(endpoint->ipv4_host_order & 255u),
             (unsigned)endpoint->port);
}

static void *dial_record_worker(void *argument)
{
    link_record *rec = (link_record *)argument;
    ygg_node *owner = rec->owner;
    peer_endpoint endpoint = rec->endpoint;
    uint32_t backoff_ms = 2000u;
    char hostport[64];
    char message[192];
    link_format_hostport(&endpoint, hostport, sizeof hostport);
    while (!owner->stopping && rec->want &&
           !iw_packetconn_is_closed(owner->packetconn)) {
        iw_conn *connection = NULL;
        iw_pubkey peer_key;
        uint8_t priority = 0;
        int session_result;
        int handshake_result;
        int self_connect = 0;
        if (!rec->has_endpoint) {
            /* URI accepted but not dialable: keep the record, retry slowly. */
            wait_before_retry_link(rec, 20000u);
            continue;
        }
        if (endpoint_connect(&endpoint, &owner->stopping, &connection) != 0) {
            snprintf(message, sizeof message,
                     "dial %s %s: connect failed",
                     endpoint.use_tls ? "tls" : "tcp", hostport);
            link_set_error(rec, message);
            fprintf(stderr, "peer %s connect failed: %s\n",
                    endpoint.use_tls ? "TLS" : "TCP", hostport);
        } else if (endpoint.use_tls &&
                   !connection_start_tls(owner, connection, 1, &endpoint,
                                         &connection)) {
            snprintf(message, sizeof message,
                     "dial tls %s: TLS handshake failed", hostport);
            link_set_error(rec, message);
            fprintf(stderr, "peer TLS handshake failed: %s\n", hostport);
        } else if (owner->stopping) {
            close_connection(connection);
            break;
        } else if ((handshake_result =
                        complete_peer_handshake(owner, connection, &endpoint, 0,
                                                &peer_key, &priority)) != 1) {
            if (handshake_result == 2) {
                /* 0.5.16 (c3a16d8): ErrLinkToSelf is permanent — stop
                 * automatic retries for this peer. */
                self_connect = 1;
                snprintf(message, sizeof message,
                         "dial tcp %s: connected to itself, "
                         "automatic retries stopped", hostport);
                link_set_error(rec, message);
                close_connection(connection);
            } else {
                snprintf(message, sizeof message,
                         "dial tcp %s: link handshake failed", hostport);
                link_set_error(rec, message);
                close_connection(connection);
            }
        } else {
            /* 0.5.16 (cdc123b): don't register a connection whose record
             * was removed while the dial was in flight. */
            if (!link_try_set_up(rec, connection)) {
                close_connection(connection);
                break; /* record removed: this worker must exit */
            }
            node_peers_count_add(owner, 1);
            session_result = iw_packetconn_handle_conn(owner->packetconn,
                                                       &peer_key, connection,
                                                       priority);
            node_peers_count_add(owner, -1);
            link_set_down(rec);
            if (owner->stopping ||
                iw_packetconn_is_closed(owner->packetconn))
                break;
            {
                char key_hex[65];
                iw_addr key_address;
                iw_pubkey_to_addr(&peer_key, &key_address);
                iw_addr_hex(&key_address, key_hex);
                fprintf(stderr,
                        "outbound Ironwood peer session ended key=%s (%d)\n",
                        key_hex, session_result);
            }
            backoff_ms = 2000u;
        }
        if (self_connect) {
            rec->self_connected = 1;
            wait_for_kick_only(rec);
            backoff_ms = 2000u;
            continue;
        }
        wait_before_retry_link(rec, backoff_ms);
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
    node_listener *listener = (node_listener *)argument;
    ygg_node *owner = listener->owner;
    while (!owner->stopping) {
        iw_conn *connection = NULL;
        if (iw_tcp_accept(listener->socket, &connection) != 0) {
            if (owner->stopping)
                break;
            iw_sleep_ms(50);
            continue;
        }
        if (owner->stopping) {
            close_connection(connection);
            break;
        }
        if (!start_peer_connection(owner, connection, &listener->endpoint)) {
            /* The connection is consumed (closed) by start_peer_connection. */
            fprintf(stderr, "could not start inbound peer worker\n");
        }
    }
    return NULL;
}

static void join_workers(ygg_node *owner, worker_kind kind)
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

static void wake_listeners(ygg_node *owner)
{
    size_t i;
    for (i = 0; i < owner->listener_count; i++) {
        node_listener *listener = &owner->listeners[i];
        peer_endpoint wake = listener->endpoint;
        iw_conn *connection = NULL;
        if (listener->socket == NULL || listener->endpoint.port == 0)
            continue;
        if (wake.family == 6) {
            static const uint8_t loop6[16] = {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            };
            if (memcmp(wake.ipv6_addr, loop6, 16) == 0 ||
                memcmp(wake.ipv6_addr,
                       "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16) == 0)
                memcpy(wake.ipv6_addr, loop6, 16);
            wake.scope_id = 0;
        } else {
            if (wake.ipv4_host_order == 0)
                wake.ipv4_host_order = 0x7f000001u;
        }
        if (endpoint_connect(&wake, NULL, &connection) == 0)
            close_connection(connection);
    }
}

ygg_node_result ygg_node_create(const ygg_config *config, ygg_node **node_out,
                                ygg_node_error *error)
{
    ygg_node *owner;
    size_t i;
    uint64_t packet_mtu;

    if (config == NULL || node_out == NULL) {
        set_error(error, "node", "invalid node creation arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    *node_out = NULL;
    if (!config->has_private_key) {
        set_error(error, "PrivateKey", "configuration has no Ed25519 private key");
        return YGG_NODE_ERR_CONFIG;
    }
    if (iw_tcp_init() != 0) {
        set_error(error, "sockets", "could not initialize host TCP sockets");
        return YGG_NODE_ERR_RUNTIME;
    }
    owner = (ygg_node *)calloc(1, sizeof *owner);
    if (owner == NULL) {
        set_error(error, "node", "out of memory");
        return YGG_NODE_ERR_NOMEM;
    }
    owner->config = config;
    owner->links_lock = iw_mutex_create();
    owner->ni_lock = iw_mutex_create();
    owner->rx_queue = iw_queue_create();
    if (owner->links_lock == NULL || owner->ni_lock == NULL ||
        owner->rx_queue == NULL) {
        set_error(error, "node", "could not create node service locks");
        goto fail;
    }
    for (i = 0; i < config->allowed_public_keys.count; i++) {
        iw_pubkey allowed;
        if (!parse_public_key(config->allowed_public_keys.items[i], &allowed)) {
            set_error(error, "AllowedPublicKeys",
                      "invalid AllowedPublicKeys entry");
            goto fail;
        }
    }
    if (config->peers.count > NODE_MAX_ENDPOINTS ||
        config->listen.count > NODE_MAX_ENDPOINTS) {
        set_error(error, "Peers", "too many peer/listen endpoints");
        goto fail;
    }
    owner->peer_count = config->peers.count;
    for (i = 0; i < config->interface_peers_count; i++) {
        size_t count = config->interface_peers[i].peers.count;
        if (count > NODE_MAX_ENDPOINTS - owner->peer_count) {
            set_error(error, "InterfacePeers",
                      "too many configured peer endpoints");
            goto fail;
        }
        owner->peer_count += count;
    }
    owner->listener_count = config->listen.count;
    if (owner->peer_count != 0)
        owner->peers = (peer_endpoint *)calloc(owner->peer_count,
                                               sizeof *owner->peers);
    if (owner->listener_count != 0)
        owner->listeners = (node_listener *)calloc(owner->listener_count,
                                                   sizeof *owner->listeners);
    if ((owner->peer_count != 0 && owner->peers == NULL) ||
        (owner->listener_count != 0 && owner->listeners == NULL)) {
        set_error(error, "Peers", "out of memory for peer endpoints");
        goto fail;
    }
    {
        size_t peer_index = 0;
        for (i = 0; i < config->peers.count; i++) {
            if (!parse_peer_uri(config->peers.items[i], 0,
                                &owner->peers[peer_index])) {
                set_error(error, "Peers",
                          "unsupported Peers entry; expected "
                          "tcp://HOST:PORT or tls://HOST:PORT with optional "
                          "link query options");
                goto fail;
            }
            peer_index++;
        }
        for (i = 0; i < config->interface_peers_count; i++) {
            size_t j;
            const ygg_config_string_list *list =
                &config->interface_peers[i].peers;
            for (j = 0; j < list->count; j++) {
                if (!parse_peer_uri(list->items[j], 0,
                                    &owner->peers[peer_index])) {
                    set_error(error, "InterfacePeers",
                              "unsupported InterfacePeers entry; expected "
                              "tcp://HOST:PORT or tls://HOST:PORT");
                    goto fail;
                }
                peer_index++;
            }
        }
    }
    {
        /* Mirror every configured peer into the admin link registry. */
        size_t peer_index = 0;
        for (i = 0; i < config->peers.count; i++, peer_index++) {
            link_record *rec = link_add(owner, config->peers.items[i], NULL,
                                        0, 1);
            if (rec == NULL) {
                set_error(error, "Peers", "out of memory for link registry");
                goto fail;
            }
            rec->endpoint = owner->peers[peer_index];
            rec->has_endpoint = 1;
        }
        for (i = 0; i < config->interface_peers_count; i++) {
            size_t j;
            const ygg_config_string_list *list =
                &config->interface_peers[i].peers;
            for (j = 0; j < list->count; j++, peer_index++) {
                link_record *rec = link_add(owner, list->items[j],
                                            config->interface_peers[i]
                                                .interface_name,
                                            0, 1);
                if (rec == NULL) {
                    set_error(error, "InterfacePeers",
                              "out of memory for link registry");
                    goto fail;
                }
                rec->endpoint = owner->peers[peer_index];
                rec->has_endpoint = 1;
            }
        }
    }
    for (i = 0; i < owner->listener_count; i++) {
        peer_endpoint parsed;
        if (!parse_peer_uri(config->listen.items[i], 1, &parsed)) {
            set_error(error, "Listen", "unsupported Listen entry; expected "
                      "tcp://HOST:PORT or tls://HOST:PORT");
            goto fail;
        }
        owner->listeners[i].owner = owner;
        owner->listeners[i].endpoint = parsed;
    }
    owner->tls_cfg = ygg_tls_config_new(
        (const iw_privkey *)config->private_key);
    owner->keystore = ygg_keystore_create();
    if (owner->keystore == NULL) {
        set_error(error, "keystore", "could not create IPv6 peer route table");
        goto fail;
    }
    {
        iw_config packetconn_config;
        iw_config_defaults(&packetconn_config);
        packetconn_config.bloom_transform = ygg_addr_bloom_xform;
        packetconn_config.path_notify = node_path_notify;
        packetconn_config.path_notify_context = owner;
        owner->packetconn = iw_packetconn_create_with_config(
            config->private_key, &packetconn_config);
    }
    if (owner->packetconn == NULL) {
        set_error(error, "packetconn",
                  "could not create raw Ironwood PacketConn");
        goto fail;
    }
    {
        ygg_session_group_auth auth;
        const char *password = config->group_password != NULL ?
                               config->group_password : "";
        const uint8_t *preimage;
        size_t preimage_length;
        if (ygg_session_group_auth_init(&auth, (const uint8_t *)password,
                                        strlen(password)) != 0) {
            set_error(error, "GroupPassword",
                      "could not derive encrypted-session GroupPassword");
            goto fail;
        }
        preimage = ygg_session_group_auth_preimage(&auth, &preimage_length);
        owner->sessions = iw_sessionconn_create(owner->packetconn,
                            config->private_key, preimage, preimage_length);
        memset(&auth, 0, sizeof auth);
        if (owner->sessions == NULL) {
            set_error(error, "sessions",
                      "could not create encrypted Ironwood session layer");
            goto fail;
        }
    }
    {
        const iw_pubkey *local_key = iw_packetconn_local_addr(owner->packetconn);
        ygg_addr_for_key(local_key->b, owner->address);
        ygg_subnet_for_key(local_key->b, owner->subnet);
        if (ygg_keystore_add(owner->keystore, local_key->b) < 0) {
            set_error(error, "keystore",
                      "could not add the local key to route table");
            goto fail;
        }
        for (i = 0; i < owner->peer_count; i++) {
            size_t j;
            for (j = 0; j < owner->peers[i].pinned_key_count; j++) {
                ygg_keystore_result result;
                const iw_pubkey *key = &owner->peers[i].pinned_keys[j];
                if (iw_pubkey_equal(key, local_key)) {
                    set_error(error, "Peers",
                              "a peer endpoint pins this node's own public key");
                    goto fail;
                }
                result = ygg_keystore_add(owner->keystore, key->b);
                if (result < 0) {
                    set_error(error, "Peers",
                              "could not add a pinned peer route");
                    goto fail;
                }
            }
        }
        for (i = 0; i < owner->listener_count; i++) {
            size_t j;
            for (j = 0; j < owner->listeners[i].endpoint.pinned_key_count; j++) {
                ygg_keystore_result result;
                const iw_pubkey *key =
                    &owner->listeners[i].endpoint.pinned_keys[j];
                if (iw_pubkey_equal(key, local_key)) {
                    set_error(error, "Listen",
                              "a listener pins this node's own public key");
                    goto fail;
                }
                result = ygg_keystore_add(owner->keystore, key->b);
                if (result < 0) {
                    set_error(error, "Listen",
                              "could not add a listener pin route");
                    goto fail;
                }
            }
        }
    }
    packet_mtu = iw_sessionconn_mtu(owner->sessions);
    if (packet_mtu <= 40u) {
        set_error(error, "MTU", "encrypted-session MTU is too small for IPv6");
        goto fail;
    }
    packet_mtu--; /* Match yggdrasil-go Core.MTU()'s one-byte type overhead. */
    if (packet_mtu > UINT32_MAX)
        packet_mtu = UINT32_MAX;
    owner->mtu = (uint32_t)packet_mtu;
    if (config->if_mtu != 0 && config->if_mtu < owner->mtu)
        owner->mtu = (uint32_t)config->if_mtu;
    owner->read_scratch = (uint8_t *)malloc(NODE_PACKET_CAPACITY);
    if (owner->read_scratch == NULL) {
        set_error(error, "node", "out of memory for packet buffer");
        goto fail;
    }
    owner->worker_lock = iw_mutex_create();
    if (owner->worker_lock == NULL) {
        set_error(error, "node", "could not create worker lock");
        goto fail;
    }
    if (nodeinfo_build(owner) != 0) {
        set_error(error, "NodeInfo", "could not serialize NodeInfo");
        goto fail;
    }
    *node_out = owner;
    return YGG_NODE_OK;

fail:
    ygg_node_destroy(owner);
    return YGG_NODE_ERR_CONFIG;
}

void ygg_node_set_path_notify(ygg_node *node, ygg_node_path_notify_fn fn,
                              void *context)
{
    if (node == NULL)
        return;
    node->path_notify = fn;
    node->path_notify_context = context;
}

ygg_node_result ygg_node_start(ygg_node *node, ygg_node_error *error)
{
    size_t i;
    if (node == NULL) {
        set_error(error, "node", "invalid node");
        return YGG_NODE_ERR_ARGUMENT;
    }
    for (i = 0; i < node->listener_count; i++) {
        node_listener *listener = &node->listeners[i];
        if (endpoint_listen(&listener->endpoint, &listener->socket) != 0) {
            set_error(error, "Listen",
                      "could not start configured TCP peer listener");
            return YGG_NODE_ERR_RUNTIME;
        }
        listener->endpoint.port = iw_tcp_listener_port(listener->socket);
        if (listener->endpoint.port == 0 ||
            !start_worker(node, listener_worker, listener, WORKER_LISTENER)) {
            set_error(error, "Listen", "could not start peer accept worker");
            return YGG_NODE_ERR_RUNTIME;
        }
    }
    {
        link_record *rec;
        for (rec = node->links; rec != NULL; rec = rec->next) {
            if (!rec->configured || rec->inbound)
                continue;
            if (!start_worker(node, dial_record_worker, rec, WORKER_DIAL)) {
                set_error(error, "Peers", "could not start peer dialer");
                return YGG_NODE_ERR_RUNTIME;
            }
        }
    }
    node->proto_thread = iw_thread_create(proto_pump_worker, node);
    if (node->proto_thread == NULL) {
        set_error(error, "node", "could not start session protocol pump");
        return YGG_NODE_ERR_RUNTIME;
    }
    /* The TUN/TAP interface is best effort: a missing TAP driver leaves the
     * node fully functional, only without an OS-level yggdrasil address. */
    node_tun_start(node);
    return YGG_NODE_OK;
}

void ygg_node_request_stop(ygg_node *node)
{
    if (node != NULL)
        node->stopping = 1;
}

int ygg_node_stopping(const ygg_node *node)
{
    return node == NULL || node->stopping;
}

ygg_node_result ygg_node_stop(ygg_node *node)
{
    size_t i;
    if (node == NULL)
        return YGG_NODE_ERR_ARGUMENT;
    node->stopping = 1;
    node_tun_stop(node);
    fprintf(stderr, "stop: node listeners begin\n");
    (void)fflush(stderr);
    wake_listeners(node);
    join_workers(node, WORKER_LISTENER);
    fprintf(stderr, "stop: node listeners joined\n");
    (void)fflush(stderr);
    for (i = 0; i < node->listener_count; i++) {
        if (node->listeners[i].socket != NULL) {
            iw_tcp_listener_close(node->listeners[i].socket);
            node->listeners[i].socket = NULL;
        }
    }
    /* Closing PacketConn terminates active Ironwood streams. Outbound workers
     * then stop retrying, and inbound handshakes have a six-second read limit. */
    if (node->sessions != NULL)
        iw_sessionconn_close(node->sessions);
    if (node->packetconn != NULL)
        (void)iw_packetconn_close(node->packetconn);
    if (node->rx_queue != NULL)
        iw_queue_close(node->rx_queue);
    fprintf(stderr, "stop: node closes done\n");
    (void)fflush(stderr);
    if (node->proto_thread != NULL) {
        iw_thread_join(node->proto_thread);
        node->proto_thread = NULL;
    }
    fprintf(stderr, "stop: node proto joined\n");
    (void)fflush(stderr);
    join_workers(node, WORKER_DIAL);
    fprintf(stderr, "stop: node dial joined\n");
    (void)fflush(stderr);
    join_workers(node, WORKER_PEER);
    fprintf(stderr, "stop: node peer joined\n");
    (void)fflush(stderr);
    if (node->sessions != NULL) {
        iw_sessionconn_free(node->sessions);
        node->sessions = NULL;
    }
    if (node->packetconn != NULL) {
        iw_packetconn_free(node->packetconn);
        node->packetconn = NULL;
    }
    if (node->keystore != NULL) {
        ygg_keystore_destroy(node->keystore);
        node->keystore = NULL;
    }
    if (node->worker_lock != NULL) {
        iw_mutex_destroy(node->worker_lock);
        node->worker_lock = NULL;
    }
    if (node->rx_queue != NULL) {
        iw_queue_destroy(node->rx_queue);
        node->rx_queue = NULL;
    }
    while (node->links != NULL) {
        link_record *rec = node->links;
        node->links = rec->next;
        free(rec);
    }
    if (node->links_lock != NULL) {
        iw_mutex_destroy(node->links_lock);
        node->links_lock = NULL;
    }
    if (node->ni_lock != NULL) {
        iw_mutex_destroy(node->ni_lock);
        node->ni_lock = NULL;
    }
    free(node->nodeinfo_json);
    node->nodeinfo_json = NULL;
    free(node->listeners);
    node->listeners = NULL;
    free(node->peers);
    node->peers = NULL;
    return YGG_NODE_OK;
}

void ygg_node_destroy(ygg_node *node)
{
    if (node == NULL)
        return;
    (void)ygg_node_stop(node);
    ygg_tls_config_free(node->tls_cfg);
    node->tls_cfg = NULL;
    free(node->read_scratch);
    free(node);
}

const iw_pubkey *ygg_node_public_key(const ygg_node *node)
{
    return node != NULL && node->packetconn != NULL ?
           iw_packetconn_local_addr(node->packetconn) : NULL;
}

const uint8_t *ygg_node_address(const ygg_node *node)
{
    return node != NULL ? node->address : NULL;
}

const uint8_t *ygg_node_subnet(const ygg_node *node)
{
    return node != NULL ? node->subnet : NULL;
}

uint32_t ygg_node_mtu(const ygg_node *node)
{
    return node != NULL ? node->mtu : 0;
}

int ygg_node_route(ygg_node *node, const uint8_t destination[16],
                   uint8_t peer_key_out[32])
{
    int result;
    if (node == NULL || destination == NULL || peer_key_out == NULL)
        return -3;
    if (node->keystore == NULL || node->packetconn == NULL)
        return -2;
    result = ygg_keystore_route(node->keystore, destination, peer_key_out);
    if (result == 0 || result == -1) {
        iw_pubkey partial_key;
        if (!ygg_addr_is_valid(destination))
            return result;
        ygg_addr_get_key(destination, partial_key.b);
        if (iw_packetconn_send_lookup(node->packetconn, &partial_key) == 0)
            return 2; /* lookup started; caller should buffer */
        return -2;
    }
    return result;
}

int ygg_node_send_packet(ygg_node *node, const uint8_t *packet, size_t length,
                         const uint8_t dest_key[32])
{
    iw_pubkey destination;
    uint8_t *framed;
    size_t framed_length;
    int result;
    if (node == NULL || node->sessions == NULL || packet == NULL ||
        dest_key == NULL || length == 0 || length >= (size_t)INT_MAX)
        return -1;
    framed_length = length + 1u;
    framed = (uint8_t *)malloc(framed_length);
    if (framed == NULL)
        return -1;
    framed[0] = NODE_SESSION_PACKET_IPV6;
    memcpy(framed + 1u, packet, length);
    memcpy(destination.b, dest_key, sizeof destination.b);
    result = iw_sessionconn_write_to(node->sessions, framed, framed_length,
                                     &destination);
    free(framed);
    return result == (int)framed_length ? 0 : -1;
}

int ygg_node_tun_active(const ygg_node *node)
{
    return node != NULL && node->tun != NULL;
}

int ygg_node_tun_info(const ygg_node *node, char *name, size_t namecap,
                      uint32_t *mtu)
{
    if (node == NULL || node->tun == NULL)
        return -1;
    if (name != NULL && namecap > 0)
        snprintf(name, namecap, "%s", node->tun_name);
    if (mtu != NULL)
        *mtu = node->tun_mtu != 0 ? (uint32_t)node->tun_mtu : 1500u;
    return 0;
}

int ygg_node_tun_pump(ygg_node *node)
{
    int handled = 0;
    if (node == NULL || node->tun == NULL || node->tun_netif == NULL)
        return 0;
    while (handled < 64 && !node->stopping) {
        static const uint8_t unspecified[16] = {0};
        uint8_t frame[2112];
        size_t frame_length = 0;
        uint16_t ethertype = 0;
        size_t offset = 0;
        const uint8_t *packet;
        size_t packet_length;
        ygg_ip6_view view;
        uint8_t target[16];
        int is_subnet_target;

        if (ygg_tuntap_read(node->tun, frame, sizeof frame, &frame_length) != 0)
            break;
        handled++;
        if (node->tun_diag_rx < 32u) {
            node->tun_diag_rx++;
            fprintf(stderr, "tun: rx frame len=%u ethertype=%04x\n",
                    (unsigned)frame_length,
                    (unsigned)(((unsigned)frame[12] << 8) | frame[13]));
            (void)fflush(stderr);
        }
        if (ygg_tuntap_unwrap_ethernet(frame, frame_length, &ethertype,
                                       &offset) != 0 ||
            ethertype != 0x86DDu)
            continue;
        packet = frame + offset;
        packet_length = frame_length - offset;
        if (ygg_ip6_parse(packet, packet_length, &view) != YGG_IP6_OK)
            continue;
        if (view.next_header == YGG_IP6_NH_ICMP6) {
            uint8_t na_packet[128];
            size_t na_length = 0;
            uint8_t na_frame[160];
            size_t na_frame_length = 0;
            if (ygg_icmp6_is_neighbor_solicitation(&view, target)) {
                /* Proxy NDP: answer solicitations for any yggdrasil
                 * destination except our own address (the OS owns it) and
                 * never answer DAD probes from the unspecified source. */
                is_subnet_target = tun_address_in_subnet(target, node->subnet);
                if ((!ygg_addr_is_valid(target) && !is_subnet_target) ||
                    ygg_addr_equal(target, node->address) ||
                    memcmp(view.source, unspecified, 16) == 0)
                    continue;
                if (ygg_icmp6_build_neighbor_advertisement(
                        na_packet, sizeof na_packet, &na_length, target,
                        view.source, target, node->tun_peer_mac) != 0)
                    continue;
                if (ygg_tuntap_wrap_ethernet(na_frame, sizeof na_frame,
                                             node->tun_mac, node->tun_peer_mac,
                                             na_packet, na_length,
                                             &na_frame_length) == 0)
                    (void)ygg_tuntap_write(node->tun, na_frame,
                                           na_frame_length);
                if (node->tun_diag_rx < 64u) {
                    node->tun_diag_rx++;
                    fprintf(stderr, "tun: NS answered with NA\n");
                    (void)fflush(stderr);
                }
                continue;
            }
            /* Any other ICMPv6 from the OS (echo replies, echo requests,
             * errors) falls through to the overlay forwarding below. */
        }
        /* Ordinary traffic from the OS: route yggdrasil destinations into
         * the overlay. Packets sourced from our own address use the netif
         * (path lookups are buffered); other sources from our 300::/64
         * subnet are routed directly. */
        if (ygg_addr_equal(view.destination, node->address) ||
            (!ygg_addr_is_valid(view.destination) &&
             !tun_address_in_subnet(view.destination, node->subnet)))
            continue;
        if (node->tun_diag_send < 32u) {
            node->tun_diag_send++;
            fprintf(stderr, "tun: os->overlay IPv6 len=%u dst0=%02x%02x\n",
                    (unsigned)packet_length, packet[24], packet[25]);
            (void)fflush(stderr);
        }
        if (ygg_addr_equal(view.source, node->address)) {
            ygg_netif_result send_result =
                ygg_netif_send(node->tun_netif, packet, packet_length);
            if (send_result != YGG_NETIF_OK &&
                send_result != YGG_NETIF_QUEUED &&
                node->tun_diag_send < 64u) {
                node->tun_diag_send++;
                fprintf(stderr, "tun: netif_send rejected (%d)\n",
                        (int)send_result);
                (void)fflush(stderr);
            }
        } else if (tun_address_in_subnet(view.source, node->subnet)) {
            uint8_t peer_key[32];
            int route_result = ygg_node_route(node, view.destination, peer_key);
            if (route_result == 1)
                (void)ygg_node_send_packet(node, packet, packet_length,
                                           peer_key);
        }
    }
    (void)ygg_netif_flush_pending(node->tun_netif, iw_now_ms());
    return handled;
}

int ygg_node_read_packet(ygg_node *node, uint8_t *packet, size_t capacity,
                         uint8_t from_key_out[32], uint64_t timeout_ms)
{
    uint64_t wait = timeout_ms;
    if (node == NULL || node->rx_queue == NULL || packet == NULL ||
        from_key_out == NULL)
        return -2;
    if (node->sessions == NULL && node->packetconn == NULL)
        return -1;
    for (;;) {
        iw_msg *m = (wait == 0 && iw_queue_len(node->rx_queue) == 0) ?
                    iw_queue_try_pop(node->rx_queue) :
                    iw_queue_pop_timeout(node->rx_queue, wait);
        if (m == NULL) {
            if (node->stopping || iw_queue_is_closed(node->rx_queue))
                return -1;
            return 0; /* timeout */
        }
        if (m->data != NULL && m->len >= 1) {
            uint8_t *frame = (uint8_t *)m->data;
            if (frame[0] == NODE_SESSION_PACKET_IPV6 &&
                m->len >= 33u) {
                size_t payload = m->len - 33u;
                if (payload > capacity)
                    payload = capacity;
                memcpy(packet, frame + 1u, payload);
                memcpy(from_key_out, frame + m->len - 32u, 32);
                iw_msg_free(m);
                return (int)payload;
            }
        }
        iw_msg_free(m);
        wait = 0; /* skip non-IPv6 frames without blocking again */
    }
}

/* ---- admin/state access (Admin API) ---- */

struct iw_packetconn *ygg_node_packetconn(ygg_node *node)
{
    return node != NULL ? node->packetconn : NULL;
}

struct iw_sessionconn *ygg_node_sessions(ygg_node *node)
{
    return node != NULL ? node->sessions : NULL;
}

int ygg_node_accept_conn(ygg_node *node, struct iw_conn *connection,
                         uint8_t priority, const uint8_t *password,
                         size_t password_length)
{
    peer_endpoint endpoint;
    if (node == NULL || connection == NULL || node->stopping) {
        if (connection != NULL)
            close_connection(connection);
        return 0;
    }
    memset(&endpoint, 0, sizeof endpoint);
    endpoint.priority = priority;
    if (password != NULL && password_length > 0) {
        if (password_length > sizeof endpoint.password)
            password_length = sizeof endpoint.password;
        memcpy(endpoint.password, password, password_length);
        endpoint.password_length = password_length;
    }
    return start_peer_connection(node, connection, &endpoint);
}

ygg_node_result ygg_node_add_peer(ygg_node *node, const char *uri,
                                  const char *sintf, ygg_node_error *error)
{
    link_record *rec;
    peer_endpoint parsed;
    int has_endpoint;
    if (node == NULL || uri == NULL) {
        set_error(error, "uri", "invalid arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    iw_mutex_lock(node->links_lock);
    for (rec = node->links; rec != NULL; rec = rec->next) {
        if (rec->configured && !rec->inbound && !rec->removed &&
            strcmp(rec->uri, uri) == 0 &&
            strcmp(rec->sintf, sintf != NULL ? sintf : "") == 0) {
            /* 0.5.16: already configured — kick the existing link for an
             * immediate retry instead of adding a duplicate, and report
             * "peer is already configured". */
            rec->kick = 1;
            iw_mutex_unlock(node->links_lock);
            set_error(error, "uri", "peer is already configured");
            return YGG_NODE_ERR_EXISTS;
        }
    }
    iw_mutex_unlock(node->links_lock);
    has_endpoint = parse_peer_uri(uri, 0, &parsed);
    if (!has_endpoint) {
        /* 0.5.16 (a4dcd44): reject invalid peering URIs — including a
         * pinned key of the wrong length — instead of accepting a dead
         * link entry. */
        set_error(error, "uri",
                  "invalid peering URI (bad host/port or pinned public key)");
        return YGG_NODE_ERR_ARGUMENT;
    }
    rec = link_add(node, uri, sintf, 0, 1);
    if (rec == NULL) {
        set_error(error, "uri", "out of memory for peer link");
        return YGG_NODE_ERR_NOMEM;
    }
    rec->endpoint = parsed;
    rec->has_endpoint = 1;
    if (node->packetconn != NULL &&
        !iw_packetconn_is_closed(node->packetconn)) {
        if (!start_worker(node, dial_record_worker, rec, WORKER_DIAL)) {
            set_error(error, "uri", "could not start peer dialer");
            return YGG_NODE_ERR_RUNTIME;
        }
    }
    return YGG_NODE_OK;
}

ygg_node_result ygg_node_remove_peer(ygg_node *node, const char *uri,
                                     const char *sintf, ygg_node_error *error)
{
    link_record *rec;
    const char *want_sintf = sintf != NULL ? sintf : "";
    if (node == NULL || uri == NULL) {
        set_error(error, "uri", "invalid arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    iw_mutex_lock(node->links_lock);
    for (rec = node->links; rec != NULL; rec = rec->next) {
        if (rec->configured && !rec->inbound && !rec->removed &&
            strcmp(rec->uri, uri) == 0 &&
            strcmp(rec->sintf, want_sintf) == 0)
            break;
    }
    if (rec == NULL) {
        iw_mutex_unlock(node->links_lock);
        set_error(error, "uri", "peer is not configured");
        return YGG_NODE_ERR_ARGUMENT;
    }
    rec->want = 0;
    rec->removed = 1;
    if (rec->conn != NULL)
        rec->conn->ops->close(rec->conn);
    iw_mutex_unlock(node->links_lock);
    /* The record stays allocated until node stop so the dial worker can
     * wind down safely; getPeers no longer reports it. */
    return YGG_NODE_OK;
}

void ygg_node_enum_links(ygg_node *node,
                         void (*fn)(void *ctx, const ygg_link_info *info),
                         void *ctx)
{
    link_record *rec;
    if (node == NULL || fn == NULL)
        return;
    iw_mutex_lock(node->links_lock);
    for (rec = node->links; rec != NULL; rec = rec->next) {
        ygg_link_info info;
        if (rec->removed)
            continue;
        memset(&info, 0, sizeof info);
        snprintf(info.uri, sizeof info.uri, "%s", rec->uri);
        snprintf(info.interface_name, sizeof info.interface_name, "%s",
                 rec->sintf);
        info.inbound = rec->inbound;
        info.up = rec->up;
        info.up_since_ms = rec->up_since_ms;
        info.conn = rec->conn;
        snprintf(info.last_error, sizeof info.last_error, "%s",
                 rec->last_error);
        info.last_error_ms = rec->last_error_ms;
        fn(ctx, &info);
    }
    iw_mutex_unlock(node->links_lock);
}

/* 0.5.16 (SetPeersCallback): install the callback and report the current
 * connected-peers count immediately (Go _notifyPeers on set). */
void ygg_node_set_peers_callback(ygg_node *node,
                                 ygg_node_peers_callback_fn fn, void *context)
{
    int count;
    if (node == NULL)
        return;
    iw_mutex_lock(node->links_lock);
    node->peers_callback = fn;
    node->peers_callback_context = context;
    count = node->connected_peers;
    iw_mutex_unlock(node->links_lock);
    if (fn != NULL)
        fn(context, count);
}

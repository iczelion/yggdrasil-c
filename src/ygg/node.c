/* yggdrasil-c: embeddable Yggdrasil node core extracted from the CLI runtime.
 * Owns the TCP/IPv4 link transport, Ironwood PacketConn, encrypted session
 * layer, exact-host route table, and partial-key lookups. */
#include "yggdrasil/node.h"
#include "yggdrasil/netif.h"
#include "yggdrasil/tuntap.h"
#include "yggdrasil/wintun.h"
#include "yggdrasil/icmp6.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/keystore.h"
#include "yggdrasil/peer_handshake.h"
#include "yggdrasil/tls13.h"
#include "yggdrasil/linkproto.h"
#include "yggdrasil/quic.h"
#include "yggdrasil/udp_link.h"
#include "yggdrasil/json.h"
#include "yggdrasil/goquote.h"
#include "yggdrasil/session_crypto.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_debug.h"
#include "ironwood/iw_packetconn.h"
#include "ironwood/iw_platform.h"
#include "ironwood/iw_session.h"

#include <signal.h>
#include <stdarg.h>
#include <errno.h>
#include <ctype.h>
#ifndef _WIN32
#include <arpa/inet.h>
#endif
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

#define NODE_MAX_WORKERS 1024u
#define NODE_MAX_ENDPOINTS 1024u
#define NODE_SESSION_PACKET_IPV6 1u
#define NODE_MAX_PEER_PINS 64u
#define NODE_DEFAULT_MAX_BACKOFF_MS 4096000u
#define NODE_MIN_MAX_BACKOFF_MS 5000u
/* 65535 max IPv6 payload + 40 header + 1 session type byte:
 * Go's tunnel buffers are peerMaxMessageSize (131070) and carry
 * full-size 65555-byte packets (YS-09) */
#define NODE_PACKET_CAPACITY (65535u + 40u + 1u)

typedef struct peer_endpoint {
    ygg_link_scheme scheme;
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
    char sni[512];
    /* unix:// */
    char unix_path[128];
    /* socks:// [user:pass@]proxy:port/target:port */
    char proxy_user[64];
    char proxy_pass[64];
    char target_host[256];
    uint16_t target_port;
    /* ws:// request target and Host header */
    char ws_path[320];          /* "path[?query]", "/" default */
    char ws_host[256];
    char ws_origins[16][256];   /* ?origin= listener patterns */
    size_t ws_origin_count;
    /* Go links.listen(local=true) via ListenLocal (multicast only):
     * inbound handshakes skip the AllowedPublicKeys check (F-05). */
    int is_local;
} peer_endpoint;

typedef struct node_listener {
    ygg_node *owner;
    peer_endpoint endpoint;
    iw_tcp_listener *socket;   /* TCP/TLS listen socket (kind 0) */
    int kind;                  /* 0 = tcp/tls, 1 = ws, 2 = unix, 3 = quic,
                                  4 = kcp (C extension) */
    ygg_ws_listener *ws;       /* kind 1 */
    ygg_unix_listener *unix_l; /* kind 2 */
    char unix_path[128];
    ygg_quic_listener *quic;   /* kind 3 */
    ygg_udp_endpoint *kcp;     /* kind 4 */
    char *uri;                 /* raw configured URI (owned) */
    char link_err[160];        /* kind -2: Go link-layer rejection text */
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

typedef struct link_record link_record;

typedef struct peer_worker_context {
    ygg_node *owner;
    iw_conn *connection;
    iw_conn *raw;
    peer_endpoint endpoint;
    link_record *rec;           /* pre-registered inbound link record */
} peer_worker_context;

typedef struct dial_worker_context {
    ygg_node *owner;
    peer_endpoint endpoint;
} dial_worker_context;

/* Session-protocol packet framing (yggdrasil-go in-band session protocol). */
#define NODE_SESSION_PACKET_PROTO 2u
#define NODE_PROTO_NODEINFO_REQUEST 1u
#define NODE_PROTO_NODEINFO_RESPONSE 2u
#define NODE_PROTO_DEBUG 255u
#define NODE_DEBUG_GETSELF_REQUEST 1u
#define NODE_DEBUG_GETSELF_RESPONSE 2u
#define NODE_DEBUG_GETPEERS_REQUEST 3u
#define NODE_DEBUG_GETPEERS_RESPONSE 4u
#define NODE_DEBUG_GETTREE_REQUEST 5u
#define NODE_DEBUG_GETTREE_RESPONSE 6u

typedef struct link_record {
    struct link_record *next;
    ygg_node *owner;
    char uri[256];
    char sintf[64];
    peer_endpoint endpoint;
    int has_endpoint;
    int inbound;
    int configured;   /* outbound persistent link: lives until remove */
    int ephemeral;    /* multicast-discovered (Go linkTypeEphemeral):
                       * entry deleted after first failure/disconnect */
    int want;         /* dial worker keeps trying while set */
    int removed;      /* unlinked from getPeers; freed at node stop */
    /* 0.5.16: manual retry request (addPeer kick) and self-connect state. */
    volatile int kick;
    volatile int self_connected;
    /* guarded by owner->links_lock */
    iw_conn *conn;
    uint64_t up_since_ms;
    uint64_t up_since_ns;
    int up;
    char last_error[512];
    uint64_t last_error_ms;
    /* Go handler log identity (Connected/Disconnected lines). */
    char peer_addr[48];    /* peer IPv6 address text (AddrForKey) */
    char remote_name[96];  /* conn.RemoteAddr() */
    char local_name[96];   /* conn.LocalAddr() */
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

/* Remote debug request waiter (debug_remoteGetSelf/Peers/Tree). */
typedef struct dbg_waiter {
    struct dbg_waiter *next;
    iw_pubkey key;
    uint8_t dtype;             /* expected response dType 2/4/6 */
    uint8_t *buf;
    size_t cap;
    size_t len;
    int got;
    iw_queue *signal;
} dbg_waiter;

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
    uint32_t core_mtu;
    volatile sig_atomic_t stopping;
    int stop_logged;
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
    /* remote debug requests */
    dbg_waiter *dbg_waiters;
    /* TUN interface: wintun (Windows 7+, raw layer 3) or TAP-Windows
     * (fallback, Ethernet frames) */
    ygg_tuntap *tun;
    ygg_wintun *tun_wintun;
    ygg_netif *tun_netif;
    uint8_t tun_mac[6];
    uint8_t tun_peer_mac[6];
    char tun_name[64];
    uint16_t tun_mtu;
    int tun_configured;
    int tun_local_delivery; /* 1 = TCP/UDP to own address goes to the OS */
    int tun_disabled;       /* 1 = never bring up TUN/TAP (yggstack) */
    int tun_deferred;       /* 1 = TUN started via ygg_node_start_tun */
    ygg_node_log_fn log_fn;
    void *log_context;
    /* LogLookups records (Go admin/options.go): last lookup per key. */
    ygg_lookup_info *lookups;
    size_t lookups_count;
    size_t lookups_cap;
    iw_mutex *lookups_lock;
};

static void set_error(ygg_node_error *error, const char *field,
                      const char *message)
{
    if (error == NULL)
        return;
    snprintf(error->field, sizeof error->field, "%s", field);
    snprintf(error->message, sizeof error->message, "%s", message);
}

/* ---- Go-flavoured startup logging helpers ---- */

static void node_log(ygg_node *node, int level, int deferred,
                     const char *fmt, ...)
{
    char buf[640];
    char *dyn = NULL;
    va_list ap;
    int need;
    if (node == NULL || node->log_fn == NULL)
        return;
    va_start(ap, fmt);
    need = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (need >= (int)sizeof buf) {
        dyn = (char *)malloc((size_t)need + 1u);
        if (dyn != NULL) {
            va_start(ap, fmt);
            vsnprintf(dyn, (size_t)need + 1u, fmt, ap);
            va_end(ap);
        }
    }
    node->log_fn(node->log_context, level, deferred,
                 dyn != NULL ? dyn : buf);
    free(dyn);
}

/* Go ironwood types.Error names (stringer output). */
static const char *node_iw_error_name(int err)
{
    switch (err) {
    case IW_ERR_UNDEFINED: return "ErrUndefined";
    case IW_ERR_ENCODE: return "ErrEncode";
    case IW_ERR_DECODE: return "ErrDecode";
    case IW_ERR_CLOSED: return "ErrClosed";
    case IW_ERR_TIMEOUT: return "ErrTimeout";
    case IW_ERR_BAD_MESSAGE: return "ErrBadMessage";
    case IW_ERR_EMPTY_MESSAGE: return "ErrEmptyMessage";
    case IW_ERR_OVERSIZED_MESSAGE: return "ErrOversizedMessage";
    case IW_ERR_UNRECOGNIZED_MESSAGE: return "ErrUnrecognizedMessage";
    case IW_ERR_PEER_NOT_FOUND: return "ErrPeerNotFound";
    case IW_ERR_BAD_ADDRESS: return "ErrBadAddress";
    case IW_ERR_BAD_KEY: return "ErrBadKey";
    default: return "ErrUndefined";
    }
}

static void link_format_hostport(const peer_endpoint *endpoint, char *out,
                                 size_t cap);

/* Go netip.AddrPort.String() for a numeric address. */
static void node_format_sockaddr(char *buf, size_t cap, int is_v6,
                                 const uint8_t addr[16], uint32_t scope,
                                 uint16_t port)
{
    if (!is_v6) {
        snprintf(buf, cap, "%u.%u.%u.%u:%u", addr[0], addr[1], addr[2],
                 addr[3], (unsigned)port);
        return;
    }
    {
        /* Go IP.String() unmaps ::ffff:a.b.c.d */
        static const uint8_t mapped_prefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF
        };
        struct sockaddr_in6 sa;
        char host[80];
        if (memcmp(addr, mapped_prefix,
                   sizeof mapped_prefix) == 0) {
            snprintf(buf, cap, "%u.%u.%u.%u:%u", addr[12],
                     addr[13], addr[14], addr[15],
                     (unsigned)port);
            return;
        }
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_scope_id = scope;
        memcpy(&sa.sin6_addr, addr, 16);
        if (getnameinfo((struct sockaddr *)&sa, (socklen_t)sizeof sa, host,
                        (socklen_t)sizeof host, NULL, 0,
                        NI_NUMERICHOST) != 0)
            snprintf(host, sizeof host, "?");
        if (scope != 0 && strchr(host, '%') == NULL)
            /* getnameinfo may already render the zone (%4); Go prints
             * it exactly once. */
            snprintf(buf, cap, "[%s%%%u]:%u", host, (unsigned)scope,
                     (unsigned)port);
        else
            snprintf(buf, cap, "[%s]:%u", host, (unsigned)port);
    }
}

/* Go conn.RemoteAddr()/LocalAddr() string ("" when unavailable). */
static void node_conn_name(iw_conn *conn,
                           const peer_endpoint *endpoint, int local,
                           char *buf, size_t cap)
{
    int is_v6 = 0;
    uint8_t addr[16];
    uint32_t scope = 0;
    uint16_t port = 0;
    int ok = -1;
    if (buf == NULL || cap == 0)
        return;
    buf[0] = '\0';
    if (conn == NULL || endpoint == NULL)
        return;
    if (endpoint->scheme == YGG_LINK_WS ||
        endpoint->scheme == YGG_LINK_WSS)
        ok = local ? ygg_ws_conn_local_addr6(conn, &is_v6, addr, &scope, &port)
                   : ygg_ws_conn_peer_addr6(conn, &is_v6, addr, &scope, &port);
    else if (endpoint->scheme == YGG_LINK_QUIC)
        ok = local ? ygg_quic_conn_local_addr6(conn, &is_v6, addr, &scope,
                                               &port)
                   : ygg_quic_conn_peer_addr6(conn, &is_v6, addr, &scope,
                                              &port);
    else if (endpoint->scheme == YGG_LINK_KCP)
        ok = local ? ygg_udp_conn_local_addr6(conn, &is_v6, addr, &scope,
                                              &port)
                   : ygg_udp_conn_peer_addr6(conn, &is_v6, addr, &scope,
                                             &port);
    else if (endpoint->scheme == YGG_LINK_TLS || endpoint->use_tls)
        ok = local ? ygg_tls_conn_local_addr6(conn, &is_v6, addr, &scope,
                                              &port)
                   : ygg_tls_conn_peer_addr6(conn, &is_v6, addr, &scope,
                                             &port);
    else if (endpoint->scheme == YGG_LINK_UNIX)
        snprintf(buf, cap, "unix");
    else
        ok = local ? iw_tcp_conn_local_addr6(conn, &is_v6, addr, &scope,
                                             &port)
                   : iw_tcp_conn_peer_addr6(conn, &is_v6, addr, &scope,
                                            &port);
    if (ok != 0) {
        /* Fallback chain: the endpoint scheme does not always describe
         * the wrapped connection (e.g. multicast TLS accepts). Every
         * helper is ops-checked, so trying the others is safe. */
        if (local)
            ok = ygg_tls_conn_local_addr6(conn, &is_v6, addr, &scope, &port);
        else
            ok = ygg_tls_conn_peer_addr6(conn, &is_v6, addr, &scope, &port);
    }
    if (ok != 0) {
        if (local)
            ok = ygg_ws_conn_local_addr6(conn, &is_v6, addr, &scope, &port);
        else
            ok = ygg_ws_conn_peer_addr6(conn, &is_v6, addr, &scope, &port);
    }
    if (ok != 0) {
        if (local)
            ok = ygg_quic_conn_local_addr6(conn, &is_v6, addr, &scope, &port);
        else
            ok = ygg_quic_conn_peer_addr6(conn, &is_v6, addr, &scope, &port);
    }
    if (ok != 0) {
        if (local)
            ok = ygg_udp_conn_local_addr6(conn, &is_v6, addr, &scope, &port);
        else
            ok = ygg_udp_conn_peer_addr6(conn, &is_v6, addr, &scope, &port);
    }
    if (ok != 0) {
        if (local)
            ok = iw_tcp_conn_local_addr6(conn, &is_v6, addr, &scope, &port);
        else
            ok = iw_tcp_conn_peer_addr6(conn, &is_v6, addr, &scope, &port);
    }
    if (ok == 0)
        node_format_sockaddr(buf, cap, is_v6, addr, scope, port);
}

/* Fill the Go handler log identity (peer address, remote, local). */
static void node_fill_link_names(link_record *rec, iw_conn *conn,
                                 const peer_endpoint *endpoint,
                                 const iw_pubkey *peer_key)
{
    uint8_t addr16[16];
    struct sockaddr_in6 sa;
    char host[80];
    if (rec == NULL)
        return;
    if (peer_key != NULL) {
        ygg_addr_for_key(peer_key->b, addr16);
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        memcpy(&sa.sin6_addr, addr16, 16);
        if (getnameinfo((struct sockaddr *)&sa, (socklen_t)sizeof sa, host,
                        (socklen_t)sizeof host, NULL, 0,
                        NI_NUMERICHOST) == 0)
            snprintf(rec->peer_addr, sizeof rec->peer_addr, "%s", host);
        else
            snprintf(rec->peer_addr, sizeof rec->peer_addr, "unknown");
    }
    node_conn_name(conn, endpoint, 0, rec->remote_name,
                   sizeof rec->remote_name);
    node_conn_name(conn, endpoint, 1, rec->local_name,
                   sizeof rec->local_name);
    if (rec->remote_name[0] == '\0' && !rec->inbound && endpoint != NULL)
        link_format_hostport(endpoint, rec->remote_name,
                             sizeof rec->remote_name);
}

/* Go link handler "Connected ..." Info line. */
static void node_log_connected(link_record *rec)
{
    if (rec == NULL)
        return;
    node_log(rec->owner, YGG_NODE_LOG_INFO, 0,
             "Connected %s: %s@%s, source %s",
             rec->inbound ? "inbound" : "outbound", rec->peer_addr,
             rec->remote_name, rec->local_name);
}

/* Go handler exit "Disconnected ..." Info line; the error suffix is
 * present except for clean EOF/ErrClosed endings. */
static void node_log_disconnected(link_record *rec, int session_result)
{
    const char *dir;
    if (rec == NULL)
        return;
    dir = rec->inbound ? "inbound" : "outbound";
    if (session_result == 0 || session_result == IW_ERR_CLOSED)
        node_log(rec->owner, YGG_NODE_LOG_INFO, 0,
                 "Disconnected %s: %s@%s, source %s", dir, rec->peer_addr,
                 rec->remote_name, rec->local_name);
    else
        node_log(rec->owner, YGG_NODE_LOG_INFO, 0,
                 "Disconnected %s: %s@%s, source %s; error: %s", dir,
                 rec->peer_addr, rec->remote_name, rec->local_name,
                 node_iw_error_name(session_result));
}

void ygg_node_logf(ygg_node *node, int level, const char *fmt, ...)
{
    char buf[640];
    char *dyn = NULL;
    va_list ap;
    int need;
    if (node == NULL || fmt == NULL)
        return;
    va_start(ap, fmt);
    need = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (need >= (int)sizeof buf) {
        dyn = (char *)malloc((size_t)need + 1u);
        if (dyn != NULL) {
            va_start(ap, fmt);
            vsnprintf(dyn, (size_t)need + 1u, fmt, ap);
            va_end(ap);
            node_log(node, level, 0, "%s", dyn);
            free(dyn);
            return;
        }
    }
    node_log(node, level, 0, "%s", buf);
}

/* Go syscall errno text for the common listen() failures. */
static void go_errno_text(int e, char *buf, size_t cap)
{
    const char *s = NULL;
    switch (e) {
    case EACCES: s = "permission denied"; break;
    case EPERM: s = "operation not permitted"; break;
    case EADDRINUSE: s = "address already in use"; break;
    case EADDRNOTAVAIL: s = "cannot assign requested address"; break;
    case EINVAL: s = "invalid argument"; break;
    case ENOENT: s = "no such file or directory"; break;
    case EISDIR: s = "is a directory"; break;
    case ENOTDIR: s = "not a directory"; break;
    case ELOOP: s = "too many levels of symbolic links"; break;
    case ENAMETOOLONG: s = "file name too long"; break;
    case EMFILE: s = "too many open files"; break;
    case ENFILE: s = "too many open files in system"; break;
    case EAFNOSUPPORT: s = "address family not supported by protocol"; break;
    case EBADF: s = "bad file descriptor"; break;
    case ECONNREFUSED: s = "connection refused"; break;
    case ECONNRESET: s = "connection reset by peer"; break;
    case ECONNABORTED: s = "software caused connection abort"; break;
    case ENETUNREACH: s = "network is unreachable"; break;
    case EHOSTUNREACH: s = "no route to host"; break;
    case ETIMEDOUT: s = "connection timed out"; break;
    case EPIPE: s = "broken pipe"; break;
    case EAGAIN: s = "resource temporarily unavailable"; break;
    case ENOMEM: s = "cannot allocate memory"; break;
    case EALREADY: s = "operation already in progress"; break;
    case EINPROGRESS: s = "operation now in progress"; break;
    case ENETDOWN: s = "network is down"; break;
#ifdef EHOSTDOWN
    case EHOSTDOWN: s = "host is down"; break;
#endif
    default: break;
    }
    if (s == NULL) {
        char tmp[128];
        const char *e2 = strerror(e != 0 ? e : EINVAL);
        size_t i;
        for (i = 0; i + 1 < sizeof tmp && e2[i] != '\0'; i++)
            tmp[i] = (char)tolower((unsigned char)e2[i]);
        tmp[i] = '\0';
        snprintf(buf, cap, "%s", tmp);
        return;
    }
    snprintf(buf, cap, "%s", s);
}

static int capture_os_error(void)
{
#ifdef _WIN32
    int wsa = WSAGetLastError();
    switch (wsa) {
    case WSAEACCES: return EACCES;
    case WSAEADDRINUSE: return EADDRINUSE;
    case WSAEADDRNOTAVAIL: return EADDRNOTAVAIL;
    case WSAEINVAL: return EINVAL;
    case WSAEAFNOSUPPORT: return EAFNOSUPPORT;
    case WSAEMFILE: return EMFILE;
#ifdef WSAENFILE
    case WSAENFILE: return ENFILE;
#endif
    default: return errno;
    }
#else
    return errno;
#endif
}

/* Extract the numeric port text from a listen URI's authority. Returns
 * 1 with text_out/value_out filled when a digit-only port is present. */
static int listener_port_value(const char *uri, char *text_out,
                               size_t textcap, unsigned long *value_out)
{
    const char *p = strstr(uri, "://");
    const char *aend;
    const char *colon = NULL;
    const char *q;
    const char *at = NULL;
    if (p != NULL) {
        p += 3;
    } else {
        p = strchr(uri, ':');
        if (p == NULL)
            return 0;
        p++;
    }
    for (q = p; *q != '\0' && *q != '/' && *q != '?' && *q != '#'; q++)
        if (*q == '@')
            at = q;
    if (at != NULL)
        p = at + 1;
    aend = p;
    while (*aend != '\0' && *aend != '/' && *aend != '?' && *aend != '#')
        aend++;
    if (p < aend && *p == '[') {
        const char *cb = memchr(p, ']', (size_t)(aend - p));
        if (cb == NULL)
            return 0;
        if (cb + 1 < aend && cb[1] == ':')
            colon = cb + 1;
    } else {
        for (q = p; q < aend; q++) {
            if (*q == ':') {
                colon = q;
                break;
            }
        }
    }
    if (colon == NULL)
        return 0;
    {
        size_t plen = (size_t)(aend - (colon + 1));
        size_t i;
        unsigned long v = 0;
        if (plen == 0 || plen >= textcap)
            return 0;
        for (i = 0; i < plen; i++) {
            if (!isdigit((unsigned char)colon[1 + i]))
                return 0;
            v = v * 10ul + (unsigned long)(colon[1 + i] - '0');
            if (v > 100000000ul)
                v = 100000000ul;
        }
        memcpy(text_out, colon + 1, plen);
        text_out[plen] = '\0';
        *value_out = v;
        return 1;
    }
}

/* Go net.TCPAddr/UDPAddr String() for a listener endpoint. */
static void format_endpoint_addr(const peer_endpoint *endpoint,
                                 int for_started, char *buf, size_t cap)
{
    if (endpoint->family == 6) {
        char ip[46];
        ygg_addr_format(endpoint->ipv6_addr, ip);
        snprintf(buf, cap, "[%s]:%u", ip, (unsigned)endpoint->port);
    } else if (endpoint->family == 4) {
        snprintf(buf, cap, "%u.%u.%u.%u:%u",
                 (unsigned)(endpoint->ipv4_host_order >> 24),
                 (unsigned)(endpoint->ipv4_host_order >> 16) & 0xffu,
                 (unsigned)(endpoint->ipv4_host_order >> 8) & 0xffu,
                 (unsigned)endpoint->ipv4_host_order & 0xffu,
                 (unsigned)endpoint->port);
    } else if (for_started) {
        snprintf(buf, cap, "[::]:%u", (unsigned)endpoint->port);
    } else {
        snprintf(buf, cap, ":%u", (unsigned)endpoint->port);
    }
}

/* Go-config AllowedPublicKeys acceptance: encoding/hex rules (any even
 * length, any byte count; copy truncates / zero-pads to 32 bytes, like
 * Go's copy(pk[:], b) pattern). */
static int decode_allowed_key(const char *hex, iw_pubkey *key)
{
    uint8_t buf[32];
    size_t len = 0;
    char err[128];
    memset(buf, 0, sizeof buf);
    if (!ygg_config_hex_decode_go(hex, buf, sizeof buf, &len, err,
                                  sizeof err))
        return 0;
    memcpy(key->b, buf, sizeof buf);
    return 1;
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
    /* Go links.add pin validation is hex decode + length only; the
     * Yggdrasil address-form check (iw_pubkey_valid) is NOT applied. */
    return 1;
}

static int ascii_strcmp_public(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb)
            return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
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

static void go_addr_display(const char *host, char *out, size_t cap);
static int endpoint_connect_bound(const peer_endpoint *endpoint,
                                  const volatile sig_atomic_t *stop_flag,
                                  const char *sintf, iw_conn **out,
                                  char *err, size_t errcap);

static int endpoint_connect(const peer_endpoint *endpoint,
                            const volatile sig_atomic_t *stop_flag, iw_conn **out)
{
    return endpoint_connect_bound(endpoint, stop_flag, NULL, out, NULL, 0);
}


/* Go link_tcp getControl: bind the socket to the source interface
 * (SO_BINDTODEVICE on Linux; IP_BOUND_IF/IPV6_BOUND_IF on Darwin) so
 * traffic egresses the right interface on multi-homed hosts. Runs
 * after the interface existence/source-address checks, mirroring
 * Go's dialerFor precedence. Returns 0 ok, -1 with Go error text. */
static int endpoint_bind_to_device(int fd, const char *sintf, int family,
                                   char *err, size_t errcap)
{
#if defined(__linux__)
#if !defined(SO_BINDTODEVICE)
#define SO_BINDTODEVICE 25
#endif
    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, sintf,
                   (socklen_t)strlen(sintf) + 1) != 0) {
        char eb[128], q[300];
        go_errno_text(errno, eb, sizeof eb);
        ygg_go_quote_into(q, sizeof q, sintf);
        if (err != NULL && errcap != 0)
            snprintf(err, errcap, "bind to source interface %s: %s", q, eb);
        return -1;
    }
    return 0;
#elif defined(__APPLE__)
    {
        unsigned int ifindex = if_nametoindex(sintf);
        int level, option;
        if (ifindex == 0) {
            char q[300];
            ygg_go_quote_into(q, sizeof q, sintf);
            if (err != NULL && errcap != 0)
                snprintf(err, errcap,
                         "look up source interface %s: route ip+net: no such host", q);
            return -1;
        }
#if defined(IP_BOUND_IF) && defined(IPV6_BOUND_IF)
        if (family == 6) { level = IPPROTO_IPV6; option = IPV6_BOUND_IF; }
        else { level = IPPROTO_IP; option = IP_BOUND_IF; }
        if (setsockopt(fd, level, option, &ifindex, (socklen_t)sizeof ifindex) != 0) {
            char eb[128], q[300];
            go_errno_text(errno, eb, sizeof eb);
            ygg_go_quote_into(q, sizeof q, sintf);
            if (err != NULL && errcap != 0)
                snprintf(err, errcap, "bind to source interface %s: %s", q, eb);
            return -1;
        }
#endif
        return 0;
    }
#else
    (void)fd; (void)sintf; (void)family; (void)err; (void)errcap;
    return 0;
#endif
}


/* Format a connect() failure: Go's OpError includes the bound local
 * address when a source address was selected ("dial tcp L->R: ...");
 * the caller-side wrap recognises the full form and keeps it. */
static void endpoint_format_connect_error(char *err, size_t errcap,
                                          const char *srcdisp,
                                          const peer_endpoint *endpoint,
                                          const char *eb)
{
    if (srcdisp != NULL && srcdisp[0] != '\0') {
        char dst[80];
        link_format_hostport(endpoint, dst, sizeof dst);
        snprintf(err, errcap, "dial tcp %s->%s: connect: %s",
                 srcdisp, dst, eb);
    } else {
        snprintf(err, errcap, "connect: %s", eb);
    }
}

static int endpoint_connect_bound(const peer_endpoint *endpoint,
                                  const volatile sig_atomic_t *stop_flag,
                                  const char *sintf, iw_conn **out,
                                  char *err, size_t errcap)
{
    struct sockaddr_storage ss;
    socklen_t slen;
    uint64_t start_ms;
    int fd, rc;
    char srcdisp[320];

    srcdisp[0] = '\0';
    if (err != NULL && errcap != 0)
        err[0] = '\0';
    /* Go-style missing-port dial error (live-probed contract). */
    if (endpoint->port == 0 && endpoint->scheme != YGG_LINK_UNIX) {
        if (err != NULL)
{
            char disp[300];
            go_addr_display(endpoint->ws_host, disp, sizeof disp);
            snprintf(err, errcap, "address %s: missing port in address",
                     disp);
        }
        return -1;
    }
    memset(&ss, 0, sizeof ss);
    if (endpoint->family == 6) {
        struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&ss;
        sa6->sin6_family = AF_INET6;
        sa6->sin6_port = htons(endpoint->port);
        memcpy(&sa6->sin6_addr, endpoint->ipv6_addr, 16);
        sa6->sin6_scope_id = endpoint->scope_id;
        slen = (socklen_t)sizeof *sa6;
    } else if (endpoint->family == 4) {
        struct sockaddr_in *sa4 = (struct sockaddr_in *)&ss;
        sa4->sin_family = AF_INET;
        sa4->sin_port = htons(endpoint->port);
        sa4->sin_addr.s_addr = htonl(endpoint->ipv4_host_order);
        slen = (socklen_t)sizeof *sa4;
    } else {
        if (err != NULL)
            snprintf(err, errcap, "no such host");
        return -1;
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
    /* Go dials from the interface's source address when one was set. */
    if (sintf != NULL && sintf[0] != '\0') {
        uint8_t dst16[16];
        uint8_t src16[16];
        int src_family = 0;
        uint32_t src_scope = 0;
        int dst_ll = 0;
        if (endpoint->family == 6) {
            memcpy(dst16, endpoint->ipv6_addr, 16);
            dst_ll = IN6_IS_ADDR_LINKLOCAL((const struct in6_addr *)
                                           endpoint->ipv6_addr) ? 1 : 0;
        } else {
            uint32_t n = htonl(endpoint->ipv4_host_order);
            memset(dst16, 0, 10);
            dst16[10] = 0xff;
            dst16[11] = 0xff;
            memcpy(dst16 + 12, &n, 4);
        }
        if (ygg_sintf_source(sintf, endpoint->family == 6 ? 6 : 4, dst16,
                             dst_ll, src16, &src_family, &src_scope, err,
                             errcap) != 0) {
            /* Go dialerFor: a link-local destination with a zone still
             * dials (device-bound only, no source bind) when no suitable
             * source exists. scope_id carries the URL zone. */
            if (!dst_ll || endpoint->scope_id == 0) {
                endpoint_socket_close(fd);
                return -1;
            }
            if (endpoint_bind_to_device(fd, sintf, endpoint->family, err,
                                        errcap) != 0) {
                endpoint_socket_close(fd);
                return -1;
            }
            goto sintf_done;
        }
        if (endpoint_bind_to_device(fd, sintf, endpoint->family, err,
                                    errcap) != 0) {
            endpoint_socket_close(fd);
            return -1;
        }
        if (endpoint->family == 6) {
            struct sockaddr_in6 b6;
            memset(&b6, 0, sizeof b6);
            b6.sin6_family = AF_INET6;
            memcpy(&b6.sin6_addr, src16, 16);
            b6.sin6_scope_id = src_scope;
            if (bind(fd, (struct sockaddr *)&b6, sizeof b6) != 0) {
                endpoint_socket_close(fd);
                if (err != NULL)
                    snprintf(err, errcap, "bind to interface failed");
                return -1;
            }
        } else {
            struct sockaddr_in b4;
            memset(&b4, 0, sizeof b4);
            b4.sin_family = AF_INET;
            b4.sin_addr.s_addr = htonl(((uint32_t)src16[12] << 24) |
                                       ((uint32_t)src16[13] << 16) |
                                       ((uint32_t)src16[14] << 8) |
                                       (uint32_t)src16[15]);
            if (bind(fd, (struct sockaddr *)&b4, sizeof b4) != 0) {
                endpoint_socket_close(fd);
                if (err != NULL)
                    snprintf(err, errcap, "bind to interface failed");
                return -1;
            }
        }
        /* Go OpError text includes the bound local address. */
        if (endpoint->family == 6) {
            char ip[64];
            ygg_addr_format(src16, ip);
            if (src_scope != 0)
                snprintf(srcdisp, sizeof srcdisp, "[%s%%%s]:0", ip, sintf);
            else
                snprintf(srcdisp, sizeof srcdisp, "[%s]:0", ip);
        } else {
            snprintf(srcdisp, sizeof srcdisp, "%u.%u.%u.%u:0",
                     src16[12], src16[13], src16[14], src16[15]);
        }
    }
sintf_done:
    if (endpoint_socket_nonblock(fd, 1) != 0) {
        endpoint_socket_close(fd);
        return -1;
    }
    start_ms = iw_now_ms();
    rc = connect(fd, (struct sockaddr *)&ss, slen);
    if (rc != 0) {
#ifdef _WIN32
        int wserr = WSAGetLastError();
        if (wserr != WSAEWOULDBLOCK && wserr != WSAEINPROGRESS) {
            if (err != NULL && err[0] == '\0') {
                char eb[128];
                go_errno_text(wserr, eb, sizeof eb);
                endpoint_format_connect_error(err, errcap, srcdisp,
                                              endpoint, eb);
            }
            endpoint_socket_close(fd);
            return -1;
        }
#else
        if (errno != EINPROGRESS) {
            if (err != NULL && err[0] == '\0') {
                char eb[128];
                go_errno_text(errno, eb, sizeof eb);
                endpoint_format_connect_error(err, errcap, srcdisp,
                                              endpoint, eb);
            }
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
                    if (err != NULL && err[0] == '\0') {
                        char eb[128];
                        go_errno_text(so_error, eb, sizeof eb);
                        endpoint_format_connect_error(err, errcap, srcdisp,
                                                      endpoint, eb);
                    }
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

static int uri_parse_ipv4(const char *s, uint8_t out[4]);

static void go_addr_display(const char *host, char *out, size_t cap)
{
    /* Go net.SplitHostPort error embeds the raw address, brackets
     * included for IPv6 literals. */
    if (host != NULL && strchr(host, ':') != NULL &&
        host[0] != '[')
        snprintf(out, cap, "[%s]", host);
    else
        snprintf(out, cap, "%s", host != NULL ? host : "");
}
static int parse_host_port(const char *text, int allow_zero,
                           peer_endpoint *endpoint_out, int resolve_names)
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
        {
            /* Go peer URIs carry the zone separator percent-encoded
             * (%25zone); fold it back to a bare % so the zone scan
             * below (and resolve_scope) sees the real zone. */
            char *src = numeric, *dst = numeric;
            while (*src != '\0') {
                if (src[0] == '%' && src[1] == '2' && src[2] == '5') {
                    *dst++ = '%';
                    src += 3;
                } else {
                    *dst++ = *src++;
                }
            }
            *dst = '\0';
            host_length = strlen(numeric);
        }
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
    if (resolve_names) {
        if (!resolve_ipv4(host, &endpoint_out->ipv4_host_order))
            return 0;
    } else {
        /* Parse-time: never block on DNS. Go url.Parse/links.add do
         * not resolve hostnames; resolution happens in the dial
         * worker. Numeric IPv4 literals are exact here; names stay
         * family==0 and are resolved at dial time. */
        uint8_t a4[4];
        if (uri_parse_ipv4(host, a4)) {
            endpoint_out->ipv4_host_order = ((uint32_t)a4[0] << 24) |
                ((uint32_t)a4[1] << 16) | ((uint32_t)a4[2] << 8) | a4[3];
        } else {
            endpoint_out->family = 0;
            return 1; /* name: defer resolution to dial time */
        }
    }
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
    /* Go time.ParseDuration grammar: optional sign, then one or more
     * (decimal number + unit) groups; units ns/us/µs/μs/ms/s/m/h.
     * Overflow beyond int64 ns is an error in Go; durations above
     * the uint32 ms range saturate here instead of failing (Go
     * stores the full Duration; the >=5s rule is identical). */
    const char *p = text;
    long double total_ms = 0.0L;
    int neg = 0;
    if (text == NULL || *text == '\0' || milliseconds_out == NULL)
        return 0;
    if (*p == '-' || *p == '+') { neg = (*p == '-'); p++; }
    if (*p == '\0')
        return 0;
    while (*p != '\0') {
        long double amount = 0.0L;
        long double scale;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            amount = amount * 10.0L + (long double)(*p - '0');
            p++;
            digits++;
        }
        if (*p == '.') {
            long double frac = 0.0L, fscale = 0.1L;
            p++;
            while (*p >= '0' && *p <= '9') {
                frac += (long double)(*p - '0') * fscale;
                fscale *= 0.1L;
                p++;
                digits++;
            }
            amount += frac;
        }
        if (digits == 0)
            return 0;
        if (p[0] == 'n' && p[1] == 's') { scale = 0.000001L; p += 2; }
        else if (p[0] == 'u' && p[1] == 's') { scale = 0.001L; p += 2; }
        else if ((uint8_t)p[0] == 0xC2u && (uint8_t)p[1] == 0xB5u && p[2] == 's') { scale = 0.001L; p += 3; }
        else if ((uint8_t)p[0] == 0xCEu && (uint8_t)p[1] == 0xBCu && p[2] == 's') { scale = 0.001L; p += 3; }
        else if (p[0] == 'm' && p[1] == 's') { scale = 1.0L; p += 2; }
        else if (p[0] == 's') { scale = 1000.0L; p++; }
        else if (p[0] == 'm') { scale = 60000.0L; p++; }
        else if (p[0] == 'h') { scale = 3600000.0L; p++; }
        else return 0;
        total_ms += amount * scale;
        if (total_ms > 9223372036854775807.0L / 1000000.0L)
            return 0; /* Go: time: invalid duration (overflow) */
    }
    if (neg)
        total_ms = -total_ms;
    if (total_ms < (long double)NODE_MIN_MAX_BACKOFF_MS)
        return 0;
    if (total_ms > (long double)UINT32_MAX)
        total_ms = (long double)UINT32_MAX;
    *milliseconds_out = (uint32_t)total_ms;
    return 1;
}

/* ---- peering URI parsing (Go url.Parse + links.add contract) ----
 *
 * Supports tcp://, tls://, unix://, socks://, sockstls://, ws://, wss://
 * and quic:// (the latter accepted but not dialable — documented
 * deviation). Query options key/priority/password/maxbackoff/sni/origin
 * and the C-runtime #<hex-key> pin extension are parsed exactly like
 * yggdrasil-go 0.5.16 links.add; error strings match Go.
 *
 * URI_ERR_PARSE: err_out carries a Go net/url error text ("parse ...").
 * URI_ERR_LINK:  err_out carries a Go linkError text ("link schema unknown",
 *                "pinned public key is invalid", ...). */
typedef enum uri_parse_result {
    URI_OK = 0,
    URI_ERR_PARSE,
    URI_ERR_LINK
} uri_parse_result;

static int uri_is_hex_digit(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/* Reproduce Go net/url getScheme: [a-zA-Z][a-zA-Z0-9+.-]* followed by ':'.
 * Returns the scheme length (0 when absent) and the scheme characters. */
static size_t uri_get_scheme(const char *text, char *scheme_out,
                             size_t scheme_cap)
{
    size_t i = 0;
    if (text == NULL || !isalpha((unsigned char)text[0]))
        return 0;
    while (text[i] != '\0' && text[i] != ':') {
        char c = text[i];
        if (i + 1 >= scheme_cap)
            return 0;
        if (!(isalnum((unsigned char)c) || c == '+' || c == '-' || c == '.'))
            return 0;
        scheme_out[i] = (char)tolower((unsigned char)c);
        i++;
    }
    if (text[i] != ':' || i == 0)
        return 0;
    scheme_out[i] = '\0';
    return i + 1; /* includes the ':' */
}

/* Reproduce Go net/url parseHost validation: find the offending character
 * and produce `invalid character "x" in host name`. */
static int uri_host_char_invalid(char c)
{
    unsigned char u = (unsigned char)c;
    if (u < 0x21 || u == 0x7F)
        return 1; /* space, control characters */
    if (c == '"' || c == '<' || c == '>' || c == '\\' || c == '^' ||
        c == '`' || c == '{' || c == '|' || c == '}')
        return 1;
    return 0;
}

static uri_parse_result uri_parse_hostport(const char *text, size_t len,
                                           int allow_empty_port,
                                           char *host_out, size_t hostcap,
                                           int *has_port, uint16_t *port_out,
                                           char *err, size_t errcap)
{
    /* text[0..len) is [userinfo@]host[:port] with bracketed IPv6. */
    const char *start = text;
    const char *end = text + len;
    const char *at = NULL;
    const char *p;
    const char *hoststart, *hostend;
    const char *colon = NULL;
    char hostbuf[320];
    size_t hostlen;

    /* userinfo: everything before the LAST '@' */
    for (p = start; p < end; p++)
        if (*p == '@')
            at = p;
    if (at != NULL)
        start = at + 1;

    if (start < end && *start == '[') {
        const char *close_bracket = NULL;
        for (p = start + 1; p < end; p++) {
            if (*p == ']') {
                close_bracket = p;
                break;
            }
        }
        if (close_bracket == NULL) {
            snprintf(err, errcap, "missing ']' in host");
            return URI_ERR_PARSE;
        }
        hoststart = start + 1;
        hostend = close_bracket;
        if (close_bracket + 1 < end && close_bracket[1] == ':')
            colon = close_bracket + 1;
        else if (close_bracket + 1 != end) {
            snprintf(err, errcap, "invalid port \"%.*s\" after host",
                     (int)(end - (close_bracket + 1)), close_bracket + 1);
            return URI_ERR_PARSE;
        }
    } else {
        /* Go url.parseAuthority splits at the FIRST colon. */
        hoststart = start;
        hostend = end;
        for (p = start; p < end; p++) {
            if (*p == ':') {
                colon = p;
                break;
            }
        }
        if (colon != NULL)
            hostend = colon;
    }
    hostlen = (size_t)(hostend - hoststart);
    if (hostlen >= sizeof hostbuf) {
        snprintf(err, errcap, "host name too long");
        return URI_ERR_PARSE;
    }
    memcpy(hostbuf, hoststart, hostlen);
    hostbuf[hostlen] = '\0';
    for (p = hostbuf; *p != '\0'; p++) {
        if (uri_host_char_invalid(*p)) {
            /* Go: fmt.Errorf("invalid character %q in host name", c) —
             * printable characters appear literally (space included),
             * control/non-ASCII ones as \xNN. */
            char quoted[8];
            unsigned char u = (unsigned char)*p;
            if (u < 0x20 || u >= 0x7F)
                snprintf(quoted, sizeof quoted, "\\x%02x", (unsigned)u);
            else
                snprintf(quoted, sizeof quoted, "%c", *p);
            snprintf(err, errcap, "invalid character \"%s\" in host name",
                     quoted);
            return URI_ERR_PARSE;
        }
    }
    if (colon != NULL) {
        char portbuf[16];
        size_t plen = (size_t)(end - colon - 1);
        if (plen == 0 || plen >= sizeof portbuf) {
            snprintf(err, errcap, "invalid port \"%.*s\" after host",
                     (int)(end - colon), colon);
            return URI_ERR_PARSE;
        }
        memcpy(portbuf, colon + 1, plen);
        portbuf[plen] = '\0';
        for (p = portbuf; *p != '\0'; p++) {
            if (!isdigit((unsigned char)*p)) {
                /* Go quotes the colon-port including the colon itself. */
                snprintf(err, errcap, "invalid port \"%.*s\" after host",
                         (int)(end - colon), colon);
                return URI_ERR_PARSE;
            }
        }
        {
            unsigned long v = strtoul(portbuf, NULL, 10);
            if (v > 65535u) {
                /* Go url.Parse accepts any digits in the port text. */
                *port_out = (uint16_t)(v & 0xFFFFu);
            } else {
                *port_out = (uint16_t)v;
            }
        }
        *has_port = 1;
    } else {
        *has_port = 0;
        if (!allow_empty_port) {
            /* Go links.add accepts this; the dial fails later with
             * "address HOST: missing port in address". */
        }
    }
    if (host_out != NULL) {
        if (hostlen >= hostcap) {
            snprintf(err, errcap, "host name too long");
            return URI_ERR_PARSE;
        }
        memcpy(host_out, hostbuf, hostlen + 1);
    }
    return URI_OK;
}

static int uri_decode_component(const char *input, size_t input_length,
                                char *output, size_t output_capacity);

/* 1 if any '%' is not followed by two hex digits. Go's url.Query()
 * silently drops such pairs; used to tell a bad-escape decode failure
 * apart from a buffer-length decode failure in the query parser. */
static int uri_component_has_bad_escape(const char *input, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) {
        if (input[i] == '%') {
            if (i + 2 >= length ||
                !uri_is_hex_digit(input[i + 1]) ||
                !uri_is_hex_digit(input[i + 2]))
                return 1;
            i += 2;
        }
    }
    return 0;
}

/* Like uri_decode_component but stops successfully once the output
 * buffer fills; used for over-long ?sni= values where Go keeps the
 * whole string and we can only keep a prefix. */
static int uri_decode_component_trunc(const char *input, size_t length,
                                      char *output, size_t output_capacity)
{
    size_t in = 0, out = 0;
    if (input == NULL || output == NULL || output_capacity == 0)
        return 0;
    while (in < length) {
        unsigned char value = (unsigned char)input[in++];
        if (value == '+') {
            value = ' ';
        } else if (value == '%') {
            int hi, lo;
            if (in + 1 >= length)
                return 0;
            hi = hex_nibble(input[in]);
            lo = hex_nibble(input[in + 1]);
            if (hi < 0 || lo < 0)
                return 0;
            value = (unsigned char)((hi << 4) | lo);
            in += 2;
        }
        if (value == 0)
            return 0;
        if (out + 1 >= output_capacity)
            break; /* output full: keep the decoded prefix */
        output[out++] = (char)value;
    }
    output[out] = '\0';
    return 1;
}

/* Validate percent-escapes like Go url.Parse: everywhere
 * except the query component (between the first '?' and
 * the '#' fragment delimiter), which url.Parse leaves
 * unvalidated (url.Query() later drops bad pairs). */
static uri_parse_result uri_check_escapes(const char *text, char *err,
                                          size_t errcap)
{
    const char *p;
    int in_brackets = 0;
    int after_bracket = 0;
    int in_query = 0, in_fragment = 0;
    for (p = text; *p != '\0'; p++) {
        if (*p == '#' && !in_fragment) {
            in_fragment = 1;
            in_query = 0;
        } else if (*p == '?' && !in_fragment && !in_query) {
            in_query = 1;
        }
        if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7F) {
            snprintf(err, errcap,
                     "net/url: invalid control character in URL");
            return URI_ERR_PARSE;
        }
        if (*p == '[' && !after_bracket)
            in_brackets = 1;
        else if (*p == ']') {
            if (in_brackets)
                after_bracket = 1;
            in_brackets = 0;
        } else if (*p == '/' || *p == '?' || *p == '#')
            after_bracket = 0;
        if (*p == '%' && !in_query && !after_bracket) {
            if (!(uri_is_hex_digit(p[1]) && uri_is_hex_digit(p[2]))) {
                if (in_brackets) {
                    /* Bare %zone inside a bracketed host (pre-fix
                     * multicast URIs, non-Go stacks): accept
                     * "%<zone>]" as a literal zone separator. */
                    const char *z = p + 1;
                    const char *q = z;
                    while (*q != '\0' && *q != ']') {
                        unsigned char c = (unsigned char)*q;
                        if (!((c >= '0' && c <= '9') ||
                              (c >= 'A' && c <= 'Z') ||
                              (c >= 'a' && c <= 'z') ||
                              c == '_' || c == '.' || c == '-'))
                            break;
                        q++;
                    }
                    if (q > z && *q == ']') {
                        p = q - 1;
                        continue;
                    }
                }
                char esc[4];
                esc[0] = '%';
                esc[1] = p[1] != '\0' ? p[1] : '\0';
                esc[2] = p[2] != '\0' ? p[2] : '\0';
                esc[3] = '\0';
                snprintf(err, errcap, "invalid URL escape \"%s\"", esc);
                return URI_ERR_PARSE;
            }
            p += 2;
        }
    }
    return URI_OK;
}

/* XP-safe dotted-quad parser (inet_pton is absent from the XP headers). */
static int uri_parse_ipv4(const char *s, uint8_t out[4])
{
    int part;
    unsigned long v;
    const char *p = s;
    char *end;
    if (s == NULL || *s == '\0')
        return 0;
    for (part = 0; part < 4; part++) {
        if (*p < '0' || *p > '9')
            return 0;
        v = strtoul(p, &end, 10);
        if (v > 255 || end == p)
            return 0;
        if (end - p > 1 && *p == '0')
            return 0; /* no leading zeros, like inet_pton */
        out[part] = (uint8_t)v;
        p = end;
        if (part < 3) {
            if (*p != '.')
                return 0;
            p++;
        }
    }
    return *p == '\0';
}

static int uri_str_is_ip_literal(const char *host)
{
    uint8_t a4[4];
    uint8_t a6[16];
    if (host == NULL || *host == '\0')
        return 0;
    if (strchr(host, ':') != NULL) {
        char buf[128];
        const char *pct;
        snprintf(buf, sizeof buf, "%s", host);
        pct = strchr(buf, '%');
        if (pct != NULL)
            buf[pct - buf] = '\0';
        return ygg_addr_parse(buf, a6);
    }
    return uri_parse_ipv4(host, a4);
}

/* Parse a complete peering URI. for_listen selects listen-side rules
 * (socks/sockstls/wss rejected with the Go listener messages). */
static uri_parse_result parse_peer_uri_ex(const char *text, int for_listen,
                                          int allow_zero,
                                          peer_endpoint *endpoint_out,
                                          char *stripped_out,
                                          size_t stripped_cap,
                                          char *err, size_t errcap)
{
    char scheme[16];
    size_t scheme_len;
    const char *rest, *authority_end, *path_start, *path_end;
    const char *query, *fragment;
    const char *authority_start, *authority_stop;
    char host[320];
    int has_port = 0;
    uint16_t port = 0;
    uri_parse_result pr;
    char userinfo[192];
    (void)allow_zero;

    if (text == NULL || endpoint_out == NULL || err == NULL || errcap == 0)
        return URI_ERR_LINK;
    err[0] = '\0';
    scheme_len = uri_get_scheme(text, scheme, sizeof scheme);
    memset(endpoint_out, 0, sizeof *endpoint_out);
    endpoint_out->max_backoff_ms = NODE_DEFAULT_MAX_BACKOFF_MS;
    if (scheme_len == 0) {
        /* Go url.Parse: a leading ':' is "missing protocol scheme"; a
         * colon in the first path segment is an error; anything else is
         * a path-only URL whose empty scheme links.add rejects. */
        const char *colon = strchr(text, ':');
        const char *slash = strchr(text, '/');
        if (text[0] == ':') {
            snprintf(err, errcap, "missing protocol scheme");
            return URI_ERR_PARSE;
        }
        if (colon != NULL && (slash == NULL || colon < slash)) {
            snprintf(err, errcap,
                     "first path segment in URL cannot contain colon \"%.*s\"",
                     (int)(colon - text), text);
            return URI_ERR_PARSE;
        }
        pr = uri_check_escapes(text, err, errcap);
        if (pr != URI_OK)
            return pr;
        snprintf(err, errcap, "link schema unknown");
        return URI_ERR_LINK;
    }
    /* Go url.Parse validates percent-escapes before links.add runs. */
    pr = uri_check_escapes(text, err, errcap);
    if (pr != URI_OK)
        return pr;
    if (ascii_strcmp_public(scheme, "tcp") != 0 &&
        ascii_strcmp_public(scheme, "tls") != 0 &&
        ascii_strcmp_public(scheme, "unix") != 0 &&
        ascii_strcmp_public(scheme, "socks") != 0 &&
        ascii_strcmp_public(scheme, "sockstls") != 0 &&
        ascii_strcmp_public(scheme, "ws") != 0 &&
        ascii_strcmp_public(scheme, "wss") != 0 &&
        ascii_strcmp_public(scheme, "quic") != 0 &&
        ascii_strcmp_public(scheme, "kcp") != 0) {
        /* Unknown scheme: url.Parse still validates the authority
         * (invalid port / bad host character) before links.add
         * reports "link schema unknown". */
        const char *rest0 = text + scheme_len;
        if (rest0[0] == '/' && rest0[1] == '/') {
            const char *aend = rest0 + 2;
            char scratch[320];
            int dummy_has = 0;
            uint16_t dummy_port = 0;
            while (*aend != '\0' && *aend != '/' && *aend != '?' &&
                   *aend != '#')
                aend++;
            pr = uri_parse_hostport(rest0 + 2,
                                    (size_t)(aend - (rest0 + 2)), 1,
                                    scratch, sizeof scratch, &dummy_has,
                                    &dummy_port, err, errcap);
            if (pr != URI_OK)
                return pr;
        }
        snprintf(err, errcap, "link schema unknown");
        return URI_ERR_LINK;
    }
    if (ascii_strcmp_public(scheme, "tcp") == 0)
        endpoint_out->scheme = YGG_LINK_TCP;
    else if (ascii_strcmp_public(scheme, "tls") == 0)
        endpoint_out->scheme = YGG_LINK_TLS;
    else if (ascii_strcmp_public(scheme, "unix") == 0)
        endpoint_out->scheme = YGG_LINK_UNIX;
    else if (ascii_strcmp_public(scheme, "socks") == 0)
        endpoint_out->scheme = YGG_LINK_SOCKS;
    else if (ascii_strcmp_public(scheme, "sockstls") == 0)
        endpoint_out->scheme = YGG_LINK_SOCKSTLS;
    else if (ascii_strcmp_public(scheme, "ws") == 0)
        endpoint_out->scheme = YGG_LINK_WS;
    else if (ascii_strcmp_public(scheme, "wss") == 0)
        endpoint_out->scheme = YGG_LINK_WSS;
    else if (ascii_strcmp_public(scheme, "quic") == 0)
        endpoint_out->scheme = YGG_LINK_QUIC;
    else if (ascii_strcmp_public(scheme, "kcp") == 0)
        endpoint_out->scheme = YGG_LINK_KCP;
    else {
        snprintf(err, errcap, "link schema unknown");
        return URI_ERR_LINK;
    }
    endpoint_out->use_tls = endpoint_out->scheme == YGG_LINK_TLS ||
                            endpoint_out->scheme == YGG_LINK_SOCKSTLS ||
                            endpoint_out->scheme == YGG_LINK_WSS;

    rest = text + scheme_len;
    if (rest[0] == '/' && rest[1] == '/')
        rest += 2;   /* hierarchical URI: authority follows "//" */
    query = strchr(rest, '?');
    fragment = strchr(rest, '#');
    if (fragment != NULL && strchr(fragment + 1, '#') != NULL) {
        snprintf(err, errcap, "invalid URI");
        return URI_ERR_PARSE;
    }
    if (query != NULL && fragment != NULL && query > fragment) {
        snprintf(err, errcap, "invalid URI");
        return URI_ERR_PARSE;
    }
    authority_end = rest + strlen(rest);
    if (query != NULL && query < authority_end)
        authority_end = query;
    if (fragment != NULL && fragment < authority_end)
        authority_end = fragment;

    /* authority ends at the first '/' (path start) */
    path_start = NULL;
    for (path_end = rest; path_end < authority_end; path_end++) {
        if (*path_end == '/') {
            path_start = path_end;
            break;
        }
    }
    if (path_start == NULL) {
        authority_start = rest;
        authority_stop = authority_end;
        path_end = authority_end;
    } else {
        authority_start = rest;
        authority_stop = path_start;
        path_end = authority_end;
    }

    /* percent-escape validation over the whole URI (Go url.Parse) */
    pr = uri_check_escapes(text, err, errcap);
    if (pr != URI_OK)
        return pr;

    /* --- authority: [userinfo@]host[:port] --- */
    if (authority_start < authority_stop) {
        const char *at = NULL;
        const char *q;
        for (q = authority_start; q < authority_stop; q++)
            if (*q == '@')
                at = q;
        if (at != NULL) {
            size_t ulen = (size_t)(at - authority_start);
            const char *colon = (const char *)memchr(authority_start, ':', ulen);
            if (ulen >= sizeof userinfo) {
                snprintf(err, errcap, "userinfo too long");
                return URI_ERR_PARSE;
            }
            memcpy(userinfo, authority_start, ulen);
            userinfo[ulen] = '\0';
            if (endpoint_out->scheme == YGG_LINK_SOCKS ||
                endpoint_out->scheme == YGG_LINK_SOCKSTLS) {
                const char *u = userinfo;
                const char *c = colon != NULL ? userinfo + (colon - authority_start) : NULL;
                size_t userlen = c != NULL ? (size_t)(c - u) : strlen(u);
                size_t passlen = c != NULL ? strlen(c + 1) : 0;
                if (!uri_decode_component(u, userlen,
                                          endpoint_out->proxy_user,
                                          sizeof endpoint_out->proxy_user)) {
                    snprintf(err, errcap, "invalid userinfo escape");
                    return URI_ERR_PARSE;
                }
                if (c != NULL &&
                    !uri_decode_component(c + 1, passlen,
                                          endpoint_out->proxy_pass,
                                          sizeof endpoint_out->proxy_pass)) {
                    snprintf(err, errcap, "invalid userinfo escape");
                    return URI_ERR_PARSE;
                }
            }
            authority_start = at + 1;
        }
    }
    host[0] = '\0';
    if (authority_start < authority_stop) {
        pr = uri_parse_hostport(authority_start,
                                (size_t)(authority_stop - authority_start), 1,
                                host, sizeof host, &has_port, &port, err,
                                errcap);
        if (pr != URI_OK)
            return pr;
    }
    endpoint_out->port = port;
    if (for_listen) {
        /* Go core listener switch (runs after url.Parse validation). */
        if (endpoint_out->scheme == YGG_LINK_SOCKS ||
            endpoint_out->scheme == YGG_LINK_SOCKSTLS) {
            /* Go link_socks.go listen path, verbatim. */
            snprintf(err, errcap, "SOCKS listener not supported");
            return URI_ERR_LINK;
        }
        if (endpoint_out->scheme == YGG_LINK_WSS) {
            snprintf(err, errcap,
                     "WSS listener not supported, use WS listener "
                     "behind reverse proxy instead");
            return URI_ERR_LINK;
        }
    }

    switch (endpoint_out->scheme) {
    case YGG_LINK_UNIX: {
        /* unix://PATH — Go url.Path is the socket path. An empty path is
         * accepted at addPeer (Go url.Parse succeeds); the dial reports
         * the failure later. */
        size_t plen;
        const char *pstart = path_start != NULL ? path_start : path_end;
        plen = (size_t)(path_end - pstart);
        if (plen >= sizeof endpoint_out->unix_path) {
            snprintf(err, errcap, "unix socket path too long");
            return URI_ERR_PARSE;
        }
        memcpy(endpoint_out->unix_path, pstart, plen);
        endpoint_out->unix_path[plen] = '\0';
        break;
    }
    case YGG_LINK_SOCKS:
    case YGG_LINK_SOCKSTLS: {
        /* authority = proxy host:port; path = /target:port (Go uses the
         * first path token). */
        size_t plen;
        const char *tstart, *tend, *slash;
        if (host[0] != '\0') {
            if (!parse_host_port(host, 1, endpoint_out, 0)) {
                /* not resolvable as a literal yet — resolve_ipv4 handles
                 * names; failure here means malformed bracket syntax. */
            }
            /* re-parse the proxy host:port via the shared helper so the
             * endpoint carries family/address for the TCP connect. */
        }
        {
            char hp[336];
            size_t hlen = (size_t)(authority_stop - authority_start);
            if (hlen >= sizeof hp) {
                snprintf(err, errcap, "proxy host too long");
                return URI_ERR_PARSE;
            }
            memcpy(hp, authority_start, hlen);
            hp[hlen] = '\0';
            if (!has_port)
                endpoint_out->port = 0;
            if (!parse_host_port(hp, 1, endpoint_out, 0) &&
                has_port) {
                snprintf(err, errcap, "invalid proxy address in URI");
                return URI_ERR_PARSE;
            }
            /* dial worker re-resolves proxy names from ws_host */
            snprintf(endpoint_out->ws_host,
                     sizeof endpoint_out->ws_host, "%s", hp);
        }
        tstart = path_start != NULL ? path_start : path_end;
        tend = path_end;
        slash = (const char *)memchr(tstart, '/', (size_t)(tend - tstart));
        if (slash != NULL)
            tstart = slash + 1;
        else
            tstart = tend; /* no path → empty target (Go dials "") */
        {
            const char *t2 = tstart;
            while (t2 < tend && *t2 == '/')
                t2++;
            tstart = t2;
            while (tend > tstart && tend[-1] == '/')
                tend--;
        }
        plen = (size_t)(tend - tstart);
        if (plen >= sizeof endpoint_out->target_host) {
            snprintf(err, errcap, "socks target too long");
            return URI_ERR_PARSE;
        }
        memcpy(endpoint_out->target_host, tstart, plen);
        endpoint_out->target_host[plen] = '\0';
        if (endpoint_out->target_host[0] != '\0') {
            char thost[256];
            int thas_port = 0;
            uint16_t tport = 0;
            char terr[128];
            if (uri_parse_hostport(endpoint_out->target_host,
                                   strlen(endpoint_out->target_host), 1,
                                   thost, sizeof thost, &thas_port, &tport,
                                   terr, sizeof terr) == URI_OK) {
                snprintf(endpoint_out->target_host,
                         sizeof endpoint_out->target_host, "%s", thost);
                endpoint_out->target_port = tport;
            } else {
                /* keep raw; ygg_socks5_client reports the parse error at
                 * dial time like Go's proxy.Dial does */
                endpoint_out->target_port = 0;
            }
        }
        break;
    }
    default: {
        /* tcp/tls/ws/wss/quic: host[:port][/path] */
        char hp[336];
        size_t hlen = (size_t)(authority_stop - authority_start);
        if (hlen >= sizeof hp) {
            snprintf(err, errcap, "host too long");
            return URI_ERR_PARSE;
        }
        memcpy(hp, authority_start, hlen);
        hp[hlen] = '\0';
        if (hp[0] != '\0') {
            if (!parse_host_port(hp, 1, endpoint_out, 0)) {
                /* hostname that does not resolve is fine at addPeer time
                 * (Go accepts); keep has_endpoint = 0 and let the dial
                 * worker report "missing port"/lookup errors. */
                endpoint_out->family = 0;
                endpoint_out->port = port;
                snprintf(endpoint_out->ws_host, sizeof endpoint_out->ws_host,
                         "%s", host);
                goto have_host;
            }
            /* Remember the hostname even when the address resolved: the
             * quic:// transport passes it as TLS ServerName (Go:
             * ServerName = URI hostname, ?sni= overrides). */
            if (host[0] != '\0')
                snprintf(endpoint_out->ws_host, sizeof endpoint_out->ws_host,
                         "%s", host);
        } else {
            /* "tcp://" — Go accepts; the dial reports the error later. */
            endpoint_out->family = 0;
        }
have_host:
        if (endpoint_out->scheme == YGG_LINK_WS ||
            endpoint_out->scheme == YGG_LINK_WSS) {
            size_t plen;
            const char *pstart = path_start != NULL ? path_start : path_end;
            /* request target = path + raw query, default "/" (Go dials
             * u.String() which includes the query) */
            if (stripped_out != NULL && stripped_cap > 0) {
                (void)stripped_out;
            }
            plen = (size_t)(authority_end - pstart);
            if (plen == 0) {
                snprintf(endpoint_out->ws_path,
                         sizeof endpoint_out->ws_path, "/");
            } else if (plen < sizeof endpoint_out->ws_path) {
                memcpy(endpoint_out->ws_path, pstart, plen);
                endpoint_out->ws_path[plen] = '\0';
            } else {
                snprintf(err, errcap, "ws path too long");
                return URI_ERR_PARSE;
            }
            if (query != NULL) {
                size_t qlen = (size_t)(authority_end - query);
                size_t cur = strlen(endpoint_out->ws_path);
                if (qlen + cur < sizeof endpoint_out->ws_path) {
                    memcpy(endpoint_out->ws_path + cur, query, qlen);
                    endpoint_out->ws_path[cur + qlen] = '\0';
                }
            }
            if (endpoint_out->ws_host[0] == '\0') {
                if (host[0] != '\0')
                    snprintf(endpoint_out->ws_host,
                             sizeof endpoint_out->ws_host, "%s", host);
                else
                    snprintf(endpoint_out->ws_host,
                             sizeof endpoint_out->ws_host, "localhost");
                if (has_port) {
                    size_t hl = strlen(endpoint_out->ws_host);
                    snprintf(endpoint_out->ws_host + hl,
                             sizeof endpoint_out->ws_host - hl, ":%u",
                             (unsigned)port);
                }
            }
        }
        break;
    }
    }

    /* --- fragment --- Go 0.5.16 ignores the fragment entirely but keeps
     * it in the URI string (dedup/getPeers). A fragment of exactly 64 hex
     * chars is additionally the C-runtime #<hex-key> pin extension. --- */
    if (fragment != NULL) {
        const char *f = fragment + 1;
        size_t flen = strlen(f);
        int all_hex = flen == 64;
        size_t fi;
        for (fi = 0; fi < flen && all_hex; fi++) {
            if (!uri_is_hex_digit(f[fi]))
                all_hex = 0;
        }
        if (all_hex && !for_listen) {
            if (!add_peer_pin(endpoint_out, f)) {
                snprintf(err, errcap, "pinned public key is invalid");
                return URI_ERR_LINK;
            }
        }
        /* non-64-hex fragment: accepted and kept, like Go */
    }

    /* --- query options (Go links.add order) ---
     * Go's url.Query() first collects all pairs (a pair with ';'
     * in the key or a bad %-escape is silently dropped), then
     * links.add validates in the fixed order key, priority,
     * password, maxbackoff, sni — error precedence must not
     * depend on the order options appear in the URI. Get()
     * returns the first value; every ?key= is a pin attempt. */
    if (query != NULL) {
        const char *qend = fragment != NULL ? fragment : text + strlen(text);
        const char *pair = query + 1;
        char first_priority[512];
        char first_password[512];
        char first_backoff[512];
        char first_sni[512];
        int have_priority = 0, have_password = 0, have_backoff = 0;
        int have_sni = 0;
        int priority_oversize = 0, password_oversize = 0, backoff_oversize = 0;
        first_priority[0] = '\0';
        first_password[0] = '\0';
        first_backoff[0] = '\0';
        first_sni[0] = '\0';
        while (pair < qend) {
            const char *amp = (const char *)memchr(pair, '&',
                                                   (size_t)(qend - pair));
            const char *pair_end = amp != NULL ? amp : qend;
            const char *equals = (const char *)memchr(pair, '=',
                                      (size_t)(pair_end - pair));
            size_t name_length = (size_t)((equals != NULL ? equals : pair_end) - pair);
            size_t value_length = equals != NULL ? (size_t)(pair_end - equals - 1) : 0;
            char name[64], value[512];
            if (memchr(pair, ';', name_length) == NULL &&
                uri_decode_component(pair, name_length, name, sizeof name)) {
                const char *vstart = equals != NULL ? equals + 1 : pair_end;
                int value_ok = uri_decode_component(vstart, value_length,
                                                    value, sizeof value);
                if (!value_ok && value_length >= sizeof value &&
                    !uri_component_has_bad_escape(vstart, value_length)) {
                    /* Over-long value: Go still sees (and validates) the
                     * full string, so synthesize its outcome here. */
                    if (strcmp(name, "key") == 0) {
                        if (!for_listen) {
                            snprintf(err, errcap,
                                     "pinned public key is invalid");
                            return URI_ERR_LINK;
                        }
                    } else if (strcmp(name, "priority") == 0 &&
                               !have_priority) {
                        have_priority = 1;
                        priority_oversize = 1;
                        first_priority[0] = '\0';
                    } else if (strcmp(name, "password") == 0 &&
                               !have_password) {
                        have_password = 1;
                        password_oversize = 1;
                        first_password[0] = '\0';
                    } else if (strcmp(name, "maxbackoff") == 0 &&
                               !have_backoff) {
                        have_backoff = 1;
                        backoff_oversize = 1;
                        first_backoff[0] = '\0';
                    } else if (strcmp(name, "sni") == 0 && !have_sni &&
                               uri_decode_component_trunc(vstart,
                                   value_length, first_sni,
                                   sizeof first_sni)) {
                        have_sni = 1;
                    }
                } else if (value_ok) {
                /* Go links.listen never parses ?key= (pins are
                 * dial-side only); listener key params are ignored. */
                if (strcmp(name, "key") == 0) {
                    if (!for_listen && !add_peer_pin(endpoint_out, value)) {
                        snprintf(err, errcap, "pinned public key is invalid");
                        return URI_ERR_LINK;
                    }
                } else if (strcmp(name, "priority") == 0 && !have_priority) {
                    snprintf(first_priority, sizeof first_priority, "%s", value);
                    have_priority = 1;
                } else if (strcmp(name, "password") == 0 && !have_password) {
                    snprintf(first_password, sizeof first_password, "%s", value);
                    have_password = 1;
                } else if (strcmp(name, "maxbackoff") == 0 && !have_backoff) {
                    snprintf(first_backoff, sizeof first_backoff, "%s", value);
                    have_backoff = 1;
                } else if (strcmp(name, "sni") == 0 && !have_sni) {
                    snprintf(first_sni, sizeof first_sni, "%s", value);
                    have_sni = 1;
                } else if (strcmp(name, "origin") == 0 && value[0] != '\0') {
                    /* ws listener origin patterns (Go wsAcceptOptions) */
                    if (endpoint_out->ws_origin_count <
                        sizeof endpoint_out->ws_origins /
                            sizeof endpoint_out->ws_origins[0]) {
                        snprintf(endpoint_out->ws_origins
                                 [endpoint_out->ws_origin_count],
                             sizeof endpoint_out->ws_origins[0], "%s", value);
                        endpoint_out->ws_origin_count++;
                    }
                }
                }
            }
            pair = amp != NULL ? amp + 1 : qend;
        }
        if (priority_oversize) {
            snprintf(err, errcap, "priority value is invalid");
            return URI_ERR_LINK;
        }
        if (password_oversize) {
            snprintf(err, errcap, "invalid password supplied");
            return URI_ERR_LINK;
        }
        if (backoff_oversize && !for_listen) {
            snprintf(err, errcap, "max backoff duration invalid");
            return URI_ERR_LINK;
        }
        if (have_priority && first_priority[0] != '\0') {
            /* strconv.ParseUint(p, 10, 8) */
            const char *s = first_priority;
            unsigned long number = 0;
            int ok = 1;
            if (*s == '+')
                s++;
            if (*s == '\0')
                ok = 0;
            for (; ok && *s != '\0'; s++) {
                if (*s < '0' || *s > '9')
                    ok = 0;
                else {
                    number = number * 10 + (unsigned long)(*s - '0');
                    if (number > 255u)
                        ok = 0;
                }
            }
            if (!ok) {
                snprintf(err, errcap, "priority value is invalid");
                return URI_ERR_LINK;
            }
            endpoint_out->priority = (uint8_t)number;
        }
        if (have_password) {
            size_t length = strlen(first_password);
            if (length > YGG_PEER_PASSWORD_MAX) {
                snprintf(err, errcap, "invalid password supplied");
                return URI_ERR_LINK;
            }
            if (length != 0)
                memcpy(endpoint_out->password, first_password, length);
            endpoint_out->password_length = length;
        }
        if (!for_listen && have_backoff && first_backoff[0] != '\0' &&
            !parse_max_backoff(first_backoff, &endpoint_out->max_backoff_ms)) {
            snprintf(err, errcap, "max backoff duration invalid");
            return URI_ERR_LINK;
        }
        if (have_sni) {
            size_t length = strlen(first_sni);
            if (length >= sizeof endpoint_out->sni) {
                if (!for_listen) {
                    snprintf(err, errcap, "SNI value too long");
                    return URI_ERR_LINK;
                }
                length = sizeof endpoint_out->sni - 1;
            }
            memcpy(endpoint_out->sni, first_sni, length);
            endpoint_out->sni[length] = '\0';
        }
    }

    /* --- SNI defaulting (Go links.add): ?sni= wins unless it is an IP
     * literal; otherwise the URI hostname when it is not an IP literal. */
    if (endpoint_out->sni[0] != '\0') {
        if (uri_str_is_ip_literal(endpoint_out->sni))
            endpoint_out->sni[0] = '\0';
    }
    if (endpoint_out->sni[0] == '\0' && host[0] != '\0' &&
        !uri_str_is_ip_literal(host) &&
        (endpoint_out->scheme == YGG_LINK_TLS ||
         endpoint_out->scheme == YGG_LINK_SOCKSTLS ||
         endpoint_out->scheme == YGG_LINK_WSS)) {
        snprintf(endpoint_out->sni, sizeof endpoint_out->sni, "%s", host);
    }

    /* stripped URI (Go urlForLinkInfo: RawQuery removed, fragment kept) */
    if (stripped_out != NULL && stripped_cap > 0) {
        ptrdiff_t prefix_off = query != NULL ? query - text
                                             : (ptrdiff_t)strlen(text);
        size_t prefix = (size_t)prefix_off;
        /* lowercase scheme for a canonical Go-style String() */
        size_t si;
        if (prefix >= stripped_cap)
            prefix = stripped_cap - 1;
        for (si = 0; si < prefix && text[si] != ':'; si++)
            stripped_out[si] = (char)tolower((unsigned char)text[si]);
        for (; si < prefix; si++)
            stripped_out[si] = text[si];
        stripped_out[prefix] = '\0';
    }
    return URI_OK;
}

/* Legacy wrapper kept for the node-create paths (no error detail). */
static int parse_peer_uri(const char *text, int allow_zero,
                          peer_endpoint *endpoint_out)
{
    char err[128];
    return parse_peer_uri_ex(text, 0, allow_zero, endpoint_out, NULL, 0,
                             err, sizeof err) == URI_OK;
}

static void uri_strip_query(const char *uri, char *out, size_t cap);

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
    if (rec->up_since_ns == 0) {
        rec->up_since_ms = iw_now_ms();
        rec->up_since_ns = iw_now_ns();
    }
    rec->last_error[0] = '\0';
    rec->last_error_ms = 0;
    iw_mutex_unlock(rec->owner->links_lock);
    node_log_connected(rec);
}

static void link_set_down(link_record *rec)
{
    iw_mutex_lock(rec->owner->links_lock);
    rec->conn = NULL;
    rec->up = 0;
    rec->up_since_ms = 0;
    rec->up_since_ns = 0;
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
        if (rec->up_since_ns == 0) {
            rec->up_since_ms = iw_now_ms();
            rec->up_since_ns = iw_now_ns();
        }
        rec->last_error[0] = '\0';
        rec->last_error_ms = 0;
    }
    iw_mutex_unlock(rec->owner->links_lock);
    if (ok)
        node_log_connected(rec);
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
                             int inbound, int configured, int ephemeral)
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
    rec->ephemeral = ephemeral;
    rec->want = !inbound && (configured || ephemeral);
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
        nodeinfo_part *parts;
        size_t count = 0, i;
        int inject = !node->config->node_info_privacy;
        parts = (nodeinfo_part *)malloc(
            (obj->as.object.count + 4) * sizeof *parts);
        if (parts == NULL) {
            ygg_json_writer_free(&w);
            return -1;
        }
        if (inject) {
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
        for (i = 0; i < obj->as.object.count; i++) {
            const char *key = obj->as.object.items[i].key;
            /* Go _setNodeInfo: user keys copied, then build* overwritten. */
            if (inject &&
                (strcmp(key, "buildarch") == 0 ||
                 strcmp(key, "buildname") == 0 ||
                 strcmp(key, "buildplatform") == 0 ||
                 strcmp(key, "buildversion") == 0))
                continue;
            parts[count].name = key;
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
        free(parts);
    } else if (node->config->node_info != NULL)
        rc = ygg_hjson_to_json(node->config->node_info, &w);
    else if (node->config->node_info_privacy)
        ygg_json_writer_raw(&w, "{}", 2);
    else {
        /* Go _setNodeInfo with a nil map still injects the build fields. */
        ygg_json_obj_begin(&w);
        ygg_json_kv_str(&w, "buildarch", node_build_arch());
        ygg_json_kv_str(&w, "buildname", "yggdrasil");
        ygg_json_kv_str(&w, "buildplatform", node_build_platform());
        ygg_json_kv_str(&w, "buildversion", "0.5.16");
        ygg_json_obj_end(&w);
    }
    if (rc != 0 || w.err) {
        ygg_json_writer_free(&w);
        return -1;
    }
    if (w.len > 16384) {
        /* Go _setNodeInfo rejects marshalled nodeinfo over 16384 bytes. */
        ygg_json_writer_free(&w);
        return -2;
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

/* ---- remote debug protocol (Go core/proto.go wire format) ----
 * session packet: [2][255][dType][payload]
 *   dType 1 getSelf req / 2 getSelf resp (JSON)
 *   dType 3 getPeers req / 4 getPeers resp (raw 32-byte keys)
 *   dType 5 getTree req / 6 getTree resp (raw 32-byte keys) */

static void dbg_deliver(ygg_node *node, const iw_pubkey *from, uint8_t dtype,
                        const uint8_t *body, size_t len)
{
    dbg_waiter *w;
    iw_mutex_lock(node->ni_lock);
    for (w = node->dbg_waiters; w != NULL; w = w->next) {
        if (!w->got && w->dtype == dtype && iw_pubkey_equal(&w->key, from)) {
            size_t n = len < w->cap ? len : w->cap;
            if (n != 0)
                memcpy(w->buf, body, n);
            w->len = n;
            w->got = 1;
            iw_queue_push(w->signal, iw_msg_new(0, NULL, 0, NULL));
            break;
        }
    }
    iw_mutex_unlock(node->ni_lock);
}

typedef struct dbg_key_acc {
    uint8_t *keys;
    size_t count;
    size_t max_count;
} dbg_key_acc;

/* append key unless already present (Go GetTree is a set of nodes) */
static void dbg_acc_add_unique(dbg_key_acc *acc, const uint8_t key[32])
{
    size_t i;
    for (i = 0; i < acc->count; i++)
        if (memcmp(acc->keys + i * 32u, key, 32) == 0)
            return;
    if (acc->count >= acc->max_count)
        return;
    memcpy(acc->keys + acc->count * 32u, key, 32);
    acc->count++;
}

static void dbg_collect_peer_cb(void *ctx, const iw_debug_peer *ent)
{
    dbg_key_acc *acc = (dbg_key_acc *)ctx;
    if (acc->count >= acc->max_count)
        return;
    memcpy(acc->keys + acc->count * 32u, ent->key.b, 32);
    acc->count++;
}

static void dbg_collect_tree_cb(void *ctx, const iw_debug_tree_ent *ent)
{
    dbg_key_acc *acc = (dbg_key_acc *)ctx;
    dbg_acc_add_unique(acc, ent->key.b);
}

/* Answer a debug request from a remote node. */
static void dbg_respond(ygg_node *node, const iw_pubkey *from, uint8_t dtype)
{
    uint8_t resp[NODE_PACKET_CAPACITY];
    size_t payload_len = 0;
    resp[0] = NODE_SESSION_PACKET_PROTO;
    resp[1] = NODE_PROTO_DEBUG;
    switch (dtype) {
    case NODE_DEBUG_GETSELF_REQUEST: {
        const iw_pubkey *self_key = ygg_node_public_key(node);
        char hex[65];
        uint64_t routing_entries = 0;
        char json[160];
        size_t jl;
        if (self_key == NULL)
            return;
        {
            iw_debug_get_self((iw_core *)node->packetconn, NULL, &routing_entries);
        }
        {
            static const char digits[] = "0123456789abcdef";
            int i;
            for (i = 0; i < 32; i++) {
                hex[2 * i] = digits[(self_key->b[i] >> 4) & 15];
                hex[2 * i + 1] = digits[self_key->b[i] & 15];
            }
            hex[64] = '\0';
        }
        snprintf(json, sizeof json,
                 "{\"key\":\"%s\",\"routing_entries\":\"%llu\"}",
                 hex, (unsigned long long)routing_entries);
        jl = strlen(json);
        resp[2] = NODE_DEBUG_GETSELF_RESPONSE;
        memcpy(resp + 3u, json, jl);
        payload_len = 3u + jl;
        break;
    }
    case NODE_DEBUG_GETPEERS_REQUEST:
    case NODE_DEBUG_GETTREE_REQUEST: {
        /* Concatenated 32-byte keys, MTU-limited (Go proto.go: stop when
         * len(keys)+overhead > MTU). getTree: own key first (Go GetTree
         * lists the self entry at the root). */
        dbg_key_acc acc;
        acc.keys = resp + 3u;
        acc.count = 0;
        acc.max_count = (node->core_mtu > 8u ? node->core_mtu - 8u : 0u) / 32u;
        if (dtype == NODE_DEBUG_GETPEERS_REQUEST) {
            iw_debug_enum_peers((iw_core *)node->packetconn,
                                dbg_collect_peer_cb, &acc);
        } else {
            iw_debug_enum_tree((iw_core *)node->packetconn,
                               dbg_collect_tree_cb, &acc);
            {
                /* own key first, no duplicates (Go GetTree) */
                const iw_pubkey *self_key = ygg_node_public_key(node);
                if (self_key != NULL && acc.count > 1) {
                    size_t i;
                    for (i = 1; i < acc.count; i++) {
                        if (memcmp(acc.keys + i * 32u, self_key->b, 32) == 0) {
                            uint8_t tmp[32];
                            memcpy(tmp, acc.keys, 32);
                            memcpy(acc.keys, acc.keys + i * 32u, 32);
                            memcpy(acc.keys + i * 32u, tmp, 32);
                            break;
                        }
                    }
                }
            }
        }
        if (dtype == NODE_DEBUG_GETPEERS_REQUEST)
            resp[2] = NODE_DEBUG_GETPEERS_RESPONSE;
        else
            resp[2] = NODE_DEBUG_GETTREE_RESPONSE;
        payload_len = 3u + acc.count * 32u;
        break;
    }
    default:
        return;
    }
    (void)iw_sessionconn_write_to(node->sessions, resp, payload_len, from);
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
    uint8_t rebuilt[NODE_PACKET_CAPACITY];
    uint8_t frame[NODE_PACKET_CAPACITY + 14u]; /* + Ethernet header (TAP) */
    size_t rebuilt_length = 0;
    size_t written = 0;
    (void)from_key;
    if ((node->tun == NULL && node->tun_wintun == NULL) || packet == NULL)
        return -1;
    if (packet->packet != NULL && packet->packet_length != 0) {
        /* Go forwards wire bytes to the TUN verbatim (extension
         * headers and fragments intact). */
        if (packet->packet_length > sizeof rebuilt)
            return -1;
        memcpy(rebuilt, packet->packet, packet->packet_length);
        rebuilt_length = packet->packet_length;
    } else if ((size_t)YGG_IP6_HEADER_SIZE + packet->payload_length > sizeof rebuilt) {
        return -1; /* larger than the maximum IPv6 packet; dropped (no fragmentation) */
    } else if (ygg_ip6_build(rebuilt, sizeof rebuilt, &rebuilt_length, packet->source,
                      packet->destination, packet->traffic_class,
                      packet->flow_label, packet->next_header,
                      packet->hop_limit, packet->payload,
                      packet->payload_length) != YGG_IP6_OK) {
        return -1;
    }
    if (node->tun_wintun != NULL) {
        /* wintun carries raw layer-3 packets: no Ethernet framing and no
         * MAC addresses involved (Go yggdrasil / WireGuard parity). */
        return ygg_wintun_write(node->tun_wintun, rebuilt, rebuilt_length) == 0
                   ? 0
                   : -1;
    }
    /* Frames injected into the OS: destination = the adapter MAC, source =
     * the virtual gateway MAC. The source must NOT equal the adapter MAC or
     * the OS stack may drop the frame as a loopback. */
    if (ygg_tuntap_wrap_ethernet(frame, sizeof frame, node->tun_mac,
                                 node->tun_peer_mac, rebuilt, rebuilt_length,
                                 &written) != 0)
        return -1;
    return ygg_tuntap_write(node->tun, frame, written) == 0 ? 0 : -1;
}

static int tun_address_in_subnet(const uint8_t address[16],
                                 const uint8_t subnet[8])
{
    return (uint8_t)(address[0] | 0x01u) == subnet[0] &&
           memcmp(address + 1, subnet + 1, 7) == 0;
}

/* True when an overlay packet must be delivered into the TUN device instead
 * of the yggstack protocol stack: everything addressed to our 300::/64
 * subnet, plus non-TCP/UDP traffic to our own address (the OS answers echo
 * itself). TCP/UDP to our own address stays with the local gateway by
 * default (yggstack service-forward); with tun_local_delivery set it is
 * delivered into the TUN instead, so the operating system owns the address
 * completely — the Go yggdrasil 0.5.16 behavior (ssh to [200:...]:22). */
static int tun_wants_packet(ygg_node *node, const uint8_t *packet,
                            size_t length)
{
    ygg_ip6_view view;
    if ((node->tun == NULL && node->tun_wintun == NULL) ||
        node->tun_netif == NULL)
        return 0;
    {
        ygg_ip6_result pr = ygg_ip6_parse(packet, length, &view);
        if (pr == YGG_IP6_ERR_FRAGMENT) {
            /* Base-header fields are populated despite the rejection;
             * fragmented packets for us go to the TUN (Go forwards
             * them raw; the OS stack reassembles). */
            if (!ygg_addr_equal(view.destination, node->address) &&
                !tun_address_in_subnet(view.destination, node->subnet))
                return 0;
            return 1;
        }
        if (pr != YGG_IP6_OK)
            return 0;
    }
    if (!ygg_addr_equal(view.destination, node->address) &&
        !tun_address_in_subnet(view.destination, node->subnet))
        return 0;
    if (ygg_addr_equal(view.destination, node->address) &&
        (view.next_header == YGG_IP6_NH_TCP ||
         view.next_header == YGG_IP6_NH_UDP))
        return node->tun_local_delivery ? 1 : 0;
    return 1;
}

/* Go tun._start: warn when the platform clamps the configured MTU. */
static void node_tun_mtu_warn(ygg_node *node)
{
#if defined(__FreeBSD__)
    const uint64_t maximum_mtu = 32767u;
#elif defined(__OpenBSD__)
    const uint64_t maximum_mtu = 16384u;
#else
    const uint64_t maximum_mtu = 65535u;
#endif
    if (node->tun_mtu == 0 ||
        (uint64_t)node->tun_mtu == node->config->if_mtu)
        return;
    node_log(node, YGG_NODE_LOG_WARN, 0,
             "Warning: Interface MTU %llu automatically adjusted to %llu "
             "(supported range is 1280-%llu)",
             (unsigned long long)node->config->if_mtu,
             (unsigned long long)node->tun_mtu,
             (unsigned long long)maximum_mtu);
}

static int node_tun_start(ygg_node *node, char *err, size_t errcap)
{
    char errbuf[192];
    char ifname[128];
    uint32_t mtu;
    int use_wintun = 0;
    int want_wintun;
    int want_tap;
    const char *backend_env;
    char detail[192];
    detail[0] = '\0';
    int tun_fail_raw = 0; /* detail already carries the full Go message
                             * (no "failed to create TUN:" prefix) */

    if (node == NULL || node->config == NULL ||
        node->config->if_name == NULL)
        return 0;
    /* Go tun.New: an empty IfName selects the platform default too
     * (only the node_tun_start caller-visible path changed; yggstack
     * never reaches here because the TUN is disabled there). */
    if (node->tun_disabled)
        return 0; /* yggstack parity: no TUN module is ever created */
    /* Go 0.5.16 parity: IfName "none"/"dummy" runs without a TUN and
     * "auto" selects the platform default ("Yggdrasil" on Windows). */
    if (ygg_wintun_normalize_ifname(node->config->if_name, ifname,
                                    sizeof ifname) <= 0) {
        /* Go tun._start: Debugln when IfName is none/dummy. */
        node_log(node, YGG_NODE_LOG_DEBUG, 0,
                 "Not starting TUN as ifname is none or dummy");
        return 0;
    }
    errbuf[0] = '\0';
    /* Backend selection: wintun (Windows 7+, wintun.dll) first — that is
     * what Go yggdrasil 0.5.16 uses on Windows — then the TAP-Windows
     * fallback (Windows XP, where the wintun driver cannot be installed).
     * YGG_TUN_BACKEND=tap|wintun forces one backend for testing. */
    /* Backend selection. The IfBackend config field ("auto"/"wintun"/"tap",
     * a C extension absent from Go 0.5.16) wins; otherwise the
     * YGG_TUN_BACKEND environment override (testing); otherwise "auto":
     * wintun first (the Go yggdrasil 0.5.16 backend on Windows), with the
     * TAP-Windows adapter as the fallback for Windows XP where wintun
     * cannot be installed. */
    if (node->config->if_backend != NULL &&
        node->config->if_backend[0] != '\0' &&
        strcmp(node->config->if_backend, "auto") != 0) {
        want_wintun = strcmp(node->config->if_backend, "wintun") == 0;
        want_tap = strcmp(node->config->if_backend, "tap") == 0;
    } else {
        backend_env = getenv("YGG_TUN_BACKEND");
        want_wintun = backend_env == NULL || strcmp(backend_env, "tap") != 0;
        want_tap = backend_env == NULL || strcmp(backend_env, "wintun") != 0;
    }
    (void)want_wintun; /* consumed by the wintun attempt on Windows */
#ifdef _WIN32
    if (want_wintun && ygg_wintun_available()) {
        if (ygg_wintun_open(&node->tun_wintun, ifname, node->address, 7u,
                            node->config->if_mtu, errbuf,
                            sizeof errbuf) == 0) {
            use_wintun = 1;
        } else {
            snprintf(detail, sizeof detail, "%s", errbuf);
            node->tun_wintun = NULL;
            errbuf[0] = '\0';
        }
    }
#endif
    if (use_wintun) {
        node->tun_mtu = ygg_wintun_mtu(node->tun_wintun);
        mtu = node->tun_mtu != 0 ? (uint32_t)node->tun_mtu : 1500u;
        node->tun_netif = ygg_netif_create(ygg_node_public_key(node)->b, mtu,
                                            tun_route_cb, tun_transmit_cb,
                                            tun_receive_cb, node);
        if (node->tun_netif == NULL) {
            snprintf(detail, sizeof detail,
                     "could not create the IPv6 netif");
            ygg_wintun_close(node->tun_wintun);
            node->tun_wintun = NULL;
            goto tun_fail;
        }
        node->tun_configured = 1;
        snprintf(node->tun_name, sizeof node->tun_name, "%s",
                 ygg_wintun_os_name(node->tun_wintun));
        node_tun_mtu_warn(node);
        return 0;
    }
    if (!want_tap) {
        if (detail[0] == '\0' && errbuf[0] != '\0')
            snprintf(detail, sizeof detail, "%s", errbuf);
        goto tun_fail;
    }
    /* The daemon owns the TAP-Windows adapter lifecycle (yggdrasil-go
     * 0.5.16 parity): the interface is created when the node starts and
     * removed from the system when the node stops. */
    if (ygg_tuntap_create(&node->tun, ifname, 0u, errbuf,
                          sizeof errbuf) != 0) {
        const char *din = errbuf;
        const char *prefix = "could not open /dev/net/tun: ";
        node->tun = NULL;
        /* Go water error surface: bare errno text ("permission denied"). */
        if (strncmp(din, prefix, strlen(prefix)) == 0)
            din += strlen(prefix);
        snprintf(detail, sizeof detail, "%s", din);
        if (detail[0] >= 'A' && detail[0] <= 'Z')
            detail[0] = (char)tolower((unsigned char)detail[0]);
        goto tun_fail;
    }
    (void)ygg_tuntap_mac(node->tun, node->tun_mac);
    node->tun_mtu = ygg_tuntap_mtu(node->tun);
    mtu = node->tun_mtu != 0 ? (uint32_t)node->tun_mtu : 1500u;
    node->tun_netif = ygg_netif_create(ygg_node_public_key(node)->b, mtu,
                                        tun_route_cb, tun_transmit_cb,
                                        tun_receive_cb, node);
    if (node->tun_netif == NULL) {
        snprintf(detail, sizeof detail, "could not create the IPv6 netif");
        ygg_tuntap_close(node->tun);
        node->tun = NULL;
        goto tun_fail;
    }
    {
        char cfgerr[192];
        cfgerr[0] = '\0';
        if (ygg_tuntap_configure(node->tun, node->address, node->subnet,
                                 cfgerr, sizeof cfgerr) != 0) {
            if (cfgerr[0] != '\0') {
                /* Go setupAddress errors surface unwrapped (only
                 * CreateTUN failures get the "failed to create TUN:"
                 * prefix in tun_linux.setup). */
                snprintf(detail, sizeof detail, "%s", cfgerr);
                tun_fail_raw = 1;
            } else {
                snprintf(detail, sizeof detail,
                         "could not configure the IPv6 address");
            }
            ygg_netif_destroy(node->tun_netif);
            node->tun_netif = NULL;
            ygg_tuntap_close(node->tun);
            node->tun = NULL;
            goto tun_fail;
        }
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
    snprintf(node->tun_name, sizeof node->tun_name, "%s",
             ygg_tuntap_os_name(node->tun));
    node_tun_mtu_warn(node);
    return 0;
tun_fail:
    if (err != NULL && errcap > 0) {
        if (tun_fail_raw && detail[0] != '\0')
            snprintf(err, errcap, "%s", detail);
        else
            snprintf(err, errcap, "failed to create TUN: %s",
                     detail[0] != '\0' ? detail : "unknown error");
    }
    return -1;
}

static void node_tun_stop(ygg_node *node)
{
    if (node == NULL || (node->tun == NULL && node->tun_wintun == NULL))
        return;
    if (node->tun_wintun != NULL) {
        ygg_wintun_close(node->tun_wintun);
        node->tun_wintun = NULL;
        if (node->tun_netif != NULL) {
            ygg_netif_destroy(node->tun_netif);
            node->tun_netif = NULL;
        }
        node->tun_configured = 0;
        node->tun_name[0] = '\0';
        node->tun_mtu = 0;
        return;
    }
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
            if ((node->tun != NULL || node->tun_wintun != NULL) &&
                node->tun_netif != NULL) {
                const uint8_t *ipv6 = buf + 1u;
                size_t ipv6_length = (size_t)n - 1u;
                if (tun_wants_packet(node, ipv6, ipv6_length)) {
                    ygg_netif_result tun_result = ygg_netif_input(
                        node->tun_netif, from.b, ipv6, ipv6_length);
                    (void)tun_result;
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
            } else if (buf[1] == NODE_PROTO_DEBUG && n >= 3) {
                uint8_t dtype = buf[2];
                if (dtype == NODE_DEBUG_GETSELF_REQUEST ||
                    dtype == NODE_DEBUG_GETPEERS_REQUEST ||
                    dtype == NODE_DEBUG_GETTREE_REQUEST)
                    dbg_respond(node, &from, dtype);
                else if (dtype == NODE_DEBUG_GETSELF_RESPONSE ||
                         dtype == NODE_DEBUG_GETPEERS_RESPONSE ||
                         dtype == NODE_DEBUG_GETTREE_RESPONSE)
                    dbg_deliver(node, &from, dtype, buf + 3u, (size_t)n - 3u);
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

uint16_t ygg_node_listener_port(const ygg_node *node, size_t index)
{
    if (node == NULL || index >= node->listener_count)
        return 0;
    return node->listeners[index].endpoint.port;
}

int ygg_node_debug_request(ygg_node *node, const uint8_t key[32], int kind,
                           uint8_t *buf, size_t cap, size_t *len_out,
                           uint64_t timeout_ms)
{
    dbg_waiter waiter;
    uint8_t request[3];
    int result = -1;
    if (len_out != NULL)
        *len_out = 0;
    if (node == NULL || key == NULL || buf == NULL || cap == 0 ||
        node->sessions == NULL)
        return -1;
    memset(&waiter, 0, sizeof waiter);
    memcpy(waiter.key.b, key, sizeof waiter.key.b);
    waiter.buf = buf;
    waiter.cap = cap;
    switch (kind) {
    case 1:
        request[2] = NODE_DEBUG_GETSELF_REQUEST;
        waiter.dtype = NODE_DEBUG_GETSELF_RESPONSE;
        break;
    case 2:
        request[2] = NODE_DEBUG_GETPEERS_REQUEST;
        waiter.dtype = NODE_DEBUG_GETPEERS_RESPONSE;
        break;
    case 3:
        request[2] = NODE_DEBUG_GETTREE_REQUEST;
        waiter.dtype = NODE_DEBUG_GETTREE_RESPONSE;
        break;
    default:
        return -1;
    }
    waiter.signal = iw_queue_create();
    if (waiter.signal == NULL)
        return -1;
    iw_mutex_lock(node->ni_lock);
    waiter.next = node->dbg_waiters;
    node->dbg_waiters = &waiter;
    iw_mutex_unlock(node->ni_lock);
    request[0] = NODE_SESSION_PACKET_PROTO;
    request[1] = NODE_PROTO_DEBUG;
    if (iw_sessionconn_write_to(node->sessions, request, sizeof request,
                                &waiter.key) != (int)sizeof request) {
        result = -1;
    } else {
        iw_msg *m = iw_queue_pop_timeout(waiter.signal, timeout_ms);
        if (m != NULL) {
            iw_msg_free(m);
            if (waiter.got) {
                if (len_out != NULL)
                    *len_out = waiter.len;
                result = 0;
            } else {
                result = -1;
            }
        } else {
            result = 1; /* timed out waiting for response */
        }
    }
    iw_mutex_lock(node->ni_lock);
    {
        dbg_waiter **it;
        for (it = &node->dbg_waiters; *it != NULL; it = &(*it)->next) {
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
        if (decode_allowed_key(owner->config->allowed_public_keys.items[i],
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
                                   uint8_t *priority_out,
                                   char *err_out, size_t errcap)
{
    ygg_peer_metadata remote;
    const iw_pubkey *local_key;
    int result;
    char key_hex[65];
    char hs_err[512];
    int transport;
    iw_addr key_address;

    transport = (endpoint->scheme == YGG_LINK_WS ||
                 endpoint->scheme == YGG_LINK_WSS) ?
                    YGG_PEER_LINK_WEBSOCKET : YGG_PEER_LINK_STREAM;
    hs_err[0] = '\0';
    result = ygg_peer_handshake_ex(connection, owner->config->private_key,
                                endpoint->priority,
                                endpoint->password_length ?
                                    endpoint->password : NULL,
                                endpoint->password_length,
                                endpoint->pinned_keys,
                                endpoint->pinned_key_count, &remote,
                                transport, hs_err, sizeof hs_err);
    if (err_out != NULL)
        snprintf(err_out, errcap, "%s", hs_err);
    if (result != YGG_PEER_HANDSHAKE_OK) {
        char hostport[80];
        link_format_hostport(endpoint, hostport, sizeof hostport);
        node_log(owner, YGG_NODE_LOG_DEBUG, 0, "Link %s error: %s",
                 hostport, hs_err[0] != '\0' ? hs_err :
                             ygg_peer_handshake_strerror(result));
        return 0;
    }
    local_key = iw_packetconn_local_addr(owner->packetconn);
    if (iw_pubkey_equal(local_key, &remote.public_key)) {
        /* Go: ErrLinkToSelf is special-cased (no Debug) on outbound
         * dials; inbound it surfaces as a handler Link error. */
        if (inbound) {
            char hostport[80];
            link_format_hostport(endpoint, hostport, sizeof hostport);
            node_log(owner, YGG_NODE_LOG_DEBUG, 0, "Link %s error: %s",
                     hostport, "node cannot connect to self");
        }
        return 2; /* 0.5.16: distinct code for ErrLinkToSelf */
    }
    if (inbound && !endpoint->is_local &&
        !inbound_key_allowed(owner, &remote.public_key)) {
        char hostport[80];
        iw_pubkey_to_addr(&remote.public_key, &key_address);
        iw_addr_hex(&key_address, key_hex);
        link_format_hostport(endpoint, hostport, sizeof hostport);
        node_log(owner, YGG_NODE_LOG_DEBUG, 0,
                 "Link %s error: node public key \"%s\" is not in "
                 "AllowedPublicKeys",
                 hostport, key_hex);
        return 0;
    }
    *peer_key_out = remote.public_key;
    *priority_out = remote.priority > endpoint->priority ?
                    remote.priority : endpoint->priority;
    return 1;
}

/* Hand-format "[fe80:0:...%25scope]" for inbound URIs. getnameinfo()
 * chokes on scoped link-local addresses on Windows/XP, which used to
 * leave inbound getPeers rows with an empty URI (Go always fills it
 * with "<scheme>://<remote-addr>"). Same approach as
 * multicast.c mc_format_addr6. */
static void format_addr6_bracketed(const uint8_t addr[16], uint32_t scope,
                                   char *out, size_t cap)
{
    char host[64];
    size_t n = 0;
    int i;
    for (i = 0; i < 8 && n + 8 < sizeof host; i++) {
        unsigned int g = ((unsigned int)addr[2 * i] << 8) | addr[2 * i + 1];
        n += (size_t)snprintf(host + n, sizeof host - n, i ? ":%x" : "%x", g);
    }
    if (scope != 0 && n + 16 < sizeof host)
        (void)snprintf(host + n, sizeof host - n, "%%25%u",
                       (unsigned int)scope);
    (void)snprintf(out, cap, "[%s]", host);
}


/* Build the inbound link URI (<scheme>://<remote-addr>) used as the
 * getPeers "remote" value and duplicate-suppression key, mirroring
 * Go's links.listen accept loop (linkInfo{uri: scheme://remote}). */
static int inbound_link_uri_build(const peer_endpoint *endpoint,
                                  iw_conn *conn, char *uri, size_t cap)
{
    const char *scheme = "tcp";
    int is_v6 = 0;
    uint8_t addr[16];
    uint32_t scope = 0;
    uint16_t port = 0;
    int got_addr = 0;
    if (cap == 0)
        return 0;
    uri[0] = '\0';
    switch (endpoint->scheme) {
    case YGG_LINK_TLS:  scheme = "tls"; break;
    case YGG_LINK_WS:   scheme = "ws"; break;
    case YGG_LINK_WSS:  scheme = "wss"; break;
    case YGG_LINK_UNIX: scheme = "unix"; break;
    case YGG_LINK_QUIC: scheme = "quic"; break;
    case YGG_LINK_KCP:  scheme = "kcp"; break;
    default:            scheme = endpoint->use_tls ? "tls" : "tcp"; break;
    }
    if (endpoint->scheme == YGG_LINK_UNIX) {
        /* Go: pu.Host = conn.RemoteAddr() ("@"+listener path for
         * unnamed clients) -> "unix://%40<path>". */
        snprintf(uri, cap, "unix://%%40%s", endpoint->unix_path);
        return 1;
    }
    if (endpoint->scheme == YGG_LINK_WS || endpoint->scheme == YGG_LINK_WSS)
        got_addr = ygg_ws_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
    else if (endpoint->scheme == YGG_LINK_QUIC)
        got_addr = ygg_quic_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
    else if (endpoint->scheme == YGG_LINK_KCP)
        got_addr = ygg_udp_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
    else
        got_addr = iw_tcp_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
    if (!got_addr) {
        /* Fallbacks (mirrors the old peer_worker chain): helpers are
         * ops-checked, so trying the rest is safe. */
        got_addr = ygg_tls_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
        if (!got_addr)
            got_addr = ygg_ws_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
        if (!got_addr)
            got_addr = ygg_quic_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
        if (!got_addr)
            got_addr = ygg_udp_conn_peer_addr6(conn, &is_v6, addr, &scope, &port) == 0;
    }
    if (!got_addr)
        return 0;
    if (is_v6) {
        char host[80];
        format_addr6_bracketed(addr, scope, host, sizeof host);
        snprintf(uri, cap, "%s://%s:%u", scheme, host, (unsigned)port);
    } else {
        snprintf(uri, cap, "%s://%u.%u.%u.%u:%u", scheme,
                 (unsigned)addr[0], (unsigned)addr[1],
                 (unsigned)addr[2], (unsigned)addr[3], (unsigned)port);
    }
    return uri[0] != '\0';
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
    int result;
    link_record *rec;
    rec = context->rec;
    free(context);
    if (complete_peer_handshake(owner, connection, &endpoint, 1,
                                &peer_key, &priority, NULL, 0) != 1) {
        if (rec != NULL)
            link_forget(owner, rec);
        close_connection(connection);
        return NULL;
    }
    if (rec != NULL) {
        node_fill_link_names(rec, connection, &endpoint, &peer_key);
        link_set_up(rec, connection);
    } else {
        /* Fallback: pre-registration URI build failed in
         * start_peer_connection; register now (no dup check). */
        char uri[256];
        if (inbound_link_uri_build(&endpoint, raw != NULL ? raw : connection,
                                   uri, sizeof uri)) {
            rec = link_add(owner, uri, NULL, 1, 0, 0);
            if (rec != NULL) {
                node_fill_link_names(rec, connection, &endpoint, &peer_key);
                link_set_up(rec, connection);
            }
        }
    }
    node_peers_count_add(owner, 1);
    result = iw_packetconn_handle_conn(owner->packetconn, &peer_key,
                                       connection, priority);
    node_peers_count_add(owner, -1);
    if (rec != NULL) {
        char hostport[80];
        node_log_disconnected(rec, result);
        if (result != 0 && result != IW_ERR_CLOSED) {
            link_format_hostport(&endpoint, hostport, sizeof hostport);
            node_log(owner, YGG_NODE_LOG_DEBUG, 0, "Link %s error: %s",
                     hostport, node_iw_error_name(result));
        }
        link_forget(owner, rec);
    }
    return NULL;
}

static int start_peer_connection(ygg_node *owner, iw_conn *connection,
                                 const peer_endpoint *endpoint)
{
    peer_worker_context *context;
    iw_conn *raw = connection;
    link_record *rec = NULL;
    if (connection == NULL || endpoint == NULL || owner->stopping) {
        if (connection != NULL)
            close_connection(connection);
        return 0;
    }
    /* Go links.listen accept loop: compute the linkInfo URI, drop
     * duplicate incoming connections to the same endpoint and
     * register the link state BEFORE the handshake (and here before
     * the TLS wrap). peer_worker adopts the record on success. */
    {
        char uri[256];
        if (inbound_link_uri_build(endpoint, connection, uri, sizeof uri) &&
            uri[0] != '\0') {
            link_record *dup;
            int duplicate = 0;
            iw_mutex_lock(owner->links_lock);
            for (dup = owner->links; dup != NULL; dup = dup->next) {
                if (dup->inbound && !dup->removed &&
                    strcmp(dup->uri, uri) == 0) {
                    duplicate = 1;
                    break;
                }
            }
            iw_mutex_unlock(owner->links_lock);
            if (duplicate) {
                close_connection(connection);
                return 0;
            }
            rec = link_add(owner, uri, NULL, 1, 0, 0);
            if (rec != NULL) {
                link_record *it;
                int reached = 0, after = 0;
                iw_mutex_lock(owner->links_lock);
                for (it = owner->links; it != NULL; it = it->next) {
                    if (it == rec) {
                        reached = 1;
                        continue;
                    }
                    if (it->inbound && !it->removed &&
                        strcmp(it->uri, uri) == 0) {
                        if (reached)
                            after = 1;
                    }
                }
                iw_mutex_unlock(owner->links_lock);
                if (after) {
                    /* registered later than the existing identical
                     * inbound link: we are the duplicate */
                    link_forget(owner, rec);
                    close_connection(connection);
                    return 0;
                }
                rec->up_since_ms = iw_now_ms();
                rec->up_since_ns = iw_now_ns();
                rec->conn = connection;
            }
        }
    }
    if (endpoint->use_tls) {
        /* connection_start_tls() consumes the raw connection on every
         * path (wrapped or destroyed), so the caller must not close it. */
        if (!connection_start_tls(owner, connection, 0, endpoint, &connection)) {
            if (rec != NULL)
                link_forget(owner, rec);
            return 0;
        }
        raw = NULL;
        if (rec != NULL)
            rec->conn = connection;
    }
    context = (peer_worker_context *)calloc(1, sizeof *context);
    if (context == NULL) {
        if (rec != NULL)
            link_forget(owner, rec);
        close_connection(connection);
        return 0;
    }
    context->owner = owner;
    context->connection = connection;
    context->raw = raw;
    context->endpoint = *endpoint;
    context->rec = rec;
    if (!start_worker(owner, peer_worker, context, WORKER_PEER)) {
        free(context);
        if (rec != NULL)
            link_forget(owner, rec);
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
        /* Go net.IP.String renders v4-mapped addresses dotted. */
        static const unsigned char map_pfx[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (memcmp(endpoint->ipv6_addr, map_pfx, 12) == 0 &&
            endpoint->scope_id == 0) {
            snprintf(out, cap, "%u.%u.%u.%u:%u",
                     (unsigned)endpoint->ipv6_addr[12],
                     (unsigned)endpoint->ipv6_addr[13],
                     (unsigned)endpoint->ipv6_addr[14],
                     (unsigned)endpoint->ipv6_addr[15],
                     (unsigned)endpoint->port);
            return;
        }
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

/* Go crypto/tls alert descriptions (alert.go alertText) for F-32. */
static const char *tls_alert_text_go(int desc, char *tmp, size_t cap)
{
    switch (desc) {
    case 10: return "unexpected message";
    case 20: return "bad record MAC";
    case 21: return "decryption failed";
    case 22: return "record overflow";
    case 40: return "handshake failure";
    case 42: return "bad certificate";
    case 43: return "unsupported certificate";
    case 44: return "certificate revoked";
    case 45: return "certificate expired";
    case 46: return "certificate unknown";
    case 47: return "illegal parameter";
    case 48: return "unknown certificate authority";
    case 49: return "access denied";
    case 50: return "decode error";
    case 51: return "decrypt error";
    case 70: return "protocol version not supported";
    case 71: return "insufficient security level";
    case 80: return "internal error";
    case 86: return "inappropriate fallback";
    case 90: return "user canceled";
    case 100: return "no renegotiation";
    case 110: return "unsupported extension";
    case 111: return "certificate required";
    default:
        snprintf(tmp, cap, "alert(%d)", desc);
        return tmp;
    }
}
/* Format one TCP endpoint (from iw_tcp_conn_*_addr6) the way Go's
 * net.TCPAddr.String does: dotted v4, bracketed v6, dotted mapped. */
static void tls_fmt_conn_addr(int is_v6, const uint8_t a16[16],
                              uint32_t scope, uint16_t port,
                              char *out, size_t cap)
{
    if (!is_v6) {
        snprintf(out, cap, "%u.%u.%u.%u:%u", a16[0], a16[1], a16[2],
                 a16[3], (unsigned)port);
        return;
    }
    {
        static const uint8_t map_pfx[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        char brack[80];
        if (scope == 0 && memcmp(a16, map_pfx, 12) == 0) {
            snprintf(out, cap, "%u.%u.%u.%u:%u", a16[12], a16[13], a16[14],
                     a16[15], (unsigned)port);
            return;
        }
        format_addr6_bracketed(a16, scope, brack, sizeof brack);
        snprintf(out, cap, "%s:%u", brack, (unsigned)port);
    }
}
/* Map a ygg_tls client-handshake failure reason to the error text Go's
 * crypto/tls would return from the dial (F-32). */
static void tls_fail_text_go(int reason, int eno, int alert, unsigned rlen,
                             const char *L, const char *R, int have,
                             char *out, size_t cap)
{
    char tmp[32];
    char etxt[64];
    switch (reason) {
    case YGG_TLS_FAIL_EOF:
        snprintf(out, cap, "EOF");
        return;
    case YGG_TLS_FAIL_UNEXPECTED_EOF:
        snprintf(out, cap, "unexpected EOF");
        return;
    case YGG_TLS_FAIL_GARBAGE:
        snprintf(out, cap, "tls: first record does not look like a TLS "
                            "handshake");
        return;
    case YGG_TLS_FAIL_OVERSIZE:
        snprintf(out, cap, "tls: oversized record received with length %u",
                 rlen);
        return;
    case YGG_TLS_FAIL_ALERT:
        snprintf(out, cap, "remote error: tls: %s",
                 tls_alert_text_go(alert, tmp, sizeof tmp));
        return;
    case YGG_TLS_FAIL_ERR_WRITE:
        if (eno == EAGAIN || eno == EWOULDBLOCK) {
            snprintf(out, cap, "context deadline exceeded");
            return;
        }
        go_errno_text(eno, etxt, sizeof etxt);
        if (have)
            snprintf(out, cap, "write tcp %s->%s: write: %s", L, R, etxt);
        else
            snprintf(out, cap, "%s", etxt);
        return;
    case YGG_TLS_FAIL_ERR:
        if (eno == EAGAIN || eno == EWOULDBLOCK) {
            /* Go link TLS dial runs under a context deadline. */
            snprintf(out, cap, "context deadline exceeded");
            return;
        }
        go_errno_text(eno, etxt, sizeof etxt);
        if (have)
            snprintf(out, cap, "read tcp %s->%s: read: %s", L, R, etxt);
        else
            snprintf(out, cap, "%s", etxt);
        return;
    default:
        snprintf(out, cap, "TLS handshake failed");
        return;
    }
}

/* Wrap `connection` into a client-side TLS stream using the node TLS
 * config and optional SNI. Consumes the raw connection on every path.
 * On failure err_out (when given) receives the Go crypto/tls dial
 * error text for the classified failure (F-32). */
static int link_wrap_tls_client(ygg_node *owner, iw_conn *connection,
                                const char *sni, iw_conn **out,
                                char *err_out, size_t errcap)
{
    ygg_tls *tls = NULL;
    int lv6 = 0, rv6 = 0, have = 0;
    uint8_t la[16], ra[16];
    uint32_t ls = 0, rs = 0;
    uint16_t lp = 0, rp = 0;
    char L[96] = "", R[96] = "";
    int reason = YGG_TLS_FAIL_OTHER, eno = 0, alert = 0;
    unsigned rlen = 0;
    if (owner->tls_cfg == NULL) {
        close_connection(connection);
        return -1;
    }
    /* Capture both ends before the handshake: after a RST,
     * getpeername fails but Go's OpError still carries them. */
    have = iw_tcp_conn_local_addr6(connection, &lv6, la, &ls, &lp) == 0 &&
           iw_tcp_conn_peer_addr6(connection, &rv6, ra, &rs, &rp) == 0;
    if (have) {
        tls_fmt_conn_addr(lv6, la, ls, lp, L, sizeof L);
        tls_fmt_conn_addr(rv6, ra, rs, rp, R, sizeof R);
    }
    if (ygg_tls_start_ex(connection, owner->tls_cfg, 1,
                         (sni != NULL && sni[0] != '\0') ? sni : NULL,
                         &tls, &reason, &eno, &alert, &rlen) != 0) {
        if (err_out != NULL)
            tls_fail_text_go(reason, eno, alert, rlen, L, R, have,
                             err_out, errcap);
        return -1; /* ygg_tls_start destroyed the raw connection */
    }
    *out = ygg_tls_io(tls);
    return *out != NULL ? 0 : -1;
}

/* Dial one outbound connection according to the endpoint scheme. On
 * success fills *conn_out (TLS/WS/SOCKS layers already applied) and
 * returns 0; on failure fills err_out with a Go-style message. */
/* ---- Go links.findSuitableIP suitability + resolution ---- */

/* Go net.IP predicates (IsUnspecified/IsMulticast) plus the
 * 200::/7 PeerFilter installed by cmd/yggdrasil's main.
 * IPv4-mapped IPv6 follows the IPv4 rules (Go To4 handling). */
static int dial_ip_suitable(int family, const uint32_t *ipv4_ho,
                            const uint8_t ipv6[16])
{
    if (family == 4) {
        uint32_t a = ipv4_ho != NULL ? *ipv4_ho : 0;
        if (a == 0)
            return 0;
        if ((a & 0xF0000000u) == 0xE0000000u)
            return 0;
        return 1;
    }
    if (family == 6) {
        static const uint8_t mapped_prefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF
        };
        int allzero = 1;
        int i;
        uint32_t a4;
        if (ipv6 == NULL)
            return 0;
        if (memcmp(ipv6, mapped_prefix, sizeof mapped_prefix) == 0) {
            a4 = ((uint32_t)ipv6[12] << 24) | ((uint32_t)ipv6[13] << 16) |
                 ((uint32_t)ipv6[14] << 8) | (uint32_t)ipv6[15];
            return dial_ip_suitable(4, &a4, NULL);
        }
        for (i = 0; i < 16; i++) {
            if (ipv6[i] != 0) {
                allzero = 0;
                break;
            }
        }
        if (allzero)
            return 0;
        if (ipv6[0] == 0xFF)
            return 0;
        if ((ipv6[0] & 0xFE) == 0x02)
            return 0;
        return 1;
    }
    return 0;
}

static int dial_is_linklocal6(const uint8_t ipv6[16])
{
    return ipv6 != NULL && ipv6[0] == 0xFE && (ipv6[1] & 0xC0) == 0x80;
}

/* Go pure-resolver DNSError text ("lookup <host> on <ns>:53:
 * <msg>"); the server is the first nameserver in resolv.conf. */
static void dns_error_text(const char *host, int gai, char *err,
                           size_t errcap)
{
    const char *msg = "no such host";
    char server[160];
    server[0] = '\0';
    if (gai == EAI_FAIL || gai == EAI_AGAIN)
        msg = "server misbehaving";
    {
        FILE *f = fopen("/etc/resolv.conf", "r");
        if (f != NULL) {
            char line[256];
            while (fgets(line, sizeof line, f) != NULL) {
                char *p = line;
                char *w;
                while (*p == ' ' || *p == '\t')
                    p++;
                if (strncmp(p, "nameserver", 10) != 0)
                    continue;
                p += 10;
                if (*p != ' ' && *p != '\t')
                    continue;
                while (*p == ' ' || *p == '\t')
                    p++;
                w = server;
                while (*p != '\0' && *p != ' ' && *p != '\t' &&
                       *p != '\r' && *p != '\n' && *p != '#' &&
                       *p != ';' && (size_t)(w - server) < sizeof server - 1)
                    *w++ = *p++;
                *w = '\0';
                break;
            }
            fclose(f);
        }
    }
    if (err == NULL || errcap == 0)
        return;
    if (server[0] != '\0' && strchr(server, ':') != NULL &&
        server[0] != '[')
        snprintf(err, errcap, "lookup %s on [%s]:53: %s", host, server,
                 msg);
    else if (server[0] != '\0')
        snprintf(err, errcap, "lookup %s on %s:53: %s", host, server, msg);
    else
        snprintf(err, errcap, "lookup %s: %s", host, msg);
}

/* Resolve endpoint->ws_host into up to maxc suitable dial
 * candidates (copies of *endpoint with family/address filled).
 * Returns the count, or -1 with err set (DNS error text, or
 * "peer has no suitable addresses"). */
static int build_dial_candidates(const peer_endpoint *endpoint,
                                 peer_endpoint *cands, int maxc,
                                 char *err, size_t errcap)
{
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *item;
    int gai, n = 0;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    gai = getaddrinfo(endpoint->ws_host, NULL, &hints, &results);
    if (gai != 0) {
        dns_error_text(endpoint->ws_host, gai, err, errcap);
        return -1;
    }
    for (item = results; item != NULL && n < maxc; item = item->ai_next) {
        peer_endpoint cand = *endpoint;
        int dup = 0;
        int i;
        if (item->ai_family == AF_INET && item->ai_addr != NULL) {
            const struct sockaddr_in *sa =
                (const struct sockaddr_in *)item->ai_addr;
            cand.family = 4;
            cand.ipv4_host_order = ntohl(sa->sin_addr.s_addr);
            cand.scope_id = 0;
            memset(cand.ipv6_addr, 0, sizeof cand.ipv6_addr);
            if (!dial_ip_suitable(4, &cand.ipv4_host_order, NULL))
                continue;
        } else if (item->ai_family == AF_INET6 && item->ai_addr != NULL) {
            const struct sockaddr_in6 *sa6 =
                (const struct sockaddr_in6 *)item->ai_addr;
            static const uint8_t mapped_prefix[12] = {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF
            };
            uint8_t a16[16];
            memcpy(a16, &sa6->sin6_addr, sizeof a16);
            if (memcmp(a16, mapped_prefix, sizeof mapped_prefix) == 0) {
                cand.family = 4;
                cand.scope_id = 0;
                cand.ipv4_host_order =
                    ((uint32_t)a16[12] << 24) | ((uint32_t)a16[13] << 16) |
                    ((uint32_t)a16[14] << 8) | (uint32_t)a16[15];
                memset(cand.ipv6_addr, 0, sizeof cand.ipv6_addr);
                if (!dial_ip_suitable(4, &cand.ipv4_host_order, NULL))
                    continue;
            } else {
                cand.family = 6;
                cand.scope_id = sa6->sin6_scope_id;
                memcpy(cand.ipv6_addr, a16, sizeof a16);
                if (!dial_ip_suitable(6, NULL, cand.ipv6_addr))
                    continue;
            }
        } else {
            continue;
        }
        for (i = 0; i < n; i++) {
            if (cands[i].family == cand.family &&
                cands[i].scope_id == cand.scope_id &&
                (cand.family == 4
                     ? cands[i].ipv4_host_order == cand.ipv4_host_order
                     : memcmp(cands[i].ipv6_addr, cand.ipv6_addr,
                              sizeof cand.ipv6_addr) == 0)) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            cands[n++] = cand;
    }
    freeaddrinfo(results);
    if (n == 0) {
        if (err != NULL && errcap != 0)
            snprintf(err, errcap, "peer has no suitable addresses");
        return -1;
    }
    return n;
}

static int link_dial_once_single(ygg_node *owner,
                                 const peer_endpoint *endpoint,
                                 const char *sintf,
                                 iw_conn **conn_out,
                                 char *err_out, size_t errcap)
{
    struct iw_conn *raw = NULL;
    iw_conn *connection = NULL;
    char dial_err[512];
    *conn_out = NULL;
    if (err_out != NULL && errcap != 0)
        err_out[0] = '\0';
    dial_err[0] = '\0';

    switch (endpoint->scheme) {
    case YGG_LINK_UNIX: {
        char uerr[192];
        if (ygg_unix_connect(endpoint->unix_path, &connection, uerr,
                             sizeof uerr) != 0) {
            if (err_out != NULL)
                snprintf(err_out, errcap, "%s", uerr);
            return -1;
        }
        *conn_out = connection;
        return 0;
    }
    case YGG_LINK_SOCKS:
    case YGG_LINK_SOCKSTLS: {
        char target[300];
        char serr[192];
        if (endpoint->port == 0) {
            if (err_out != NULL) {
                char disp[300];
                go_addr_display(endpoint->ws_host, disp, sizeof disp);
                snprintf(err_out, errcap,
                         "address %s: missing port in address", disp);
            }
            return -1;
        }
        if (endpoint->family == 0) {
            /* try resolving the proxy host:port recorded in ws_host */
            peer_endpoint resolved = *endpoint;
            if (resolved.ws_host[0] != '\0') {
                char hp[300];
                snprintf(hp, sizeof hp, "%s", resolved.ws_host);
                if (parse_host_port(hp, 1, &resolved, 1))
                    raw = NULL;
            }
            if (resolved.family == 0) {
                if (err_out != NULL) {
                    if (endpoint->port == 0) {
                        char disp[300];
                        go_addr_display(endpoint->ws_host, disp,
                                        sizeof disp);
                        snprintf(err_out, errcap,
                                 "address %s: missing port in address",
                                 disp);
                    } else
                        snprintf(err_out, errcap, "no such host");
                }
                return -1;
            }
            if (endpoint_connect_bound(&resolved, &owner->stopping, sintf,
                                       &connection, dial_err,
                                       sizeof dial_err) != 0) {
                if (err_out != NULL) {
                    if (dial_err[0] != '\0' && endpoint->port != 0) {
                        char hostport[80];
                        link_format_hostport(&resolved, hostport,
                                             sizeof hostport);
                        snprintf(err_out, errcap, "socks connect tcp: dial tcp %s: %s",
                             hostport, dial_err);
                    } else
                        snprintf(err_out, errcap, "%s",
                                 dial_err[0] != '\0' ? dial_err
                                                    : "dial failed");
                }
                return -1;
            }
        } else if (endpoint_connect_bound(endpoint, &owner->stopping, sintf,
                                          &connection, dial_err,
                                          sizeof dial_err) != 0) {
            if (err_out != NULL) {
                if (dial_err[0] != '\0' && endpoint->port != 0) {
                    char hostport[80];
                    link_format_hostport(endpoint, hostport,
                                         sizeof hostport);
                    snprintf(err_out, errcap, "socks connect tcp: dial tcp %s: %s",
                             hostport, dial_err);
                } else
                    snprintf(err_out, errcap, "%s",
                             dial_err[0] != '\0' ? dial_err
                                                : "dial failed");
            }
            return -1;
        }
        (void)raw;
        if (endpoint->target_host[0] != '\0' &&
            strchr(endpoint->target_host, ':') != NULL &&
            endpoint->target_port != 0)
            snprintf(target, sizeof target, "[%s]:%u", endpoint->target_host,
                     (unsigned)endpoint->target_port);
        else if (endpoint->target_host[0] != '\0')
            snprintf(target, sizeof target, "%s:%u", endpoint->target_host,
                     (unsigned)endpoint->target_port);
        else
            target[0] = '\0';
        if (ygg_socks5_client(connection,
                              endpoint->proxy_user[0] != '\0'
                                  ? endpoint->proxy_user : NULL,
                              endpoint->proxy_pass[0] != '\0'
                                  ? endpoint->proxy_pass : NULL,
                              target, serr, sizeof serr) != 0) {
            /* ygg_socks5_client destroys the stream on failure. */
            if (err_out != NULL)
                snprintf(err_out, errcap, "%s", serr);
            return -1;
        }
        /* On success `connection` itself is the tunnelled stream. */
        if (endpoint->scheme == YGG_LINK_SOCKSTLS) {
            struct iw_conn *tls_conn = NULL;
            char tls_err[512];
            tls_err[0] = '\0';
            if (link_wrap_tls_client(owner, connection,
                                     endpoint->sni, &tls_conn,
                                     tls_err, sizeof tls_err) != 0) {
                if (err_out != NULL)
                    snprintf(err_out, errcap, "%s",
                             tls_err[0] != '\0' ? tls_err :
                                                   "TLS handshake failed");
                return -1;
            }
            connection = tls_conn;
        }
        *conn_out = connection;
        return 0;
    }
    case YGG_LINK_WS:
    case YGG_LINK_WSS: {
        peer_endpoint resolved = *endpoint;
        if (resolved.family == 0 && resolved.ws_host[0] != '\0') {
            char hp[300];
            snprintf(hp, sizeof hp, "%s", resolved.ws_host);
            (void)parse_host_port(hp, 1, &resolved, 1);
        }
        if (endpoint->port == 0 || resolved.port == 0) {
            if (err_out != NULL)
{
                    char disp[300];
                    go_addr_display(endpoint->ws_host, disp,
                                    sizeof disp);
                    snprintf(err_out, errcap,
                             "address %s: missing port in address",
                             disp);
                }
            return -1;
        }
        if (resolved.family == 0) {
            if (err_out != NULL)
                snprintf(err_out, errcap, "no such host");
            return -1;
        }
        if (endpoint_connect_bound(&resolved, &owner->stopping, sintf,
                                   &connection, dial_err,
                                   sizeof dial_err) != 0) {
            if (err_out != NULL) {
                if (endpoint->port == 0) {
                    /* Go findSuitableIP SplitHostPort error
                     * (bare, before any dial). */
                    snprintf(err_out, errcap, "%s",
                             dial_err[0] != '\0' ? dial_err
                                             : "dial failed");
                } else if (dial_err[0] != '\0') {
                    /* Go coder/websocket: the TCP dial error
                     * surfaces inside the net/http Get error,
                     * addressed by candidate IP:port. */
                    char hostport[80];
                    link_format_hostport(&resolved, hostport,
                                         sizeof hostport);
                    snprintf(err_out, errcap,
                             "failed to WebSocket dial: failed to "
                             "send handshake request: Get "
                             "\"%s://%s%s\": dial tcp %s: %s",
                             endpoint->scheme == YGG_LINK_WSS
                                 ? "https" : "http",
                             hostport,
                             (endpoint->ws_path[0] != '\0' &&
                              strcmp(endpoint->ws_path, "/") != 0)
                                 ? endpoint->ws_path : "",
                             hostport, dial_err);
                } else
                    snprintf(err_out, errcap, "dial failed");
            }
            return -1;
        }
        if (endpoint->scheme == YGG_LINK_WSS) {
            struct iw_conn *tls_conn = NULL;
            char sni[544];
            snprintf(sni, sizeof sni, "%s",
                     endpoint->sni[0] != '\0' ? endpoint->sni
                                               : endpoint->ws_host);
            {
                char *colon = strrchr(sni, ':');
                if (colon != NULL && strchr(sni, ':') == colon)
                    *colon = '\0'; /* strip :port from SNI */
            }
            {
                char tls_err[512];
                tls_err[0] = '\0';
                if (link_wrap_tls_client(owner, connection, sni, &tls_conn,
                                         tls_err, sizeof tls_err) != 0) {
                    if (err_out != NULL) {
                        char hp[80];
                        link_format_hostport(&resolved, hp, sizeof hp);
                        snprintf(err_out, errcap,
                                 "failed to WebSocket dial: failed to "
                                 "send handshake request: Get "
                                 "\"https://%s%s\": %s",
                                 hp,
                                 (endpoint->ws_path[0] != '\0' &&
                                  strcmp(endpoint->ws_path, "/") != 0) ?
                                     endpoint->ws_path : "",
                                 tls_err[0] != '\0' ? tls_err :
                                                       "TLS handshake failed");
                    }
                    return -1;
                }
            }
            connection = tls_conn;
        }
        {
            struct iw_conn *ws_conn = NULL;
            char wserr[512];
            char hosthdr[300];
            wserr[0] = '\0';
            /* ws_host is the bare host; Go's Host header and
             * error URLs carry host:port (bracketed v6). */
            if (endpoint->port != 0 &&
                strchr(endpoint->ws_host, ':') != NULL &&
                endpoint->ws_host[0] != '[')
                snprintf(hosthdr, sizeof hosthdr, "[%s]:%u",
                         endpoint->ws_host,
                         (unsigned)endpoint->port);
            else if (endpoint->port != 0)
                snprintf(hosthdr, sizeof hosthdr, "%s:%u",
                         endpoint->ws_host,
                         (unsigned)endpoint->port);
            else
                snprintf(hosthdr, sizeof hosthdr, "%s",
                         endpoint->ws_host);
            if (ygg_ws_client_ex(connection, hosthdr,
                                 endpoint->ws_path,
                                 endpoint->scheme == YGG_LINK_WSS,
                                 &ws_conn, wserr, sizeof wserr) != 0) {
                if (err_out != NULL)
                    snprintf(err_out, errcap, "%s",
                             wserr[0] != '\0' ? wserr
                                             : "websocket handshake failed");
                return -1;
            }
            connection = ws_conn;
        }
        *conn_out = connection;
        return 0;
    }
    case YGG_LINK_QUIC: {
        /* quic://HOST:PORT — QUIC v1 + TLS 1.3, one bidirectional stream
         * carrying the yggdrasil link (Go link_quic.go dial). */
        uint8_t addr16[16];
        int is_v6;
        char qerr[192];
        char hostport[80];
        const char *sni = NULL;
        peer_endpoint resolved = *endpoint;
        link_format_hostport(endpoint, hostport, sizeof hostport);
        if (resolved.family == 0 && resolved.ws_host[0] != '\0' &&
            resolved.port != 0) {
            char hp[300];
            snprintf(hp, sizeof hp, "%s:%u", resolved.ws_host,
                     (unsigned)resolved.port);
            (void)parse_host_port(hp, 1, &resolved, 1);
        }
        if (resolved.family == 6) {
            memcpy(addr16, resolved.ipv6_addr, 16);
            is_v6 = 1;
        } else if (resolved.family == 4) {
            memset(addr16, 0, 10);
            addr16[10] = 0xff;
            addr16[11] = 0xff;
            addr16[12] = (uint8_t)(resolved.ipv4_host_order >> 24);
            addr16[13] = (uint8_t)(resolved.ipv4_host_order >> 16);
            addr16[14] = (uint8_t)(resolved.ipv4_host_order >> 8);
            addr16[15] = (uint8_t)resolved.ipv4_host_order;
            is_v6 = 0;
        } else if (endpoint->port != 0) {
            if (err_out != NULL)
                snprintf(err_out, errcap,
                         "dial quic %s: no such host", hostport);
            return -1;
        }
        if (endpoint->port == 0) {
            if (err_out != NULL)
{
                    char disp[300];
                    go_addr_display(endpoint->ws_host, disp,
                                    sizeof disp);
                    snprintf(err_out, errcap,
                             "address %s: missing port in address",
                             disp);
                }
            return -1;
        }
        if (endpoint->sni[0] != '\0')
            sni = endpoint->sni;
        else if (endpoint->ws_host[0] != '\0')
            sni = endpoint->ws_host;
        qerr[0] = '\0';
        if (ygg_quic_dial(owner->tls_cfg, is_v6, addr16,
                          endpoint->scope_id, endpoint->port, sni,
                          &connection, qerr, sizeof qerr) != 0) {
            if (err_out != NULL)
                snprintf(err_out, errcap, "dial quic %s: %s", hostport,
                         qerr[0] != '\0' ? qerr : "handshake failed");
            return -1;
        }
        *conn_out = connection;
        return 0;
    }
    case YGG_LINK_KCP: {
        /* kcp://HOST:PORT — C-only extension (no Go counterpart):
         * KCP stream over one bound UDP socket (udp_link.c). */
        char kerr[192];
        char hostport[80];
        peer_endpoint resolved = *endpoint;
        link_format_hostport(endpoint, hostport, sizeof hostport);
        if (resolved.family == 0 && resolved.ws_host[0] != '\0' &&
            resolved.port != 0) {
            char hp[300];
            snprintf(hp, sizeof hp, "%s:%u", resolved.ws_host,
                     (unsigned)resolved.port);
            (void)parse_host_port(hp, 1, &resolved, 1);
        }
        if (resolved.family != 4 && resolved.family != 6) {
            if (err_out != NULL)
                snprintf(err_out, errcap,
                         "dial kcp %s: no such host", hostport);
            return -1;
        }
        if (endpoint->port == 0) {
            if (err_out != NULL)
                snprintf(err_out, errcap,
                         "dial kcp %s: missing port in address", hostport);
            return -1;
        }
        kerr[0] = '\0';
        if (resolved.family == 6) {
            if (ygg_udp_dial6(resolved.ipv6_addr, resolved.scope_id,
                              resolved.port, &connection, kerr,
                              sizeof kerr) != 0) {
                if (err_out != NULL)
                    snprintf(err_out, errcap, "dial kcp %s: %s", hostport,
                             kerr[0] != '\0' ? kerr : "connect failed");
                return -1;
            }
        } else {
            if (ygg_udp_dial4(resolved.ipv4_host_order, resolved.port,
                              &connection, kerr, sizeof kerr) != 0) {
                if (err_out != NULL)
                    snprintf(err_out, errcap, "dial kcp %s: %s", hostport,
                             kerr[0] != '\0' ? kerr : "connect failed");
                return -1;
            }
        }
        *conn_out = connection;
        return 0;
    }
    default:
        break;
    }
    /* tcp/tls */
    {
        peer_endpoint resolved = *endpoint;
        const peer_endpoint *dial_ep = endpoint;
        if (resolved.family == 0 && resolved.ws_host[0] != '\0' &&
            resolved.port != 0) {
            char hp[300];
            snprintf(hp, sizeof hp, "%s:%u", resolved.ws_host,
                     (unsigned)resolved.port);
            if (parse_host_port(hp, 1, &resolved, 1))
                dial_ep = &resolved;
        }
        if (endpoint_connect_bound(dial_ep, &owner->stopping, sintf, &connection,
                                   dial_err, sizeof dial_err) != 0) {
        if (err_out != NULL) {
            char hostport[80];
            const char *reason = dial_err[0] != '\0' ? dial_err : "connect failed";
            char reason_low[192];
            snprintf(reason_low, sizeof reason_low, "%s", reason);
            if (reason_low[0] >= 'A' && reason_low[0] <= 'Z')
                reason_low[0] = (char)(reason_low[0] - 'A' + 'a');
            if (strncmp(reason_low, "dial tcp ", 9) == 0) {
                /* Bound-source dial already in full Go OpError form. */
                snprintf(err_out, errcap, "%s", reason_low);
            } else if (endpoint->port == 0) {
                /* Go findSuitableIP SplitHostPort error, bare. */
                snprintf(err_out, errcap, "%s", reason_low);
            } else {
                /* Go: dial tcp 127.0.0.1:1: connect: connection
                 * refused (also for tls:// — the TCP dialer
                 * errors, TLS wraps afterwards). */
                link_format_hostport(endpoint, hostport,
                                     sizeof hostport);
                snprintf(err_out, errcap, "dial tcp %s: %s",
                         hostport, reason_low);
            }
        }
            return -1;
        }
    }
    if (endpoint->use_tls) {
        struct iw_conn *tls_conn = NULL;
        char tls_err[512];
        tls_err[0] = '\0';
        if (link_wrap_tls_client(owner, connection, endpoint->sni,
                                 &tls_conn, tls_err, sizeof tls_err) != 0) {
            if (err_out != NULL)
                snprintf(err_out, errcap, "%s",
                         tls_err[0] != '\0' ? tls_err :
                                               "TLS handshake failed");
            return -1;
        }
        connection = tls_conn;
    }
    *conn_out = connection;
    return 0;
}

/* Go links.findSuitableIP contract: resolve the peer host
 * (literal or DNS name), drop unsuitable addresses
 * (unspecified, multicast, the 200::/7 PeerFilter range), then
 * try each remaining address in order; the last error wins.
 * DNS failures and "no suitable addresses" are bare errors.
 * UNIX/KCP endpoints and missing-port URIs keep the legacy
 * single-attempt path (and its per-scheme error texts). */
static int link_dial_once(ygg_node *owner, const peer_endpoint *endpoint,
                          const char *sintf, iw_conn **conn_out,
                          char *err_out, size_t errcap)
{
    peer_endpoint cands[64];
    int ncand, i;
    char last_err[512];
    if (err_out != NULL && errcap != 0)
        err_out[0] = '\0';
    if (endpoint->scheme == YGG_LINK_UNIX ||
        endpoint->scheme == YGG_LINK_KCP || endpoint->port == 0)
        return link_dial_once_single(owner, endpoint, sintf, conn_out,
                                     err_out, errcap);
    if (endpoint->family == 4 || endpoint->family == 6) {
        if (!dial_ip_suitable(endpoint->family,
                              &endpoint->ipv4_host_order,
                              endpoint->ipv6_addr)) {
            if (err_out != NULL)
                snprintf(err_out, errcap,
                         "peer has no suitable addresses");
            return -1;
        }
        if (endpoint->family == 6 &&
            dial_is_linklocal6(endpoint->ipv6_addr)) {
            /* Go dialerFor: the zone comes from sintf only;
             * a URI %zone is dropped by LookupIP. */
            if (sintf == NULL || sintf[0] == '\0') {
                if (err_out != NULL)
                    snprintf(err_out, errcap,
                             "link-local address requires a zone");
                return -1;
            }
            {
                peer_endpoint cand = *endpoint;
                uint32_t scope = 0;
                if (resolve_scope(sintf, &scope))
                    cand.scope_id = scope;
                return link_dial_once_single(owner, &cand, sintf,
                                             conn_out, err_out,
                                             errcap);
            }
        }
        return link_dial_once_single(owner, endpoint, sintf, conn_out,
                                     err_out, errcap);
    }
    if (endpoint->family != 0 || endpoint->ws_host[0] == '\0')
        return link_dial_once_single(owner, endpoint, sintf, conn_out,
                                     err_out, errcap);
    ncand = build_dial_candidates(endpoint, cands, 64, err_out, errcap);
    if (ncand < 0)
        return -1;
    last_err[0] = '\0';
    for (i = 0; i < ncand; i++) {
        char attempt_err[512];
        int rc;
        attempt_err[0] = '\0';
        if (cands[i].family == 6 &&
            dial_is_linklocal6(cands[i].ipv6_addr)) {
            if (sintf == NULL || sintf[0] == '\0') {
                snprintf(last_err, sizeof last_err,
                         "link-local address requires a zone");
                continue;
            }
            {
                uint32_t scope = 0;
                if (resolve_scope(sintf, &scope))
                    cands[i].scope_id = scope;
            }
        }
        rc = link_dial_once_single(owner, &cands[i], sintf, conn_out,
                                   attempt_err, sizeof attempt_err);
        if (rc == 0)
            return 0;
        snprintf(last_err, sizeof last_err, "%s",
                 attempt_err[0] != '\0' ? attempt_err : "dial failed");
    }
    if (err_out != NULL)
        snprintf(err_out, errcap, "%s",
                 last_err[0] != '\0' ? last_err : "dial failed");
    return -1;
}

static void *dial_record_worker(void *argument)
{
    link_record *rec = (link_record *)argument;
    ygg_node *owner = rec->owner;
    peer_endpoint endpoint = rec->endpoint;
    uint32_t backoff_ms = 2000u;
    char hostport[64];
    char message[512];
    link_format_hostport(&endpoint, hostport, sizeof hostport);
    while (!owner->stopping && rec->want &&
           !iw_packetconn_is_closed(owner->packetconn)) {
        iw_conn *connection = NULL;
        iw_pubkey peer_key;
        uint8_t priority = 0;
        char hs_error[512];
        int session_result;
        int handshake_result;
        int self_connect = 0;
        if (!rec->has_endpoint) {
            if (rec->ephemeral) {
                /* Go ephemeral links never linger: drop the entry. */
                iw_mutex_lock(owner->links_lock);
                rec->removed = 1;
                rec->want = 0;
                iw_mutex_unlock(owner->links_lock);
                break;
            }
            /* URI accepted but not dialable: keep the record, retry slowly. */
            wait_before_retry_link(rec, 20000u);
            continue;
        }
        {
            char dial_error[512];
            dial_error[0] = '\0';
            if (link_dial_once(owner, &endpoint, rec->sintf, &connection,
                               dial_error, sizeof dial_error) != 0) {
                snprintf(message, sizeof message, "%s",
                         dial_error[0] != '\0' ? dial_error : "connect failed");
                link_set_error(rec, message);
                node_log(owner, YGG_NODE_LOG_DEBUG, 0, "Link %s error: %s",
                         hostport, message);
            }
        }
        if (connection == NULL) {
            /* dial failed — fall through to backoff below */
        } else if (owner->stopping) {
            close_connection(connection);
            break;
        } else if ((handshake_result =
                        complete_peer_handshake(owner, connection, &endpoint, 0,
                                                &peer_key, &priority,
                                                hs_error,
                                                sizeof hs_error)) != 1) {
            if (handshake_result == 2) {
                /* 0.5.16 (c3a16d8): ErrLinkToSelf is permanent — stop
                 * automatic retries for this peer. */
                self_connect = 1;
                /* Go: last_error is ErrLinkToSelf's text verbatim. */
                snprintf(message, sizeof message,
                         "node cannot connect to self");
                link_set_error(rec, message);
                close_connection(connection);
            } else {
                /* Go last_error is the handler error verbatim (F-32). */
                snprintf(message, sizeof message, "%s",
                         hs_error[0] != '\0' ? hs_error :
                             "dial tcp link handshake failed");
                link_set_error(rec, message);
                close_connection(connection);
            }
        } else {
            /* 0.5.16 (cdc123b): don't register a connection whose record
             * was removed while the dial was in flight. */
            node_fill_link_names(rec, connection, &endpoint, &peer_key);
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
            node_log_disconnected(rec, session_result);
            if (session_result != 0 && session_result != IW_ERR_CLOSED)
                node_log(owner, YGG_NODE_LOG_DEBUG, 0, "Link %s error: %s",
                         hostport, node_iw_error_name(session_result));
            if (owner->stopping ||
                iw_packetconn_is_closed(owner->packetconn))
                break;
            backoff_ms = 2000u;
        }
        if (rec->ephemeral) {
            /* Go linkTypeEphemeral: after a failed dial, a failed
             * handshake, or a disconnect the entry is deleted; the
             * next multicast beacon re-adds it. It must not linger
             * Down retrying a dead port like a persistent peer. */
            iw_mutex_lock(owner->links_lock);
            rec->removed = 1;
            rec->want = 0;
            iw_mutex_unlock(owner->links_lock);
            break;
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
        if (listener->kind == 1) {
            /* ws:// listener: the accept call performs the HTTP upgrade */
            int r = ygg_ws_listener_accept(listener->ws, &connection, 200);
            if (r < 0)
                break;   /* listener closed */
            if (r == 0)
                continue; /* timeout — re-check stopping */
        } else if (listener->kind == 2) {
            int r = ygg_unix_listener_accept(listener->unix_l, &connection,
                                             200);
            if (r < 0)
                break;
            if (r == 0)
                continue;
        } else if (listener->kind == 3) {
            int r = ygg_quic_listener_accept(listener->quic, &connection,
                                             200);
            if (r < 0)
                break;
            if (r == 0)
                continue;
        } else if (listener->kind == 4) {
            int r = ygg_udp_accept(listener->kcp, &connection, 200);
            if (r < 0)
                break;
            if (r == 0)
                continue;
        } else {
            /* Timed accept (unlike the other kinds it used to block in
             * accept() forever: close() does not wake a blocked accept
             * on Linux, so node shutdown hung in join_workers). */
            int r = iw_tcp_accept_timeout(listener->socket, &connection,
                                          200);
            if (r < 0) {
                if (owner->stopping)
                    break;
                iw_sleep_ms(50);
                continue;
            }
            if (r == 0)
                continue; /* timeout — re-check stopping */
        }
        if (owner->stopping) {
            close_connection(connection);
            break;
        }
        /* start_peer_connection consumes the connection either way. */
        (void)start_peer_connection(owner, connection, &listener->endpoint);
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
        if (listener->kind != 0 || listener->socket == NULL ||
            listener->endpoint.port == 0)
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

/* POSIX: writing to a socket the peer already closed must fail with
 * EPIPE, never kill the process. The Go runtime ignores SIGPIPE for
 * network fds; on Windows there is no SIGPIPE at all. Without this,
 * np_writer/tls close_notify during node shutdown terminates the whole
 * process on Linux (observed as RC=141 in test_ygg_link_peering). */
static void node_ignore_sigpipe(void)
{
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
}

/* LogLookups logger (Go admin/options.go logLookups): record the
 * latest lookup per source key. Called from the pathfinder under the
 * core lock; takes only lookups_lock, so no lock inversion. */
static void node_lookup_log(void *ctx, const iw_pubkey *key,
                            const uint64_t *path, size_t path_len,
                            const iw_pubkey *target)
{
    ygg_node *node = (ygg_node *)ctx;
    size_t i, n;
    (void)target; /* Go's admin logger ignores Target */
    if (node == NULL || node->lookups_lock == NULL || key == NULL)
        return;
    iw_mutex_lock(node->lookups_lock);
    for (i = 0; i < node->lookups_count; i++) {
        if (memcmp(node->lookups[i].key, key->b, 32) == 0)
            break;
    }
    if (i == node->lookups_count) {
        if (node->lookups_count == node->lookups_cap) {
            size_t ncap = node->lookups_cap != 0 ?
                          node->lookups_cap * 2 : 16;
            ygg_lookup_info *nl = (ygg_lookup_info *)realloc(
                node->lookups, ncap * sizeof *nl);
            if (nl == NULL) {
                iw_mutex_unlock(node->lookups_lock);
                return;
            }
            node->lookups = nl;
            node->lookups_cap = ncap;
        }
        node->lookups_count++;
    }
    memset(&node->lookups[i], 0, sizeof node->lookups[i]);
    memcpy(node->lookups[i].key, key->b, 32);
    n = path_len < 16 ? path_len : 16;
    if (path != NULL && n > 0)
        memcpy(node->lookups[i].path, path, n * sizeof(uint64_t));
    node->lookups[i].path_len = n;
    node->lookups[i].time_unix = (int64_t)(iw_now_ms() / 1000u);
    iw_mutex_unlock(node->lookups_lock);
}

int ygg_node_log_lookups(const ygg_node *node)
{
    return node != NULL && node->lookups_lock != NULL;
}

size_t ygg_node_lookup_infos(ygg_node *node, ygg_lookup_info *out,
                             size_t cap)
{
    size_t i, w, n, copied;
    int64_t now;
    if (node == NULL || node->lookups_lock == NULL)
        return 0;
    now = (int64_t)(iw_now_ms() / 1000u);
    iw_mutex_lock(node->lookups_lock);
    n = node->lookups_count;
    copied = 0;
    if (out != NULL) {
        copied = n < cap ? n : cap;
        if (copied > 0)
            memcpy(out, node->lookups, copied * sizeof *out);
        /* Go: entries older than 24h are deleted during the read
         * but still included in this response. */
        w = 0;
        for (i = 0; i < n; i++) {
            if (now - node->lookups[i].time_unix <= 24 * 3600)
                node->lookups[w++] = node->lookups[i];
        }
        node->lookups_count = w;
        iw_mutex_unlock(node->lookups_lock);
        return copied;
    }
    iw_mutex_unlock(node->lookups_lock);
    return n;
}

ygg_node_result ygg_node_create(const ygg_config *config, ygg_node **node_out,
                                ygg_node_error *error)
{
    ygg_node *owner;
    size_t i;
    uint64_t packet_mtu;

    node_ignore_sigpipe();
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
        if (!decode_allowed_key(config->allowed_public_keys.items[i],
                                &allowed)) {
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
            char perr[160];
            uri_parse_result pr = parse_peer_uri_ex(
                config->peers.items[i], 0, 0, &owner->peers[peer_index],
                NULL, 0, perr, sizeof perr);
            if (pr != URI_OK) {
                if (pr == URI_ERR_PARSE) {
                    char full[384];
                    snprintf(full, sizeof full,
                             "unable to parse peering URI: parse \"%s\": %s",
                             config->peers.items[i], perr);
                    set_error(error, "Peers", full);
                } else {
                    set_error(error, "Peers", perr);
                }
                goto fail;
            }
            peer_index++;
        }
        for (i = 0; i < config->interface_peers_count; i++) {
            size_t j;
            const ygg_config_string_list *list =
                &config->interface_peers[i].peers;
            for (j = 0; j < list->count; j++) {
                char perr[160];
                uri_parse_result pr = parse_peer_uri_ex(
                    list->items[j], 0, 0, &owner->peers[peer_index],
                    NULL, 0, perr, sizeof perr);
                if (pr != URI_OK) {
                    if (pr == URI_ERR_PARSE) {
                        char full[384];
                        snprintf(full, sizeof full,
                                 "unable to parse peering URI: parse "
                                 "\"%s\": %s",
                                 list->items[j], perr);
                        set_error(error, "InterfacePeers", full);
                    } else {
                        set_error(error, "InterfacePeers", perr);
                    }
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
                                        0, 1, 0);
            if (rec != NULL) {
                char stripped[256];
                uri_strip_query(config->peers.items[i], stripped,
                                sizeof stripped);
                snprintf(rec->uri, sizeof rec->uri, "%s", stripped);
            }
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
                                            0, 1, 0);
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
        char lerr[160];
        node_listener *listener = &owner->listeners[i];
        uri_parse_result lpr;
        listener->owner = owner;
        listener->uri = strdup(config->listen.items[i]);
        if (listener->uri == NULL) {
            set_error(error, "Listen", "out of memory for listener URI");
            goto fail;
        }
        /* Go: bad listen URIs never fail core.New; they are logged and
         * ignored ("Invalid listener URI ...") or fail to start at
         * listen time ("Failed to start listener ..."). Classification
         * happens here; the log lines are emitted by ygg_node_start. */
        lpr = parse_peer_uri_ex(config->listen.items[i], 1, 1, &parsed,
                                NULL, 0, lerr, sizeof lerr);
        if (lpr == URI_ERR_PARSE) {
            listener->kind = -1; /* invalid URI: log + ignore */
            continue;
        }
        if (lpr == URI_ERR_LINK) {
            listener->kind = -2; /* link-layer rejection text */
            snprintf(listener->link_err, sizeof listener->link_err, "%s",
                     lerr);
            continue;
        }
        if (parsed.scheme == YGG_LINK_WS ||
            parsed.scheme == YGG_LINK_UNIX) {
            listener->kind = parsed.scheme == YGG_LINK_WS ? 1 : 2;
            if (parsed.scheme == YGG_LINK_UNIX)
                snprintf(listener->unix_path,
                         sizeof listener->unix_path, "%s",
                         parsed.unix_path);
        } else if (parsed.scheme == YGG_LINK_QUIC) {
            listener->kind = 3;
        } else if (parsed.scheme == YGG_LINK_KCP) {
            listener->kind = 4;
        }
        listener->endpoint = parsed;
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
    if (config->log_lookups) {
        owner->lookups_lock = iw_mutex_create();
        if (owner->lookups_lock == NULL) {
            set_error(error, "LogLookups",
                      "could not create lookup log lock");
            goto fail;
        }
        iw_debug_set_lookup_logger((iw_core *)owner->packetconn,
                                   node_lookup_log, owner);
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
                /* Go only records ErrLinkToSelf at dial time; a peer pin
                 * of our own key is not a create-time error. */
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
    /* Go Core.MTU(): min(PacketConn.MTU()-1, 65535) */
    owner->core_mtu = owner->mtu > 65535u ? 65535u : owner->mtu;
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
    {
        int ni_rc = nodeinfo_build(owner);
        if (ni_rc == -2) {
            set_error(error, "NodeInfo",
                      "error setting node info: NodeInfo exceeds max "
                      "length of 16384 bytes");
            goto fail;
        }
        if (ni_rc != 0) {
            set_error(error, "NodeInfo", "could not serialize NodeInfo");
            goto fail;
        }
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

/* Go core listener pre-start validation: out-of-range numeric ports and
 * unresolvable hostnames fail with "Failed to start listener ...".
 * Returns 1 when the failure was logged (caller continues). */
static int listener_precheck_failed(ygg_node *node, node_listener *listener,
                                    const char *network)
{
    peer_endpoint *ep = &listener->endpoint;
    char porttext[24];
    unsigned long pval = 0;
    if (listener_port_value(listener->uri, porttext, sizeof porttext,
                            &pval) &&
        pval > 65535ul) {
        node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                 "Failed to start listener \"%s\": listen %s: address "
                 "%s: invalid port",
                 listener->uri, network, porttext);
        return 1;
    }
    if (ep->family == 0) {
        char hostname[256];
        uint32_t ip4 = 0;
        snprintf(hostname, sizeof hostname, "%s", ep->ws_host);
        if (hostname[0] != '\0') {
            if (hostname[0] == '[') {
                /* bracketed literal carries no resolvable hostname */
                char *cb = strchr(hostname, ']');
                if (cb != NULL) {
                    memmove(hostname, hostname + 1,
                            (size_t)(cb - (hostname + 1)));
                    hostname[cb - (hostname + 1)] = '\0';
                }
            } else {
                char *c = strrchr(hostname, ':');
                if (c != NULL && c[1] != '\0') {
                    const char *q;
                    int digits = 1;
                    for (q = c + 1; *q != '\0'; q++)
                        if (!isdigit((unsigned char)*q))
                            digits = 0;
                    if (digits)
                        *c = '\0';
                }
            }
            if (hostname[0] != '\0') {
                if (resolve_ipv4(hostname, &ip4)) {
                    ep->ipv4_host_order = ip4;
                    ep->family = 4;
                } else {
                    node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                             "Failed to start listener \"%s\": listen %s: "
                             "lookup %s: no such host",
                             listener->uri, network, hostname);
                    return 1;
                }
            }
        }
    }
    return 0;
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
        if (listener->kind == -1) {
            node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                     "Invalid listener URI \"%s\" specified, ignoring",
                     listener->uri);
            continue;
        }
        if (listener->kind == -2) {
            node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                     "Failed to start listener \"%s\": %s",
                     listener->uri, listener->link_err);
            continue;
        }
        if (listener->kind == 1) {
            /* ws:// listener */
            int lrc;
            const char *origin_ptrs[16];
            size_t oi;
            for (oi = 0; oi < listener->endpoint.ws_origin_count && oi < 16;
                 oi++)
                origin_ptrs[oi] = listener->endpoint.ws_origins[oi];
            if (listener_precheck_failed(node, listener, "tcp"))
                continue;
            if (listener->endpoint.family == 6)
                lrc = ygg_ws_listen6(listener->endpoint.ipv6_addr,
                                     listener->endpoint.scope_id,
                                     listener->endpoint.port,
                                     origin_ptrs,
                                     listener->endpoint.ws_origin_count,
                                     &listener->ws);
            else
                lrc = ygg_ws_listen(listener->endpoint.ipv4_host_order,
                                    listener->endpoint.port,
                                    origin_ptrs,
                                    listener->endpoint.ws_origin_count,
                                    &listener->ws);
            if (lrc != 0) {
                char addrbuf[128];
                char ebuf[128];
                int oe = capture_os_error();
                format_endpoint_addr(&listener->endpoint, 0, addrbuf,
                                     sizeof addrbuf);
                go_errno_text(oe, ebuf, sizeof ebuf);
                node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                         "Failed to start listener \"%s\": listen tcp %s: "
                         "bind: %s",
                         listener->uri, addrbuf, ebuf);
                continue;
            }
            listener->endpoint.port = ygg_ws_listener_port(listener->ws);
            if (listener->endpoint.port == 0 ||
                !start_worker(node, listener_worker, listener,
                              WORKER_LISTENER)) {
                set_error(error, "Listen",
                          "could not start WS peer accept worker");
                return YGG_NODE_ERR_RUNTIME;
            }
            {
                char addrbuf[128];
                format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                     sizeof addrbuf);
                node_log(node, YGG_NODE_LOG_INFO, 1,
                         "WS listener started on %s", addrbuf);
            }
            continue;
        }
        if (listener->kind == 2) {
            char uerr[192];
            if (ygg_unix_listen(listener->unix_path, &listener->unix_l,
                                uerr, sizeof uerr) != 0) {
                char ebuf[128];
                int oe = capture_os_error();
                if (oe != 0)
                    go_errno_text(oe, ebuf, sizeof ebuf);
                else
                    snprintf(ebuf, sizeof ebuf, "%s", uerr);
                node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                         "Failed to start listener \"%s\": listen unix "
                         "%s: bind: %s",
                         listener->uri, listener->unix_path, ebuf);
                continue;
            }
            if (!start_worker(node, listener_worker, listener,
                              WORKER_LISTENER)) {
                set_error(error, "Listen",
                          "could not start unix peer accept worker");
                return YGG_NODE_ERR_RUNTIME;
            }
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "UNIX listener started on %s", listener->unix_path);
            continue;
        }
        if (listener->kind == 3) {
            char qerr[192];
            if (listener_precheck_failed(node, listener, "udp"))
                continue;
            const uint8_t *addr16 = listener->endpoint.family == 6 ?
                listener->endpoint.ipv6_addr : NULL;
            uint8_t v4mapped[16];
            if (addr16 == NULL) {
                memset(v4mapped, 0, 10);
                v4mapped[10] = 0xff;
                v4mapped[11] = 0xff;
                v4mapped[12] = (uint8_t)(listener->endpoint.ipv4_host_order >> 24);
                v4mapped[13] = (uint8_t)(listener->endpoint.ipv4_host_order >> 16);
                v4mapped[14] = (uint8_t)(listener->endpoint.ipv4_host_order >> 8);
                v4mapped[15] = (uint8_t)listener->endpoint.ipv4_host_order;
                addr16 = v4mapped;
            }
            if (ygg_quic_listen(node->tls_cfg,
                                listener->endpoint.family == 6, addr16,
                                listener->endpoint.scope_id,
                                listener->endpoint.port, &listener->quic,
                                qerr, sizeof qerr) != 0) {
                char addrbuf[128];
                char ebuf[192];
                int oe = capture_os_error();
                format_endpoint_addr(&listener->endpoint, 0, addrbuf,
                                     sizeof addrbuf);
                if (oe != 0) {
                    char tbuf[128];
                    go_errno_text(oe, tbuf, sizeof tbuf);
                    snprintf(ebuf, sizeof ebuf, "bind: %s", tbuf);
                } else if (qerr[0] != '\0') {
                    snprintf(ebuf, sizeof ebuf, "%s", qerr);
                } else {
                    snprintf(ebuf, sizeof ebuf, "bind: unknown error");
                }
                node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                         "Failed to start listener \"%s\": listen udp %s: "
                         "%s",
                         listener->uri, addrbuf, ebuf);
                continue;
            }
            listener->endpoint.port = ygg_quic_listener_port(listener->quic);
            if (listener->endpoint.port == 0 ||
                !start_worker(node, listener_worker, listener,
                              WORKER_LISTENER)) {
                set_error(error, "Listen",
                          "could not start QUIC peer accept worker");
                return YGG_NODE_ERR_RUNTIME;
            }
            {
                char addrbuf[128];
                format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                     sizeof addrbuf);
                node_log(node, YGG_NODE_LOG_INFO, 1,
                         "QUIC listener started on %s", addrbuf);
            }
            continue;
        }
        if (listener->kind == 4) {
            /* kcp:// listener (C extension) */
            char kerr[192];
            int lrc;
            if (listener_precheck_failed(node, listener, "udp"))
                continue;
            kerr[0] = '\0';
            if (listener->endpoint.family == 6)
                lrc = ygg_udp_listen6(listener->endpoint.ipv6_addr,
                                      listener->endpoint.scope_id,
                                      listener->endpoint.port,
                                      &listener->kcp, kerr, sizeof kerr);
            else
                lrc = ygg_udp_listen4(listener->endpoint.ipv4_host_order,
                                      listener->endpoint.port,
                                      &listener->kcp, kerr, sizeof kerr);
            if (lrc != 0) {
                char addrbuf[128];
                char ebuf[192];
                int oe = capture_os_error();
                format_endpoint_addr(&listener->endpoint, 0, addrbuf,
                                     sizeof addrbuf);
                if (oe != 0) {
                    char tbuf[128];
                    go_errno_text(oe, tbuf, sizeof tbuf);
                    snprintf(ebuf, sizeof ebuf, "bind: %s", tbuf);
                } else if (kerr[0] != '\0') {
                    snprintf(ebuf, sizeof ebuf, "%s", kerr);
                } else {
                    snprintf(ebuf, sizeof ebuf, "bind: unknown error");
                }
                node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                         "Failed to start listener \"%s\": listen udp %s: "
                         "%s",
                         listener->uri, addrbuf, ebuf);
                continue;
            }
            listener->endpoint.port = ygg_udp_listen_port(listener->kcp);
            if (listener->endpoint.port == 0 ||
                !start_worker(node, listener_worker, listener,
                              WORKER_LISTENER)) {
                set_error(error, "Listen",
                          "could not start KCP peer accept worker");
                return YGG_NODE_ERR_RUNTIME;
            }
            {
                char addrbuf[128];
                format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                     sizeof addrbuf);
                node_log(node, YGG_NODE_LOG_INFO, 1,
                         "KCP listener started on %s", addrbuf);
            }
            continue;
        }
        if (listener_precheck_failed(node, listener, "tcp"))
            continue;
        if (endpoint_listen(&listener->endpoint, &listener->socket) != 0) {
            char addrbuf[128];
            char ebuf[128];
            int oe = capture_os_error();
            format_endpoint_addr(&listener->endpoint, 0, addrbuf,
                                 sizeof addrbuf);
            go_errno_text(oe, ebuf, sizeof ebuf);
            node_log(node, YGG_NODE_LOG_ALWAYS, 0,
                     "Failed to start listener \"%s\": listen tcp %s: "
                     "bind: %s",
                     listener->uri, addrbuf, ebuf);
            continue;
        }
        listener->endpoint.port = iw_tcp_listener_port(listener->socket);
        if (listener->endpoint.port == 0 ||
            !start_worker(node, listener_worker, listener, WORKER_LISTENER)) {
            set_error(error, "Listen", "could not start peer accept worker");
            return YGG_NODE_ERR_RUNTIME;
        }
        {
            char addrbuf[128];
            format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                 sizeof addrbuf);
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "%s listener started on %s",
                     listener->endpoint.use_tls ? "TLS" : "TCP", addrbuf);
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
    if (!node->tun_deferred)
        (void)node_tun_start(node, NULL, 0);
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
    int first_stop = !node->stop_logged;
    node->stop_logged = 1;
    node->stopping = 1;
    if (first_stop)
        node_log(node, YGG_NODE_LOG_INFO, 0, "Stopping...");
    node_tun_stop(node);
    wake_listeners(node);
    join_workers(node, WORKER_LISTENER);
    for (i = 0; i < node->listener_count; i++) {
        node_listener *listener = &node->listeners[i];
        if (listener->socket != NULL) {
            char addrbuf[128];
            format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                 sizeof addrbuf);
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "%s listener stopped on %s",
                     listener->endpoint.use_tls ? "TLS" : "TCP", addrbuf);
            iw_tcp_listener_close(listener->socket);
            listener->socket = NULL;
        }
        if (listener->ws != NULL) {
            char addrbuf[128];
            format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                 sizeof addrbuf);
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "WS listener stopped on %s", addrbuf);
            ygg_ws_listener_close(listener->ws);
            listener->ws = NULL;
        }
        if (listener->unix_l != NULL) {
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "UNIX listener stopped on %s", listener->unix_path);
            ygg_unix_listener_close(listener->unix_l);
            listener->unix_l = NULL;
        }
        if (listener->quic != NULL) {
            char addrbuf[128];
            format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                 sizeof addrbuf);
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "QUIC listener stopped on %s", addrbuf);
            ygg_quic_listener_close(listener->quic);
            listener->quic = NULL;
        }
        if (listener->kcp != NULL) {
            char addrbuf[128];
            format_endpoint_addr(&listener->endpoint, 1, addrbuf,
                                 sizeof addrbuf);
            node_log(node, YGG_NODE_LOG_INFO, 1,
                     "KCP listener stopped on %s", addrbuf);
            ygg_udp_endpoint_close(listener->kcp);
            listener->kcp = NULL;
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
    if (node->proto_thread != NULL) {
        iw_thread_join(node->proto_thread);
        node->proto_thread = NULL;
    }
    join_workers(node, WORKER_DIAL);
    join_workers(node, WORKER_PEER);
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
    {
        size_t li;
        for (li = 0; li < node->listener_count; li++)
            free(node->listeners[li].uri);
    }
    free(node->listeners);
    node->listeners = NULL;
    node->listener_count = 0;
    free(node->peers);
    node->peers = NULL;
    node->peer_count = 0;
    if (first_stop)
        node_log(node, YGG_NODE_LOG_INFO, 0, "Stopped");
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
    free(node->lookups);
    if (node->lookups_lock != NULL)
        iw_mutex_destroy(node->lookups_lock);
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
    return node != NULL ? node->core_mtu : 0;
}

uint32_t ygg_node_core_mtu(const ygg_node *node)
{
    return node != NULL ? node->core_mtu : 0;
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
        if (ygg_addr_is_valid(destination))
            ygg_addr_get_key(destination, partial_key.b);
        else if (ygg_subnet_is_valid(destination))
            ygg_subnet_get_key(destination, partial_key.b);
        else
            return result;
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

void ygg_node_set_tun_disabled(ygg_node *node, int disabled)
{
    if (node != NULL)
        node->tun_disabled = disabled ? 1 : 0;
}

void ygg_node_set_log_fn(ygg_node *node, ygg_node_log_fn fn, void *context)
{
    if (node != NULL) {
        node->log_fn = fn;
        node->log_context = context;
    }
}

void ygg_node_set_tun_deferred(ygg_node *node, int deferred)
{
    if (node != NULL)
        node->tun_deferred = deferred ? 1 : 0;
}

ygg_node_result ygg_node_start_tun(ygg_node *node, ygg_node_error *error)
{
    char buf[256];
    if (node == NULL) {
        set_error(error, "node", "invalid node");
        return YGG_NODE_ERR_ARGUMENT;
    }
    if (node->tun_configured)
        return YGG_NODE_OK;
    buf[0] = '\0';
    if (node_tun_start(node, buf, sizeof buf) != 0) {
        set_error(error, "IfName",
                  buf[0] != '\0' ? buf : "failed to create TUN");
        return YGG_NODE_ERR_RUNTIME;
    }
    return YGG_NODE_OK;
}

void ygg_node_set_tun_local_delivery(ygg_node *node, int enabled)
{
    if (node != NULL)
        node->tun_local_delivery = enabled ? 1 : 0;
}

int ygg_node_tun_active(const ygg_node *node)
{
    return node != NULL && (node->tun != NULL || node->tun_wintun != NULL);
}

int ygg_node_tun_info(const ygg_node *node, char *name, size_t namecap,
                      uint32_t *mtu)
{
    if (node == NULL || (node->tun == NULL && node->tun_wintun == NULL))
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
    if (node == NULL || (node->tun == NULL && node->tun_wintun == NULL) ||
        node->tun_netif == NULL)
        return 0;
    while (handled < 64 && !node->stopping) {
        static const uint8_t unspecified[16] = {0};
        uint8_t frame[NODE_PACKET_CAPACITY + 14u];
        size_t frame_length = 0;
        uint16_t ethertype = 0;
        size_t offset = 0;
        const uint8_t *packet;
        size_t packet_length;
        ygg_ip6_view view;
        uint8_t target[16];
        int is_subnet_target;

        if (node->tun_wintun != NULL) {
            /* wintun delivers raw layer-3 IPv6 packets, no Ethernet framing. */
            if (ygg_wintun_read(node->tun_wintun, frame, sizeof frame,
                                &frame_length) != 0)
                break;
            handled++;
            packet = frame;
            packet_length = frame_length;
        } else {
            if (ygg_tuntap_read(node->tun, frame, sizeof frame, &frame_length) != 0)
                break;
            handled++;
            if (ygg_tuntap_unwrap_ethernet(frame, frame_length, &ethertype,
                                           &offset) != 0 ||
                ethertype != 0x86DDu)
                continue;
            packet = frame + offset;
            packet_length = frame_length - offset;
        }
        if (ygg_ip6_parse(packet, packet_length, &view) != YGG_IP6_OK)
            continue;
        if (node->tun_wintun == NULL && view.next_header == YGG_IP6_NH_ICMP6) {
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
        if (ygg_addr_equal(view.source, node->address)) {
            ygg_netif_result send_result =
                ygg_netif_send(node->tun_netif, packet, packet_length);
            (void)send_result;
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
                         size_t password_length, int use_tls)
{
    peer_endpoint endpoint;
    if (node == NULL || connection == NULL || node->stopping) {
        if (connection != NULL)
            close_connection(connection);
        return 0;
    }
    memset(&endpoint, 0, sizeof endpoint);
    /* Sole caller is the multicast accept path (Go ListenLocal). */
    endpoint.is_local = 1;
    endpoint.priority = priority;
    endpoint.use_tls = use_tls;
    endpoint.scheme = use_tls ? YGG_LINK_TLS : YGG_LINK_TCP;
    if (password != NULL && password_length > 0) {
        if (password_length > sizeof endpoint.password)
            password_length = sizeof endpoint.password;
        memcpy(endpoint.password, password, password_length);
        endpoint.password_length = password_length;
    }
    return start_peer_connection(node, connection, &endpoint);
}

/* Strip the query from a peering URI for link-registry keys and
 * getPeers "remote" output (Go urlForLinkInfo: RawQuery removed,
 * fragment kept). Result is always NUL-terminated. */
static void uri_strip_query(const char *uri, char *out, size_t cap)
{
    const char *q = strchr(uri, '?');
    const char *h = strchr(uri, '#');
    size_t n;
    if (q != NULL && (h == NULL || q < h))
        n = (size_t)(q - uri);
    else
        n = strlen(uri);
    if (n >= cap)
        n = cap - 1;
    memcpy(out, uri, n);
    out[n] = '\0';
}

static ygg_node_result add_peer_impl(ygg_node *node, const char *uri,
                                     const char *sintf, int ephemeral,
                                     ygg_node_error *error)
{
    link_record *rec;
    peer_endpoint parsed;
    char stripped[256];
    char perr[192];
    uri_parse_result pr;
    if (node == NULL || uri == NULL) {
        set_error(error, "uri", "invalid arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    memset(&parsed, 0, sizeof parsed);
    pr = parse_peer_uri_ex(uri, 0, 0, &parsed, stripped, sizeof stripped,
                           perr, sizeof perr);
    if (pr != URI_OK) {
        /* Live-probed Go 0.5.16 contract:
         *   "unable to parse peering URI: parse \"...\": <url error>"
         *   "link schema unknown" / "pinned public key is invalid" / ... */
        if (pr == URI_ERR_PARSE) {
            char full[320];
            snprintf(full, sizeof full,
                     "unable to parse peering URI: parse \"%s\": %s",
                     uri, perr);
            set_error(error, "uri", full);
        } else {
            set_error(error, "uri", perr);
        }
        return YGG_NODE_ERR_ARGUMENT;
    }
    iw_mutex_lock(node->links_lock);
    for (rec = node->links; rec != NULL; rec = rec->next) {
        if ((rec->configured || rec->ephemeral) && !rec->inbound &&
            !rec->removed && strcmp(rec->uri, stripped) == 0 &&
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
    rec = link_add(node, stripped, sintf, 0, 1, ephemeral);
    if (rec == NULL) {
        set_error(error, "uri", "out of memory for peer link");
        return YGG_NODE_ERR_NOMEM;
    }
    rec->endpoint = parsed;
    /* Go accepts every parseable URI; unreachable targets surface their
     * Go-style dial error via getPeers last_error instead. */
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

ygg_node_result ygg_node_add_peer(ygg_node *node, const char *uri,
                                  const char *sintf, ygg_node_error *error)
{
    return add_peer_impl(node, uri, sintf, 0, error);
}

/* Go CallPeer equivalent (used by multicast discovery): ephemeral
 * link, deleted after the first failed dial or disconnect. */
ygg_node_result ygg_node_add_peer_ephemeral(ygg_node *node, const char *uri,
                                            const char *sintf,
                                            ygg_node_error *error)
{
    return add_peer_impl(node, uri, sintf, 1, error);
}

ygg_node_result ygg_node_remove_peer(ygg_node *node, const char *uri,
                                     const char *sintf, ygg_node_error *error)
{
    link_record *rec;
    const char *want_sintf = sintf != NULL ? sintf : "";
    char stripped[256];
    char perr[192];
    peer_endpoint scratch;
    if (node == NULL || uri == NULL) {
        set_error(error, "uri", "invalid arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    /* Go removePeer parses the URI first ("unable to parse peering URI:
     * ..."), then matches on the query-stripped form. */
    memset(&scratch, 0, sizeof scratch);
    {
        uri_parse_result pr = parse_peer_uri_ex(uri, 0, 0, &scratch, stripped,
                                                sizeof stripped, perr,
                                                sizeof perr);
        if (pr == URI_ERR_PARSE) {
            /* Go admin removePeerHandler: url.Parse failure. */
            char full[300];
            snprintf(full, sizeof full,
                     "unable to parse peering URI: parse \"%s\": %s",
                     uri, perr);
            set_error(error, "uri", full);
            return YGG_NODE_ERR_ARGUMENT;
        }
        if (pr == URI_ERR_LINK)
            /* url.Parse succeeded (e.g. unknown scheme); Go then looks in
             * the link registry and reports "peer is not configured". */
            uri_strip_query(uri, stripped, sizeof stripped);
    }
    iw_mutex_lock(node->links_lock);
    for (rec = node->links; rec != NULL; rec = rec->next) {
        if (rec->configured && !rec->inbound && !rec->removed &&
            strcmp(rec->uri, stripped) == 0 &&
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

/* ---- udp+kcp hole punching (stage 3, C extension) ---- */

static node_listener *node_first_kcp_listener(ygg_node *node)
{
    size_t i;
    for (i = 0; i < node->listener_count; i++) {
        node_listener *listener = &node->listeners[i];
        if (listener->kind == 4 && listener->kcp != NULL)
            return listener;
    }
    return NULL;
}

ygg_node_result ygg_node_punch_offer(ygg_node *node,
                                     const char *stun_hostport,
                                     char *offer_out, size_t offer_cap,
                                     ygg_node_error *error)
{
    node_listener *listener;
    const iw_pubkey *key;
    char errbuf[192];

    if (node == NULL || offer_out == NULL) {
        set_error(error, "punch", "invalid arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    listener = node_first_kcp_listener(node);
    if (listener == NULL) {
        set_error(error, "punch",
                  "no running kcp:// listener (configure Listen with a "
                  "kcp:// URI first)");
        return YGG_NODE_ERR_RUNTIME;
    }
    key = ygg_node_public_key(node);
    if (key == NULL) {
        set_error(error, "punch", "node public key unavailable");
        return YGG_NODE_ERR_RUNTIME;
    }
    errbuf[0] = '\0';
    if (ygg_udp_punch_make_offer(listener->kcp, key->b, stun_hostport,
                                 offer_out, offer_cap, errbuf,
                                 sizeof errbuf) != 0) {
        set_error(error, "punch",
                  errbuf[0] != '\0' ? errbuf : "punch offer failed");
        return YGG_NODE_ERR_RUNTIME;
    }
    return YGG_NODE_OK;
}

typedef struct punch_worker_context {
    ygg_node *owner;
    iw_conn *connection;
    link_record *rec;
    peer_endpoint endpoint;
} punch_worker_context;

static void *punch_worker(void *argument)
{
    punch_worker_context *context = (punch_worker_context *)argument;
    ygg_node *owner = context->owner;
    iw_conn *connection = context->connection;
    link_record *rec = context->rec;
    peer_endpoint endpoint = context->endpoint;
    iw_pubkey peer_key;
    uint8_t priority = 0;
    int result;
    free(context);
    if (complete_peer_handshake(owner, connection, &endpoint, 0,
                                &peer_key, &priority, NULL, 0) != 1) {
        close_connection(connection);
        link_forget(owner, rec);
        return NULL;
    }
    node_fill_link_names(rec, connection, &endpoint, &peer_key);
    if (!link_try_set_up(rec, connection)) {
        close_connection(connection);
        link_forget(owner, rec);
        return NULL;
    }
    node_peers_count_add(owner, 1);
    result = iw_packetconn_handle_conn(owner->packetconn, &peer_key,
                                       connection, priority);
    node_peers_count_add(owner, -1);
    link_set_down(rec);
    node_log_disconnected(rec, result);
    link_forget(owner, rec);
    return NULL;
}

ygg_node_result ygg_node_punch_connect(ygg_node *node, const char *offer,
                                       uint32_t timeout_ms, char *remote_out,
                                       size_t remote_cap, char *key_hex_out,
                                       size_t key_cap,
                                       ygg_node_error *error)
{
    node_listener *listener;
    ygg_punch_offer parsed;
    peer_endpoint endpoint;
    punch_worker_context *context;
    link_record *rec;
    iw_conn *connection = NULL;
    char errbuf[192];
    char uri[256];
    int is_v6 = 0;
    uint8_t addr[16];
    uint32_t scope = 0;
    uint16_t port = 0;

    if (node == NULL || offer == NULL) {
        set_error(error, "punch", "invalid arguments");
        return YGG_NODE_ERR_ARGUMENT;
    }
    listener = node_first_kcp_listener(node);
    if (listener == NULL) {
        set_error(error, "punch",
                  "no running kcp:// listener (configure Listen with a "
                  "kcp:// URI first)");
        return YGG_NODE_ERR_RUNTIME;
    }
    if (ygg_punch_offer_decode(offer, &parsed) != 0) {
        set_error(error, "offer", "punch: invalid offer string");
        return YGG_NODE_ERR_ARGUMENT;
    }
    errbuf[0] = '\0';
    if (ygg_udp_punch_connect(listener->kcp, offer, timeout_ms, &is_v6, addr,
                              &scope, &port, errbuf, sizeof errbuf) != 0) {
        set_error(error, "punch",
                  errbuf[0] != '\0' ? errbuf : "punch failed");
        return YGG_NODE_ERR_RUNTIME;
    }

    uri[0] = '\0';
    if (is_v6) {
        struct sockaddr_in6 sa;
        char host[80];
        char service[16];
        memset(&sa, 0, sizeof sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_scope_id = scope;
        memcpy(&sa.sin6_addr, addr, 16);
        if (getnameinfo((struct sockaddr *)&sa, (socklen_t)sizeof sa, host,
                        (socklen_t)sizeof host, service,
                        (socklen_t)sizeof service,
                        NI_NUMERICHOST | NI_NUMERICSERV) == 0)
            snprintf(uri, sizeof uri, "punch://[%s]:%u", host,
                     (unsigned)port);
    } else {
        snprintf(uri, sizeof uri, "punch://%u.%u.%u.%u:%u",
                 (unsigned)addr[0], (unsigned)addr[1], (unsigned)addr[2],
                 (unsigned)addr[3], (unsigned)port);
    }
    if (remote_out != NULL && remote_cap > 0)
        snprintf(remote_out, remote_cap, "%s", uri);
    if (key_hex_out != NULL && key_cap > 0) {
        iw_pubkey pk;
        iw_addr key_address;
        char hex[65];
        memcpy(pk.b, parsed.pubkey, 32);
        iw_pubkey_to_addr(&pk, &key_address);
        iw_addr_hex(&key_address, hex);
        snprintf(key_hex_out, key_cap, "%s", hex);
    }

    endpoint = listener->endpoint;
    endpoint.scheme = YGG_LINK_KCP;
    endpoint.family = is_v6 ? 6 : 4;
    endpoint.port = port;
    endpoint.scope_id = scope;
    if (is_v6) {
        memcpy(endpoint.ipv6_addr, addr, 16);
    } else {
        endpoint.ipv4_host_order =
            (((uint32_t)addr[0]) << 24) | (((uint32_t)addr[1]) << 16) |
            (((uint32_t)addr[2]) << 8) | (uint32_t)addr[3];
    }
    /* Pin the link to the offered public key: the ironwood handshake
     * then proves the punched peer is the offer's owner. */
    memcpy(endpoint.pinned_keys[0].b, parsed.pubkey, 32);
    endpoint.pinned_key_count = 1;

    errbuf[0] = '\0';
    if (ygg_udp_dial_on_endpoint(listener->kcp, is_v6, addr, scope, port,
                                 &connection, errbuf,
                                 sizeof errbuf) != 0) {
        set_error(error, "punch",
                  errbuf[0] != '\0' ? errbuf : "punch dial failed");
        return YGG_NODE_ERR_RUNTIME;
    }
    rec = link_add(node, uri, NULL, 0, 1, 0);
    if (rec == NULL) {
        close_connection(connection);
        set_error(error, "punch", "out of memory for punch link");
        return YGG_NODE_ERR_NOMEM;
    }
    rec->endpoint = endpoint;
    rec->has_endpoint = 1;
    context = (punch_worker_context *)calloc(1, sizeof *context);
    if (context == NULL) {
        link_forget(node, rec);
        close_connection(connection);
        set_error(error, "punch", "out of memory for punch worker");
        return YGG_NODE_ERR_NOMEM;
    }
    context->owner = node;
    context->connection = connection;
    context->rec = rec;
    context->endpoint = endpoint;
    if (!start_worker(node, punch_worker, context, WORKER_PEER)) {
        free(context);
        link_forget(node, rec);
        close_connection(connection);
        set_error(error, "punch", "could not start punch worker");
        return YGG_NODE_ERR_RUNTIME;
    }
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
        info.up_since_ns = rec->up_since_ns;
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

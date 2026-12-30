/* yggdrasil-c: multicast peer discovery over [ff02::114]:9001.
 * Port of yggdrasil-go v0.5.16 src/multicast (advertisement.go +
 * multicast.go). Beacon wire format, BLAKE2b-512 keyed hash, version
 * gates, interface selection and announce pacing follow the Go source;
 * discovered peers are added with ygg_node_add_peer using the beacon
 * source address (tls:// scheme, like the Go 0.5.16 multicast; the
 * per-interface listener also speaks TLS, one server handshake per
 * accepted connection). */
#include "yggdrasil/multicast.h"
#include "yggdrasil/node.h"
#include "yggdrasil/addr.h"
#include "yggdrasil/blake2b.h"
#include "yggdrasil/tls13.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
typedef SOCKET mc_sock;
#define MC_BAD_SOCK INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
typedef int mc_sock;
#define MC_BAD_SOCK (-1)
#endif

#define MC_GROUP_PORT 9001u
#define MC_MAX_IFACES 32u
#define MC_MAX_CONFIGS 16u
#define MC_RECV_BUFFER 2048u
#define MC_ACCEPT_BACKLOG 8u
#define MC_PASSWORD_MAX 128u

static const uint8_t mc_group_addr[16] = YGG_MULTICAST_GROUP_INIT;

/* ---- beacon codec (advertisement.go) ---- */

static unsigned int mc_get16(const uint8_t *p)
{
    return ((unsigned int)p[0] << 8) | (unsigned int)p[1];
}

static void mc_put16(uint8_t *p, unsigned int x)
{
    p[0] = (uint8_t)((x >> 8) & 255u);
    p[1] = (uint8_t)(x & 255u);
}

int ygg_multicast_beacon_decode(const uint8_t *data, size_t length,
                                ygg_multicast_beacon *out)
{
    unsigned int hash_length;
    if (data == NULL || out == NULL ||
        length < YGG_MULTICAST_BEACON_MIN)
        return -1;
    hash_length = mc_get16(data + 38);
    if (hash_length > sizeof out->hash ||
        length < YGG_MULTICAST_BEACON_MIN + hash_length)
        return -1;
    out->major = mc_get16(data);
    out->minor = mc_get16(data + 2);
    memcpy(out->public_key, data + 4, 32);
    out->port = mc_get16(data + 36);
    out->hash_length = hash_length;
    memcpy(out->hash, data + 40, hash_length);
    return 0;
}

size_t ygg_multicast_beacon_encode(const ygg_multicast_beacon *beacon,
                                   uint8_t *out, size_t cap)
{
    size_t total;
    if (beacon == NULL || out == NULL ||
        beacon->hash_length > sizeof beacon->hash)
        return 0;
    total = YGG_MULTICAST_BEACON_MIN + beacon->hash_length;
    if (cap < total)
        return 0;
    mc_put16(out, beacon->major);
    mc_put16(out + 2, beacon->minor);
    memcpy(out + 4, beacon->public_key, 32);
    mc_put16(out + 36, beacon->port);
    mc_put16(out + 38, beacon->hash_length);
    memcpy(out + 40, beacon->hash, beacon->hash_length);
    return total;
}

/* Go url.QueryEscape: unreserved bytes kept, space -> '+', else %XX. */
static void mc_query_escape(char *out, size_t cap,
                            const uint8_t *src, size_t length)
{
    static const char hexd[] = "0123456789ABCDEF";
    size_t o = 0, i;
    for (i = 0; i < length && o + 3 < cap; i++) {
        uint8_t c = src[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
            c == '~') {
            out[o++] = (char)c;
        } else if (c == ' ') {
            out[o++] = '+';
        } else {
            out[o++] = '%';
            out[o++] = hexd[c >> 4];
            out[o++] = hexd[c & 0x0fu];
        }
    }
    out[o] = '\0';
}

void ygg_multicast_beacon_hash(uint8_t out[64], const uint8_t public_key[32],
                               const void *password, size_t password_length)
{
    memset(out, 0, 64);
    if (password_length > YGG_BLAKE2B_MAX_KEY_SIZE) {
        /* Go blake2b.New512 errors on keys above 64 bytes; the entry is
         * then skipped. Keep a deterministic fallback here. */
        return;
    }
    (void)ygg_blake2b512(out, public_key, 32,
                         (const uint8_t *)password, password_length);
}

/* ---- regex-subset matcher (Go regexp subset) ---- */

static const char *mc_atom_end(const char *pat)
{
    if (*pat == '\\')
        return pat + (pat[1] != '\0' ? 2 : 1);
    if (*pat == '[') {
        const char *p = pat + 1;
        if (*p == '^')
            p++;
        if (*p == ']')
            p++;
        while (*p != '\0' && *p != ']')
            p++;
        return *p == ']' ? p + 1 : p;
    }
    return pat + 1;
}

static int mc_atom_matches(const char *pat, char c)
{
    if (*pat == '.')
        return 1;
    if (*pat == '\\')
        return pat[1] != '\0' && c == pat[1];
    if (*pat == '[') {
        const char *p = pat + 1;
        int negated = 0, hit = 0;
        if (*p == '^') {
            negated = 1;
            p++;
        }
        if (*p == ']') {
            if (c == ']')
                hit = 1;
            p++;
        }
        while (*p != '\0' && *p != ']') {
            char a = *p;
            if (p[1] == '-' && p[2] != '\0' && p[2] != ']') {
                if (c >= a && c <= p[2])
                    hit = 1;
                p += 3;
            } else {
                if (c == a)
                    hit = 1;
                p++;
            }
        }
        return negated ? !hit : hit;
    }
    return c == *pat;
}

static int mc_match_here(const char *pat, const char *text)
{
    if (*pat == '\0')
        return 1;
    if (pat[0] == '$' && pat[1] == '\0')
        return *text == '\0';
    {
        const char *end = mc_atom_end(pat);
        char op = *end;
        if (op == '*' || op == '+' || op == '?') {
            const char *rest = end + 1;
            size_t n = 0;
            while (text[n] != '\0' && mc_atom_matches(pat, text[n]))
                n++;
            if (op == '+') {
                size_t i;
                if (n == 0)
                    return 0;
                for (i = n; i > 1; i--) {
                    if (mc_match_here(rest, text + i))
                        return 1;
                }
                return mc_match_here(rest, text + 1);
            }
            if (op == '?') {
                if (n >= 1 && mc_match_here(rest, text + 1))
                    return 1;
                return mc_match_here(rest, text);
            }
            {
                size_t i = n;
                for (;;) {
                    if (mc_match_here(rest, text + i))
                        return 1;
                    if (i == 0)
                        break;
                    i--;
                }
                return 0;
            }
        }
        if (*text != '\0' && mc_atom_matches(pat, *text))
            return mc_match_here(end, text + 1);
        return 0;
    }
}

int ygg_multicast_match(const char *pattern, const char *text)
{
    if (pattern == NULL || text == NULL)
        return 0;
    if (*pattern == '^')
        return mc_match_here(pattern + 1, text);
    do {
        if (mc_match_here(pattern, text))
            return 1;
    } while (*text++ != '\0');
    return 0;
}

/* ---- interface rule selection (Go 0.5.16 _updateInterfaces) ---- */

int ygg_multicast_select_rule(const ygg_multicast_rule *rules, size_t count,
                              const char *name, const char *alt_name)
{
    size_t j;
    if (rules == NULL || name == NULL)
        return -1;
    for (j = 0; j < count; j++) {
        int matched = ygg_multicast_match(rules[j].pattern, name) ||
                      (alt_name != NULL && alt_name[0] != '\0' &&
                       ygg_multicast_match(rules[j].pattern, alt_name));
        if (!matched)
            continue;
        /* First matching rule decides (explicit disable included). */
        return (int)j;
    }
    return -1;
}

/* ---- configuration copy ---- */

typedef struct mc_config_entry {
    char *pattern;
    int beacon;
    int listen;
    uint16_t port;
    uint8_t priority;
    uint8_t password[MC_PASSWORD_MAX];
    size_t password_length;
} mc_config_entry;

typedef struct mc_iface_state {
    struct ygg_multicast *owner;
    int active;
    uint32_t ifindex;
    char name[64];
    char alt_name[64];
    uint8_t link_local[16];
    uint8_t bound_addr[16];     /* address the listener is bound to */
    int beacon;
    int listen;
    uint16_t config_port;
    uint8_t priority;
    uint8_t password[MC_PASSWORD_MAX];
    size_t password_length;
    uint8_t hash[64];
    iw_tcp_listener *listener;
    uint16_t listener_port;
    iw_thread *accept_thread;
    volatile int accept_stop;
    uint64_t last_send_ms;
    uint64_t interval_ms;
} mc_iface_state;

struct ygg_multicast {
    ygg_node *node;
    ygg_tls_config *tls_cfg;
    iw_mutex *lock;
    volatile int running;
    int wake_pipe; /* not used; recv uses socket timeouts */
    mc_sock udp;
    mc_config_entry configs[MC_MAX_CONFIGS];
    size_t config_count;
    mc_iface_state ifaces[MC_MAX_IFACES];
    size_t iface_count;
    iw_thread *announce_thread;
    iw_thread *recv_thread;
};

static ygg_multicast *g_mc_active = NULL;

ygg_multicast *ygg_multicast_active(void)
{
    return g_mc_active;
}

/* ---- platform: UDP socket ---- */

static int mc_udp_open(mc_sock *out)
{
    mc_sock s;
    int one = 1;
    struct sockaddr_in6 a;
#ifdef _WIN32
    if (iw_tcp_init() != 0)
        return -1;
    s = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET)
        return -1;
#else
    s = socket(AF_INET6, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
#endif
#if defined(__APPLE__)
    {
#ifndef SO_REUSEPORT
#define SO_REUSEPORT 0x0200 /* sys/socket.h on Darwin */
#endif
#ifndef SO_RECV_ANYIF
#define SO_RECV_ANYIF 0x1104 /* sys/socket.h on Darwin */
#endif
        /* Go multicast_darwin.go: SO_REUSEPORT + SO_RECV_ANYIF (the
         * non-Darwin unix path uses SO_REUSEADDR — parity below). */
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&one,
                   sizeof one);
        setsockopt(s, SOL_SOCKET, SO_RECV_ANYIF, (const char *)&one,
                   sizeof one);
    }
#else
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#endif
    memset(&a, 0, sizeof a);
    a.sin6_family = AF_INET6;
    a.sin6_port = htons((unsigned short)MC_GROUP_PORT);
    if (bind(s, (const struct sockaddr *)&a, sizeof a) != 0) {
#ifdef _WIN32
        closesocket(s);
#else
        close(s);
#endif
        return -1;
    }
    *out = s;
    return 0;
}

static void mc_udp_close(mc_sock s)
{
    if (s == MC_BAD_SOCK)
        return;
#ifdef _WIN32
    closesocket(s);
#else
    close(s);
#endif
}

static void mc_udp_join(mc_sock s, uint32_t ifindex)
{
    struct ipv6_mreq mreq;
    int ret;
    memset(&mreq, 0, sizeof mreq);
    memcpy(&mreq.ipv6mr_multiaddr, mc_group_addr, 16);
    mreq.ipv6mr_interface = ifindex;
    ret = setsockopt(s, IPPROTO_IPV6, IPV6_JOIN_GROUP,
                     (const char *)&mreq, sizeof mreq);
    (void)ret;
}

static int mc_udp_send(mc_sock s, uint32_t ifindex, const uint8_t *data,
                       size_t length)
{
    struct sockaddr_in6 dest;
    int n;
    memset(&dest, 0, sizeof dest);
    dest.sin6_family = AF_INET6;
    dest.sin6_port = htons((unsigned short)MC_GROUP_PORT);
    dest.sin6_scope_id = ifindex;
    memcpy(&dest.sin6_addr, mc_group_addr, 16);
    n = (int)sendto(s, (const char *)data, (int)length, 0,
                    (const struct sockaddr *)&dest, sizeof dest);
    return n == (int)length ? 0 : -1;
}

/* Timeout recv: 0 ok (sets source address/scope), 1 timeout, -1 error. */
static int mc_udp_recv(mc_sock s, uint8_t *buf, size_t cap, size_t *length_out,
                       uint8_t src_addr[16], uint32_t *src_scope)
{
    struct sockaddr_in6 src;
    socklen_t srclen = sizeof src;
    int n;
#ifndef _WIN32
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 300000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
#else
    DWORD timeout = 300;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout,
               sizeof timeout);
#endif
    memset(&src, 0, sizeof src);
    n = (int)recvfrom(s, (char *)buf, (int)cap, 0,
                      (struct sockaddr *)&src, &srclen);
    if (n < 0)
        return 1; /* timeout or transient error: caller re-checks state */
    memcpy(src_addr, &src.sin6_addr, 16);
    *src_scope = src.sin6_scope_id;
    *length_out = (size_t)n;
    return 0;
}

/* ---- platform: interface enumeration ---- */

typedef struct mc_iface_probe {
    uint32_t ifindex;
    char name[64];
    char alt_name[64];
    uint8_t link_local[16];
    int up;
    int multicast;
    int point_to_point;
    /* Full address list for Go's "Discovered addresses" debug line. */
    struct {
        uint8_t is_v6;
        uint8_t addr[16];
        uint8_t prefix;
    } addrs[16];
    size_t addr_count;
} mc_iface_probe;

#ifdef _WIN32

static int mc_enum_ifaces(mc_iface_probe *out, size_t cap, size_t *count_out)
{
    ULONG size = 15000;
    PIP_ADAPTER_ADDRESSES addrs = NULL;
    PIP_ADAPTER_ADDRESSES cur;
    size_t count = 0;
    DWORD ret;
    for (;;) {
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(size);
        if (addrs == NULL)
            return -1;
        ret = GetAdaptersAddresses(AF_UNSPEC,
                                   GAA_FLAG_SKIP_ANYCAST |
                                   GAA_FLAG_SKIP_MULTICAST |
                                   GAA_FLAG_SKIP_DNS_SERVER,
                                   NULL, addrs, &size);
        if (ret != ERROR_BUFFER_OVERFLOW)
            break;
        free(addrs);
        addrs = NULL;
    }
    if (ret != NO_ERROR) {
        free(addrs);
        return -1;
    }
    for (cur = addrs; cur != NULL && count < cap; cur = cur->Next) {
        PIP_ADAPTER_UNICAST_ADDRESS uni;
        mc_iface_probe *probe;
        int found = 0;
        if (cur->IfType == IF_TYPE_PPP || cur->IfType == IF_TYPE_SLIP ||
            cur->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            cur->IfType == IF_TYPE_TUNNEL)
            continue;
        if (cur->OperStatus != IfOperStatusUp)
            continue;
        probe = &out[count];
        memset(probe, 0, sizeof *probe);
        probe->ifindex = (uint32_t)cur->Ipv6IfIndex != 0
                             ? (uint32_t)cur->Ipv6IfIndex
                             : (uint32_t)cur->IfIndex;
        probe->up = 1;
        probe->multicast = 1;
        probe->point_to_point = 0;
        if (cur->FriendlyName != NULL)
            (void)WideCharToMultiByte(CP_ACP, 0, cur->FriendlyName, -1,
                                      probe->name, (int)sizeof probe->name,
                                      NULL, NULL);
        if (cur->AdapterName != NULL)
            (void)snprintf(probe->alt_name, sizeof probe->alt_name, "%s",
                           (const char *)cur->AdapterName);
        for (uni = cur->FirstUnicastAddress; uni != NULL; uni = uni->Next) {
            if (uni->Address.lpSockaddr == NULL)
                continue;
            if (probe->addr_count < 16) {
                if (uni->Address.lpSockaddr->sa_family == AF_INET6) {
                    const struct sockaddr_in6 *sa6 =
                        (const struct sockaddr_in6 *)uni->Address.lpSockaddr;
                    probe->addrs[probe->addr_count].is_v6 = 1;
                    memcpy(probe->addrs[probe->addr_count].addr,
                           &sa6->sin6_addr, 16);
#if _WIN32_WINNT >= 0x0600
                    probe->addrs[probe->addr_count].prefix =
                        (uint8_t)uni->OnLinkPrefixLength;
#else
                    /* XP unicast struct has no OnLinkPrefixLength;
                     * prefix is only used for the debug log line. */
                    probe->addrs[probe->addr_count].prefix = 64;
#endif
                    probe->addr_count++;
                    if (IN6_IS_ADDR_LINKLOCAL(&sa6->sin6_addr) && !found) {
                        memcpy(probe->link_local, &sa6->sin6_addr, 16);
                        found = 1;
                    }
                } else if (uni->Address.lpSockaddr->sa_family == AF_INET) {
                    const struct sockaddr_in *sa4 =
                        (const struct sockaddr_in *)uni->Address.lpSockaddr;
                    probe->addrs[probe->addr_count].is_v6 = 0;
                    memcpy(probe->addrs[probe->addr_count].addr, &sa4->sin_addr,
                           4);
#if _WIN32_WINNT >= 0x0600
                    probe->addrs[probe->addr_count].prefix =
                        (uint8_t)uni->OnLinkPrefixLength;
#else
                    probe->addrs[probe->addr_count].prefix = 32;
#endif
                    probe->addr_count++;
                }
            }
        }
        if (found)
            count++;
    }
    free(addrs);
    *count_out = count;
    return 0;
}

#else /* POSIX */

static unsigned mc_prefix_bits(const uint8_t *mask, size_t bytes)
{
    unsigned bits = 0;
    size_t i;
    for (i = 0; i < bytes; i++) {
        uint8_t b = mask[i];
        while (b != 0) {
            bits += (unsigned)(b & 1u);
            b = (uint8_t)(b >> 1);
        }
    }
    return bits;
}

static int mc_enum_ifaces(mc_iface_probe *out, size_t cap, size_t *count_out)
{
    struct ifaddrs *list = NULL, *cur;
    size_t count = 0;
    if (getifaddrs(&list) != 0)
        return -1;
    for (cur = list; cur != NULL; cur = cur->ifa_next) {
        mc_iface_probe *probe = NULL;
        size_t i;
        int is_v6;
        if (cur->ifa_name == NULL || cur->ifa_addr == NULL)
            continue;
        if ((cur->ifa_flags & IFF_UP) == 0 ||
            (cur->ifa_flags & IFF_MULTICAST) == 0 ||
            (cur->ifa_flags & IFF_LOOPBACK) != 0 ||
            (cur->ifa_flags & IFF_POINTOPOINT) != 0)
            continue;
        if (cur->ifa_addr->sa_family == AF_INET)
            is_v6 = 0;
        else if (cur->ifa_addr->sa_family == AF_INET6)
            is_v6 = 1;
        else
            continue;
        for (i = 0; i < count; i++) {
            if (strcmp(out[i].name, cur->ifa_name) == 0) {
                probe = &out[i];
                break;
            }
        }
        if (probe == NULL) {
            if (count >= cap)
                continue;
            probe = &out[count];
            memset(probe, 0, sizeof *probe);
            probe->ifindex = (uint32_t)if_nametoindex(cur->ifa_name);
            (void)snprintf(probe->name, sizeof probe->name, "%s",
                           cur->ifa_name);
            (void)snprintf(probe->alt_name, sizeof probe->alt_name, "%s",
                           cur->ifa_name);
            probe->up = 1;
            probe->multicast = 1;
            count++;
        }
        if (probe->addr_count < 16) {
            if (is_v6) {
                const struct sockaddr_in6 *sa =
                    (const struct sockaddr_in6 *)cur->ifa_addr;
                probe->addrs[probe->addr_count].is_v6 = 1;
                memcpy(probe->addrs[probe->addr_count].addr,
                       &sa->sin6_addr, 16);
                probe->addrs[probe->addr_count].prefix =
                    cur->ifa_netmask != NULL
                        ? (uint8_t)mc_prefix_bits(
                              (const uint8_t *)&((const struct sockaddr_in6 *)
                                                     cur->ifa_netmask)
                                  ->sin6_addr,
                              16)
                        : 128;
                probe->addr_count++;
                if (IN6_IS_ADDR_LINKLOCAL(&sa->sin6_addr))
                    memcpy(probe->link_local, &sa->sin6_addr, 16);
            } else {
                const struct sockaddr_in *sa =
                    (const struct sockaddr_in *)cur->ifa_addr;
                probe->addrs[probe->addr_count].is_v6 = 0;
                memcpy(probe->addrs[probe->addr_count].addr, &sa->sin_addr,
                       4);
                probe->addrs[probe->addr_count].prefix =
                    cur->ifa_netmask != NULL
                        ? (uint8_t)mc_prefix_bits(
                              (const uint8_t *)&((const struct sockaddr_in *)
                                                     cur->ifa_netmask)
                                  ->sin_addr,
                              4)
                        : 32;
                probe->addr_count++;
            }
        }
    }
    freeifaddrs(list);
    /* Drop interfaces without a link-local IPv6 (previous rule). */
    {
        size_t kept = 0;
        size_t i;
        for (i = 0; i < count; i++) {
            size_t a;
            int has_ll = 0;
            for (a = 0; a < out[i].addr_count; a++) {
                if (out[i].addrs[a].is_v6 &&
                    IN6_IS_ADDR_LINKLOCAL((const struct in6_addr *)
                                              out[i].addrs[a].addr)) {
                    has_ll = 1;
                    break;
                }
            }
            if (has_ll) {
                if (kept != i)
                    out[kept] = out[i];
                kept++;
            }
        }
        count = kept;
    }
    *count_out = count;
    return 0;
}

#endif

/* ---- internal helpers ---- */

static void mc_hex_encode(const uint8_t *in, size_t length, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < length; i++) {
        out[i * 2] = digits[(in[i] >> 4) & 15];
        out[i * 2 + 1] = digits[in[i] & 15];
    }
    out[length * 2] = '\0';
}

static void mc_format_addr6(const uint8_t addr[16], uint32_t scope,
                            char *out, size_t cap, int uri_escape)
{
    /* Numeric formatting by hand: XP getnameinfo chokes on scoped
     * link-local addresses and the old drop path was silent. */
    char host[64];
    size_t n = 0;
    int i;
    for (i = 0; i < 8 && n + 8 < sizeof host; i++) {
        unsigned int g = ((unsigned int)addr[2 * i] << 8) | addr[2 * i + 1];
        n += (size_t)snprintf(host + n, sizeof host - n, i ? ":%x" : "%x", g);
    }
    if (scope != 0 && n + 16 < sizeof host)
        /* In a URI the zone separator must be percent-encoded (%25),
         * exactly as Go's url.URL.String() emits it ("[fe80::1%25eth0]:9");
         * a bare %4 is an invalid URL escape and Go-to-C peers reject
         * it. Human-readable addresses keep the bare %zone. */
        (void)snprintf(host + n, sizeof host - n,
                       uri_escape ? "%%25%u" : "%%%u",
                       (unsigned int)scope);
    (void)snprintf(out, cap, "[%s]", host);
}

static void mc_stop_listener(mc_iface_state *state, int announce)
{
    if (state->listener != NULL && state->owner != NULL) {
        char ip[46];
        ygg_addr_format(state->bound_addr, ip);
        ygg_node_logf(state->owner->node, YGG_NODE_LOG_INFO,
                      "TLS listener stopped on [%s]:%u", ip,
                      (unsigned)state->listener_port);
        if (announce)
            ygg_node_logf(state->owner->node, YGG_NODE_LOG_DEBUG,
                          "No longer multicasting on %s", state->name);
    }
    if (state->accept_thread != NULL) {
        state->accept_stop = 1;
        if (state->listener != NULL)
            iw_tcp_listener_close(state->listener);
        (void)iw_thread_join(state->accept_thread);
        state->accept_thread = NULL;
        state->listener = NULL;
    } else if (state->listener != NULL) {
        iw_tcp_listener_close(state->listener);
        state->listener = NULL;
    }
    state->listener_port = 0;
}

static void *mc_accept_worker(void *argument)
{
    mc_iface_state *state = (mc_iface_state *)argument;
    ygg_multicast *m = state->owner;
    while (m != NULL && m->running && !state->accept_stop) {
        iw_conn *connection = NULL;
        {
            /* Timed accept: the listener is closed before joining this
             * thread on shutdown, and close() alone never wakes a
             * blocked accept() — multicast destroy hung forever. */
            int r = state->listener == NULL
                      ? -1
                      : iw_tcp_accept_timeout(state->listener, &connection,
                                              200);
            if (r == 0)
                continue; /* timeout — re-check accept_stop */
            if (r < 0) {
                if (state->accept_stop || m == NULL || !m->running)
                    break;
                iw_sleep_ms(50);
                continue;
            }
        }
        if (m == NULL || !m->running || state->accept_stop) {
            if (connection != NULL)
                connection->ops->close(connection);
            break;
        }
        if (m->tls_cfg != NULL) {
            /* Go-compatible multicast listener: TLS server per connection
             * (ygg_tls_start consumes the raw conn on every path). */
            ygg_tls *tls = NULL;
            if (ygg_tls_start(connection, m->tls_cfg, 0, NULL, &tls) != 0)
                continue;
            connection = ygg_tls_io(tls);
        }
        (void)ygg_node_accept_conn(m->node, connection, state->priority,
                                   state->password, state->password_length,
                                   0 /* TLS is already layered above */);
    }
    return NULL;
}

static void mc_ensure_listener(ygg_multicast *m, mc_iface_state *state)
{
    (void)m;
    if (!state->beacon || state->listener != NULL)
        return;
    if (iw_tcp_listen6(state->link_local, state->ifindex, state->config_port,
                       &state->listener) != 0) {
        ygg_node_logf(m->node, YGG_NODE_LOG_WARN,
                      "Not multicasting on %s due to error: %s",
                      state->name, strerror(errno));
        return;
    }
    memcpy(state->bound_addr, state->link_local, 16);
    state->listener_port = iw_tcp_listener_port(state->listener);
    state->accept_stop = 0;
    state->accept_thread = iw_thread_create(mc_accept_worker, state);
    if (state->accept_thread == NULL) {
        iw_tcp_listener_close(state->listener);
        state->listener = NULL;
        state->listener_port = 0;
        return;
    }
    {
        char ip[46];
        ygg_addr_format(state->bound_addr, ip);
        ygg_node_logf(m->node, YGG_NODE_LOG_INFO,
                      "TLS listener started on [%s]:%u", ip,
                      (unsigned)state->listener_port);
        ygg_node_logf(m->node, YGG_NODE_LOG_DEBUG,
                      "Started multicasting on %s", state->name);
    }
}

/* Rebuild the active interface set (Go _updateInterfaces). */
/* Go _updateInterfaces: "Discovered addresses for interface %s: %s"
 * with the interface's full address list ([ip/prefix ...]). */
static void mc_log_discovered(ygg_multicast *m, const mc_iface_probe *probe)
{
    char joined[1200];
    size_t used = 0;
    size_t i;
    joined[0] = '\0';
    for (i = 0; i < probe->addr_count; i++) {
        char entry[80];
        int written;
        if (probe->addrs[i].is_v6) {
            char ip[46];
            ygg_addr_format(probe->addrs[i].addr, ip);
            written = snprintf(entry, sizeof entry, "%s%s/%u",
                               i != 0 ? " " : "", ip,
                               (unsigned)probe->addrs[i].prefix);
        } else {
            written = snprintf(entry, sizeof entry, "%s%u.%u.%u.%u/%u",
                               i != 0 ? " " : "",
                               probe->addrs[i].addr[0],
                               probe->addrs[i].addr[1],
                               probe->addrs[i].addr[2],
                               probe->addrs[i].addr[3],
                               (unsigned)probe->addrs[i].prefix);
        }
        if (written < 0 || (size_t)written >= sizeof entry)
            break;
        if (used + (size_t)written >= sizeof joined)
            break;
        memcpy(joined + used, entry, (size_t)written + 1u);
        used += (size_t)written;
    }
    ygg_node_logf(m->node, YGG_NODE_LOG_DEBUG,
                  "Discovered addresses for interface %s: [%s]",
                  probe->name, joined);
}

static void mc_rescan(ygg_multicast *m)
{
    mc_iface_probe probes[MC_MAX_IFACES];
    size_t probe_count = 0;
    size_t i, j;
    int seen[MC_MAX_IFACES];
    ygg_multicast_rule *rules = NULL;
    {
        int eret = mc_enum_ifaces(probes, MC_MAX_IFACES, &probe_count);
        if (eret != 0) {
            /* Go _getAllowedInterfaces: Debugf on enumeration failure. */
            ygg_node_logf(m->node, YGG_NODE_LOG_DEBUG,
                          "Failed to get interfaces: %s", strerror(errno));
            return;
        }
    }
    /* View of the config rules for ygg_multicast_select_rule(). */
    if (m->config_count > 0) {
        rules = (ygg_multicast_rule *)malloc(m->config_count * sizeof *rules);
        if (rules == NULL)
            return;
        for (j = 0; j < m->config_count; j++) {
            rules[j].pattern = m->configs[j].pattern;
            rules[j].beacon = m->configs[j].beacon;
            rules[j].listen = m->configs[j].listen;
        }
    }
    for (i = 0; i < m->iface_count; i++)
        seen[i] = 0;
    for (i = 0; i < probe_count; i++) {
        const mc_config_entry *match = NULL;
        mc_iface_state *state = NULL;
        /* Go 0.5.16 (e396fa8): first matching rule in configuration order
         * decides; a matching rule with beacon=0 and listen=0 is an
         * explicit disable of this interface. */
        int sel = ygg_multicast_select_rule(rules, m->config_count,
                                            probes[i].name,
                                            probes[i].alt_name);
        if (sel >= 0 && (m->configs[sel].beacon || m->configs[sel].listen))
            match = &m->configs[sel];
        if (match == NULL)
            continue;
        mc_log_discovered(m, &probes[i]);
        for (j = 0; j < m->iface_count; j++) {
            if (m->ifaces[j].active && m->ifaces[j].ifindex == probes[i].ifindex) {
                state = &m->ifaces[j];
                break;
            }
        }
        if (state == NULL) {
            for (j = 0; j < m->iface_count; j++) {
                if (!m->ifaces[j].active) {
                    state = &m->ifaces[j];
                    memset(state, 0, sizeof *state);
                    state->owner = m;
                    state->active = 1;
                    state->ifindex = probes[i].ifindex;
                    break;
                }
            }
        }
        if (state == NULL) {
            if (m->iface_count >= MC_MAX_IFACES)
                continue;
            state = &m->ifaces[m->iface_count++];
            memset(state, 0, sizeof *state);
            state->owner = m;
            state->active = 1;
            state->ifindex = probes[i].ifindex;
        }
        (void)snprintf(state->name, sizeof state->name, "%s", probes[i].name);
        (void)snprintf(state->alt_name, sizeof state->alt_name, "%s",
                       probes[i].alt_name);
        /* Go _announce: if the interface link-local address changed,
         * stop the listener bound to the old address (a new one is
         * created by mc_ensure_listener later in this announce tick). */
        if (state->listener != NULL &&
            memcmp(state->bound_addr, probes[i].link_local, 16) != 0) {
            mc_stop_listener(state, 1);
            state->interval_ms = 0;
            state->last_send_ms = 0;
        }
        memcpy(state->link_local, probes[i].link_local, 16);
        state->beacon = match->beacon;
        state->listen = match->listen;
        state->config_port = match->port;
        state->priority = match->priority;
        memcpy(state->password, match->password, match->password_length);
        state->password_length = match->password_length;
        ygg_multicast_beacon_hash(state->hash,
                                  (const uint8_t *)ygg_node_public_key(m->node)->b,
                                  state->password, state->password_length);
        for (j = 0; j < m->iface_count; j++) {
            if (&m->ifaces[j] == state) {
                seen[j] = 1;
                break;
            }
        }
    }
    /* stop listeners for interfaces that disappeared */
    for (i = 0; i < m->iface_count; i++) {
        if (m->ifaces[i].active && !seen[i]) {
            mc_stop_listener(&m->ifaces[i], 1);
            m->ifaces[i].active = 0;
        }
    }
    for (i = 0; i < m->iface_count; i++) {
        if (m->ifaces[i].active && m->ifaces[i].listen)
            mc_udp_join(m->udp, m->ifaces[i].ifindex);
    }
    free(rules);
}

static void mc_send_beacon(ygg_multicast *m, mc_iface_state *state)
{
    ygg_multicast_beacon beacon;
    uint8_t buffer[YGG_MULTICAST_BEACON_MIN + 64];
    size_t length;
    if (m->node == NULL)
        return;
    memset(&beacon, 0, sizeof beacon);
    beacon.major = YGG_MULTICAST_VERSION_MAJOR;
    beacon.minor = YGG_MULTICAST_VERSION_MINOR;
    memcpy(beacon.public_key, ygg_node_public_key(m->node)->b, 32);
    beacon.port = state->listener_port;
    beacon.hash_length = 64;
    memcpy(beacon.hash, state->hash, 64);
    length = ygg_multicast_beacon_encode(&beacon, buffer, sizeof buffer);
    if (length == 0)
        return;
    (void)mc_udp_send(m->udp, state->ifindex, buffer, length);
    state->last_send_ms = iw_now_ms();
    if (state->interval_ms < 15000u)
        state->interval_ms += 1000u;
}

static void *mc_announce_worker(void *argument)
{
    ygg_multicast *m = (ygg_multicast *)argument;
    while (m->running) {
        size_t i;
        uint64_t now;
        iw_mutex_lock(m->lock);
        mc_rescan(m);
        now = iw_now_ms();
        for (i = 0; i < m->iface_count; i++) {
            mc_iface_state *state = &m->ifaces[i];
            if (!state->active || !state->beacon)
                continue;
            mc_ensure_listener(m, state);
            if (state->listener == NULL)
                continue;
            if (state->interval_ms != 0 &&
                now - state->last_send_ms < state->interval_ms)
                continue;
            mc_send_beacon(m, state);
        }
        iw_mutex_unlock(m->lock);
        iw_sleep_ms(1000u + (unsigned int)(rand() % 1049));
    }
    return NULL;
}

static void mc_handle_beacon(ygg_multicast *m, const uint8_t *data,
                             size_t length, const uint8_t src_addr[16],
                             uint32_t src_scope)
{
    ygg_multicast_beacon beacon;
    uint8_t expected[64];
    char key_hex[65];
    char uri[256];
    size_t i;
    mc_iface_state *state = NULL;
    char addr_text[80];
    ygg_node_error error;
    if (ygg_multicast_beacon_decode(data, length, &beacon) != 0)
        return;
    if (beacon.major != YGG_MULTICAST_VERSION_MAJOR ||
        beacon.minor != YGG_MULTICAST_VERSION_MINOR)
        return;
    if (beacon.port == 0 || beacon.hash_length != 64)
        return;
    if (m->node == NULL ||
        memcmp(beacon.public_key, ygg_node_public_key(m->node)->b, 32) == 0)
        return;
    iw_mutex_lock(m->lock);
    for (i = 0; i < m->iface_count; i++) {
        if (m->ifaces[i].active && m->ifaces[i].ifindex == src_scope) {
            state = &m->ifaces[i];
            break;
        }
    }
    if (state == NULL || !state->listen) {
        iw_mutex_unlock(m->lock);
        return;
    }
    ygg_multicast_beacon_hash(expected, beacon.public_key, state->password,
                              state->password_length);
    if (memcmp(expected, beacon.hash, 64) != 0) {
        iw_mutex_unlock(m->lock);
        return;
    }
    mc_format_addr6(src_addr, src_scope, addr_text, sizeof addr_text, 1);
    mc_hex_encode(beacon.public_key, 32, key_hex);
    /* address_text is "[host%zone]:port"; rebuild with the beacon port */
    {
        char host_part[80];
        char *close_bracket;
        (void)snprintf(host_part, sizeof host_part, "%s", addr_text);
        close_bracket = strchr(host_part, ']');
        if (close_bracket == NULL) {
            iw_mutex_unlock(m->lock);
            return;
        }
        *close_bracket = '\0';
        {
            char password_esc[MC_PASSWORD_MAX * 3 + 1];
            mc_query_escape(password_esc, sizeof password_esc,
                            state->password, state->password_length);
            (void)snprintf(uri, sizeof uri, "tls://%s]:%u?key=%s&priority=%u"
                                            "&password=%s",
                           host_part, (unsigned)beacon.port, key_hex,
                           (unsigned)state->priority, password_esc);
        }
    }
    {
        /* Go multicast uses CallPeer (linkTypeEphemeral), not AddPeer:
         * the entry must vanish after a failed dial/disconnect
         * instead of lingering Down and retrying a dead port. */
        ygg_node_result ar = ygg_node_add_peer_ephemeral(m->node, uri,
                                                         state->name,
                                                         &error);
        if (ar == YGG_NODE_ERR_EXISTS) {
            /* already configured and kicked: Go logs this at debug level
             * only, so stay silent here. */
        } else if (ar != YGG_NODE_OK) {
            /* Go multicast: Debugln("Call from multicast failed:", err). */
            ygg_node_logf(m->node, YGG_NODE_LOG_DEBUG,
                          "Call from multicast failed: %s", error.message);
        }
    }
    iw_mutex_unlock(m->lock);
}

static void *mc_recv_worker(void *argument)
{
    ygg_multicast *m = (ygg_multicast *)argument;
    uint8_t buffer[MC_RECV_BUFFER];
    while (m->running) {
        uint8_t src_addr[16];
        uint32_t src_scope = 0;
        size_t length = 0;
        if (mc_udp_recv(m->udp, buffer, sizeof buffer, &length, src_addr,
                        &src_scope) != 0)
            continue;
        if (length == 0)
            continue;
        mc_handle_beacon(m, buffer, length, src_addr, src_scope);
    }
    return NULL;
}

/* ---- lifecycle ---- */

ygg_node_result ygg_multicast_start(ygg_node *node, const ygg_config *config,
                                    ygg_multicast **out, ygg_node_error *error)
{
    ygg_multicast *m;
    size_t i;
    if (out != NULL)
        *out = NULL;
    if (node == NULL || config == NULL || out == NULL) {
        if (error != NULL) {
            (void)snprintf(error->field, sizeof error->field, "%s",
                           "MulticastInterfaces");
            (void)snprintf(error->message, sizeof error->message, "%s",
                           "invalid arguments");
        }
        return YGG_NODE_ERR_ARGUMENT;
    }
    if (config->multicast_interfaces_count == 0)
        return YGG_NODE_OK;
    m = (ygg_multicast *)calloc(1, sizeof *m);
    if (m == NULL)
        return YGG_NODE_ERR_NOMEM;
    m->node = node;
    m->tls_cfg = ygg_tls_config_new(
        (const iw_privkey *)config->private_key);
    m->udp = MC_BAD_SOCK;
    m->lock = iw_mutex_create();
    for (i = 0; i < config->multicast_interfaces_count &&
                i < MC_MAX_CONFIGS; i++) {
        const ygg_config_multicast_interface *src =
            &config->multicast_interfaces[i];
        mc_config_entry *dst = &m->configs[m->config_count];
        size_t password_length = 0;
        if (src->password != NULL)
            password_length = strlen(src->password);
        if (password_length > YGG_BLAKE2B_MAX_KEY_SIZE)
            continue; /* Go _getAllowedInterfaces skips >64-byte passwords */
        if (password_length > MC_PASSWORD_MAX)
            password_length = MC_PASSWORD_MAX;
        dst->pattern = (char *)malloc((src->regex != NULL ? strlen(src->regex)
                                                          : 0) + 1);
        if (dst->pattern == NULL) {
            ygg_multicast_destroy(m);
            return YGG_NODE_ERR_NOMEM;
        }
        (void)snprintf(dst->pattern,
                       (src->regex != NULL ? strlen(src->regex) : 0) + 1, "%s",
                       src->regex != NULL ? src->regex : "");
        dst->beacon = src->beacon != 0;
        dst->listen = src->listen != 0;
        dst->port = src->port;
        dst->priority = src->priority > 255u ? 255u : (uint8_t)src->priority;
        memcpy(dst->password, src->password != NULL ? src->password : "",
               password_length);
        dst->password_length = password_length;
        m->config_count++;
    }
    ygg_node_logf(node, YGG_NODE_LOG_DEBUG, "Starting multicast module");
    if (mc_udp_open(&m->udp) != 0) {
        if (error != NULL) {
            (void)snprintf(error->field, sizeof error->field, "%s",
                           "MulticastInterfaces");
            (void)snprintf(error->message, sizeof error->message, "%s",
                           "could not open [ff02::114]:9001 UDP socket");
        }
        ygg_node_logf(node, YGG_NODE_LOG_DEBUG, "Started multicast module");
        ygg_multicast_destroy(m);
        return YGG_NODE_ERR_RUNTIME;
    }
    m->running = 1;
    m->announce_thread = iw_thread_create(mc_announce_worker, m);
    m->recv_thread = iw_thread_create(mc_recv_worker, m);
    if (m->announce_thread == NULL || m->recv_thread == NULL) {
        m->running = 0;
        ygg_node_logf(node, YGG_NODE_LOG_DEBUG, "Started multicast module");
        ygg_multicast_destroy(m);
        return YGG_NODE_ERR_RUNTIME;
    }
    ygg_node_logf(node, YGG_NODE_LOG_DEBUG, "Started multicast module");
    g_mc_active = m;
    *out = m;
    return YGG_NODE_OK;
}

void ygg_multicast_stop(ygg_multicast *m)
{
    size_t i;
    int was_running;
    if (m == NULL)
        return;
    was_running = m->running;
    m->running = 0;
    if (was_running)
        ygg_node_logf(m->node, YGG_NODE_LOG_INFO,
                      "Stopping multicast module");
    if (m->announce_thread != NULL) {
        (void)iw_thread_join(m->announce_thread);
        m->announce_thread = NULL;
    }
    if (m->recv_thread != NULL) {
        (void)iw_thread_join(m->recv_thread);
        m->recv_thread = NULL;
    }
    for (i = 0; i < m->iface_count; i++)
        mc_stop_listener(&m->ifaces[i], 0);
    if (m->udp != MC_BAD_SOCK) {
        mc_udp_close(m->udp);
        m->udp = MC_BAD_SOCK;
    }
    if (g_mc_active == m)
        g_mc_active = NULL;
    if (was_running)
        ygg_node_logf(m->node, YGG_NODE_LOG_DEBUG,
                      "Stopped multicast module");
}

void ygg_multicast_destroy(ygg_multicast *m)
{
    size_t i;
    if (m == NULL)
        return;
    ygg_multicast_stop(m);
    ygg_tls_config_free(m->tls_cfg);
    m->tls_cfg = NULL;
    for (i = 0; i < m->config_count; i++)
        free(m->configs[i].pattern);
    if (m->lock != NULL)
        iw_mutex_destroy(m->lock);
    free(m);
}

void ygg_multicast_announce_now(ygg_multicast *m)
{
    size_t i;
    if (m == NULL || !m->running)
        return;
    iw_mutex_lock(m->lock);
    mc_rescan(m);
    for (i = 0; i < m->iface_count; i++) {
        mc_iface_state *state = &m->ifaces[i];
        if (!state->active || !state->beacon)
            continue;
        mc_ensure_listener(m, state);
        if (state->listener != NULL) {
            state->last_send_ms = 0;
            state->interval_ms = 0;
            mc_send_beacon(m, state);
        }
    }
    iw_mutex_unlock(m->lock);
}

size_t ygg_multicast_snapshot(ygg_multicast *m, ygg_multicast_ifstate *out,
                              size_t cap)
{
    size_t i, count = 0;
    if (m == NULL || out == NULL)
        return 0;
    iw_mutex_lock(m->lock);
    for (i = 0; i < m->iface_count && count < cap; i++) {
        const mc_iface_state *state = &m->ifaces[i];
        ygg_multicast_ifstate *entry;
        if (!state->active)
            continue;
        entry = &out[count++];
        memset(entry, 0, sizeof *entry);
        (void)snprintf(entry->name, sizeof entry->name, "%s", state->name);
        if (state->listener != NULL) {
            char text[80];
            mc_format_addr6(state->link_local, state->ifindex, text,
                            sizeof text, 0);
            /* replace the formatting port with the bound listener port */
            {
                char host_part[80];
                char *close_bracket;
                (void)snprintf(host_part, sizeof host_part, "%s", text);
                close_bracket = strchr(host_part, ']');
                if (close_bracket != NULL) {
                    *close_bracket = '\0';
                    (void)snprintf(entry->address, sizeof entry->address,
                                   "%s]:%u", host_part,
                                   (unsigned)state->listener_port);
                } else {
                    (void)snprintf(entry->address, sizeof entry->address, "%s",
                                   text);
                }
            }
        } else {
            (void)snprintf(entry->address, sizeof entry->address, "%s", "-");
        }
        entry->beacon = state->beacon;
        entry->listen = state->listen;
        entry->password = state->password_length > 0;
    }
    /* sort by name (Go slices.SortStableFunc) */
    {
        size_t a, b;
        for (a = 0; a + 1 < count; a++) {
            for (b = a + 1; b < count; b++) {
                if (strcmp(out[b].name, out[a].name) < 0) {
                    ygg_multicast_ifstate tmp = out[a];
                    out[a] = out[b];
                    out[b] = tmp;
                }
            }
        }
    }
    iw_mutex_unlock(m->lock);
    return count;
}

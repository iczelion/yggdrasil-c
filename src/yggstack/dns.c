/* Minimal IPv6 DNS resolution using the system resolver. */
#include "yggstack/dns.h"

#include "ironwood/iw_conn.h"

#include <stddef.h>
#include <string.h>

#ifdef _WIN32
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <netinet/in.h>
#endif
/* XP (0x0501) ws2_32 has no inet_pton/inet_ntop (Vista+); map them
 * to the WSAStringToAddressA/WSAAddressToStringA forms. */
#if defined(_WIN32) && defined(_WIN32_WINNT) && _WIN32_WINNT < 0x0600
static int dns_inet_pton(int af, const char *src, void *dst)
{
    union {
        struct sockaddr sa;
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } u;
    int len = (int)sizeof u;
    if (WSAStringToAddressA((LPSTR)src, af, NULL, &u.sa, &len) != 0)
        return 0;
    if (af == AF_INET) {
        memcpy(dst, &u.v4.sin_addr, sizeof u.v4.sin_addr);
        return 1;
    }
    if (af == AF_INET6) {
        memcpy(dst, &u.v6.sin6_addr, sizeof u.v6.sin6_addr);
        return 1;
    }
    return 0;
}

static const char *dns_inet_ntop(int af, const void *src, char *dst,
                                      size_t size)
{
    union {
        struct sockaddr sa;
        struct sockaddr_in v4;
        struct sockaddr_in6 v6;
    } u;
    DWORD len = (DWORD)size;
    memset(&u, 0, sizeof u);
    if (af == AF_INET) {
        u.v4.sin_family = AF_INET;
        memcpy(&u.v4.sin_addr, src, sizeof u.v4.sin_addr);
    } else if (af == AF_INET6) {
        u.v6.sin6_family = AF_INET6;
        memcpy(&u.v6.sin6_addr, src, sizeof u.v6.sin6_addr);
    } else {
        return NULL;
    }
    if (WSAAddressToStringA(&u.sa,
                            af == AF_INET ? (int)sizeof u.v4
                                          : (int)sizeof u.v6,
                            NULL, dst, &len) != 0)
        return NULL;
    return dst;
}
#define inet_pton dns_inet_pton
#define inet_ntop dns_inet_ntop
#endif


ygg_dns_result ygg_dns_resolve_ipv6(const char *hostname,
                                    uint8_t address_out[16],
                                    int *os_error_out)
{
    struct addrinfo hints;
    struct addrinfo *results = NULL;
    struct addrinfo *item;
    size_t length;
    int result;

    if (os_error_out != NULL)
        *os_error_out = 0;
    if (hostname == NULL || address_out == NULL)
        return YGG_DNS_ERR_ARGUMENT;
    length = strlen(hostname);
    if (length == 0 || length > 253u)
        return YGG_DNS_ERR_ARGUMENT;
    if (iw_tcp_init() != 0) {
        if (os_error_out != NULL)
            *os_error_out = -1;
        return YGG_DNS_ERR_SYSTEM;
    }

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET6;
    hints.ai_socktype = SOCK_STREAM;
    result = getaddrinfo(hostname, NULL, &hints, &results);
    if (result != 0) {
        if (os_error_out != NULL)
            *os_error_out = result;
#ifdef EAI_NONAME
        if (result == EAI_NONAME)
            return YGG_DNS_ERR_NOT_FOUND;
#endif
#ifdef EAI_NODATA
        if (result == EAI_NODATA)
            return YGG_DNS_ERR_NOT_FOUND;
#endif
        return YGG_DNS_ERR_SYSTEM;
    }

    for (item = results; item != NULL; item = item->ai_next) {
        if (item->ai_family == AF_INET6 && item->ai_addr != NULL &&
            item->ai_addrlen >= (int)sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *address =
                (const struct sockaddr_in6 *)item->ai_addr;
            memcpy(address_out, address->sin6_addr.s6_addr, 16);
            freeaddrinfo(results);
            return YGG_DNS_OK;
        }
    }
    freeaddrinfo(results);
    return YGG_DNS_ERR_NOT_FOUND;
}

/* ---- built-in pk.ygg and AAAA codec ---- */

#include "yggdrasil/addr.h"
#include "ironwood/iw_crypto.h"
#include "ironwood/iw_platform.h"

#include <stdlib.h>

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

int ygg_dns_parse_pkygg(const char *hostname, uint8_t address_out[16])
{
    /* Go grammar (types/resolver.go): the name must end with ".pk.ygg"
     * (case-sensitive). The rightmost dot-separated label before the
     * suffix is hex-decoded (any even length, either case) and copy()ed
     * into a zeroed 32-byte key: shorter hex is right-padded with
     * zeroes, longer hex truncated, an empty label yields the zero key.
     * Odd-length or non-hex labels are errors. */
    uint8_t key[32];
    const char *suffix = ".pk.ygg";
    size_t name_length, suffix_length, head_length, label_length, i, pairs;
    const char *label;
    if (hostname == NULL || address_out == NULL)
        return 0;
    name_length = strlen(hostname);
    suffix_length = strlen(suffix);
    if (name_length < suffix_length ||
        strcmp(hostname + name_length - suffix_length, suffix) != 0)
        return 0;
    head_length = name_length - suffix_length;
    label = hostname + head_length;
    while (label > hostname && label[-1] != '.')
        label--;
    label_length = (size_t)((hostname + head_length) - label);
    if ((label_length % 2u) != 0)
        return 0;
    memset(key, 0, sizeof key);
    pairs = label_length / 2u;
    for (i = 0; i < pairs; i++) {
        int high = hex_nibble(label[i * 2u]);
        int low = hex_nibble(label[i * 2u + 1u]);
        if (high < 0 || low < 0)
            return 0;
        if (i < sizeof key)
            key[i] = (uint8_t)((high << 4) | low);
    }
    ygg_addr_for_key(key, address_out);
    return 1;
}

size_t ygg_dns_build_aaaa_query(uint8_t *out, size_t capacity, uint16_t txid,
                                const char *hostname)
{
    size_t offset = 12;
    const char *cursor = hostname;
    if (out == NULL || hostname == NULL || *hostname == '\0')
        return 0;
    memset(out, 0, 12);
    out[0] = (uint8_t)(txid >> 8);
    out[1] = (uint8_t)(txid & 0xffu);
    out[2] = 0x01; /* RD */
    out[5] = 0x01; /* qdcount = 1 */
    while (*cursor != '\0') {
        const char *dot = strchr(cursor, '.');
        size_t label = dot != NULL ? (size_t)(dot - cursor) : strlen(cursor);
        if (label == 0 || label > 63u || offset + 1 + label + 5 > capacity)
            return 0;
        out[offset++] = (uint8_t)label;
        memcpy(out + offset, cursor, label);
        offset += label;
        cursor += label;
        if (*cursor == '.')
            cursor++;
    }
    if (offset + 5 > capacity)
        return 0;
    out[offset++] = 0;
    out[offset++] = 0x00; /* qtype AAAA */
    out[offset++] = 0x1c;
    out[offset++] = 0x00; /* qclass IN */
    out[offset++] = 0x01;
    return offset;
}

static size_t skip_dns_name(const uint8_t *message, size_t length, size_t offset)
{
    int jumps = 0;
    while (offset < length) {
        uint8_t tag = message[offset];
        if (tag == 0)
            return offset + 1;
        if ((tag & 0xc0u) == 0xc0u)
            return offset + 2;
        if ((tag & 0xc0u) != 0 || jumps > 16)
            return length; /* malformed */
        offset += 1u + tag;
        jumps++;
    }
    return length;
}

/* ---- rich response parser for the async resolver (YS-18/19) ---- */

/* Expand a possibly-compressed DNS name at offset into "a.b." form.
 * Returns 0 on malformed input. */
static int expand_dns_name(const uint8_t *message, size_t length,
                           size_t offset, char *out, size_t capacity)
{
    size_t pos = offset, written = 0;
    int jumps = 0, first = 1;
    if (capacity == 0)
        return 0;
    out[0] = '\0';
    for (;;) {
        uint8_t tag;
        if (pos >= length)
            return 0;
        tag = message[pos];
        if (tag == 0) {
            if (first) { /* root "." */
                if (capacity < 2)
                    return 0;
                out[0] = '.';
                out[1] = '\0';
            } else if (written + 1u < capacity) {
                out[written++] = '.';
                out[written] = '\0';
            }
            return 1;
        }
        if ((tag & 0xc0u) == 0xc0u) {
            size_t target;
            if (pos + 1 >= length)
                return 0;
            target = ((size_t)(tag & 0x3fu) << 8) | message[pos + 1];
            if (target >= length || ++jumps > 16)
                return 0;
            pos = target;
            continue;
        }
        if ((tag & 0xc0u) != 0 || tag > 63u || pos + 1u + tag > length)
            return 0;
        if (written + tag + 2u > capacity)
            return 0;
        if (!first) {
            if (written + 1u >= capacity)
                return 0;
            out[written++] = '.';
        }
        memcpy(out + written, message + pos + 1, tag);
        written += tag;
        out[written] = '\0';
        first = 0;
        pos += 1u + tag;
    }
}

static int dns_name_equal_ci(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        char ca = a[0], cb = b[0];
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        a++;
        b++;
    }
    return *a == *b;
}

/* Parse outcome mirroring Go's checkResponse/checkHeader/skipToAnswer:
 * state 0 = malformed header, 1 = header/question mismatch,
 * 2 = usable response (classify via rcode/answers below). */
typedef struct dns_response_info {
    int state;
    int rcode; /* extended (EDNS) */
    int tc, aa, ra;
    unsigned ancount;
    int has_additional;
    int answers_malformed;
    int has_aaaa;
    uint8_t aaaa[16];
} dns_response_info;

static void dns_parse_response(const uint8_t *message, size_t length,
                               uint16_t expected_txid,
                               const char *expected_fqdn,
                               dns_response_info *out)
{
    uint16_t qdcount, nscount, arcount, i;
    size_t offset;
    int ext_rcode = 0;
    memset(out, 0, sizeof *out);
    if (length < 12) {
        out->state = 0;
        return;
    }
    if ((((uint16_t)message[0] << 8) | message[1]) != expected_txid ||
        (message[2] & 0x80u) == 0) {
        out->state = 1;
        return;
    }
    out->tc = (message[2] & 0x02u) != 0;
    out->aa = (message[2] & 0x04u) != 0;
    out->ra = (message[3] & 0x80u) != 0;
    out->rcode = message[3] & 0x0fu;
    qdcount = (uint16_t)(((uint16_t)message[4] << 8) | message[5]);
    out->ancount = (uint16_t)(((uint16_t)message[6] << 8) | message[7]);
    nscount = (uint16_t)(((uint16_t)message[8] << 8) | message[9]);
    arcount = (uint16_t)(((uint16_t)message[10] << 8) | message[11]);
    if (qdcount < 1) {
        out->state = 1;
        return;
    }
    {
        char qname[256];
        uint16_t qtype, qclass;
        if (!expand_dns_name(message, length, 12, qname, sizeof qname)) {
            out->state = 0;
            return;
        }
        offset = skip_dns_name(message, length, 12);
        if (offset + 4 > length) {
            out->state = 0;
            return;
        }
        qtype = (uint16_t)(((uint16_t)message[offset] << 8) |
                           message[offset + 1]);
        qclass = (uint16_t)(((uint16_t)message[offset + 2] << 8) |
                            message[offset + 3]);
        offset += 4;
        if (qtype != 28 || qclass != 1 ||
            (expected_fqdn != NULL &&
             !dns_name_equal_ci(qname, expected_fqdn))) {
            out->state = 1;
            return;
        }
    }
    out->state = 2;
    for (i = 1; i < qdcount; i++) {
        offset = skip_dns_name(message, length, offset);
        if (offset + 4 > length) {
            out->answers_malformed = 1;
            return;
        }
        offset += 4;
    }
    for (i = 0; i < out->ancount; i++) {
        uint16_t type, class_, rdlength;
        offset = skip_dns_name(message, length, offset);
        if (offset + 10 > length) {
            out->answers_malformed = 1;
            return;
        }
        type = (uint16_t)(((uint16_t)message[offset] << 8) |
                          message[offset + 1]);
        class_ = (uint16_t)(((uint16_t)message[offset + 2] << 8) |
                            message[offset + 3]);
        rdlength = (uint16_t)(((uint16_t)message[offset + 8] << 8) |
                              message[offset + 9]);
        offset += 10;
        if (offset + rdlength > length) {
            out->answers_malformed = 1;
            return;
        }
        if (type == 28 && class_ == 1 && rdlength == 16 && !out->has_aaaa) {
            memcpy(out->aaaa, message + offset, 16);
            out->has_aaaa = 1;
        }
        offset += rdlength;
    }
    for (i = 0; i < nscount; i++) {
        uint16_t rdlength;
        offset = skip_dns_name(message, length, offset);
        if (offset + 10 > length) {
            out->answers_malformed = 1;
            return;
        }
        rdlength = (uint16_t)(((uint16_t)message[offset + 8] << 8) |
                              message[offset + 9]);
        offset += 10;
        if (offset + rdlength > length) {
            out->answers_malformed = 1;
            return;
        }
        offset += rdlength;
    }
    for (i = 0; i < arcount; i++) {
        uint16_t type, rdlength;
        uint32_t ttl;
        offset = skip_dns_name(message, length, offset);
        if (offset + 10 > length)
            return;
        out->has_additional = 1;
        type = (uint16_t)(((uint16_t)message[offset] << 8) |
                          message[offset + 1]);
        ttl = ((uint32_t)message[offset + 4] << 24) |
              ((uint32_t)message[offset + 5] << 16) |
              ((uint32_t)message[offset + 6] << 8) | message[offset + 7];
        rdlength = (uint16_t)(((uint16_t)message[offset + 8] << 8) |
                              message[offset + 9]);
        offset += 10;
        if (type == 41) /* OPT: extended RCODE in TTL top byte */
            ext_rcode = (int)(ttl >> 24);
        if (offset + rdlength > length)
            return;
        offset += rdlength;
    }
    out->rcode |= ext_rcode << 4;
}

int ygg_dns_parse_aaaa_response(const uint8_t *message, size_t length,
                                uint16_t expected_txid, uint8_t address_out[16])
{
    dns_response_info resp;
    if (message == NULL || address_out == NULL)
        return 0;
    dns_parse_response(message, length, expected_txid, NULL, &resp);
    if (resp.state < 2 || resp.rcode != 0 || !resp.has_aaaa)
        return 0;
    memcpy(address_out, resp.aaaa, 16);
    return 1;
}

/* ---- async resolver engine (Go net.Resolver model, YS-18/YS-19) ---- */

/* Semantics mirror Go's pure-Go resolver (PreferGo) as used by
 * yggstack's types.NameResolver:
 * - /etc/hosts consulted first (files,dns order), ip6-filtered;
 * - /etc/resolv.conf supplies servers (max 3), search, ndots,
 *   timeout (default 5s), attempts (default 2), useTCP (options tcp);
 * - candidates from nameList (ndots/search expansion, .onion avoided);
 * - per candidate: attempts x servers exchanges, each exchange one
 *   UDP try (resolv.conf timeout deadline) with TCP retry on TC
 *   (host path); queries carry no EDNS OPT, matching the wire. 
 * - NXDOMAIN or NOERROR-without-AAAA ends the candidate at once
 *   ("no such host"); SERVFAIL/other RCODE and socket errors are
 *   temporary and move to the next server;
 * - no result caching (concurrent identical names share one lookup,
 *   like Go's singleflight group);
 * - the nameserver (-nameserver) path runs the same state machine
 *   over the ygg UDP stack, with the TCP retry after a TC response
 *   driven through the optional TCP transport (same ID, fresh
 *   timeout, Go exchange() semantics); without a transport a TC
 *   response is a temporary error instead. */

#define DNS_MAX_SERVERS 3u
#define DNS_MAX_SEARCH 8u
#define DNS_MAX_CANDIDATES (DNS_MAX_SEARCH + 1u)
#define DNS_QUERY_BUFFER 640u
#define DNS_HOST_MAX_THREADS 32

#define DNS_STATE_RUNNING 0
#define DNS_STATE_DONE 1
#define DNS_STATE_FAILED 2

#define DNS_EX_SUCCESS 0
#define DNS_EX_NO_SUCH_HOST 1
#define DNS_EX_TEMP_ERROR 2

#define DNS_TCP_NONE 0
#define DNS_TCP_PENDING 1 /* TC seen; connect on the next poll drive */
#define DNS_TCP_CONNECTING 2
#define DNS_TCP_WRITING 3
#define DNS_TCP_READING_HEADER 4
#define DNS_TCP_READING_BODY 5

typedef struct dns_query dns_query;
struct dns_query {
    dns_query *next;
    struct ygg_dns_resolver *owner;
    char orig_name[256];
    int transport_ygo; /* 1: -nameserver over the ygg UDP stack */
    uint8_t ns_addr[16];
    uint16_t ns_port;
    /* configuration snapshot (/etc/resolv.conf, Go defaults) */
    int server_count;
    char server_names[DNS_MAX_SERVERS][64];
    uint8_t server_addrs[DNS_MAX_SERVERS][16];
    int server_is_v6[DNS_MAX_SERVERS];
    uint16_t server_ports[DNS_MAX_SERVERS];
    int attempts;
    uint32_t timeout_ms;
    int ndots;
    int use_tcp;
    int trust_ad;
    int rotate;
    char search[DNS_MAX_SEARCH][256];
    int search_count;
    /* candidates (nameList) */
    char candidates[DNS_MAX_CANDIDATES][256];
    int cand_is_orig[DNS_MAX_CANDIDATES];
    int cand_count;
    int cand_idx;
    int attempt_idx;
    int server_pos; /* 0..server_count-1 within this attempt */
    uint32_t server_offset;
    /* current exchange (ygg transport) */
    int exchange_active;
    uint16_t txid;
    uint16_t source_port;
    uint64_t deadline_ms;
    uint8_t query[DNS_QUERY_BUFFER];
    size_t query_length;
    /* TCP retry state (nameserver path, after a TC response) */
    int tcp_phase;
    void *tcp_conn;
    uint8_t tcp_tx[DNS_QUERY_BUFFER + 2u];
    size_t tcp_tx_length;
    size_t tcp_tx_sent;
    uint8_t tcp_header[2];
    size_t tcp_header_have;
    uint16_t tcp_message_length;
    uint8_t *tcp_message;
    size_t tcp_message_have;
    uint64_t tcp_deadline_ms;
    /* host transport */
    int thread_started;
    volatile int thread_done;
#ifdef _WIN32
    void *thread_handle;
#else
    pthread_t thread;
#endif
    /* outcome */
    int state;
    int have_error;
    int error_kind;
    char error_server[64];
    char error_text[128];
    uint8_t result[16];
};

typedef struct {
    char key[256];
    uint8_t addr[16];
    int addr_kind; /* 4 = IPv4, 6 = IPv6 */
} dns_host_entry;

struct ygg_dns_resolver {
    ygg_dns_send_fn send;
    void *context;
    dns_query *queries;
    uint32_t rotate_counter;
    uint8_t local_addr[16];
    int has_local_addr;
    ygg_dns_tcp_ops tcp_ops;
    int has_tcp_ops;
    dns_host_entry hosts[1024];
    size_t hosts_count;
    int hosts_loaded;
    int64_t hosts_mtime_sec;
    int64_t hosts_mtime_nsec;
    int64_t hosts_size;
};

static void copy_text(char *dst, size_t capacity, const char *src)
{
    size_t length = strlen(src);
    if (length >= capacity)
        length = capacity - 1u;
    memcpy(dst, src, length);
    dst[length] = '\0';
}

static uint16_t random_u16(void)
{
    uint8_t bytes[2];
    iw_random_bytes(bytes, sizeof bytes);
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}

/* Go dtoi: parse the leading unsigned decimal; 0 when there is none. */
static int dns_dtoi(const char *s)
{
    long value = 0;
    while (*s >= '0' && *s <= '9') {
        if (value < 100000000L)
            value = value * 10 + (*s - '0');
        s++;
    }
    return (int)value;
}

/* Go isDomainName, ported exactly (dnsclient.go). */
static int dns_is_domain_name(const char *s)
{
    size_t length = strlen(s);
    size_t i;
    int last = '.';
    int non_numeric = 0;
    int partlen = 0;
    if (length == 1 && s[0] == '.')
        return 1; /* the root domain name is valid */
    if (length == 0 || length > 254 ||
        (length == 254 && s[length - 1] != '.'))
        return 0;
    for (i = 0; i < length; i++) {
        char c = s[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
            non_numeric = 1;
            partlen++;
        } else if (c >= '0' && c <= '9') {
            partlen++;
        } else if (c == '-') {
            if (last == '.')
                return 0;
            partlen++;
            non_numeric = 1;
        } else if (c == '.') {
            if (last == '.' || last == '-')
                return 0;
            if (partlen > 63 || partlen == 0)
                return 0;
            partlen = 0;
        } else {
            return 0;
        }
        last = c;
    }
    if (last == '-' || partlen > 63)
        return 0;
    return non_numeric;
}

/* Go avoidDNS: trailing-dot-trimmed ".onion" names skip DNS. */
static int dns_avoid_dns(const char *name)
{
    size_t length = strlen(name);
    if (length > 0 && name[length - 1] == '.')
        length--;
    if (length < 6)
        return 0;
    {
        char tail[8];
        size_t i;
        for (i = 0; i < 6; i++)
            tail[i] = name[length - 6 + i];
        tail[6] = '\0';
        return dns_name_equal_ci(tail, ".onion");
    }
}

/* absDomainName heuristic: lowercase; dotted names gain a trailing
 * dot, dotless names (localhost, myhost) stay bare. */
static void dns_abs_key(const char *name, char *out, size_t capacity)
{
    size_t length = strlen(name);
    size_t i;
    int has_dot = strchr(name, '.') != NULL;
    int need_dot = has_dot && (length == 0 || name[length - 1] != '.');
    if (need_dot)
        length++;
    if (length >= capacity)
        length = capacity - 1u;
    for (i = 0; i < length; i++) {
        char c = (i < strlen(name)) ? name[i] : '.';
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        out[i] = c;
    }
    out[i] = '\0';
}

/* Parse an IP literal; addr_kind: 4 = IPv4, 6 = IPv6 (network order). */
static int dns_parse_ip_literal(const char *s, uint8_t addr[16],
                                int *addr_kind)
{
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET, s, &v4) == 1) {
        memset(addr, 0, 16);
        memcpy(addr, &v4, 4);
        *addr_kind = 4;
        return 1;
    }
    if (inet_pton(AF_INET6, s, &v6) == 1) {
        memcpy(addr, &v6, 16);
        *addr_kind = 6;
        return 1;
    }
    return 0;
}

static int dns_addr_is_v4_mapped(const uint8_t addr[16])
{
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0,
                                       0, 0, 0, 0, 0xff, 0xff};
    return memcmp(addr, prefix, sizeof prefix) == 0;
}

/* Go JoinHostPort(ip, "53") display form. */
static void dns_format_server(const uint8_t addr[16], int addr_kind,
                              uint16_t port, char *out, size_t capacity)
{
    char ip_text[64];
    if (addr_kind == 4) {
        struct in_addr v4;
        memcpy(&v4, addr, 4);
        if (inet_ntop(AF_INET, &v4, ip_text, sizeof ip_text) == NULL)
            copy_text(ip_text, sizeof ip_text, "127.0.0.1");
        (void)snprintf(out, capacity, "%s:%u", ip_text, (unsigned)port);
    } else {
        struct in6_addr v6;
        memcpy(&v6, addr, 16);
        if (inet_ntop(AF_INET6, &v6, ip_text, sizeof ip_text) == NULL)
            copy_text(ip_text, sizeof ip_text, "::1");
        (void)snprintf(out, capacity, "[%s]:%u", ip_text, (unsigned)port);
    }
}

static void dns_ensure_rooted(const char *in, char *out, size_t capacity)
{
    size_t length = strlen(in);
    size_t have;
    copy_text(out, capacity, in);
    have = strlen(out);
    if ((length == 0 || in[length - 1] != '.') && have + 1 < capacity) {
        out[have] = '.';
        out[have + 1] = '\0';
    }
}

static void dns_config_defaults(dns_query *query)
{
    query->server_count = 0;
    query->attempts = 2;
    query->timeout_ms = 5000u;
    query->ndots = 1;
    query->use_tcp = 0;
    query->trust_ad = 0;
    query->rotate = 0;
    query->search_count = 0;
}

static void dns_add_default_servers(dns_query *query)
{
    /* Go defaultNS = {"127.0.0.1:53", "[::1]:53"} */
    struct in_addr v4;
    struct in6_addr v6;
    inet_pton(AF_INET, "127.0.0.1", &v4);
    memset(query->server_addrs[0], 0, 16);
    memcpy(query->server_addrs[0], &v4, 4);
    query->server_is_v6[0] = 0;
    query->server_ports[0] = 53;
    copy_text(query->server_names[0], sizeof query->server_names[0],
              "127.0.0.1:53");
    inet_pton(AF_INET6, "::1", &v6);
    memcpy(query->server_addrs[1], &v6, 16);
    query->server_is_v6[1] = 1;
    query->server_ports[1] = 53;
    copy_text(query->server_names[1], sizeof query->server_names[1],
              "[::1]:53");
    query->server_count = 2;
}

#ifndef _WIN32
/* Split a line into whitespace-separated fields (Go getFields). */
static int dns_get_fields(char *line, char **fields, int max_fields)
{
    int count = 0;
    char *p = line;
    while (*p != '\0' && count < max_fields) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            p++;
        if (*p == '\0')
            break;
        fields[count++] = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' &&
               *p != '\n')
            p++;
        if (*p != '\0')
            *p++ = '\0';
    }
    return count;
}

static void dns_default_search(char search[][256], int *count)
{
    char hostname[256];
    char *dot;
    *count = 0;
    if (gethostname(hostname, sizeof hostname - 1u) != 0)
        return;
    hostname[sizeof hostname - 1u] = '\0';
    dot = strchr(hostname, '.');
    if (dot != NULL && dot[1] != '\0') {
        dns_ensure_rooted(dot + 1, search[0], 256);
        *count = 1;
    }
}

/* Parse /etc/resolv.conf into the query snapshot (Go dnsReadConfig). */
static void dns_parse_resolv_conf(dns_query *query)
{
    FILE *file;
    char line[512];
    dns_config_defaults(query);
    file = fopen("/etc/resolv.conf", "r");
    if (file != NULL) {
        while (fgets(line, sizeof line, file) != NULL) {
            char *fields[32];
            int nfields;
            if (line[0] == ';' || line[0] == '#')
                continue;
            nfields = dns_get_fields(line, fields, 32);
            if (nfields < 1)
                continue;
            if (strcmp(fields[0], "nameserver") == 0) {
                uint8_t addr[16];
                int kind = 0;
                if (nfields > 1 &&
                    query->server_count < (int)DNS_MAX_SERVERS &&
                    dns_parse_ip_literal(fields[1], addr, &kind)) {
                    int slot = query->server_count++;
                    memcpy(query->server_addrs[slot], addr, 16);
                    query->server_is_v6[slot] = kind != 4;
                    query->server_ports[slot] = 53;
                    dns_format_server(addr, kind, 53,
                                      query->server_names[slot],
                                      sizeof query->server_names[slot]);
                }
            } else if (strcmp(fields[0], "domain") == 0) {
                if (nfields > 1) {
                    dns_ensure_rooted(fields[1], query->search[0],
                                      sizeof query->search[0]);
                    query->search_count = 1;
                }
            } else if (strcmp(fields[0], "search") == 0) {
                int i;
                query->search_count = 0;
                for (i = 1; i < nfields; i++) {
                    char rooted[256];
                    dns_ensure_rooted(fields[i], rooted, sizeof rooted);
                    if (strcmp(rooted, ".") == 0)
                        continue;
                    if (query->search_count < (int)DNS_MAX_SEARCH)
                        copy_text(query->search[query->search_count++], 256,
                                  rooted);
                }
            } else if (strcmp(fields[0], "options") == 0) {
                int i;
                for (i = 1; i < nfields; i++) {
                    const char *s = fields[i];
                    if (strncmp(s, "ndots:", 6) == 0) {
                        int n = dns_dtoi(s + 6);
                        if (n > 15)
                            n = 15;
                        query->ndots = n;
                    } else if (strncmp(s, "timeout:", 8) == 0) {
                        int n = dns_dtoi(s + 8);
                        if (n < 1)
                            n = 1;
                        query->timeout_ms = (uint32_t)n * 1000u;
                    } else if (strncmp(s, "attempts:", 9) == 0) {
                        int n = dns_dtoi(s + 9);
                        if (n < 1)
                            n = 1;
                        query->attempts = n;
                    } else if (strcmp(s, "rotate") == 0) {
                        query->rotate = 1;
                    } else if (strcmp(s, "use-vc") == 0 ||
                               strcmp(s, "usevc") == 0 ||
                               strcmp(s, "tcp") == 0) {
                        query->use_tcp = 1;
                    } else if (strcmp(s, "trust-ad") == 0) {
                        query->trust_ad = 1;
                    }
                }
            }
        }
        fclose(file);
    }
    if (query->server_count == 0)
        dns_add_default_servers(query);
    if (query->search_count == 0)
        dns_default_search(query->search, &query->search_count);
}
#endif

/* ---- /etc/hosts static lookup (Go lookupStaticHost) ---- */

/* Darwin struct stat calls the mtime-with-nsec member st_mtimespec. */
#if defined(__APPLE__)
#define DNS_STAT_MTIM_NSEC(st) ((st).st_mtimespec.tv_nsec)
#else
#define DNS_STAT_MTIM_NSEC(st) ((st).st_mtim.tv_nsec)
#endif

#ifndef _WIN32
static void dns_hosts_reload(ygg_dns_resolver *resolver)
{
    struct stat st;
    FILE *file;
    char line[512];
    if (stat("/etc/hosts", &st) != 0)
        return;
    if (resolver->hosts_loaded &&
        (int64_t)st.st_mtime == resolver->hosts_mtime_sec &&
        DNS_STAT_MTIM_NSEC(st) == resolver->hosts_mtime_nsec &&
        (int64_t)st.st_size == resolver->hosts_size)
        return;
    file = fopen("/etc/hosts", "r");
    resolver->hosts_count = 0;
    resolver->hosts_loaded = 1;
    resolver->hosts_mtime_sec = (int64_t)st.st_mtime;
    resolver->hosts_mtime_nsec = (int64_t)DNS_STAT_MTIM_NSEC(st);
    resolver->hosts_size = (int64_t)st.st_size;
    if (file == NULL)
        return;
    while (fgets(line, sizeof line, file) != NULL) {
        char *hash = strchr(line, '#');
        char *fields[32];
        uint8_t addr[16];
        int kind = 0, nfields, i;
        if (hash != NULL)
            *hash = '\0';
        nfields = dns_get_fields(line, fields, 32);
        if (nfields < 2)
            continue;
        if (!dns_parse_ip_literal(fields[0], addr, &kind))
            continue;
        for (i = 1; i < nfields; i++) {
            dns_host_entry *entry;
            if (resolver->hosts_count >= 1024)
                break;
            entry = &resolver->hosts[resolver->hosts_count++];
            dns_abs_key(fields[i], entry->key, sizeof entry->key);
            memcpy(entry->addr, addr, 16);
            entry->addr_kind = kind;
        }
    }
    fclose(file);
}
#endif

/* Returns 1 when a usable IPv6 address was found (copied out),
 * 2 when the name is in /etc/hosts but has no IPv6 address,
 * 0 when the name is not in /etc/hosts. */
static int dns_hosts_lookup(ygg_dns_resolver *resolver, const char *name,
                            uint8_t addr_out[16])
{
#ifndef _WIN32
    char key[256];
    size_t i;
    int found = 0;
    dns_hosts_reload(resolver);
    dns_abs_key(name, key, sizeof key);
    for (i = 0; i < resolver->hosts_count; i++) {
        dns_host_entry *entry = &resolver->hosts[i];
        if (strcmp(entry->key, key) != 0)
            continue;
        found = 1;
        if (entry->addr_kind == 6 &&
            !dns_addr_is_v4_mapped(entry->addr)) {
            memcpy(addr_out, entry->addr, 16);
            return 1;
        }
    }
    return found ? 2 : 0;
#else
    (void)resolver;
    (void)name;
    (void)addr_out;
    return 0;
#endif
}

/* ---- candidates (Go dnsConfig.nameList) ---- */

static void dns_add_candidate(dns_query *query, const char *fqdn, int is_orig)
{
    if (query->cand_count >= (int)DNS_MAX_CANDIDATES)
        return;
    copy_text(query->candidates[query->cand_count], 256, fqdn);
    query->cand_is_orig[query->cand_count] = is_orig;
    query->cand_count++;
}

static void dns_build_candidates(dns_query *query)
{
    const char *name = query->orig_name;
    size_t length = strlen(name);
    int rooted = length > 0 && name[length - 1] == '.';
    char rooted_name[256];
    int dots = 0, has_ndots, i;
    query->cand_count = 0;
    if (rooted) {
        if (!dns_avoid_dns(name))
            dns_add_candidate(query, name, 1);
        return;
    }
    for (i = 0; name[i] != '\0'; i++)
        if (name[i] == '.')
            dots++;
    has_ndots = dots >= query->ndots;
    dns_ensure_rooted(name, rooted_name, sizeof rooted_name);
    if (has_ndots && !dns_avoid_dns(rooted_name))
        dns_add_candidate(query, rooted_name, 1);
    for (i = 0; i < query->search_count; i++) {
        char fqdn[512];
        size_t used = strlen(rooted_name);
        size_t slen = strlen(query->search[i]);
        if (used + slen >= sizeof fqdn)
            continue;
        memcpy(fqdn, rooted_name, used);
        memcpy(fqdn + used, query->search[i], slen + 1);
        if (!dns_avoid_dns(fqdn) && strlen(fqdn) <= 254)
            dns_add_candidate(query, fqdn, 0);
    }
    if (!has_ndots && !dns_avoid_dns(rooted_name))
        dns_add_candidate(query, rooted_name, 1);
}

/* ---- query construction (Go newRequest: RD, AD iff trust-ad) ---- */

static size_t dns_build_wire_query(const char *fqdn_rooted, uint16_t txid,
                                   int trust_ad, uint8_t *out,
                                   size_t capacity)
{
    /* The shipped Go resolver sends no EDNS0 OPT (arcount=0 on the
     * wire in live captures), so neither do we. */
    char name[256];
    size_t length, inner;
    if (capacity < 17u)
        return 0;
    copy_text(name, sizeof name, fqdn_rooted);
    length = strlen(name);
    if (length > 0 && name[length - 1] == '.')
        name[length - 1] = '\0';
    if (name[0] == '\0') {
        /* root name: header + single zero label + question + OPT */
        memset(out, 0, 12);
        out[0] = (uint8_t)(txid >> 8);
        out[1] = (uint8_t)txid;
        out[2] = 0x01;
        if (trust_ad)
            out[3] = 0x20;
        out[5] = 0x01; /* qdcount */
        out[9] = 0x01; /* arcount */
        out[12] = 0x00;
        out[13] = 0x00;
        out[14] = 0x1c;
        out[15] = 0x00;
        out[16] = 0x01;
        return 17u;
    }
    inner = ygg_dns_build_aaaa_query(out, capacity, txid, name);
    if (inner == 0)
        return 0;
    if (trust_ad)
        out[3] |= 0x20;
    return inner;
}

/* ---- shared outcome bookkeeping ---- */

/* Go's error preference: first error wins, except an error from the
 * rooted original-name candidate replaces it. */
static void dns_record_error(dns_query *query, int kind, const char *server,
                             const char *text, int is_orig)
{
    if (!query->have_error || is_orig) {
        query->error_kind = kind;
        copy_text(query->error_server, sizeof query->error_server, server);
        copy_text(query->error_text, sizeof query->error_text, text);
        query->have_error = 1;
    }
}

static const char *dns_current_server(const dns_query *query)
{
    uint32_t slot;
    if (query->server_count <= 0)
        return "";
    slot = (query->server_offset + (uint32_t)query->server_pos) %
           (uint32_t)query->server_count;
    return query->server_names[slot];
}

/* Close any in-flight TCP retry connection; ownership passes to the
 * transport, which releases it when the stack reaches a terminal
 * state. No-op when no TCP exchange is active. */
static void dns_tcp_close_conn(dns_query *query)
{
    if (query->tcp_conn != NULL && query->owner != NULL &&
        query->owner->has_tcp_ops &&
        query->owner->tcp_ops.close != NULL) {
        query->owner->tcp_ops.close(query->owner->context, query->tcp_conn,
                                    iw_now_ms());
    }
    query->tcp_conn = NULL;
    free(query->tcp_message);
    query->tcp_message = NULL;
    query->tcp_message_length = 0;
    query->tcp_message_have = 0;
    query->tcp_header_have = 0;
    query->tcp_tx_length = 0;
    query->tcp_tx_sent = 0;
    query->tcp_phase = DNS_TCP_NONE;
}

static void dns_finish_failed(dns_query *query)
{
    dns_tcp_close_conn(query);
    query->state = DNS_STATE_FAILED;
    query->exchange_active = 0;
    if (!query->have_error) {
        query->error_kind = YGG_DNS_LOOKUP_MISBEHAVING;
        copy_text(query->error_server, sizeof query->error_server,
                  query->server_count > 0 ? query->server_names[0] : "");
        copy_text(query->error_text, sizeof query->error_text,
                  "server misbehaving");
        query->have_error = 1;
    }
}

static void dns_next_candidate(dns_query *query)
{
    dns_tcp_close_conn(query);
    query->cand_idx++;
    query->attempt_idx = 0;
    query->server_pos = 0;
    query->exchange_active = 0;
    if (query->cand_idx >= query->cand_count) {
        dns_finish_failed(query);
        return;
    }
    if (query->rotate && query->server_count > 0)
        query->server_offset =
            __atomic_fetch_add(&query->owner->rotate_counter, 1u,
                               __ATOMIC_RELAXED) %
            (uint32_t)query->server_count;
    else
        query->server_offset = 0;
}

/* Move to the next server/attempt after a temporary exchange error. */
static void dns_advance_exchange(dns_query *query)
{
    dns_tcp_close_conn(query);
    query->exchange_active = 0;
    if (++query->server_pos < query->server_count)
        return;
    query->server_pos = 0;
    if (++query->attempt_idx < query->attempts)
        return;
    dns_next_candidate(query);
}

/* Classify a parsed response (state==2). Sets kind/text on temp errors
 * and copies the AAAA address on success. */
static int dns_classify(const dns_response_info *resp, int *kind,
                        char *text, size_t text_capacity,
                        uint8_t addr_out[16])
{
    if (resp->rcode == 3)
        return DNS_EX_NO_SUCH_HOST;
    if (resp->rcode != 0) {
        *kind = YGG_DNS_LOOKUP_MISBEHAVING;
        copy_text(text, text_capacity, "server misbehaving");
        return DNS_EX_TEMP_ERROR;
    }
    if (resp->has_aaaa) {
        memcpy(addr_out, resp->aaaa, 16);
        return DNS_EX_SUCCESS;
    }
    if (resp->answers_malformed) {
        *kind = YGG_DNS_LOOKUP_TRANSPORT;
        copy_text(text, text_capacity, "cannot unmarshal DNS message");
        return DNS_EX_TEMP_ERROR;
    }
    if (resp->ancount == 0 && !resp->aa && !resp->ra &&
        !resp->has_additional) {
        *kind = YGG_DNS_LOOKUP_LAME;
        copy_text(text, text_capacity, "lame referral");
        return DNS_EX_TEMP_ERROR;
    }
    return DNS_EX_NO_SUCH_HOST;
}

/* ---- query creation (files first, then domain validation) ---- */

static dns_query *dns_query_create(ygg_dns_resolver *resolver,
                                   const char *hostname, int transport_ygo,
                                   const uint8_t ns_addr[16],
                                   uint16_t ns_port)
{
    dns_query *query = (dns_query *)calloc(1, sizeof *query);
    uint8_t addr[16];
    int hosts;
    if (query == NULL)
        return NULL;
    query->owner = resolver;
    query->transport_ygo = transport_ygo;
    if (ns_addr != NULL)
        memcpy(query->ns_addr, ns_addr, 16);
    query->ns_port = ns_port;
    copy_text(query->orig_name, sizeof query->orig_name, hostname);
#ifdef _WIN32
    dns_config_defaults(query);
    dns_add_default_servers(query);
    query->search_count = 0;
    {
        char search0[256];
        int count0 = 0;
        char hostname_buf[256];
        if (gethostname(hostname_buf, sizeof hostname_buf - 1u) == 0) {
            char *dot;
            hostname_buf[sizeof hostname_buf - 1u] = '\0';
            dot = strchr(hostname_buf, '.');
            if (dot != NULL && dot[1] != '\0') {
                dns_ensure_rooted(dot + 1, search0, sizeof search0);
                copy_text(query->search[0], 256, search0);
                count0 = 1;
            }
        }
        query->search_count = count0;
    }
#else
    dns_parse_resolv_conf(query);
#endif
    query->state = DNS_STATE_RUNNING;
    hosts = dns_hosts_lookup(resolver, hostname, addr);
    if (hosts == 1) {
        memcpy(query->result, addr, 16);
        query->state = DNS_STATE_DONE;
        return query;
    }
    if (hosts == 2) {
        query->state = DNS_STATE_FAILED;
        query->error_kind = YGG_DNS_LOOKUP_NO_SUITABLE;
        query->have_error = 1;
        return query;
    }
    if (!dns_is_domain_name(hostname)) {
        query->state = DNS_STATE_FAILED;
        query->error_kind = YGG_DNS_LOOKUP_NO_SUCH_HOST;
        query->error_server[0] = '\0';
        copy_text(query->error_text, sizeof query->error_text,
                  "no such host");
        query->have_error = 1;
        return query;
    }
    dns_build_candidates(query);
    if (query->cand_count == 0) {
        /* Go: empty result -> ip6 filter -> AddrError no suitable address */
        query->state = DNS_STATE_FAILED;
        query->error_kind = YGG_DNS_LOOKUP_NO_SUITABLE;
        query->have_error = 1;
        return query;
    }
    query->cand_idx = 0;
    query->attempt_idx = 0;
    query->server_pos = 0;
    if (query->rotate && query->server_count > 0)
        query->server_offset =
            __atomic_fetch_add(&resolver->rotate_counter, 1u,
                               __ATOMIC_RELAXED) %
            (uint32_t)query->server_count;
    else
        query->server_offset = 0;
    return query;
}

static dns_query *dns_find_query(ygg_dns_resolver *resolver,
                                 const char *hostname)
{
    dns_query *query;
    for (query = resolver->queries; query != NULL; query = query->next)
        if (strcmp(query->orig_name, hostname) == 0)
            return query;
    return NULL;
}

static void dns_free_query(dns_query *query)
{
    if (query == NULL)
        return;
    dns_tcp_close_conn(query);
#ifndef _WIN32
    if (query->thread_started && !query->thread_done)
        (void)pthread_join(query->thread, NULL);
    else if (query->thread_started)
        (void)pthread_join(query->thread, NULL);
#else
    if (query->thread_handle != NULL) {
        (void)WaitForSingleObject(query->thread_handle, INFINITE);
        (void)CloseHandle(query->thread_handle);
    }
#endif
    free(query);
}

static void dns_sweep_terminal(ygg_dns_resolver *resolver)
{
    dns_query **link = &resolver->queries;
    while (*link != NULL) {
        dns_query *query = *link;
        if (query->state != DNS_STATE_RUNNING &&
            (query->transport_ygo || query->thread_done)) {
            *link = query->next;
            dns_free_query(query);
        } else {
            link = &query->next;
        }
    }
}


/* ---- nameserver TCP retry (after a TC response) ---- */

static void dns_tcp_endpoint(const uint8_t address[16], uint16_t port,
                             char *out, size_t capacity)
{
    if (dns_addr_is_v4_mapped(address)) {
        (void)snprintf(out, capacity, "%u.%u.%u.%u:%u", address[12],
                       address[13], address[14], address[15],
                       (unsigned)port);
        return;
    }
    {
        char ip_text[64];
        struct in6_addr addr6;
        memcpy(&addr6, address, 16);
        if (inet_ntop(AF_INET6, &addr6, ip_text, sizeof ip_text) == NULL)
            copy_text(ip_text, sizeof ip_text, "::");
        (void)snprintf(out, capacity, "[%s]:%u", ip_text, (unsigned)port);
    }
}

static void dns_tcp_endpoints(const dns_query *query, char *local_out,
                              size_t local_capacity, char *remote_out,
                              size_t remote_capacity)
{
    uint8_t zero[16];
    uint16_t local_port = 0;
    memset(zero, 0, sizeof zero);
    if (query->owner != NULL && query->owner->has_tcp_ops &&
        query->owner->tcp_ops.local_port != NULL &&
        query->tcp_conn != NULL)
        local_port = query->owner->tcp_ops.local_port(
            query->owner->context, query->tcp_conn);
    dns_tcp_endpoint(query->owner != NULL &&
                             query->owner->has_local_addr
                         ? query->owner->local_addr
                         : zero,
                     local_port, local_out, local_capacity);
    dns_tcp_endpoint(query->ns_addr, query->ns_port, remote_out,
                     remote_capacity);
}

/* Record a temporary TCP-exchange error and move to the next
 * server/attempt (Go tryOneName on exchange error). Returns 1. */
static int dns_tcp_fail(dns_query *query, int kind, const char *text)
{
    int is_orig = query->cand_is_orig[query->cand_idx];
    char server[64];
    copy_text(server, sizeof server, dns_current_server(query));
    dns_tcp_close_conn(query);
    dns_record_error(query, kind, server, text, is_orig);
    dns_advance_exchange(query);
    return 1;
}

static int dns_tcp_phase_fail(dns_query *query, int rc)
{
    char local_text[80], remote_text[80], message[256];
    const char *op;
    const char *detail;
    int kind = YGG_DNS_LOOKUP_TRANSPORT;
    dns_tcp_endpoints(query, local_text, sizeof local_text, remote_text,
                      sizeof remote_text);
    if (query->tcp_phase == DNS_TCP_CONNECTING) {
        /* gonet's dial error carries no local endpoint and the
         * "connection was refused" spelling (observed live). */
        if (rc == YGG_DNS_TCP_ERR_TIMEOUT) {
            (void)snprintf(message, sizeof message,
                           "connect tcp %s: i/o timeout", remote_text);
            return dns_tcp_fail(query, YGG_DNS_LOOKUP_TIMEOUT, message);
        }
        if (rc == YGG_DNS_TCP_ERR_REFUSED ||
            rc == YGG_DNS_TCP_ERR_RESET) {
            (void)snprintf(message, sizeof message,
                           "connect tcp %s: connection was refused",
                           remote_text);
            return dns_tcp_fail(query, kind, message);
        }
        (void)snprintf(message, sizeof message, "connect tcp %s: i/o error",
                       remote_text);
        return dns_tcp_fail(query, kind, message);
    } else if (query->tcp_phase == DNS_TCP_WRITING) {
        op = "write";
        if (rc == YGG_DNS_TCP_ERR_TIMEOUT) {
            detail = "i/o timeout";
            kind = YGG_DNS_LOOKUP_TIMEOUT;
        } else if (rc == YGG_DNS_TCP_ERR_REFUSED ||
                   rc == YGG_DNS_TCP_ERR_RESET) {
            detail = "connection reset by peer";
        } else {
            detail = "i/o error";
        }
    } else {
        op = "read";
        if (rc == YGG_DNS_TCP_ERR_TIMEOUT) {
            detail = "i/o timeout";
            kind = YGG_DNS_LOOKUP_TIMEOUT;
        } else if (rc == YGG_DNS_TCP_ERR_REFUSED ||
                   rc == YGG_DNS_TCP_ERR_RESET) {
            detail = "connection reset by peer";
        } else {
            detail = "i/o error";
        }
    }
    (void)snprintf(message, sizeof message, "%s tcp %s->%s: %s", op,
                   local_text, remote_text, detail);
    return dns_tcp_fail(query, kind, message);
}

static int dns_tcp_eof_fail(dns_query *query, int partial)
{
    char local_text[80], remote_text[80], message[256];
    dns_tcp_endpoints(query, local_text, sizeof local_text, remote_text,
                      sizeof remote_text);
    (void)snprintf(message, sizeof message, "read tcp %s->%s: %s",
                   local_text, remote_text,
                   partial ? "unexpected EOF" : "EOF");
    return dns_tcp_fail(query, YGG_DNS_LOOKUP_TRANSPORT, message);
}

/* A complete TCP response arrived: parse and classify like a UDP
 * response (a TC bit in a TCP response is returned as-is, per Go).
 * Returns 1 (the exchange always concludes here). */
static int dns_tcp_complete(dns_query *query)
{
    dns_response_info resp;
    int classified, kind = YGG_DNS_LOOKUP_MISBEHAVING;
    char text[128];
    uint8_t addr[16];
    int is_orig = query->cand_is_orig[query->cand_idx];
    char server[64];
    copy_text(server, sizeof server, dns_current_server(query));
    memset(&resp, 0, sizeof resp);
    if (query->tcp_message_length != 0 && query->tcp_message != NULL)
        dns_parse_response(query->tcp_message, query->tcp_message_length,
                           query->txid,
                           query->candidates[query->cand_idx], &resp);
    dns_tcp_close_conn(query);
    if (resp.state == 0) {
        dns_record_error(query, YGG_DNS_LOOKUP_TRANSPORT, server,
                         "cannot unmarshal DNS message", is_orig);
        dns_advance_exchange(query);
        return 1;
    }
    if (resp.state == 1) {
        dns_record_error(query, YGG_DNS_LOOKUP_TRANSPORT, server,
                         "invalid DNS response", is_orig);
        dns_advance_exchange(query);
        return 1;
    }
    classified = dns_classify(&resp, &kind, text, sizeof text, addr);
    if (classified == DNS_EX_SUCCESS) {
        memcpy(query->result, addr, 16);
        query->state = DNS_STATE_DONE;
        query->exchange_active = 0;
        return 1;
    }
    if (classified == DNS_EX_NO_SUCH_HOST) {
        dns_record_error(query, YGG_DNS_LOOKUP_NO_SUCH_HOST, server,
                         "no such host", is_orig);
        dns_next_candidate(query);
        return 1;
    }
    dns_record_error(query, kind, server, text, is_orig);
    dns_advance_exchange(query);
    return 1;
}

/* Drive one step of the TCP retry exchange. Returns 1 when the
 * exchange concluded (success, next candidate, or next attempt),
 * 0 while it is still in flight. */
static int dns_drive_tcp_ygo(ygg_dns_resolver *resolver, dns_query *query,
                             uint64_t now_ms)
{
    int steps = 0;
    if (!resolver->has_tcp_ops || resolver->tcp_ops.connect == NULL)
        return dns_tcp_phase_fail(query, YGG_DNS_TCP_ERR_OTHER);
    while (query->state == DNS_STATE_RUNNING &&
           query->tcp_phase != DNS_TCP_NONE && steps++ < 24) {
        if (query->tcp_phase != DNS_TCP_PENDING &&
            now_ms >= query->tcp_deadline_ms)
            return dns_tcp_phase_fail(query, YGG_DNS_TCP_ERR_TIMEOUT);
        switch (query->tcp_phase) {
        case DNS_TCP_PENDING: {
            int rc;
            query->tcp_tx[0] =
                (uint8_t)(query->query_length >> 8);
            query->tcp_tx[1] = (uint8_t)query->query_length;
            memcpy(query->tcp_tx + 2, query->query, query->query_length);
            query->tcp_tx_length = query->query_length + 2u;
            query->tcp_tx_sent = 0;
            query->tcp_header_have = 0;
            query->tcp_message_length = 0;
            query->tcp_message_have = 0;
            /* Go sets a fresh deadline per network in exchange(). */
            query->tcp_deadline_ms = now_ms + query->timeout_ms;
            query->tcp_phase = DNS_TCP_CONNECTING;
            rc = resolver->tcp_ops.connect(resolver->context,
                                           query->ns_addr, query->ns_port,
                                           now_ms, &query->tcp_conn);
            if (rc != YGG_DNS_TCP_OK || query->tcp_conn == NULL) {
                query->tcp_conn = NULL;
                return dns_tcp_phase_fail(
                    query, rc != YGG_DNS_TCP_OK ? rc
                                                : YGG_DNS_TCP_ERR_OTHER);
            }
            break;
        }
        case DNS_TCP_CONNECTING: {
            int error = YGG_DNS_TCP_ERR_OTHER;
            int st;
            if (resolver->tcp_ops.state == NULL)
                return dns_tcp_phase_fail(query, YGG_DNS_TCP_ERR_OTHER);
            st = resolver->tcp_ops.state(resolver->context,
                                         query->tcp_conn, &error);
            if (st == YGG_DNS_TCP_STATE_FAILED ||
                st == YGG_DNS_TCP_STATE_CLOSED)
                return dns_tcp_phase_fail(query, error);
            if (st != YGG_DNS_TCP_STATE_ESTABLISHED)
                return 0;
            query->tcp_phase = DNS_TCP_WRITING;
            break;
        }
        case DNS_TCP_WRITING: {
            size_t accepted = 0;
            int rc;
            if (resolver->tcp_ops.write == NULL)
                return dns_tcp_phase_fail(query, YGG_DNS_TCP_ERR_OTHER);
            rc = resolver->tcp_ops.write(
                resolver->context, query->tcp_conn,
                query->tcp_tx + query->tcp_tx_sent,
                query->tcp_tx_length - query->tcp_tx_sent, now_ms,
                &accepted);
            if (rc == YGG_DNS_TCP_OK) {
                query->tcp_tx_sent += accepted;
                if (query->tcp_tx_sent >= query->tcp_tx_length) {
                    query->tcp_header_have = 0;
                    query->tcp_phase = DNS_TCP_READING_HEADER;
                    break;
                }
                if (accepted == 0)
                    return 0;
                break;
            }
            if (rc == YGG_DNS_TCP_WOULD_BLOCK)
                return 0;
            return dns_tcp_phase_fail(query, rc);
        }
        case DNS_TCP_READING_HEADER: {
            size_t received = 0;
            int rc;
            if (resolver->tcp_ops.read == NULL)
                return dns_tcp_phase_fail(query, YGG_DNS_TCP_ERR_OTHER);
            rc = resolver->tcp_ops.read(
                resolver->context, query->tcp_conn,
                query->tcp_header + query->tcp_header_have,
                2u - query->tcp_header_have, now_ms, &received);
            if (rc == YGG_DNS_TCP_OK) {
                query->tcp_header_have += received;
                if (query->tcp_header_have == 2u) {
                    query->tcp_message_length =
                        (uint16_t)(((uint16_t)query->tcp_header[0] << 8) |
                                   query->tcp_header[1]);
                    if (query->tcp_message_length == 0)
                        return dns_tcp_complete(query);
                    query->tcp_message = (uint8_t *)malloc(
                        query->tcp_message_length);
                    if (query->tcp_message == NULL)
                        return dns_tcp_phase_fail(
                            query, YGG_DNS_TCP_ERR_OTHER);
                    query->tcp_message_have = 0;
                    query->tcp_phase = DNS_TCP_READING_BODY;
                    break;
                }
                if (received == 0)
                    return 0;
                break;
            }
            if (rc == YGG_DNS_TCP_WOULD_BLOCK)
                return 0;
            if (rc == YGG_DNS_TCP_EOF)
                return dns_tcp_eof_fail(query,
                                         query->tcp_header_have != 0);
            return dns_tcp_phase_fail(query, rc);
        }
        case DNS_TCP_READING_BODY: {
            size_t received = 0;
            int rc;
            if (resolver->tcp_ops.read == NULL)
                return dns_tcp_phase_fail(query, YGG_DNS_TCP_ERR_OTHER);
            rc = resolver->tcp_ops.read(
                resolver->context, query->tcp_conn,
                query->tcp_message + query->tcp_message_have,
                (size_t)query->tcp_message_length -
                    query->tcp_message_have,
                now_ms, &received);
            if (rc == YGG_DNS_TCP_OK) {
                query->tcp_message_have += received;
                if (query->tcp_message_have >=
                    (size_t)query->tcp_message_length)
                    return dns_tcp_complete(query);
                if (received == 0)
                    return 0;
                break;
            }
            if (rc == YGG_DNS_TCP_WOULD_BLOCK)
                return 0;
            if (rc == YGG_DNS_TCP_EOF)
                return dns_tcp_eof_fail(
                    query, query->tcp_message_have != 0);
            return dns_tcp_phase_fail(query, rc);
        }
        default:
            query->tcp_phase = DNS_TCP_NONE;
            return 0;
        }
    }
    return 0;
}

/* ---- nameserver (ygg UDP) exchange driving ---- */

static void dns_drive_ygo(ygg_dns_resolver *resolver, dns_query *query,
                          uint64_t now_ms)
{
    int guard = 0;
    while (query->state == DNS_STATE_RUNNING && guard++ < 32) {
        const char *fqdn;
        int is_orig;
        if (query->tcp_phase != DNS_TCP_NONE) {
            /* A TC response switched this exchange to TCP; the UDP
             * deadline no longer applies (fresh TCP deadline). */
            if (dns_drive_tcp_ygo(resolver, query, now_ms))
                continue;
            break;
        }
        if (!query->exchange_active) {
            fqdn = query->candidates[query->cand_idx];
            is_orig = query->cand_is_orig[query->cand_idx];
            query->txid = random_u16();
            query->query_length = dns_build_wire_query(
                fqdn, query->txid, query->trust_ad, query->query,
                sizeof query->query);
            if (query->query_length == 0) {
                dns_record_error(query, YGG_DNS_LOOKUP_TRANSPORT, "",
                                 "cannot marshal DNS message", is_orig);
                dns_next_candidate(query);
                continue;
            }
            query->source_port = (uint16_t)(
                16000u + random_u16() % (65535u - 16000u + 1u));
            if (resolver->send(resolver->context, query->source_port,
                               query->ns_addr, query->ns_port, query->query,
                               query->query_length) == 0) {
                dns_record_error(query, YGG_DNS_LOOKUP_MISBEHAVING,
                                 dns_current_server(query),
                                 "server misbehaving", is_orig);
                dns_advance_exchange(query);
                continue;
            }
            query->exchange_active = 1;
            query->deadline_ms = now_ms + query->timeout_ms;
            continue;
        }
        if (now_ms >= query->deadline_ms) {
            char timeout_text[128];
            if (resolver->has_local_addr) {
                char ip_text[64];
                struct in6_addr local6;
                memcpy(&local6, resolver->local_addr, 16);
                if (inet_ntop(AF_INET6, &local6, ip_text,
                              sizeof ip_text) == NULL)
                    copy_text(ip_text, sizeof ip_text, "::");
                (void)snprintf(timeout_text, sizeof timeout_text,
                               "read udp [%s]:%u: i/o timeout", ip_text,
                               (unsigned)query->source_port);
            } else {
                copy_text(timeout_text, sizeof timeout_text, "i/o timeout");
            }
            dns_record_error(query, YGG_DNS_LOOKUP_TIMEOUT,
                             dns_current_server(query), timeout_text,
                             query->cand_is_orig[query->cand_idx]);
            dns_advance_exchange(query);
            continue;
        }
        break;
    }
}

/* ---- host transport: blocking Go-model exchange on a worker thread ---- */

static const char *dns_go_errno_text(int err)
{
    switch (err) {
    case ECONNREFUSED:
        return "connection refused";
    case EHOSTUNREACH:
        return "no route to host";
    case ENETUNREACH:
        return "network is unreachable";
    case ETIMEDOUT:
        return "connection timed out";
    case ECONNRESET:
        return "connection reset by peer";
    case EPIPE:
        return "broken pipe";
    case EINTR:
        return "interrupted system call";
    case EAGAIN:
        return "resource temporarily unavailable";
    default:
        return "i/o error";
    }
}

#ifndef _WIN32
static void dns_format_sockaddr(const struct sockaddr *sa, char *out,
                                size_t capacity)
{
    char ip_text[64];
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)sa;
        if (inet_ntop(AF_INET, &sin->sin_addr, ip_text, sizeof ip_text) ==
            NULL)
            copy_text(ip_text, sizeof ip_text, "0.0.0.0");
        (void)snprintf(out, capacity, "%s:%u", ip_text,
                       (unsigned)ntohs(sin->sin_port));
    } else {
        const struct sockaddr_in6 *sin6 =
            (const struct sockaddr_in6 *)sa;
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, ip_text,
                      sizeof ip_text) == NULL)
            copy_text(ip_text, sizeof ip_text, "::");
        (void)snprintf(out, capacity, "[%s]:%u", ip_text,
                       (unsigned)ntohs(sin6->sin6_port));
    }
}

static void dns_peer_text(const dns_query *query, int server_slot,
                          char *out, size_t capacity)
{
    dns_format_server(query->server_addrs[server_slot],
                      query->server_is_v6[server_slot] ? 6 : 4,
                      query->server_ports[server_slot], out, capacity);
}

static void dns_local_text(int sock, char *out, size_t capacity)
{
    struct sockaddr_storage local;
    socklen_t length = sizeof local;
    if (getsockname(sock, (struct sockaddr *)&local, &length) == 0)
        dns_format_sockaddr((struct sockaddr *)&local, out, capacity);
    else
        copy_text(out, capacity, "?:0");
}

typedef struct {
    int outcome; /* DNS_EX_SUCCESS / DNS_EX_NO_SUCH_HOST / DNS_EX_TEMP_ERROR */
    int kind;
    char text[128];
    char server[64]; /* empty = current server */
    uint8_t addr[16];
} dns_exchange_outcome;

static void dns_temp_outcome(dns_exchange_outcome *out, int kind,
                             const char *text)
{
    out->outcome = DNS_EX_TEMP_ERROR;
    out->kind = kind;
    copy_text(out->text, sizeof out->text, text);
    out->server[0] = '\0';
}

/* Wait until fd is ready or the deadline passes.
 * Returns 1 ready, 0 timeout, -1 error (errno preserved). */
static int dns_wait_ready(int fd, short events, uint64_t deadline_ms)
{
    for (;;) {
        uint64_t now = iw_now_ms();
        struct pollfd pfd;
        int rc;
        if (now >= deadline_ms)
            return 0;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        rc = poll(&pfd, 1, (int)(deadline_ms - now > 60000u
                                     ? 60000
                                     : (deadline_ms - now)));
        if (rc > 0)
            return 1;
        if (rc == 0)
            continue;
        if (errno == EINTR)
            continue;
        return -1;
    }
}

/* One UDP exchange attempt against one server. Returns 1 when the
 * response had TC set (caller retries over TCP), else 0 with *out set. */
static int dns_host_udp_exchange(dns_query *query, int server_slot,
                                 const uint8_t *wire, size_t wire_length,
                                 uint16_t txid, const char *fqdn,
                                 uint64_t deadline_ms,
                                 dns_exchange_outcome *out)
{
    int sock, family;
    struct sockaddr_storage peer;
    socklen_t peer_length;
    uint8_t buffer[4096];
    char server_text[64], local_text[96], message[256];
    family = query->server_is_v6[server_slot] ? AF_INET6 : AF_INET;
    memset(&peer, 0, sizeof peer);
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&peer;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, query->server_addrs[server_slot], 16);
        sin6->sin6_port = htons(query->server_ports[server_slot]);
        peer_length = sizeof *sin6;
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)&peer;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, query->server_addrs[server_slot], 4);
        sin->sin_port = htons(query->server_ports[server_slot]);
        peer_length = sizeof *sin;
    }
    dns_peer_text(query, server_slot, server_text, sizeof server_text);
    sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0) {
        (void)snprintf(message, sizeof message, "dial udp %s: %s",
                       server_text, dns_go_errno_text(errno));
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
        return 0;
    }
    if (connect(sock, (struct sockaddr *)&peer, peer_length) != 0) {
        (void)snprintf(message, sizeof message, "dial udp %s: %s",
                       server_text, dns_go_errno_text(errno));
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
        close(sock);
        return 0;
    }
    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
    dns_local_text(sock, local_text, sizeof local_text);
    {
        ssize_t sent = send(sock, wire, wire_length, 0);
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int ready = dns_wait_ready(sock, POLLOUT, deadline_ms);
            if (ready == 0) {
                (void)snprintf(message, sizeof message,
                               "read udp %s->%s: i/o timeout", local_text,
                               server_text);
                dns_temp_outcome(out, YGG_DNS_LOOKUP_TIMEOUT, message);
                close(sock);
                return 0;
            }
            sent = ready > 0 ? send(sock, wire, wire_length, 0) : -1;
        }
        if (sent < 0) {
            (void)snprintf(message, sizeof message, "write udp %s->%s: %s",
                           local_text, server_text,
                           dns_go_errno_text(errno));
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
            close(sock);
            return 0;
        }
    }
    for (;;) {
        int ready = dns_wait_ready(sock, POLLIN, deadline_ms);
        ssize_t received;
        dns_response_info resp;
        int classified;
        if (ready == 0) {
            (void)snprintf(message, sizeof message,
                           "read udp %s->%s: i/o timeout", local_text,
                           server_text);
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TIMEOUT, message);
            close(sock);
            return 0;
        }
        if (ready < 0) {
            (void)snprintf(message, sizeof message, "read udp %s->%s: %s",
                           local_text, server_text,
                           dns_go_errno_text(errno));
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
            close(sock);
            return 0;
        }
        received = recv(sock, buffer, sizeof buffer, 0);
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            (void)snprintf(message, sizeof message, "read udp %s->%s: %s",
                           local_text, server_text,
                           dns_go_errno_text(errno));
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
            close(sock);
            return 0;
        }
        dns_parse_response(buffer, (size_t)received, txid, fqdn, &resp);
        if (resp.state < 2)
            continue; /* Go ignores invalid UDP responses */
        if (resp.tc) {
            close(sock);
            return 1;
        }
        classified = dns_classify(&resp, &out->kind, out->text,
                                  sizeof out->text, out->addr);
        out->outcome = classified;
        close(sock);
        return 0;
    }
}

/* Read exactly count bytes before the deadline. Returns 1 ok,
 * 0 timeout/EOF (text set), -1 error (text set via message). */
static int dns_read_exact(int sock, uint8_t *buffer, size_t count,
                          uint64_t deadline_ms, const char *local_text,
                          const char *server_text, char *message,
                          size_t message_capacity)
{
    size_t have = 0;
    int any = 0;
    while (have < count) {
        int ready = dns_wait_ready(sock, POLLIN, deadline_ms);
        ssize_t received;
        if (ready == 0) {
            (void)snprintf(message, message_capacity,
                           "read tcp %s->%s: i/o timeout", local_text,
                           server_text);
            return 0;
        }
        if (ready < 0) {
            (void)snprintf(message, message_capacity,
                           "read tcp %s->%s: %s", local_text, server_text,
                           dns_go_errno_text(errno));
            return -1;
        }
        received = recv(sock, buffer + have, count - have, 0);
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            (void)snprintf(message, message_capacity,
                           "read tcp %s->%s: %s", local_text, server_text,
                           dns_go_errno_text(errno));
            return -1;
        }
        if (received == 0) {
            copy_text(message, message_capacity,
                      any ? "unexpected EOF" : "EOF");
            return 0;
        }
        any = 1;
        have += (size_t)received;
    }
    return 1;
}

static void dns_host_tcp_exchange(dns_query *query, int server_slot,
                                  const uint8_t *wire, size_t wire_length,
                                  uint16_t txid, const char *fqdn,
                                  uint64_t deadline_ms,
                                  dns_exchange_outcome *out)
{
    int sock, family;
    struct sockaddr_storage peer;
    socklen_t peer_length;
    char server_text[64], local_text[96], message[256];
    uint8_t header[2];
    uint16_t msg_length;
    uint8_t *buffer;
    int ready, error = 0;
    socklen_t error_length = sizeof error;
    size_t sent_total = 0;
    dns_response_info resp;
    int classified;
    family = query->server_is_v6[server_slot] ? AF_INET6 : AF_INET;
    memset(&peer, 0, sizeof peer);
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&peer;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, query->server_addrs[server_slot], 16);
        sin6->sin6_port = htons(query->server_ports[server_slot]);
        peer_length = sizeof *sin6;
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)&peer;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, query->server_addrs[server_slot], 4);
        sin->sin_port = htons(query->server_ports[server_slot]);
        peer_length = sizeof *sin;
    }
    dns_peer_text(query, server_slot, server_text, sizeof server_text);
    sock = socket(family, SOCK_STREAM, 0);
    if (sock < 0) {
        (void)snprintf(message, sizeof message, "dial tcp %s: %s",
                       server_text, dns_go_errno_text(errno));
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
        return;
    }
    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
    if (connect(sock, (struct sockaddr *)&peer, peer_length) != 0 &&
        errno != EINPROGRESS) {
        (void)snprintf(message, sizeof message, "dial tcp %s: %s",
                       server_text, dns_go_errno_text(errno));
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
        close(sock);
        return;
    }
    ready = dns_wait_ready(sock, POLLOUT, deadline_ms);
    if (ready == 0) {
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TIMEOUT, "i/o timeout");
        close(sock);
        return;
    }
    if (ready < 0 ||
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &error, &error_length) != 0 ||
        error != 0) {
        (void)snprintf(message, sizeof message, "dial tcp %s: %s",
                       server_text,
                       dns_go_errno_text(error != 0 ? error : errno));
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
        close(sock);
        return;
    }
    dns_local_text(sock, local_text, sizeof local_text);
    header[0] = (uint8_t)(wire_length >> 8);
    header[1] = (uint8_t)wire_length;
    while (sent_total < wire_length + 2u) {
        const uint8_t *chunk;
        size_t chunk_length;
        ssize_t sent;
        if (sent_total == 0) {
            chunk = header;
            chunk_length = 2;
        } else {
            chunk = wire + sent_total - 2u;
            chunk_length = wire_length + 2u - sent_total;
        }
        ready = dns_wait_ready(sock, POLLOUT, deadline_ms);
        if (ready == 0) {
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TIMEOUT, "i/o timeout");
            close(sock);
            return;
        }
        if (ready < 0) {
            (void)snprintf(message, sizeof message,
                           "write tcp %s->%s: %s", local_text, server_text,
                           dns_go_errno_text(errno));
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
            close(sock);
            return;
        }
        sent = send(sock, chunk, chunk_length, 0);
        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                continue;
            (void)snprintf(message, sizeof message,
                           "write tcp %s->%s: %s", local_text, server_text,
                           dns_go_errno_text(errno));
            dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, message);
            close(sock);
            return;
        }
        sent_total += (size_t)sent;
    }
    {
        int exact_rc = dns_read_exact(sock, header, 2, deadline_ms,
                                      local_text, server_text, message,
                                      sizeof message);
        if (exact_rc != 1) {
            int kind = exact_rc == 0 ? YGG_DNS_LOOKUP_TIMEOUT
                                     : YGG_DNS_LOOKUP_TRANSPORT;
            dns_temp_outcome(out, kind, message);
            close(sock);
            return;
        }
    }
    msg_length = (uint16_t)(((uint16_t)header[0] << 8) | header[1]);
    buffer = (uint8_t *)malloc(msg_length != 0 ? msg_length : 1);
    if (buffer == NULL) {
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT, "i/o error");
        close(sock);
        return;
    }
    if (msg_length != 0) {
        int exact_rc = dns_read_exact(sock, buffer, msg_length, deadline_ms,
                                      local_text, server_text, message,
                                      sizeof message);
        if (exact_rc != 1) {
            int kind = exact_rc == 0 ? YGG_DNS_LOOKUP_TIMEOUT
                                     : YGG_DNS_LOOKUP_TRANSPORT;
            dns_temp_outcome(out, kind, message);
            free(buffer);
            close(sock);
            return;
        }
    }
    dns_parse_response(buffer, msg_length, txid, fqdn, &resp);
    free(buffer);
    close(sock);
    if (resp.state == 0) {
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT,
                         "cannot unmarshal DNS message");
        return;
    }
    if (resp.state == 1) {
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT,
                         "invalid DNS response");
        return;
    }
    classified = dns_classify(&resp, &out->kind, out->text, sizeof out->text,
                              out->addr);
    out->outcome = classified;
}

/* Full Go exchange(): UDP (or TCP when configured), TCP retry on TC. */
static void dns_host_exchange(dns_query *query, int server_slot,
                              const char *fqdn, dns_exchange_outcome *out)
{
    uint8_t wire[DNS_QUERY_BUFFER];
    size_t wire_length;
    uint16_t txid = random_u16();
    memset(out, 0, sizeof *out);
    wire_length = dns_build_wire_query(fqdn, txid, query->trust_ad, wire,
                                       sizeof wire);
    if (wire_length == 0) {
        dns_temp_outcome(out, YGG_DNS_LOOKUP_TRANSPORT,
                         "cannot marshal DNS message");
        copy_text(out->server, sizeof out->server, "");
        /* Go fails the whole candidate on marshal error; signal via a
         * dedicated outcome kind handled by the caller loop. */
        out->outcome = DNS_EX_NO_SUCH_HOST;
        out->kind = YGG_DNS_LOOKUP_TRANSPORT;
        return;
    }
    if (query->use_tcp) {
        dns_host_tcp_exchange(query, server_slot, wire, wire_length, txid,
                              fqdn, iw_now_ms() + query->timeout_ms, out);
        return;
    }
    if (dns_host_udp_exchange(query, server_slot, wire, wire_length, txid,
                              fqdn, iw_now_ms() + query->timeout_ms, out)) {
        dns_host_tcp_exchange(query, server_slot, wire, wire_length, txid,
                              fqdn, iw_now_ms() + query->timeout_ms, out);
    }
}

static void *dns_host_thread(void *arg)
{
    dns_query *query = (dns_query *)arg;
    int cand, attempt, pos;
    for (cand = 0; cand < query->cand_count; cand++) {
        const char *fqdn = query->candidates[cand];
        int is_orig = query->cand_is_orig[cand];
        uint32_t offset = 0;
        int stop_candidate = 0;
        if (query->rotate && query->server_count > 0)
            offset = __atomic_fetch_add(&query->owner->rotate_counter, 1u,
                                        __ATOMIC_RELAXED) %
                     (uint32_t)query->server_count;
        for (attempt = 0; attempt < query->attempts && !stop_candidate;
             attempt++) {
            for (pos = 0; pos < query->server_count && !stop_candidate;
                 pos++) {
                int slot = (int)((offset + (uint32_t)pos) %
                                  (uint32_t)query->server_count);
                dns_exchange_outcome out;
                dns_host_exchange(query, slot, fqdn, &out);
                if (out.outcome == DNS_EX_SUCCESS) {
                    memcpy(query->result, out.addr, 16);
                    query->state = DNS_STATE_DONE;
                    query->thread_done = 1;
                    return NULL;
                }
                if (out.outcome == DNS_EX_NO_SUCH_HOST) {
                    if (out.kind == YGG_DNS_LOOKUP_TRANSPORT)
                        dns_record_error(query, out.kind, out.server,
                                         out.text, is_orig);
                    else
                        dns_record_error(
                            query, YGG_DNS_LOOKUP_NO_SUCH_HOST,
                            query->server_names[slot], "no such host",
                            is_orig);
                    stop_candidate = 1;
                    break;
                }
                dns_record_error(query, out.kind,
                                 out.server[0] != '\0'
                                     ? out.server
                                     : query->server_names[slot],
                                 out.text, is_orig);
            }
        }
    }
    dns_finish_failed(query);
    query->thread_done = 1;
    return NULL;
}
#else /* _WIN32: legacy host resolution via the system resolver */
static unsigned __stdcall dns_host_thread(void *arg)
{
    dns_query *query = (dns_query *)arg;
    uint8_t address[16];
    ygg_dns_result result = ygg_dns_resolve_ipv6(query->orig_name, address,
                                                   NULL);
    if (result == YGG_DNS_OK) {
        memcpy(query->result, address, 16);
        query->state = DNS_STATE_DONE;
    } else if (result == YGG_DNS_ERR_NOT_FOUND) {
        query->state = DNS_STATE_FAILED;
        query->error_kind = YGG_DNS_LOOKUP_NO_SUCH_HOST;
        query->error_server[0] = '\0';
        copy_text(query->error_text, sizeof query->error_text,
                  "no such host");
        query->have_error = 1;
    } else {
        query->state = DNS_STATE_FAILED;
        query->error_kind = YGG_DNS_LOOKUP_TIMEOUT;
        copy_text(query->error_text, sizeof query->error_text, "i/o timeout");
        query->have_error = 1;
    }
    query->thread_done = 1;
    return 0u;
}
#endif

/* ---- lifecycle ---- */

ygg_dns_resolver *ygg_dns_resolver_create(ygg_dns_send_fn send,
                                          void *context)
{
    ygg_dns_resolver *resolver;
    if (send == NULL)
        return NULL;
    resolver = (ygg_dns_resolver *)calloc(1, sizeof *resolver);
    if (resolver == NULL)
        return NULL;
    resolver->send = send;
    resolver->context = context;
    return resolver;
}

void ygg_dns_resolver_set_local_addr(ygg_dns_resolver *resolver,
                                     const uint8_t address[16])
{
    if (resolver == NULL || address == NULL)
        return;
    memcpy(resolver->local_addr, address, 16);
    resolver->has_local_addr = 1;
}

void ygg_dns_resolver_set_tcp_transport(ygg_dns_resolver *resolver,
                                        const ygg_dns_tcp_ops *ops)
{
    if (resolver == NULL)
        return;
    if (ops != NULL) {
        resolver->tcp_ops = *ops;
        resolver->has_tcp_ops = 1;
    } else {
        memset(&resolver->tcp_ops, 0, sizeof resolver->tcp_ops);
        resolver->has_tcp_ops = 0;
    }
}

void ygg_dns_resolver_destroy(ygg_dns_resolver *resolver)
{
    dns_query *query;
    if (resolver == NULL)
        return;
    query = resolver->queries;
    while (query != NULL) {
        dns_query *next = query->next;
        dns_free_query(query);
        query = next;
    }
    free(resolver);
}

static int dns_start_common(ygg_dns_resolver *resolver, const char *hostname,
                            int transport_ygo, const uint8_t ns_addr[16],
                            uint16_t ns_port)
{
    dns_query *query;
    if (resolver == NULL || hostname == NULL || *hostname == '\0' ||
        strlen(hostname) >= 255u)
        return 0;
    if (transport_ygo && (ns_addr == NULL || ns_port == 0))
        return 0;
    if (dns_find_query(resolver, hostname) != NULL)
        return 1; /* join the in-flight lookup (singleflight) */
    query = dns_query_create(resolver, hostname, transport_ygo, ns_addr,
                             ns_port);
    if (query == NULL)
        return 0;
    query->next = resolver->queries;
    resolver->queries = query;
    return 1;
}

int ygg_dns_resolver_start(ygg_dns_resolver *resolver, const char *hostname,
                           const uint8_t server[16], uint16_t server_port)
{
    return dns_start_common(resolver, hostname, 1, server, server_port);
}

int ygg_dns_resolver_start_host(ygg_dns_resolver *resolver,
                                const char *hostname)
{
    return dns_start_common(resolver, hostname, 0, NULL, 0);
}

static int dns_spawn_host_thread(ygg_dns_resolver *resolver, dns_query *query)
{
    size_t running = 0;
    dns_query *cursor;
    (void)resolver;
    for (cursor = resolver->queries; cursor != NULL; cursor = cursor->next)
        if (!cursor->transport_ygo && cursor->thread_started &&
            !cursor->thread_done)
            running++;
    if (running >= DNS_HOST_MAX_THREADS)
        return 0;
#ifdef _WIN32
    query->thread_handle =
        _beginthreadex(NULL, 0, dns_host_thread, query, 0, NULL);
    if (query->thread_handle == NULL)
        return 0;
#else
    if (pthread_create(&query->thread, NULL, dns_host_thread, query) != 0) {
        return 0;
    }
#endif
    query->thread_started = 1;
    return 1;
}

int ygg_dns_resolver_poll_ex(ygg_dns_resolver *resolver, uint64_t now_ms,
                             const char *hostname, uint8_t address_out[16],
                             int *error_kind_out, char *server_out,
                             size_t server_capacity, char *error_text_out,
                             size_t error_text_capacity)
{
    dns_query *query;
    if (resolver == NULL || hostname == NULL)
        return YGG_DNS_RESOLVER_FAILED;
    query = dns_find_query(resolver, hostname);
    if (query == NULL)
        return YGG_DNS_RESOLVER_PENDING;
    if (query->state == DNS_STATE_RUNNING) {
        if (query->transport_ygo)
            dns_drive_ygo(resolver, query, now_ms);
        else if (!query->thread_started)
            (void)dns_spawn_host_thread(resolver, query);
    }
    if (query->state == DNS_STATE_RUNNING)
        return YGG_DNS_RESOLVER_PENDING;
    if (address_out != NULL && query->state == DNS_STATE_DONE)
        memcpy(address_out, query->result, 16);
    if (error_kind_out != NULL)
        *error_kind_out = query->error_kind;
    if (server_out != NULL && server_capacity != 0)
        copy_text(server_out, server_capacity, query->error_server);
    if (error_text_out != NULL && error_text_capacity != 0)
        copy_text(error_text_out, error_text_capacity, query->error_text);
    {
        int state = query->state;
        dns_query **link = &resolver->queries;
        while (*link != NULL && *link != query)
            link = &(*link)->next;
        if (*link == query)
            *link = query->next;
        dns_free_query(query);
        dns_sweep_terminal(resolver);
        return state == DNS_STATE_DONE ? YGG_DNS_RESOLVER_DONE
                                        : YGG_DNS_RESOLVER_FAILED;
    }
}

int ygg_dns_resolver_poll(ygg_dns_resolver *resolver, uint64_t now_ms,
                          const char *hostname, uint8_t address_out[16])
{
    return ygg_dns_resolver_poll_ex(resolver, now_ms, hostname, address_out,
                                     NULL, NULL, 0, NULL, 0);
}

int ygg_dns_resolver_input(ygg_dns_resolver *resolver,
                           const uint8_t source[16], uint16_t source_port,
                           const uint8_t destination[16],
                           uint16_t destination_port,
                           const uint8_t *payload, size_t payload_length)
{
    dns_query *query;
    (void)destination;
    if (resolver == NULL || source == NULL || payload == NULL)
        return 0;
    for (query = resolver->queries; query != NULL; query = query->next) {
        dns_response_info resp;
        int classified, kind = YGG_DNS_LOOKUP_MISBEHAVING;
        char text[128];
        uint8_t addr[16];
        if (!query->transport_ygo || query->state != DNS_STATE_RUNNING ||
            !query->exchange_active || query->tcp_phase != DNS_TCP_NONE)
            continue;
        if (source_port != query->ns_port ||
            memcmp(source, query->ns_addr, 16) != 0 ||
            destination_port != query->source_port)
            continue;
        dns_parse_response(
            payload, payload_length, query->txid,
            query->candidates[query->cand_idx], &resp);
        if (resp.state < 2)
            continue; /* ignored, keep waiting (Go UDP behavior) */
        if (resp.tc) {
            if (resolver->has_tcp_ops &&
                resolver->tcp_ops.connect != NULL) {
                /* Go exchange(): retry over TCP with the same ID.
                 * Deferred to the next poll drive so no connection
                 * is started from inside packet input. */
                query->tcp_phase = DNS_TCP_PENDING;
                return 1;
            }
            dns_record_error(query, YGG_DNS_LOOKUP_MISBEHAVING,
                             dns_current_server(query),
                             "server misbehaving",
                             query->cand_is_orig[query->cand_idx]);
            dns_advance_exchange(query);
            return 1;
        }
        classified = dns_classify(&resp, &kind, text, sizeof text, addr);
        if (classified == DNS_EX_SUCCESS) {
            memcpy(query->result, addr, 16);
            query->state = DNS_STATE_DONE;
            query->exchange_active = 0;
            return 1;
        }
        if (classified == DNS_EX_NO_SUCH_HOST) {
            dns_record_error(query, YGG_DNS_LOOKUP_NO_SUCH_HOST,
                             dns_current_server(query), "no such host",
                             query->cand_is_orig[query->cand_idx]);
            query->exchange_active = 0;
            dns_next_candidate(query);
            return 1;
        }
        dns_record_error(query, kind, dns_current_server(query), text,
                         query->cand_is_orig[query->cand_idx]);
        dns_advance_exchange(query);
        return 1;
    }
    return 0;
}

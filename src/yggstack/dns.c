/* Minimal IPv6 DNS resolution using the system resolver. */
#include "yggstack/dns.h"

#include "ironwood/iw_conn.h"

#include <stddef.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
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

static int ascii_equal_nocase(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z')
            ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z')
            cb = (char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

int ygg_dns_parse_pkygg(const char *hostname, uint8_t address_out[16])
{
    uint8_t key[32];
    size_t i;
    const char *suffix = ".pk.ygg";
    size_t name_length, suffix_length, hex_length;
    if (hostname == NULL || address_out == NULL)
        return 0;
    name_length = strlen(hostname);
    suffix_length = strlen(suffix);
    if (name_length != 64u + suffix_length)
        return 0;
    if (!ascii_equal_nocase(hostname + 64, suffix))
        return 0;
    hex_length = 64;
    for (i = 0; i < hex_length; i++) {
        int high = hex_nibble(hostname[i]);
        int low = hex_nibble(hostname[i + 1]);
        if (high < 0 || low < 0)
            return 0;
        key[i / 2] = (uint8_t)((high << 4) | low);
        i++;
    }
    /* The loop above fills 32 bytes in steps of two hex chars. */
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

int ygg_dns_parse_aaaa_response(const uint8_t *message, size_t length,
                                uint16_t expected_txid, uint8_t address_out[16])
{
    size_t offset;
    uint16_t qdcount, ancount, i;
    if (message == NULL || address_out == NULL || length < 12)
        return 0;
    if ((((uint16_t)message[0] << 8) | message[1]) != expected_txid)
        return 0;
    if ((message[2] & 0x80u) == 0) /* QR must be set */
        return 0;
    if ((message[3] & 0x0fu) != 0) /* RCODE must be NOERROR */
        return 0;
    qdcount = (uint16_t)(((uint16_t)message[4] << 8) | message[5]);
    ancount = (uint16_t)(((uint16_t)message[6] << 8) | message[7]);
    offset = 12;
    for (i = 0; i < qdcount; i++) {
        offset = skip_dns_name(message, length, offset);
        if (offset + 4 > length)
            return 0;
        offset += 4;
    }
    for (i = 0; i < ancount; i++) {
        uint16_t type, class_, rdlength;
        offset = skip_dns_name(message, length, offset);
        if (offset + 10 > length)
            return 0;
        type = (uint16_t)(((uint16_t)message[offset] << 8) | message[offset + 1]);
        class_ = (uint16_t)(((uint16_t)message[offset + 2] << 8) |
                            message[offset + 3]);
        rdlength = (uint16_t)(((uint16_t)message[offset + 8] << 8) |
                              message[offset + 9]);
        offset += 10;
        if (offset + rdlength > length)
            return 0;
        if (type == 28 && class_ == 1 && rdlength == 16) {
            memcpy(address_out, message + offset, 16);
            return 1;
        }
        offset += rdlength;
    }
    return 0;
}

/* ---- async resolver over the project UDP stack ---- */

#define DNS_CACHE_ENTRIES 8u
#define DNS_QUERY_BUFFER 512u
#define DNS_SOURCE_PORT 53535u
#define DNS_RETRY_MS 1000u
#define DNS_TIMEOUT_MS 5000u
#define DNS_CACHE_TTL_MS 60000u

typedef struct dns_cache_entry {
    int used;
    char name[256];
    uint8_t address[16];
    uint64_t expires_ms;
} dns_cache_entry;

struct ygg_dns_resolver {
    ygg_dns_send_fn send;
    void *context;
    int active;
    int completed;
    uint16_t txid;
    uint16_t next_txid;
    char hostname[256];
    uint8_t server[16];
    uint16_t server_port;
    uint64_t started_ms;
    uint64_t last_send_ms;
    int sent_once;
    uint8_t result[16];
    dns_cache_entry cache[DNS_CACHE_ENTRIES];
    size_t cache_next;
    uint8_t query[DNS_QUERY_BUFFER];
    size_t query_length;
};

ygg_dns_resolver *ygg_dns_resolver_create(ygg_dns_send_fn send, void *context)
{
    ygg_dns_resolver *resolver;
    if (send == NULL)
        return NULL;
    resolver = (ygg_dns_resolver *)calloc(1, sizeof *resolver);
    if (resolver == NULL)
        return NULL;
    resolver->send = send;
    resolver->context = context;
    resolver->next_txid = 0x1234u;
    return resolver;
}

void ygg_dns_resolver_destroy(ygg_dns_resolver *resolver)
{
    free(resolver);
}

static dns_cache_entry *cache_lookup(ygg_dns_resolver *resolver,
                                     const char *hostname, uint64_t now_ms)
{
    size_t i;
    for (i = 0; i < DNS_CACHE_ENTRIES; i++) {
        dns_cache_entry *entry = &resolver->cache[i];
        if (entry->used && entry->expires_ms > now_ms &&
            strcmp(entry->name, hostname) == 0)
            return entry;
    }
    return NULL;
}

static void cache_store(ygg_dns_resolver *resolver, const char *hostname,
                        const uint8_t address[16], uint64_t now_ms)
{
    dns_cache_entry *entry = &resolver->cache[resolver->cache_next];
    size_t length = strlen(hostname);
    if (length >= sizeof entry->name)
        length = sizeof entry->name - 1u;
    resolver->cache_next = (resolver->cache_next + 1u) % DNS_CACHE_ENTRIES;
    entry->used = 1;
    memcpy(entry->name, hostname, length);
    entry->name[length] = '\0';
    memcpy(entry->address, address, 16);
    entry->expires_ms = now_ms + DNS_CACHE_TTL_MS;
}

int ygg_dns_resolver_start(ygg_dns_resolver *resolver, const char *hostname,
                           const uint8_t server[16], uint16_t server_port)
{
    dns_cache_entry *cached;
    if (resolver == NULL || hostname == NULL || server == NULL ||
        *hostname == '\0' || server_port == 0 || strlen(hostname) >= 255u)
        return 0;
    if (resolver->active && !resolver->completed)
        return YGG_DNS_RESOLVER_BUSY;
    /* a completed query is already cached; start the new one */
    resolver->active = 0;
    cached = cache_lookup(resolver, hostname, iw_now_ms());
    if (cached != NULL) {
        resolver->active = 1;
        resolver->completed = 1;
        memcpy(resolver->result, cached->address, 16);
        {
            size_t length = strlen(hostname);
            if (length >= sizeof resolver->hostname)
                length = sizeof resolver->hostname - 1u;
            memcpy(resolver->hostname, hostname, length);
            resolver->hostname[length] = '\0';
        }
        return 1;
    }
    resolver->txid = resolver->next_txid++;
    if (resolver->next_txid == 0)
        resolver->next_txid = 1;
    resolver->query_length = ygg_dns_build_aaaa_query(
        resolver->query, sizeof resolver->query, resolver->txid, hostname);
    if (resolver->query_length == 0)
        return 0;
    {
        size_t length = strlen(hostname);
        if (length >= sizeof resolver->hostname)
            length = sizeof resolver->hostname - 1u;
        memcpy(resolver->hostname, hostname, length);
        resolver->hostname[length] = '\0';
    }
    memcpy(resolver->server, server, 16);
    resolver->server_port = server_port;
    resolver->active = 1;
    resolver->completed = 0;
    resolver->sent_once = 0;
    resolver->started_ms = iw_now_ms();
    resolver->last_send_ms = 0;
    return 1;
}

int ygg_dns_resolver_poll(ygg_dns_resolver *resolver, uint64_t now_ms,
                          const char *hostname, uint8_t address_out[16])
{
    int mine;
    if (resolver == NULL)
        return YGG_DNS_RESOLVER_FAILED;
    if (!resolver->active || hostname == NULL ||
        strcmp(resolver->hostname, hostname) != 0)
        return YGG_DNS_RESOLVER_PENDING;
    mine = 1;
    (void)mine;
    if (resolver->completed) {
        if (address_out != NULL)
            memcpy(address_out, resolver->result, 16);
        resolver->active = 0;
        return YGG_DNS_RESOLVER_DONE;
    }
    if (now_ms - resolver->started_ms >= DNS_TIMEOUT_MS) {
        resolver->active = 0;
        return YGG_DNS_RESOLVER_FAILED;
    }
    if (!resolver->sent_once || now_ms - resolver->last_send_ms >= DNS_RETRY_MS) {
        (void)resolver->send(resolver->context, DNS_SOURCE_PORT,
                             resolver->server, resolver->server_port,
                             resolver->query, resolver->query_length);
        resolver->sent_once = 1;
        resolver->last_send_ms = now_ms;
    }
    return YGG_DNS_RESOLVER_PENDING;
}

int ygg_dns_resolver_input(ygg_dns_resolver *resolver,
                           const uint8_t source[16], uint16_t source_port,
                           const uint8_t destination[16], uint16_t destination_port,
                           const uint8_t *payload, size_t payload_length)
{
    (void)destination;
    if (resolver == NULL || source == NULL || payload == NULL ||
        !resolver->active || resolver->completed)
        return 0;
    if (destination_port != DNS_SOURCE_PORT || source_port != resolver->server_port ||
        memcmp(source, resolver->server, 16) != 0)
        return 0;
    if (!ygg_dns_parse_aaaa_response(payload, payload_length, resolver->txid,
                                     resolver->result))
        return 0;
    resolver->completed = 1;
    cache_store(resolver, resolver->hostname, resolver->result, iw_now_ms());
    return 1;
}

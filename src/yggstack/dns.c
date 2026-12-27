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
#include <netdb.h>
#include <pthread.h>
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

/* Up to DNS_MAX_PENDING independent AAAA queries may be in flight at once
 * (Go's LookupIP is fully concurrent; the old single-flight design made the
 * second SOCKS client wait — or fail with BUSY — while the first resolved).
 * When no nameserver is configured, queries fall back to the host resolver
 * on worker threads (ygg_dns_resolver_start_host), mirroring Go's
 * net.Resolver with an empty -nameserver. */

#define DNS_CACHE_ENTRIES 64u
#define DNS_MAX_PENDING 16u
#define DNS_MAX_HOST_JOBS 8u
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

typedef struct dns_pending {
    int used;
    int completed;
    char hostname[256];
    uint8_t server[16];
    uint16_t server_port;
    uint16_t txid;
    uint64_t started_ms;
    uint64_t last_send_ms;
    int sent_once;
    uint8_t result[16];
    uint8_t query[DNS_QUERY_BUFFER];
    size_t query_length;
} dns_pending;

struct ygg_dns_resolver;

typedef struct dns_host_job {
    int used;
    volatile int running;
    volatile int ok;
    char name[256];
    uint8_t address[16];
    struct ygg_dns_resolver *resolver;
#ifdef _WIN32
    void *thread_handle;
#else
    pthread_t thread;
#endif
} dns_host_job;

struct ygg_dns_resolver {
    ygg_dns_send_fn send;
    void *context;
    uint16_t next_txid;
    dns_pending pending[DNS_MAX_PENDING];
    dns_host_job host_jobs[DNS_MAX_HOST_JOBS];
    dns_cache_entry cache[DNS_CACHE_ENTRIES];
    size_t cache_next;
};

static void copy_name(char *dst, size_t capacity, const char *src)
{
    size_t length = strlen(src);
    if (length >= capacity)
        length = capacity - 1u;
    memcpy(dst, src, length);
    dst[length] = '\0';
}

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

static void host_job_join(dns_host_job *job)
{
#ifdef _WIN32
    if (job->thread_handle != NULL) {
        (void)WaitForSingleObject(job->thread_handle, INFINITE);
        (void)CloseHandle(job->thread_handle);
        job->thread_handle = NULL;
    }
#else
    if (job->used)
        (void)pthread_join(job->thread, NULL);
#endif
}

void ygg_dns_resolver_destroy(ygg_dns_resolver *resolver)
{
    size_t i;
    if (resolver == NULL)
        return;
    for (i = 0; i < DNS_MAX_HOST_JOBS; i++)
        if (resolver->host_jobs[i].used)
            host_job_join(&resolver->host_jobs[i]);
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
    resolver->cache_next = (resolver->cache_next + 1u) % DNS_CACHE_ENTRIES;
    entry->used = 1;
    copy_name(entry->name, sizeof entry->name, hostname);
    memcpy(entry->address, address, 16);
    entry->expires_ms = now_ms + DNS_CACHE_TTL_MS;
}

static dns_pending *pending_find(ygg_dns_resolver *resolver,
                                 const char *hostname)
{
    size_t i;
    for (i = 0; i < DNS_MAX_PENDING; i++)
        if (resolver->pending[i].used &&
            strcmp(resolver->pending[i].hostname, hostname) == 0)
            return &resolver->pending[i];
    return NULL;
}

static dns_host_job *host_job_find(ygg_dns_resolver *resolver,
                                   const char *hostname)
{
    size_t i;
    for (i = 0; i < DNS_MAX_HOST_JOBS; i++)
        if (resolver->host_jobs[i].used &&
            strcmp(resolver->host_jobs[i].name, hostname) == 0)
            return &resolver->host_jobs[i];
    return NULL;
}

#ifdef _WIN32
static unsigned __stdcall host_job_thread(void *arg)
#else
static void *host_job_thread(void *arg)
#endif
{
    dns_host_job *job = (dns_host_job *)arg;
    int os_error = 0;
    job->ok = (ygg_dns_resolve_ipv6(job->name, job->address, &os_error) ==
               YGG_DNS_OK);
    if (job->ok)
        cache_store(job->resolver, job->name, job->address, iw_now_ms());
    job->running = 0;
#ifdef _WIN32
    return 0u;
#else
    return NULL;
#endif
}

int ygg_dns_resolver_start_host(ygg_dns_resolver *resolver,
                                const char *hostname)
{
    size_t i;
    dns_host_job *job = NULL;
    if (resolver == NULL || hostname == NULL || *hostname == '\0' ||
        strlen(hostname) >= 255u)
        return 0;
    if (cache_lookup(resolver, hostname, iw_now_ms()) != NULL)
        return 1;
    if (host_job_find(resolver, hostname) != NULL)
        return 1;
    for (i = 0; i < DNS_MAX_HOST_JOBS; i++) {
        dns_host_job *slot = &resolver->host_jobs[i];
        if (!slot->used) {
            job = slot;
            break;
        }
        if (!slot->running) {
            /* finished earlier; reap and reuse */
            host_job_join(slot);
            slot->used = 0;
            job = slot;
            break;
        }
    }
    if (job == NULL)
        return 0;
    memset(job, 0, sizeof *job);
    job->used = 1;
    job->running = 1;
    job->resolver = resolver;
    copy_name(job->name, sizeof job->name, hostname);
#ifdef _WIN32
    job->thread_handle = (void *)_beginthreadex(NULL, 0, host_job_thread,
                                                job, 0, NULL);
    if (job->thread_handle == NULL) {
        job->used = 0;
        return 0;
    }
#else
    if (pthread_create(&job->thread, NULL, host_job_thread, job) != 0) {
        job->used = 0;
        return 0;
    }
#endif
    return 1;
}

int ygg_dns_resolver_start(ygg_dns_resolver *resolver, const char *hostname,
                           const uint8_t server[16], uint16_t server_port)
{
    dns_pending *slot = NULL;
    size_t i;
    if (resolver == NULL || hostname == NULL || server == NULL ||
        *hostname == '\0' || server_port == 0 || strlen(hostname) >= 255u)
        return 0;
    if (cache_lookup(resolver, hostname, iw_now_ms()) != NULL)
        return 1;
    if (pending_find(resolver, hostname) != NULL)
        return 1; /* join the query already in flight */
    for (i = 0; i < DNS_MAX_PENDING; i++) {
        if (!resolver->pending[i].used) {
            slot = &resolver->pending[i];
            break;
        }
    }
    if (slot == NULL)
        return YGG_DNS_RESOLVER_BUSY;
    memset(slot, 0, sizeof *slot);
    slot->txid = resolver->next_txid++;
    if (resolver->next_txid == 0)
        resolver->next_txid = 1;
    slot->query_length = ygg_dns_build_aaaa_query(
        slot->query, sizeof slot->query, slot->txid, hostname);
    if (slot->query_length == 0)
        return 0;
    slot->used = 1;
    copy_name(slot->hostname, sizeof slot->hostname, hostname);
    memcpy(slot->server, server, 16);
    slot->server_port = server_port;
    slot->started_ms = iw_now_ms();
    return 1;
}

int ygg_dns_resolver_poll(ygg_dns_resolver *resolver, uint64_t now_ms,
                          const char *hostname, uint8_t address_out[16])
{
    dns_pending *pending;
    dns_host_job *job;
    dns_cache_entry *cached;
    if (resolver == NULL || hostname == NULL)
        return YGG_DNS_RESOLVER_FAILED;
    cached = cache_lookup(resolver, hostname, now_ms);
    if (cached != NULL) {
        if (address_out != NULL)
            memcpy(address_out, cached->address, 16);
        pending = pending_find(resolver, hostname);
        if (pending != NULL)
            pending->used = 0;
        return YGG_DNS_RESOLVER_DONE;
    }
    pending = pending_find(resolver, hostname);
    if (pending != NULL) {
        if (pending->completed) {
            if (address_out != NULL)
                memcpy(address_out, pending->result, 16);
            pending->used = 0;
            return YGG_DNS_RESOLVER_DONE;
        }
        if (now_ms - pending->started_ms >= DNS_TIMEOUT_MS) {
            pending->used = 0;
            return YGG_DNS_RESOLVER_FAILED;
        }
        if (!pending->sent_once ||
            now_ms - pending->last_send_ms >= DNS_RETRY_MS) {
            (void)resolver->send(resolver->context, DNS_SOURCE_PORT,
                                 pending->server, pending->server_port,
                                 pending->query, pending->query_length);
            pending->sent_once = 1;
            pending->last_send_ms = now_ms;
        }
        return YGG_DNS_RESOLVER_PENDING;
    }
    job = host_job_find(resolver, hostname);
    if (job != NULL && !job->running) {
        int ok = job->ok;
        uint8_t address[16];
        memcpy(address, job->address, 16);
        host_job_join(job);
        job->used = 0;
        if (ok) {
            /* cache_store ran in the worker; the lookup above raced it */
            if (address_out != NULL)
                memcpy(address_out, address, 16);
            return YGG_DNS_RESOLVER_DONE;
        }
        return YGG_DNS_RESOLVER_FAILED;
    }
    return YGG_DNS_RESOLVER_PENDING;
}

int ygg_dns_resolver_input(ygg_dns_resolver *resolver,
                           const uint8_t source[16], uint16_t source_port,
                           const uint8_t destination[16], uint16_t destination_port,
                           const uint8_t *payload, size_t payload_length)
{
    size_t i;
    (void)destination;
    if (resolver == NULL || source == NULL || payload == NULL)
        return 0;
    if (destination_port != DNS_SOURCE_PORT)
        return 0;
    for (i = 0; i < DNS_MAX_PENDING; i++) {
        dns_pending *pending = &resolver->pending[i];
        if (!pending->used || pending->completed)
            continue;
        if (source_port != pending->server_port ||
            memcmp(source, pending->server, 16) != 0)
            continue;
        if (!ygg_dns_parse_aaaa_response(payload, payload_length,
                                         pending->txid, pending->result))
            continue;
        pending->completed = 1;
        cache_store(resolver, pending->hostname, pending->result,
                    iw_now_ms());
        return 1;
    }
    return 0;
}

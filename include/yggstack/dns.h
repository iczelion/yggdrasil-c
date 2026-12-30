/* yggstack-c: hostname resolution for the SOCKS5 gateway.
 * Order matches yggstack 1.0.7: built-in *.pk.ygg key names,
 * then — with a configured -nameserver — AAAA queries to it over the
 * project UDP stack, or — without one — the host system resolver (Go's
 * net.Resolver default). Queries run concurrently (no single flight). */
#ifndef YGGDRASIL_DNS_H
#define YGGDRASIL_DNS_H

#include <stddef.h>
#include <stdint.h>

typedef enum ygg_dns_result {
    YGG_DNS_OK = 0,
    YGG_DNS_ERR_ARGUMENT = -1,
    YGG_DNS_ERR_NOT_FOUND = -2,
    YGG_DNS_ERR_SYSTEM = -3
} ygg_dns_result;

/* Resolve one hostname to its first IPv6 result via the platform resolver
 * (kept for tooling; the SOCKS5 gateway does not use it). */
ygg_dns_result ygg_dns_resolve_ipv6(const char *hostname,
                                    uint8_t address_out[16],
                                    int *os_error_out);

/* Built-in pk.ygg form (Go grammar): the rightmost label before the
 * case-sensitive ".pk.ygg" suffix is hex (any even length), zero-padded
 * or truncated to a 32-byte key; derives the address without network
 * traffic. Returns 1 on success. */
int ygg_dns_parse_pkygg(const char *hostname, uint8_t address_out[16]);

/* Minimal AAAA DNS codec (one question, IN class). */
size_t ygg_dns_build_aaaa_query(uint8_t *out, size_t capacity, uint16_t txid,
                                const char *hostname);
int ygg_dns_parse_aaaa_response(const uint8_t *message, size_t length,
                                uint16_t expected_txid, uint8_t address_out[16]);

/* Async resolver mirroring Go's pure-Go net.Resolver (YS-18/19):
 * /etc/hosts first, then /etc/resolv.conf candidates with Go attempt
 * and timeout semantics; no result cache (concurrent identical names
 * share one in-flight lookup). Error kinds below render into Go
 * DNSError text ("lookup <name> on <server>: <text>"). */
typedef struct ygg_dns_resolver ygg_dns_resolver;

typedef int (*ygg_dns_send_fn)(void *context, uint16_t source_port,
                               const uint8_t destination[16],
                               uint16_t destination_port,
                               const uint8_t *payload, size_t payload_length);

ygg_dns_resolver *ygg_dns_resolver_create(ygg_dns_send_fn send, void *context);
void ygg_dns_resolver_destroy(ygg_dns_resolver *resolver);

#define YGG_DNS_RESOLVER_BUSY (-2)

/* Optional TCP transport for the DNS-over-TCP retry after a truncated
 * (TC) UDP response on the -nameserver path (Go's exchange() retries
 * over TCP with the same ID and a fresh timeout). connect() hands back
 * an opaque connection that state()/write()/read() drive without
 * blocking; close() takes ownership of it (the transport finishes and
 * releases it asynchronously). Callbacks receive the context passed to
 * ygg_dns_resolver_create. */
#define YGG_DNS_TCP_OK 0
#define YGG_DNS_TCP_WOULD_BLOCK 1
#define YGG_DNS_TCP_EOF 2
#define YGG_DNS_TCP_ERR_REFUSED (-1)
#define YGG_DNS_TCP_ERR_TIMEOUT (-2)
#define YGG_DNS_TCP_ERR_RESET (-3)
#define YGG_DNS_TCP_ERR_OTHER (-4)
#define YGG_DNS_TCP_STATE_CONNECTING 0
#define YGG_DNS_TCP_STATE_ESTABLISHED 1
#define YGG_DNS_TCP_STATE_FAILED 2
#define YGG_DNS_TCP_STATE_CLOSED 3

typedef struct ygg_dns_tcp_ops {
    int (*connect)(void *context, const uint8_t destination[16],
                   uint16_t port, uint64_t now_ms, void **connection_out);
    int (*state)(void *context, void *connection, int *error_out);
    int (*write)(void *context, void *connection, const uint8_t *data,
                 size_t length, uint64_t now_ms, size_t *accepted_out);
    int (*read)(void *context, void *connection, uint8_t *buffer,
                size_t capacity, uint64_t now_ms, size_t *received_out);
    uint16_t (*local_port)(void *context, void *connection);
    void (*close)(void *context, void *connection, uint64_t now_ms);
} ygg_dns_tcp_ops;

/* Start resolving `hostname` via server:port over the ygg UDP stack.
 * Returns 1 when accepted (poll for the result; a query for the same
 * name joins the one already in flight), 0 on argument errors. */
int ygg_dns_resolver_start(ygg_dns_resolver *resolver, const char *hostname,
                           const uint8_t server[16], uint16_t server_port);

#define YGG_DNS_RESOLVER_PENDING 0
#define YGG_DNS_RESOLVER_DONE 1
#define YGG_DNS_RESOLVER_FAILED (-1)

typedef enum ygg_dns_lookup_error {
    YGG_DNS_LOOKUP_OK = 0,
    YGG_DNS_LOOKUP_NO_SUCH_HOST = 1, /* errNoSuchHost */
    YGG_DNS_LOOKUP_NO_SUITABLE = 2,  /* AddrError: no suitable address */
    YGG_DNS_LOOKUP_TIMEOUT = 3,      /* "i/o timeout" */
    YGG_DNS_LOOKUP_MISBEHAVING = 4,  /* SERVFAIL / other RCODE */
    YGG_DNS_LOOKUP_LAME = 5,         /* "lame referral" */
    YGG_DNS_LOOKUP_TRANSPORT = 6     /* socket-level error, text follows */
} ygg_dns_lookup_error;

/* Start a host resolution of `hostname` (the -nameserver-unset path:
 * Go-model exchanges against /etc/resolv.conf servers on a worker
 * thread). Returns 1 when running or newly started; 0 on argument
 * errors. */
int ygg_dns_resolver_start_host(ygg_dns_resolver *resolver,
                                const char *hostname);

/* Tell the resolver the local node address (only used to render Go's
 * gonet-style read-timeout text on the nameserver path). */
void ygg_dns_resolver_set_local_addr(ygg_dns_resolver *resolver,
                                     const uint8_t address[16]);

/* Install the TCP transport used for TC retries on the nameserver
 * path. Without one, a TC response counts as a temporary error. */
void ygg_dns_resolver_set_tcp_transport(ygg_dns_resolver *resolver,
                                        const ygg_dns_tcp_ops *ops);

/* Poll the query for `hostname`; drives exchanges/timeouts. Reports
 * DONE/FAILED for that name only, PENDING while in flight (or unknown). */
int ygg_dns_resolver_poll(ygg_dns_resolver *resolver, uint64_t now_ms,
                          const char *hostname, uint8_t address_out[16]);

/* Poll variant that also reports the Go DNSError components on failure:
 * error kind, the resolv.conf server string it was attributed to
 * (possibly empty), and the trailing error text. */
int ygg_dns_resolver_poll_ex(ygg_dns_resolver *resolver, uint64_t now_ms,
                             const char *hostname, uint8_t address_out[16],
                             int *error_kind_out, char *server_out,
                             size_t server_capacity, char *error_text_out,
                             size_t error_text_capacity);

/* Feed one received UDP payload. Returns 1 when it completed the query. */
int ygg_dns_resolver_input(ygg_dns_resolver *resolver,
                           const uint8_t source[16], uint16_t source_port,
                           const uint8_t destination[16], uint16_t destination_port,
                           const uint8_t *payload, size_t payload_length);

#endif /* YGGDRASIL_DNS_H */

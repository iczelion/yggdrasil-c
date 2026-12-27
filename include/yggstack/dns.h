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

/* Async AAAA resolver over the project UDP stack: one query in flight,
 * retransmitted every second for five seconds, with a tiny result cache. */
typedef struct ygg_dns_resolver ygg_dns_resolver;

typedef int (*ygg_dns_send_fn)(void *context, uint16_t source_port,
                               const uint8_t destination[16],
                               uint16_t destination_port,
                               const uint8_t *payload, size_t payload_length);

ygg_dns_resolver *ygg_dns_resolver_create(ygg_dns_send_fn send, void *context);
void ygg_dns_resolver_destroy(ygg_dns_resolver *resolver);

#define YGG_DNS_RESOLVER_BUSY (-2)

/* Start resolving `hostname` at server:port. Returns 1 when accepted
 * (poll for the result; a query for the same name joins the one already
 * in flight), YGG_DNS_RESOLVER_BUSY only when DNS_MAX_PENDING queries are
 * already running, 0 on argument errors. Cache hits complete immediately. */
int ygg_dns_resolver_start(ygg_dns_resolver *resolver, const char *hostname,
                           const uint8_t server[16], uint16_t server_port);

#define YGG_DNS_RESOLVER_PENDING 0
#define YGG_DNS_RESOLVER_DONE 1
#define YGG_DNS_RESOLVER_FAILED (-1)

/* Start a host-system resolution of `hostname` on a worker thread (the
 * -nameserver-unset fallback) and cache the result. Returns 1 when the
 * result is cached, running, or newly started; 0 on argument errors or
 * when every worker slot is busy. */
int ygg_dns_resolver_start_host(ygg_dns_resolver *resolver,
                                const char *hostname);

/* Poll the query for `hostname`; drives retransmission/timeout. Reports
 * DONE/FAILED for that name only, PENDING while in flight (or unknown). */
int ygg_dns_resolver_poll(ygg_dns_resolver *resolver, uint64_t now_ms,
                          const char *hostname, uint8_t address_out[16]);

/* Feed one received UDP payload. Returns 1 when it completed the query. */
int ygg_dns_resolver_input(ygg_dns_resolver *resolver,
                           const uint8_t source[16], uint16_t source_port,
                           const uint8_t destination[16], uint16_t destination_port,
                           const uint8_t *payload, size_t payload_length);

#endif /* YGGDRASIL_DNS_H */

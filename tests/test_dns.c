/* Host resolver, built-in pk.ygg, and Yggdrasil AAAA resolver tests used
 * by SOCKS5 domain request handling. */
#include "yggstack/dns.h"
#include "yggdrasil/addr.h"
#include "ironwood/iw_conn.h"
#include "ironwood/iw_platform.h"

#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

static int checks;
static int fails;

#define CHECK(expr, label) do { \
    checks++; \
    if (!(expr)) { \
        fails++; \
        printf("FAIL %s (line %d)\n", label, __LINE__); \
    } \
} while (0)

static int address_nonzero(const uint8_t address[16])
{
    size_t i;
    for (i = 0; i < 16; i++) {
        if (address[i] != 0)
            return 1;
    }
    return 0;
}

/* capture send callback for the async resolver */
static int sends;
static uint16_t sent_source_port;
static uint8_t sent_destination[16];
static uint16_t sent_destination_port;
static uint8_t sent_payload[512];
static size_t sent_length;

static int capture_send(void *context, uint16_t source_port,
                        const uint8_t destination[16],
                        uint16_t destination_port,
                        const uint8_t *payload, size_t payload_length)
{
    (void)context;
    sends++;
    sent_source_port = source_port;
    memcpy(sent_destination, destination, 16);
    sent_destination_port = destination_port;
    if (payload_length > sizeof sent_payload)
        payload_length = sizeof sent_payload;
    memcpy(sent_payload, payload, payload_length);
    sent_length = payload_length;
    return 1;
}

static size_t build_aaaa_response(uint8_t *out, size_t capacity,
                                  uint16_t txid, const char *hostname,
                                  const uint8_t address[16])
{
    size_t query_length =
        ygg_dns_build_aaaa_query(out, capacity, txid, hostname);
    size_t offset;
    if (query_length == 0 || query_length + 12u + 16u + 2u > capacity)
        return 0;
    out[2] = 0x81; /* QR + RD */
    out[3] = 0x80; /* RA */
    out[6] = 0x00; /* ancount = 1 */
    out[7] = 0x01;
    offset = query_length;
    out[offset++] = 0xc0; /* compressed name pointer to offset 12 */
    out[offset++] = 0x0c;
    out[offset++] = 0x00; /* type AAAA */
    out[offset++] = 0x1c;
    out[offset++] = 0x00; /* class IN */
    out[offset++] = 0x01;
    out[offset++] = 0x00; /* TTL */
    out[offset++] = 0x00;
    out[offset++] = 0x00;
    out[offset++] = 0x3c;
    out[offset++] = 0x00; /* rdlength 16 */
    out[offset++] = 0x10;
    memcpy(out + offset, address, 16);
    offset += 16;
    return offset;
}

int main(void)
{
    uint8_t address[16];
    int os_error = 0;
    memset(address, 0, sizeof address);
    CHECK(iw_tcp_init() == 0, "host resolver socket subsystem initialized");
    CHECK(ygg_dns_resolve_ipv6(NULL, address, &os_error) ==
              YGG_DNS_ERR_ARGUMENT,
          "null hostname rejected");
    CHECK(ygg_dns_resolve_ipv6("", address, &os_error) ==
              YGG_DNS_ERR_ARGUMENT,
          "empty hostname rejected");
    CHECK(ygg_dns_resolve_ipv6("localhost", address, &os_error) == YGG_DNS_OK,
          "localhost resolves to IPv6");
    CHECK(address_nonzero(address), "resolver returns a nonzero IPv6 address");

    /* built-in pk.ygg */
    {
        const char *key_hex =
            "d40d4a7153cf288ea28f1865f6cfe951"
            "43a478b5c8c9e7cb002a0633d10a53eb";
        uint8_t key[32];
        uint8_t expected[16];
        char name[80];
        size_t i;
        for (i = 0; i < 32; i++) {
            unsigned value = 0;
            sscanf(key_hex + i * 2, "%2x", &value);
            key[i] = (uint8_t)value;
        }
        ygg_addr_for_key(key, expected);
        snprintf(name, sizeof name, "%s.pk.ygg", key_hex);
        CHECK(ygg_dns_parse_pkygg(name, address) == 1,
              "pk.ygg name accepted");
        CHECK(memcmp(address, expected, 16) == 0,
              "pk.ygg derives the key address");
        snprintf(name, sizeof name, "%s.PK.YGG", key_hex);
        CHECK(ygg_dns_parse_pkygg(name, address) == 0,
              "pk.ygg suffix is case-sensitive (Go)");
        snprintf(name, sizeof name, "node.%s.pk.ygg", key_hex);
        CHECK(ygg_dns_parse_pkygg(name, address) == 1 &&
              memcmp(address, expected, 16) == 0,
              "pk.ygg rightmost label wins over prefixes");
        snprintf(name, sizeof name, "%sFF.pk.ygg", key_hex);
        CHECK(ygg_dns_parse_pkygg(name, address) == 1 &&
              memcmp(address, expected, 16) == 0,
              "overlong hex truncated to 32 bytes (Go copy)");
        {
            /* short hex: zero-padded on the right (Go copy into [32]byte) */
            uint8_t short_key[32];
            uint8_t short_expected[16];
            char short_name[64];
            memset(short_key, 0, sizeof short_key);
            memcpy(short_key, key, 4);
            ygg_addr_for_key(short_key, short_expected);
            snprintf(short_name, sizeof short_name, "%.8s.pk.ygg", key_hex);
            CHECK(ygg_dns_parse_pkygg(short_name, address) == 1 &&
                  memcmp(address, short_expected, 16) == 0,
                  "short hex zero-padded (Go copy)");
        }
        {
            /* empty label: Go hex-decodes "" to the zero key */
            uint8_t zero_key[32];
            uint8_t zero_expected[16];
            memset(zero_key, 0, sizeof zero_key);
            ygg_addr_for_key(zero_key, zero_expected);
            CHECK(ygg_dns_parse_pkygg("node..pk.ygg", address) == 1 &&
                  memcmp(address, zero_expected, 16) == 0,
                  "empty pk.ygg label yields zero key (Go)");
        }
        CHECK(ygg_dns_parse_pkygg("d40d4a7153cf288ea28f1865f6cfe951"
                                  "43a478b5c8c9e7cb002a0633d10a53e.pk.ygg",
                                  address) == 0,
              "63-hex (odd) pk.ygg rejected");
        CHECK(ygg_dns_parse_pkygg("d40d4a7153cf288ea28f1865f6cfe951"
                                  "43a478b5c8c9e7cb002a0633d10a53ZZ.pk.ygg",
                                  address) == 0,
              "non-hex pk.ygg rejected");
        CHECK(ygg_dns_parse_pkygg(key_hex, address) == 0,
              "bare key without suffix rejected");
    }

    /* AAAA codec round trip */
    {
        uint8_t query[512];
        uint8_t response[512];
        uint8_t expected[16];
        size_t query_length, response_length;
        size_t i;
        for (i = 0; i < 16; i++)
            expected[i] = (uint8_t)(0x20 + i);
        query_length = ygg_dns_build_aaaa_query(query, sizeof query, 0x1234,
                                                "test.ygg");
        CHECK(query_length > 17, "AAAA query builds");
        CHECK(query[0] == 0x12 && query[1] == 0x34, "query carries txid");
        CHECK(query[5] == 1, "query has one question");
        CHECK(query[query_length - 3] == 0x1c &&
              query[query_length - 1] == 0x01,
              "query asks for AAAA IN");
        CHECK(ygg_dns_build_aaaa_query(query, sizeof query, 1, "") == 0,
              "empty name rejected");
        response_length = build_aaaa_response(response, sizeof response,
                                              0x1234, "test.ygg", expected);
        CHECK(response_length > 0, "canned response builds");
        CHECK(ygg_dns_parse_aaaa_response(response, response_length, 0x1234,
                                          address) == 1,
              "AAAA response parses");
        CHECK(memcmp(address, expected, 16) == 0,
              "parsed address matches");
        CHECK(ygg_dns_parse_aaaa_response(response, response_length, 0x9999,
                                          address) == 0,
              "wrong txid rejected");
        response[3] = 0x83; /* NXDOMAIN */
        CHECK(ygg_dns_parse_aaaa_response(response, response_length, 0x1234,
                                          address) == 0,
              "NXDOMAIN rejected");
    }

    /* async resolver: query out, answer in, cache hit */
    {
        ygg_dns_resolver *resolver = ygg_dns_resolver_create(capture_send,
                                                             NULL);
        uint8_t server[16];
        uint8_t expected[16];
        uint8_t response[512];
        size_t response_length;
        size_t i;
        int status;
        uint64_t t0 = iw_now_ms();
        CHECK(resolver != NULL, "resolver allocated");
        if (resolver != NULL) {
            for (i = 0; i < 16; i++) {
                server[i] = (uint8_t)(0x30 + i);
                expected[i] = (uint8_t)(0x40 + i);
            }
            sends = 0;
            CHECK(ygg_dns_resolver_start(resolver, "svc.ygg", server, 53) == 1,
                  "resolver query accepted");
            status = ygg_dns_resolver_poll(resolver, t0 + 10u, "svc.ygg",
                                           address);
            CHECK(status == YGG_DNS_RESOLVER_PENDING, "query pending");
            CHECK(sends == 1, "query datagram sent");
            CHECK(sent_destination_port == 53, "query goes to the server port");
            CHECK(sent_source_port != 0, "query carries a source port");
            status = ygg_dns_resolver_poll(resolver, t0 + 20u, "other.ygg",
                                           address);
            CHECK(status == YGG_DNS_RESOLVER_PENDING,
                  "poll for another name stays pending");
            response_length = build_aaaa_response(response, sizeof response,
                                                  0x1234, "svc.ygg",
                                                  expected);
            CHECK(ygg_dns_resolver_input(resolver, server, 53,
                                         server, sent_source_port,
                                         response, response_length) == 1,
                  "matching response accepted");
            status = ygg_dns_resolver_poll(resolver, t0 + 30u, "svc.ygg",
                                           address);
            CHECK(status == YGG_DNS_RESOLVER_DONE, "query completes");
            CHECK(memcmp(address, expected, 16) == 0,
                  "resolver returns the answer");
            sends = 0;
            CHECK(ygg_dns_resolver_start(resolver, "svc.ygg", server, 53) == 1,
                  "cached query accepted");
            status = ygg_dns_resolver_poll(resolver, t0 + 40u, "svc.ygg",
                                           address);
            CHECK(status == YGG_DNS_RESOLVER_DONE,
                  "cached answer completes immediately");
            CHECK(sends == 0, "cache hit sends nothing");
            ygg_dns_resolver_destroy(resolver);
        }
    }


    /* concurrent queries: a second name must not be stuck behind the
     * first (the old single-flight resolver BUSY'd it) */
    {
        ygg_dns_resolver *resolver = ygg_dns_resolver_create(capture_send,
                                                             NULL);
        uint8_t server[16], expect_a[16], expect_b[16], response[512];
        uint8_t answer[16];
        size_t response_length;
        size_t i;
        int status;
        uint64_t t0 = iw_now_ms();
        CHECK(resolver != NULL, "concurrent resolver allocated");
        if (resolver != NULL) {
            for (i = 0; i < 16; i++) {
                server[i] = (uint8_t)(0x30 + i);
                expect_a[i] = (uint8_t)(0x50 + i);
                expect_b[i] = (uint8_t)(0x60 + i);
            }
            sends = 0;
            CHECK(ygg_dns_resolver_start(resolver, "a.ygg", server, 53) == 1,
                  "first query accepted");
            CHECK(ygg_dns_resolver_start(resolver, "b.ygg", server, 53) == 1,
                  "second query accepted concurrently");
            CHECK(ygg_dns_resolver_start(resolver, "a.ygg", server, 53) == 1,
                  "same-name start joins in-flight query");
            status = ygg_dns_resolver_poll(resolver, t0 + 10u, "a.ygg",
                                           answer);
            CHECK(status == YGG_DNS_RESOLVER_PENDING, "a pending");
            status = ygg_dns_resolver_poll(resolver, t0 + 10u, "b.ygg",
                                           answer);
            CHECK(status == YGG_DNS_RESOLVER_PENDING, "b pending");
            CHECK(sends == 2, "both queries sent");
            /* answer b first (txid 0x1235); a must stay pending */
            response_length = build_aaaa_response(response, sizeof response,
                                                  0x1235, "b.ygg", expect_b);
            CHECK(ygg_dns_resolver_input(resolver, server, 53, server,
                                         sent_source_port, response,
                                         response_length) == 1,
                  "b response accepted");
            status = ygg_dns_resolver_poll(resolver, t0 + 20u, "b.ygg",
                                           answer);
            CHECK(status == YGG_DNS_RESOLVER_DONE &&
                  memcmp(answer, expect_b, 16) == 0, "b completes");
            status = ygg_dns_resolver_poll(resolver, t0 + 20u, "a.ygg",
                                           answer);
            CHECK(status == YGG_DNS_RESOLVER_PENDING,
                  "a still pending after b completed");
            response_length = build_aaaa_response(response, sizeof response,
                                                  0x1234, "a.ygg", expect_a);
            CHECK(ygg_dns_resolver_input(resolver, server, 53, server,
                                         sent_source_port, response,
                                         response_length) == 1,
                  "a response accepted");
            status = ygg_dns_resolver_poll(resolver, t0 + 30u, "a.ygg",
                                           answer);
            CHECK(status == YGG_DNS_RESOLVER_DONE &&
                  memcmp(answer, expect_a, 16) == 0, "a completes");
            /* timeout: an unanswered query fails instead of hanging */
            CHECK(ygg_dns_resolver_start(resolver, "gone.ygg", server,
                                         53) == 1, "timeout query accepted");
            status = ygg_dns_resolver_poll(resolver, t0 + 6000u, "gone.ygg",
                                           answer);
            CHECK(status == YGG_DNS_RESOLVER_FAILED,
                  "unanswered query fails on timeout");
            ygg_dns_resolver_destroy(resolver);
        }
    }

    /* host fallback (the -nameserver-unset path): runs on a worker thread */
    {
        ygg_dns_resolver *resolver = ygg_dns_resolver_create(capture_send,
                                                             NULL);
        uint8_t expected[16], answer[16];
        int status = YGG_DNS_RESOLVER_PENDING;
        int attempt;
        CHECK(resolver != NULL, "host-fallback resolver allocated");
        if (resolver != NULL) {
            CHECK(ygg_dns_resolve_ipv6("localhost", expected, NULL) ==
                  YGG_DNS_OK, "host resolver answers directly");
            sends = 0;
            CHECK(ygg_dns_resolver_start_host(resolver, "localhost") == 1,
                  "host job started");
            CHECK(ygg_dns_resolver_start_host(resolver, "localhost") == 1,
                  "host job joins");
            for (attempt = 0; attempt < 500; attempt++) {
                status = ygg_dns_resolver_poll(resolver, iw_now_ms(),
                                               "localhost", answer);
                if (status != YGG_DNS_RESOLVER_PENDING)
                    break;
#ifdef _WIN32
                Sleep(10);
#else
                usleep(10000u);
#endif
            }
            CHECK(status == YGG_DNS_RESOLVER_DONE, "host job completes");
            CHECK(memcmp(answer, expected, 16) == 0,
                  "host job returns the host answer");
            CHECK(sends == 0, "host fallback sends no nameserver query");
            ygg_dns_resolver_destroy(resolver);
        }
    }

    printf("dns_checks=%d dns_fails=%d\n", checks, fails);
    return fails != 0;
}

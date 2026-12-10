/* IPv6 system resolver tests used by SOCKS5 domain request handling. */
#include "yggdrasil/dns.h"
#include "ironwood/iw_conn.h"

#include <stdio.h>
#include <string.h>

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
    printf("dns_checks=%d dns_fails=%d\n", checks, fails);
    return fails != 0;
}

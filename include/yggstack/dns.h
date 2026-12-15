/* Host-system IPv6 resolver for SOCKS5 domain-name requests. */
#ifndef YGGDRASIL_DNS_H
#define YGGDRASIL_DNS_H

#include <stdint.h>

typedef enum ygg_dns_result {
    YGG_DNS_OK = 0,
    YGG_DNS_ERR_ARGUMENT = -1,
    YGG_DNS_ERR_NOT_FOUND = -2,
    YGG_DNS_ERR_SYSTEM = -3
} ygg_dns_result;

/* Resolve one hostname to its first IPv6 result. This uses the platform
 * resolver (and may block while DNS is in progress). On failure, os_error_out
 * receives the getaddrinfo/WSA error code when available. */
ygg_dns_result ygg_dns_resolve_ipv6(const char *hostname,
                                    uint8_t address_out[16],
                                    int *os_error_out);

#endif /* YGGDRASIL_DNS_H */

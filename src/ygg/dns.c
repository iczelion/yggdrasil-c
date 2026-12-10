/* Minimal IPv6 DNS resolution using the system resolver. */
#include "yggdrasil/dns.h"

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

/* yggstack: ICMPv6 echo handler (RFC 4443), ported from the gVisor netstack
 * echo request handler semantics: validate type/code, swap source and
 * destination addresses, copy the identifier, sequence number and echo
 * payload, recompute the ICMPv6 checksum over the IPv6 pseudo-header, and
 * emit the reply with hop limit 64 and traffic class / flow label cleared. */
#include "yggdrasil/icmp6.h"

#include <stdlib.h>
#include <string.h>

int ygg_icmp6_is_echo_request(const ygg_ip6_view *request)
{
    return request != NULL && request->next_header == YGG_IP6_NH_ICMP6 &&
           request->payload != NULL && request->payload_length >= 4u &&
           request->payload[0] == YGG_ICMP6_ECHO_REQUEST &&
           request->payload[1] == 0u;
}

int ygg_icmp6_build_echo_reply(const ygg_ip6_view *request, uint8_t *out,
                               size_t capacity, size_t *written)
{
    uint8_t *icmp;
    size_t icmp_length;
    uint16_t checksum;

    if (request == NULL || out == NULL || written == NULL)
        return -1;
    if (!ygg_icmp6_is_echo_request(request))
        return -1;
    if (request->payload_length > (size_t)YGG_IP6_MAX_PAYLOAD)
        return -1;
    icmp_length = request->payload_length;
    if (capacity < (size_t)YGG_IP6_HEADER_SIZE + icmp_length)
        return -1;

    icmp = (uint8_t *)malloc(icmp_length);
    if (icmp == NULL)
        return -1;
    memcpy(icmp, request->payload, icmp_length);
    icmp[0] = YGG_ICMP6_ECHO_REPLY;
    icmp[1] = 0u;
    icmp[2] = 0u; /* checksum: computed below over the pseudo-header */
    icmp[3] = 0u;

    if (ygg_ip6_build(out, capacity, written, request->destination,
                      request->source, 0u, 0u, YGG_IP6_NH_ICMP6,
                      YGG_IP6_DEFAULT_HOP_LIMIT, icmp,
                      icmp_length) != YGG_IP6_OK) {
        free(icmp);
        return -1;
    }
    free(icmp);

    /* The ICMPv6 checksum covers the IPv6 pseudo-header (source, dest,
     * next header 58, upper-layer length) plus the ICMP message. */
    checksum = ygg_ip6_transport_checksum(request->destination,
                                          request->source, YGG_IP6_NH_ICMP6,
                                          out + YGG_IP6_HEADER_SIZE,
                                          icmp_length);
    out[YGG_IP6_HEADER_SIZE + 2u] = (uint8_t)(checksum >> 8);
    out[YGG_IP6_HEADER_SIZE + 3u] = (uint8_t)(checksum & 0xffu);
    return 0;
}

int ygg_icmp6_is_neighbor_solicitation(const ygg_ip6_view *packet,
                                       uint8_t target_out[16])
{
    if (packet == NULL || target_out == NULL)
        return 0;
    if (packet->next_header != YGG_IP6_NH_ICMP6 || packet->payload == NULL ||
        packet->payload_length < 24u)
        return 0;
    if (packet->payload[0] != YGG_ICMP6_NEIGHBOR_SOLICITATION ||
        packet->payload[1] != 0u)
        return 0;
    memcpy(target_out, packet->payload + 8u, 16);
    return 1;
}

int ygg_icmp6_build_neighbor_advertisement(uint8_t *out, size_t capacity,
                                           size_t *written,
                                           const uint8_t source_address[16],
                                           const uint8_t destination_address[16],
                                           const uint8_t target[16],
                                           const uint8_t mac[6])
{
    uint8_t icmp[32];
    size_t icmp_length = sizeof icmp;
    uint16_t checksum;

    if (out == NULL || written == NULL || source_address == NULL ||
        destination_address == NULL || target == NULL || mac == NULL)
        return -1;
    if (capacity < (size_t)YGG_IP6_HEADER_SIZE + icmp_length)
        return -1;

    memset(icmp, 0, sizeof icmp);
    icmp[0] = YGG_ICMP6_NEIGHBOR_ADVERTISEMENT;
    icmp[1] = 0u;
    icmp[4] = 0x60u; /* solicited + override flags */
    memcpy(icmp + 8, target, 16);
    icmp[24] = 2u; /* target link-layer address option */
    icmp[25] = 1u; /* length: 1 unit of 8 octets */
    memcpy(icmp + 26, mac, 6);

    if (ygg_ip6_build(out, capacity, written, source_address,
                      destination_address, 0u, 0u, YGG_IP6_NH_ICMP6, 255u,
                      icmp, icmp_length) != YGG_IP6_OK)
        return -1;

    checksum = ygg_ip6_transport_checksum(source_address, destination_address,
                                          YGG_IP6_NH_ICMP6,
                                          out + YGG_IP6_HEADER_SIZE,
                                          icmp_length);
    out[YGG_IP6_HEADER_SIZE + 2u] = (uint8_t)(checksum >> 8);
    out[YGG_IP6_HEADER_SIZE + 3u] = (uint8_t)(checksum & 0xffu);
    return 0;
}

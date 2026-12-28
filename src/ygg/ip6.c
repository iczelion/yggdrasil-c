/* yggdrasil-c: allocation-free IPv6 base header and UDP wire layer. */
#include "yggdrasil/ip6.h"

#include <string.h>

static uint16_t get_u16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void put_u16be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint32_t fold_sum(uint64_t sum)
{
    while ((sum >> 16) != 0)
        sum = (sum & 0xffffu) + (sum >> 16);
    return (uint32_t)sum;
}

ygg_ip6_result ygg_ip6_parse(const uint8_t *packet, size_t packet_length,
                              ygg_ip6_view *out)
{
    uint16_t payload_length;
    uint32_t first_word;

    if (packet == NULL || out == NULL)
        return YGG_IP6_ERR_ARGUMENT;
    if (packet_length < YGG_IP6_HEADER_SIZE)
        return YGG_IP6_ERR_TRUNCATED;
    if ((packet[0] >> 4) != 6u)
        return YGG_IP6_ERR_VERSION;

    payload_length = get_u16be(packet + 4);
    if (packet_length != YGG_IP6_HEADER_SIZE + (size_t)payload_length)
        return YGG_IP6_ERR_LENGTH;
    if (packet[7] == 0)
        return YGG_IP6_ERR_HOP_LIMIT;

    first_word = ((uint32_t)(packet[0] & 0x0fu) << 24) |
                 ((uint32_t)packet[1] << 16) |
                 ((uint32_t)packet[2] << 8) |
                 (uint32_t)packet[3];
    out->traffic_class = (uint8_t)((first_word >> 20) & 0xffu);
    out->flow_label = first_word & 0x000fffffu;
    out->hop_limit = packet[7];
    memcpy(out->source, packet + 8, 16);
    memcpy(out->destination, packet + 24, 16);
    out->packet = packet;
    out->packet_length = packet_length;
    {
        /* Walk extension headers so payload/next_header/payload_length
         * describe the upper layer. Each step advances at least 8 bytes
         * inside the bounded packet; the hop cap is belt-and-braces. */
        const uint8_t *cursor = packet + YGG_IP6_HEADER_SIZE;
        size_t remaining = payload_length;
        uint8_t next_header = packet[6];
        int hops = 0;
        while (next_header == YGG_IP6_NH_HBH ||
               next_header == YGG_IP6_NH_ROUTING ||
               next_header == YGG_IP6_NH_FRAGMENT ||
               next_header == YGG_IP6_NH_AH ||
               next_header == YGG_IP6_NH_DESTOPTS) {
            size_t advance;
            if (next_header == YGG_IP6_NH_FRAGMENT) {
                if (remaining < 8u)
                    return YGG_IP6_ERR_TRUNCATED;
                return YGG_IP6_ERR_FRAGMENT; /* no reassembly */
            }
            if (remaining < 2u || hops >= 32)
                return YGG_IP6_ERR_TRUNCATED;
            if (next_header == YGG_IP6_NH_AH)
                advance = ((size_t)cursor[1] + 2u) * 4u;
            else
                advance = ((size_t)cursor[1] + 1u) * 8u;
            if (advance > remaining)
                return YGG_IP6_ERR_TRUNCATED;
            next_header = cursor[0];
            cursor += advance;
            remaining -= advance;
            hops++;
        }
        out->next_header = next_header;
        out->payload = cursor;
        out->payload_length = (uint16_t)remaining;
    }
    return YGG_IP6_OK;
}

ygg_ip6_result ygg_ip6_build(uint8_t *out, size_t capacity, size_t *written,
                              const uint8_t source[16],
                              const uint8_t destination[16],
                              uint8_t traffic_class, uint32_t flow_label,
                              uint8_t next_header, uint8_t hop_limit,
                              const void *payload, size_t payload_length)
{
    uint32_t first_word;
    size_t packet_length;

    if (out == NULL || written == NULL || source == NULL || destination == NULL)
        return YGG_IP6_ERR_ARGUMENT;
    if (payload_length != 0 && payload == NULL)
        return YGG_IP6_ERR_ARGUMENT;
    if (payload_length > YGG_IP6_MAX_PAYLOAD || flow_label > 0x000fffffu)
        return YGG_IP6_ERR_LENGTH;
    if (hop_limit == 0)
        return YGG_IP6_ERR_HOP_LIMIT;
    packet_length = YGG_IP6_HEADER_SIZE + payload_length;
    if (capacity < packet_length)
        return YGG_IP6_ERR_CAPACITY;

    first_word = (6u << 28) | ((uint32_t)traffic_class << 20) | flow_label;
    out[0] = (uint8_t)(first_word >> 24);
    out[1] = (uint8_t)(first_word >> 16);
    out[2] = (uint8_t)(first_word >> 8);
    out[3] = (uint8_t)first_word;
    put_u16be(out + 4, (uint16_t)payload_length);
    out[6] = next_header;
    out[7] = hop_limit;
    memcpy(out + 8, source, 16);
    memcpy(out + 24, destination, 16);
    if (payload_length != 0)
        memmove(out + YGG_IP6_HEADER_SIZE, payload, payload_length);
    *written = packet_length;
    return YGG_IP6_OK;
}

uint16_t ygg_ip6_transport_checksum(const uint8_t source[16],
                                    const uint8_t destination[16],
                                    uint8_t next_header,
                                    const uint8_t *segment,
                                    size_t segment_length)
{
    uint64_t sum = 0;
    size_t i;

    if (source == NULL || destination == NULL ||
        (segment_length != 0 && segment == NULL) ||
        segment_length > 0xffffffffu)
        return 0;

    for (i = 0; i < 16; i += 2) {
        sum += get_u16be(source + i);
        sum += get_u16be(destination + i);
    }
    sum += (uint32_t)(segment_length >> 16);
    sum += (uint32_t)(segment_length & 0xffffu);
    sum += next_header; /* pseudo-header's final 32-bit word */

    for (i = 0; i + 1 < segment_length; i += 2)
        sum += get_u16be(segment + i);
    if ((segment_length & 1u) != 0)
        sum += (uint16_t)((uint16_t)segment[segment_length - 1] << 8);

    return (uint16_t)(~fold_sum(sum) & 0xffffu);
}

ygg_ip6_result ygg_udp_parse(const uint8_t source[16],
                             const uint8_t destination[16],
                             const uint8_t *segment, size_t segment_length,
                             ygg_udp_view *out)
{
    uint16_t udp_length;
    uint16_t checksum;

    if (source == NULL || destination == NULL || segment == NULL || out == NULL)
        return YGG_IP6_ERR_ARGUMENT;
    if (segment_length < 8)
        return YGG_IP6_ERR_TRUNCATED;
    udp_length = get_u16be(segment + 4);
    if (udp_length < 8 || (size_t)udp_length != segment_length)
        return YGG_IP6_ERR_LENGTH;
    checksum = get_u16be(segment + 6);
    if (checksum == 0 ||
        ygg_ip6_transport_checksum(source, destination, YGG_IP6_NH_UDP,
                                   segment, segment_length) != 0)
        return YGG_IP6_ERR_CHECKSUM;

    out->source_port = get_u16be(segment);
    out->destination_port = get_u16be(segment + 2);
    out->payload = segment + 8;
    out->payload_length = segment_length - 8;
    return YGG_IP6_OK;
}

ygg_ip6_result ygg_udp_build(uint8_t *out, size_t capacity, size_t *written,
                             const uint8_t source[16],
                             const uint8_t destination[16],
                             uint16_t source_port, uint16_t destination_port,
                             const void *payload, size_t payload_length)
{
    size_t segment_length;
    uint16_t checksum;

    if (out == NULL || written == NULL || source == NULL || destination == NULL)
        return YGG_IP6_ERR_ARGUMENT;
    if (payload_length != 0 && payload == NULL)
        return YGG_IP6_ERR_ARGUMENT;
    if (payload_length > YGG_IP6_MAX_PAYLOAD - 8u)
        return YGG_IP6_ERR_LENGTH;
    segment_length = 8 + payload_length;
    if (capacity < segment_length)
        return YGG_IP6_ERR_CAPACITY;

    put_u16be(out, source_port);
    put_u16be(out + 2, destination_port);
    put_u16be(out + 4, (uint16_t)segment_length);
    out[6] = 0;
    out[7] = 0;
    if (payload_length != 0)
        memmove(out + 8, payload, payload_length);
    checksum = ygg_ip6_transport_checksum(source, destination, YGG_IP6_NH_UDP,
                                          out, segment_length);
    if (checksum == 0)
        checksum = 0xffffu;
    put_u16be(out + 6, checksum);
    *written = segment_length;
    return YGG_IP6_OK;
}

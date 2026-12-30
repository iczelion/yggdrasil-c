/* yggdrasil-c: portable TCP segment framing and option parsing. */
#include "yggstack/tcp_wire.h"
#include "yggdrasil/ip6.h"

#include <string.h>

static uint16_t get_u16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t get_u32be(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void put_u16be(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put_u32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

ygg_tcp_result ygg_tcp_parse(const uint8_t source[16],
                             const uint8_t destination[16],
                             const uint8_t *segment, size_t segment_length,
                             ygg_tcp_view *out)
{
    size_t header_length;

    if (source == NULL || destination == NULL || segment == NULL || out == NULL)
        return YGG_TCP_ERR_ARGUMENT;
    if (segment_length < 20)
        return YGG_TCP_ERR_TRUNCATED;
    if (segment_length > 65535u)
        return YGG_TCP_ERR_LENGTH;
    header_length = (size_t)(segment[12] >> 4) * 4u;
    if (header_length < 20 || header_length > 60 || header_length > segment_length)
        return YGG_TCP_ERR_LENGTH;
    if (ygg_ip6_transport_checksum(source, destination, YGG_IP6_NH_TCP,
                                   segment, segment_length) != 0)
        return YGG_TCP_ERR_CHECKSUM;

    out->source_port = get_u16be(segment);
    out->destination_port = get_u16be(segment + 2);
    out->sequence = get_u32be(segment + 4);
    out->acknowledgment = get_u32be(segment + 8);
    out->flags = (uint16_t)segment[13];
    if ((segment[12] & 0x01u) != 0)
        out->flags |= YGG_TCP_FLAG_NS;
    out->window = get_u16be(segment + 14);
    out->urgent = get_u16be(segment + 18);
    out->header_length = (uint8_t)header_length;
    out->options = segment + 20;
    out->options_length = header_length - 20;
    out->payload = segment + header_length;
    out->payload_length = segment_length - header_length;
    return YGG_TCP_OK;
}

ygg_tcp_result ygg_tcp_build(uint8_t *out, size_t capacity, size_t *written,
                             const uint8_t source[16],
                             const uint8_t destination[16],
                             uint16_t source_port, uint16_t destination_port,
                             uint32_t sequence, uint32_t acknowledgment,
                             uint16_t flags, uint16_t window, uint16_t urgent,
                             const uint8_t *options, size_t options_length,
                             const void *payload, size_t payload_length)
{
    size_t header_length, segment_length;
    uint16_t checksum;

    if (out == NULL || written == NULL || source == NULL || destination == NULL)
        return YGG_TCP_ERR_ARGUMENT;
    if ((options_length != 0 && options == NULL) ||
        (payload_length != 0 && payload == NULL))
        return YGG_TCP_ERR_ARGUMENT;
    if (options_length > 40 || (options_length & 3u) != 0 ||
        payload_length > 65535u || 20u + options_length + payload_length > 65535u)
        return YGG_TCP_ERR_LENGTH;
    header_length = 20 + options_length;
    segment_length = header_length + payload_length;
    if (capacity < segment_length)
        return YGG_TCP_ERR_CAPACITY;

    put_u16be(out, source_port);
    put_u16be(out + 2, destination_port);
    put_u32be(out + 4, sequence);
    put_u32be(out + 8, acknowledgment);
    out[12] = (uint8_t)((header_length / 4u) << 4);
    if ((flags & YGG_TCP_FLAG_NS) != 0)
        out[12] |= 0x01u;
    out[13] = (uint8_t)(flags & 0xffu);
    put_u16be(out + 14, window);
    out[16] = out[17] = 0;
    put_u16be(out + 18, urgent);
    if (options_length != 0)
        memcpy(out + 20, options, options_length);
    if (payload_length != 0)
        memmove(out + header_length, payload, payload_length);

    checksum = ygg_ip6_transport_checksum(source, destination, YGG_IP6_NH_TCP,
                                          out, segment_length);
    put_u16be(out + 16, checksum);
    *written = segment_length;
    return YGG_TCP_OK;
}

ygg_tcp_result ygg_tcp_options_parse(const uint8_t *options,
                                     size_t options_length,
                                     ygg_tcp_options *out)
{
    size_t i = 0;

    if (out == NULL || (options_length != 0 && options == NULL))
        return YGG_TCP_ERR_ARGUMENT;
    memset(out, 0, sizeof *out);
    while (i < options_length) {
        uint8_t kind = options[i];
        uint8_t length;
        if (kind == 0) /* EOL: remaining bytes are padding */
            return YGG_TCP_OK;
        if (kind == 1) { /* NOP */
            i++;
            continue;
        }
        if (i + 1 >= options_length)
            return YGG_TCP_ERR_OPTIONS;
        length = options[i + 1];
        if (length < 2 || (size_t)length > options_length - i)
            return YGG_TCP_ERR_OPTIONS;

        switch (kind) {
        case 2: /* MSS */
            if (length != 4 || out->has_mss)
                return YGG_TCP_ERR_OPTIONS;
            out->has_mss = 1;
            out->mss = get_u16be(options + i + 2);
            break;
        case 3: /* Window scale */
            if (length != 3 || out->has_window_scale || options[i + 2] > 14)
                return YGG_TCP_ERR_OPTIONS;
            out->has_window_scale = 1;
            out->window_scale = options[i + 2];
            break;
        case 4: /* SACK permitted */
            if (length != 2 || out->sack_permitted)
                return YGG_TCP_ERR_OPTIONS;
            out->sack_permitted = 1;
            break;
        case 5: /* SACK blocks: 2 bytes plus one or more 8-byte blocks */
            if (length < 10 || ((length - 2u) & 7u) != 0)
                return YGG_TCP_ERR_OPTIONS;
            {
                size_t nb = ((size_t)length - 2u) / 8u;
                size_t b;
                for (b = 0; b < nb && out->sack_block_count < 4; b++) {
                    out->sack_blocks[out->sack_block_count][0] =
                        get_u32be(options + i + 2u + b * 8u);
                    out->sack_blocks[out->sack_block_count][1] =
                        get_u32be(options + i + 6u + b * 8u);
                    out->sack_block_count++;
                }
            }
            break;
        case 8: /* Timestamps */
            if (length != 10 || out->has_timestamp)
                return YGG_TCP_ERR_OPTIONS;
            out->has_timestamp = 1;
            out->timestamp_value = get_u32be(options + i + 2);
            out->timestamp_echo = get_u32be(options + i + 6);
            break;
        default:
            break; /* RFC 793: unknown option with valid length is ignored */
        }
        i += length;
    }
    return YGG_TCP_OK;
}

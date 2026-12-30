/* yggdrasil-c: portable IPv6 TCP segment parser/builder. */
#ifndef YGGDRASIL_TCP_WIRE_H
#define YGGDRASIL_TCP_WIRE_H

#include <stddef.h>
#include <stdint.h>

typedef enum ygg_tcp_result {
    YGG_TCP_OK = 0,
    YGG_TCP_ERR_ARGUMENT = -1,
    YGG_TCP_ERR_TRUNCATED = -2,
    YGG_TCP_ERR_LENGTH = -3,
    YGG_TCP_ERR_CHECKSUM = -4,
    YGG_TCP_ERR_OPTIONS = -5,
    YGG_TCP_ERR_CAPACITY = -6
} ygg_tcp_result;

#define YGG_TCP_FLAG_FIN 0x001u
#define YGG_TCP_FLAG_SYN 0x002u
#define YGG_TCP_FLAG_RST 0x004u
#define YGG_TCP_FLAG_PSH 0x008u
#define YGG_TCP_FLAG_ACK 0x010u
#define YGG_TCP_FLAG_URG 0x020u
#define YGG_TCP_FLAG_ECE 0x040u
#define YGG_TCP_FLAG_CWR 0x080u
#define YGG_TCP_FLAG_NS  0x100u

typedef struct ygg_tcp_view {
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t sequence;
    uint32_t acknowledgment;
    uint16_t flags;             /* YGG_TCP_FLAG_* */
    uint16_t window;
    uint16_t urgent;
    uint8_t header_length;      /* bytes, 20..60 */
    const uint8_t *options;     /* borrowed from the segment */
    size_t options_length;
    const uint8_t *payload;     /* borrowed from the segment */
    size_t payload_length;
} ygg_tcp_view;

typedef struct ygg_tcp_options {
    int has_mss;
    uint16_t mss;
    int has_window_scale;
    uint8_t window_scale;
    int sack_permitted;
    int has_timestamp;
    uint32_t timestamp_value;
    uint32_t timestamp_echo;
    int sack_block_count; /* first <=4 blocks are stored */
    uint32_t sack_blocks[4][2]; /* [start, end) sequence ranges */
} ygg_tcp_options;

/* Parse and validate the TCP checksum against the IPv6 pseudo-header. */
ygg_tcp_result ygg_tcp_parse(const uint8_t source[16],
                             const uint8_t destination[16],
                             const uint8_t *segment, size_t segment_length,
                             ygg_tcp_view *out);

/* Build a TCP segment. Options must already be padded to a multiple of 4. */
ygg_tcp_result ygg_tcp_build(uint8_t *out, size_t capacity, size_t *written,
                             const uint8_t source[16],
                             const uint8_t destination[16],
                             uint16_t source_port, uint16_t destination_port,
                             uint32_t sequence, uint32_t acknowledgment,
                             uint16_t flags, uint16_t window, uint16_t urgent,
                             const uint8_t *options, size_t options_length,
                             const void *payload, size_t payload_length);

/* Parse standard TCP options (MSS, window scale, SACK-permitted, timestamp).
 * Unknown well-formed options are skipped; malformed options are rejected. */
ygg_tcp_result ygg_tcp_options_parse(const uint8_t *options,
                                     size_t options_length,
                                     ygg_tcp_options *out);

#endif /* YGGDRASIL_TCP_WIRE_H */

/* yggdrasil-c: small, allocation-free IPv6 and UDP wire helpers. */
#ifndef YGGDRASIL_IP6_H
#define YGGDRASIL_IP6_H

#include <stddef.h>
#include <stdint.h>

#define YGG_IP6_HEADER_SIZE 40U
#define YGG_IP6_MAX_PAYLOAD 65535U
#define YGG_IP6_DEFAULT_HOP_LIMIT 64U

#define YGG_IP6_NH_TCP  6U
#define YGG_IP6_NH_UDP 17U
#define YGG_IP6_NH_ICMP6 58U
#define YGG_IP6_NH_HBH 0U
#define YGG_IP6_NH_ROUTING 43U
#define YGG_IP6_NH_FRAGMENT 44U
#define YGG_IP6_NH_AH 51U
#define YGG_IP6_NH_DESTOPTS 60U

typedef enum ygg_ip6_result {
    YGG_IP6_OK = 0,
    YGG_IP6_ERR_ARGUMENT = -1,
    YGG_IP6_ERR_TRUNCATED = -2,
    YGG_IP6_ERR_VERSION = -3,
    YGG_IP6_ERR_LENGTH = -4,
    YGG_IP6_ERR_HOP_LIMIT = -5,
    YGG_IP6_ERR_CAPACITY = -6,
    YGG_IP6_ERR_CHECKSUM = -7,
    YGG_IP6_ERR_FRAGMENT = -8
} ygg_ip6_result;

typedef struct ygg_ip6_view {
    uint8_t traffic_class;
    uint32_t flow_label;       /* low 20 bits */
    uint16_t payload_length;
    uint8_t next_header;
    uint8_t hop_limit;
    uint8_t source[16];
    uint8_t destination[16];
    const uint8_t *payload;    /* borrowed; first byte past any extension
                                  * headers (upper-layer segment) */
    const uint8_t *packet;     /* borrowed; start of the parsed packet
                                  * (valid whenever the base header was
                                  * parsed, incl. YGG_IP6_ERR_FRAGMENT) */
    size_t packet_length;
} ygg_ip6_view;

typedef struct ygg_udp_view {
    uint16_t source_port;
    uint16_t destination_port;
    const uint8_t *payload;    /* borrowed from the UDP segment */
    size_t payload_length;
} ygg_udp_view;

/* Strict base-header parser: requires exactly 40 + payload_length bytes,
 * version 6 and nonzero hop limit. Extension headers (HBH, Routing,
 * Destination Options, AH) are walked: view->next_header/payload/
 * payload_length describe the upper layer after the chain. A Fragment
 * header is rejected with YGG_IP6_ERR_FRAGMENT (no reassembly; the
 * default 65535-byte ygg MTU does not fragment in practice). */
ygg_ip6_result ygg_ip6_parse(const uint8_t *packet, size_t packet_length,
                              ygg_ip6_view *out);

/* Build one base IPv6 packet (no fragmentation/jumbograms). flow_label must
 * fit 20 bits; payload may be NULL only when payload_length is zero. */
ygg_ip6_result ygg_ip6_build(uint8_t *out, size_t capacity, size_t *written,
                              const uint8_t source[16],
                              const uint8_t destination[16],
                              uint8_t traffic_class, uint32_t flow_label,
                              uint8_t next_header, uint8_t hop_limit,
                              const void *payload, size_t payload_length);

/* Internet checksum over the IPv6 pseudo-header and an upper-layer segment.
 * For a valid segment including its checksum, this returns 0. */
uint16_t ygg_ip6_transport_checksum(const uint8_t source[16],
                                    const uint8_t destination[16],
                                    uint8_t next_header,
                                    const uint8_t *segment,
                                    size_t segment_length);

/* UDP helpers validate/build the IPv6 mandatory checksum. */
ygg_ip6_result ygg_udp_parse(const uint8_t source[16],
                             const uint8_t destination[16],
                             const uint8_t *segment, size_t segment_length,
                             ygg_udp_view *out);
ygg_ip6_result ygg_udp_build(uint8_t *out, size_t capacity, size_t *written,
                             const uint8_t source[16],
                             const uint8_t destination[16],
                             uint16_t source_port, uint16_t destination_port,
                             const void *payload, size_t payload_length);

#endif /* YGGDRASIL_IP6_H */

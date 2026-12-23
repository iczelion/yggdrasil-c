/* yggstack: ICMPv6 echo handling for the in-process TCP/IP stack.
 * Port of the gVisor netstack echo handler: echo requests addressed to the
 * node's own yggdrasil address are answered in-process, so a node without a
 * TUN/TAP interface stays pingable from the overlay. */
#ifndef YGGSTACK_ICMP6_H
#define YGGSTACK_ICMP6_H

#include <stddef.h>
#include <stdint.h>

#include "yggdrasil/ip6.h"

/* ICMPv6 message types (RFC 4443) and NDP messages (RFC 4861). */
#define YGG_ICMP6_ECHO_REQUEST 128U
#define YGG_ICMP6_ECHO_REPLY 129U
#define YGG_ICMP6_NEIGHBOR_SOLICITATION 135U
#define YGG_ICMP6_NEIGHBOR_ADVERTISEMENT 136U

/* True when *request* is an ICMPv6 echo request (type 128, code 0). */
int ygg_icmp6_is_echo_request(const ygg_ip6_view *request);

/* Build the full IPv6 packet that answers *request*: source and destination
 * addresses swapped, type 129/code 0, identifier, sequence number and echo
 * payload copied from the request, ICMPv6 checksum recomputed over the IPv6
 * pseudo-header, hop limit 64. Returns 0 and stores the packet in *out on
 * success. */
int ygg_icmp6_build_echo_reply(const ygg_ip6_view *request, uint8_t *out,
                               size_t capacity, size_t *written);

/* ---- NDP neighbor solicitation / advertisement (RFC 4861) ---- */

/* True when *packet* is a neighbor solicitation (type 135, code 0) with the
 * target address present; the solicited target is copied to target_out. */
int ygg_icmp6_is_neighbor_solicitation(const ygg_ip6_view *packet,
                                       uint8_t target_out[16]);

/* Build the IPv6 packet for a neighbor advertisement answering a solicitation:
 * source = the solicited target address, destination = the soliciting node,
 * flags solicited+override, target link-layer address option = mac. */
int ygg_icmp6_build_neighbor_advertisement(uint8_t *out, size_t capacity,
                                           size_t *written,
                                           const uint8_t source_address[16],
                                           const uint8_t destination_address[16],
                                           const uint8_t target[16],
                                           const uint8_t mac[6]);

#endif /* YGGSTACK_ICMP6_H */

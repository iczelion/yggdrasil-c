/* yggstack ICMPv6 echo handler tests (RFC 4443 / gVisor netstack port). */
#include "yggdrasil/icmp6.h"
#include "yggdrasil/ip6.h"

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

static const uint8_t node_a[16] = {
    0x20, 0x02, 0x12, 0x2f, 0x5d, 0x33, 0x15, 0xac,
    0x8b, 0x84, 0xd3, 0x92, 0xed, 0xf9, 0x35, 0x22
};
static const uint8_t node_b[16] = {
    0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
};

/* Build an IPv6 packet carrying *icmp* from src to dst. */
static size_t build_packet(uint8_t *out, size_t capacity,
                           const uint8_t src[16], const uint8_t dst[16],
                           uint8_t next_header, const uint8_t *icmp,
                           size_t icmp_length)
{
    size_t written = 0;
    if (ygg_ip6_build(out, capacity, &written, src, dst, 0u, 0u, next_header,
                      64u, icmp, icmp_length) != YGG_IP6_OK)
        return 0;
    return written;
}

int main(void)
{
    static const uint8_t payload[] = "yggdrasil-echo-payload";
    uint8_t request_icmp[64];
    uint8_t request_packet[256];
    uint8_t reply_packet[256];
    uint8_t other_packet[256];
    ygg_ip6_view view;
    ygg_ip6_view reply;
    size_t icmp_length = 8u + sizeof(payload) - 1u;
    size_t request_length;
    size_t reply_length = 0;

    /* echo request: type 128, code 0, id 0x1234, seq 7, payload */
    memset(request_icmp, 0, sizeof request_icmp);
    request_icmp[0] = 128u;
    request_icmp[1] = 0u;
    request_icmp[4] = 0x12u;
    request_icmp[5] = 0x34u;
    request_icmp[6] = 0x00u;
    request_icmp[7] = 0x07u;
    memcpy(request_icmp + 8, payload, sizeof(payload) - 1u);
    request_icmp[2] = 0u;
    request_icmp[3] = 0u;

    request_length = build_packet(request_packet, sizeof request_packet,
                                  node_a, node_b, YGG_IP6_NH_ICMP6,
                                  request_icmp, icmp_length);
    CHECK(request_length == 40u + icmp_length, "request packet built");
    CHECK(ygg_ip6_parse(request_packet, request_length, &view) == YGG_IP6_OK,
          "request packet parses");
    CHECK(ygg_icmp6_is_echo_request(&view), "echo request recognized");

    CHECK(ygg_icmp6_build_echo_reply(&view, reply_packet, sizeof reply_packet,
                                     &reply_length) == 0,
          "echo reply built");
    CHECK(reply_length == request_length, "reply same length as request");
    CHECK(ygg_ip6_parse(reply_packet, reply_length, &reply) == YGG_IP6_OK,
          "reply packet parses");
    CHECK(reply.next_header == YGG_IP6_NH_ICMP6, "reply next header icmp6");
    CHECK(reply.hop_limit == 64u, "reply hop limit 64");
    CHECK(memcmp(reply.source, node_b, 16) == 0, "reply source is pinged node");
    CHECK(memcmp(reply.destination, node_a, 16) == 0,
          "reply destination is requester");
    CHECK(reply.payload_length == icmp_length, "reply icmp length kept");
    CHECK(reply.payload[0] == YGG_ICMP6_ECHO_REPLY, "reply type 129");
    CHECK(reply.payload[1] == 0u, "reply code 0");
    CHECK(memcmp(reply.payload + 4, request_icmp + 4, icmp_length - 4u) == 0,
          "reply id/seq/payload preserved");
    CHECK(ygg_ip6_transport_checksum(reply.source, reply.destination,
                                     YGG_IP6_NH_ICMP6, reply.payload,
                                     reply.payload_length) == 0,
          "reply checksum valid");

    /* non-echo ICMPv6 (e.g. neighbor solicitation) must be ignored */
    {
        uint8_t ns[24];
        ygg_ip6_view ns_view;
        size_t ns_length;
        memset(ns, 0, sizeof ns);
        ns[0] = 135u;
        ns[1] = 0u;
        ns_length = build_packet(other_packet, sizeof other_packet, node_a,
                                 node_b, YGG_IP6_NH_ICMP6, ns, sizeof ns);
        CHECK(ygg_ip6_parse(other_packet, ns_length, &ns_view) == YGG_IP6_OK,
              "ns packet parses");
        CHECK(!ygg_icmp6_is_echo_request(&ns_view), "ns not an echo request");
        CHECK(ygg_icmp6_build_echo_reply(&ns_view, reply_packet,
                                         sizeof reply_packet,
                                         &reply_length) != 0,
              "no reply for ns");
    }
    /* echo code != 0 is not an echo request */
    {
        uint8_t bad[8];
        ygg_ip6_view bad_view;
        size_t bad_length;
        memset(bad, 0, sizeof bad);
        bad[0] = 128u;
        bad[1] = 1u;
        bad_length = build_packet(other_packet, sizeof other_packet, node_a,
                                  node_b, YGG_IP6_NH_ICMP6, bad, sizeof bad);
        CHECK(ygg_ip6_parse(other_packet, bad_length, &bad_view) == YGG_IP6_OK,
              "bad-code packet parses");
        CHECK(!ygg_icmp6_is_echo_request(&bad_view),
              "echo with code 1 rejected");
    }
    /* ICMP payload shorter than the echo header is rejected */
    {
        uint8_t tiny[2];
        ygg_ip6_view tiny_view;
        size_t tiny_length;
        memset(tiny, 0, sizeof tiny);
        tiny[0] = 128u;
        tiny_length = build_packet(other_packet, sizeof other_packet, node_a,
                                   node_b, YGG_IP6_NH_ICMP6, tiny, sizeof tiny);
        CHECK(ygg_ip6_parse(other_packet, tiny_length, &tiny_view) == YGG_IP6_OK,
              "tiny packet parses");
        CHECK(!ygg_icmp6_is_echo_request(&tiny_view),
              "truncated echo rejected");
    }
    /* a TCP packet is never an echo request */
    {
        ygg_ip6_view tcp_view;
        uint8_t tcp_seg[8];
        size_t tcp_length;
        memset(tcp_seg, 0, sizeof tcp_seg);
        tcp_length = build_packet(other_packet, sizeof other_packet, node_a,
                                  node_b, YGG_IP6_NH_TCP, tcp_seg, sizeof tcp_seg);
        CHECK(ygg_ip6_parse(other_packet, tcp_length, &tcp_view) == YGG_IP6_OK,
              "tcp packet parses");
        CHECK(!ygg_icmp6_is_echo_request(&tcp_view), "tcp not an echo request");
        CHECK(ygg_icmp6_build_echo_reply(&tcp_view, reply_packet,
                                         sizeof reply_packet,
                                         &reply_length) != 0,
              "no reply for tcp");
    }
    /* NULL arguments are rejected */
    CHECK(!ygg_icmp6_is_echo_request(NULL), "null view rejected");
    CHECK(ygg_icmp6_build_echo_reply(NULL, reply_packet, sizeof reply_packet,
                                     &reply_length) != 0,
          "null request rejected");
    CHECK(ygg_icmp6_build_echo_reply(&view, reply_packet, 8u,
                                     &reply_length) != 0,
          "small capacity rejected");

    /* ---- NDP neighbor solicitation / advertisement ---- */
    {
        uint8_t ns[24];
        uint8_t na_packet[128];
        uint8_t target[16];
        uint8_t ns_target[16];
        ygg_ip6_view ns_view;
        ygg_ip6_view na_view;
        size_t ns_length;
        size_t na_length = 0;
        uint8_t mac[6] = {0x00u, 0xffu, 0x6du, 0x04u, 0x5du, 0xc9u};
        uint8_t unspecified[16];
        size_t i;

        memset(unspecified, 0, sizeof unspecified);
        memset(ns, 0, sizeof ns);
        ns[0] = 135u; /* neighbor solicitation */
        ns[1] = 0u;
        memcpy(ns + 8, node_b, 16); /* target = node_b */
        ns_length = build_packet(other_packet, sizeof other_packet, node_a,
                                 node_b, YGG_IP6_NH_ICMP6, ns, sizeof ns);
        CHECK(ygg_ip6_parse(other_packet, ns_length, &ns_view) == YGG_IP6_OK,
              "ns packet parses");
        CHECK(ygg_icmp6_is_neighbor_solicitation(&ns_view, ns_target),
              "ns recognized");
        CHECK(memcmp(ns_target, node_b, 16) == 0, "ns target extracted");

        CHECK(ygg_icmp6_build_neighbor_advertisement(
                  na_packet, sizeof na_packet, &na_length, node_b, node_a,
                  node_b, mac) == 0,
              "na built");
        CHECK(ygg_ip6_parse(na_packet, na_length, &na_view) == YGG_IP6_OK,
              "na packet parses");
        CHECK(na_view.hop_limit == 255u, "na hop limit 255");
        CHECK(memcmp(na_view.source, node_b, 16) == 0, "na source is target");
        CHECK(memcmp(na_view.destination, node_a, 16) == 0,
              "na destination is solicitor");
        CHECK(na_view.payload_length == 32u, "na icmp length 32");
        CHECK(na_view.payload[0] == 136u, "na type 136");
        CHECK(na_view.payload[1] == 0u, "na code 0");
        CHECK(na_view.payload[4] == 0x60u, "na solicited+override flags");
        CHECK(memcmp(na_view.payload + 8, node_b, 16) == 0, "na target kept");
        CHECK(na_view.payload[24] == 2u && na_view.payload[25] == 1u,
              "na target link-layer option");
        CHECK(memcmp(na_view.payload + 26, mac, 6) == 0, "na mac kept");
        CHECK(ygg_ip6_transport_checksum(na_view.source, na_view.destination,
                                         YGG_IP6_NH_ICMP6, na_view.payload,
                                         na_view.payload_length) == 0,
              "na checksum valid");
        /* NA with NULL arguments is rejected */
        CHECK(ygg_icmp6_build_neighbor_advertisement(
                  na_packet, sizeof na_packet, &na_length, NULL, node_a,
                  node_b, mac) != 0,
              "na null source rejected");
        (void)i;
        (void)target;
        (void)unspecified;
    }

    printf("icmp6_checks=%d icmp6_fails=%d\n", checks, fails);
    return fails == 0 ? 0 : 1;
}

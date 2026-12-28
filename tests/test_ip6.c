/* yggdrasil-c IPv6/UDP wire-format tests. */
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

static int decode_hex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    if (strlen(s) != n * 2)
        return 0;
    for (i = 0; i < n; i++) {
        unsigned a, b;
        char ca = s[2 * i], cb = s[2 * i + 1];
        if (ca >= '0' && ca <= '9') a = (unsigned)(ca - '0');
        else if (ca >= 'a' && ca <= 'f') a = (unsigned)(ca - 'a' + 10);
        else if (ca >= 'A' && ca <= 'F') a = (unsigned)(ca - 'A' + 10);
        else return 0;
        if (cb >= '0' && cb <= '9') b = (unsigned)(cb - '0');
        else if (cb >= 'a' && cb <= 'f') b = (unsigned)(cb - 'a' + 10);
        else if (cb >= 'A' && cb <= 'F') b = (unsigned)(cb - 'A' + 10);
        else return 0;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return 1;
}

static int equals_hex(const uint8_t *actual, size_t n, const char *expected)
{
    uint8_t buf[128];
    if (n > sizeof buf || !decode_hex(expected, buf, n))
        return 0;
    return memcmp(actual, buf, n) == 0;
}

static void test_ipv6_header(void)
{
    static const char *src_hex = "20010db8000000000000000000000001";
    static const char *dst_hex = "20010db8000000000000000000000002";
    static const char *packet_hex =
        "62eabcde000d1140"
        "20010db8000000000000000000000001"
        "20010db8000000000000000000000002"
        "30390035000d301f68656c6c6f";
    uint8_t src[16], dst[16], packet[64], copy[64];
    size_t packet_len = 0;
    ygg_ip6_view view;
    ygg_ip6_result rc;

    CHECK(decode_hex(src_hex, src, sizeof src), "source decode");
    CHECK(decode_hex(dst_hex, dst, sizeof dst), "destination decode");
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len, src, dst,
                        0x2e, 0xabcde, YGG_IP6_NH_UDP, 64,
                        "\x30\x39\x00\x35\x00\x0d\x30\x1fhello", 13)
          == YGG_IP6_OK, "IPv6 packet build");
    CHECK(packet_len == 53, "IPv6 total length");
    CHECK(equals_hex(packet, packet_len, packet_hex), "IPv6 packet known vector");
    CHECK(ygg_ip6_parse(packet, packet_len, &view) == YGG_IP6_OK,
          "IPv6 packet parse");
    CHECK(view.traffic_class == 0x2e, "traffic class parse");
    CHECK(view.flow_label == 0xabcde, "flow label parse");
    CHECK(view.payload_length == 13, "IPv6 payload length parse");
    CHECK(view.next_header == YGG_IP6_NH_UDP, "next header parse");
    CHECK(view.hop_limit == 64, "hop limit parse");
    CHECK(memcmp(view.source, src, 16) == 0, "source address parse");
    CHECK(memcmp(view.destination, dst, 16) == 0, "destination address parse");
    CHECK(view.payload == packet + YGG_IP6_HEADER_SIZE, "payload view points into packet");

    CHECK(ygg_ip6_parse(NULL, packet_len, &view) == YGG_IP6_ERR_ARGUMENT,
          "null packet rejected");
    CHECK(ygg_ip6_parse(packet, packet_len, NULL) == YGG_IP6_ERR_ARGUMENT,
          "null output rejected");
    CHECK(ygg_ip6_parse(packet, YGG_IP6_HEADER_SIZE - 1, &view)
          == YGG_IP6_ERR_TRUNCATED, "short base header rejected");
    memcpy(copy, packet, packet_len);
    copy[0] = (uint8_t)((copy[0] & 0x0f) | 0x40);
    CHECK(ygg_ip6_parse(copy, packet_len, &view) == YGG_IP6_ERR_VERSION,
          "non-IPv6 version rejected");
    memcpy(copy, packet, packet_len);
    copy[5]++;
    CHECK(ygg_ip6_parse(copy, packet_len, &view) == YGG_IP6_ERR_LENGTH,
          "mismatched payload length rejected");
    CHECK(ygg_ip6_parse(packet, packet_len + 1, &view) == YGG_IP6_ERR_LENGTH,
          "trailing bytes rejected");
    memcpy(copy, packet, packet_len);
    copy[7] = 0;
    CHECK(ygg_ip6_parse(copy, packet_len, &view) == YGG_IP6_ERR_HOP_LIMIT,
          "zero hop limit rejected");

    /* extension-header walk: HBH/Routing/DestOpts/AH are skipped,
     * Fragment is rejected (no reassembly), truncated chains and
     * overlong chains fail closed */
    {
        static uint8_t big[512];
        size_t pos;
        size_t plen;
        /* helper: lay down a base header with caller-chosen NH */
        #define EXT_BASE(nh_, plen_) do { \
            memset(big, 0, sizeof big); \
            big[0] = 0x60; \
            big[4] = (uint8_t)(((plen_) >> 8) & 0xffu); \
            big[5] = (uint8_t)((plen_) & 0xffu); \
            big[6] = (uint8_t)(nh_); \
            big[7] = 64; \
            memcpy(big + 8, src, 16); \
            memcpy(big + 24, dst, 16); \
            pos = YGG_IP6_HEADER_SIZE; \
            plen = (plen_); \
        } while (0)

        /* single HBH (8 bytes, len=0) then 2 payload bytes */
        EXT_BASE(YGG_IP6_NH_HBH, 10);
        big[pos++] = YGG_IP6_NH_UDP; big[pos++] = 0;
        pos += 6;
        big[pos++] = 'A'; big[pos++] = 'B';
        CHECK(ygg_ip6_parse(big, YGG_IP6_HEADER_SIZE + plen, &view)
              == YGG_IP6_OK, "HBH packet parses");
        CHECK(view.next_header == YGG_IP6_NH_UDP &&
              view.payload == big + YGG_IP6_HEADER_SIZE + 8 &&
              view.payload_length == 2, "HBH walked to upper layer");
        CHECK(view.packet == big &&
              view.packet_length == YGG_IP6_HEADER_SIZE + plen,
              "raw packet span recorded");

        /* DestOpts -> HBH -> ICMP6 chain */
        EXT_BASE(YGG_IP6_NH_DESTOPTS, 20);
        big[pos++] = YGG_IP6_NH_HBH; big[pos++] = 0;
        pos += 6;
        big[pos++] = YGG_IP6_NH_ICMP6; big[pos++] = 0;
        pos += 6;
        pos += 4;
        CHECK(ygg_ip6_parse(big, YGG_IP6_HEADER_SIZE + plen, &view)
              == YGG_IP6_OK &&
              view.next_header == YGG_IP6_NH_ICMP6 &&
              view.payload_length == 4, "ext chain walked");

        /* AH: length field counts 32-bit words minus 2 */
        EXT_BASE(YGG_IP6_NH_AH, 10);
        big[pos++] = YGG_IP6_NH_UDP; big[pos++] = 0;
        pos += 6;
        big[pos++] = 'C'; big[pos++] = 'D';
        CHECK(ygg_ip6_parse(big, YGG_IP6_HEADER_SIZE + plen, &view)
              == YGG_IP6_OK &&
              view.next_header == YGG_IP6_NH_UDP &&
              view.payload_length == 2, "AH walked");

        /* Fragment header: rejected, never reassembled */
        EXT_BASE(YGG_IP6_NH_FRAGMENT, 10);
        big[pos++] = YGG_IP6_NH_UDP; big[pos++] = 0;
        pos += 6;
        big[pos++] = 'E'; big[pos++] = 'F';
        CHECK(ygg_ip6_parse(big, YGG_IP6_HEADER_SIZE + plen, &view)
              == YGG_IP6_ERR_FRAGMENT, "fragment rejected");
        CHECK(view.packet == big &&
              view.packet_length == YGG_IP6_HEADER_SIZE + plen &&
              memcmp(view.source, big + 8, 16) == 0,
              "fragment rejection still fills base fields + raw span");

        /* HBH claiming more than the packet holds */
        EXT_BASE(YGG_IP6_NH_HBH, 10);
        big[pos++] = YGG_IP6_NH_UDP; big[pos++] = 5; /* 48 bytes > 10 */
        pos += 6;
        big[pos++] = 'G'; big[pos++] = 'H';
        CHECK(ygg_ip6_parse(big, YGG_IP6_HEADER_SIZE + plen, &view)
              == YGG_IP6_ERR_TRUNCATED, "overlong HBH rejected");

        /* 33 chained HBHs exceed the walk cap */
        EXT_BASE(YGG_IP6_NH_HBH, 33u * 8u + 2u);
        {
            int i;
            for (i = 0; i < 33; i++) {
                big[pos++] = (uint8_t)(i == 32 ? YGG_IP6_NH_UDP
                                               : YGG_IP6_NH_HBH);
                big[pos++] = 0;
                pos += 6;
            }
        }
        big[pos++] = 'I'; big[pos++] = 'J';
        CHECK(ygg_ip6_parse(big, YGG_IP6_HEADER_SIZE + plen, &view)
              == YGG_IP6_ERR_TRUNCATED, "overlong ext chain rejected");
        #undef EXT_BASE
    }

    rc = ygg_ip6_build(packet, 39, &packet_len, src, dst, 0, 0,
                       YGG_IP6_NH_TCP, 64, NULL, 0);
    CHECK(rc == YGG_IP6_ERR_CAPACITY, "small output buffer rejected");
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len, src, dst, 0,
                        0x100000, YGG_IP6_NH_TCP, 64, NULL, 0)
          == YGG_IP6_ERR_LENGTH, "oversized flow label rejected");
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len, src, dst, 0, 0,
                        YGG_IP6_NH_TCP, 0, NULL, 0)
          == YGG_IP6_ERR_HOP_LIMIT, "zero outgoing hop limit rejected");
    CHECK(ygg_ip6_build(packet, sizeof packet, &packet_len, src, dst, 0, 0,
                        YGG_IP6_NH_TCP, 64, NULL, 1)
          == YGG_IP6_ERR_ARGUMENT, "missing payload rejected");
}

static void test_udp(void)
{
    static const char *src_hex = "20010db8000000000000000000000001";
    static const char *dst_hex = "20010db8000000000000000000000002";
    static const char *udp_hex = "30390035000d301f68656c6c6f";
    uint8_t src[16], dst[16], udp[64], damaged[64];
    size_t udp_len = 0;
    ygg_udp_view view;

    CHECK(decode_hex(src_hex, src, sizeof src), "UDP source decode");
    CHECK(decode_hex(dst_hex, dst, sizeof dst), "UDP destination decode");
    CHECK(ygg_udp_build(udp, sizeof udp, &udp_len, src, dst, 12345, 53,
                        "hello", 5) == YGG_IP6_OK, "UDP segment build");
    CHECK(udp_len == 13, "UDP segment length");
    CHECK(equals_hex(udp, udp_len, udp_hex), "UDP checksum known vector");
    CHECK(ygg_ip6_transport_checksum(src, dst, YGG_IP6_NH_UDP, udp, udp_len) == 0,
          "UDP pseudo-header checksum validates");
    CHECK(ygg_udp_parse(src, dst, udp, udp_len, &view) == YGG_IP6_OK,
          "UDP segment parse");
    CHECK(view.source_port == 12345, "UDP source port");
    CHECK(view.destination_port == 53, "UDP destination port");
    CHECK(view.payload_length == 5, "UDP payload length");
    CHECK(memcmp(view.payload, "hello", 5) == 0, "UDP payload bytes");

    memcpy(damaged, udp, udp_len);
    damaged[12] ^= 1;
    CHECK(ygg_udp_parse(src, dst, damaged, udp_len, &view)
          == YGG_IP6_ERR_CHECKSUM, "corrupted UDP payload rejected");
    memcpy(damaged, udp, udp_len);
    damaged[6] = damaged[7] = 0;
    CHECK(ygg_udp_parse(src, dst, damaged, udp_len, &view)
          == YGG_IP6_ERR_CHECKSUM, "zero IPv6 UDP checksum rejected");
    memcpy(damaged, udp, udp_len);
    damaged[5]--;
    CHECK(ygg_udp_parse(src, dst, damaged, udp_len, &view)
          == YGG_IP6_ERR_LENGTH, "wrong UDP length rejected");
    CHECK(ygg_udp_parse(src, dst, udp, 7, &view)
          == YGG_IP6_ERR_TRUNCATED, "short UDP header rejected");
    CHECK(ygg_udp_parse(src, dst, NULL, udp_len, &view)
          == YGG_IP6_ERR_ARGUMENT, "null UDP segment rejected");
    CHECK(ygg_udp_parse(src, dst, udp, udp_len, NULL)
          == YGG_IP6_ERR_ARGUMENT, "null UDP output rejected");
    CHECK(ygg_udp_build(udp, 7, &udp_len, src, dst, 1, 2, NULL, 0)
          == YGG_IP6_ERR_CAPACITY, "short UDP output rejected");
    CHECK(ygg_udp_build(udp, sizeof udp, &udp_len, src, dst, 1, 2, NULL, 1)
          == YGG_IP6_ERR_ARGUMENT, "missing UDP payload rejected");
}

int main(void)
{
    test_ipv6_header();
    test_udp();
    printf("ip6_checks=%d ip6_fails=%d\n", checks, fails);
    return fails != 0;
}

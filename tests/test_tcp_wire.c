/* yggdrasil-c TCP segment and option-parser tests. */
#include "yggdrasil/ip6.h"
#include "yggdrasil/tcp_wire.h"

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

static void test_known_syn(void)
{
    static const char *src_hex = "20010db8000000000000000000000001";
    static const char *dst_hex = "20010db8000000000000000000000002";
    static const char *syn_hex = "303901bb01020304000000005002faf023830000";
    static const uint8_t syn_options[8] = {2, 4, 5, 180, 1, 1, 4, 2};
    static const char *syn_options_hex =
        "303901bb01020304000000007002faf0f6bf0000"
        "020405b401010402";
    uint8_t src[16], dst[16], wrong_dst[16], segment[128], damaged[128];
    size_t segment_length = 0;
    ygg_tcp_view view;
    ygg_tcp_options parsed_options;

    CHECK(decode_hex(src_hex, src, sizeof src), "TCP source decode");
    CHECK(decode_hex(dst_hex, dst, sizeof dst), "TCP destination decode");
    CHECK(ygg_tcp_build(segment, sizeof segment, &segment_length, src, dst,
                        12345, 443, 0x01020304, 0, YGG_TCP_FLAG_SYN,
                        64240, 0, NULL, 0, NULL, 0) == YGG_TCP_OK,
          "TCP SYN build");
    CHECK(segment_length == 20, "TCP base header length");
    CHECK(equals_hex(segment, segment_length, syn_hex), "TCP SYN known checksum vector");
    CHECK(ygg_tcp_parse(src, dst, segment, segment_length, &view) == YGG_TCP_OK,
          "TCP SYN parse");
    CHECK(view.source_port == 12345 && view.destination_port == 443,
          "TCP ports");
    CHECK(view.sequence == 0x01020304 && view.acknowledgment == 0,
          "TCP sequence fields");
    CHECK(view.flags == YGG_TCP_FLAG_SYN, "TCP SYN flag");
    CHECK(view.window == 64240 && view.urgent == 0, "TCP window and urgent");
    CHECK(view.header_length == 20 && view.payload_length == 0,
          "TCP header and payload lengths");

    CHECK(ygg_tcp_build(segment, sizeof segment, &segment_length, src, dst,
                        12345, 443, 0x01020304, 0, YGG_TCP_FLAG_SYN,
                        64240, 0, syn_options, sizeof syn_options,
                        NULL, 0) == YGG_TCP_OK, "TCP SYN with options build");
    CHECK(equals_hex(segment, segment_length, syn_options_hex),
          "TCP option SYN checksum vector");
    CHECK(ygg_tcp_parse(src, dst, segment, segment_length, &view) == YGG_TCP_OK,
          "TCP option SYN parse");
    CHECK(view.header_length == 28 && view.options_length == 8,
          "TCP options header size");
    CHECK(ygg_tcp_options_parse(view.options, view.options_length,
                                &parsed_options) == YGG_TCP_OK,
          "TCP SYN options parse");
    CHECK(parsed_options.has_mss && parsed_options.mss == 1460,
          "MSS option");
    CHECK(parsed_options.sack_permitted, "SACK-permitted option");

    memcpy(damaged, segment, segment_length);
    damaged[segment_length - 1] ^= 0x80;
    CHECK(ygg_tcp_parse(src, dst, damaged, segment_length, &view)
          == YGG_TCP_ERR_CHECKSUM, "corrupted TCP checksum rejected");
    memcpy(wrong_dst, dst, sizeof wrong_dst);
    wrong_dst[15] ^= 1;
    CHECK(ygg_tcp_parse(src, wrong_dst, segment, segment_length, &view)
          == YGG_TCP_ERR_CHECKSUM, "checksum binds IPv6 pseudo-header");
    CHECK(ygg_tcp_parse(src, dst, segment, 19, &view) == YGG_TCP_ERR_TRUNCATED,
          "short TCP header rejected");
    memcpy(damaged, segment, segment_length);
    damaged[12] = 0x40;
    CHECK(ygg_tcp_parse(src, dst, damaged, segment_length, &view)
          == YGG_TCP_ERR_LENGTH, "short data offset rejected");
    memcpy(damaged, segment, segment_length);
    damaged[12] = 0xf0;
    CHECK(ygg_tcp_parse(src, dst, damaged, segment_length, &view)
          == YGG_TCP_ERR_LENGTH, "oversized data offset rejected");
    CHECK(ygg_tcp_parse(NULL, dst, segment, segment_length, &view)
          == YGG_TCP_ERR_ARGUMENT, "null IPv6 source rejected");
}

static void test_options(void)
{
    static const uint8_t options[12] = {
        2, 4, 5, 180,        /* MSS 1460 */
        3, 3, 7,             /* window scale 7 */
        4, 2,                /* SACK permitted */
        1, 1,                /* padding */
    };
    static const uint8_t timestamps[12] = {
        1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8
    };
    static const uint8_t malformed_len[] = {2, 1, 0, 0};
    static const uint8_t truncated[] = {2, 4, 5};
    static const uint8_t bad_scale[] = {3, 3, 15, 1};
    static const uint8_t bad_timestamp[] = {8, 9, 0, 0};
    static const uint8_t bad_sack[] = {5, 2, 0, 0};
    static const uint8_t duplicate_mss[] = {2, 4, 5, 180, 2, 4, 5, 180};
    ygg_tcp_options parsed;

    CHECK(ygg_tcp_options_parse(options, sizeof options, &parsed) == YGG_TCP_OK,
          "multiple TCP options parse");
    CHECK(parsed.has_mss && parsed.mss == 1460, "combined options MSS");
    CHECK(parsed.has_window_scale && parsed.window_scale == 7,
          "window-scale option");
    CHECK(parsed.sack_permitted, "combined SACK-permitted option");
    CHECK(ygg_tcp_options_parse(timestamps, sizeof timestamps, &parsed) == YGG_TCP_OK,
          "timestamp option parse");
    CHECK(parsed.has_timestamp && parsed.timestamp_value == 0x01020304 &&
          parsed.timestamp_echo == 0x05060708, "timestamp fields");
    CHECK(ygg_tcp_options_parse(NULL, 0, &parsed) == YGG_TCP_OK,
          "empty options parse");
    CHECK(ygg_tcp_options_parse(malformed_len, sizeof malformed_len, &parsed)
          == YGG_TCP_ERR_OPTIONS, "option length below two rejected");
    CHECK(ygg_tcp_options_parse(truncated, sizeof truncated, &parsed)
          == YGG_TCP_ERR_OPTIONS, "truncated option rejected");
    CHECK(ygg_tcp_options_parse(bad_scale, sizeof bad_scale, &parsed)
          == YGG_TCP_ERR_OPTIONS, "invalid window scale rejected");
    CHECK(ygg_tcp_options_parse(bad_timestamp, sizeof bad_timestamp, &parsed)
          == YGG_TCP_ERR_OPTIONS, "invalid timestamp length rejected");
    CHECK(ygg_tcp_options_parse(bad_sack, sizeof bad_sack, &parsed)
          == YGG_TCP_ERR_OPTIONS, "invalid SACK length rejected");
    CHECK(ygg_tcp_options_parse(duplicate_mss, sizeof duplicate_mss, &parsed)
          == YGG_TCP_ERR_OPTIONS, "duplicate MSS rejected");
}

static void test_builder_errors(void)
{
    uint8_t src[16] = {0}, dst[16] = {0}, segment[64], option[3] = {1, 1, 1};
    uint8_t dummy_segment = 0;
    uint8_t dummy = 0;
    size_t written = 0;
    ygg_tcp_view view;

    CHECK(ygg_tcp_build(NULL, sizeof segment, &written, src, dst, 1, 2,
                        0, 0, 0, 0, 0, NULL, 0, NULL, 0)
          == YGG_TCP_ERR_ARGUMENT, "null TCP output rejected");
    CHECK(ygg_tcp_build(segment, sizeof segment, NULL, src, dst, 1, 2,
                        0, 0, 0, 0, 0, NULL, 0, NULL, 0)
          == YGG_TCP_ERR_ARGUMENT, "null TCP length output rejected");
    CHECK(ygg_tcp_build(segment, sizeof segment, &written, src, dst, 1, 2,
                        0, 0, 0, 0, 0, option, 3, NULL, 0)
          == YGG_TCP_ERR_LENGTH, "unaligned option length rejected");
    CHECK(ygg_tcp_build(segment, sizeof segment, &written, src, dst, 1, 2,
                        0, 0, 0, 0, 0, NULL, 0, &dummy, 65536)
          == YGG_TCP_ERR_LENGTH, "oversized TCP payload rejected");
    CHECK(ygg_tcp_build(segment, 19, &written, src, dst, 1, 2,
                        0, 0, 0, 0, 0, NULL, 0, NULL, 0)
          == YGG_TCP_ERR_CAPACITY, "short TCP output rejected");
    CHECK(ygg_tcp_build(segment, sizeof segment, &written, src, dst, 1, 2,
                        0, 0, 0, 0, 0, NULL, 4, NULL, 0)
          == YGG_TCP_ERR_ARGUMENT, "missing TCP options rejected");
    CHECK(ygg_tcp_parse(src, dst, segment, 20, NULL) == YGG_TCP_ERR_ARGUMENT,
          "null TCP view rejected");
    CHECK(ygg_tcp_parse(src, dst, &dummy_segment, 65536, &view)
          == YGG_TCP_ERR_LENGTH, "oversized TCP segment rejected");
}

int main(void)
{
    test_known_syn();
    test_options();
    test_builder_errors();
    printf("tcp_wire_checks=%d tcp_wire_fails=%d\n", checks, fails);
    return fails != 0;
}

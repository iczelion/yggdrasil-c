/* yggdrasil-c address mapping tests, ported from yggdrasil 0.5.15. */
#include "yggdrasil/addr.h"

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
    uint8_t buf[32];
    if (n > sizeof buf || !decode_hex(expected, buf, n))
        return 0;
    return memcmp(actual, buf, n) == 0;
}

typedef struct addr_vector {
    const char *key;
    const char *addr;
    const char *subnet;
    const char *xform;
} addr_vector;

static const addr_vector vectors[] = {
    {
        "465d0c478f2943c9e9ddb591823e4d35d5eb4349e64a0985fe4ac5b80f1ae10a",
        "0201e68bcee1c35af0d8588929b9f706",
        "0301e68bcee1c35a",
        "465d0c478f297fffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    {
        "a6f3d2dffa0852360c880e24840addf076c791838da89c1e655c0477e1f68790",
        "0200b2185a400bef5b93e6efe3b6f7ea",
        "0300b2185a400bef",
        "a6f3d2dffa087fffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    {
        "1d3cbf8ed384d7d7a0de8f23bb4ae472f0c87509ebaff7b0912463260d1a1462",
        "02032c340712c7b28285f2170dc44b51",
        "03032c340712c7b2",
        "1d3cbf8ed384dfffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    {
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "02000000000000000000000000000000",
        "0300000000000000",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    },
    {
        "0000000000000000000000000000000000000000000000000000000000000001",
        "02ff0000000000000000000000000000",
        "03ff000000000000",
        "0000000000000000000000000000000000000000000000000000000000000001"
    }
};

static void test_key_mapping(void)
{
    size_t i;
    for (i = 0; i < sizeof vectors / sizeof vectors[0]; i++) {
        uint8_t key[32], addr[YGG_ADDR_SIZE], addr_copy[YGG_ADDR_SIZE];
        uint8_t subnet[YGG_SUBNET_SIZE];
        uint8_t xform[32], partial[32], partial_xform[32], subnet_key[32];
        CHECK(decode_hex(vectors[i].key, key, sizeof key), "vector key decode");
        ygg_addr_for_key(key, addr);
        ygg_subnet_for_key(key, subnet);
        ygg_addr_bloom_xform(key, xform);
        CHECK(equals_hex(addr, sizeof addr, vectors[i].addr), "AddrForKey vector");
        CHECK(equals_hex(subnet, sizeof subnet, vectors[i].subnet), "SubnetForKey vector");
        CHECK(equals_hex(xform, sizeof xform, vectors[i].xform), "Bloom xform vector");
        CHECK(ygg_addr_is_valid(addr), "derived node address valid");
        CHECK(ygg_subnet_is_valid(subnet), "derived subnet valid");
        ygg_addr_get_key(addr, partial);
        ygg_addr_bloom_xform(partial, partial_xform);
        CHECK(memcmp(xform, partial_xform, sizeof xform) == 0,
              "partial address key preserves subnet bloom transform");
        ygg_subnet_get_key(subnet, subnet_key);
        ygg_addr_bloom_xform(subnet_key, partial_xform);
        CHECK(memcmp(xform, partial_xform, sizeof xform) == 0,
              "partial subnet key preserves bloom transform");
        memcpy(addr_copy, addr, sizeof addr_copy);
        CHECK(ygg_addr_equal(addr, addr_copy), "address equality self");
        CHECK(ygg_subnet_equal(subnet, subnet), "subnet equality self");
        addr[15] ^= 1;
        CHECK(!ygg_addr_equal(addr, addr_copy), "address equality differs");
    }
}

static void test_ipv6_text(void)
{
    static const struct {
        const char *input;
        const char *canonical;
    } cases[] = {
        {"::", "::"},
        {"::1", "::1"},
        {"2001:db8::1", "2001:db8::1"},
        {"200:1:2:3:4:5:6:7", "200:1:2:3:4:5:6:7"},
        {"200:0:0:0:0:0:0:2", "200::2"},
        {"::ffff:192.168.1.1", "::ffff:c0a8:101"},
        {"fe80::1", "fe80::1"}
    };
    static const char *bad[] = {
        "", ":", ":1", "1:", "1:2:3", "1::2::3", "1:::2", ":::",
        "12345::", "::ffff:999.1.1.1", "1:2:3:4:5:6:7:8:9"
    };
    size_t i;
    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t a[YGG_ADDR_SIZE], b[YGG_ADDR_SIZE];
        char text[46];
        CHECK(ygg_addr_parse(cases[i].input, a), "IPv6 parse accepted");
        ygg_addr_format(a, text);
        CHECK(strcmp(text, cases[i].canonical) == 0, "IPv6 canonical format");
        CHECK(ygg_addr_parse(text, b), "formatted IPv6 parse accepted");
        CHECK(memcmp(a, b, sizeof a) == 0, "IPv6 parse-format roundtrip");
    }
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        uint8_t a[YGG_ADDR_SIZE];
        CHECK(!ygg_addr_parse(bad[i], a), "IPv6 malformed input rejected");
    }
}

int main(void)
{
    test_key_mapping();
    test_ipv6_text();
    printf("checks=%d fails=%d\n", checks, fails);
    return fails != 0;
}
